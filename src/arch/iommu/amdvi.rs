//! AMD-Vi (`ACPI IVRS`) Hardware IOMMU Driver (`IOMMU-IO-SPEC-v0_6_0.md §3.1.2`).
//!
//! Implements:
//! - Multi-IVHD `IVRS` bring-up (`16 KiB` UC+NX MMIO window per unit)
//! - Segment-scoped Device Table (`DTE`, 32 bytes/entry, default-deny `V=1, TV=1, Mode=0, I=1, IG=1`)
//! - 4 KiB Command Buffer (`256 × 16 B` commands: `COMPLETION_WAIT`,
//!   `INVALIDATE_DEVTAB_ENTRY`, `INVALIDATE_IOMMU_PAGES`)
//! - 4 KiB Event Log (`256 × 16 B` events, draining `IO_PAGE_FAULT` `0x02`)
//! - 4-level AMD v1 I/O Page Table translation (`SlptFormat::AmdVi`, `Mode = 4`, 48-bit IOVA).

use core::ptr;
use core::sync::atomic::{Ordering, fence};
use halos_abi::{FRAME_SIZE, PciBdf, SyscallStatus};
use halos_kmem::{FrameAllocator, FrameState};

use crate::arch::acpi::{IvrsInfo, IvrsIvhd, MAX_IVRS_IVHDS};
use crate::arch::iommu::DmaFaultEvent;
use crate::arch::paging::{self, direct_map_limit, phys_to_virt};
use crate::arch::{self, idt, pci};

// AMD-Vi MMIO Register Offsets (AMD I/O Virtualization Technology Spec §3).
const REG_DEV_TAB_BASE: usize = 0x0000;
const REG_CMD_BUF_BASE: usize = 0x0008;
const REG_EVT_LOG_BASE: usize = 0x0010;
const REG_CTRL: usize = 0x0018;
const REG_CMD_BUF_HEAD: usize = 0x2000;
const REG_CMD_BUF_TAIL: usize = 0x2008;
const REG_EVT_LOG_HEAD: usize = 0x2010;
const REG_EVT_LOG_TAIL: usize = 0x2018;
const REG_STATUS: usize = 0x2020;

// Control register bits.
const CTRL_IOMMU_EN: u64 = 1 << 0;
const CTRL_EVT_LOG_EN: u64 = 1 << 2;
const CTRL_EVT_INT_EN: u64 = 1 << 3;
const CTRL_CMD_BUF_EN: u64 = 1 << 12;

// Ring sizes: 4 KiB = 256 × 16-byte entries (`len_encoding = 0x8` -> 2^8 = 256).
const RING_ENTRIES: usize = 256;
const RING_LEN_ENCODING_256: u64 = 0x8 << 56;

// Command opcodes (bits 63:60 of qword 0).
const CMD_COMPLETION_WAIT: u64 = 0x01 << 60;
const CMD_INVALIDATE_DEVTAB_ENTRY: u64 = 0x02 << 60;
const CMD_INVALIDATE_IOMMU_PAGES: u64 = 0x03 << 60;

// Event codes (bits 63:60 of qword 0).
const EVT_IO_PAGE_FAULT: u8 = 0x02;

/// Number of 32-byte AMD-Vi Device Table Entries (`DTE`) per 4 KiB page.
pub const DEV_TAB_ENTRIES_PER_PAGE: usize = FRAME_SIZE / 32; // 128

/// Maximum AMD-Vi Device Table span (`512` contiguous 4 KiB pages = `2 MiB` =
/// `65,536` DTEs covering every 16-bit `PCIe` Requester ID `0x0000..=0xFFFF`).
pub const MAX_DEV_TAB_PAGES: usize = 512;

/// Compute the minimum number of 4 KiB Device Table pages required to cover
/// `0..=max_req_id` (at least `2` pages = full Bus 0, capped at [`MAX_DEV_TAB_PAGES`]).
#[inline]
pub const fn dev_tab_pages_for_max_req_id(max_req_id: u16) -> usize {
    let needed = ((max_req_id as usize) + 1).div_ceil(DEV_TAB_ENTRIES_PER_PAGE);
    if needed < 2 {
        2
    } else if needed > MAX_DEV_TAB_PAGES {
        MAX_DEV_TAB_PAGES
    } else {
        needed
    }
}

/// Encode AMD-Vi `REG_DEV_TAB_BASE` (`phys[51:12] | ((num_pages - 1) & 0x1FF)`).
#[inline]
pub const fn encode_dev_tab_base(phys: u64, num_pages: usize) -> u64 {
    let size_field = if num_pages == 0 {
        0u64
    } else {
        ((num_pages - 1) as u64) & 0x1FF
    };
    (phys & 0x000F_FFFF_FFFF_F000) | size_field
}

pub struct AmdViUnit {
    ivhd: IvrsIvhd,
    mmio_va: u64,
    dev_tab_phys: u64,
    dev_tab_entries: usize,
    cmd_buf_phys: u64,
    cmd_tail: usize,
    evt_log_phys: u64,
    wait_status_phys: u64,
    wait_seq: u64,
}

#[inline]
fn va_usize(va: u64) -> usize {
    usize::try_from(va).unwrap_or(0)
}

#[inline]
fn read_volatile_u64(va: u64) -> u64 {
    let addr = va_usize(va);
    // SAFETY: Caller guarantees `va` points to an aligned 8-byte mapped AMD-Vi MMIO or DMA table slot.
    unsafe { ptr::read_volatile(addr as *const u64) }
}

#[inline]
fn write_volatile_u64(va: u64, val: u64) {
    let addr = va_usize(va);
    // SAFETY: Caller guarantees `va` points to an aligned 8-byte mapped AMD-Vi MMIO or DMA table slot.
    unsafe {
        ptr::write_volatile(addr as *mut u64, val);
    }
}

impl AmdViUnit {
    #[inline]
    fn read64(&self, off: usize) -> u64 {
        read_volatile_u64(self.mmio_va + (off as u64))
    }

    #[inline]
    fn write64(&self, off: usize, val: u64) {
        write_volatile_u64(self.mmio_va + (off as u64), val);
    }

    fn alloc_zeroed_static_frame(phys_alloc: &FrameAllocator) -> Result<u64, &'static str> {
        let frame = phys_alloc
            .alloc_frame_from(0, FrameState::KernelStatic)
            .ok_or("out of physical frames for AMD-Vi static table")?;
        let phys = frame.phys_addr();
        let va = va_usize(phys_to_virt(phys));
        // SAFETY: `frame` is a newly allocated, uniquely owned `KernelStatic` frame in `PHYS_MAP_BASE`.
        unsafe {
            ptr::write_bytes(va as *mut u8, 0, FRAME_SIZE);
        }
        let _ = frame.leak_static();
        Ok(phys)
    }

    fn alloc_contiguous_zeroed_static(
        phys_alloc: &FrameAllocator,
        num_pages: usize,
    ) -> Result<u64, &'static str> {
        let base_frame = phys_alloc
            .alloc_contiguous_static(num_pages, direct_map_limit())
            .ok_or("out of contiguous physical frames for AMD-Vi DeviceTable")?;
        let phys = base_frame.byte_addr();
        let total_bytes = num_pages * FRAME_SIZE;
        let va = va_usize(phys_to_virt(phys));
        // SAFETY: `alloc_contiguous_static` returned `num_pages` contiguous `KernelStatic`
        // frames strictly below `direct_map_limit()`.
        unsafe {
            ptr::write_bytes(va as *mut u8, 0, total_bytes);
        }
        Ok(phys)
    }

    /// Initialize one AMD-Vi IVHD hardware unit with default-deny DTEs (`Mode = 0`)
    /// spanning contiguous early-boot `KernelStatic` frames covering at least all
    /// discovered `PCIe` / IVHD Requester IDs (up to `512` pages = `2 MiB` = `65,536` BDFs).
    pub fn init(
        ivhd: IvrsIvhd,
        phys_alloc: &'static FrameAllocator,
    ) -> Result<Self, &'static str> {
        let mmio_va = paging::map_mmio_range(phys_alloc, ivhd.mmio_base, 16 * 1024);

        let max_pci_rid = pci::max_requester_id_for_segment(ivhd.pci_segment).unwrap_or(0);
        let max_rid = max_pci_rid.max(ivhd.iommu_bdf.requester_id());
        let min_pages = dev_tab_pages_for_max_req_id(max_rid);
        // Prefer full 2 MiB (512 pages = all 65,536 16-bit BDFs) when ample RAM is free;
        // otherwise size strictly to `min_pages` covering all discovered PCIe / IVHD BDFs.
        let (dev_tab_phys, dev_tab_pages) = if phys_alloc.free_frame_count() >= MAX_DEV_TAB_PAGES * 4
            && let Ok(phys) = Self::alloc_contiguous_zeroed_static(phys_alloc, MAX_DEV_TAB_PAGES)
        {
            (phys, MAX_DEV_TAB_PAGES)
        } else {
            (
                Self::alloc_contiguous_zeroed_static(phys_alloc, min_pages)?,
                min_pages,
            )
        };
        let dev_tab_entries = dev_tab_pages * DEV_TAB_ENTRIES_PER_PAGE;

        let cmd_buf_phys = Self::alloc_zeroed_static_frame(phys_alloc)?;
        let evt_log_phys = Self::alloc_zeroed_static_frame(phys_alloc)?;
        let wait_status_phys = Self::alloc_zeroed_static_frame(phys_alloc)?;

        // Populate EVERY DTE across all `dev_tab_pages * 128` entries to strict default-deny:
        // q0: V(0)=1, TV(1)=1, Mode(11:9)=0 (all DMA blocked), IR=0, IW=0
        // q2: IV(0)=1, IntTabLen=0, IG(4)=1 (block unremapped interrupts)
        let dev_tab_va = phys_to_virt(dev_tab_phys);
        for i in 0..dev_tab_entries {
            let base = dev_tab_va + (i as u64) * 32;
            write_volatile_u64(base, 0b11u64); // V=1, TV=1, Mode=0
            write_volatile_u64(base + 8, 0u64);
            write_volatile_u64(base + 16, (1u64 << 0) | (1u64 << 4));
            write_volatile_u64(base + 24, 0u64);
        }
        paging::clflush_range(dev_tab_va, dev_tab_pages * FRAME_SIZE);
        fence(Ordering::SeqCst);

        let mut unit = Self {
            ivhd,
            mmio_va,
            dev_tab_phys,
            dev_tab_entries,
            cmd_buf_phys,
            cmd_tail: 0,
            evt_log_phys,
            wait_status_phys,
            wait_seq: 0,
        };

        // Disable IOMMU while programming base registers.
        unit.write64(REG_CTRL, 0);
        // `Size = (dev_tab_pages - 1) & 0x1FF` => `dev_tab_pages * 4 KiB` Device Table.
        unit.write64(
            REG_DEV_TAB_BASE,
            encode_dev_tab_base(dev_tab_phys, dev_tab_pages),
        );
        unit.write64(
            REG_CMD_BUF_BASE,
            (cmd_buf_phys & 0x000F_FFFF_FFFF_F000) | RING_LEN_ENCODING_256,
        );
        unit.write64(
            REG_EVT_LOG_BASE,
            (evt_log_phys & 0x000F_FFFF_FFFF_F000) | RING_LEN_ENCODING_256,
        );
        unit.write64(REG_CMD_BUF_HEAD, 0);
        unit.write64(REG_CMD_BUF_TAIL, 0);
        unit.write64(REG_EVT_LOG_HEAD, 0);
        unit.write64(REG_EVT_LOG_TAIL, 0);
        unit.write64(REG_STATUS, 0);

        // Enable IOMMU, Command Buffer, and Event Log.
        unit.write64(
            REG_CTRL,
            CTRL_IOMMU_EN | CTRL_CMD_BUF_EN | CTRL_EVT_LOG_EN | CTRL_EVT_INT_EN,
        );
        fence(Ordering::SeqCst);
        if (unit.read64(REG_CTRL) & CTRL_IOMMU_EN) == 0 {
            return Err("AMD-Vi failed to assert Control.IommuEn");
        }

        // Flush all DTEs & IOTLB entries via Command Buffer + COMPLETION_WAIT.
        unit.invalidate_all_pages(0);
        Ok(unit)
    }

    fn push_cmd(&mut self, lo: u64, hi: u64) {
        let slot = self.cmd_tail;
        let va = phys_to_virt(self.cmd_buf_phys) + (slot as u64) * 16;
        write_volatile_u64(va, lo);
        write_volatile_u64(va + 8, hi);
        self.cmd_tail = (slot + 1) % RING_ENTRIES;
    }

    fn submit_and_wait(&mut self, cmds: &[(u64, u64)]) {
        for &(lo, hi) in cmds {
            self.push_cmd(lo, hi);
        }
        self.wait_seq = self.wait_seq.wrapping_add(1).max(1);
        let seq = self.wait_seq;
        let status_va = phys_to_virt(self.wait_status_phys);
        write_volatile_u64(status_va, 0u64);

        // COMPLETION_WAIT: `s = 1` (bit 0), `store_addr[31:3]` in bits [31:3],
        // `store_addr[51:32]` in bits [51:32], opcode `0x01` in bits [63:60].
        let addr_lo = (self.wait_status_phys & 0xFFFF_FFF8) | 1u64;
        let addr_hi = (self.wait_status_phys >> 32) & 0x000F_FFFF;
        let cw_lo = CMD_COMPLETION_WAIT | (addr_hi << 32) | addr_lo;
        let cw_hi = seq;
        self.push_cmd(cw_lo, cw_hi);

        fence(Ordering::SeqCst);
        self.write64(REG_CMD_BUF_TAIL, (self.cmd_tail as u64) * 16);

        let deadline = idt::read_tsc().saturating_add(arch::us_to_tsc(50_000));
        for _ in 0..10_000_000u32 {
            if read_volatile_u64(status_va) == seq || idt::read_tsc() >= deadline {
                break;
            }
            core::hint::spin_loop();
        }
    }

    pub fn invalidate_devtab_entry(&mut self, req_id: u16) {
        let cmd = (CMD_INVALIDATE_DEVTAB_ENTRY | u64::from(req_id), 0u64);
        self.submit_and_wait(&[cmd]);
    }

    pub fn invalidate_all_pages(&mut self, domain_id: u16) {
        // `S = 1, PDE = 1, addr = 0x7FFF_FFFF_FFFF_F000` invalidates entire domain.
        let lo = CMD_INVALIDATE_IOMMU_PAGES | (u64::from(domain_id) << 32);
        let hi = 0x7FFF_FFFF_FFFF_F000u64 | 0x3u64;
        self.submit_and_wait(&[(lo, hi)]);
    }

    #[inline]
    pub const fn segment(&self) -> u16 {
        self.ivhd.pci_segment
    }

    pub fn bind_device(
        &mut self,
        bdf: PciBdf,
        domain_id: u16,
        slpt_root_phys: u64,
    ) -> Result<(), SyscallStatus> {
        let req_id = bdf.requester_id() as usize;
        if req_id >= self.dev_tab_entries {
            return Err(SyscallStatus::CapacityExceeded);
        }
        let dte_va = phys_to_virt(self.dev_tab_phys) + (req_id as u64) * 32;
        // Mode = 4 (4-level 48-bit IOVA), V=1, TV=1, IR=1, IW=1.
        let q0 = (1u64 << 0)
            | (1u64 << 1)
            | (4u64 << 9)
            | (slpt_root_phys & 0x000F_FFFF_FFFF_F000)
            | (1u64 << 61)
            | (1u64 << 62);
        let q1 = u64::from(domain_id);
        write_volatile_u64(dte_va + 8, q1);
        fence(Ordering::Release);
        write_volatile_u64(dte_va, q0);
        paging::clflush_range(dte_va, 32);
        fence(Ordering::SeqCst);
        self.invalidate_devtab_entry(bdf.requester_id());
        self.invalidate_all_pages(domain_id);
        Ok(())
    }

    /// Phase 1 (lock-safe under `KERNEL_STATE` with `IF = 0`): restore `bdf`'s
    /// DTE to default-deny (`Mode = 0`) and flush its cache line with ZERO
    /// synchronous Command Buffer wait spin (`MF-6`).
    pub fn clear_context_entry_no_flush(&mut self, bdf: PciBdf) {
        let req_id = bdf.requester_id() as usize;
        if req_id >= self.dev_tab_entries {
            return;
        }
        let dte_va = phys_to_virt(self.dev_tab_phys) + (req_id as u64) * 32;
        write_volatile_u64(dte_va, 0b11u64); // V=1, TV=1, Mode=0 (blocked)
        write_volatile_u64(dte_va + 8, 0u64);
        paging::clflush_range(dte_va, 32);
        fence(Ordering::SeqCst);
    }

    /// Clear `bdf`'s DTE (`Mode = 0`) and flush DTE+IOTLB synchronously
    /// (used strictly outside `KERNEL_STATE`, e.g., `IDT 0x42` `drain_and_quiesce_faults`).
    pub fn unbind_device(&mut self, bdf: PciBdf, domain_id: u16) {
        self.clear_context_entry_no_flush(bdf);
        self.invalidate_devtab_entry(bdf.requester_id());
        self.invalidate_all_pages(domain_id);
    }

    pub fn drain_events(&self, out: &mut [Option<DmaFaultEvent>], written: &mut usize) {
        let mut head = (self.read64(REG_EVT_LOG_HEAD) & 0x7FF0) as usize;
        let tail = (self.read64(REG_EVT_LOG_TAIL) & 0x7FF0) as usize;
        let mut guard = 0usize;
        while head != tail && guard < RING_ENTRIES {
            let va = phys_to_virt(self.evt_log_phys) + (head as u64);
            let lo = read_volatile_u64(va);
            let hi = read_volatile_u64(va + 8);
            let code = ((lo >> 60) & 0xF) as u8;
            if code == EVT_IO_PAGE_FAULT && *written < out.len() {
                let sid = (lo & 0xFFFF) as u16;
                let flags = ((lo >> 48) & 0xFFF) as u16;
                let is_write = (flags & (1 << 1)) != 0; // RW bit in AMD IO_PAGE_FAULT
                let bdf = PciBdf {
                    segment: self.ivhd.pci_segment,
                    bus: (sid >> 8) as u8,
                    dev_func: (sid & 0xFF) as u8,
                };
                out[*written] = Some(DmaFaultEvent {
                    bdf,
                    fault_iova: hi & !0xFFFu64,
                    is_write,
                    reason_code: (flags & 0xFF) as u8,
                });
                *written += 1;
            }
            head = (head + 16) % FRAME_SIZE;
            guard += 1;
        }
        self.write64(REG_EVT_LOG_HEAD, head as u64);
    }
}

pub struct AmdViPlatform {
    units: [Option<AmdViUnit>; MAX_IVRS_IVHDS],
    count: usize,
}

impl AmdViPlatform {
    #[inline]
    pub const fn empty() -> Self {
        Self {
            units: [const { None }; MAX_IVRS_IVHDS],
            count: 0,
        }
    }

    pub fn init_in_place(
        &mut self,
        ivrs: &IvrsInfo,
        phys_alloc: &'static FrameAllocator,
    ) -> Result<(), &'static str> {
        self.count = 0;
        for &ivhd in ivrs.ivhds() {
            if self.count >= MAX_IVRS_IVHDS {
                break;
            }
            let unit = AmdViUnit::init(ivhd, phys_alloc)?;
            self.units[self.count] = Some(unit);
            self.count += 1;
        }
        if self.count == 0 {
            return Err("IVRS contained zero usable IVHD units");
        }
        Ok(())
    }

    pub fn unit_index_for_bdf(&self, bdf: PciBdf) -> Option<usize> {
        for (i, u) in self.units[..self.count].iter().enumerate() {
            if let Some(unit) = u
                && unit.segment() == bdf.segment
            {
                return Some(i);
            }
        }
        None
    }

    pub fn unit_mut(&mut self, idx: usize) -> Option<&mut AmdViUnit> {
        self.units.get_mut(idx)?.as_mut()
    }

    pub fn drain_all_events(&self, out: &mut [Option<DmaFaultEvent>]) -> usize {
        let mut written = 0usize;
        for unit in self.units[..self.count].iter().flatten() {
            unit.drain_events(out, &mut written);
        }
        written
    }
}
