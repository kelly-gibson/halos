//! Intel VT-d (`ACPI DMAR`) Hardware IOMMU Driver (`IOMMU-IO-SPEC-v0_6_0.md §3.1.1`).
//!
//! Implements:
//! - Multi-DRHD `DMAR` bring-up (`INCLUDE_PCI_ALL` + explicit `DeviceScope` routing)
//! - Legacy Root Table (`4 KiB`) + lazy per-bus Context Tables (`4 KiB`, `Present = 0` default-deny)
//! - 4-level SLPT (`AGAW = 2`, 48-bit guest IOVA) with non-coherent `clflush`/`sfence` (`ECAP.C == 0`)
//! - Queued Invalidation (`QI`) 256-entry ring with synchronous `IWD` status-writeback wait barriers
//! - Interrupt Remapping (`IRTA` with `EIME = 0` xAPIC `DST[47:40]`, 256 IRTEs, `GCMD.IRE = 1`, `GCMD.CFI = 0`)
//! - Primary Fault Reporting (`FECTL`/`FEDATA`/`FEADDR` -> `IOMMU_FAULT_VECTOR = 0x42`),
//!   draining `FRCD[0..NFR]` (W1C bit 63 `F`) and clearing `FSTS` (`0x7D`).

use core::ptr;
use core::sync::atomic::{Ordering, fence};
use halos_abi::{FRAME_SIZE, PciBdf, SyscallStatus};
use halos_kmem::{FrameAllocator, FrameState};

use crate::arch::acpi::{DmarDrhd, DmarInfo, MAX_DMAR_DRHDS};
use crate::arch::iommu::{DmaFaultEvent, IOMMU_FAULT_VECTOR};
use crate::arch::paging::{self, phys_to_virt};
use crate::arch::{self, apic, idt};

// ── Intel VT-d MMIO Register Offsets ──
const REG_VER: usize = 0x00;
const REG_CAP: usize = 0x08;
const REG_ECAP: usize = 0x10;
const REG_GCMD: usize = 0x18;
const REG_GSTS: usize = 0x1C;
const REG_RTADDR: usize = 0x20;
const REG_CCMD: usize = 0x28;
const REG_FSTS: usize = 0x34;
const REG_FECTL: usize = 0x38;
const REG_FEDATA: usize = 0x3C;
const REG_FEADDR: usize = 0x40;
const REG_FEUADDR: usize = 0x44;
const REG_IQH: usize = 0x80;
const REG_IQT: usize = 0x88;
const REG_IQA: usize = 0x90;
const REG_IRTA: usize = 0xB8;

// GCMD / GSTS bit positions.
const GCMD_TE: u32 = 1 << 31;
const GCMD_SRTP: u32 = 1 << 30;
const GCMD_QIE: u32 = 1 << 26;
const GCMD_IRE: u32 = 1 << 25;
const GCMD_SIRTP: u32 = 1 << 24;
const GCMD_CFI: u32 = 1 << 23;
const GSTS_PERSISTENT_MASK: u32 = GCMD_TE | GCMD_QIE | GCMD_IRE | GCMD_CFI;

// Legacy register-based invalidation bits (used during init prior to QI enable).
const CCMD_ICC: u64 = 1 << 63;
const CCMD_CIRG_GLOBAL: u64 = 1 << 61;
const IOTLB_IVT: u64 = 1 << 63;
const IOTLB_IIRG_GLOBAL: u64 = 1 << 60;
const IOTLB_DR: u64 = 1 << 49;
const IOTLB_DW: u64 = 1 << 48;

// FSTS RW1C clear mask (`PFO | AFO | APF | IQE | ICE | ITE`; `PPF` is RO cleared via FRCD).
const FSTS_RW1C_CLEAR_MASK: u32 = 0x7D;

// QI ring geometry: 4 KiB = 256 × 16-byte descriptors (`QS = 0`, `DW = 0`).
const QI_RING_ENTRIES: usize = 256;

// Interrupt Remapping Table geometry: `S = 7` -> 2^(7+1) = 256 × 16-byte IRTEs = 4 KiB.
pub const MAX_IRTE_ENTRIES: usize = 256;
const IRTA_SIZE_ENCODING_256: u64 = 7;

// Context entry `AW = 0b010` (48-bit AGAW, 4-level SLPT).
const CONTEXT_AW_48BIT: u64 = 2;

const VTD_FLAG_INCLUDE_PCI_ALL: u8 = 1 << 0;
const VTD_FLAG_COHERENT: u8 = 1 << 1;
const VTD_FLAG_CACHING_MODE: u8 = 1 << 2;
const VTD_FLAG_QI_ENABLED: u8 = 1 << 3;
const VTD_FLAG_IR_ENABLED: u8 = 1 << 4;
const VTD_FLAG_TE_ENABLED: u8 = 1 << 5;

/// Summary status of an initialized Intel VT-d DRHD unit (for boot logs & tests).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct VtdUnitStatus {
    pub segment: u16,
    pub version: u32,
    pub cap: u64,
    pub ecap: u64,
    pub gsts: u32,
    pub flags: u8,
}

impl VtdUnitStatus {
    #[inline]
    pub const fn include_pci_all(self) -> bool {
        (self.flags & VTD_FLAG_INCLUDE_PCI_ALL) != 0
    }
    #[inline]
    pub const fn coherent(self) -> bool {
        (self.flags & VTD_FLAG_COHERENT) != 0
    }
    #[inline]
    pub const fn caching_mode(self) -> bool {
        (self.flags & VTD_FLAG_CACHING_MODE) != 0
    }
    #[inline]
    pub const fn qi_enabled(self) -> bool {
        (self.flags & VTD_FLAG_QI_ENABLED) != 0
    }
    #[inline]
    pub const fn ir_enabled(self) -> bool {
        (self.flags & VTD_FLAG_IR_ENABLED) != 0
    }
    #[inline]
    pub const fn te_enabled(self) -> bool {
        (self.flags & VTD_FLAG_TE_ENABLED) != 0
    }
}

pub struct VtdUnit {
    drhd: DmarDrhd,
    mmio_va: u64,
    cap: u64,
    ecap: u64,
    hw_flags: u8,
    fro_offset: usize,
    nfr_count: usize,
    iotlb_offset: usize,
    root_table_phys: u64,
    /// Per-bus Context Table physical addresses (`0` = unallocated, bus blocked).
    context_tables_phys: [u64; 256],
    /// Queued Invalidation ring (`4 KiB`, 256 × 16-byte descriptors).
    qi_ring_phys: u64,
    qi_tail: usize,
    /// Dedicated 4 KiB `KernelStatic` frame holding QI `IWD` status dword at offset 0.
    qi_status_phys: u64,
    qi_wait_seq: u32,
    /// Interrupt Remapping Table (`4 KiB`, 256 × 16-byte IRTEs, `EIME = 0`).
    ir_table_phys: u64,
    /// Occupancy bitmap for the 256 IRTE slots.
    irte_in_use: [u64; 4],
}

#[inline]
fn va_usize(va: u64) -> usize {
    usize::try_from(va).unwrap_or(0)
}

#[inline]
fn read_volatile_u32(va: u64) -> u32 {
    let addr = va_usize(va);
    // SAFETY: Caller guarantees `va` points to an aligned 4-byte mapped VT-d MMIO or DMA register.
    unsafe { ptr::read_volatile(addr as *const u32) }
}

#[inline]
fn write_volatile_u32(va: u64, val: u32) {
    let addr = va_usize(va);
    // SAFETY: Caller guarantees `va` points to an aligned 4-byte mapped VT-d MMIO or DMA register.
    unsafe {
        ptr::write_volatile(addr as *mut u32, val);
    }
}

#[inline]
fn read_volatile_u64(va: u64) -> u64 {
    let addr = va_usize(va);
    // SAFETY: Caller guarantees `va` points to an aligned 8-byte mapped VT-d MMIO or DMA table slot.
    unsafe { ptr::read_volatile(addr as *const u64) }
}

#[inline]
fn write_volatile_u64(va: u64, val: u64) {
    let addr = va_usize(va);
    // SAFETY: Caller guarantees `va` points to an aligned 8-byte mapped VT-d MMIO or DMA table slot.
    unsafe {
        ptr::write_volatile(addr as *mut u64, val);
    }
}

impl VtdUnit {
    #[inline]
    fn read32(&self, off: usize) -> u32 {
        read_volatile_u32(self.mmio_va + (off as u64))
    }

    #[inline]
    fn write32(&self, off: usize, val: u32) {
        write_volatile_u32(self.mmio_va + (off as u64), val);
    }

    #[inline]
    fn read64(&self, off: usize) -> u64 {
        read_volatile_u64(self.mmio_va + (off as u64))
    }

    #[inline]
    fn write64(&self, off: usize, val: u64) {
        write_volatile_u64(self.mmio_va + (off as u64), val);
    }

    #[inline]
    fn flush_if_noncoherent(&self, va: u64, len: usize) {
        if self.coherent() {
            fence(Ordering::SeqCst);
        } else {
            paging::clflush_range(va, len);
        }
    }

    fn wait_gsts(&self, mask: u32, expected: u32, timeout_us: u64) -> bool {
        let deadline = idt::read_tsc().saturating_add(arch::us_to_tsc(timeout_us));
        for _ in 0..10_000_000u32 {
            if (self.read32(REG_GSTS) & mask) == expected {
                return true;
            }
            if idt::read_tsc() >= deadline {
                return (self.read32(REG_GSTS) & mask) == expected;
            }
            core::hint::spin_loop();
        }
        (self.read32(REG_GSTS) & mask) == expected
    }

    fn issue_gcmd_oneshot(&self, cmd_bit: u32, status_bit: u32) -> bool {
        let cur = self.read32(REG_GSTS) & GSTS_PERSISTENT_MASK;
        self.write32(REG_GCMD, cur | cmd_bit);
        self.wait_gsts(status_bit, status_bit, 10_000)
    }

    fn set_gcmd_persistent(&self, bit: u32, enable: bool) -> bool {
        let cur = self.read32(REG_GSTS) & GSTS_PERSISTENT_MASK;
        let next = if enable { cur | bit } else { cur & !bit };
        self.write32(REG_GCMD, next);
        let expected = if enable { bit } else { 0 };
        self.wait_gsts(bit, expected, 10_000)
    }

    fn alloc_zeroed_static_frame(phys_alloc: &FrameAllocator) -> Result<u64, &'static str> {
        let frame = phys_alloc
            .alloc_frame_from(0, FrameState::KernelStatic)
            .ok_or("out of physical frames for VT-d static table")?;
        let phys = frame.phys_addr();
        let va = va_usize(phys_to_virt(phys));
        // SAFETY: `frame` is a newly allocated, uniquely owned `KernelStatic` frame in `PHYS_MAP_BASE`.
        unsafe {
            ptr::write_bytes(va as *mut u8, 0, FRAME_SIZE);
        }
        let _ = frame.leak_static();
        Ok(phys)
    }

    /// Initialize one VT-d DRHD hardware unit from its validated [`DmarDrhd`].
    pub fn init(
        drhd: DmarDrhd,
        phys_alloc: &'static FrameAllocator,
        bsp_apic_id: u8,
    ) -> Result<Self, &'static str> {
        let mmio_va = paging::map_mmio_page(phys_alloc, drhd.register_base_addr);
        let cap = read_volatile_u64(mmio_va + (REG_CAP as u64));
        let ecap = read_volatile_u64(mmio_va + (REG_ECAP as u64));

        // Require 4-level SLPT (`SAGAW bit 2` = 48-bit AGAW).
        let sagaw = (cap >> 8) & 0x1F;
        if (sagaw & (1 << 2)) == 0 {
            return Err("VT-d DRHD lacks 48-bit 4-level SLPT (SAGAW bit 2)");
        }

        let mut hw_flags = 0u8;
        if (ecap & 1) != 0 {
            hw_flags |= VTD_FLAG_COHERENT;
        }
        if ((cap >> 7) & 1) != 0 {
            hw_flags |= VTD_FLAG_CACHING_MODE;
        }
        let has_qi = ((ecap >> 1) & 1) != 0;
        let has_ir = ((ecap >> 3) & 1) != 0;
        let fro_offset = (((cap >> 24) & 0x3FF) as usize) * 16;
        let nfr_count = (((cap >> 40) & 0xFF) as usize) + 1;
        let iotlb_offset = (((ecap >> 8) & 0x3FF) as usize) * 16;

        let root_table_phys = Self::alloc_zeroed_static_frame(phys_alloc)?;
        let qi_ring_phys = if has_qi {
            Self::alloc_zeroed_static_frame(phys_alloc)?
        } else {
            0
        };
        let qi_status_phys = if has_qi {
            Self::alloc_zeroed_static_frame(phys_alloc)?
        } else {
            0
        };
        let ir_table_phys = if has_ir && has_qi {
            Self::alloc_zeroed_static_frame(phys_alloc)?
        } else {
            0
        };

        let mut unit = Self {
            drhd,
            mmio_va,
            cap,
            ecap,
            hw_flags,
            fro_offset,
            nfr_count,
            iotlb_offset,
            root_table_phys,
            context_tables_phys: [0u64; 256],
            qi_ring_phys,
            qi_tail: 0,
            qi_status_phys,
            qi_wait_seq: 0,
            ir_table_phys,
            irte_in_use: [0u64; 4],
        };

        // Ensure zeroed tables are visible to non-coherent hardware walk (`ECAP.C == 0`).
        unit.flush_if_noncoherent(phys_to_virt(root_table_phys), FRAME_SIZE);
        if qi_ring_phys != 0 {
            unit.flush_if_noncoherent(phys_to_virt(qi_ring_phys), FRAME_SIZE);
            unit.flush_if_noncoherent(phys_to_virt(qi_status_phys), FRAME_SIZE);
        }
        if ir_table_phys != 0 {
            unit.flush_if_noncoherent(phys_to_virt(ir_table_phys), FRAME_SIZE);
        }

        // Pre-allocate Bus 0 Context Table at boot (`KernelStatic`, all Present=0 default-deny)
        // so dynamically binding/unbinding bus-0 devices only allocates/frees `FrameState::PageTable` SLPTs.
        let _ = unit
            .ensure_context_table(0, phys_alloc)
            .map_err(|_| "failed to allocate VT-d bus 0 context table")?;

        // 1. Set Root Table Pointer (`RTADDR_REG` Legacy Mode: bits [11:10] = 00).
        unit.write64(REG_RTADDR, root_table_phys);
        if !unit.issue_gcmd_oneshot(GCMD_SRTP, GCMD_SRTP) {
            return Err("VT-d SRTP timeout");
        }

        // 2. Register-based Global Context + Global IOTLB invalidation before enabling QI/TE.
        unit.legacy_global_invalidate()?;

        // 3. Enable Queued Invalidation (QI) when supported.
        if has_qi {
            unit.write64(REG_IQT, 0);
            // `QS = 0` (4 KiB = 256 descriptors), `DW = 0` (128-bit descriptors).
            unit.write64(REG_IQA, qi_ring_phys);
            if !unit.set_gcmd_persistent(GCMD_QIE, true) {
                return Err("VT-d QIE enable timeout");
            }
            unit.hw_flags |= VTD_FLAG_QI_ENABLED;
        }

        // 4. Enable Interrupt Remapping (`EIME = 0` xAPIC, 256 IRTEs, `CFI = 0`).
        if has_ir && unit.qi_enabled() {
            // `IRTA_REG`: phys | (EIME=0 << 11) | (S=7 -> 256 entries).
            unit.write64(REG_IRTA, ir_table_phys | IRTA_SIZE_ENCODING_256);
            if !unit.issue_gcmd_oneshot(GCMD_SIRTP, GCMD_SIRTP) {
                return Err("VT-d SIRTP timeout");
            }
            unit.qi_invalidate_iec_global();
            if !unit.set_gcmd_persistent(GCMD_IRE, true) {
                return Err("VT-d IRE enable timeout");
            }
            // Block unremapped compatibility-format MSIs (`GCMD.CFI = 0`).
            let _ = unit.set_gcmd_persistent(GCMD_CFI, false);
            unit.hw_flags |= VTD_FLAG_IR_ENABLED;
        }

        // 5. Configure Primary Fault Reporting to `IOMMU_FAULT_VECTOR (0x42)` on BSP LAPIC.
        unit.clear_all_faults();
        unit.write32(REG_FEUADDR, 0);
        unit.write32(REG_FEADDR, 0xFEE0_0000u32 | (u32::from(bsp_apic_id) << 12));
        unit.write32(REG_FEDATA, u32::from(IOMMU_FAULT_VECTOR));
        // Unmask fault event interrupt (`IM = 0`).
        unit.write32(REG_FECTL, 0);

        // 6. Enable DMA Translation (`GCMD.TE = 1`, verify `GSTS.TES == 1`).
        if !unit.set_gcmd_persistent(GCMD_TE, true) {
            return Err("VT-d TE enable timeout");
        }

        Ok(unit)
    }

    fn legacy_global_invalidate(&self) -> Result<(), &'static str> {
        let deadline = idt::read_tsc().saturating_add(arch::us_to_tsc(10_000));
        self.write64(REG_CCMD, CCMD_ICC | CCMD_CIRG_GLOBAL);
        for _ in 0..10_000_000u32 {
            if (self.read64(REG_CCMD) & CCMD_ICC) == 0 {
                break;
            }
            if idt::read_tsc() >= deadline {
                return Err("VT-d legacy CCMD global invalidate timeout");
            }
            core::hint::spin_loop();
        }
        if (self.read64(REG_CCMD) & CCMD_ICC) != 0 {
            return Err("VT-d legacy CCMD global invalidate timeout");
        }

        let iotlb_reg = self.iotlb_offset + 0x08;
        let deadline2 = idt::read_tsc().saturating_add(arch::us_to_tsc(10_000));
        self.write64(
            iotlb_reg,
            IOTLB_IVT | IOTLB_IIRG_GLOBAL | IOTLB_DR | IOTLB_DW,
        );
        for _ in 0..10_000_000u32 {
            if (self.read64(iotlb_reg) & IOTLB_IVT) == 0 {
                break;
            }
            if idt::read_tsc() >= deadline2 {
                return Err("VT-d legacy IOTLB global invalidate timeout");
            }
            core::hint::spin_loop();
        }
        if (self.read64(iotlb_reg) & IOTLB_IVT) != 0 {
            return Err("VT-d legacy IOTLB global invalidate timeout");
        }
        Ok(())
    }

    fn qi_push_desc(&mut self, lo: u64, hi: u64) {
        let slot = self.qi_tail;
        let desc_va = phys_to_virt(self.qi_ring_phys) + (slot as u64) * 16;
        write_volatile_u64(desc_va, lo);
        write_volatile_u64(desc_va + 8, hi);
        self.flush_if_noncoherent(desc_va, 16);
        self.qi_tail = (slot + 1) % QI_RING_ENTRIES;
    }

    /// Submit one or more QI descriptors followed by a synchronous `IWD` Wait Descriptor
    /// and poll hardware completion (`<= 50 ms` bounded timeout).
    fn qi_submit_and_wait(&mut self, descs: &[(u64, u64)]) {
        if !self.qi_enabled() {
            let _res = self.legacy_global_invalidate();
            return;
        }
        for &(lo, hi) in descs {
            self.qi_push_desc(lo, hi);
        }

        self.qi_wait_seq = self.qi_wait_seq.wrapping_add(1).max(1);
        let seq = self.qi_wait_seq;
        let status_va = phys_to_virt(self.qi_status_phys);
        write_volatile_u32(status_va, 0u32);
        self.flush_if_noncoherent(status_va, 64);

        // Invalidation Wait Descriptor (`type = 0x05`, `SW = 1 << 5`, `FN = 1 << 6`).
        let iwd_lo = 0x05u64 | (1 << 5) | (1 << 6) | (u64::from(seq) << 32);
        let iwd_hi = self.qi_status_phys;
        self.qi_push_desc(iwd_lo, iwd_hi);

        fence(Ordering::SeqCst);
        self.write64(REG_IQT, (self.qi_tail as u64) * 16);

        let deadline = idt::read_tsc().saturating_add(arch::us_to_tsc(50_000));
        for _ in 0..10_000_000u32 {
            if !self.coherent() {
                paging::clflush_range(status_va, 64);
            }
            if read_volatile_u32(status_va) == seq {
                break;
            }
            // Fallback check: IQH == IQT if a hypervisor consumes QI synchronously.
            let iqh = self.read64(REG_IQH);
            if iqh == (self.qi_tail as u64) * 16 && read_volatile_u32(status_va) == seq {
                break;
            }
            if idt::read_tsc() >= deadline {
                break;
            }
            core::hint::spin_loop();
        }
    }

    pub fn qi_invalidate_context_and_iotlb_domain(&mut self, domain_id: u16, source_id: Option<u16>) {
        let ctx_desc = match source_id {
            Some(sid) => {
                // Device-selective context invalidation (`G = 3`).
                (
                    0x01u64
                        | (3 << 4)
                        | (u64::from(domain_id) << 16)
                        | (u64::from(sid) << 32),
                    0u64,
                )
            }
            None => {
                // Domain-selective context invalidation (`G = 2`).
                (0x01u64 | (2 << 4) | (u64::from(domain_id) << 16), 0u64)
            }
        };
        // Domain-selective IOTLB invalidation (`G = 2, DW = 1, DR = 1`).
        let iotlb_desc = (
            0x02u64 | (2 << 4) | (1 << 6) | (1 << 7) | (u64::from(domain_id) << 16),
            0u64,
        );
        self.qi_submit_and_wait(&[ctx_desc, iotlb_desc]);
    }

    pub fn qi_invalidate_iotlb_domain(&mut self, domain_id: u16) {
        let iotlb_desc = (
            0x02u64 | (2 << 4) | (1 << 6) | (1 << 7) | (u64::from(domain_id) << 16),
            0u64,
        );
        self.qi_submit_and_wait(&[iotlb_desc]);
    }

    pub fn qi_invalidate_iec_global(&mut self) {
        let iec_desc = (0x04u64, 0u64);
        self.qi_submit_and_wait(&[iec_desc]);
    }

    pub fn qi_invalidate_iec_index(&mut self, index: u16) {
        // Index-selective IEC invalidation (`G = 1`, `IM = 0`, `IIDX = index`).
        let iec_desc = (0x04u64 | (1 << 4) | (u64::from(index) << 32), 0u64);
        self.qi_submit_and_wait(&[iec_desc]);
    }

    /// Returns `true` iff this DRHD explicitly scopes `bdf` (`PCI_ENDPOINT` or
    /// `PCI_SUB_HIERARCHY`, walking PCI-to-PCI bridge `secondary..=subordinate`
    /// ranges per Intel VT-d Architecture Spec §8.3.1).
    pub fn matches_explicit_scope(&self, bdf: PciBdf) -> bool {
        if self.drhd.segment != bdf.segment {
            return false;
        }
        for sc in self.drhd.scopes() {
            if sc.scope_type != crate::arch::acpi::DMAR_SCOPE_PCI_ENDPOINT
                && sc.scope_type != crate::arch::acpi::DMAR_SCOPE_PCI_SUB_HIERARCHY
            {
                continue;
            }
            let path_len = sc.path_len as usize;
            if path_len == 0 || path_len > sc.path.len() {
                continue;
            }
            // Walk intermediate PCI-to-PCI bridges along `sc.path[..path_len - 1]`.
            let mut cur_bus = sc.start_bus;
            let mut walk_ok = true;
            for &(dev, func) in &sc.path[..path_len - 1] {
                let Some(bridge_bdf) = PciBdf::new(self.drhd.segment, cur_bus, dev, func) else {
                    walk_ok = false;
                    break;
                };
                if let Some((secondary, _subordinate)) =
                    crate::arch::pci::read_bridge_bus_range(bridge_bdf)
                {
                    cur_bus = secondary;
                } else {
                    walk_ok = false;
                    break;
                }
            }
            if !walk_ok {
                continue;
            }
            let (target_dev, target_func) = sc.path[path_len - 1];
            let Some(target_bdf) = PciBdf::new(self.drhd.segment, cur_bus, target_dev, target_func)
            else {
                continue;
            };
            if target_bdf == bdf {
                return true;
            }
            if sc.scope_type == crate::arch::acpi::DMAR_SCOPE_PCI_SUB_HIERARCHY
                && let Some((sec, sub)) = crate::arch::pci::read_bridge_bus_range(target_bdf)
                && (sec..=sub).contains(&bdf.bus)
            {
                return true;
            }
        }
        false
    }

    #[inline]
    pub const fn segment(&self) -> u16 {
        self.drhd.segment
    }

    #[inline]
    pub const fn include_pci_all(&self) -> bool {
        self.drhd.include_pci_all()
    }

    #[inline]
    pub const fn coherent(&self) -> bool {
        (self.hw_flags & VTD_FLAG_COHERENT) != 0
    }

    #[inline]
    pub const fn caching_mode(&self) -> bool {
        (self.hw_flags & VTD_FLAG_CACHING_MODE) != 0
    }

    #[inline]
    pub const fn qi_enabled(&self) -> bool {
        (self.hw_flags & VTD_FLAG_QI_ENABLED) != 0
    }

    #[inline]
    pub const fn ir_enabled(&self) -> bool {
        (self.hw_flags & VTD_FLAG_IR_ENABLED) != 0
    }

    pub fn status(&self) -> VtdUnitStatus {
        let gsts = self.read32(REG_GSTS);
        let mut flags = self.hw_flags & (VTD_FLAG_COHERENT | VTD_FLAG_CACHING_MODE);
        if self.drhd.include_pci_all() {
            flags |= VTD_FLAG_INCLUDE_PCI_ALL;
        }
        if (gsts & GCMD_QIE) != 0 {
            flags |= VTD_FLAG_QI_ENABLED;
        }
        if (gsts & GCMD_IRE) != 0 {
            flags |= VTD_FLAG_IR_ENABLED;
        }
        if (gsts & GCMD_TE) != 0 {
            flags |= VTD_FLAG_TE_ENABLED;
        }
        VtdUnitStatus {
            segment: self.drhd.segment,
            version: self.read32(REG_VER),
            cap: self.cap,
            ecap: self.ecap,
            gsts,
            flags,
        }
    }

    /// Ensure the per-bus Context Table exists for `bus`, linking it into `RootTable[bus]`.
    fn ensure_context_table(
        &mut self,
        bus: u8,
        phys_alloc: &FrameAllocator,
    ) -> Result<u64, SyscallStatus> {
        let b = bus as usize;
        if self.context_tables_phys[b] != 0 {
            return Ok(self.context_tables_phys[b]);
        }
        let ctx_phys = Self::alloc_zeroed_static_frame(phys_alloc)
            .map_err(|_| SyscallStatus::OutOfMemory)?;
        self.flush_if_noncoherent(phys_to_virt(ctx_phys), FRAME_SIZE);

        let root_entry_va = phys_to_virt(self.root_table_phys) + (b as u64) * 16;
        write_volatile_u64(root_entry_va + 8, 0u64);
        write_volatile_u64(root_entry_va, ctx_phys | 1u64);
        self.flush_if_noncoherent(root_entry_va, 16);
        self.context_tables_phys[b] = ctx_phys;
        Ok(ctx_phys)
    }

    /// Bind `bdf`'s Context Entry to `(domain_id, slpt_root_phys)` and flush Context+IOTLB.
    pub fn bind_device(
        &mut self,
        bdf: PciBdf,
        domain_id: u16,
        slpt_root_phys: u64,
        phys_alloc: &FrameAllocator,
    ) -> Result<(), SyscallStatus> {
        let ctx_phys = self.ensure_context_table(bdf.bus, phys_alloc)?;
        let entry_va = phys_to_virt(ctx_phys) + u64::from(bdf.dev_func) * 16;
        let lo = (slpt_root_phys & !0xFFFu64) | 1u64; // Present = 1, T = 00 (SLPT)
        let hi = (u64::from(domain_id) << 8) | CONTEXT_AW_48BIT;
        // Write hi before lo (Present bit) so hardware never observes half-written entry.
        write_volatile_u64(entry_va + 8, hi);
        fence(Ordering::Release);
        write_volatile_u64(entry_va, lo);
        self.flush_if_noncoherent(entry_va, 16);
        self.qi_invalidate_context_and_iotlb_domain(domain_id, Some(bdf.requester_id()));
        Ok(())
    }

    /// Phase 1 (lock-safe under `KERNEL_STATE` with `IF = 0`): clear `bdf`'s
    /// Context Entry (`Present = 0`) and flush cache lines if `ECAP.C == 0`,
    /// with ZERO synchronous QI wait spin (`MF-6`).
    pub fn clear_context_entry_no_flush(&mut self, bdf: PciBdf) {
        let ctx_phys = self.context_tables_phys[bdf.bus as usize];
        if ctx_phys == 0 {
            return;
        }
        let entry_va = phys_to_virt(ctx_phys) + u64::from(bdf.dev_func) * 16;
        write_volatile_u64(entry_va, 0u64);
        write_volatile_u64(entry_va + 8, 0u64);
        self.flush_if_noncoherent(entry_va, 16);
        fence(Ordering::SeqCst);
    }

    /// Clear `bdf`'s Context Entry (`Present = 0`) and flush Context+IOTLB synchronously
    /// (used strictly outside `KERNEL_STATE`, e.g., `IDT 0x42` `drain_and_quiesce_faults`).
    pub fn unbind_device(&mut self, bdf: PciBdf, domain_id: u16) {
        self.clear_context_entry_no_flush(bdf);
        self.qi_invalidate_context_and_iotlb_domain(domain_id, Some(bdf.requester_id()));
    }

    /// Allocate one Interrupt Remapping Table Entry (`EIME = 0` xAPIC `DST[47:40]`,
    /// `QA-028 §2`) for `(bdf, vector, dest_apic_id, level_triggered)`, returning
    /// `(irte_idx, remappable_msi_addr, remappable_msi_data)`.
    pub fn alloc_irte(
        &mut self,
        bdf: PciBdf,
        vector: u8,
        dest_apic_id: u8,
        level_triggered: bool,
    ) -> Option<(u16, u64, u32)> {
        if !self.ir_enabled() || self.ir_table_phys == 0 {
            return None;
        }
        let mut chosen = None;
        for (w_idx, word) in self.irte_in_use.iter_mut().enumerate() {
            if *word != u64::MAX {
                let bit = (!*word).trailing_zeros() as usize;
                *word |= 1u64 << bit;
                chosen = u16::try_from(w_idx * 64 + bit).ok();
                break;
            }
        }
        let idx = chosen?;
        let irte_va = phys_to_virt(self.ir_table_phys) + u64::from(idx) * 16;

        // Intel VT-d §9.10 & QA-028 §2 (`EIME = 0` xAPIC):
        // lo: P(0)=1, FPD(1)=0, DM(2)=0(Phys), RH(3)=0, TM(4)=level, DLM(7:5)=000(Fixed),
        //     V(23:16)=vector, DST[47:40]=dest_apic_id (bits 39:32 = 0).
        // hi: SID(15:0)=bdf.requester_id(), SQ(17:16)=00(verify all 16 bits), SVT(19:18)=01.
        let lo: u64 = 1u64
            | (if level_triggered { 1u64 << 4 } else { 0 })
            | (u64::from(vector) << 16)
            | (u64::from(dest_apic_id) << 40);
        let hi: u64 = u64::from(bdf.requester_id()) | (0b01u64 << 18);

        write_volatile_u64(irte_va + 8, hi);
        fence(Ordering::Release);
        write_volatile_u64(irte_va, lo);
        self.flush_if_noncoherent(irte_va, 16);
        self.qi_invalidate_iec_index(idx);

        // Remappable MSI Address (Intel VT-d §5.1.2.2):
        // bit 4 = 1 (Remappable Format), bit 3 = 0 (SHV=0), bits 19:5 = handle[14:0], bit 2 = handle[15].
        let handle = u64::from(idx);
        let msi_addr = 0xFEE0_0010u64 | ((handle & 0x7FFF) << 5) | (((handle >> 15) & 1) << 2);
        let msi_data = 0u32;
        Some((idx, msi_addr, msi_data))
    }

    /// Release an allocated IRTE (`P = 0` + `clflush` + QI IEC invalidation).
    pub fn free_irte(&mut self, idx: u16) {
        if !self.ir_enabled() || (idx as usize) >= MAX_IRTE_ENTRIES {
            return;
        }
        let w = (idx as usize) / 64;
        let b = (idx as usize) % 64;
        if (self.irte_in_use[w] & (1u64 << b)) == 0 {
            return;
        }
        let irte_va = phys_to_virt(self.ir_table_phys) + u64::from(idx) * 16;
        write_volatile_u64(irte_va, 0u64);
        write_volatile_u64(irte_va + 8, 0u64);
        self.flush_if_noncoherent(irte_va, 16);
        self.qi_invalidate_iec_index(idx);
        self.irte_in_use[w] &= !(1u64 << b);
    }

    /// Number of currently allocated VT-d Interrupt Remapping entries on this unit.
    #[cfg(test)]
    pub fn irte_in_use_count(&self) -> usize {
        self.irte_in_use
            .iter()
            .map(|w| w.count_ones() as usize)
            .sum()
    }

    /// Clear all pending `FRCD` fault records and sticky `FSTS` bits during init.
    fn clear_all_faults(&self) {
        for i in 0..self.nfr_count {
            let hi_off = self.fro_offset + i * 16 + 8;
            let hi = self.read64(hi_off);
            if (hi & (1u64 << 63)) != 0 {
                self.write64(hi_off, 1u64 << 63);
            }
        }
        self.write32(REG_FSTS, FSTS_RW1C_CLEAR_MASK);
    }

    /// Drain all valid `FRCD[0..NFR]` DMA fault records from this DRHD, clearing
    /// `FRCD[i].F` (W1C bit 63) and `FSTS` (`0x7D` W1C) so future faults re-trigger
    /// `IOMMU_FAULT_VECTOR (0x42)` (`QA-028 §3`).
    pub fn drain_faults(
        &self,
        out: &mut [Option<DmaFaultEvent>],
        written: &mut usize,
    ) {
        let mut drained_any = false;
        for i in 0..self.nfr_count {
            let lo_off = self.fro_offset + i * 16;
            let hi_off = lo_off + 8;
            let hi = self.read64(hi_off);
            if (hi & (1u64 << 63)) == 0 {
                continue;
            }
            let lo = self.read64(lo_off);
            // Clear FRCD[i].F via W1C bit 63.
            self.write64(hi_off, 1u64 << 63);
            drained_any = true;

            // Intel VT-d §11.4.9.1:
            //   bit 62 (`T`): 0 = Write request, 1 = Read request!
            //   bits 39:32 (`FR`): Fault Reason
            //   bits 15:0 (`SID`): Source Identifier `(bus << 8) | dev_func`
            let is_write = ((hi >> 62) & 1) == 0;
            let reason_code = ((hi >> 32) & 0xFF) as u8;
            let sid = (hi & 0xFFFF) as u16;
            let bdf = PciBdf {
                segment: self.drhd.segment,
                bus: (sid >> 8) as u8,
                dev_func: (sid & 0xFF) as u8,
            };
            let fault_iova = lo & !0xFFFu64;
            if *written < out.len() {
                out[*written] = Some(DmaFaultEvent {
                    bdf,
                    fault_iova,
                    is_write,
                    reason_code,
                });
                *written += 1;
            }
        }
        if drained_any || (self.read32(REG_FSTS) & 0xFF) != 0 {
            self.write32(REG_FSTS, FSTS_RW1C_CLEAR_MASK);
        }
    }
}

/// Collection of all initialized Intel VT-d DRHD units on the platform.
pub struct VtdPlatform {
    pub(super) units: [Option<VtdUnit>; MAX_DMAR_DRHDS],
    pub(super) count: usize,
}

impl VtdPlatform {
    pub fn init_in_place(
        &mut self,
        dmar: &DmarInfo,
        phys_alloc: &'static FrameAllocator,
    ) -> Result<(), &'static str> {
        let bsp_apic_id = apic::lapic_id().to_le_bytes()[0];
        self.count = 0;
        for &drhd in dmar.drhds() {
            if self.count >= MAX_DMAR_DRHDS {
                break;
            }
            let unit = VtdUnit::init(drhd, phys_alloc, bsp_apic_id)?;
            self.units[self.count] = Some(unit);
            self.count += 1;
        }
        if self.count == 0 {
            return Err("DMAR contained zero usable DRHD units");
        }
        Ok(())
    }

    /// Resolve the DRHD unit owning `bdf`: explicit `DeviceScope` match takes
    /// precedence over `INCLUDE_PCI_ALL` on the same PCI segment.
    pub fn unit_index_for_bdf(&self, bdf: PciBdf) -> Option<usize> {
        for (i, u) in self.units[..self.count].iter().enumerate() {
            if let Some(unit) = u
                && unit.matches_explicit_scope(bdf)
            {
                return Some(i);
            }
        }
        for (i, u) in self.units[..self.count].iter().enumerate() {
            if let Some(unit) = u
                && unit.segment() == bdf.segment
                && unit.include_pci_all()
            {
                return Some(i);
            }
        }
        None
    }

    pub fn unit_mut(&mut self, idx: usize) -> Option<&mut VtdUnit> {
        self.units.get_mut(idx)?.as_mut()
    }

    pub fn unit(&self, idx: usize) -> Option<&VtdUnit> {
        self.units.get(idx)?.as_ref()
    }

    #[inline]
    pub const fn unit_count(&self) -> usize {
        self.count
    }

    pub fn all_coherent(&self) -> bool {
        self.units[..self.count]
            .iter()
            .flatten()
            .all(VtdUnit::coherent)
    }

    pub fn any_caching_mode(&self) -> bool {
        self.units[..self.count]
            .iter()
            .flatten()
            .any(VtdUnit::caching_mode)
    }

    pub fn any_ir_enabled(&self) -> bool {
        self.units[..self.count]
            .iter()
            .flatten()
            .any(VtdUnit::ir_enabled)
    }

    pub fn primary_status(&self) -> Option<VtdUnitStatus> {
        self.units[0].as_ref().map(VtdUnit::status)
    }

    pub fn drain_all_faults(&self, out: &mut [Option<DmaFaultEvent>]) -> usize {
        let mut written = 0usize;
        for unit in self.units[..self.count].iter().flatten() {
            unit.drain_faults(out, &mut written);
        }
        written
    }
}
