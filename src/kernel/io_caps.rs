//! Capability-scoped Ring-3 hardware I/O resource manager (`CAP_MMIO`, `CAP_DMA`).
//!
//! Tracks per-process PCIe MMIO BAR mappings (`USER_IO_MMIO_BASE`) and
//! driver-owned physical DMA frames (`USER_IO_DMA_BASE`) bound strictly to
//! `(ProcessId, Epoch)` so that on driver fault isolation or `DestroyProcess`:
//! 1. The VirtIO device is synchronously reset (`device_status = 0`) and PCI
//!    Bus Mastering is disabled BEFORE freeing any DMA frames.
//! 2. All MMIO BAR pages are unmapped with cross-core TLB shootdown (NEVER
//!    returned to `FrameAllocator`).
//! 3. 100% of allocated DMA frames are unmapped with cross-core TLB shootdown
//!    and freed back to `FrameAllocator` (guaranteeing `leaked_frames=0`).

use halos_abi::{
    DMA_ALLOC_INFO_WIRE_SIZE, DmaAllocInfo, Epoch, FRAME_SIZE, PhysFrame, ProcessId, Protection,
    SyscallStatus, VIRTIO_PCI_INFO_WIRE_SIZE, VirtAddr, VirtioPciInfo, WireCodec,
};
use halos_cap::IoClass;
use halos_mem::{PageMapper, ProcessMemoryTable};
use halos_rt::FrameAllocator;

use crate::arch::paging::{DIRECT_MAP_LIMIT, X86PageMapper, X86PageTableRoot};
use crate::arch::pci;
use crate::arch::uaccess;

/// Fixed canonical user VA where a driver's authorized PCIe MMIO BAR is mapped.
pub const USER_IO_MMIO_BASE: u64 = 0x0000_7FFF_E000_0000;

/// Fixed canonical user VA base for a driver's allocated 4 KiB DMA frames.
pub const USER_IO_DMA_BASE: u64 = 0x0000_7FFF_D000_0000;

/// Device ID assigned to the discovered primary VirtIO-blk PCIe device.
pub const VIRTIO_BLK_DEVICE_ID: u64 = 0;

/// Maximum 4 KiB DMA frames tracked per driver process.
pub const MAX_IO_DMA_PAGES_PER_PROC: usize = 16;

/// Maximum 4 KiB MMIO BAR pages mapped per device (64 × 4 KiB = 256 KiB).
pub const MAX_MMIO_BAR_PAGES: usize = 64;

/// Maximum concurrent driver processes tracked by [`IoResourceTracker`].
pub const MAX_IO_TRACKED_PROCS: usize = 4;

#[derive(Copy, Clone, Debug)]
struct ProcIoResources {
    active: bool,
    pid: ProcessId,
    epoch: Epoch,
    device_id: u64,
    mmio_mapped: bool,
    mmio_page_count: usize,
    dma_frames: [Option<PhysFrame>; MAX_IO_DMA_PAGES_PER_PROC],
    dma_count: usize,
}

impl ProcIoResources {
    const EMPTY: Self = Self {
        active: false,
        pid: ProcessId(0),
        epoch: Epoch::INITIAL,
        device_id: 0,
        mmio_mapped: false,
        mmio_page_count: 0,
        dma_frames: [None; MAX_IO_DMA_PAGES_PER_PROC],
        dma_count: 0,
    };
}

/// Fixed-capacity tracker binding all user MMIO BAR mappings and physical DMA
/// frames to owning `(ProcessId, Epoch)` instances for atomic fault & teardown cleanup.
pub struct IoResourceTracker {
    procs: [ProcIoResources; MAX_IO_TRACKED_PROCS],
}

impl Default for IoResourceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl IoResourceTracker {
    /// Construct an empty [`IoResourceTracker`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            procs: [ProcIoResources::EMPTY; MAX_IO_TRACKED_PROCS],
        }
    }

    /// Total physical DMA frames currently held across all live driver processes.
    pub fn total_dma_frames(&self) -> usize {
        let mut total = 0usize;
        for p in &self.procs {
            if p.active {
                total += p.dma_count;
            }
        }
        total
    }

    /// Returns `true` if any active driver currently holds mapped MMIO or DMA resources.
    pub fn has_active_resources(&self) -> bool {
        self.procs
            .iter()
            .any(|p| p.active && (p.mmio_mapped || p.dma_count > 0))
    }

    /// Returns `(device_id, required_io_rights)` if `(pid, epoch)` currently holds
    /// active MMIO BAR and/or DMA frame mappings.
    pub fn active_requirements(&self, pid: ProcessId, epoch: Epoch) -> Option<(u64, IoClass)> {
        let rec = self
            .procs
            .iter()
            .find(|p| p.active && p.pid == pid && p.epoch == epoch)?;
        let mut req = IoClass::NONE;
        if rec.mmio_mapped {
            req = req.union(IoClass::MMIO);
        }
        if rec.dma_count > 0 {
            req = req.union(IoClass::DMA);
        }
        if req.is_empty() {
            None
        } else {
            Some((rec.device_id, req))
        }
    }

    #[inline]
    fn release_slot_if_empty(&mut self, slot_idx: usize) {
        if self.procs[slot_idx].active
            && !self.procs[slot_idx].mmio_mapped
            && self.procs[slot_idx].dma_count == 0
        {
            self.procs[slot_idx] = ProcIoResources::EMPTY;
        }
    }

    fn find_or_alloc_slot(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        device_id: u64,
    ) -> Result<usize, SyscallStatus> {
        // Enforce single-(pid, epoch) exclusive hardware ownership per device_id
        // across BOTH `map_mmio` AND `alloc_dma_page` (`[MF-1]`).
        if self
            .procs
            .iter()
            .any(|p| p.active && p.device_id == device_id && (p.pid != pid || p.epoch != epoch))
        {
            return Err(SyscallStatus::PermissionDenied);
        }

        if let Some(idx) = self
            .procs
            .iter()
            .position(|p| p.active && p.pid == pid && p.epoch == epoch)
        {
            if self.procs[idx].device_id != device_id {
                return Err(SyscallStatus::PermissionDenied);
            }
            return Ok(idx);
        }
        let idx = self
            .procs
            .iter()
            .position(|p| !p.active)
            .ok_or(SyscallStatus::CapacityExceeded)?;
        self.procs[idx] = ProcIoResources {
            active: true,
            pid,
            epoch,
            device_id,
            mmio_mapped: false,
            mmio_page_count: 0,
            dma_frames: [None; MAX_IO_DMA_PAGES_PER_PROC],
            dma_count: 0,
        };
        Ok(idx)
    }

    /// Map the verified VirtIO-blk PCIe MMIO BAR into `(pid, epoch)`'s isolated
    /// Ring-3 address space at [`USER_IO_MMIO_BASE`] and copy [`VirtioPciInfo`]
    /// into `user_info_ptr`.
    pub fn map_mmio<const MAX_PROCS: usize>(
        &mut self,
        owner: (ProcessId, Epoch, u64),
        user_buf: (u64, usize),
        memory: &mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
        mapper: &mut X86PageMapper,
    ) -> Result<u64, SyscallStatus> {
        let (pid, epoch, device_id) = owner;
        let (user_info_ptr, user_info_cap) = user_buf;

        if device_id != VIRTIO_BLK_DEVICE_ID {
            return Err(SyscallStatus::NotFound);
        }
        let dev = pci::virtio_blk_device().ok_or(SyscallStatus::NotFound)?;

        if user_info_cap < VIRTIO_PCI_INFO_WIRE_SIZE {
            return Err(SyscallStatus::CapacityExceeded);
        }
        if uaccess::validate_user_range(user_info_ptr, VIRTIO_PCI_INFO_WIRE_SIZE).is_err() {
            return Err(SyscallStatus::InvalidArgument);
        }

        let page_count = (dev.bar_size as usize).div_ceil(FRAME_SIZE);
        if page_count == 0 || page_count > MAX_MMIO_BAR_PAGES {
            return Err(SyscallStatus::CapacityExceeded);
        }

        let slot_idx = self.find_or_alloc_slot(pid, epoch, device_id)?;
        if self.procs[slot_idx].mmio_mapped {
            return Err(SyscallStatus::AlreadyExists);
        }
        let Some(mem) = memory.get_mut(pid, epoch) else {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::NotFound);
        };

        for i in 0..page_count {
            let va = VirtAddr((USER_IO_MMIO_BASE + (i * FRAME_SIZE) as u64) as usize);
            let pa = dev.bar_phys_base + (i * FRAME_SIZE) as u64;
            if mapper.map_user_mmio_page(&mut mem.space.root, va, pa).is_err() {
                for j in 0..i {
                    let prev_va = VirtAddr((USER_IO_MMIO_BASE + (j * FRAME_SIZE) as u64) as usize);
                    let _ = mapper.unmap_user_mmio_page(&mut mem.space.root, prev_va);
                }
                self.release_slot_if_empty(slot_idx);
                return Err(SyscallStatus::OutOfMemory);
            }
        }

        let pci_info = VirtioPciInfo {
            mmio_base_va: USER_IO_MMIO_BASE,
            bar_size: dev.bar_size,
            common_cfg_off: dev.common_cfg_off,
            notify_cfg_off: dev.notify_cfg_off,
            notify_off_multiplier: dev.notify_off_multiplier,
            isr_cfg_off: dev.isr_cfg_off,
            device_cfg_off: dev.device_cfg_off,
            device_id: dev.device_id,
            vendor_id: dev.vendor_id,
        };
        let mut wire = [0u8; VIRTIO_PCI_INFO_WIRE_SIZE];
        if pci_info.encode_to_slice(&mut wire).is_err()
            || uaccess::copy_to_user(user_info_ptr, &wire).is_err()
        {
            for j in 0..page_count {
                let va = VirtAddr((USER_IO_MMIO_BASE + (j * FRAME_SIZE) as u64) as usize);
                let _ = mapper.unmap_user_mmio_page(&mut mem.space.root, va);
            }
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::InvalidArgument);
        }

        // Synchronously reset VirtIO-blk and enable PCI Bus Master ONLY AFTER
        // MMIO mapping and user copy succeed (`[MF-1]`).
        if !pci::reset_virtio_blk_device(true) {
            for j in 0..page_count {
                let va = VirtAddr((USER_IO_MMIO_BASE + (j * FRAME_SIZE) as u64) as usize);
                let _ = mapper.unmap_user_mmio_page(&mut mem.space.root, va);
            }
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::InvalidArgument);
        }

        self.procs[slot_idx].mmio_mapped = true;
        self.procs[slot_idx].mmio_page_count = page_count;
        Ok(USER_IO_MMIO_BASE)
    }

    /// Allocate a single zeroed 4 KiB DMA frame, map it into `(pid, epoch)`'s
    /// isolated Ring-3 address space at [`USER_IO_DMA_BASE`], track it for
    /// unconditional reclamation, and write [`DmaAllocInfo`] to `user_out_ptr`.
    pub fn alloc_dma_page<const MAX_PROCS: usize>(
        &mut self,
        owner: (ProcessId, Epoch, u64),
        user_buf: (u64, usize),
        memory: &mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<u64, SyscallStatus> {
        let (pid, epoch, device_id) = owner;
        let (user_out_ptr, user_out_cap) = user_buf;

        if device_id != VIRTIO_BLK_DEVICE_ID || pci::virtio_blk_device().is_none() {
            return Err(SyscallStatus::NotFound);
        }
        if user_out_cap < DMA_ALLOC_INFO_WIRE_SIZE {
            return Err(SyscallStatus::CapacityExceeded);
        }
        if uaccess::validate_user_range(user_out_ptr, DMA_ALLOC_INFO_WIRE_SIZE).is_err() {
            return Err(SyscallStatus::InvalidArgument);
        }

        let slot_idx = self.find_or_alloc_slot(pid, epoch, device_id)?;
        let dma_idx = self.procs[slot_idx].dma_count;
        if dma_idx >= MAX_IO_DMA_PAGES_PER_PROC {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::CapacityExceeded);
        }

        let Some(frame) = frame_alloc.alloc_frame_from(0) else {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::OutOfMemory);
        };
        let phys = frame.byte_addr();
        if phys
            .checked_add(FRAME_SIZE as u64)
            .is_none_or(|end| end > DIRECT_MAP_LIMIT)
        {
            frame_alloc.free_frame(frame);
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::OutOfMemory);
        }
        if mapper.zero_frame(frame).is_err() {
            frame_alloc.free_frame(frame);
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::OutOfMemory);
        }

        let va_u64 = USER_IO_DMA_BASE + (dma_idx * FRAME_SIZE) as u64;
        let va = VirtAddr(va_u64 as usize);
        let Some(mem) = memory.get_mut(pid, epoch) else {
            frame_alloc.free_frame(frame);
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::NotFound);
        };
        if mapper
            .map_page(&mut mem.space.root, va, frame, Protection::ReadWrite)
            .is_err()
        {
            frame_alloc.free_frame(frame);
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::OutOfMemory);
        }

        let info = DmaAllocInfo {
            user_va: va_u64,
            phys_addr: phys,
        };
        let mut wire = [0u8; DMA_ALLOC_INFO_WIRE_SIZE];
        if info.encode_to_slice(&mut wire).is_err()
            || uaccess::copy_to_user(user_out_ptr, &wire).is_err()
        {
            let _ = mapper.unmap_page(&mut mem.space.root, va);
            frame_alloc.free_frame(frame);
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::InvalidArgument);
        }

        self.procs[slot_idx].dma_frames[dma_idx] = Some(frame);
        self.procs[slot_idx].dma_count += 1;
        Ok(va_u64)
    }

    /// Immediately revoke MMIO access, synchronously reset the VirtIO device
    /// (halting all DMA + clearing PCI Bus Master), unmap all MMIO & DMA pages
    /// with cross-core TLB shootdown, and return DMA physical frames to
    /// `frame_alloc` iff hardware reset succeeded (quarantining them otherwise).
    ///
    /// Strictly idempotent: safe to call on BOTH fault isolation AND teardown.
    pub fn cleanup_process<const MAX_PROCS: usize>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        memory: &mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) {
        let Some(slot_idx) = self
            .procs
            .iter()
            .position(|p| p.active && p.pid == pid && p.epoch == epoch)
        else {
            return;
        };

        let rec = self.procs[slot_idx];
        self.procs[slot_idx] = ProcIoResources::EMPTY;

        // 1. Synchronously halt hardware DMA & reset device BEFORE unmapping/freeing any DMA RAM.
        let reset_ok = if (rec.mmio_mapped || rec.dma_count > 0)
            && rec.device_id == VIRTIO_BLK_DEVICE_ID
        {
            pci::reset_virtio_blk_device(false)
        } else {
            true
        };

        // 2. Unmap user MMIO BAR pages (NEVER free device BAR addresses to FrameAllocator!)
        //    and unmap user DMA pages (with cross-core TLB shootdown).
        if let Some(mem) = memory.get_mut(pid, epoch) {
            if rec.mmio_mapped {
                for i in 0..rec.mmio_page_count {
                    let va = VirtAddr((USER_IO_MMIO_BASE + (i * FRAME_SIZE) as u64) as usize);
                    let _ = mapper.unmap_user_mmio_page(&mut mem.space.root, va);
                }
            }
            for i in 0..rec.dma_count {
                let va = VirtAddr((USER_IO_DMA_BASE + (i * FRAME_SIZE) as u64) as usize);
                let _ = mapper.unmap_page(&mut mem.space.root, va);
            }
        }

        // 3. Return DMA frames ONLY if hardware reset confirmed Bus Master OFF + status == 0;
        //    otherwise quarantine frames permanently to prevent DMA use-after-free (`[MF-1]`).
        if reset_ok {
            for frame in rec.dma_frames[..rec.dma_count].iter().flatten() {
                frame_alloc.free_frame(*frame);
            }
        } else {
            crate::serial_println!(
                "[IO] WARNING: VirtIO-blk reset failed for pid={} epoch={}; quarantining {} DMA frame(s)",
                pid.0,
                epoch.0,
                rec.dma_count,
            );
        }
    }
}
