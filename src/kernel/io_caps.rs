//! Capability-scoped Ring-3 hardware I/O resource manager backed directly by
//! `ProcessMemory.regions` (`IOMMU-IO-SPEC-v0_6_0.md §6`, `ARCH-QA-LOG QA-008`).
//!
//! Legacy hardcoded `USER_IO_MMIO_BASE`, `USER_IO_DMA_BASE`, and
//! `VIRTIO_BLK_DEVICE_ID` constants are permanently deleted:
//! - Every PCIe MMIO BAR (`IO_MAP_MMIO = 0x10`) is reserved dynamically via
//!   `AddressSpace::reserve_non_overlapping` (strictly `< USER_SPACE_VA_LIMIT`,
//!   keeping `PML4[255]` empty) and attached as `RegionBacking::MmioBar`.
//! - Every DMA buffer (`IO_ALLOC_DMA = 0x11`) is allocated as `FrameState::DmaPinned`,
//!   attached as `RegionBacking::DmaPinned` with an opaque `IoVa`, and emitted
//!   in the canonical 32-byte `DmaGrantInfo` struct.
//! - On `CapReclaimer::reclaim_device_io`, fault isolation, or teardown:
//!   1. PCI Bus Master is cleared and the VirtIO device is synchronously reset
//!      (`device_status = 0`) BEFORE unmapping or freeing any DMA RAM.
//!   2. All `MmioBar` pages are unmapped with cross-core TLB shootdown (never
//!      freed to `FrameAllocator`).
//!   3. All `DmaPinned` chains transition `DmaPinned -> UserRam` and are freed
//!      iff reset succeeded (or `DmaPinned -> VmmResetQuarantined` and permanently
//!      quarantined if reset failed), guaranteeing `leaked_frames == 0`.

use halos_abi::{
    DMA_GRANT_INFO_WIRE_SIZE, DmaGrantInfo, DmaPerm, Epoch, FRAME_SIZE, IoVa, MAX_REGIONS,
    PCI_BAR_MAP_INFO_WIRE_SIZE, PciBarMapInfo, PciBdf, ProcessId, Protection, RegionBacking,
    RegionId, SyscallStatus, VirtAddr, WireCodec,
};
use halos_cap::{DomainHandle, DomainTable};
use halos_kmem::{FrameAllocator, FrameState, OwnedFrameChain};
use halos_mem::{PageMapper, ProcessMemoryTable, Region};

use crate::arch::paging::{X86PageMapper, X86PageTableRoot, direct_map_limit};
use crate::arch::pci;
use crate::arch::uaccess::{self, ValidatedCallerRange};

/// Maximum 4 KiB DMA regions tracked per driver process.
pub const MAX_IO_DMA_PAGES_PER_PROC: usize = 16;

/// Maximum 4 KiB MMIO BAR pages mapped per device (64 × 4 KiB = 256 KiB).
pub const MAX_MMIO_BAR_PAGES: usize = 64;

/// Maximum concurrent device owners tracked by [`IoResourceTracker`].
pub const MAX_IO_TRACKED_DEVICES: usize = 8;

#[derive(Copy, Clone, Debug)]
struct DeviceOwnerRecord {
    bdf: PciBdf,
    pid: ProcessId,
    epoch: Epoch,
    mmio_mapped: bool,
    dma_count: usize,
}

/// Fixed-capacity tracker binding each active PCIe [`PciBdf`] to its exclusive
/// owning `(ProcessId, Epoch)` so `CapReclaimer::reclaim_device_io` and fault
/// isolation synchronously reset hardware and unpin `ProcessMemory.regions`.
pub struct IoResourceTracker {
    owners: [Option<DeviceOwnerRecord>; MAX_IO_TRACKED_DEVICES],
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
            owners: [None; MAX_IO_TRACKED_DEVICES],
        }
    }

    /// Total active DMA regions currently pinned across all live driver processes.
    pub fn total_dma_frames(&self) -> usize {
        self.owners
            .iter()
            .flatten()
            .map(|r| r.dma_count)
            .sum()
    }

    /// Returns `true` if any active driver currently holds mapped MMIO or DMA resources.
    pub fn has_active_resources(&self) -> bool {
        self.owners
            .iter()
            .flatten()
            .any(|r| r.mmio_mapped || r.dma_count > 0)
    }

    #[inline]
    fn release_slot_if_empty(&mut self, slot_idx: usize) {
        if let Some(rec) = self.owners[slot_idx]
            && !rec.mmio_mapped
            && rec.dma_count == 0
        {
            self.owners[slot_idx] = None;
        }
    }

    fn find_or_alloc_slot(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        bdf: PciBdf,
    ) -> Result<usize, SyscallStatus> {
        // Enforce single-(pid, epoch) exclusive hardware ownership per `PciBdf`.
        for (idx, slot) in self.owners.iter().enumerate() {
            if let Some(rec) = slot
                && rec.bdf == bdf
            {
                if rec.pid == pid && rec.epoch == epoch {
                    return Ok(idx);
                }
                return Err(SyscallStatus::PermissionDenied);
            }
        }
        let idx = self
            .owners
            .iter()
            .position(|s| s.is_none())
            .ok_or(SyscallStatus::CapacityExceeded)?;
        self.owners[idx] = Some(DeviceOwnerRecord {
            bdf,
            pid,
            epoch,
            mmio_mapped: false,
            dma_count: 0,
        });
        Ok(idx)
    }

    /// Map a verified PCIe MMIO BAR into `(pid, epoch)`'s isolated Ring-3
    /// `ProcessMemory.regions`, copy the canonical 48-byte [`PciBarMapInfo`]
    /// into `user_info_ptr`, reset the device with Bus Master enabled, and
    /// return `mmio_base_va` (`QA-008`).
    pub fn map_mmio<const MAX_PROCS: usize>(
        &mut self,
        owner: (ProcessId, Epoch, PciBdf),
        bar_idx: u64,
        user_buf: (u64, usize),
        memory: &mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
        domains: &mut DomainTable,
        mapper: &mut X86PageMapper,
    ) -> Result<u64, SyscallStatus> {
        let (pid, epoch, bdf) = owner;
        let (user_info_ptr, user_info_cap) = user_buf;

        let dev = pci::virtio_blk_device().ok_or(SyscallStatus::NotFound)?;
        if dev.bdf() != bdf {
            return Err(SyscallStatus::NotFound);
        }
        if bar_idx != dev.bar_index as u64 {
            return Err(SyscallStatus::InvalidArgument);
        }
        if user_info_cap < PCI_BAR_MAP_INFO_WIRE_SIZE {
            return Err(SyscallStatus::CapacityExceeded);
        }

        let page_count = (dev.bar_size as usize).div_ceil(FRAME_SIZE);
        if page_count == 0 || page_count > MAX_MMIO_BAR_PAGES {
            return Err(SyscallStatus::CapacityExceeded);
        }
        let byte_len = page_count * FRAME_SIZE;

        let slot_idx = self.find_or_alloc_slot(pid, epoch, bdf)?;
        if self.owners[slot_idx].is_some_and(|r| r.mmio_mapped) {
            return Err(SyscallStatus::AlreadyExists);
        }
        let Some(mem) = memory.get_mut(pid, epoch) else {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::NotFound);
        };
        let Ok(info_range) =
            ValidatedCallerRange::validate(mem, user_info_ptr, PCI_BAR_MAP_INFO_WIRE_SIZE)
        else {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::InvalidArgument);
        };

        let region_limit = MAX_REGIONS.min(mem.max_regions() as usize);
        if mem.region_count() >= region_limit {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::CapacityExceeded);
        }
        let Some(range) = mem.reserve_non_overlapping(byte_len) else {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::OutOfMemory);
        };
        let mmio_base_va = range.start.as_usize() as u64;
        let dom = mem.domain;

        for i in 0..page_count {
            let va = VirtAddr(range.start.as_usize() + i * FRAME_SIZE);
            let pa = dev.bar_phys_base + (i * FRAME_SIZE) as u64;
            let needed_pt = mapper.pt_frames_for_page(&mem.space.root, va);
            if let Err(err) = domains.charge_frames(dom, needed_pt) {
                for j in 0..i {
                    let prev_va = VirtAddr(range.start.as_usize() + j * FRAME_SIZE);
                    let _ = mapper.unmap_user_mmio_page(&mut mem.space.root, prev_va);
                }
                self.release_slot_if_empty(slot_idx);
                return Err(err.to_syscall_status());
            }
            let pt_before = mapper.root_frame_count(&mem.space.root);
            let map_res = mapper.map_user_mmio_page(&mut mem.space.root, va, pa);
            let pt_after = mapper.root_frame_count(&mem.space.root);
            let actual_pt = pt_after.saturating_sub(pt_before);

            if map_res.is_err() {
                let unused = needed_pt.saturating_sub(actual_pt);
                domains.credit_frames(dom, unused);
                mem.record_charged_frames(actual_pt);
                for j in 0..i {
                    let prev_va = VirtAddr(range.start.as_usize() + j * FRAME_SIZE);
                    let _ = mapper.unmap_user_mmio_page(&mut mem.space.root, prev_va);
                }
                self.release_slot_if_empty(slot_idx);
                return Err(SyscallStatus::OutOfMemory);
            }
            if actual_pt < needed_pt {
                domains.credit_frames(dom, needed_pt - actual_pt);
            } else if actual_pt > needed_pt {
                let _ = domains.charge_frames(dom, actual_pt - needed_pt);
            }
            mem.record_charged_frames(actual_pt);
        }

        let region = Region::new_mmio_bar(RegionId(0), epoch, range, bdf, dev.bar_index);
        let region_id = match mem.attach_region(region) {
            Ok(id) => id,
            Err((_, _region)) => {
                for j in 0..page_count {
                    let va = VirtAddr(range.start.as_usize() + j * FRAME_SIZE);
                    let _ = mapper.unmap_user_mmio_page(&mut mem.space.root, va);
                }
                self.release_slot_if_empty(slot_idx);
                return Err(SyscallStatus::CapacityExceeded);
            }
        };

        let pci_info = PciBarMapInfo {
            mmio_base_va,
            bar_size: dev.bar_size,
            region_id: region_id.0 as u64,
            common_cfg_off: dev.common_cfg_off,
            notify_cfg_off: dev.notify_cfg_off,
            notify_off_multiplier: dev.notify_off_multiplier,
            isr_cfg_off: dev.isr_cfg_off,
            device_cfg_off: dev.device_cfg_off,
            vendor_id: dev.vendor_id,
            device_id: dev.device_id,
        };
        let mut wire = [0u8; PCI_BAR_MAP_INFO_WIRE_SIZE];
        if pci_info.encode_to_slice(&mut wire).is_err()
            || uaccess::copy_to_user(info_range, &wire).is_err()
        {
            let _ = mem.detach_region(region_id);
            for j in 0..page_count {
                let va = VirtAddr(range.start.as_usize() + j * FRAME_SIZE);
                let _ = mapper.unmap_user_mmio_page(&mut mem.space.root, va);
            }
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::InvalidArgument);
        }

        // Synchronously reset VirtIO-blk and enable PCI Bus Master ONLY AFTER
        // MMIO mapping and user copy succeed.
        if !pci::reset_virtio_blk_device(true) {
            let _ = mem.detach_region(region_id);
            for j in 0..page_count {
                let va = VirtAddr(range.start.as_usize() + j * FRAME_SIZE);
                let _ = mapper.unmap_user_mmio_page(&mut mem.space.root, va);
            }
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::InvalidArgument);
        }

        if let Some(rec) = &mut self.owners[slot_idx] {
            rec.mmio_mapped = true;
        }
        Ok(mmio_base_va)
    }

    /// Allocate a single zeroed 4 KiB `FrameState::DmaPinned` frame, charge
    /// `DomainPolicy.max_memory_frames`, reserve a non-overlapping Ring-3 VA,
    /// attach it as `RegionBacking::DmaPinned`, copy the canonical 32-byte
    /// [`DmaGrantInfo`] to `user_out_ptr`, and return `iova.0` (`QA-008`).
    pub fn alloc_dma_page<const MAX_PROCS: usize>(
        &mut self,
        owner: (ProcessId, Epoch, PciBdf),
        dma: (u64, DmaPerm),
        user_buf: (u64, usize),
        memory: &mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
        domains: &mut DomainTable,
        hw: (&mut X86PageMapper, &FrameAllocator),
    ) -> Result<u64, SyscallStatus> {
        let (pid, epoch, bdf) = owner;
        let (num_pages, perm) = dma;
        let (user_out_ptr, user_out_cap) = user_buf;
        let (mapper, frame_alloc) = hw;

        let dev = pci::virtio_blk_device().ok_or(SyscallStatus::NotFound)?;
        if dev.bdf() != bdf {
            return Err(SyscallStatus::NotFound);
        }
        // Prior to v0.6-M5 IOMMU SLPT scatter-gather, only single-page contiguous DMA is permitted.
        if num_pages != 1 {
            return Err(SyscallStatus::InvalidArgument);
        }
        if user_out_cap < DMA_GRANT_INFO_WIRE_SIZE {
            return Err(SyscallStatus::CapacityExceeded);
        }

        let slot_idx = self.find_or_alloc_slot(pid, epoch, bdf)?;
        if self.owners[slot_idx].is_some_and(|r| r.dma_count >= MAX_IO_DMA_PAGES_PER_PROC) {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::CapacityExceeded);
        }

        let Some(mem) = memory.get_mut(pid, epoch) else {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::NotFound);
        };
        let Ok(out_range) =
            ValidatedCallerRange::validate(mem, user_out_ptr, DMA_GRANT_INFO_WIRE_SIZE)
        else {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::InvalidArgument);
        };

        let region_limit = MAX_REGIONS.min(mem.max_regions() as usize);
        if mem.region_count() >= region_limit {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::CapacityExceeded);
        }
        let Some(range) = mem.reserve_non_overlapping(FRAME_SIZE) else {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::OutOfMemory);
        };

        let dom = mem.domain;
        let needed_pt = mapper.pt_frames_for_page(&mem.space.root, range.start);
        let Some(pre_charge) = 1u32.checked_add(needed_pt) else {
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::OutOfMemory);
        };
        if let Err(err) = domains.charge_frames(dom, pre_charge) {
            self.release_slot_if_empty(slot_idx);
            return Err(err.to_syscall_status());
        }

        let Some(frame) = frame_alloc.alloc_frame_from(0, FrameState::DmaPinned) else {
            domains.credit_frames(dom, pre_charge);
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::OutOfMemory);
        };
        let frame_id = frame.id();
        let phys = frame.phys_addr();
        let dm_limit = direct_map_limit();
        if phys
            .checked_add(FRAME_SIZE as u64)
            .is_none_or(|end| end > dm_limit)
        {
            let mut chain = OwnedFrameChain::empty(FrameState::DmaPinned);
            frame_alloc.link_frame_chain(&mut chain, frame, pid.get() as u32);
            frame_alloc.transition_frame_chain_state(
                &mut chain,
                FrameState::DmaPinned,
                FrameState::UserRam,
            );
            frame_alloc.free_frame_chain(chain, FrameState::UserRam);
            domains.credit_frames(dom, pre_charge);
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::OutOfMemory);
        }

        let mut chain = OwnedFrameChain::empty(FrameState::DmaPinned);
        frame_alloc.link_frame_chain(&mut chain, frame, pid.get() as u32);

        let pt_before = mapper.root_frame_count(&mem.space.root);
        let map_ok = mapper.zero_frame(frame_id).is_ok()
            && mapper
                .map_page(&mut mem.space.root, range.start, frame_id, Protection::ReadWrite)
                .is_ok();
        let pt_after = mapper.root_frame_count(&mem.space.root);
        let actual_pt = pt_after.saturating_sub(pt_before);

        if !map_ok {
            frame_alloc.transition_frame_chain_state(
                &mut chain,
                FrameState::DmaPinned,
                FrameState::UserRam,
            );
            frame_alloc.free_frame_chain(chain, FrameState::UserRam);
            let unused = pre_charge.saturating_sub(actual_pt);
            domains.credit_frames(dom, unused);
            mem.record_charged_frames(actual_pt);
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::OutOfMemory);
        }

        if actual_pt < needed_pt {
            domains.credit_frames(dom, needed_pt - actual_pt);
        } else if actual_pt > needed_pt {
            let _ = domains.charge_frames(dom, actual_pt - needed_pt);
        }
        mem.record_charged_frames(1 + actual_pt);

        let iova = IoVa(phys);
        let region = Region::new_dma_pinned(RegionId(0), epoch, range, bdf, iova, perm, chain);
        let region_id = match mem.attach_region(region) {
            Ok(id) => id,
            Err((_, mut returned_region)) => {
                let _ = mapper.unmap_page(&mut mem.space.root, range.start);
                if let Some(mut c) = returned_region.take_frames() {
                    frame_alloc.transition_frame_chain_state(
                        &mut c,
                        FrameState::DmaPinned,
                        FrameState::UserRam,
                    );
                    let freed = frame_alloc.free_frame_chain(c, FrameState::UserRam) as u32;
                    domains.credit_frames(dom, freed);
                    mem.record_credited_frames(freed);
                }
                self.release_slot_if_empty(slot_idx);
                return Err(SyscallStatus::CapacityExceeded);
            }
        };

        let info = DmaGrantInfo {
            region_id: region_id.0 as u64,
            user_va: range.start.as_usize() as u64,
            iova,
            byte_len: FRAME_SIZE as u32,
            perm,
            reserved: [0; 3],
        };
        let mut wire = [0u8; DMA_GRANT_INFO_WIRE_SIZE];
        if info.encode_to_slice(&mut wire).is_err()
            || uaccess::copy_to_user(out_range, &wire).is_err()
        {
            let _ = mapper.unmap_page(&mut mem.space.root, range.start);
            if let Some(mut detached) = mem.detach_region(region_id)
                && let Some(mut c) = detached.take_frames()
            {
                frame_alloc.transition_frame_chain_state(
                    &mut c,
                    FrameState::DmaPinned,
                    FrameState::UserRam,
                );
                let freed = frame_alloc.free_frame_chain(c, FrameState::UserRam) as u32;
                domains.credit_frames(dom, freed);
                mem.record_credited_frames(freed);
            }
            self.release_slot_if_empty(slot_idx);
            return Err(SyscallStatus::InvalidArgument);
        }

        if let Some(rec) = &mut self.owners[slot_idx] {
            rec.dma_count += 1;
        }
        Ok(iova.0)
    }

    /// Free one explicitly identified `DmaPinned` region (`cap_invoke::IO_FREE_DMA = 0x12`),
    /// detaching both `ProcessMemory.regions[id]` and `AddressSpace.mapped_ranges`
    /// so vacant slots can be reused indefinitely (`MF-1`, `MF-4`).
    pub fn free_dma_region<const MAX_PROCS: usize>(
        &mut self,
        owner: (ProcessId, Epoch, PciBdf),
        region_id_raw: u64,
        memory: &mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
        domains: &mut DomainTable,
        hw: (&mut X86PageMapper, &FrameAllocator),
    ) -> Result<(), SyscallStatus> {
        let (pid, epoch, bdf) = owner;
        let (mapper, frame_alloc) = hw;
        let Ok(id_u16) = u16::try_from(region_id_raw) else {
            return Err(SyscallStatus::InvalidArgument);
        };
        let region_id = RegionId(id_u16);
        let Some(mem) = memory.get_mut(pid, epoch) else {
            return Err(SyscallStatus::NotFound);
        };
        let dom = mem.domain;
        {
            let Some(reg) = mem.find_region(region_id) else {
                return Err(SyscallStatus::NotFound);
            };
            match reg.backing {
                RegionBacking::DmaPinned { bdf: r_bdf, .. } if r_bdf == bdf => {}
                _ => return Err(SyscallStatus::PermissionDenied),
            }
        }
        let mut detached = mem.detach_region(region_id).ok_or(SyscallStatus::NotFound)?;
        let pages = detached.pages;
        let Some(mut chain) = detached.take_frames() else {
            return Err(SyscallStatus::NotFound);
        };

        for p in 0..pages.page_count() {
            let va = VirtAddr(pages.start.as_usize() + p * FRAME_SIZE);
            let _ = mapper.unmap_page(&mut mem.space.root, va);
        }
        if chain.state() == FrameState::DmaPinned {
            frame_alloc.transition_frame_chain_state(
                &mut chain,
                FrameState::DmaPinned,
                FrameState::UserRam,
            );
        }
        let freed = frame_alloc.free_frame_chain(chain, FrameState::UserRam) as u32;
        domains.credit_frames(dom, freed);
        mem.record_credited_frames(freed);

        for slot_idx in 0..MAX_IO_TRACKED_DEVICES {
            if let Some(rec) = &mut self.owners[slot_idx]
                && rec.bdf == bdf
                && rec.pid == pid
                && rec.epoch == epoch
            {
                rec.dma_count = rec.dma_count.saturating_sub(1);
                self.release_slot_if_empty(slot_idx);
                break;
            }
        }
        Ok(())
    }

    /// Synchronously reset the hardware device at `bdf` with Bus Master disabled
    /// (`cap_invoke::IO_RESET_DEVICE = 0x15`).
    pub fn reset_device(&self, bdf: PciBdf) -> Result<(), SyscallStatus> {
        let dev = pci::virtio_blk_device().ok_or(SyscallStatus::NotFound)?;
        if dev.bdf() != bdf {
            return Err(SyscallStatus::NotFound);
        }
        if pci::reset_virtio_blk_device(false) {
            Ok(())
        } else {
            Err(SyscallStatus::InvalidState)
        }
    }

    /// Reclaim hardware MMIO/DMA resources for `bdf` (invoked synchronously from
    /// `CapReclaimer::reclaim_device_io` on capability revocation, rebind, or
    /// process/domain teardown; `QA-008`).
    ///
    /// Returns `Some((domain, freed_dma_frames))` when DMA frames were freed so
    /// the caller can credit `DomainTable::credit_frames` immediately.
    pub fn reclaim_by_bdf<const MAX_PROCS: usize>(
        &mut self,
        bdf: PciBdf,
        memory: &mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Option<(DomainHandle, u32)> {
        let Some(slot_idx) = self
            .owners
            .iter()
            .position(|s| matches!(s, Some(r) if r.bdf == bdf))
        else {
            // Still ensure device Bus Master is disabled if the device exists.
            if pci::virtio_blk_device().is_some_and(|d| d.bdf() == bdf) {
                let _ = pci::reset_virtio_blk_device(false);
            }
            return None;
        };
        let rec = self.owners[slot_idx].take()?;
        Self::reclaim_record(rec, memory, mapper, frame_alloc)
    }

    /// Reclaim all hardware MMIO/DMA resources owned by `(pid, epoch)`, crediting
    /// any freed DMA frames back to `domains`. Strictly idempotent.
    pub fn cleanup_process<const MAX_PROCS: usize>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        memory: &mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
        domains: &mut DomainTable,
        hw: (&mut X86PageMapper, &FrameAllocator),
    ) {
        let (mapper, frame_alloc) = hw;
        for slot in &mut self.owners {
            if matches!(slot, Some(r) if r.pid == pid && r.epoch == epoch)
                && let Some(rec) = slot.take()
                && let Some((dom, freed)) = Self::reclaim_record(rec, memory, mapper, frame_alloc)
            {
                domains.credit_frames(dom, freed);
            }
        }
    }

    fn reclaim_record<const MAX_PROCS: usize>(
        rec: DeviceOwnerRecord,
        memory: &mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Option<(DomainHandle, u32)> {
        // 1. Synchronously halt hardware DMA & reset device BEFORE unmapping/freeing any DMA RAM.
        let reset_ok = if (rec.mmio_mapped || rec.dma_count > 0)
            && pci::virtio_blk_device().is_some_and(|d| d.bdf() == rec.bdf)
        {
            pci::reset_virtio_blk_device(false)
        } else {
            true
        };

        let mut credit: Option<(DomainHandle, u32)> = None;

        // 2. Detach & unmap all MmioBar & DmaPinned regions for `rec.bdf` in
        //    `ProcessMemory.regions`, and transition `DmaPinned` chains to
        //    `UserRam` (freeing immediately) or `VmmResetQuarantined` (quarantining
        //    permanently on reset failure).
        if let Some(mem) = memory.get_mut(rec.pid, rec.epoch) {
            let dom = mem.domain;
            let mut mmio_ids = [RegionId(0); MAX_REGIONS];
            let mut mmio_count = 0usize;
            let mut dma_ids = [RegionId(0); MAX_REGIONS];
            let mut dma_count = 0usize;

            for reg in mem.regions_iter() {
                match reg.backing {
                    RegionBacking::MmioBar { bdf, .. } if bdf == rec.bdf => {
                        if mmio_count < mmio_ids.len() {
                            mmio_ids[mmio_count] = reg.id;
                            mmio_count += 1;
                        }
                    }
                    RegionBacking::DmaPinned { bdf, .. }
                        if bdf == rec.bdf && dma_count < dma_ids.len() =>
                    {
                        dma_ids[dma_count] = reg.id;
                        dma_count += 1;
                    }
                    _ => {}
                }
            }

            for &rid in &mmio_ids[..mmio_count] {
                if let Some(detached) = mem.detach_region(rid) {
                    let base = detached.pages.start.as_usize();
                    for p in 0..detached.pages.page_count() {
                        let va = VirtAddr(base + p * FRAME_SIZE);
                        let _ = mapper.unmap_user_mmio_page(&mut mem.space.root, va);
                    }
                }
            }

            let mut total_freed_dma = 0u32;
            for &rid in &dma_ids[..dma_count] {
                if let Some(mut detached) = mem.detach_region(rid) {
                    let base = detached.pages.start.as_usize();
                    for p in 0..detached.pages.page_count() {
                        let va = VirtAddr(base + p * FRAME_SIZE);
                        let _ = mapper.unmap_page(&mut mem.space.root, va);
                    }
                    if let Some(mut chain) = detached.take_frames() {
                        if reset_ok {
                            if chain.state() == FrameState::DmaPinned {
                                frame_alloc.transition_frame_chain_state(
                                    &mut chain,
                                    FrameState::DmaPinned,
                                    FrameState::UserRam,
                                );
                            }
                            let freed =
                                frame_alloc.free_frame_chain(chain, FrameState::UserRam) as u32;
                            total_freed_dma = total_freed_dma.saturating_add(freed);
                        } else {
                            if chain.state() == FrameState::DmaPinned {
                                frame_alloc.transition_frame_chain_state(
                                    &mut chain,
                                    FrameState::DmaPinned,
                                    FrameState::VmmResetQuarantined,
                                );
                            }
                            let _ = chain.leak_quarantined();
                        }
                    }
                }
            }

            if total_freed_dma > 0 {
                mem.record_credited_frames(total_freed_dma);
                credit = Some((dom, total_freed_dma));
            }
        }

        if !reset_ok {
            crate::serial_println!(
                "[IO] WARNING: VirtIO-blk reset failed for pid={} epoch={}; quarantined {} DMA frame(s)",
                rec.pid.get(),
                rec.epoch.get(),
                rec.dma_count,
            );
        }

        credit
    }
}
