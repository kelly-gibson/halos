//! Capability-scoped Ring-3 hardware I/O resource manager backed directly by
//! single-root `ProcessMemory<X86PublishedRoot>` (`IOMMU-IO-SPEC-v0_6_0.md §6`,
//! `ARCH-QA-LOG QA-008`, `QA-013`, `QA-015`).
//!
//! - Every PCIe MMIO BAR (`IO_MAP_MMIO = 0x10`) is reserved dynamically via
//!   `ProcessMemory::reserve_non_overlapping` (strictly `< USER_SPACE_VA_LIMIT`,
//!   keeping `PML4[255]` empty) and attached as `RegionBacking::MmioBar`.
//! - Every DMA buffer (`IO_ALLOC_DMA = 0x11`) is allocated as `FrameState::DmaPinned`,
//!   attached as `RegionBacking::DmaPinned` with an opaque `IoVa`, and emitted
//!   in the canonical 32-byte `DmaGrantInfo` struct via `PHYS_MAP_BASE`
//!   [`ValidatedUserSliceMut`] (`0` `STAC`/`CLAC`).
//! - On `CapReclaimer::reclaim_device_io`, fault isolation, or teardown:
//!   1. PCI Bus Master is cleared and the VirtIO device is synchronously reset
//!      (`device_status = 0`) BEFORE unmapping or freeing any DMA RAM.
//!   2. All `MmioBar` pages are unmapped via `unmap_published_range` (`<= 1` IPI batch;
//!      never freed to `FrameAllocator`).
//!   3. All `DmaPinned` chains transition `DmaPinned -> UserRam` and are freed
//!      iff reset succeeded (or `DmaPinned -> VmmResetQuarantined` and permanently
//!      quarantined if reset failed), guaranteeing `leaked_frames == 0`.

use halos_abi::{
    DMA_GRANT_INFO_WIRE_SIZE, DmaGrantInfo, DmaPerm, Epoch, FRAME_SIZE, IoVa, MAX_REGIONS,
    PCI_BAR_MAP_INFO_WIRE_SIZE, PciBarMapInfo, PciBdf, PageRange, ProcessId, Protection,
    RegionBacking, RegionId, SyscallStatus, VirtAddr, WireCodec,
};
use halos_cap::{DomainHandle, DomainTable};
use halos_kmem::{FrameAllocator, FrameState, OwnedFrameChain};
use halos_mem::{CacheMode, PageMapper, ProcessMemory, Region, ValidatedUserSliceMut};

use crate::arch::paging::{X86PageMapper, X86PublishedRoot, direct_map_limit};
use crate::arch::{self, pci, percpu, tlb, uaccess};

/// Validate a writable caller buffer for I/O output structs, supporting active
/// `CorePollStack` buffers and marking `poll_stack_kernel_dirty` uniformly with
/// `ipc_bridge::validate_caller_write` (`NIT-1`).
fn validate_io_user_write<'a>(
    mem: &'a ProcessMemory<X86PublishedRoot>,
    mapper: &X86PageMapper,
    user_va: u64,
    len: usize,
) -> Result<ValidatedUserSliceMut<'a>, SyscallStatus> {
    let va_usize = usize::try_from(user_va).map_err(|_| SyscallStatus::InvalidArgument)?;
    let cpu = percpu::by_id(arch::core_id());
    let poll_frames = cpu
        .is_in_stackless_poll()
        .then(|| cpu.core_poll_stack_active_frames());
    let slice = mem
        .validate_user_write_with_poll_stack(mapper, VirtAddr(va_usize), len, poll_frames.as_ref())
        .map_err(|_| SyscallStatus::InvalidArgument)?;
    if poll_frames.is_some() {
        cpu.mark_poll_stack_dirty_range(user_va, len);
    }
    Ok(slice)
}

/// Maximum 4 KiB DMA regions tracked per driver process.
pub const MAX_IO_DMA_PAGES_PER_PROC: usize = 16;

/// Maximum 4 KiB MMIO BAR pages mapped per device (64 × 4 KiB = 256 KiB).
pub const MAX_MMIO_BAR_PAGES: usize = 64;

/// Maximum concurrent device owners tracked by [`IoResourceTracker`].
pub const MAX_IO_TRACKED_DEVICES: usize = 8;

/// Exclusive PCIe BDF ownership record (zero `(mmio_mapped, dma_count)` duplication:
/// all mapped MMIO BARs and pinned DMA pages live authoritatively in
/// `ProcessMemory.regions`; `SIMPLIFY-1`).
#[derive(Copy, Clone, Debug)]
struct DeviceOwnerRecord {
    bdf: PciBdf,
    pid: ProcessId,
    epoch: Epoch,
}

/// Deferred domain frame credit emitted strictly AFTER physical DMA frame reclamation
/// outside `KERNEL_STATE` (`SIMPLIFY-1` / `QA-017`).
#[derive(Copy, Clone, Debug)]
pub struct DeferredDomainCredit {
    pub domain: DomainHandle,
    pub freed: u32,
}

/// Stack-local batch of domain frame credits returned by [`DeferredIoReclaim::reclaim_outside_lock`].
pub struct DeferredDomainCredits {
    pub entries: [Option<DeferredDomainCredit>; MAX_IO_DMA_PAGES_PER_PROC],
    pub len: usize,
}

/// Stack-local deferred TLB shootdown + DMA frame reclamation batch (`SIMPLIFY-1` / `QA-017`).
///
/// Mirrors [`crate::kernel::pcb::DeferredMemSlot`] for live `unmap_published_range_deferred`
/// operations (`IO_FREE_DMA`, `IO_MAP_MMIO`/`IO_ALLOC_DMA` error rollback, and live
/// `DeviceIo` revocation):
/// 1. Under `KERNEL_STATE`, leaf PTEs are cleared without shooting down, `(pcid, ever_cpus)`
///    entries are recorded, and any detached `UserRam`-transitioned DMA chains are moved here.
/// 2. Strictly OUTSIDE `KERNEL_STATE`, [`Self::reclaim_outside_lock`] fires every targeted
///    shootdown (`<= 1` IPI per PCID) and ONLY THEN frees the physical DMA frames, returning
///    [`DeferredDomainCredits`] so the caller credits `DomainTable` after physical free.
pub struct DeferredIoReclaim {
    shootdowns: [Option<(u16, u64)>; MAX_IO_TRACKED_DEVICES],
    shootdown_len: usize,
    chains: [Option<(DomainHandle, OwnedFrameChain)>; MAX_IO_DMA_PAGES_PER_PROC],
    chain_len: usize,
}

impl Default for DeferredIoReclaim {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl DeferredIoReclaim {
    #[inline]
    pub const fn new() -> Self {
        Self {
            shootdowns: [None; MAX_IO_TRACKED_DEVICES],
            shootdown_len: 0,
            chains: [const { None }; MAX_IO_DMA_PAGES_PER_PROC],
            chain_len: 0,
        }
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.shootdown_len == 0 && self.chain_len == 0
    }

    /// Record a deferred `(pcid, ever_loaded_cpus)` TLB shootdown, coalescing masks
    /// for identical PCIDs so at most 1 shootdown fires per address space.
    pub fn push_shootdown(&mut self, pcid: u16, ever_cpus: u64) {
        for slot in &mut self.shootdowns[..self.shootdown_len] {
            if let Some((existing_pcid, mask)) = slot
                && *existing_pcid == pcid
            {
                *mask |= ever_cpus;
                return;
            }
        }
        if self.shootdown_len < self.shootdowns.len() {
            self.shootdowns[self.shootdown_len] = Some((pcid, ever_cpus));
            self.shootdown_len += 1;
        }
    }

    /// Record a `UserRam`-transitioned DMA chain to free strictly AFTER deferred shootdowns.
    pub fn push_dma_chain(&mut self, domain: DomainHandle, chain: OwnedFrameChain) {
        assert!(
            self.chain_len < self.chains.len(),
            "DeferredIoReclaim chain capacity exceeded"
        );
        self.chains[self.chain_len] = Some((domain, chain));
        self.chain_len += 1;
    }

    /// Execute all deferred targeted TLB shootdowns and free reclaimed DMA frames
    /// strictly OUTSIDE `KERNEL_STATE` (`SIMPLIFY-1` / `QA-017`).
    #[inline(never)]
    pub fn reclaim_outside_lock(
        mut self,
        frame_alloc: &FrameAllocator,
    ) -> DeferredDomainCredits {
        for entry in self.shootdowns[..self.shootdown_len].iter().flatten() {
            tlb::shootdown_pcid_targeted(entry.0, entry.1);
        }
        let mut credits = DeferredDomainCredits {
            entries: [None; MAX_IO_DMA_PAGES_PER_PROC],
            len: 0,
        };
        for slot in &mut self.chains[..self.chain_len] {
            if let Some((domain, chain)) = slot.take() {
                let freed = frame_alloc.free_frame_chain(chain, FrameState::UserRam) as u32;
                if freed > 0 && credits.len < credits.entries.len() {
                    credits.entries[credits.len] = Some(DeferredDomainCredit { domain, freed });
                    credits.len += 1;
                }
            }
        }
        credits
    }

    /// Synchronous test/single-core helper: execute shootdowns, free DMA frames, and
    /// credit `domains` immediately (ONLY valid when no peer core can deadlock on `KERNEL_STATE`).
    pub fn reclaim_sync(self, domains: &mut DomainTable, frame_alloc: &FrameAllocator) {
        if self.is_empty() {
            return;
        }
        let credits = self.reclaim_outside_lock(frame_alloc);
        for c in credits.entries[..credits.len].iter().flatten() {
            domains.credit_frames(c.domain, c.freed);
        }
    }
}

/// Outcome of synchronously halting PCI Bus Master + resetting hardware for an
/// owned device during `CapReclaimer::reclaim_device_io`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct IoResetRecord {
    pub bdf: PciBdf,
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub reset_ok: bool,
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

    /// Returns `true` if any active driver currently holds exclusive PCIe BDF ownership.
    #[inline]
    pub fn has_active_resources(&self) -> bool {
        self.owners.iter().any(Option::is_some)
    }

    #[inline]
    fn has_mmio_for_bdf(mem: &ProcessMemory<X86PublishedRoot>, bdf: PciBdf) -> bool {
        mem.regions_iter()
            .any(|r| matches!(r.backing, RegionBacking::MmioBar { bdf: r_bdf, .. } if r_bdf == bdf))
    }

    #[inline]
    fn dma_count_for_bdf(mem: &ProcessMemory<X86PublishedRoot>, bdf: PciBdf) -> usize {
        mem.regions_iter()
            .filter(|r| {
                matches!(r.backing, RegionBacking::DmaPinned { bdf: r_bdf, .. } if r_bdf == bdf)
            })
            .count()
    }

    #[inline]
    fn has_any_io_for_bdf(mem: &ProcessMemory<X86PublishedRoot>, bdf: PciBdf) -> bool {
        mem.regions_iter().any(|r| {
            matches!(
                r.backing,
                RegionBacking::MmioBar { bdf: r_bdf, .. }
                    | RegionBacking::DmaPinned { bdf: r_bdf, .. }
                    if r_bdf == bdf
            )
        })
    }

    #[inline]
    fn release_slot_if_unused(&mut self, slot_idx: usize, mem: &ProcessMemory<X86PublishedRoot>) {
        if let Some(rec) = self.owners[slot_idx]
            && !Self::has_any_io_for_bdf(mem, rec.bdf)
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
        self.owners[idx] = Some(DeviceOwnerRecord { bdf, pid, epoch });
        Ok(idx)
    }

    /// Map a verified PCIe MMIO BAR into `(pid, epoch)`'s isolated Ring-3
    /// `ProcessMemory.regions`, copy the canonical 48-byte [`PciBarMapInfo`]
    /// into `user_info_ptr` via `PHYS_MAP_BASE`, reset the device with Bus Master
    /// enabled, and return `mmio_base_va` (`QA-008`, `QA-013`, `SIMPLIFY-1`).
    ///
    /// Any rollback unmap defers its TLB shootdown into `deferred_io` so no
    /// shootdown IPI ever spins while holding `KERNEL_STATE`.
    pub fn map_mmio(
        &mut self,
        owner: (ProcessId, Epoch, PciBdf),
        bar_idx: u64,
        user_buf: (u64, usize),
        mem: &mut ProcessMemory<X86PublishedRoot>,
        domains: &mut DomainTable,
        hw: (&mut X86PageMapper, &mut DeferredIoReclaim),
    ) -> Result<u64, SyscallStatus> {
        let (pid, epoch, bdf) = owner;
        let (user_info_ptr, user_info_cap) = user_buf;
        let (mapper, deferred_io) = hw;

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
        if Self::has_mmio_for_bdf(mem, bdf) {
            return Err(SyscallStatus::AlreadyExists);
        }

        // Pre-validate user output buffer before mutating page tables.
        if validate_io_user_write(mem, mapper, user_info_ptr, PCI_BAR_MAP_INFO_WIRE_SIZE).is_err() {
            self.release_slot_if_unused(slot_idx, mem);
            return Err(SyscallStatus::InvalidArgument);
        }

        let region_limit = MAX_REGIONS.min(mem.max_regions() as usize);
        if mem.region_count() >= region_limit {
            self.release_slot_if_unused(slot_idx, mem);
            return Err(SyscallStatus::CapacityExceeded);
        }
        let Some(range) = mem.reserve_non_overlapping(byte_len) else {
            self.release_slot_if_unused(slot_idx, mem);
            return Err(SyscallStatus::OutOfMemory);
        };
        let mmio_base_va = range.start.as_usize() as u64;
        let dom = mem.domain;

        for i in 0..page_count {
            let va = VirtAddr(range.start.as_usize() + i * FRAME_SIZE);
            let pa = dev.bar_phys_base + (i * FRAME_SIZE) as u64;
            let needed_pt = mapper.pt_frames_for_published_page(&mem.space.root, va);
            if let Err(err) = domains.charge_frames(dom, needed_pt) {
                if i > 0
                    && let Some(mapped_prefix) = PageRange::new(range.start, i * FRAME_SIZE)
                    && let Ok(Some((pcid, ever))) =
                        mapper.unmap_published_range_deferred(&mut mem.space.root, mapped_prefix)
                {
                    deferred_io.push_shootdown(pcid, ever);
                }
                self.release_slot_if_unused(slot_idx, mem);
                return Err(err.to_syscall_status());
            }
            let pt_before = mapper.published_root_frame_count(&mem.space.root);
            let map_res = mapper.map_user_mmio_page(&mut mem.space.root, va, pa);
            let pt_after = mapper.published_root_frame_count(&mem.space.root);
            let actual_pt = pt_after.saturating_sub(pt_before);

            if map_res.is_err() {
                let unused = needed_pt.saturating_sub(actual_pt);
                domains.credit_frames(dom, unused);
                mem.record_charged_frames(actual_pt);
                if i > 0
                    && let Some(mapped_prefix) = PageRange::new(range.start, i * FRAME_SIZE)
                    && let Ok(Some((pcid, ever))) =
                        mapper.unmap_published_range_deferred(&mut mem.space.root, mapped_prefix)
                {
                    deferred_io.push_shootdown(pcid, ever);
                }
                self.release_slot_if_unused(slot_idx, mem);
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
                if let Ok(Some((pcid, ever))) =
                    mapper.unmap_published_range_deferred(&mut mem.space.root, range)
                {
                    deferred_io.push_shootdown(pcid, ever);
                }
                self.release_slot_if_unused(slot_idx, mem);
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
        let copy_ok = pci_info.encode_to_slice(&mut wire).is_ok()
            && validate_io_user_write(mem, mapper, user_info_ptr, PCI_BAR_MAP_INFO_WIRE_SIZE)
                .is_ok_and(|slice| uaccess::copy_to_validated(&slice, &wire).is_ok());
        if !copy_ok {
            let _ = mem.detach_region(region_id);
            if let Ok(Some((pcid, ever))) =
                mapper.unmap_published_range_deferred(&mut mem.space.root, range)
            {
                deferred_io.push_shootdown(pcid, ever);
            }
            self.release_slot_if_unused(slot_idx, mem);
            return Err(SyscallStatus::InvalidArgument);
        }

        // Synchronously reset VirtIO-blk and enable PCI Bus Master ONLY AFTER
        // MMIO mapping and user copy succeed.
        if !pci::reset_virtio_blk_device(true) {
            let _ = mem.detach_region(region_id);
            if let Ok(Some((pcid, ever))) =
                mapper.unmap_published_range_deferred(&mut mem.space.root, range)
            {
                deferred_io.push_shootdown(pcid, ever);
            }
            self.release_slot_if_unused(slot_idx, mem);
            return Err(SyscallStatus::InvalidArgument);
        }

        Ok(mmio_base_va)
    }

    /// Allocate a single zeroed 4 KiB `FrameState::DmaPinned` frame, charge
    /// `DomainPolicy.max_memory_frames`, reserve a non-overlapping Ring-3 VA,
    /// attach it as `RegionBacking::DmaPinned`, copy the canonical 32-byte
    /// [`DmaGrantInfo`] to `user_out_ptr` via `PHYS_MAP_BASE`, and return `iova.0`.
    pub fn alloc_dma_page(
        &mut self,
        owner: (ProcessId, Epoch, PciBdf),
        dma: (u64, DmaPerm),
        user_buf: (u64, usize),
        mem: &mut ProcessMemory<X86PublishedRoot>,
        domains: &mut DomainTable,
        hw: (&mut X86PageMapper, &FrameAllocator, &mut DeferredIoReclaim),
    ) -> Result<u64, SyscallStatus> {
        let (pid, epoch, bdf) = owner;
        let (num_pages, perm) = dma;
        let (user_out_ptr, user_out_cap) = user_buf;
        let (mapper, frame_alloc, deferred_io) = hw;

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
        if Self::dma_count_for_bdf(mem, bdf) >= MAX_IO_DMA_PAGES_PER_PROC {
            self.release_slot_if_unused(slot_idx, mem);
            return Err(SyscallStatus::CapacityExceeded);
        }

        if validate_io_user_write(mem, mapper, user_out_ptr, DMA_GRANT_INFO_WIRE_SIZE).is_err() {
            self.release_slot_if_unused(slot_idx, mem);
            return Err(SyscallStatus::InvalidArgument);
        }

        let region_limit = MAX_REGIONS.min(mem.max_regions() as usize);
        if mem.region_count() >= region_limit {
            self.release_slot_if_unused(slot_idx, mem);
            return Err(SyscallStatus::CapacityExceeded);
        }
        let Some(range) = mem.reserve_non_overlapping(FRAME_SIZE) else {
            self.release_slot_if_unused(slot_idx, mem);
            return Err(SyscallStatus::OutOfMemory);
        };

        let dom = mem.domain;
        let needed_pt = mapper.pt_frames_for_published_page(&mem.space.root, range.start);
        let Some(pre_charge) = 1u32.checked_add(needed_pt) else {
            self.release_slot_if_unused(slot_idx, mem);
            return Err(SyscallStatus::OutOfMemory);
        };
        if let Err(err) = domains.charge_frames(dom, pre_charge) {
            self.release_slot_if_unused(slot_idx, mem);
            return Err(err.to_syscall_status());
        }

        let Some(frame) = frame_alloc.alloc_frame_from(crate::arch::core_id(), FrameState::DmaPinned)
        else {
            domains.credit_frames(dom, pre_charge);
            self.release_slot_if_unused(slot_idx, mem);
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
            self.release_slot_if_unused(slot_idx, mem);
            return Err(SyscallStatus::OutOfMemory);
        }

        let mut chain = OwnedFrameChain::empty(FrameState::DmaPinned);
        frame_alloc.link_frame_chain(&mut chain, frame, pid.get() as u32);

        let pt_before = mapper.published_root_frame_count(&mem.space.root);
        let map_ok = mapper.zero_frame(frame_id).is_ok()
            && mapper
                .map_published_page(
                    &mut mem.space.root,
                    range.start,
                    frame_id,
                    Protection::ReadWrite,
                    CacheMode::WriteBack,
                )
                .is_ok();
        let pt_after = mapper.published_root_frame_count(&mem.space.root);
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
            self.release_slot_if_unused(slot_idx, mem);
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
                if let Ok(Some((pcid, ever))) =
                    mapper.unmap_published_range_deferred(&mut mem.space.root, range)
                {
                    deferred_io.push_shootdown(pcid, ever);
                }
                if let Some(mut c) = returned_region.take_frames() {
                    let pages = c.len();
                    frame_alloc.transition_frame_chain_state(
                        &mut c,
                        FrameState::DmaPinned,
                        FrameState::UserRam,
                    );
                    mem.record_credited_frames(pages);
                    deferred_io.push_dma_chain(dom, c);
                }
                self.release_slot_if_unused(slot_idx, mem);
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
        let copy_ok = info.encode_to_slice(&mut wire).is_ok()
            && validate_io_user_write(mem, mapper, user_out_ptr, DMA_GRANT_INFO_WIRE_SIZE)
                .is_ok_and(|slice| uaccess::copy_to_validated(&slice, &wire).is_ok());
        if !copy_ok {
            if let Ok(Some((pcid, ever))) =
                mapper.unmap_published_range_deferred(&mut mem.space.root, range)
            {
                deferred_io.push_shootdown(pcid, ever);
            }
            if let Some(mut detached) = mem.detach_region(region_id)
                && let Some(mut c) = detached.take_frames()
            {
                let pages = c.len();
                frame_alloc.transition_frame_chain_state(
                    &mut c,
                    FrameState::DmaPinned,
                    FrameState::UserRam,
                );
                mem.record_credited_frames(pages);
                deferred_io.push_dma_chain(dom, c);
            }
            self.release_slot_if_unused(slot_idx, mem);
            return Err(SyscallStatus::InvalidArgument);
        }

        Ok(iova.0)
    }

    /// Free one explicitly identified `DmaPinned` region (`cap_invoke::IO_FREE_DMA = 0x12`),
    /// detaching both `ProcessMemory.regions[id]` and `AddressSpace.mapped_ranges`
    /// and deferring the targeted TLB shootdown + physical free into `deferred_io`
    /// strictly OUTSIDE `KERNEL_STATE` (`SIMPLIFY-1` / `QA-017`).
    pub fn free_dma_region(
        &mut self,
        owner: (ProcessId, Epoch, PciBdf),
        region_id_raw: u64,
        mem: &mut ProcessMemory<X86PublishedRoot>,
        hw: (&mut X86PageMapper, &FrameAllocator, &mut DeferredIoReclaim),
    ) -> Result<(), SyscallStatus> {
        let (pid, epoch, bdf) = owner;
        let (mapper, frame_alloc, deferred_io) = hw;
        let Ok(id_u16) = u16::try_from(region_id_raw) else {
            return Err(SyscallStatus::InvalidArgument);
        };
        let region_id = RegionId(id_u16);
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

        if let Ok(Some((pcid, ever))) =
            mapper.unmap_published_range_deferred(&mut mem.space.root, pages)
        {
            deferred_io.push_shootdown(pcid, ever);
        }
        if chain.state() == FrameState::DmaPinned {
            frame_alloc.transition_frame_chain_state(
                &mut chain,
                FrameState::DmaPinned,
                FrameState::UserRam,
            );
        }
        let chain_pages = chain.len();
        // Decrement `mem.charged_frames` now because `chain` moved out of `mem` into `deferred_io`;
        // `DomainTable::credit_frames` runs strictly AFTER physical free outside `KERNEL_STATE`.
        mem.record_credited_frames(chain_pages);
        deferred_io.push_dma_chain(dom, chain);

        for slot_idx in 0..MAX_IO_TRACKED_DEVICES {
            if let Some(rec) = self.owners[slot_idx]
                && rec.bdf == bdf
                && rec.pid == pid
                && rec.epoch == epoch
            {
                self.release_slot_if_unused(slot_idx, mem);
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

    /// Synchronously halt hardware DMA & reset `bdf`, detaching its ownership
    /// slot from [`IoResourceTracker`] and returning an [`IoResetRecord`] so
    /// either `Ring0MemReclaimer::reclaim_mem` (Scenario A: process teardown)
    /// or `flush_pending_io_unpins` (Scenario B: live-process cap revocation)
    /// can safely unpin & reclaim all `MmioBar`/`DmaPinned` regions.
    pub fn halt_and_detach_by_bdf(&mut self, bdf: PciBdf) -> Option<IoResetRecord> {
        let Some(slot_idx) = self
            .owners
            .iter()
            .position(|s| matches!(s, Some(r) if r.bdf == bdf))
        else {
            if pci::virtio_blk_device().is_some_and(|d| d.bdf() == bdf) {
                let _ = pci::reset_virtio_blk_device(false);
            }
            return None;
        };
        let rec = self.owners[slot_idx].take()?;
        let reset_ok = if pci::virtio_blk_device().is_some_and(|d| d.bdf() == rec.bdf) {
            pci::reset_virtio_blk_device(false)
        } else {
            true
        };
        if !reset_ok {
            crate::serial_println!(
                "[IO] WARNING: VirtIO-blk reset failed for pid={} epoch={}; quarantining DMA frames",
                rec.pid.get(),
                rec.epoch.get(),
            );
        }
        Some(IoResetRecord {
            bdf: rec.bdf,
            pid: rec.pid,
            epoch: rec.epoch,
            reset_ok,
        })
    }

    /// Synchronously halt hardware DMA & detach every device owned by `(pid, epoch)`.
    pub fn halt_and_detach_for_process(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        out: &mut [Option<IoResetRecord>; MAX_IO_TRACKED_DEVICES],
    ) -> usize {
        let mut count = 0usize;
        for slot in &mut self.owners {
            if matches!(slot, Some(r) if r.pid == pid && r.epoch == epoch)
                && let Some(rec) = slot.take()
            {
                let reset_ok = if pci::virtio_blk_device().is_some_and(|d| d.bdf() == rec.bdf) {
                    pci::reset_virtio_blk_device(false)
                } else {
                    true
                };
                if !reset_ok {
                    crate::serial_println!(
                        "[IO] WARNING: VirtIO-blk reset failed for pid={} epoch={}; quarantining DMA frames",
                        rec.pid.get(),
                        rec.epoch.get(),
                    );
                }
                if count < out.len() {
                    out[count] = Some(IoResetRecord {
                        bdf: rec.bdf,
                        pid: rec.pid,
                        epoch: rec.epoch,
                        reset_ok,
                    });
                    count += 1;
                }
            }
        }
        count
    }

    /// Scenario B (live-process revocation): detach & unmap all `MmioBar` and
    /// `DmaPinned` regions belonging to `rec.bdf` on a still-live `ProcessMemory`,
    /// deferring targeted TLB shootdowns + physical DMA frame reclamation into
    /// `deferred_io` so no shootdown IPI ever runs under `KERNEL_STATE` (`SIMPLIFY-1`).
    pub fn unpin_bdf_in_live_mem(
        rec: IoResetRecord,
        mem: &mut ProcessMemory<X86PublishedRoot>,
        hw: (&mut X86PageMapper, &FrameAllocator, &mut DeferredIoReclaim),
    ) {
        let (mapper, frame_alloc, deferred_io) = hw;
        let dom = mem.domain;
        let mut mmio_ids = [RegionId(0); MAX_REGIONS];
        let mut mmio_count = 0usize;
        let mut dma_ids = [RegionId(0); MAX_REGIONS];
        let mut dma_count = 0usize;

        for reg in mem.regions_iter() {
            match reg.backing {
                RegionBacking::MmioBar { bdf, .. }
                    if bdf == rec.bdf && mmio_count < mmio_ids.len() =>
                {
                    mmio_ids[mmio_count] = reg.id;
                    mmio_count += 1;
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
            if let Some(detached) = mem.detach_region(rid)
                && let Ok(Some((pcid, ever))) =
                    mapper.unmap_published_range_deferred(&mut mem.space.root, detached.pages)
            {
                deferred_io.push_shootdown(pcid, ever);
            }
        }

        for &rid in &dma_ids[..dma_count] {
            if let Some(mut detached) = mem.detach_region(rid) {
                if let Ok(Some((pcid, ever))) =
                    mapper.unmap_published_range_deferred(&mut mem.space.root, detached.pages)
                {
                    deferred_io.push_shootdown(pcid, ever);
                }
                if let Some(mut chain) = detached.take_frames() {
                    if rec.reset_ok {
                        let pages = chain.len();
                        if chain.state() == FrameState::DmaPinned {
                            frame_alloc.transition_frame_chain_state(
                                &mut chain,
                                FrameState::DmaPinned,
                                FrameState::UserRam,
                            );
                        }
                        mem.record_credited_frames(pages);
                        deferred_io.push_dma_chain(dom, chain);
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
    }

    /// Scenario A (process teardown): prepare every `DmaPinned` region inside
    /// a departing `ProcessMemory` BEFORE `halos_mem::reclaim_published_memory`
    /// destroys the root and frees `UserRam` chains.
    pub fn prepare_mem_for_teardown(
        mem: &mut ProcessMemory<X86PublishedRoot>,
        reset_outcomes: &mut [Option<IoResetRecord>],
        frame_alloc: &FrameAllocator,
    ) {
        let mut dma_ids = [RegionId(0); MAX_REGIONS];
        let mut dma_bdfs = [PciBdf::new(0, 0, 0, 0).unwrap(); MAX_REGIONS];
        let mut dma_count = 0usize;

        for reg in mem.regions_iter() {
            if let RegionBacking::DmaPinned { bdf, .. } = reg.backing
                && dma_count < dma_ids.len()
            {
                dma_ids[dma_count] = reg.id;
                dma_bdfs[dma_count] = bdf;
                dma_count += 1;
            }
        }

        for i in 0..dma_count {
            let rid = dma_ids[i];
            let bdf = dma_bdfs[i];
            let mut reset_ok = None;
            for rec in reset_outcomes.iter().flatten() {
                if rec.pid == mem.pid && rec.epoch == mem.epoch && rec.bdf == bdf {
                    reset_ok = Some(rec.reset_ok);
                    break;
                }
            }
            let ok = match reset_ok {
                Some(ok) => ok,
                None => {
                    if pci::virtio_blk_device().is_some_and(|d| d.bdf() == bdf) {
                        pci::reset_virtio_blk_device(false)
                    } else {
                        true
                    }
                }
            };
            if let Some(reg) = mem.find_region_mut(rid)
                && let Some(chain) = reg.frames_mut()
                && chain.state() == FrameState::DmaPinned
            {
                let dst_state = if ok {
                    FrameState::UserRam
                } else {
                    FrameState::VmmResetQuarantined
                };
                frame_alloc.transition_frame_chain_state(chain, FrameState::DmaPinned, dst_state);
            }
        }

        // Consume all reset records belonging to this torn-down process so
        // `flush_pending_io_unpins` skips it cleanly.
        for slot in reset_outcomes.iter_mut() {
            if matches!(slot, Some(r) if r.pid == mem.pid && r.epoch == mem.epoch) {
                *slot = None;
            }
        }
    }
}
