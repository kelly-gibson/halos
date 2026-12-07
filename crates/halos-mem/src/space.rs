//! Virtual address spaces, per-process memory roots, `O(1)` MAC-free
//! slot-capability region lookup, and deterministic `OwnedFrameChain` bulk
//! teardown (`HALOS-MEMORY-SPEC-v0_6_0.md §4.3–§4.4, §5.2, §7`).

use halos_abi::{
    CapSlot, Epoch, ExecModel, FRAME_SIZE, MAX_REGIONS, MemoryGrant, PageRange, ProcessId,
    Protection, RegionAttrs, RegionBacking, RegionId, ResumeContext, VirtAddr,
};
use halos_cap::{CSpace, CapError, DomainHandle, DomainTable};
use halos_kmem::{FrameAllocator, FrameState, align_up};

use crate::constructor::{
    FRAME_HEADER_BYTES, MAX_CAPTURED_FRAME_BYTES, decode_frame_header_bytes,
};
use crate::error::MemError;
use crate::mapper::{PageMapper, read_virt_bytes};
use crate::region::Region;

const _: () = {
    assert!(MAX_REGIONS.is_power_of_two());
};

/// Lowest legal user-space virtual address (null page `[0, FRAME_SIZE)` is forbidden).
pub const USER_VA_MIN: usize = halos_abi::USER_VA_MIN;

/// Exclusive upper bound of per-process persistent user-space virtual addresses
/// (`0x0000_7F80_0000_0000`, `PML4[0..255]`; reserves `PML4[255]` for Option B
/// `CorePollStack` and top canonical page as CVE-2012-0217 `SYSRETQ` guard).
#[cfg(target_pointer_width = "64")]
pub const USER_SPACE_VA_LIMIT: usize = halos_abi::USER_SPACE_VA_LIMIT;

/// Exclusive upper bound on 32-bit targets (fallback for non-64-bit host checks).
#[cfg(not(target_pointer_width = "64"))]
pub const USER_SPACE_VA_LIMIT: usize = 0x8000_0000;

/// Alias for [`USER_SPACE_VA_LIMIT`].
pub const USER_VA_LIMIT: usize = USER_SPACE_VA_LIMIT;

/// Default monotonic base cursor for constructor-synthesized regions (`HEAP`,
/// `GUARD`, `STACK`, `TLS`). Chosen above typical static ELF load addresses
/// while still overlap-checked against any fixed manifest segments.
pub const DEFAULT_SYNTH_VA_BASE: usize = 0x4000_0000;

/// Per-process virtual address space owning a top-level page table root and
/// supporting both fixed manifest placement and monotonic synthesized-region
/// placement (`HALOS-MEMORY §4.3`).
#[derive(Debug)]
pub struct AddressSpace<R> {
    pub root: R,
    next_base: usize,
    limit: usize,
    mapped_ranges: [Option<PageRange>; MAX_REGIONS],
    mapped_count: usize,
}

impl<R> AddressSpace<R> {
    /// Validate monotonic reservation bounds `[next_base, limit)`: both must be
    /// `FRAME_SIZE`-aligned and satisfy `USER_VA_MIN <= next_base <= limit <= USER_VA_LIMIT`.
    #[inline]
    pub fn validate_bounds(next_base: usize, limit: usize) -> Result<(), MemError> {
        if !next_base.is_multiple_of(FRAME_SIZE)
            || !limit.is_multiple_of(FRAME_SIZE)
            || next_base < USER_VA_MIN
            || next_base > limit
            || limit > USER_VA_LIMIT
        {
            return Err(MemError::InvalidAddressSpaceBounds);
        }
        Ok(())
    }

    /// Construct an [`AddressSpace`] with explicit monotonic reservation bounds
    /// `[next_base, limit)`.
    pub fn new(root: R, next_base: usize, limit: usize) -> Result<Self, MemError> {
        Self::validate_bounds(next_base, limit)?;
        Ok(Self {
            root,
            next_base,
            limit,
            mapped_ranges: [None; MAX_REGIONS],
            mapped_count: 0,
        })
    }

    /// Construct an [`AddressSpace`] using the default canonical user-space
    /// window (`[DEFAULT_SYNTH_VA_BASE, USER_VA_LIMIT)`).
    #[inline]
    pub const fn with_defaults(root: R) -> Self {
        Self {
            root,
            next_base: DEFAULT_SYNTH_VA_BASE,
            limit: USER_VA_LIMIT,
            mapped_ranges: [None; MAX_REGIONS],
            mapped_count: 0,
        }
    }

    /// Current monotonic cursor for synthesized region placement.
    #[inline]
    pub const fn next_base(&self) -> usize {
        self.next_base
    }

    /// Exclusive virtual address limit for this address space.
    #[inline]
    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// Number of tracked mapped ranges recorded in this address space.
    #[inline]
    pub const fn mapped_count(&self) -> usize {
        self.mapped_count
    }

    /// Fixed-capacity slice of tracked mapped ranges.
    #[inline]
    pub const fn mapped_ranges(&self) -> &[Option<PageRange>; MAX_REGIONS] {
        &self.mapped_ranges
    }

    /// Consume this [`AddressSpace`] and return its inner page-table root.
    #[inline]
    pub fn into_root(self) -> R {
        self.root
    }

    /// Record a validated non-overlapping mapped (or guard) [`PageRange`],
    /// reusing any vacant `None` slot left by [`Self::remove_range`].
    pub fn record_range(&mut self, range: PageRange) -> Result<(), MemError> {
        if range.len == 0
            || !range.start.is_page_aligned()
            || !range.len.is_multiple_of(FRAME_SIZE)
        {
            return Err(MemError::UnalignedAddress(range.start));
        }
        let start = range.start.as_usize();
        let end = start
            .checked_add(range.len)
            .ok_or(MemError::AddressOverflow)?;
        if start < USER_VA_MIN || end > USER_VA_LIMIT {
            return Err(MemError::InvalidVirtualAddress(start as u64));
        }
        let mut free_idx: Option<usize> = None;
        for (idx, slot) in self.mapped_ranges.iter().enumerate() {
            match slot {
                Some(existing) => {
                    if existing.overlaps(range) {
                        return Err(MemError::AlreadyMapped(range.start));
                    }
                }
                None => {
                    if free_idx.is_none() {
                        free_idx = Some(idx);
                    }
                }
            }
        }
        let idx = free_idx.ok_or(MemError::AddressSpaceRegionsFull)?;
        self.mapped_ranges[idx] = Some(range);
        self.mapped_count += 1;
        Ok(())
    }

    /// Remove the exact recorded [`PageRange`] from `mapped_ranges`, making
    /// its slot immediately available for reuse.
    pub fn remove_range(&mut self, range: PageRange) -> bool {
        for slot in &mut self.mapped_ranges {
            if *slot == Some(range) {
                *slot = None;
                self.mapped_count -= 1;
                return true;
            }
        }
        false
    }

    /// Reserve a contiguous, page-aligned virtual run of at least `size` bytes
    /// from the monotonic cursor, advancing past any overlapping fixed manifest
    /// segments in `existing` or `self.mapped_ranges`.
    pub fn reserve_non_overlapping(
        &mut self,
        size: usize,
        existing: &[Option<Region>; MAX_REGIONS],
    ) -> Option<PageRange> {
        if size == 0 {
            return None;
        }
        let aligned_size = align_up(size, FRAME_SIZE)?;
        let mut candidate = align_up(self.next_base, FRAME_SIZE)?;

        for _ in 0..=(MAX_REGIONS * 2) {
            let end = candidate.checked_add(aligned_size)?;
            if end > self.limit {
                return None;
            }
            let cand = PageRange::new(VirtAddr(candidate), aligned_size)?;

            let mut max_conflict_end: Option<usize> = None;

            for reg in existing.iter().flatten() {
                if reg.pages.overlaps(cand) {
                    let r_end = reg.pages.end().as_usize();
                    max_conflict_end = Some(match max_conflict_end {
                        Some(prev) => prev.max(r_end),
                        None => r_end,
                    });
                }
            }

            for tracked in self.mapped_ranges.iter().flatten() {
                if tracked.overlaps(cand) {
                    let r_end = tracked.end().as_usize();
                    max_conflict_end = Some(match max_conflict_end {
                        Some(prev) => prev.max(r_end),
                        None => r_end,
                    });
                }
            }

            match max_conflict_end {
                Some(conflict_end) => {
                    let next_cand = align_up(conflict_end, FRAME_SIZE)?;
                    if next_cand <= candidate {
                        return None;
                    }
                    candidate = next_cand;
                }
                None => {
                    self.next_base = end;
                    return Some(cand);
                }
            }
        }

        None
    }
}

/// Per-process memory lifecycle root held in [`ProcessMemoryTable`], keyed by
/// `(ProcessId, Epoch)` (`HALOS-MEMORY §4.8`).
#[derive(Debug)]
pub struct ProcessMemory<R> {
    pub pid: ProcessId,
    pub epoch: Epoch,
    /// Authoritative failure domain owning this process's physical frame budget.
    pub domain: DomainHandle,
    pub space: AddressSpace<R>,
    /// Virtual range of the synthesized `HEAP`/arena region.
    pub heap_range: PageRange,
    /// Initial bump-allocator start address inside `heap_range`.
    pub heap_bump_start: usize,
    pub exec: ExecModel,
    pub resume: ResumeContext,
    /// Kernel-authoritative root continuation frame byte size (`Some(size)` for
    /// stackless processes, `None` for stackful processes).
    pub root_frame_size: Option<u32>,
    /// Per-process region budget from `ResourceBudget.max_regions` (`<= MAX_REGIONS`).
    pub max_regions: u32,
    /// Total active physical frames (UserRam + PageTable + DmaPinned) currently
    /// charged against `self.domain` in `DomainTable`.
    pub(crate) charged_frames: u32,
    pub(crate) regions: [Option<Region>; MAX_REGIONS],
    pub(crate) region_count: usize,
}

impl<R> ProcessMemory<R> {
    /// Number of active regions in this process's region table.
    #[inline]
    pub const fn region_count(&self) -> usize {
        self.region_count
    }

    /// Configured per-process region ceiling (`<= MAX_REGIONS`).
    #[inline]
    pub const fn max_regions(&self) -> u32 {
        self.max_regions
    }

    /// Active physical frames currently charged to `self.domain` for this process.
    #[inline]
    pub const fn charged_frames(&self) -> u32 {
        self.charged_frames
    }

    /// Record additional physical frames charged to `self.domain` (e.g., runtime
    /// `DmaPinned` frames or new intermediate page-table frames).
    #[inline]
    pub fn record_charged_frames(&mut self, count: u32) {
        self.charged_frames = self.charged_frames.saturating_add(count);
    }

    /// Record physical frames credited back to `self.domain` prior to full
    /// process teardown.
    #[inline]
    pub fn record_credited_frames(&mut self, count: u32) {
        self.charged_frames = self.charged_frames.saturating_sub(count);
    }

    /// Direct read-only view of the fixed-capacity region table.
    #[inline]
    pub const fn regions(&self) -> &[Option<Region>; MAX_REGIONS] {
        &self.regions
    }

    /// Iterate over all active [`Region`] descriptors in table order.
    #[inline]
    pub fn regions_iter(&self) -> impl Iterator<Item = &Region> {
        self.regions.iter().flatten()
    }

    /// Mutable iterator over active [`Region`] descriptors (e.g., to unpin
    /// `DmaPinned` / `IoQueuePool` chains prior to teardown).
    #[inline]
    pub fn regions_iter_mut(&mut self) -> impl Iterator<Item = &mut Region> {
        self.regions.iter_mut().flatten()
    }

    /// Reserve a non-overlapping page-aligned virtual range inside this
    /// process's synthesized VA window without colliding with any existing region.
    #[inline]
    pub fn reserve_non_overlapping(&mut self, len: usize) -> Option<PageRange> {
        self.space.reserve_non_overlapping(len, &self.regions)
    }

    /// Attach a runtime region (`MmioBar`, `DmaPinned`, `IoQueuePool`, or
    /// `TopologyState`) into `ProcessMemory.regions`, enforcing `self.max_regions`
    /// and reusing any vacant `None` slot left by [`Self::detach_region`]
    /// (`HALOS-MEMORY §4.4`).
    ///
    /// On error, returns the unconsumed [`Region`] (with its linear
    /// [`halos_kmem::OwnedFrameChain`] intact) so callers never leak frames.
    pub fn attach_region(&mut self, mut region: Region) -> Result<RegionId, (MemError, Region)> {
        let limit = MAX_REGIONS.min(self.max_regions as usize);
        if self.region_count >= limit {
            return Err((MemError::RegionLimitExceeded, region));
        }
        let Some(slot_idx) = self.regions.iter().position(|r| r.is_none()) else {
            return Err((MemError::RegionLimitExceeded, region));
        };
        if let Err(err) = self.space.record_range(region.pages) {
            return Err((err, region));
        }
        let id = RegionId(slot_idx as u16);
        region.id = id;
        region.epoch = self.epoch;
        self.regions[slot_idx] = Some(region);
        self.region_count += 1;
        Ok(id)
    }

    /// Detach a region by [`RegionId`], removing BOTH `regions[id]` AND its
    /// exact entry from `space.mapped_ranges` so vacant slots can be reused
    /// indefinitely without append-only exhaustion.
    ///
    /// Note: callers that charged the detached region's frames against
    /// `DomainTable` must symmetrically credit `DomainTable::credit_frames` AND
    /// call [`Self::record_credited_frames`] when reclaiming those frames.
    pub fn detach_region(&mut self, id: RegionId) -> Option<Region> {
        if !id.is_valid() {
            return None;
        }
        let idx = core::hint::black_box(id.index() & (MAX_REGIONS - 1));
        if !self.regions[idx].as_ref().is_some_and(|r| r.id == id) {
            return None;
        }
        let region = self.regions[idx].take()?;
        self.region_count -= 1;
        let _ = self.space.remove_range(region.pages);
        Some(region)
    }

    /// Constant-time `O(1)` direct region-table probe by [`RegionId`] with
    /// Spectre v1 index-clamping barrier (`HALOS-MEMORY §2, §4.4`, `QA-002`).
    #[inline]
    pub fn find_region(&self, id: RegionId) -> Option<&Region> {
        if !id.is_valid() {
            return None;
        }
        let idx = core::hint::black_box(id.index() & (MAX_REGIONS - 1));
        self.regions[idx].as_ref().filter(|r| r.id == id)
    }

    /// Mutable `O(1)` region lookup by [`RegionId`].
    #[inline]
    pub fn find_region_mut(&mut self, id: RegionId) -> Option<&mut Region> {
        if !id.is_valid() {
            return None;
        }
        let idx = core::hint::black_box(id.index() & (MAX_REGIONS - 1));
        self.regions[idx].as_mut().filter(|r| r.id == id)
    }

    /// Alias for [`ProcessMemory::find_region`].
    #[inline]
    pub fn region(&self, id: RegionId) -> Option<&Region> {
        self.find_region(id)
    }

    /// Capture the live stackless continuation `Frame` (`FrameHeader` + hoisted
    /// body bytes) from this process's synthesized `HEAP` region into `out`.
    pub fn capture_frame<M: PageMapper<Root = R>>(
        &self,
        mapper: &M,
        out: &mut [u8],
    ) -> Result<usize, MemError> {
        let ExecModel::Stackless { frame } = self.exec else {
            return Err(MemError::InvalidRootFrame);
        };
        let expected_u32 = self.root_frame_size.ok_or(MemError::InvalidRootFrame)?;
        let expected = expected_u32 as usize;
        if !(FRAME_HEADER_BYTES..=MAX_CAPTURED_FRAME_BYTES).contains(&expected) {
            return Err(MemError::InvalidRootFrame);
        }
        let frame_end = frame
            .offset
            .checked_add(expected)
            .ok_or(MemError::AddressOverflow)?;
        if frame_end > self.heap_range.len {
            return Err(MemError::InvalidRootFrame);
        }
        if out.len() < expected {
            return Err(MemError::FrameBufferTooSmall);
        }
        let frame_va = self
            .heap_range
            .start
            .as_usize()
            .checked_add(frame.offset)
            .ok_or(MemError::AddressOverflow)? as u64;

        let mut header_raw = [0u8; FRAME_HEADER_BYTES];
        read_virt_bytes(mapper, &self.space.root, frame_va, &mut header_raw)?;
        let header = decode_frame_header_bytes(&header_raw);
        if header.size != expected_u32 {
            return Err(MemError::InvalidRootFrame);
        }

        read_virt_bytes(mapper, &self.space.root, frame_va, &mut out[..expected])?;
        Ok(expected)
    }

    /// Locate the first region carrying all attribute bits in `attr`.
    pub fn find_region_with_attr(&self, attr: RegionAttrs) -> Option<&Region> {
        self.regions_iter().find(|r| r.attrs.contains(attr))
    }

    /// Synthesized `HEAP`/arena region of this process.
    #[inline]
    pub fn heap_region(&self) -> Option<&Region> {
        self.find_region_with_attr(RegionAttrs::HEAP)
    }

    /// Synthesized `STACK` region (present iff `ExecModel::Stackful`).
    #[inline]
    pub fn stack_region(&self) -> Option<&Region> {
        self.find_region_with_attr(RegionAttrs::STACK)
    }

    /// Synthesized `GUARD` region (present iff `ExecModel::Stackful`).
    #[inline]
    pub fn guard_region(&self) -> Option<&Region> {
        self.find_region_with_attr(RegionAttrs::GUARD)
    }

    /// Synthesized `TLS` region, if the manifest carried a `TlsTemplate`.
    #[inline]
    pub fn tls_region(&self) -> Option<&Region> {
        self.find_region_with_attr(RegionAttrs::TLS)
    }

    /// Constant-time `O(1)` MAC-free memory capability validation by `CapSlot`
    /// index against the process's authoritative [`CSpace`] and live
    /// [`DomainTable`] (`HALOS-MEMORY §5.2, §5.4`).
    ///
    /// Probes `regions[region.index()]` in `O(1)`, rejects unmapped `GUARD`
    /// regions (`Protection::None` / `RegionBacking::Guard`), verifies full
    /// 64-bit `Epoch` equality, `DomainTable::is_live(grant_domain)`, and
    /// `required.is_subset_of(grant.rights)` + `required.is_subset_of(region.prot)`.
    pub fn validate_memory_cap(
        &self,
        cspace: &CSpace,
        domains: &DomainTable,
        slot: CapSlot,
        region: RegionId,
        required: Protection,
    ) -> Result<MemoryGrant, MemError> {
        if required == Protection::None {
            return Err(MemError::InvalidProtection);
        }
        let reg = self
            .find_region(region)
            .ok_or(MemError::RegionNotFound(region))?;
        if reg.is_guard() {
            return Err(MemError::GuardRegionAccess(region));
        }
        let grant =
            cspace.validate_memory(domains, slot, self.pid, region, reg.epoch, required)?;
        if !required.is_subset_of(reg.prot) {
            return Err(MemError::Cap(CapError::InsufficientRights));
        }
        Ok(grant)
    }
}

/// Internal slot in [`ProcessMemoryTable`], retaining the monotonic next epoch
/// for a `ProcessId` across teardown and restart cycles.
#[derive(Debug)]
struct ProcessSlot<R> {
    pid: Option<ProcessId>,
    next_epoch: Epoch,
    live: Option<ProcessMemory<R>>,
}

impl<R> ProcessSlot<R> {
    const fn empty() -> Self {
        Self {
            pid: None,
            next_epoch: Epoch::INITIAL,
            live: None,
        }
    }
}

/// Fixed-capacity kernel table of live process address spaces keyed by
/// `(ProcessId, Epoch)` (`HALOS-MEMORY §4.8, §7`).
#[derive(Debug)]
pub struct ProcessMemoryTable<R, const MAX_PROCS: usize> {
    slots: [ProcessSlot<R>; MAX_PROCS],
    live_count: usize,
}

impl<R, const MAX_PROCS: usize> Default for ProcessMemoryTable<R, MAX_PROCS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R, const MAX_PROCS: usize> ProcessMemoryTable<R, MAX_PROCS> {
    /// Create an empty [`ProcessMemoryTable`].
    pub const fn new() -> Self {
        Self {
            slots: [const { ProcessSlot::empty() }; MAX_PROCS],
            live_count: 0,
        }
    }

    /// Number of currently live committed processes.
    #[inline]
    pub const fn live_count(&self) -> usize {
        self.live_count
    }

    /// Static slot capacity of this table.
    #[inline]
    pub const fn capacity() -> usize {
        MAX_PROCS
    }

    /// Verify that `(pid, epoch)` can legally be committed into this table.
    pub fn can_commit(&self, pid: ProcessId, epoch: Epoch) -> Result<(), MemError> {
        let mut free_slot = false;
        for slot in &self.slots {
            if slot.pid == Some(pid) {
                if slot.live.is_some() {
                    return Err(MemError::ProcessAlreadyExists(pid));
                }
                if epoch < slot.next_epoch {
                    return Err(MemError::StaleEpoch {
                        expected_min: slot.next_epoch,
                        found: epoch,
                    });
                }
                return Ok(());
            }
            if slot.pid.is_none() {
                free_slot = true;
            }
        }
        if free_slot {
            Ok(())
        } else {
            Err(MemError::ProcessTableFull)
        }
    }

    /// Atomically commit a fully constructed [`ProcessMemory`] into the table.
    pub(crate) fn commit(&mut self, mem: &mut Option<ProcessMemory<R>>) -> Result<(), MemError> {
        let Some(ref pm) = *mem else {
            return Err(MemError::InvalidAddressSpaceBounds);
        };
        let pid = pm.pid;
        let epoch = pm.epoch;
        let mut free_idx: Option<usize> = None;

        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.pid == Some(pid) {
                if slot.live.is_some() {
                    return Err(MemError::ProcessAlreadyExists(pid));
                }
                if epoch < slot.next_epoch {
                    return Err(MemError::StaleEpoch {
                        expected_min: slot.next_epoch,
                        found: epoch,
                    });
                }
                slot.next_epoch = epoch;
                slot.live = mem.take();
                self.live_count += 1;
                return Ok(());
            }
            if slot.pid.is_none() && free_idx.is_none() {
                free_idx = Some(idx);
            }
        }

        match free_idx {
            Some(idx) => {
                self.slots[idx] = ProcessSlot {
                    pid: Some(pid),
                    next_epoch: epoch,
                    live: mem.take(),
                };
                self.live_count += 1;
                Ok(())
            }
            None => Err(MemError::ProcessTableFull),
        }
    }

    /// Look up a live [`ProcessMemory`] by exact `(pid, epoch)` pair.
    pub fn get(&self, pid: ProcessId, epoch: Epoch) -> Option<&ProcessMemory<R>> {
        self.slots
            .iter()
            .find(|s| s.pid == Some(pid))
            .and_then(|s| s.live.as_ref())
            .filter(|m| m.epoch == epoch)
    }

    /// Mutably look up a live [`ProcessMemory`] by exact `(pid, epoch)` pair.
    pub fn get_mut(&mut self, pid: ProcessId, epoch: Epoch) -> Option<&mut ProcessMemory<R>> {
        self.slots
            .iter_mut()
            .find(|s| s.pid == Some(pid))
            .and_then(|s| s.live.as_mut())
            .filter(|m| m.epoch == epoch)
    }

    /// Look up the currently live [`ProcessMemory`] for `pid`, regardless of epoch.
    pub fn get_by_pid(&self, pid: ProcessId) -> Option<&ProcessMemory<R>> {
        self.slots
            .iter()
            .find(|s| s.pid == Some(pid))
            .and_then(|s| s.live.as_ref())
    }

    /// Return the minimum valid next [`Epoch`] recorded for `pid` (if known).
    pub fn next_epoch(&self, pid: ProcessId) -> Option<Epoch> {
        self.slots
            .iter()
            .find(|s| s.pid == Some(pid))
            .map(|s| s.next_epoch)
    }

    /// Deterministic single-pass bulk teardown using linear [`halos_kmem::OwnedFrameChain`]
    /// reclamation (`HALOS-MEMORY §7`), crediting all reclaimed frames back to
    /// `domains`.
    ///
    /// - Skips `RegionBacking::Guard` (unmapped, 0 frames).
    /// - Unmaps `RegionBacking::MmioBar` and `RegionBacking::TopologyState` PTEs
    ///   **without** freeing physical frames (`TopologyState` frames are permanent
    ///   `FrameState::KernelStatic`).
    /// - Unmaps and frees `RegionBacking::Ram` (and unpinned `DmaPinned` / `IoQueuePool`)
    ///   chains via [`FrameAllocator::free_frame_chain`].
    pub fn destroy_process<M: PageMapper<Root = R>>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
        domains: &mut DomainTable,
    ) -> Result<Epoch, MemError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.pid == Some(pid))
            .ok_or(MemError::ProcessNotFound(pid))?;

        let live_epoch = slot
            .live
            .as_ref()
            .ok_or(MemError::ProcessNotFound(pid))?
            .epoch;
        if live_epoch != epoch {
            return Err(MemError::EpochMismatch {
                expected: live_epoch,
                found: epoch,
            });
        }

        let next_epoch = epoch.checked_next().ok_or(MemError::EpochExhausted)?;

        let mem = slot.live.take().ok_or(MemError::ProcessNotFound(pid))?;
        slot.next_epoch = next_epoch;
        self.live_count -= 1;

        reclaim_process_memory(mem, mapper, frame_alloc, domains);
        Ok(next_epoch)
    }

    /// Defense-in-depth rollback helper: unpublish `(pid, epoch)`, unmap and
    /// reclaim all frames linearly, credit `domains`, and destroy the page-table
    /// root **without** bumping `slot.next_epoch`.
    pub fn abort_commit<M: PageMapper<Root = R>>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
        domains: &mut DomainTable,
    ) -> Result<(), MemError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.pid == Some(pid))
            .ok_or(MemError::ProcessNotFound(pid))?;

        let live_epoch = slot
            .live
            .as_ref()
            .ok_or(MemError::ProcessNotFound(pid))?
            .epoch;
        if live_epoch != epoch {
            return Err(MemError::EpochMismatch {
                expected: live_epoch,
                found: epoch,
            });
        }

        let mem = slot.live.take().ok_or(MemError::ProcessNotFound(pid))?;
        self.live_count -= 1;

        reclaim_process_memory(mem, mapper, frame_alloc, domains);
        Ok(())
    }
}

pub(crate) fn reclaim_process_memory<R, M: PageMapper<Root = R>>(
    mut mem: ProcessMemory<R>,
    mapper: &mut M,
    frame_alloc: &FrameAllocator,
    domains: &mut DomainTable,
) {
    let domain = mem.domain;
    let charged = mem.charged_frames;
    for i in 0..MAX_REGIONS {
        if let Some(mut region) = mem.regions[i].take() {
            if region.is_guard() {
                continue;
            }
            let page_count = region.pages.page_count();
            let base = region.pages.start.as_usize();
            for p in 0..page_count {
                let virt = VirtAddr(base + p * FRAME_SIZE);
                let _ = mapper.unmap_page(&mut mem.space.root, virt);
            }
            match region.backing {
                RegionBacking::Ram => {
                    if let Some(chain) = region.take_frames() {
                        frame_alloc.free_frame_chain(chain, FrameState::UserRam);
                    }
                }
                RegionBacking::DmaPinned { .. } => {
                    // Caller must unmap SLPT + flush IOTLB + transition DmaPinned -> UserRam
                    // (or VmmResetQuarantined on defective VMM reset failure) first!
                    if let Some(chain) = region.take_frames() {
                        if chain.state() == FrameState::VmmResetQuarantined {
                            let _ = chain.leak_quarantined();
                        } else {
                            frame_alloc.free_frame_chain(chain, FrameState::UserRam);
                        }
                    }
                }
                RegionBacking::IoQueuePool { .. } => {
                    if let Some(chain) = region.take_frames() {
                        if chain.state() == FrameState::VmmResetQuarantined {
                            let _ = chain.leak_quarantined();
                        } else {
                            frame_alloc.free_frame_chain(chain, FrameState::UserRam);
                        }
                    }
                }
                RegionBacking::Guard
                | RegionBacking::MmioBar { .. }
                | RegionBacking::TopologyState => {
                    // Never free MMIO BARs, unmapped Guards, or permanent KernelStatic TopologyState!
                }
            }
        }
    }
    mem.region_count = 0;
    mem.charged_frames = 0;
    mapper.destroy_root(mem.space.into_root());
    domains.credit_frames(domain, charged);
}
