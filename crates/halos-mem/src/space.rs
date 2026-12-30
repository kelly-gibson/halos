//! Virtual address spaces, per-process memory roots, `O(1)` MAC-free
//! slot-capability region lookup, and deterministic `OwnedFrameChain` bulk
//! teardown (`HALOS-MEMORY-SPEC-v0_6_0.md §4.3–§4.4, §5.2, §7`).

use halos_abi::{
    CAPTURED_FRAME_HEADER_SIZE, CapSlot, CapturedFrameHeader, Epoch, FRAME_SIZE, MAX_FRAME_BYTES,
    MAX_REGIONS, MemoryGrant, PageRange, ProcessId, Protection, RegionAttrs, RegionBacking,
    RegionId, VirtAddr,
};
use halos_cap::{CSpace, CapError, DomainHandle, DomainTable};
use halos_kmem::{FrameAllocator, FrameState, align_up};

use crate::error::MemError;
use crate::exec::{ExecState, FrameMeta};
use crate::mapper::{PageMapper, read_virt_bytes};
use crate::region::Region;
use crate::slice::{ActivePollStackFrames, ValidatedUserSlice, ValidatedUserSliceMut};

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
    /// `[next_base, limit)`. On invalid bounds, returns `Err((err, root))` so
    /// linear page-table roots are never leaked.
    pub fn new(root: R, next_base: usize, limit: usize) -> Result<Self, (MemError, R)> {
        if let Err(err) = Self::validate_bounds(next_base, limit) {
            return Err((err, root));
        }
        Ok(Self {
            root,
            next_base,
            limit,
            mapped_ranges: [None; MAX_REGIONS],
            mapped_count: 0,
        })
    }

    /// Construct an [`AddressSpace`] from bounds already verified by
    /// [`Self::validate_bounds`], avoiding intermediate `Result` stack copies.
    #[inline]
    pub(crate) const fn from_validated(root: R, next_base: usize, limit: usize) -> Self {
        Self {
            root,
            next_base,
            limit,
            mapped_ranges: [None; MAX_REGIONS],
            mapped_count: 0,
        }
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

    /// Copy tracked mapped ranges and count from another address space in-place
    /// without constructing an intermediate stack copy.
    #[inline]
    pub(crate) fn copy_mapped_ranges_from<R2>(&mut self, src: &AddressSpace<R2>) {
        for (dst, src_slot) in self.mapped_ranges.iter_mut().zip(src.mapped_ranges.iter()) {
            *dst = *src_slot;
        }
        self.mapped_count = src.mapped_count;
    }

    /// Consume this [`AddressSpace`] and return its inner page-table root.
    #[inline]
    pub fn into_root(self) -> R {
        self.root
    }

    /// Linearly convert the inner page-table root (`StagingRoot` → `PublishedRoot`),
    /// returning `Self` intact on error so callers can roll back without leaking
    /// frames (`QA-011`).
    pub fn map_root<R2>(
        self,
        f: impl FnOnce(R) -> Result<R2, (MemError, R)>,
    ) -> Result<AddressSpace<R2>, (MemError, Self)> {
        let Self {
            root,
            next_base,
            limit,
            mapped_ranges,
            mapped_count,
        } = self;
        match f(root) {
            Ok(new_root) => Ok(AddressSpace {
                root: new_root,
                next_base,
                limit,
                mapped_ranges,
                mapped_count,
            }),
            Err((err, old_root)) => Err((
                err,
                Self {
                    root: old_root,
                    next_base,
                    limit,
                    mapped_ranges,
                    mapped_count,
                },
            )),
        }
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

            if let Some(conflict_end) = max_conflict_end {
                let next_cand = align_up(conflict_end, FRAME_SIZE)?;
                if next_cand <= candidate {
                    return None;
                }
                candidate = next_cand;
            } else {
                self.next_base = end;
                return Some(cand);
            }
        }

        None
    }
}

/// Per-process memory lifecycle root embedded directly in single-root
/// `ProcessSlotState<ProcessMemory<R>, Ctx>` (`HALOS-MEMORY §4.8`, `QA-015`).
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
    /// Authoritative kernel execution state (`Stackful` or `Stackless(FrameMeta)`).
    pub exec: ExecState,
    /// Per-process region budget from `ResourceBudget.max_regions` (`<= MAX_REGIONS`).
    pub max_regions: u32,
    /// Total active physical frames (`UserRam` + `PageTable` + `DmaPinned`) currently
    /// charged against `self.domain` in `DomainTable`.
    pub(crate) charged_frames: u32,
    pub(crate) regions: [Option<Region>; MAX_REGIONS],
    pub(crate) region_count: usize,
}

impl<R> ProcessMemory<R> {
    /// Returns `true` iff this process uses the Option B stackless `CorePollStack` model.
    #[inline]
    pub const fn is_stackless(&self) -> bool {
        self.exec.is_stackless()
    }

    /// Returns `true` iff this process uses a persistent per-process stack.
    #[inline]
    pub const fn is_stackful(&self) -> bool {
        self.exec.is_stackful()
    }

    /// Borrow the stackless [`FrameMeta`], or `None` for stackful processes.
    #[inline]
    pub const fn frame_meta(&self) -> Option<&FrameMeta> {
        self.exec.frame_meta()
    }

    /// Mutably borrow the stackless [`FrameMeta`], or `None` for stackful processes.
    #[inline]
    pub const fn frame_meta_mut(&mut self) -> Option<&mut FrameMeta> {
        self.exec.frame_meta_mut()
    }

    /// Usable bump-allocator capacity in bytes (`heap_range.end() - heap_bump_start`).
    #[inline]
    pub const fn arena_capacity(&self) -> usize {
        self.heap_range
            .end()
            .as_usize()
            .saturating_sub(self.heap_bump_start)
    }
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
        let Some(slot_idx) = self.regions.iter().position(Option::is_none) else {
            return Err((MemError::RegionLimitExceeded, region));
        };
        let Ok(slot_u16) = u16::try_from(slot_idx) else {
            return Err((MemError::RegionLimitExceeded, region));
        };
        if let Err(err) = self.space.record_range(region.pages) {
            return Err((err, region));
        }
        let id = RegionId(slot_u16);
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
        if self.regions[idx].as_ref().is_none_or(|r| r.id != id) {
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

    /// Linearly convert the inner page-table root (`StagingRoot` → `PublishedRoot`),
    /// passing `Self` intact to `on_err` on failure so callers roll back without
    /// leaking frames or returning a 3 KiB error value (`QA-011`).
    pub fn map_root<R2>(
        self,
        f: impl FnOnce(R) -> Result<R2, (MemError, R)>,
        on_err: impl FnOnce(Self),
    ) -> Result<ProcessMemory<R2>, MemError> {
        let Self {
            pid,
            epoch,
            domain,
            space,
            heap_range,
            heap_bump_start,
            exec,
            max_regions,
            charged_frames,
            regions,
            region_count,
        } = self;
        match space.map_root(f) {
            Ok(new_space) => Ok(ProcessMemory {
                pid,
                epoch,
                domain,
                space: new_space,
                heap_range,
                heap_bump_start,
                exec,
                max_regions,
                charged_frames,
                regions,
                region_count,
            }),
            Err((err, old_space)) => {
                on_err(Self {
                    pid,
                    epoch,
                    domain,
                    space: old_space,
                    heap_range,
                    heap_bump_start,
                    exec,
                    max_regions,
                    charged_frames,
                    regions,
                    region_count,
                });
                Err(err)
            }
        }
    }

    /// Validate a read-only user virtual byte slice `[va, va + len)` against
    /// `self.regions` and `mapper.lookup_published` (persistent regions only).
    #[inline]
    pub fn validate_user_read<'space, M: PageMapper<PublishedRoot = R>>(
        &'space self,
        mapper: &M,
        va: VirtAddr,
        len: usize,
    ) -> Result<ValidatedUserSlice<'space>, MemError> {
        ValidatedUserSlice::validate(self, mapper, va, len)
    }

    /// Validate a read-only user virtual byte slice `[va, va + len)`, optionally
    /// accepting slices wholly within the active core-local Option B `CorePollStack`
    /// when `poll_stack.is_some() && self.is_stackless()` (`QA-018` §4).
    #[inline]
    pub fn validate_user_read_with_poll_stack<'space, M: PageMapper<PublishedRoot = R>>(
        &'space self,
        mapper: &M,
        va: VirtAddr,
        len: usize,
        poll_stack: Option<&ActivePollStackFrames>,
    ) -> Result<ValidatedUserSlice<'space>, MemError> {
        ValidatedUserSlice::validate_with_poll_stack(self, mapper, va, len, poll_stack)
    }

    /// Validate a writable user virtual byte slice `[va, va + len)` against
    /// `self.regions` and `mapper.lookup_published` (persistent regions only).
    #[inline]
    pub fn validate_user_write<'space, M: PageMapper<PublishedRoot = R>>(
        &'space self,
        mapper: &M,
        va: VirtAddr,
        len: usize,
    ) -> Result<ValidatedUserSliceMut<'space>, MemError> {
        ValidatedUserSliceMut::validate(self, mapper, va, len)
    }

    /// Validate a writable user virtual byte slice `[va, va + len)`, optionally
    /// accepting slices wholly within the active core-local Option B `CorePollStack`
    /// (which cannot be parked via `try_into_parked`, `QA-018` §4).
    #[inline]
    pub fn validate_user_write_with_poll_stack<'space, M: PageMapper<PublishedRoot = R>>(
        &'space self,
        mapper: &M,
        va: VirtAddr,
        len: usize,
        poll_stack: Option<&ActivePollStackFrames>,
    ) -> Result<ValidatedUserSliceMut<'space>, MemError> {
        ValidatedUserSliceMut::validate_with_poll_stack(self, mapper, va, len, poll_stack)
    }

    /// Simultaneously validate two disjoint writable user output slices
    /// (persistent regions only).
    pub fn validate_user_write_pair<'space, M: PageMapper<PublishedRoot = R>>(
        &'space self,
        mapper: &M,
        a: (VirtAddr, usize),
        b: (VirtAddr, usize),
    ) -> Result<(ValidatedUserSliceMut<'space>, ValidatedUserSliceMut<'space>), MemError> {
        self.validate_user_write_pair_with_poll_stack(mapper, a, b, None)
    }

    /// Simultaneously validate two disjoint writable user output slices,
    /// optionally allowing active `CorePollStack` slices (`QA-018` §4).
    pub fn validate_user_write_pair_with_poll_stack<'space, M: PageMapper<PublishedRoot = R>>(
        &'space self,
        mapper: &M,
        a: (VirtAddr, usize),
        b: (VirtAddr, usize),
        poll_stack: Option<&ActivePollStackFrames>,
    ) -> Result<(ValidatedUserSliceMut<'space>, ValidatedUserSliceMut<'space>), MemError> {
        let sa = self.validate_user_write_with_poll_stack(mapper, a.0, a.1, poll_stack)?;
        let sb = self.validate_user_write_with_poll_stack(mapper, b.0, b.1, poll_stack)?;
        if sa.overlaps(&sb) {
            return Err(MemError::OverlappingUserSlices);
        }
        Ok((sa, sb))
    }

    /// Capture the live stackless continuation frame from an explicit Ring-0
    /// authoritative [`FrameMeta`] (e.g., `LiveProcBody.exec` as the single
    /// runtime source of truth) into `out` as the canonical 56-byte
    /// [`CapturedFrameHeader`] followed by `frame_bytes` payload bytes read
    /// from `frame_va` (`EXEC-MODEL-SPEC §4.5`, `QA-018` §2).
    ///
    /// Performs **zero** reads of any user-space header; Ring 0 is the sole
    /// authority for `prior_epoch`, `resume_state`, `frame_bytes`, and `schema_hash`.
    /// Callers MUST additionally enforce `LivePhase::QuiescentAwait` via
    /// `halos_ipc::KernelRuntime::capture_frame`.
    pub fn capture_frame_with_meta<M: PageMapper<PublishedRoot = R>>(
        &self,
        meta: &FrameMeta,
        mapper: &M,
        out: &mut [u8],
    ) -> Result<usize, MemError> {
        let frame_bytes = meta.frame_bytes as usize;
        if frame_bytes == 0 || frame_bytes > MAX_FRAME_BYTES || !frame_bytes.is_multiple_of(8) {
            return Err(MemError::InvalidRootFrame);
        }
        let frame_va_usize = meta.frame_va.as_usize();
        let frame_end = frame_va_usize
            .checked_add(frame_bytes)
            .ok_or(MemError::AddressOverflow)?;
        if frame_va_usize < self.heap_range.start.as_usize()
            || frame_end > self.heap_range.end().as_usize()
        {
            return Err(MemError::InvalidRootFrame);
        }
        let total_len = CAPTURED_FRAME_HEADER_SIZE + frame_bytes;
        if out.len() < total_len {
            return Err(MemError::FrameBufferTooSmall);
        }

        let header = CapturedFrameHeader::new(
            self.epoch,
            meta.resume_state,
            meta.frame_bytes,
            meta.schema_hash,
        );
        if !header.is_valid() {
            return Err(MemError::InvalidRootFrame);
        }
        out[..CAPTURED_FRAME_HEADER_SIZE].copy_from_slice(&header.to_le_bytes());
        read_virt_bytes(
            mapper,
            &self.space.root,
            frame_va_usize as u64,
            &mut out[CAPTURED_FRAME_HEADER_SIZE..total_len],
        )?;
        Ok(total_len)
    }

    /// Capture the live stackless continuation frame using `self.exec` as the
    /// [`FrameMeta`] source (for standalone `halos-mem` callers without a
    /// surrounding `LiveProcBody`).
    pub fn capture_frame<M: PageMapper<PublishedRoot = R>>(
        &self,
        mapper: &M,
        out: &mut [u8],
    ) -> Result<usize, MemError> {
        let ExecState::Stackless(ref meta) = self.exec else {
            return Err(MemError::InvalidRootFrame);
        };
        self.capture_frame_with_meta(meta, mapper, out)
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

    /// Synthesized `STACK` region (present exclusively for `ExecFlavour::Stackful`
    /// processes; stackless processes execute on the per-CPU Option B `CorePollStack`).
    #[inline]
    pub fn stack_region(&self) -> Option<&Region> {
        self.find_region_with_attr(RegionAttrs::STACK)
    }

    /// Synthesized `GUARD` region (present exclusively for `ExecFlavour::Stackful`
    /// processes; stackless processes use `CorePollStack`'s lower/upper guard pages).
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

/// Deterministic single-barrier physical teardown for a live [`ProcessMemory<M::PublishedRoot>`]
/// WITHOUT crediting `DomainTable` yet (`HALOS-MEMORY §7`, `QA-011`, `QA-017` rule 2).
///
/// Designed for multi-core Ring-0 deferred shootdown: extract `ProcessMemory` under
/// `KERNEL_STATE`, drop `KERNEL_STATE`, run `reclaim_published_root_and_frames`
/// (fires `<= 1` batched targeted shootdown IPI + frees all PT and RAM frames),
/// and THEN briefly re-acquire `KERNEL_STATE` to call `domains.credit_frames(domain, charged)`.
pub fn reclaim_published_root_and_frames<M: PageMapper>(
    mut mem: ProcessMemory<M::PublishedRoot>,
    mapper: &mut M,
    frame_alloc: &FrameAllocator,
) -> (DomainHandle, u32) {
    let domain = mem.domain;
    let charged = mem.charged_frames;

    // 1. Destroy published page-table root FIRST: asserts `active_cpus == 0`,
    //    fires <= 1 batched targeted shootdown IPI to `ever_loaded_cpus \ {local_cpu}`,
    //    and reclaims `pt_head` + `pml4_frame` (`QA-011`).
    mapper.destroy_published_root(mem.space.into_root());

    // 2. Strictly AFTER TLB teardown completes, reclaim all physical region chains in-place.
    reclaim_region_chains_in_place(&mut mem.regions, frame_alloc);
    (domain, charged)
}

/// Deterministic single-barrier teardown for a live [`ProcessMemory<M::PublishedRoot>`]
/// (`HALOS-MEMORY §7`, `QA-011`).
///
/// Calls `mapper.destroy_published_root` **strictly BEFORE** returning any
/// `UserRam` / unpinned `DmaPinned` / `IoQueuePool` frames to `frame_alloc`
/// (0 per-page unmap loops; `<= 1` targeted shootdown IPI batch).
pub fn reclaim_published_memory<M: PageMapper>(
    mem: ProcessMemory<M::PublishedRoot>,
    mapper: &mut M,
    frame_alloc: &FrameAllocator,
    domains: &mut DomainTable,
) {
    let (domain, charged) = reclaim_published_root_and_frames(mem, mapper, frame_alloc);
    domains.credit_frames(domain, charged);
}

/// Linearly publish `mem` (`Option<StagingRoot>` -> `PublishedRoot`) directly
/// into `out` in-place via `&mut ProcessMemory<Option<M::StagingRoot>>` without
/// moving the `~3 KiB` struct by value, rolling back 100% of staged frames and
/// domain charges on `publish_root` error (`QA-011`).
#[inline(never)]
pub(crate) fn publish_staging_memory_into_slot<M: PageMapper>(
    mem: &mut ProcessMemory<Option<M::StagingRoot>>,
    mapper: &mut M,
    frame_alloc: &FrameAllocator,
    domains: &mut DomainTable,
    out: &mut Option<ProcessMemory<M::PublishedRoot>>,
) -> Result<(), MemError> {
    let Some(root) = mem.space.root.take() else {
        return Err(MemError::InvalidAddressSpaceBounds);
    };
    match mapper.publish_root(root) {
        Ok(pub_root) => {
            let charged_frames = core::mem::replace(&mut mem.charged_frames, 0);
            let region_count = core::mem::replace(&mut mem.region_count, 0);
            let dst = out.insert(ProcessMemory {
                pid: mem.pid,
                epoch: mem.epoch,
                domain: mem.domain,
                space: AddressSpace::from_validated(
                    pub_root,
                    mem.space.next_base(),
                    mem.space.limit(),
                ),
                heap_range: mem.heap_range,
                heap_bump_start: mem.heap_bump_start,
                exec: mem.exec,
                max_regions: mem.max_regions,
                charged_frames,
                regions: [const { None }; MAX_REGIONS],
                region_count,
            });
            dst.space.copy_mapped_ranges_from(&mem.space);
            for (d, s) in dst.regions.iter_mut().zip(mem.regions.iter_mut()) {
                *d = s.take();
            }
            Ok(())
        }
        Err((err, old_root)) => {
            mapper.destroy_staging_root(old_root);
            reclaim_region_chains_in_place(&mut mem.regions, frame_alloc);
            let charged = core::mem::replace(&mut mem.charged_frames, 0);
            if charged > 0 {
                domains.credit_frames(mem.domain, charged);
            }
            mem.region_count = 0;
            Err(err)
        }
    }
}

/// Linearly publish `mem` (`StagingRoot` -> `PublishedRoot`) directly into `out`
/// without creating intermediate `Option`/`Result` stack copies, rolling back
/// 100% of staged frames and domain charges on `publish_root` error (`QA-011`).
#[inline(never)]
pub(crate) fn publish_memory_into_slot<M: PageMapper>(
    mem: ProcessMemory<M::StagingRoot>,
    mapper: &mut M,
    frame_alloc: &FrameAllocator,
    domains: &mut DomainTable,
    out: &mut Option<ProcessMemory<M::PublishedRoot>>,
) -> Result<(), MemError> {
    let ProcessMemory {
        pid,
        epoch,
        domain,
        space,
        heap_range,
        heap_bump_start,
        exec,
        max_regions,
        charged_frames,
        mut regions,
        region_count,
    } = mem;
    let AddressSpace {
        root,
        next_base,
        limit,
        mapped_ranges,
        mapped_count,
    } = space;
    match mapper.publish_root(root) {
        Ok(pub_root) => {
            *out = Some(ProcessMemory {
                pid,
                epoch,
                domain,
                space: AddressSpace {
                    root: pub_root,
                    next_base,
                    limit,
                    mapped_ranges,
                    mapped_count,
                },
                heap_range,
                heap_bump_start,
                exec,
                max_regions,
                charged_frames,
                regions,
                region_count,
            });
            Ok(())
        }
        Err((err, old_root)) => {
            mapper.destroy_staging_root(old_root);
            reclaim_region_chains_in_place(&mut regions, frame_alloc);
            domains.credit_frames(domain, charged_frames);
            Err(err)
        }
    }
}

/// Zero-IPI in-place teardown for an unpublished [`ProcessMemory<Option<M::StagingRoot>>`]
/// on constructor rollback without moving the `~3 KiB` struct by value (`QA-011`).
#[inline(never)]
pub(crate) fn reclaim_staging_memory<M: PageMapper>(
    mem: &mut ProcessMemory<Option<M::StagingRoot>>,
    mapper: &mut M,
    frame_alloc: &FrameAllocator,
    domains: &mut DomainTable,
) {
    if let Some(root) = mem.space.root.take() {
        // Unpublished root: 0 TLB flushes, 0 IPIs.
        mapper.destroy_staging_root(root);
    }
    reclaim_region_chains_in_place(&mut mem.regions, frame_alloc);
    let charged = core::mem::replace(&mut mem.charged_frames, 0);
    if charged > 0 {
        domains.credit_frames(mem.domain, charged);
    }
    mem.region_count = 0;
}

/// Zero-IPI teardown for a decomposed unpublished staging root + regions slice
/// (used by [`crate::StagedAddressSpace::rollback`] without moving `ProcessMemory`).
#[inline(never)]
pub(crate) fn reclaim_staging_root_and_regions<M: PageMapper>(
    root: M::StagingRoot,
    domain: DomainHandle,
    charged_frames: u32,
    regions: &mut [Option<Region>; MAX_REGIONS],
    mapper: &mut M,
    frame_alloc: &FrameAllocator,
    domains: &mut DomainTable,
) {
    mapper.destroy_staging_root(root);
    reclaim_region_chains_in_place(regions, frame_alloc);
    if charged_frames > 0 {
        domains.credit_frames(domain, charged_frames);
    }
}

fn reclaim_region_chains_in_place(
    regions: &mut [Option<Region>; MAX_REGIONS],
    frame_alloc: &FrameAllocator,
) {
    for region_opt in regions.iter_mut() {
        if let Some(mut region) = region_opt.take() {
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
}
