//! Virtual address spaces, per-process memory roots, O(1) capability-scoped
//! region lookup, and deterministic bulk teardown (`HALOS-MEMORY-SPEC v0.5.0`
//! §4.3, §4.8, §6, §8).

use halos_abi::{
    CapSlot, Capability, Epoch, ExecModel, FRAME_SIZE, MAX_REGIONS, MemoryGrant, PageRange,
    ProcessId, Protection, RegionAttrs, RegionId, ResumeContext, VirtAddr,
};
use halos_cap::{CSpace, CapAuthority, CapError};
use halos_rt::{FrameAllocator, align_up};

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
pub const USER_VA_MIN: usize = FRAME_SIZE;

/// Exclusive upper bound of mappable canonical x86-64 user-space virtual
/// addresses (`0x0000_7FFF_FFFF_F000`, structural CVE-2012-0217 `SYSRETQ` guard).
#[cfg(target_pointer_width = "64")]
pub const USER_VA_LIMIT: usize = halos_abi::USER_VA_LIMIT as usize;

/// Exclusive upper bound on 32-bit targets (fallback for non-64-bit host checks).
#[cfg(not(target_pointer_width = "64"))]
pub const USER_VA_LIMIT: usize = 0x8000_0000;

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
    ///
    /// Both `next_base` and `limit` must be `FRAME_SIZE`-aligned and satisfy
    /// `USER_VA_MIN <= next_base <= limit <= USER_VA_LIMIT`.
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

    /// Record a validated non-overlapping mapped (or guard) [`PageRange`].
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
        for existing in self.mapped_ranges[..self.mapped_count].iter().flatten() {
            if existing.overlaps(range) {
                return Err(MemError::AlreadyMapped(range.start));
            }
        }
        if self.mapped_count >= MAX_REGIONS {
            return Err(MemError::AddressSpaceRegionsFull);
        }
        self.mapped_ranges[self.mapped_count] = Some(range);
        self.mapped_count += 1;
        Ok(())
    }

    /// Reserve a contiguous, page-aligned virtual run of at least `size` bytes
    /// from the monotonic cursor, advancing past any overlapping fixed manifest
    /// segments in `existing` or `self.mapped_ranges`.
    ///
    /// Never collides with fixed manifest segments and returns `None` on zero
    /// size, overflow, or virtual address space exhaustion.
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

        // Each conflict strictly advances `candidate` past at least one recorded
        // region or mapped range, so the loop terminates in at most
        // `2 * MAX_REGIONS + 1` iterations.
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

            for tracked in self.mapped_ranges[..self.mapped_count].iter().flatten() {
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
    pub space: AddressSpace<R>,
    /// Virtual range of the synthesized `HEAP`/arena region.
    pub heap_range: PageRange,
    /// Initial bump-allocator start address inside `heap_range` (advanced past
    /// `StartRecord` + root `Frame` for stackless arms; equal to
    /// `heap_range.start` for stackful arms).
    pub heap_bump_start: usize,
    pub exec: ExecModel,
    pub resume: ResumeContext,
    /// Kernel-authoritative root continuation frame byte size (`Some(size)` for
    /// stackless processes, `None` for stackful processes). Never derived from
    /// Ring-3-writable `FrameHeader.size`.
    pub root_frame_size: Option<u32>,
    pub(crate) regions: [Option<Region>; MAX_REGIONS],
    pub(crate) region_count: usize,
}

impl<R> ProcessMemory<R> {

    /// Number of active regions in this process's region table.
    #[inline]
    pub const fn region_count(&self) -> usize {
        self.region_count
    }

    /// Direct read-only view of the fixed-capacity region table.
    #[inline]
    pub const fn regions(&self) -> &[Option<Region>; MAX_REGIONS] {
        &self.regions
    }

    /// Iterate over all active [`Region`] descriptors in table order.
    #[inline]
    pub fn regions_iter(&self) -> impl Iterator<Item = &Region> {
        self.regions[..self.region_count].iter().flatten()
    }

    /// Constant-time `O(1)` direct region-table probe by [`RegionId`]
    /// (`HALOS-MEMORY §6`) with Spectre v1 index-clamping optimization barrier.
    ///
    /// Constructor-assigned regions store `RegionId(idx as u64)` at slot `idx`,
    /// enabling a single bounds-checked array index with zero search.
    #[inline]
    pub fn find_region(&self, id: RegionId) -> Option<&Region> {
        let raw = usize::try_from(id.0).ok()?;
        if raw >= MAX_REGIONS {
            return None;
        }
        // Spectre v1 mitigation: prevent speculative out-of-bounds table load.
        let idx = core::hint::black_box(raw & (MAX_REGIONS - 1));
        self.regions[idx].as_ref().filter(|r| r.id == id)
    }

    /// Alias for [`ProcessMemory::find_region`] providing Spectre-v1-hardened
    /// `O(1)` lookup by [`RegionId`].
    #[inline]
    pub fn region(&self, id: RegionId) -> Option<&Region> {
        self.find_region(id)
    }

    /// Capture the live stackless continuation `Frame` (`FrameHeader` + hoisted
    /// body bytes) from this process's synthesized `HEAP` region into `out`.
    ///
    /// Requires `ExecModel::Stackless { frame }` and a kernel-authoritative
    /// `self.root_frame_size`. Never trusts Ring-3-writable `FrameHeader.size`
    /// to choose the copy length: reads strictly `expected = self.root_frame_size`,
    /// verifies `header.size == expected`, and returns `Err(MemError::InvalidRootFrame)`
    /// on mismatch without ever reading beyond `expected`.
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

    /// Constant-time `O(1)` memory capability validation by CSpace slot index
    /// against the process's authoritative [`CSpace`] (`HALOS-MEMORY §6`).
    ///
    /// Probes `regions[region.0]` in `O(1)`, rejects unmapped `GUARD` regions,
    /// validates the MAC, `RegionId`, 32-bit epoch (`Epoch::low32()`), and
    /// `required.is_subset_of(grant.rights)` via [`CSpace::validate_slot_memory`],
    /// and verifies `required.is_subset_of(region.prot)`.
    pub fn validate_memory_cap(
        &self,
        cspace: &CSpace,
        authority: &CapAuthority,
        slot: CapSlot,
        region: RegionId,
        required: Protection,
    ) -> Result<MemoryGrant, MemError> {
        let reg = self
            .find_region(region)
            .ok_or(MemError::RegionNotFound(region))?;
        if reg.is_guard() {
            return Err(MemError::GuardRegionAccess(region));
        }
        let grant =
            cspace.validate_slot_memory(authority, slot, region, reg.epoch, required)?;
        if !required.is_subset_of(reg.prot) {
            return Err(MemError::Cap(CapError::InsufficientRights));
        }
        Ok(grant)
    }

    /// Constant-time `O(1)` validation of a raw [`Capability`] token directly
    /// against `(region, region.epoch, required)` (`HALOS-MEMORY §6`).
    pub fn validate_memory_token(
        &self,
        authority: &CapAuthority,
        cap: Capability,
        region: RegionId,
        required: Protection,
    ) -> Result<MemoryGrant, MemError> {
        let reg = self
            .find_region(region)
            .ok_or(MemError::RegionNotFound(region))?;
        if reg.is_guard() {
            return Err(MemError::GuardRegionAccess(region));
        }
        let grant = authority.validate_memory(cap, region, reg.epoch, required)?;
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
    used: bool,
    pid: ProcessId,
    next_epoch: Epoch,
    live: Option<ProcessMemory<R>>,
}

impl<R> ProcessSlot<R> {
    const fn empty() -> Self {
        Self {
            used: false,
            pid: ProcessId(0),
            next_epoch: Epoch::INITIAL,
            live: None,
        }
    }
}

/// Fixed-capacity kernel table of live process address spaces keyed by
/// `(ProcessId, Epoch)` (`HALOS-MEMORY §4.8, §7, §8`).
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
    ///
    /// `const fn` so it can live directly inside a bare-metal kernel `static`.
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

    /// Verify that `(pid, epoch)` can legally be committed into this table
    /// (not already live, not a retired epoch, and a slot is available).
    pub fn can_commit(&self, pid: ProcessId, epoch: Epoch) -> Result<(), MemError> {
        let mut free_slot = false;
        for slot in &self.slots {
            if slot.used && slot.pid == pid {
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
            if !slot.used {
                free_slot = true;
            }
        }
        if free_slot {
            Ok(())
        } else {
            Err(MemError::ProcessTableFull)
        }
    }

    /// Atomically commit a fully constructed [`ProcessMemory`] into the table
    /// (constructor Step 8). On error, `mem` remains `Some(...)` so the
    /// constructor can reclaim its [`AddressSpace`] and execute full rollback
    /// with zero leaked frames.
    pub(crate) fn commit(
        &mut self,
        mem: &mut Option<ProcessMemory<R>>,
    ) -> Result<(), MemError> {
        let Some(ref pm) = *mem else {
            return Err(MemError::InvalidAddressSpaceBounds);
        };
        let pid = pm.pid;
        let epoch = pm.epoch;
        let mut free_idx: Option<usize> = None;

        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.used && slot.pid == pid {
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
            if !slot.used && free_idx.is_none() {
                free_idx = Some(idx);
            }
        }

        match free_idx {
            Some(idx) => {
                self.slots[idx] = ProcessSlot {
                    used: true,
                    pid,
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
            .find(|s| s.used && s.pid == pid)
            .and_then(|s| s.live.as_ref())
            .filter(|m| m.epoch == epoch)
    }

    /// Mutably look up a live [`ProcessMemory`] by exact `(pid, epoch)` pair.
    pub fn get_mut(&mut self, pid: ProcessId, epoch: Epoch) -> Option<&mut ProcessMemory<R>> {
        self.slots
            .iter_mut()
            .find(|s| s.used && s.pid == pid)
            .and_then(|s| s.live.as_mut())
            .filter(|m| m.epoch == epoch)
    }

    /// Look up the currently live [`ProcessMemory`] for `pid`, regardless of epoch.
    pub fn get_by_pid(&self, pid: ProcessId) -> Option<&ProcessMemory<R>> {
        self.slots
            .iter()
            .find(|s| s.used && s.pid == pid)
            .and_then(|s| s.live.as_ref())
    }

    /// Return the minimum valid next [`Epoch`] recorded for `pid` (if known).
    pub fn next_epoch(&self, pid: ProcessId) -> Option<Epoch> {
        self.slots
            .iter()
            .find(|s| s.used && s.pid == pid)
            .map(|s| s.next_epoch)
    }

    /// Deterministic single-pass bulk teardown (`HALOS-MEMORY §8`).
    ///
    /// 1. Reserves the successor generation via `Epoch::checked_next()` and
    ///    unpublishes `(pid, epoch)` from the table.
    /// 2. Iterates once over `regions[0..region_count]`, skipping unmapped
    ///    `GUARD` regions, unmapping every mapped virtual page, and calling
    ///    `frame_alloc.free_frame(frame)` **exactly once** per reclaimed frame.
    /// 3. Destroys the page-table root via `mapper.destroy_root(...)`.
    /// 4. Returns the fresh successor [`Epoch`] for restart construction.
    pub fn destroy_process<M: PageMapper<Root = R>>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
    ) -> Result<Epoch, MemError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.used && s.pid == pid)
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

        // Reserve successor generation BEFORE tearing down mappings (HALOS-MEMORY §8).
        let next_epoch = epoch.checked_next().ok_or(MemError::EpochExhausted)?;

        let mem = slot.live.take().ok_or(MemError::ProcessNotFound(pid))?;
        slot.next_epoch = next_epoch;
        self.live_count -= 1;

        reclaim_process_memory(mem, mapper, frame_alloc);
        Ok(next_epoch)
    }

    /// Defense-in-depth rollback helper: unpublish `(pid, epoch)`, unmap and
    /// free all frames, and destroy the page-table root **without** bumping
    /// `slot.next_epoch` (e.g., if a higher-level coordinator fails to commit
    /// process-table metadata after memory construction succeeded).
    pub fn abort_commit<M: PageMapper<Root = R>>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
    ) -> Result<(), MemError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.used && s.pid == pid)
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

        reclaim_process_memory(mem, mapper, frame_alloc);
        Ok(())
    }
}

fn reclaim_process_memory<R, M: PageMapper<Root = R>>(
    mut mem: ProcessMemory<R>,
    mapper: &mut M,
    frame_alloc: &FrameAllocator,
) {
    for i in 0..mem.region_count {
        if let Some(region) = mem.regions[i].take() {
            if region.is_guard() {
                continue;
            }
            let page_count = region.pages.page_count();
            let base = region.pages.start.as_usize();
            for p in 0..page_count {
                let virt = VirtAddr(base + p * FRAME_SIZE);
                if let Ok(Some(frame)) = mapper.unmap_page(&mut mem.space.root, virt) {
                    frame_alloc.free_frame(frame);
                }
            }
        }
    }
    mem.region_count = 0;
    mapper.destroy_root(mem.space.into_root());
}
