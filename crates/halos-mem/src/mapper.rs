//! Hardware-agnostic linear typestate [`PageMapper`] (`StagingRoot` →
//! `PublishedRoot`) and zero-alloc `#![no_std]` [`SoftwarePageMapper`]
//! (`HALOS-MEMORY-SPEC-v0_6_0.md §4.3, §6.2, §7`, `ARCH-QA-LOG QA-011, QA-013`).
//!
//! # Typestate Guarantees (`QA-011`)
//! - **`StagingRoot`:** Unpublished page-table root used exclusively during
//!   `ConstructAddressSpace`. Provably never loaded into `CR3`, carries no
//!   `Pcid` or CPU residency mask, and executes **0 `INVLPG` instructions and
//!   0 TLB shootdown IPIs** across mapping and rollback (`destroy_staging_root`).
//! - **Fallible Linear `publish_root`:** Issues a `Release` memory fence and
//!   transitions `StagingRoot` → `PublishedRoot`, returning `(MemError, StagingRoot)`
//!   on error so staged chains and PT frames are linearly reclaimed with 0 leaks.
//! - **`PublishedRoot`:** Tracks `ever_loaded_cpus`, `active_cpus`, and
//!   `(pcid, pcid_gen)`. Full teardown (`destroy_published_root`) unconditionally
//!   asserts `active_cpus == 0`, issues **at most 1 batched targeted shootdown
//!   IPI** strictly to `ever_loaded_cpus \ {local_cpu}` (0 IPIs if never loaded
//!   remotely), and frees `pt_head` + `pml4_frame` strictly BEFORE any `UserRam`
//!   frames return to `FrameAllocator`.
//! - **`PHYS_MAP_BASE` Frame Copy (`copy_frame_to_frame`):** Direct physical
//!   frame-to-frame copy enabling zero-allocation, zero-`CR3`-switch,
//!   zero-`STAC`/`CLAC` cross-address-space IPC transfers (`QA-013`).

use core::sync::atomic::{Ordering, fence};

use halos_abi::{FRAME_SIZE, PageRange, Protection, VirtAddr};
use halos_kmem::PhysFrameId;

use crate::error::MemError;
use crate::space::{USER_VA_LIMIT, USER_VA_MIN};

/// Hardware cacheability mode for mapped user PTEs (`HALOS-MEMORY §4.3`, `QA-011`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum CacheMode {
    /// Standard write-back cacheable RAM (`RegionBacking::{Ram, DmaPinned, IoQueuePool, TopologyState}`).
    #[default]
    WriteBack,
    /// Strongly uncacheable (`PCD | PWT`) for `PCIe` MMIO BARs (`RegionBacking::MmioBar`).
    StrongUncacheable,
}

/// Hardware-agnostic linear typestate interface for page-table lifecycle,
/// single-shot W^X page mapping, and `PHYS_MAP_BASE` physical-frame access
/// (`HALOS-MEMORY-SPEC §4.3`, `QA-011`, `QA-013`).
pub trait PageMapper {
    /// Unpublished page-table root used strictly during `ConstructAddressSpace`
    /// (**0 `CR3` loads, 0 `INVLPG`, 0 IPIs**).
    type StagingRoot;

    /// Live `CR3`-loadable page-table root tracking `ever_loaded_cpus`,
    /// `active_cpus`, and `(pcid, pcid_gen)`.
    type PublishedRoot;

    // ── Staging Lifecycle (0 TLB Flushes, 0 IPIs) ────────────────────────────

    /// Allocate a fresh, empty, unpublished [`Self::StagingRoot`].
    fn create_staging_root(&mut self) -> Result<Self::StagingRoot, MemError>;

    /// Map one `FRAME_SIZE`-aligned virtual page `virt` into an unpublished
    /// `StagingRoot` with its final W^X `prot` (`Protection::None` rejected)
    /// and `cache` mode. Performs **0 TLB flushes and 0 IPIs**.
    fn map_staging_page(
        &mut self,
        root: &mut Self::StagingRoot,
        virt: VirtAddr,
        frame: PhysFrameId,
        prot: Protection,
        cache: CacheMode,
    ) -> Result<(), MemError>;

    /// Look up `(PhysFrameId, Protection)` in an unpublished `StagingRoot`.
    fn lookup_staging(
        &self,
        root: &Self::StagingRoot,
        virt: VirtAddr,
    ) -> Option<(PhysFrameId, Protection)>;

    /// Reclaim an unpublished `StagingRoot` (including all intermediate
    /// `PageTable` frames and `pml4_frame`) on constructor rollback with
    /// **0 TLB flushes and 0 IPIs**.
    fn destroy_staging_root(&mut self, root: Self::StagingRoot);

    /// Issue a `Release` fence guaranteeing all prior `PHYS_MAP_BASE` payload
    /// and PTE writes are globally visible, allocate `(pcid, pcid_gen)`, and
    /// linearly convert `StagingRoot` → `PublishedRoot`.
    ///
    /// On failure, returns `(err, staging)` intact so callers reclaim 100% of
    /// staged physical frames without leaks (`QA-011`).
    fn publish_root(
        &mut self,
        staging: Self::StagingRoot,
    ) -> Result<Self::PublishedRoot, (MemError, Self::StagingRoot)>;

    // ── Published Lifecycle (Runtime Maps, Range Unmap, 1-Batch Teardown) ────

    /// Map one `FRAME_SIZE`-aligned previously unmapped (`NOT PRESENT -> PRESENT`)
    /// page into a live `PublishedRoot` (e.g. runtime `IO_MAP_MMIO`, `IO_ALLOC_DMA`).
    /// Requires 0 cross-CPU shootdowns on x86_64.
    fn map_published_page(
        &mut self,
        root: &mut Self::PublishedRoot,
        virt: VirtAddr,
        frame: PhysFrameId,
        prot: Protection,
        cache: CacheMode,
    ) -> Result<(), MemError>;

    /// Unmap all mapped pages within `range` from a live `PublishedRoot` (e.g.
    /// runtime `IO_FREE_DMA` or `reclaim_device_io`), issuing **at most 1**
    /// targeted batched shootdown IPI to `ever_loaded_cpus \ {local_cpu}` and
    /// returning the number of pages unmapped.
    fn unmap_published_range(
        &mut self,
        root: &mut Self::PublishedRoot,
        range: PageRange,
    ) -> Result<u32, MemError>;

    /// Look up `(PhysFrameId, Protection)` at page-aligned `virt` in a live
    /// `PublishedRoot` (`ValidatedUserSlice` page resolution).
    fn lookup_published(
        &self,
        root: &Self::PublishedRoot,
        virt: VirtAddr,
    ) -> Option<(PhysFrameId, Protection)>;

    /// Teardown a live `PublishedRoot` in a single shootdown barrier (`QA-011`):
    ///
    /// 1. Unconditionally asserts `active_cpus == 0`.
    /// 2. Fires **at most 1 batched targeted shootdown IPI** strictly to
    ///    `ever_loaded_cpus \ {local_cpu}` (plus local `INVPCID` if `local_cpu`
    ///    is in `ever_loaded_cpus`; 0 flushes and 0 IPIs if `ever_loaded_cpus == 0`).
    /// 3. Reclaims all intermediate `PageTable` frames (`pt_head`) and `pml4_frame`.
    ///
    /// MUST execute strictly BEFORE returning any `UserRam` frames to `FrameAllocator`.
    fn destroy_published_root(&mut self, root: Self::PublishedRoot);

    // ── Direct `PHYS_MAP_BASE` Physical Frame Access (0 CR3 Switches) ────────

    /// Copy `data` into physical `frame` through `PHYS_MAP_BASE` starting at
    /// byte `offset` (`offset + data.len() <= FRAME_SIZE`).
    fn write_frame(
        &mut self,
        frame: PhysFrameId,
        offset: usize,
        data: &[u8],
    ) -> Result<(), MemError>;

    /// Zero all `FRAME_SIZE` bytes of physical `frame` through `PHYS_MAP_BASE`.
    fn zero_frame(&mut self, frame: PhysFrameId) -> Result<(), MemError>;

    /// Read `out.len()` bytes from physical `frame` through `PHYS_MAP_BASE`
    /// starting at byte `offset`.
    fn read_frame(
        &self,
        frame: PhysFrameId,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), MemError>;

    /// Copy `len` bytes directly from `(src, src_offset)` to `(dst, dst_offset)`
    /// via `PHYS_MAP_BASE` with **0 `CR3` switches and 0 `STAC`/`CLAC`** (`QA-013`).
    fn copy_frame_to_frame(
        &mut self,
        src: PhysFrameId,
        src_offset: usize,
        dst: PhysFrameId,
        dst_offset: usize,
        len: usize,
    ) -> Result<(), MemError> {
        let src_end = src_offset
            .checked_add(len)
            .ok_or(MemError::FrameOffsetOutOfBounds)?;
        let dst_end = dst_offset
            .checked_add(len)
            .ok_or(MemError::FrameOffsetOutOfBounds)?;
        if src_end > FRAME_SIZE || dst_end > FRAME_SIZE {
            return Err(MemError::FrameOffsetOutOfBounds);
        }
        let mut buf = [0u8; 256];
        let mut copied = 0usize;
        while copied < len {
            let chunk = (len - copied).min(buf.len());
            self.read_frame(src, src_offset + copied, &mut buf[..chunk])?;
            self.write_frame(dst, dst_offset + copied, &buf[..chunk])?;
            copied += chunk;
        }
        Ok(())
    }

    // ── Mandatory Page-Table Frame Budget Accounting ─────────────────────────

    /// Total physical page-table frames currently owned by `root` (0 for software mappers).
    fn staging_root_frame_count(&self, root: &Self::StagingRoot) -> u32;

    /// Number of new intermediate page-table frames mapping `virt` into `root` would allocate.
    fn pt_frames_for_staging_page(&self, root: &Self::StagingRoot, virt: VirtAddr) -> u32;

    /// Total physical page-table frames currently owned by published `root`.
    fn published_root_frame_count(&self, root: &Self::PublishedRoot) -> u32;

    /// Number of new intermediate page-table frames mapping `virt` into published `root` would allocate.
    fn pt_frames_for_published_page(&self, root: &Self::PublishedRoot, virt: VirtAddr) -> u32;
}

/// One virtual-to-physical mapping entry inside software page-table roots.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SoftwareMapping {
    pub virt: VirtAddr,
    pub frame: PhysFrameId,
    pub prot: Protection,
    pub cache: CacheMode,
}

/// Unpublished linear software page-table root (`QA-011`).
///
/// Intentionally non-`Copy`, non-`Clone`, with zero `CR3`/PCID/CPU-mask fields
/// so staging code structurally cannot trigger a TLB shootdown.
#[must_use = "SoftwareStagingRoot must be passed to publish_root or destroy_staging_root"]
#[derive(Debug)]
pub struct SoftwareStagingRoot<const MAX_MAPPINGS: usize> {
    id: u64,
    entries: [Option<SoftwareMapping>; MAX_MAPPINGS],
    count: usize,
}

impl<const MAX_MAPPINGS: usize> SoftwareStagingRoot<MAX_MAPPINGS> {
    const fn new(id: u64) -> Self {
        Self {
            id,
            entries: [None; MAX_MAPPINGS],
            count: 0,
        }
    }

    /// Monotonic identifier assigned by [`SoftwarePageMapper::create_staging_root`].
    #[inline]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Number of currently active page mappings in this unpublished root.
    #[inline]
    pub const fn mapping_count(&self) -> usize {
        self.count
    }

    /// Returns `true` if no pages are currently mapped in this unpublished root.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterate over all staged `(VirtAddr, PhysFrameId, Protection, CacheMode)` entries.
    pub fn iter(&self) -> impl Iterator<Item = SoftwareMapping> + '_ {
        self.entries.iter().filter_map(|e| *e)
    }
}

/// Published linear software page-table root tracking `(pcid, pcid_gen)`,
/// `ever_loaded_cpus`, and `active_cpus` (`HALOS-MEMORY §4.3`, `QA-011`).
#[must_use = "SoftwarePublishedRoot must be passed to destroy_published_root"]
#[derive(Debug)]
pub struct SoftwarePublishedRoot<const MAX_MAPPINGS: usize> {
    id: u64,
    pcid: u16,
    pcid_gen: u64,
    ever_loaded_cpus: u64,
    active_cpus: u64,
    entries: [Option<SoftwareMapping>; MAX_MAPPINGS],
    count: usize,
}

impl<const MAX_MAPPINGS: usize> SoftwarePublishedRoot<MAX_MAPPINGS> {
    /// Monotonic identifier inherited from the originating [`SoftwareStagingRoot`].
    #[inline]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Non-zero 12-bit hardware PCID (`1..=4095`).
    #[inline]
    pub const fn pcid(&self) -> u16 {
        self.pcid
    }

    /// Monotonic PCID generation epoch.
    #[inline]
    pub const fn pcid_gen(&self) -> u64 {
        self.pcid_gen
    }

    /// Cumulative bitmask of CPUs whose TLBs may cache `(id, pcid)`.
    #[inline]
    pub const fn ever_loaded_cpus(&self) -> u64 {
        self.ever_loaded_cpus
    }

    /// Bitmask of CPUs currently holding this root loaded in `CR3`.
    #[inline]
    pub const fn active_cpus(&self) -> u64 {
        self.active_cpus
    }

    /// Simulate loading this `PublishedRoot` into `CR3` on CPU `cpu` (`0..64`).
    #[inline]
    pub fn enter_cpu(&mut self, cpu: u32) {
        assert!(cpu < 64, "halos-mem: CPU index {cpu} >= 64");
        let bit = 1u64 << cpu;
        self.active_cpus |= bit;
        self.ever_loaded_cpus |= bit;
    }

    /// Simulate switching `CR3` away from this `PublishedRoot` on CPU `cpu` (`0..64`).
    #[inline]
    pub fn leave_cpu(&mut self, cpu: u32) {
        assert!(cpu < 64, "halos-mem: CPU index {cpu} >= 64");
        self.active_cpus &= !(1u64 << cpu);
    }

    /// Number of currently active page mappings in this published root.
    #[inline]
    pub const fn mapping_count(&self) -> usize {
        self.count
    }

    /// Returns `true` if no pages are currently mapped in this published root.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterate over all currently mapped entries.
    pub fn iter(&self) -> impl Iterator<Item = SoftwareMapping> + '_ {
        self.entries.iter().filter_map(|e| *e)
    }
}

/// Zero-allocation, `#![no_std]`, `#![forbid(unsafe_code)]` software page
/// mapper and physical frame store enforcing the linear `StagingRoot` →
/// `PublishedRoot` typestate and exact shootdown/residency accounting (`QA-011`).
#[derive(Debug)]
pub struct SoftwarePageMapper<const MAX_FRAMES: usize, const MAX_MAPPINGS: usize> {
    frames: [[u8; FRAME_SIZE]; MAX_FRAMES],
    next_root_id: u64,
    next_pcid: u16,
    next_pcid_gen: u64,
    local_cpu: u32,
    active_staging_roots: usize,
    active_published_roots: usize,
    destroyed_staging_roots: usize,
    destroyed_published_roots: usize,
    staging_shootdowns: usize,
    published_shootdowns: usize,
    local_tlb_flushes: usize,
    last_shootdown_target_mask: u64,
    fail_next_publish: bool,
}

impl<const MAX_FRAMES: usize, const MAX_MAPPINGS: usize> Default
    for SoftwarePageMapper<MAX_FRAMES, MAX_MAPPINGS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_FRAMES: usize, const MAX_MAPPINGS: usize>
    SoftwarePageMapper<MAX_FRAMES, MAX_MAPPINGS>
{
    /// Create a zero-initialized [`SoftwarePageMapper`].
    pub const fn new() -> Self {
        Self {
            frames: [[0u8; FRAME_SIZE]; MAX_FRAMES],
            next_root_id: 1,
            next_pcid: 1,
            next_pcid_gen: 1,
            local_cpu: 0,
            active_staging_roots: 0,
            active_published_roots: 0,
            destroyed_staging_roots: 0,
            destroyed_published_roots: 0,
            staging_shootdowns: 0,
            published_shootdowns: 0,
            local_tlb_flushes: 0,
            last_shootdown_target_mask: 0,
            fail_next_publish: false,
        }
    }

    /// Configure which simulated CPU index (`0..64`) is the local CPU issuing
    /// teardown/unmap shootdowns (default `0`).
    #[inline]
    pub fn set_local_cpu(&mut self, cpu: u32) {
        assert!(cpu < 64, "halos-mem: CPU index {cpu} >= 64");
        self.local_cpu = cpu;
    }

    /// Inject a one-shot failure on the next [`PageMapper::publish_root`] call
    /// (for testing linear `(MemError, StagingRoot)` rollback atomicity).
    #[inline]
    pub fn fail_next_publish(&mut self) {
        self.fail_next_publish = true;
    }

    /// Total live roots (staging + published).
    #[inline]
    pub const fn active_roots(&self) -> usize {
        self.active_staging_roots + self.active_published_roots
    }

    /// Number of currently live unpublished staging roots.
    #[inline]
    pub const fn active_staging_roots(&self) -> usize {
        self.active_staging_roots
    }

    /// Number of currently live published roots.
    #[inline]
    pub const fn active_published_roots(&self) -> usize {
        self.active_published_roots
    }

    /// Total number of staging roots destroyed on abort/rollback.
    #[inline]
    pub const fn destroyed_staging_roots(&self) -> usize {
        self.destroyed_staging_roots
    }

    /// Total number of published roots destroyed on teardown.
    #[inline]
    pub const fn destroyed_published_roots(&self) -> usize {
        self.destroyed_published_roots
    }

    /// Total number of roots destroyed (staging + published).
    #[inline]
    pub const fn destroyed_roots(&self) -> usize {
        self.destroyed_staging_roots + self.destroyed_published_roots
    }

    /// Total TLB shootdown IPIs fired during staging (structurally ALWAYS `0`).
    #[inline]
    pub const fn staging_shootdowns(&self) -> usize {
        self.staging_shootdowns
    }

    /// Total batched remote TLB shootdown IPIs fired on published unmap/teardown.
    #[inline]
    pub const fn published_shootdowns(&self) -> usize {
        self.published_shootdowns
    }

    /// Total local-CPU `INVPCID` / TLB flushes performed on published unmap/teardown.
    #[inline]
    pub const fn local_tlb_flushes(&self) -> usize {
        self.local_tlb_flushes
    }

    /// Remote CPU target bitmask (`ever_loaded_cpus \ {local_cpu}`) of the most
    /// recent published shootdown batch.
    #[inline]
    pub const fn last_shootdown_target_mask(&self) -> u64 {
        self.last_shootdown_target_mask
    }

    /// Fill every physical frame byte with `pattern` (useful in tests to verify
    /// that the constructor zeroes every claimed frame and never leaks stale data).
    pub fn fill_all_frames(&mut self, pattern: u8) {
        for frame in &mut self.frames {
            frame.fill(pattern);
        }
    }

    /// Direct read-only view of a physical frame's backing bytes, if in range.
    #[inline]
    pub fn frame_bytes(&self, frame: PhysFrameId) -> Option<&[u8; FRAME_SIZE]> {
        let idx = usize::try_from(frame.0).ok()?;
        self.frames.get(idx)
    }

    #[inline]
    fn frame_index(frame: PhysFrameId) -> Result<usize, MemError> {
        let idx = usize::try_from(frame.0).map_err(|_| MemError::InvalidFrame(frame))?;
        if idx < MAX_FRAMES {
            Ok(idx)
        } else {
            Err(MemError::InvalidFrame(frame))
        }
    }

    fn insert_mapping(
        entries: &mut [Option<SoftwareMapping>; MAX_MAPPINGS],
        count: &mut usize,
        virt: VirtAddr,
        frame: PhysFrameId,
        prot: Protection,
        cache: CacheMode,
    ) -> Result<(), MemError> {
        if prot == Protection::None {
            return Err(MemError::InvalidProtection);
        }
        if !virt.is_page_aligned() {
            return Err(MemError::UnalignedAddress(virt));
        }
        let va = virt.as_usize();
        if !(USER_VA_MIN..USER_VA_LIMIT).contains(&va) {
            return Err(MemError::InvalidVirtualAddress(va as u64));
        }
        let _ = Self::frame_index(frame)?;

        let mut free_slot: Option<usize> = None;
        for (idx, slot) in entries.iter().enumerate() {
            match slot {
                Some(existing) if existing.virt == virt => {
                    return Err(MemError::AlreadyMapped(virt));
                }
                Some(_) => {}
                None => {
                    if free_slot.is_none() {
                        free_slot = Some(idx);
                    }
                }
            }
        }

        let idx = free_slot.ok_or(MemError::MapperCapacityExceeded)?;
        entries[idx] = Some(SoftwareMapping {
            virt,
            frame,
            prot,
            cache,
        });
        *count += 1;
        Ok(())
    }

    fn lookup_entries(
        entries: &[Option<SoftwareMapping>; MAX_MAPPINGS],
        virt: VirtAddr,
    ) -> Option<(PhysFrameId, Protection)> {
        if !virt.is_page_aligned() {
            return None;
        }
        for entry in entries.iter().flatten() {
            if entry.virt == virt {
                return Some((entry.frame, entry.prot));
            }
        }
        None
    }

    fn record_shootdown_for_mask(&mut self, ever_loaded_cpus: u64) {
        if ever_loaded_cpus == 0 {
            return;
        }
        let local_bit = 1u64 << self.local_cpu;
        if (ever_loaded_cpus & local_bit) != 0 {
            self.local_tlb_flushes += 1;
        }
        let remote_mask = ever_loaded_cpus & !local_bit;
        if remote_mask != 0 {
            self.published_shootdowns += 1;
            self.last_shootdown_target_mask = remote_mask;
        }
    }
}

impl<const MAX_FRAMES: usize, const MAX_MAPPINGS: usize> PageMapper
    for SoftwarePageMapper<MAX_FRAMES, MAX_MAPPINGS>
{
    type StagingRoot = SoftwareStagingRoot<MAX_MAPPINGS>;
    type PublishedRoot = SoftwarePublishedRoot<MAX_MAPPINGS>;

    fn create_staging_root(&mut self) -> Result<Self::StagingRoot, MemError> {
        let id = self.next_root_id;
        self.next_root_id = self.next_root_id.wrapping_add(1);
        self.active_staging_roots += 1;
        Ok(SoftwareStagingRoot::new(id))
    }

    fn map_staging_page(
        &mut self,
        root: &mut Self::StagingRoot,
        virt: VirtAddr,
        frame: PhysFrameId,
        prot: Protection,
        cache: CacheMode,
    ) -> Result<(), MemError> {
        Self::insert_mapping(&mut root.entries, &mut root.count, virt, frame, prot, cache)
    }

    fn lookup_staging(
        &self,
        root: &Self::StagingRoot,
        virt: VirtAddr,
    ) -> Option<(PhysFrameId, Protection)> {
        Self::lookup_entries(&root.entries, virt)
    }

    fn destroy_staging_root(&mut self, _root: Self::StagingRoot) {
        // Unpublished root: 0 TLB flushes, 0 IPIs.
        self.active_staging_roots = self.active_staging_roots.saturating_sub(1);
        self.destroyed_staging_roots += 1;
    }

    fn publish_root(
        &mut self,
        staging: Self::StagingRoot,
    ) -> Result<Self::PublishedRoot, (MemError, Self::StagingRoot)> {
        if self.fail_next_publish {
            self.fail_next_publish = false;
            return Err((MemError::MapperCapacityExceeded, staging));
        }
        fence(Ordering::Release);
        let pcid = self.next_pcid;
        let pcid_gen = self.next_pcid_gen;
        self.next_pcid = if self.next_pcid >= 4095 {
            self.next_pcid_gen = self.next_pcid_gen.wrapping_add(1);
            1
        } else {
            self.next_pcid + 1
        };
        self.active_staging_roots = self.active_staging_roots.saturating_sub(1);
        self.active_published_roots += 1;
        Ok(SoftwarePublishedRoot {
            id: staging.id,
            pcid,
            pcid_gen,
            ever_loaded_cpus: 0,
            active_cpus: 0,
            entries: staging.entries,
            count: staging.count,
        })
    }

    fn map_published_page(
        &mut self,
        root: &mut Self::PublishedRoot,
        virt: VirtAddr,
        frame: PhysFrameId,
        prot: Protection,
        cache: CacheMode,
    ) -> Result<(), MemError> {
        Self::insert_mapping(&mut root.entries, &mut root.count, virt, frame, prot, cache)
    }

    fn unmap_published_range(
        &mut self,
        root: &mut Self::PublishedRoot,
        range: PageRange,
    ) -> Result<u32, MemError> {
        if range.len == 0
            || !range.start.is_page_aligned()
            || !range.len.is_multiple_of(FRAME_SIZE)
        {
            return Err(MemError::UnalignedAddress(range.start));
        }
        let start = range.start.as_usize();
        let end = range.end().as_usize();
        let mut unmapped = 0u32;
        for slot in &mut root.entries {
            if let Some(entry) = slot {
                let va = entry.virt.as_usize();
                if va >= start && va < end {
                    *slot = None;
                    root.count -= 1;
                    unmapped += 1;
                }
            }
        }
        if unmapped > 0 {
            self.record_shootdown_for_mask(root.ever_loaded_cpus);
        }
        Ok(unmapped)
    }

    fn lookup_published(
        &self,
        root: &Self::PublishedRoot,
        virt: VirtAddr,
    ) -> Option<(PhysFrameId, Protection)> {
        Self::lookup_entries(&root.entries, virt)
    }

    fn destroy_published_root(&mut self, root: Self::PublishedRoot) {
        assert_eq!(
            root.active_cpus, 0,
            "halos-mem: destroy_published_root called while active on CPUs {:#x}",
            root.active_cpus
        );
        self.record_shootdown_for_mask(root.ever_loaded_cpus);
        self.active_published_roots = self.active_published_roots.saturating_sub(1);
        self.destroyed_published_roots += 1;
    }

    fn write_frame(
        &mut self,
        frame: PhysFrameId,
        offset: usize,
        data: &[u8],
    ) -> Result<(), MemError> {
        let idx = Self::frame_index(frame)?;
        let end = offset
            .checked_add(data.len())
            .ok_or(MemError::FrameOffsetOutOfBounds)?;
        if end > FRAME_SIZE {
            return Err(MemError::FrameOffsetOutOfBounds);
        }
        self.frames[idx][offset..end].copy_from_slice(data);
        Ok(())
    }

    fn zero_frame(&mut self, frame: PhysFrameId) -> Result<(), MemError> {
        let idx = Self::frame_index(frame)?;
        self.frames[idx].fill(0);
        Ok(())
    }

    fn read_frame(
        &self,
        frame: PhysFrameId,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), MemError> {
        let idx = Self::frame_index(frame)?;
        let end = offset
            .checked_add(out.len())
            .ok_or(MemError::FrameOffsetOutOfBounds)?;
        if end > FRAME_SIZE {
            return Err(MemError::FrameOffsetOutOfBounds);
        }
        out.copy_from_slice(&self.frames[idx][offset..end]);
        Ok(())
    }

    fn copy_frame_to_frame(
        &mut self,
        src: PhysFrameId,
        src_offset: usize,
        dst: PhysFrameId,
        dst_offset: usize,
        len: usize,
    ) -> Result<(), MemError> {
        let src_idx = Self::frame_index(src)?;
        let dst_idx = Self::frame_index(dst)?;
        let src_end = src_offset
            .checked_add(len)
            .ok_or(MemError::FrameOffsetOutOfBounds)?;
        let dst_end = dst_offset
            .checked_add(len)
            .ok_or(MemError::FrameOffsetOutOfBounds)?;
        if src_end > FRAME_SIZE || dst_end > FRAME_SIZE {
            return Err(MemError::FrameOffsetOutOfBounds);
        }
        if len == 0 {
            return Ok(());
        }
        match src_idx.cmp(&dst_idx) {
            core::cmp::Ordering::Equal => {
                self.frames[src_idx].copy_within(src_offset..src_end, dst_offset);
            }
            core::cmp::Ordering::Less => {
                let (left, right) = self.frames.split_at_mut(dst_idx);
                right[0][dst_offset..dst_end].copy_from_slice(&left[src_idx][src_offset..src_end]);
            }
            core::cmp::Ordering::Greater => {
                let (left, right) = self.frames.split_at_mut(src_idx);
                left[dst_idx][dst_offset..dst_end].copy_from_slice(&right[0][src_offset..src_end]);
            }
        }
        Ok(())
    }

    #[inline]
    fn staging_root_frame_count(&self, _root: &Self::StagingRoot) -> u32 {
        0
    }

    #[inline]
    fn pt_frames_for_staging_page(&self, _root: &Self::StagingRoot, _virt: VirtAddr) -> u32 {
        0
    }

    #[inline]
    fn published_root_frame_count(&self, _root: &Self::PublishedRoot) -> u32 {
        0
    }

    #[inline]
    fn pt_frames_for_published_page(&self, _root: &Self::PublishedRoot, _virt: VirtAddr) -> u32 {
        0
    }
}

/// Align `addr` down to the containing `FRAME_SIZE` page boundary.
#[inline]
pub(crate) const fn page_floor_u64(addr: u64) -> u64 {
    addr & !((FRAME_SIZE as u64) - 1)
}

/// Align `addr` up to the next `FRAME_SIZE` page boundary without wrapping.
#[inline]
pub(crate) const fn page_ceil_u64(addr: u64) -> Option<u64> {
    let mask = (FRAME_SIZE as u64) - 1;
    match addr.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Two-phase, page-boundary-aware checked write into an unpublished `StagingRoot`.
pub fn write_staging_virt_bytes<M: PageMapper>(
    mapper: &mut M,
    root: &M::StagingRoot,
    va: u64,
    data: &[u8],
) -> Result<(), MemError> {
    if data.is_empty() {
        return Ok(());
    }
    let len_u64 = u64::try_from(data.len()).map_err(|_| MemError::AddressOverflow)?;
    let end = va.checked_add(len_u64).ok_or(MemError::AddressOverflow)?;
    if end > USER_VA_LIMIT as u64 {
        return Err(MemError::InvalidVirtualAddress(va));
    }

    // Phase 1: Validate all destination pages before mutating any byte.
    let mut cursor = va;
    let mut src_off = 0usize;
    while cursor < end {
        let page_va = page_floor_u64(cursor);
        let page_off =
            usize::try_from(cursor - page_va).map_err(|_| MemError::AddressOverflow)?;
        let span_len = (FRAME_SIZE - page_off).min(data.len() - src_off);
        let virt = VirtAddr(usize::try_from(page_va).map_err(|_| MemError::AddressOverflow)?);
        let cursor_va = VirtAddr(usize::try_from(cursor).map_err(|_| MemError::AddressOverflow)?);
        let (_frame, prot) = mapper
            .lookup_staging(root, virt)
            .ok_or(MemError::UnmappedAddress(cursor_va))?;
        if !prot.permits_write() {
            return Err(MemError::WriteToNonWritablePage(virt));
        }
        cursor += span_len as u64;
        src_off += span_len;
    }

    // Phase 2: All destination pages are mapped and writable; commit byte chunks.
    let mut cursor = va;
    let mut src_off = 0usize;
    while cursor < end {
        let page_va = page_floor_u64(cursor);
        let page_off =
            usize::try_from(cursor - page_va).map_err(|_| MemError::AddressOverflow)?;
        let span_len = (FRAME_SIZE - page_off).min(data.len() - src_off);
        let virt = VirtAddr(usize::try_from(page_va).map_err(|_| MemError::AddressOverflow)?);
        let cursor_va = VirtAddr(usize::try_from(cursor).map_err(|_| MemError::AddressOverflow)?);
        let (frame, _prot) = mapper
            .lookup_staging(root, virt)
            .ok_or(MemError::UnmappedAddress(cursor_va))?;
        mapper.write_frame(frame, page_off, &data[src_off..src_off + span_len])?;
        cursor += span_len as u64;
        src_off += span_len;
    }

    Ok(())
}

/// Two-phase, page-boundary-aware checked write into a live `PublishedRoot`.
pub fn write_virt_bytes<M: PageMapper>(
    mapper: &mut M,
    root: &M::PublishedRoot,
    va: u64,
    data: &[u8],
) -> Result<(), MemError> {
    if data.is_empty() {
        return Ok(());
    }
    let len_u64 = u64::try_from(data.len()).map_err(|_| MemError::AddressOverflow)?;
    let end = va.checked_add(len_u64).ok_or(MemError::AddressOverflow)?;
    if end > USER_VA_LIMIT as u64 {
        return Err(MemError::InvalidVirtualAddress(va));
    }

    let mut cursor = va;
    let mut src_off = 0usize;
    while cursor < end {
        let page_va = page_floor_u64(cursor);
        let page_off =
            usize::try_from(cursor - page_va).map_err(|_| MemError::AddressOverflow)?;
        let span_len = (FRAME_SIZE - page_off).min(data.len() - src_off);
        let virt = VirtAddr(usize::try_from(page_va).map_err(|_| MemError::AddressOverflow)?);
        let cursor_va = VirtAddr(usize::try_from(cursor).map_err(|_| MemError::AddressOverflow)?);
        let (_frame, prot) = mapper
            .lookup_published(root, virt)
            .ok_or(MemError::UnmappedAddress(cursor_va))?;
        if !prot.permits_write() {
            return Err(MemError::WriteToNonWritablePage(virt));
        }
        cursor += span_len as u64;
        src_off += span_len;
    }

    let mut cursor = va;
    let mut src_off = 0usize;
    while cursor < end {
        let page_va = page_floor_u64(cursor);
        let page_off =
            usize::try_from(cursor - page_va).map_err(|_| MemError::AddressOverflow)?;
        let span_len = (FRAME_SIZE - page_off).min(data.len() - src_off);
        let virt = VirtAddr(usize::try_from(page_va).map_err(|_| MemError::AddressOverflow)?);
        let cursor_va = VirtAddr(usize::try_from(cursor).map_err(|_| MemError::AddressOverflow)?);
        let (frame, _prot) = mapper
            .lookup_published(root, virt)
            .ok_or(MemError::UnmappedAddress(cursor_va))?;
        mapper.write_frame(frame, page_off, &data[src_off..src_off + span_len])?;
        cursor += span_len as u64;
        src_off += span_len;
    }

    Ok(())
}

/// Page-boundary-aware checked read from a live `PublishedRoot`.
pub fn read_virt_bytes<M: PageMapper>(
    mapper: &M,
    root: &M::PublishedRoot,
    va: u64,
    out: &mut [u8],
) -> Result<(), MemError> {
    if out.is_empty() {
        return Ok(());
    }
    let len_u64 = u64::try_from(out.len()).map_err(|_| MemError::AddressOverflow)?;
    let end = va.checked_add(len_u64).ok_or(MemError::AddressOverflow)?;
    if end > USER_VA_LIMIT as u64 {
        return Err(MemError::InvalidVirtualAddress(va));
    }

    let mut cursor = va;
    let mut dst_off = 0usize;
    while cursor < end {
        let page_va = page_floor_u64(cursor);
        let page_off =
            usize::try_from(cursor - page_va).map_err(|_| MemError::AddressOverflow)?;
        let span_len = (FRAME_SIZE - page_off).min(out.len() - dst_off);
        let virt = VirtAddr(usize::try_from(page_va).map_err(|_| MemError::AddressOverflow)?);
        let cursor_va = VirtAddr(usize::try_from(cursor).map_err(|_| MemError::AddressOverflow)?);
        let _ = mapper
            .lookup_published(root, virt)
            .ok_or(MemError::UnmappedAddress(cursor_va))?;
        cursor += span_len as u64;
        dst_off += span_len;
    }

    let mut cursor = va;
    let mut dst_off = 0usize;
    while cursor < end {
        let page_va = page_floor_u64(cursor);
        let page_off =
            usize::try_from(cursor - page_va).map_err(|_| MemError::AddressOverflow)?;
        let span_len = (FRAME_SIZE - page_off).min(out.len() - dst_off);
        let virt = VirtAddr(usize::try_from(page_va).map_err(|_| MemError::AddressOverflow)?);
        let cursor_va = VirtAddr(usize::try_from(cursor).map_err(|_| MemError::AddressOverflow)?);
        let (frame, _prot) = mapper
            .lookup_published(root, virt)
            .ok_or(MemError::UnmappedAddress(cursor_va))?;
        mapper.read_frame(frame, page_off, &mut out[dst_off..dst_off + span_len])?;
        cursor += span_len as u64;
        dst_off += span_len;
    }

    Ok(())
}
