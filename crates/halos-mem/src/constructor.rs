//! Zero-Writable-Instant W^X Atomic Kernel Constructor Primitive
//! (`HALOS-MEMORY-SPEC-v0_6_0.md §4.4, §5.2–§5.3, §6`, `SENTINEL-SPEC §3.5, §5.4`).
//!
//! Key v0.6.0 guarantees enforced structurally:
//! - **Zero-Writable-Instant W^X (`NO-TEXT-RELOC-EVER`):** Rejects any relocation
//!   whose 8-byte span `[at_va, at_va + 8)` does not lie wholly within a single
//!   `SegmentPerms::ReadWrite` or `SegmentPerms::RelRo` segment
//!   (`MemError::TextRelocationForbidden`). Every physical frame is populated
//!   (file bytes, BSS zeroes, and `ReadWrite`/`RelRo` relocations) through
//!   [`PageMapper::write_frame`] (`PHYS_MAP_BASE`) **before** installing its user
//!   PTE **once** with its final [`Protection`] (`ReadExecute` for `.text`,
//!   `ReadOnly` for `.rodata` & `RelRo`, `ReadWrite` for `.data`/`.bss`/`HEAP`/`STACK`).
//! - **Unbounded Intrusive Frame Staging (`OwnedFrameChain`):** Abolishes fixed
//!   `DEFAULT_STAGING_FRAMES` array caps; every allocated frame is linked into a
//!   linear [`OwnedFrameChain`] and reclaimed atomically on rollback with zero leaks.
//! - **Pure MAC-Free Slot Capabilities:** Installs `CapSlot(0)` (`HEAP`) and
//!   applies atomic [`SlotMutation`]s via [`CSpace::apply_slot_mutations`] under
//!   live [`DomainTable`] ceilings and [`CapReclaimer`] linear grant teardown.
//! - **`Protection::None` Guard Pages & `StartRecord` v2 (`160` bytes).**

use core::mem::{align_of, offset_of, size_of};

use halos_abi::memory::{ExecFlavour, MAX_FRAME_BYTES, ProgramAbi, RuntimeSubstrate};
use halos_abi::privileged::{
    MAX_SEGMENTS, ManifestBuf, Relocation, RelocationKind, Segment, SegmentPerms,
};
use halos_abi::types::ct_eq_32;
use halos_abi::{
    AT_HALOS_HANDLE_BASE, AT_HALOS_HANDLE_COUNT, AT_HALOS_HEAP_LEN, AT_HALOS_HEAP_START, AT_NULL,
    AT_PAGESZ, CAP_SLOT_HEAP, CAPTURED_FRAME_HEADER_SIZE, CapGrantSpec, CapturedFrameHeader, Epoch,
    FRAME_SIZE, HandleKind, MAX_CSPACE_SLOTS, MAX_REGIONS, MAX_START_HANDLES, PageRange, ProcessId,
    Protection, RegionAttrs, RegionId, ResourceBudget, START_RECORD_MAGIC, START_RECORD_VERSION,
    SlotMutation, SlotOp, StartHandle, StartRecord, VirtAddr,
};
use halos_cap::{
    CSpace, CSpaceSlotEntry, CapError, CapReclaimer, ConstructCSpaceSpec, DomainHandle,
    DomainTable, KernelCap,
};
use halos_kmem::{FrameAllocator, FrameState, OwnedFrameChain, align_up};

use crate::error::MemError;
use crate::exec::{ExecState, FrameMeta};
use crate::mapper::{
    CacheMode, PageMapper, page_ceil_u64, page_floor_u64, read_virt_bytes,
    write_staging_virt_bytes,
};
use crate::region::Region;
use crate::space::{
    AddressSpace, ProcessMemory, USER_VA_LIMIT, USER_VA_MIN, publish_memory_into_slot,
    publish_staging_memory_into_slot, reclaim_published_memory, reclaim_staging_memory,
    reclaim_staging_root_and_regions,
};

/// Byte size of `#[repr(C)] StartRecord` v2 (288 bytes; `ARCH-QA-LOG QA-026`).
pub const START_RECORD_BYTES: usize = size_of::<StartRecord>();

// Compile-time layout proofs ensuring safe byte serialization matches `#[repr(C)]`
// field-for-field with zero `unsafe`.
const _: () = {
    assert!(START_RECORD_BYTES == 32 + MAX_START_HANDLES * 8);
    assert!(START_RECORD_BYTES == 288);
    assert!(align_of::<StartRecord>() == 8);
    assert!(offset_of!(StartRecord, magic) == 0);
    assert!(offset_of!(StartRecord, version) == 4);
    assert!(offset_of!(StartRecord, handle_count) == 6);
    assert!(offset_of!(StartRecord, heap_start) == 8);
    assert!(offset_of!(StartRecord, heap_len) == 16);
    assert!(offset_of!(StartRecord, rehydrated_from_epoch) == 24);
    assert!(offset_of!(StartRecord, handles) == 32);

    assert!(size_of::<StartHandle>() == 8);
    assert!(offset_of!(StartHandle, slot) == 0);
    assert!(offset_of!(StartHandle, kind) == 4);
};

/// Input bundle for the v0.6.0 pure slot-capability kernel constructor primitive
/// (`HALOS-MEMORY §6`, `QA-018`).
#[derive(Copy, Clone, Debug)]
pub struct ConstructRequest<'a> {
    pub pid: ProcessId,
    pub epoch: Epoch,
    /// Target process's live failure domain (enforces `DomainPolicy` ceilings).
    pub target_domain: DomainHandle,
    /// Originating domain stamped onto the synthesized `CapSlot(0)` `HEAP` grant.
    pub grant_domain: DomainHandle,
    /// Validated manifest carrying `manifest.load_bias` (`QA-005`).
    pub manifest: &'a ManifestBuf,
    pub budget: ResourceBudget,
    pub image_bytes: &'a [u8],
    /// Atomic slot mutations applied to the process's `CSpace` during construction.
    pub install_mutations: &'a [SlotMutation],
    pub allow_systemv_amd64: bool,
    /// Monotonic synthesized-region VA window start (typically `DEFAULT_SYNTH_VA_BASE`).
    pub synth_va_base: usize,
    /// Monotonic synthesized-region VA window exclusive limit (typically `USER_SPACE_VA_LIMIT`).
    pub synth_va_limit: usize,
    /// Per-core scan hint index for the physical [`FrameAllocator`].
    pub core: usize,
    /// Optional explicit prior epoch for `StartRecord.rehydrated_from_epoch`.
    /// When `initial_frame` is `Some(_)`, `CapturedFrameHeader.prior_epoch` is
    /// authoritative (and must match `rehydrated_from_epoch` if both are `Some`).
    pub rehydrated_from_epoch: Option<Epoch>,
}

/// Bundled Ring-0 constructor services passed to [`construct_address_space`] and
/// [`construct_address_space_with_rehydration`].
pub struct ConstructServices<'a, M, R: CapReclaimer> {
    pub mapper: &'a mut M,
    pub frame_alloc: &'a FrameAllocator,
    pub domains: &'a mut DomainTable,
    pub reclaimer: &'a mut R,
}

/// Fully staged, unpublished address space ready for atomic `CSpace` commit and
/// direct publication into single-root `ProcessSlotState::Constructed` (`QA-015`).
///
/// Created by [`stage_address_space_standalone`] after 100% of memory staging
/// and `write_virt_bytes` have succeeded without mutating `cspace` or
/// `caller_cspace`.
#[derive(Debug)]
pub struct StagedAddressSpace<R> {
    mem: ProcessMemory<R>,
    heap_region_id: RegionId,
}

impl<R> StagedAddressSpace<R> {
    /// Synthesized `HEAP` region identifier to install at `CapSlot(0)`.
    #[inline]
    pub const fn heap_region_id(&self) -> RegionId {
        self.heap_region_id
    }

    /// Execution state (`Stackless(FrameMeta)` or `Stackful { .. }`) of the staged process.
    #[inline]
    pub const fn exec(&self) -> ExecState {
        self.mem.exec
    }

    /// Usable bump-allocator capacity in bytes (`heap_range.end() - heap_bump_start`).
    #[inline]
    pub const fn arena_capacity(&self) -> usize {
        self.mem.arena_capacity()
    }

    /// Physical frames currently charged to `self.mem.domain`.
    #[inline]
    pub const fn charged_frames(&self) -> u32 {
        self.mem.charged_frames()
    }

    /// Map the 33-frame `KernelStatic` `TopologyStateRegion` into this unpublished
    /// `SupervisorCore` staging address space (**0 IPIs**, **0 `DomainTable` `UserRam`
    /// quota charge**; `SENTINEL-SPEC §4.3.2`, `HALOS-MEMORY §4.4`).
    #[inline(never)]
    pub fn map_topology_state_region<M: PageMapper<StagingRoot = R>>(
        &mut self,
        mapper: &mut M,
        topo: &crate::topology_region::TopologyStateFrames,
    ) -> Result<(RegionId, RegionId), MemError> {
        crate::topology_region::map_topology_state_region_staging(&mut self.mem, mapper, topo)
    }

    /// Linearly publish this staged address space (`StagingRoot` → `PublishedRoot`)
    /// directly into `out`, avoiding extra by-value stack copies on Ring 0.
    #[inline(never)]
    pub fn publish_into_slot<M: PageMapper<StagingRoot = R>>(
        self,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
        domains: &mut DomainTable,
        out: &mut Option<ProcessMemory<M::PublishedRoot>>,
    ) -> Result<(), MemError> {
        publish_memory_into_slot(self.mem, mapper, frame_alloc, domains, out)
    }

    /// Linearly publish this staged address space (`StagingRoot` → `PublishedRoot`)
    /// for direct embedding inside single-root `ProcessSlotState::Constructed`
    /// (`QA-011`, `QA-013`).
    ///
    /// On `publish_root` error, rolls back 100% of staged frames, unpublished PT
    /// root (0 IPIs), and domain frame charges.
    #[inline(never)]
    pub fn publish_into_memory<M: PageMapper<StagingRoot = R>>(
        self,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
        domains: &mut DomainTable,
    ) -> Result<ProcessMemory<M::PublishedRoot>, MemError> {
        let mut out = None;
        self.publish_into_slot(mapper, frame_alloc, domains, &mut out)?;
        let Some(published) = out else {
            return Err(MemError::InvalidAddressSpaceBounds);
        };
        Ok(published)
    }

    /// Roll back 100% of staged mappings, physical frames, unpublished
    /// `StagingRoot` (0 IPIs), and domain frame charges (`QA-011`).
    #[inline(never)]
    pub fn rollback<M: PageMapper<StagingRoot = R>>(
        mut self,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
        domains: &mut DomainTable,
    ) {
        reclaim_staging_root_and_regions(
            self.mem.space.root,
            self.mem.domain,
            self.mem.charged_frames,
            &mut self.mem.regions,
            mapper,
            frame_alloc,
            domains,
        );
    }
}

/// Number of regions synthesized by the constructor beyond manifest segments.
#[inline]
pub const fn synthesized_region_count(abi: ProgramAbi, has_tls: bool) -> usize {
    abi.synthesized_region_count(has_tls)
}

/// Encode a [`StartHandle`] into the `u64` value carried by
/// `AT_HALOS_HANDLE_BASE + i` in the stackful System V auxiliary vector.
#[inline]
pub const fn encode_auxv_handle(handle: StartHandle) -> u64 {
    (handle.slot as u64) | ((handle.kind as u32 as u64) << 32)
}

/// Decode a `u64` value from `AT_HALOS_HANDLE_BASE + i` back into a
/// [`StartHandle`].
#[inline]
pub const fn decode_auxv_handle(raw: u64) -> Option<StartHandle> {
    let bytes = raw.to_le_bytes();
    let slot = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let kind_raw = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    match HandleKind::from_u32(kind_raw) {
        Some(kind) => Some(StartHandle { slot, kind }),
        None => None,
    }
}

/// Map a live [`KernelCap`] variant onto its canonical v0.6.0 [`HandleKind`] (`0..=8`).
#[inline]
pub const fn kernel_cap_handle_kind(cap: &KernelCap) -> HandleKind {
    match cap {
        KernelCap::Memory { .. } => HandleKind::RegionGrant,
        KernelCap::Endpoint { .. } => HandleKind::Endpoint,
        KernelCap::ImageRead { .. } => HandleKind::ImageRead,
        KernelCap::Authority { .. } => HandleKind::Authority,
        KernelCap::DeviceIo { .. } => HandleKind::DeviceIo,
        KernelCap::IoQueue { .. } => HandleKind::IoQueue,
        KernelCap::Trace { .. } => HandleKind::TraceSession,
        KernelCap::VfsMount { .. } => HandleKind::VfsMount,
        KernelCap::SystemShutdown { .. } => HandleKind::SystemShutdown,
    }
}

/// Serialize a [`StartRecord`] v2 (`160` bytes) into its exact `#[repr(C)]`
/// little-endian bytes without `unsafe`.
pub fn encode_start_record_bytes(record: &StartRecord) -> [u8; START_RECORD_BYTES] {
    let mut out = [0u8; START_RECORD_BYTES];
    out[0..4].copy_from_slice(&record.magic.to_le_bytes());
    out[4..6].copy_from_slice(&record.version.to_le_bytes());
    out[6..8].copy_from_slice(&record.handle_count.to_le_bytes());
    out[8..16].copy_from_slice(&record.heap_start.to_le_bytes());
    out[16..24].copy_from_slice(&record.heap_len.to_le_bytes());
    out[24..32].copy_from_slice(&record.rehydrated_from_epoch.to_le_bytes());
    for (i, handle) in record.handles.iter().enumerate() {
        let base = 32 + i * 8;
        out[base..base + 4].copy_from_slice(&handle.slot.to_le_bytes());
        out[base + 4..base + 8].copy_from_slice(&(handle.kind as u32).to_le_bytes());
    }
    out
}

/// Decode a [`StartRecord`] v2 (`160` bytes) from its exact `#[repr(C)]`
/// little-endian bytes without `unsafe`.
pub fn decode_start_record_bytes(bytes: &[u8; START_RECORD_BYTES]) -> Result<StartRecord, MemError> {
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    let handle_count = u16::from_le_bytes([bytes[6], bytes[7]]);
    let heap_start = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let heap_len = u64::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
    ]);
    let rehydrated_from_epoch = u64::from_le_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);

    let mut handles = [StartHandle::EMPTY; MAX_START_HANDLES];
    for (i, dst) in handles.iter_mut().enumerate() {
        let base = 32 + i * 8;
        let slot = u32::from_le_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]);
        let kind_raw = u32::from_le_bytes([
            bytes[base + 4],
            bytes[base + 5],
            bytes[base + 6],
            bytes[base + 7],
        ]);
        let kind = if i < handle_count as usize {
            HandleKind::from_u32(kind_raw).ok_or(MemError::InvalidBudget)?
        } else {
            HandleKind::from_u32(kind_raw).unwrap_or(HandleKind::RegionGrant)
        };
        *dst = StartHandle { slot, kind };
    }

    Ok(StartRecord {
        magic,
        version,
        handle_count,
        heap_start,
        heap_len,
        rehydrated_from_epoch,
        handles,
    })
}

/// Read and decode a [`StartRecord`] v2 from a live published address space at `heap_base`.
pub fn read_start_record<M: PageMapper>(
    mapper: &M,
    root: &M::PublishedRoot,
    heap_base: VirtAddr,
) -> Result<StartRecord, MemError> {
    let mut raw = [0u8; START_RECORD_BYTES];
    read_virt_bytes(mapper, root, heap_base.as_usize() as u64, &mut raw)?;
    decode_start_record_bytes(&raw)
}

struct ValidatedPlan {
    seg_ranges: [PageRange; MAX_SEGMENTS],
    seg_virt_addrs: [u64; MAX_SEGMENTS],
    biased_entry: u64,
    heap_aligned_len: usize,
    model_plan: ModelPlan,
}

impl ValidatedPlan {
    const EMPTY: Self = Self {
        seg_ranges: [PageRange {
            start: VirtAddr(0),
            len: 0,
        }; MAX_SEGMENTS],
        seg_virt_addrs: [0u64; MAX_SEGMENTS],
        biased_entry: 0,
        heap_aligned_len: 0,
        model_plan: ModelPlan::Stackful {
            stack_aligned_len: 0,
            tls_aligned_len: None,
        },
    };
}

enum ModelPlan {
    Stackless {
        frame_bytes: u32,
        initial_state: u32,
        schema_hash: [u8; 32],
        root_frame_offset: usize,
        heap_bump_offset: usize,
    },
    Stackful {
        stack_aligned_len: usize,
        tls_aligned_len: Option<usize>,
    },
}

/// Unbounded linear frame staging state (`OwnedFrameChain`-backed; zero fixed
/// frame array caps!). Embeds [`ProcessMemory<Option<R>>`] directly so staging,
/// optional `TopologyStateRegion` attachment, rollback, and publication operate
/// in-place via `&mut` without moving `~3 KiB` structs by value (`QA-011`).
struct LinearStaging<R> {
    mem: ProcessMemory<Option<R>>,
    /// In-progress frame chain for the region currently being allocated & mapped.
    in_progress_chain: OwnedFrameChain,
    owner_tag: u32,
}

impl<R> LinearStaging<R> {
    #[inline]
    fn from_validated(root: R, req: &ConstructRequest<'_>, initial_pt_frames: u32) -> Self {
        let pid_bytes = req.pid.get().to_le_bytes();
        let owner_tag =
            u32::from_le_bytes([pid_bytes[0], pid_bytes[1], pid_bytes[2], pid_bytes[3]]);
        let max_regions_cap = u32::try_from(MAX_REGIONS).unwrap_or(u32::MAX);
        Self {
            mem: ProcessMemory {
                pid: req.pid,
                epoch: req.epoch,
                domain: req.target_domain,
                space: AddressSpace::from_validated(
                    Some(root),
                    req.synth_va_base,
                    req.synth_va_limit,
                ),
                heap_range: PageRange {
                    start: VirtAddr(USER_VA_MIN),
                    len: FRAME_SIZE,
                },
                heap_bump_start: USER_VA_MIN,
                exec: ExecState::Stackful {
                    stack_region: RegionId(0),
                    guard_region: RegionId(0),
                    entry_ip: VirtAddr(USER_VA_MIN),
                    initial_sp: VirtAddr(USER_VA_MIN),
                },
                max_regions: req.budget.max_regions.min(max_regions_cap),
                charged_frames: initial_pt_frames,
                regions: [const { None }; MAX_REGIONS],
                region_count: 0,
            },
            in_progress_chain: OwnedFrameChain::empty(FrameState::UserRam),
            owner_tag,
        }
    }

    #[inline]
    const fn space_mut(&mut self) -> &mut AddressSpace<Option<R>> {
        &mut self.mem.space
    }

    #[inline]
    fn root_ref(&self) -> Result<&R, MemError> {
        self.mem
            .space
            .root
            .as_ref()
            .ok_or(MemError::InvalidAddressSpaceBounds)
    }

    #[inline]
    fn root_mut(&mut self) -> Result<&mut R, MemError> {
        self.mem
            .space
            .root
            .as_mut()
            .ok_or(MemError::InvalidAddressSpaceBounds)
    }

    #[inline]
    fn reserve_non_overlapping(&mut self, size: usize) -> Option<PageRange> {
        self.mem
            .space
            .reserve_non_overlapping(size, &self.mem.regions)
    }

    /// Begin staging a contiguous `RegionBacking::Ram` region.
    fn begin_ram_region(&mut self) {
        assert!(
            self.in_progress_chain.is_empty(),
            "halos-mem: begin_ram_region called with unconsumed in_progress_chain"
        );
    }

    /// Charge `domains` for 1 `UserRam` frame + any required intermediate
    /// page-table frames, allocate & populate through `PHYS_MAP_BASE` BEFORE
    /// installing any user PTE, map the page ONCE into `StagingRoot` (0 IPIs)
    /// with its final W^X `prot`, and link the linear [`halos_kmem::OwnedPhysFrame`]
    /// into `self.in_progress_chain`.
    fn claim_populate_and_map_page<M: PageMapper<StagingRoot = R>>(
        &mut self,
        hw: (&mut M, &FrameAllocator),
        domains: &mut DomainTable,
        core: usize,
        virt: VirtAddr,
        prot: Protection,
        populate: impl FnOnce(&mut M, halos_kmem::PhysFrameId) -> Result<(), MemError>,
    ) -> Result<(), MemError> {
        let (mapper, frame_alloc) = hw;
        let needed_pt = mapper.pt_frames_for_staging_page(self.root_ref()?, virt);
        let charge = 1u32
            .checked_add(needed_pt)
            .ok_or(MemError::Cap(CapError::MemoryBudgetExceeded))?;
        domains.charge_frames(self.mem.domain, charge)?;
        self.mem.charged_frames = self.mem.charged_frames.saturating_add(charge);

        let Some(frame) = frame_alloc.alloc_frame_from(core, FrameState::UserRam) else {
            domains.credit_frames(self.mem.domain, charge);
            self.mem.charged_frames = self.mem.charged_frames.saturating_sub(charge);
            return Err(MemError::OutOfFrames);
        };
        let fid = frame.id();

        if let Err(err) = mapper.zero_frame(fid) {
            frame_alloc.free_frame(frame, FrameState::UserRam);
            domains.credit_frames(self.mem.domain, charge);
            self.mem.charged_frames = self.mem.charged_frames.saturating_sub(charge);
            return Err(err);
        }

        if let Err(err) = populate(mapper, fid) {
            frame_alloc.free_frame(frame, FrameState::UserRam);
            domains.credit_frames(self.mem.domain, charge);
            self.mem.charged_frames = self.mem.charged_frames.saturating_sub(charge);
            return Err(err);
        }

        let pt_before = mapper.staging_root_frame_count(self.root_ref()?);
        let map_res = {
            let root = self.root_mut()?;
            mapper.map_staging_page(root, virt, fid, prot, CacheMode::WriteBack)
        };
        let pt_after = mapper.staging_root_frame_count(self.root_ref()?);
        let actual_pt = pt_after.saturating_sub(pt_before);

        if let Err(err) = map_res {
            frame_alloc.free_frame(frame, FrameState::UserRam);
            // Credit back the unused charge; any PT frames actually attached to
            // `root` remain charged until `rollback()` calls `destroy_staging_root()`.
            let unused = charge.saturating_sub(actual_pt);
            domains.credit_frames(self.mem.domain, unused);
            self.mem.charged_frames = self.mem.charged_frames.saturating_sub(unused);
            return Err(err);
        }

        // Reconcile actual PT frames allocated vs. pre-charged estimate.
        if actual_pt > needed_pt {
            let extra = actual_pt - needed_pt;
            if let Err(err) = domains.charge_frames(self.mem.domain, extra) {
                frame_alloc.free_frame(frame, FrameState::UserRam);
                domains.credit_frames(self.mem.domain, 1);
                self.mem.charged_frames = self.mem.charged_frames.saturating_sub(1);
                return Err(err.into());
            }
            self.mem.charged_frames = self.mem.charged_frames.saturating_add(extra);
        } else if actual_pt < needed_pt {
            let refund = needed_pt - actual_pt;
            domains.credit_frames(self.mem.domain, refund);
            self.mem.charged_frames = self.mem.charged_frames.saturating_sub(refund);
        }

        frame_alloc.link_frame_chain(&mut self.in_progress_chain, frame, self.owner_tag);
        Ok(())
    }

    /// Finalize the in-progress RAM region and transfer its linear
    /// [`OwnedFrameChain`] into `self.mem.regions`.
    fn finish_ram_region(
        &mut self,
        epoch: Epoch,
        range: PageRange,
        prot: Protection,
        attrs: RegionAttrs,
    ) -> Result<RegionId, MemError> {
        if self.mem.region_count >= MAX_REGIONS {
            return Err(MemError::RegionLimitExceeded);
        }
        let chain = core::mem::replace(
            &mut self.in_progress_chain,
            OwnedFrameChain::empty(FrameState::UserRam),
        );
        let id_u16 =
            u16::try_from(self.mem.region_count).map_err(|_| MemError::RegionLimitExceeded)?;
        let id = RegionId(id_u16);
        self.mem.regions[self.mem.region_count] =
            Some(Region::new_ram(id, epoch, range, prot, attrs, chain));
        self.mem.region_count += 1;
        Ok(id)
    }

    /// Record an unmapped `Protection::None` `GUARD` region (0 frames, 0 PTEs).
    fn push_guard_region(&mut self, epoch: Epoch, range: PageRange) -> Result<RegionId, MemError> {
        if self.mem.region_count >= MAX_REGIONS {
            return Err(MemError::RegionLimitExceeded);
        }
        let id_u16 =
            u16::try_from(self.mem.region_count).map_err(|_| MemError::RegionLimitExceeded)?;
        let id = RegionId(id_u16);
        self.mem.regions[self.mem.region_count] = Some(Region::new_guard(id, epoch, range));
        self.mem.region_count += 1;
        Ok(id)
    }

    #[inline]
    fn set_finalized_meta(&mut self, heap_range: PageRange, heap_bump_start: usize, exec: ExecState) {
        self.mem.heap_range = heap_range;
        self.mem.heap_bump_start = heap_bump_start;
        self.mem.exec = exec;
    }

    /// Consume staging into a [`StagedAddressSpace`] once all mappings succeed.
    fn into_staged(
        mut self,
        heap_region_id: RegionId,
        heap_range: PageRange,
        heap_bump_start: usize,
        exec: ExecState,
    ) -> Result<StagedAddressSpace<R>, MemError> {
        self.set_finalized_meta(heap_range, heap_bump_start, exec);
        let Some(root) = self.mem.space.root.take() else {
            return Err(MemError::InvalidAddressSpaceBounds);
        };
        let mut space =
            AddressSpace::from_validated(root, self.mem.space.next_base(), self.mem.space.limit());
        space.copy_mapped_ranges_from(&self.mem.space);
        Ok(StagedAddressSpace {
            mem: ProcessMemory {
                pid: self.mem.pid,
                epoch: self.mem.epoch,
                domain: self.mem.domain,
                space,
                heap_range: self.mem.heap_range,
                heap_bump_start: self.mem.heap_bump_start,
                exec: self.mem.exec,
                max_regions: self.mem.max_regions,
                charged_frames: self.mem.charged_frames,
                regions: self.mem.regions,
                region_count: self.mem.region_count,
            },
            heap_region_id,
        })
    }

    /// Roll back 100% of staged mappings in-place via `&mut self`, free every
    /// physical frame linearly via `free_frame_chain`, destroy the unpublished
    /// `StagingRoot` (0 IPIs), and credit 100% of charged frames back to
    /// `domains` (`QA-011`).
    #[inline(never)]
    fn rollback<M: PageMapper<StagingRoot = R>>(
        &mut self,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
        domains: &mut DomainTable,
    ) {
        let chain = core::mem::replace(
            &mut self.in_progress_chain,
            OwnedFrameChain::empty(FrameState::UserRam),
        );
        frame_alloc.free_frame_chain(chain, FrameState::UserRam);
        reclaim_staging_memory(&mut self.mem, mapper, frame_alloc, domains);
    }
}

/// Non-destructively pre-compute the exact post-mutation `StartHandle` array
/// (including `CapSlot(0)` self-HEAP) BEFORE staging memory or mutating either
/// `target_cspace` or `caller_cspace` (`MF-5` rollback atomicity).
#[inline(never)]
fn predict_start_handles_into(
    cspace: &CSpace,
    caller_cspace: Option<&CSpace>,
    domains: &DomainTable,
    mutations: &[SlotMutation],
    handles_out: &mut [StartHandle; MAX_START_HANDLES],
) -> Result<usize, MemError> {
    // CapSlot(0) must be empty before construction installs self-HEAP.
    if cspace.get_raw(CAP_SLOT_HEAP).is_ok() {
        return Err(MemError::Cap(CapError::SlotOccupied));
    }
    let mut predicted: [Option<HandleKind>; MAX_CSPACE_SLOTS] = [None; MAX_CSPACE_SLOTS];
    for (slot, entry) in cspace.iter() {
        predicted[slot.index()] = Some(kernel_cap_handle_kind(&entry.cap));
    }
    // Self-HEAP will occupy slot 0.
    predicted[CAP_SLOT_HEAP.index()] = Some(HandleKind::RegionGrant);

    let mut seen_mask = 0u64;
    for m in mutations {
        if !m.target_slot.is_valid() {
            return Err(MemError::Cap(CapError::InvalidSlot));
        }
        let idx = m.target_slot.index();
        let bit = 1u64 << idx;
        if (seen_mask & bit) != 0 {
            return Err(MemError::Cap(CapError::DuplicateMutationSlot));
        }
        seen_mask |= bit;

        match &m.op {
            SlotOp::Keep => {}
            SlotOp::Revoke => {
                if m.target_slot == CAP_SLOT_HEAP {
                    return Err(MemError::Cap(CapError::HeapSlotImmutable));
                }
                predicted[idx] = None;
            }
            SlotOp::Replace(spec) => {
                if m.target_slot == CAP_SLOT_HEAP {
                    return Err(MemError::Cap(CapError::HeapSlotImmutable));
                }
                let kind = match *spec {
                    CapGrantSpec::DelegateFromCaller {
                        caller_slot,
                        move_from_caller,
                        ..
                    } => {
                        let caller = caller_cspace.ok_or(MemError::Cap(CapError::InvalidGrantSpec))?;
                        if move_from_caller && caller_slot == CAP_SLOT_HEAP {
                            return Err(MemError::Cap(CapError::HeapSlotImmutable));
                        }
                        let src_entry = caller.get_live(domains, caller_slot)?;
                        kernel_cap_handle_kind(&src_entry.cap)
                    }
                    CapGrantSpec::MintEndpoint { .. } => HandleKind::Endpoint,
                    CapGrantSpec::MintImageRead { .. } => HandleKind::ImageRead,
                    CapGrantSpec::MintDeviceIo { .. } => HandleKind::DeviceIo,
                    CapGrantSpec::MintIoQueue { .. } => HandleKind::IoQueue,
                    CapGrantSpec::MintTraceSession { .. } => HandleKind::TraceSession,
                    CapGrantSpec::MintSupervisor { .. } => HandleKind::Authority,
                    CapGrantSpec::MintVfsMount { .. } => HandleKind::VfsMount,
                    CapGrantSpec::MintShutdown => HandleKind::SystemShutdown,
                };
                predicted[idx] = Some(kind);
            }
        }
    }

    *handles_out = [StartHandle::EMPTY; MAX_START_HANDLES];
    let mut count = 0usize;
    for (slot_idx, kind_opt) in predicted.iter().enumerate() {
        if let Some(kind) = *kind_opt {
            if count >= MAX_START_HANDLES {
                return Err(MemError::TooManyHandles);
            }
            handles_out[count] = StartHandle {
                slot: u32::try_from(slot_idx).map_err(|_| MemError::TooManyHandles)?,
                kind,
            };
            count += 1;
        }
    }
    Ok(count)
}

fn validate_segments_into(
    req: &ConstructRequest<'_>,
    segments: &[Segment],
    load_bias: u64,
    image_len_u64: u64,
    seg_ranges: &mut [PageRange; MAX_SEGMENTS],
    seg_virt_addrs: &mut [u64; MAX_SEGMENTS],
) -> Result<(), MemError> {
    *seg_ranges = [PageRange::default(); MAX_SEGMENTS];
    *seg_virt_addrs = [0u64; MAX_SEGMENTS];

    for (idx, seg) in segments.iter().enumerate() {
        if seg.mem_size == 0 || seg.file_size > seg.mem_size {
            return Err(MemError::InvalidSegment { index: idx });
        }
        let src_end = seg
            .source_offset
            .checked_add(seg.file_size)
            .ok_or(MemError::SourceOutOfBounds { index: idx })?;
        if src_end > image_len_u64 {
            return Err(MemError::SourceOutOfBounds { index: idx });
        }

        let biased_va = seg
            .virt_addr
            .checked_add(load_bias)
            .ok_or(MemError::AddressOverflow)?;
        let seg_end = biased_va
            .checked_add(seg.mem_size)
            .ok_or(MemError::AddressOverflow)?;
        let page_start = page_floor_u64(biased_va);
        let page_end = page_ceil_u64(seg_end).ok_or(MemError::AddressOverflow)?;

        if page_start < USER_VA_MIN as u64
            || page_end > USER_VA_LIMIT as u64
            || page_end > req.synth_va_limit as u64
            || page_start >= page_end
        {
            return Err(MemError::InvalidVirtualAddress(biased_va));
        }

        let start_usize = usize::try_from(page_start).map_err(|_| MemError::AddressOverflow)?;
        let len_usize =
            usize::try_from(page_end - page_start).map_err(|_| MemError::AddressOverflow)?;
        let range = PageRange::new(VirtAddr(start_usize), len_usize)
            .ok_or(MemError::AddressOverflow)?;

        for (prev_idx, prev_range) in seg_ranges[..idx].iter().enumerate() {
            if prev_range.overlaps(range) {
                return Err(MemError::OverlappingSegments {
                    first: prev_idx,
                    second: idx,
                });
            }
        }
        seg_ranges[idx] = range;
        seg_virt_addrs[idx] = biased_va;
    }

    Ok(())
}

fn validate_relocations(
    segments: &[Segment],
    seg_virt_addrs: &[u64; MAX_SEGMENTS],
    relocations: &[Relocation],
    load_bias: u64,
) -> Result<(), MemError> {
    // Normative `NO-TEXT-RELOC-EVER` (`HALOS-MEMORY §6.1`, `SENTINEL-SPEC §5.4`):
    // Every relocation's full 8-byte span `[biased_at, biased_at + 8)` MUST lie
    // wholly within a SINGLE `ReadWrite` or `RelRo` segment, AND its wide `i128`
    // arithmetic must fit in `u64`.
    for (idx, reloc) in relocations.iter().enumerate() {
        let biased_at = reloc
            .at_virt_addr
            .checked_add(load_bias)
            .ok_or(MemError::TextRelocationForbidden { index: idx })?;
        let reloc_end = biased_at
            .checked_add(8)
            .ok_or(MemError::TextRelocationForbidden { index: idx })?;
        let permitted = segments.iter().enumerate().any(|(s_idx, seg)| {
            let seg_va = seg_virt_addrs[s_idx];
            let seg_end = seg_va + seg.mem_size;
            seg.perms.permits_relocation() && biased_at >= seg_va && reloc_end <= seg_end
        });
        if !permitted {
            return Err(MemError::TextRelocationForbidden { index: idx });
        }
        let base: u64 = match reloc.kind {
            RelocationKind::Absolute64 => 0,
            RelocationKind::Relative64 => load_bias,
        };
        let wide = i128::from(base) + i128::from(reloc.addend);
        if u64::try_from(wide).is_err() {
            return Err(MemError::RelocationOverflow { index: idx });
        }
    }
    Ok(())
}

fn validate_model_plan(
    req: &ConstructRequest<'_>,
    manifest: &ManifestBuf,
    arena_bytes: usize,
    heap_aligned_len: usize,
    image_len_u64: u64,
) -> Result<ModelPlan, MemError> {
    match manifest.abi.flavour {
        ExecFlavour::Stackless {
            frame_bytes,
            initial_state,
            schema_hash,
        } => {
            if frame_bytes == 0
                || (frame_bytes as usize) > MAX_FRAME_BYTES
                || !frame_bytes.is_multiple_of(8)
                || schema_hash == [0u8; 32]
            {
                return Err(MemError::InvalidRootFrame);
            }
            if manifest.stack.size != 0 || req.budget.stack_bytes != 0 {
                return Err(MemError::InvalidStackSize);
            }
            let root_frame_offset =
                align_up(START_RECORD_BYTES, 16).ok_or(MemError::AddressOverflow)?;
            let root_frame_end = root_frame_offset
                .checked_add(frame_bytes as usize)
                .ok_or(MemError::AddressOverflow)?;
            let heap_bump_offset = align_up(root_frame_end, 16).ok_or(MemError::AddressOverflow)?;

            if root_frame_end > arena_bytes || heap_bump_offset >= heap_aligned_len {
                return Err(MemError::ArenaTooSmall);
            }
            Ok(ModelPlan::Stackless {
                frame_bytes,
                initial_state,
                schema_hash,
                root_frame_offset,
                heap_bump_offset,
            })
        }
        ExecFlavour::Stackful { stack_pages } => {
            if stack_pages == 0 {
                return Err(MemError::InvalidStackSize);
            }
            let expected_stack = u64::from(stack_pages)
                .checked_mul(FRAME_SIZE as u64)
                .ok_or(MemError::InvalidStackSize)?;
            if manifest.stack.size != expected_stack
                || req.budget.stack_bytes == 0
                || !req.budget.stack_bytes.is_multiple_of(FRAME_SIZE as u64)
                || manifest.stack.size > req.budget.stack_bytes
            {
                return Err(MemError::InvalidStackSize);
            }
            let stack_size_usize =
                usize::try_from(manifest.stack.size).map_err(|_| MemError::InvalidStackSize)?;
            let stack_aligned_len =
                align_up(stack_size_usize, FRAME_SIZE).ok_or(MemError::AddressOverflow)?;

            let tls_aligned_len = match manifest.tls {
                Some(tls) => {
                    if tls.mem_size == 0 || tls.file_size > tls.mem_size {
                        return Err(MemError::InvalidTls);
                    }
                    if tls.align != 0 && !tls.align.is_power_of_two() {
                        return Err(MemError::InvalidTls);
                    }
                    let tls_src_end = tls
                        .source_offset
                        .checked_add(tls.file_size)
                        .ok_or(MemError::InvalidTls)?;
                    if tls_src_end > image_len_u64 {
                        return Err(MemError::InvalidTls);
                    }
                    let tls_mem_usize =
                        usize::try_from(tls.mem_size).map_err(|_| MemError::InvalidTls)?;
                    let aligned =
                        align_up(tls_mem_usize, FRAME_SIZE).ok_or(MemError::AddressOverflow)?;
                    Some(aligned)
                }
                None => None,
            };

            Ok(ModelPlan::Stackful {
                stack_aligned_len,
                tls_aligned_len,
            })
        }
    }
}

/// Independent Ring-0 structural & `NO-TEXT-RELOC-EVER` pre-check (`HALOS-MEMORY §6.1`).
#[inline(never)]
fn validate_request_into(
    req: &ConstructRequest<'_>,
    manifest: &ManifestBuf,
    plan: &mut ValidatedPlan,
) -> Result<(), MemError> {
    if manifest.pid != req.pid || manifest.epoch != req.epoch {
        return Err(MemError::ManifestIdentityMismatch);
    }

    let load_bias = manifest.load_bias;
    let load_bias_usize =
        usize::try_from(load_bias).map_err(|_| MemError::InvalidVirtualAddress(load_bias))?;
    if !load_bias_usize.is_multiple_of(FRAME_SIZE) {
        return Err(MemError::UnalignedAddress(VirtAddr(load_bias_usize)));
    }

    if req.budget.max_regions == 0 || (req.budget.max_regions as usize) > MAX_REGIONS {
        return Err(MemError::InvalidBudget);
    }
    if req.budget.arena_bytes == 0 {
        return Err(MemError::InvalidBudget);
    }
    let arena_bytes = usize::try_from(req.budget.arena_bytes).map_err(|_| MemError::InvalidBudget)?;
    let heap_aligned_len = align_up(arena_bytes, FRAME_SIZE).ok_or(MemError::AddressOverflow)?;

    let segments = manifest
        .try_segments()
        .ok_or(MemError::SegmentCountOverflow)?;
    let relocations = manifest
        .try_relocations()
        .ok_or(MemError::RelocationCountOverflow)?;

    if segments.is_empty() {
        return Err(MemError::EmptySegments);
    }

    if manifest.abi.is_forbidden_combination() {
        return Err(MemError::UnsupportedAbi);
    }
    if manifest.abi.substrate == RuntimeSubstrate::SystemVAmd64 && !req.allow_systemv_amd64 {
        return Err(MemError::UnsupportedAbi);
    }
    // Validate CSpaceLayout requirement (`QA-018` §2): mandatory for HalosNative/HalosRune,
    // optional solely for SystemVAmd64.
    if manifest.cspace_slot_count == 0 {
        if manifest.abi.substrate != RuntimeSubstrate::SystemVAmd64 {
            return Err(MemError::InvalidCSpaceLayout);
        }
    } else if manifest.validated_cspace_layout().is_none() {
        return Err(MemError::InvalidCSpaceLayout);
    }

    // Normative `PT_TLS` prohibition on stackless images (`HALOS-MEMORY §6.1`, `QA-005`).
    if manifest.abi.is_stackless() && manifest.tls.is_some() {
        return Err(MemError::TlsForbiddenInStackless);
    }

    let synthesized = manifest.abi.synthesized_region_count(manifest.tls.is_some());
    let region_limit = MAX_REGIONS.min(req.budget.max_regions as usize);
    if segments.len().saturating_add(synthesized) > region_limit {
        return Err(MemError::RegionLimitExceeded);
    }

    let image_len_u64 = req.image_bytes.len() as u64;
    validate_segments_into(
        req,
        segments,
        load_bias,
        image_len_u64,
        &mut plan.seg_ranges,
        &mut plan.seg_virt_addrs,
    )?;

    // Entry point (with load_bias applied) must lie inside a `ReadExecute`
    // segment's initialized `file_size`.
    let biased_entry = manifest
        .entry_point
        .checked_add(load_bias)
        .ok_or(MemError::AddressOverflow)?;
    let entry_valid = segments.iter().enumerate().any(|(idx, seg)| {
        let biased_va = plan.seg_virt_addrs[idx];
        seg.perms == SegmentPerms::ReadExecute
            && seg.file_size > 0
            && biased_entry >= biased_va
            && (biased_entry - biased_va) < seg.file_size
    });
    if !entry_valid {
        return Err(MemError::InvalidEntryPoint(biased_entry));
    }

    validate_relocations(segments, &plan.seg_virt_addrs, relocations, load_bias)?;
    plan.model_plan =
        validate_model_plan(req, manifest, arena_bytes, heap_aligned_len, image_len_u64)?;
    plan.biased_entry = biased_entry;
    plan.heap_aligned_len = heap_aligned_len;
    Ok(())
}

struct SegmentCopyCtx<'a> {
    seg: &'a Segment,
    seg_idx: usize,
    biased_va: u64,
    load_bias: u64,
    image_bytes: &'a [u8],
    relocations: &'a [Relocation],
}

/// Populate one physical page `[page_va, page_va + FRAME_SIZE)` of `seg` directly
/// through `PHYS_MAP_BASE` (`mapper.write_frame`) BEFORE its user PTE is installed:
/// 1. Copies overlapping file bytes from `image_bytes`.
/// 2. If `seg.perms.permits_relocation()` (`ReadWrite` or `RelRo`), applies any
///    validated relocation bytes overlapping `[page_va, page_va + FRAME_SIZE)`
///    (seamlessly supporting cross-page relocations!).
fn populate_segment_page<M: PageMapper>(
    mapper: &mut M,
    fid: halos_kmem::PhysFrameId,
    page_va: u64,
    ctx: &SegmentCopyCtx<'_>,
) -> Result<(), MemError> {
    let seg = ctx.seg;
    let seg_idx = ctx.seg_idx;
    let biased_va = ctx.biased_va;
    let load_bias = ctx.load_bias;
    let image_bytes = ctx.image_bytes;
    let relocations = ctx.relocations;
    let page_end = page_va + FRAME_SIZE as u64;

    // 1. Copy overlapping segment file payload into the zeroed physical frame.
    if seg.file_size > 0 {
        let file_va_start = biased_va;
        let file_va_end = biased_va + seg.file_size;
        let copy_start = page_va.max(file_va_start);
        let copy_end = page_end.min(file_va_end);
        if copy_start < copy_end {
            let page_off =
                usize::try_from(copy_start - page_va).map_err(|_| MemError::AddressOverflow)?;
            let seg_rel = copy_start - file_va_start;
            let src_start = usize::try_from(
                seg.source_offset
                    .checked_add(seg_rel)
                    .ok_or(MemError::SourceOutOfBounds { index: seg_idx })?,
            )
            .map_err(|_| MemError::SourceOutOfBounds { index: seg_idx })?;
            let len = usize::try_from(copy_end - copy_start)
                .map_err(|_| MemError::AddressOverflow)?;
            let src_slice = image_bytes
                .get(src_start..src_start + len)
                .ok_or(MemError::SourceOutOfBounds { index: seg_idx })?;
            mapper.write_frame(fid, page_off, src_slice)?;
        }
    }

    // 2. Apply validated `ReadWrite` / `RelRo` relocations directly to the
    //    physical frame buffer BEFORE any user PTE exists (`NO-TEXT-RELOC-EVER`).
    if seg.perms.permits_relocation() {
        let seg_end = biased_va + seg.mem_size;
        for (r_idx, reloc) in relocations.iter().enumerate() {
            let biased_at = reloc
                .at_virt_addr
                .checked_add(load_bias)
                .ok_or(MemError::TextRelocationForbidden { index: r_idx })?;
            let reloc_end = biased_at
                .checked_add(8)
                .ok_or(MemError::TextRelocationForbidden { index: r_idx })?;
            if biased_at < biased_va || reloc_end > seg_end {
                continue;
            }
            let ov_start = page_va.max(biased_at);
            let ov_end = page_end.min(reloc_end);
            if ov_start < ov_end {
                let base: u64 = match reloc.kind {
                    RelocationKind::Absolute64 => 0,
                    RelocationKind::Relative64 => load_bias,
                };
                let wide = i128::from(base) + i128::from(reloc.addend);
                let value = u64::try_from(wide)
                    .map_err(|_| MemError::RelocationOverflow { index: r_idx })?;
                let bytes = value.to_le_bytes();
                let val_off = usize::try_from(ov_start - biased_at)
                    .map_err(|_| MemError::AddressOverflow)?;
                let val_end = usize::try_from(ov_end - biased_at)
                    .map_err(|_| MemError::AddressOverflow)?;
                let page_off =
                    usize::try_from(ov_start - page_va).map_err(|_| MemError::AddressOverflow)?;
                mapper.write_frame(fid, page_off, &bytes[val_off..val_end])?;
            }
        }
    }

    Ok(())
}

const MAX_STACK_IMAGE_WORDS: usize = 3 + 2 * (5 + MAX_START_HANDLES);

struct StacklessStageParams {
    frame_bytes: u32,
    initial_state: u32,
    schema_hash: [u8; 32],
    root_frame_offset: usize,
    heap_bump_offset: usize,
}

fn stage_zeroed_ram_region<M: PageMapper>(
    staging: &mut LinearStaging<M::StagingRoot>,
    hw: (&mut M, &FrameAllocator, &mut DomainTable),
    req: &ConstructRequest<'_>,
    range: PageRange,
    attrs: RegionAttrs,
) -> Result<RegionId, MemError> {
    let (mapper, frame_alloc, domains) = hw;
    staging.space_mut().record_range(range)?;
    staging.begin_ram_region();
    for p in 0..range.page_count() {
        let virt = VirtAddr(range.start.as_usize() + p * FRAME_SIZE);
        staging.claim_populate_and_map_page(
            (mapper, frame_alloc),
            domains,
            req.core,
            virt,
            Protection::ReadWrite,
            |_, _| Ok(()),
        )?;
    }
    staging.finish_ram_region(req.epoch, range, Protection::ReadWrite, attrs)
}

#[inline(never)]
fn stage_manifest_segments<M: PageMapper>(
    req: &ConstructRequest<'_>,
    plan: &ValidatedPlan,
    staging: &mut LinearStaging<M::StagingRoot>,
    hw: (&mut M, &FrameAllocator, &mut DomainTable),
) -> Result<(), MemError> {
    let (mapper, frame_alloc, domains) = hw;
    let manifest = req.manifest;
    let load_bias = manifest.load_bias;
    let segments = manifest
        .try_segments()
        .ok_or(MemError::SegmentCountOverflow)?;
    let relocations = manifest
        .try_relocations()
        .ok_or(MemError::RelocationCountOverflow)?;

    for (idx, seg) in segments.iter().enumerate() {
        let range = plan.seg_ranges[idx];
        let biased_va = plan.seg_virt_addrs[idx];
        let final_prot = seg.perms.final_protection();

        staging.space_mut().record_range(range)?;
        staging.begin_ram_region();

        let copy_ctx = SegmentCopyCtx {
            seg,
            seg_idx: idx,
            biased_va,
            load_bias,
            image_bytes: req.image_bytes,
            relocations,
        };
        let page_count = range.page_count();
        let base = range.start.as_usize();
        for p in 0..page_count {
            let page_va = (base + p * FRAME_SIZE) as u64;
            let virt = VirtAddr(base + p * FRAME_SIZE);
            staging.claim_populate_and_map_page(
                (mapper, frame_alloc),
                domains,
                req.core,
                virt,
                final_prot,
                |m, fid| populate_segment_page(m, fid, page_va, &copy_ctx),
            )?;
        }

        staging.finish_ram_region(req.epoch, range, final_prot, RegionAttrs::NONE)?;
    }
    Ok(())
}

#[inline(never)]
fn stage_stackless_regions<M: PageMapper>(
    req: &ConstructRequest<'_>,
    plan: &ValidatedPlan,
    params: &StacklessStageParams,
    initial_frame: Option<&[u8]>,
    precomputed_handles: (&[StartHandle; MAX_START_HANDLES], usize),
    staging: &mut LinearStaging<M::StagingRoot>,
    hw: (&mut M, &FrameAllocator, &mut DomainTable),
) -> Result<(RegionId, PageRange, usize, ExecState), MemError> {
    let (mapper, frame_alloc, domains) = hw;
    let (handles, handle_count) = precomputed_handles;
    // Option B `CorePollStack`: 0 per-process stack frames, 0 per-process stack
    // regions (`PML4[255] == 0` in per-process staging root).
    let heap_range = staging
        .reserve_non_overlapping(plan.heap_aligned_len)
        .ok_or(MemError::VirtualSpaceExhausted)?;
    let heap_region_id = stage_zeroed_ram_region(
        staging,
        (mapper, frame_alloc, domains),
        req,
        heap_range,
        RegionAttrs::HEAP,
    )?;

    let heap_bump_start = heap_range
        .start
        .as_usize()
        .checked_add(params.heap_bump_offset)
        .ok_or(MemError::AddressOverflow)?;
    let heap_usable_len = heap_range
        .len
        .checked_sub(params.heap_bump_offset)
        .ok_or(MemError::ArenaTooSmall)?;

    let entry_usize = usize::try_from(plan.biased_entry).map_err(|_| MemError::AddressOverflow)?;
    let frame_va_usize = heap_range
        .start
        .as_usize()
        .checked_add(params.root_frame_offset)
        .ok_or(MemError::AddressOverflow)?;

    let (resume_state, effective_prior_epoch) = if let Some(captured) = initial_frame {
        let mut hdr_raw = [0u8; CAPTURED_FRAME_HEADER_SIZE];
        hdr_raw.copy_from_slice(&captured[..CAPTURED_FRAME_HEADER_SIZE]);
        let hdr =
            CapturedFrameHeader::from_le_bytes(&hdr_raw).ok_or(MemError::InvalidRootFrame)?;
        write_staging_virt_bytes(
            mapper,
            staging.root_ref()?,
            frame_va_usize as u64,
            &captured[CAPTURED_FRAME_HEADER_SIZE..],
        )?;
        (hdr.resume_state, Some(hdr.prior_epoch))
    } else {
        // Cold start: frame bytes are already zero-initialized in freshly zeroed HEAP pages.
        (params.initial_state, req.rehydrated_from_epoch)
    };

    let mut start_record = StartRecord {
        magic: START_RECORD_MAGIC,
        version: START_RECORD_VERSION,
        handle_count: u16::try_from(handle_count).map_err(|_| MemError::TooManyHandles)?,
        heap_start: heap_bump_start as u64,
        heap_len: heap_usable_len as u64,
        rehydrated_from_epoch: effective_prior_epoch.map_or(0, Epoch::get),
        handles: [StartHandle::EMPTY; MAX_START_HANDLES],
    };
    start_record.handles[..handle_count].copy_from_slice(&handles[..handle_count]);

    let start_bytes = encode_start_record_bytes(&start_record);
    write_staging_virt_bytes(
        mapper,
        staging.root_ref()?,
        heap_range.start.as_usize() as u64,
        &start_bytes,
    )?;

    let exec = ExecState::Stackless(FrameMeta {
        schema_hash: params.schema_hash,
        frame_bytes: params.frame_bytes,
        resume_state,
        arena_bump_off: 0,
        poll_entry: VirtAddr(entry_usize),
        frame_va: VirtAddr(frame_va_usize),
    });

    Ok((heap_region_id, heap_range, heap_bump_start, exec))
}

fn stage_stackful_tls<M: PageMapper>(
    req: &ConstructRequest<'_>,
    tls: halos_abi::privileged::TlsTemplate,
    tls_len: usize,
    staging: &mut LinearStaging<M::StagingRoot>,
    hw: (&mut M, &FrameAllocator, &mut DomainTable),
) -> Result<(), MemError> {
    let (mapper, frame_alloc, domains) = hw;
    let tls_range = staging
        .reserve_non_overlapping(tls_len)
        .ok_or(MemError::VirtualSpaceExhausted)?;
    staging.space_mut().record_range(tls_range)?;
    staging.begin_ram_region();

    let tls_base_va = tls_range.start.as_usize() as u64;
    for p in 0..tls_range.page_count() {
        let page_va = tls_base_va + (p * FRAME_SIZE) as u64;
        let virt = VirtAddr(tls_range.start.as_usize() + p * FRAME_SIZE);
        staging.claim_populate_and_map_page(
            (mapper, frame_alloc),
            domains,
            req.core,
            virt,
            Protection::ReadWrite,
            |m, fid| {
                if tls.file_size > 0 {
                    let copy_start = page_va;
                    let copy_end =
                        (page_va + FRAME_SIZE as u64).min(tls_base_va + tls.file_size);
                    if copy_start < copy_end {
                        let rel = copy_start - tls_base_va;
                        let src_start = usize::try_from(
                            tls.source_offset
                                .checked_add(rel)
                                .ok_or(MemError::InvalidTls)?,
                        )
                        .map_err(|_| MemError::InvalidTls)?;
                        let len = usize::try_from(copy_end - copy_start)
                            .map_err(|_| MemError::InvalidTls)?;
                        let slice = req
                            .image_bytes
                            .get(src_start..src_start + len)
                            .ok_or(MemError::InvalidTls)?;
                        m.write_frame(fid, 0, slice)?;
                    }
                }
                Ok(())
            },
        )?;
    }

    let _tls_id = staging.finish_ram_region(
        req.epoch,
        tls_range,
        Protection::ReadWrite,
        RegionAttrs::TLS,
    )?;
    Ok(())
}

#[inline(never)]
fn write_stackful_auxv<M: PageMapper>(
    mapper: &mut M,
    root: &M::StagingRoot,
    stack_range: PageRange,
    heap_range: PageRange,
    handles: &[StartHandle],
) -> Result<VirtAddr, MemError> {
    let mut stack_buf = [0u8; MAX_STACK_IMAGE_WORDS * 8];
    let mut w = 0usize;
    let mut push_word = |val: u64| {
        let off = w * 8;
        stack_buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        w += 1;
    };

    push_word(0); // argc = 0
    push_word(0); // argv[0] = NULL
    push_word(0); // envp[0] = NULL

    push_word(AT_PAGESZ);
    push_word(FRAME_SIZE as u64);

    push_word(AT_HALOS_HEAP_START);
    push_word(heap_range.start.as_usize() as u64);

    push_word(AT_HALOS_HEAP_LEN);
    push_word(heap_range.len as u64);

    push_word(AT_HALOS_HANDLE_COUNT);
    push_word(handles.len() as u64);

    for (i, &handle) in handles.iter().enumerate() {
        push_word(AT_HALOS_HANDLE_BASE + i as u64);
        push_word(encode_auxv_handle(handle));
    }

    push_word(AT_NULL);
    push_word(0);

    let image_bytes_len = w * 8;
    let stack_top = stack_range.end().as_usize();
    let stack_limit = stack_range.start.as_usize();
    let raw_sp = stack_top
        .checked_sub(image_bytes_len)
        .ok_or(MemError::InvalidStackSize)?;
    let initial_sp = raw_sp & !0xF;
    if initial_sp < stack_limit {
        return Err(MemError::InvalidStackSize);
    }

    write_staging_virt_bytes(mapper, root, initial_sp as u64, &stack_buf[..image_bytes_len])?;
    Ok(VirtAddr(initial_sp))
}

#[inline(never)]
fn stage_stackful_regions<M: PageMapper>(
    req: &ConstructRequest<'_>,
    plan: &ValidatedPlan,
    stack_aligned_len: usize,
    tls_aligned_len: Option<usize>,
    precomputed_handles: (&[StartHandle; MAX_START_HANDLES], usize),
    staging: &mut LinearStaging<M::StagingRoot>,
    hw: (&mut M, &FrameAllocator, &mut DomainTable),
) -> Result<(RegionId, PageRange, usize, ExecState), MemError> {
    let (mapper, frame_alloc, domains) = hw;
    let (handles, handle_count) = precomputed_handles;
    let guard_plus_stack = FRAME_SIZE
        .checked_add(stack_aligned_len)
        .ok_or(MemError::AddressOverflow)?;
    let combined = staging
        .reserve_non_overlapping(guard_plus_stack)
        .ok_or(MemError::VirtualSpaceExhausted)?;

    let guard_range =
        PageRange::new(combined.start, FRAME_SIZE).ok_or(MemError::AddressOverflow)?;
    let stack_start = combined
        .start
        .as_usize()
        .checked_add(FRAME_SIZE)
        .ok_or(MemError::AddressOverflow)?;
    let stack_range = PageRange::new(VirtAddr(stack_start), stack_aligned_len)
        .ok_or(MemError::AddressOverflow)?;

    staging.space_mut().record_range(guard_range)?;
    let guard_region_id = staging.push_guard_region(req.epoch, guard_range)?;
    let stack_region_id = stage_zeroed_ram_region(
        staging,
        (mapper, frame_alloc, domains),
        req,
        stack_range,
        RegionAttrs::STACK,
    )?;

    if let (Some(tls), Some(tls_len)) = (req.manifest.tls, tls_aligned_len) {
        stage_stackful_tls(req, tls, tls_len, staging, (mapper, frame_alloc, domains))?;
    }

    let heap_range = staging
        .reserve_non_overlapping(plan.heap_aligned_len)
        .ok_or(MemError::VirtualSpaceExhausted)?;
    let heap_region_id = stage_zeroed_ram_region(
        staging,
        (mapper, frame_alloc, domains),
        req,
        heap_range,
        RegionAttrs::HEAP,
    )?;

    let initial_sp = write_stackful_auxv(
        mapper,
        staging.root_ref()?,
        stack_range,
        heap_range,
        &handles[..handle_count],
    )?;
    let entry_ip = usize::try_from(plan.biased_entry).map_err(|_| MemError::AddressOverflow)?;
    let exec = ExecState::Stackful {
        stack_region: stack_region_id,
        guard_region: guard_region_id,
        entry_ip: VirtAddr(entry_ip),
        initial_sp,
    };

    Ok((heap_region_id, heap_range, heap_range.start.as_usize(), exec))
}

fn stage_address_space<M: PageMapper>(
    req: &ConstructRequest<'_>,
    plan: &ValidatedPlan,
    initial_frame: Option<&[u8]>,
    precomputed_handles: (&[StartHandle; MAX_START_HANDLES], usize),
    staging: &mut LinearStaging<M::StagingRoot>,
    hw: (&mut M, &FrameAllocator, &mut DomainTable),
) -> Result<(RegionId, PageRange, usize, ExecState), MemError> {
    let (mapper, frame_alloc, domains) = hw;
    stage_manifest_segments(req, plan, staging, (mapper, frame_alloc, domains))?;

    match plan.model_plan {
        ModelPlan::Stackless {
            frame_bytes,
            initial_state,
            schema_hash,
            root_frame_offset,
            heap_bump_offset,
        } => {
            let params = StacklessStageParams {
                frame_bytes,
                initial_state,
                schema_hash,
                root_frame_offset,
                heap_bump_offset,
            };
            stage_stackless_regions(
                req,
                plan,
                &params,
                initial_frame,
                precomputed_handles,
                staging,
                (mapper, frame_alloc, domains),
            )
        }
        ModelPlan::Stackful {
            stack_aligned_len,
            tls_aligned_len,
        } => stage_stackful_regions(
            req,
            plan,
            stack_aligned_len,
            tls_aligned_len,
            precomputed_handles,
            staging,
            (mapper, frame_alloc, domains),
        ),
    }
}

#[inline(never)]
fn validate_stage_preconditions_into<M: PageMapper>(
    req: &ConstructRequest<'_>,
    initial_frame: Option<&[u8]>,
    domains: &DomainTable,
    cspaces: (&CSpace, Option<&CSpace>),
    plan: &mut ValidatedPlan,
    handles_out: &mut [StartHandle; MAX_START_HANDLES],
) -> Result<usize, MemError> {
    let (cspace, caller_cspace) = cspaces;
    if !domains.is_live(req.target_domain) || !domains.is_live(req.grant_domain) {
        return Err(MemError::Cap(CapError::DomainRevoked));
    }
    validate_request_into(req, req.manifest, plan)?;
    AddressSpace::<M::StagingRoot>::validate_bounds(req.synth_va_base, req.synth_va_limit)?;
    let handle_count = predict_start_handles_into(
        cspace,
        caller_cspace,
        domains,
        req.install_mutations,
        handles_out,
    )?;

    if let Some(captured) = initial_frame {
        let ModelPlan::Stackless {
            frame_bytes,
            schema_hash,
            ..
        } = plan.model_plan
        else {
            return Err(MemError::InvalidRootFrame);
        };
        if captured.len() < CAPTURED_FRAME_HEADER_SIZE {
            return Err(MemError::InvalidRootFrame);
        }
        let mut hdr_raw = [0u8; CAPTURED_FRAME_HEADER_SIZE];
        hdr_raw.copy_from_slice(&captured[..CAPTURED_FRAME_HEADER_SIZE]);
        let hdr =
            CapturedFrameHeader::from_le_bytes(&hdr_raw).ok_or(MemError::InvalidRootFrame)?;
        if !hdr.is_valid()
            || captured.len() != CAPTURED_FRAME_HEADER_SIZE + (hdr.frame_bytes as usize)
        {
            return Err(MemError::InvalidRootFrame);
        }
        if let Some(expected_prior) = req.rehydrated_from_epoch
            && expected_prior != hdr.prior_epoch
        {
            return Err(MemError::InvalidRootFrame);
        }
        if !ct_eq_32(&hdr.schema_hash, &schema_hash) || hdr.frame_bytes != frame_bytes {
            return Err(MemError::FrameSchemaMismatch);
        }
    }
    Ok(handle_count)
}

#[inline(never)]
fn create_staging_root_charged<M: PageMapper>(
    req: &ConstructRequest<'_>,
    mapper: &mut M,
    domains: &mut DomainTable,
) -> Result<(M::StagingRoot, u32), MemError> {
    let root = mapper.create_staging_root()?;
    let init_pt = mapper.staging_root_frame_count(&root);
    if let Err(err) = domains.charge_frames(req.target_domain, init_pt) {
        mapper.destroy_staging_root(root);
        return Err(err.into());
    }
    Ok((root, init_pt))
}

/// Combined Phase 1 + Phase 2 stack-lean constructor primitive: validates all
/// preconditions, stages segments/synthesized regions into an unpublished
/// `StagingRoot` (**0 IPIs**), optionally maps the 33-frame `KernelStatic`
/// `TopologyStateRegion`, and publishes directly into `out` (`&mut Option<ProcessMemory>`)
/// with a single `ProcessMemory` staging frame on stack (`QA-011`, `QA-015`).
#[inline(never)]
pub fn stage_and_publish_into_slot<M: PageMapper>(
    req: &ConstructRequest<'_>,
    initial_frame: Option<&[u8]>,
    topology_frames: Option<&crate::topology_region::TopologyStateFrames>,
    hw: (&mut M, &FrameAllocator, &mut DomainTable),
    cspaces: (&CSpace, Option<&CSpace>),
    out: &mut Option<ProcessMemory<M::PublishedRoot>>,
) -> Result<(RegionId, ExecState, usize), MemError> {
    let (mapper, frame_alloc, domains) = hw;
    let mut plan = ValidatedPlan::EMPTY;
    let mut handles = [StartHandle::EMPTY; MAX_START_HANDLES];
    let handle_count = validate_stage_preconditions_into::<M>(
        req,
        initial_frame,
        domains,
        cspaces,
        &mut plan,
        &mut handles,
    )?;
    let (root, init_pt) = create_staging_root_charged(req, mapper, domains)?;
    let mut staging = LinearStaging::from_validated(root, req, init_pt);

    let (heap_region_id, heap_range, heap_bump_start, exec) = match stage_address_space(
        req,
        &plan,
        initial_frame,
        (&handles, handle_count),
        &mut staging,
        (mapper, frame_alloc, domains),
    ) {
        Ok(res) => res,
        Err(err) => {
            staging.rollback(mapper, frame_alloc, domains);
            return Err(err);
        }
    };
    staging.set_finalized_meta(heap_range, heap_bump_start, exec);

    if let Some(topo) = topology_frames
        && let Err(err) = crate::topology_region::map_topology_state_region_opt_staging(
            &mut staging.mem,
            mapper,
            topo,
        )
    {
        staging.rollback(mapper, frame_alloc, domains);
        return Err(err);
    }

    let arena_capacity = staging.mem.arena_capacity();
    publish_staging_memory_into_slot(&mut staging.mem, mapper, frame_alloc, domains, out)?;
    Ok((heap_region_id, exec, arena_capacity))
}

/// Phase 1 of rollback-atomic address-space construction: validates all
/// preconditions (including `CapturedFrameHeader` constant-time `schema_hash`
/// check on rehydration), allocates & populates all segments/synthesized
/// regions into an unpublished `StagingRoot` (**0 IPIs**) — **without**
/// mutating `cspace` or `caller_cspace`.
#[inline(never)]
pub fn stage_address_space_standalone<M: PageMapper>(
    req: &ConstructRequest<'_>,
    initial_frame: Option<&[u8]>,
    hw: (&mut M, &FrameAllocator, &mut DomainTable),
    cspaces: (&CSpace, Option<&CSpace>),
) -> Result<StagedAddressSpace<M::StagingRoot>, MemError> {
    let (mapper, frame_alloc, domains) = hw;
    let mut plan = ValidatedPlan::EMPTY;
    let mut handles = [StartHandle::EMPTY; MAX_START_HANDLES];
    let handle_count = validate_stage_preconditions_into::<M>(
        req,
        initial_frame,
        domains,
        cspaces,
        &mut plan,
        &mut handles,
    )?;
    let (root, init_pt) = create_staging_root_charged(req, mapper, domains)?;
    let mut staging = LinearStaging::from_validated(root, req, init_pt);

    match stage_address_space(
        req,
        &plan,
        initial_frame,
        (&handles, handle_count),
        &mut staging,
        (mapper, frame_alloc, domains),
    ) {
        Ok((heap_region_id, heap_range, heap_bump_start, exec)) => {
            staging.into_staged(heap_region_id, heap_range, heap_bump_start, exec)
        }
        Err(err) => {
            staging.rollback(mapper, frame_alloc, domains);
            Err(err)
        }
    }
}

/// Execute the v0.6.0 Zero-Writable-Instant W^X atomic kernel constructor
/// primitive with optional stackless continuation rehydration, returning the
/// published [`ProcessMemory`] directly for single-root ownership (`HALOS-MEMORY §6`,
/// `QA-011`, `QA-012`, `QA-015`).
pub fn construct_address_space_with_rehydration<M: PageMapper, R: CapReclaimer>(
    req: &ConstructRequest<'_>,
    initial_frame: Option<&[u8]>,
    services: &mut ConstructServices<'_, M, R>,
    cspace: &mut CSpace,
    caller_cspace: Option<&mut CSpace>,
    resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
) -> Result<ProcessMemory<M::PublishedRoot>, MemError> {
    let staged = stage_address_space_standalone(
        req,
        initial_frame,
        (services.mapper, services.frame_alloc, services.domains),
        (cspace, caller_cspace.as_deref()),
    )?;

    let heap_region_id = staged.heap_region_id();

    // Publish StagingRoot -> PublishedRoot BEFORE mutating `cspace`/`caller_cspace`
    // so a `publish_root` failure leaves BOTH CSpaces 100% untouched & retryable!
    let published = staged.publish_into_memory(
        services.mapper,
        services.frame_alloc,
        services.domains,
    )?;

    // Final atomic CSpace commit (mutations + immutable CapSlot(0) HEAP + CSpaceLayout
    // verification & binding) ONLY after staging AND publication succeeded!
    // If CSpace commit fails (e.g., `CapError::SchemaMismatch`), BOTH `cspace` and
    // `caller_cspace` remain 100% untouched and `published` (ever_loaded_cpus == 0)
    // is reclaimed with 0 IPIs / 0 TLB flushes.
    let cspace_spec = ConstructCSpaceSpec {
        target_domain: req.target_domain,
        grant_domain: req.grant_domain,
        owner_pid: req.pid,
        heap_region: heap_region_id,
        epoch: req.epoch,
        layout: req.manifest.validated_cspace_layout(),
    };
    if let Err(err) = cspace.commit_construct(
        services.domains,
        &cspace_spec,
        req.install_mutations,
        caller_cspace,
        resolve_grant,
        services.reclaimer,
    ) {
        reclaim_published_memory(
            published,
            services.mapper,
            services.frame_alloc,
            services.domains,
        );
        return Err(err.into());
    }

    Ok(published)
}

/// Execute the v0.6.0 Zero-Writable-Instant W^X atomic kernel constructor
/// primitive for cold process construction (`initial_frame = None`), returning
/// the published [`ProcessMemory`] directly (`QA-015`).
pub fn construct_address_space<M: PageMapper, R: CapReclaimer>(
    req: &ConstructRequest<'_>,
    services: &mut ConstructServices<'_, M, R>,
    cspace: &mut CSpace,
    caller_cspace: Option<&mut CSpace>,
    resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
) -> Result<ProcessMemory<M::PublishedRoot>, MemError> {
    construct_address_space_with_rehydration(
        req,
        None,
        services,
        cspace,
        caller_cspace,
        resolve_grant,
    )
}
