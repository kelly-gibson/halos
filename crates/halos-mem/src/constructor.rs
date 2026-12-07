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
use core::num::NonZeroU8;

use halos_abi::privileged::{
    MAX_SEGMENTS, ManifestBuf, ProgramAbi, Relocation, RelocationKind, Segment, SegmentPerms,
};
use halos_abi::{
    AT_HALOS_HANDLE_BASE, AT_HALOS_HANDLE_COUNT, AT_HALOS_HEAP_LEN, AT_HALOS_HEAP_START, AT_NULL,
    AT_PAGESZ, CAP_SLOT_HEAP, CapGrantSpec, Epoch, ExecModel, FRAME_SIZE, FrameHeader, FrameRef,
    HandleKind, MAX_CSPACE_SLOTS, MAX_REGIONS, MAX_START_HANDLES, PageRange, ProcessId, Protection,
    RegionAttrs, RegionId, ResourceBudget, ResumeContext, START_RECORD_MAGIC, START_RECORD_VERSION,
    SlotMutation, SlotOp, StartHandle, StartRecord, VirtAddr,
};
use halos_cap::{
    CSpace, CSpaceSlotEntry, CapError, CapReclaimer, DomainHandle, DomainTable, KernelCap,
};
use halos_kmem::{FrameAllocator, FrameState, OwnedFrameChain, align_up};

use crate::error::MemError;
use crate::mapper::{
    CacheMode, PageMapper, page_ceil_u64, page_floor_u64, read_virt_bytes,
    write_staging_virt_bytes,
};
use crate::region::{ProcessStack, Region};
use crate::space::{
    AddressSpace, ProcessMemory, USER_VA_LIMIT, USER_VA_MIN, reclaim_published_memory,
    reclaim_staging_memory,
};

/// Byte size of `#[repr(C)] StartRecord` v2 (160 bytes).
pub const START_RECORD_BYTES: usize = size_of::<StartRecord>();

/// Byte size of `#[repr(C)] FrameHeader` (16 bytes on 64-bit targets).
pub const FRAME_HEADER_BYTES: usize = size_of::<FrameHeader>();

/// Hard upper bound on stackless `root_frame_size` and captured continuation frame bytes (`16 KiB`).
pub const MAX_CAPTURED_FRAME_BYTES: usize = 16_384;

// Compile-time layout proofs ensuring safe byte serialization matches `#[repr(C)]`
// field-for-field with zero `unsafe`.
const _: () = {
    assert!(START_RECORD_BYTES == 32 + MAX_START_HANDLES * 8);
    assert!(START_RECORD_BYTES == 160);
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

    assert!(FRAME_HEADER_BYTES == 8 + size_of::<usize>());
    assert!(offset_of!(FrameHeader, state) == 0);
    assert!(offset_of!(FrameHeader, size) == 4);
    assert!(offset_of!(FrameHeader, poll_entry) == 8);
};

/// Typed, sentinel-free stackless poll-stack synthesis specification for the
/// clean `v0.6-M2` ↔ `v0.6-M3` boundary (`ARCH-QA-LOG QA-012`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum StacklessPollStackSpec {
    /// Canonical `v0.6-M3+` Option B `PML4[255]` `CorePollStack`: 0 per-process
    /// stack frames and 0 per-process stack regions.
    #[default]
    OptionBCoreLocal,
    /// Transitional `v0.6-M2` in-region poll stack (`Guard` + `pages × Ram`
    /// inside `[synth_va_base, USER_SPACE_VA_LIMIT)`, keeping `PML4[255] == 0`),
    /// charged against `DomainPolicy.max_memory_frames` and reclaimed on drop.
    PreM3PerProcess { pages: NonZeroU8 },
}

/// Input bundle for the v0.6.0 pure slot-capability kernel constructor primitive
/// (`HALOS-MEMORY §6`, `QA-012`).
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
    /// Prior epoch recorded in `StartRecord.rehydrated_from_epoch` (`None` on cold start).
    pub rehydrated_from_epoch: Option<Epoch>,
    /// Stackless poll-stack synthesis policy (`QA-012`; ignored for stackful manifests).
    pub stackless_poll_stack: StacklessPollStackSpec,
}

/// Bundled Ring-0 constructor services passed to [`construct_address_space`] and
/// [`construct_address_space_with_rehydration`].
pub struct ConstructServices<'a, M, R: CapReclaimer> {
    pub mapper: &'a mut M,
    pub frame_alloc: &'a FrameAllocator,
    pub domains: &'a mut DomainTable,
    pub reclaimer: &'a mut R,
}

/// Fully staged, unpublished address space ready for atomic CSpace commit and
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

    /// Execution model (`Stackless` or `Stackful`) of the staged process.
    #[inline]
    pub const fn exec(&self) -> ExecModel {
        self.mem.exec
    }

    /// Initial resume context of the staged process.
    #[inline]
    pub const fn resume(&self) -> ResumeContext {
        self.mem.resume
    }

    /// Linearly publish this staged address space (`StagingRoot` → `PublishedRoot`)
    /// for direct embedding inside single-root `ProcessSlotState::Constructed`
    /// (`QA-011`, `QA-013`).
    ///
    /// On `publish_root` error, rolls back 100% of staged frames, unpublished PT
    /// root (0 IPIs), and domain frame charges.
    pub fn publish_into_memory<M: PageMapper<StagingRoot = R>>(
        self,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
        domains: &mut DomainTable,
    ) -> Result<ProcessMemory<M::PublishedRoot>, MemError> {
        match self.mem.map_root(|staging| mapper.publish_root(staging)) {
            Ok(published_mem) => Ok(published_mem),
            Err((err, staging_mem)) => {
                reclaim_staging_memory(staging_mem, mapper, frame_alloc, domains);
                Err(err)
            }
        }
    }

    /// Roll back 100% of staged mappings, physical frames, unpublished
    /// `StagingRoot` (0 IPIs), and domain frame charges (`QA-011`).
    pub fn rollback<M: PageMapper<StagingRoot = R>>(
        self,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
        domains: &mut DomainTable,
    ) {
        reclaim_staging_memory(self.mem, mapper, frame_alloc, domains);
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
    let slot = raw as u32;
    let kind_raw = (raw >> 32) as u32;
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

/// Serialize a [`FrameHeader`] into its exact `#[repr(C)]` little-endian bytes.
pub fn encode_frame_header_bytes(header: &FrameHeader) -> [u8; FRAME_HEADER_BYTES] {
    let mut out = [0u8; FRAME_HEADER_BYTES];
    out[0..4].copy_from_slice(&header.state.to_le_bytes());
    out[4..8].copy_from_slice(&header.size.to_le_bytes());
    out[8..FRAME_HEADER_BYTES].copy_from_slice(&header.poll_entry.to_le_bytes());
    out
}

/// Decode a [`FrameHeader`] from its exact `#[repr(C)]` little-endian bytes.
pub fn decode_frame_header_bytes(bytes: &[u8; FRAME_HEADER_BYTES]) -> FrameHeader {
    let state = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let mut entry_bytes = [0u8; size_of::<usize>()];
    entry_bytes.copy_from_slice(&bytes[8..FRAME_HEADER_BYTES]);
    let poll_entry = usize::from_le_bytes(entry_bytes);
    FrameHeader {
        state,
        size,
        poll_entry,
    }
}

/// Read and decode a [`FrameHeader`] from a live published address space at `addr`.
pub fn read_frame_header<M: PageMapper>(
    mapper: &M,
    root: &M::PublishedRoot,
    addr: VirtAddr,
) -> Result<FrameHeader, MemError> {
    let mut raw = [0u8; FRAME_HEADER_BYTES];
    read_virt_bytes(mapper, root, addr.as_usize() as u64, &mut raw)?;
    Ok(decode_frame_header_bytes(&raw))
}

struct ValidatedPlan {
    seg_ranges: [PageRange; MAX_SEGMENTS],
    seg_virt_addrs: [u64; MAX_SEGMENTS],
    biased_entry: u64,
    heap_aligned_len: usize,
    model_plan: ModelPlan,
}

enum ModelPlan {
    Stackless {
        root_frame_size: u32,
        initial_state: u32,
        root_frame_offset: usize,
        heap_bump_offset: usize,
        poll_stack_aligned_len: Option<usize>,
    },
    Stackful {
        stack_aligned_len: usize,
        tls_aligned_len: Option<usize>,
    },
}

/// Unbounded linear frame staging state (`OwnedFrameChain`-backed; zero fixed
/// frame array caps!). Guarantees 100% atomic frame, unpublished-root (0 IPI),
/// and domain-budget rollback on error (`QA-011`).
struct LinearStaging<R> {
    space: Option<AddressSpace<R>>,
    regions: [Option<Region>; MAX_REGIONS],
    region_count: usize,
    /// In-progress frame chain for the region currently being allocated & mapped.
    in_progress_chain: OwnedFrameChain,
    owner_tag: u32,
    domain: DomainHandle,
    charged_frames: u32,
}

impl<R> LinearStaging<R> {
    fn new(
        space: AddressSpace<R>,
        pid: ProcessId,
        domain: DomainHandle,
        initial_pt_frames: u32,
    ) -> Self {
        Self {
            space: Some(space),
            regions: [const { None }; MAX_REGIONS],
            region_count: 0,
            in_progress_chain: OwnedFrameChain::empty(FrameState::UserRam),
            owner_tag: pid.get() as u32,
            domain,
            charged_frames: initial_pt_frames,
        }
    }

    #[inline]
    fn space(&self) -> &AddressSpace<R> {
        self.space.as_ref().expect("staging space present")
    }

    #[inline]
    fn space_mut(&mut self) -> &mut AddressSpace<R> {
        self.space.as_mut().expect("staging space present")
    }

    #[inline]
    fn reserve_non_overlapping(&mut self, size: usize) -> Option<PageRange> {
        let space = self.space.as_mut().expect("staging space present");
        space.reserve_non_overlapping(size, &self.regions)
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
        let needed_pt = mapper.pt_frames_for_staging_page(&self.space().root, virt);
        let charge = 1u32
            .checked_add(needed_pt)
            .ok_or(MemError::Cap(CapError::MemoryBudgetExceeded))?;
        domains.charge_frames(self.domain, charge)?;
        self.charged_frames = self.charged_frames.saturating_add(charge);

        let frame = match frame_alloc.alloc_frame_from(core, FrameState::UserRam) {
            Some(f) => f,
            None => {
                domains.credit_frames(self.domain, charge);
                self.charged_frames = self.charged_frames.saturating_sub(charge);
                return Err(MemError::OutOfFrames);
            }
        };
        let fid = frame.id();

        if let Err(err) = mapper.zero_frame(fid) {
            frame_alloc.free_frame(frame, FrameState::UserRam);
            domains.credit_frames(self.domain, charge);
            self.charged_frames = self.charged_frames.saturating_sub(charge);
            return Err(err);
        }

        if let Err(err) = populate(mapper, fid) {
            frame_alloc.free_frame(frame, FrameState::UserRam);
            domains.credit_frames(self.domain, charge);
            self.charged_frames = self.charged_frames.saturating_sub(charge);
            return Err(err);
        }

        let pt_before = mapper.staging_root_frame_count(&self.space().root);
        let map_res = {
            let space = self.space_mut();
            mapper.map_staging_page(&mut space.root, virt, fid, prot, CacheMode::WriteBack)
        };
        let pt_after = mapper.staging_root_frame_count(&self.space().root);
        let actual_pt = pt_after.saturating_sub(pt_before);

        if let Err(err) = map_res {
            frame_alloc.free_frame(frame, FrameState::UserRam);
            // Credit back the unused charge; any PT frames actually attached to
            // `root` remain charged until `rollback()` calls `destroy_staging_root()`.
            let unused = charge.saturating_sub(actual_pt);
            domains.credit_frames(self.domain, unused);
            self.charged_frames = self.charged_frames.saturating_sub(unused);
            return Err(err);
        }

        // Reconcile actual PT frames allocated vs. pre-charged estimate.
        if actual_pt > needed_pt {
            let extra = actual_pt - needed_pt;
            if let Err(err) = domains.charge_frames(self.domain, extra) {
                frame_alloc.free_frame(frame, FrameState::UserRam);
                domains.credit_frames(self.domain, 1);
                self.charged_frames = self.charged_frames.saturating_sub(1);
                return Err(err.into());
            }
            self.charged_frames = self.charged_frames.saturating_add(extra);
        } else if actual_pt < needed_pt {
            let refund = needed_pt - actual_pt;
            domains.credit_frames(self.domain, refund);
            self.charged_frames = self.charged_frames.saturating_sub(refund);
        }

        frame_alloc.link_frame_chain(&mut self.in_progress_chain, frame, self.owner_tag);
        Ok(())
    }

    /// Finalize the in-progress RAM region and transfer its linear
    /// [`OwnedFrameChain`] into `self.regions`.
    fn finish_ram_region(
        &mut self,
        epoch: Epoch,
        range: PageRange,
        prot: Protection,
        attrs: RegionAttrs,
    ) -> Result<RegionId, MemError> {
        if self.region_count >= MAX_REGIONS {
            return Err(MemError::RegionLimitExceeded);
        }
        let chain = core::mem::replace(
            &mut self.in_progress_chain,
            OwnedFrameChain::empty(FrameState::UserRam),
        );
        let id = RegionId(self.region_count as u16);
        self.regions[self.region_count] =
            Some(Region::new_ram(id, epoch, range, prot, attrs, chain));
        self.region_count += 1;
        Ok(id)
    }

    /// Record an unmapped `Protection::None` `GUARD` region (0 frames, 0 PTEs).
    fn push_guard_region(&mut self, epoch: Epoch, range: PageRange) -> Result<RegionId, MemError> {
        if self.region_count >= MAX_REGIONS {
            return Err(MemError::RegionLimitExceeded);
        }
        let id = RegionId(self.region_count as u16);
        self.regions[self.region_count] = Some(Region::new_guard(id, epoch, range));
        self.region_count += 1;
        Ok(id)
    }

    /// Roll back 100% of staged mappings, free every physical frame linearly
    /// via `free_frame_chain`, destroy the unpublished `StagingRoot` (0 IPIs),
    /// and credit 100% of charged frames back to `domains` (`QA-011`).
    fn rollback<M: PageMapper<StagingRoot = R>>(
        mut self,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
        domains: &mut DomainTable,
    ) {
        if let Some(space) = self.space.take() {
            // Destroy unpublished StagingRoot FIRST (0 TLB flushes, 0 IPIs).
            mapper.destroy_staging_root(space.into_root());

            let chain = core::mem::replace(
                &mut self.in_progress_chain,
                OwnedFrameChain::empty(FrameState::UserRam),
            );
            frame_alloc.free_frame_chain(chain, FrameState::UserRam);

            for slot in &mut self.regions {
                if let Some(mut reg) = slot.take()
                    && let Some(reg_chain) = reg.take_frames()
                {
                    frame_alloc.free_frame_chain(reg_chain, FrameState::UserRam);
                }
            }
            self.region_count = 0;
        }
        domains.credit_frames(self.domain, self.charged_frames);
        self.charged_frames = 0;
    }
}

/// Non-destructively pre-compute the exact post-mutation `StartHandle` array
/// (including `CapSlot(0)` self-HEAP) BEFORE staging memory or mutating either
/// `target_cspace` or `caller_cspace` (`MF-5` rollback atomicity).
fn predict_start_handles(
    cspace: &CSpace,
    caller_cspace: Option<&CSpace>,
    domains: &DomainTable,
    mutations: &[SlotMutation],
) -> Result<([StartHandle; MAX_START_HANDLES], usize), MemError> {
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

    let mut handles = [StartHandle::EMPTY; MAX_START_HANDLES];
    let mut count = 0usize;
    for (slot_idx, kind_opt) in predicted.iter().enumerate() {
        if let Some(kind) = *kind_opt {
            if count >= MAX_START_HANDLES {
                return Err(MemError::TooManyHandles);
            }
            handles[count] = StartHandle {
                slot: slot_idx as u32,
                kind,
            };
            count += 1;
        }
    }
    Ok((handles, count))
}

/// Independent Ring-0 structural & `NO-TEXT-RELOC-EVER` pre-check (`HALOS-MEMORY §6.1`).
fn validate_request(req: &ConstructRequest<'_>, manifest: &ManifestBuf) -> Result<ValidatedPlan, MemError> {
    if manifest.pid != req.pid || manifest.epoch != req.epoch {
        return Err(MemError::ManifestIdentityMismatch);
    }

    let load_bias = manifest.load_bias;
    if !(load_bias as usize).is_multiple_of(FRAME_SIZE) {
        return Err(MemError::UnalignedAddress(VirtAddr(load_bias as usize)));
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

    if matches!(manifest.abi, ProgramAbi::SystemVAmd64) && !req.allow_systemv_amd64 {
        return Err(MemError::UnsupportedAbi);
    }

    // Normative `PT_TLS` prohibition on stackless images (`HALOS-MEMORY §6.1`, `QA-005`).
    if manifest.abi.is_stackless() && manifest.tls.is_some() {
        return Err(MemError::TlsForbiddenInStackless);
    }

    let extra_poll_stack_regions = match (manifest.abi.is_stackless(), req.stackless_poll_stack) {
        (true, StacklessPollStackSpec::PreM3PerProcess { .. }) => 2usize,
        _ => 0usize,
    };
    let synthesized = manifest
        .abi
        .synthesized_region_count(manifest.tls.is_some())
        .saturating_add(extra_poll_stack_regions);
    let region_limit = MAX_REGIONS.min(req.budget.max_regions as usize);
    if segments.len().saturating_add(synthesized) > region_limit {
        return Err(MemError::RegionLimitExceeded);
    }

    let mut seg_ranges = [PageRange::default(); MAX_SEGMENTS];
    let mut seg_virt_addrs = [0u64; MAX_SEGMENTS];
    let image_len_u64 = req.image_bytes.len() as u64;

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

    // Entry point (with load_bias applied) must lie inside a `ReadExecute`
    // segment's initialized `file_size`.
    let biased_entry = manifest
        .entry_point
        .checked_add(load_bias)
        .ok_or(MemError::AddressOverflow)?;
    let entry_valid = segments.iter().enumerate().any(|(idx, seg)| {
        let biased_va = seg_virt_addrs[idx];
        seg.perms == SegmentPerms::ReadExecute
            && seg.file_size > 0
            && biased_entry >= biased_va
            && (biased_entry - biased_va) < seg.file_size
    });
    if !entry_valid {
        return Err(MemError::InvalidEntryPoint(biased_entry));
    }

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

    let model_plan = match manifest.abi.root_frame_descriptor() {
        Some((root_frame_size, initial_state)) => {
            if (root_frame_size as usize) < FRAME_HEADER_BYTES
                || (root_frame_size as usize) > MAX_CAPTURED_FRAME_BYTES
            {
                return Err(MemError::InvalidRootFrame);
            }
            let root_frame_offset = align_up(START_RECORD_BYTES, align_of::<FrameHeader>())
                .ok_or(MemError::AddressOverflow)?;
            let root_frame_end = root_frame_offset
                .checked_add(root_frame_size as usize)
                .ok_or(MemError::AddressOverflow)?;
            let heap_bump_offset = align_up(root_frame_end, 16).ok_or(MemError::AddressOverflow)?;

            if root_frame_end > arena_bytes || heap_bump_offset >= heap_aligned_len {
                return Err(MemError::ArenaTooSmall);
            }
            let poll_stack_aligned_len = match req.stackless_poll_stack {
                StacklessPollStackSpec::OptionBCoreLocal => None,
                StacklessPollStackSpec::PreM3PerProcess { pages } => Some(
                    (pages.get() as usize)
                        .checked_mul(FRAME_SIZE)
                        .ok_or(MemError::AddressOverflow)?,
                ),
            };
            ModelPlan::Stackless {
                root_frame_size,
                initial_state,
                root_frame_offset,
                heap_bump_offset,
                poll_stack_aligned_len,
            }
        }
        None => {
            if manifest.stack.size == 0 || manifest.stack.size > req.budget.stack_bytes {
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

            ModelPlan::Stackful {
                stack_aligned_len,
                tls_aligned_len,
            }
        }
    };

    Ok(ValidatedPlan {
        seg_ranges,
        seg_virt_addrs,
        biased_entry,
        heap_aligned_len,
        model_plan,
    })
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
            let page_off = (copy_start - page_va) as usize;
            let seg_rel = copy_start - file_va_start;
            let src_start = usize::try_from(
                seg.source_offset
                    .checked_add(seg_rel)
                    .ok_or(MemError::SourceOutOfBounds { index: seg_idx })?,
            )
            .map_err(|_| MemError::SourceOutOfBounds { index: seg_idx })?;
            let len = (copy_end - copy_start) as usize;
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
                let val_off = (ov_start - biased_at) as usize;
                let val_end = (ov_end - biased_at) as usize;
                let page_off = (ov_start - page_va) as usize;
                mapper.write_frame(fid, page_off, &bytes[val_off..val_end])?;
            }
        }
    }

    Ok(())
}

fn stage_address_space<M: PageMapper>(
    req: &ConstructRequest<'_>,
    plan: &ValidatedPlan,
    initial_frame: Option<&[u8]>,
    precomputed_handles: (&[StartHandle; MAX_START_HANDLES], usize),
    staging: &mut LinearStaging<M::StagingRoot>,
    hw: (&mut M, &FrameAllocator, &mut DomainTable),
) -> Result<StagedAddressSpace<M::StagingRoot>, MemError> {
    let (mapper, frame_alloc, domains) = hw;
    let (handles, handle_count) = precomputed_handles;
    let manifest = req.manifest;
    let load_bias = manifest.load_bias;
    let segments = manifest
        .try_segments()
        .ok_or(MemError::SegmentCountOverflow)?;
    let relocations = manifest
        .try_relocations()
        .ok_or(MemError::RelocationCountOverflow)?;

    // ── Step 1: Populate & map all manifest segments directly with final W^X PTEs ──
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

    // ── Step 2: Synthesize model-specific regions & write initial stack/StartRecord ──
    // Note: CSpace mutations (`apply_slot_mutations` + `install_self_heap`) are
    // deferred until AFTER memory staging & writes succeed (`MF-5`).
    let (heap_region_id, heap_range, heap_bump_start, exec, resume, poll_stack, root_frame_size) =
        match plan.model_plan {
            ModelPlan::Stackless {
                root_frame_size,
                initial_state,
                root_frame_offset,
                heap_bump_offset,
                poll_stack_aligned_len,
            } => {
                let heap_range = staging
                    .reserve_non_overlapping(plan.heap_aligned_len)
                    .ok_or(MemError::VirtualSpaceExhausted)?;
                staging.space_mut().record_range(heap_range)?;
                staging.begin_ram_region();

                for p in 0..heap_range.page_count() {
                    let virt = VirtAddr(heap_range.start.as_usize() + p * FRAME_SIZE);
                    staging.claim_populate_and_map_page(
                        (mapper, frame_alloc),
                        domains,
                        req.core,
                        virt,
                        Protection::ReadWrite,
                        |_, _| Ok(()),
                    )?;
                }

                let heap_region_id = staging.finish_ram_region(
                    req.epoch,
                    heap_range,
                    Protection::ReadWrite,
                    RegionAttrs::HEAP,
                )?;

                // Optional transitional v0.6-M2 in-region poll stack (`QA-012`):
                // `Guard` + `pages × Ram` inside `[synth_va_base, USER_SPACE_VA_LIMIT)`,
                // keeping `PML4[255] == 0`, charged to `DomainTable`, and reclaimed on drop.
                let poll_stack = if let Some(poll_len) = poll_stack_aligned_len {
                    let guard_plus_poll = FRAME_SIZE
                        .checked_add(poll_len)
                        .ok_or(MemError::AddressOverflow)?;
                    let combined = staging
                        .reserve_non_overlapping(guard_plus_poll)
                        .ok_or(MemError::VirtualSpaceExhausted)?;
                    let guard_range = PageRange::new(combined.start, FRAME_SIZE)
                        .ok_or(MemError::AddressOverflow)?;
                    let poll_start = combined
                        .start
                        .as_usize()
                        .checked_add(FRAME_SIZE)
                        .ok_or(MemError::AddressOverflow)?;
                    let poll_range = PageRange::new(VirtAddr(poll_start), poll_len)
                        .ok_or(MemError::AddressOverflow)?;

                    staging.space_mut().record_range(guard_range)?;
                    staging.space_mut().record_range(poll_range)?;
                    staging.push_guard_region(req.epoch, guard_range)?;

                    staging.begin_ram_region();
                    for p in 0..poll_range.page_count() {
                        let virt = VirtAddr(poll_range.start.as_usize() + p * FRAME_SIZE);
                        staging.claim_populate_and_map_page(
                            (mapper, frame_alloc),
                            domains,
                            req.core,
                            virt,
                            Protection::ReadWrite,
                            |_, _| Ok(()),
                        )?;
                    }
                    let poll_region_id = staging.finish_ram_region(
                        req.epoch,
                        poll_range,
                        Protection::ReadWrite,
                        RegionAttrs::STACK,
                    )?;
                    Some(ProcessStack {
                        region: poll_region_id,
                        base: poll_range.end().as_usize(),
                        limit: poll_range.start.as_usize(),
                    })
                } else {
                    None
                };

                let heap_bump_start = heap_range
                    .start
                    .as_usize()
                    .checked_add(heap_bump_offset)
                    .ok_or(MemError::AddressOverflow)?;
                let heap_usable_len = heap_range
                    .len
                    .checked_sub(heap_bump_offset)
                    .ok_or(MemError::ArenaTooSmall)?;

                let mut start_record = StartRecord {
                    magic: START_RECORD_MAGIC,
                    version: START_RECORD_VERSION,
                    handle_count: handle_count as u16,
                    heap_start: heap_bump_start as u64,
                    heap_len: heap_usable_len as u64,
                    rehydrated_from_epoch: req.rehydrated_from_epoch.map_or(0, Epoch::get),
                    handles: [StartHandle::EMPTY; MAX_START_HANDLES],
                };
                start_record.handles[..handle_count].copy_from_slice(&handles[..handle_count]);

                let start_bytes = encode_start_record_bytes(&start_record);
                write_staging_virt_bytes(
                    mapper,
                    &staging.space().root,
                    heap_range.start.as_usize() as u64,
                    &start_bytes,
                )?;

                let entry_usize =
                    usize::try_from(plan.biased_entry).map_err(|_| MemError::AddressOverflow)?;
                let frame_va = (heap_range.start.as_usize() + root_frame_offset) as u64;
                if let Some(captured) = initial_frame {
                    write_staging_virt_bytes(mapper, &staging.space().root, frame_va, captured)?;
                    let mut hdr_raw = [0u8; FRAME_HEADER_BYTES];
                    hdr_raw.copy_from_slice(&captured[..FRAME_HEADER_BYTES]);
                    let captured_header = decode_frame_header_bytes(&hdr_raw);
                    let rehydrated_header = FrameHeader {
                        state: captured_header.state,
                        size: root_frame_size,
                        poll_entry: entry_usize,
                    };
                    let rehydrated_bytes = encode_frame_header_bytes(&rehydrated_header);
                    write_staging_virt_bytes(
                        mapper,
                        &staging.space().root,
                        frame_va,
                        &rehydrated_bytes,
                    )?;
                } else {
                    let frame_header = FrameHeader {
                        state: initial_state,
                        size: root_frame_size,
                        poll_entry: entry_usize,
                    };
                    let frame_header_bytes = encode_frame_header_bytes(&frame_header);
                    write_staging_virt_bytes(
                        mapper,
                        &staging.space().root,
                        frame_va,
                        &frame_header_bytes,
                    )?;
                }

                let frame_ref = FrameRef {
                    region: heap_region_id,
                    offset: root_frame_offset,
                };
                let exec = ExecModel::Stackless { frame: frame_ref };
                let resume = ResumeContext::Stackless { frame: frame_ref };

                (
                    heap_region_id,
                    heap_range,
                    heap_bump_start,
                    exec,
                    resume,
                    poll_stack,
                    Some(root_frame_size),
                )
            }
            ModelPlan::Stackful {
                stack_aligned_len,
                tls_aligned_len,
            } => {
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
                staging.space_mut().record_range(stack_range)?;

                // GUARD region: `Protection::None` + `RegionBacking::Guard` (0 frames, NOT PRESENT).
                staging.push_guard_region(req.epoch, guard_range)?;

                // STACK region: mapped `ReadWrite`.
                staging.begin_ram_region();
                for p in 0..stack_range.page_count() {
                    let virt = VirtAddr(stack_range.start.as_usize() + p * FRAME_SIZE);
                    staging.claim_populate_and_map_page(
                        (mapper, frame_alloc),
                        domains,
                        req.core,
                        virt,
                        Protection::ReadWrite,
                        |_, _| Ok(()),
                    )?;
                }
                let stack_region_id = staging.finish_ram_region(
                    req.epoch,
                    stack_range,
                    Protection::ReadWrite,
                    RegionAttrs::STACK,
                )?;

                // Optional TLS region (stackful only; stackless rejected upfront).
                if let (Some(tls), Some(tls_len)) = (manifest.tls, tls_aligned_len) {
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
                                    let copy_end = (page_va + FRAME_SIZE as u64)
                                        .min(tls_base_va + tls.file_size);
                                    if copy_start < copy_end {
                                        let rel = copy_start - tls_base_va;
                                        let src_start = usize::try_from(
                                            tls.source_offset
                                                .checked_add(rel)
                                                .ok_or(MemError::InvalidTls)?,
                                        )
                                        .map_err(|_| MemError::InvalidTls)?;
                                        let len = (copy_end - copy_start) as usize;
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

                    staging.finish_ram_region(
                        req.epoch,
                        tls_range,
                        Protection::ReadWrite,
                        RegionAttrs::TLS,
                    )?;
                }

                // HEAP/arena region: mapped `ReadWrite`.
                let heap_range = staging
                    .reserve_non_overlapping(plan.heap_aligned_len)
                    .ok_or(MemError::VirtualSpaceExhausted)?;
                staging.space_mut().record_range(heap_range)?;
                staging.begin_ram_region();

                for p in 0..heap_range.page_count() {
                    let virt = VirtAddr(heap_range.start.as_usize() + p * FRAME_SIZE);
                    staging.claim_populate_and_map_page(
                        (mapper, frame_alloc),
                        domains,
                        req.core,
                        virt,
                        Protection::ReadWrite,
                        |_, _| Ok(()),
                    )?;
                }

                let heap_region_id = staging.finish_ram_region(
                    req.epoch,
                    heap_range,
                    Protection::ReadWrite,
                    RegionAttrs::HEAP,
                )?;

                // Build System V initial stack image at stack top.
                const MAX_STACK_IMAGE_WORDS: usize = 3 + 2 * (5 + MAX_START_HANDLES);
                let mut words = [0u64; MAX_STACK_IMAGE_WORDS];
                let mut w = 0usize;

                words[w] = 0; // argc = 0
                w += 1;
                words[w] = 0; // argv[0] = NULL
                w += 1;
                words[w] = 0; // envp[0] = NULL
                w += 1;

                words[w] = AT_PAGESZ;
                words[w + 1] = FRAME_SIZE as u64;
                w += 2;

                words[w] = AT_HALOS_HEAP_START;
                words[w + 1] = heap_range.start.as_usize() as u64;
                w += 2;

                words[w] = AT_HALOS_HEAP_LEN;
                words[w + 1] = heap_range.len as u64;
                w += 2;

                words[w] = AT_HALOS_HANDLE_COUNT;
                words[w + 1] = handle_count as u64;
                w += 2;

                for (i, &handle) in handles[..handle_count].iter().enumerate() {
                    words[w] = AT_HALOS_HANDLE_BASE + i as u64;
                    words[w + 1] = encode_auxv_handle(handle);
                    w += 2;
                }

                words[w] = AT_NULL;
                words[w + 1] = 0;
                w += 2;

                let image_bytes_len = w * 8;
                let stack_top = stack_range.end().as_usize();
                let stack_limit = stack_range.start.as_usize();
                let raw_sp = stack_top
                    .checked_sub(image_bytes_len)
                    .ok_or(MemError::InvalidStackSize)?;
                let entry_sp = raw_sp & !0xF;
                if entry_sp < stack_limit {
                    return Err(MemError::InvalidStackSize);
                }

                let mut stack_buf = [0u8; MAX_STACK_IMAGE_WORDS * 8];
                for (i, &word) in words[..w].iter().enumerate() {
                    let off = i * 8;
                    stack_buf[off..off + 8].copy_from_slice(&word.to_le_bytes());
                }

                write_staging_virt_bytes(
                    mapper,
                    &staging.space().root,
                    entry_sp as u64,
                    &stack_buf[..image_bytes_len],
                )?;

                let entry_ip =
                    usize::try_from(plan.biased_entry).map_err(|_| MemError::AddressOverflow)?;
                let exec = ExecModel::Stackful {
                    stack: stack_region_id,
                };
                let resume = ResumeContext::Stackful {
                    stack: stack_region_id,
                    entry_ip,
                    entry_sp,
                };

                (
                    heap_region_id,
                    heap_range,
                    heap_range.start.as_usize(),
                    exec,
                    resume,
                    None,
                    None,
                )
            }
        };

    let space = staging.space.take().expect("staging space present");
    let regions = core::mem::replace(&mut staging.regions, [const { None }; MAX_REGIONS]);
    let region_count = staging.region_count;
    let charged_frames = staging.charged_frames;
    staging.region_count = 0;
    staging.charged_frames = 0;

    Ok(StagedAddressSpace {
        mem: ProcessMemory {
            pid: req.pid,
            epoch: req.epoch,
            domain: req.target_domain,
            space,
            heap_range,
            heap_bump_start,
            exec,
            resume,
            poll_stack,
            root_frame_size,
            max_regions: req.budget.max_regions.min(MAX_REGIONS as u32),
            charged_frames,
            regions,
            region_count,
        },
        heap_region_id,
    })
}

/// Phase 1 of rollback-atomic address-space construction (table-free variant for
/// single-root `ProcessSlotState` in Wave 2): validates all preconditions,
/// allocates & populates all segments/synthesized regions into an unpublished
/// `StagingRoot` (**0 IPIs**) — **without** mutating `cspace` or `caller_cspace`.
pub fn stage_address_space_standalone<M: PageMapper>(
    req: &ConstructRequest<'_>,
    initial_frame: Option<&[u8]>,
    hw: (&mut M, &FrameAllocator, &mut DomainTable),
    cspaces: (&CSpace, Option<&CSpace>),
) -> Result<StagedAddressSpace<M::StagingRoot>, MemError> {
    let (mapper, frame_alloc, domains) = hw;
    let (cspace, caller_cspace) = cspaces;

    if !domains.is_live(req.target_domain) || !domains.is_live(req.grant_domain) {
        return Err(MemError::Cap(CapError::DomainRevoked));
    }
    let plan = validate_request(req, req.manifest)?;
    AddressSpace::<M::StagingRoot>::validate_bounds(req.synth_va_base, req.synth_va_limit)?;
    let precomputed = predict_start_handles(cspace, caller_cspace, domains, req.install_mutations)?;

    if let Some(captured) = initial_frame {
        let ModelPlan::Stackless {
            root_frame_size, ..
        } = plan.model_plan
        else {
            return Err(MemError::InvalidRootFrame);
        };
        if captured.len() < FRAME_HEADER_BYTES || captured.len() != root_frame_size as usize {
            return Err(MemError::InvalidRootFrame);
        }
        let mut hdr_raw = [0u8; FRAME_HEADER_BYTES];
        hdr_raw.copy_from_slice(&captured[..FRAME_HEADER_BYTES]);
        let captured_header = decode_frame_header_bytes(&hdr_raw);
        if captured_header.size != root_frame_size {
            return Err(MemError::InvalidRootFrame);
        }
    }

    // Allocate fresh unpublished StagingRoot (0 IPIs) and charge its root PT frame.
    let root = mapper.create_staging_root()?;
    let init_pt = mapper.staging_root_frame_count(&root);
    if let Err(err) = domains.charge_frames(req.target_domain, init_pt) {
        mapper.destroy_staging_root(root);
        return Err(err.into());
    }
    let space = match AddressSpace::new(root, req.synth_va_base, req.synth_va_limit) {
        Ok(s) => s,
        Err((err, returned_root)) => {
            mapper.destroy_staging_root(returned_root);
            domains.credit_frames(req.target_domain, init_pt);
            return Err(err);
        }
    };
    let mut staging = LinearStaging::new(space, req.pid, req.target_domain, init_pt);

    match stage_address_space(
        req,
        &plan,
        initial_frame,
        (&precomputed.0, precomputed.1),
        &mut staging,
        (mapper, frame_alloc, domains),
    ) {
        Ok(staged) => Ok(staged),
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

    // Final atomic CSpace commit ONLY after staging AND publication succeeded!
    // If CSpace mutation fails, `published` has `ever_loaded_cpus == 0` so
    // `reclaim_published_memory` performs 0 IPIs / 0 TLB flushes.
    if let Err(err) = cspace.apply_slot_mutations(
        services.domains,
        req.target_domain,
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
    if let Err(err) = cspace.install_self_heap(
        services.domains,
        req.target_domain,
        req.grant_domain,
        req.pid,
        heap_region_id,
        req.epoch,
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
