//! Atomic 8-step kernel constructor primitive (`HALOS-MEMORY-SPEC v0.5.0 §7`,
//! `SENTINEL-SPEC v0.5.0 §5.3–§5.4`).
//!
//! Transforms a validated [`ManifestBuf`], [`ResourceBudget`], source image
//! bytes, capability bundle, and IPC endpoint list into a committed
//! [`ProcessMemory`] inside [`ProcessMemoryTable`]. Construction executes
//! entirely against an unpublished [`AddressSpace`] tracked by an explicit
//! staging list (`MAX_STAGED_FRAMES = 512`), guaranteeing zero leaked frames
//! and zero observable state mutation on any failure before Step 8 commit.

use core::mem::{align_of, offset_of, size_of};

use halos_abi::privileged::{
    MAX_SEGMENTS, ManifestBuf, ProgramAbi, RelocationKind, SegmentPerms,
};
use halos_abi::{
    AT_HALOS_HANDLE_BASE, AT_HALOS_HANDLE_COUNT, AT_HALOS_HEAP_LEN, AT_HALOS_HEAP_START, AT_NULL,
    AT_PAGESZ, Capability, EndpointId, Epoch, ExecModel, FRAME_SIZE, FrameHeader, FrameRef,
    HandleKind, MAX_REGIONS, MAX_START_HANDLES, PageRange, PhysFrame, ProcessId, Protection,
    RegionAttrs, RegionId, ResourceBudget, ResumeContext, START_RECORD_MAGIC, START_RECORD_VERSION,
    StartHandle, StartRecord, VirtAddr,
};
use halos_cap::{CSpace, CSpaceEntry, CapAuthority, CapClass, CapError};
use halos_rt::{FrameAllocator, align_up};

use crate::error::MemError;
use crate::mapper::{
    PageMapper, page_ceil_u64, page_floor_u64, read_virt_bytes, write_virt_bytes,
};
use crate::region::Region;
use crate::space::{
    AddressSpace, DEFAULT_SYNTH_VA_BASE, ProcessMemory, ProcessMemoryTable, USER_VA_LIMIT,
    USER_VA_MIN,
};

/// Maximum number of physical frames staged during a single atomic construction.
///
/// Rollback frees **exactly** the frames recorded in this staging list, calling
/// `FrameAllocator::free_frame` exactly once per staged frame (`HALOS-MEMORY §7`).
pub const MAX_STAGED_FRAMES: usize = 512;

/// Byte size of `#[repr(C)] StartRecord` (152 bytes).
pub const START_RECORD_BYTES: usize = size_of::<StartRecord>();

/// Byte size of `#[repr(C)] FrameHeader` (16 bytes on 64-bit targets).
pub const FRAME_HEADER_BYTES: usize = size_of::<FrameHeader>();

// Compile-time layout proofs ensuring safe byte serialization matches `#[repr(C)]`
// field-for-field with zero `unsafe`.
const _: () = {
    assert!(START_RECORD_BYTES == 24 + MAX_START_HANDLES * 8);
    assert!(align_of::<StartRecord>() == 8);
    assert!(offset_of!(StartRecord, magic) == 0);
    assert!(offset_of!(StartRecord, version) == 4);
    assert!(offset_of!(StartRecord, handle_count) == 6);
    assert!(offset_of!(StartRecord, heap_start) == 8);
    assert!(offset_of!(StartRecord, heap_len) == 16);
    assert!(offset_of!(StartRecord, handles) == 24);

    assert!(size_of::<StartHandle>() == 8);
    assert!(offset_of!(StartHandle, slot) == 0);
    assert!(offset_of!(StartHandle, kind) == 4);

    assert!(FRAME_HEADER_BYTES == 8 + size_of::<usize>());
    assert!(offset_of!(FrameHeader, state) == 0);
    assert!(offset_of!(FrameHeader, size) == 4);
    assert!(offset_of!(FrameHeader, poll_entry) == 8);
};

/// Input bundle for the kernel constructor primitive (`HALOS-MEMORY §7`).
#[derive(Copy, Clone, Debug)]
pub struct ConstructRequest<'a> {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub manifest: &'a ManifestBuf,
    pub budget: ResourceBudget,
    pub image_bytes: &'a [u8],
    pub install_caps: &'a [Capability],
    pub ipc_endpoints: &'a [EndpointId],
    pub allow_systemv_amd64: bool,
}

/// Number of regions synthesized by the constructor beyond manifest segments
/// (`HALOS-MEMORY §4.8, §7`).
///
/// - Stackless arms (`HalosNative`, `HalosRune(Stackless)`): 1 (`HEAP`).
/// - Stackful arms (`HalosRune(Stackful)`, `SystemVAmd64`): 3 (`GUARD`, `STACK`,
///   `HEAP`), plus 1 when `has_tls` is `true` (`TLS`).
#[inline]
pub const fn synthesized_region_count(abi: ProgramAbi, has_tls: bool) -> usize {
    if abi.is_stackless() {
        1
    } else if has_tls {
        4
    } else {
        3
    }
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

/// Serialize a [`StartRecord`] into its exact `#[repr(C)]` little-endian bytes
/// without `unsafe`.
pub fn encode_start_record_bytes(record: &StartRecord) -> [u8; START_RECORD_BYTES] {
    let mut out = [0u8; START_RECORD_BYTES];
    out[0..4].copy_from_slice(&record.magic.to_le_bytes());
    out[4..6].copy_from_slice(&record.version.to_le_bytes());
    out[6..8].copy_from_slice(&record.handle_count.to_le_bytes());
    out[8..16].copy_from_slice(&record.heap_start.to_le_bytes());
    out[16..24].copy_from_slice(&record.heap_len.to_le_bytes());
    for (i, handle) in record.handles.iter().enumerate() {
        let base = 24 + i * 8;
        out[base..base + 4].copy_from_slice(&handle.slot.to_le_bytes());
        out[base + 4..base + 8].copy_from_slice(&(handle.kind as u32).to_le_bytes());
    }
    out
}

/// Decode a [`StartRecord`] from its exact `#[repr(C)]` little-endian bytes
/// without `unsafe`.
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

    let mut handles = [StartHandle::EMPTY; MAX_START_HANDLES];
    for (i, dst) in handles.iter_mut().enumerate() {
        let base = 24 + i * 8;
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
        handles,
    })
}

/// Read and decode a [`StartRecord`] from a mapped address space at `heap_base`.
pub fn read_start_record<M: PageMapper>(
    mapper: &M,
    root: &M::Root,
    heap_base: VirtAddr,
) -> Result<StartRecord, MemError> {
    let mut raw = [0u8; START_RECORD_BYTES];
    read_virt_bytes(mapper, root, heap_base.as_usize() as u64, &mut raw)?;
    decode_start_record_bytes(&raw)
}

/// Serialize a [`FrameHeader`] into its exact `#[repr(C)]` little-endian bytes
/// without `unsafe`.
pub fn encode_frame_header_bytes(header: &FrameHeader) -> [u8; FRAME_HEADER_BYTES] {
    let mut out = [0u8; FRAME_HEADER_BYTES];
    out[0..4].copy_from_slice(&header.state.to_le_bytes());
    out[4..8].copy_from_slice(&header.size.to_le_bytes());
    out[8..FRAME_HEADER_BYTES].copy_from_slice(&header.poll_entry.to_le_bytes());
    out
}

/// Decode a [`FrameHeader`] from its exact `#[repr(C)]` little-endian bytes
/// without `unsafe`.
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

/// Read and decode a [`FrameHeader`] from a mapped address space at `addr`.
pub fn read_frame_header<M: PageMapper>(
    mapper: &M,
    root: &M::Root,
    addr: VirtAddr,
) -> Result<FrameHeader, MemError> {
    let mut raw = [0u8; FRAME_HEADER_BYTES];
    read_virt_bytes(mapper, root, addr.as_usize() as u64, &mut raw)?;
    Ok(decode_frame_header_bytes(&raw))
}

/// Validated pre-check plan extracted from the kernel-copied [`ManifestBuf`].
struct ValidatedPlan {
    seg_ranges: [PageRange; MAX_SEGMENTS],
    seg_count: usize,
    heap_aligned_len: usize,
    model_plan: ModelPlan,
}

enum ModelPlan {
    Stackless {
        root_frame_size: u32,
        initial_state: u32,
        root_frame_offset: usize,
        heap_bump_offset: usize,
    },
    Stackful {
        stack_aligned_len: usize,
        tls_aligned_len: Option<usize>,
    },
}

/// Explicit staging tracker guaranteeing frame-exact rollback on any failure.
struct StagingState<R> {
    space: Option<AddressSpace<R>>,
    staged: [(VirtAddr, PhysFrame); MAX_STAGED_FRAMES],
    staged_count: usize,
}

impl<R> StagingState<R> {
    fn new(space: AddressSpace<R>) -> Self {
        Self {
            space: Some(space),
            staged: [(VirtAddr(0), PhysFrame(0)); MAX_STAGED_FRAMES],
            staged_count: 0,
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
    fn take_space(&mut self) -> AddressSpace<R> {
        self.space.take().expect("staging space present")
    }

    #[inline]
    fn restore_space(&mut self, space: AddressSpace<R>) {
        self.space = Some(space);
    }

    /// Claim one physical frame from `frame_alloc.alloc_frame_from(core)`,
    /// zero it immediately (preventing stale physical memory disclosure), map
    /// it at `virt` with `prot`, and record `(virt, frame)` in the staging list.
    ///
    /// If `zero_frame` or `map_page` fails, the newly claimed frame is freed
    /// immediately (exactly once) before returning the error.
    fn claim_and_map_page<M: PageMapper<Root = R>>(
        &mut self,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
        core: usize,
        virt: VirtAddr,
        prot: Protection,
    ) -> Result<PhysFrame, MemError> {
        if self.staged_count >= MAX_STAGED_FRAMES {
            return Err(MemError::StagingCapacityExceeded);
        }

        let frame = frame_alloc
            .alloc_frame_from(core)
            .ok_or(MemError::OutOfFrames)?;

        if let Err(err) = mapper.zero_frame(frame) {
            frame_alloc.free_frame(frame);
            return Err(err);
        }

        let map_res = {
            let space = self.space_mut();
            mapper.map_page(&mut space.root, virt, frame, prot)
        };
        if let Err(err) = map_res {
            frame_alloc.free_frame(frame);
            return Err(err);
        }

        self.staged[self.staged_count] = (virt, frame);
        self.staged_count += 1;
        Ok(frame)
    }

    /// Unmap every staged page, free every staged frame **exactly once** to
    /// `frame_alloc`, and destroy the unpublished page-table root.
    fn rollback<M: PageMapper<Root = R>>(
        mut self,
        mapper: &mut M,
        frame_alloc: &FrameAllocator,
    ) {
        if let Some(mut space) = self.space.take() {
            for &(virt, frame) in &self.staged[..self.staged_count] {
                let _ = mapper.unmap_page(&mut space.root, virt);
                frame_alloc.free_frame(frame);
            }
            self.staged_count = 0;
            mapper.destroy_root(space.into_root());
        }
    }
}

/// Cheap kernel structural re-check independent of Sentinel-Core (`HALOS-MEMORY §7`).
fn validate_request(req: &ConstructRequest<'_>, manifest: &ManifestBuf) -> Result<ValidatedPlan, MemError> {
    if manifest.pid != req.pid || manifest.epoch != req.epoch {
        return Err(MemError::ManifestIdentityMismatch);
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
    let _relocations = manifest
        .try_relocations()
        .ok_or(MemError::RelocationCountOverflow)?;

    if segments.is_empty() {
        return Err(MemError::EmptySegments);
    }

    if matches!(manifest.abi, ProgramAbi::SystemVAmd64) && !req.allow_systemv_amd64 {
        return Err(MemError::UnsupportedAbi);
    }

    let synthesized = synthesized_region_count(manifest.abi, manifest.tls.is_some());
    let region_limit = MAX_REGIONS.min(req.budget.max_regions as usize);
    if segments.len().saturating_add(synthesized) > region_limit {
        return Err(MemError::RegionLimitExceeded);
    }

    let mut seg_ranges = [PageRange::default(); MAX_SEGMENTS];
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

        let seg_end = seg
            .virt_addr
            .checked_add(seg.mem_size)
            .ok_or(MemError::AddressOverflow)?;
        let page_start = page_floor_u64(seg.virt_addr);
        let page_end = page_ceil_u64(seg_end).ok_or(MemError::AddressOverflow)?;

        if page_start < USER_VA_MIN as u64
            || page_end > USER_VA_LIMIT as u64
            || page_start >= page_end
        {
            return Err(MemError::InvalidVirtualAddress(seg.virt_addr));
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
    }

    // Entry point must lie inside a `ReadExecute` segment's initialized `file_size`.
    let entry_valid = segments.iter().any(|seg| {
        seg.perms == SegmentPerms::ReadExecute
            && seg.file_size > 0
            && manifest.entry_point >= seg.virt_addr
            && (manifest.entry_point - seg.virt_addr) < seg.file_size
    });
    if !entry_valid {
        return Err(MemError::InvalidEntryPoint(manifest.entry_point));
    }

    let model_plan = match manifest.abi.root_frame_descriptor() {
        Some((root_frame_size, initial_state)) => {
            if (root_frame_size as usize) < FRAME_HEADER_BYTES {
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
            ModelPlan::Stackless {
                root_frame_size,
                initial_state,
                root_frame_offset,
                heap_bump_offset,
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
        seg_count: segments.len(),
        heap_aligned_len,
        model_plan,
    })
}

/// Bind initial `HEAP` region grant, wired IPC endpoints, and `install_caps`
/// into `cspace`, returning the inline handle array and count for `StartRecord`
/// (stackless) or System V auxv (stackful).
fn bind_initial_capabilities(
    req: &ConstructRequest<'_>,
    heap_region_id: RegionId,
    regions: &[Option<Region>; MAX_REGIONS],
    authority: &CapAuthority,
) -> Result<(CSpace, [StartHandle; MAX_START_HANDLES], usize), MemError> {
    let mut cspace = CSpace::new();
    let mut handles = [StartHandle::EMPTY; MAX_START_HANDLES];
    let mut handle_count = 0usize;

    let mut push_handle = |slot_u32: u32, kind: HandleKind| -> Result<(), MemError> {
        if handle_count >= MAX_START_HANDLES {
            return Err(MemError::TooManyHandles);
        }
        handles[handle_count] = StartHandle {
            slot: slot_u32,
            kind,
        };
        handle_count += 1;
        Ok(())
    };

    // 1. Mint and bind a ReadWrite MemoryGrant for the synthesized HEAP region.
    let heap_cap = authority.mint_memory(heap_region_id, req.epoch, Protection::ReadWrite);
    let heap_slot = cspace.insert(CSpaceEntry::memory(heap_cap))?;
    push_handle(heap_slot.0, HandleKind::RegionGrant)?;

    // 2. Mint and bind authority capabilities for wired IPC endpoints.
    let ep_class = CapClass::ENDPOINT_SEND.union(CapClass::ENDPOINT_RECV);
    for &endpoint in req.ipc_endpoints {
        let ep_cap = authority.mint_authority(endpoint.0, req.epoch, ep_class);
        let ep_slot = cspace.insert(CSpaceEntry::authority(ep_cap))?;
        push_handle(ep_slot.0, HandleKind::Endpoint)?;
    }

    // 3. Decode, verify, and bind caller-provided `install_caps`.
    for &cap in req.install_caps {
        if let Ok(mem_grant) = authority.decode_memory(cap) {
            if mem_grant.epoch.low32() != req.epoch.low32() {
                return Err(MemError::Cap(CapError::StaleEpoch));
            }
            let idx = usize::try_from(mem_grant.region.0)
                .map_err(|_| MemError::RegionNotFound(mem_grant.region))?;
            let reg = regions
                .get(idx)
                .and_then(|r| r.as_ref())
                .filter(|r| r.id == mem_grant.region)
                .ok_or(MemError::RegionNotFound(mem_grant.region))?;
            if reg.is_guard() {
                return Err(MemError::GuardRegionAccess(mem_grant.region));
            }
            if !mem_grant.rights.is_subset_of(reg.prot) {
                return Err(MemError::Cap(CapError::InsufficientRights));
            }
            let slot = cspace.insert(CSpaceEntry::memory(cap))?;
            push_handle(slot.0, HandleKind::RegionGrant)?;
        } else if let Ok(auth_grant) = authority.decode_authority(cap) {
            if auth_grant.epoch.low32() != req.epoch.low32() {
                return Err(MemError::Cap(CapError::StaleEpoch));
            }
            let slot = cspace.insert(CSpaceEntry::authority(cap))?;
            push_handle(slot.0, HandleKind::Endpoint)?;
        } else {
            return Err(MemError::Cap(CapError::InvalidMac));
        }
    }

    Ok((cspace, handles, handle_count))
}

/// Execute Steps 2–7 of the atomic constructor against an unpublished
/// [`StagingState`]. Any error returns to the caller, which performs guaranteed
/// frame-exact rollback.
#[allow(clippy::too_many_arguments)]
fn stage_address_space<M: PageMapper>(
    req: &ConstructRequest<'_>,
    manifest: &ManifestBuf,
    plan: &ValidatedPlan,
    staging: &mut StagingState<M::Root>,
    mapper: &mut M,
    frame_alloc: &FrameAllocator,
    authority: &CapAuthority,
    core: usize,
) -> Result<ProcessMemory<M::Root>, MemError> {
    let segments = manifest
        .try_segments()
        .ok_or(MemError::SegmentCountOverflow)?;
    let relocations = manifest
        .try_relocations()
        .ok_or(MemError::RelocationCountOverflow)?;

    let mut regions: [Option<Region>; MAX_REGIONS] = [None; MAX_REGIONS];
    let mut region_count = 0usize;

    let mut pending_reseal: [(PageRange, Protection); MAX_SEGMENTS] =
        [(PageRange::default(), Protection::ReadOnly); MAX_SEGMENTS];
    let mut pending_reseal_count = 0usize;

    // ── Step 2: Map segments at fixed VAs ────────────────────────────────────
    // Every newly claimed frame is zeroed BEFORE mapping (clean BSS + zero
    // stale-memory disclosure). Non-RW segments (`ReadExecute`, `ReadOnly`) are
    // transiently mapped `ReadWrite` for byte copying and relocations, then
    // resealed in Step 4.
    for (idx, seg) in segments.iter().enumerate() {
        let range = plan.seg_ranges[idx];
        let final_prot = Protection::from(seg.perms);

        staging.space_mut().record_fixed_range(range)?;

        let page_count = range.page_count();
        let base = range.start.as_usize();
        for p in 0..page_count {
            let virt = VirtAddr(base + p * FRAME_SIZE);
            staging.claim_and_map_page(mapper, frame_alloc, core, virt, Protection::ReadWrite)?;
        }

        if final_prot != Protection::ReadWrite {
            pending_reseal[pending_reseal_count] = (range, final_prot);
            pending_reseal_count += 1;
        }

        if seg.file_size > 0 {
            let src_start =
                usize::try_from(seg.source_offset).map_err(|_| MemError::SourceOutOfBounds { index: idx })?;
            let src_len =
                usize::try_from(seg.file_size).map_err(|_| MemError::SourceOutOfBounds { index: idx })?;
            let src_end = src_start
                .checked_add(src_len)
                .ok_or(MemError::SourceOutOfBounds { index: idx })?;
            let src_slice = req
                .image_bytes
                .get(src_start..src_end)
                .ok_or(MemError::SourceOutOfBounds { index: idx })?;
            write_virt_bytes(mapper, &staging.space().root, seg.virt_addr, src_slice)?;
        }

        let reg_id = RegionId(region_count as u64);
        regions[region_count] = Some(Region::new(
            reg_id,
            req.epoch,
            range,
            final_prot,
            RegionAttrs::NONE,
        ));
        region_count += 1;
    }

    // ── Step 3: Apply static relocations (wide i128 math + two-phase cross-page write) ──
    for (idx, reloc) in relocations.iter().enumerate() {
        let base: u64 = match reloc.kind {
            RelocationKind::Absolute64 => 0,
            RelocationKind::Relative64 => reloc.at_virt_addr,
        };
        let wide = i128::from(base) + i128::from(reloc.addend);
        let value =
            u64::try_from(wide).map_err(|_| MemError::RelocationOverflow { index: idx })?;

        write_virt_bytes(
            mapper,
            &staging.space().root,
            reloc.at_virt_addr,
            &value.to_le_bytes(),
        )
        .map_err(|_| MemError::RelocationTargetInvalid { index: idx })?;
    }

    // ── Step 4: Reseal & verify W^X zero-survivor invariant ─────────────────
    for &(range, final_prot) in &pending_reseal[..pending_reseal_count] {
        let page_count = range.page_count();
        let base = range.start.as_usize();
        for p in 0..page_count {
            let virt = VirtAddr(base + p * FRAME_SIZE);
            mapper.reseal_page(&mut staging.space_mut().root, virt, final_prot)?;
        }
    }

    // Explicitly verify every mapped segment page matches its final W^X
    // protection and zero executable pages remain writable.
    for reg in regions[..plan.seg_count].iter().flatten() {
        let page_count = reg.pages.page_count();
        let base = reg.pages.start.as_usize();
        for p in 0..page_count {
            let virt = VirtAddr(base + p * FRAME_SIZE);
            let (_frame, actual_prot) = mapper
                .lookup(&staging.space().root, virt)
                .ok_or(MemError::WxSealViolation(virt))?;
            if actual_prot != reg.prot {
                return Err(MemError::WxSealViolation(virt));
            }
            if reg.prot == Protection::ReadExecute
                && (actual_prot.permits_write() || !actual_prot.permits_exec())
            {
                return Err(MemError::WxSealViolation(virt));
            }
        }
    }

    // ── Steps 5, 6, 7: Model-specific region synthesis, CSpace binding, handoff ──
    let (heap_range, heap_bump_start, exec, resume, cspace) = match plan.model_plan {
        ModelPlan::Stackless {
            root_frame_size,
            initial_state,
            root_frame_offset,
            heap_bump_offset,
        } => {
            // Reserve and map HEAP/arena region.
            let heap_range = staging
                .space_mut()
                .reserve_non_overlapping(plan.heap_aligned_len, &regions)
                .ok_or(MemError::VirtualSpaceExhausted)?;
            staging.space_mut().record_range(heap_range)?;

            for p in 0..heap_range.page_count() {
                let virt = VirtAddr(heap_range.start.as_usize() + p * FRAME_SIZE);
                staging.claim_and_map_page(
                    mapper,
                    frame_alloc,
                    core,
                    virt,
                    Protection::ReadWrite,
                )?;
            }

            let heap_region_id = RegionId(region_count as u64);
            regions[region_count] = Some(Region::new(
                heap_region_id,
                req.epoch,
                heap_range,
                Protection::ReadWrite,
                RegionAttrs::HEAP,
            ));
            region_count += 1;

            // Step 7: Bind capabilities into CSpace.
            let (cspace, handles, handle_count) =
                bind_initial_capabilities(req, heap_region_id, &regions, authority)?;

            // Populate & write StartRecord at base of HEAP region.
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
                handles: [StartHandle::EMPTY; MAX_START_HANDLES],
            };
            start_record.handles[..handle_count].copy_from_slice(&handles[..handle_count]);

            let start_bytes = encode_start_record_bytes(&start_record);
            write_virt_bytes(
                mapper,
                &staging.space().root,
                heap_range.start.as_usize() as u64,
                &start_bytes,
            )?;

            // Place aligned root FrameHeader immediately after StartRecord;
            // body bytes are already zeroed by claim_and_map_page.
            let entry_usize =
                usize::try_from(manifest.entry_point).map_err(|_| MemError::AddressOverflow)?;
            let frame_header = FrameHeader {
                state: initial_state,
                size: root_frame_size,
                poll_entry: entry_usize,
            };
            let frame_header_bytes = encode_frame_header_bytes(&frame_header);
            let frame_va = (heap_range.start.as_usize() + root_frame_offset) as u64;
            write_virt_bytes(mapper, &staging.space().root, frame_va, &frame_header_bytes)?;

            let frame_ref = FrameRef {
                region: heap_region_id,
                offset: root_frame_offset,
            };
            let exec = ExecModel::Stackless { frame: frame_ref };
            let resume = ResumeContext::Stackless { frame: frame_ref };

            (heap_range, heap_bump_start, exec, resume, cspace)
        }
        ModelPlan::Stackful {
            stack_aligned_len,
            tls_aligned_len,
        } => {
            // Reserve GUARD (1 page, unmapped) immediately below STACK atomically
            // as one contiguous VA span so GUARD is guaranteed adjacent to STACK.
            let guard_plus_stack = FRAME_SIZE
                .checked_add(stack_aligned_len)
                .ok_or(MemError::AddressOverflow)?;
            let combined = staging
                .space_mut()
                .reserve_non_overlapping(guard_plus_stack, &regions)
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

            // GUARD region: intentionally unmapped (zero physical frames!).
            let guard_region_id = RegionId(region_count as u64);
            regions[region_count] = Some(Region::new(
                guard_region_id,
                req.epoch,
                guard_range,
                Protection::ReadOnly,
                RegionAttrs::GUARD,
            ));
            region_count += 1;

            // STACK region: mapped ReadWrite.
            for p in 0..stack_range.page_count() {
                let virt = VirtAddr(stack_range.start.as_usize() + p * FRAME_SIZE);
                staging.claim_and_map_page(
                    mapper,
                    frame_alloc,
                    core,
                    virt,
                    Protection::ReadWrite,
                )?;
            }
            let stack_region_id = RegionId(region_count as u64);
            regions[region_count] = Some(Region::new(
                stack_region_id,
                req.epoch,
                stack_range,
                Protection::ReadWrite,
                RegionAttrs::STACK,
            ));
            region_count += 1;

            // Optional TLS region: mapped ReadWrite, copy file_size, rest zeroed.
            if let (Some(tls), Some(tls_len)) = (manifest.tls, tls_aligned_len) {
                let tls_range = staging
                    .space_mut()
                    .reserve_non_overlapping(tls_len, &regions)
                    .ok_or(MemError::VirtualSpaceExhausted)?;
                staging.space_mut().record_range(tls_range)?;

                for p in 0..tls_range.page_count() {
                    let virt = VirtAddr(tls_range.start.as_usize() + p * FRAME_SIZE);
                    staging.claim_and_map_page(
                        mapper,
                        frame_alloc,
                        core,
                        virt,
                        Protection::ReadWrite,
                    )?;
                }

                if tls.file_size > 0 {
                    let src_start =
                        usize::try_from(tls.source_offset).map_err(|_| MemError::InvalidTls)?;
                    let src_len =
                        usize::try_from(tls.file_size).map_err(|_| MemError::InvalidTls)?;
                    let src_end = src_start
                        .checked_add(src_len)
                        .ok_or(MemError::InvalidTls)?;
                    let tls_bytes = req
                        .image_bytes
                        .get(src_start..src_end)
                        .ok_or(MemError::InvalidTls)?;
                    write_virt_bytes(
                        mapper,
                        &staging.space().root,
                        tls_range.start.as_usize() as u64,
                        tls_bytes,
                    )?;
                }

                let tls_region_id = RegionId(region_count as u64);
                regions[region_count] = Some(Region::new(
                    tls_region_id,
                    req.epoch,
                    tls_range,
                    Protection::ReadWrite,
                    RegionAttrs::TLS,
                ));
                region_count += 1;
            }

            // HEAP/arena region: mapped ReadWrite.
            let heap_range = staging
                .space_mut()
                .reserve_non_overlapping(plan.heap_aligned_len, &regions)
                .ok_or(MemError::VirtualSpaceExhausted)?;
            staging.space_mut().record_range(heap_range)?;

            for p in 0..heap_range.page_count() {
                let virt = VirtAddr(heap_range.start.as_usize() + p * FRAME_SIZE);
                staging.claim_and_map_page(
                    mapper,
                    frame_alloc,
                    core,
                    virt,
                    Protection::ReadWrite,
                )?;
            }

            let heap_region_id = RegionId(region_count as u64);
            regions[region_count] = Some(Region::new(
                heap_region_id,
                req.epoch,
                heap_range,
                Protection::ReadWrite,
                RegionAttrs::HEAP,
            ));
            region_count += 1;

            // Step 7: Bind capabilities into CSpace.
            let (cspace, handles, handle_count) =
                bind_initial_capabilities(req, heap_region_id, &regions, authority)?;

            // Build minimal valid System V initial process image at stack top:
            //   argc = 0
            //   argv[0] = NULL
            //   envp[0] = NULL
            //   auxv: AT_PAGESZ, AT_HALOS_HEAP_START, AT_HALOS_HEAP_LEN,
            //         AT_HALOS_HANDLE_COUNT, AT_HALOS_HANDLE_BASE + i, AT_NULL
            // Max words: 3 + 2 * (5 + MAX_START_HANDLES) = 45 words.
            const MAX_STACK_IMAGE_WORDS: usize = 3 + 2 * (5 + MAX_START_HANDLES);
            let mut words = [0u64; MAX_STACK_IMAGE_WORDS];
            let mut w = 0usize;

            words[w] = 0; // argc = 0
            w += 1;
            words[w] = 0; // argv[0] = NULL
            w += 1;
            words[w] = 0; // envp[0] = NULL
            w += 1;

            // auxv pairs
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
            let entry_sp = raw_sp & !0xF; // Enforce System V 16-byte stack alignment
            if entry_sp < stack_limit {
                return Err(MemError::InvalidStackSize);
            }

            let mut stack_buf = [0u8; MAX_STACK_IMAGE_WORDS * 8];
            for (i, &word) in words[..w].iter().enumerate() {
                let off = i * 8;
                stack_buf[off..off + 8].copy_from_slice(&word.to_le_bytes());
            }

            write_virt_bytes(
                mapper,
                &staging.space().root,
                entry_sp as u64,
                &stack_buf[..image_bytes_len],
            )?;

            let entry_ip =
                usize::try_from(manifest.entry_point).map_err(|_| MemError::AddressOverflow)?;
            let exec = ExecModel::Stackful {
                stack: stack_region_id,
            };
            let resume = ResumeContext::Stackful {
                stack: stack_region_id,
                entry_ip,
                entry_sp,
            };

            (heap_range, heap_range.start.as_usize(), exec, resume, cspace)
        }
    };

    let space = staging.take_space();
    Ok(ProcessMemory::new(
        req.pid,
        req.epoch,
        space,
        heap_range,
        heap_bump_start,
        exec,
        resume,
        regions,
        region_count,
        cspace,
    ))
}

/// Execute the atomic 8-step kernel constructor primitive using default
/// canonical user-space monotonic bounds (`[DEFAULT_SYNTH_VA_BASE, USER_VA_LIMIT)`).
///
/// On success, the fully constructed [`ProcessMemory`] is committed into `table`
/// keyed by `(req.pid, req.epoch)` and its [`ResumeContext`] is returned.
/// On **any** failure before Step 8 commit, every staged page is unmapped,
/// every claimed physical frame is freed **exactly once**, the unpublished
/// page-table root is destroyed, and `table` remains completely unmodified.
pub fn construct_address_space<M: PageMapper, const MAX_PROCS: usize>(
    req: &ConstructRequest<'_>,
    table: &mut ProcessMemoryTable<M::Root, MAX_PROCS>,
    mapper: &mut M,
    frame_alloc: &FrameAllocator,
    authority: &CapAuthority,
    core: usize,
) -> Result<ResumeContext, MemError> {
    construct_address_space_with_bounds(
        req,
        table,
        mapper,
        frame_alloc,
        authority,
        core,
        DEFAULT_SYNTH_VA_BASE,
        USER_VA_LIMIT,
    )
}

/// Execute the atomic 8-step kernel constructor primitive with explicit
/// monotonic VA window bounds `[synth_va_base, synth_va_limit)`.
#[allow(clippy::too_many_arguments)]
pub fn construct_address_space_with_bounds<M: PageMapper, const MAX_PROCS: usize>(
    req: &ConstructRequest<'_>,
    table: &mut ProcessMemoryTable<M::Root, MAX_PROCS>,
    mapper: &mut M,
    frame_alloc: &FrameAllocator,
    authority: &CapAuthority,
    core: usize,
    synth_va_base: usize,
    synth_va_limit: usize,
) -> Result<ResumeContext, MemError> {
    // Copy manifest into kernel stack memory to close TOCTOU window (HALOS-MEMORY §7).
    let manifest: ManifestBuf = *req.manifest;

    // Cheap kernel structural re-check + pre-commit table eligibility check.
    table.can_commit(req.pid, req.epoch)?;
    let plan = validate_request(req, &manifest)?;

    // Validate monotonic VA window bounds BEFORE allocating a page-table root.
    if !synth_va_base.is_multiple_of(FRAME_SIZE)
        || !synth_va_limit.is_multiple_of(FRAME_SIZE)
        || synth_va_base < USER_VA_MIN
        || synth_va_base > synth_va_limit
        || synth_va_limit > USER_VA_LIMIT
    {
        return Err(MemError::InvalidAddressSpaceBounds);
    }

    // Step 1: Allocate fresh unpublished AddressSpace.
    let root = mapper.create_root()?;
    let space = AddressSpace::new(root, synth_va_base, synth_va_limit)?;

    let mut staging = StagingState::new(space);
    match stage_address_space(
        req,
        &manifest,
        &plan,
        &mut staging,
        mapper,
        frame_alloc,
        authority,
        core,
    ) {
        Ok(mem) => {
            let resume = mem.resume;
            let mut pending = Some(mem);
            // Step 8: Atomic commit into ProcessMemoryTable.
            match table.commit(&mut pending) {
                Ok(()) => Ok(resume),
                Err(err) => {
                    if let Some(uncommitted) = pending.take() {
                        staging.restore_space(uncommitted.space);
                    }
                    staging.rollback(mapper, frame_alloc);
                    Err(err)
                }
            }
        }
        Err(err) => {
            staging.rollback(mapper, frame_alloc);
            Err(err)
        }
    }
}
