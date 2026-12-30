//! Persistent double-buffered `TopologyStateRegion` mapping, verification, and
//! transactional bank commit (`SENTINEL-SPEC-v0_6_0.md §4.3.2`,
//! `HALOS-MEMORY-SPEC-v0_6_0.md §4.4, §7`, `ARCH-QA-LOG QA-022 §2`).
//!
//! Maps 33 permanent `FrameState::KernelStatic` frames at [`TOPOLOGY_REGION_VA`]
//! (`0x0000_7000_0000_0000`) exclusively inside `SupervisorCore`:
//! - Page `0`: 4 KiB `Protection::ReadOnly` (`KernelRecoveryHeader`, 40 bytes)
//! - Pages `1..=32`: 128 KiB `Protection::ReadWrite` (Bank A 64 KiB + Bank B 64 KiB)
//!
//! Preserves 100% `RegionOwnership` PTE bijection with `0` `DomainTable` `UserRam`
//! quota charge and `0` `FrameAllocator` frees on Core teardown/recovery.

use halos_abi::{
    Epoch, FRAME_SIZE, FaultKind, KernelRecoveryHeader, PageRange, Protection, RegionId,
    TOPOLOGY_BANK_BYTES, TOPOLOGY_BANK_HEADER_SIZE, TOPOLOGY_BANK_PAGES,
    TOPOLOGY_RECOVERY_HEADER_SIZE, TOPOLOGY_REGION_PAGES, TOPOLOGY_REGION_VA,
    TOPOLOGY_STATE_HASH_DOMAIN, TopologyBankHeader, TopologyBankId, VirtAddr, ct_eq_32,
};
use halos_hash::Hasher;
use halos_kmem::{FrameAllocator, FrameState, OwnedPhysFrame, PhysFrameId};

use crate::error::MemError;
use crate::mapper::{CacheMode, PageMapper};
use crate::region::Region;
use crate::space::ProcessMemory;

/// Permanent physical frame coordinates of the 33-frame `KernelStatic`
/// `TopologyStateRegion` allocated once at boot and retained across all Core
/// recovery epochs (`SENTINEL-SPEC §4.3.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct TopologyStateFrames {
    frames: [PhysFrameId; TOPOLOGY_REGION_PAGES],
}

impl TopologyStateFrames {
    /// Wrap 33 already-allocated `FrameState::KernelStatic` frames.
    #[inline]
    pub const fn from_frames(frames: [PhysFrameId; TOPOLOGY_REGION_PAGES]) -> Self {
        Self { frames }
    }

    /// Allocate 33 permanent zeroed `FrameState::KernelStatic` frames and
    /// initialize Page 0 with [`KernelRecoveryHeader::cold_boot`].
    ///
    /// Uses stage-then-seal (`QA-023`): frames are staged as directly-freeable
    /// `FrameState::UserRam`, zeroed, and Page 0 is populated; any allocation or
    /// mapper error rolls back 100% of claimed frames via
    /// `frame_alloc.free_frame(frame, FrameState::UserRam)` (0 leaks). Only
    /// after every fallible step succeeds are all 33 frames sealed irreversibly
    /// via `frame_alloc.seal_kernel_static(owned, FrameState::UserRam)`.
    pub fn allocate_kernel_static<M: PageMapper>(
        frame_alloc: &FrameAllocator,
        mapper: &mut M,
        initial_core_epoch: Epoch,
    ) -> Result<Self, MemError> {
        let cold = KernelRecoveryHeader::cold_boot(initial_core_epoch);
        if !cold.is_valid() {
            return Err(MemError::InvalidTopologyCommit);
        }
        let mut claimed: [Option<OwnedPhysFrame>; TOPOLOGY_REGION_PAGES] =
            [const { None }; TOPOLOGY_REGION_PAGES];

        let rollback = |claimed: &mut [Option<OwnedPhysFrame>; TOPOLOGY_REGION_PAGES]| {
            for slot in claimed.iter_mut() {
                if let Some(frame) = slot.take() {
                    frame_alloc.free_frame(frame, FrameState::UserRam);
                }
            }
        };

        for slot in &mut claimed {
            let Some(owned) = frame_alloc.alloc_frame(FrameState::UserRam) else {
                rollback(&mut claimed);
                return Err(MemError::OutOfFrames);
            };
            let id = owned.id();
            *slot = Some(owned);
            if let Err(err) = mapper.zero_frame(id) {
                rollback(&mut claimed);
                return Err(err);
            }
        }

        let Some(header_frame) = claimed[0].as_ref().map(OwnedPhysFrame::id) else {
            rollback(&mut claimed);
            return Err(MemError::OutOfFrames);
        };
        let raw_cold = cold.to_le_bytes();
        if let Err(err) = mapper.write_frame(header_frame, 0, &raw_cold) {
            rollback(&mut claimed);
            return Err(err);
        }

        let mut frames = [PhysFrameId(0); TOPOLOGY_REGION_PAGES];
        for (dst, slot) in frames.iter_mut().zip(claimed.iter_mut()) {
            if let Some(owned) = slot.take() {
                *dst = frame_alloc.seal_kernel_static(owned, FrameState::UserRam);
            }
        }
        Ok(Self { frames })
    }

    /// Page 0 physical frame holding the Ring-0 read-only [`KernelRecoveryHeader`].
    #[inline]
    pub const fn header_frame(&self) -> PhysFrameId {
        self.frames[0]
    }

    /// All 33 `KernelStatic` physical frame coordinates.
    #[inline]
    pub const fn all_frames(&self) -> &[PhysFrameId; TOPOLOGY_REGION_PAGES] {
        &self.frames
    }

    /// The 16 physical frames backing `bank` (`BankA` = `1..17`, `BankB` = `17..33`).
    #[inline]
    pub fn bank_frames(&self, bank: TopologyBankId) -> &[PhysFrameId] {
        let start = bank.start_page_index();
        &self.frames[start..start + TOPOLOGY_BANK_PAGES]
    }
}

/// Read and structurally validate the 40-byte [`KernelRecoveryHeader`] from Page 0
/// via `PHYS_MAP_BASE` (`PageMapper::read_frame`).
pub fn read_topology_recovery_header<M: PageMapper>(
    mapper: &M,
    topo: &TopologyStateFrames,
) -> Result<KernelRecoveryHeader, MemError> {
    let mut raw = [0u8; TOPOLOGY_RECOVERY_HEADER_SIZE];
    mapper.read_frame(topo.header_frame(), 0, &mut raw)?;
    KernelRecoveryHeader::from_le_bytes(&raw).ok_or(MemError::TopologyIntegrityError)
}

/// Validate and write the 40-byte [`KernelRecoveryHeader`] to Page 0 via
/// `PHYS_MAP_BASE` (`PageMapper::write_frame`).
pub fn write_topology_recovery_header<M: PageMapper>(
    mapper: &mut M,
    topo: &TopologyStateFrames,
    hdr: &KernelRecoveryHeader,
) -> Result<(), MemError> {
    if !hdr.is_valid() {
        return Err(MemError::InvalidTopologyCommit);
    }
    let raw = hdr.to_le_bytes();
    mapper.write_frame(topo.header_frame(), 0, &raw)
}

/// Update Page 0 [`KernelRecoveryHeader`] on `CoreRecovery` (`Epoch(E) -> Epoch(E + 1)`),
/// incrementing `recovery_count`, recording `last_fault_kind` and `new_core_epoch`,
/// and preserving `active_bank` + `committed_seq` untouched (`SENTINEL-SPEC §4.3.2`).
pub fn record_core_recovery_header<M: PageMapper>(
    mapper: &mut M,
    topo: &TopologyStateFrames,
    fault: FaultKind,
    new_core_epoch: Epoch,
) -> Result<KernelRecoveryHeader, MemError> {
    let mut hdr = read_topology_recovery_header(mapper, topo)?;
    hdr.recovery_count = hdr
        .recovery_count
        .checked_add(1)
        .ok_or(MemError::AddressOverflow)?;
    hdr.current_core_epoch = new_core_epoch.get();
    hdr.last_fault_kind = fault as u32;
    write_topology_recovery_header(mapper, topo, &hdr)?;
    Ok(hdr)
}

/// Attach the two `RegionBacking::TopologyState` descriptor records (Page 0 RO +
/// Pages 1..=32 RW) into `mem`, rolling back the header region if the bank region
/// fails to attach.
fn attach_topology_regions<R>(
    mem: &mut ProcessMemory<R>,
) -> Result<(RegionId, RegionId, PageRange, usize), MemError> {
    let hdr_range = PageRange::new(VirtAddr(TOPOLOGY_REGION_VA), FRAME_SIZE)
        .ok_or(MemError::InvalidVirtualAddress(TOPOLOGY_REGION_VA as u64))?;
    let banks_va = TOPOLOGY_REGION_VA + FRAME_SIZE;
    let banks_range = PageRange::new(VirtAddr(banks_va), 2 * TOPOLOGY_BANK_BYTES)
        .ok_or(MemError::InvalidVirtualAddress(banks_va as u64))?;

    let hdr_region =
        Region::new_topology_state(RegionId(0), mem.epoch, hdr_range, Protection::ReadOnly);
    let hdr_id = mem.attach_region(hdr_region).map_err(|(e, _)| e)?;

    let banks_region =
        Region::new_topology_state(RegionId(0), mem.epoch, banks_range, Protection::ReadWrite);
    let banks_id = match mem.attach_region(banks_region) {
        Ok(id) => id,
        Err((err, _)) => {
            let _ = mem.detach_region(hdr_id);
            return Err(err);
        }
    };
    Ok((hdr_id, banks_id, hdr_range, banks_va))
}

fn map_topology_state_pages_staging<M: PageMapper>(
    root: &mut M::StagingRoot,
    banks_va: usize,
    topo: &TopologyStateFrames,
    mapper: &mut M,
) -> Result<(), MemError> {
    mapper.map_staging_page(
        root,
        VirtAddr(TOPOLOGY_REGION_VA),
        topo.header_frame(),
        Protection::ReadOnly,
        CacheMode::WriteBack,
    )?;

    for (i, &frame) in topo.all_frames()[1..].iter().enumerate() {
        let va = VirtAddr(banks_va + i * FRAME_SIZE);
        mapper.map_staging_page(root, va, frame, Protection::ReadWrite, CacheMode::WriteBack)?;
    }
    Ok(())
}

/// Map the 33-frame `KernelStatic` `TopologyStateRegion` into an unpublished
/// `SupervisorCore` [`ProcessMemory<M::StagingRoot>`] (**0 IPIs**, **0 `DomainTable`
/// `UserRam` quota charge**, **100% `RegionOwnership` bijection**):
/// - Region 1: Page 0 at [`TOPOLOGY_REGION_VA`] (`Protection::ReadOnly`, `RegionBacking::TopologyState`)
/// - Region 2: Pages 1..33 at `TOPOLOGY_REGION_VA + 0x1000` (`Protection::ReadWrite`, `RegionBacking::TopologyState`)
pub fn map_topology_state_region_staging<M: PageMapper>(
    mem: &mut ProcessMemory<M::StagingRoot>,
    mapper: &mut M,
    topo: &TopologyStateFrames,
) -> Result<(RegionId, RegionId), MemError> {
    let (hdr_id, banks_id, _hdr_range, banks_va) = attach_topology_regions(mem)?;

    if let Err(err) =
        map_topology_state_pages_staging(&mut mem.space.root, banks_va, topo, mapper)
    {
        let _ = mem.detach_region(banks_id);
        let _ = mem.detach_region(hdr_id);
        return Err(err);
    }

    Ok((hdr_id, banks_id))
}

/// In-place variant of [`map_topology_state_region_staging`] for constructor
/// staging storage holding `Option<M::StagingRoot>`.
pub(crate) fn map_topology_state_region_opt_staging<M: PageMapper>(
    mem: &mut ProcessMemory<Option<M::StagingRoot>>,
    mapper: &mut M,
    topo: &TopologyStateFrames,
) -> Result<(RegionId, RegionId), MemError> {
    let (hdr_id, banks_id, _hdr_range, banks_va) = attach_topology_regions(mem)?;

    let res = match mem.space.root.as_mut() {
        Some(root) => map_topology_state_pages_staging(root, banks_va, topo, mapper),
        None => Err(MemError::InvalidAddressSpaceBounds),
    };
    if let Err(err) = res {
        let _ = mem.detach_region(banks_id);
        let _ = mem.detach_region(hdr_id);
        return Err(err);
    }

    Ok((hdr_id, banks_id))
}

/// Map the 33-frame `KernelStatic` `TopologyStateRegion` into a live
/// `SupervisorCore` [`ProcessMemory<M::PublishedRoot>`] (`0` `DomainTable` `UserRam`
/// quota charge, `0` `FrameAllocator` frees on Core teardown).
pub fn map_topology_state_region_published<M: PageMapper>(
    mem: &mut ProcessMemory<M::PublishedRoot>,
    mapper: &mut M,
    topo: &TopologyStateFrames,
) -> Result<(RegionId, RegionId), MemError> {
    let (hdr_id, banks_id, hdr_range, banks_va) = attach_topology_regions(mem)?;

    if let Err(err) = mapper.map_published_page(
        &mut mem.space.root,
        VirtAddr(TOPOLOGY_REGION_VA),
        topo.header_frame(),
        Protection::ReadOnly,
        CacheMode::WriteBack,
    ) {
        let _ = mem.detach_region(banks_id);
        let _ = mem.detach_region(hdr_id);
        return Err(err);
    }

    for (i, &frame) in topo.all_frames()[1..].iter().enumerate() {
        let va = VirtAddr(banks_va + i * FRAME_SIZE);
        if let Err(err) = mapper.map_published_page(
            &mut mem.space.root,
            va,
            frame,
            Protection::ReadWrite,
            CacheMode::WriteBack,
        ) {
            let _unmapped_hdr = mapper.unmap_published_range(&mut mem.space.root, hdr_range);
            if i > 0
                && let Some(partial) = PageRange::new(VirtAddr(banks_va), i * FRAME_SIZE)
            {
                let _unmapped_partial = mapper.unmap_published_range(&mut mem.space.root, partial);
            }
            let _ = mem.detach_region(banks_id);
            let _ = mem.detach_region(hdr_id);
            return Err(err);
        }
    }

    Ok((hdr_id, banks_id))
}

/// Ring-0 handler for `OpSelector::CommitTopologyRegion (0x109)` (`SENTINEL-SPEC §4.3.2`,
/// `ARCH-QA-LOG QA-022 §2`):
///
/// 1. Reads Page 0 [`KernelRecoveryHeader`] and validates `live_core_epoch`,
///    inactive target `bank` (`Some(bank) != hdr.active_bank()`), and strict
///    monotonic sequence `expected_commit_seq == hdr.committed_seq + 1`.
/// 2. Reads and validates the 72-byte [`TopologyBankHeader`] from `bank`'s first frame.
/// 3. Streams keyed BLAKE3 (`HALOS-v0.6.0-TOPOLOGY-STATE-v1`) over
///    `header[0..40] || payload[0..payload_bytes]` directly through `PHYS_MAP_BASE`
///    using a bounded 512-byte stack chunk buffer (`0` heap allocations).
/// 4. Verifies `ct_eq_32(&computed, &bank_hdr.bank_blake3)` fail-closed
///    (`MemError::TopologyIntegrityError` -> `SyscallStatus::IntegrityError`).
/// 5. Atomically updates `KernelRecoveryHeader.{active_bank, committed_seq}` on Page 0.
pub fn verify_and_commit_topology_bank<M: PageMapper>(
    mapper: &mut M,
    topo: &TopologyStateFrames,
    bank: TopologyBankId,
    expected_commit_seq: u64,
    live_core_epoch: Epoch,
) -> Result<KernelRecoveryHeader, MemError> {
    let mut rec_hdr = read_topology_recovery_header(mapper, topo)?;
    if rec_hdr.current_core_epoch != live_core_epoch.get() {
        let expected = Epoch::new(rec_hdr.current_core_epoch)
            .ok_or(MemError::TopologyIntegrityError)?;
        return Err(MemError::EpochMismatch {
            expected,
            found: live_core_epoch,
        });
    }
    if rec_hdr.active_bank() == Some(bank) {
        return Err(MemError::InvalidTopologyCommit);
    }
    let expected_next = rec_hdr
        .committed_seq
        .checked_add(1)
        .ok_or(MemError::AddressOverflow)?;
    if expected_commit_seq != expected_next {
        return Err(MemError::InvalidTopologyCommit);
    }

    let bank_frames = topo.bank_frames(bank);
    let mut raw_bank_hdr = [0u8; TOPOLOGY_BANK_HEADER_SIZE];
    mapper.read_frame(bank_frames[0], 0, &mut raw_bank_hdr)?;
    let bank_hdr =
        TopologyBankHeader::from_bytes(&raw_bank_hdr).ok_or(MemError::TopologyIntegrityError)?;

    if bank_hdr.bank() != Some(bank)
        || bank_hdr.commit_seq != expected_commit_seq
        || bank_hdr.authoring_core_epoch != live_core_epoch.get()
    {
        return Err(MemError::TopologyIntegrityError);
    }

    let mut hasher = Hasher::new_derive_key(TOPOLOGY_STATE_HASH_DOMAIN);
    hasher.update(&bank_hdr.authenticated_prefix_bytes());

    let mut remaining = bank_hdr.payload_bytes as usize;
    let mut frame_idx = 0usize;
    let mut frame_off = TOPOLOGY_BANK_HEADER_SIZE;
    let mut chunk_buf = [0u8; 512];

    while remaining > 0 {
        if frame_idx >= TOPOLOGY_BANK_PAGES {
            return Err(MemError::TopologyIntegrityError);
        }
        let avail_in_frame = FRAME_SIZE - frame_off;
        let to_read = remaining.min(avail_in_frame).min(chunk_buf.len());
        mapper.read_frame(bank_frames[frame_idx], frame_off, &mut chunk_buf[..to_read])?;
        hasher.update(&chunk_buf[..to_read]);
        remaining -= to_read;
        frame_off += to_read;
        if frame_off == FRAME_SIZE {
            frame_off = 0;
            frame_idx += 1;
        }
    }

    let computed = hasher.finalize();
    if !ct_eq_32(&computed, &bank_hdr.bank_blake3) {
        return Err(MemError::TopologyIntegrityError);
    }

    rec_hdr.active_bank = bank as u32;
    rec_hdr.committed_seq = expected_commit_seq;
    write_topology_recovery_header(mapper, topo, &rec_hdr)?;
    Ok(rec_hdr)
}

/// Write a complete staged bank buffer (72-byte header + payload) into `bank`'s
/// 16 physical frames through `PageMapper::write_frame` (helper for Ring-0 tests
/// and simulations).
pub fn write_topology_bank_payload<M: PageMapper>(
    mapper: &mut M,
    topo: &TopologyStateFrames,
    bank: TopologyBankId,
    bank_bytes: &[u8],
) -> Result<(), MemError> {
    if bank_bytes.len() > TOPOLOGY_BANK_BYTES {
        return Err(MemError::InvalidTopologyCommit);
    }
    let bank_frames = topo.bank_frames(bank);
    let mut offset = 0usize;
    for &frame in bank_frames {
        if offset >= bank_bytes.len() {
            break;
        }
        let chunk_len = (bank_bytes.len() - offset).min(FRAME_SIZE);
        mapper.write_frame(frame, 0, &bank_bytes[offset..offset + chunk_len])?;
        offset += chunk_len;
    }
    Ok(())
}
