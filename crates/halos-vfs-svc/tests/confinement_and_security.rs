//! Cross-Domain Confinement, Zero-Fill-Before-Release, CoW Snapshots,
//! Merkle Proofs, and Ring-0 `RecvMeta` + `0x25` Anti-Spoofing Verification Suite
//! (`VFS-SPEC-v0_6_0.md §2.3, §5.1–§5.2, §6(3)`).

#![forbid(unsafe_code)]

use halos_abi::cap::MountRights;
use halos_abi::storage::{
    BLK_BLOCK_SIZE, FileId, SnapshotId, StorageError, VFS_MAX_INLINE_DATA,
    VFS_PROOF_STEP_WIRE_SIZE, VFS_WRITE_TRUNCATE, VfsAdminCmd, VfsAdminReply, VfsProofStep,
    VfsRequest, VfsRequestHeader, VfsResponseHeader,
};
use halos_abi::syscall::{RECV_NO_LEASED_SLOT, RecvFlags, RecvMeta};
use halos_abi::types::{CAP_SLOT_HEAP, CapSlot, DomainId, Epoch, ProcessId, VolumeId};
use halos_abi::wire::WireCodec;
use halos_vfs_svc::{
    BlockDevice, EXTENT_START_BLOCK, MerkleProof, MountCapVerifier, MountGrantRegistration,
    MountGrantTable, VfsBootMode, VfsEngine, VfsService, empty_root, verify_proof,
};

struct InspectableDisk {
    blocks: Vec<[u8; BLK_BLOCK_SIZE]>,
}

impl InspectableDisk {
    fn new(n: usize) -> Self {
        Self {
            blocks: vec![[0u8; BLK_BLOCK_SIZE]; n],
        }
    }

    fn count_blocks_containing(&self, needle: &[u8]) -> usize {
        self.blocks[(EXTENT_START_BLOCK as usize)..]
            .iter()
            .filter(|blk| blk.windows(needle.len()).any(|w| w == needle))
            .count()
    }
}

impl BlockDevice for InspectableDisk {
    fn capacity_blocks(&self) -> u64 {
        self.blocks.len() as u64
    }

    fn read_block(
        &mut self,
        block_idx: u64,
        dst: &mut [u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        *dst = self.blocks[block_idx as usize];
        Ok(())
    }

    fn write_block(
        &mut self,
        block_idx: u64,
        src: &[u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        self.blocks[block_idx as usize] = *src;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
}

/// Simulated Ring-0 `cap_invoke::VFS_VERIFY_CLIENT_MOUNT (0x25)` oracle tracking
/// live `KernelCap::VfsMount` entries per `(pid, epoch, slot)`.
#[derive(Default)]
struct MockKernelMountOracle {
    live_mounts: Vec<(ProcessId, Epoch, CapSlot, VolumeId, Epoch, MountRights)>,
}

impl MockKernelMountOracle {
    fn install(
        &mut self,
        pid: ProcessId,
        proc_ep: Epoch,
        slot: CapSlot,
        vol: VolumeId,
        vol_ep: Epoch,
        rights: MountRights,
    ) {
        self.live_mounts.push((pid, proc_ep, slot, vol, vol_ep, rights));
    }

    fn revoke_slot(&mut self, pid: ProcessId, slot: CapSlot) {
        self.live_mounts.retain(|m| !(m.0 == pid && m.2 == slot));
    }

    fn replace(
        &mut self,
        pid: ProcessId,
        proc_ep: Epoch,
        slot: CapSlot,
        vol: VolumeId,
        vol_ep: Epoch,
        rights: MountRights,
    ) {
        self.revoke_slot(pid, slot);
        self.install(pid, proc_ep, slot, vol, vol_ep, rights);
    }
}

impl MountCapVerifier for MockKernelMountOracle {
    fn verify_client_mount(
        &mut self,
        sender_pid: ProcessId,
        sender_epoch: Epoch,
        cap_slot: CapSlot,
        volume_id: VolumeId,
        required_rights: MountRights,
    ) -> Result<Epoch, StorageError> {
        for &(p, pe, s, v, ve, r) in &self.live_mounts {
            if p == sender_pid && pe == sender_epoch && s == cap_slot {
                if v != volume_id {
                    return Err(StorageError::InvalidCapability);
                }
                if !required_rights.is_subset_of(r) {
                    return Err(StorageError::InsufficientRights);
                }
                return Ok(ve);
            }
        }
        Err(StorageError::InvalidCapability)
    }
}

fn meta(pid: u64, dom: u64, ep: u64) -> RecvMeta {
    RecvMeta {
        sender_pid: ProcessId::new(pid).unwrap(),
        sender_domain: DomainId::new(dom).unwrap(),
        sender_epoch: Epoch::new(ep).unwrap(),
        tag: 0x7101,
        len: 0,
        flags: RecvFlags::TIER_A_INLINE,
        leased_cap_slot: RECV_NO_LEASED_SLOT,
    }
}

#[test]
fn cross_domain_confinement_zero_fill_before_release_proofs_and_anti_spoofing() {
    let mut disk = InspectableDisk::new(512);
    let mut svc: Box<VfsService<512, 16, 32>> = Box::new(VfsService::new());
    let mut oracle = MockKernelMountOracle::default();

    svc.mount_or_format(&mut disk, true, [0x99; 16]).unwrap();

    let core_dom = DomainId::new(1).unwrap();
    let dom_a = DomainId::new(10).unwrap();
    let dom_b = DomainId::new(20).unwrap();
    // Use full 64-bit VolumeIds (> 2^32) with identical low 32 bits to prove zero truncation!
    let vol_a = VolumeId::new((1u64 << 40) + 1).unwrap();
    let vol_b = VolumeId::new((2u64 << 40) + 1).unwrap();

    // Non-core domain attempting admin command MUST fail closed!
    assert_eq!(
        svc.dispatch_admin(
            &mut disk,
            meta(99, 20, 1),
            core_dom,
            VfsAdminCmd::CreateVolume {
                volume_id: vol_a,
                owner_domain: dom_a,
                initial_epoch: Epoch::INITIAL,
            },
        ),
        VfsAdminReply::Err(StorageError::InvalidCapability)
    );

    // Core provisions Domain A and Domain B volumes & grants.
    assert!(matches!(
        svc.dispatch_admin(
            &mut disk,
            meta(1, 1, 1),
            core_dom,
            VfsAdminCmd::CreateVolume {
                volume_id: vol_a,
                owner_domain: dom_a,
                initial_epoch: Epoch::INITIAL,
            },
        ),
        VfsAdminReply::Ok { .. }
    ));
    assert!(matches!(
        svc.dispatch_admin(
            &mut disk,
            meta(1, 1, 1),
            core_dom,
            VfsAdminCmd::CreateVolume {
                volume_id: vol_b,
                owner_domain: dom_b,
                initial_epoch: Epoch::INITIAL,
            },
        ),
        VfsAdminReply::Ok { .. }
    ));

    // Register SnapshotAdmin grant for PID 10 (Domain A, slot 3), ReadOnly grant for PID 11 (Domain A, slot 4),
    // and SnapshotAdmin grant for PID 20 (Domain B, slot 3).
    for (p, d, s, v, r) in [
        (10u64, dom_a, CapSlot(3), vol_a, MountRights::SnapshotAdmin),
        (11u64, dom_a, CapSlot(4), vol_a, MountRights::ReadOnly),
        (20u64, dom_b, CapSlot(3), vol_b, MountRights::SnapshotAdmin),
    ] {
        assert!(matches!(
            svc.dispatch_admin(
                &mut disk,
                meta(1, 1, 1),
                core_dom,
                VfsAdminCmd::RegisterMountGrant {
                    client_pid: ProcessId::new(p).unwrap(),
                    client_domain: d,
                    client_epoch: Epoch::INITIAL,
                    cap_slot: s,
                    volume_id: v,
                    volume_epoch: Epoch::INITIAL,
                    rights: r,
                },
            ),
            VfsAdminReply::Ok { .. }
        ));
        oracle.install(
            ProcessId::new(p).unwrap(),
            Epoch::INITIAL,
            s,
            v,
            Epoch::INITIAL,
            r,
        );
    }

    let mut out = vec![0u8; 61_440];

    // 1. Zero cross-domain deduplication: Domain A and Domain B write identical 32 KiB secret payload!
    let secret = b"TOP_SECRET_DOMAIN_A_KEY_MATERIAL";
    let mut payload = vec![0u8; 32_768];
    for chunk in payload.chunks_exact_mut(secret.len()) {
        chunk.copy_from_slice(secret);
    }
    let (resp_a, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(10, 10, 1),
        VfsRequest {
            header: VfsRequestHeader::WriteFileRange {
                cap_slot: CapSlot(3),
                file_id: FileId(1),
                offset: 0,
                flags: VFS_WRITE_TRUNCATE,
                data_len: payload.len() as u32,
            },
            data: &payload,
        },
        &mut out,
    );
    let root_a = match resp_a {
        VfsResponseHeader::Ok { merkle_root, .. } => merkle_root,
        other => panic!("expected Ok, got {other:?}"),
    };
    let blocks_with_secret_a = disk.count_blocks_containing(secret);
    assert_eq!(blocks_with_secret_a, 8); // 32 KiB = 8 x 4 KiB blocks!

    let (resp_b, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(20, 20, 1),
        VfsRequest {
            header: VfsRequestHeader::WriteFileRange {
                cap_slot: CapSlot(3),
                file_id: FileId(1),
                offset: 0,
                flags: VFS_WRITE_TRUNCATE,
                data_len: payload.len() as u32,
            },
            data: &payload,
        },
        &mut out,
    );
    assert!(matches!(resp_b, VfsResponseHeader::Ok { .. }));
    // Distinct physical blocks — zero cross-domain deduplication (`8 + 8 = 16` blocks)!
    assert_eq!(disk.count_blocks_containing(secret), 16);

    // 2. Merkle inclusion proof (`ProveFile`) + tamper rejection!
    let (proof_hdr, proof_len) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(11, 10, 1), // ReadOnly client in Domain A can prove files!
        VfsRequest {
            header: VfsRequestHeader::ProveFile {
                cap_slot: CapSlot(4),
                file_id: FileId(1),
            },
            data: &[],
        },
        &mut out,
    );
    match proof_hdr {
        VfsResponseHeader::FileProof {
            file_id,
            byte_len,
            file_merkle_root,
            domain_merkle_root,
            proof_depth,
            leaf_count,
        } => {
            assert_eq!(file_id, FileId(1));
            assert_eq!(byte_len, 32_768);
            assert_eq!(domain_merkle_root, root_a);
            assert_eq!(proof_len, usize::from(proof_depth) * VFS_PROOF_STEP_WIRE_SIZE);
            let mut mp = MerkleProof::EMPTY;
            mp.len = proof_depth;
            mp.leaf_count = leaf_count;
            for (i, step_slot) in mp.steps.iter_mut().enumerate().take(usize::from(proof_depth)) {
                let off = i * VFS_PROOF_STEP_WIRE_SIZE;
                *step_slot =
                    VfsProofStep::decode_exact(&out[off..off + VFS_PROOF_STEP_WIRE_SIZE]).unwrap();
            }
            assert!(verify_proof(&file_merkle_root, &mp, &domain_merkle_root));
            // Tamper 1 bit of file_merkle_root -> MUST fail verification!
            let mut tampered = file_merkle_root;
            tampered[0] ^= 0x01;
            assert!(!verify_proof(&tampered, &mp, &domain_merkle_root));
        }
        other => panic!("expected FileProof, got {other:?}"),
    }

    // 3. Anti-spoofing & Rights Enforcement:
    // (a) ReadOnly PID 11 attempting WriteFileRange -> InsufficientRights!
    let (ro_wr, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(11, 10, 1),
        VfsRequest {
            header: VfsRequestHeader::WriteFileRange {
                cap_slot: CapSlot(4),
                file_id: FileId(1),
                offset: 0,
                flags: 0,
                data_len: 4,
            },
            data: b"hack",
        },
        &mut out,
    );
    assert_eq!(ro_wr, VfsResponseHeader::Err(StorageError::InsufficientRights));

    // (b) Forged sender_domain (PID 10 claiming Domain B) -> InvalidCapability!
    let (forged_dom, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(10, 20, 1),
        VfsRequest {
            header: VfsRequestHeader::MerkleRoot {
                cap_slot: CapSlot(3),
            },
            data: &[],
        },
        &mut out,
    );
    assert_eq!(forged_dom, VfsResponseHeader::Err(StorageError::InvalidCapability));

    // (c) Forged sender_epoch (PID 10 at epoch 2) -> InvalidCapability!
    let (forged_ep, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(10, 10, 2),
        VfsRequest {
            header: VfsRequestHeader::MerkleRoot {
                cap_slot: CapSlot(3),
            },
            data: &[],
        },
        &mut out,
    );
    assert_eq!(forged_ep, VfsResponseHeader::Err(StorageError::InvalidCapability));

    // (d) Ring-0 `SlotOp::Revoke` on PID 11 slot 4 (even before `vfs-svc` gets admin revoke!) ->
    // `0x25` oracle rejects IMMEDIATELY with InvalidCapability!
    oracle.revoke_slot(ProcessId::new(11).unwrap(), CapSlot(4));
    let (revoked_res, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(11, 10, 1),
        VfsRequest {
            header: VfsRequestHeader::StatFile {
                cap_slot: CapSlot(4),
                file_id: FileId(1),
            },
            data: &[],
        },
        &mut out,
    );
    assert_eq!(
        revoked_res,
        VfsResponseHeader::Err(StorageError::InvalidCapability)
    );

    // 4. Zero-fill-before-release on `ExpireDomain`:
    // Domain A creates a snapshot AND expires its volume -> ALL 8 of Domain A's secret blocks
    // MUST be overwritten with `[0u8; 4096]` on disk immediately, leaving ONLY Domain B's 8 blocks!
    let (snap_res, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(10, 10, 1),
        VfsRequest {
            header: VfsRequestHeader::CreateSnapshot {
                cap_slot: CapSlot(3),
                snap_id: SnapshotId(1),
            },
            data: &[],
        },
        &mut out,
    );
    assert!(matches!(snap_res, VfsResponseHeader::Ok { .. }));

    let (exp_res, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(10, 10, 1),
        VfsRequest {
            header: VfsRequestHeader::ExpireDomain {
                cap_slot: CapSlot(3),
            },
            data: &[],
        },
        &mut out,
    );
    assert!(matches!(exp_res, VfsResponseHeader::Ok { .. }));

    // Every single block owned by Domain A is now ZEROED on disk (only Domain B's 8 blocks remain)!
    assert_eq!(disk.count_blocks_containing(secret), 8);

    // Domain A's old Epoch(1) grant is now StaleEpoch!
    let (stale_res, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(10, 10, 1),
        VfsRequest {
            header: VfsRequestHeader::MerkleRoot {
                cap_slot: CapSlot(3),
            },
            data: &[],
        },
        &mut out,
    );
    assert_eq!(stale_res, VfsResponseHeader::Err(StorageError::StaleEpoch));

    // Domain B's volume is 100% intact and scrubs cleanly!
    let (scrub_b, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(20, 20, 1),
        VfsRequest {
            header: VfsRequestHeader::Scrub {
                cap_slot: CapSlot(3),
            },
            data: &[],
        },
        &mut out,
    );
    match scrub_b {
        VfsResponseHeader::ScrubReport(rep) => {
            assert!(rep.is_clean());
            assert_eq!(rep.live_files, 1);
            assert_eq!(rep.blocks_checked, 9); // 8 data + 1 L1 ExtentIndexBlock!
        }
        other => panic!("expected ScrubReport, got {other:?}"),
    }
}

#[test]
fn inode_internal_block_multileaf_and_snapshot_restore_refcount_conservation() {
    let mut disk = InspectableDisk::new(512);
    let mut svc: Box<VfsService<512, 32, 16>> = Box::new(VfsService::new());
    let mut oracle = MockKernelMountOracle::default();
    svc.mount_or_format(&mut disk, true, [0x55; 16]).unwrap();

    let core_dom = DomainId::new(1).unwrap();
    let dom = DomainId::new(5).unwrap();
    let vol = VolumeId::new(77).unwrap();
    let pid = ProcessId::new(50).unwrap();
    let slot = CapSlot(3);

    svc.dispatch_admin(
        &mut disk,
        meta(1, 1, 1),
        core_dom,
        VfsAdminCmd::CreateVolume {
            volume_id: vol,
            owner_domain: dom,
            initial_epoch: Epoch::INITIAL,
        },
    );
    svc.dispatch_admin(
        &mut disk,
        meta(1, 1, 1),
        core_dom,
        VfsAdminCmd::RegisterMountGrant {
            client_pid: pid,
            client_domain: dom,
            client_epoch: Epoch::INITIAL,
            cap_slot: slot,
            volume_id: vol,
            volume_epoch: Epoch::INITIAL,
            rights: MountRights::SnapshotAdmin,
        },
    );
    oracle.install(pid, Epoch::INITIAL, slot, vol, Epoch::INITIAL, MountRights::SnapshotAdmin);
    let mut out = vec![0u8; 4096];

    // Write 20 files (> 15 per InodeLeafBlock -> forces InodeInternalBlock with 2 leaves!).
    for fid in 1..=20u64 {
        let data = [fid as u8; 512];
        let (resp, _) = svc.dispatch_client(
            &mut disk,
            &mut oracle,
            meta(50, 5, 1),
            VfsRequest {
                header: VfsRequestHeader::WriteFileRange {
                    cap_slot: slot,
                    file_id: FileId(fid),
                    offset: 0,
                    flags: VFS_WRITE_TRUNCATE,
                    data_len: 512,
                },
                data: &data,
            },
            &mut out,
        );
        assert!(matches!(resp, VfsResponseHeader::Ok { .. }));
    }
    let root_20 = svc.engine.merkle_root(vol).unwrap().1;

    // Create Snapshot 1 (materializes multi-leaf InodeInternalBlock!), overwrite files 1..=10,
    // delete files 11..=15, checkpoint (materializing live InodeInternalBlock), then RestoreSnapshot(1)!
    let (s1, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(50, 5, 1),
        VfsRequest {
            header: VfsRequestHeader::CreateSnapshot {
                cap_slot: slot,
                snap_id: SnapshotId(1),
            },
            data: &[],
        },
        &mut out,
    );
    assert!(matches!(s1, VfsResponseHeader::Ok { .. }));

    for fid in 1..=10u64 {
        let data = [0xEEu8; 512];
        let _ = svc.dispatch_client(
            &mut disk,
            &mut oracle,
            meta(50, 5, 1),
            VfsRequest {
                header: VfsRequestHeader::WriteFileRange {
                    cap_slot: slot,
                    file_id: FileId(fid),
                    offset: 0,
                    flags: VFS_WRITE_TRUNCATE,
                    data_len: 512,
                },
                data: &data,
            },
            &mut out,
        );
    }
    for fid in 11..=15u64 {
        let _ = svc.dispatch_client(
            &mut disk,
            &mut oracle,
            meta(50, 5, 1),
            VfsRequest {
                header: VfsRequestHeader::DeleteFile {
                    cap_slot: slot,
                    file_id: FileId(fid),
                },
                data: &[],
            },
            &mut out,
        );
    }
    svc.engine.checkpoint(&mut disk).unwrap();

    // Restore Snapshot 1 and verify exact root, all 20 files, clean scrub, and cold-boot recovery!
    let (rest, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(50, 5, 1),
        VfsRequest {
            header: VfsRequestHeader::RestoreSnapshot {
                cap_slot: slot,
                snap_id: SnapshotId(1),
            },
            data: &[],
        },
        &mut out,
    );
    match rest {
        VfsResponseHeader::Ok { merkle_root, .. } => assert_eq!(merkle_root, root_20),
        other => panic!("expected Ok, got {other:?}"),
    }
    assert!(svc.engine.scrub_volume(&mut disk, vol).unwrap().is_clean());

    let mut rec: Box<VfsService<512, 32, 16>> = Box::new(VfsService::new());
    rec.mount_or_format(&mut disk, false, [0; 16]).unwrap();
    assert_eq!(rec.engine.merkle_root(vol).unwrap().1, root_20);
    assert!(rec.engine.scrub_volume(&mut disk, vol).unwrap().is_clean());
    for fid in 1..=20u64 {
        let (_, _, n) = rec
            .engine
            .read_file_range(&mut disk, vol, FileId(fid), 0, &mut out[..512])
            .unwrap();
        assert_eq!(n, 512);
        assert_eq!(&out[..512], &[fid as u8; 512]);
    }
}

/// Regression test for `MF-3`:
/// Write a 650-extent (`2.6 MiB`, depth-2) file with secret bytes, take 25 CoW
/// snapshots (`26 * 658 + 25 = 17,133 > 16,016` logical refs), fill the remaining
/// disk near full until `OutOfSpace`, and execute `ExpireDomain` (`expire_volume`)
/// with ZERO Phase-A allocations! Verify success, cold-boot recovery parity,
/// zero-fill of all domain blocks after checkpoint, and `0` leaked blocks.
#[test]
fn mf3_expire_domain_zero_alloc_25_snapshots_and_near_full_disk() {
    const N: usize = 1024;
    const F: usize = 16;
    let mut disk = InspectableDisk::new(N);
    let mut engine: Box<VfsEngine<N, F>> = Box::new(VfsEngine::new());
    engine.mount_or_format(&mut disk, true, [0xC3; 16]).unwrap();

    let vol = VolumeId::new(1).unwrap();
    let dom = DomainId::new(7).unwrap();
    engine
        .create_volume(&mut disk, vol, dom, Epoch::INITIAL)
        .unwrap();
    engine.checkpoint(&mut disk).unwrap();
    let baseline_empty_alloc = engine.status().allocated_blocks;

    // Write a 650-extent (`2,662,400` B, depth-2 indirect tree: 650 data + 7 L1 + 1 L2 = 658 blocks)
    // file filled with a recognizable secret tag.
    let secret = b"MF3_EXPIRE_SECRET_DOMAIN_7_BYTES";
    let mut chunk = vec![0u8; VFS_MAX_INLINE_DATA]; // 15 extents = 61,440 B
    for slot in chunk.chunks_exact_mut(secret.len()) {
        slot.copy_from_slice(secret);
    }
    let total_bytes = 650 * BLK_BLOCK_SIZE;
    let mut off = 0usize;
    while off < total_bytes {
        let end = (off + VFS_MAX_INLINE_DATA).min(total_bytes);
        let flags = if end == total_bytes {
            VFS_WRITE_TRUNCATE
        } else {
            0
        };
        engine
            .write_file_range(
                &mut disk,
                vol,
                FileId(1),
                off as u64,
                flags,
                &chunk[..(end - off)],
            )
            .expect("650-extent depth-2 write must succeed");
        off = end;
    }
    assert_eq!(disk.count_blocks_containing(secret), 650);

    // Take 25 CoW snapshots (`26 * 658 + 25 = 17,133 > 16,016` logical refs!).
    for sid in 1..=25u64 {
        engine
            .create_snapshot(&mut disk, vol, SnapshotId(sid))
            .unwrap_or_else(|e| panic!("snapshot {sid} failed: {e:?}"));
    }

    // Fill remaining disk capacity until OutOfSpace so there is ZERO free space
    // above the reserved checkpoint metadata headroom!
    let mut filler_fid = 2u64;
    let filler_blk = vec![0xAAu8; BLK_BLOCK_SIZE];
    while engine
        .write_file_range(
            &mut disk,
            vol,
            FileId(filler_fid),
            0,
            VFS_WRITE_TRUNCATE,
            &filler_blk,
        )
        .is_ok()
    {
        filler_fid += 1;
        if filler_fid > F as u64 {
            // Append into filler file 2 until OutOfSpace!
            let cur_len = engine.stat_file(vol, FileId(2)).unwrap().byte_len;
            if engine
                .write_file_range(&mut disk, vol, FileId(2), cur_len, 0, &filler_blk)
                .is_err()
            {
                break;
            }
        }
    }

    // `expire_volume` (`ExpireDomain`) MUST succeed with 0 Phase-A allocations!
    let (exp_tx, new_epoch, exp_root) = engine
        .expire_volume(&mut disk, vol)
        .expect("zero-alloc ExpireDomain must succeed even with 25 snapshots & full disk");
    assert_eq!(new_epoch, Epoch::new(2).unwrap());
    assert_eq!(exp_root, empty_root());
    assert_eq!(
        disk.count_blocks_containing(secret),
        0,
        "all 650 domain secret blocks must be zero-filled on disk"
    );
    assert_eq!(
        engine.status().allocated_blocks,
        baseline_empty_alloc,
        "0 leaked blocks after ExpireDomain"
    );
    assert!(engine.scrub_volume(&mut disk, vol).unwrap().is_clean());

    // Cold-boot recovery parity!
    let mut rec: Box<VfsEngine<N, F>> = Box::new(VfsEngine::new());
    let rep = rec.mount_or_format(&mut disk, false, [0; 16]).unwrap();
    assert_eq!(rep.boot_mode, VfsBootMode::Recovered);
    assert_eq!(rec.tx_seq(), exp_tx);
    assert_eq!(rec.volume_owner_and_epoch(vol), Some((dom, new_epoch)));
    assert_eq!(rec.merkle_root(vol).unwrap().1, empty_root());
    assert!(rec.scrub_volume(&mut disk, vol).unwrap().is_clean());
    assert_eq!(rec.status().allocated_blocks, baseline_empty_alloc);
}

/// Regression test for `MF-4`:
/// 1. `CapSlot(0)` (`CAP_SLOT_HEAP`) rejected with `StorageError::InvalidSlot`,
/// 2. `ExpireDomain` -> `StaleEpoch` rejection -> in-place `RegisterMountGrant`
///    at `Epoch(E + 1)` -> client read/write succeeds cleanly!
/// 3. Stale entries (`grant.volume_epoch < live_epoch`) are evicted before returning
///    `StorageError::GrantTableFull`.
#[test]
fn mf4_post_expiration_in_place_grant_replacement_cap_slot_zero_and_stale_eviction() {
    let mut disk = InspectableDisk::new(256);
    // Tiny grant table (`MAX_GRANTS = 2`) to exercise both in-place replacement AND stale eviction!
    let mut svc: Box<VfsService<256, 8, 2>> = Box::new(VfsService::new());
    let mut oracle = MockKernelMountOracle::default();
    svc.mount_or_format(&mut disk, true, [0xD4; 16]).unwrap();

    let core_dom = DomainId::new(1).unwrap();
    let dom_a = DomainId::new(10).unwrap();
    let dom_b = DomainId::new(20).unwrap();
    let vol_a = VolumeId::new(1).unwrap();
    let vol_b = VolumeId::new(2).unwrap();
    let pid_a = ProcessId::new(10).unwrap();
    let pid_b = ProcessId::new(20).unwrap();
    let pid_c = ProcessId::new(21).unwrap();
    let slot_a = CapSlot(3);
    let slot_b = CapSlot(3);
    let slot_c = CapSlot(4);

    // Direct `MountGrantTable::register` MUST reject `CapSlot(0)` (`CAP_SLOT_HEAP`)!
    let mut raw_tbl: MountGrantTable<4> = MountGrantTable::new();
    assert_eq!(
        raw_tbl.register(MountGrantRegistration {
            client_pid: pid_a,
            client_domain: dom_a,
            client_epoch: Epoch::INITIAL,
            cap_slot: CAP_SLOT_HEAP,
            volume_id: vol_a,
            volume_epoch: Epoch::INITIAL,
            rights: MountRights::ReadWrite,
        }),
        Err(StorageError::InvalidSlot)
    );

    // Provision volumes A and B.
    for (v, d) in [(vol_a, dom_a), (vol_b, dom_b)] {
        assert!(matches!(
            svc.dispatch_admin(
                &mut disk,
                meta(1, 1, 1),
                core_dom,
                VfsAdminCmd::CreateVolume {
                    volume_id: v,
                    owner_domain: d,
                    initial_epoch: Epoch::INITIAL,
                },
            ),
            VfsAdminReply::Ok { .. }
        ));
    }

    // `RegisterMountGrant` with `CapSlot(0)` via admin_ep MUST also fail with `InvalidSlot`!
    assert_eq!(
        svc.dispatch_admin(
            &mut disk,
            meta(1, 1, 1),
            core_dom,
            VfsAdminCmd::RegisterMountGrant {
                client_pid: pid_a,
                client_domain: dom_a,
                client_epoch: Epoch::INITIAL,
                cap_slot: CAP_SLOT_HEAP,
                volume_id: vol_a,
                volume_epoch: Epoch::INITIAL,
                rights: MountRights::SnapshotAdmin,
            },
        ),
        VfsAdminReply::Err(StorageError::InvalidSlot)
    );

    // Fill BOTH slots of the 2-entry grant table: PID 10 (vol_a, Ep 1) and PID 20 (vol_b, Ep 1).
    for (p, d, s, v) in [
        (pid_a, dom_a, slot_a, vol_a),
        (pid_b, dom_b, slot_b, vol_b),
    ] {
        assert!(matches!(
            svc.dispatch_admin(
                &mut disk,
                meta(1, 1, 1),
                core_dom,
                VfsAdminCmd::RegisterMountGrant {
                    client_pid: p,
                    client_domain: d,
                    client_epoch: Epoch::INITIAL,
                    cap_slot: s,
                    volume_id: v,
                    volume_epoch: Epoch::INITIAL,
                    rights: MountRights::SnapshotAdmin,
                },
            ),
            VfsAdminReply::Ok { .. }
        ));
        oracle.install(
            p,
            Epoch::INITIAL,
            s,
            v,
            Epoch::INITIAL,
            MountRights::SnapshotAdmin,
        );
    }
    assert_eq!(svc.grants.len(), 2);

    // With both slots live, registering a 3rd client MUST return GrantTableFull.
    assert_eq!(
        svc.dispatch_admin(
            &mut disk,
            meta(1, 1, 1),
            core_dom,
            VfsAdminCmd::RegisterMountGrant {
                client_pid: pid_c,
                client_domain: dom_b,
                client_epoch: Epoch::INITIAL,
                cap_slot: slot_c,
                volume_id: vol_b,
                volume_epoch: Epoch::INITIAL,
                rights: MountRights::ReadOnly,
            },
        ),
        VfsAdminReply::Err(StorageError::GrantTableFull)
    );

    let mut out = [0u8; 4096];

    // 1. Domain A writes data, then executes `ExpireDomain` -> advances vol_a to Epoch(2)!
    let (wr1, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(10, 10, 1),
        VfsRequest {
            header: VfsRequestHeader::WriteFileRange {
                cap_slot: slot_a,
                file_id: FileId(1),
                offset: 0,
                flags: VFS_WRITE_TRUNCATE,
                data_len: 5,
            },
            data: b"old_a",
        },
        &mut out,
    );
    assert!(matches!(wr1, VfsResponseHeader::Ok { .. }));

    let (exp, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(10, 10, 1),
        VfsRequest {
            header: VfsRequestHeader::ExpireDomain { cap_slot: slot_a },
            data: &[],
        },
        &mut out,
    );
    assert!(matches!(exp, VfsResponseHeader::Ok { .. }));

    // 2. Client A's old Epoch(1) grant is rejected with `StaleEpoch`!
    let (stale, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(10, 10, 1),
        VfsRequest {
            header: VfsRequestHeader::MerkleRoot { cap_slot: slot_a },
            data: &[],
        },
        &mut out,
    );
    assert_eq!(stale, VfsResponseHeader::Err(StorageError::StaleEpoch));

    // 3. Re-registering the SAME `(pid_a, dom_a, Ep 1, slot_a)` at `Epoch(2)` succeeds IN-PLACE
    //    (even though the 2-entry table is full!) without leaking a slot!
    let ep2 = Epoch::new(2).unwrap();
    assert!(matches!(
        svc.dispatch_admin(
            &mut disk,
            meta(1, 1, 1),
            core_dom,
            VfsAdminCmd::RegisterMountGrant {
                client_pid: pid_a,
                client_domain: dom_a,
                client_epoch: Epoch::INITIAL,
                cap_slot: slot_a,
                volume_id: vol_a,
                volume_epoch: ep2,
                rights: MountRights::SnapshotAdmin,
            },
        ),
        VfsAdminReply::Ok {
            volume_epoch: Some(e),
            ..
        } if e == ep2
    ));
    assert_eq!(svc.grants.len(), 2);
    // Same-epoch duplicate registration MUST still fail with `SlotOccupied`!
    assert_eq!(
        svc.dispatch_admin(
            &mut disk,
            meta(1, 1, 1),
            core_dom,
            VfsAdminCmd::RegisterMountGrant {
                client_pid: pid_a,
                client_domain: dom_a,
                client_epoch: Epoch::INITIAL,
                cap_slot: slot_a,
                volume_id: vol_a,
                volume_epoch: ep2,
                rights: MountRights::SnapshotAdmin,
            },
        ),
        VfsAdminReply::Err(StorageError::SlotOccupied)
    );

    // Update Ring-0 oracle to match re-minted Epoch(2) mount cap -> client access succeeds!
    oracle.replace(
        pid_a,
        Epoch::INITIAL,
        slot_a,
        vol_a,
        ep2,
        MountRights::SnapshotAdmin,
    );
    let (wr2, _) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(10, 10, 1),
        VfsRequest {
            header: VfsRequestHeader::WriteFileRange {
                cap_slot: slot_a,
                file_id: FileId(1),
                offset: 0,
                flags: VFS_WRITE_TRUNCATE,
                data_len: 5,
            },
            data: b"new_a",
        },
        &mut out,
    );
    assert!(matches!(wr2, VfsResponseHeader::Ok { .. }));
    let (rd2, rd_len) = svc.dispatch_client(
        &mut disk,
        &mut oracle,
        meta(10, 10, 1),
        VfsRequest {
            header: VfsRequestHeader::ReadFileRange {
                cap_slot: slot_a,
                file_id: FileId(1),
                offset: 0,
                max_len: 5,
            },
            data: &[],
        },
        &mut out,
    );
    assert!(matches!(rd2, VfsResponseHeader::ReadData { data_len: 5, .. }));
    assert_eq!(&out[..rd_len], b"new_a");

    // 4. Stale eviction on full table: expire vol_a again (making pid_a's Epoch(2) grant stale),
    //    then register brand-new client pid_c on vol_b -> evicts stale pid_a slot cleanly!
    assert!(matches!(
        svc.dispatch_admin(
            &mut disk,
            meta(1, 1, 1),
            core_dom,
            VfsAdminCmd::ExpireVolume { volume_id: vol_a },
        ),
        VfsAdminReply::Ok { .. }
    ));
    assert!(matches!(
        svc.dispatch_admin(
            &mut disk,
            meta(1, 1, 1),
            core_dom,
            VfsAdminCmd::RegisterMountGrant {
                client_pid: pid_c,
                client_domain: dom_b,
                client_epoch: Epoch::INITIAL,
                cap_slot: slot_c,
                volume_id: vol_b,
                volume_epoch: Epoch::INITIAL,
                rights: MountRights::ReadOnly,
            },
        ),
        VfsAdminReply::Ok { .. }
    ));
    assert_eq!(svc.grants.len(), 2);
}
