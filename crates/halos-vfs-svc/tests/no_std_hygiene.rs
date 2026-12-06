//! `#![no_std]` + `#![forbid(unsafe_code)]` hygiene, crypto golden vectors,
//! Merkle malleability resistance, capability enforcement, cross-domain
//! isolation, dedup-at-capacity, and canonical wire codec tests.

#![no_std]
#![forbid(unsafe_code)]

use halos_abi::types::{CapSlot, Epoch, MAX_CSPACE_SLOTS, ProcessId, RegionId};
use halos_abi::wire::{WireCodec, WireError};
use halos_vfs_svc::{
    DomainVolume, ExtentId, FileId, MAX_MERKLE_DEPTH, MerkleProof, MountGrantTable, MountRights,
    ProofStep, ScrubReport, Sha256, SnapshotId, StorageError, VfsRequest, VfsResponse, VfsService,
    WAL_FRAME_HEADER_LEN, WAL_MAGIC, WalError, WalLog, WalOp, WalRecord, ZERO_DIGEST, build_proof,
    compute_root, crc32c, decode_frame, empty_root, encode_frame, sha256, sha256_domain,
    verify_proof,
};

#[test]
fn nist_sha256_and_castagnoli_crc32c_golden_vectors() {
    // Compile-time const evaluation of branchless Castagnoli CRC-32C.
    const CHECK_VAL: u32 = crc32c(b"123456789");
    const EMPTY_CRC: u32 = crc32c(b"");
    assert_eq!(CHECK_VAL, 0xE306_9283);
    assert_eq!(EMPTY_CRC, 0x0000_0000);

    // NIST FIPS 180-4 SHA-256("")
    assert_eq!(
        sha256(b""),
        [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ]
    );

    // NIST FIPS 180-4 SHA-256("abc")
    assert_eq!(
        sha256(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    );

    // NIST FIPS 180-4 SHA-256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
    // (56 bytes: forces padding into a second 64-byte compression block)
    let msg_56 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let expected_56 = [
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60,
        0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb,
        0x06, 0xc1,
    ];
    assert_eq!(sha256(msg_56), expected_56);

    // Streaming updates in irregular chunks must match one-shot digest.
    let mut h = Sha256::new();
    h.update(&msg_56[..7]);
    h.update(&msg_56[7..31]);
    h.update(&msg_56[31..]);
    assert_eq!(h.finalize(), expected_56);

    // Domain separation tags produce distinct digests for identical inputs.
    assert_ne!(sha256_domain(0x00, &[b"abc"]), sha256_domain(0x01, &[b"abc"]));
    assert_ne!(sha256_domain(0x00, &[b"abc"]), sha256(b"abc"));
}

#[test]
fn merkle_domain_separation_and_trailing_duplicate_malleability() {
    let a = sha256(b"leaf-A");
    let b = sha256(b"leaf-B");
    let c = sha256(b"leaf-C");

    // 1) Empty tree vs single zero-digest leaf must differ.
    let empty = compute_root(&[]).unwrap();
    assert_eq!(empty, empty_root());
    assert_ne!(empty, compute_root(&[ZERO_DIGEST]).unwrap());

    // 2) Trailing-duplicate malleability: [A, B, C] MUST NOT equal [A, B, C, C]!
    let r3 = compute_root(&[a, b, c]).unwrap();
    let r4_dup = compute_root(&[a, b, c, c]).unwrap();
    assert_ne!(
        r3, r4_dup,
        "leaf_count commitment must defeat odd-leaf trailing-duplicate malleability"
    );

    // Also check [A] vs [A, A] and [A, B, C, D, E] vs [A, B, C, D, E, E].
    assert_ne!(
        compute_root(&[a]).unwrap(),
        compute_root(&[a, a]).unwrap()
    );
    let d = sha256(b"leaf-D");
    let e = sha256(b"leaf-E");
    assert_ne!(
        compute_root(&[a, b, c, d, e]).unwrap(),
        compute_root(&[a, b, c, d, e, e]).unwrap()
    );

    // 3) Subtree-as-leaf second-preimage forgery resistance:
    // Treating the root of [A, B] as a single leaf cannot produce the same root.
    let r2 = compute_root(&[a, b]).unwrap();
    let forged = compute_root(&[r2]).unwrap();
    assert_ne!(forged, r2);

    // Also test internal-node preimage forged as leaf.
    let raw_node = sha256_domain(0x01, &[&sha256_domain(0x00, &[&a]), &sha256_domain(0x00, &[&b])]);
    assert_ne!(compute_root(&[raw_node]).unwrap(), r2);

    // 4) Proof validation rejects tampered leaf_count, tampered len, and empty tree proofs.
    let mut p = build_proof(&[a, b, c], 2).unwrap();
    assert!(verify_proof(&c, &p, &r3));
    assert!(!verify_proof(&c, &p, &r4_dup));

    // Tamper leaf_count from 3 -> 4 (invalid against r3 and against a tree with a distinct 4th leaf).
    let r4_distinct = compute_root(&[a, b, c, d]).unwrap();
    p.leaf_count = 4;
    assert!(!verify_proof(&c, &p, &r3));
    assert!(!verify_proof(&c, &p, &r4_distinct));

    // Tamper leaf_count from 3 -> 5 (depth mismatch: len=2 != tree_depth(5)=3).
    let r5 = compute_root(&[a, b, c, d, e]).unwrap();
    p.leaf_count = 5;
    assert!(!verify_proof(&c, &p, &r5));

    // Tamper len out of bounds.
    let bad_len = MerkleProof {
        steps: [ProofStep::EMPTY; MAX_MERKLE_DEPTH],
        len: (MAX_MERKLE_DEPTH as u8) + 1,
        leaf_count: 3,
    };
    assert!(!verify_proof(&c, &bad_len, &r3));

    // Empty tree proof always fails.
    assert!(!verify_proof(&a, &MerkleProof::EMPTY, &empty));
}

#[test]
fn capability_rights_attenuation_epoch_rebind_and_revocation() {
    assert!(MountRights::ReadOnly < MountRights::ReadWrite);
    assert!(MountRights::ReadWrite < MountRights::SnapshotAdmin);
    assert!(MountRights::SnapshotAdmin.permits(MountRights::ReadOnly));
    assert!(MountRights::SnapshotAdmin.permits(MountRights::ReadWrite));
    assert!(MountRights::ReadWrite.permits(MountRights::ReadOnly));
    assert!(!MountRights::ReadOnly.permits(MountRights::ReadWrite));
    assert!(!MountRights::ReadWrite.permits(MountRights::SnapshotAdmin));
    assert!(MountRights::SnapshotAdmin.can_attenuate_to(MountRights::ReadOnly));
    assert!(!MountRights::ReadOnly.can_attenuate_to(MountRights::ReadWrite));

    let mut svc: VfsService<4, 16, 32, 8, 8, 4> = VfsService::new();
    let reg = RegionId(10);
    let pid = ProcessId(42);
    let other_pid = ProcessId(99);
    svc.create_domain(reg, Epoch(1)).unwrap();
    svc.grant_mount(pid, CapSlot(0), reg, MountRights::SnapshotAdmin)
        .unwrap();

    // Out-of-bounds CSpace slot rejected.
    assert_eq!(
        svc.grant_mount(
            pid,
            CapSlot(MAX_CSPACE_SLOTS as u32),
            reg,
            MountRights::ReadOnly
        ),
        Err(StorageError::InvalidSlot)
    );

    // Other process cannot use `pid`'s slot 0.
    assert_eq!(
        svc.handle(&VfsRequest::MerkleRoot {
            caller: other_pid,
            cap_slot: CapSlot(0),
        }),
        VfsResponse::Err(StorageError::InvalidCapability)
    );

    // Attenuate slot 0 -> slot 1 (ReadWrite) -> slot 2 (ReadOnly).
    assert_eq!(
        svc.handle(&VfsRequest::AttenuateCap {
            caller: pid,
            from_slot: CapSlot(0),
            to_slot: CapSlot(1),
            new_rights: MountRights::ReadWrite,
        }),
        VfsResponse::Ok
    );
    assert_eq!(
        svc.handle(&VfsRequest::AttenuateCap {
            caller: pid,
            from_slot: CapSlot(1),
            to_slot: CapSlot(2),
            new_rights: MountRights::ReadOnly,
        }),
        VfsResponse::Ok
    );

    // Privilege escalation via attenuation MUST fail.
    assert_eq!(
        svc.handle(&VfsRequest::AttenuateCap {
            caller: pid,
            from_slot: CapSlot(2),
            to_slot: CapSlot(3),
            new_rights: MountRights::ReadWrite,
        }),
        VfsResponse::Err(StorageError::InsufficientRights)
    );

    // ReadOnly cannot write; ReadWrite cannot snapshot.
    assert_eq!(
        svc.handle(&VfsRequest::WriteFile {
            caller: pid,
            cap_slot: CapSlot(2),
            file_id: FileId(1),
            data: [1; 32],
        }),
        VfsResponse::Err(StorageError::InsufficientRights)
    );
    assert_eq!(
        svc.handle(&VfsRequest::CreateSnapshot {
            caller: pid,
            cap_slot: CapSlot(1),
            snap_id: SnapshotId(1),
        }),
        VfsResponse::Err(StorageError::InsufficientRights)
    );

    // Write via ReadWrite slot succeeds; Read via ReadOnly slot succeeds.
    assert!(matches!(
        svc.handle(&VfsRequest::WriteFile {
            caller: pid,
            cap_slot: CapSlot(1),
            file_id: FileId(1),
            data: [0x5A; 32],
        }),
        VfsResponse::Written { .. }
    ));
    assert_eq!(
        svc.handle(&VfsRequest::ReadFile {
            caller: pid,
            cap_slot: CapSlot(2),
            file_id: FileId(1),
        }),
        VfsResponse::FileData { data: [0x5A; 32] }
    );

    // Bump epoch: all existing slots immediately become stale for ops AND attenuation.
    let ep2 = svc.bump_domain_epoch(reg).unwrap();
    assert_eq!(ep2, Epoch(2));
    assert_eq!(
        svc.handle(&VfsRequest::ReadFile {
            caller: pid,
            cap_slot: CapSlot(2),
            file_id: FileId(1),
        }),
        VfsResponse::Err(StorageError::StaleEpoch)
    );
    assert_eq!(
        svc.handle(&VfsRequest::AttenuateCap {
            caller: pid,
            from_slot: CapSlot(0),
            to_slot: CapSlot(4),
            new_rights: MountRights::ReadOnly,
        }),
        VfsResponse::Err(StorageError::StaleEpoch)
    );

    // Rebind epoch on process restart: client keeps using the exact same CapSlots (no fix-up!).
    assert_eq!(svc.rebind_epoch(pid, reg), Ok(3));
    assert_eq!(
        svc.handle(&VfsRequest::ReadFile {
            caller: pid,
            cap_slot: CapSlot(2),
            file_id: FileId(1),
        }),
        VfsResponse::FileData { data: [0x5A; 32] }
    );

    // Direct MountGrantTable refuses epoch regression.
    let mut table: MountGrantTable<4> = MountGrantTable::new();
    table
        .grant(pid, CapSlot(0), reg, Epoch(5), MountRights::ReadOnly)
        .unwrap();
    assert_eq!(
        table.rebind_epoch(pid, reg, Epoch(4)),
        Err(StorageError::EpochRegression)
    );

    // Revoking a slot invalidates only that slot.
    svc.revoke_slot(pid, CapSlot(2)).unwrap();
    assert_eq!(
        svc.handle(&VfsRequest::ReadFile {
            caller: pid,
            cap_slot: CapSlot(2),
            file_id: FileId(1),
        }),
        VfsResponse::Err(StorageError::InvalidCapability)
    );
    assert_eq!(
        svc.handle(&VfsRequest::ReadFile {
            caller: pid,
            cap_slot: CapSlot(1),
            file_id: FileId(1),
        }),
        VfsResponse::FileData { data: [0x5A; 32] }
    );
}

#[test]
fn cross_domain_isolation_and_zero_cross_domain_dedup() {
    // Each domain has capacity for ONLY 2 extents.
    let mut svc: VfsService<2, 8, 32, 2, 4, 2> = VfsService::new();
    let reg_a = RegionId(1);
    let reg_b = RegionId(2);
    let proc_a = ProcessId(10);
    let proc_b = ProcessId(20);

    svc.create_domain(reg_a, Epoch(1)).unwrap();
    svc.create_domain(reg_b, Epoch(1)).unwrap();
    svc.grant_mount(proc_a, CapSlot(0), reg_a, MountRights::SnapshotAdmin)
        .unwrap();
    svc.grant_mount(proc_b, CapSlot(0), reg_b, MountRights::SnapshotAdmin)
        .unwrap();

    let shared_payload = [0xAB; 32];
    let other_a = [0xCD; 32];
    let novel_a = [0xEF; 32];

    // Fill Domain A completely (2/2 extents).
    assert!(matches!(
        svc.handle(&VfsRequest::WriteFile {
            caller: proc_a,
            cap_slot: CapSlot(0),
            file_id: FileId(1),
            data: shared_payload,
        }),
        VfsResponse::Written { .. }
    ));
    assert!(matches!(
        svc.handle(&VfsRequest::WriteFile {
            caller: proc_a,
            cap_slot: CapSlot(0),
            file_id: FileId(2),
            data: other_a,
        }),
        VfsResponse::Written { .. }
    ));

    // Domain A is now at 100% extent capacity -> novel write MUST fail atomically with OutOfSpace.
    assert_eq!(
        svc.handle(&VfsRequest::WriteFile {
            caller: proc_a,
            cap_slot: CapSlot(0),
            file_id: FileId(3),
            data: novel_a,
        }),
        VfsResponse::Err(StorageError::OutOfSpace)
    );
    assert_eq!(svc.domain(reg_a).unwrap().file_count(), 2);

    // Domain A exhaustion NEVER affects Domain B!
    // AND Domain B writing the exact same bytes MUST allocate its OWN extent (zero cross-domain dedup!).
    assert!(matches!(
        svc.handle(&VfsRequest::WriteFile {
            caller: proc_b,
            cap_slot: CapSlot(0),
            file_id: FileId(1),
            data: shared_payload,
        }),
        VfsResponse::Written { .. }
    ));
    assert_eq!(svc.domain(reg_a).unwrap().live_extents(), 2);
    assert_eq!(svc.domain(reg_b).unwrap().live_extents(), 1);
    assert_eq!(svc.domain(reg_b).unwrap().total_extent_refs(), 1);

    // Expiring Domain A leaves Domain B's data and epoch completely untouched.
    assert_eq!(
        svc.handle(&VfsRequest::ExpireDomain {
            caller: proc_a,
            cap_slot: CapSlot(0),
        }),
        VfsResponse::EpochAdvanced {
            new_epoch: Epoch(2)
        }
    );
    assert_eq!(svc.domain(reg_a).unwrap().live_extents(), 0);
    assert_eq!(svc.domain(reg_a).unwrap().total_extent_refs(), 0);
    assert_eq!(
        svc.handle(&VfsRequest::ReadFile {
            caller: proc_b,
            cap_slot: CapSlot(0),
            file_id: FileId(1),
        }),
        VfsResponse::FileData {
            data: shared_payload
        }
    );
    assert_eq!(svc.verify_all_invariants(), Ok(()));
}

#[test]
fn dedup_at_full_capacity_atomic_oom_and_cow_rollback() {
    let mut vol: DomainVolume<32, 2, 4, 2> = DomainVolume::new(RegionId(5), Epoch(1));
    let blk_a = [0x11; 32];
    let blk_b = [0x22; 32];
    let blk_c = [0x33; 32];

    let ea = vol.write_file(FileId(1), &blk_a).unwrap();
    let eb = vol.write_file(FileId(2), &blk_b).unwrap();
    assert_ne!(ea, eb);
    assert_eq!(vol.live_extents(), 2);

    // At 100% extent capacity (2/2):
    // 1) Dedup write of blk_a checks dedup BEFORE free capacity -> MUST succeed!
    let ea_dup = vol.write_file(FileId(3), &blk_a).unwrap();
    assert_eq!(ea_dup, ea);
    assert_eq!(vol.extent_refcount(ea), 2);
    assert_eq!(vol.file_count(), 3);

    // 2) Novel write of blk_c MUST fail atomically with OutOfSpace (even when overwriting file 2).
    assert_eq!(vol.write_file(FileId(4), &blk_c), Err(StorageError::OutOfSpace));
    assert_eq!(vol.write_file(FileId(2), &blk_c), Err(StorageError::OutOfSpace));
    assert_eq!(vol.read_file(FileId(2)), Ok(blk_b));
    assert_eq!(vol.file_count(), 3);
    assert_eq!(vol.verify_invariants(), Ok(()));

    // 3) Snapshot + CoW overwrite with deduped block + restore_snapshot.
    let root_s1 = vol.create_snapshot(SnapshotId(1)).unwrap();
    assert_eq!(vol.extent_refcount(ea), 4); // live(f1,f3) + snap1(f1,f3)
    assert_eq!(vol.extent_refcount(eb), 2); // live(f2) + snap1(f2)

    vol.write_file(FileId(2), &blk_a).unwrap();
    assert_eq!(vol.extent_refcount(eb), 1); // only snap1 holds blk_b now
    assert_eq!(vol.read_file(FileId(2)), Ok(blk_a));
    assert_eq!(vol.read_snapshot_file(SnapshotId(1), FileId(2)), Ok(blk_b));
    assert_ne!(vol.merkle_root(), root_s1);

    // Restore brings blk_b back and preserves snapshot 1.
    assert_eq!(vol.restore_snapshot(SnapshotId(1)), Ok(root_s1));
    assert_eq!(vol.merkle_root(), root_s1);
    assert_eq!(vol.read_file(FileId(2)), Ok(blk_b));
    assert_eq!(vol.verify_invariants(), Ok(()));

    // Delete file 2 and snapshot 1 -> eb drops to refcount 0 and is zeroed!
    vol.delete_file(FileId(2)).unwrap();
    vol.delete_snapshot(SnapshotId(1)).unwrap();
    assert_eq!(vol.extent_refcount(eb), 0);
    assert_eq!(vol.verify_invariants(), Ok(()));
}

#[test]
fn canonical_wire_codec_roundtrip_and_crc_before_tag_dispatch() {
    let mut buf = [0u8; 1024];

    let req = VfsRequest::<32>::WriteFile {
        caller: ProcessId(7),
        cap_slot: CapSlot(3),
        file_id: FileId(99),
        data: [0x77; 32],
    };
    let n = req.encode_to_slice(&mut buf).unwrap();
    assert_eq!(VfsRequest::<32>::decode_exact(&buf[..n]), Ok(req));

    let mut proof = MerkleProof::EMPTY;
    proof.len = 2;
    proof.leaf_count = 3;
    proof.steps[0] = ProofStep {
        sibling: [0x12; 32],
        is_right: true,
    };
    proof.steps[1] = ProofStep {
        sibling: [0x34; 32],
        is_right: false,
    };
    let resp = VfsResponse::<32>::FileProof {
        leaf_digest: [0x56; 32],
        proof,
    };
    let m = resp.encode_to_slice(&mut buf).unwrap();
    assert_eq!(VfsResponse::<32>::decode_exact(&buf[..m]), Ok(resp));

    let rep = VfsResponse::<32>::ScrubReport(ScrubReport {
        checked_extents: 4,
        corrupt_extents: 1,
        first_corrupt: Some(ExtentId(2)),
        live_root_ok: false,
        corrupt_snapshots: 1,
    });
    let rlen = rep.encode_to_slice(&mut buf).unwrap();
    assert_eq!(VfsResponse::<32>::decode_exact(&buf[..rlen]), Ok(rep));

    // Verify invalid enum discriminant is rejected cleanly.
    let bad_disc = 0xDEAD_BEEFu32.to_le_bytes();
    assert_eq!(
        VfsRequest::<32>::decode_exact(&bad_disc),
        Err(WireError::InvalidDiscriminant(0xDEAD_BEEF))
    );

    // Verify WAL validates CRC-32C BEFORE tag dispatch:
    // Corrupt the tag byte of a valid frame to an invalid discriminant (0xFF..).
    // Decoder MUST report `CrcMismatch`, NOT `InvalidPayload`!
    let rec = WalRecord::<32>::RestoreSnapshot {
        tx_id: 5,
        region: RegionId(11),
        snap_id: SnapshotId(2),
    };
    let flen = encode_frame(&rec, &mut buf).unwrap();
    assert_eq!(&buf[0..4], &WAL_MAGIC);
    assert_eq!(decode_frame::<32>(&buf[..flen], 0), Ok((rec, flen)));

    buf[WAL_FRAME_HEADER_LEN] ^= 0xFF;
    assert_eq!(
        decode_frame::<32>(&buf[..flen], 0),
        Err(WalError::CrcMismatch { offset: 0 })
    );

    // Verify WalLog rolls back atomically on BufferFull.
    let mut tiny = [0u8; 40];
    let mut wal = WalLog::new(&mut tiny);
    assert_eq!(
        wal.append_tx::<32>(
            RegionId(1),
            &[WalOp::WriteFile {
                file_id: FileId(1),
                data: [0xAA; 32],
            }]
        ),
        Err(WalError::BufferFull)
    );
    assert_eq!(wal.len(), 0);
    assert_eq!(wal.next_tx_id(), 1);
}
