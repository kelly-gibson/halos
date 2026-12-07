//! Adversarial crash-recovery and differential fuzz tests for `halos-vfs-svc`:
//! - Byte-by-byte torn-tail WAL recovery sweep (`for cut in 0..=wal_len`),
//!   explicitly spanning `WriteFile`, `DeleteFile`, `CreateSnapshot`,
//!   `RestoreSnapshot` (fixing kimi's un-WAL'd restore bug), and `Expire`.
//! - 1,500-op deterministic SplitMix64 multi-domain differential oracle fuzz
//!   test verifying exact refcount conservation, stale-epoch rejection,
//!   attenuation, epoch rebind, CoW rollback, and bulk-expire-to-zero.

use std::collections::BTreeMap;

use halos_abi::types::{CapSlot, Epoch, ProcessId, RegionId};
use halos_vfs_svc::{
    Digest, DomainVolume, FileId, MountRights, SnapshotId, StorageError, VfsRequest, VfsResponse,
    VfsService, WalLog, WalOp, recover_domain, verify_proof,
};

/// Deterministic SplitMix64 PRNG for reproducible adversarial fuzzing.
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn pattern_block(seed: u8, tag: u16) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = seed
            .wrapping_mul(31)
            .wrapping_add(i as u8)
            .wrapping_add((tag & 0xFF) as u8)
            ^ ((tag >> 8) as u8);
    }
    out
}

#[test]
fn adv_exhaustive_byte_by_byte_torn_tail_wal_recovery_sweep_with_restore() {
    const REGION: RegionId = RegionId(11);
    let mut live: DomainVolume<32, 32, 16, 4> = DomainVolume::new(REGION, Epoch::INITIAL);
    let mut wal_buf = vec![0u8; 16 * 1024];
    let mut wal = WalLog::new(&mut wal_buf);

    // Checkpoints: (wal_byte_len, merkle_root, file_count, snap_count, epoch, committed_txs)
    let mut checkpoints: Vec<(usize, Digest, usize, usize, Epoch, usize)> = vec![(
        0,
        live.merkle_root(),
        live.file_count(),
        live.snapshot_count(),
        live.epoch(),
        0,
    )];

    // Tx 1: Write files 1 & 2, capture snapshot 1.
    let ops1 = [
        WalOp::WriteFile {
            file_id: FileId(1),
            data: pattern_block(1, 100),
        },
        WalOp::WriteFile {
            file_id: FileId(2),
            data: pattern_block(2, 200),
        },
        WalOp::CreateSnapshot {
            snap_id: SnapshotId(1),
        },
    ];
    wal.append_tx(REGION, &ops1).unwrap();
    live.write_file(FileId(1), &pattern_block(1, 100)).unwrap();
    live.write_file(FileId(2), &pattern_block(2, 200)).unwrap();
    live.create_snapshot(SnapshotId(1)).unwrap();
    checkpoints.push((
        wal.len(),
        live.merkle_root(),
        live.file_count(),
        live.snapshot_count(),
        live.epoch(),
        1,
    ));

    // Tx 2: Overwrite file 1, write file 3 (deduped with file 2), capture snapshot 2.
    let ops2 = [
        WalOp::WriteFile {
            file_id: FileId(1),
            data: pattern_block(9, 900),
        },
        WalOp::WriteFile {
            file_id: FileId(3),
            data: pattern_block(2, 200),
        },
        WalOp::CreateSnapshot {
            snap_id: SnapshotId(2),
        },
    ];
    wal.append_tx(REGION, &ops2).unwrap();
    live.write_file(FileId(1), &pattern_block(9, 900)).unwrap();
    live.write_file(FileId(3), &pattern_block(2, 200)).unwrap();
    live.create_snapshot(SnapshotId(2)).unwrap();
    checkpoints.push((
        wal.len(),
        live.merkle_root(),
        live.file_count(),
        live.snapshot_count(),
        live.epoch(),
        2,
    ));

    // Tx 3: Delete file 2 and overwrite file 3.
    let ops3 = [
        WalOp::DeleteFile { file_id: FileId(2) },
        WalOp::WriteFile {
            file_id: FileId(3),
            data: pattern_block(7, 700),
        },
    ];
    wal.append_tx(REGION, &ops3).unwrap();
    live.delete_file(FileId(2)).unwrap();
    live.write_file(FileId(3), &pattern_block(7, 700)).unwrap();
    checkpoints.push((
        wal.len(),
        live.merkle_root(),
        live.file_count(),
        live.snapshot_count(),
        live.epoch(),
        3,
    ));

    // Tx 4: WAL'd RestoreSnapshot(1) — explicitly exercises crash recovery across RestoreSnapshot!
    let ops4 = [WalOp::<32>::RestoreSnapshot {
        snap_id: SnapshotId(1),
    }];
    wal.append_tx(REGION, &ops4).unwrap();
    live.restore_snapshot(SnapshotId(1)).unwrap();
    checkpoints.push((
        wal.len(),
        live.merkle_root(),
        live.file_count(),
        live.snapshot_count(),
        live.epoch(),
        4,
    ));

    // Tx 5: Write file 4 after restore, snapshot 3.
    let ops5 = [
        WalOp::WriteFile {
            file_id: FileId(4),
            data: pattern_block(4, 400),
        },
        WalOp::CreateSnapshot {
            snap_id: SnapshotId(3),
        },
    ];
    wal.append_tx(REGION, &ops5).unwrap();
    live.write_file(FileId(4), &pattern_block(4, 400)).unwrap();
    live.create_snapshot(SnapshotId(3)).unwrap();
    checkpoints.push((
        wal.len(),
        live.merkle_root(),
        live.file_count(),
        live.snapshot_count(),
        live.epoch(),
        5,
    ));

    // Tx 6: WAL'd Expire followed by fresh post-expire write in Epoch(2).
    let ops6 = [
        WalOp::<32>::Expire,
        WalOp::WriteFile {
            file_id: FileId(10),
            data: pattern_block(5, 505),
        },
    ];
    wal.append_tx(REGION, &ops6).unwrap();
    live.expire().unwrap();
    live.write_file(FileId(10), &pattern_block(5, 505)).unwrap();
    checkpoints.push((
        wal.len(),
        live.merkle_root(),
        live.file_count(),
        live.snapshot_count(),
        live.epoch(),
        6,
    ));

    // Also append an UNCOMMITTED trailing tx that must NEVER be applied at any cut!
    wal.append_uncommitted_tx(
        REGION,
        &[WalOp::WriteFile {
            file_id: FileId(99),
            data: [0xEE; 32],
        }],
    )
    .unwrap();

    let total_len = wal.len();
    let wal_snapshot = wal.as_bytes().to_vec();
    assert!(total_len > 600);

    // Exhaustive byte-by-byte torn-tail sweep across EVERY possible cut offset!
    for cut in 0..=total_len {
        let mut recovered: DomainVolume<32, 32, 16, 4> = DomainVolume::new(REGION, Epoch::INITIAL);
        let report = recover_domain(&mut recovered, &wal_snapshot[..cut]).unwrap();

        let &(_off, exp_root, exp_files, exp_snaps, exp_epoch, exp_txs) = checkpoints
            .iter()
            .rfind(|&&(off, ..)| off <= cut)
            .unwrap();

        assert_eq!(report.committed_txs, exp_txs, "committed_txs mismatch at cut={cut}");
        assert_eq!(recovered.merkle_root(), exp_root, "merkle_root mismatch at cut={cut}");
        assert_eq!(recovered.file_count(), exp_files, "file_count mismatch at cut={cut}");
        assert_eq!(recovered.snapshot_count(), exp_snaps, "snap_count mismatch at cut={cut}");
        assert_eq!(recovered.epoch(), exp_epoch, "epoch mismatch at cut={cut}");
        assert_eq!(
            recovered.verify_invariants(),
            Ok(()),
            "invariants failed at cut={cut}"
        );
        assert!(recovered.scrub().is_clean(), "scrub failed at cut={cut}");
    }

    // Mid-WAL bit-flip stops recovery cleanly BEFORE the corrupted transaction.
    let mut corrupted = wal_snapshot.clone();
    // Flip a byte inside Tx 4 (RestoreSnapshot).
    let tx3_end = checkpoints[3].0;
    let tx4_end = checkpoints[4].0;
    corrupted[(tx3_end + tx4_end) / 2] ^= 0x01;
    let mut rec_corrupt: DomainVolume<32, 32, 16, 4> = DomainVolume::new(REGION, Epoch::INITIAL);
    let rep = recover_domain(&mut rec_corrupt, &corrupted).unwrap();
    assert_eq!(rep.committed_txs, 3);
    assert_eq!(rec_corrupt.merkle_root(), checkpoints[3].1);
    assert_eq!(rec_corrupt.verify_invariants(), Ok(()));
    assert!(rep.truncated_tail_bytes > 0);
}

#[test]
fn adv_service_wal_roundtrip_including_restore_and_wal_full_atomicity() {
    let mut svc: VfsService<2, 8, 32, 16, 8, 4> = VfsService::new();
    let reg = RegionId(42);
    let pid = ProcessId::new(1).unwrap();
    svc.create_domain(reg, Epoch::INITIAL).unwrap();
    svc.grant_mount(pid, CapSlot(0), reg, MountRights::SnapshotAdmin)
        .unwrap();

    let mut wal_buf = vec![0u8; 4096];
    let mut wal = WalLog::new(&mut wal_buf);

    assert!(matches!(
        svc.handle_with_wal(
            &VfsRequest::WriteFile {
                caller: pid,
                cap_slot: CapSlot(0),
                file_id: FileId(1),
                data: [0x11; 32],
            },
            &mut wal,
        ),
        VfsResponse::Written { .. }
    ));
    let s1_root = match svc.handle_with_wal(
        &VfsRequest::CreateSnapshot {
            caller: pid,
            cap_slot: CapSlot(0),
            snap_id: SnapshotId(1),
        },
        &mut wal,
    ) {
        VfsResponse::Digest { digest } => digest,
        other => panic!("expected Digest, got {other:?}"),
    };
    assert!(matches!(
        svc.handle_with_wal(
            &VfsRequest::WriteFile {
                caller: pid,
                cap_slot: CapSlot(0),
                file_id: FileId(1),
                data: [0x99; 32],
            },
            &mut wal,
        ),
        VfsResponse::Written { .. }
    ));
    assert_eq!(
        svc.handle_with_wal(
            &VfsRequest::RestoreSnapshot {
                caller: pid,
                cap_slot: CapSlot(0),
                snap_id: SnapshotId(1),
            },
            &mut wal,
        ),
        VfsResponse::Digest { digest: s1_root }
    );

    // Recover into a fresh VfsService and verify identical root and file payload.
    let mut recovered: VfsService<2, 8, 32, 16, 8, 4> = VfsService::new();
    recovered.create_domain(reg, Epoch::INITIAL).unwrap();
    let report = recovered.recover_from_wal(wal.as_bytes()).unwrap();
    assert_eq!(report.committed_txs, 4);
    assert_eq!(
        recovered.domain(reg).unwrap().merkle_root(),
        svc.domain(reg).unwrap().merkle_root()
    );
    assert_eq!(recovered.domain(reg).unwrap().read_file(FileId(1)), Ok([0x11; 32]));
    assert_eq!(recovered.verify_all_invariants(), Ok(()));

    // Tiny WAL buffer fails atomically with WalFull WITHOUT mutating the live domain!
    let mut tiny_buf = [0u8; 32];
    let mut tiny_wal = WalLog::new(&mut tiny_buf);
    assert_eq!(
        svc.handle_with_wal(
            &VfsRequest::WriteFile {
                caller: pid,
                cap_slot: CapSlot(0),
                file_id: FileId(2),
                data: [0xAB; 32],
            },
            &mut tiny_wal,
        ),
        VfsResponse::Err(StorageError::WalFull)
    );
    assert_eq!(svc.domain(reg).unwrap().read_file(FileId(2)), Err(StorageError::FileNotFound));
    assert_eq!(tiny_wal.len(), 0);
}

#[test]
fn adv_1500_op_splitmix64_multi_domain_differential_oracle_fuzz() {
    const NUM_DOMAINS: usize = 4;
    let mut rng = SplitMix64::new(0x4A10_57F5_2026_0500);
    let mut svc: VfsService<NUM_DOMAINS, 32, 32, 24, 16, 4> = VfsService::new();

    let regions = [RegionId(100), RegionId(200), RegionId(300), RegionId(400)];
    let admin_pids = [
        ProcessId::new(1).unwrap(),
        ProcessId::new(2).unwrap(),
        ProcessId::new(3).unwrap(),
        ProcessId::new(4).unwrap(),
    ];
    let stale_pids = [
        ProcessId::new(11).unwrap(),
        ProcessId::new(12).unwrap(),
        ProcessId::new(13).unwrap(),
        ProcessId::new(14).unwrap(),
    ];

    // Differential oracle per domain: (live files, snapshots, has_stale_observer)
    let mut live_oracle: Vec<BTreeMap<u32, [u8; 32]>> = Vec::new();
    let mut snap_oracle: Vec<BTreeMap<u16, BTreeMap<u32, [u8; 32]>>> = Vec::new();
    let mut has_stale = [false; NUM_DOMAINS];

    for i in 0..NUM_DOMAINS {
        svc.create_domain(regions[i], Epoch::INITIAL).unwrap();
        // Slot 0 = SnapshotAdmin, Slot 1 = attenuated ReadWrite, Slot 2 = attenuated ReadOnly
        svc.grant_mount(admin_pids[i], CapSlot(0), regions[i], MountRights::SnapshotAdmin)
            .unwrap();
        svc.attenuate_grant(admin_pids[i], CapSlot(0), CapSlot(1), MountRights::ReadWrite)
            .unwrap();
        svc.attenuate_grant(admin_pids[i], CapSlot(1), CapSlot(2), MountRights::ReadOnly)
            .unwrap();
        // Separate observer process that will NOT be rebound on epoch bump (tests stale rejection!)
        svc.grant_mount(stale_pids[i], CapSlot(0), regions[i], MountRights::ReadOnly)
            .unwrap();
        live_oracle.push(BTreeMap::new());
        snap_oracle.push(BTreeMap::new());
    }

    for _step in 0..1_500usize {
        let di = rng.range(NUM_DOMAINS);
        let pid = admin_pids[di];
        let reg = regions[di];
        let roll = rng.range(12);

        if roll < 4 {
            // WriteFile via ReadWrite slot (CapSlot(1)).
            let fid = rng.range(12) as u32;
            let tag = rng.range(16) as u8; // deliberately encourages domain-local dedup collisions
            let data = [tag; 32];
            match svc.handle(&VfsRequest::WriteFile {
                caller: pid,
                cap_slot: CapSlot(1),
                file_id: FileId(fid),
                data,
            }) {
                VfsResponse::Written { .. } => {
                    live_oracle[di].insert(fid, data);
                }
                VfsResponse::Err(StorageError::OutOfSpace | StorageError::FileTableFull) => {
                    // Must fail atomically without modifying oracle.
                }
                other => panic!("unexpected WriteFile response: {other:?}"),
            }
        } else if roll < 6 {
            // DeleteFile via ReadWrite slot.
            let fid = rng.range(12) as u32;
            let resp = svc.handle(&VfsRequest::DeleteFile {
                caller: pid,
                cap_slot: CapSlot(1),
                file_id: FileId(fid),
            });
            let existed = live_oracle[di].remove(&fid).is_some();
            if existed {
                assert_eq!(resp, VfsResponse::Ok);
            } else {
                assert_eq!(resp, VfsResponse::Err(StorageError::FileNotFound));
            }
        } else if roll == 6 {
            // CreateSnapshot via SnapshotAdmin slot (CapSlot(0)).
            let sid = rng.range(4) as u16;
            let resp = svc.handle(&VfsRequest::CreateSnapshot {
                caller: pid,
                cap_slot: CapSlot(0),
                snap_id: SnapshotId(sid),
            });
            let dup = snap_oracle[di].contains_key(&sid);
            if dup {
                assert_eq!(resp, VfsResponse::Err(StorageError::DuplicateSnapshot));
            } else if matches!(resp, VfsResponse::Digest { .. }) {
                let copy = live_oracle[di].clone();
                snap_oracle[di].insert(sid, copy);
            } else {
                assert_eq!(resp, VfsResponse::Err(StorageError::SnapshotTableFull));
            }
        } else if roll == 7 {
            // RestoreSnapshot via SnapshotAdmin slot.
            let sid = rng.range(4) as u16;
            let resp = svc.handle(&VfsRequest::RestoreSnapshot {
                caller: pid,
                cap_slot: CapSlot(0),
                snap_id: SnapshotId(sid),
            });
            if let Some(target) = snap_oracle[di].get(&sid).cloned() {
                assert!(matches!(resp, VfsResponse::Digest { .. }));
                live_oracle[di] = target;
            } else {
                assert_eq!(resp, VfsResponse::Err(StorageError::SnapshotNotFound));
            }
        } else if roll == 8 {
            // DeleteSnapshot via SnapshotAdmin slot.
            let sid = rng.range(4) as u16;
            let resp = svc.handle(&VfsRequest::DeleteSnapshot {
                caller: pid,
                cap_slot: CapSlot(0),
                snap_id: SnapshotId(sid),
            });
            let existed = snap_oracle[di].remove(&sid).is_some();
            if existed {
                assert_eq!(resp, VfsResponse::Ok);
            } else {
                assert_eq!(resp, VfsResponse::Err(StorageError::SnapshotNotFound));
            }
        } else if roll == 9 {
            // Epoch bump + rebind for admin_pids[di], leaving stale_pids[di] stale!
            svc.bump_domain_epoch(reg).unwrap();
            has_stale[di] = true;
            // Before rebind, admin slot 2 MUST fail with StaleEpoch.
            assert_eq!(
                svc.handle(&VfsRequest::MerkleRoot {
                    caller: pid,
                    cap_slot: CapSlot(2),
                }),
                VfsResponse::Err(StorageError::StaleEpoch)
            );
            // Rebind all 3 admin slots without changing slot numbers.
            assert_eq!(svc.rebind_epoch(pid, reg), Ok(3));
        } else if roll == 10 {
            // Rights-violation probe: ReadOnly slot cannot write or delete or snapshot.
            assert_eq!(
                svc.handle(&VfsRequest::WriteFile {
                    caller: pid,
                    cap_slot: CapSlot(2),
                    file_id: FileId(0),
                    data: [0; 32],
                }),
                VfsResponse::Err(StorageError::InsufficientRights)
            );
            assert_eq!(
                svc.handle(&VfsRequest::RestoreSnapshot {
                    caller: pid,
                    cap_slot: CapSlot(1),
                    snap_id: SnapshotId(0),
                }),
                VfsResponse::Err(StorageError::InsufficientRights)
            );
        } else {
            // ProveFile + Merkle verification on a live file if present.
            if let Some((&fid, _)) = live_oracle[di].iter().next() {
                let root = match svc.handle(&VfsRequest::MerkleRoot {
                    caller: pid,
                    cap_slot: CapSlot(2),
                }) {
                    VfsResponse::Digest { digest } => digest,
                    other => panic!("unexpected MerkleRoot: {other:?}"),
                };
                match svc.handle(&VfsRequest::ProveFile {
                    caller: pid,
                    cap_slot: CapSlot(2),
                    file_id: FileId(fid),
                }) {
                    VfsResponse::FileProof { leaf_digest, proof } => {
                        assert!(verify_proof(&leaf_digest, &proof, &root));
                    }
                    other => panic!("unexpected ProveFile: {other:?}"),
                }
            }
        }

        // Verify stale observer is rejected with StaleEpoch once epoch has advanced.
        if has_stale[di] {
            assert_eq!(
                svc.handle(&VfsRequest::ReadFile {
                    caller: stale_pids[di],
                    cap_slot: CapSlot(0),
                    file_id: FileId(0),
                }),
                VfsResponse::Err(StorageError::StaleEpoch)
            );
        }

        // Verify exact refcount conservation and domain invariants on EVERY step!
        let dom = svc.domain(reg).unwrap();
        let exp_refs: u64 = (live_oracle[di].len()
            + snap_oracle[di].values().map(BTreeMap::len).sum::<usize>())
            as u64;
        assert_eq!(dom.total_extent_refs(), exp_refs);
        assert_eq!(dom.file_count(), live_oracle[di].len());
        assert_eq!(dom.snapshot_count(), snap_oracle[di].len());
        assert_eq!(dom.verify_invariants(), Ok(()));
    }

    // Verify every file & snapshot byte-for-byte across all domains, then bulk-expire to zero!
    for di in 0..NUM_DOMAINS {
        let pid = admin_pids[di];
        let reg = regions[di];
        for (&fid, &data) in &live_oracle[di] {
            assert_eq!(
                svc.handle(&VfsRequest::ReadFile {
                    caller: pid,
                    cap_slot: CapSlot(2),
                    file_id: FileId(fid),
                }),
                VfsResponse::FileData { data }
            );
        }
        for (&sid, files) in &snap_oracle[di] {
            for (&fid, &data) in files {
                assert_eq!(
                    svc.handle(&VfsRequest::ReadSnapshotFile {
                        caller: pid,
                        cap_slot: CapSlot(2),
                        snap_id: SnapshotId(sid),
                        file_id: FileId(fid),
                    }),
                    VfsResponse::FileData { data }
                );
            }
        }

        // Bulk expire via SnapshotAdmin slot -> zeroes everything and invalidates all slots!
        let old_epoch = svc.domain_epoch(reg).unwrap();
        assert_eq!(
            svc.handle(&VfsRequest::ExpireDomain {
                caller: pid,
                cap_slot: CapSlot(0),
            }),
            VfsResponse::EpochAdvanced {
                new_epoch: old_epoch.checked_next().unwrap()
            }
        );

        let dom = svc.domain(reg).unwrap();
        assert_eq!(dom.live_extents(), 0);
        assert_eq!(dom.total_extent_refs(), 0);
        assert_eq!(dom.file_count(), 0);
        assert_eq!(dom.snapshot_count(), 0);
        assert_eq!(dom.verify_invariants(), Ok(()));

        // Prior-epoch cap immediately fails with StaleEpoch after bulk expiry.
        assert_eq!(
            svc.handle(&VfsRequest::MerkleRoot {
                caller: pid,
                cap_slot: CapSlot(0),
            }),
            VfsResponse::Err(StorageError::StaleEpoch)
        );
    }

    assert_eq!(svc.verify_all_invariants(), Ok(()));
}
