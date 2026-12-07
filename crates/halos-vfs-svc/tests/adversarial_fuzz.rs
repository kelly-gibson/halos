//! Zero-dependency deterministic adversarial WAL recovery fuzzer & storage
//! invariant suite for `halos-vfs-svc`.
//!
//! Feeds 3,000 truncated, bit-flipped, CRC-32C-resealed structural-payload-mutated,
//! and hostile WAL byte streams into `recover_domain` and `replay_committed`, verifying:
//! - Zero panics across all 3,000 adversarial inputs
//! - CRC-32C-resealed inner payload mutations genuinely penetrate past framing CRC
//!   into `WalRecord` decoding and `DomainVolume` CoW/snapshot/delete state transitions
//! - Every recovered `DomainVolume` strictly passes `verify_invariants().is_ok()`
//!   AND `scrub().is_clean()`

#[path = "../../fuzz_rng.rs"]
mod fuzz_rng;

use fuzz_rng::XorShift64;
use halos_abi::{Epoch, RegionId};
use halos_vfs_svc::{
    DomainVolume, FileId, SnapshotId, WAL_FRAME_HEADER_LEN, WalLog, WalOp, crc32c, recover_domain,
    replay_committed,
};

const BLOCK_SIZE: usize = 64;
const WAL_REGION: RegionId = RegionId(1);

fn build_seed_wal() -> Vec<u8> {
    let mut backing = [0u8; 4096];
    let len = {
        let mut wal = WalLog::new(&mut backing);
        wal.append_tx(
            WAL_REGION,
            &[
                WalOp::WriteFile {
                    file_id: FileId(1),
                    data: [0x11; BLOCK_SIZE],
                },
                WalOp::WriteFile {
                    file_id: FileId(2),
                    data: [0x22; BLOCK_SIZE],
                },
            ],
        )
        .unwrap();
        wal.append_tx::<BLOCK_SIZE>(
            WAL_REGION,
            &[WalOp::CreateSnapshot {
                snap_id: SnapshotId(1),
            }],
        )
        .unwrap();
        wal.append_tx(
            WAL_REGION,
            &[
                WalOp::WriteFile {
                    file_id: FileId(2),
                    data: [0x33; BLOCK_SIZE],
                },
                WalOp::WriteFile {
                    file_id: FileId(3),
                    data: [0x44; BLOCK_SIZE],
                },
            ],
        )
        .unwrap();
        wal.append_tx::<BLOCK_SIZE>(WAL_REGION, &[WalOp::DeleteFile { file_id: FileId(3) }])
            .unwrap();
        wal.append_uncommitted_tx(
            WAL_REGION,
            &[WalOp::WriteFile {
                file_id: FileId(99),
                data: [0xEE; BLOCK_SIZE],
            }],
        )
        .unwrap();
        wal.len()
    };
    backing[..len].to_vec()
}

/// Locate `(frame_start, payload_len)` spans for every valid `HWAL` frame in `wal`.
fn collect_wal_frames(wal: &[u8]) -> Vec<(usize, usize)> {
    let mut frames = Vec::new();
    let mut off = 0usize;
    while off + WAL_FRAME_HEADER_LEN <= wal.len() {
        if &wal[off..off + 4] != b"HWAL" {
            break;
        }
        let plen = u32::from_le_bytes([wal[off + 4], wal[off + 5], wal[off + 6], wal[off + 7]])
            as usize;
        if plen == 0 || off + WAL_FRAME_HEADER_LEN + plen > wal.len() {
            break;
        }
        frames.push((off, plen));
        off += WAL_FRAME_HEADER_LEN + plen;
    }
    frames
}

/// Mutate inner WAL record payload bytes inside 1..=2 frames and recompute each
/// mutated frame's Castagnoli CRC-32C so mutations penetrate past framing validation
/// directly into `WalRecord` decode & `DomainVolume` CoW/snapshot/delete logic.
fn mutate_wal_with_crc_reseal(
    rng: &mut XorShift64,
    seed_wal: &[u8],
    frames: &[(usize, usize)],
) -> Vec<u8> {
    let mut b = seed_wal.to_vec();
    let targets = 1 + rng.next_usize(2);
    for _ in 0..targets {
        let (off, plen) = frames[rng.next_usize(frames.len())];
        let pstart = off + WAL_FRAME_HEADER_LEN;
        let pend = pstart + plen;
        match rng.next_usize(3) {
            0 => rng.flip_bits(&mut b[pstart..pend], 3),
            1 => {
                // Targeted inner-field smash: discriminant (0..4), tx_id (4..12), region/file_id (12..24)
                let field_off = rng.next_usize(plen.min(24));
                b[pstart + field_off] = (rng.next_u64() & 0x0F) as u8;
            }
            _ => {
                // Targeted payload data byte flip (valid record structure, mutated file contents)
                let idx = pstart + rng.next_usize(plen);
                b[idx] ^= 1u8 << rng.next_usize(8);
            }
        }
        let crc = crc32c(&b[pstart..pend]);
        b[off + 8..off + 12].copy_from_slice(&crc.to_le_bytes());
    }
    b
}

#[test]
fn fuzz_vfs_wal_recovery_3000_cases() {
    let seed_wal = build_seed_wal();
    let seed_frames = collect_wal_frames(&seed_wal);
    assert!(seed_frames.len() >= 10, "expected >= 10 seed WAL frames");

    let mut rng = XorShift64(0x9A10_F500_0500_F022);
    let mut clean_recoveries = 0usize;
    let mut crc_resealed_replayed = 0usize;

    for iter in 0..3_000usize {
        let mode = iter % 6;
        let mutated = match mode {
            0 => {
                // Exact prefix truncation at every boundary (simulates power loss mid-write)
                let cut = rng.next_usize(seed_wal.len() + 1);
                seed_wal[..cut].to_vec()
            }
            1 => {
                // Raw unsealed bit-flip corruption (tests CRC-32C rejection)
                let mut b = seed_wal.clone();
                rng.flip_bits(&mut b, 12);
                b
            }
            2 => {
                // CRC-32C re-sealed structural inner payload mutation (penetrates past CRC!)
                mutate_wal_with_crc_reseal(&mut rng, &seed_wal, &seed_frames)
            }
            3 => {
                // Appended torn-tail garbage after valid WAL
                let mut b = seed_wal.clone();
                let extra = 1 + rng.next_usize(64);
                for _ in 0..extra {
                    b.push((rng.next_u64() & 0xFF) as u8);
                }
                b
            }
            4 => {
                // Spliced / reordered chunks of valid WAL
                let cut1 = rng.next_usize(seed_wal.len());
                let cut2 = rng.next_usize(seed_wal.len());
                let mut b = Vec::with_capacity(seed_wal.len());
                b.extend_from_slice(&seed_wal[..cut1]);
                b.extend_from_slice(&seed_wal[cut2..]);
                b
            }
            _ => {
                // Pure random hostile WAL bytes
                let mut b = rng.random_bytes(384);
                if b.len() >= 4 && (iter & 1) == 0 {
                    b[0..4].copy_from_slice(b"HWAL");
                }
                b
            }
        };

        // 1. Fuzz `replay_committed` directly.
        let mut op_count = 0usize;
        let _ = replay_committed::<BLOCK_SIZE, _>(&mutated, |_region, _op| {
            op_count += 1;
            Ok(())
        });

        // 2. Fuzz `recover_domain` against a fresh `DomainVolume` and verify all invariants
        //    unconditionally on EVERY single iteration (whether Ok or semantic Err)!
        let mut vol = DomainVolume::<64, 32, 16, 4>::new(WAL_REGION, Epoch::INITIAL);
        if let Ok(report) = recover_domain(&mut vol, &mutated) {
            assert!(
                report.valid_bytes <= mutated.len(),
                "valid_bytes exceeded input length"
            );
            clean_recoveries += 1;
            if mode == 2 && report.committed_txs > 0 {
                crc_resealed_replayed += 1;
            }
        }
        assert!(
            vol.verify_invariants().is_ok(),
            "recovered volume violated storage invariants on iter {iter}"
        );
        assert!(
            vol.scrub().is_clean(),
            "recovered volume failed BLAKE3 scrub on iter {iter}"
        );
    }

    assert!(clean_recoveries >= 2_500);
    assert!(
        crc_resealed_replayed >= 100,
        "CRC-resealed mutations must deeply exercise committed WAL replay"
    );
}
