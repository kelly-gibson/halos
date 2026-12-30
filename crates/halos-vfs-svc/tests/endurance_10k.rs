//! 10,000-Transaction Multi-Block & Circular WAL-Wrap Endurance Gate
//! (`VFS-SPEC-v0_6_0.md §6(1)`).
//!
//! Exercises `64 B`, `4 KiB`, `64 KiB` (depth-1 `ExtentIndexBlock`), and
//! `512 KiB` (`128` extents -> depth-2 `ExtentIndexBlock` + chained `FreedListBlock`)
//! files across `150+` full circular WAL wraps and `200+` CoW checkpoints on a
//! `64 MiB` (`16,384`-block) simulated disk with ZERO `WalFull` errors, clean
//! cryptographic `scrub()`, exact block-allocation conservation, and cold-boot
//! recovery verification.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use halos_abi::storage::{
    BLK_BLOCK_SIZE, FileId, SnapshotId, StorageError, VFS_MAX_INLINE_DATA, VFS_WRITE_TRUNCATE,
};
use halos_abi::types::{DomainId, Epoch, VolumeId};
use halos_vfs_svc::{BlockDevice, VfsBootMode, VfsEngine};

struct VecDisk {
    blocks: Vec<[u8; BLK_BLOCK_SIZE]>,
}

impl VecDisk {
    fn new(num_blocks: usize) -> Self {
        Self {
            blocks: vec![[0u8; BLK_BLOCK_SIZE]; num_blocks],
        }
    }
}

impl BlockDevice for VecDisk {
    fn capacity_blocks(&self) -> u64 {
        self.blocks.len() as u64
    }

    fn read_block(
        &mut self,
        block_idx: u64,
        dst: &mut [u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        let idx = usize::try_from(block_idx).map_err(|_| StorageError::BlockIoError)?;
        *dst = *self.blocks.get(idx).ok_or(StorageError::BlockIoError)?;
        Ok(())
    }

    fn write_block(
        &mut self,
        block_idx: u64,
        src: &[u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        let idx = usize::try_from(block_idx).map_err(|_| StorageError::BlockIoError)?;
        let slot = self.blocks.get_mut(idx).ok_or(StorageError::BlockIoError)?;
        *slot = *src;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
}

fn fill_pattern(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_1234_5678;
    for b in &mut out {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *b = (s & 0xFF) as u8;
    }
    out
}

fn write_whole_file<const MAX_BLOCKS: usize, const MAX_FILES: usize>(
    engine: &mut VfsEngine<MAX_BLOCKS, MAX_FILES>,
    disk: &mut VecDisk,
    vol: VolumeId,
    file_id: FileId,
    data: &[u8],
) -> u64 {
    let mut off = 0usize;
    let mut tx = 0u64;
    if data.is_empty() {
        let (t, _) = engine
            .write_file_range(disk, vol, file_id, 0, VFS_WRITE_TRUNCATE, &[])
            .expect("empty write must succeed");
        return t;
    }
    while off < data.len() {
        let end = (off + VFS_MAX_INLINE_DATA).min(data.len());
        let flags = if end == data.len() {
            VFS_WRITE_TRUNCATE
        } else {
            0
        };
        let (t, _) = engine
            .write_file_range(disk, vol, file_id, off as u64, flags, &data[off..end])
            .expect("chunk write must succeed without WalFull or OutOfSpace");
        tx = t;
        off = end;
    }
    tx
}

fn read_whole_file<const MAX_BLOCKS: usize, const MAX_FILES: usize>(
    engine: &mut VfsEngine<MAX_BLOCKS, MAX_FILES>,
    disk: &mut VecDisk,
    vol: VolumeId,
    file_id: FileId,
) -> Vec<u8> {
    let stat = engine.stat_file(vol, file_id).expect("stat must succeed");
    let total = stat.byte_len as usize;
    let mut out = Vec::with_capacity(total);
    let mut buf = vec![0u8; VFS_MAX_INLINE_DATA];
    let mut off = 0usize;
    while off < total {
        let want = (total - off).min(VFS_MAX_INLINE_DATA);
        let (_, blen, n) = engine
            .read_file_range(disk, vol, file_id, off as u64, &mut buf[..want])
            .expect("read must succeed");
        assert_eq!(blen as usize, total);
        assert_eq!(n, want);
        out.extend_from_slice(&buf[..n]);
        off += n;
    }
    out
}

#[test]
fn endurance_10000_tx_multiblock_wal_wrap_and_checkpoint_conservation() {
    const DISK_BLOCKS: usize = 16_384; // 64 MiB disk (`VFS-SPEC §6(1)`)
    let mut disk = VecDisk::new(DISK_BLOCKS);
    let mut engine: Box<VfsEngine<DISK_BLOCKS, 32>> = Box::new(VfsEngine::new());

    let mount = engine
        .mount_or_format(&mut disk, true, [0x60; 16])
        .expect("format blank 64 MiB disk");
    assert_eq!(mount.boot_mode, VfsBootMode::Formatted);
    assert_eq!(mount.sb_gen, 1);

    let vol = VolumeId::new(1).unwrap();
    let dom = DomainId::new(10).unwrap();
    engine
        .create_volume(&mut disk, vol, dom, Epoch::INITIAL)
        .expect("create volume");
    engine.checkpoint(&mut disk).expect("baseline checkpoint");
    let baseline_empty_alloc = engine.status().allocated_blocks;

    // Ground-truth model of live files and snapshots.
    let mut live_model: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut snap_model: BTreeMap<u64, BTreeMap<u64, Vec<u8>>> = BTreeMap::new();

    // Seed initial multi-block files: 64 B, 4 KiB, 64 KiB (depth-1), and 512 KiB (depth-2)!
    let seed_specs: [(u64, usize); 4] = [
        (1, 64),
        (2, 4_096),
        (3, 65_536),
        (4, 524_288),
    ];
    for (fid, sz) in seed_specs {
        let data = fill_pattern(fid * 1000, sz);
        write_whole_file(&mut engine, &mut disk, vol, FileId(fid), &data);
        live_model.insert(fid, data);
    }

    // Run until tx_seq >= 10,000 (>= 156 circular WAL wraps & >= 208 CoW checkpoints!).
    let mut step = 0u64;
    let mut next_snap_id = 1u64;
    let mut active_snaps: Vec<u64> = Vec::new();

    while engine.tx_seq() < 10_000 {
        step += 1;
        match step % 500 {
            // Periodically rewrite full 512 KiB depth-2 file (`128` extents + chained FreedListBlock!).
            100 => {
                let data = fill_pattern(step, 524_288);
                write_whole_file(&mut engine, &mut disk, vol, FileId(4), &data);
                live_model.insert(4, data);
            }
            // Periodically overwrite & delete a 64 KiB depth-1 file.
            200 => {
                let data = fill_pattern(step, 65_536);
                write_whole_file(&mut engine, &mut disk, vol, FileId(3), &data);
                live_model.insert(3, data);
            }
            // Periodically create CoW snapshot (capping at 4 live snapshots).
            300 => {
                if active_snaps.len() >= 4 {
                    let old_id = active_snaps.remove(0);
                    engine
                        .delete_snapshot(&mut disk, vol, SnapshotId(old_id))
                        .expect("delete oldest snapshot");
                    snap_model.remove(&old_id);
                }
                let sid = next_snap_id;
                next_snap_id += 1;
                engine
                    .create_snapshot(&mut disk, vol, SnapshotId(sid))
                    .expect("create snapshot");
                active_snaps.push(sid);
                snap_model.insert(sid, live_model.clone());
            }
            // Periodically delete and recreate a temporary multi-block file.
            400 => {
                let tmp = fill_pattern(step, 20_480); // 5 extents (depth-1)
                write_whole_file(&mut engine, &mut disk, vol, FileId(5), &tmp);
                engine
                    .delete_file(&mut disk, vol, FileId(5))
                    .expect("delete temp file");
            }
            // Fast 64 B / 4 KiB / partial-range overwrites driving > 10,000 WAL commits!
            _ => {
                if step % 3 == 0 {
                    // 64 B file overwrite
                    let data = fill_pattern(step, 64);
                    engine
                        .write_file_range(&mut disk, vol, FileId(1), 0, VFS_WRITE_TRUNCATE, &data)
                        .expect("64B write");
                    live_model.insert(1, data);
                } else if step % 3 == 1 {
                    // 4 KiB file overwrite
                    let data = fill_pattern(step, 4096);
                    engine
                        .write_file_range(&mut disk, vol, FileId(2), 0, VFS_WRITE_TRUNCATE, &data)
                        .expect("4KiB write");
                    live_model.insert(2, data);
                } else {
                    // In-place CoW range update inside the 64 KiB file (single 4 KiB extent!)
                    let chunk_idx = (step as usize) % 16;
                    let off = chunk_idx * 4096;
                    let patch = fill_pattern(step, 1024);
                    engine
                        .write_file_range(&mut disk, vol, FileId(3), off as u64, 0, &patch)
                        .expect("range write inside 64KiB file");
                    if let Some(buf) = live_model.get_mut(&3) {
                        buf[off..off + 1024].copy_from_slice(&patch);
                    }
                }
            }
        }
    }

    let st = engine.status();
    assert!(st.tx_seq >= 10_000, "tx_seq = {}", st.tx_seq);
    assert!(
        st.head_lsn / 64 >= 156,
        "must cycle 64-block WAL >= 150 full wraps, got head_lsn={}",
        st.head_lsn
    );
    assert!(
        st.sb_gen >= 200,
        "must complete >= 200 CoW checkpoints, got sb_gen={}",
        st.sb_gen
    );

    // 1. Full cryptographic scrub on live engine!
    let scrub = engine.scrub_volume(&mut disk, vol).expect("scrub live");
    assert!(scrub.is_clean(), "scrub failed: {scrub:?}");

    // 2. Verify every live file byte-for-byte against ground truth!
    for (&fid, expected) in &live_model {
        let got = read_whole_file(&mut engine, &mut disk, vol, FileId(fid));
        assert_eq!(&got, expected, "live file {fid} content mismatch");
    }

    // 3. Cold-boot recovery into a brand-new VfsEngine from the 64 MiB disk!
    let expected_root = engine.merkle_root(vol).unwrap().1;
    let mut recovered: Box<VfsEngine<DISK_BLOCKS, 32>> = Box::new(VfsEngine::new());
    let rrep = recovered
        .mount_or_format(&mut disk, false, [0u8; 16])
        .expect("cold-boot recovery must succeed");
    assert_eq!(rrep.boot_mode, VfsBootMode::Recovered);
    assert_eq!(recovered.tx_seq(), st.tx_seq);
    assert_eq!(recovered.merkle_root(vol).unwrap().1, expected_root);
    assert!(recovered.scrub_volume(&mut disk, vol).unwrap().is_clean());

    for (&fid, expected) in &live_model {
        let got = read_whole_file(&mut recovered, &mut disk, vol, FileId(fid));
        assert_eq!(&got, expected, "recovered file {fid} mismatch");
    }

    // 4. Delete all snapshots & all live files + checkpoint -> EXACT block conservation!
    for sid in active_snaps {
        recovered
            .delete_snapshot(&mut disk, vol, SnapshotId(sid))
            .expect("delete snapshot");
    }
    for &fid in live_model.keys() {
        recovered
            .delete_file(&mut disk, vol, FileId(fid))
            .expect("delete live file");
    }
    recovered.checkpoint(&mut disk).expect("final checkpoint");
    let final_scrub = recovered.scrub_volume(&mut disk, vol).unwrap();
    assert!(final_scrub.is_clean());
    assert_eq!(final_scrub.live_files, 0);
    assert_eq!(final_scrub.snapshots, 0);
    assert_eq!(
        recovered.status().allocated_blocks,
        baseline_empty_alloc,
        "exact block conservation violated: leaked blocks after 10,000+ transactions!"
    );
}
