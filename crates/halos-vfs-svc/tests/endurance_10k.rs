//! 10,000-Transaction Multi-Block & Circular WAL-Wrap Endurance Gate
//! (`VFS-SPEC-v0_6_0.md §6(1)`).
//!
//! Exercises `64 B`, `4 KiB`, `64 KiB` (depth-1 `ExtentIndexBlock`), and
//! `512 KiB` (`128` extents -> depth-2 `ExtentIndexBlock` + chained `FreedListBlock`)
//! files across `150+` full circular WAL wraps and `200+` `CoW` checkpoints on a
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
        let Ok((t, _)) = engine.write_file_range(disk, vol, file_id, 0, VFS_WRITE_TRUNCATE, &[])
        else {
            panic!("empty write must succeed");
        };
        return t;
    }
    while off < data.len() {
        let end = (off + VFS_MAX_INLINE_DATA).min(data.len());
        let flags = if end == data.len() {
            VFS_WRITE_TRUNCATE
        } else {
            0
        };
        let Ok((t, _)) =
            engine.write_file_range(disk, vol, file_id, off as u64, flags, &data[off..end])
        else {
            panic!("chunk write must succeed without WalFull or OutOfSpace");
        };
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
    let Ok(stat) = engine.stat_file(vol, file_id) else {
        panic!("stat must succeed");
    };
    let Ok(total) = usize::try_from(stat.byte_len) else {
        panic!("byte_len fits usize");
    };
    let mut out = Vec::with_capacity(total);
    let mut buf = vec![0u8; VFS_MAX_INLINE_DATA];
    let mut off = 0usize;
    while off < total {
        let want = (total - off).min(VFS_MAX_INLINE_DATA);
        let Ok((_, blen, n)) =
            engine.read_file_range(disk, vol, file_id, off as u64, &mut buf[..want])
        else {
            panic!("read must succeed");
        };
        assert_eq!(blen, stat.byte_len);
        assert_eq!(n, want);
        out.extend_from_slice(&buf[..n]);
        off += n;
    }
    out
}

fn verify_endurance_recovery_and_conservation<const DISK_BLOCKS: usize>(
    disk: &mut VecDisk,
    vol: VolumeId,
    expected_tx: u64,
    expected_root: [u8; 32],
    live_model: &BTreeMap<u64, Vec<u8>>,
    active_snaps: &[u64],
    baseline_empty_alloc: u64,
) {
    let mut recovered: Box<VfsEngine<DISK_BLOCKS, 32>> = Box::new(VfsEngine::new());
    let Ok(rrep) = recovered.mount_or_format(disk, false, [0u8; 16]) else {
        panic!("cold-boot recovery must succeed");
    };
    assert_eq!(rrep.boot_mode, VfsBootMode::Recovered);
    assert_eq!(recovered.tx_seq(), expected_tx);
    let Ok((_, rec_root)) = recovered.merkle_root(vol) else {
        panic!("merkle_root after recovery");
    };
    assert_eq!(rec_root, expected_root);
    let Ok(rec_scrub) = recovered.scrub_volume(disk, vol) else {
        panic!("scrub after recovery");
    };
    assert!(rec_scrub.is_clean());

    for (&fid, expected) in live_model {
        let got = read_whole_file(&mut recovered, disk, vol, FileId(fid));
        assert_eq!(&got, expected, "recovered file {fid} mismatch");
    }

    for &sid in active_snaps {
        assert!(recovered.delete_snapshot(disk, vol, SnapshotId(sid)).is_ok());
    }
    for &fid in live_model.keys() {
        assert!(recovered.delete_file(disk, vol, FileId(fid)).is_ok());
    }
    assert!(recovered.checkpoint(disk).is_ok());
    let Ok(final_scrub) = recovered.scrub_volume(disk, vol) else {
        panic!("final scrub");
    };
    assert!(final_scrub.is_clean());
    assert_eq!(final_scrub.live_files, 0);
    assert_eq!(final_scrub.snapshots, 0);
    assert_eq!(
        recovered.status().allocated_blocks,
        baseline_empty_alloc,
        "exact block conservation violated: leaked blocks after 10,000+ transactions!"
    );
}

fn run_endurance_step<const DISK_BLOCKS: usize>(
    engine: &mut VfsEngine<DISK_BLOCKS, 32>,
    disk: &mut VecDisk,
    vol: VolumeId,
    step: u64,
    live_model: &mut BTreeMap<u64, Vec<u8>>,
    active_snaps: &mut Vec<u64>,
    next_snap_id: &mut u64,
) {
    match step % 500 {
        100 => {
            let data = fill_pattern(step, 524_288);
            write_whole_file(engine, disk, vol, FileId(4), &data);
            live_model.insert(4, data);
        }
        200 => {
            let data = fill_pattern(step, 65_536);
            write_whole_file(engine, disk, vol, FileId(3), &data);
            live_model.insert(3, data);
        }
        300 => {
            if active_snaps.len() >= 4 {
                let old_id = active_snaps.remove(0);
                assert!(engine.delete_snapshot(disk, vol, SnapshotId(old_id)).is_ok());
            }
            let sid = *next_snap_id;
            *next_snap_id += 1;
            assert!(engine.create_snapshot(disk, vol, SnapshotId(sid)).is_ok());
            active_snaps.push(sid);
        }
        400 => {
            let tmp = fill_pattern(step, 20_480);
            write_whole_file(engine, disk, vol, FileId(5), &tmp);
            assert!(engine.delete_file(disk, vol, FileId(5)).is_ok());
        }
        _ if step % 3 == 0 => {
            let data = fill_pattern(step, 64);
            assert!(engine
                .write_file_range(disk, vol, FileId(1), 0, VFS_WRITE_TRUNCATE, &data)
                .is_ok());
            live_model.insert(1, data);
        }
        _ if step % 3 == 1 => {
            let data = fill_pattern(step, 4096);
            assert!(engine
                .write_file_range(disk, vol, FileId(2), 0, VFS_WRITE_TRUNCATE, &data)
                .is_ok());
            live_model.insert(2, data);
        }
        _ => {
            let Ok(chunk_idx) = usize::try_from(step % 16) else {
                panic!("mod 16 fits usize");
            };
            let off = chunk_idx * 4096;
            let patch = fill_pattern(step, 1024);
            assert!(engine
                .write_file_range(disk, vol, FileId(3), off as u64, 0, &patch)
                .is_ok());
            if let Some(buf) = live_model.get_mut(&3) {
                buf[off..off + 1024].copy_from_slice(&patch);
            }
        }
    }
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

    let mut live_model: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for (fid, sz) in [(1, 64), (2, 4_096), (3, 65_536), (4, 524_288)] {
        let data = fill_pattern(fid * 1000, sz);
        write_whole_file(&mut engine, &mut disk, vol, FileId(fid), &data);
        live_model.insert(fid, data);
    }

    let mut step = 0u64;
    let mut next_snap_id = 1u64;
    let mut active_snaps: Vec<u64> = Vec::new();
    while engine.tx_seq() < 10_000 {
        step += 1;
        run_endurance_step(
            &mut engine,
            &mut disk,
            vol,
            step,
            &mut live_model,
            &mut active_snaps,
            &mut next_snap_id,
        );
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

    let scrub = engine.scrub_volume(&mut disk, vol).expect("scrub live");
    assert!(scrub.is_clean(), "scrub failed: {scrub:?}");
    for (&fid, expected) in &live_model {
        let got = read_whole_file(&mut engine, &mut disk, vol, FileId(fid));
        assert_eq!(&got, expected, "live file {fid} content mismatch");
    }

    let expected_root = engine.merkle_root(vol).unwrap().1;
    verify_endurance_recovery_and_conservation::<DISK_BLOCKS>(
        &mut disk,
        vol,
        st.tx_seq,
        expected_root,
        &live_model,
        &active_snaps,
        baseline_empty_alloc,
    );
}
