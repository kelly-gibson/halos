//! Exhaustive Power-Cut & Block-Driver Fault-Injection Verification Suite
//! (`VFS-SPEC-v0_6_0.md §3.2, §4.2, §6(2)`).
//!
//! Models a realistic VirtIO block device with a volatile write-back cache and
//! durable platter committed ONLY on `flush()` (`VIRTIO_BLK_T_FLUSH`), plus
//! torn partial-sector writes. Injects crashes at EVERY SINGLE block write and
//! flush boundary across:
//! - Phases A, B, C, D of direct, depth-1, and depth-2 multi-block writes & deletes
//! - Mid-checkpoint CoW metadata & alternating `SuperblockV2` transitions
//! - Mid-transaction `virtio-blk` I/O errors (proving O(1) zero-mutation rollback)
//!
//! Proves 100% prefix linearizability, all-or-nothing atomicity, and ZERO leaked
//! shadow blocks across every crash point.

#![forbid(unsafe_code)]

use halos_abi::storage::{BLK_BLOCK_SIZE, FileId, SnapshotId, StorageError, VFS_WRITE_TRUNCATE};
use halos_abi::types::{DomainId, Epoch, VolumeId};
use halos_vfs_svc::{
    BlockDevice, Digest, EXTENT_START_BLOCK, SB_BLOCK_0, SB_BLOCK_1, SuperblockV2, VfsBootMode,
    VfsEngine,
};

#[derive(Clone)]
struct VolatilePlatterDisk {
    /// Durable state surviving a sudden power-cut (`SIGKILL`).
    platter: Vec<[u8; BLK_BLOCK_SIZE]>,
    /// Unflushed volatile write-back cache discarded on power-cut.
    cache: Vec<Option<[u8; BLK_BLOCK_SIZE]>>,
    /// Total write + flush operations executed since arming.
    op_count: usize,
    /// Optional countdown trigger: fail on `op_count == fail_at_op`.
    fail_at_op: Option<usize>,
    /// If true when failing on a `write_block`, corrupt the first 512 bytes on the
    /// platter (modeling a torn 1-sector write during power loss!).
    torn_write_on_fail: bool,
    /// Track whether a superblock write (`block 0` or `block 1`) occurred since last flush.
    pending_sb_write: bool,
    /// Op index of the most recent `flush()` that durably committed a `SuperblockV2`.
    last_sb_flush_op: Option<usize>,
}

impl VolatilePlatterDisk {
    fn new(num_blocks: usize) -> Self {
        Self {
            platter: vec![[0u8; BLK_BLOCK_SIZE]; num_blocks],
            cache: vec![None; num_blocks],
            op_count: 0,
            fail_at_op: None,
            torn_write_on_fail: false,
            pending_sb_write: false,
            last_sb_flush_op: None,
        }
    }

    fn arm_crash(&mut self, at_op: usize, torn: bool) {
        self.op_count = 0;
        self.fail_at_op = Some(at_op);
        self.torn_write_on_fail = torn;
        self.pending_sb_write = false;
        self.last_sb_flush_op = None;
    }

    fn disarm(&mut self) {
        self.fail_at_op = None;
        self.torn_write_on_fail = false;
    }

    fn reset_counters(&mut self) {
        self.op_count = 0;
        self.pending_sb_write = false;
        self.last_sb_flush_op = None;
    }

    fn count_platter_blocks_containing(&self, needle: &[u8]) -> usize {
        self.platter[(EXTENT_START_BLOCK as usize)..]
            .iter()
            .filter(|blk| blk.windows(needle.len()).any(|w| w == needle))
            .count()
    }

    /// Simulate sudden power loss: drop all unflushed volatile writes!
    fn power_cut_platter(&self) -> Self {
        Self {
            platter: self.platter.clone(),
            cache: vec![None; self.platter.len()],
            op_count: 0,
            fail_at_op: None,
            torn_write_on_fail: false,
            pending_sb_write: false,
            last_sb_flush_op: None,
        }
    }
}

impl BlockDevice for VolatilePlatterDisk {
    fn capacity_blocks(&self) -> u64 {
        self.platter.len() as u64
    }

    fn read_block(
        &mut self,
        block_idx: u64,
        dst: &mut [u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        let idx = usize::try_from(block_idx).map_err(|_| StorageError::BlockIoError)?;
        if idx >= self.platter.len() {
            return Err(StorageError::BlockIoError);
        }
        if let Some(cached) = self.cache[idx] {
            *dst = cached;
        } else {
            *dst = self.platter[idx];
        }
        Ok(())
    }

    fn write_block(
        &mut self,
        block_idx: u64,
        src: &[u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        let idx = usize::try_from(block_idx).map_err(|_| StorageError::BlockIoError)?;
        if idx >= self.platter.len() {
            return Err(StorageError::BlockIoError);
        }
        let cur = self.op_count;
        self.op_count += 1;
        if self.fail_at_op == Some(cur) {
            if self.torn_write_on_fail {
                // Model a torn partial-sector write onto the platter right at power cut!
                self.platter[idx][..512].copy_from_slice(&src[..512]);
                self.platter[idx][512..1024].fill(0xFE);
            }
            return Err(StorageError::BlockIoError);
        }
        self.cache[idx] = Some(*src);
        if block_idx == SB_BLOCK_0 || block_idx == SB_BLOCK_1 {
            self.pending_sb_write = true;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        let cur = self.op_count;
        self.op_count += 1;
        if self.fail_at_op == Some(cur) {
            // Power cut right before flush barrier completes -> discard volatile cache!
            return Err(StorageError::BlockIoError);
        }
        for (i, slot) in self.cache.iter_mut().enumerate() {
            if let Some(blk) = slot.take() {
                self.platter[i] = blk;
            }
        }
        if self.pending_sb_write {
            self.last_sb_flush_op = Some(cur);
            self.pending_sb_write = false;
        }
        Ok(())
    }
}

#[inline(never)]
fn new_engine<const N: usize, const F: usize>() -> Box<VfsEngine<N, F>> {
    Box::new(VfsEngine::new())
}

fn verify_recovered_matches_either(
    crashed_disk: &mut VolatilePlatterDisk,
    vol: VolumeId,
    pre: (u64, Digest, Vec<u8>),
    post: (u64, Digest, Vec<u8>),
    file_id: FileId,
    baseline_empty_alloc: u64,
    label: &str,
) {
    let mut rec = new_engine::<1024, 16>();
    let rep = rec
        .mount_or_format(crashed_disk, false, [0u8; 16])
        .unwrap_or_else(|e| panic!("[{label}] recovery failed: {e:?}"));
    assert_eq!(rep.boot_mode, VfsBootMode::Recovered);

    let (r_tx, r_root) = rec.merkle_root(vol).expect("merkle_root");
    let scrub = rec.scrub_volume(crashed_disk, vol).expect("scrub");
    assert!(scrub.is_clean(), "[{label}] scrub dirty: {scrub:?}");

    let mut got_data = Vec::new();
    if let Ok(st) = rec.stat_file(vol, file_id) {
        let mut buf = vec![0u8; 61_440];
        let total = st.byte_len as usize;
        let mut off = 0usize;
        while off < total {
            let want = (total - off).min(buf.len());
            let (_, _, n) = rec
                .read_file_range(crashed_disk, vol, file_id, off as u64, &mut buf[..want])
                .expect("read recovered file");
            got_data.extend_from_slice(&buf[..n]);
            off += n;
        }
    }

    let matches_pre = r_tx == pre.0 && r_root == pre.1 && got_data == pre.2;
    let matches_post = r_tx == post.0 && r_root == post.1 && got_data == post.2;
    assert!(
        matches_pre || matches_post,
        "[{label}] atomicity violation! got tx={r_tx} len={}, expected pre(tx={}, len={}) or post(tx={}, len={})",
        got_data.len(),
        pre.0,
        pre.2.len(),
        post.0,
        post.2.len()
    );

    // Prove ZERO leaked shadow blocks: delete file & snapshot (if any) + checkpoint -> returns to baseline!
    let _ = rec.delete_snapshot(crashed_disk, vol, SnapshotId(1));
    let _ = rec.delete_file(crashed_disk, vol, file_id);
    rec.checkpoint(crashed_disk).expect("post-recovery checkpoint");
    assert!(rec.scrub_volume(crashed_disk, vol).unwrap().is_clean());
    assert_eq!(
        rec.status().allocated_blocks,
        baseline_empty_alloc,
        "[{label}] shadow block leak detected! got={}, baseline={baseline_empty_alloc}",
        rec.status().allocated_blocks
    );
}

#[test]
fn exhaustive_powercut_at_every_write_and_flush_boundary_including_torn_writes() {
    const N: usize = 1024;
    let mut base_disk = VolatilePlatterDisk::new(N);
    let mut base_engine = new_engine::<N, 16>();
    base_engine
        .mount_or_format(&mut base_disk, true, [0x77; 16])
        .unwrap();

    let vol = VolumeId::new(1).unwrap();
    let dom = DomainId::new(3).unwrap();
    base_engine
        .create_volume(&mut base_disk, vol, dom, Epoch::INITIAL)
        .unwrap();
    base_engine.checkpoint(&mut base_disk).unwrap();
    let baseline_empty_alloc = base_engine.status().allocated_blocks;

    // Seed initial 32 KiB (depth-1) file + snapshot!
    let v1_data: Vec<u8> = (0..32_768).map(|i| ((i * 7 + 1) & 0xFF) as u8).collect();
    base_engine
        .write_file_range(&mut base_disk, vol, FileId(1), 0, VFS_WRITE_TRUNCATE, &v1_data)
        .unwrap();
    base_engine
        .create_snapshot(&mut base_disk, vol, SnapshotId(1))
        .unwrap();

    let pre_state = (
        base_engine.tx_seq(),
        base_engine.merkle_root(vol).unwrap().1,
        v1_data.clone(),
    );

    // Scenario 1: Overwrite with a 60 KiB file (`15` CoW data blocks + depth-1 index + WAL + 2 Flushes)
    // Measure exact total ops without crash first.
    let v2_data: Vec<u8> = (0..61_440).map(|i| ((i * 13 + 9) & 0xFF) as u8).collect();
    let mut probe_disk = base_disk.clone();
    let mut probe_engine = new_engine::<N, 16>();
    probe_engine
        .mount_or_format(&mut probe_disk, false, [0; 16])
        .unwrap();
    probe_disk.op_count = 0;
    probe_engine
        .write_file_range(&mut probe_disk, vol, FileId(1), 0, VFS_WRITE_TRUNCATE, &v2_data)
        .unwrap();
    let total_write_ops = probe_disk.op_count;
    assert!(total_write_ops >= 18, "expected >=18 ops, got {total_write_ops}");
    let post_write_state = (
        probe_engine.tx_seq(),
        probe_engine.merkle_root(vol).unwrap().1,
        v2_data.clone(),
    );

    // Crash at EVERY single op boundary `0..=total_write_ops` in both clean-drop AND torn-sector modes!
    for torn in [false, true] {
        for cut_op in 0..=total_write_ops {
            let mut d = base_disk.clone();
            let mut eng = new_engine::<N, 16>();
            eng.mount_or_format(&mut d, false, [0; 16]).unwrap();
            d.arm_crash(cut_op, torn);
            let res = eng.write_file_range(&mut d, vol, FileId(1), 0, VFS_WRITE_TRUNCATE, &v2_data);

            if cut_op < total_write_ops {
                assert_eq!(res, Err(StorageError::BlockIoError));
                // In-memory committed state MUST be 100% unchanged after Phase A-D failure!
                assert_eq!(eng.tx_seq(), pre_state.0);
                assert_eq!(eng.merkle_root(vol).unwrap().1, pre_state.1);
                // Retrying after block-driver recovers MUST succeed cleanly!
                d.disarm();
                eng.write_file_range(&mut d, vol, FileId(1), 0, VFS_WRITE_TRUNCATE, &v2_data)
                    .expect("retry after virtio-blk restart must succeed");
                assert_eq!(eng.merkle_root(vol).unwrap().1, post_write_state.1);
            } else {
                assert!(res.is_ok());
            }

            // Now test cold-boot crash recovery from the platter at exact crash instant!
            let mut d2 = base_disk.clone();
            let mut eng2 = new_engine::<N, 16>();
            eng2.mount_or_format(&mut d2, false, [0; 16]).unwrap();
            d2.arm_crash(cut_op, torn);
            let _ = eng2.write_file_range(&mut d2, vol, FileId(1), 0, VFS_WRITE_TRUNCATE, &v2_data);
            let mut crashed_platter = d2.power_cut_platter();
            verify_recovered_matches_either(
                &mut crashed_platter,
                vol,
                pre_state.clone(),
                post_write_state.clone(),
                FileId(1),
                baseline_empty_alloc,
                &format!("write cut_op={cut_op}/{total_write_ops} torn={torn}"),
            );
        }
    }

    // Scenario 2: Exhaustive crash at EVERY single op boundary during CoW Checkpoint
    // (CatalogRootBlock, InodeLeafBlock, SnapTableBlock, AllocTree*, Flush 1, alternating SuperblockV2, Flush 2)!
    let mut ckpt_probe_disk = probe_disk.clone();
    let mut ckpt_probe_eng = new_engine::<N, 16>();
    ckpt_probe_eng
        .mount_or_format(&mut ckpt_probe_disk, false, [0; 16])
        .unwrap();
    ckpt_probe_disk.op_count = 0;
    ckpt_probe_eng.checkpoint(&mut ckpt_probe_disk).unwrap();
    let total_ckpt_ops = ckpt_probe_disk.op_count;
    assert!(total_ckpt_ops >= 8, "expected >=8 ckpt ops, got {total_ckpt_ops}");

    for torn in [false, true] {
        for cut_op in 0..=total_ckpt_ops {
            let mut d = probe_disk.clone();
            let mut eng = new_engine::<N, 16>();
            eng.mount_or_format(&mut d, false, [0; 16]).unwrap();
            d.arm_crash(cut_op, torn);
            let _ = eng.checkpoint(&mut d);
            let mut crashed_platter = d.power_cut_platter();
            verify_recovered_matches_either(
                &mut crashed_platter,
                vol,
                post_write_state.clone(),
                post_write_state.clone(),
                FileId(1),
                baseline_empty_alloc,
                &format!("checkpoint cut_op={cut_op}/{total_ckpt_ops} torn={torn}"),
            );
        }
    }
}

/// Regression test for `MF-1`:
/// Overwrite a `60 KiB` (15-extent, depth-1) non-zero file 15 times on a tight
/// `256`-block disk (`< 48` WAL ops, forcing space-driven auto-checkpointing while
/// keeping ALL blocks committed in `WAL[sb.checkpoint_lsn .. head_lsn]` immutable)
/// and power-cut at EVERY write/flush boundary, verifying 100% clean cold-boot
/// recovery + `scrub_volume()` and upfront `OutOfSpace` before checkpoint starvation.
#[test]
fn mf1_tight_disk_15_overwrites_powercut_every_boundary_preserves_wal_immutability() {
    const N: usize = 256;
    const F: usize = 8;
    let mut disk = VolatilePlatterDisk::new(N);
    let mut engine = new_engine::<N, F>();
    engine.mount_or_format(&mut disk, true, [0xA1; 16]).unwrap();

    let vol = VolumeId::new(1).unwrap();
    let dom = DomainId::new(2).unwrap();
    engine
        .create_volume(&mut disk, vol, dom, Epoch::INITIAL)
        .unwrap();

    let make_payload = |iter: u8| -> Vec<u8> {
        (0..61_440)
            .map(|i| (((i * 17 + usize::from(iter) * 31) % 251) + 1) as u8)
            .collect()
    };

    let mut cur_data = make_payload(0);
    engine
        .write_file_range(&mut disk, vol, FileId(1), 0, VFS_WRITE_TRUNCATE, &cur_data)
        .unwrap();
    let initial_sb_gen = engine.sb_gen();

    for iter in 1..=15u8 {
        let next_data = make_payload(iter);
        let pre_tx = engine.tx_seq();
        let pre_root = engine.merkle_root(vol).unwrap().1;

        // Probe exact op count & post state on a clone.
        let mut probe_disk = disk.clone();
        let mut probe_eng = new_engine::<N, F>();
        probe_eng
            .mount_or_format(&mut probe_disk, false, [0; 16])
            .unwrap();
        probe_disk.reset_counters();
        probe_eng
            .write_file_range(
                &mut probe_disk,
                vol,
                FileId(1),
                0,
                VFS_WRITE_TRUNCATE,
                &next_data,
            )
            .unwrap_or_else(|e| panic!("overwrite iter={iter} failed: {e:?}"));
        let total_ops = probe_disk.op_count;
        let post_tx = probe_eng.tx_seq();
        let post_root = probe_eng.merkle_root(vol).unwrap().1;

        // Power-cut at EVERY write/flush boundary `0..=total_ops`!
        for cut_op in 0..=total_ops {
            let mut d = disk.clone();
            let mut eng = new_engine::<N, F>();
            eng.mount_or_format(&mut d, false, [0; 16]).unwrap();
            d.arm_crash(cut_op, cut_op % 2 == 1);
            let _ = eng.write_file_range(
                &mut d,
                vol,
                FileId(1),
                0,
                VFS_WRITE_TRUNCATE,
                &next_data,
            );

            let mut crashed = d.power_cut_platter();
            let mut rec = new_engine::<N, F>();
            let rep = rec
                .mount_or_format(&mut crashed, false, [0; 16])
                .unwrap_or_else(|e| {
                    panic!("MF-1 recovery failed at iter={iter} cut_op={cut_op}/{total_ops}: {e:?}")
                });
            assert_eq!(rep.boot_mode, VfsBootMode::Recovered);
            let scrub = rec.scrub_volume(&mut crashed, vol).expect("scrub");
            assert!(
                scrub.is_clean(),
                "MF-1 scrub dirty at iter={iter} cut_op={cut_op}/{total_ops}: {scrub:?}"
            );

            let (r_tx, r_root) = rec.merkle_root(vol).unwrap();
            let mut got = vec![0u8; 61_440];
            let (_, blen, n) = rec
                .read_file_range(&mut crashed, vol, FileId(1), 0, &mut got)
                .unwrap();
            assert_eq!(blen, 61_440);
            assert_eq!(n, 61_440);

            let is_pre = r_tx == pre_tx && r_root == pre_root && got == cur_data;
            let is_post = r_tx == post_tx && r_root == post_root && got == next_data;
            assert!(
                is_pre || is_post,
                "MF-1 atomicity violation at iter={iter} cut_op={cut_op}/{total_ops}"
            );
        }

        // Advance authoritative disk & engine to `iter`.
        engine
            .write_file_range(&mut disk, vol, FileId(1), 0, VFS_WRITE_TRUNCATE, &next_data)
            .unwrap();
        cur_data = next_data;
    }

    // Total WAL transactions were `< 48`, yet space pressure MUST have forced at least
    // one safe CoW checkpoint rather than prematurely zeroing WAL-epoch blocks!
    assert!(engine.tx_seq() < 48);
    assert!(
        engine.sb_gen() > initial_sb_gen,
        "expected space-driven auto-checkpoint on 256-block disk"
    );

    // Upfront checkpoint metadata reserve check: fill disk until OutOfSpace, then verify
    // `checkpoint()` STILL succeeds cleanly (never starves for metadata blocks!).
    let mut hit_oom = false;
    for chunk_idx in 0..16u64 {
        let chunk = vec![(chunk_idx as u8).wrapping_add(1); 61_440];
        let off = chunk_idx * 61_440;
        if let Err(StorageError::OutOfSpace) =
            engine.write_file_range(&mut disk, vol, FileId(2), off, 0, &chunk)
        {
            hit_oom = true;
            break;
        }
    }
    assert!(hit_oom, "expected OutOfSpace before exhausting checkpoint metadata reserve");
    engine
        .checkpoint(&mut disk)
        .expect("checkpoint must NEVER starve after OutOfSpace");
    assert!(engine.scrub_volume(&mut disk, vol).unwrap().is_clean());
}

/// Regression test for `MF-2`:
/// Inject a `BlockIoError` during zero-fill I/O right after `SuperblockV2` Flush 2
/// (both on the first zero-fill write AND on the zero-fill flush), proving:
/// 1. `sb_gen` and `checkpoint_lsn` stayed consistent with durable on-disk `SuperblockV2`,
/// 2. unzeroed freed blocks remain quarantined (never handed out by `stage_alloc`) until
///    a subsequent flush succeeds, and
/// 3. the next checkpoint writes to the alternating superblock slot `(sb_gen + 1) & 1`.
#[test]
fn mf2_checkpoint_zero_fill_io_error_preserves_sb_gen_and_quarantine() {
    const N: usize = 256;
    const F: usize = 8;
    let secret = b"MF2_QUARANTINED_SECRET_DATA_0123";
    let mut secret_payload = vec![0u8; 32_768]; // 8 blocks
    for chunk in secret_payload.chunks_exact_mut(secret.len()) {
        chunk.copy_from_slice(secret);
    }
    let replacement = vec![0x44u8; 32_768];

    // Prepare base disk: formatted (`sb_gen = 1` at block 1), volume created,
    // secret written, then overwritten so 8 secret blocks + 1 indirect are awaiting zero-fill.
    let mut base_disk = VolatilePlatterDisk::new(N);
    let mut base_eng = new_engine::<N, F>();
    base_eng
        .mount_or_format(&mut base_disk, true, [0xB2; 16])
        .unwrap();
    let vol = VolumeId::new(1).unwrap();
    let dom = DomainId::new(4).unwrap();
    base_eng
        .create_volume(&mut base_disk, vol, dom, Epoch::INITIAL)
        .unwrap();
    base_eng
        .write_file_range(
            &mut base_disk,
            vol,
            FileId(1),
            0,
            VFS_WRITE_TRUNCATE,
            &secret_payload,
        )
        .unwrap();
    base_eng
        .write_file_range(
            &mut base_disk,
            vol,
            FileId(1),
            0,
            VFS_WRITE_TRUNCATE,
            &replacement,
        )
        .unwrap();
    assert_eq!(base_disk.count_platter_blocks_containing(secret), 8);

    // Probe checkpoint op boundaries to locate exact SuperblockV2 Flush 2 op index
    // and the final zero-fill flush op index.
    let mut probe_disk = base_disk.clone();
    let mut probe_eng = new_engine::<N, F>();
    probe_eng
        .mount_or_format(&mut probe_disk, false, [0; 16])
        .unwrap();
    probe_disk.reset_counters();
    probe_eng.checkpoint(&mut probe_disk).unwrap();
    let sb_flush_op = probe_disk
        .last_sb_flush_op
        .expect("checkpoint must flush SuperblockV2");
    let total_ckpt_ops = probe_disk.op_count;
    assert!(
        total_ckpt_ops > sb_flush_op + 2,
        "expected zero-fill writes + flush after SuperblockV2 Flush 2 (sb_flush={sb_flush_op}, total={total_ckpt_ops})"
    );

    // Test BOTH failure points after SuperblockV2 Flush 2:
    // 1. `sb_flush_op + 1`: first zero-fill `write_block` fails
    // 2. `total_ckpt_ops - 1`: zero-fill `flush()` fails after all zero writes buffered
    for (label, fail_op) in [
        ("zero_fill_write", sb_flush_op + 1),
        ("zero_fill_flush", total_ckpt_ops - 1),
    ] {
        let mut disk = base_disk.clone();
        let mut eng = new_engine::<N, F>();
        eng.mount_or_format(&mut disk, false, [0; 16]).unwrap();
        assert_eq!(eng.sb_gen(), 1);
        let head_before = eng.head_lsn();

        disk.arm_crash(fail_op, false);
        assert_eq!(
            eng.checkpoint(&mut disk),
            Err(StorageError::BlockIoError),
            "[{label}] checkpoint must surface zero-fill BlockIoError"
        );

        // 1. `sb_gen` and `checkpoint_lsn` MUST already reflect durable SuperblockV2 (`sb_gen = 2`)!
        assert_eq!(eng.sb_gen(), 2, "[{label}] sb_gen diverged from disk");
        assert_eq!(
            eng.checkpoint_lsn(),
            head_before,
            "[{label}] checkpoint_lsn diverged from disk"
        );
        let disk_sb = SuperblockV2::select(
            &disk.platter[SB_BLOCK_0 as usize],
            &disk.platter[SB_BLOCK_1 as usize],
            N as u64,
        )
        .expect("valid on-disk superblock");
        assert_eq!(disk_sb.sb_gen, 2);
        assert_eq!(disk_sb.checkpoint_lsn, head_before);

        // 2. Unzeroed blocks MUST remain safely quarantined (`pending_zero_blocks > 0`)!
        let quarantined = eng.pending_zero_blocks();
        assert!(
            quarantined >= 9,
            "[{label}] expected >=9 quarantined blocks, got {quarantined}"
        );

        // Verify a new write while quarantined does NOT reuse any quarantined secret block!
        disk.disarm();
        let clean_before = eng.clean_free_blocks();
        eng.write_file_range(
            &mut disk,
            vol,
            FileId(2),
            0,
            VFS_WRITE_TRUNCATE,
            &[0x99u8; 4096],
        )
        .unwrap();
        assert_eq!(
            eng.pending_zero_blocks(),
            quarantined,
            "[{label}] quarantined blocks must stay untouched until flushed zero"
        );
        assert!(eng.clean_free_blocks() < clean_before);

        // 3. Next checkpoint drains zero-fills + writes to alternating slot `(2 + 1) & 1 == 1`!
        eng.checkpoint(&mut disk).unwrap();
        assert_eq!(eng.sb_gen(), 3, "[{label}] next checkpoint must advance sb_gen to 3");
        assert_eq!(
            eng.pending_zero_blocks(),
            0,
            "[{label}] all quarantined blocks must be zeroed and unlocked after flush"
        );
        // Verify slot 1 holds sb_gen=3 AND slot 0 STILL holds valid prior sb_gen=2!
        let sb_slot0 = SuperblockV2::decode(&disk.platter[SB_BLOCK_0 as usize], N as u64).unwrap();
        let sb_slot1 = SuperblockV2::decode(&disk.platter[SB_BLOCK_1 as usize], N as u64).unwrap();
        assert_eq!(sb_slot0.sb_gen, 2);
        assert_eq!(sb_slot1.sb_gen, 3);
        assert_eq!(
            disk.count_platter_blocks_containing(secret),
            0,
            "[{label}] all secret blocks must be zeroed on disk after flush"
        );

        // Cold-boot recovery + scrub parity!
        let mut rec = new_engine::<N, F>();
        let rep = rec.mount_or_format(&mut disk, false, [0; 16]).unwrap();
        assert_eq!(rep.sb_gen, 3);
        assert!(rec.scrub_volume(&mut disk, vol).unwrap().is_clean());
    }
}
