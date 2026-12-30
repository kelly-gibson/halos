//! `#![no_std]` hygiene, exact 4 KiB on-disk block codecs, `SuperblockV2` selection
//! rules, `WalBlockV2` integrity, and Miri-clean core `VfsEngine` tests.

#![no_std]
#![forbid(unsafe_code)]

use halos_abi::storage::{BLK_BLOCK_SIZE, FileId, SnapshotId, StorageError, VFS_WRITE_TRUNCATE};
use halos_abi::types::{DomainId, Epoch, VolumeId};
use halos_vfs_svc::{
    BlockDevice, EXTENT_START_BLOCK, ExtentPtr, FreedExtentRef, InodeRecordV2, SnapshotRecordV2,
    SuperblockV2, VfsBootMode, VfsEngine, WAL_MAX_OPS_PER_BLOCK, WalDeltaOp, ZERO_DIGEST,
    decode_wal_block_v2, empty_root, encode_wal_block_v2, hash_data_block, verify_proof,
    wal_phys_block,
};

struct SmallMemDisk<const N: usize> {
    blocks: [[u8; BLK_BLOCK_SIZE]; N],
}

impl<const N: usize> SmallMemDisk<N> {
    const fn new() -> Self {
        Self {
            blocks: [[0u8; BLK_BLOCK_SIZE]; N],
        }
    }
}

impl<const N: usize> BlockDevice for SmallMemDisk<N> {
    fn capacity_blocks(&self) -> u64 {
        N as u64
    }

    fn read_block(
        &mut self,
        block_idx: u64,
        dst: &mut [u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        let idx = usize::try_from(block_idx).map_err(|_| StorageError::BlockIoError)?;
        if idx >= N {
            return Err(StorageError::BlockIoError);
        }
        *dst = self.blocks[idx];
        Ok(())
    }

    fn write_block(
        &mut self,
        block_idx: u64,
        src: &[u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        let idx = usize::try_from(block_idx).map_err(|_| StorageError::BlockIoError)?;
        if idx >= N {
            return Err(StorageError::BlockIoError);
        }
        self.blocks[idx] = *src;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
}

#[test]
fn superblock_v2_selection_rules_and_single_bit_tamper_rejection() {
    let mut b0 = [0u8; BLK_BLOCK_SIZE];
    let mut b1 = [0u8; BLK_BLOCK_SIZE];

    // Both blank => UnformattedOrCorrupt.
    assert_eq!(
        SuperblockV2::select(&b0, &b1, 256),
        Err(StorageError::UnformattedOrCorrupt)
    );

    let sb1 = SuperblockV2 {
        volume_uuid: [0x11; 16],
        total_blocks: 256,
        sb_gen: 1,
        tx_seq: 0,
        checkpoint_lsn: 0,
        root_extent_block: 0,
        merkle_root: ZERO_DIGEST,
        alloc_root_block: 66,
        alloc_merkle_root: [0xAA; 32],
    };
    let sb2 = SuperblockV2 {
        sb_gen: 2,
        tx_seq: 10,
        checkpoint_lsn: 10,
        ..sb1
    };
    sb1.encode(&mut b1).unwrap();
    sb2.encode(&mut b0).unwrap();

    // Higher valid sb_gen (2 > 1) wins!
    assert_eq!(SuperblockV2::select(&b0, &b1, 256), Ok(sb2));

    // Corrupting 1 bit in block 0 (sb_gen=2) cleanly falls back to valid survivor block 1 (sb_gen=1)!
    let mut b0_torn = b0;
    b0_torn[0x048] ^= 0x01;
    assert_eq!(SuperblockV2::select(&b0_torn, &b1, 256), Ok(sb1));

    // Corrupting a reserved zero byte fails closed!
    let mut b0_res = b0;
    b0_res[0x100] = 1;
    assert_eq!(SuperblockV2::decode(&b0_res, 256), Err(StorageError::WalCorrupt));

    // Corrupting BOTH blocks fails closed with UnformattedOrCorrupt.
    let mut b1_torn = b1;
    b1_torn[0xFF0] ^= 0x80;
    assert_eq!(
        SuperblockV2::select(&b0_torn, &b1_torn, 256),
        Err(StorageError::UnformattedOrCorrupt)
    );
}

#[test]
fn wal_block_v2_codec_and_tamper_rejection() {
    let mut buf = [0u8; BLK_BLOCK_SIZE];
    let data = [0x5Au8; BLK_BLOCK_SIZE];
    let ext = ExtentPtr {
        block_addr: EXTENT_START_BLOCK,
        blake3: hash_data_block(&data),
    };
    let mut direct = [ExtentPtr::EMPTY; 4];
    direct[0] = ext;
    let inode = InodeRecordV2 {
        file_id: FileId(7),
        byte_len: 128,
        extent_count: 1,
        flags: 0,
        direct_extents: direct,
        indirect_root: ExtentPtr::EMPTY,
        file_merkle_root: [0x33; 32],
    };
    let op = WalDeltaOp::UpsertFileInode {
        volume_id: VolumeId::new(1).unwrap(),
        domain_epoch: Epoch::INITIAL,
        inode,
        freed_extents: FreedExtentRef::EMPTY,
    };
    encode_wal_block_v2(5, 6, 0, &[op], &mut buf).unwrap();

    let mut decoded_ops = [None; WAL_MAX_OPS_PER_BLOCK];
    let hdr = decode_wal_block_v2(&buf, 256, &mut decoded_ops).unwrap();
    assert_eq!(hdr.lsn, 5);
    assert_eq!(hdr.tx_seq, 6);
    assert_eq!(hdr.op_count, 1);
    assert_eq!(decoded_ops[0], Some(op));

    // Any 1-bit flip in header, MAC, payload, or zero-padded tail is rejected!
    for idx in [0usize, 8, 36, 48, 72, 90, 4095] {
        let mut bad = buf;
        bad[idx] ^= 0x01;
        assert_eq!(
            decode_wal_block_v2(&bad, 256, &mut decoded_ops),
            Err(StorageError::WalCorrupt)
        );
    }
}

#[test]
fn no_std_miri_clean_engine_multiblock_snapshot_proof_and_recovery() {
    let mut disk = SmallMemDisk::<192>::new();
    let mut engine = VfsEngine::<192, 8>::new();

    // Unauthorized blank format must fail closed.
    assert_eq!(
        engine.mount_or_format(&mut disk, false, [0x42; 16]),
        Err(StorageError::UnformattedOrCorrupt)
    );
    let rep = engine.mount_or_format(&mut disk, true, [0x42; 16]).unwrap();
    assert_eq!(rep.boot_mode, VfsBootMode::Formatted);
    assert_eq!(rep.sb_gen, 1);

    let vol = VolumeId::new(1).unwrap();
    let dom = DomainId::new(2).unwrap();
    engine
        .create_volume(&mut disk, vol, dom, Epoch::INITIAL)
        .unwrap();

    // Write a 24 KiB (6-extent -> depth-1 ExtentIndexBlock!) file in two 12 KiB chunks!
    let payload_byte = |idx: usize| -> u8 { u8::try_from((idx * 31 + 7) & 0xFF).unwrap_or(0) };
    let mut chunk = [0u8; 12_288];
    for (i, b) in chunk.iter_mut().enumerate() {
        *b = payload_byte(i);
    }
    engine
        .write_file_range(&mut disk, vol, FileId(10), 0, VFS_WRITE_TRUNCATE, &chunk)
        .unwrap();
    for (i, b) in chunk.iter_mut().enumerate() {
        *b = payload_byte(12_288 + i);
    }
    let (_, root1) = engine
        .write_file_range(&mut disk, vol, FileId(10), 12_288, VFS_WRITE_TRUNCATE, &chunk)
        .unwrap();

    // Create snapshot, overwrite middle bytes, verify both live & snapshot + Merkle proof!
    engine
        .create_snapshot(&mut disk, vol, SnapshotId(1))
        .unwrap();
    let patch = [0xEEu8; 1024];
    let (_, root2) = engine
        .write_file_range(&mut disk, vol, FileId(10), 4096 * 4 + 100, 0, &patch)
        .unwrap();
    assert_ne!(root1, root2);

    let mut read_live = [0u8; 1024];
    let (_, total_len, n) = engine
        .read_file_range(&mut disk, vol, FileId(10), 4096 * 4 + 100, &mut read_live)
        .unwrap();
    assert_eq!(total_len, 24_576);
    assert_eq!(n, 1024);
    assert_eq!(read_live, patch);

    let mut read_snap = [0u8; 1024];
    let (_, _, sn) = engine
        .read_snapshot_range(
            &mut disk,
            vol,
            SnapshotId(1),
            FileId(10),
            4096 * 4 + 100,
            &mut read_snap,
        )
        .unwrap();
    assert_eq!(sn, 1024);
    assert_eq!(&read_snap[..], &chunk[4096 + 100..4096 + 1124]);

    // ProveFile Merkle inclusion proof!
    let (inode, dom_root, proof) = engine.prove_file(vol, FileId(10)).unwrap();
    assert_eq!(dom_root, root2);
    assert!(verify_proof(&inode.file_merkle_root, &proof, &dom_root));

    // Scrub clean!
    let scrub = engine.scrub_volume(&mut disk, vol).unwrap();
    assert!(scrub.is_clean());
    assert_eq!(scrub.live_files, 1);
    assert_eq!(scrub.snapshots, 1);

    // Cold-boot recovery from disk into a brand-new VfsEngine!
    let mut recovered = VfsEngine::<192, 8>::new();
    let recovered_report = recovered
        .mount_or_format(&mut disk, false, [0u8; 16])
        .unwrap();
    assert_eq!(recovered_report.boot_mode, VfsBootMode::Recovered);
    assert_eq!(recovered.merkle_root(vol).unwrap().1, root2);
    assert!(recovered.scrub_volume(&mut disk, vol).unwrap().is_clean());
}

#[test]
fn n1_empty_snapshot_root_check_and_replay_owner_domain_mismatch_rejected() {
    // 1. `SnapshotRecordV2::read_from`: `file_count == 0` with forged `snap_merkle_root != empty_root()` -> VolumeCorrupt!
    let mut sbuf = [0u8; 96];
    let good_empty = SnapshotRecordV2 {
        snap_id: SnapshotId(1),
        created_tx_seq: 1,
        file_count: 0,
        inode_tree_root: ExtentPtr::EMPTY,
        snap_merkle_root: empty_root(),
    };
    good_empty.write_to(&mut sbuf);
    assert_eq!(SnapshotRecordV2::read_from(&sbuf, 256), Ok(good_empty));

    let bad_empty = SnapshotRecordV2 {
        snap_merkle_root: ZERO_DIGEST,
        ..good_empty
    };
    bad_empty.write_to(&mut sbuf);
    assert_eq!(
        SnapshotRecordV2::read_from(&sbuf, 256),
        Err(StorageError::VolumeCorrupt)
    );

    // 2. `CreateOrExpireDomain { is_expire: false }` replay with wrong `owner_domain` -> WalCorrupt!
    let mut disk = SmallMemDisk::<192>::new();
    let mut engine = VfsEngine::<192, 8>::new();
    engine.mount_or_format(&mut disk, true, [0x71; 16]).unwrap();
    let vol = VolumeId::new(1).unwrap();
    let dom_a = DomainId::new(2).unwrap();
    let dom_b = DomainId::new(99).unwrap();
    engine
        .create_volume(&mut disk, vol, dom_a, Epoch::INITIAL)
        .unwrap();
    engine.checkpoint(&mut disk).unwrap();

    // Craft a valid-MAC WAL block attempting to rebind `vol` with mismatched `owner_domain = dom_b`!
    let lsn = engine.head_lsn();
    let next_tx = engine.tx_seq() + 1;
    let ckpt_lsn = engine.checkpoint_lsn();
    let forged_op = WalDeltaOp::CreateOrExpireDomain {
        volume_id: vol,
        new_epoch: Epoch::new(2).unwrap(),
        owner_domain: dom_b,
        is_expire: false,
        freed_extents: FreedExtentRef::EMPTY,
    };
    let mut wbuf = [0u8; BLK_BLOCK_SIZE];
    encode_wal_block_v2(lsn, next_tx, ckpt_lsn, &[forged_op], &mut wbuf).unwrap();
    disk.write_block(wal_phys_block(lsn), &wbuf).unwrap();

    let mut rec = VfsEngine::<192, 8>::new();
    assert_eq!(
        rec.mount_or_format(&mut disk, false, [0; 16]),
        Err(StorageError::WalCorrupt)
    );
}
