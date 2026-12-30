#![no_main]

use halos_abi::types::{DomainId, Epoch, VolumeId};
use halos_vfs_svc::format::{
    decode_alloc_leaf_block, decode_alloc_root_block, decode_catalog_root_block,
    decode_extent_index_block, decode_freed_list_block, decode_inode_internal_block,
    decode_inode_leaf_block, decode_snap_table_block,
};
use halos_vfs_svc::{
    ALLOC_LEAF_ENTRIES, ALLOC_ROOT_MAX_LEAVES, AllocEntry, BLK_BLOCK_SIZE, BlockDevice,
    CTX_ALLOC_V2, CTX_CATALOG_V2, CTX_EXTENT_IDX_V2, CTX_FREED_V2, CTX_INODE_INT_V2,
    CTX_INODE_LEAF_V2, CTX_SB_V2, CTX_SNAP_TBL_V2, CTX_WAL_V2, DomainDescriptor,
    EXTENT_IDX_MAX_PTRS, EXTENT_START_BLOCK, ExtentPtr, FREED_LIST_MAX_ADDRS, FileId,
    INODE_INT_MAX_ENTRIES, INODE_LEAF_MAX_ENTRIES, InodeIntEntry, InodeRecordV2,
    MAX_SNAPSHOTS_PER_VOL, MAX_VFS_VOLUMES, SnapshotId, SnapshotRecordV2, StorageError,
    SuperblockV2, VFS_WRITE_TRUNCATE, VfsEngine, WAL_HEADER_SIZE, WAL_MAX_OPS_PER_BLOCK,
    WalDeltaOp, crc32c, crc32c_parts, decode_wal_block_v2, derive_digest, hash_meta_block,
};
use libfuzzer_sys::fuzz_target;

const MEM_DEV_BLOCKS: usize = 192;

struct MemBlockDev {
    blocks: Vec<[u8; BLK_BLOCK_SIZE]>,
}

impl MemBlockDev {
    fn new() -> Self {
        Self {
            blocks: vec![[0u8; BLK_BLOCK_SIZE]; MEM_DEV_BLOCKS],
        }
    }
}

impl BlockDevice for MemBlockDev {
    fn capacity_blocks(&self) -> u64 {
        self.blocks.len() as u64
    }

    fn read_block(
        &mut self,
        block_idx: u64,
        dst: &mut [u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        let idx = usize::try_from(block_idx).map_err(|_| StorageError::InvalidArgument)?;
        let src = self.blocks.get(idx).ok_or(StorageError::InvalidArgument)?;
        *dst = *src;
        Ok(())
    }

    fn write_block(
        &mut self,
        block_idx: u64,
        src: &[u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        let idx = usize::try_from(block_idx).map_err(|_| StorageError::InvalidArgument)?;
        let dst = self.blocks.get_mut(idx).ok_or(StorageError::InvalidArgument)?;
        *dst = *src;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
}

fn exercise_block_codecs(blk: &[u8; BLK_BLOCK_SIZE]) {
    let cap = MEM_DEV_BLOCKS as u64;
    let _ = SuperblockV2::decode(blk, cap);
    let _ = SuperblockV2::select(blk, blk, cap);

    let mut wal_ops: Box<[Option<WalDeltaOp>; WAL_MAX_OPS_PER_BLOCK]> =
        Box::new([None; WAL_MAX_OPS_PER_BLOCK]);
    let _ = decode_wal_block_v2(blk, cap, &mut wal_ops);

    let mut catalog: Box<[Option<DomainDescriptor>; MAX_VFS_VOLUMES]> =
        Box::new([None; MAX_VFS_VOLUMES]);
    let cat_digest = hash_meta_block(CTX_CATALOG_V2, blk);
    let _ = decode_catalog_root_block(blk, &cat_digest, cap, &mut catalog);

    let mut leaf_inodes: Box<[InodeRecordV2; INODE_LEAF_MAX_ENTRIES]> =
        Box::new([InodeRecordV2::default(); INODE_LEAF_MAX_ENTRIES]);
    let leaf_digest = hash_meta_block(CTX_INODE_LEAF_V2, blk);
    let _ = decode_inode_leaf_block(blk, &leaf_digest, cap, &mut leaf_inodes);

    let mut int_entries: Box<[InodeIntEntry; INODE_INT_MAX_ENTRIES]> =
        Box::new([InodeIntEntry::default(); INODE_INT_MAX_ENTRIES]);
    let int_digest = hash_meta_block(CTX_INODE_INT_V2, blk);
    let _ = decode_inode_internal_block(blk, &int_digest, cap, &mut int_entries);

    let mut ext_ptrs: Box<[ExtentPtr; EXTENT_IDX_MAX_PTRS]> =
        Box::new([ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS]);
    let ext_digest = hash_meta_block(CTX_EXTENT_IDX_V2, blk);
    let _ = decode_extent_index_block(blk, &ext_digest, 1, cap, &mut ext_ptrs);
    let _ = decode_extent_index_block(blk, &ext_digest, 2, cap, &mut ext_ptrs);

    let mut snaps: Box<[Option<SnapshotRecordV2>; MAX_SNAPSHOTS_PER_VOL]> =
        Box::new([None; MAX_SNAPSHOTS_PER_VOL]);
    let snap_digest = hash_meta_block(CTX_SNAP_TBL_V2, blk);
    let _ = decode_snap_table_block(blk, &snap_digest, cap, &mut snaps);

    let mut alloc_leaves: Box<[ExtentPtr; ALLOC_ROOT_MAX_LEAVES]> =
        Box::new([ExtentPtr::EMPTY; ALLOC_ROOT_MAX_LEAVES]);
    let ar_digest = hash_meta_block(CTX_ALLOC_V2, blk);
    let _ = decode_alloc_root_block(blk, &ar_digest, cap, &mut alloc_leaves);

    let mut alloc_entries: Box<[AllocEntry; ALLOC_LEAF_ENTRIES]> =
        Box::new([AllocEntry::FREE; ALLOC_LEAF_ENTRIES]);
    let _ = decode_alloc_leaf_block(blk, &ar_digest, EXTENT_START_BLOCK, alloc_entries.as_mut_slice());

    let mut freed_addrs: Box<[u64; FREED_LIST_MAX_ADDRS]> = Box::new([0u64; FREED_LIST_MAX_ADDRS]);
    let fl_digest = hash_meta_block(CTX_FREED_V2, blk);
    let _ = decode_freed_list_block(blk, &fl_digest, cap, &mut freed_addrs);
}

fn exercise_sealed_sb_and_wal(raw_blk: &[u8; BLK_BLOCK_SIZE]) {
    let cap = MEM_DEV_BLOCKS as u64;

    // Reseal CRC-32C + BLAKE3 on SuperblockV2 copy
    let mut sb = *raw_blk;
    let crc = crc32c(&sb[0x000..0xFDC]);
    sb[0xFDC..0xFE0].copy_from_slice(&crc.to_le_bytes());
    let mac = derive_digest(CTX_SB_V2, &[&sb[0x000..0xFE0]]);
    sb[0xFE0..0x1000].copy_from_slice(&mac);
    let _ = SuperblockV2::decode(&sb, cap);

    // Reseal CRC-32C + BLAKE3 on WalBlockV2 copy
    let mut wal = *raw_blk;
    let wal_crc = crc32c_parts(&[&wal[0x00..0x24], &wal[WAL_HEADER_SIZE..BLK_BLOCK_SIZE]]);
    wal[0x24..0x28].copy_from_slice(&wal_crc.to_le_bytes());
    let wal_mac = derive_digest(
        CTX_WAL_V2,
        &[&wal[0x00..0x28], &wal[WAL_HEADER_SIZE..BLK_BLOCK_SIZE]],
    );
    wal[0x28..0x48].copy_from_slice(&wal_mac);
    let mut wal_ops: Box<[Option<WalDeltaOp>; WAL_MAX_OPS_PER_BLOCK]> =
        Box::new([None; WAL_MAX_OPS_PER_BLOCK]);
    let _ = decode_wal_block_v2(&wal, cap, &mut wal_ops);
}

fn exercise_mem_engine_ops(ops: &[u8]) {
    let mut dev = MemBlockDev::new();
    let mut engine = Box::new(VfsEngine::<MEM_DEV_BLOCKS, 16>::new());
    let uuid = [0x42u8; 16];
    if engine.mount_or_format(&mut dev, true, uuid).is_err() {
        return;
    }

    let vol_id = VolumeId::new(1).expect("vol 1");
    let dom_id = DomainId::new(1).expect("dom 1");
    if engine
        .create_volume(&mut dev, vol_id, dom_id, Epoch::INITIAL)
        .is_err()
    {
        return;
    }

    let mut read_buf = [0u8; 512];
    let mut i = 0usize;
    let mut steps = 0usize;
    while i + 3 <= ops.len() && steps < 16 {
        let opcode = ops[i] % 7;
        let fid = FileId(u64::from(ops[i + 1] % 4) + 1);
        let param = ops[i + 2];
        i += 3;
        steps += 1;

        match opcode {
            0 => {
                let len = (usize::from(param) % 128) + 1;
                let off = u64::from((param >> 4) & 0x07) * 64;
                let payload = vec![param; len];
                let flags = if (param & 1) != 0 {
                    VFS_WRITE_TRUNCATE
                } else {
                    0
                };
                let _ = engine.write_file_range(&mut dev, vol_id, fid, off, flags, &payload);
            }
            1 => {
                let off = u64::from(param & 0x0F) * 32;
                let _ = engine.read_file_range(&mut dev, vol_id, fid, off, &mut read_buf);
            }
            2 => {
                let _ = engine.delete_file(&mut dev, vol_id, fid);
            }
            3 => {
                let snap = SnapshotId(u64::from(param % 3) + 1);
                let _ = engine.create_snapshot(&mut dev, vol_id, snap);
            }
            4 => {
                let snap = SnapshotId(u64::from(param % 3) + 1);
                let _ = engine.restore_snapshot(&mut dev, vol_id, snap);
            }
            5 => {
                let snap = SnapshotId(u64::from(param % 3) + 1);
                let _ = engine.delete_snapshot(&mut dev, vol_id, snap);
            }
            _ => {
                let _ = engine.checkpoint(&mut dev);
            }
        }
    }

    if let Ok(report) = engine.scrub_volume(&mut dev, vol_id) {
        assert_eq!(report.corrupted_blocks, 0, "live VFS scrub found corrupted blocks");
        assert_eq!(report.orphan_blocks, 0, "live VFS scrub found orphan blocks");
    }

    // Verify cold-boot remount from the exact same MemBlockDev recovers cleanly
    let mut remounted = Box::new(VfsEngine::<MEM_DEV_BLOCKS, 16>::new());
    let mount_res = remounted.mount_or_format(&mut dev, false, uuid);
    assert!(
        mount_res.is_ok(),
        "cold remount after valid ops failed: {mount_res:?}"
    );
    let scrub2 = remounted
        .scrub_volume(&mut dev, vol_id)
        .expect("scrub after remount");
    assert_eq!(scrub2.corrupted_blocks, 0);
    assert_eq!(scrub2.orphan_blocks, 0);
}

fuzz_target!(|data: &[u8]| {
    // 1. On-disk 4 KiB block decoders (raw + checksum-resealed)
    let mut blk = Box::new([0u8; BLK_BLOCK_SIZE]);
    let copy_len = data.len().min(BLK_BLOCK_SIZE);
    blk[..copy_len].copy_from_slice(&data[..copy_len]);
    exercise_block_codecs(&blk);
    exercise_sealed_sb_and_wal(&blk);

    // 2. Arbitrary transactional op sequence on 192-block MemBlockDev + remount + scrub
    if !data.is_empty() {
        exercise_mem_engine_ops(data);
    }
});
