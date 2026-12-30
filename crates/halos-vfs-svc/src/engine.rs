//! Complete Production 4 `KiB` `CoW` Merkle Storage Engine (`VfsEngine`,
//! `VFS-SPEC-v0_6_0.md §2–§4`, `ARCH-QA-LOG QA-031 §2, §5`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation,
//! zero large stack frames, strict 4-phase write-ahead ordering, two-generation
//! shadow-safe O(1)-tail-reclaim checkpointing, and zero-fill-before-release.

use halos_abi::storage::{
    BLK_BLOCK_SIZE, FileId, MAX_VFS_VOLUMES, SnapshotId, StorageError, VFS_MAX_INLINE_DATA,
    VFS_WRITE_FLAGS_KNOWN, VFS_WRITE_TRUNCATE, VfsBootMode, VfsFileStat, VfsScrubReport,
};
use halos_abi::types::{DomainId, Epoch, VolumeId};

use crate::alloc::{DEFAULT_MAX_BLOCKS, ShadowAllocator};
use crate::crypto::{
    CTX_FILE_V2, Digest, Hasher, ZERO_DIGEST, ct_eq_32, hash_data_block,
};
use crate::device::BlockDevice;
use crate::format::{
    ALLOC_FLAG_CHECKPOINT_META, ALLOC_FLAG_DATA, ALLOC_FLAG_INDIRECT_META,
    ALLOC_FLAG_SNAPSHOT_META, ALLOC_LEAF_ENTRIES, ALLOC_OWNER_SHARED_META, ALLOC_ROOT_MAX_LEAVES,
    AllocEntry, DIRECT_EXTENTS, DomainDescriptor, EXTENT_IDX_MAX_PTRS, EXTENT_START_BLOCK,
    ExtentPtr, FREED_LIST_MAX_ADDRS, INODE_INT_MAGIC, INODE_INT_MAX_ENTRIES, INODE_LEAF_MAGIC,
    INODE_LEAF_MAX_ENTRIES, InodeIntEntry, InodeRecordV2, LEVEL1_MAX_EXTENTS, MAX_FILE_BYTES,
    MAX_FILE_EXTENTS, MAX_SNAPSHOTS_PER_VOL, MIN_VOLUME_BLOCKS, SB_BLOCK_0, SB_BLOCK_1,
    SnapshotRecordV2, SuperblockV2, WAL_BLOCK_COUNT, WAL_WATERMARK, decode_alloc_leaf_block,
    decode_alloc_root_block, decode_catalog_root_block, decode_extent_index_block,
    decode_freed_list_block, decode_inode_internal_block, decode_inode_leaf_block,
    decode_snap_table_block, encode_alloc_leaf_block, encode_alloc_root_block,
    encode_catalog_root_block, encode_extent_index_block, encode_freed_list_block,
    encode_inode_internal_block, encode_inode_leaf_block, encode_snap_table_block, is_all_zero,
};
use crate::merkle::{MerkleProof, build_proof, compute_root, empty_root};
use crate::wal::{
    FreedExtentRef, WAL_INLINE_FREED_MAX, WalDeltaOp, decode_wal_block_v2_next_op,
    encode_wal_block_v2, validate_wal_block_v2, wal_phys_block,
};

pub const DEFAULT_MAX_FILES_PER_VOL: usize = 64;

const EXTENT_START_BLOCK_USIZE: usize = 66;
const _: () = assert!(EXTENT_START_BLOCK_USIZE as u64 == EXTENT_START_BLOCK);

/// Maximum freed blocks buffered in memory before spilling into a chained `FreedListBlock`
/// (`16` inline + `256 * 500 = 128,016` freed block refs per transaction; `MF-3`).
const MAX_FREED_LIST_CHAIN_CHUNKS: usize = 256;

/// Maximum metadata blocks in one two-level `InodeTree` (`1` `InodeInternalBlock` +
/// `INODE_INT_MAX_ENTRIES (80)` `InodeLeafBlock`s = `81`; `S-1`).
const INODE_TREE_MAX_META_BLOCKS: usize = INODE_INT_MAX_ENTRIES + 1;

/// In-memory index of one isolated persistent VFS volume (`1..=28`).
#[derive(Clone, Debug)]
struct VolumeIndex<const MAX_FILES: usize> {
    active: bool,
    volume_id: Option<VolumeId>,
    owner_domain: Option<DomainId>,
    live_epoch: Option<Epoch>,
    inode_count: usize,
    inodes: [Option<InodeRecordV2>; MAX_FILES],
    snap_count: usize,
    snapshots: [Option<SnapshotRecordV2>; MAX_SNAPSHOTS_PER_VOL],
}

impl<const MAX_FILES: usize> VolumeIndex<MAX_FILES> {
    const EMPTY: Self = Self {
        active: false,
        volume_id: None,
        owner_domain: None,
        live_epoch: None,
        inode_count: 0,
        inodes: [None; MAX_FILES],
        snap_count: 0,
        snapshots: [None; MAX_SNAPSHOTS_PER_VOL],
    };

    #[inline]
    fn volume_id(&self) -> Option<VolumeId> {
        self.volume_id
    }

    #[inline]
    fn owner_domain(&self) -> Option<DomainId> {
        self.owner_domain
    }

    #[inline]
    fn live_epoch(&self) -> Option<Epoch> {
        self.live_epoch
    }

    #[inline]
    fn set_live_epoch(&mut self, epoch: Epoch) {
        self.live_epoch = Some(epoch);
    }

    /// Initialize this volume slot in-place with zero `O(MAX_FILES)` stack temporary (`S-1`).
    fn init_in_place(
        &mut self,
        volume_id: VolumeId,
        owner_domain: DomainId,
        live_epoch: Epoch,
    ) {
        self.active = true;
        self.volume_id = Some(volume_id);
        self.owner_domain = Some(owner_domain);
        self.live_epoch = Some(live_epoch);
        self.inode_count = 0;
        self.inodes.fill(None);
        self.snap_count = 0;
        self.snapshots.fill(None);
    }

    fn deactivate(&mut self) {
        self.active = false;
        self.volume_id = None;
        self.owner_domain = None;
        self.live_epoch = None;
        self.inode_count = 0;
        self.inodes.fill(None);
        self.snap_count = 0;
        self.snapshots.fill(None);
    }

    fn find_inode_pos(&self, file_id: FileId) -> Result<usize, usize> {
        let mut lo = 0usize;
        let mut hi = self.inode_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let Some(rec) = self.inodes[mid] else {
                return Err(lo);
            };
            match rec.file_id.cmp(&file_id) {
                core::cmp::Ordering::Equal => return Ok(mid),
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
            }
        }
        Err(lo)
    }

    fn get_inode(&self, file_id: FileId) -> Option<&InodeRecordV2> {
        let idx = self.find_inode_pos(file_id).ok()?;
        self.inodes[idx].as_ref()
    }

    fn upsert_inode(&mut self, inode: InodeRecordV2) -> Result<(), StorageError> {
        match self.find_inode_pos(inode.file_id) {
            Ok(idx) => {
                self.inodes[idx] = Some(inode);
                Ok(())
            }
            Err(ins) => {
                if self.inode_count >= MAX_FILES {
                    return Err(StorageError::FileTableFull);
                }
                let mut i = self.inode_count;
                while i > ins {
                    self.inodes[i] = self.inodes[i - 1];
                    i -= 1;
                }
                self.inodes[ins] = Some(inode);
                self.inode_count += 1;
                Ok(())
            }
        }
    }

    fn remove_inode(&mut self, file_id: FileId) -> Option<InodeRecordV2> {
        let idx = self.find_inode_pos(file_id).ok()?;
        let removed = self.inodes[idx].take();
        for i in idx..(self.inode_count - 1) {
            self.inodes[i] = self.inodes[i + 1];
        }
        self.inodes[self.inode_count - 1] = None;
        self.inode_count -= 1;
        removed
    }

    fn find_snap_pos(&self, snap_id: SnapshotId) -> Option<usize> {
        for (i, slot) in self.snapshots.iter().enumerate().take(self.snap_count) {
            if let Some(s) = slot
                && s.snap_id == snap_id
            {
                return Some(i);
            }
        }
        None
    }

    fn insert_snap(&mut self, snap: SnapshotRecordV2) -> Result<(), StorageError> {
        if self.find_snap_pos(snap.snap_id).is_some() {
            return Err(StorageError::DuplicateSnapshot);
        }
        if self.snap_count >= MAX_SNAPSHOTS_PER_VOL {
            return Err(StorageError::SnapshotTableFull);
        }
        self.snapshots[self.snap_count] = Some(snap);
        self.snap_count += 1;
        Ok(())
    }

    fn remove_snap(&mut self, snap_id: SnapshotId) -> Option<SnapshotRecordV2> {
        let idx = self.find_snap_pos(snap_id)?;
        let removed = self.snapshots[idx].take();
        for i in idx..(self.snap_count - 1) {
            self.snapshots[i] = self.snapshots[i + 1];
        }
        self.snapshots[self.snap_count - 1] = None;
        self.snap_count -= 1;
        removed
    }

    fn live_merkle_root(&self) -> Digest {
        if self.inode_count == 0 {
            return empty_root();
        }
        let mut leaves = [ZERO_DIGEST; MAX_FILES];
        let mut count = 0usize;
        for rec in self.inodes.iter().take(self.inode_count).flatten() {
            leaves[count] = rec.file_merkle_root;
            count += 1;
        }
        if count == 0 {
            return empty_root();
        }
        compute_root(&leaves[..count]).unwrap_or_else(empty_root)
    }

    fn build_file_proof(&self, file_id: FileId) -> Result<(InodeRecordV2, Digest, MerkleProof), StorageError> {
        let idx = self.find_inode_pos(file_id).map_err(|_| StorageError::FileNotFound)?;
        let inode = self.inodes[idx].ok_or(StorageError::VolumeCorrupt)?;
        let mut leaves = [ZERO_DIGEST; MAX_FILES];
        for (i, slot) in leaves.iter_mut().enumerate().take(self.inode_count) {
            *slot = self.inodes[i]
                .ok_or(StorageError::VolumeCorrupt)?
                .file_merkle_root;
        }
        let root = compute_root(&leaves[..self.inode_count]).ok_or(StorageError::VolumeCorrupt)?;
        let proof = build_proof(&leaves[..self.inode_count], idx).ok_or(StorageError::VolumeCorrupt)?;
        Ok((inode, root, proof))
    }
}

/// Recovery summary returned by [`VfsEngine::mount_or_format`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct MountReport {
    pub boot_mode: VfsBootMode,
    pub sb_gen: u64,
    pub tx_seq: u64,
    pub checkpoint_lsn: u64,
    pub head_lsn: u64,
    pub replayed_wal_blocks: u32,
}

/// Snapshot of global VFS engine status.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct EngineStatus {
    pub boot_mode: VfsBootMode,
    pub tx_seq: u64,
    pub checkpoint_lsn: u64,
    pub head_lsn: u64,
    pub sb_gen: u64,
    pub total_blocks: u64,
    pub allocated_blocks: u64,
    pub volume_count: u32,
}

/// Streaming freed-block builder that keeps the first 16 freed addresses inline in
/// [`FreedExtentRef`] and spills overflow batches of up to 500 addresses into
/// chained flushed `FreedListBlock`s (`*b"HFRL"`, marked `ALLOC_FLAG_CHECKPOINT_META`).
struct FreedListBuilder {
    inline_count: usize,
    inline_addrs: [u64; WAL_INLINE_FREED_MAX],
    pending_count: usize,
    pending_addrs: [u64; FREED_LIST_MAX_ADDRS],
    chain_head: ExtentPtr,
    meta_blocks_count: usize,
    meta_blocks: [u64; MAX_FREED_LIST_CHAIN_CHUNKS],
}

impl FreedListBuilder {
    const fn new() -> Self {
        Self {
            inline_count: 0,
            inline_addrs: [0u64; WAL_INLINE_FREED_MAX],
            pending_count: 0,
            pending_addrs: [0u64; FREED_LIST_MAX_ADDRS],
            chain_head: ExtentPtr::EMPTY,
            meta_blocks_count: 0,
            meta_blocks: [0u64; MAX_FREED_LIST_CHAIN_CHUNKS],
        }
    }

    fn reset(&mut self) {
        self.inline_count = 0;
        self.inline_addrs.fill(0);
        self.pending_count = 0;
        self.chain_head = ExtentPtr::EMPTY;
        self.meta_blocks_count = 0;
    }

    fn push<const MAX_BLOCKS: usize>(
        &mut self,
        addr: u64,
        alloc: &mut ShadowAllocator<MAX_BLOCKS>,
        dev: &mut impl BlockDevice,
        scratch: &mut [u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        if self.inline_count < WAL_INLINE_FREED_MAX {
            self.inline_addrs[self.inline_count] = addr;
            self.inline_count += 1;
            return Ok(());
        }
        if self.pending_count == FREED_LIST_MAX_ADDRS {
            self.flush_chunk(alloc, dev, scratch)?;
        }
        self.pending_addrs[self.pending_count] = addr;
        self.pending_count += 1;
        Ok(())
    }

    fn flush_chunk<const MAX_BLOCKS: usize>(
        &mut self,
        alloc: &mut ShadowAllocator<MAX_BLOCKS>,
        dev: &mut impl BlockDevice,
        scratch: &mut [u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        if self.pending_count == 0 {
            return Ok(());
        }
        if self.meta_blocks_count >= MAX_FREED_LIST_CHAIN_CHUNKS {
            return Err(StorageError::OutOfSpace);
        }
        let blk = alloc.stage_alloc()?;
        let digest = encode_freed_list_block(
            self.chain_head,
            &self.pending_addrs[..self.pending_count],
            scratch,
        )?;
        dev.write_block(blk, scratch)?;
        self.chain_head = ExtentPtr {
            block_addr: blk,
            blake3: digest,
        };
        self.meta_blocks[self.meta_blocks_count] = blk;
        self.meta_blocks_count += 1;
        self.pending_count = 0;
        Ok(())
    }

    fn finish<const MAX_BLOCKS: usize>(
        &mut self,
        alloc: &mut ShadowAllocator<MAX_BLOCKS>,
        dev: &mut impl BlockDevice,
        scratch: &mut [u8; BLK_BLOCK_SIZE],
    ) -> Result<FreedExtentRef, StorageError> {
        self.flush_chunk(alloc, dev, scratch)?;
        let inline_count =
            u8::try_from(self.inline_count).map_err(|_| StorageError::OutOfSpace)?;
        Ok(FreedExtentRef {
            inline_count,
            inline_addrs: self.inline_addrs,
            indirect: self.chain_head,
        })
    }

    fn meta_blocks(&self) -> &[u64] {
        &self.meta_blocks[..self.meta_blocks_count]
    }
}

/// Complete Production 4 `KiB` `CoW` Merkle Filesystem Engine (`#![no_std]`, `#![forbid(unsafe_code)]`).
pub struct VfsEngine<
    const MAX_BLOCKS: usize = DEFAULT_MAX_BLOCKS,
    const MAX_FILES_PER_VOL: usize = DEFAULT_MAX_FILES_PER_VOL,
> {
    mounted: bool,
    boot_mode: VfsBootMode,
    volume_uuid: [u8; 16],
    sb_gen: u64,
    tx_seq: u64,
    checkpoint_lsn: u64,
    head_lsn: u64,
    volumes: [VolumeIndex<MAX_FILES_PER_VOL>; MAX_VFS_VOLUMES],
    alloc: ShadowAllocator<MAX_BLOCKS>,
    scrub_refs: [u16; MAX_BLOCKS],
    inode_scratch: [Option<InodeRecordV2>; MAX_FILES_PER_VOL],
    blk_wal: [u8; BLK_BLOCK_SIZE],
    freed_builder: FreedListBuilder,
    blk_a: [u8; BLK_BLOCK_SIZE],
    blk_b: [u8; BLK_BLOCK_SIZE],
}

impl<const MAX_BLOCKS: usize, const MAX_FILES_PER_VOL: usize> Default
    for VfsEngine<MAX_BLOCKS, MAX_FILES_PER_VOL>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_BLOCKS: usize, const MAX_FILES_PER_VOL: usize>
    VfsEngine<MAX_BLOCKS, MAX_FILES_PER_VOL>
{
    /// Construct an unmounted [`VfsEngine`] in `const` context for `.bss` placement.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mounted: false,
            boot_mode: VfsBootMode::None,
            volume_uuid: [0u8; 16],
            sb_gen: 0,
            tx_seq: 0,
            checkpoint_lsn: 0,
            head_lsn: 0,
            volumes: [const { VolumeIndex::EMPTY }; MAX_VFS_VOLUMES],
            alloc: ShadowAllocator::new(),
            scrub_refs: [0u16; MAX_BLOCKS],
            inode_scratch: [None; MAX_FILES_PER_VOL],
            blk_wal: [0u8; BLK_BLOCK_SIZE],
            freed_builder: FreedListBuilder::new(),
            blk_a: [0u8; BLK_BLOCK_SIZE],
            blk_b: [0u8; BLK_BLOCK_SIZE],
        }
    }

    #[inline]
    pub const fn is_mounted(&self) -> bool {
        self.mounted
    }

    #[inline]
    pub const fn tx_seq(&self) -> u64 {
        self.tx_seq
    }

    #[inline]
    pub const fn head_lsn(&self) -> u64 {
        self.head_lsn
    }

    #[inline]
    pub const fn checkpoint_lsn(&self) -> u64 {
        self.checkpoint_lsn
    }

    #[inline]
    pub const fn sb_gen(&self) -> u64 {
        self.sb_gen
    }

    /// Number of currently clean, shadow-free blocks (`states[b] == 0`).
    #[inline]
    pub fn clean_free_blocks(&self) -> usize {
        self.alloc.clean_free_blocks()
    }

    /// Number of post-checkpoint freed blocks still quarantined awaiting zero-fill + flush.
    #[inline]
    pub fn pending_zero_blocks(&self) -> usize {
        self.alloc.pending_zero_blocks()
    }

    #[inline]
    pub fn status(&self) -> EngineStatus {
        let volume_count =
            u32::try_from(self.volumes.iter().filter(|v| v.active).count()).unwrap_or(u32::MAX);
        EngineStatus {
            boot_mode: self.boot_mode,
            tx_seq: self.tx_seq,
            checkpoint_lsn: self.checkpoint_lsn,
            head_lsn: self.head_lsn,
            sb_gen: self.sb_gen,
            total_blocks: self.alloc.total_blocks(),
            allocated_blocks: self.alloc.live_allocated_blocks(),
            volume_count,
        }
    }

    /// Look up `(owner_domain, live_epoch)` for a mounted volume.
    pub fn volume_owner_and_epoch(&self, volume_id: VolumeId) -> Option<(DomainId, Epoch)> {
        let idx = self.find_vol_slot(volume_id)?;
        let v = &self.volumes[idx];
        Some((v.owner_domain()?, v.live_epoch()?))
    }

    fn find_vol_slot(&self, volume_id: VolumeId) -> Option<usize> {
        for (i, v) in self.volumes.iter().enumerate() {
            if v.active && v.volume_id == Some(volume_id) {
                return Some(i);
            }
        }
        None
    }

    #[inline]
    fn owner_tag(vol_slot: usize) -> u8 {
        u8::try_from(vol_slot + 1).unwrap_or(u8::MAX)
    }

    // ── Format & Cold-Boot Deterministic Recovery (`VFS-SPEC §2.1, §4.1`) ────

    /// Mount an existing formatted volume (`recover_volume`) or, ONLY when both
    /// `blocks 0..=1` are strictly all-`0x00` AND `allow_blank_format == true`,
    /// initialize a fresh empty `SuperblockV2` + `AllocTree` on `dev`.
    pub fn mount_or_format(
        &mut self,
        dev: &mut impl BlockDevice,
        allow_blank_format: bool,
        volume_uuid: [u8; 16],
    ) -> Result<MountReport, StorageError> {
        let cap = dev.capacity_blocks();
        if cap < MIN_VOLUME_BLOCKS {
            return Err(StorageError::InvalidArgument);
        }
        let usable_blocks = cap.min(MAX_BLOCKS as u64);

        dev.read_block(SB_BLOCK_0, &mut self.blk_a)?;
        dev.read_block(SB_BLOCK_1, &mut self.blk_b)?;

        match SuperblockV2::select(&self.blk_a, &self.blk_b, usable_blocks) {
            Ok(sb) => self.recover_from_superblock(dev, sb),
            Err(StorageError::UnformattedOrCorrupt) => {
                if allow_blank_format && is_all_zero(&self.blk_a) && is_all_zero(&self.blk_b) {
                    self.format_blank(dev, usable_blocks, volume_uuid)
                } else {
                    Err(StorageError::UnformattedOrCorrupt)
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Format a blank device with an initial `sb_gen = 1` superblock and empty `AllocTree`.
    pub fn format_blank(
        &mut self,
        dev: &mut impl BlockDevice,
        total_blocks: u64,
        volume_uuid: [u8; 16],
    ) -> Result<MountReport, StorageError> {
        let Ok(total_usize) = usize::try_from(total_blocks) else {
            return Err(StorageError::InvalidArgument);
        };
        if total_blocks < MIN_VOLUME_BLOCKS
            || total_usize > MAX_BLOCKS
            || total_blocks > dev.capacity_blocks()
        {
            return Err(StorageError::InvalidArgument);
        }
        self.reset_memory();
        self.alloc.reset(total_blocks)?;
        self.volume_uuid = volume_uuid;
        self.sb_gen = 0;
        self.tx_seq = 0;
        self.checkpoint_lsn = 0;
        self.head_lsn = 0;
        self.mounted = true;

        // Materialize initial AllocTree & SuperblockV2 (sb_gen = 1 at block 1).
        self.checkpoint_inner(dev)?;
        self.boot_mode = VfsBootMode::Formatted;
        Ok(MountReport {
            boot_mode: VfsBootMode::Formatted,
            sb_gen: self.sb_gen,
            tx_seq: self.tx_seq,
            checkpoint_lsn: self.checkpoint_lsn,
            head_lsn: self.head_lsn,
            replayed_wal_blocks: 0,
        })
    }

    fn reset_memory(&mut self) {
        self.mounted = false;
        self.boot_mode = VfsBootMode::None;
        self.volume_uuid = [0u8; 16];
        self.sb_gen = 0;
        self.tx_seq = 0;
        self.checkpoint_lsn = 0;
        self.head_lsn = 0;
        for v in &mut self.volumes {
            v.deactivate();
        }
    }

    fn recover_from_superblock(
        &mut self,
        dev: &mut impl BlockDevice,
        sb: SuperblockV2,
    ) -> Result<MountReport, StorageError> {
        self.reset_memory();
        let total = sb.total_blocks;
        let total_usize = usize::try_from(total).map_err(|_| StorageError::VolumeCorrupt)?;
        self.alloc.reset(total)?;

        // 1. Load & verify AllocTree (`sb.alloc_root_block`) streaming leaf-by-leaf (4 KiB stack).
        let mut leaf_ptrs = [ExtentPtr::EMPTY; ALLOC_ROOT_MAX_LEAVES];
        dev.read_block(sb.alloc_root_block, &mut self.blk_a)?;
        let leaf_count =
            decode_alloc_root_block(&self.blk_a, &sb.alloc_merkle_root, total, &mut leaf_ptrs)?;

        let mut leaf_buf = [AllocEntry::FREE; ALLOC_LEAF_ENTRIES];
        let mut covered = 0usize;
        for (i, ptr) in leaf_ptrs.iter().enumerate().take(leaf_count) {
            let base = (i * ALLOC_LEAF_ENTRIES) as u64;
            dev.read_block(ptr.block_addr, &mut self.blk_a)?;
            let remain = total_usize.saturating_sub(covered).min(ALLOC_LEAF_ENTRIES);
            let count = decode_alloc_leaf_block(
                &self.blk_a,
                &ptr.blake3,
                base,
                &mut leaf_buf[..remain],
            )?;
            self.alloc
                .load_checkpoint_leaf_entries(covered, &leaf_buf[..count])?;
            covered += count;
        }
        if covered != total_usize {
            return Err(StorageError::VolumeCorrupt);
        }

        // 2. Load & verify CatalogRootBlock (if non-empty).
        if sb.root_extent_block != 0 {
            self.recover_catalog_from_superblock(dev, &sb, total)?;
        }

        self.volume_uuid = sb.volume_uuid;
        self.sb_gen = sb.sb_gen;
        self.tx_seq = sb.tx_seq;
        self.checkpoint_lsn = sb.checkpoint_lsn;
        self.head_lsn = sb.checkpoint_lsn;
        self.mounted = true;

        // 3. Bounded circular WAL forward scan (`<= 64` blocks; `VFS-SPEC §4.1`).
        let replayed = self.replay_wal_tail(dev, sb.checkpoint_lsn, total)?;

        self.boot_mode = VfsBootMode::Recovered;
        Ok(MountReport {
            boot_mode: VfsBootMode::Recovered,
            sb_gen: self.sb_gen,
            tx_seq: self.tx_seq,
            checkpoint_lsn: self.checkpoint_lsn,
            head_lsn: self.head_lsn,
            replayed_wal_blocks: replayed,
        })
    }

    fn recover_catalog_from_superblock(
        &mut self,
        dev: &mut impl BlockDevice,
        sb: &SuperblockV2,
        total: u64,
    ) -> Result<(), StorageError> {
        let mut descs = [None; MAX_VFS_VOLUMES];
        dev.read_block(sb.root_extent_block, &mut self.blk_a)?;
        let (cat_tx, dom_count) =
            decode_catalog_root_block(&self.blk_a, &sb.merkle_root, total, &mut descs)?;
        if cat_tx != sb.tx_seq {
            return Err(StorageError::VolumeCorrupt);
        }
        for (slot, maybe_desc) in descs.into_iter().enumerate().take(dom_count) {
            let desc = maybe_desc.ok_or(StorageError::VolumeCorrupt)?;
            self.volumes[slot].init_in_place(desc.volume_id, desc.owner_domain, desc.live_epoch);
            if !desc.live_inode_tree.is_empty() {
                self.load_inode_tree_into_slot(dev, desc.live_inode_tree, total, slot)?;
            }
            if !desc.snap_table_block.is_empty() {
                dev.read_block(desc.snap_table_block.block_addr, &mut self.blk_a)?;
                let mut snaps = [None; MAX_SNAPSHOTS_PER_VOL];
                let sc = decode_snap_table_block(
                    &self.blk_a,
                    &desc.snap_table_block.blake3,
                    total,
                    &mut snaps,
                )?;
                for s in snaps.into_iter().take(sc).flatten() {
                    self.volumes[slot].insert_snap(s)?;
                }
            }
        }
        Ok(())
    }

    fn replay_wal_tail(
        &mut self,
        dev: &mut impl BlockDevice,
        checkpoint_lsn: u64,
        total: u64,
    ) -> Result<u32, StorageError> {
        let mut replayed = 0u32;
        for step in 0..u64::from(WAL_BLOCK_COUNT) {
            let expected_lsn = checkpoint_lsn + step;
            let phys = wal_phys_block(expected_lsn);
            dev.read_block(phys, &mut self.blk_wal)?;
            let Ok(hdr) = validate_wal_block_v2(&self.blk_wal, total) else {
                break;
            };
            if hdr.lsn != expected_lsn || hdr.base_checkpoint_lsn > checkpoint_lsn {
                break;
            }
            let expected_tx = self.tx_seq.checked_add(1).ok_or(StorageError::WalCorrupt)?;
            if hdr.tx_seq != expected_tx {
                return Err(StorageError::WalCorrupt);
            }
            let mut op_cursor = 0usize;
            for _ in 0..usize::from(hdr.op_count) {
                let op = decode_wal_block_v2_next_op(
                    &self.blk_wal,
                    hdr.payload_len,
                    total,
                    &mut op_cursor,
                )?;
                self.replay_wal_op(dev, &op)?;
            }
            self.tx_seq = hdr.tx_seq;
            self.head_lsn = expected_lsn + 1;
            replayed += 1;
        }
        Ok(replayed)
    }

    fn load_inode_tree_into_slot(
        &mut self,
        dev: &mut impl BlockDevice,
        root: ExtentPtr,
        total_blocks: u64,
        vol_slot: usize,
    ) -> Result<(), StorageError> {
        dev.read_block(root.block_addr, &mut self.blk_a)?;
        if self.blk_a[0..4] == INODE_LEAF_MAGIC {
            let mut leaf = [InodeRecordV2::default(); INODE_LEAF_MAX_ENTRIES];
            let n = decode_inode_leaf_block(&self.blk_a, &root.blake3, total_blocks, &mut leaf)?;
            for rec in &leaf[..n] {
                self.volumes[vol_slot].upsert_inode(*rec)?;
            }
            Ok(())
        } else if self.blk_a[0..4] == INODE_INT_MAGIC {
            let mut children = [InodeIntEntry::default(); INODE_INT_MAX_ENTRIES];
            let c =
                decode_inode_internal_block(&self.blk_a, &root.blake3, total_blocks, &mut children)?;
            let mut leaf = [InodeRecordV2::default(); INODE_LEAF_MAX_ENTRIES];
            for ch in &children[..c] {
                dev.read_block(ch.child_ptr.block_addr, &mut self.blk_b)?;
                let n = decode_inode_leaf_block(
                    &self.blk_b,
                    &ch.child_ptr.blake3,
                    total_blocks,
                    &mut leaf,
                )?;
                if leaf[0].file_id != ch.min_file_id {
                    return Err(StorageError::VolumeCorrupt);
                }
                for rec in &leaf[..n] {
                    self.volumes[vol_slot].upsert_inode(*rec)?;
                }
            }
            Ok(())
        } else {
            Err(StorageError::VolumeCorrupt)
        }
    }

    fn verify_inode_extents_on_disk(
        &mut self,
        dev: &mut impl BlockDevice,
        inode: &InodeRecordV2,
        mut on_block: impl FnMut(u64, u8) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        let total = self.alloc.total_blocks();
        inode.validate(total).map_err(|_| StorageError::WalCorrupt)?;
        let mut file_hasher = Hasher::new_derive_key(CTX_FILE_V2);
        file_hasher.update(&inode.file_id.0.to_le_bytes());
        file_hasher.update(&inode.byte_len.to_le_bytes());

        let blk_a = &mut self.blk_a;
        let blk_b = &mut self.blk_b;
        visit_inode_extents(dev, total, inode, true, blk_a, |dev, ptr, flag| {
            if flag == ALLOC_FLAG_DATA {
                dev.read_block(ptr.block_addr, blk_b)?;
                let digest = hash_data_block(blk_b);
                if !ct_eq_32(&digest, &ptr.blake3) {
                    return Err(StorageError::WalCorrupt);
                }
                file_hasher.update(&ptr.blake3);
            }
            on_block(ptr.block_addr, flag)
        })
        .map_err(|e| match e {
            StorageError::BlockIoError => StorageError::BlockIoError,
            _ => StorageError::WalCorrupt,
        })?;

        let computed = file_hasher.finalize();
        if !ct_eq_32(&computed, &inode.file_merkle_root) {
            return Err(StorageError::WalCorrupt);
        }
        Ok(())
    }

    fn replay_wal_op(
        &mut self,
        dev: &mut impl BlockDevice,
        op: &WalDeltaOp,
    ) -> Result<(), StorageError> {
        match *op {
            WalDeltaOp::CreateOrExpireDomain {
                volume_id,
                new_epoch,
                owner_domain,
                is_expire,
                freed_extents,
            } => self.replay_create_or_expire_domain(
                volume_id,
                new_epoch,
                owner_domain,
                is_expire,
                freed_extents,
            ),
            WalDeltaOp::UpsertFileInode {
                volume_id,
                domain_epoch,
                inode,
                freed_extents,
            } => self.replay_upsert_file_inode(dev, volume_id, domain_epoch, inode, freed_extents),
            WalDeltaOp::DeleteFileInode {
                volume_id,
                domain_epoch,
                file_id,
                freed_extents,
            } => {
                self.replay_delete_file_inode(dev, volume_id, domain_epoch, file_id, freed_extents)
            }
            WalDeltaOp::CreateSnapshot {
                volume_id,
                domain_epoch,
                snapshot,
            } => self.replay_create_snapshot(dev, volume_id, domain_epoch, snapshot),
            WalDeltaOp::RestoreSnapshot {
                volume_id,
                domain_epoch,
                snap_id,
                freed_extents,
            } => {
                self.replay_restore_snapshot(dev, volume_id, domain_epoch, snap_id, freed_extents)
            }
            WalDeltaOp::DeleteSnapshot {
                volume_id,
                domain_epoch,
                snap_id,
                freed_extents,
            } => self.replay_delete_snapshot(dev, volume_id, domain_epoch, snap_id, freed_extents),
        }
    }

    fn replay_create_or_expire_domain(
        &mut self,
        volume_id: VolumeId,
        new_epoch: Epoch,
        owner_domain: DomainId,
        is_expire: bool,
        freed_extents: FreedExtentRef,
    ) -> Result<(), StorageError> {
        if freed_extents.inline_count != 0 || !freed_extents.indirect.is_empty() {
            return Err(StorageError::WalCorrupt);
        }
        if is_expire {
            let slot = self
                .find_vol_slot(volume_id)
                .ok_or(StorageError::WalCorrupt)?;
            let owner = Self::owner_tag(slot);
            let vol = &mut self.volumes[slot];
            if vol.owner_domain() != Some(owner_domain) || Some(new_epoch) <= vol.live_epoch() {
                return Err(StorageError::WalCorrupt);
            }
            let _ = self.alloc.release_all_volume_blocks(owner);
            vol.set_live_epoch(new_epoch);
            vol.inode_count = 0;
            vol.inodes.fill(None);
            vol.snap_count = 0;
            vol.snapshots.fill(None);
        } else if let Some(slot) = self.find_vol_slot(volume_id) {
            // Epoch rebind on existing volume (`N-1`: enforce owner_domain equality!).
            let vol = &mut self.volumes[slot];
            if vol.owner_domain() != Some(owner_domain) || Some(new_epoch) < vol.live_epoch() {
                return Err(StorageError::WalCorrupt);
            }
            vol.set_live_epoch(new_epoch);
        } else {
            let free = self
                .volumes
                .iter()
                .position(|v| !v.active)
                .ok_or(StorageError::VolumeTableFull)?;
            self.volumes[free].init_in_place(volume_id, owner_domain, new_epoch);
        }
        Ok(())
    }

    fn replay_upsert_file_inode(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        domain_epoch: Epoch,
        inode: InodeRecordV2,
        freed_extents: FreedExtentRef,
    ) -> Result<(), StorageError> {
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::WalCorrupt)?;
        let owner = Self::owner_tag(slot);
        let live_epoch = self.volumes[slot].live_epoch();
        if live_epoch != Some(domain_epoch) {
            return Err(StorageError::WalCorrupt);
        }
        // Verify EVERY extent of the new inode on disk (Phase B Barrier 1 invariant!),
        // then commit all newly allocated CoW blocks (`!is_live`) into live allocator state.
        self.verify_inode_extents_on_disk(dev, &inode, |_addr, _flag| Ok(()))?;
        self.commit_new_inode_blocks(dev, &inode, owner)?;
        self.apply_freed_extents_on_replay(dev, freed_extents, owner)?;
        self.volumes[slot].upsert_inode(inode)?;
        Ok(())
    }

    fn replay_delete_file_inode(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        domain_epoch: Epoch,
        file_id: FileId,
        freed_extents: FreedExtentRef,
    ) -> Result<(), StorageError> {
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::WalCorrupt)?;
        let owner = Self::owner_tag(slot);
        let vol = &mut self.volumes[slot];
        if vol.live_epoch() != Some(domain_epoch) {
            return Err(StorageError::WalCorrupt);
        }
        if vol.remove_inode(file_id).is_none() {
            return Err(StorageError::WalCorrupt);
        }
        self.apply_freed_extents_on_replay(dev, freed_extents, owner)?;
        Ok(())
    }

    fn replay_create_snapshot(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        domain_epoch: Epoch,
        snapshot: SnapshotRecordV2,
    ) -> Result<(), StorageError> {
        let total = self.alloc.total_blocks();
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::WalCorrupt)?;
        let owner = Self::owner_tag(slot);
        if self.volumes[slot].live_epoch() != Some(domain_epoch) {
            return Err(StorageError::WalCorrupt);
        }
        // Verify snapshot's InodeTree blocks & all referenced file extents on disk,
        // commit snapshot InodeTree blocks, and retain all snapshot file extents.
        if !snapshot.inode_tree_root.is_empty() {
            let mut snap_meta_blocks = [0u64; INODE_TREE_MAX_META_BLOCKS];
            let (n_inodes, n_meta) = self.load_and_collect_inode_tree(
                dev,
                snapshot.inode_tree_root,
                total,
                &mut snap_meta_blocks,
            )?;
            if n_inodes != snapshot.file_count as usize {
                return Err(StorageError::WalCorrupt);
            }
            for &mb in &snap_meta_blocks[..n_meta] {
                self.alloc
                    .commit_new_block(mb, owner, ALLOC_FLAG_SNAPSHOT_META)?;
            }
            for i in 0..n_inodes {
                let rec = self.inode_scratch[i].ok_or(StorageError::WalCorrupt)?;
                self.verify_inode_extents_on_disk(dev, &rec, |_addr, _flag| Ok(()))?;
                self.walk_inode_blocks_and_retain(dev, &rec, owner)?;
            }
        }
        self.volumes[slot].insert_snap(snapshot)?;
        Ok(())
    }

    fn replay_restore_snapshot(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        domain_epoch: Epoch,
        snap_id: SnapshotId,
        freed_extents: FreedExtentRef,
    ) -> Result<(), StorageError> {
        let total = self.alloc.total_blocks();
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::WalCorrupt)?;
        let owner = Self::owner_tag(slot);
        let snap = {
            let vol = &self.volumes[slot];
            if vol.live_epoch() != Some(domain_epoch) {
                return Err(StorageError::WalCorrupt);
            }
            let sidx = vol.find_snap_pos(snap_id).ok_or(StorageError::WalCorrupt)?;
            vol.snapshots[sidx].ok_or(StorageError::WalCorrupt)?
        };
        let mut meta_tmp = [0u64; INODE_TREE_MAX_META_BLOCKS];
        let n_restored = if snap.inode_tree_root.is_empty() {
            self.inode_scratch.fill(None);
            0
        } else {
            self.load_and_collect_inode_tree(dev, snap.inode_tree_root, total, &mut meta_tmp)?
                .0
        };
        // Retain-before-release!
        for i in 0..n_restored {
            let rec = self.inode_scratch[i].ok_or(StorageError::WalCorrupt)?;
            self.walk_inode_blocks_and_retain(dev, &rec, owner)?;
        }
        self.apply_freed_extents_on_replay(dev, freed_extents, owner)?;
        let vol = &mut self.volumes[slot];
        vol.inodes[..n_restored].copy_from_slice(&self.inode_scratch[..n_restored]);
        vol.inodes[n_restored..].fill(None);
        vol.inode_count = n_restored;
        Ok(())
    }

    fn replay_delete_snapshot(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        domain_epoch: Epoch,
        snap_id: SnapshotId,
        freed_extents: FreedExtentRef,
    ) -> Result<(), StorageError> {
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::WalCorrupt)?;
        let owner = Self::owner_tag(slot);
        {
            let vol = &mut self.volumes[slot];
            if vol.live_epoch() != Some(domain_epoch) {
                return Err(StorageError::WalCorrupt);
            }
            if vol.remove_snap(snap_id).is_none() {
                return Err(StorageError::WalCorrupt);
            }
        }
        self.apply_freed_extents_on_replay(dev, freed_extents, owner)?;
        Ok(())
    }

    fn apply_freed_extents_on_replay(
        &mut self,
        dev: &mut impl BlockDevice,
        freed: FreedExtentRef,
        owner: u8,
    ) -> Result<(), StorageError> {
        for &addr in freed.inline_slice() {
            let _ = self.alloc.release_block(addr, owner)?;
        }
        let total = self.alloc.total_blocks();
        let mut next = freed.indirect;
        let mut addrs = [0u64; FREED_LIST_MAX_ADDRS];
        while !next.is_empty() {
            dev.read_block(next.block_addr, &mut self.blk_a)?;
            let (next_ptr, n) =
                decode_freed_list_block(&self.blk_a, &next.blake3, total, &mut addrs)?;
            self.alloc.commit_new_block(
                next.block_addr,
                ALLOC_OWNER_SHARED_META,
                ALLOC_FLAG_CHECKPOINT_META,
            )?;
            for &addr in &addrs[..n] {
                let _ = self.alloc.release_block(addr, owner)?;
            }
            next = next_ptr;
        }
        Ok(())
    }

    /// Decode an on-disk `InodeTree` into `.bss`-resident `self.inode_scratch`
    /// and collect its `1..=81` metadata block addresses into `out_meta_blocks`.
    fn load_and_collect_inode_tree(
        &mut self,
        dev: &mut impl BlockDevice,
        root: ExtentPtr,
        total_blocks: u64,
        out_meta_blocks: &mut [u64; INODE_TREE_MAX_META_BLOCKS],
    ) -> Result<(usize, usize), StorageError> {
        self.inode_scratch.fill(None);
        let mut inode_n = 0usize;
        let mut meta_n = 0usize;
        dev.read_block(root.block_addr, &mut self.blk_a)?;
        if meta_n >= out_meta_blocks.len() {
            return Err(StorageError::VolumeCorrupt);
        }
        out_meta_blocks[meta_n] = root.block_addr;
        meta_n += 1;

        if self.blk_a[0..4] == INODE_LEAF_MAGIC {
            let mut leaf = [InodeRecordV2::default(); INODE_LEAF_MAX_ENTRIES];
            let n = decode_inode_leaf_block(&self.blk_a, &root.blake3, total_blocks, &mut leaf)?;
            if n > MAX_FILES_PER_VOL {
                return Err(StorageError::FileTableFull);
            }
            for rec in &leaf[..n] {
                self.inode_scratch[inode_n] = Some(*rec);
                inode_n += 1;
            }
            Ok((inode_n, meta_n))
        } else if self.blk_a[0..4] == INODE_INT_MAGIC {
            let mut children = [InodeIntEntry::default(); INODE_INT_MAX_ENTRIES];
            let c =
                decode_inode_internal_block(&self.blk_a, &root.blake3, total_blocks, &mut children)?;
            let mut leaf = [InodeRecordV2::default(); INODE_LEAF_MAX_ENTRIES];
            for ch in &children[..c] {
                if meta_n >= out_meta_blocks.len() {
                    return Err(StorageError::VolumeCorrupt);
                }
                out_meta_blocks[meta_n] = ch.child_ptr.block_addr;
                meta_n += 1;
                dev.read_block(ch.child_ptr.block_addr, &mut self.blk_b)?;
                let n = decode_inode_leaf_block(
                    &self.blk_b,
                    &ch.child_ptr.blake3,
                    total_blocks,
                    &mut leaf,
                )?;
                if leaf[0].file_id != ch.min_file_id {
                    return Err(StorageError::VolumeCorrupt);
                }
                for rec in &leaf[..n] {
                    if inode_n >= MAX_FILES_PER_VOL {
                        return Err(StorageError::FileTableFull);
                    }
                    self.inode_scratch[inode_n] = Some(*rec);
                    inode_n += 1;
                }
            }
            Ok((inode_n, meta_n))
        } else {
            Err(StorageError::VolumeCorrupt)
        }
    }

    fn walk_inode_blocks_and_retain(
        &mut self,
        dev: &mut impl BlockDevice,
        inode: &InodeRecordV2,
        owner: u8,
    ) -> Result<(), StorageError> {
        let total = self.alloc.total_blocks();
        let alloc = &mut self.alloc;
        let blk_a = &mut self.blk_a;
        visit_inode_extents(dev, total, inode, true, blk_a, |_dev, ptr, _flag| {
            alloc.retain_block(ptr.block_addr, owner)
        })
    }

    fn collect_inode_blocks_into_freed(
        &mut self,
        dev: &mut impl BlockDevice,
        inode: &InodeRecordV2,
    ) -> Result<(), StorageError> {
        let total = self.alloc.total_blocks();
        let alloc = &mut self.alloc;
        let blk_a = &mut self.blk_a;
        let blk_b = &mut self.blk_b;
        let freed = &mut self.freed_builder;
        visit_inode_extents(dev, total, inode, true, blk_a, |dev, ptr, _flag| {
            freed.push(ptr.block_addr, alloc, dev, blk_b)
        })
    }

    // ── Checkpointing & O(1) WAL Tail Reclamation (`VFS-SPEC §3.3`) ──────────

    /// Exact number of physical blocks occupied by an inode with `ec` data extents
    /// (data extents + depth-1 / depth-2 indirect `ExtentIndexBlock`s).
    #[inline]
    const fn inode_total_blocks(ec: usize) -> usize {
        if ec <= DIRECT_EXTENTS {
            ec
        } else if ec <= LEVEL1_MAX_EXTENTS {
            ec + 1
        } else {
            ec + 1 + (ec - DIRECT_EXTENTS).div_ceil(EXTENT_IDX_MAX_PTRS)
        }
    }

    /// Exact number of overflow `FreedListBlock`s needed to record `freed_count` freed refs.
    #[inline]
    const fn freed_list_blocks_for(freed_count: usize) -> usize {
        freed_count
            .saturating_sub(WAL_INLINE_FREED_MAX)
            .div_ceil(FREED_LIST_MAX_ADDRS)
    }

    /// Exact number of metadata blocks needed to serialize an `InodeTree` of `file_count` files.
    #[inline]
    const fn inode_tree_blocks_for(file_count: usize) -> usize {
        if file_count == 0 {
            0
        } else if file_count <= INODE_LEAF_MAX_ENTRIES {
            1
        } else {
            file_count.div_ceil(INODE_LEAF_MAX_ENTRIES) + 1
        }
    }

    /// Upfront checkpoint metadata block reserve guaranteeing `checkpoint_inner` can
    /// NEVER starve for clean shadow-free blocks (`MF-1`).
    fn ckpt_meta_reserve(&self, creating_volume: bool) -> usize {
        let total = usize::try_from(self.alloc.total_blocks()).unwrap_or(MAX_BLOCKS);
        let alloc_leaves = total.div_ceil(ALLOC_LEAF_ENTRIES);
        let active_vols =
            self.volumes.iter().filter(|v| v.active).count() + usize::from(creating_volume);
        let per_vol = 2 + MAX_FILES_PER_VOL.div_ceil(INODE_LEAF_MAX_ENTRIES);
        alloc_leaves + 2 + active_vols * per_vol
    }

    fn maybe_auto_checkpoint(
        &mut self,
        dev: &mut impl BlockDevice,
        tx_blocks_needed: usize,
        creating_volume: bool,
    ) -> Result<(), StorageError> {
        let ckpt_reserve = self.ckpt_meta_reserve(creating_volume);
        let min_clean_needed = tx_blocks_needed.saturating_add(ckpt_reserve);
        let wal_used = self.head_lsn.saturating_sub(self.checkpoint_lsn);
        if wal_used >= WAL_WATERMARK {
            self.checkpoint_inner(dev)?;
        }
        if self.alloc.clean_free_blocks() < min_clean_needed {
            // Drain any already-unpinned post-checkpoint zero-fill blocks from a prior
            // zero-fill I/O fault (never touches WAL-epoch-pinned blocks!).
            if self.alloc.has_pending_zero_blocks() {
                let _ = self.alloc.zero_and_unlock_freed_blocks(dev)?;
            }
            let wal_used_now = self.head_lsn.saturating_sub(self.checkpoint_lsn);
            if self.alloc.clean_free_blocks() < min_clean_needed
                && (wal_used_now > 0 || self.alloc.has_reclaimable_blocks())
            {
                self.checkpoint_inner(dev)?;
            }
        }
        if self.alloc.clean_free_blocks() < min_clean_needed {
            return Err(StorageError::OutOfSpace);
        }
        Ok(())
    }

    /// Force an immediate `CoW` checkpoint + O(1) WAL tail reclaim + zero-fill of
    /// newly released cross-domain blocks (`VFS-SPEC §3.3`).
    pub fn checkpoint(&mut self, dev: &mut impl BlockDevice) -> Result<(u64, Digest), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        self.checkpoint_inner(dev)?;
        Ok((self.tx_seq, self.global_catalog_hint_root()))
    }

    fn global_catalog_hint_root(&self) -> Digest {
        let mut h = Hasher::new_derive_key(crate::crypto::CTX_CATALOG_V2);
        h.update(&self.tx_seq.to_le_bytes());
        for v in self.volumes.iter().filter(|v| v.active) {
            if let Some(vid) = v.volume_id() {
                h.update(&vid.get().to_le_bytes());
                h.update(&v.live_merkle_root());
            }
        }
        h.finalize()
    }

    fn checkpoint_inner(&mut self, dev: &mut impl BlockDevice) -> Result<(), StorageError> {
        // If a prior checkpoint succeeded at Flush 2 but failed during post-checkpoint
        // zero-fill I/O, drain those already-unpinned `STATE_NEEDS_ZERO` blocks first.
        if self.alloc.has_pending_zero_blocks() {
            let _ = self.alloc.zero_and_unlock_freed_blocks(dev)?;
        }

        let total = self.alloc.total_blocks();
        let alloc_leaves = usize::try_from(total)
            .map_err(|_| StorageError::VolumeCorrupt)?
            .div_ceil(ALLOC_LEAF_ENTRIES);

        // Track every newly allocated checkpoint metadata block so we can include it in
        // the new AllocTree AND cleanly abort on any Phase-A/B I/O error!
        let mut meta_blocks = [0u64; 512];
        let mut meta_owners = [0u8; 512];
        let mut meta_count = 0usize;

        let res = self.checkpoint_write_phases(
            dev,
            alloc_leaves,
            &mut meta_blocks,
            &mut meta_owners,
            &mut meta_count,
        );
        match res {
            Ok((new_sb_gen, _sb)) => {
                // Phase E (`MF-2`): SuperblockV2 Flush 2 is ALREADY durable on disk!
                // Commit the new checkpoint state in memory INFALLIBLY BEFORE zero-fill I/O!
                self.alloc.apply_checkpoint_meta_swap(
                    &meta_blocks[..meta_count],
                    &meta_owners[..meta_count],
                );
                self.alloc.advance_checkpoint_state();
                self.sb_gen = new_sb_gen;
                self.checkpoint_lsn = self.head_lsn;

                // Post-commit zero-fill-before-release: if write or flush fails here,
                // `sb_gen` and `checkpoint_lsn` stay consistent with disk and unzeroed
                // blocks remain safely quarantined in `STATE_NEEDS_ZERO`!
                let _ = self.alloc.zero_and_unlock_freed_blocks(dev)?;
                Ok(())
            }
            Err(e) => {
                // Fail-closed rollback: unstage all shadow reservations; old SuperblockV2
                // and committed state remain 100% untouched!
                self.alloc.abort_all_staged();
                Err(e)
            }
        }
    }

    fn checkpoint_write_phases(
        &mut self,
        dev: &mut impl BlockDevice,
        alloc_leaves: usize,
        meta_blocks: &mut [u64],
        meta_owners: &mut [u8],
        meta_count: &mut usize,
    ) -> Result<(u64, SuperblockV2), StorageError> {
        let total = self.alloc.total_blocks();
        let mut log = StagedMetaLog {
            blocks: meta_blocks,
            owners: meta_owners,
            count: *meta_count,
        };

        // 1. Materialize dirty CoW metadata nodes for every active volume.
        let (root_extent_block, merkle_root) =
            self.write_catalog_tree_staged(dev, &mut log)?;

        // Pre-allocate exact shadow-free blocks for AllocTreeLeafBlocks + AllocTreeRootBlock
        // BEFORE encoding them so the new AllocTree accurately records its own blocks!
        let (alloc_root_block, alloc_merkle_root) =
            self.write_alloc_tree_staged(dev, alloc_leaves, total, &mut log)?;
        *meta_count = log.count;

        // 2. Metadata Durability Barrier (Flush 1): all CoW tree & AllocTree blocks durable!
        dev.flush()?;

        // 3. Advance Alternating Superblock (`sb_gen + 1` at block `sb_gen & 1`) + Flush 2!
        let new_sb_gen = self.sb_gen.checked_add(1).ok_or(StorageError::EpochOverflow)?;
        let sb = SuperblockV2 {
            volume_uuid: self.volume_uuid,
            total_blocks: total,
            sb_gen: new_sb_gen,
            tx_seq: self.tx_seq,
            checkpoint_lsn: self.head_lsn,
            root_extent_block,
            merkle_root,
            alloc_root_block,
            alloc_merkle_root,
        };
        sb.encode(&mut self.blk_a)?;
        let target_sb_block = new_sb_gen & 1;
        dev.write_block(target_sb_block, &self.blk_a)?;
        dev.flush()?;
        Ok((new_sb_gen, sb))
    }

    fn write_catalog_tree_staged(
        &mut self,
        dev: &mut impl BlockDevice,
        log: &mut StagedMetaLog<'_>,
    ) -> Result<(u64, Digest), StorageError> {
        let placeholder_vid = VolumeId::new(1).ok_or(StorageError::InvalidVolume)?;
        let placeholder_dom = DomainId::new(1).ok_or(StorageError::InvalidVolume)?;
        let mut descs = [DomainDescriptor {
            volume_id: placeholder_vid,
            owner_domain: placeholder_dom,
            live_epoch: Epoch::INITIAL,
            live_inode_tree: ExtentPtr::EMPTY,
            snap_table_block: ExtentPtr::EMPTY,
            domain_merkle_root: ZERO_DIGEST,
        }; MAX_VFS_VOLUMES];
        let mut desc_count = 0usize;

        for vol_slot in 0..MAX_VFS_VOLUMES {
            let vol = &self.volumes[vol_slot];
            if !vol.active {
                continue;
            }
            let owner = Self::owner_tag(vol_slot);
            let vol_id = vol.volume_id().ok_or(StorageError::VolumeCorrupt)?;
            let owner_dom = vol.owner_domain().ok_or(StorageError::VolumeCorrupt)?;
            let live_ep = vol.live_epoch().ok_or(StorageError::VolumeCorrupt)?;
            let inode_count = vol.inode_count;
            let snap_count = vol.snap_count;

            let live_inode_tree = if inode_count == 0 {
                ExtentPtr::EMPTY
            } else {
                write_inode_tree_staged(
                    &mut self.alloc,
                    &mut self.blk_a,
                    dev,
                    &vol.inodes[..inode_count],
                    owner,
                    log,
                )?
            };

            let snap_table_block = if snap_count == 0 {
                ExtentPtr::EMPTY
            } else {
                let mut snaps_copy = [SnapshotRecordV2::default(); MAX_SNAPSHOTS_PER_VOL];
                for (i, dst) in snaps_copy.iter_mut().enumerate().take(snap_count) {
                    *dst = vol.snapshots[i].ok_or(StorageError::VolumeCorrupt)?;
                }
                let blk = self.alloc.stage_alloc()?;
                log.push(blk, owner)?;
                let digest = encode_snap_table_block(&snaps_copy[..snap_count], &mut self.blk_a)?;
                dev.write_block(blk, &self.blk_a)?;
                ExtentPtr {
                    block_addr: blk,
                    blake3: digest,
                }
            };

            let domain_merkle_root = DomainDescriptor::compute_domain_merkle_root(
                vol_id,
                owner_dom,
                live_ep,
                live_inode_tree,
                snap_table_block,
            );
            descs[desc_count] = DomainDescriptor {
                volume_id: vol_id,
                owner_domain: owner_dom,
                live_epoch: live_ep,
                live_inode_tree,
                snap_table_block,
                domain_merkle_root,
            };
            desc_count += 1;
        }

        if desc_count == 0 {
            Ok((0u64, ZERO_DIGEST))
        } else {
            let blk = self.alloc.stage_alloc()?;
            log.push(blk, ALLOC_OWNER_SHARED_META)?;
            let digest =
                encode_catalog_root_block(self.tx_seq, &descs[..desc_count], &mut self.blk_a)?;
            dev.write_block(blk, &self.blk_a)?;
            Ok((blk, digest))
        }
    }

    fn write_alloc_tree_staged(
        &mut self,
        dev: &mut impl BlockDevice,
        alloc_leaves: usize,
        total: u64,
        log: &mut StagedMetaLog<'_>,
    ) -> Result<(u64, Digest), StorageError> {
        if alloc_leaves > ALLOC_ROOT_MAX_LEAVES {
            return Err(StorageError::OutOfSpace);
        }
        let total_usize = usize::try_from(total).map_err(|_| StorageError::VolumeCorrupt)?;
        let mut leaf_addrs = [0u64; ALLOC_ROOT_MAX_LEAVES];
        for slot in leaf_addrs.iter_mut().take(alloc_leaves) {
            let blk = self.alloc.stage_alloc()?;
            log.push(blk, ALLOC_OWNER_SHARED_META)?;
            *slot = blk;
        }
        let alloc_root_block = self.alloc.stage_alloc()?;
        log.push(alloc_root_block, ALLOC_OWNER_SHARED_META)?;

        let mut leaf_ptrs = [ExtentPtr::EMPTY; ALLOC_ROOT_MAX_LEAVES];
        let mut leaf_entries = [AllocEntry::FREE; ALLOC_LEAF_ENTRIES];
        for (leaf_idx, &leaf_addr) in leaf_addrs.iter().enumerate().take(alloc_leaves) {
            let base = leaf_idx * ALLOC_LEAF_ENTRIES;
            let len = (total_usize - base).min(ALLOC_LEAF_ENTRIES);
            for (i, dst) in leaf_entries.iter_mut().enumerate().take(len) {
                *dst = self.alloc.staged_checkpoint_entry(
                    base + i,
                    &log.blocks[..log.count],
                    &log.owners[..log.count],
                );
            }
            let digest =
                encode_alloc_leaf_block(base as u64, &leaf_entries[..len], &mut self.blk_a)?;
            dev.write_block(leaf_addr, &self.blk_a)?;
            leaf_ptrs[leaf_idx] = ExtentPtr {
                block_addr: leaf_addr,
                blake3: digest,
            };
        }
        let alloc_merkle_root =
            encode_alloc_root_block(total, &leaf_ptrs[..alloc_leaves], &mut self.blk_a)?;
        dev.write_block(alloc_root_block, &self.blk_a)?;
        Ok((alloc_root_block, alloc_merkle_root))
    }

    /// Strict Phases B–D WAL commit helper (Barrier 1 Flush -> Write `WalBlockV2` -> Barrier 2 Flush).
    fn commit_wal_phases_b_to_d(
        &mut self,
        dev: &mut impl BlockDevice,
        has_phase_a_writes: bool,
        op: &WalDeltaOp,
    ) -> Result<u64, StorageError> {
        if has_phase_a_writes {
            dev.flush()?; // Phase B: Barrier 1 (CoW extents durable before WAL pointer!)
        }
        let next_tx = self.tx_seq.checked_add(1).ok_or(StorageError::WalFull)?;
        encode_wal_block_v2(
            self.head_lsn,
            next_tx,
            self.checkpoint_lsn,
            core::slice::from_ref(op),
            &mut self.blk_a,
        )?;
        dev.write_block(wal_phys_block(self.head_lsn), &self.blk_a)?; // Phase C
        dev.flush()?; // Phase D: Barrier 2 (Transaction atomically durable!)
        Ok(next_tx)
    }

    // ── Volume Administration Operations ─────────────────────────────────────

    /// Create a new isolated persistent volume (`1..=28`) durably via WAL Phases C–E.
    pub fn create_volume(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        owner_domain: DomainId,
        initial_epoch: Epoch,
    ) -> Result<(u64, Digest), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        if self.find_vol_slot(volume_id).is_some() {
            return Err(StorageError::DuplicateVolume);
        }
        let free_slot = self
            .volumes
            .iter()
            .position(|v| !v.active)
            .ok_or(StorageError::VolumeTableFull)?;
        self.maybe_auto_checkpoint(dev, 0, true)?;

        let op = WalDeltaOp::CreateOrExpireDomain {
            volume_id,
            new_epoch: initial_epoch,
            owner_domain,
            is_expire: false,
            freed_extents: FreedExtentRef::EMPTY,
        };
        let next_tx = self.commit_wal_phases_b_to_d(dev, false, &op)?;
        self.volumes[free_slot].init_in_place(volume_id, owner_domain, initial_epoch);
        self.tx_seq = next_tx;
        self.head_lsn += 1;
        Ok((self.tx_seq, empty_root()))
    }

    /// Advance a volume's live epoch without wiping files (`RebindDomainEpoch`).
    pub fn rebind_volume_epoch(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        new_epoch: Epoch,
    ) -> Result<(u64, Digest), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        let (owner_domain, cur_epoch) = {
            let v = &self.volumes[slot];
            (
                v.owner_domain().ok_or(StorageError::VolumeCorrupt)?,
                v.live_epoch().ok_or(StorageError::VolumeCorrupt)?,
            )
        };
        if new_epoch < cur_epoch {
            return Err(StorageError::EpochRegression);
        }
        self.maybe_auto_checkpoint(dev, 0, false)?;
        let op = WalDeltaOp::CreateOrExpireDomain {
            volume_id,
            new_epoch,
            owner_domain,
            is_expire: false,
            freed_extents: FreedExtentRef::EMPTY,
        };
        let next_tx = self.commit_wal_phases_b_to_d(dev, false, &op)?;
        let vol = &mut self.volumes[slot];
        vol.set_live_epoch(new_epoch);
        let root = vol.live_merkle_root();
        self.tx_seq = next_tx;
        self.head_lsn += 1;
        Ok((self.tx_seq, root))
    }

    /// Bulk-expire a volume with ZERO Phase-A block allocations (`MF-3`): release all
    /// live files, indirect trees, and snapshots in `ShadowAllocator`, advance
    /// `live_epoch`, and immediately checkpoint + zero-fill (`[0u8; 4096]`) + `Flush`
    /// every freed block on disk!
    pub fn expire_volume(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
    ) -> Result<(u64, Epoch, Digest), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        let owner = Self::owner_tag(slot);
        let (owner_domain, new_epoch) = {
            let v = &self.volumes[slot];
            (
                v.owner_domain().ok_or(StorageError::VolumeCorrupt)?,
                v.live_epoch()
                    .ok_or(StorageError::VolumeCorrupt)?
                    .checked_next()
                    .ok_or(StorageError::EpochOverflow)?,
            )
        };
        self.maybe_auto_checkpoint(dev, 0, false)?;

        let op = WalDeltaOp::CreateOrExpireDomain {
            volume_id,
            new_epoch,
            owner_domain,
            is_expire: true,
            freed_extents: FreedExtentRef::EMPTY,
        };
        let next_tx = self.commit_wal_phases_b_to_d(dev, false, &op)?;

        // Phase E: zero-allocation bulk release of all live volume blocks!
        let _ = self.alloc.release_all_volume_blocks(owner);
        let vol = &mut self.volumes[slot];
        vol.set_live_epoch(new_epoch);
        vol.inode_count = 0;
        vol.inodes.fill(None);
        vol.snap_count = 0;
        vol.snapshots.fill(None);
        self.tx_seq = next_tx;
        self.head_lsn += 1;

        // Immediately checkpoint + zero-fill every expired block on stable storage!
        self.checkpoint_inner(dev)?;
        Ok((self.tx_seq, new_epoch, empty_root()))
    }

    fn release_freed_extents_committed(
        &mut self,
        dev: &mut impl BlockDevice,
        freed: FreedExtentRef,
        owner: u8,
    ) -> Result<(), StorageError> {
        for &addr in freed.inline_slice() {
            let _ = self.alloc.release_block(addr, owner)?;
        }
        let total = self.alloc.total_blocks();
        let mut next = freed.indirect;
        let mut addrs = [0u64; FREED_LIST_MAX_ADDRS];
        while !next.is_empty() {
            dev.read_block(next.block_addr, &mut self.blk_a)?;
            let (next_ptr, n) =
                decode_freed_list_block(&self.blk_a, &next.blake3, total, &mut addrs)?;
            for &addr in &addrs[..n] {
                let _ = self.alloc.release_block(addr, owner)?;
            }
            next = next_ptr;
        }
        Ok(())
    }

    // ── File Read / Stat / Write / Delete Operations ─────────────────────────

    /// Query file metadata (`StatFile`).
    pub fn stat_file(
        &self,
        volume_id: VolumeId,
        file_id: FileId,
    ) -> Result<VfsFileStat, StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        let inode = self.volumes[slot]
            .get_inode(file_id)
            .ok_or(StorageError::FileNotFound)?;
        Ok(VfsFileStat {
            file_id: inode.file_id,
            byte_len: inode.byte_len,
            extent_count: inode.extent_count,
            flags: inode.flags,
            file_merkle_root: inode.file_merkle_root,
        })
    }

    /// Query volume live Merkle root and `tx_seq`.
    pub fn merkle_root(&self, volume_id: VolumeId) -> Result<(u64, Digest), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        Ok((
            self.tx_seq,
            self.volumes[slot].live_merkle_root(),
        ))
    }

    /// Generate cryptographic Merkle inclusion proof for `file_id` (`ProveFile`).
    pub fn prove_file(
        &self,
        volume_id: VolumeId,
        file_id: FileId,
    ) -> Result<(InodeRecordV2, Digest, MerkleProof), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        self.volumes[slot].build_file_proof(file_id)
    }

    /// Read `[offset .. offset + max_len)` of a live file, cryptographically
    /// verifying every touched 4 `KiB` `CoW` block against its `ExtentPtr` BLAKE3 digest.
    pub fn read_file_range(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        file_id: FileId,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(u64, u64, usize), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        if out.is_empty() || out.len() > VFS_MAX_INLINE_DATA {
            return Err(StorageError::InvalidArgument);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        let inode = *self.volumes[slot]
            .get_inode(file_id)
            .ok_or(StorageError::FileNotFound)?;
        let copied = self.read_inode_range(dev, &inode, offset, out)?;
        Ok((self.tx_seq, inode.byte_len, copied))
    }

    /// Read `[offset .. offset + max_len)` of a file inside an immutable `CoW` snapshot.
    pub fn read_snapshot_range(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        snap_id: SnapshotId,
        file_id: FileId,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(u64, u64, usize), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        if out.is_empty() || out.len() > VFS_MAX_INLINE_DATA {
            return Err(StorageError::InvalidArgument);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        let snap = {
            let vol = &self.volumes[slot];
            let sidx = vol
                .find_snap_pos(snap_id)
                .ok_or(StorageError::SnapshotNotFound)?;
            vol.snapshots[sidx].ok_or(StorageError::VolumeCorrupt)?
        };
        if snap.inode_tree_root.is_empty() {
            return Err(StorageError::FileNotFound);
        }
        let total = self.alloc.total_blocks();
        let mut meta_tmp = [0u64; INODE_TREE_MAX_META_BLOCKS];
        let (n, _) =
            self.load_and_collect_inode_tree(dev, snap.inode_tree_root, total, &mut meta_tmp)?;
        let inode = self
            .inode_scratch
            .iter()
            .take(n)
            .flatten()
            .find(|r| r.file_id == file_id)
            .copied()
            .ok_or(StorageError::FileNotFound)?;
        let copied = self.read_inode_range(dev, &inode, offset, out)?;
        Ok((self.tx_seq, inode.byte_len, copied))
    }

    fn read_inode_range(
        &mut self,
        dev: &mut impl BlockDevice,
        inode: &InodeRecordV2,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, StorageError> {
        if offset >= inode.byte_len {
            return Ok(0);
        }
        let avail = usize::try_from((inode.byte_len - offset).min(out.len() as u64))
            .map_err(|_| StorageError::InvalidArgument)?;
        let mut done = 0usize;
        while done < avail {
            let pos = offset + (done as u64);
            let ext_idx = usize::try_from(pos / (BLK_BLOCK_SIZE as u64))
                .map_err(|_| StorageError::FileTooLarge)?;
            let in_blk = usize::try_from(pos % (BLK_BLOCK_SIZE as u64))
                .map_err(|_| StorageError::InvalidArgument)?;
            let take = (BLK_BLOCK_SIZE - in_blk).min(avail - done);
            let ptr = self.lookup_inode_extent_ptr(dev, inode, ext_idx)?;
            dev.read_block(ptr.block_addr, &mut self.blk_b)?;
            let digest = hash_data_block(&self.blk_b);
            if !ct_eq_32(&digest, &ptr.blake3) {
                return Err(StorageError::IntegrityError);
            }
            out[done..done + take].copy_from_slice(&self.blk_b[in_blk..in_blk + take]);
            done += take;
        }
        Ok(avail)
    }

    fn lookup_inode_extent_ptr(
        &mut self,
        dev: &mut impl BlockDevice,
        inode: &InodeRecordV2,
        ext_idx: usize,
    ) -> Result<ExtentPtr, StorageError> {
        if ext_idx >= inode.extent_count as usize {
            return Err(StorageError::VolumeCorrupt);
        }
        if ext_idx < DIRECT_EXTENTS {
            return Ok(inode.direct_extents[ext_idx]);
        }
        let total = self.alloc.total_blocks();
        let rel = ext_idx - DIRECT_EXTENTS;
        if inode.indirect_depth() == 1 {
            dev.read_block(inode.indirect_root.block_addr, &mut self.blk_a)?;
            let mut l1 = [ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS];
            let n = decode_extent_index_block(
                &self.blk_a,
                &inode.indirect_root.blake3,
                1,
                total,
                &mut l1,
            )?;
            if rel >= n {
                return Err(StorageError::VolumeCorrupt);
            }
            Ok(l1[rel])
        } else {
            dev.read_block(inode.indirect_root.block_addr, &mut self.blk_a)?;
            let mut l2 = [ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS];
            let l2_n = decode_extent_index_block(
                &self.blk_a,
                &inode.indirect_root.blake3,
                2,
                total,
                &mut l2,
            )?;
            let g = rel / EXTENT_IDX_MAX_PTRS;
            let s = rel % EXTENT_IDX_MAX_PTRS;
            if g >= l2_n {
                return Err(StorageError::VolumeCorrupt);
            }
            dev.read_block(l2[g].block_addr, &mut self.blk_a)?;
            let mut l1 = [ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS];
            let l1_n = decode_extent_index_block(&self.blk_a, &l2[g].blake3, 1, total, &mut l1)?;
            if s >= l1_n {
                return Err(StorageError::VolumeCorrupt);
            }
            Ok(l1[s])
        }
    }

    /// Strict 4-phase `CoW` write/overwrite `[offset .. offset + data.len())` (`WriteFileRange`).
    pub fn write_file_range(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        file_id: FileId,
        offset: u64,
        flags: u32,
        data: &[u8],
    ) -> Result<(u64, Digest), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        if (flags & !VFS_WRITE_FLAGS_KNOWN) != 0 || data.len() > VFS_MAX_INLINE_DATA {
            return Err(StorageError::InvalidArgument);
        }
        let end_offset = offset
            .checked_add(data.len() as u64)
            .ok_or(StorageError::InvalidArgument)?;
        if end_offset > MAX_FILE_BYTES {
            return Err(StorageError::FileTooLarge);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        let owner = Self::owner_tag(slot);
        let (domain_epoch, old_inode) = {
            let vol = &self.volumes[slot];
            let ep = vol.live_epoch().ok_or(StorageError::VolumeCorrupt)?;
            if let Some(rec) = vol.get_inode(file_id) {
                (ep, Some(*rec))
            } else {
                if vol.inode_count >= MAX_FILES_PER_VOL {
                    return Err(StorageError::FileTableFull);
                }
                (ep, None)
            }
        };

        let old_byte_len = old_inode.map_or(0, |r| r.byte_len);
        let new_byte_len = if (flags & VFS_WRITE_TRUNCATE) != 0 {
            end_offset
        } else {
            old_byte_len.max(end_offset)
        };
        let old_ec = old_inode.map_or(0, |r| r.extent_count as usize);
        let new_ec = usize::try_from(new_byte_len.div_ceil(BLK_BLOCK_SIZE as u64))
            .map_err(|_| StorageError::FileTooLarge)?;
        if new_ec > MAX_FILE_EXTENTS {
            return Err(StorageError::FileTooLarge);
        }

        let ctx = WritePhaseACtx {
            file_id,
            old_inode,
            offset,
            data,
            new_byte_len,
            old_ec,
            new_ec,
        };
        let bounds = WriteRewriteBounds::compute(&ctx)?;
        let tx_blocks_needed = Self::estimate_write_tx_blocks(&ctx, bounds, flags);
        self.maybe_auto_checkpoint(dev, tx_blocks_needed, false)?;

        // Phase A: Stage & write all new CoW data extents, indirect ExtentIndexBlocks,
        // and any overflow FreedListBlocks (committed in-memory state UNTOUCHED!).
        let mut staged_any = false;
        self.freed_builder.reset();

        let stage_res = self.stage_write_file_phase_a(dev, &ctx, bounds, &mut staged_any);
        let (new_inode, freed_ref, next_tx) = match stage_res {
            Ok((inode, fref)) => {
                let op = WalDeltaOp::UpsertFileInode {
                    volume_id,
                    domain_epoch,
                    inode,
                    freed_extents: fref,
                };
                let has_phase_a = staged_any || !self.freed_builder.meta_blocks().is_empty();
                match self.commit_wal_phases_b_to_d(dev, has_phase_a, &op) {
                    Ok(tx) => (inode, fref, tx),
                    Err(e) => {
                        self.alloc.abort_all_staged();
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                self.alloc.abort_all_staged();
                return Err(e);
            }
        };

        // Phase E: Infallible in-memory commit after Phase D Flush succeeded!
        self.commit_new_inode_blocks(dev, &new_inode, owner)?;
        for i in 0..self.freed_builder.meta_blocks_count {
            let mb = self.freed_builder.meta_blocks[i];
            self.alloc
                .commit_new_block(mb, ALLOC_OWNER_SHARED_META, ALLOC_FLAG_CHECKPOINT_META)?;
        }
        self.release_freed_extents_committed(dev, freed_ref, owner)?;
        let vol = &mut self.volumes[slot];
        vol.upsert_inode(new_inode)?;
        let root = vol.live_merkle_root();
        self.tx_seq = next_tx;
        self.head_lsn += 1;
        Ok((self.tx_seq, root))
    }

    fn estimate_write_tx_blocks(
        ctx: &WritePhaseACtx<'_>,
        bounds: WriteRewriteBounds,
        flags: u32,
    ) -> usize {
        let write_span = bounds.end_written.saturating_sub(bounds.first_written);
        let gap_exts = ctx.new_ec.saturating_sub(ctx.old_ec);
        let max_data_blocks =
            (write_span + gap_exts + usize::from(bounds.trunc_tail.is_some())).min(ctx.new_ec);
        let new_ind_blocks = if ctx.new_ec <= DIRECT_EXTENTS {
            0
        } else if ctx.new_ec <= LEVEL1_MAX_EXTENTS {
            1
        } else {
            let new_l2_len = (ctx.new_ec - DIRECT_EXTENTS).div_ceil(EXTENT_IDX_MAX_PTRS);
            let max_touched_l1 = (write_span.div_ceil(EXTENT_IDX_MAX_PTRS)
                + 1
                + gap_exts.div_ceil(EXTENT_IDX_MAX_PTRS)
                + 1
                + usize::from(bounds.trunc_tail.is_some()))
            .min(new_l2_len);
            1 + max_touched_l1
        };
        let old_ind_blocks = Self::inode_total_blocks(ctx.old_ec).saturating_sub(ctx.old_ec);
        let max_freed = if (flags & VFS_WRITE_TRUNCATE) != 0 && ctx.new_ec < ctx.old_ec {
            Self::inode_total_blocks(ctx.old_ec)
        } else {
            max_data_blocks.min(ctx.old_ec) + old_ind_blocks
        };
        max_data_blocks + new_ind_blocks + Self::freed_list_blocks_for(max_freed)
    }

    /// Walk `inode`'s direct and indirect extent pointers and commit every newly
    /// written (`!is_live`) `CoW` block into `self.alloc` (`refcount = 1`).
    fn commit_new_inode_blocks(
        &mut self,
        dev: &mut impl BlockDevice,
        inode: &InodeRecordV2,
        owner: u8,
    ) -> Result<(), StorageError> {
        let total = self.alloc.total_blocks();
        let alloc = &mut self.alloc;
        let blk_a = &mut self.blk_a;
        visit_inode_extents(dev, total, inode, true, blk_a, |_dev, ptr, flag| {
            if !alloc.is_live(ptr.block_addr) {
                alloc.commit_new_block(ptr.block_addr, owner, flag)?;
            }
            Ok(())
        })
    }

    fn stage_write_file_phase_a(
        &mut self,
        dev: &mut impl BlockDevice,
        ctx: &WritePhaseACtx<'_>,
        bounds: WriteRewriteBounds,
        staged_any: &mut bool,
    ) -> Result<(InodeRecordV2, FreedExtentRef), StorageError> {
        let total = self.alloc.total_blocks();
        let mut direct = ctx
            .old_inode
            .map_or([ExtentPtr::EMPTY; DIRECT_EXTENTS], |r| r.direct_extents);
        let old_depth = ctx.old_inode.map_or(0u8, |r| r.indirect_depth());
        let new_depth = if ctx.new_ec <= DIRECT_EXTENTS {
            0u8
        } else if ctx.new_ec <= LEVEL1_MAX_EXTENTS {
            1u8
        } else {
            2u8
        };

        // First update direct extents `0..DIRECT_EXTENTS`.
        for (e, dir_slot) in direct.iter_mut().enumerate().take(DIRECT_EXTENTS) {
            if e >= ctx.new_ec {
                if !dir_slot.is_empty() {
                    self.freed_builder.push(
                        dir_slot.block_addr,
                        &mut self.alloc,
                        dev,
                        &mut self.blk_b,
                    )?;
                    *dir_slot = ExtentPtr::EMPTY;
                }
            } else if bounds.needs_rewrite(e, ctx.old_ec) {
                let old_ptr = if e < ctx.old_ec { Some(*dir_slot) } else { None };
                let new_ptr = self.write_cow_data_extent(dev, e, old_ptr, ctx, staged_any)?;
                if let Some(op) = old_ptr {
                    self.freed_builder.push(
                        op.block_addr,
                        &mut self.alloc,
                        dev,
                        &mut self.blk_b,
                    )?;
                }
                *dir_slot = new_ptr;
            }
        }

        // Handle indirect extent tree transitions (0/1/2 -> 0/1/2).
        let new_ind_root = if new_depth == 0 {
            if let Some(ref old_rec) = ctx.old_inode
                && old_depth > 0
            {
                let alloc = &mut self.alloc;
                let blk_a = &mut self.blk_a;
                let blk_b = &mut self.blk_b;
                let freed = &mut self.freed_builder;
                visit_inode_extents(dev, total, old_rec, false, blk_a, |dev, ptr, _flag| {
                    freed.push(ptr.block_addr, alloc, dev, blk_b)
                })?;
            }
            ExtentPtr::EMPTY
        } else if new_depth == 1 {
            self.stage_indirect_depth1(dev, ctx, bounds, staged_any)?
        } else {
            self.stage_indirect_depth2(dev, ctx, bounds, staged_any)?
        };

        // Compute canonical `CTX_FILE_V2` `file_merkle_root` over all extent digests.
        let extent_count = u32::try_from(ctx.new_ec).map_err(|_| StorageError::FileTooLarge)?;
        let mut new_inode = InodeRecordV2 {
            file_id: ctx.file_id,
            byte_len: ctx.new_byte_len,
            extent_count,
            flags: 0,
            direct_extents: direct,
            indirect_root: new_ind_root,
            file_merkle_root: ZERO_DIGEST,
        };
        new_inode.file_merkle_root = self.compute_file_merkle_root(dev, &new_inode)?;
        let freed_ref = self
            .freed_builder
            .finish(&mut self.alloc, dev, &mut self.blk_b)?;
        Ok((new_inode, freed_ref))
    }

    fn stage_indirect_depth1(
        &mut self,
        dev: &mut impl BlockDevice,
        ctx: &WritePhaseACtx<'_>,
        bounds: WriteRewriteBounds,
        staged_any: &mut bool,
    ) -> Result<ExtentPtr, StorageError> {
        let total = self.alloc.total_blocks();
        let old_depth = ctx.old_inode.map_or(0u8, |r| r.indirect_depth());
        let old_ind_root = ctx.old_inode.map_or(ExtentPtr::EMPTY, |r| r.indirect_root);
        let new_l1_len = ctx.new_ec - DIRECT_EXTENTS;
        let mut l1 = [ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS];
        let mut l1_dirty = old_depth != 1;

        let old_l1_len = if old_depth == 1 {
            dev.read_block(old_ind_root.block_addr, &mut self.blk_a)?;
            decode_extent_index_block(&self.blk_a, &old_ind_root.blake3, 1, total, &mut l1)?
        } else if old_depth == 2 {
            self.demote_depth2_to_depth1_l1(dev, old_ind_root, total, &mut l1)?
        } else {
            0
        };

        if new_l1_len != old_l1_len {
            l1_dirty = true;
        }
        for slot in l1.iter_mut().take(old_l1_len).skip(new_l1_len) {
            self.freed_builder
                .push(slot.block_addr, &mut self.alloc, dev, &mut self.blk_b)?;
            *slot = ExtentPtr::EMPTY;
        }
        for (i, slot) in l1.iter_mut().enumerate().take(new_l1_len) {
            let ext_idx = DIRECT_EXTENTS + i;
            if bounds.needs_rewrite(ext_idx, ctx.old_ec) {
                let old_ptr = if i < old_l1_len { Some(*slot) } else { None };
                let new_ptr = self.write_cow_data_extent(dev, ext_idx, old_ptr, ctx, staged_any)?;
                if let Some(op) = old_ptr {
                    self.freed_builder.push(
                        op.block_addr,
                        &mut self.alloc,
                        dev,
                        &mut self.blk_b,
                    )?;
                }
                *slot = new_ptr;
                l1_dirty = true;
            }
        }
        if l1_dirty {
            if old_depth == 1 {
                self.freed_builder.push(
                    old_ind_root.block_addr,
                    &mut self.alloc,
                    dev,
                    &mut self.blk_b,
                )?;
            }
            let blk = self.alloc.stage_alloc()?;
            *staged_any = true;
            let digest = encode_extent_index_block(1, &l1[..new_l1_len], &mut self.blk_a)?;
            dev.write_block(blk, &self.blk_a)?;
            Ok(ExtentPtr {
                block_addr: blk,
                blake3: digest,
            })
        } else {
            Ok(old_ind_root)
        }
    }

    fn demote_depth2_to_depth1_l1(
        &mut self,
        dev: &mut impl BlockDevice,
        old_ind_root: ExtentPtr,
        total: u64,
        l1: &mut [ExtentPtr; EXTENT_IDX_MAX_PTRS],
    ) -> Result<usize, StorageError> {
        dev.read_block(old_ind_root.block_addr, &mut self.blk_a)?;
        let mut l2 = [ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS];
        let l2_n =
            decode_extent_index_block(&self.blk_a, &old_ind_root.blake3, 2, total, &mut l2)?;
        dev.read_block(l2[0].block_addr, &mut self.blk_a)?;
        let old_l1_len =
            decode_extent_index_block(&self.blk_a, &l2[0].blake3, 1, total, l1)?;
        self.freed_builder
            .push(l2[0].block_addr, &mut self.alloc, dev, &mut self.blk_b)?;
        let mut extra_l1 = [ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS];
        for l1_root in &l2[1..l2_n] {
            dev.read_block(l1_root.block_addr, &mut self.blk_a)?;
            let en = decode_extent_index_block(
                &self.blk_a,
                &l1_root.blake3,
                1,
                total,
                &mut extra_l1,
            )?;
            for ptr in &extra_l1[..en] {
                self.freed_builder
                    .push(ptr.block_addr, &mut self.alloc, dev, &mut self.blk_b)?;
            }
            self.freed_builder
                .push(l1_root.block_addr, &mut self.alloc, dev, &mut self.blk_b)?;
        }
        self.freed_builder.push(
            old_ind_root.block_addr,
            &mut self.alloc,
            dev,
            &mut self.blk_b,
        )?;
        Ok(old_l1_len)
    }

    fn stage_indirect_depth2(
        &mut self,
        dev: &mut impl BlockDevice,
        ctx: &WritePhaseACtx<'_>,
        bounds: WriteRewriteBounds,
        staged_any: &mut bool,
    ) -> Result<ExtentPtr, StorageError> {
        let total = self.alloc.total_blocks();
        let old_depth = ctx.old_inode.map_or(0u8, |r| r.indirect_depth());
        let old_ind_root = ctx.old_inode.map_or(ExtentPtr::EMPTY, |r| r.indirect_root);
        let new_ind_total = ctx.new_ec - DIRECT_EXTENTS;
        let new_l2_len = new_ind_total.div_ceil(EXTENT_IDX_MAX_PTRS);
        let mut l2 = [ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS];
        let mut old_l2_len = 0usize;
        let mut l2_dirty = old_depth != 2;

        if old_depth == 2 {
            dev.read_block(old_ind_root.block_addr, &mut self.blk_a)?;
            old_l2_len =
                decode_extent_index_block(&self.blk_a, &old_ind_root.blake3, 2, total, &mut l2)?;
        } else if old_depth == 1 {
            l2[0] = old_ind_root;
            old_l2_len = 1;
        }

        if new_l2_len != old_l2_len {
            l2_dirty = true;
        }
        // Free truncated trailing L1 groups.
        for l2_slot in l2.iter_mut().take(old_l2_len).skip(new_l2_len) {
            dev.read_block(l2_slot.block_addr, &mut self.blk_a)?;
            let mut l1 = [ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS];
            let l1_n = decode_extent_index_block(&self.blk_a, &l2_slot.blake3, 1, total, &mut l1)?;
            for ptr in &l1[..l1_n] {
                self.freed_builder
                    .push(ptr.block_addr, &mut self.alloc, dev, &mut self.blk_b)?;
            }
            self.freed_builder
                .push(l2_slot.block_addr, &mut self.alloc, dev, &mut self.blk_b)?;
            *l2_slot = ExtentPtr::EMPTY;
        }

        for (g, l2_slot) in l2.iter_mut().enumerate().take(new_l2_len) {
            if self.stage_depth2_group(dev, ctx, bounds, (g, old_l2_len), l2_slot, staged_any)? {
                l2_dirty = true;
            }
        }

        if l2_dirty {
            if old_depth == 2 {
                self.freed_builder.push(
                    old_ind_root.block_addr,
                    &mut self.alloc,
                    dev,
                    &mut self.blk_b,
                )?;
            }
            let l2_blk = self.alloc.stage_alloc()?;
            *staged_any = true;
            let l2_digest = encode_extent_index_block(2, &l2[..new_l2_len], &mut self.blk_a)?;
            dev.write_block(l2_blk, &self.blk_a)?;
            Ok(ExtentPtr {
                block_addr: l2_blk,
                blake3: l2_digest,
            })
        } else {
            Ok(old_ind_root)
        }
    }

    fn stage_depth2_group(
        &mut self,
        dev: &mut impl BlockDevice,
        ctx: &WritePhaseACtx<'_>,
        bounds: WriteRewriteBounds,
        group_info: (usize, usize),
        l2_slot: &mut ExtentPtr,
        staged_any: &mut bool,
    ) -> Result<bool, StorageError> {
        let (g, old_l2_len) = group_info;
        let total = self.alloc.total_blocks();
        let new_ind_total = ctx.new_ec - DIRECT_EXTENTS;
        let g_start_ext = DIRECT_EXTENTS + g * EXTENT_IDX_MAX_PTRS;
        let g_new_len = (new_ind_total - g * EXTENT_IDX_MAX_PTRS).min(EXTENT_IDX_MAX_PTRS);
        let g_old_len = if g < old_l2_len {
            ctx.old_ec
                .saturating_sub(g_start_ext)
                .min(EXTENT_IDX_MAX_PTRS)
        } else {
            0
        };
        let group_touched = g >= old_l2_len
            || g_new_len != g_old_len
            || (0..g_new_len).any(|s| bounds.needs_rewrite(g_start_ext + s, ctx.old_ec));
        if !group_touched {
            return Ok(false);
        }
        let mut l1 = [ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS];
        if g < old_l2_len {
            dev.read_block(l2_slot.block_addr, &mut self.blk_a)?;
            let dec_n =
                decode_extent_index_block(&self.blk_a, &l2_slot.blake3, 1, total, &mut l1)?;
            if dec_n != g_old_len {
                return Err(StorageError::VolumeCorrupt);
            }
            self.freed_builder
                .push(l2_slot.block_addr, &mut self.alloc, dev, &mut self.blk_b)?;
        }
        for l1_slot in l1.iter_mut().take(g_old_len).skip(g_new_len) {
            self.freed_builder
                .push(l1_slot.block_addr, &mut self.alloc, dev, &mut self.blk_b)?;
            *l1_slot = ExtentPtr::EMPTY;
        }
        for (s, l1_slot) in l1.iter_mut().enumerate().take(g_new_len) {
            let ext_idx = g_start_ext + s;
            if bounds.needs_rewrite(ext_idx, ctx.old_ec) {
                let old_ptr = if s < g_old_len { Some(*l1_slot) } else { None };
                let new_ptr = self.write_cow_data_extent(dev, ext_idx, old_ptr, ctx, staged_any)?;
                if let Some(op) = old_ptr {
                    self.freed_builder.push(
                        op.block_addr,
                        &mut self.alloc,
                        dev,
                        &mut self.blk_b,
                    )?;
                }
                *l1_slot = new_ptr;
            }
        }
        let l1_blk = self.alloc.stage_alloc()?;
        *staged_any = true;
        let l1_digest = encode_extent_index_block(1, &l1[..g_new_len], &mut self.blk_a)?;
        dev.write_block(l1_blk, &self.blk_a)?;
        *l2_slot = ExtentPtr {
            block_addr: l1_blk,
            blake3: l1_digest,
        };
        Ok(true)
    }

    fn write_cow_data_extent(
        &mut self,
        dev: &mut impl BlockDevice,
        ext_idx: usize,
        old_ptr: Option<ExtentPtr>,
        ctx: &WritePhaseACtx<'_>,
        staged_any: &mut bool,
    ) -> Result<ExtentPtr, StorageError> {
        self.blk_a.fill(0);
        let ext_start = (ext_idx as u64) * (BLK_BLOCK_SIZE as u64);
        let ext_end = ext_start + (BLK_BLOCK_SIZE as u64);
        let write_offset = ctx.offset;
        let write_data = ctx.data;
        let new_byte_len = ctx.new_byte_len;
        let write_end = write_offset + (write_data.len() as u64);

        let full_overwrite = write_offset <= ext_start && write_end >= ext_end;
        if let Some(op) = old_ptr
            && !full_overwrite
        {
            dev.read_block(op.block_addr, &mut self.blk_a)?;
            let old_digest = hash_data_block(&self.blk_a);
            if !ct_eq_32(&old_digest, &op.blake3) {
                return Err(StorageError::IntegrityError);
            }
        }

        // Overlay overlapping write bytes.
        if write_offset < ext_end && write_end > ext_start {
            let copy_start = write_offset.max(ext_start);
            let copy_end = write_end.min(ext_end);
            let dst_off =
                usize::try_from(copy_start - ext_start).map_err(|_| StorageError::InvalidArgument)?;
            let src_off = usize::try_from(copy_start - write_offset)
                .map_err(|_| StorageError::InvalidArgument)?;
            let len =
                usize::try_from(copy_end - copy_start).map_err(|_| StorageError::InvalidArgument)?;
            self.blk_a[dst_off..dst_off + len].copy_from_slice(&write_data[src_off..src_off + len]);
        }

        // Zero any bytes beyond `new_byte_len` inside the final partial extent.
        if new_byte_len < ext_end {
            let keep = usize::try_from(new_byte_len.saturating_sub(ext_start))
                .map_err(|_| StorageError::InvalidArgument)?;
            self.blk_a[keep..BLK_BLOCK_SIZE].fill(0);
        }

        let blk = self.alloc.stage_alloc()?;
        *staged_any = true;
        let digest = hash_data_block(&self.blk_a);
        dev.write_block(blk, &self.blk_a)?;
        Ok(ExtentPtr {
            block_addr: blk,
            blake3: digest,
        })
    }

    fn compute_file_merkle_root(
        &mut self,
        dev: &mut impl BlockDevice,
        inode: &InodeRecordV2,
    ) -> Result<Digest, StorageError> {
        let total = self.alloc.total_blocks();
        let mut h = Hasher::new_derive_key(CTX_FILE_V2);
        h.update(&inode.file_id.0.to_le_bytes());
        h.update(&inode.byte_len.to_le_bytes());
        let blk_a = &mut self.blk_a;
        visit_inode_extents(dev, total, inode, true, blk_a, |_dev, ptr, flag| {
            if flag == ALLOC_FLAG_DATA {
                h.update(&ptr.blake3);
            }
            Ok(())
        })?;
        Ok(h.finalize())
    }

    /// Delete a live file durably via 4-phase WAL commit.
    pub fn delete_file(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        file_id: FileId,
    ) -> Result<(u64, Digest), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        let owner = Self::owner_tag(slot);
        let (domain_epoch, old_inode) = {
            let vol = &self.volumes[slot];
            let rec = *vol.get_inode(file_id).ok_or(StorageError::FileNotFound)?;
            (vol.live_epoch().ok_or(StorageError::VolumeCorrupt)?, rec)
        };
        let min_free =
            Self::freed_list_blocks_for(Self::inode_total_blocks(old_inode.extent_count as usize));
        self.maybe_auto_checkpoint(dev, min_free, false)?;

        self.freed_builder.reset();
        let stage_res = self
            .collect_inode_blocks_into_freed(dev, &old_inode)
            .and_then(|()| {
                self.freed_builder
                    .finish(&mut self.alloc, dev, &mut self.blk_b)
            });
        let (freed_ref, next_tx) = match stage_res {
            Ok(fref) => {
                let op = WalDeltaOp::DeleteFileInode {
                    volume_id,
                    domain_epoch,
                    file_id,
                    freed_extents: fref,
                };
                match self.commit_wal_phases_b_to_d(
                    dev,
                    !self.freed_builder.meta_blocks().is_empty(),
                    &op,
                ) {
                    Ok(tx) => (fref, tx),
                    Err(e) => {
                        self.alloc.abort_all_staged();
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                self.alloc.abort_all_staged();
                return Err(e);
            }
        };

        for i in 0..self.freed_builder.meta_blocks_count {
            let mb = self.freed_builder.meta_blocks[i];
            self.alloc
                .commit_new_block(mb, ALLOC_OWNER_SHARED_META, ALLOC_FLAG_CHECKPOINT_META)?;
        }
        self.release_freed_extents_committed(dev, freed_ref, owner)?;
        let vol = &mut self.volumes[slot];
        let _ = vol.remove_inode(file_id);
        let root = vol.live_merkle_root();
        self.tx_seq = next_tx;
        self.head_lsn += 1;
        Ok((self.tx_seq, root))
    }

    // ── CoW Snapshot Operations ──────────────────────────────────────────────

    /// Create an immutable `CoW` snapshot sharing all live file extents within `volume_id`.
    pub fn create_snapshot(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        snap_id: SnapshotId,
    ) -> Result<(u64, Digest), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        let owner = Self::owner_tag(slot);
        let (domain_epoch, inode_count, snap_merkle_root) = {
            let vol = &self.volumes[slot];
            if vol.find_snap_pos(snap_id).is_some() {
                return Err(StorageError::DuplicateSnapshot);
            }
            if vol.snap_count >= MAX_SNAPSHOTS_PER_VOL {
                return Err(StorageError::SnapshotTableFull);
            }
            (
                vol.live_epoch().ok_or(StorageError::VolumeCorrupt)?,
                vol.inode_count,
                vol.live_merkle_root(),
            )
        };
        let min_free = Self::inode_tree_blocks_for(inode_count);
        self.maybe_auto_checkpoint(dev, min_free, false)?;

        let mut meta_blocks = [0u64; INODE_TREE_MAX_META_BLOCKS];
        let mut meta_owners = [0u8; INODE_TREE_MAX_META_BLOCKS];

        let next_tx_preview = self.tx_seq.checked_add(1).ok_or(StorageError::WalFull)?;
        let (tree_res, meta_count) = {
            let vol = &self.volumes[slot];
            let mut log = StagedMetaLog {
                blocks: &mut meta_blocks,
                owners: &mut meta_owners,
                count: 0,
            };
            let res = write_inode_tree_staged(
                &mut self.alloc,
                &mut self.blk_a,
                dev,
                &vol.inodes[..inode_count],
                owner,
                &mut log,
            );
            (res, log.count)
        };
        let (snapshot, next_tx) = match tree_res {
            Ok(inode_tree_root) => {
                let file_count =
                    u32::try_from(inode_count).map_err(|_| StorageError::FileTableFull)?;
                let snap = SnapshotRecordV2 {
                    snap_id,
                    created_tx_seq: next_tx_preview,
                    file_count,
                    inode_tree_root,
                    snap_merkle_root,
                };
                let op = WalDeltaOp::CreateSnapshot {
                    volume_id,
                    domain_epoch,
                    snapshot: snap,
                };
                match self.commit_wal_phases_b_to_d(dev, meta_count > 0, &op) {
                    Ok(tx) => (snap, tx),
                    Err(e) => {
                        self.alloc.abort_all_staged();
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                self.alloc.abort_all_staged();
                return Err(e);
            }
        };

        // Phase E: commit snapshot InodeTree blocks & retain all live file extents (+1 refcount).
        for &mb in &meta_blocks[..meta_count] {
            self.alloc
                .commit_new_block(mb, owner, ALLOC_FLAG_SNAPSHOT_META)?;
        }
        for i in 0..inode_count {
            let rec = self.volumes[slot].inodes[i].ok_or(StorageError::VolumeCorrupt)?;
            self.walk_inode_blocks_and_retain(dev, &rec, owner)?;
        }
        self.volumes[slot].insert_snap(snapshot)?;
        self.tx_seq = next_tx;
        self.head_lsn += 1;
        Ok((self.tx_seq, snap_merkle_root))
    }

    /// Restore live volume catalog to `snap_id` with retain-before-release refcount safety.
    pub fn restore_snapshot(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        snap_id: SnapshotId,
    ) -> Result<(u64, Digest), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        let owner = Self::owner_tag(slot);
        let (domain_epoch, snap, live_count, live_blocks_to_free) = {
            let vol = &self.volumes[slot];
            let sidx = vol
                .find_snap_pos(snap_id)
                .ok_or(StorageError::SnapshotNotFound)?;
            let mut blocks = 0usize;
            for slot in vol.inodes.iter().take(vol.inode_count) {
                let rec = slot.ok_or(StorageError::VolumeCorrupt)?;
                blocks += Self::inode_total_blocks(rec.extent_count as usize);
            }
            (
                vol.live_epoch().ok_or(StorageError::VolumeCorrupt)?,
                vol.snapshots[sidx].ok_or(StorageError::VolumeCorrupt)?,
                vol.inode_count,
                blocks,
            )
        };
        let min_free = Self::freed_list_blocks_for(live_blocks_to_free);
        self.maybe_auto_checkpoint(dev, min_free, false)?;

        let total = self.alloc.total_blocks();
        let mut meta_tmp = [0u64; INODE_TREE_MAX_META_BLOCKS];
        let n_restored = if snap.inode_tree_root.is_empty() {
            self.inode_scratch.fill(None);
            0
        } else {
            self.load_and_collect_inode_tree(dev, snap.inode_tree_root, total, &mut meta_tmp)?
                .0
        };

        self.freed_builder.reset();
        let stage_res = (|| {
            for i in 0..live_count {
                let rec = self.volumes[slot].inodes[i].ok_or(StorageError::VolumeCorrupt)?;
                self.collect_inode_blocks_into_freed(dev, &rec)?;
            }
            self.freed_builder
                .finish(&mut self.alloc, dev, &mut self.blk_b)
        })();
        let (freed_ref, next_tx) = match stage_res {
            Ok(fref) => {
                let op = WalDeltaOp::RestoreSnapshot {
                    volume_id,
                    domain_epoch,
                    snap_id,
                    freed_extents: fref,
                };
                match self.commit_wal_phases_b_to_d(
                    dev,
                    !self.freed_builder.meta_blocks().is_empty(),
                    &op,
                ) {
                    Ok(tx) => (fref, tx),
                    Err(e) => {
                        self.alloc.abort_all_staged();
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                self.alloc.abort_all_staged();
                return Err(e);
            }
        };

        // Phase E (retain-before-release!):
        for i in 0..self.freed_builder.meta_blocks_count {
            let mb = self.freed_builder.meta_blocks[i];
            self.alloc
                .commit_new_block(mb, ALLOC_OWNER_SHARED_META, ALLOC_FLAG_CHECKPOINT_META)?;
        }
        for i in 0..n_restored {
            let rec = self.inode_scratch[i].ok_or(StorageError::VolumeCorrupt)?;
            self.walk_inode_blocks_and_retain(dev, &rec, owner)?;
        }
        self.release_freed_extents_committed(dev, freed_ref, owner)?;
        let vol = &mut self.volumes[slot];
        vol.inodes[..n_restored].copy_from_slice(&self.inode_scratch[..n_restored]);
        vol.inodes[n_restored..].fill(None);
        vol.inode_count = n_restored;
        let root = vol.live_merkle_root();
        self.tx_seq = next_tx;
        self.head_lsn += 1;
        Ok((self.tx_seq, root))
    }

    /// Delete snapshot `snap_id` and release all unshared `CoW` extents + snapshot metadata.
    pub fn delete_snapshot(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
        snap_id: SnapshotId,
    ) -> Result<(u64, Digest), StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        let owner = Self::owner_tag(slot);
        let (domain_epoch, snap) = {
            let vol = &self.volumes[slot];
            let sidx = vol
                .find_snap_pos(snap_id)
                .ok_or(StorageError::SnapshotNotFound)?;
            (
                vol.live_epoch().ok_or(StorageError::VolumeCorrupt)?,
                vol.snapshots[sidx].ok_or(StorageError::VolumeCorrupt)?,
            )
        };

        // Load snapshot tree read-only first to compute exact freed block count for
        // `maybe_auto_checkpoint` (`MF-3`). `checkpoint_inner` never touches `inode_scratch`.
        let total = self.alloc.total_blocks();
        let mut snap_meta = [0u64; INODE_TREE_MAX_META_BLOCKS];
        let (ni, nm) = if snap.inode_tree_root.is_empty() {
            (0, 0)
        } else {
            self.load_and_collect_inode_tree(dev, snap.inode_tree_root, total, &mut snap_meta)?
        };
        let mut snap_blocks_to_free = nm;
        for rec in self.inode_scratch.iter().take(ni).flatten() {
            snap_blocks_to_free += Self::inode_total_blocks(rec.extent_count as usize);
        }
        let min_free = Self::freed_list_blocks_for(snap_blocks_to_free);
        self.maybe_auto_checkpoint(dev, min_free, false)?;

        self.freed_builder.reset();
        let stage_res = (|| {
            for i in 0..ni {
                let rec = self.inode_scratch[i].ok_or(StorageError::VolumeCorrupt)?;
                self.collect_inode_blocks_into_freed(dev, &rec)?;
            }
            for &mb in &snap_meta[..nm] {
                self.freed_builder
                    .push(mb, &mut self.alloc, dev, &mut self.blk_b)?;
            }
            self.freed_builder
                .finish(&mut self.alloc, dev, &mut self.blk_b)
        })();
        let (freed_ref, next_tx) = match stage_res {
            Ok(fref) => {
                let op = WalDeltaOp::DeleteSnapshot {
                    volume_id,
                    domain_epoch,
                    snap_id,
                    freed_extents: fref,
                };
                match self.commit_wal_phases_b_to_d(
                    dev,
                    !self.freed_builder.meta_blocks().is_empty(),
                    &op,
                ) {
                    Ok(tx) => (fref, tx),
                    Err(e) => {
                        self.alloc.abort_all_staged();
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                self.alloc.abort_all_staged();
                return Err(e);
            }
        };

        for i in 0..self.freed_builder.meta_blocks_count {
            let mb = self.freed_builder.meta_blocks[i];
            self.alloc
                .commit_new_block(mb, ALLOC_OWNER_SHARED_META, ALLOC_FLAG_CHECKPOINT_META)?;
        }
        self.release_freed_extents_committed(dev, freed_ref, owner)?;
        let vol = &mut self.volumes[slot];
        let _ = vol.remove_snap(snap_id);
        let root = vol.live_merkle_root();
        self.tx_seq = next_tx;
        self.head_lsn += 1;
        Ok((self.tx_seq, root))
    }

    // ── Full Cryptographic Scrub & Allocation Conservation Audit ─────────────

    /// Read and cryptographically BLAKE3-verify EVERY block belonging to `volume_id`
    /// (live files + snapshots) AND audit exact per-block refcount & zero-orphan conservation!
    pub fn scrub_volume(
        &mut self,
        dev: &mut impl BlockDevice,
        volume_id: VolumeId,
    ) -> Result<VfsScrubReport, StorageError> {
        if !self.mounted {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        let slot = self
            .find_vol_slot(volume_id)
            .ok_or(StorageError::InvalidVolume)?;
        let owner = Self::owner_tag(slot);
        let total = self.alloc.total_blocks();
        let total_usize = usize::try_from(total).map_err(|_| StorageError::VolumeCorrupt)?;

        let (inode_count, snap_count) = {
            let vol = &self.volumes[slot];
            (vol.inode_count, vol.snap_count)
        };

        self.scrub_refs[..total_usize].fill(0);
        let mut blocks_checked = 0u64;
        let mut corrupted_blocks = 0u64;

        for i in 0..inode_count {
            let rec = self.volumes[slot].inodes[i].ok_or(StorageError::VolumeCorrupt)?;
            let mut local_checked = 0u64;
            match self.verify_inode_extents_on_disk(dev, &rec, |_addr, _flag| {
                local_checked += 1;
                Ok(())
            }) {
                Ok(()) => {
                    blocks_checked += local_checked;
                    self.count_inode_refs_into_scrub(dev, &rec)?;
                }
                Err(_) => corrupted_blocks += 1,
            }
        }

        for si in 0..snap_count {
            let snap = self.volumes[slot].snapshots[si].ok_or(StorageError::VolumeCorrupt)?;
            if snap.inode_tree_root.is_empty() {
                continue;
            }
            let mut snap_meta = [0u64; INODE_TREE_MAX_META_BLOCKS];
            match self.load_and_collect_inode_tree(dev, snap.inode_tree_root, total, &mut snap_meta)
            {
                Ok((ni, nm)) => {
                    blocks_checked += nm as u64;
                    for &mb in &snap_meta[..nm] {
                        let mb_idx =
                            usize::try_from(mb).map_err(|_| StorageError::VolumeCorrupt)?;
                        self.scrub_refs[mb_idx] = self.scrub_refs[mb_idx].saturating_add(1);
                    }
                    for ii in 0..ni {
                        let rec = self.inode_scratch[ii].ok_or(StorageError::VolumeCorrupt)?;
                        let mut local_checked = 0u64;
                        match self.verify_inode_extents_on_disk(dev, &rec, |_addr, _flag| {
                            local_checked += 1;
                            Ok(())
                        }) {
                            Ok(()) => {
                                blocks_checked += local_checked;
                                self.count_inode_refs_into_scrub(dev, &rec)?;
                            }
                            Err(_) => corrupted_blocks += 1,
                        }
                    }
                }
                Err(_) => corrupted_blocks += 1,
            }
        }

        // Exact block-allocation & refcount conservation audit for `owner`!
        let mut orphan_blocks = 0u64;
        for b in EXTENT_START_BLOCK_USIZE..total_usize {
            let exp_ref = self.scrub_refs[b];
            let entry = self.alloc.entry(b as u64).unwrap_or(AllocEntry::FREE);
            let is_ckpt_meta = (entry.flags & ALLOC_FLAG_CHECKPOINT_META) != 0;
            if entry.owner_vol_slot == owner && !is_ckpt_meta {
                if entry.refcount != exp_ref {
                    orphan_blocks += 1;
                }
            } else if exp_ref > 0 {
                // Referenced block owned by wrong domain or marked free!
                corrupted_blocks += 1;
            }
        }

        Ok(VfsScrubReport {
            blocks_checked,
            corrupted_blocks,
            orphan_blocks,
            live_files: u32::try_from(inode_count).map_err(|_| StorageError::FileTableFull)?,
            snapshots: u32::try_from(snap_count).map_err(|_| StorageError::SnapshotTableFull)?,
        })
    }

    fn count_inode_refs_into_scrub(
        &mut self,
        dev: &mut impl BlockDevice,
        inode: &InodeRecordV2,
    ) -> Result<(), StorageError> {
        let total = self.alloc.total_blocks();
        let scrub_refs = &mut self.scrub_refs;
        let blk_a = &mut self.blk_a;
        visit_inode_extents(dev, total, inode, true, blk_a, |_dev, ptr, _flag| {
            let idx = usize::try_from(ptr.block_addr).map_err(|_| StorageError::VolumeCorrupt)?;
            scrub_refs[idx] = scrub_refs[idx].saturating_add(1);
            Ok(())
        })
    }
}

/// Shared direct + depth-1 + depth-2 `ExtentIndexBlock` visitor (`S-2`).
///
/// Visits every `(ExtentPtr, alloc_flag)` in an inode's extent tree, delivering
/// `ALLOC_FLAG_DATA` leaves in exact logical extent order `0..ec` while reusing a
/// single caller-provided 4 KiB block buffer (`blk_buf`).
fn visit_inode_extents<D: BlockDevice>(
    dev: &mut D,
    total_blocks: u64,
    inode: &InodeRecordV2,
    include_direct: bool,
    blk_buf: &mut [u8; BLK_BLOCK_SIZE],
    mut on_extent: impl FnMut(&mut D, ExtentPtr, u8) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    let ec = inode.extent_count as usize;
    if include_direct {
        for ptr in &inode.direct_extents[..ec.min(DIRECT_EXTENTS)] {
            on_extent(dev, *ptr, ALLOC_FLAG_DATA)?;
        }
    }
    let depth = inode.indirect_depth();
    if depth == 1 {
        dev.read_block(inode.indirect_root.block_addr, blk_buf)?;
        let mut l1_ptrs = [ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS];
        let l1_n = decode_extent_index_block(
            blk_buf,
            &inode.indirect_root.blake3,
            1,
            total_blocks,
            &mut l1_ptrs,
        )?;
        if l1_n != ec - DIRECT_EXTENTS {
            return Err(StorageError::VolumeCorrupt);
        }
        on_extent(dev, inode.indirect_root, ALLOC_FLAG_INDIRECT_META)?;
        for ptr in &l1_ptrs[..l1_n] {
            on_extent(dev, *ptr, ALLOC_FLAG_DATA)?;
        }
    } else if depth == 2 {
        dev.read_block(inode.indirect_root.block_addr, blk_buf)?;
        let mut l2_ptrs = [ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS];
        let l2_n = decode_extent_index_block(
            blk_buf,
            &inode.indirect_root.blake3,
            2,
            total_blocks,
            &mut l2_ptrs,
        )?;
        on_extent(dev, inode.indirect_root, ALLOC_FLAG_INDIRECT_META)?;
        let mut seen = DIRECT_EXTENTS;
        let mut l1_ptrs = [ExtentPtr::EMPTY; EXTENT_IDX_MAX_PTRS];
        for l1_root in &l2_ptrs[..l2_n] {
            dev.read_block(l1_root.block_addr, blk_buf)?;
            let l1_n = decode_extent_index_block(
                blk_buf,
                &l1_root.blake3,
                1,
                total_blocks,
                &mut l1_ptrs,
            )?;
            on_extent(dev, *l1_root, ALLOC_FLAG_INDIRECT_META)?;
            for ptr in &l1_ptrs[..l1_n] {
                on_extent(dev, *ptr, ALLOC_FLAG_DATA)?;
                seen += 1;
            }
        }
        if seen != ec {
            return Err(StorageError::VolumeCorrupt);
        }
    }
    Ok(())
}

struct StagedMetaLog<'a> {
    blocks: &'a mut [u64],
    owners: &'a mut [u8],
    count: usize,
}

impl StagedMetaLog<'_> {
    fn push(&mut self, block: u64, owner: u8) -> Result<(), StorageError> {
        if self.count >= self.blocks.len() || self.count >= self.owners.len() {
            return Err(StorageError::OutOfSpace);
        }
        self.blocks[self.count] = block;
        self.owners[self.count] = owner;
        self.count += 1;
        Ok(())
    }
}

/// Serialize a sorted packed `&[Option<InodeRecordV2>]` slice into a staged 1- or 2-level
/// `InodeTree` on `dev`, recording every allocated block in `meta_log` (`S-1`).
fn write_inode_tree_staged<const MAX_BLOCKS: usize>(
    alloc: &mut ShadowAllocator<MAX_BLOCKS>,
    blk_a: &mut [u8; BLK_BLOCK_SIZE],
    dev: &mut impl BlockDevice,
    inodes: &[Option<InodeRecordV2>],
    owner: u8,
    meta_log: &mut StagedMetaLog<'_>,
) -> Result<ExtentPtr, StorageError> {
    if inodes.is_empty() {
        return Ok(ExtentPtr::EMPTY);
    }
    let mut leaf_inodes = [InodeRecordV2::default(); INODE_LEAF_MAX_ENTRIES];
    if inodes.len() <= INODE_LEAF_MAX_ENTRIES {
        for (i, dst) in leaf_inodes.iter_mut().enumerate().take(inodes.len()) {
            *dst = inodes[i].ok_or(StorageError::VolumeCorrupt)?;
        }
        let blk = alloc.stage_alloc()?;
        meta_log.push(blk, owner)?;
        let digest = encode_inode_leaf_block(&leaf_inodes[..inodes.len()], blk_a)?;
        dev.write_block(blk, blk_a)?;
        Ok(ExtentPtr {
            block_addr: blk,
            blake3: digest,
        })
    } else {
        let num_leaves = inodes.len().div_ceil(INODE_LEAF_MAX_ENTRIES);
        if num_leaves > INODE_INT_MAX_ENTRIES {
            return Err(StorageError::FileTableFull);
        }
        let mut children = [InodeIntEntry::default(); INODE_INT_MAX_ENTRIES];
        for (li, ch_slot) in children.iter_mut().enumerate().take(num_leaves) {
            let start = li * INODE_LEAF_MAX_ENTRIES;
            let end = (start + INODE_LEAF_MAX_ENTRIES).min(inodes.len());
            let count = end - start;
            for (i, dst) in leaf_inodes.iter_mut().enumerate().take(count) {
                *dst = inodes[start + i].ok_or(StorageError::VolumeCorrupt)?;
            }
            let blk = alloc.stage_alloc()?;
            meta_log.push(blk, owner)?;
            let digest = encode_inode_leaf_block(&leaf_inodes[..count], blk_a)?;
            dev.write_block(blk, blk_a)?;
            *ch_slot = InodeIntEntry {
                min_file_id: leaf_inodes[0].file_id,
                child_ptr: ExtentPtr {
                    block_addr: blk,
                    blake3: digest,
                },
            };
        }
        let root_blk = alloc.stage_alloc()?;
        meta_log.push(root_blk, owner)?;
        let digest = encode_inode_internal_block(&children[..num_leaves], blk_a)?;
        dev.write_block(root_blk, blk_a)?;
        Ok(ExtentPtr {
            block_addr: root_blk,
            blake3: digest,
        })
    }
}

struct WritePhaseACtx<'a> {
    file_id: FileId,
    old_inode: Option<InodeRecordV2>,
    offset: u64,
    data: &'a [u8],
    new_byte_len: u64,
    old_ec: usize,
    new_ec: usize,
}

#[derive(Copy, Clone)]
struct WriteRewriteBounds {
    first_written: usize,
    end_written: usize,
    trunc_tail: Option<usize>,
}

impl WriteRewriteBounds {
    fn compute(ctx: &WritePhaseACtx<'_>) -> Result<Self, StorageError> {
        let first_written = if ctx.data.is_empty() {
            ctx.new_ec
        } else {
            usize::try_from(ctx.offset / (BLK_BLOCK_SIZE as u64))
                .map_err(|_| StorageError::FileTooLarge)?
        };
        let end_written = if ctx.data.is_empty() {
            ctx.new_ec
        } else {
            usize::try_from((ctx.offset + ctx.data.len() as u64 - 1) / (BLK_BLOCK_SIZE as u64))
                .map_err(|_| StorageError::FileTooLarge)?
                + 1
        };
        let old_byte_len = ctx.old_inode.map_or(0, |r| r.byte_len);
        let trunc_tail = if ctx.new_ec > 0
            && ctx.new_byte_len < old_byte_len
            && !ctx.new_byte_len.is_multiple_of(BLK_BLOCK_SIZE as u64)
        {
            Some(ctx.new_ec - 1)
        } else {
            None
        };
        Ok(Self {
            first_written,
            end_written,
            trunc_tail,
        })
    }

    const fn needs_rewrite(self, e: usize, old_ec: usize) -> bool {
        (e >= self.first_written && e < self.end_written)
            || e >= old_ec
            || matches!(self.trunc_tail, Some(t) if t == e)
    }
}
