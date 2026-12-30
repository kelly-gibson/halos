//! Exact 4,096-byte on-disk `CoW` Merkle block codecs (`VFS-SPEC-v0_6_0.md §2`,
//! `ARCH-QA-LOG QA-031 §2, §5`).
//!
//! All unused slots and reserved regions are strictly zero-filled on encode and
//! verified all-`0x00` fail-closed on decode. Every metadata block places its
//! 32-byte BLAKE3 derive-key digest at `bytes[0x20..0x40]` (authenticating
//! `bytes[0x00..0x20] || bytes[0x40..0x1000]`) and verifies with constant-time
//! `ct_eq_32`.

use halos_abi::storage::{BLK_BLOCK_SIZE, FileId, MAX_VFS_VOLUMES, SnapshotId, StorageError};
use halos_abi::types::{DomainId, Epoch, VolumeId};

use crate::crypto::{
    CTX_ALLOC_V2, CTX_CATALOG_V2, CTX_DOMAIN_V2, CTX_EXTENT_IDX_V2, CTX_FREED_V2, CTX_INODE_INT_V2,
    CTX_INODE_LEAF_V2, CTX_SB_V2, CTX_SNAP_TBL_V2, Digest, ZERO_DIGEST, crc32c, ct_eq_32,
    derive_digest, hash_meta_block,
};
use crate::merkle::empty_root;

pub const MIN_VOLUME_BLOCKS: u64 = 128;
pub const SB_BLOCK_0: u64 = 0;
pub const SB_BLOCK_1: u64 = 1;
pub const WAL_START_BLOCK: u64 = 2;
pub const WAL_BLOCK_COUNT: u32 = 64;
pub const WAL_WATERMARK: u64 = 48;
pub const EXTENT_START_BLOCK: u64 = 66;

pub const SB_MAGIC: [u8; 8] = *b"HALOSFS2";
pub const SB_VERSION: u32 = 2;
pub const CATALOG_MAGIC: [u8; 4] = *b"HCAT";
pub const INODE_LEAF_MAGIC: [u8; 4] = *b"HILF";
pub const INODE_INT_MAGIC: [u8; 4] = *b"HIIN";
pub const EXTENT_IDX_MAGIC: [u8; 4] = *b"HEIX";
pub const SNAP_TBL_MAGIC: [u8; 4] = *b"HSNP";
pub const ALLOC_ROOT_MAGIC: [u8; 4] = *b"HALR";
pub const ALLOC_LEAF_MAGIC: [u8; 4] = *b"HALL";
pub const FREED_LIST_MAGIC: [u8; 4] = *b"HFRL";

pub const EXTENT_PTR_SIZE: usize = 40;
pub const DOMAIN_DESC_SIZE: usize = 136;
pub const INODE_RECORD_SIZE: usize = 256;
pub const INODE_LEAF_HEADER_SIZE: usize = 256;
pub const INODE_LEAF_MAX_ENTRIES: usize = 15;
pub const INODE_INT_HEADER_SIZE: usize = 96;
pub const INODE_INT_ENTRY_SIZE: usize = 48;
pub const INODE_INT_MAX_ENTRIES: usize = 80;
pub const EXTENT_IDX_HEADER_SIZE: usize = 96;
pub const EXTENT_IDX_MAX_PTRS: usize = 100;
pub const DIRECT_EXTENTS: usize = 4;
pub const LEVEL1_MAX_EXTENTS: usize = DIRECT_EXTENTS + EXTENT_IDX_MAX_PTRS;
pub const MAX_FILE_EXTENTS: usize = DIRECT_EXTENTS + EXTENT_IDX_MAX_PTRS * EXTENT_IDX_MAX_PTRS;
pub const MAX_FILE_BYTES: u64 = (MAX_FILE_EXTENTS as u64) * (BLK_BLOCK_SIZE as u64);
pub const SNAP_TBL_HEADER_SIZE: usize = 64;
pub const SNAP_RECORD_SIZE: usize = 96;
pub const MAX_SNAPSHOTS_PER_VOL: usize = 42;
pub const ALLOC_ROOT_HEADER_SIZE: usize = 96;
pub const ALLOC_ROOT_MAX_LEAVES: usize = 100;
pub const ALLOC_LEAF_HEADER_SIZE: usize = 96;
pub const ALLOC_LEAF_ENTRIES: usize = 1000;
pub const FREED_LIST_HEADER_SIZE: usize = 96;
pub const FREED_LIST_MAX_ADDRS: usize = 500;

/// `AllocEntry` owner tag for global checkpoint metadata (`CatalogRootBlock`, `AllocTree*`).
pub const ALLOC_OWNER_FREE: u8 = 0;
pub const ALLOC_OWNER_SHARED_META: u8 = 0xFF;

/// `AllocEntry` flags distinguishing live data/indirect vs checkpoint metadata vs snapshot metadata.
pub const ALLOC_FLAG_DATA: u8 = 0x00;
pub const ALLOC_FLAG_CHECKPOINT_META: u8 = 0x01;
pub const ALLOC_FLAG_SNAPSHOT_META: u8 = 0x02;
pub const ALLOC_FLAG_INDIRECT_META: u8 = 0x04;
pub const ALLOC_FLAGS_KNOWN: u8 =
    ALLOC_FLAG_CHECKPOINT_META | ALLOC_FLAG_SNAPSHOT_META | ALLOC_FLAG_INDIRECT_META;

const _: () = {
    assert!(64 + MAX_VFS_VOLUMES * DOMAIN_DESC_SIZE + 224 == BLK_BLOCK_SIZE);
    assert!(INODE_LEAF_HEADER_SIZE + INODE_LEAF_MAX_ENTRIES * INODE_RECORD_SIZE == BLK_BLOCK_SIZE);
    assert!(
        INODE_INT_HEADER_SIZE + INODE_INT_MAX_ENTRIES * INODE_INT_ENTRY_SIZE + 160
            == BLK_BLOCK_SIZE
    );
    assert!(EXTENT_IDX_HEADER_SIZE + EXTENT_IDX_MAX_PTRS * EXTENT_PTR_SIZE == BLK_BLOCK_SIZE);
    assert!(SNAP_TBL_HEADER_SIZE + MAX_SNAPSHOTS_PER_VOL * SNAP_RECORD_SIZE == BLK_BLOCK_SIZE);
    assert!(ALLOC_ROOT_HEADER_SIZE + ALLOC_ROOT_MAX_LEAVES * EXTENT_PTR_SIZE == BLK_BLOCK_SIZE);
    assert!(ALLOC_LEAF_HEADER_SIZE + ALLOC_LEAF_ENTRIES * 4 == BLK_BLOCK_SIZE);
    assert!(FREED_LIST_HEADER_SIZE + FREED_LIST_MAX_ADDRS * 8 == BLK_BLOCK_SIZE);
    assert!(MAX_FILE_EXTENTS == 10_004);
    assert!(MAX_FILE_BYTES == 40_976_384);
};

/// Cryptographically self-verifying 40-byte block pointer (`VFS-SPEC §2.3`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct ExtentPtr {
    /// Physical 4 KiB block address (`0` = empty/sparse, else `66..total_blocks`).
    pub block_addr: u64,
    /// Domain-separated BLAKE3 digest of the target 4 KiB block (`ZERO_DIGEST` iff `block_addr == 0`).
    pub blake3: Digest,
}

impl ExtentPtr {
    pub const EMPTY: Self = Self {
        block_addr: 0,
        blake3: ZERO_DIGEST,
    };

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.block_addr == 0
    }

    #[inline]
    pub fn is_valid_for(self, total_blocks: u64) -> bool {
        if self.block_addr == 0 {
            self.blake3 == ZERO_DIGEST
        } else {
            self.block_addr >= EXTENT_START_BLOCK && self.block_addr < total_blocks
        }
    }

    #[inline]
    pub fn write_to(&self, dst: &mut [u8]) {
        dst[0..8].copy_from_slice(&self.block_addr.to_le_bytes());
        dst[8..40].copy_from_slice(&self.blake3);
    }

    #[inline]
    pub fn read_from(src: &[u8]) -> Self {
        let block_addr = read_u64(src, 0);
        let mut blake3 = ZERO_DIGEST;
        blake3.copy_from_slice(&src[8..40]);
        Self { block_addr, blake3 }
    }
}

/// Dual ping-pong BLAKE3-authenticated 4,096-byte superblock (`VFS-SPEC §2.1`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SuperblockV2 {
    pub volume_uuid: [u8; 16],
    pub total_blocks: u64,
    pub sb_gen: u64,
    pub tx_seq: u64,
    pub checkpoint_lsn: u64,
    pub root_extent_block: u64,
    pub merkle_root: Digest,
    pub alloc_root_block: u64,
    pub alloc_merkle_root: Digest,
}

const BLK_BLOCK_SIZE_U32: u32 = 4096;
const _: () = assert!(BLK_BLOCK_SIZE_U32 as usize == BLK_BLOCK_SIZE);

impl SuperblockV2 {
    /// Encode this superblock into an exact 4,096-byte little-endian block with
    /// CRC-32C (`0xFDC..0xFE0`) and `CTX_SB_V2` BLAKE3 digest (`0xFE0..0x1000`).
    pub fn encode(&self, dst: &mut [u8; BLK_BLOCK_SIZE]) -> Result<(), StorageError> {
        if self.total_blocks < MIN_VOLUME_BLOCKS || self.sb_gen == 0 {
            return Err(StorageError::InvalidArgument);
        }
        if self.root_extent_block == 0 {
            if self.merkle_root != ZERO_DIGEST {
                return Err(StorageError::InvalidArgument);
            }
        } else if self.root_extent_block < EXTENT_START_BLOCK
            || self.root_extent_block >= self.total_blocks
        {
            return Err(StorageError::InvalidArgument);
        }
        if self.alloc_root_block < EXTENT_START_BLOCK || self.alloc_root_block >= self.total_blocks
        {
            return Err(StorageError::InvalidArgument);
        }
        dst.fill(0);
        dst[0x000..0x008].copy_from_slice(&SB_MAGIC);
        dst[0x008..0x00C].copy_from_slice(&SB_VERSION.to_le_bytes());
        dst[0x00C..0x010].copy_from_slice(&BLK_BLOCK_SIZE_U32.to_le_bytes());
        dst[0x010..0x020].copy_from_slice(&self.volume_uuid);
        dst[0x020..0x028].copy_from_slice(&self.total_blocks.to_le_bytes());
        dst[0x028..0x030].copy_from_slice(&WAL_START_BLOCK.to_le_bytes());
        dst[0x030..0x034].copy_from_slice(&WAL_BLOCK_COUNT.to_le_bytes());
        dst[0x034..0x038].copy_from_slice(&0u32.to_le_bytes()); // flags = 0
        dst[0x038..0x040].copy_from_slice(&EXTENT_START_BLOCK.to_le_bytes());
        dst[0x040..0x048].copy_from_slice(&self.sb_gen.to_le_bytes());
        dst[0x048..0x050].copy_from_slice(&self.tx_seq.to_le_bytes());
        dst[0x050..0x058].copy_from_slice(&self.checkpoint_lsn.to_le_bytes());
        dst[0x058..0x060].copy_from_slice(&self.root_extent_block.to_le_bytes());
        dst[0x060..0x080].copy_from_slice(&self.merkle_root);
        dst[0x080..0x088].copy_from_slice(&self.alloc_root_block.to_le_bytes());
        dst[0x088..0x0A8].copy_from_slice(&self.alloc_merkle_root);

        let crc = crc32c(&dst[0x000..0xFDC]);
        dst[0xFDC..0xFE0].copy_from_slice(&crc.to_le_bytes());
        let mac = derive_digest(CTX_SB_V2, &[&dst[0x000..0xFE0]]);
        dst[0xFE0..0x1000].copy_from_slice(&mac);
        Ok(())
    }

    /// Decode and cryptographically authenticate a 4,096-byte superblock against
    /// `disk_capacity_blocks` fail-closed.
    pub fn decode(
        src: &[u8; BLK_BLOCK_SIZE],
        disk_capacity_blocks: u64,
    ) -> Result<Self, StorageError> {
        if src[0x000..0x008] != SB_MAGIC {
            return Err(StorageError::UnformattedOrCorrupt);
        }
        if read_u32(src, 0x008) != SB_VERSION
            || read_u32(src, 0x00C) != BLK_BLOCK_SIZE_U32
            || read_u64(src, 0x028) != WAL_START_BLOCK
            || read_u32(src, 0x030) != WAL_BLOCK_COUNT
            || read_u32(src, 0x034) != 0
            || read_u64(src, 0x038) != EXTENT_START_BLOCK
        {
            return Err(StorageError::WalCorrupt);
        }
        if !is_all_zero(&src[0x0A8..0xFDC]) {
            return Err(StorageError::WalCorrupt);
        }
        let stored_crc = read_u32(src, 0xFDC);
        if crc32c(&src[0x000..0xFDC]) != stored_crc {
            return Err(StorageError::WalCorrupt);
        }
        let mut stored_mac = ZERO_DIGEST;
        stored_mac.copy_from_slice(&src[0xFE0..0x1000]);
        let computed_mac = derive_digest(CTX_SB_V2, &[&src[0x000..0xFE0]]);
        if !ct_eq_32(&computed_mac, &stored_mac) {
            return Err(StorageError::WalCorrupt);
        }

        let total_blocks = read_u64(src, 0x020);
        if total_blocks < MIN_VOLUME_BLOCKS || total_blocks > disk_capacity_blocks {
            return Err(StorageError::WalCorrupt);
        }
        let sb_gen = read_u64(src, 0x040);
        if sb_gen == 0 {
            return Err(StorageError::WalCorrupt);
        }
        let root_extent_block = read_u64(src, 0x058);
        let mut merkle_root = ZERO_DIGEST;
        merkle_root.copy_from_slice(&src[0x060..0x080]);
        if root_extent_block == 0 {
            if merkle_root != ZERO_DIGEST {
                return Err(StorageError::WalCorrupt);
            }
        } else if root_extent_block < EXTENT_START_BLOCK || root_extent_block >= total_blocks {
            return Err(StorageError::WalCorrupt);
        }
        let alloc_root_block = read_u64(src, 0x080);
        if alloc_root_block < EXTENT_START_BLOCK || alloc_root_block >= total_blocks {
            return Err(StorageError::WalCorrupt);
        }
        let mut alloc_merkle_root = ZERO_DIGEST;
        alloc_merkle_root.copy_from_slice(&src[0x088..0x0A8]);
        let mut volume_uuid = [0u8; 16];
        volume_uuid.copy_from_slice(&src[0x010..0x020]);

        Ok(Self {
            volume_uuid,
            total_blocks,
            sb_gen,
            tx_seq: read_u64(src, 0x048),
            checkpoint_lsn: read_u64(src, 0x050),
            root_extent_block,
            merkle_root,
            alloc_root_block,
            alloc_merkle_root,
        })
    }

    /// Normative dual ping-pong selection rule (`VFS-SPEC §2.1`).
    pub fn select(
        blk0: &[u8; BLK_BLOCK_SIZE],
        blk1: &[u8; BLK_BLOCK_SIZE],
        disk_capacity_blocks: u64,
    ) -> Result<Self, StorageError> {
        let sb0 = Self::decode(blk0, disk_capacity_blocks).ok().filter(|s| (s.sb_gen & 1) == 0);
        let sb1 = Self::decode(blk1, disk_capacity_blocks).ok().filter(|s| (s.sb_gen & 1) == 1);
        match (sb0, sb1) {
            (Some(a), Some(b)) => match a.sb_gen.cmp(&b.sb_gen) {
                core::cmp::Ordering::Equal => Err(StorageError::WalCorrupt),
                core::cmp::Ordering::Greater => Ok(a),
                core::cmp::Ordering::Less => Ok(b),
            },
            (Some(a), None) => Ok(a),
            (None, Some(b)) => Ok(b),
            (None, None) => Err(StorageError::UnformattedOrCorrupt),
        }
    }
}

/// 136-byte descriptor for one isolated VFS domain volume inside [`CatalogRootBlock`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DomainDescriptor {
    pub volume_id: VolumeId,
    pub owner_domain: DomainId,
    pub live_epoch: Epoch,
    pub live_inode_tree: ExtentPtr,
    pub snap_table_block: ExtentPtr,
    pub domain_merkle_root: Digest,
}

impl DomainDescriptor {
    /// Compute canonical `CTX_DOMAIN_V2` digest binding `(volume_id, owner_domain, live_epoch,
    /// live_inode_tree.blake3, snap_table_block.blake3)` (`QA-031 §2`).
    pub fn compute_domain_merkle_root(
        volume_id: VolumeId,
        owner_domain: DomainId,
        live_epoch: Epoch,
        live_inode_tree: ExtentPtr,
        snap_table_block: ExtentPtr,
    ) -> Digest {
        derive_digest(
            CTX_DOMAIN_V2,
            &[
                &volume_id.get().to_le_bytes(),
                &owner_domain.get().to_le_bytes(),
                &live_epoch.get().to_le_bytes(),
                &live_inode_tree.blake3,
                &snap_table_block.blake3,
            ],
        )
    }

    pub fn write_to(&self, dst: &mut [u8]) {
        dst[0..8].copy_from_slice(&self.volume_id.get().to_le_bytes());
        dst[8..16].copy_from_slice(&self.owner_domain.get().to_le_bytes());
        dst[16..24].copy_from_slice(&self.live_epoch.get().to_le_bytes());
        self.live_inode_tree.write_to(&mut dst[24..64]);
        self.snap_table_block.write_to(&mut dst[64..104]);
        dst[104..136].copy_from_slice(&self.domain_merkle_root);
    }

    pub fn read_from(src: &[u8], total_blocks: u64) -> Result<Self, StorageError> {
        let volume_id = VolumeId::new(read_u64(src, 0)).ok_or(StorageError::VolumeCorrupt)?;
        let owner_domain = DomainId::new(read_u64(src, 8)).ok_or(StorageError::VolumeCorrupt)?;
        let live_epoch = Epoch::new(read_u64(src, 16)).ok_or(StorageError::VolumeCorrupt)?;
        let live_inode_tree = ExtentPtr::read_from(&src[24..64]);
        let snap_table_block = ExtentPtr::read_from(&src[64..104]);
        if !live_inode_tree.is_valid_for(total_blocks)
            || !snap_table_block.is_valid_for(total_blocks)
        {
            return Err(StorageError::VolumeCorrupt);
        }
        let mut domain_merkle_root = ZERO_DIGEST;
        domain_merkle_root.copy_from_slice(&src[104..136]);
        let expected = Self::compute_domain_merkle_root(
            volume_id,
            owner_domain,
            live_epoch,
            live_inode_tree,
            snap_table_block,
        );
        if !ct_eq_32(&expected, &domain_merkle_root) {
            return Err(StorageError::IntegrityError);
        }
        Ok(Self {
            volume_id,
            owner_domain,
            live_epoch,
            live_inode_tree,
            snap_table_block,
            domain_merkle_root,
        })
    }
}

/// 4,096-byte `CatalogRootBlock` (`*b"HCAT"`, up to 28 volumes; `VFS-SPEC §2.3`).
pub fn encode_catalog_root_block(
    tx_seq: u64,
    domains: &[DomainDescriptor],
    dst: &mut [u8; BLK_BLOCK_SIZE],
) -> Result<Digest, StorageError> {
    if domains.len() > MAX_VFS_VOLUMES {
        return Err(StorageError::VolumeTableFull);
    }
    dst.fill(0);
    dst[0..4].copy_from_slice(&CATALOG_MAGIC);
    dst[4..8].copy_from_slice(&SB_VERSION.to_le_bytes());
    dst[8..16].copy_from_slice(&tx_seq.to_le_bytes());
    let domain_len = u32::try_from(domains.len()).map_err(|_| StorageError::VolumeTableFull)?;
    dst[16..20].copy_from_slice(&domain_len.to_le_bytes());
    for (i, desc) in domains.iter().enumerate() {
        let off = 64 + i * DOMAIN_DESC_SIZE;
        desc.write_to(&mut dst[off..off + DOMAIN_DESC_SIZE]);
    }
    let digest = hash_meta_block(CTX_CATALOG_V2, dst);
    dst[32..64].copy_from_slice(&digest);
    Ok(digest)
}

/// Decode and authenticate a 4,096-byte `CatalogRootBlock`, verifying `expected_digest`
/// in constant time.
pub fn decode_catalog_root_block(
    src: &[u8; BLK_BLOCK_SIZE],
    expected_digest: &Digest,
    total_blocks: u64,
    out: &mut [Option<DomainDescriptor>; MAX_VFS_VOLUMES],
) -> Result<(u64, usize), StorageError> {
    if src[0..4] != CATALOG_MAGIC || read_u32(src, 4) != SB_VERSION {
        return Err(StorageError::VolumeCorrupt);
    }
    if !is_all_zero(&src[20..32]) {
        return Err(StorageError::VolumeCorrupt);
    }
    let mut stored = ZERO_DIGEST;
    stored.copy_from_slice(&src[32..64]);
    let computed = hash_meta_block(CTX_CATALOG_V2, src);
    if !ct_eq_32(&computed, &stored) || !ct_eq_32(&computed, expected_digest) {
        return Err(StorageError::IntegrityError);
    }
    let tx_seq = read_u64(src, 8);
    let count = read_u32(src, 16) as usize;
    if count > MAX_VFS_VOLUMES {
        return Err(StorageError::VolumeCorrupt);
    }
    out.fill(None);
    for (i, slot) in out.iter_mut().enumerate().take(count) {
        let off = 64 + i * DOMAIN_DESC_SIZE;
        *slot = Some(DomainDescriptor::read_from(
            &src[off..off + DOMAIN_DESC_SIZE],
            total_blocks,
        )?);
    }
    let unused_start = 64 + count * DOMAIN_DESC_SIZE;
    if !is_all_zero(&src[unused_start..BLK_BLOCK_SIZE]) {
        return Err(StorageError::VolumeCorrupt);
    }
    Ok((tx_seq, count))
}

/// Exact 256-byte file inode record (`VFS-SPEC §2.3`, `QA-031 §5`).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct InodeRecordV2 {
    pub file_id: FileId,
    pub byte_len: u64,
    pub extent_count: u32,
    pub flags: u32,
    pub direct_extents: [ExtentPtr; DIRECT_EXTENTS],
    pub indirect_root: ExtentPtr,
    pub file_merkle_root: Digest,
}

impl InodeRecordV2 {
    /// Required indirect `ExtentIndexBlock` depth (`0` = direct only, `1` = 5..=104 extents,
    /// `2` = `105..=10_004` extents; `QA-031 §5`).
    #[inline]
    pub const fn indirect_depth(&self) -> u8 {
        let ec = self.extent_count as usize;
        if ec <= DIRECT_EXTENTS {
            0
        } else if ec <= LEVEL1_MAX_EXTENTS {
            1
        } else {
            2
        }
    }

    /// Structural validation of byte length, extent count, flags, and pointer bounds.
    pub fn validate(&self, total_blocks: u64) -> Result<(), StorageError> {
        if self.flags != 0 || self.byte_len > MAX_FILE_BYTES {
            return Err(StorageError::VolumeCorrupt);
        }
        let expected_extents = u32::try_from(self.byte_len.div_ceil(BLK_BLOCK_SIZE as u64))
            .map_err(|_| StorageError::VolumeCorrupt)?;
        if self.extent_count != expected_extents || (self.extent_count as usize) > MAX_FILE_EXTENTS
        {
            return Err(StorageError::VolumeCorrupt);
        }
        let direct_used = (self.extent_count as usize).min(DIRECT_EXTENTS);
        for (i, ptr) in self.direct_extents.iter().enumerate() {
            if !ptr.is_valid_for(total_blocks) {
                return Err(StorageError::VolumeCorrupt);
            }
            if i < direct_used && ptr.is_empty() {
                return Err(StorageError::VolumeCorrupt);
            }
            if i >= direct_used && !ptr.is_empty() {
                return Err(StorageError::VolumeCorrupt);
            }
        }
        if !self.indirect_root.is_valid_for(total_blocks) {
            return Err(StorageError::VolumeCorrupt);
        }
        if (self.extent_count as usize) <= DIRECT_EXTENTS {
            if !self.indirect_root.is_empty() {
                return Err(StorageError::VolumeCorrupt);
            }
        } else if self.indirect_root.is_empty() {
            return Err(StorageError::VolumeCorrupt);
        }
        Ok(())
    }

    pub fn write_to(&self, dst: &mut [u8]) {
        dst[0x00..0x08].copy_from_slice(&self.file_id.0.to_le_bytes());
        dst[0x08..0x10].copy_from_slice(&self.byte_len.to_le_bytes());
        dst[0x10..0x14].copy_from_slice(&self.extent_count.to_le_bytes());
        dst[0x14..0x18].copy_from_slice(&self.flags.to_le_bytes());
        for (i, ext) in self.direct_extents.iter().enumerate() {
            let off = 0x18 + i * EXTENT_PTR_SIZE;
            ext.write_to(&mut dst[off..off + EXTENT_PTR_SIZE]);
        }
        self.indirect_root.write_to(&mut dst[0xB8..0xE0]);
        dst[0xE0..0x100].copy_from_slice(&self.file_merkle_root);
    }

    pub fn read_from(src: &[u8], total_blocks: u64) -> Result<Self, StorageError> {
        let mut direct_extents = [ExtentPtr::EMPTY; DIRECT_EXTENTS];
        for (i, ext) in direct_extents.iter_mut().enumerate() {
            let off = 0x18 + i * EXTENT_PTR_SIZE;
            *ext = ExtentPtr::read_from(&src[off..off + EXTENT_PTR_SIZE]);
        }
        let indirect_root = ExtentPtr::read_from(&src[0xB8..0xE0]);
        let mut file_merkle_root = ZERO_DIGEST;
        file_merkle_root.copy_from_slice(&src[0xE0..0x100]);
        let rec = Self {
            file_id: FileId(read_u64(src, 0x00)),
            byte_len: read_u64(src, 0x08),
            extent_count: read_u32(src, 0x10),
            flags: read_u32(src, 0x14),
            direct_extents,
            indirect_root,
            file_merkle_root,
        };
        rec.validate(total_blocks)?;
        Ok(rec)
    }
}

/// Encode a 4,096-byte `InodeLeafBlock` (`*b"HILF"`, `256` B header + `<= 15 × 256` B inodes).
pub fn encode_inode_leaf_block(
    inodes: &[InodeRecordV2],
    dst: &mut [u8; BLK_BLOCK_SIZE],
) -> Result<Digest, StorageError> {
    if inodes.is_empty() || inodes.len() > INODE_LEAF_MAX_ENTRIES {
        return Err(StorageError::InvalidArgument);
    }
    dst.fill(0);
    dst[0..4].copy_from_slice(&INODE_LEAF_MAGIC);
    dst[4..6].copy_from_slice(&2u16.to_le_bytes());
    let count_u16 = u16::try_from(inodes.len()).map_err(|_| StorageError::InvalidArgument)?;
    dst[6..8].copy_from_slice(&count_u16.to_le_bytes());
    for (i, rec) in inodes.iter().enumerate() {
        if i > 0 && rec.file_id <= inodes[i - 1].file_id {
            return Err(StorageError::InvalidArgument);
        }
        let off = INODE_LEAF_HEADER_SIZE + i * INODE_RECORD_SIZE;
        rec.write_to(&mut dst[off..off + INODE_RECORD_SIZE]);
    }
    let digest = hash_meta_block(CTX_INODE_LEAF_V2, dst);
    dst[32..64].copy_from_slice(&digest);
    Ok(digest)
}

/// Decode and verify an `InodeLeafBlock` against `expected_digest`.
pub fn decode_inode_leaf_block(
    src: &[u8; BLK_BLOCK_SIZE],
    expected_digest: &Digest,
    total_blocks: u64,
    out: &mut [InodeRecordV2; INODE_LEAF_MAX_ENTRIES],
) -> Result<usize, StorageError> {
    if src[0..4] != INODE_LEAF_MAGIC || read_u16(src, 4) != 2 {
        return Err(StorageError::VolumeCorrupt);
    }
    if !is_all_zero(&src[8..32]) || !is_all_zero(&src[64..INODE_LEAF_HEADER_SIZE]) {
        return Err(StorageError::VolumeCorrupt);
    }
    let mut stored = ZERO_DIGEST;
    stored.copy_from_slice(&src[32..64]);
    let computed = hash_meta_block(CTX_INODE_LEAF_V2, src);
    if !ct_eq_32(&computed, &stored) || !ct_eq_32(&computed, expected_digest) {
        return Err(StorageError::IntegrityError);
    }
    let count = usize::from(read_u16(src, 6));
    if count == 0 || count > INODE_LEAF_MAX_ENTRIES {
        return Err(StorageError::VolumeCorrupt);
    }
    for i in 0..count {
        let off = INODE_LEAF_HEADER_SIZE + i * INODE_RECORD_SIZE;
        let rec = InodeRecordV2::read_from(&src[off..off + INODE_RECORD_SIZE], total_blocks)?;
        if i > 0 && rec.file_id <= out[i - 1].file_id {
            return Err(StorageError::VolumeCorrupt);
        }
        out[i] = rec;
    }
    let unused_start = INODE_LEAF_HEADER_SIZE + count * INODE_RECORD_SIZE;
    if !is_all_zero(&src[unused_start..BLK_BLOCK_SIZE]) {
        return Err(StorageError::VolumeCorrupt);
    }
    Ok(count)
}

/// Entry inside a 4,096-byte `InodeInternalBlock` (`48` B).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct InodeIntEntry {
    pub min_file_id: FileId,
    pub child_ptr: ExtentPtr,
}

/// Encode a 4,096-byte `InodeInternalBlock` (`*b"HIIN"`, `96` B header + `<= 80 × 48` B + `160` B zero).
pub fn encode_inode_internal_block(
    children: &[InodeIntEntry],
    dst: &mut [u8; BLK_BLOCK_SIZE],
) -> Result<Digest, StorageError> {
    if children.is_empty() || children.len() > INODE_INT_MAX_ENTRIES {
        return Err(StorageError::InvalidArgument);
    }
    dst.fill(0);
    dst[0..4].copy_from_slice(&INODE_INT_MAGIC);
    dst[4..6].copy_from_slice(&2u16.to_le_bytes());
    let count_u16 = u16::try_from(children.len()).map_err(|_| StorageError::InvalidArgument)?;
    dst[6..8].copy_from_slice(&count_u16.to_le_bytes());
    for (i, ch) in children.iter().enumerate() {
        if i > 0 && ch.min_file_id <= children[i - 1].min_file_id {
            return Err(StorageError::InvalidArgument);
        }
        let off = INODE_INT_HEADER_SIZE + i * INODE_INT_ENTRY_SIZE;
        dst[off..off + 8].copy_from_slice(&ch.min_file_id.0.to_le_bytes());
        ch.child_ptr.write_to(&mut dst[off + 8..off + 48]);
    }
    let digest = hash_meta_block(CTX_INODE_INT_V2, dst);
    dst[32..64].copy_from_slice(&digest);
    Ok(digest)
}

/// Decode and verify an `InodeInternalBlock` against `expected_digest`.
pub fn decode_inode_internal_block(
    src: &[u8; BLK_BLOCK_SIZE],
    expected_digest: &Digest,
    total_blocks: u64,
    out: &mut [InodeIntEntry; INODE_INT_MAX_ENTRIES],
) -> Result<usize, StorageError> {
    if src[0..4] != INODE_INT_MAGIC || read_u16(src, 4) != 2 {
        return Err(StorageError::VolumeCorrupt);
    }
    if !is_all_zero(&src[8..32]) || !is_all_zero(&src[64..INODE_INT_HEADER_SIZE]) {
        return Err(StorageError::VolumeCorrupt);
    }
    let mut stored = ZERO_DIGEST;
    stored.copy_from_slice(&src[32..64]);
    let computed = hash_meta_block(CTX_INODE_INT_V2, src);
    if !ct_eq_32(&computed, &stored) || !ct_eq_32(&computed, expected_digest) {
        return Err(StorageError::IntegrityError);
    }
    let count = usize::from(read_u16(src, 6));
    if count == 0 || count > INODE_INT_MAX_ENTRIES {
        return Err(StorageError::VolumeCorrupt);
    }
    for i in 0..count {
        let off = INODE_INT_HEADER_SIZE + i * INODE_INT_ENTRY_SIZE;
        let min_file_id = FileId(read_u64(src, off));
        let child_ptr = ExtentPtr::read_from(&src[off + 8..off + 48]);
        if child_ptr.is_empty() || !child_ptr.is_valid_for(total_blocks) {
            return Err(StorageError::VolumeCorrupt);
        }
        if i > 0 && min_file_id <= out[i - 1].min_file_id {
            return Err(StorageError::VolumeCorrupt);
        }
        out[i] = InodeIntEntry {
            min_file_id,
            child_ptr,
        };
    }
    let unused_start = INODE_INT_HEADER_SIZE + count * INODE_INT_ENTRY_SIZE;
    if !is_all_zero(&src[unused_start..BLK_BLOCK_SIZE]) {
        return Err(StorageError::VolumeCorrupt);
    }
    Ok(count)
}

/// Encode a 4,096-byte `ExtentIndexBlock` (`*b"HEIX"`, `level` in `1 | 2`, `<= 100` `ExtentPtr`s).
pub fn encode_extent_index_block(
    level: u8,
    ptrs: &[ExtentPtr],
    dst: &mut [u8; BLK_BLOCK_SIZE],
) -> Result<Digest, StorageError> {
    if !matches!(level, 1 | 2) || ptrs.is_empty() || ptrs.len() > EXTENT_IDX_MAX_PTRS {
        return Err(StorageError::InvalidArgument);
    }
    dst.fill(0);
    dst[0..4].copy_from_slice(&EXTENT_IDX_MAGIC);
    dst[4..6].copy_from_slice(&2u16.to_le_bytes());
    dst[6] = level;
    dst[7] = 0;
    let count_u16 = u16::try_from(ptrs.len()).map_err(|_| StorageError::InvalidArgument)?;
    dst[8..10].copy_from_slice(&count_u16.to_le_bytes());
    for (i, ptr) in ptrs.iter().enumerate() {
        let off = EXTENT_IDX_HEADER_SIZE + i * EXTENT_PTR_SIZE;
        ptr.write_to(&mut dst[off..off + EXTENT_PTR_SIZE]);
    }
    let digest = hash_meta_block(CTX_EXTENT_IDX_V2, dst);
    dst[32..64].copy_from_slice(&digest);
    Ok(digest)
}

/// Decode and authenticate an `ExtentIndexBlock`, enforcing `level == expected_level`.
pub fn decode_extent_index_block(
    src: &[u8; BLK_BLOCK_SIZE],
    expected_digest: &Digest,
    expected_level: u8,
    total_blocks: u64,
    out: &mut [ExtentPtr; EXTENT_IDX_MAX_PTRS],
) -> Result<usize, StorageError> {
    if src[0..4] != EXTENT_IDX_MAGIC || read_u16(src, 4) != 2 || src[6] != expected_level || src[7] != 0 {
        return Err(StorageError::VolumeCorrupt);
    }
    if !is_all_zero(&src[10..32]) || !is_all_zero(&src[64..EXTENT_IDX_HEADER_SIZE]) {
        return Err(StorageError::VolumeCorrupt);
    }
    let mut stored = ZERO_DIGEST;
    stored.copy_from_slice(&src[32..64]);
    let computed = hash_meta_block(CTX_EXTENT_IDX_V2, src);
    if !ct_eq_32(&computed, &stored) || !ct_eq_32(&computed, expected_digest) {
        return Err(StorageError::IntegrityError);
    }
    let count = usize::from(read_u16(src, 8));
    if count == 0 || count > EXTENT_IDX_MAX_PTRS {
        return Err(StorageError::VolumeCorrupt);
    }
    for (i, slot) in out.iter_mut().enumerate().take(count) {
        let off = EXTENT_IDX_HEADER_SIZE + i * EXTENT_PTR_SIZE;
        let ptr = ExtentPtr::read_from(&src[off..off + EXTENT_PTR_SIZE]);
        if ptr.is_empty() || !ptr.is_valid_for(total_blocks) {
            return Err(StorageError::VolumeCorrupt);
        }
        *slot = ptr;
    }
    let unused_start = EXTENT_IDX_HEADER_SIZE + count * EXTENT_PTR_SIZE;
    if !is_all_zero(&src[unused_start..BLK_BLOCK_SIZE]) {
        return Err(StorageError::VolumeCorrupt);
    }
    Ok(count)
}

/// 96-byte snapshot metadata record stored in [`encode_snap_table_block`] (`QA-031 §5`).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct SnapshotRecordV2 {
    pub snap_id: SnapshotId,
    pub created_tx_seq: u64,
    pub file_count: u32,
    pub inode_tree_root: ExtentPtr,
    pub snap_merkle_root: Digest,
}

impl SnapshotRecordV2 {
    pub fn write_to(&self, dst: &mut [u8]) {
        dst[0..8].copy_from_slice(&self.snap_id.0.to_le_bytes());
        dst[8..16].copy_from_slice(&self.created_tx_seq.to_le_bytes());
        dst[16..20].copy_from_slice(&self.file_count.to_le_bytes());
        dst[20..24].copy_from_slice(&0u32.to_le_bytes());
        self.inode_tree_root.write_to(&mut dst[24..64]);
        dst[64..96].copy_from_slice(&self.snap_merkle_root);
    }

    pub fn read_from(src: &[u8], total_blocks: u64) -> Result<Self, StorageError> {
        if read_u32(src, 20) != 0 {
            return Err(StorageError::VolumeCorrupt);
        }
        let file_count = read_u32(src, 16);
        let inode_tree_root = ExtentPtr::read_from(&src[24..64]);
        if !inode_tree_root.is_valid_for(total_blocks) {
            return Err(StorageError::VolumeCorrupt);
        }
        if (file_count == 0) != inode_tree_root.is_empty() {
            return Err(StorageError::VolumeCorrupt);
        }
        let mut snap_merkle_root = ZERO_DIGEST;
        snap_merkle_root.copy_from_slice(&src[64..96]);
        if file_count == 0 && !ct_eq_32(&snap_merkle_root, &empty_root()) {
            return Err(StorageError::VolumeCorrupt);
        }
        Ok(Self {
            snap_id: SnapshotId(read_u64(src, 0)),
            created_tx_seq: read_u64(src, 8),
            file_count,
            inode_tree_root,
            snap_merkle_root,
        })
    }
}

/// Encode a 4,096-byte `SnapTableBlock` (`*b"HSNP"`, `64` B header + `<= 42 × 96` B).
pub fn encode_snap_table_block(
    snaps: &[SnapshotRecordV2],
    dst: &mut [u8; BLK_BLOCK_SIZE],
) -> Result<Digest, StorageError> {
    if snaps.is_empty() || snaps.len() > MAX_SNAPSHOTS_PER_VOL {
        return Err(StorageError::InvalidArgument);
    }
    dst.fill(0);
    dst[0..4].copy_from_slice(&SNAP_TBL_MAGIC);
    dst[4..6].copy_from_slice(&2u16.to_le_bytes());
    let count_u16 = u16::try_from(snaps.len()).map_err(|_| StorageError::InvalidArgument)?;
    dst[6..8].copy_from_slice(&count_u16.to_le_bytes());
    for (i, s) in snaps.iter().enumerate() {
        let off = SNAP_TBL_HEADER_SIZE + i * SNAP_RECORD_SIZE;
        s.write_to(&mut dst[off..off + SNAP_RECORD_SIZE]);
    }
    let digest = hash_meta_block(CTX_SNAP_TBL_V2, dst);
    dst[32..64].copy_from_slice(&digest);
    Ok(digest)
}

/// Decode and authenticate a 4,096-byte `SnapTableBlock`.
pub fn decode_snap_table_block(
    src: &[u8; BLK_BLOCK_SIZE],
    expected_digest: &Digest,
    total_blocks: u64,
    out: &mut [Option<SnapshotRecordV2>; MAX_SNAPSHOTS_PER_VOL],
) -> Result<usize, StorageError> {
    if src[0..4] != SNAP_TBL_MAGIC || read_u16(src, 4) != 2 || !is_all_zero(&src[8..32]) {
        return Err(StorageError::VolumeCorrupt);
    }
    let mut stored = ZERO_DIGEST;
    stored.copy_from_slice(&src[32..64]);
    let computed = hash_meta_block(CTX_SNAP_TBL_V2, src);
    if !ct_eq_32(&computed, &stored) || !ct_eq_32(&computed, expected_digest) {
        return Err(StorageError::IntegrityError);
    }
    let count = usize::from(read_u16(src, 6));
    if count == 0 || count > MAX_SNAPSHOTS_PER_VOL {
        return Err(StorageError::VolumeCorrupt);
    }
    out.fill(None);
    for (i, slot) in out.iter_mut().enumerate().take(count) {
        let off = SNAP_TBL_HEADER_SIZE + i * SNAP_RECORD_SIZE;
        *slot = Some(SnapshotRecordV2::read_from(
            &src[off..off + SNAP_RECORD_SIZE],
            total_blocks,
        )?);
    }
    let unused_start = SNAP_TBL_HEADER_SIZE + count * SNAP_RECORD_SIZE;
    if !is_all_zero(&src[unused_start..BLK_BLOCK_SIZE]) {
        return Err(StorageError::VolumeCorrupt);
    }
    Ok(count)
}

/// Compact 4-byte per-block allocation & `CoW` refcount record (`QA-031 §5`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct AllocEntry {
    /// `0` = free, `1..=28` = `vol_slot + 1`, `0xFF` = global checkpoint metadata.
    pub owner_vol_slot: u8,
    pub flags: u8,
    pub refcount: u16,
}

impl AllocEntry {
    pub const FREE: Self = Self {
        owner_vol_slot: ALLOC_OWNER_FREE,
        flags: 0,
        refcount: 0,
    };

    #[inline]
    pub const fn is_free(self) -> bool {
        self.refcount == 0
    }

    #[inline]
    pub const fn is_valid(self) -> bool {
        if (self.flags & !ALLOC_FLAGS_KNOWN) != 0 {
            return false;
        }
        if self.refcount == 0 {
            self.owner_vol_slot == ALLOC_OWNER_FREE && self.flags == 0
        } else {
            (self.owner_vol_slot >= 1 && (self.owner_vol_slot as usize) <= MAX_VFS_VOLUMES)
                || self.owner_vol_slot == ALLOC_OWNER_SHARED_META
        }
    }
}

/// Encode a 4,096-byte `AllocTreeLeafBlock` (`*b"HALL"`, `96` B header + `<= 1000 × 4` B).
pub fn encode_alloc_leaf_block(
    base_block: u64,
    entries: &[AllocEntry],
    dst: &mut [u8; BLK_BLOCK_SIZE],
) -> Result<Digest, StorageError> {
    if entries.is_empty() || entries.len() > ALLOC_LEAF_ENTRIES {
        return Err(StorageError::InvalidArgument);
    }
    dst.fill(0);
    dst[0..4].copy_from_slice(&ALLOC_LEAF_MAGIC);
    dst[4..6].copy_from_slice(&2u16.to_le_bytes());
    let count_u16 = u16::try_from(entries.len()).map_err(|_| StorageError::InvalidArgument)?;
    dst[6..8].copy_from_slice(&count_u16.to_le_bytes());
    dst[8..16].copy_from_slice(&base_block.to_le_bytes());
    for (i, e) in entries.iter().enumerate() {
        let off = ALLOC_LEAF_HEADER_SIZE + i * 4;
        dst[off] = e.owner_vol_slot;
        dst[off + 1] = e.flags;
        dst[off + 2..off + 4].copy_from_slice(&e.refcount.to_le_bytes());
    }
    let digest = hash_meta_block(CTX_ALLOC_V2, dst);
    dst[32..64].copy_from_slice(&digest);
    Ok(digest)
}

/// Decode and authenticate an `AllocTreeLeafBlock` directly into `out[..entry_count]`.
pub fn decode_alloc_leaf_block(
    src: &[u8; BLK_BLOCK_SIZE],
    expected_digest: &Digest,
    expected_base_block: u64,
    out: &mut [AllocEntry],
) -> Result<usize, StorageError> {
    if src[0..4] != ALLOC_LEAF_MAGIC || read_u16(src, 4) != 2 {
        return Err(StorageError::VolumeCorrupt);
    }
    if !is_all_zero(&src[16..32]) || !is_all_zero(&src[64..ALLOC_LEAF_HEADER_SIZE]) {
        return Err(StorageError::VolumeCorrupt);
    }
    let mut stored = ZERO_DIGEST;
    stored.copy_from_slice(&src[32..64]);
    let computed = hash_meta_block(CTX_ALLOC_V2, src);
    if !ct_eq_32(&computed, &stored) || !ct_eq_32(&computed, expected_digest) {
        return Err(StorageError::IntegrityError);
    }
    let count = usize::from(read_u16(src, 6));
    let base_block = read_u64(src, 8);
    if count == 0 || count > ALLOC_LEAF_ENTRIES || count > out.len() || base_block != expected_base_block {
        return Err(StorageError::VolumeCorrupt);
    }
    for (i, slot) in out.iter_mut().enumerate().take(count) {
        let off = ALLOC_LEAF_HEADER_SIZE + i * 4;
        let entry = AllocEntry {
            owner_vol_slot: src[off],
            flags: src[off + 1],
            refcount: read_u16(src, off + 2),
        };
        if !entry.is_valid() {
            return Err(StorageError::VolumeCorrupt);
        }
        *slot = entry;
    }
    let unused_start = ALLOC_LEAF_HEADER_SIZE + count * 4;
    if !is_all_zero(&src[unused_start..BLK_BLOCK_SIZE]) {
        return Err(StorageError::VolumeCorrupt);
    }
    Ok(count)
}

/// Encode a 4,096-byte `AllocTreeRootBlock` (`*b"HALR"`, `96` B header + `<= 100 × 40` B).
pub fn encode_alloc_root_block(
    total_blocks: u64,
    leaf_ptrs: &[ExtentPtr],
    dst: &mut [u8; BLK_BLOCK_SIZE],
) -> Result<Digest, StorageError> {
    if leaf_ptrs.is_empty() || leaf_ptrs.len() > ALLOC_ROOT_MAX_LEAVES {
        return Err(StorageError::InvalidArgument);
    }
    dst.fill(0);
    dst[0..4].copy_from_slice(&ALLOC_ROOT_MAGIC);
    dst[4..6].copy_from_slice(&2u16.to_le_bytes());
    let count_u16 = u16::try_from(leaf_ptrs.len()).map_err(|_| StorageError::InvalidArgument)?;
    dst[6..8].copy_from_slice(&count_u16.to_le_bytes());
    dst[8..16].copy_from_slice(&total_blocks.to_le_bytes());
    for (i, ptr) in leaf_ptrs.iter().enumerate() {
        let off = ALLOC_ROOT_HEADER_SIZE + i * EXTENT_PTR_SIZE;
        ptr.write_to(&mut dst[off..off + EXTENT_PTR_SIZE]);
    }
    let digest = hash_meta_block(CTX_ALLOC_V2, dst);
    dst[32..64].copy_from_slice(&digest);
    Ok(digest)
}

/// Decode and authenticate an `AllocTreeRootBlock`.
pub fn decode_alloc_root_block(
    src: &[u8; BLK_BLOCK_SIZE],
    expected_digest: &Digest,
    expected_total_blocks: u64,
    out: &mut [ExtentPtr; ALLOC_ROOT_MAX_LEAVES],
) -> Result<usize, StorageError> {
    if src[0..4] != ALLOC_ROOT_MAGIC || read_u16(src, 4) != 2 {
        return Err(StorageError::VolumeCorrupt);
    }
    if !is_all_zero(&src[16..32]) || !is_all_zero(&src[64..ALLOC_ROOT_HEADER_SIZE]) {
        return Err(StorageError::VolumeCorrupt);
    }
    let mut stored = ZERO_DIGEST;
    stored.copy_from_slice(&src[32..64]);
    let computed = hash_meta_block(CTX_ALLOC_V2, src);
    if !ct_eq_32(&computed, &stored) || !ct_eq_32(&computed, expected_digest) {
        return Err(StorageError::IntegrityError);
    }
    let count = usize::from(read_u16(src, 6));
    let total_blocks = read_u64(src, 8);
    if count == 0 || count > ALLOC_ROOT_MAX_LEAVES || total_blocks != expected_total_blocks {
        return Err(StorageError::VolumeCorrupt);
    }
    for (i, slot) in out.iter_mut().enumerate().take(count) {
        let off = ALLOC_ROOT_HEADER_SIZE + i * EXTENT_PTR_SIZE;
        let ptr = ExtentPtr::read_from(&src[off..off + EXTENT_PTR_SIZE]);
        if ptr.is_empty() || !ptr.is_valid_for(total_blocks) {
            return Err(StorageError::VolumeCorrupt);
        }
        *slot = ptr;
    }
    let unused_start = ALLOC_ROOT_HEADER_SIZE + count * EXTENT_PTR_SIZE;
    if !is_all_zero(&src[unused_start..BLK_BLOCK_SIZE]) {
        return Err(StorageError::VolumeCorrupt);
    }
    Ok(count)
}

/// Encode a 4,096-byte chained `FreedListBlock` (`*b"HFRL"`, `96` B header carrying
/// `next_freed: ExtentPtr` + `<= 500 × 8` B block addresses; `QA-031 §5`).
pub fn encode_freed_list_block(
    next_freed: ExtentPtr,
    addrs: &[u64],
    dst: &mut [u8; BLK_BLOCK_SIZE],
) -> Result<Digest, StorageError> {
    if addrs.is_empty() || addrs.len() > FREED_LIST_MAX_ADDRS {
        return Err(StorageError::InvalidArgument);
    }
    dst.fill(0);
    dst[0..4].copy_from_slice(&FREED_LIST_MAGIC);
    dst[4..6].copy_from_slice(&2u16.to_le_bytes());
    let count_u16 = u16::try_from(addrs.len()).map_err(|_| StorageError::InvalidArgument)?;
    dst[6..8].copy_from_slice(&count_u16.to_le_bytes());
    dst[8..16].copy_from_slice(&next_freed.block_addr.to_le_bytes());
    dst[64..96].copy_from_slice(&next_freed.blake3);
    for (i, &addr) in addrs.iter().enumerate() {
        let off = FREED_LIST_HEADER_SIZE + i * 8;
        dst[off..off + 8].copy_from_slice(&addr.to_le_bytes());
    }
    let digest = hash_meta_block(CTX_FREED_V2, dst);
    dst[32..64].copy_from_slice(&digest);
    Ok(digest)
}

/// Decode and authenticate a 4,096-byte `FreedListBlock`.
pub fn decode_freed_list_block(
    src: &[u8; BLK_BLOCK_SIZE],
    expected_digest: &Digest,
    total_blocks: u64,
    out: &mut [u64; FREED_LIST_MAX_ADDRS],
) -> Result<(ExtentPtr, usize), StorageError> {
    if src[0..4] != FREED_LIST_MAGIC || read_u16(src, 4) != 2 || !is_all_zero(&src[16..32]) {
        return Err(StorageError::WalCorrupt);
    }
    let mut stored = ZERO_DIGEST;
    stored.copy_from_slice(&src[32..64]);
    let computed = hash_meta_block(CTX_FREED_V2, src);
    if !ct_eq_32(&computed, &stored) || !ct_eq_32(&computed, expected_digest) {
        return Err(StorageError::WalCorrupt);
    }
    let count = usize::from(read_u16(src, 6));
    if count == 0 || count > FREED_LIST_MAX_ADDRS {
        return Err(StorageError::WalCorrupt);
    }
    let mut next_hash = ZERO_DIGEST;
    next_hash.copy_from_slice(&src[64..96]);
    let next_freed = ExtentPtr {
        block_addr: read_u64(src, 8),
        blake3: next_hash,
    };
    if !next_freed.is_valid_for(total_blocks) {
        return Err(StorageError::WalCorrupt);
    }
    for (i, slot) in out.iter_mut().enumerate().take(count) {
        let off = FREED_LIST_HEADER_SIZE + i * 8;
        let addr = read_u64(src, off);
        if addr < EXTENT_START_BLOCK || addr >= total_blocks {
            return Err(StorageError::WalCorrupt);
        }
        *slot = addr;
    }
    let unused_start = FREED_LIST_HEADER_SIZE + count * 8;
    if !is_all_zero(&src[unused_start..BLK_BLOCK_SIZE]) {
        return Err(StorageError::WalCorrupt);
    }
    Ok((next_freed, count))
}

#[inline]
pub(crate) fn is_all_zero(slice: &[u8]) -> bool {
    slice.iter().all(|&b| b == 0)
}

#[inline]
pub(crate) fn read_u16(src: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([src[off], src[off + 1]])
}

#[inline]
pub(crate) fn read_u32(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
pub(crate) fn read_u64(src: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        src[off],
        src[off + 1],
        src[off + 2],
        src[off + 3],
        src[off + 4],
        src[off + 5],
        src[off + 6],
        src[off + 7],
    ])
}
