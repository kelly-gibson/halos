//! Bounded 64-block Circular Append-Only Metadata WAL (`WalBlockV2`, `blocks 2..=65`)
//! and metadata-only `WalDeltaOp` codecs (`VFS-SPEC-v0_6_0.md §2.2`, `QA-031 §2, §5`).

use halos_abi::storage::{BLK_BLOCK_SIZE, FileId, SnapshotId, StorageError};
use halos_abi::types::{DomainId, Epoch, VolumeId};
use halos_abi::wire::{WireCodec, WireError, WireReader, WireWriter};

use crate::crypto::{CTX_WAL_V2, Digest, ZERO_DIGEST, crc32c_parts, ct_eq_32, derive_digest};
use crate::format::{
    EXTENT_START_BLOCK, ExtentPtr, INODE_RECORD_SIZE, InodeRecordV2, SnapshotRecordV2,
    WAL_BLOCK_COUNT, WAL_START_BLOCK, is_all_zero, read_u16, read_u32, read_u64,
};

pub const WAL_MAGIC: [u8; 4] = *b"HWB2";
pub const WAL_VERSION: u16 = 2;
pub const WAL_HEADER_SIZE: usize = 72;
pub const WAL_PAYLOAD_CAP: usize = BLK_BLOCK_SIZE - WAL_HEADER_SIZE;
pub const WAL_MAX_OPS_PER_BLOCK: usize = 32;
pub const WAL_INLINE_FREED_MAX: usize = 16;

const _: () = {
    assert!(WAL_HEADER_SIZE == 72);
    assert!(WAL_PAYLOAD_CAP == 4024);
};

/// Map logical WAL sequence `lsn` to its deterministic circular ring block in `2..=65`.
#[inline]
pub const fn wal_phys_block(lsn: u64) -> u64 {
    WAL_START_BLOCK + (lsn % (WAL_BLOCK_COUNT as u64))
}

/// Compact freed-extent list reference carried inside metadata-only [`WalDeltaOp`]s.
///
/// Up to 16 freed physical blocks are carried inline; if a transaction frees `> 16`
/// blocks (e.g., deleting or truncating a multi-megabyte file), `indirect` points to
/// a flushed 4 KiB chained `FreedListBlock` (`*b"HFRL"`).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct FreedExtentRef {
    pub inline_count: u8,
    pub inline_addrs: [u64; WAL_INLINE_FREED_MAX],
    pub indirect: ExtentPtr,
}

const WAL_INLINE_FREED_MAX_U32: u32 = 16;
const _: () = assert!(WAL_INLINE_FREED_MAX_U32 as usize == WAL_INLINE_FREED_MAX);

impl FreedExtentRef {
    pub const EMPTY: Self = Self {
        inline_count: 0,
        inline_addrs: [0u64; WAL_INLINE_FREED_MAX],
        indirect: ExtentPtr::EMPTY,
    };

    #[inline]
    pub fn inline_slice(&self) -> &[u64] {
        let n = usize::from(self.inline_count).min(WAL_INLINE_FREED_MAX);
        &self.inline_addrs[..n]
    }

    pub fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        let n = usize::from(self.inline_count);
        if n > WAL_INLINE_FREED_MAX {
            return Err(WireError::CountExceedsMax {
                count: u32::from(self.inline_count),
                max: WAL_INLINE_FREED_MAX_U32,
            });
        }
        w.write_u8(self.inline_count)?;
        for &addr in &self.inline_addrs[..n] {
            w.write_u64(addr)?;
        }
        w.write_u64(self.indirect.block_addr)?;
        w.write_bytes(&self.indirect.blake3)
    }

    pub fn decode(r: &mut WireReader<'_>, total_blocks: u64) -> Result<Self, StorageError> {
        let inline_count = r.read_u8().map_err(|_| StorageError::WalCorrupt)?;
        let n = usize::from(inline_count);
        if n > WAL_INLINE_FREED_MAX {
            return Err(StorageError::WalCorrupt);
        }
        let mut inline_addrs = [0u64; WAL_INLINE_FREED_MAX];
        for slot in inline_addrs.iter_mut().take(n) {
            let addr = r.read_u64().map_err(|_| StorageError::WalCorrupt)?;
            if addr < EXTENT_START_BLOCK || addr >= total_blocks {
                return Err(StorageError::WalCorrupt);
            }
            *slot = addr;
        }
        let ind_addr = r.read_u64().map_err(|_| StorageError::WalCorrupt)?;
        let ind_hash = r.read_bytes::<32>().map_err(|_| StorageError::WalCorrupt)?;
        let indirect = ExtentPtr {
            block_addr: ind_addr,
            blake3: ind_hash,
        };
        if !indirect.is_valid_for(total_blocks) {
            return Err(StorageError::WalCorrupt);
        }
        Ok(Self {
            inline_count,
            inline_addrs,
            indirect,
        })
    }
}

/// Metadata-only transactional WAL delta operation (`VFS-SPEC §2.2`).
///
/// File data bytes are NEVER stored in `WalBlockV2`; every `CoW` extent block
/// referenced here was written and flushed in Phases A–B before this WAL record.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum WalDeltaOp {
    UpsertFileInode {
        volume_id: VolumeId,
        domain_epoch: Epoch,
        inode: InodeRecordV2,
        freed_extents: FreedExtentRef,
    },
    DeleteFileInode {
        volume_id: VolumeId,
        domain_epoch: Epoch,
        file_id: FileId,
        freed_extents: FreedExtentRef,
    },
    CreateSnapshot {
        volume_id: VolumeId,
        domain_epoch: Epoch,
        snapshot: SnapshotRecordV2,
    },
    RestoreSnapshot {
        volume_id: VolumeId,
        domain_epoch: Epoch,
        snap_id: SnapshotId,
        freed_extents: FreedExtentRef,
    },
    DeleteSnapshot {
        volume_id: VolumeId,
        domain_epoch: Epoch,
        snap_id: SnapshotId,
        freed_extents: FreedExtentRef,
    },
    CreateOrExpireDomain {
        volume_id: VolumeId,
        new_epoch: Epoch,
        owner_domain: DomainId,
        is_expire: bool,
        freed_extents: FreedExtentRef,
    },
}

impl WalDeltaOp {
    pub fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match self {
            Self::UpsertFileInode {
                volume_id,
                domain_epoch,
                inode,
                freed_extents,
            } => {
                w.write_u8(1)?;
                volume_id.encode(w)?;
                domain_epoch.encode(w)?;
                let mut ibuf = [0u8; INODE_RECORD_SIZE];
                inode.write_to(&mut ibuf);
                w.write_bytes(&ibuf)?;
                freed_extents.encode(w)
            }
            Self::DeleteFileInode {
                volume_id,
                domain_epoch,
                file_id,
                freed_extents,
            } => {
                w.write_u8(2)?;
                volume_id.encode(w)?;
                domain_epoch.encode(w)?;
                file_id.encode(w)?;
                freed_extents.encode(w)
            }
            Self::CreateSnapshot {
                volume_id,
                domain_epoch,
                snapshot,
            } => {
                w.write_u8(3)?;
                volume_id.encode(w)?;
                domain_epoch.encode(w)?;
                let mut sbuf = [0u8; 96];
                snapshot.write_to(&mut sbuf);
                w.write_bytes(&sbuf)
            }
            Self::RestoreSnapshot {
                volume_id,
                domain_epoch,
                snap_id,
                freed_extents,
            } => {
                w.write_u8(4)?;
                volume_id.encode(w)?;
                domain_epoch.encode(w)?;
                snap_id.encode(w)?;
                freed_extents.encode(w)
            }
            Self::DeleteSnapshot {
                volume_id,
                domain_epoch,
                snap_id,
                freed_extents,
            } => {
                w.write_u8(5)?;
                volume_id.encode(w)?;
                domain_epoch.encode(w)?;
                snap_id.encode(w)?;
                freed_extents.encode(w)
            }
            Self::CreateOrExpireDomain {
                volume_id,
                new_epoch,
                owner_domain,
                is_expire,
                freed_extents,
            } => {
                w.write_u8(6)?;
                volume_id.encode(w)?;
                new_epoch.encode(w)?;
                owner_domain.encode(w)?;
                w.write_u8(u8::from(*is_expire))?;
                freed_extents.encode(w)
            }
        }
    }

    pub fn decode(r: &mut WireReader<'_>, total_blocks: u64) -> Result<Self, StorageError> {
        let tag = r.read_u8().map_err(|_| StorageError::WalCorrupt)?;
        match tag {
            1 => {
                let volume_id = VolumeId::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let domain_epoch = Epoch::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let ibuf = r
                    .read_bytes::<INODE_RECORD_SIZE>()
                    .map_err(|_| StorageError::WalCorrupt)?;
                let inode = InodeRecordV2::read_from(&ibuf, total_blocks)
                    .map_err(|_| StorageError::WalCorrupt)?;
                let freed_extents = FreedExtentRef::decode(r, total_blocks)?;
                Ok(Self::UpsertFileInode {
                    volume_id,
                    domain_epoch,
                    inode,
                    freed_extents,
                })
            }
            2 => {
                let volume_id = VolumeId::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let domain_epoch = Epoch::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let file_id = FileId::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let freed_extents = FreedExtentRef::decode(r, total_blocks)?;
                Ok(Self::DeleteFileInode {
                    volume_id,
                    domain_epoch,
                    file_id,
                    freed_extents,
                })
            }
            3 => {
                let volume_id = VolumeId::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let domain_epoch = Epoch::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let sbuf = r.read_bytes::<96>().map_err(|_| StorageError::WalCorrupt)?;
                let snapshot = SnapshotRecordV2::read_from(&sbuf, total_blocks)
                    .map_err(|_| StorageError::WalCorrupt)?;
                Ok(Self::CreateSnapshot {
                    volume_id,
                    domain_epoch,
                    snapshot,
                })
            }
            4 => {
                let volume_id = VolumeId::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let domain_epoch = Epoch::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let snap_id = SnapshotId::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let freed_extents = FreedExtentRef::decode(r, total_blocks)?;
                Ok(Self::RestoreSnapshot {
                    volume_id,
                    domain_epoch,
                    snap_id,
                    freed_extents,
                })
            }
            5 => {
                let volume_id = VolumeId::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let domain_epoch = Epoch::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let snap_id = SnapshotId::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let freed_extents = FreedExtentRef::decode(r, total_blocks)?;
                Ok(Self::DeleteSnapshot {
                    volume_id,
                    domain_epoch,
                    snap_id,
                    freed_extents,
                })
            }
            6 => {
                let volume_id = VolumeId::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let new_epoch = Epoch::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let owner_domain = DomainId::decode(r).map_err(|_| StorageError::WalCorrupt)?;
                let is_expire = match r.read_u8().map_err(|_| StorageError::WalCorrupt)? {
                    0 => false,
                    1 => true,
                    _ => return Err(StorageError::WalCorrupt),
                };
                let freed_extents = FreedExtentRef::decode(r, total_blocks)?;
                Ok(Self::CreateOrExpireDomain {
                    volume_id,
                    new_epoch,
                    owner_domain,
                    is_expire,
                    freed_extents,
                })
            }
            _ => Err(StorageError::WalCorrupt),
        }
    }
}

/// Decoded header of a 4,096-byte [`WalBlockV2`] (`72` B LE; `VFS-SPEC §2.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct WalBlockHeaderV2 {
    pub op_count: u16,
    pub lsn: u64,
    pub tx_seq: u64,
    pub base_checkpoint_lsn: u64,
    pub payload_len: u32,
    pub crc32c: u32,
    pub block_blake3: Digest,
}

/// Encode `1..=32` [`WalDeltaOp`] records into one authenticated 4,096-byte
/// `WalBlockV2` (`VFS-SPEC §2.2`).
pub fn encode_wal_block_v2(
    lsn: u64,
    tx_seq: u64,
    base_checkpoint_lsn: u64,
    ops: &[WalDeltaOp],
    dst: &mut [u8; BLK_BLOCK_SIZE],
) -> Result<(), StorageError> {
    if ops.is_empty() || ops.len() > WAL_MAX_OPS_PER_BLOCK {
        return Err(StorageError::InvalidArgument);
    }
    if lsn < base_checkpoint_lsn || (lsn - base_checkpoint_lsn) >= u64::from(WAL_BLOCK_COUNT) {
        return Err(StorageError::WalFull);
    }
    dst.fill(0);
    let payload_len = {
        let mut w = WireWriter::new(&mut dst[WAL_HEADER_SIZE..BLK_BLOCK_SIZE]);
        for op in ops {
            op.encode(&mut w).map_err(|_| StorageError::WalFull)?;
        }
        w.pos()
    };
    if payload_len == 0 || payload_len > WAL_PAYLOAD_CAP {
        return Err(StorageError::WalFull);
    }

    let ops_len = u16::try_from(ops.len()).map_err(|_| StorageError::InvalidArgument)?;
    let payload_len_u32 = u32::try_from(payload_len).map_err(|_| StorageError::WalFull)?;
    dst[0x000..0x004].copy_from_slice(&WAL_MAGIC);
    dst[0x004..0x006].copy_from_slice(&WAL_VERSION.to_le_bytes());
    dst[0x006..0x008].copy_from_slice(&ops_len.to_le_bytes());
    dst[0x008..0x010].copy_from_slice(&lsn.to_le_bytes());
    dst[0x010..0x018].copy_from_slice(&tx_seq.to_le_bytes());
    dst[0x018..0x020].copy_from_slice(&base_checkpoint_lsn.to_le_bytes());
    dst[0x020..0x024].copy_from_slice(&payload_len_u32.to_le_bytes());

    let crc = crc32c_parts(&[&dst[0x000..0x024], &dst[WAL_HEADER_SIZE..BLK_BLOCK_SIZE]]);
    dst[0x024..0x028].copy_from_slice(&crc.to_le_bytes());
    let mac = derive_digest(
        CTX_WAL_V2,
        &[&dst[0x000..0x028], &dst[WAL_HEADER_SIZE..BLK_BLOCK_SIZE]],
    );
    dst[0x028..0x048].copy_from_slice(&mac);
    Ok(())
}

/// Authenticate a 4,096-byte `WalBlockV2` and validate all `op_count` [`WalDeltaOp`]s
/// in-place without requiring an `[Option<WalDeltaOp>; WAL_MAX_OPS_PER_BLOCK]` scratch buffer.
pub fn validate_wal_block_v2(
    src: &[u8; BLK_BLOCK_SIZE],
    total_blocks: u64,
) -> Result<WalBlockHeaderV2, StorageError> {
    let hdr = verify_wal_block_v2_envelope(src)?;
    let tail_start = WAL_HEADER_SIZE + (hdr.payload_len as usize);
    let mut r = WireReader::new(&src[WAL_HEADER_SIZE..tail_start]);
    for _ in 0..usize::from(hdr.op_count) {
        let _ = WalDeltaOp::decode(&mut r, total_blocks)?;
    }
    if !r.is_empty() {
        return Err(StorageError::WalCorrupt);
    }
    Ok(hdr)
}

/// Decode one [`WalDeltaOp`] from an already-validated `WalBlockV2` payload starting at
/// byte offset `*cursor` (initialized to `0`), advancing `*cursor`.
pub fn decode_wal_block_v2_next_op(
    src: &[u8; BLK_BLOCK_SIZE],
    payload_len: u32,
    total_blocks: u64,
    cursor: &mut usize,
) -> Result<WalDeltaOp, StorageError> {
    let tail_start = WAL_HEADER_SIZE + (payload_len as usize);
    let start = WAL_HEADER_SIZE
        .checked_add(*cursor)
        .ok_or(StorageError::WalCorrupt)?;
    if start > tail_start || tail_start > BLK_BLOCK_SIZE {
        return Err(StorageError::WalCorrupt);
    }
    let mut r = WireReader::new(&src[start..tail_start]);
    let op = WalDeltaOp::decode(&mut r, total_blocks)?;
    *cursor = (*cursor)
        .checked_add(r.pos())
        .ok_or(StorageError::WalCorrupt)?;
    Ok(op)
}

fn verify_wal_block_v2_envelope(
    src: &[u8; BLK_BLOCK_SIZE],
) -> Result<WalBlockHeaderV2, StorageError> {
    if src[0x000..0x004] != WAL_MAGIC || read_u16(src, 0x004) != WAL_VERSION {
        return Err(StorageError::WalCorrupt);
    }
    let op_count = read_u16(src, 0x006);
    if op_count == 0 || usize::from(op_count) > WAL_MAX_OPS_PER_BLOCK {
        return Err(StorageError::WalCorrupt);
    }
    let lsn = read_u64(src, 0x008);
    let tx_seq = read_u64(src, 0x010);
    let base_checkpoint_lsn = read_u64(src, 0x018);
    let payload_len = read_u32(src, 0x020);
    let stored_crc = read_u32(src, 0x024);
    if payload_len == 0 || (payload_len as usize) > WAL_PAYLOAD_CAP {
        return Err(StorageError::WalCorrupt);
    }
    if lsn < base_checkpoint_lsn || (lsn - base_checkpoint_lsn) >= u64::from(WAL_BLOCK_COUNT) {
        return Err(StorageError::WalCorrupt);
    }
    let computed_crc = crc32c_parts(&[&src[0x000..0x024], &src[WAL_HEADER_SIZE..BLK_BLOCK_SIZE]]);
    if computed_crc != stored_crc {
        return Err(StorageError::WalCorrupt);
    }
    let mut stored_mac = ZERO_DIGEST;
    stored_mac.copy_from_slice(&src[0x028..0x048]);
    let computed_mac = derive_digest(
        CTX_WAL_V2,
        &[&src[0x000..0x028], &src[WAL_HEADER_SIZE..BLK_BLOCK_SIZE]],
    );
    if !ct_eq_32(&computed_mac, &stored_mac) {
        return Err(StorageError::WalCorrupt);
    }
    let tail_start = WAL_HEADER_SIZE + (payload_len as usize);
    if !is_all_zero(&src[tail_start..BLK_BLOCK_SIZE]) {
        return Err(StorageError::WalCorrupt);
    }
    Ok(WalBlockHeaderV2 {
        op_count,
        lsn,
        tx_seq,
        base_checkpoint_lsn,
        payload_len,
        crc32c: stored_crc,
        block_blake3: stored_mac,
    })
}

/// Authenticate a 4,096-byte `WalBlockV2` and decode its `op_count` [`WalDeltaOp`]s
/// into `out_ops`. Returns `Err(StorageError::WalCorrupt)` on any magic, version,
/// checksum, MAC, bounds, or trailing-byte failure.
pub fn decode_wal_block_v2(
    src: &[u8; BLK_BLOCK_SIZE],
    total_blocks: u64,
    out_ops: &mut [Option<WalDeltaOp>; WAL_MAX_OPS_PER_BLOCK],
) -> Result<WalBlockHeaderV2, StorageError> {
    let hdr = verify_wal_block_v2_envelope(src)?;
    let tail_start = WAL_HEADER_SIZE + (hdr.payload_len as usize);

    out_ops.fill(None);
    let mut r = WireReader::new(&src[WAL_HEADER_SIZE..tail_start]);
    for slot in out_ops.iter_mut().take(usize::from(hdr.op_count)) {
        *slot = Some(WalDeltaOp::decode(&mut r, total_blocks)?);
    }
    if !r.is_empty() {
        return Err(StorageError::WalCorrupt);
    }
    Ok(hdr)
}
