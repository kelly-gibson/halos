//! Canonical Storage, VirtIO-Blk IPC, and De-Spoofed Ring-3 VFS Service Wire
//! Protocol (`halos-abi::storage`, `VFS-SPEC-v0_6_0.md §5`, `ARCH-QA-LOG QA-031`).
//!
//! `VfsClientCmd`, `VfsReply`, `VFS_FILE_BLOCK_SIZE`, spoofable `caller: ProcessId`,
//! `RebindBlockDriver`, and `TriggerBlkFault` are permanently deleted. Client
//! identity is supplied exclusively by Ring-0-stamped 40-byte [`crate::RecvMeta`]
//! and confirmed via `cap_invoke::VFS_VERIFY_CLIENT_MOUNT (0x25)`.

use crate::cap::MountRights;
use crate::types::{CAP_SLOT_HEAP, CapSlot, DomainId, Epoch, ProcessId, VolumeId};
use crate::wire::{WireCodec, WireError, WireReader, WireWriter};

/// Fixed 4 KiB storage block size (`8 × 512`-byte VirtIO disk sectors).
pub const BLK_BLOCK_SIZE: usize = 4096;

/// Maximum concurrent pipelined requests supported by `services/virtio-blk`
/// (`IOMMU-IO-SPEC §7.1`, `QA-027 §1a`).
pub const MAX_BLK_INFLIGHT: usize = 32;

/// Maximum isolated persistent VFS domain volumes per `CatalogRootBlock`
/// (`VFS-SPEC §2.3`, `28 × 136 B` descriptors).
pub const MAX_VFS_VOLUMES: usize = 28;

/// Maximum inline file range payload bytes carried in a single Tier-B IPC
/// `VfsRequest` / `VfsResponse` (`15 × 4 KiB = 61,440` B; `VFS-SPEC §5.2`).
pub const VFS_MAX_INLINE_DATA: usize = 61_440;

/// Flag bit for `VfsRequestHeader::WriteFileRange`: truncate `file.byte_len`
/// to `offset + data_len` after writing (`VFS-SPEC §5.2`).
pub const VFS_WRITE_TRUNCATE: u32 = 1 << 0;

/// Bitmask of all defined `VfsRequestHeader::WriteFileRange` flags.
pub const VFS_WRITE_FLAGS_KNOWN: u32 = VFS_WRITE_TRUNCATE;

/// Maximum Merkle proof depth carried in `VfsResponseHeader::FileProof` (`2^16` leaves).
pub const VFS_MAX_PROOF_DEPTH: usize = 16;

/// Fixed little-endian byte size of one [`VfsProofStep`] (`32 B` digest + `1 B` bool).
pub const VFS_PROOF_STEP_WIRE_SIZE: usize = 33;

/// IPC message tag: VFS / client -> Ring-3 `virtio-blk` request.
pub const BLK_REQ_TAG: u32 = 0x7001;
/// IPC message tag: Ring-3 `virtio-blk` -> client reply.
pub const BLK_RESP_TAG: u32 = 0x7002;
/// IPC message tag: Ring-3 client -> `services/vfs-svc` `client_ep` request (`VFS-SPEC §5.1`).
pub const VFS_CMD_TAG: u32 = 0x7101;
/// IPC message tag: `services/vfs-svc` -> Ring-3 client reply.
pub const VFS_REPLY_TAG: u32 = 0x7102;
/// IPC message tag: `Sentinel-Core` -> `services/vfs-svc` `admin_ep` command (`QA-031 §3a`).
pub const VFS_ADMIN_TAG: u32 = 0x7103;
/// IPC message tag: `services/vfs-svc` -> `Sentinel-Core` `admin_ep` reply (`QA-031 §3a`).
pub const VFS_ADMIN_REPLY_TAG: u32 = 0x7104;

/// Canonical LE wire byte size of [`BlkReqHeader`] (`req_id: u64` + `op: u32` + `block_idx: u64`).
pub const BLK_REQ_HEADER_WIRE_SIZE: usize = 20;

/// Canonical LE wire byte size of [`BlkRespHeader`] (`req_id: u64` + `status: u32` + `capacity_blocks: u64`).
pub const BLK_RESP_HEADER_WIRE_SIZE: usize = 20;

/// Block device operation discriminant for Ring-3 `virtio-blk` IPC requests.
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum BlkOp {
    Read = 1,
    Write = 2,
    Flush = 3,
    Capacity = 4,
    #[cfg(feature = "fault-injection")]
    FaultTrigger = 0xFF,
}

impl BlkOp {
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::Read),
            2 => Some(Self::Write),
            3 => Some(Self::Flush),
            4 => Some(Self::Capacity),
            #[cfg(feature = "fault-injection")]
            0xFF => Some(Self::FaultTrigger),
            _ => None,
        }
    }
}

/// Wire header for a pipelined Ring-3 block device IPC request (`20` bytes LE;
/// `IOMMU-IO-SPEC §7.1`, `QA-027 §1a`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BlkReqHeader {
    pub req_id: u64,
    pub op: BlkOp,
    pub block_idx: u64,
}

impl WireCodec for BlkReqHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.req_id)?;
        w.write_u32(self.op as u32)?;
        w.write_u64(self.block_idx)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let req_id = r.read_u64()?;
        let raw_op = r.read_u32()?;
        let op = BlkOp::from_u32(raw_op).ok_or(WireError::InvalidDiscriminant(raw_op))?;
        let block_idx = r.read_u64()?;
        Ok(Self {
            req_id,
            op,
            block_idx,
        })
    }
}

/// Wire header for a pipelined Ring-3 block device IPC response (`20` bytes LE;
/// `IOMMU-IO-SPEC §7.1`, `QA-027 §1a`).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct BlkRespHeader {
    pub req_id: u64,
    pub status: u32,
    pub capacity_blocks: u64,
}

impl WireCodec for BlkRespHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.req_id)?;
        w.write_u32(self.status)?;
        w.write_u64(self.capacity_blocks)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            req_id: r.read_u64()?,
            status: r.read_u32()?,
            capacity_blocks: r.read_u64()?,
        })
    }
}

/// Boot persistence mode reported by `services/vfs-svc` in [`VfsAdminReply::Status`].
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum VfsBootMode {
    #[default]
    None = 0,
    Formatted = 1,
    Recovered = 2,
}

impl VfsBootMode {
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::None),
            1 => Some(Self::Formatted),
            2 => Some(Self::Recovered),
            _ => None,
        }
    }
}

impl WireCodec for VfsBootMode {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let raw = r.read_u32()?;
        Self::from_u32(raw).ok_or(WireError::InvalidDiscriminant(raw))
    }
}

/// Stable 64-bit file identifier within a single [`VolumeId`] (`VFS-SPEC §2.3`, `QA-031 §3a`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct FileId(pub u64);

impl WireCodec for FileId {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.0)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self(r.read_u64()?))
    }
}

/// Stable 64-bit CoW snapshot identifier within a single [`VolumeId`] (`VFS-SPEC §2.2`, `QA-031 §3a`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct SnapshotId(pub u64);

impl WireCodec for SnapshotId {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.0)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self(r.read_u64()?))
    }
}

/// Single-source canonical storage error shared across `halos-abi`, `halos-vfs-svc`,
/// and Ring-3 VFS clients (`VFS-SPEC §2.1, §4.1, §6`, `QA-031 §3a`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum StorageError {
    /// No valid capability grant or live Ring-0 `VfsMount` exists for the request.
    InvalidCapability = 0,
    /// `CapSlot` exceeds `halos_abi::MAX_CSPACE_SLOTS` (`>= 64`).
    InvalidSlot = 1,
    /// Target grant slot is already occupied.
    SlotOccupied = 2,
    /// Service-internal `MountGrantTable` is at capacity.
    GrantTableFull = 3,
    /// Target `VolumeId` does not correspond to an active storage volume.
    InvalidVolume = 4,
    /// A storage volume with this `VolumeId` already exists.
    DuplicateVolume = 5,
    /// Service volume catalog is at capacity (`MAX_VFS_VOLUMES = 28`).
    VolumeTableFull = 6,
    /// Capability grant epoch does not match the volume's live epoch.
    StaleEpoch = 7,
    /// Capability rights are insufficient for the requested operation.
    InsufficientRights = 8,
    /// Advancing the volume epoch would overflow `u64::MAX`.
    EpochOverflow = 9,
    /// Retaining an extent would overflow `u16::MAX` / `u32::MAX`.
    RefcountOverflow = 10,
    /// Persistent CoW extent pool has no shadow-free blocks available.
    OutOfSpace = 11,
    /// Volume inode catalog reached configured fixed capacity.
    FileTableFull = 12,
    /// File identifier does not exist in the target live tree or snapshot.
    FileNotFound = 13,
    /// Volume snapshot table is at capacity (`42` snapshots per `SnapTableBlock`).
    SnapshotTableFull = 14,
    /// Snapshot identifier does not exist in this volume.
    SnapshotNotFound = 15,
    /// A snapshot with this identifier already exists in this volume.
    DuplicateSnapshot = 16,
    /// Bounded circular WAL ring has no free slot even after checkpointing.
    WalFull = 17,
    /// Superblock, WAL frame, or referenced CoW extent failed cryptographic/structural checks.
    WalCorrupt = 18,
    /// Attempted to rebind a volume or grant to an epoch older than its current epoch.
    EpochRegression = 19,
    /// Blocks `0..=1` contain no valid `SuperblockV2` and blank formatting was not authorized.
    UnformattedOrCorrupt = 20,
    /// Underlying block device (`virtio-blk`) returned an I/O or flush failure.
    BlockIoError = 21,
    /// Request argument violated bounds (e.g., `max_len == 0`, unknown flags, offset overflow).
    InvalidArgument = 22,
    /// Write range exceeds `MAX_FILE_BYTES` (`40,976,384` B = `10,004 × 4 KiB`).
    FileTooLarge = 23,
    /// Read/scrub/proof verification detected a BLAKE3 digest mismatch on stable storage.
    IntegrityError = 24,
    /// On-disk CoW metadata tree structure failed invariant verification.
    VolumeCorrupt = 25,
}

impl StorageError {
    /// Decode a raw `u32` wire discriminant into [`StorageError`].
    #[inline]
    pub const fn from_u32(disc: u32) -> Option<Self> {
        match disc {
            0 => Some(Self::InvalidCapability),
            1 => Some(Self::InvalidSlot),
            2 => Some(Self::SlotOccupied),
            3 => Some(Self::GrantTableFull),
            4 => Some(Self::InvalidVolume),
            5 => Some(Self::DuplicateVolume),
            6 => Some(Self::VolumeTableFull),
            7 => Some(Self::StaleEpoch),
            8 => Some(Self::InsufficientRights),
            9 => Some(Self::EpochOverflow),
            10 => Some(Self::RefcountOverflow),
            11 => Some(Self::OutOfSpace),
            12 => Some(Self::FileTableFull),
            13 => Some(Self::FileNotFound),
            14 => Some(Self::SnapshotTableFull),
            15 => Some(Self::SnapshotNotFound),
            16 => Some(Self::DuplicateSnapshot),
            17 => Some(Self::WalFull),
            18 => Some(Self::WalCorrupt),
            19 => Some(Self::EpochRegression),
            20 => Some(Self::UnformattedOrCorrupt),
            21 => Some(Self::BlockIoError),
            22 => Some(Self::InvalidArgument),
            23 => Some(Self::FileTooLarge),
            24 => Some(Self::IntegrityError),
            25 => Some(Self::VolumeCorrupt),
            _ => None,
        }
    }
}

impl WireCodec for StorageError {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        Self::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

/// One sibling step in a cryptographic Merkle inclusion proof (`33` B LE).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct VfsProofStep {
    pub sibling: [u8; 32],
    pub is_right: bool,
}

impl WireCodec for VfsProofStep {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_bytes(&self.sibling)?;
        w.write_u8(u8::from(self.is_right))
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let sibling = r.read_bytes::<32>()?;
        let is_right = match r.read_u8()? {
            0 => false,
            1 => true,
            other => return Err(WireError::InvalidOptionTag(other)),
        };
        Ok(Self { sibling, is_right })
    }
}

/// File metadata summary returned by `StatFile` (`56` B LE).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct VfsFileStat {
    pub file_id: FileId,
    pub byte_len: u64,
    pub extent_count: u32,
    pub flags: u32,
    pub file_merkle_root: [u8; 32],
}

impl WireCodec for VfsFileStat {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.file_id.encode(w)?;
        w.write_u64(self.byte_len)?;
        w.write_u32(self.extent_count)?;
        w.write_u32(self.flags)?;
        w.write_bytes(&self.file_merkle_root)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            file_id: FileId::decode(r)?,
            byte_len: r.read_u64()?,
            extent_count: r.read_u32()?,
            flags: r.read_u32()?,
            file_merkle_root: r.read_bytes::<32>()?,
        })
    }
}

/// Cryptographic full-volume scrub audit summary (`32` B LE).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct VfsScrubReport {
    pub blocks_checked: u64,
    pub corrupted_blocks: u64,
    pub orphan_blocks: u64,
    pub live_files: u32,
    pub snapshots: u32,
}

impl VfsScrubReport {
    /// Returns `true` iff zero corrupted blocks and zero orphan blocks were found.
    #[inline]
    pub const fn is_clean(&self) -> bool {
        self.corrupted_blocks == 0 && self.orphan_blocks == 0
    }
}

impl WireCodec for VfsScrubReport {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.blocks_checked)?;
        w.write_u64(self.corrupted_blocks)?;
        w.write_u64(self.orphan_blocks)?;
        w.write_u32(self.live_files)?;
        w.write_u32(self.snapshots)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            blocks_checked: r.read_u64()?,
            corrupted_blocks: r.read_u64()?,
            orphan_blocks: r.read_u64()?,
            live_files: r.read_u32()?,
            snapshots: r.read_u32()?,
        })
    }
}

/// Compact stack-safe, de-spoofed VFS client request header covering all 13
/// normative variants (`VFS-SPEC §5.2`, `QA-031 §3a`).
///
/// Contains ZERO `caller: ProcessId`, ZERO `RebindBlockDriver`, and ZERO
/// `TriggerBlkFault`. For [`Self::WriteFileRange`], `data_len` raw payload bytes
/// immediately follow the header on the wire (borrowed zero-copy via [`VfsRequest`]).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum VfsRequestHeader {
    /// Read `[offset .. offset + max_len)` of `file_id` (`MountRights::ReadOnly`).
    ReadFileRange {
        cap_slot: CapSlot,
        file_id: FileId,
        offset: u64,
        max_len: u32,
    },
    /// CoW write/overwrite `[offset .. offset + data_len)` (`MountRights::ReadWrite`).
    WriteFileRange {
        cap_slot: CapSlot,
        file_id: FileId,
        offset: u64,
        flags: u32,
        data_len: u32,
    },
    /// Query file byte length, extent count, flags, and `file_merkle_root` (`ReadOnly`).
    StatFile {
        cap_slot: CapSlot,
        file_id: FileId,
    },
    /// Delete a live file (`ReadWrite`).
    DeleteFile {
        cap_slot: CapSlot,
        file_id: FileId,
    },
    /// O(1) CoW snapshot creation (`SnapshotAdmin`).
    CreateSnapshot {
        cap_slot: CapSlot,
        snap_id: SnapshotId,
    },
    /// Read file range from an immutable snapshot (`ReadOnly`).
    ReadSnapshotRange {
        cap_slot: CapSlot,
        snap_id: SnapshotId,
        file_id: FileId,
        offset: u64,
        max_len: u32,
    },
    /// Restore live volume catalog to `snap_id` (`SnapshotAdmin`).
    RestoreSnapshot {
        cap_slot: CapSlot,
        snap_id: SnapshotId,
    },
    /// Delete snapshot and release unshared CoW extents (`SnapshotAdmin`).
    DeleteSnapshot {
        cap_slot: CapSlot,
        snap_id: SnapshotId,
    },
    /// Query volume `merkle_root` and `tx_seq` (`ReadOnly`).
    MerkleRoot { cap_slot: CapSlot },
    /// Generate cryptographic Merkle inclusion proof for a live file (`ReadOnly`).
    ProveFile {
        cap_slot: CapSlot,
        file_id: FileId,
    },
    /// Full BLAKE3 block-read scrub across all volume extents (`ReadOnly`).
    Scrub { cap_slot: CapSlot },
    /// Force immediate CoW checkpoint + O(1) WAL tail reclaim (`SnapshotAdmin`).
    Checkpoint { cap_slot: CapSlot },
    /// Zero all volume extents on disk and advance volume `Epoch` (`SnapshotAdmin`).
    ExpireDomain { cap_slot: CapSlot },
}

impl VfsRequestHeader {
    /// Return the client's declared `KernelCap::VfsMount` slot index.
    #[inline]
    pub const fn cap_slot(&self) -> CapSlot {
        match *self {
            Self::ReadFileRange { cap_slot, .. }
            | Self::WriteFileRange { cap_slot, .. }
            | Self::StatFile { cap_slot, .. }
            | Self::DeleteFile { cap_slot, .. }
            | Self::CreateSnapshot { cap_slot, .. }
            | Self::ReadSnapshotRange { cap_slot, .. }
            | Self::RestoreSnapshot { cap_slot, .. }
            | Self::DeleteSnapshot { cap_slot, .. }
            | Self::MerkleRoot { cap_slot }
            | Self::ProveFile { cap_slot, .. }
            | Self::Scrub { cap_slot }
            | Self::Checkpoint { cap_slot }
            | Self::ExpireDomain { cap_slot } => cap_slot,
        }
    }

    /// Return the minimum [`MountRights`] required to execute this request.
    #[inline]
    pub const fn required_rights(&self) -> MountRights {
        match self {
            Self::ReadFileRange { .. }
            | Self::StatFile { .. }
            | Self::ReadSnapshotRange { .. }
            | Self::MerkleRoot { .. }
            | Self::ProveFile { .. }
            | Self::Scrub { .. } => MountRights::ReadOnly,
            Self::WriteFileRange { .. } | Self::DeleteFile { .. } => MountRights::ReadWrite,
            Self::CreateSnapshot { .. }
            | Self::RestoreSnapshot { .. }
            | Self::DeleteSnapshot { .. }
            | Self::Checkpoint { .. }
            | Self::ExpireDomain { .. } => MountRights::SnapshotAdmin,
        }
    }

    /// Expected trailing payload byte length on the wire (`0` for all variants except
    /// [`Self::WriteFileRange`]).
    #[inline]
    pub const fn expected_payload_len(&self) -> usize {
        match *self {
            Self::WriteFileRange { data_len, .. } => data_len as usize,
            _ => 0,
        }
    }
}

impl WireCodec for VfsRequestHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::ReadFileRange {
                cap_slot,
                file_id,
                offset,
                max_len,
            } => {
                if max_len == 0 || (max_len as usize) > VFS_MAX_INLINE_DATA {
                    return Err(WireError::CountExceedsMax {
                        count: max_len,
                        max: VFS_MAX_INLINE_DATA as u32,
                    });
                }
                w.write_u32(1)?;
                cap_slot.encode(w)?;
                file_id.encode(w)?;
                w.write_u64(offset)?;
                w.write_u32(max_len)
            }
            Self::WriteFileRange {
                cap_slot,
                file_id,
                offset,
                flags,
                data_len,
            } => {
                if (flags & !VFS_WRITE_FLAGS_KNOWN) != 0 {
                    return Err(WireError::InvalidFlags(flags));
                }
                if (data_len as usize) > VFS_MAX_INLINE_DATA {
                    return Err(WireError::CountExceedsMax {
                        count: data_len,
                        max: VFS_MAX_INLINE_DATA as u32,
                    });
                }
                w.write_u32(2)?;
                cap_slot.encode(w)?;
                file_id.encode(w)?;
                w.write_u64(offset)?;
                w.write_u32(flags)?;
                w.write_u32(data_len)
            }
            Self::StatFile { cap_slot, file_id } => {
                w.write_u32(3)?;
                cap_slot.encode(w)?;
                file_id.encode(w)
            }
            Self::DeleteFile { cap_slot, file_id } => {
                w.write_u32(4)?;
                cap_slot.encode(w)?;
                file_id.encode(w)
            }
            Self::CreateSnapshot { cap_slot, snap_id } => {
                w.write_u32(5)?;
                cap_slot.encode(w)?;
                snap_id.encode(w)
            }
            Self::ReadSnapshotRange {
                cap_slot,
                snap_id,
                file_id,
                offset,
                max_len,
            } => {
                if max_len == 0 || (max_len as usize) > VFS_MAX_INLINE_DATA {
                    return Err(WireError::CountExceedsMax {
                        count: max_len,
                        max: VFS_MAX_INLINE_DATA as u32,
                    });
                }
                w.write_u32(6)?;
                cap_slot.encode(w)?;
                snap_id.encode(w)?;
                file_id.encode(w)?;
                w.write_u64(offset)?;
                w.write_u32(max_len)
            }
            Self::RestoreSnapshot { cap_slot, snap_id } => {
                w.write_u32(7)?;
                cap_slot.encode(w)?;
                snap_id.encode(w)
            }
            Self::DeleteSnapshot { cap_slot, snap_id } => {
                w.write_u32(8)?;
                cap_slot.encode(w)?;
                snap_id.encode(w)
            }
            Self::MerkleRoot { cap_slot } => {
                w.write_u32(9)?;
                cap_slot.encode(w)
            }
            Self::ProveFile { cap_slot, file_id } => {
                w.write_u32(10)?;
                cap_slot.encode(w)?;
                file_id.encode(w)
            }
            Self::Scrub { cap_slot } => {
                w.write_u32(11)?;
                cap_slot.encode(w)
            }
            Self::Checkpoint { cap_slot } => {
                w.write_u32(12)?;
                cap_slot.encode(w)
            }
            Self::ExpireDomain { cap_slot } => {
                w.write_u32(13)?;
                cap_slot.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            1 => {
                let cap_slot = CapSlot::decode(r)?;
                let file_id = FileId::decode(r)?;
                let offset = r.read_u64()?;
                let max_len = r.read_u32()?;
                if max_len == 0 || (max_len as usize) > VFS_MAX_INLINE_DATA {
                    return Err(WireError::CountExceedsMax {
                        count: max_len,
                        max: VFS_MAX_INLINE_DATA as u32,
                    });
                }
                Ok(Self::ReadFileRange {
                    cap_slot,
                    file_id,
                    offset,
                    max_len,
                })
            }
            2 => {
                let cap_slot = CapSlot::decode(r)?;
                let file_id = FileId::decode(r)?;
                let offset = r.read_u64()?;
                let flags = r.read_u32()?;
                if (flags & !VFS_WRITE_FLAGS_KNOWN) != 0 {
                    return Err(WireError::InvalidFlags(flags));
                }
                let data_len = r.read_u32()?;
                if (data_len as usize) > VFS_MAX_INLINE_DATA {
                    return Err(WireError::CountExceedsMax {
                        count: data_len,
                        max: VFS_MAX_INLINE_DATA as u32,
                    });
                }
                Ok(Self::WriteFileRange {
                    cap_slot,
                    file_id,
                    offset,
                    flags,
                    data_len,
                })
            }
            3 => Ok(Self::StatFile {
                cap_slot: CapSlot::decode(r)?,
                file_id: FileId::decode(r)?,
            }),
            4 => Ok(Self::DeleteFile {
                cap_slot: CapSlot::decode(r)?,
                file_id: FileId::decode(r)?,
            }),
            5 => Ok(Self::CreateSnapshot {
                cap_slot: CapSlot::decode(r)?,
                snap_id: SnapshotId::decode(r)?,
            }),
            6 => {
                let cap_slot = CapSlot::decode(r)?;
                let snap_id = SnapshotId::decode(r)?;
                let file_id = FileId::decode(r)?;
                let offset = r.read_u64()?;
                let max_len = r.read_u32()?;
                if max_len == 0 || (max_len as usize) > VFS_MAX_INLINE_DATA {
                    return Err(WireError::CountExceedsMax {
                        count: max_len,
                        max: VFS_MAX_INLINE_DATA as u32,
                    });
                }
                Ok(Self::ReadSnapshotRange {
                    cap_slot,
                    snap_id,
                    file_id,
                    offset,
                    max_len,
                })
            }
            7 => Ok(Self::RestoreSnapshot {
                cap_slot: CapSlot::decode(r)?,
                snap_id: SnapshotId::decode(r)?,
            }),
            8 => Ok(Self::DeleteSnapshot {
                cap_slot: CapSlot::decode(r)?,
                snap_id: SnapshotId::decode(r)?,
            }),
            9 => Ok(Self::MerkleRoot {
                cap_slot: CapSlot::decode(r)?,
            }),
            10 => Ok(Self::ProveFile {
                cap_slot: CapSlot::decode(r)?,
                file_id: FileId::decode(r)?,
            }),
            11 => Ok(Self::Scrub {
                cap_slot: CapSlot::decode(r)?,
            }),
            12 => Ok(Self::Checkpoint {
                cap_slot: CapSlot::decode(r)?,
            }),
            13 => Ok(Self::ExpireDomain {
                cap_slot: CapSlot::decode(r)?,
            }),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

/// Zero-copy borrowed VFS request envelope (`header` + optional payload slice; `QA-031 §3a`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct VfsRequest<'a> {
    pub header: VfsRequestHeader,
    pub data: &'a [u8],
}

/// Encode a [`VfsRequest`] (`header` + exact trailing payload) into `dst`.
pub fn encode_vfs_request(req: &VfsRequest<'_>, dst: &mut [u8]) -> Result<usize, WireError> {
    let expected = req.header.expected_payload_len();
    if req.data.len() != expected {
        return Err(WireError::CountExceedsMax {
            count: req.data.len().min(u32::MAX as usize) as u32,
            max: expected as u32,
        });
    }
    let mut w = WireWriter::new(dst);
    req.header.encode(&mut w)?;
    if !req.data.is_empty() {
        w.write_bytes(req.data)?;
    }
    Ok(w.pos())
}

/// Decode a borrowed [`VfsRequest`] directly from a Tier-A/Tier-B IPC receive buffer
/// with zero large stack copies and strict fail-closed trailing-byte rejection.
pub fn decode_vfs_request(src: &[u8]) -> Result<VfsRequest<'_>, WireError> {
    let mut r = WireReader::new(src);
    let header = VfsRequestHeader::decode(&mut r)?;
    let expected = header.expected_payload_len();
    let rem = r.remaining();
    if rem < expected {
        return Err(WireError::UnexpectedEof);
    }
    if rem > expected {
        return Err(WireError::TrailingBytes(rem - expected));
    }
    let data = &src[r.pos()..];
    Ok(VfsRequest { header, data })
}

/// Compact stack-safe VFS service response header (`VFS-SPEC §5.2`, `QA-031 §3a`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum VfsResponseHeader {
    /// Mutating operation committed durably (`tx_seq`, updated `merkle_root`).
    Ok { tx_seq: u64, merkle_root: [u8; 32] },
    /// Read range reply followed by exact `data_len` (`<= 61_440`) raw bytes on wire.
    ReadData {
        tx_seq: u64,
        total_byte_len: u64,
        data_len: u32,
    },
    /// `StatFile` reply.
    FileStat(VfsFileStat),
    /// `MerkleRoot` reply.
    MerkleRoot { tx_seq: u64, merkle_root: [u8; 32] },
    /// `ProveFile` reply followed by exact `proof_depth * 33` bytes of [`VfsProofStep`]s.
    FileProof {
        file_id: FileId,
        byte_len: u64,
        file_merkle_root: [u8; 32],
        domain_merkle_root: [u8; 32],
        proof_depth: u8,
        leaf_count: u32,
    },
    /// `Scrub` reply.
    ScrubReport(VfsScrubReport),
    /// Typed fail-closed error reply.
    Err(StorageError),
}

impl VfsResponseHeader {
    /// Exact trailing payload byte length expected after this header on the wire.
    #[inline]
    pub const fn expected_payload_len(&self) -> usize {
        match *self {
            Self::ReadData { data_len, .. } => data_len as usize,
            Self::FileProof { proof_depth, .. } => (proof_depth as usize) * VFS_PROOF_STEP_WIRE_SIZE,
            _ => 0,
        }
    }
}

impl WireCodec for VfsResponseHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::Ok {
                tx_seq,
                merkle_root,
            } => {
                w.write_u32(0)?;
                w.write_u64(tx_seq)?;
                w.write_bytes(&merkle_root)
            }
            Self::ReadData {
                tx_seq,
                total_byte_len,
                data_len,
            } => {
                if (data_len as usize) > VFS_MAX_INLINE_DATA {
                    return Err(WireError::CountExceedsMax {
                        count: data_len,
                        max: VFS_MAX_INLINE_DATA as u32,
                    });
                }
                w.write_u32(1)?;
                w.write_u64(tx_seq)?;
                w.write_u64(total_byte_len)?;
                w.write_u32(data_len)
            }
            Self::FileStat(stat) => {
                w.write_u32(2)?;
                stat.encode(w)
            }
            Self::MerkleRoot {
                tx_seq,
                merkle_root,
            } => {
                w.write_u32(3)?;
                w.write_u64(tx_seq)?;
                w.write_bytes(&merkle_root)
            }
            Self::FileProof {
                file_id,
                byte_len,
                file_merkle_root,
                domain_merkle_root,
                proof_depth,
                leaf_count,
            } => {
                if usize::from(proof_depth) > VFS_MAX_PROOF_DEPTH {
                    return Err(WireError::CountExceedsMax {
                        count: u32::from(proof_depth),
                        max: VFS_MAX_PROOF_DEPTH as u32,
                    });
                }
                w.write_u32(4)?;
                file_id.encode(w)?;
                w.write_u64(byte_len)?;
                w.write_bytes(&file_merkle_root)?;
                w.write_bytes(&domain_merkle_root)?;
                w.write_u8(proof_depth)?;
                w.write_u32(leaf_count)
            }
            Self::ScrubReport(report) => {
                w.write_u32(5)?;
                report.encode(w)
            }
            Self::Err(err) => {
                w.write_u32(6)?;
                err.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Self::Ok {
                tx_seq: r.read_u64()?,
                merkle_root: r.read_bytes::<32>()?,
            }),
            1 => {
                let tx_seq = r.read_u64()?;
                let total_byte_len = r.read_u64()?;
                let data_len = r.read_u32()?;
                if (data_len as usize) > VFS_MAX_INLINE_DATA {
                    return Err(WireError::CountExceedsMax {
                        count: data_len,
                        max: VFS_MAX_INLINE_DATA as u32,
                    });
                }
                Ok(Self::ReadData {
                    tx_seq,
                    total_byte_len,
                    data_len,
                })
            }
            2 => Ok(Self::FileStat(VfsFileStat::decode(r)?)),
            3 => Ok(Self::MerkleRoot {
                tx_seq: r.read_u64()?,
                merkle_root: r.read_bytes::<32>()?,
            }),
            4 => {
                let file_id = FileId::decode(r)?;
                let byte_len = r.read_u64()?;
                let file_merkle_root = r.read_bytes::<32>()?;
                let domain_merkle_root = r.read_bytes::<32>()?;
                let proof_depth = r.read_u8()?;
                if usize::from(proof_depth) > VFS_MAX_PROOF_DEPTH {
                    return Err(WireError::CountExceedsMax {
                        count: u32::from(proof_depth),
                        max: VFS_MAX_PROOF_DEPTH as u32,
                    });
                }
                let leaf_count = r.read_u32()?;
                Ok(Self::FileProof {
                    file_id,
                    byte_len,
                    file_merkle_root,
                    domain_merkle_root,
                    proof_depth,
                    leaf_count,
                })
            }
            5 => Ok(Self::ScrubReport(VfsScrubReport::decode(r)?)),
            6 => Ok(Self::Err(StorageError::decode(r)?)),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

/// Zero-copy borrowed VFS response envelope (`header` + optional payload slice; `QA-031 §3a`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct VfsResponse<'a> {
    pub header: VfsResponseHeader,
    pub data: &'a [u8],
}

/// Encode a [`VfsResponse`] (`header` + exact trailing payload) into `dst`.
pub fn encode_vfs_response(resp: &VfsResponse<'_>, dst: &mut [u8]) -> Result<usize, WireError> {
    let expected = resp.header.expected_payload_len();
    if resp.data.len() != expected {
        return Err(WireError::CountExceedsMax {
            count: resp.data.len().min(u32::MAX as usize) as u32,
            max: expected as u32,
        });
    }
    if let VfsResponseHeader::FileProof { proof_depth, .. } = resp.header {
        let mut pr = WireReader::new(resp.data);
        for _ in 0..usize::from(proof_depth) {
            let _ = VfsProofStep::decode(&mut pr)?;
        }
    }
    let mut w = WireWriter::new(dst);
    resp.header.encode(&mut w)?;
    if !resp.data.is_empty() {
        w.write_bytes(resp.data)?;
    }
    Ok(w.pos())
}

/// Decode a borrowed [`VfsResponse`] directly from a Tier-A/Tier-B IPC receive buffer,
/// validating trailing payload bounds and every `VfsProofStep` fail-closed.
pub fn decode_vfs_response(src: &[u8]) -> Result<VfsResponse<'_>, WireError> {
    let mut r = WireReader::new(src);
    let header = VfsResponseHeader::decode(&mut r)?;
    let expected = header.expected_payload_len();
    let rem = r.remaining();
    if rem < expected {
        return Err(WireError::UnexpectedEof);
    }
    if rem > expected {
        return Err(WireError::TrailingBytes(rem - expected));
    }
    let data = &src[r.pos()..];
    if let VfsResponseHeader::FileProof { proof_depth, .. } = header {
        let mut pr = WireReader::new(data);
        for _ in 0..usize::from(proof_depth) {
            let _ = VfsProofStep::decode(&mut pr)?;
        }
    }
    Ok(VfsResponse { header, data })
}

/// Privileged `Sentinel-Core` -> `services/vfs-svc` `admin_ep` (`CapSlot(1)`)
/// management command (`VFS-SPEC §5.1`, `QA-031 §3a`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum VfsAdminCmd {
    /// Provision a new persistent isolated volume bound to `owner_domain`.
    CreateVolume {
        volume_id: VolumeId,
        owner_domain: DomainId,
        initial_epoch: Epoch,
    },
    /// Register an authenticated `(client_pid, client_domain, client_epoch, cap_slot)`
    /// mount grant in `MountGrantTable` matching a Ring-0 `KernelCap::VfsMount`.
    RegisterMountGrant {
        client_pid: ProcessId,
        client_domain: DomainId,
        client_epoch: Epoch,
        cap_slot: CapSlot,
        volume_id: VolumeId,
        volume_epoch: Epoch,
        rights: MountRights,
    },
    /// Revoke all `MountGrantTable` entries held by `(client_pid, client_epoch)`.
    RevokeProcessGrants {
        client_pid: ProcessId,
        client_epoch: Epoch,
    },
    /// Advance a volume's live epoch (`new_epoch > current_epoch`) invalidating stale grants.
    RebindDomainEpoch {
        volume_id: VolumeId,
        new_epoch: Epoch,
    },
    /// Zero all volume extents on disk and advance its epoch.
    ExpireVolume { volume_id: VolumeId },
    /// Query global VFS engine health, checkpoint cursors, and block utilization.
    QueryStatus,
}

impl WireCodec for VfsAdminCmd {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::CreateVolume {
                volume_id,
                owner_domain,
                initial_epoch,
            } => {
                w.write_u32(1)?;
                volume_id.encode(w)?;
                owner_domain.encode(w)?;
                initial_epoch.encode(w)
            }
            Self::RegisterMountGrant {
                client_pid,
                client_domain,
                client_epoch,
                cap_slot,
                volume_id,
                volume_epoch,
                rights,
            } => {
                if cap_slot == CAP_SLOT_HEAP || !cap_slot.is_valid() {
                    return Err(WireError::InvalidFlags(cap_slot.0));
                }
                w.write_u32(2)?;
                client_pid.encode(w)?;
                client_domain.encode(w)?;
                client_epoch.encode(w)?;
                cap_slot.encode(w)?;
                volume_id.encode(w)?;
                volume_epoch.encode(w)?;
                rights.encode(w)
            }
            Self::RevokeProcessGrants {
                client_pid,
                client_epoch,
            } => {
                w.write_u32(3)?;
                client_pid.encode(w)?;
                client_epoch.encode(w)
            }
            Self::RebindDomainEpoch {
                volume_id,
                new_epoch,
            } => {
                w.write_u32(4)?;
                volume_id.encode(w)?;
                new_epoch.encode(w)
            }
            Self::ExpireVolume { volume_id } => {
                w.write_u32(5)?;
                volume_id.encode(w)
            }
            Self::QueryStatus => w.write_u32(6),
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            1 => Ok(Self::CreateVolume {
                volume_id: VolumeId::decode(r)?,
                owner_domain: DomainId::decode(r)?,
                initial_epoch: Epoch::decode(r)?,
            }),
            2 => {
                let client_pid = ProcessId::decode(r)?;
                let client_domain = DomainId::decode(r)?;
                let client_epoch = Epoch::decode(r)?;
                let cap_slot = CapSlot::decode(r)?;
                if cap_slot == CAP_SLOT_HEAP || !cap_slot.is_valid() {
                    return Err(WireError::InvalidFlags(cap_slot.0));
                }
                let volume_id = VolumeId::decode(r)?;
                let volume_epoch = Epoch::decode(r)?;
                let rights = MountRights::decode(r)?;
                Ok(Self::RegisterMountGrant {
                    client_pid,
                    client_domain,
                    client_epoch,
                    cap_slot,
                    volume_id,
                    volume_epoch,
                    rights,
                })
            }
            3 => Ok(Self::RevokeProcessGrants {
                client_pid: ProcessId::decode(r)?,
                client_epoch: Epoch::decode(r)?,
            }),
            4 => Ok(Self::RebindDomainEpoch {
                volume_id: VolumeId::decode(r)?,
                new_epoch: Epoch::decode(r)?,
            }),
            5 => Ok(Self::ExpireVolume {
                volume_id: VolumeId::decode(r)?,
            }),
            6 => Ok(Self::QueryStatus),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

/// Reply returned by `services/vfs-svc` on `admin_ep` for [`VfsAdminCmd`] (`QA-031 §3a`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum VfsAdminReply {
    Ok {
        tx_seq: u64,
        volume_epoch: Option<Epoch>,
        merkle_root: [u8; 32],
    },
    Status {
        boot_mode: VfsBootMode,
        tx_seq: u64,
        checkpoint_lsn: u64,
        head_lsn: u64,
        sb_gen: u64,
        total_blocks: u64,
        allocated_blocks: u64,
        volume_count: u32,
    },
    Err(StorageError),
}

impl WireCodec for VfsAdminReply {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::Ok {
                tx_seq,
                volume_epoch,
                merkle_root,
            } => {
                w.write_u32(0)?;
                w.write_u64(tx_seq)?;
                w.write_option(&volume_epoch)?;
                w.write_bytes(&merkle_root)
            }
            Self::Status {
                boot_mode,
                tx_seq,
                checkpoint_lsn,
                head_lsn,
                sb_gen,
                total_blocks,
                allocated_blocks,
                volume_count,
            } => {
                w.write_u32(1)?;
                boot_mode.encode(w)?;
                w.write_u64(tx_seq)?;
                w.write_u64(checkpoint_lsn)?;
                w.write_u64(head_lsn)?;
                w.write_u64(sb_gen)?;
                w.write_u64(total_blocks)?;
                w.write_u64(allocated_blocks)?;
                w.write_u32(volume_count)
            }
            Self::Err(err) => {
                w.write_u32(2)?;
                err.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Self::Ok {
                tx_seq: r.read_u64()?,
                volume_epoch: r.read_option::<Epoch>()?,
                merkle_root: r.read_bytes::<32>()?,
            }),
            1 => Ok(Self::Status {
                boot_mode: VfsBootMode::decode(r)?,
                tx_seq: r.read_u64()?,
                checkpoint_lsn: r.read_u64()?,
                head_lsn: r.read_u64()?,
                sb_gen: r.read_u64()?,
                total_blocks: r.read_u64()?,
                allocated_blocks: r.read_u64()?,
                volume_count: r.read_u32()?,
            }),
            2 => Ok(Self::Err(StorageError::decode(r)?)),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}
