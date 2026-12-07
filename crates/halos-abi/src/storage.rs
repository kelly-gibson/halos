//! Canonical Storage, VirtIO-Blk IPC, and Ring-3 VFS Service Wire Protocol
//! (`halos-abi::storage`).
//!
//! `VirtioPciInfo` and `DmaAllocInfo` (which exposed host `phys_addr`) are
//! permanently deleted and replaced by [`crate::io::PciBarMapInfo`] and
//! [`crate::io::DmaGrantInfo`] (`IOMMU-IO-SPEC §6.3`). Synthetic fault triggers
//! are strictly gated behind `#[cfg(feature = "fault-injection")]` (`SENTINEL §6`).

use crate::types::CapSlot;
use crate::wire::{WireCodec, WireError, WireReader, WireWriter};

/// Fixed 4 KiB storage block size (8 × 512-byte VirtIO disk sectors).
pub const BLK_BLOCK_SIZE: usize = 4096;

/// Maximum concurrent pipelined requests supported by `services/virtio-blk`
/// (`IOMMU-IO-SPEC §7.1`, `QA-027 §1a`).
pub const MAX_BLK_INFLIGHT: usize = 32;

/// Fixed 64-byte logical VFS file block size (replaced by 4 KiB CoW extents in `v0.6-M6`).
pub const VFS_FILE_BLOCK_SIZE: usize = 64;

/// IPC message tag: VFS / client -> Ring-3 `virtio-blk` request.
pub const BLK_REQ_TAG: u32 = 0x7001;
/// IPC message tag: Ring-3 `virtio-blk` -> client reply.
pub const BLK_RESP_TAG: u32 = 0x7002;
/// IPC message tag: Sentinel-Core / client -> Ring-3 `vfs-svc` command.
pub const VFS_CMD_TAG: u32 = 0x7101;
/// IPC message tag: Ring-3 `vfs-svc` -> Sentinel-Core / client reply.
pub const VFS_REPLY_TAG: u32 = 0x7102;

/// Canonical LE wire byte size of [`BlkReqHeader`] (`req_id: u64` + `op: u32` + `block_idx: u64`).
pub const BLK_REQ_HEADER_WIRE_SIZE: usize = 20;

/// Canonical LE wire byte size of [`BlkRespHeader`] (`req_id: u64` + `status: u32` + `capacity_blocks: u64`).
pub const BLK_RESP_HEADER_WIRE_SIZE: usize = 20;

/// Canonical LE wire byte size of [`VfsReply`].
pub const VFS_REPLY_WIRE_SIZE: usize = 120;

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

/// Boot persistence mode reported by `vfs-svc` in [`VfsReply::boot_mode`].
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

/// Canonical command envelope sent to Ring-3 `services/vfs-svc` over Tier-A IPC
/// (upgraded to `VfsRequest` over 4 KiB CoW extents in `v0.6-M6`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum VfsClientCmd {
    InitOrRecover,
    WriteFile {
        file_id: u32,
        data: [u8; VFS_FILE_BLOCK_SIZE],
    },
    ReadFile {
        file_id: u32,
    },
    CreateSnapshot {
        snap_id: u16,
    },
    ScrubAndAudit,
    Checkpoint,
    #[cfg(feature = "fault-injection")]
    TriggerBlkFault,
    RebindBlockDriver {
        blk_req_slot: CapSlot,
        blk_reply_slot: CapSlot,
    },
    VerifyDiskReload,
}

impl WireCodec for VfsClientCmd {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match self {
            Self::InitOrRecover => w.write_u32(1),
            Self::WriteFile { file_id, data } => {
                w.write_u32(2)?;
                w.write_u32(*file_id)?;
                w.write_bytes(data)
            }
            Self::ReadFile { file_id } => {
                w.write_u32(3)?;
                w.write_u32(*file_id)
            }
            Self::CreateSnapshot { snap_id } => {
                w.write_u32(4)?;
                w.write_u16(*snap_id)
            }
            Self::ScrubAndAudit => w.write_u32(5),
            Self::Checkpoint => w.write_u32(6),
            #[cfg(feature = "fault-injection")]
            Self::TriggerBlkFault => w.write_u32(7),
            Self::RebindBlockDriver {
                blk_req_slot,
                blk_reply_slot,
            } => {
                w.write_u32(8)?;
                blk_req_slot.encode(w)?;
                blk_reply_slot.encode(w)
            }
            Self::VerifyDiskReload => w.write_u32(9),
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            1 => Ok(Self::InitOrRecover),
            2 => Ok(Self::WriteFile {
                file_id: r.read_u32()?,
                data: r.read_bytes::<VFS_FILE_BLOCK_SIZE>()?,
            }),
            3 => Ok(Self::ReadFile {
                file_id: r.read_u32()?,
            }),
            4 => Ok(Self::CreateSnapshot {
                snap_id: r.read_u16()?,
            }),
            5 => Ok(Self::ScrubAndAudit),
            6 => Ok(Self::Checkpoint),
            #[cfg(feature = "fault-injection")]
            7 => Ok(Self::TriggerBlkFault),
            8 => Ok(Self::RebindBlockDriver {
                blk_req_slot: CapSlot::decode(r)?,
                blk_reply_slot: CapSlot::decode(r)?,
            }),
            9 => Ok(Self::VerifyDiskReload),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

/// Canonical reply envelope returned by Ring-3 `services/vfs-svc` (`120` bytes LE).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct VfsReply {
    pub status: u32,
    pub boot_mode: u32,
    pub merkle_root: [u8; 32],
    pub aux0: u64,
    pub aux1: u64,
    pub file_data: [u8; VFS_FILE_BLOCK_SIZE],
}

impl Default for VfsReply {
    fn default() -> Self {
        Self {
            status: 0,
            boot_mode: 0,
            merkle_root: [0u8; 32],
            aux0: 0,
            aux1: 0,
            file_data: [0u8; VFS_FILE_BLOCK_SIZE],
        }
    }
}

impl WireCodec for VfsReply {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.status)?;
        w.write_u32(self.boot_mode)?;
        w.write_bytes(&self.merkle_root)?;
        w.write_u64(self.aux0)?;
        w.write_u64(self.aux1)?;
        w.write_bytes(&self.file_data)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            status: r.read_u32()?,
            boot_mode: r.read_u32()?,
            merkle_root: r.read_bytes::<32>()?,
            aux0: r.read_u64()?,
            aux1: r.read_u64()?,
            file_data: r.read_bytes::<VFS_FILE_BLOCK_SIZE>()?,
        })
    }
}
