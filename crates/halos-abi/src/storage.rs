//! Canonical Storage, VirtIO-Blk IPC, and Ring-3 VFS Service Wire Protocol
//! (`halos-abi::storage`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero external crates.
//! Shared between kernel `io_caps`, Ring-3 `services/virtio-blk`, Ring-3
//! `services/vfs-svc`, and Ring-3 `services/sentinel-core`.

use crate::types::CapSlot;
use crate::wire::{WireCodec, WireError, WireReader, WireWriter};

/// Fixed 4 KiB storage block size (8 × 512-byte VirtIO disk sectors).
pub const BLK_BLOCK_SIZE: usize = 4096;

/// Fixed 64-byte logical VFS file block size matching `halos_vfs_svc::DEFAULT_BLOCK_SIZE`.
pub const VFS_FILE_BLOCK_SIZE: usize = 64;

/// IPC message tag: VFS / client -> Ring-3 `virtio-blk` request.
pub const BLK_REQ_TAG: u32 = 0x7001;
/// IPC message tag: Ring-3 `virtio-blk` -> client reply.
pub const BLK_RESP_TAG: u32 = 0x7002;
/// IPC message tag: Sentinel-Core / client -> Ring-3 `vfs-svc` command.
pub const VFS_CMD_TAG: u32 = 0x7101;
/// IPC message tag: Ring-3 `vfs-svc` -> Sentinel-Core / client reply.
pub const VFS_REPLY_TAG: u32 = 0x7102;

/// Canonical LE wire byte size of [`VirtioPciInfo`].
pub const VIRTIO_PCI_INFO_WIRE_SIZE: usize = 40;

/// Canonical LE wire byte size of [`DmaAllocInfo`].
pub const DMA_ALLOC_INFO_WIRE_SIZE: usize = 16;

/// Canonical LE wire byte size of [`BlkReqHeader`].
pub const BLK_REQ_HEADER_WIRE_SIZE: usize = 12;

/// Canonical LE wire byte size of [`BlkRespHeader`].
pub const BLK_RESP_HEADER_WIRE_SIZE: usize = 12;

/// Canonical LE wire byte size of [`VfsReply`].
pub const VFS_REPLY_WIRE_SIZE: usize = 120;

/// VirtIO 1.0/1.2 PCIe Modern MMIO layout descriptor returned to a Ring-3 driver
/// by `cap_invoke::IO_MAP_MMIO`.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct VirtioPciInfo {
    /// Mapped canonical user VA of the device's PCIe MMIO BAR.
    pub mmio_base_va: u64,
    /// Mapped BAR byte length.
    pub bar_size: u64,
    /// Byte offset of `VIRTIO_PCI_CAP_COMMON_CFG` inside the mapped BAR.
    pub common_cfg_off: u32,
    /// Byte offset of `VIRTIO_PCI_CAP_NOTIFY_CFG` inside the mapped BAR.
    pub notify_cfg_off: u32,
    /// `notify_off_multiplier` from `VIRTIO_PCI_CAP_NOTIFY_CFG`.
    pub notify_off_multiplier: u32,
    /// Byte offset of `VIRTIO_PCI_CAP_ISR_CFG` inside the mapped BAR.
    pub isr_cfg_off: u32,
    /// Byte offset of `VIRTIO_PCI_CAP_DEVICE_CFG` inside the mapped BAR.
    pub device_cfg_off: u32,
    /// PCI Device ID (`0x1042` modern or `0x1001` transitional).
    pub device_id: u16,
    /// PCI Vendor ID (`0x1AF4`).
    pub vendor_id: u16,
}

impl WireCodec for VirtioPciInfo {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.mmio_base_va)?;
        w.write_u64(self.bar_size)?;
        w.write_u32(self.common_cfg_off)?;
        w.write_u32(self.notify_cfg_off)?;
        w.write_u32(self.notify_off_multiplier)?;
        w.write_u32(self.isr_cfg_off)?;
        w.write_u32(self.device_cfg_off)?;
        w.write_u16(self.device_id)?;
        w.write_u16(self.vendor_id)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            mmio_base_va: r.read_u64()?,
            bar_size: r.read_u64()?,
            common_cfg_off: r.read_u32()?,
            notify_cfg_off: r.read_u32()?,
            notify_off_multiplier: r.read_u32()?,
            isr_cfg_off: r.read_u32()?,
            device_cfg_off: r.read_u32()?,
            device_id: r.read_u16()?,
            vendor_id: r.read_u16()?,
        })
    }
}

/// DMA page mapping descriptor returned to a Ring-3 driver by
/// `cap_invoke::IO_ALLOC_DMA`.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct DmaAllocInfo {
    /// Mapped Ring-3 virtual address of the allocated zeroed 4 KiB DMA frame.
    pub user_va: u64,
    /// Physical address of the allocated 4 KiB DMA frame (for VirtIO descriptors).
    pub phys_addr: u64,
}

impl WireCodec for DmaAllocInfo {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.user_va)?;
        w.write_u64(self.phys_addr)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            user_va: r.read_u64()?,
            phys_addr: r.read_u64()?,
        })
    }
}

/// Block device operation discriminant for Ring-3 `virtio-blk` IPC requests.
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum BlkOp {
    Read = 1,
    Write = 2,
    Flush = 3,
    Capacity = 4,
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
            0xFF => Some(Self::FaultTrigger),
            _ => None,
        }
    }
}

/// Wire header for a Ring-3 block device IPC request (`12` bytes LE).
///
/// For [`BlkOp::Write`], exactly [`BLK_BLOCK_SIZE`] bytes follow the header
/// in the same copy-only Tier-B IPC message.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BlkReqHeader {
    pub op: BlkOp,
    pub block_idx: u64,
}

impl WireCodec for BlkReqHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.op as u32)?;
        w.write_u64(self.block_idx)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let raw_op = r.read_u32()?;
        let op = BlkOp::from_u32(raw_op).ok_or(WireError::InvalidDiscriminant(raw_op))?;
        let block_idx = r.read_u64()?;
        Ok(Self { op, block_idx })
    }
}

/// Wire header for a Ring-3 block device IPC response (`12` bytes LE).
///
/// For a successful [`BlkOp::Read`] (`status == 0`), exactly [`BLK_BLOCK_SIZE`]
/// bytes follow the header in the same copy-only Tier-B IPC reply.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct BlkRespHeader {
    /// `0` = success, non-zero = error code.
    pub status: u32,
    /// Total disk capacity in 4 KiB blocks.
    pub capacity_blocks: u64,
}

impl WireCodec for BlkRespHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.status)?;
        w.write_u64(self.capacity_blocks)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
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
    /// Blank disk was formatted, populated, and flushed to disk (Boot 1).
    Formatted = 1,
    /// Existing superblock + WAL was replayed from disk across cold reboot (Boot 2).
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

/// Canonical command envelope sent to Ring-3 `services/vfs-svc` over Tier-A IPC.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum VfsClientCmd {
    /// Initialize from blank disk (Boot 1) or recover persisted superblock + WAL (Boot 2).
    InitOrRecover,
    /// Write (insert or CoW-overwrite) a 64-byte logical file and persist WAL + Superblock.
    WriteFile {
        file_id: u32,
        data: [u8; VFS_FILE_BLOCK_SIZE],
    },
    /// Read a 64-byte logical file from the mounted domain volume.
    ReadFile { file_id: u32 },
    /// Create a point-in-time CoW snapshot and persist WAL + Superblock.
    CreateSnapshot { snap_id: u16 },
    /// Run `scrub()` and `verify_invariants()` on the mounted domain volume.
    ScrubAndAudit,
    /// Compact the committed WAL (removing any torn tail) and flush to disk.
    Checkpoint,
    /// Forward `BlkOp::FaultTrigger` (`#UD`) to the Ring-3 `virtio-blk` driver.
    TriggerBlkFault,
    /// Verify old `virtio-blk` endpoint slot fails with `StaleEpoch`, then rebind to fresh slots.
    RebindBlockDriver {
        blk_req_slot: CapSlot,
        blk_reply_slot: CapSlot,
    },
    /// Reload Block 0 + WAL directly from disk via `virtio-blk` and verify Merkle root + files.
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
    /// `0` = success, non-zero = error code.
    pub status: u32,
    /// [`VfsBootMode`] discriminant (`Formatted = 1`, `Recovered = 2`, `None = 0`).
    pub boot_mode: u32,
    /// Current 32-byte BLAKE3 Merkle root of the mounted domain volume.
    pub merkle_root: [u8; 32],
    /// Command-specific metric 0 (e.g., committed_txs, checked_extents, capacity_blocks).
    pub aux0: u64,
    /// Command-specific metric 1 (e.g., truncated_tail_bytes, wal_bytes_len, stale_status).
    pub aux1: u64,
    /// File payload populated for [`VfsClientCmd::ReadFile`].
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
