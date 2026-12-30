//! Synchronous `#![forbid(unsafe_code)]` block-device abstraction (`BlockDevice`)
//! for `halos-vfs-svc` (`VFS-SPEC §2–§3`, `QA-031 §5`).

use halos_abi::storage::{BLK_BLOCK_SIZE, StorageError};

/// Canonical synchronous 4 KiB block-device trait implemented by Ring-3
/// `services/vfs-svc` (over `virtio-blk` IPC) and host endurance/power-cut
/// simulators.
pub trait BlockDevice {
    /// Total disk capacity in 4 KiB blocks (`>= 128`).
    fn capacity_blocks(&self) -> u64;

    /// Read one exact 4 KiB block at `block_idx` into `dst`.
    fn read_block(
        &mut self,
        block_idx: u64,
        dst: &mut [u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError>;

    /// Write one exact 4 KiB block from `src` to `block_idx` (may remain volatile
    /// in the device cache until [`Self::flush`] completes!).
    fn write_block(
        &mut self,
        block_idx: u64,
        src: &[u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError>;

    /// Durable persistence barrier (`VIRTIO_BLK_T_FLUSH`). All prior `write_block`
    /// calls are durable on stable storage once `flush()` returns `Ok(())`.
    fn flush(&mut self) -> Result<(), StorageError>;
}
