//! Core kernel process coordination subsystems.

pub mod core_recovery;
pub mod htrace;
pub mod init;
pub mod io_caps;
pub mod ipc_bridge;
pub mod pcb;

pub use core_recovery::{
    CoreRecoveryContext, CoreRecoveryError, MeasuredCoreImage, RecoveredCore, recover_sentinel_core,
};
pub use io_caps::IoResourceTracker;
pub use ipc_bridge::{
    BulkError, BulkSendMeta, BulkTransferPool, LiveKernelSession, MAX_BULK_BYTES, MAX_BULK_FRAMES,
    MAX_BULK_SLOTS, MAX_INLINE_USER_BYTES, STACKLESS_POLL_GUARD_VA, SyscallSessionOps,
    encode_process_snapshot_record,
};
pub use pcb::{KernelCoordinator, KernelError, ResolvedGrantTable, Ring0Reclaimer};
