//! Core kernel process coordination and symmetric multi-core SMP scheduler subsystems.

pub mod core_recovery;
pub mod htrace;
#[cfg(not(test))]
pub mod init;
pub mod io_caps;
pub mod io_queue;
pub mod ipc_bridge;
pub mod irq;
pub mod pcb;
pub mod scheduler;
pub mod vfs_caps;

pub use core_recovery::{
    CoreRecoveryContext, CoreRecoveryError, MeasuredCoreImage, MeasuredCoreSpec, RecoveredCore,
    recover_sentinel_core,
};
pub use io_caps::IoResourceTracker;
pub use ipc_bridge::encode_process_snapshot_record;
pub use pcb::{
    DeferredMemReclaimer, DeferredMemSlot, KernelCoordinator, KernelError, ResetOutcomeLog,
    ResolvedGrantTable, Ring0CapReclaimer, Ring0MemReclaimer, Ring0Runtime,
    init_topology_state_frames, topology_state_frames,
};
pub use scheduler::{
    DEFAULT_SMP_TIMER_QUANTUM, GlobalKernelState, KERNEL_STATE, SmpRunConfig, SmpRunStats,
};
pub use vfs_caps::VfsMountRegistry;
