//! Core kernel process coordination and symmetric multi-core SMP scheduler subsystems.

pub mod core_recovery;
pub mod htrace;
pub mod init;
pub mod io_caps;
pub mod ipc_bridge;
pub mod pcb;
pub mod scheduler;

pub use core_recovery::{
    CoreRecoveryContext, CoreRecoveryError, MeasuredCoreImage, RecoveredCore, recover_sentinel_core,
};
pub use io_caps::IoResourceTracker;
pub use ipc_bridge::{PRE_M3_STACKLESS_POLL_PAGES, encode_process_snapshot_record};
pub use pcb::{
    DeferredMemReclaimer, DeferredMemSlot, KernelCoordinator, KernelError, ResetOutcomeLog,
    ResolvedGrantTable, Ring0CapReclaimer, Ring0MemReclaimer, Ring0Runtime,
};
pub use scheduler::{
    DEFAULT_SMP_TIMER_QUANTUM, GlobalKernelState, KERNEL_STATE, SmpRunConfig, SmpRunStats,
};
