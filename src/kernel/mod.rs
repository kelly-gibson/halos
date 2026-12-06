//! Core kernel process coordination subsystems.

pub mod core_recovery;
pub mod pcb;

pub use core_recovery::{
    CoreRecoveryContext, CoreRecoveryError, MeasuredCoreImage, RecoveredCore, recover_sentinel_core,
};
pub use pcb::{KernelCoordinator, KernelError};
