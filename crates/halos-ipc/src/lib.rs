//! HALOS v0.6.0 Kernel Two-Tier IPC (`512 B` Tier-A + RAII `64 KiB` Tier-B),
//! Single-Root `ProcessSlotState<Mem, Ctx>`, Blocking Multi-Endpoint
//! `EndpointWait (0x06)`, `LeaseUntilReply` Auto-Revocation, O(1)
//! `BitmapRunQueue` Scheduler, and Overwriting Audit Ring (`halos-ipc`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero external crates,
//! zero-allocation, and zero dependency on `halos-rt` (`EXEC-MODEL-SPEC §1, §3`,
//! `SENTINEL-SPEC §3, §5`, `HALOS-MEMORY-SPEC §5, §7`,
//! `ARCH-QA-LOG QA-007, QA-013, QA-014`).

#![no_std]
#![forbid(unsafe_code)]

pub mod audit;
pub mod endpoint;
pub mod error;
pub mod scheduler;

pub use audit::*;
pub use endpoint::*;
pub use error::*;
pub use scheduler::*;
