//! HALOS v0.5.0 Application Binary Interface (`halos-abi`).
//!
//! Zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` crate defining the
//! shared ABI types, memory-subsystem contracts, syscall register conventions,
//! lifecycle/fault/topology messages, and canonical fixed-record wire codec
//! specified by:
//!
//! - `SENTINEL-SPEC v0.5.0` (§4.1, §4.4, §5.1–§5.6.1, §6.3)
//! - `HALOS-MEMORY-SPEC v0.5.0` (§4.1–§4.8, §6, §7)
//! - `EXEC-MODEL-SPEC v0.5.0` (§2, §4.2–§4.3, §6)
//!
//! Constructor-facing manifest and Berth types are gated behind `manifest`;
//! kernel lifecycle/constructor commands are gated behind `kernel-cmd`
//! (with `privileged` enabling both, SENTINEL §5.6.1) so unprivileged
//! applications and Berth cannot link surfaces beyond their authority.

#![no_std]
#![forbid(unsafe_code)]

pub mod bundle;
pub mod event;
pub mod logic;
pub mod memory;
#[cfg(feature = "manifest")]
pub mod privileged;
pub mod storage;
pub mod syscall;
pub mod trace;
pub mod types;
pub mod wire;

pub use bundle::*;
pub use event::*;
pub use logic::*;
pub use memory::*;
pub use storage::*;
pub use syscall::*;
pub use trace::*;
pub use types::*;
pub use wire::*;
