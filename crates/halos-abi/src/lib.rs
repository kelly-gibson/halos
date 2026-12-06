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
//! Constructor-facing manifest, Berth, and kernel-command types are gated
//! behind the `privileged` Cargo feature (SENTINEL §5.6.1) so ordinary
//! unprivileged applications cannot link them.

#![no_std]
#![forbid(unsafe_code)]

pub mod event;
pub mod memory;
#[cfg(feature = "privileged")]
pub mod privileged;
pub mod syscall;
pub mod types;
pub mod wire;

pub use event::*;
pub use memory::*;
pub use syscall::*;
pub use types::*;
pub use wire::*;
