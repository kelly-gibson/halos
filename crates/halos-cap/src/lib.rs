//! HALOS v0.6.0 Pure Slot-Capability, Generational Handle, & Live `DomainTable`
//! Subsystem (`halos-cap`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero external crates, and
//! zero cryptographic MACs (`HALOS-MEMORY-SPEC-v0_6_0.md §2, §5`,
//! `SENTINEL-SPEC-v0_6_0.md §3`, `ARCH-QA-LOG QA-003, QA-004`).

#![no_std]
#![forbid(unsafe_code)]

pub mod cspace;
pub mod domain;
pub mod error;
pub mod grant;
pub mod handle;

pub use cspace::*;
pub use domain::*;
pub use error::*;
pub use grant::*;
pub use handle::*;
