//! HALOS v0.5.0 Kernel Capability & CSpace Subsystem (`halos-cap`).
//!
//! Zero-dependency (beyond `halos-abi`), `#![no_std]`, `#![forbid(unsafe_code)]`
//! kernel-private capability layer implementing:
//!
//! - **128-bit Capability Codec & 24-bit Keyed MAC** (`token`, `HALOS-MEMORY §6`,
//!   `SENTINEL §5.1–§5.2`): kernel-private 256-bit secret key with pure-Rust
//!   FIPS 180-4 SHA-256 MAC, domain separation between memory and authority
//!   tokens, constant-time verification, 32-bit epoch validation, and strict
//!   monotonic attenuation.
//! - **Fixed-Capacity Per-Process CSpace** (`cspace`, `SENTINEL §4.4, §5.2–§5.3`):
//!   opaque `CapSlot(u32)` indirection so user space never observes raw
//!   `Capability(u128)` bits, with in-place restart epoch rebinding requiring
//!   zero user-memory fix-up.
//! - **Hardened Zero-Alloc Delegation & Revocation Tree** (`domain`, `SENTINEL §4.1, §7`):
//!   fixed-capacity (`MAX_CAP_DOMAINS = 64`) delegation hierarchy with
//!   generational slot reuse (`Epoch::checked_next()`), strict monotonic rights
//!   attenuation, and atomic bounded iterative BFS subtree revocation.

#![no_std]
#![forbid(unsafe_code)]

pub mod cspace;
pub mod domain;
pub mod error;
mod sha256;
pub mod token;

pub use cspace::*;
pub use domain::*;
pub use error::*;
pub use sha256::sha256;
pub use token::*;
