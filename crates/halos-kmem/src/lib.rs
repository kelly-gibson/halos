//! HALOS v0.6.0 Ring-0 Physical Memory & Synchronization Primitives (`halos-kmem`).
//!
//! Strictly `#![no_std]` with **zero external crate dependencies**, severing
//! Ring-0's v0.5.0 dependency on Ring-3 `halos-rt` (`ADR-0001 §1`, `QA-001`):
//!
//! - [`FrameAllocator`], [`OwnedPhysFrame`], [`PhysFrameId`], [`FrameMeta`],
//!   [`FrameState`]: lock-free boot-sized physical frame allocator with linear
//!   ownership, `Release`/`Acquire` handoff, intrusive chain reclamation, and
//!   unconditional release-mode bounds/state/double-free assertions.
//! - [`OnceInit`]: zero-dependency 3-state atomic publication cell replacing
//!   `spin::Once`.
//! - [`ClaimOnceStatic`]: safe single-claim `&'static mut T` static cell
//!   replacing `SingleThreadStatic::get_mut`.
//! - [`align_up`]: overflow-checked power-of-two alignment helper.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod align;
pub mod frame;
pub mod once;

pub use align::align_up;
pub use frame::{
    FRAME_LIST_END, FRAME_SIZE, FrameAllocator, FrameMeta, FrameState, OwnedFrameChain,
    OwnedPhysFrame, PhysFrameId, core_id,
};
pub use once::{ClaimOnceStatic, ClaimedStatic, OnceInit};
