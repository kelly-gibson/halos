//! Standalone `loom` harness mounting the exact production `crates/halos-kmem/src/`
//! modules under `#[cfg(loom)]` without adding any external dependency to
//! `crates/Cargo.lock` or any runtime/tool lockfile (`MF-6`, `ADR-0001 §3`).

#![deny(unsafe_op_in_unsafe_fn)]

#[path = "../../../crates/halos-kmem/src/align.rs"]
pub mod align;
#[path = "../../../crates/halos-kmem/src/frame.rs"]
pub mod frame;
#[path = "../../../crates/halos-kmem/src/once.rs"]
pub mod once;

pub use align::align_up;
pub use frame::{
    FRAME_LIST_END, FRAME_SIZE, FrameAllocator, FrameMeta, FrameState, OwnedFrameChain,
    OwnedPhysFrame, PhysFrameId, core_id,
};
pub use once::{ClaimOnceStatic, ClaimedStatic, OnceInit};
