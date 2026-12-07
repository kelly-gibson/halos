//! Kernel-authoritative stackless & stackful execution state (`halos_mem::exec::FrameMeta`
//! and [`ExecState`]) plus Option B `PML4[255]` `CorePollStack` constants
//! (`HALOS-MEMORY-SPEC-v0_6_0.md §3, §4.7–§4.8`, `EXEC-MODEL-SPEC-v0_6_0.md §4`,
//! `ARCH-QA-LOG QA-018`).
//!
//! Namespace disambiguation (`HALOS-MEMORY-SPEC §3`):
//! - `halos_kmem::FrameMeta` (re-exported here as [`PhysFrameMeta`]): physical
//!   4 KiB page-frame descriptor in the global frame table.
//! - `halos_mem::exec::FrameMeta`: Ring-0 authoritative metadata for a stackless
//!   process's hoisted `PodContinuation` frame inside its `HEAP` region.

use halos_abi::{RegionId, VirtAddr};

pub use halos_abi::{
    CORE_POLL_GUARD_LOWER_VA, CORE_POLL_STACK_PAGES, CORE_POLL_STACK_PML4_IDX,
    CORE_POLL_STACK_TOP_VA, CORE_POLL_STACK_VA, MAX_CAPTURED_FRAME_BYTES, MAX_FRAME_BYTES,
};
pub use halos_kmem::FrameMeta as PhysFrameMeta;

/// Kernel-authoritative continuation frame metadata for a stackless process
/// (`HALOS-MEMORY-SPEC §4.8`, `EXEC-MODEL-SPEC §4.1`).
///
/// Ring 0 **never** reads a user-space header out of `HEAP` to determine
/// `resume_state`, `frame_bytes`, `schema_hash`, or `poll_entry`; every field
/// below is owned exclusively by Ring 0 and updated solely by
/// `ConstructAddressSpace` and `OpSelector::PollPark`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct FrameMeta {
    /// BLAKE3 schema hash bound from `.note.halos` v2 (`0x4841_0002`).
    pub schema_hash: [u8; 32],
    /// Byte size of the hoisted `PodContinuation` state (`1..=4096`, 8-byte aligned).
    pub frame_bytes: u32,
    /// Current state-machine discriminant (`initial_state` on cold start, updated
    /// atomically by `OpSelector::PollPark` or rehydrated from `CapturedFrameHeader`).
    pub resume_state: u32,
    /// Monotonic intra-epoch bump-allocator offset reported by `PollPark` (`0` on
    /// cold start and on cross-epoch rehydration).
    pub arena_bump_off: u32,
    /// Relocated Ring-3 stackless `_halos_poll_entry` instruction pointer.
    pub poll_entry: VirtAddr,
    /// Virtual address of the `PodContinuation` frame inside the process's `HEAP`
    /// region (`align_up(heap_range.start + START_RECORD_BYTES, 16)`).
    pub frame_va: VirtAddr,
}

/// Authoritative kernel execution state embedded inside [`crate::ProcessMemory`]
/// and mirrored on `halos-ipc` process slots (`HALOS-MEMORY-SPEC §4.8`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ExecState {
    /// Stackful process (`HalosNative`/`HalosRune`/`SystemVAmd64` + `ExecFlavour::Stackful`)
    /// with a persistent per-process `GUARD` + `STACK` region pair.
    Stackful {
        stack_region: RegionId,
        guard_region: RegionId,
        entry_ip: VirtAddr,
        initial_sp: VirtAddr,
    },
    /// Stackless process (`HalosNative`/`HalosRune` + `ExecFlavour::Stackless`)
    /// executing on the core-local Option B `PML4[255]` `CorePollStack` with 0
    /// per-process stack frames and Ring-0 authoritative [`FrameMeta`].
    Stackless(FrameMeta),
}

impl ExecState {
    /// Returns `true` iff this execution state is stackless (`CorePollStack`).
    #[inline]
    pub const fn is_stackless(&self) -> bool {
        matches!(self, Self::Stackless(_))
    }

    /// Returns `true` iff this execution state is stackful (persistent per-process stack).
    #[inline]
    pub const fn is_stackful(&self) -> bool {
        matches!(self, Self::Stackful { .. })
    }

    /// Borrow the stackless [`FrameMeta`], or `None` if stackful.
    #[inline]
    pub const fn frame_meta(&self) -> Option<&FrameMeta> {
        match self {
            Self::Stackless(meta) => Some(meta),
            Self::Stackful { .. } => None,
        }
    }

    /// Mutably borrow the stackless [`FrameMeta`], or `None` if stackful.
    #[inline]
    pub const fn frame_meta_mut(&mut self) -> Option<&mut FrameMeta> {
        match self {
            Self::Stackless(meta) => Some(meta),
            Self::Stackful { .. } => None,
        }
    }
}
