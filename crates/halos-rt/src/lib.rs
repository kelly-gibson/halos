//! HALOS v0.5.0 Runtime (`halos-rt`).
//!
//! Zero-external-dependency `#![no_std]` runtime crate implementing:
//! - Lock-free physical [`FrameAllocator`] with sealed phantom tail and
//!   per-core scan hints (`HALOS-MEMORY-SPEC v0.5.0` §4.2, `ADR-0001`).
//! - Lock-free provenance-preserving monotonic [`ProcessArena`]
//!   (`HALOS-MEMORY-SPEC v0.5.0` §4.5, `ADR-0001`).
//! - Process-local [`ArenaGlobal`] (`GlobalAlloc`) shim and explicit per-region
//!   [`RegionAlloc`] / [`ArenaAllocator`] (`HALOS-MEMORY-SPEC v0.5.0` §5), with
//!   optional nightly `core::alloc::Allocator` integration gated behind the
//!   `allocator-api` feature.
//! - State-0 [`StartRecord`] parser and arena initialization helpers
//!   (`HALOS-MEMORY-SPEC v0.5.0` §7, `EXEC-MODEL-SPEC v0.5.0` §4.3).
//! - Zero-alloc fixed-capacity cooperative single-threaded [`Reactor`] and
//!   [`EndpointRecvFuture`] over [`EndpointPoller`] (`EXEC-MODEL-SPEC v0.5.0`
//!   §5.2, §5.5).

#![cfg_attr(not(test), no_std)]

pub mod alloc;
pub mod arena;
pub mod entry;
#[cfg(feature = "kernel-frame-alloc")]
pub mod frame;
pub mod note;
pub mod reactor;
pub mod recycler;
pub mod rt_start;
#[cfg(all(feature = "user-syscall", target_arch = "x86_64"))]
pub mod syscall;

/// Compatibility re-export of shared ABI identifiers from [`halos_abi`].
pub mod abi {
    pub use halos_abi::{CapSlot, Capability, EndpointId, Epoch, ProcessId, RegionId};
}

// Re-export shared ABI types from `halos-abi`.
pub use halos_abi::{
    CapSlot, Capability, EndpointId, Epoch, ExecModel, FRAME_SIZE, FrameHeader, FrameRef,
    HandleKind, MAX_REGIONS, MAX_START_HANDLES, MemoryGrant, OpSelector, PageRange, PhysFrame,
    ProcessId, Protection, RecvMode, RegionAttrs, RegionId, ResumeContext, START_RECORD_MAGIC,
    START_RECORD_VERSION, StartHandle, StartRecord, SyscallStatus, TraceClass, TraceScope,
    VirtAddr,
};

// Re-export runtime primitives at crate root.
pub use crate::alloc::{
    ArenaAllocator, ArenaAlreadyInitialized, ArenaGlobal, RegionAlloc, RegionAllocError,
    init_process_arena, process_arena,
};
pub use crate::arena::{ProcessArena, align_up};
pub use crate::entry::{StartRecordError, ValidatedStartRecord, parse_start_record};
#[cfg(feature = "kernel-frame-alloc")]
pub use crate::frame::FrameAllocator;
pub use crate::note::{
    HalosAbiNote, NOTE_ABI_TAG_NATIVE, NOTE_ABI_TAG_RUNE_STACKFUL, NOTE_ABI_TAG_RUNE_STACKLESS,
    NOTE_ABI_TAG_SYSV_AMD64,
};
pub use crate::reactor::{
    EndpointPoller, EndpointRecvFuture, Reactor, ReactorError, RecvOutcome, TaskId, endpoint_recv,
    endpoint_recv_blocking,
};
pub use crate::recycler::{
    ArenaRecycler, MAX_CLASS_SIZE, MIN_CLASS_SIZE, NUM_SIZE_CLASSES, RecyclerGlobal, SIZE_CLASSES,
    init_process_recycler, process_recycler, size_class_for,
};
pub use crate::rt_start::{
    AT_HALOS_HANDLE_BASE, AT_HALOS_HANDLE_COUNT, AT_HALOS_HEAP_LEN, AT_HALOS_HEAP_START, AT_NULL,
    AT_PAGESZ, SingleThreadStatic, StackfulStartInfo, decode_auxv_handle, encode_auxv_handle,
    find_handle_nth, parse_stackful_auxv,
};
#[cfg(all(feature = "user-syscall", target_arch = "x86_64"))]
pub use crate::syscall::{
    IMAGE_READ_CHUNK_BYTES, MAX_CAP_INVOKE_REG_ARGS, SyscallEndpointPoller, read_image_cap,
    syscall_bound_cap_invoke, syscall_bound_trace, syscall_cap_invoke, syscall_cap_invoke5,
    syscall_capture_frame, syscall_construct_rehydrated, syscall_mint_trace_cap,
    syscall_privileged, syscall_query_process_table, syscall_raw, syscall_recv, syscall_send,
    syscall_trace, syscall_trace_configure, syscall_trace_drain, syscall_yield,
};
