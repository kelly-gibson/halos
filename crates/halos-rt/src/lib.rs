//! HALOS v0.6.0 Ring-3 Runtime (`halos-rt`).
//!
//! Zero-external-dependency `#![no_std]` Ring-3 runtime crate implementing:
//! - Lock-free provenance-preserving monotonic [`ProcessArena`]
//!   (`HALOS-MEMORY-SPEC v0.6.0 §4.5`, `ADR-0001`).
//! - Out-of-band `u64` bitmap slab [`ArenaRecycler`] with strict pointer
//!   provenance, partial-slab tail sealing, and unconditional release-mode
//!   double-free/cross-class/interior-pointer assertions (`ADR-0001 Decision 4`).
//! - Process-local [`ArenaGlobal`] / [`RecyclerGlobal`] (`GlobalAlloc`) shims
//!   and explicit per-region [`RegionAlloc`] / [`ArenaAllocator`].
//! - Safe [`ClaimOnceStatic`] / [`ClaimedStatic`] / [`OnceInit`] / [`align_up`]
//!   re-exported from `halos-kmem` (`ADR-0001 Decision 5`; Ring 0 NEVER imports
//!   `halos-rt`).
//! - State-0 [`StartRecord`] v2 parser and System V `auxv` entry glue.
//! - Zero-alloc fixed-capacity cooperative single-threaded [`Reactor`] and
//!   [`EndpointRecvFuture`] over [`EndpointPoller`].

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod alloc;
pub mod arena;
pub mod entry;
pub mod note;
pub mod reactor;
pub mod recycler;
pub mod rt_start;
#[cfg(all(feature = "user-syscall", target_arch = "x86_64"))]
pub mod syscall;

/// Compatibility re-export of shared v0.6.0 ABI identifiers from [`halos_abi`].
pub mod abi {
    pub use halos_abi::{
        CapSlot, DomainId, EndpointId, Epoch, GroupId, ModuleId, ProcessId, RegionId, VolumeId,
    };
}

// Re-export shared v0.6.0 ABI types from `halos-abi`.
pub use halos_abi::{
    CAP_SLOT_HEAP, CAP_TRANSFER_WIRE_SIZE, CapClass, CapGrantSpec, CapSlot, CapTransfer,
    CapTransferMode, DomainId,
    DomainPolicy, EndpointId, EpRights, Epoch, ExecModel, FRAME_SIZE, FrameHeader, FrameRef,
    GroupId, HandleKind, IoClass, MAX_REGIONS, MAX_START_HANDLES, MemoryGrant, ModuleId,
    MountRights, OpSelector, PageRange, ProcessId, ProcessSnapshotRecord, ProcessState, Protection,
    RECV_META_WIRE_SIZE, RECV_NO_LEASED_SLOT, RecvFlags, RecvMeta, RecvMode, RegionAttrs,
    RegionId, ResumeContext, RightsAttenuation, SLOT_SELF_HEAP, START_RECORD_MAGIC,
    START_RECORD_VERSION,
    SlotMutation, SlotOp, StartHandle, StartRecord, SyscallStatus, TraceClass, TraceScope,
    TraceScopeCeiling, VirtAddr, VolumeId,
};

// Re-export shared no_std synchronization & alignment primitives from `halos-kmem`.
pub use halos_kmem::{ClaimOnceStatic, ClaimedStatic, OnceInit, align_up};

// Re-export runtime primitives at crate root.
pub use crate::alloc::{
    ArenaAllocator, ArenaAlreadyInitialized, ArenaGlobal, RegionAlloc, RegionAllocError,
    init_process_arena, process_arena,
};
pub use crate::arena::ProcessArena;
pub use crate::entry::{StartRecordError, ValidatedStartRecord, parse_start_record};
pub use crate::note::{
    HalosAbiNote, NOTE_ABI_TAG_NATIVE, NOTE_ABI_TAG_RUNE_STACKFUL, NOTE_ABI_TAG_RUNE_STACKLESS,
    NOTE_ABI_TAG_SYSV_AMD64,
};
pub use crate::reactor::{
    EndpointPoller, EndpointRecvFuture, Reactor, ReactorError, RecvOutcome, TaskId, endpoint_recv,
    endpoint_recv_blocking, record_watched_endpoint,
};
pub use crate::recycler::{
    ArenaRecycler, MAX_CLASS_SIZE, MIN_CLASS_SIZE, NUM_SIZE_CLASSES, RecyclerGlobal, SIZE_CLASSES,
    init_process_recycler, process_recycler, size_class_for,
};
pub use crate::rt_start::{
    AT_HALOS_HANDLE_BASE, AT_HALOS_HANDLE_COUNT, AT_HALOS_HEAP_LEN, AT_HALOS_HEAP_START, AT_NULL,
    AT_PAGESZ, StackfulStartInfo, decode_auxv_handle, encode_auxv_handle, find_handle_nth,
    parse_stackful_auxv,
};
#[cfg(all(feature = "user-syscall", target_arch = "x86_64"))]
pub use crate::syscall::{
    IMAGE_READ_CHUNK_BYTES, MAX_CAP_INVOKE_REG_ARGS, SyscallEndpointPoller, read_image_cap,
    syscall_activate_process, syscall_bound_cap_invoke, syscall_bound_trace, syscall_cap_invoke,
    syscall_cap_invoke5, syscall_capture_frame, syscall_commit_topology_region,
    syscall_create_endpoint, syscall_destroy_process, syscall_endpoint_wait, syscall_exit,
    syscall_find_pci_device,
    syscall_poll_park,
    syscall_privileged, syscall_query_process_table, syscall_raw, syscall_recv,
    syscall_recv_with_meta, syscall_send,
    syscall_suspend_process, syscall_trace, syscall_trace_configure, syscall_trace_drain,
    syscall_yield,
};
