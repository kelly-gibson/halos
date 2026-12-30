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
//! - Statically verified [`PodContinuation`] (`#[derive(PodContinuation)]`),
//!   returning stackless poll dispatch ([`EpochRuntime`], [`halos_entry_stackless!`]),
//!   and `.note.halos` v2 ([`HalosAbiNoteV2`], [`CSpaceSchemaNote`]).
//! - Zero-cost compile-time typed capability slots ([`TypedSlot`], [`CapRole`]).
//! - State-0 [`StartRecord`] v2 parser and System V `auxv` entry glue.
//! - Zero-alloc fixed-capacity cooperative single-threaded [`Reactor`] and
//!   [`EndpointRecvFuture`] over [`EndpointPoller`].

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_op_in_unsafe_fn)]

#[cfg(test)]
extern crate self as halos_rt;

pub mod alloc;
pub mod arena;
pub mod entry;
pub mod io_mem;
pub mod note;
pub mod pod;
pub mod reactor;
pub mod recycler;
pub mod rt_start;
#[cfg(all(feature = "user-syscall", target_arch = "x86_64"))]
pub mod syscall;
pub mod typed_slot;

/// Private macro support re-exports used by `#[derive(PodContinuation)]`.
#[doc(hidden)]
pub mod __private {
    pub use halos_hash::Hasher;
}

/// Compatibility re-export of shared v0.6.0 ABI identifiers from [`halos_abi`].
pub mod abi {
    pub use halos_abi::{
        CapSlot, DomainId, EndpointId, Epoch, GroupId, ModuleId, ProcessId, RegionId, VolumeId,
    };
}

// Re-export shared v0.6.0 ABI types from `halos-abi`.
pub use halos_abi::{
    CAP_SLOT_HEAP, CAP_TRANSFER_WIRE_SIZE, CAPTURED_FRAME_HEADER_SIZE, CAPTURED_FRAME_MAGIC,
    CAPTURED_FRAME_MAX_WIRE_SIZE, CAPTURED_FRAME_VERSION, CSpaceLayout, CSpaceSlotSpec, CapClass,
    CapGrantSpec, CapSlot, CapTransfer, CapTransferMode, CapturedFrameHeader, DmaGrantInfo,
    DmaPerm, DomainId, DomainPolicy, EndpointId, EpRights, Epoch, ExecFlavour, ExpectedCapKind,
    FRAME_SIZE, GroupId, HALOS_ABI_DESC_V2_SIZE, HALOS_NOTE_TYPE_ABI_V2,
    HALOS_NOTE_TYPE_CSPACE_SCHEMA, HalosAbiDescV2, HandleKind, IO_IRQ_VECTOR_MAX,
    IO_IRQ_VECTOR_MIN, IoClass, IoIrqTriggerMode,
    IoQueueBufSeg, IoQueueChainHeader, IoQueueChainWire, IoQueueCqe, IoQueueSegWire,
    IoQueueSetupInfo, IoQueueSetupReq, IoVa, IrqBindInfo, MAX_CSPACE_SLOTS, MAX_FRAME_BYTES,
    MAX_REGIONS, MAX_START_HANDLES, MemoryGrant, ModuleId, MountRights, OpSelector,
    POLL_PARK_SELF_WAKE_MASK, PageRange, PciBarMapInfo, PciBdf, PollKind, ProcessId,
    ProcessSnapshotRecord, ProcessState, ProgramAbi, Protection, RECV_META_WIRE_SIZE,
    RECV_NO_LEASED_SLOT, RecvFlags, RecvMeta, RecvMode, RegionAttrs, RegionId, RightsAttenuation,
    RuntimeSubstrate, SELF_WAKE_IMMEDIATE, SLOT_FLAG_LEASE_TARGET, SLOT_FLAG_OPTIONAL,
    SLOT_SELF_HEAP, START_RECORD_MAGIC, START_RECORD_VERSION, SlotMutation, SlotOp, StartHandle,
    StartRecord, SyscallStatus, TRACE_CTRL_REPLY_TAG, TRACE_CTRL_REPLY_WIRE_SIZE, TRACE_CTRL_TAG,
    TRACE_RING_DEFAULT_PAGES_PER_CPU, TRACE_RING_MAX_PAGES_PER_CPU, TRACE_RING_MIN_PAGES_PER_CPU,
    TRACE_SESSION_STATUS_WIRE_SIZE, TraceClass, TraceCtrlCmd, TraceCtrlReply, TraceNotifyBindOp,
    TraceScope, TraceScopeCeiling, TraceSessionStatus, TriggerMode, VFS_ADMIN_REPLY_TAG,
    VFS_ADMIN_TAG, VFS_CMD_TAG, VFS_MAX_INLINE_DATA, VFS_REPLY_TAG, VFS_WRITE_TRUNCATE,
    VfsAdminCmd, VfsAdminReply, VfsBootMode, VfsFileStat, VfsProofStep, VfsRequest,
    VfsRequestHeader, VfsResponse, VfsResponseHeader, VfsScrubReport, VirtAddr, VolumeId,
    ct_eq_32, pack_trace_notify_bind, unpack_trace_notify_bind, validate_trace_ring_pages,
};

// Re-export shared no_std synchronization & alignment primitives from `halos-kmem`.
pub use halos_kmem::{ClaimOnceStatic, ClaimedStatic, OnceInit, align_up};

// Re-export `#[derive(PodContinuation)]` proc-macro.
pub use halos_rt_macros::PodContinuation;

// Re-export runtime primitives at crate root.
pub use crate::alloc::{
    ArenaAllocator, ArenaAlreadyInitialized, ArenaGlobal, RegionAlloc, RegionAllocError,
    init_process_arena, process_arena,
};
pub use crate::arena::ProcessArena;
pub use crate::entry::{StartRecordError, ValidatedStartRecord, parse_start_record};
pub use crate::io_mem::{DmaRegion, IoMemError, MmioRegion, with_host_dma, with_host_mmio};
pub use crate::note::{CSpaceSchemaNote, HalosAbiNoteV2, validate_cspace_specs};
pub use crate::pod::{
    EpochRuntime, POD_SCHEMA_HASH_CONTEXT, PodContinuation, PollDispatchError, PollDisposition,
    PollInput, PollScopedGuard, PollScopedStatic, PollStepFn, StartContext,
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
    IMAGE_READ_CHUNK_BYTES, MAX_CAP_INVOKE_REG_ARGS, SyscallEndpointPoller, finish_stackless_poll,
    read_image_cap, syscall_activate_process, syscall_bound_cap_invoke, syscall_bound_trace,
    syscall_cap_invoke, syscall_cap_invoke5, syscall_capture_frame,
    syscall_commit_topology_region, syscall_create_endpoint, syscall_destroy_process,
    syscall_endpoint_wait, syscall_exit, syscall_find_pci_device, syscall_io_ack_irq,
    syscall_io_alloc_dma, syscall_io_alloc_dma_region, syscall_io_bind_irq, syscall_io_free_dma,
    syscall_io_free_dma_region, syscall_io_map_mmio, syscall_io_map_mmio_region,
    syscall_io_queue_complete, syscall_io_queue_setup, syscall_io_queue_setup_region,
    syscall_io_queue_submit, syscall_io_queue_submit_wire, syscall_io_read_device_cfg,
    syscall_io_reset_device,
    syscall_poll_park, syscall_privileged, syscall_query_process_table, syscall_raw, syscall_recv,
    syscall_recv_with_meta, syscall_send, syscall_suspend_process, syscall_system_shutdown,
    syscall_trace, syscall_trace_configure, syscall_trace_drain, syscall_trace_session_configure,
    syscall_trace_session_drain, syscall_vfs_verify_client_mount, syscall_yield, trap_invalid_poll,
};
pub use crate::typed_slot::{
    CapRole, DeviceIoRole, EndpointRecvRole, EndpointSendRecvRole, EndpointSendRole, HeapGrantRole,
    ImageLeaseTargetRole, ImageReadRole, IoQueueRole, SupervisorCoreRole, SystemShutdownRole,
    TYPED_SLOT_HEAP, TraceSessionRole, TypedSlot, VfsMountRole,
};
