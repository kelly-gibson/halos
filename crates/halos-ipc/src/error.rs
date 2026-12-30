//! Structured error and cross-table invariant diagnostics for `halos-ipc` (v0.6.0).

use halos_abi::{EndpointId, ProcessId, SyscallStatus};
use halos_cap::CapError;
use halos_mem::MemError;

/// Errors returned by kernel IPC, endpoint management, domain/process lifecycle,
/// and scheduler operations.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum IpcError {
    /// Underlying capability, `CSpace`, or `DomainTable` error.
    Cap(CapError),
    /// Underlying memory or `ValidatedUserSlice` copy error.
    Mem(MemError),
    /// Referenced endpoint does not exist in the [`crate::EndpointTable`].
    EndpointNotFound,
    /// An open endpoint with the same [`EndpointId`] already exists.
    EndpointAlreadyExists,
    /// Referenced endpoint has been closed.
    EndpointClosed,
    /// [`crate::EndpointTable`] has reached [`crate::MAX_ENDPOINTS`] open endpoints.
    EndpointTableFull,
    /// Endpoint copy-only ring mailbox has reached [`crate::ENDPOINT_QUEUE_CAP`].
    MailboxFull,
    /// Message payload exceeds [`crate::MAX_BULK_BYTES`] (or [`crate::MAX_MSG_BYTES`] on inline-only send).
    MessageTooLarge,
    /// Per-endpoint Tier-B bulk frame quota exceeded (`QA-013`).
    BulkQuotaExceeded,
    /// Physical `FrameAllocator` exhausted while staging a Tier-B bulk payload.
    OutOfFrames,
    /// Global waiter table has reached [`crate::MAX_WAITERS`].
    WaitQueueFull,
    /// Process is already parked on an endpoint wait queue.
    AlreadyParked,
    /// Caller's failure domain is not permitted to access the target endpoint
    /// (`SENTINEL §4.1, §7`).
    CrossDomainDenied,
    /// Referenced live process does not exist in the process table.
    ProcessNotFound,
    /// A live process with the same [`ProcessId`] already exists.
    ProcessAlreadyExists,
    /// Process table has reached [`crate::MAX_PROCESSES`] live processes or PID exceeds slot range.
    ProcessTableFull,
    /// Scheduler run queue has reached [`crate::MAX_PROCESSES`].
    RunQueueFull,
    /// Operation supplied a stale or non-monotonic [`halos_abi::Epoch`].
    StaleEpoch,
    /// Process is not in a legal state for the requested lifecycle transition.
    InvalidStateTransition,
    /// Execution flavour (`ExecState::Stackful` vs `ExecState::Stackless`) disagrees with the operation.
    ExecFlavourMismatch,
    /// Process has already faulted; duplicate fault notification suppressed
    /// (`SENTINEL §6.3` exact-once guarantee).
    AlreadyFaulted,
    /// Sentinel-Core kernel event queue is full.
    EventQueueFull,
    /// Fixed-capacity ABI bundle or domain quota exceeded its bound.
    CapacityExceeded,
    /// Invalid scalar argument (e.g. `ep_slot_mask == 0` in `EndpointWait`).
    InvalidArgument,
}

impl From<CapError> for IpcError {
    #[inline]
    fn from(err: CapError) -> Self {
        Self::Cap(err)
    }
}

impl From<MemError> for IpcError {
    #[inline]
    fn from(err: MemError) -> Self {
        Self::Mem(err)
    }
}

impl IpcError {
    /// Map this kernel-internal [`IpcError`] onto the ABI [`SyscallStatus`]
    /// returned in `RDX` (`SENTINEL-SPEC v0.6.0 §5.2` Table 5.2c).
    #[inline]
    pub const fn to_syscall_status(self) -> SyscallStatus {
        match self {
            Self::Cap(err) => err.to_syscall_status(),
            Self::Mem(err) => err.to_syscall_status(),
            Self::EndpointNotFound | Self::EndpointClosed | Self::ProcessNotFound => {
                SyscallStatus::NotFound
            }
            Self::EndpointAlreadyExists | Self::ProcessAlreadyExists => {
                SyscallStatus::AlreadyExists
            }
            Self::CrossDomainDenied => SyscallStatus::PermissionDenied,
            Self::StaleEpoch => SyscallStatus::StaleEpoch,
            Self::InvalidStateTransition | Self::AlreadyFaulted => SyscallStatus::InvalidState,
            Self::OutOfFrames => SyscallStatus::OutOfMemory,
            Self::MessageTooLarge
            | Self::AlreadyParked
            | Self::ExecFlavourMismatch
            | Self::InvalidArgument => SyscallStatus::InvalidArgument,
            Self::EndpointTableFull
            | Self::MailboxFull
            | Self::BulkQuotaExceeded
            | Self::WaitQueueFull
            | Self::ProcessTableFull
            | Self::RunQueueFull
            | Self::EventQueueFull
            | Self::CapacityExceeded => SyscallStatus::CapacityExceeded,
        }
    }
}

/// Violations detected by [`crate::KernelRuntime::verify_invariants`].
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum InvariantError {
    /// Two live process slots share the same [`ProcessId`].
    DuplicateLivePid(ProcessId),
    /// Two endpoint slots share the same [`EndpointId`].
    DuplicateEndpointId(EndpointId),
    /// Open endpoint handle does not match its slot index or epoch.
    EndpointHandleMismatch(EndpointId),
    /// Open endpoint references a revoked or non-live domain handle.
    EndpointDomainNotLive(EndpointId),
    /// Endpoint cached `bulk_frames_held` disagrees with queued `TierBBulk` payloads.
    EndpointBulkFrameDrift(EndpointId),
    /// Live process handle does not match its slot index or epoch.
    ProcessHandleMismatch(ProcessId),
    /// Live process references a revoked or non-live domain handle.
    ProcessDomainNotLive(ProcessId),
    /// Cached live process count diverges from occupied non-empty slots.
    LiveProcessCountDrift,
    /// Process state does not match its `ExecState` / `FrameMeta` metadata.
    InvalidProcessMetadata(ProcessId),
    /// An active endpoint waiter references a non-existent endpoint.
    WaiterEndpointNotFound(EndpointId),
    /// An active endpoint waiter references a closed endpoint.
    WaiterOnClosedEndpoint(EndpointId),
    /// An active endpoint waiter's generational handle mismatches its endpoint.
    WaiterEndpointHandleMismatch(ProcessId),
    /// An endpoint has queued messages while waiters are simultaneously parked.
    MailboxNonEmptyWithWaiters(EndpointId),
    /// An active endpoint waiter references a missing or non-live process.
    WaiterProcessMissing(ProcessId),
    /// An active endpoint waiter's epoch disagrees with the live process epoch.
    WaiterEpochMismatch(ProcessId),
    /// An active endpoint waiter's process is not in `ParkedRecv` for that endpoint.
    WaiterStateMismatch(ProcessId),
    /// An active endpoint waiter's priority disagrees with the live process priority.
    WaiterPriorityMismatch(ProcessId),
    /// The same [`ProcessId`] appears more than once in endpoint wait queues.
    DuplicateWaiterPid(ProcessId),
    /// Global active waiter count diverges from occupied waiter slots.
    WaiterCountDrift,
    /// Per-endpoint cached waiter count diverges from actual waiter entries.
    EndpointWaiterCountDrift(EndpointId),
    /// A `ParkedRecv` process is missing from its endpoint's wait queue.
    ParkedProcessMissingFromWaitQueue(ProcessId),
    /// Run-queue bitmap bit disagrees with priority queue head/tail presence.
    RunQueueBitmapMismatch(u8),
    /// Run-queue intrusive doubly-linked list has corrupt links, priority, or cycle.
    RunQueueLinkCorrupt(u8),
    /// A run-queue entry references a missing or non-live process slot.
    RunQueueSlotMissing(usize),
    /// A run-queue entry's priority disagrees with the live process priority.
    RunQueuePriorityMismatch(ProcessId),
    /// A run-queue entry's process is not in `Runnable`.
    RunQueueStateMismatch(ProcessId),
    /// Run-queue length diverges from occupied run-queue slots.
    RunQueueCountDrift,
    /// A `Runnable` process is missing from the scheduler run queue.
    RunnableProcessMissingFromRunQueue(ProcessId),
    /// A closed endpoint still retains queued messages, bulk frames, or waiters.
    ClosedEndpointHasMessages(EndpointId),
    /// Kernel event ring buffer internal state is inconsistent.
    EventQueueCorrupt,
    /// Audit ring buffer internal state is inconsistent.
    AuditRingCorrupt,
}
