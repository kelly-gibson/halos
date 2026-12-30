//! Single-root `ProcessSlotState<Mem, Ctx>` `ProcessTable`, live `DomainTable`,
//! deterministic O(1) `BitmapRunQueue` scheduler, blocking multi-endpoint
//! `EndpointWait (0x06)` + `WokenWaiters`, Two-Tier IPC (`512 B` Tier-A + RAII
//! `64 KiB` Tier-B + zero-alloc direct rendezvous), stackless `PollPark`
//! (`QuiescentAwait`), atomic `SlotMutation` capability rebinding, automatic
//! `LeaseUntilReply` revocation, exact-once `KernelEvent` queue, and
//! bidirectional cross-table invariant auditor
//! (`EXEC-MODEL-SPEC-v0_6_0.md §1, §3`, `SENTINEL-SPEC-v0_6_0.md §3, §5`,
//! `HALOS-MEMORY-SPEC-v0_6_0.md §5, §7`, `ARCH-QA-LOG QA-007, QA-013, QA-014`).

use halos_abi::{
    CAP_SLOT_HEAP, CSpaceLayout, CapClass, CapGrantSpec, CapSlot, CapTransfer, CapTransferMode,
    DomainId, DomainPolicy, EndpointId, EpRights, Epoch, FaultKind, FaultNotification, KernelEvent,
    PollKind, ProcessExit, ProcessId, ProcessSnapshotRecord, RECV_META_WIRE_SIZE,
    RECV_NO_LEASED_SLOT, RecvMeta, RecvMode, RegionId, SentinelFaultEvent, SlotMutation, SlotOp,
    TraceLevel, TraceRecord, VirtAddr, WireCodec,
};
use halos_cap::{
    AuthorityScope, CSpace, CSpaceSlotEntry, CapError, CapReclaimer, ConstructCSpaceSpec,
    DomainHandle, DomainTable, EndpointHandle, InFlightCapTransfer, KernelCap, MAX_DOMAINS,
    ProcessHandle, ProcessTag, TableMinter, transfer_cap,
};
use halos_kmem::FrameAllocator;
use halos_mem::{
    ActivePollStackFrames, ExecState, MemError, PageMapper, ParkedUserSliceMut, ProcessMemory,
    copy_user_to_user,
};

use crate::audit::AuditRing;
use crate::endpoint::{
    DEFAULT_ENDPOINT_BULK_QUOTA, EndpointTable, EvictedWaiters, IpcCaller, IpcMessage,
    MAX_BULK_BYTES, MAX_ENDPOINTS, MAX_MSG_BYTES, OwnedIpcPayload, OwnedSendRequest, RecvOutcome,
    SendOutcome, SendRequest,
};
use crate::error::{InvariantError, IpcError};

/// System upper bound on concurrently live processes in [`ProcessTable`] and
/// [`BitmapRunQueue`] (`ProcessId(1..=64)` maps $O(1)$ to slot `0..64`).
pub const MAX_PROCESSES: usize = 64;

/// Number of fixed scheduler priority levels (`0` = highest, `63` = lowest).
pub const NUM_PRIORITIES: usize = 64;

/// Power-of-two capacity of the kernel's overwriting [`AuditRing`] of
/// [`TraceRecord`] entries (`SENTINEL §4.4, §8`).
pub const KERNEL_AUDIT_CAP: usize = 64;

/// Power-of-two capacity of Sentinel-Core's exact-once [`KernelEvent`] queue
/// (`SENTINEL §6.3`).
pub const KERNEL_EVENT_QUEUE_CAP: usize = 128;

const _: () = assert!(
    NUM_PRIORITIES == 64,
    "NUM_PRIORITIES must match the 64-bit BitmapRunQueue bitmap"
);
const _: () = assert!(
    MAX_PROCESSES <= u8::MAX as usize,
    "MAX_PROCESSES must fit in u8 intrusive queue indices"
);
const _: () = assert!(
    KERNEL_EVENT_QUEUE_CAP > 0 && KERNEL_EVENT_QUEUE_CAP.is_power_of_two(),
    "KERNEL_EVENT_QUEUE_CAP must be a non-zero power of two"
);

const KERNEL_EVENT_QUEUE_MASK: usize = KERNEL_EVENT_QUEUE_CAP - 1;

/// Structured audit event IDs emitted by [`KernelRuntime`] into its [`AuditRing`].
pub mod trace_event {
    pub const PROCESS_SHELL_CREATED: u32 = 1;
    pub const PROCESS_CONSTRUCTED: u32 = 2;
    pub const PROCESS_ACTIVATED: u32 = 3;
    pub const PROCESS_DISPATCHED: u32 = 4;
    pub const PROCESS_PARKED: u32 = 5;
    pub const PROCESS_WOKEN: u32 = 6;
    pub const MESSAGE_ENQUEUED: u32 = 7;
    pub const MESSAGE_RECEIVED: u32 = 8;
    pub const PROCESS_FAULTED: u32 = 9;
    pub const CAPABILITIES_REBOUND: u32 = 10;
    pub const PROCESS_DESTROYED: u32 = 11;
    pub const PROCESS_SUSPENDED: u32 = 12;
    pub const PROCESS_RESUMED: u32 = 13;
    pub const PROCESS_YIELDED: u32 = 14;
    pub const ENDPOINT_CLOSED: u32 = 15;
    pub const PROCESS_PRIORITY_CHANGED: u32 = 16;
    pub const PROCESS_QUIESCENT: u32 = 17;
    pub const PROCESS_EXITED: u32 = 18;
    pub const DOMAIN_REVOKED: u32 = 19;
    pub const PROCESS_WAITSET_PARKED: u32 = 20;
    pub const PROCESS_WAITSET_WOKEN: u32 = 21;
}

/// Fixed scheduler priority level (`0` = highest, `63` = lowest).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct Priority(u8);

impl Priority {
    pub const HIGHEST: Self = Self(0);
    pub const DEFAULT: Self = Self(32);
    pub const LOWEST: Self = Self(63);

    #[inline]
    pub const fn new(level: u8) -> Option<Self> {
        if (level as usize) < NUM_PRIORITIES {
            Some(Self(level))
        } else {
            None
        }
    }

    #[inline]
    pub const fn as_u8(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn as_index(self) -> usize {
        self.0 as usize
    }
}

impl Default for Priority {
    #[inline]
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Process slot role separating `SupervisorCore` from workers (`EXEC-MODEL §1`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum SlotRole {
    SupervisorCore,
    #[default]
    Worker,
}

/// Execution mode while a process is actively running on a CPU core (`EXEC-MODEL §1`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum RunningMode {
    StackfulPreemptible { slice_deadline_tsc: u64 },
    StacklessPolling { poll_deadline_tsc: u64 },
}

/// Typed memory-reclamation hook invoked whenever a `LiveProcBody<Mem, Ctx>`
/// is deterministically dropped (`HALOS-MEMORY §7`, `QA-013` rule 5).
pub trait MemReclaimer<Mem> {
    fn reclaim_mem(&mut self, mem: Mem, domains: &mut DomainTable);
}

/// Zero-cost [`MemReclaimer`] for `Mem = ()` (unit-tested / memory-less runtimes).
#[derive(Copy, Clone, Default, Debug)]
pub struct NoopMemReclaimer;

impl MemReclaimer<()> for NoopMemReclaimer {
    #[inline]
    fn reclaim_mem(&mut self, _mem: (), _domains: &mut DomainTable) {}
}

/// Bundled linear reclamation hooks passed to lifecycle/IPC teardown paths
/// (zero `too_many_arguments` suppressions; `QA-010`, `QA-013`).
pub struct KernelReclaimers<'a, R: CapReclaimer, M> {
    pub cap: &'a mut R,
    pub mem: &'a mut M,
    pub frames: Option<&'a FrameAllocator>,
}

/// Typed, sentinel-free timeout specification for `OpSelector::EndpointWait (0x06)`
/// (`ARCH-QA-LOG QA-014` rule 2).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum WaitTimeout {
    /// `timeout_ns == 0`: non-blocking readiness probe (allowed for stackless & stackful).
    NonBlockingProbe,
    /// `0 < timeout_ns < u64::MAX`: park until endpoint ready or `now_tsc >= deadline_tsc`.
    Finite { deadline_tsc: u64 },
    /// `timeout_ns == u64::MAX`: park indefinitely until endpoint ready.
    Infinite,
}

/// Result of `OpSelector::EndpointWait (0x06)` (`QA-014` rule 2).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum EndpointWaitOutcome {
    /// One or more watched endpoints had queued messages or were `PeerClosed`.
    Ready(u64),
    /// `WaitTimeout::NonBlockingProbe` found zero ready endpoints (`SyscallStatus::WouldBlock`).
    WouldBlock,
    /// Caller was atomically transitioned into `ProcessSlotState::ParkedWaitSet`.
    Parked,
}

/// Exact wakeup reason stamped onto a woken process so Ring 0 populates its
/// return `(RAX, RDX)` registers cleanly (`QA-013`, `QA-014`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum WakeReason {
    /// `EndpointRecv` direct rendezvous delivered `bytes_len` bytes (`Ok`).
    RecvDelivered { bytes_len: u32 },
    /// `EndpointRecv` parked buffer was smaller than incoming message (`CapacityExceeded`);
    /// message + `InFlightCapTransfer` remain intact at queue head and `RecvMeta.len`
    /// was stamped with `required_len` (`QA-013` rule 4).
    RecvCapacityExceeded { required_len: u32 },
    /// `EndpointRecv` target endpoint closed while parked (`NotFound`).
    RecvEndpointClosed,
    /// `EndpointRecv` watched capability slot was mutated/revoked by `RebindCapabilities` (`InvalidCapability`).
    RecvSlotRevoked,
    /// `EndpointRecv` watched capability's delegating `grant_domain` was revoked (`StaleEpoch`).
    RecvDomainRevoked,
    /// `EndpointWait (0x06)` woke with non-zero readiness bitmask (`Ok`).
    EndpointWaitReady { ready_mask: u64 },
    /// `EndpointWait (0x06)` finite deadline expired (`WouldBlock`).
    EndpointWaitTimedOut,
    /// `QuiescentAwait` (`PollPark`) woke with non-zero readiness bitmask (`Ok`).
    QuiescentReady { ready_mask: u64 },
}

/// One woken process record returned to Ring 0 for per-CPU run-queue enqueue
/// and targeted `IPI_WORK_WAKE_VECTOR` dispatch (`QA-014` rule 3).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct WokenProcess {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub priority: Priority,
    pub reason: WakeReason,
}

/// Zero-allocation fixed-capacity list of processes woken by an IPC, teardown,
/// rebind, fault/exit, or timer-deadline operation (`QA-014` rule 3, `QA-022 §3`).
#[must_use = "WokenWaiters MUST be enqueued onto PerCpu local_runq and signaled via wake IPIs"]
#[derive(Copy, Clone, Debug)]
pub struct WokenWaiters {
    entries: [Option<WokenProcess>; MAX_PROCESSES],
    len: usize,
}

impl Default for WokenWaiters {
    fn default() -> Self {
        Self::new()
    }
}

impl WokenWaiters {
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_PROCESSES],
            len: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn get(&self, index: usize) -> Option<WokenProcess> {
        if index < self.len {
            self.entries[index]
        } else {
            None
        }
    }

    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = WokenProcess> + '_ {
        self.entries[..self.len].iter().filter_map(|e| *e)
    }

    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }

    #[inline]
    pub fn push(&mut self, woken: WokenProcess) {
        if self.len < MAX_PROCESSES {
            self.entries[self.len] = Some(woken);
            self.len += 1;
        }
    }
}

impl PartialEq for WokenWaiters {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.entries[..self.len] == other.entries[..other.len]
    }
}

impl Eq for WokenWaiters {}

/// Parked receive descriptor embedded directly inside `ProcessSlotState::ParkedRecv`
/// (eliminating v0.5.0's `LiveKernelSession.parked_recvs` sidecar; `QA-013`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ParkedRecvDesc {
    pub ep: EndpointHandle,
    pub ep_id: EndpointId,
    pub cap_slot: CapSlot,
    pub dst_cap: usize,
    pub dst_payload: Option<ParkedUserSliceMut>,
    pub dst_meta: Option<ParkedUserSliceMut>,
}

/// Request parameters for `KernelRuntime::park_on_recv_desc` (`QA-010`, `QA-013`).
#[derive(Copy, Clone, Debug)]
pub struct ParkRecvRequest {
    pub slot: CapSlot,
    pub mode: RecvMode,
    pub dst_cap: usize,
    pub dst_payload: Option<ParkedUserSliceMut>,
    pub dst_meta: Option<ParkedUserSliceMut>,
}

/// Typed parameter bundle for [`KernelRuntime::create_process_shell`] (`QA-010`, `SIMPLIFY-2`).
#[derive(Copy, Clone, Debug)]
pub struct CreateProcessShellSpec<'a> {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain: DomainHandle,
    pub priority: Priority,
    pub caller: Option<(ProcessId, Epoch)>,
    pub initial_mutations: &'a [SlotMutation],
}

/// Typed request for `OpSelector::PollPark (0x05)` (`EXEC-MODEL-SPEC §3.1, §4.3`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct PollParkRequest {
    /// Next state-machine discriminant committed into Ring-0 `exec::FrameMeta`.
    pub next_state: u32,
    /// Non-zero bitmask of `CSpace` endpoint slots (`EpRights::Recv`) to watch.
    pub wait_ep_mask: u64,
    /// Monotonic intra-epoch bump-allocator offset (`<= arena_capacity`).
    pub arena_bump_off: u32,
}

/// Outcome of atomic check-then-park `OpSelector::PollPark` (`EXEC-MODEL-SPEC §4.3`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum PollParkOutcome {
    /// No watched endpoint was ready; process entered `QuiescentAwait { wait_ep_mask }`.
    Parked,
    /// One or more watched endpoints were already non-empty or closed; process
    /// immediately transitioned `Running -> Runnable` with `PollKind::Ready`
    /// and `ready_mask` (zero lost-wakeup stranding).
    ReadyImmediate { ready_mask: u64 },
    /// Deferred `pending_suspend` or `pending_teardown` fired at the quiescent
    /// boundary; process transitioned `Running -> Suspended { was_quiescent: true }`.
    Suspended,
}

/// Stackless Ring-3 poll entry register payload captured when dispatching a
/// stackless process (`RDX = poll_kind.pack_rdx(resume_state)`, `R8 = ready_ep_mask`,
/// `QA-018` §2).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct StacklessPollDispatch {
    pub poll_kind: PollKind,
    pub resume_state: u32,
    pub ready_ep_mask: u64,
}

impl StacklessPollDispatch {
    /// Pack `(poll_kind, resume_state)` into the canonical `RDX` register value.
    #[inline]
    pub const fn packed_rdx(self) -> u64 {
        self.poll_kind.pack_rdx(self.resume_state)
    }
}

/// Metadata-only parameter bundle for [`KernelRuntime::commit_constructed_from_slot`]
/// keeping large `Mem` and `Ctx` values out of call frames during `CSpace` commit.
#[derive(Copy, Clone, Debug)]
pub struct CommitConstructedMeta<'a> {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub exec: ExecState,
    pub heap_region: Option<RegionId>,
    pub arena_capacity: u32,
    pub is_rehydrated: bool,
    pub cspace_layout: Option<CSpaceLayout>,
    pub caller: Option<(ProcessId, Epoch)>,
    pub mutations: &'a [SlotMutation],
}

/// Typed parameter bundle for [`KernelRuntime::commit_constructed`] (`QA-010`, `QA-013`, `QA-018`).
#[derive(Debug)]
pub struct CommitConstructedSpec<'a, Mem = (), Ctx = ()> {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub exec: ExecState,
    pub heap_region: Option<RegionId>,
    pub arena_capacity: u32,
    pub is_rehydrated: bool,
    pub cspace_layout: Option<CSpaceLayout>,
    pub caller: Option<(ProcessId, Epoch)>,
    pub mutations: &'a [SlotMutation],
    pub mem: Mem,
    pub ctx: Ctx,
}

/// Typed parameter bundle for [`KernelRuntime::report_fault`] (`QA-010`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct FaultReport {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub fault_kind: FaultKind,
    pub ip: u64,
    pub timestamp: u64,
}

/// Summary lifecycle state projected from [`ProcessSlotState`] for snapshots
/// and ergonomic test assertions.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ProcessState {
    ShellReserved,
    Constructed,
    Runnable,
    Running,
    QuiescentAwait,
    ParkedOnEndpoint(EndpointId),
    ParkedWaitSet,
    Suspended,
    Faulted,
    Exited,
    Destroyed,
}

impl ProcessState {
    #[inline]
    pub const fn is_live(self) -> bool {
        !matches!(self, Self::Destroyed)
    }

    /// Project this kernel-internal state onto the canonical ABI
    /// [`halos_abi::ProcessState`] (`0..=8`; `None` for `Destroyed`).
    #[inline]
    pub const fn to_abi_state(self) -> Option<halos_abi::ProcessState> {
        match self {
            Self::ShellReserved => Some(halos_abi::ProcessState::ShellReserved),
            Self::Constructed => Some(halos_abi::ProcessState::Constructed),
            Self::Runnable => Some(halos_abi::ProcessState::Runnable),
            Self::Running => Some(halos_abi::ProcessState::Running),
            Self::QuiescentAwait => Some(halos_abi::ProcessState::QuiescentAwait),
            Self::ParkedOnEndpoint(_) | Self::ParkedWaitSet => {
                Some(halos_abi::ProcessState::ParkedOnEndpoint)
            }
            Self::Suspended => Some(halos_abi::ProcessState::Suspended),
            Self::Faulted => Some(halos_abi::ProcessState::Faulted),
            Self::Exited => Some(halos_abi::ProcessState::Exited),
            Self::Destroyed => None,
        }
    }
}

/// Read-only snapshot of one live process for `OpSelector::QueryProcessTable`
/// and Sentinel-Core recovery reconciliation (`SENTINEL §5.2, §6.3`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ProcessSnapshot {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain: DomainId,
    pub state: ProcessState,
    pub priority: Priority,
    pub entry_endpoint: Option<EndpointId>,
}

impl ProcessSnapshot {
    #[inline]
    pub const fn to_abi_record(self) -> Option<ProcessSnapshotRecord> {
        let Some(state) = self.state.to_abi_state() else {
            return None;
        };
        let entry_endpoint = match self.entry_endpoint {
            Some(ep) => ep.get(),
            None => 0,
        };
        Some(ProcessSnapshotRecord {
            pid: self.pid,
            epoch: self.epoch,
            domain: self.domain,
            state,
            priority: self.priority.as_u8() as u32,
            entry_endpoint,
        })
    }
}

/// Single-root live process ownership body carried inside [`ProcessSlotState`]
/// while a process is constructed/active (`EXEC-MODEL §1`, `HALOS-MEMORY §7`, `QA-013`).
///
/// The process's [`CSpace`] lives as a sibling in-place field on [`ProcessSlotState`]
/// so shell creation, construction commit, and teardown never copy a 5 KiB `CSpace`
/// through Ring-0 kernel stack frames.
#[derive(Debug)]
pub struct LiveProcBody<Mem = (), Ctx = ()> {
    pub pid: ProcessId,
    pub handle: ProcessHandle,
    pub epoch: Epoch,
    pub role: SlotRole,
    pub domain: DomainId,
    pub domain_handle: DomainHandle,
    pub priority: Priority,
    pub exec: ExecState,
    pub arena_capacity: u32,
    pub poll_quota_tsc: u32,
    pub entry_endpoint: Option<EndpointId>,
    pub proactive_state0_pending: bool,
    pub pending_teardown: bool,
    pub pending_suspend: bool,
    pub pending_poll_kind: PollKind,
    pub pending_ready_mask: u64,
    pub last_poll_dispatch: Option<StacklessPollDispatch>,
    pub enqueued_core: Option<u8>,
    pub mem: Mem,
    pub ctx: Ctx,
    delivered_msg: Option<IpcMessage>,
    wake_result: Option<WakeReason>,
}

impl<Mem, Ctx> LiveProcBody<Mem, Ctx> {
    /// Peek at the stackless poll dispatch arguments (`PollKind`, `resume_state`,
    /// `ready_ep_mask`) latched by the most recent `dispatch_*` call.
    #[inline]
    pub const fn last_poll_dispatch(&self) -> Option<StacklessPollDispatch> {
        self.last_poll_dispatch
    }
    /// Peek at an inline/bulk message delivered directly on wakeup.
    #[inline]
    pub const fn delivered_message(&self) -> Option<&IpcMessage> {
        self.delivered_msg.as_ref()
    }

    /// Peek at the most recent wakeup reason (`RecvDelivered`, `EndpointWaitReady`, etc.).
    #[inline]
    pub const fn wake_result(&self) -> Option<WakeReason> {
        self.wake_result
    }

    /// Consume the pending wakeup reason when resuming execution in Ring 3.
    #[inline]
    pub fn take_wake_result(&mut self) -> Option<WakeReason> {
        self.wake_result.take()
    }
}

/// Fine-grained execution phase of a constructed/live process inside
/// [`ProcessSlotState::Live`] (`EXEC-MODEL-SPEC §1`, `ARCH-QA-LOG QA-016`).
///
/// Factoring `LivePhase` out of `ProcessSlotState` keeps every hot-path
/// scheduler/IPC transition (`Constructed -> Runnable <-> Running <->
/// QuiescentAwait / ParkedRecv / ParkedWaitSet / Suspended`) an in-place
/// `<= 64 B` field write with **0 bytes of [`LiveProcBody`] moved or copied**.
#[derive(Debug)]
pub enum LivePhase {
    Constructed,
    Runnable,
    Running {
        core: u32,
        mode: RunningMode,
    },
    QuiescentAwait {
        wait_ep_mask: u64,
    },
    ParkedRecv {
        recv: ParkedRecvDesc,
    },
    ParkedWaitSet {
        wait_ep_mask: u64,
        deadline_tsc: Option<u64>,
    },
    Suspended {
        was_quiescent: bool,
    },
}

#[derive(Debug)]
enum SlotLifecycle {
    Empty {
        next_epoch: Epoch,
    },
    ShellReserved {
        pid: ProcessId,
        handle: ProcessHandle,
        epoch: Epoch,
        role: SlotRole,
        domain: DomainId,
        domain_handle: DomainHandle,
        priority: Priority,
    },
    Live {
        phase: LivePhase,
    },
    Faulted {
        pid: ProcessId,
        handle: ProcessHandle,
        epoch: Epoch,
        role: SlotRole,
        domain: DomainId,
        domain_handle: DomainHandle,
        priority: Priority,
        entry_endpoint: Option<EndpointId>,
        info: FaultNotification,
    },
    Exited {
        pid: ProcessId,
        handle: ProcessHandle,
        epoch: Epoch,
        role: SlotRole,
        domain: DomainId,
        domain_handle: DomainHandle,
        priority: Priority,
        entry_endpoint: Option<EndpointId>,
        exit_code: i32,
    },
}

/// Unified single-root state of one process slot in [`ProcessTable`]
/// (`EXEC-MODEL-SPEC §1`, `HALOS-MEMORY-SPEC §7`, `ARCH-QA-LOG QA-013, QA-016`).
///
/// `cspace` and `body` live directly in-place inside each `.bss` slot alongside
/// the compact `SlotLifecycle` state machine so shell creation, construction
/// commit, fault isolation, exit, and destroy NEVER move 9 KiB slot enums
/// through Ring-0 kernel stack frames.
#[derive(Debug)]
pub struct ProcessSlotState<Mem = (), Ctx = ()> {
    lifecycle: SlotLifecycle,
    cspace: CSpace,
    body: Option<LiveProcBody<Mem, Ctx>>,
}

impl<Mem, Ctx> ProcessSlotState<Mem, Ctx> {
    #[inline]
    pub const fn empty() -> Self {
        Self {
            lifecycle: SlotLifecycle::Empty {
                next_epoch: Epoch::INITIAL,
            },
            cspace: CSpace::new(),
            body: None,
        }
    }

    #[inline]
    pub const fn is_live(&self) -> bool {
        !matches!(self.lifecycle, SlotLifecycle::Empty { .. })
    }

    #[inline]
    pub const fn summary_state(&self) -> ProcessState {
        match &self.lifecycle {
            SlotLifecycle::Empty { .. } => ProcessState::Destroyed,
            SlotLifecycle::ShellReserved { .. } => ProcessState::ShellReserved,
            SlotLifecycle::Live { phase } => match phase {
                LivePhase::Constructed => ProcessState::Constructed,
                LivePhase::Runnable => ProcessState::Runnable,
                LivePhase::Running { .. } => ProcessState::Running,
                LivePhase::QuiescentAwait { .. } => ProcessState::QuiescentAwait,
                LivePhase::ParkedRecv { recv } => ProcessState::ParkedOnEndpoint(recv.ep_id),
                LivePhase::ParkedWaitSet { .. } => ProcessState::ParkedWaitSet,
                LivePhase::Suspended { .. } => ProcessState::Suspended,
            },
            SlotLifecycle::Faulted { .. } => ProcessState::Faulted,
            SlotLifecycle::Exited { .. } => ProcessState::Exited,
        }
    }

    #[inline]
    pub const fn pid(&self) -> Option<ProcessId> {
        match &self.lifecycle {
            SlotLifecycle::Empty { .. } => None,
            SlotLifecycle::ShellReserved { pid, .. }
            | SlotLifecycle::Faulted { pid, .. }
            | SlotLifecycle::Exited { pid, .. } => Some(*pid),
            SlotLifecycle::Live { .. } => match self.body.as_ref() {
                Some(b) => Some(b.pid),
                None => None,
            },
        }
    }

    #[inline]
    pub const fn handle(&self) -> Option<ProcessHandle> {
        match &self.lifecycle {
            SlotLifecycle::Empty { .. } => None,
            SlotLifecycle::ShellReserved { handle, .. }
            | SlotLifecycle::Faulted { handle, .. }
            | SlotLifecycle::Exited { handle, .. } => Some(*handle),
            SlotLifecycle::Live { .. } => match self.body.as_ref() {
                Some(b) => Some(b.handle),
                None => None,
            },
        }
    }

    #[inline]
    pub const fn epoch(&self) -> Option<Epoch> {
        match &self.lifecycle {
            SlotLifecycle::Empty { .. } => None,
            SlotLifecycle::ShellReserved { epoch, .. }
            | SlotLifecycle::Faulted { epoch, .. }
            | SlotLifecycle::Exited { epoch, .. } => Some(*epoch),
            SlotLifecycle::Live { .. } => match self.body.as_ref() {
                Some(b) => Some(b.epoch),
                None => None,
            },
        }
    }

    #[inline]
    pub const fn domain(&self) -> Option<DomainId> {
        match &self.lifecycle {
            SlotLifecycle::Empty { .. } => None,
            SlotLifecycle::ShellReserved { domain, .. }
            | SlotLifecycle::Faulted { domain, .. }
            | SlotLifecycle::Exited { domain, .. } => Some(*domain),
            SlotLifecycle::Live { .. } => match self.body.as_ref() {
                Some(b) => Some(b.domain),
                None => None,
            },
        }
    }

    #[inline]
    pub const fn domain_handle(&self) -> Option<DomainHandle> {
        match &self.lifecycle {
            SlotLifecycle::Empty { .. } => None,
            SlotLifecycle::ShellReserved { domain_handle, .. }
            | SlotLifecycle::Faulted { domain_handle, .. }
            | SlotLifecycle::Exited { domain_handle, .. } => Some(*domain_handle),
            SlotLifecycle::Live { .. } => match self.body.as_ref() {
                Some(b) => Some(b.domain_handle),
                None => None,
            },
        }
    }

    #[inline]
    pub const fn priority(&self) -> Option<Priority> {
        match &self.lifecycle {
            SlotLifecycle::Empty { .. } => None,
            SlotLifecycle::ShellReserved { priority, .. }
            | SlotLifecycle::Faulted { priority, .. }
            | SlotLifecycle::Exited { priority, .. } => Some(*priority),
            SlotLifecycle::Live { .. } => match self.body.as_ref() {
                Some(b) => Some(b.priority),
                None => None,
            },
        }
    }

    #[inline]
    pub const fn entry_endpoint(&self) -> Option<EndpointId> {
        match &self.lifecycle {
            SlotLifecycle::Empty { .. } | SlotLifecycle::ShellReserved { .. } => None,
            SlotLifecycle::Faulted { entry_endpoint, .. }
            | SlotLifecycle::Exited { entry_endpoint, .. } => *entry_endpoint,
            SlotLifecycle::Live { .. } => match self.body.as_ref() {
                Some(b) => b.entry_endpoint,
                None => None,
            },
        }
    }

    #[inline]
    pub const fn role(&self) -> Option<SlotRole> {
        match &self.lifecycle {
            SlotLifecycle::Empty { .. } => None,
            SlotLifecycle::ShellReserved { role, .. }
            | SlotLifecycle::Faulted { role, .. }
            | SlotLifecycle::Exited { role, .. } => Some(*role),
            SlotLifecycle::Live { .. } => match self.body.as_ref() {
                Some(b) => Some(b.role),
                None => None,
            },
        }
    }

    #[inline]
    pub const fn body(&self) -> Option<&LiveProcBody<Mem, Ctx>> {
        match &self.lifecycle {
            SlotLifecycle::Live { .. } => self.body.as_ref(),
            _ => None,
        }
    }

    #[inline]
    pub fn body_mut(&mut self) -> Option<&mut LiveProcBody<Mem, Ctx>> {
        match &self.lifecycle {
            SlotLifecycle::Live { .. } => self.body.as_mut(),
            _ => None,
        }
    }

    #[inline]
    pub const fn phase(&self) -> Option<&LivePhase> {
        match &self.lifecycle {
            SlotLifecycle::Live { phase } => Some(phase),
            _ => None,
        }
    }

    #[inline]
    pub const fn live_parts(&self) -> Option<(&LiveProcBody<Mem, Ctx>, &LivePhase)> {
        match (&self.lifecycle, self.body.as_ref()) {
            (SlotLifecycle::Live { phase }, Some(body)) => Some((body, phase)),
            _ => None,
        }
    }

    #[inline]
    pub fn live_parts_mut(&mut self) -> Option<(&mut LiveProcBody<Mem, Ctx>, &mut LivePhase)> {
        match (&mut self.lifecycle, self.body.as_mut()) {
            (SlotLifecycle::Live { phase }, Some(body)) => Some((body, phase)),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn live_all_mut(
        &mut self,
    ) -> Option<(&mut CSpace, &mut LiveProcBody<Mem, Ctx>, &mut LivePhase)> {
        match (&mut self.lifecycle, self.body.as_mut()) {
            (SlotLifecycle::Live { phase }, Some(body)) => Some((&mut self.cspace, body, phase)),
            _ => None,
        }
    }

    #[inline]
    pub(crate) fn live_cspace_and_body_mut(
        &mut self,
    ) -> Option<(&mut CSpace, &mut LiveProcBody<Mem, Ctx>)> {
        match (&self.lifecycle, self.body.as_mut()) {
            (SlotLifecycle::Live { .. }, Some(body)) => Some((&mut self.cspace, body)),
            _ => None,
        }
    }

    #[inline]
    pub const fn cspace(&self) -> Option<&CSpace> {
        match &self.lifecycle {
            SlotLifecycle::ShellReserved { .. } | SlotLifecycle::Live { .. } => Some(&self.cspace),
            _ => None,
        }
    }

    #[inline]
    pub fn cspace_mut(&mut self) -> Option<&mut CSpace> {
        match &self.lifecycle {
            SlotLifecycle::ShellReserved { .. } | SlotLifecycle::Live { .. } => {
                Some(&mut self.cspace)
            }
            _ => None,
        }
    }

    #[inline]
    pub const fn last_fault(&self) -> Option<FaultNotification> {
        match &self.lifecycle {
            SlotLifecycle::Faulted { info, .. } => Some(*info),
            _ => None,
        }
    }

    #[inline]
    pub const fn exit_code(&self) -> Option<i32> {
        match &self.lifecycle {
            SlotLifecycle::Exited { exit_code, .. } => Some(*exit_code),
            _ => None,
        }
    }

    #[inline]
    pub const fn delivered_message(&self) -> Option<&IpcMessage> {
        match self.body() {
            Some(b) => b.delivered_message(),
            None => None,
        }
    }

    #[inline]
    pub const fn wake_result(&self) -> Option<WakeReason> {
        match self.body() {
            Some(b) => b.wake_result(),
            None => None,
        }
    }

    #[inline]
    pub const fn parked_recv(&self) -> Option<&ParkedRecvDesc> {
        match &self.lifecycle {
            SlotLifecycle::Live {
                phase: LivePhase::ParkedRecv { recv },
            } => Some(recv),
            _ => None,
        }
    }

    #[inline]
    pub const fn wait_ep_mask(&self) -> Option<u64> {
        match &self.lifecycle {
            SlotLifecycle::Live {
                phase:
                    LivePhase::ParkedWaitSet { wait_ep_mask, .. }
                    | LivePhase::QuiescentAwait { wait_ep_mask },
            } => Some(*wait_ep_mask),
            _ => None,
        }
    }

    #[inline]
    pub const fn deadline_tsc(&self) -> Option<u64> {
        match &self.lifecycle {
            SlotLifecycle::Live {
                phase: LivePhase::ParkedWaitSet { deadline_tsc, .. },
            } => *deadline_tsc,
            _ => None,
        }
    }

    fn set_priority_in_place(&mut self, new_prio: Priority) {
        match &mut self.lifecycle {
            SlotLifecycle::ShellReserved { priority, .. } => *priority = new_prio,
            SlotLifecycle::Live { .. } => {
                if let Some(body) = &mut self.body {
                    body.priority = new_prio;
                }
            }
            _ => {}
        }
    }
}

type SlotPairMut<'a, Mem, Ctx> = (
    &'a mut ProcessSlotState<Mem, Ctx>,
    &'a mut ProcessSlotState<Mem, Ctx>,
);

/// Single-root fixed-capacity kernel process table (`MAX_PROCESSES = 64`),
/// indexed in $O(1)$ by `pid.slot_index()` (`QA-013` rule 5).
pub struct ProcessTable<Mem = (), Ctx = ()> {
    minter: TableMinter<ProcessTag>,
    slots: [ProcessSlotState<Mem, Ctx>; MAX_PROCESSES],
    live_count: usize,
}

impl<Mem, Ctx> core::fmt::Debug for ProcessTable<Mem, Ctx> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProcessTable")
            .field("live_count", &self.live_count)
            .finish_non_exhaustive()
    }
}

impl<Mem, Ctx> ProcessTable<Mem, Ctx> {
    /// Static `.bss` constant empty [`ProcessTable`] (`P10-R6`).
    pub const EMPTY: Self = Self {
        minter: TableMinter::new(),
        slots: [const { ProcessSlotState::empty() }; MAX_PROCESSES],
        live_count: 0,
    };

    #[inline]
    pub const fn capacity() -> usize {
        MAX_PROCESSES
    }

    #[inline]
    pub const fn live_count(&self) -> usize {
        self.live_count
    }

    /// Count currently live processes belonging to `domain_handle`.
    pub fn live_count_in_domain(&self, domain_handle: DomainHandle) -> usize {
        self.slots
            .iter()
            .filter(|s| s.is_live() && s.domain_handle() == Some(domain_handle))
            .count()
    }

    /// $O(1)$ lookup of any live process slot by [`ProcessId`].
    #[inline]
    pub fn get(&self, pid: ProcessId) -> Option<&ProcessSlotState<Mem, Ctx>> {
        let idx = pid.slot_index();
        if idx >= MAX_PROCESSES {
            return None;
        }
        let slot = &self.slots[idx];
        if slot.is_live() && slot.pid() == Some(pid) {
            Some(slot)
        } else {
            None
        }
    }

    /// $O(1)$ lookup by exact generational [`ProcessHandle`].
    #[inline]
    pub fn get_by_handle(&self, handle: ProcessHandle) -> Option<&ProcessSlotState<Mem, Ctx>> {
        let idx = handle.slot_index();
        if idx >= MAX_PROCESSES {
            return None;
        }
        let slot = &self.slots[idx];
        if slot.is_live() && slot.handle() == Some(handle) {
            Some(slot)
        } else {
            None
        }
    }

    /// $O(1)$ lookup validating exact 64-bit [`Epoch`].
    #[inline]
    pub fn get_live(
        &self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<&ProcessSlotState<Mem, Ctx>, IpcError> {
        Ok(self.find_live_checked(pid, epoch)?.1)
    }

    /// $O(1)$ mutable lookup validating exact 64-bit [`Epoch`].
    #[inline]
    pub fn get_live_mut(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<&mut ProcessSlotState<Mem, Ctx>, IpcError> {
        let idx = self.find_live_checked(pid, epoch)?.0;
        Ok(&mut self.slots[idx])
    }

    /// Copy read-only snapshots of all live processes into `out`.
    pub fn snapshot_processes(&self, out: &mut [Option<ProcessSnapshot>]) -> usize {
        let mut written = 0usize;
        for slot in &self.slots {
            if !slot.is_live() {
                continue;
            }
            if written >= out.len() {
                break;
            }
            if let (Some(pid), Some(epoch), Some(domain), Some(priority)) =
                (slot.pid(), slot.epoch(), slot.domain(), slot.priority())
            {
                out[written] = Some(ProcessSnapshot {
                    pid,
                    epoch,
                    domain,
                    state: slot.summary_state(),
                    priority,
                    entry_endpoint: slot.entry_endpoint(),
                });
                written += 1;
            }
        }
        written
    }

    /// Write canonical 40-byte [`ProcessSnapshotRecord`] entries into `out`.
    pub fn snapshot_abi_records(&self, out: &mut [Option<ProcessSnapshotRecord>]) -> usize {
        let mut written = 0usize;
        for slot in &self.slots {
            if !slot.is_live() {
                continue;
            }
            if written >= out.len() {
                break;
            }
            if let (Some(pid), Some(epoch), Some(domain), Some(priority)) =
                (slot.pid(), slot.epoch(), slot.domain(), slot.priority())
            {
                let snap = ProcessSnapshot {
                    pid,
                    epoch,
                    domain,
                    state: slot.summary_state(),
                    priority,
                    entry_endpoint: slot.entry_endpoint(),
                };
                if let Some(rec) = snap.to_abi_record() {
                    out[written] = Some(rec);
                    written += 1;
                }
            }
        }
        written
    }

    fn split_two_mut(&mut self, a: usize, b: usize) -> Result<SlotPairMut<'_, Mem, Ctx>, IpcError> {
        if a == b || a >= MAX_PROCESSES || b >= MAX_PROCESSES {
            return Err(IpcError::InvalidStateTransition);
        }
        if a < b {
            let (left, right) = self.slots.split_at_mut(b);
            Ok((&mut left[a], &mut right[0]))
        } else {
            let (left, right) = self.slots.split_at_mut(a);
            Ok((&mut right[0], &mut left[b]))
        }
    }

    #[inline]
    fn find_live_checked(
        &self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<(usize, &ProcessSlotState<Mem, Ctx>), IpcError> {
        let idx = pid.slot_index();
        if idx >= MAX_PROCESSES {
            return Err(IpcError::ProcessNotFound);
        }
        let slot = &self.slots[idx];
        if !slot.is_live() || slot.pid() != Some(pid) {
            return Err(IpcError::ProcessNotFound);
        }
        if slot.epoch() != Some(epoch) {
            return Err(IpcError::StaleEpoch);
        }
        Ok((idx, slot))
    }

    #[inline]
    fn find_live_idx(&self, pid: ProcessId) -> Option<usize> {
        let idx = pid.slot_index();
        if idx < MAX_PROCESSES && self.slots[idx].is_live() && self.slots[idx].pid() == Some(pid) {
            Some(idx)
        } else {
            None
        }
    }

    #[inline]
    pub fn slots(&self) -> &[ProcessSlotState<Mem, Ctx>; MAX_PROCESSES] {
        &self.slots
    }

    #[inline]
    fn slots_raw(&self) -> &[ProcessSlotState<Mem, Ctx>; MAX_PROCESSES] {
        &self.slots
    }
}

/// One runnable process slot returned when dequeuing or removing from [`BitmapRunQueue`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RunEntry {
    pub slot: usize,
    pub epoch: Epoch,
    pub priority: Priority,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct RunNode {
    epoch: Epoch,
    priority: Priority,
    prev: Option<u8>,
    next: Option<u8>,
}

/// Deterministic O(1) 64-level bitmap priority run queue (`NUM_PRIORITIES = 64`).
#[derive(Clone, Debug)]
pub struct BitmapRunQueue {
    bitmap: u64,
    head: [Option<u8>; NUM_PRIORITIES],
    tail: [Option<u8>; NUM_PRIORITIES],
    nodes: [Option<RunNode>; MAX_PROCESSES],
    len: usize,
}

impl Default for BitmapRunQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl BitmapRunQueue {
    #[inline]
    pub const fn new() -> Self {
        Self {
            bitmap: 0,
            head: [None; NUM_PRIORITIES],
            tail: [None; NUM_PRIORITIES],
            nodes: [None; MAX_PROCESSES],
            len: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub const fn bitmap(&self) -> u64 {
        self.bitmap
    }

    #[inline]
    pub const fn highest_priority(&self) -> Option<Priority> {
        if self.bitmap == 0 {
            None
        } else {
            Priority::new(self.bitmap.trailing_zeros().to_le_bytes()[0])
        }
    }

    pub fn enqueue(&mut self, slot: usize, priority: Priority) -> Result<(), IpcError> {
        self.enqueue_with_epoch(slot, Epoch::INITIAL, priority)
    }

    pub fn enqueue_with_epoch(
        &mut self,
        slot: usize,
        epoch: Epoch,
        priority: Priority,
    ) -> Result<(), IpcError> {
        if slot >= MAX_PROCESSES {
            return Err(IpcError::RunQueueFull);
        }
        if self.nodes[slot].is_some() {
            return Err(IpcError::ProcessAlreadyExists);
        }

        let p = priority.as_index();
        let slot_u8 = u8::try_from(slot).map_err(|_| IpcError::RunQueueFull)?;
        let prev = self.tail[p];

        self.nodes[slot] = Some(RunNode {
            epoch,
            priority,
            prev,
            next: None,
        });

        match prev {
            Some(prev_idx) => {
                if let Some(prev_node) = &mut self.nodes[prev_idx as usize] {
                    prev_node.next = Some(slot_u8);
                }
            }
            None => self.head[p] = Some(slot_u8),
        }
        self.tail[p] = Some(slot_u8);
        self.bitmap |= 1u64 << p;
        self.len += 1;
        Ok(())
    }

    pub fn dequeue(&mut self) -> Option<RunEntry> {
        if self.bitmap == 0 {
            return None;
        }
        let p = self.bitmap.trailing_zeros() as usize;
        let head_idx = self.head[p]? as usize;
        self.remove_slot(head_idx)
    }

    /// Steal one runnable process from the highest-priority non-empty level tail
    /// (`Priority(0)` = highest, matching [`Self::dequeue`] to prevent SMP
    /// priority inversion across `PerCpu.local_runq` queues; `Audit A-1.2`).
    pub fn steal(&mut self) -> Option<RunEntry> {
        if self.bitmap == 0 {
            return None;
        }
        let p = self.bitmap.trailing_zeros() as usize;
        let tail_idx = self.tail[p]? as usize;
        self.remove_slot(tail_idx)
    }

    pub fn remove_slot(&mut self, slot: usize) -> Option<RunEntry> {
        if slot >= MAX_PROCESSES {
            return None;
        }
        let node = self.nodes[slot].take()?;
        let p = node.priority.as_index();

        match node.prev {
            Some(prev_idx) => {
                if let Some(prev_node) = &mut self.nodes[prev_idx as usize] {
                    prev_node.next = node.next;
                }
            }
            None => self.head[p] = node.next,
        }

        match node.next {
            Some(next_idx) => {
                if let Some(next_node) = &mut self.nodes[next_idx as usize] {
                    next_node.prev = node.prev;
                }
            }
            None => self.tail[p] = node.prev,
        }

        if self.head[p].is_none() {
            self.bitmap &= !(1u64 << p);
        }

        self.len -= 1;
        Some(RunEntry {
            slot,
            epoch: node.epoch,
            priority: node.priority,
        })
    }

    #[inline]
    pub const fn contains_slot(&self, slot: usize) -> bool {
        slot < MAX_PROCESSES && self.nodes[slot].is_some()
    }

    /// Look up `(epoch, priority)` if `slot` is currently queued in this run queue.
    #[inline]
    pub const fn entry_meta(&self, slot: usize) -> Option<(Epoch, Priority)> {
        if slot >= MAX_PROCESSES {
            return None;
        }
        match self.nodes[slot] {
            Some(n) => Some((n.epoch, n.priority)),
            None => None,
        }
    }

    pub fn verify_invariants(&self) -> Result<(), InvariantError> {
        let mut visited = [false; MAX_PROCESSES];
        let mut traversed = 0usize;

        for p in 0..NUM_PRIORITIES {
            let p_u8 = u8::try_from(p).unwrap_or(u8::MAX);
            let bit_set = (self.bitmap & (1u64 << p)) != 0;
            let (head_u8, tail_u8) = match (bit_set, self.head[p], self.tail[p]) {
                (false, None, None) => continue,
                (true, Some(h), Some(t)) => (h, t),
                _ => return Err(InvariantError::RunQueueBitmapMismatch(p_u8)),
            };

            let mut cur = head_u8;
            let mut expected_prev: Option<u8> = None;
            loop {
                let idx = cur as usize;
                if idx >= MAX_PROCESSES || visited[idx] {
                    return Err(InvariantError::RunQueueLinkCorrupt(p_u8));
                }
                visited[idx] = true;
                traversed += 1;

                let Some(node) = self.nodes[idx] else {
                    return Err(InvariantError::RunQueueLinkCorrupt(p_u8));
                };
                if node.priority.as_index() != p || node.prev != expected_prev {
                    return Err(InvariantError::RunQueueLinkCorrupt(p_u8));
                }

                if let Some(next_u8) = node.next {
                    expected_prev = Some(cur);
                    cur = next_u8;
                } else {
                    if cur != tail_u8 {
                        return Err(InvariantError::RunQueueLinkCorrupt(p_u8));
                    }
                    break;
                }
            }
        }

        let mut occupied = 0usize;
        for (idx, slot) in self.nodes.iter().enumerate() {
            if let Some(node) = slot {
                if !visited[idx] {
                    return Err(InvariantError::RunQueueLinkCorrupt(node.priority.as_u8()));
                }
                occupied += 1;
            }
        }

        if traversed != self.len || occupied != self.len {
            return Err(InvariantError::RunQueueCountDrift);
        }
        Ok(())
    }

    #[inline]
    fn nodes_raw(&self) -> &[Option<RunNode>; MAX_PROCESSES] {
        &self.nodes
    }
}

#[derive(Clone, Debug)]
struct KernelEventQueue {
    buf: [Option<KernelEvent>; KERNEL_EVENT_QUEUE_CAP],
    head: usize,
    len: usize,
}

impl KernelEventQueue {
    #[inline]
    const fn new() -> Self {
        Self {
            buf: [None; KERNEL_EVENT_QUEUE_CAP],
            head: 0,
            len: 0,
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    const fn is_full(&self) -> bool {
        self.len == KERNEL_EVENT_QUEUE_CAP
    }

    fn push(&mut self, event: KernelEvent) -> Result<(), IpcError> {
        if self.is_full() {
            return Err(IpcError::EventQueueFull);
        }
        let tail = (self.head + self.len) & KERNEL_EVENT_QUEUE_MASK;
        self.buf[tail] = Some(event);
        self.len += 1;
        Ok(())
    }

    #[inline]
    fn peek(&self) -> Option<&KernelEvent> {
        if self.len == 0 {
            return None;
        }
        self.buf[self.head].as_ref()
    }

    fn pop(&mut self) -> Option<KernelEvent> {
        if self.len == 0 {
            return None;
        }
        let event = self.buf[self.head].take();
        self.head = (self.head + 1) & KERNEL_EVENT_QUEUE_MASK;
        self.len -= 1;
        event
    }

    fn is_structurally_valid(&self) -> bool {
        if self.len > KERNEL_EVENT_QUEUE_CAP || self.head >= KERNEL_EVENT_QUEUE_CAP {
            return false;
        }
        let occupied = self.buf.iter().filter(|slot| slot.is_some()).count();
        if occupied != self.len {
            return false;
        }
        for i in 0..self.len {
            if self.buf[(self.head + i) & KERNEL_EVENT_QUEUE_MASK].is_none() {
                return false;
            }
        }
        true
    }
}

/// Integrated single-root HALOS v0.6.0 kernel runtime (`QA-013`, `QA-014`).
///
/// Generic over `<Mem = (), Ctx = ()>` so Ring 0 instantiates
/// `KernelRuntime<ProcessMemory<X86PublishedRoot>, SavedProcessCtx>` directly
/// with zero parallel process tables, while host tests use `KernelRuntime::EMPTY`.
#[derive(Debug)]
pub struct KernelRuntime<Mem = (), Ctx = ()> {
    domains: DomainTable,
    processes: ProcessTable<Mem, Ctx>,
    run_queue: BitmapRunQueue,
    external_runq: bool,
    endpoints: EndpointTable,
    audit: AuditRing<TraceRecord, KERNEL_AUDIT_CAP>,
    events: KernelEventQueue,
    /// Latched `SupervisorCore` recovery fault delivered strictly BEFORE any
    /// queued worker `KernelEvent`s (`SENTINEL-SPEC §4.3.1`, `QA-022 §3`).
    pending_sentinel_fault: Option<KernelEvent>,
    /// Monotonic `CoreRecovery` sequence counter (`1, 2, ...`).
    supervisor_recovery_seq: u32,
    audit_tick: u64,
    /// Reusable `.bss` staging scratch for transactional `CSpace` mutations and
    /// `commit_construct` (keeps `~5.6 KiB` off Ring-0 kernel stacks).
    cspace_staged: halos_cap::StagedCSpaceOps,
}

impl<Mem, Ctx> KernelRuntime<Mem, Ctx> {
    /// Static `.bss` constant empty [`KernelRuntime`] (`P10-R6`).
    pub const EMPTY: Self = Self {
        domains: DomainTable::new(),
        processes: ProcessTable::EMPTY,
        run_queue: BitmapRunQueue::new(),
        external_runq: false,
        endpoints: EndpointTable::EMPTY,
        audit: AuditRing::new(),
        events: KernelEventQueue::new(),
        pending_sentinel_fault: None,
        supervisor_recovery_seq: 0,
        audit_tick: 0,
        cspace_staged: halos_cap::StagedCSpaceOps::new(),
    };

    /// Static `.bss` constant [`KernelRuntime`] configured for multi-core Ring-0
    /// per-CPU `PerCpu[c].local_runq` scheduling (`external_runq = true`, keeping
    /// the internal single-core `run_queue` permanently empty; `QA-017` rule 1).
    pub const EMPTY_PER_CPU: Self = Self {
        domains: DomainTable::new(),
        processes: ProcessTable::EMPTY,
        run_queue: BitmapRunQueue::new(),
        external_runq: true,
        endpoints: EndpointTable::EMPTY,
        audit: AuditRing::new(),
        events: KernelEventQueue::new(),
        pending_sentinel_fault: None,
        supervisor_recovery_seq: 0,
        audit_tick: 0,
        cspace_staged: halos_cap::StagedCSpaceOps::new(),
    };

    /// Seed the initial monotonic domain epoch in-place on an empty runtime.
    pub fn set_initial_domain_epoch(&mut self, initial_epoch: Epoch) {
        assert_eq!(
            self.processes.live_count, 0,
            "KernelRuntime::set_initial_domain_epoch requires 0 live processes"
        );
        self.domains.reset_with_initial_epoch(initial_epoch);
    }

    /// Returns `true` when per-CPU external `PerCpu.local_runq` queues are authoritative.
    #[inline]
    pub const fn is_external_runq(&self) -> bool {
        self.external_runq
    }

    #[inline]
    fn enqueue_internal_if_local(
        &mut self,
        idx: usize,
        epoch: Epoch,
        priority: Priority,
    ) -> Result<(), IpcError> {
        if self.external_runq {
            Ok(())
        } else {
            self.run_queue.enqueue_with_epoch(idx, epoch, priority)
        }
    }

    #[inline]
    fn remove_internal_if_local(&mut self, idx: usize) {
        if !self.external_runq {
            let _ = self.run_queue.remove_slot(idx);
        }
    }

    #[inline]
    pub const fn domains(&self) -> &DomainTable {
        &self.domains
    }

    #[inline]
    pub fn domains_mut(&mut self) -> &mut DomainTable {
        &mut self.domains
    }

    #[inline]
    pub const fn processes(&self) -> &ProcessTable<Mem, Ctx> {
        &self.processes
    }

    #[inline]
    pub fn processes_mut(&mut self) -> &mut ProcessTable<Mem, Ctx> {
        &mut self.processes
    }

    #[inline]
    pub const fn run_queue(&self) -> &BitmapRunQueue {
        &self.run_queue
    }

    #[inline]
    pub const fn endpoints(&self) -> &EndpointTable {
        &self.endpoints
    }

    #[inline]
    pub const fn audit(&self) -> &AuditRing<TraceRecord, KERNEL_AUDIT_CAP> {
        &self.audit
    }

    #[inline]
    pub const fn audit_mut(&mut self) -> &mut AuditRing<TraceRecord, KERNEL_AUDIT_CAP> {
        &mut self.audit
    }

    /// Returns `true` iff a latched `SentinelFaultEvent` or any queued worker
    /// `KernelEvent` is awaiting consumption (`QA-022 §3`).
    #[inline]
    pub const fn has_pending_kernel_event(&self) -> bool {
        self.pending_sentinel_fault.is_some() || self.events.len() > 0
    }

    /// Inspect the latched [`SentinelFaultEvent`] without consuming it.
    #[inline]
    pub const fn pending_sentinel_fault(&self) -> Option<SentinelFaultEvent> {
        match self.pending_sentinel_fault {
            Some(KernelEvent::SentinelFault(ev)) => Some(ev),
            _ => None,
        }
    }

    /// Monotonic count of `CoreRecovery` latch events recorded since cold boot.
    #[inline]
    pub const fn supervisor_recovery_seq(&self) -> u32 {
        self.supervisor_recovery_seq
    }

    /// Peek at the next deliverable [`KernelEvent`] — returning any latched
    /// [`KernelEvent::SentinelFault`] strictly BEFORE worker FIFO events (`QA-022 §3`).
    #[inline]
    pub fn peek_kernel_event(&self) -> Option<&KernelEvent> {
        self.pending_sentinel_fault
            .as_ref()
            .or_else(|| self.events.peek())
    }

    /// Pop the next deliverable [`KernelEvent`] — consuming any latched
    /// [`KernelEvent::SentinelFault`] strictly BEFORE worker FIFO events (`QA-022 §3`).
    #[inline]
    pub fn pop_kernel_event(&mut self) -> Option<KernelEvent> {
        self.pending_sentinel_fault
            .take()
            .or_else(|| self.events.pop())
    }

    /// Stack-lean variant of [`Self::latch_sentinel_fault`] writing woken
    /// `SupervisorCore` waiters directly into `woken_out`.
    #[inline(never)]
    pub fn latch_sentinel_fault_into(
        &mut self,
        fault: FaultKind,
        faulted_core_epoch: Epoch,
        new_core_epoch: Epoch,
        woken_out: &mut WokenWaiters,
    ) -> SentinelFaultEvent {
        self.supervisor_recovery_seq = self.supervisor_recovery_seq.wrapping_add(1);
        let ev = SentinelFaultEvent {
            fault,
            faulted_core_epoch,
            new_core_epoch,
            recovery_seq: self.supervisor_recovery_seq,
        };
        self.pending_sentinel_fault = Some(KernelEvent::SentinelFault(ev));
        self.wake_supervisor_for_kernel_event_into(woken_out);
        ev
    }

    /// Latch a `CoreRecovery` [`SentinelFaultEvent`] out-of-band from the worker
    /// FIFO queue (`SENTINEL-SPEC §4.3.1`, `QA-022 §3`) and wake any parked
    /// `SupervisorCore` watching its `Authority(OBSERVE)` slot.
    pub fn latch_sentinel_fault(
        &mut self,
        fault: FaultKind,
        faulted_core_epoch: Epoch,
        new_core_epoch: Epoch,
    ) -> (SentinelFaultEvent, WokenWaiters) {
        let mut woken = WokenWaiters::new();
        let ev = self.latch_sentinel_fault_into(fault, faulted_core_epoch, new_core_epoch, &mut woken);
        (ev, woken)
    }

    /// Enqueue a [`KernelEvent`] (latching `SentinelFault` out-of-band so worker
    /// FIFO order is never polluted) and wake any parked `SupervisorCore`
    /// watching its `Authority(OBSERVE)` slot (`QA-022 §3`).
    pub fn push_kernel_event(&mut self, event: KernelEvent) -> Result<WokenWaiters, IpcError> {
        match event {
            KernelEvent::SentinelFault(sf) => {
                self.pending_sentinel_fault = Some(KernelEvent::SentinelFault(sf));
                self.supervisor_recovery_seq = self.supervisor_recovery_seq.max(sf.recovery_seq);
            }
            worker_ev => {
                self.events.push(worker_ev)?;
            }
        }
        Ok(self.wake_supervisor_for_kernel_event())
    }

    /// Total deliverable kernel events (latched `SentinelFault` + worker FIFO).
    #[inline]
    pub const fn pending_event_count(&self) -> usize {
        (self.pending_sentinel_fault.is_some() as usize) + self.events.len()
    }

    /// Number of queued worker `KernelEvent`s currently in the worker FIFO ring.
    #[inline]
    pub const fn worker_event_count(&self) -> usize {
        self.events.len()
    }

    /// Wake any `SlotRole::SupervisorCore` process currently parked in
    /// `LivePhase::ParkedWaitSet` whose `wait_ep_mask` includes a live
    /// `KernelCap::Authority` slot carrying `CapClass::OBSERVE` (`QA-022 §3`).
    #[inline(never)]
    fn wake_supervisor_for_kernel_event_into(&mut self, woken: &mut WokenWaiters) {
        for idx in 0..MAX_PROCESSES {
            let watched_obs_bits = {
                let slot = &self.processes.slots[idx];
                let Some((body, LivePhase::ParkedWaitSet { wait_ep_mask, .. })) = slot.live_parts()
                else {
                    continue;
                };
                if body.role != SlotRole::SupervisorCore {
                    continue;
                }
                let mut obs_bits = 0u64;
                let mut rem = *wait_ep_mask;
                while rem != 0 {
                    let s = rem.trailing_zeros();
                    rem &= rem - 1;
                    if let Ok(entry) = slot.cspace.get_raw(CapSlot(s))
                        && let KernelCap::Authority { scope, rights } = &entry.cap
                        && CapClass::OBSERVE.is_subset_of(*rights)
                        && self.domains.is_live(entry.grant_domain)
                        && authority_scope_is_live(&self.domains, &self.processes, *scope)
                    {
                        obs_bits |= 1u64 << s;
                    }
                }
                obs_bits
            };

            if watched_obs_bits != 0 {
                let Some((body, phase)) = self.processes.slots[idx].live_parts_mut() else {
                    unreachable!("checked Live ParkedWaitSet above");
                };
                let pid = body.pid;
                let epoch = body.epoch;
                let priority = body.priority;
                let reason = WakeReason::EndpointWaitReady {
                    ready_mask: watched_obs_bits,
                };
                body.wake_result = Some(reason);
                *phase = LivePhase::Runnable;
                let res = self.enqueue_internal_if_local(idx, epoch, priority);
                assert!(
                    res.is_ok(),
                    "woken SupervisorCore waitset must not already be queued"
                );
                woken.push(WokenProcess {
                    pid,
                    epoch,
                    priority,
                    reason,
                });
                self.log_trace(
                    trace_event::PROCESS_WAITSET_WOKEN,
                    TraceLevel::Trace,
                    &[pid.get(), epoch.get(), watched_obs_bits, 0],
                );
            }
        }
    }

    fn wake_supervisor_for_kernel_event(&mut self) -> WokenWaiters {
        let mut woken = WokenWaiters::new();
        self.wake_supervisor_for_kernel_event_into(&mut woken);
        woken
    }

    #[inline]
    pub fn snapshot_processes(&self, out: &mut [Option<ProcessSnapshot>]) -> usize {
        self.processes.snapshot_processes(out)
    }

    #[inline]
    pub fn snapshot_abi_records(&self, out: &mut [Option<ProcessSnapshotRecord>]) -> usize {
        self.processes.snapshot_abi_records(out)
    }

    /// Borrow a live process's authoritative [`CSpace`] (`ShellReserved` or active).
    pub fn cspace(&self, pid: ProcessId, epoch: Epoch) -> Result<&CSpace, IpcError> {
        self.processes
            .get_live(pid, epoch)?
            .cspace()
            .ok_or(IpcError::InvalidStateTransition)
    }

    /// Mutably borrow a live process's authoritative [`CSpace`].
    pub fn cspace_mut(&mut self, pid: ProcessId, epoch: Epoch) -> Result<&mut CSpace, IpcError> {
        self.processes
            .get_live_mut(pid, epoch)?
            .cspace_mut()
            .ok_or(IpcError::InvalidStateTransition)
    }

    /// Borrow a constructed/live process's embedded `Mem` (`ProcessMemory`).
    pub fn proc_mem(&self, pid: ProcessId, epoch: Epoch) -> Result<&Mem, IpcError> {
        self.processes
            .get_live(pid, epoch)?
            .body()
            .map(|b| &b.mem)
            .ok_or(IpcError::InvalidStateTransition)
    }

    /// Mutably borrow a constructed/live process's embedded `Mem`.
    pub fn proc_mem_mut(&mut self, pid: ProcessId, epoch: Epoch) -> Result<&mut Mem, IpcError> {
        self.processes
            .get_live_mut(pid, epoch)?
            .body_mut()
            .map(|b| &mut b.mem)
            .ok_or(IpcError::InvalidStateTransition)
    }

    /// Simultaneously borrow `&mut DomainTable` and a live process's `&mut Mem`
    /// for in-place dynamic MMIO/DMA region operations (`QA-013`).
    pub fn domains_and_proc_mem_mut(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<(&mut DomainTable, &mut Mem), IpcError> {
        let mem = self
            .processes
            .get_live_mut(pid, epoch)?
            .body_mut()
            .map(|b| &mut b.mem)
            .ok_or(IpcError::InvalidStateTransition)?;
        Ok((&mut self.domains, mem))
    }

    /// Simultaneously borrow `&DomainTable`, `DomainHandle`, and `&mut CSpace`.
    pub fn domains_and_cspace_mut(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<(&DomainTable, DomainHandle, &mut CSpace), IpcError> {
        let slot = self.processes.get_live_mut(pid, epoch)?;
        let dom = slot.domain_handle().ok_or(IpcError::ProcessNotFound)?;
        let cspace = slot.cspace_mut().ok_or(IpcError::InvalidStateTransition)?;
        Ok((&self.domains, dom, cspace))
    }

    /// Simultaneously borrow `&mut DomainTable`, target `DomainHandle` & `&mut CSpace`,
    /// and an optional distinct caller's `&mut CSpace` for atomic construction.
    pub fn construct_borrow_mut(
        &mut self,
        target: (ProcessId, Epoch),
        caller: Option<(ProcessId, Epoch)>,
    ) -> Result<(&mut DomainTable, DomainHandle, &mut CSpace, Option<&mut CSpace>), IpcError> {
        let (target_idx, target_domain) = {
            let (idx, slot) = self.processes.find_live_checked(target.0, target.1)?;
            let dom = slot.domain_handle().ok_or(IpcError::ProcessNotFound)?;
            (idx, dom)
        };
        if let Some((caller_pid, caller_epoch)) = caller {
            let (caller_idx, _) = self.processes.find_live_checked(caller_pid, caller_epoch)?;
            let (t_slot, c_slot) = self.processes.split_two_mut(target_idx, caller_idx)?;
            let t_cs = t_slot.cspace_mut().ok_or(IpcError::InvalidStateTransition)?;
            let c_cs = c_slot.cspace_mut().ok_or(IpcError::InvalidStateTransition)?;
            Ok((&mut self.domains, target_domain, t_cs, Some(c_cs)))
        } else {
            let t_cs = self.processes.slots[target_idx]
                .cspace_mut()
                .ok_or(IpcError::InvalidStateTransition)?;
            Ok((&mut self.domains, target_domain, t_cs, None))
        }
    }

    // ── Domain Hierarchy Management ──────────────────────────────────────────

    pub fn create_root_domain(
        &mut self,
        id: DomainId,
        policy: DomainPolicy,
    ) -> Result<DomainHandle, IpcError> {
        Ok(self.domains.create_root(id, policy)?)
    }

    pub fn create_child_domain(
        &mut self,
        parent: DomainHandle,
        child_id: DomainId,
        policy: DomainPolicy,
    ) -> Result<DomainHandle, IpcError> {
        Ok(self.domains.create_child(parent, child_id, policy)?)
    }

    /// Atomically revoke `root` and its entire descendant subtree, destroying
    /// all processes in revoked domains, closing their endpoints (reclaiming all
    /// `InFlightCapTransfer`s & `TierBBulk` frames), revoking bound leases, and
    /// returning all surviving cross-domain woken processes (`QA-013`, `QA-014`).
    pub fn revoke_domain_subtree_with<R: CapReclaimer, MR: MemReclaimer<Mem>>(
        &mut self,
        root: DomainHandle,
        revoked_out: &mut [Option<DomainHandle>; MAX_DOMAINS],
        reclaimers: &mut KernelReclaimers<'_, R, MR>,
    ) -> Result<(usize, WokenWaiters), IpcError> {
        let count = self.domains.revoke_subtree(root, revoked_out)?;

        // 1. Destroy every live process belonging to any revoked domain FIRST.
        for slot_idx in 0..MAX_PROCESSES {
            let doomed = match (
                self.processes.slots[slot_idx].pid(),
                self.processes.slots[slot_idx].epoch(),
                self.processes.slots[slot_idx].domain_handle(),
            ) {
                (Some(pid), Some(epoch), Some(dh))
                    if revoked_out[..count]
                        .iter()
                        .flatten()
                        .any(|&rev| rev == dh) =>
                {
                    Some((pid, epoch))
                }
                _ => None,
            };
            if let Some((pid, epoch)) = doomed {
                self.destroy_process_with(pid, epoch, reclaimers)?;
            }
        }

        // 2. Close every endpoint owned by any revoked domain, reclaim all bulk
        //    frames & caps, revoke bound leases, and wake surviving waiters.
        let mut woken = WokenWaiters::new();
        let mut closed_eps = [None; MAX_ENDPOINTS];
        for rev in revoked_out[..count].iter().flatten() {
            let n_closed = self
                .endpoints
                .collect_open_handles_for_domain(*rev, &mut closed_eps);
            let evicted =
                self.endpoints
                    .teardown_domain_endpoints(*rev, reclaimers.cap, reclaimers.frames);
            for ep_h in closed_eps[..n_closed].iter().flatten() {
                self.revoke_all_leases_for_endpoint(*ep_h, reclaimers.cap);
                self.wake_waitset_for_endpoint(*ep_h, &mut woken);
            }
            self.wake_evicted_recv_waiters(&evicted, &mut woken);
        }

        // 3. Evict & wake surviving cross-domain waiters parked through a
        //    capability whose delegating `grant_domain` was just revoked.
        self.wake_revoked_grant_waiters(&[], &mut woken);

        self.log_trace(
            trace_event::DOMAIN_REVOKED,
            TraceLevel::Warn,
            &[u64::from(root.slot()), root.epoch().get(), count as u64],
        );
        Ok((count, woken))
    }

    /// Phase 1 of lock-splitting SMP domain revocation (`QA-017` rule 2):
    /// marks `root` and its entire descendant subtree inactive (bumping epochs
    /// immediately so no capability minted under those domains can be used),
    /// closes all endpoints owned by revoked domains, revokes bound leases,
    /// and wakes surviving cross-domain waiters. Caller then iteratively destroys
    /// processes matching [`Self::find_process_in_domains`] one `ProcessMemory`
    /// per lock drop/re-acquire cycle.
    /// Stack-lean variant of [`Self::revoke_domain_begin_and_close_endpoints`]
    /// writing evicted/woken waiters directly into caller buffers.
    #[inline(never)]
    pub fn revoke_domain_begin_and_close_endpoints_into<R: CapReclaimer>(
        &mut self,
        root: DomainHandle,
        revoked_out: &mut [Option<DomainHandle>; MAX_DOMAINS],
        cap: &mut R,
        frames: Option<&FrameAllocator>,
        evicted_scratch: &mut EvictedWaiters,
        woken_out: &mut WokenWaiters,
    ) -> Result<usize, IpcError> {
        let count = self.domains.revoke_subtree(root, revoked_out)?;
        let mut closed_eps = [None; MAX_ENDPOINTS];
        for rev in revoked_out[..count].iter().flatten() {
            let n_closed = self
                .endpoints
                .collect_open_handles_for_domain(*rev, &mut closed_eps);
            evicted_scratch.clear();
            self.endpoints
                .teardown_domain_endpoints_into(*rev, cap, frames, evicted_scratch);
            for ep_h in closed_eps[..n_closed].iter().flatten() {
                self.revoke_all_leases_for_endpoint(*ep_h, cap);
                self.wake_waitset_for_endpoint(*ep_h, woken_out);
            }
            self.wake_evicted_recv_waiters(evicted_scratch, woken_out);
        }

        // Wake surviving cross-domain waiters parked through a capability whose
        // delegating `grant_domain` was just revoked (skipping processes whose
        // OWN domain is in `revoked_out` since they are about to be destroyed).
        self.wake_revoked_grant_waiters(&revoked_out[..count], woken_out);

        self.log_trace(
            trace_event::DOMAIN_REVOKED,
            TraceLevel::Warn,
            &[u64::from(root.slot()), root.epoch().get(), count as u64],
        );
        Ok(count)
    }

    pub fn revoke_domain_begin_and_close_endpoints<R: CapReclaimer>(
        &mut self,
        root: DomainHandle,
        revoked_out: &mut [Option<DomainHandle>; MAX_DOMAINS],
        cap: &mut R,
        frames: Option<&FrameAllocator>,
    ) -> Result<(usize, WokenWaiters), IpcError> {
        let mut evicted = EvictedWaiters::new();
        let mut woken = WokenWaiters::new();
        let count = self.revoke_domain_begin_and_close_endpoints_into(
            root,
            revoked_out,
            cap,
            frames,
            &mut evicted,
            &mut woken,
        )?;
        Ok((count, woken))
    }

    fn wake_revoked_grant_waiters(
        &mut self,
        skip_domains: &[Option<DomainHandle>],
        woken: &mut WokenWaiters,
    ) {
        for idx in 0..MAX_PROCESSES {
            if let Some(dh) = self.processes.slots[idx].domain_handle()
                && skip_domains.iter().flatten().any(|&r| r == dh)
            {
                continue;
            }
            let slot = &self.processes.slots[idx];
            let wake_action = match slot.live_parts() {
                Some((body, LivePhase::ParkedRecv { recv })) => {
                    let grant_revoked = slot
                        .cspace
                        .get_raw(recv.cap_slot)
                        .is_ok_and(|entry| !self.domains.is_live(entry.grant_domain));
                    if grant_revoked {
                        Some((body.pid, true, WakeReason::RecvDomainRevoked))
                    } else {
                        None
                    }
                }
                Some((body, LivePhase::ParkedWaitSet { wait_ep_mask, .. })) => {
                    let revoked_mask = compute_revoked_grant_slot_mask(
                        &self.domains,
                        &self.processes,
                        &slot.cspace,
                        *wait_ep_mask,
                    );
                    if revoked_mask != 0 {
                        Some((
                            body.pid,
                            false,
                            WakeReason::EndpointWaitReady {
                                ready_mask: revoked_mask,
                            },
                        ))
                    } else {
                        None
                    }
                }
                Some((body, LivePhase::QuiescentAwait { wait_ep_mask })) if *wait_ep_mask != 0 => {
                    let revoked_mask = compute_revoked_grant_slot_mask(
                        &self.domains,
                        &self.processes,
                        &slot.cspace,
                        *wait_ep_mask,
                    );
                    if revoked_mask != 0 {
                        Some((
                            body.pid,
                            false,
                            WakeReason::QuiescentReady {
                                ready_mask: revoked_mask,
                            },
                        ))
                    } else {
                        None
                    }
                }
                _ => None,
            };

            if let Some((pid, is_parked_recv, reason)) = wake_action {
                if is_parked_recv {
                    let _ = self.endpoints.remove_waiter_by_pid(pid);
                }
                let Some((body, phase)) = self.processes.slots[idx].live_parts_mut() else {
                    unreachable!("parked slot holds LiveProcBody");
                };
                let epoch = body.epoch;
                let priority = body.priority;
                if let WakeReason::QuiescentReady { ready_mask } = reason {
                    body.pending_poll_kind = PollKind::Ready;
                    body.pending_ready_mask |= ready_mask;
                }
                body.wake_result = Some(reason);
                *phase = LivePhase::Runnable;
                let res = self.enqueue_internal_if_local(idx, epoch, priority);
                assert!(
                    res.is_ok(),
                    "woken revoked-grant waiter must not already be queued"
                );
                woken.push(WokenProcess {
                    pid,
                    epoch,
                    priority,
                    reason,
                });
            }
        }
    }

    /// Return the next live process belonging to any domain handle in `revoked`.
    pub fn find_process_in_domains(
        &self,
        revoked: &[Option<DomainHandle>],
    ) -> Option<(ProcessId, Epoch)> {
        for slot in &self.processes.slots {
            if let (Some(pid), Some(epoch), Some(dh)) =
                (slot.pid(), slot.epoch(), slot.domain_handle())
                && revoked.iter().flatten().any(|&r| r == dh)
            {
                return Some((pid, epoch));
            }
        }
        None
    }

    fn revoke_all_leases_for_endpoint<R: CapReclaimer>(
        &mut self,
        ep_handle: EndpointHandle,
        reclaimer: &mut R,
    ) {
        for slot in &mut self.processes.slots {
            if let Some(cspace) = slot.cspace_mut() {
                let _ = cspace.revoke_leases_for_endpoint(ep_handle, reclaimer);
            }
        }
    }

    // ── Endpoint Management ──────────────────────────────────────────────────

    pub fn create_endpoint(
        &mut self,
        id: EndpointId,
        domain: DomainHandle,
        epoch: Epoch,
    ) -> Result<EndpointHandle, IpcError> {
        self.endpoints
            .create_endpoint_with_quota(&self.domains, id, domain, epoch, DEFAULT_ENDPOINT_BULK_QUOTA)
    }

    pub fn create_endpoint_with_quota(
        &mut self,
        id: EndpointId,
        domain: DomainHandle,
        epoch: Epoch,
        bulk_frame_quota: u32,
    ) -> Result<EndpointHandle, IpcError> {
        self.endpoints
            .create_endpoint_with_quota(&self.domains, id, domain, epoch, bulk_frame_quota)
    }

    pub fn create_bridged_endpoint(
        &mut self,
        id: EndpointId,
        domain: DomainHandle,
        peer_domain: DomainHandle,
        epoch: Epoch,
    ) -> Result<EndpointHandle, IpcError> {
        self.endpoints.create_bridged_endpoint_with_quota(
            &self.domains,
            id,
            domain,
            peer_domain,
            epoch,
            DEFAULT_ENDPOINT_BULK_QUOTA,
        )
    }

    pub fn create_bridged_endpoint_with_quota(
        &mut self,
        id: EndpointId,
        domain: DomainHandle,
        peer_domain: DomainHandle,
        epoch: Epoch,
        bulk_frame_quota: u32,
    ) -> Result<EndpointHandle, IpcError> {
        self.endpoints.create_bridged_endpoint_with_quota(
            &self.domains,
            id,
            domain,
            peer_domain,
            epoch,
            bulk_frame_quota,
        )
    }

    #[inline]
    pub fn resolve_endpoint_handle(&self, id: EndpointId) -> Option<EndpointHandle> {
        self.endpoints.resolve_handle(id)
    }

    /// Stack-lean variant of [`Self::close_endpoint_with`] writing evicted and
    /// woken waiters directly into caller buffers.
    #[inline(never)]
    pub fn close_endpoint_into<R: CapReclaimer>(
        &mut self,
        id: EndpointId,
        reclaimer: &mut R,
        frame_alloc: Option<&FrameAllocator>,
        evicted_out: &mut EvictedWaiters,
        woken_out: &mut WokenWaiters,
    ) -> Result<usize, IpcError> {
        let ep_handle = self.endpoints.open_handle_of(id);
        evicted_out.clear();
        self.endpoints
            .close_endpoint_into(id, reclaimer, frame_alloc, evicted_out)?;
        if let Some(ep_h) = ep_handle {
            self.revoke_all_leases_for_endpoint(ep_h, reclaimer);
            self.wake_waitset_for_endpoint(ep_h, woken_out);
        }
        self.wake_evicted_recv_waiters(evicted_out, woken_out);
        self.log_trace(
            trace_event::ENDPOINT_CLOSED,
            TraceLevel::Info,
            &[id.get(), woken_out.len() as u64],
        );
        Ok(evicted_out.len())
    }

    /// Close an endpoint, reclaiming all queued `InFlightCapTransfer`s AND
    /// `TierBBulk` frames, revoking bound `LeaseUntilReply` slots, and waking
    /// BOTH `ParkedRecv` (`RecvEndpointClosed`) AND `ParkedWaitSet`/`QuiescentAwait`
    /// (`PeerClosed` ready bit!) processes (`QA-013`, `QA-014`).
    pub fn close_endpoint_with<R: CapReclaimer>(
        &mut self,
        id: EndpointId,
        reclaimer: &mut R,
        frame_alloc: Option<&FrameAllocator>,
    ) -> Result<(EvictedWaiters, WokenWaiters), IpcError> {
        let mut evicted = EvictedWaiters::new();
        let mut woken = WokenWaiters::new();
        let _count = self.close_endpoint_into(id, reclaimer, frame_alloc, &mut evicted, &mut woken)?;
        Ok((evicted, woken))
    }

    /// Stack-lean variant of [`Self::teardown_domain_endpoints_with`] writing
    /// evicted and woken waiters directly into caller buffers.
    #[inline(never)]
    pub fn teardown_domain_endpoints_into<R: CapReclaimer>(
        &mut self,
        domain: DomainHandle,
        reclaimer: &mut R,
        frame_alloc: Option<&FrameAllocator>,
        evicted_out: &mut EvictedWaiters,
        woken_out: &mut WokenWaiters,
    ) {
        let mut closed_eps = [None; MAX_ENDPOINTS];
        let n_closed = self
            .endpoints
            .collect_open_handles_for_domain(domain, &mut closed_eps);
        evicted_out.clear();
        self.endpoints
            .teardown_domain_endpoints_into(domain, reclaimer, frame_alloc, evicted_out);
        for ep_h in closed_eps[..n_closed].iter().flatten() {
            self.revoke_all_leases_for_endpoint(*ep_h, reclaimer);
            self.wake_waitset_for_endpoint(*ep_h, woken_out);
        }
        self.wake_evicted_recv_waiters(evicted_out, woken_out);
        self.log_trace(
            trace_event::ENDPOINT_CLOSED,
            TraceLevel::Warn,
            &[u64::from(domain.slot()), woken_out.len() as u64],
        );
    }

    /// Close every endpoint belonging to `domain`, reclaiming all queued caps
    /// and `TierBBulk` frames and returning woken waiters (`QA-013`, `QA-014`).
    pub fn teardown_domain_endpoints_with<R: CapReclaimer>(
        &mut self,
        domain: DomainHandle,
        reclaimer: &mut R,
        frame_alloc: Option<&FrameAllocator>,
    ) -> (EvictedWaiters, WokenWaiters) {
        let mut evicted = EvictedWaiters::new();
        let mut woken = WokenWaiters::new();
        self.teardown_domain_endpoints_into(domain, reclaimer, frame_alloc, &mut evicted, &mut woken);
        (evicted, woken)
    }

    /// Consume the copy-only [`IpcMessage`] staged on direct wakeup (if any).
    pub fn take_delivered_message(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<Option<IpcMessage>, IpcError> {
        let body = self
            .processes
            .get_live_mut(pid, epoch)?
            .body_mut()
            .ok_or(IpcError::InvalidStateTransition)?;
        Ok(body.delivered_msg.take())
    }

    /// Consume the pending [`WakeReason`] for a woken process.
    pub fn take_wake_result(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<Option<WakeReason>, IpcError> {
        let body = self
            .processes
            .get_live_mut(pid, epoch)?
            .body_mut()
            .ok_or(IpcError::InvalidStateTransition)?;
        Ok(body.wake_result.take())
    }

    // ── Process Lifecycle Operations ─────────────────────────────────────────

    /// Reserve `(pid, epoch)` in `ProcessSlotState::ShellReserved` at $O(1)$
    /// index `pid.slot_index()`.
    pub fn create_process_shell<R: CapReclaimer>(
        &mut self,
        spec: CreateProcessShellSpec<'_>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<ProcessHandle, IpcError> {
        self.create_process_shell_with_role(spec, SlotRole::Worker, resolve_grant, reclaimer)
    }

    /// Reserve `(pid, epoch)` with explicit [`SlotRole`] (`SupervisorCore` vs `Worker`).
    pub fn create_process_shell_with_role<R: CapReclaimer>(
        &mut self,
        spec: CreateProcessShellSpec<'_>,
        role: SlotRole,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<ProcessHandle, IpcError> {
        let CreateProcessShellSpec {
            pid,
            epoch,
            domain,
            priority,
            caller,
            initial_mutations,
        } = spec;
        let idx = pid.slot_index();
        if idx >= MAX_PROCESSES {
            return Err(IpcError::ProcessTableFull);
        }
        let domain_id = self.domains.domain_id_of(domain)?;
        let policy = self.domains.policy_of(domain)?;
        if self.processes.live_count_in_domain(domain) >= policy.max_processes as usize {
            return Err(IpcError::CapacityExceeded);
        }

        match &self.processes.slots[idx].lifecycle {
            SlotLifecycle::Empty { next_epoch } => {
                if epoch < *next_epoch {
                    return Err(IpcError::StaleEpoch);
                }
            }
            _ => return Err(IpcError::ProcessAlreadyExists),
        }

        let caller_idx = match caller {
            Some((caller_pid, caller_epoch)) => {
                Some(self.processes.find_live_checked(caller_pid, caller_epoch)?.0)
            }
            None => None,
        };

        assert!(
            self.processes.slots[idx].cspace.is_empty(),
            "Empty process slot must hold an already-drained CSpace"
        );
        if !initial_mutations.is_empty() {
            let apply_res = if let Some(ci) = caller_idx {
                let (target_slot, caller_slot) = self.processes.split_two_mut(idx, ci)?;
                target_slot.cspace.apply_slot_mutations_with_scratch(
                    &self.domains,
                    domain,
                    initial_mutations,
                    caller_slot.cspace_mut(),
                    resolve_grant,
                    (reclaimer, &mut self.cspace_staged),
                )
            } else {
                self.processes.slots[idx]
                    .cspace
                    .apply_slot_mutations_with_scratch(
                        &self.domains,
                        domain,
                        initial_mutations,
                        None,
                        resolve_grant,
                        (reclaimer, &mut self.cspace_staged),
                    )
            };
            if let Err(err) = apply_res {
                self.processes.slots[idx].cspace.drain_all(reclaimer);
                return Err(IpcError::Cap(err));
            }
        }

        let idx_u16 = u16::try_from(idx).map_err(|_| IpcError::ProcessTableFull)?;
        let handle = self.processes.minter.mint(idx_u16, epoch);
        self.processes.slots[idx].lifecycle = SlotLifecycle::ShellReserved {
            pid,
            handle,
            epoch,
            role,
            domain: domain_id,
            domain_handle: domain,
            priority,
        };
        self.processes.live_count += 1;

        self.log_trace(
            trace_event::PROCESS_SHELL_CREATED,
            TraceLevel::Info,
            &[
                pid.get(),
                epoch.get(),
                domain_id.get(),
                initial_mutations.len() as u64,
            ],
        );
        Ok(handle)
    }

    /// Stack-lean variant of [`Self::commit_constructed_with`] keeping `Mem` and
    /// `Ctx` inside caller-provided `&mut Option<...>` slots (e.g. `.bss`
    /// `PerCpu.scratch.deferred`) during Phase 1 `CSpace` commit so `commit_construct`
    /// executes with zero `ProcessMemory` copies on the Ring-0 kernel stack.
    ///
    /// On ANY error, leaves `mem_slot` intact (still holding `Some(mem)`) so the
    /// caller can reclaim it synchronously or via deferred post-lock reclamation
    /// without moving `Mem` through the stack.
    #[inline(never)]
    pub fn commit_constructed_from_slot<R: CapReclaimer>(
        &mut self,
        meta: CommitConstructedMeta<'_>,
        mem_slot: &mut Option<Mem>,
        ctx_slot: &mut Option<Ctx>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        cap_reclaimer: &mut R,
    ) -> Result<(), IpcError> {
        let prep: Result<usize, IpcError> = (|| {
            let (idx, target_domain, heap_already_present) = {
                let (idx, slot) = self.processes.find_live_checked(meta.pid, meta.epoch)?;
                let SlotLifecycle::ShellReserved { domain_handle, .. } = slot.lifecycle else {
                    return Err(IpcError::InvalidStateTransition);
                };
                (idx, domain_handle, slot.cspace.get_raw(CAP_SLOT_HEAP).is_ok())
            };

            if !self.domains.is_live(target_domain) {
                return Err(IpcError::Cap(CapError::DomainRevoked));
            }
            if meta.heap_region.is_some() && heap_already_present {
                return Err(IpcError::Cap(CapError::SlotOccupied));
            }

            if let Some(region) = meta.heap_region {
                let cs_spec = ConstructCSpaceSpec {
                    target_domain,
                    grant_domain: target_domain,
                    owner_pid: meta.pid,
                    heap_region: region,
                    epoch: meta.epoch,
                    layout: meta.cspace_layout,
                };
                self.apply_commit_construct_cspace(
                    idx,
                    meta.caller,
                    &cs_spec,
                    meta.mutations,
                    resolve_grant,
                    cap_reclaimer,
                )?;
            } else {
                if !meta.mutations.is_empty() {
                    self.apply_slot_mutations_for_idx(
                        idx,
                        target_domain,
                        meta.caller,
                        meta.mutations,
                        resolve_grant,
                        cap_reclaimer,
                    )?;
                }
                if let Some(layout) = meta.cspace_layout {
                    let t_cs = self.processes.slots[idx]
                        .cspace_mut()
                        .ok_or(IpcError::InvalidStateTransition)?;
                    t_cs.bind_and_verify_layout(layout)?;
                }
            }

            Ok(idx)
        })();

        let idx = match prep {
            Ok(idx) => idx,
            Err(err) => {
                *ctx_slot = None;
                return Err(err);
            }
        };

        Self::transition_shell_to_constructed(
            &mut self.processes.slots[idx],
            meta.exec,
            meta.arena_capacity,
            meta.is_rehydrated,
            mem_slot,
            ctx_slot,
        );

        self.log_trace(
            trace_event::PROCESS_CONSTRUCTED,
            TraceLevel::Info,
            &[meta.pid.get(), meta.epoch.get(), meta.mutations.len() as u64],
        );
        Ok(())
    }

    /// Atomically commit address-space construction (`ShellReserved -> Constructed(LiveProcBody)`),
    /// embedding `mem: Mem` and `ctx: Ctx` directly inside the single-root slot (`QA-013`).
    ///
    /// On ANY error branch, deterministically invokes `reclaimers.mem.reclaim_mem(mem, &mut self.domains)`
    /// before returning `Err` so `Mem` frames and domain quota can never leak.
    pub fn commit_constructed_with<R: CapReclaimer, MR: MemReclaimer<Mem>>(
        &mut self,
        spec: CommitConstructedSpec<'_, Mem, Ctx>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimers: &mut KernelReclaimers<'_, R, MR>,
    ) -> Result<(), IpcError> {
        let mut mem_slot = Some(spec.mem);
        let mut ctx_slot = Some(spec.ctx);
        let res = self.commit_constructed_from_slot(
            CommitConstructedMeta {
                pid: spec.pid,
                epoch: spec.epoch,
                exec: spec.exec,
                heap_region: spec.heap_region,
                arena_capacity: spec.arena_capacity,
                is_rehydrated: spec.is_rehydrated,
                cspace_layout: spec.cspace_layout,
                caller: spec.caller,
                mutations: spec.mutations,
            },
            &mut mem_slot,
            &mut ctx_slot,
            resolve_grant,
            reclaimers.cap,
        );
        if res.is_err() {
            reclaim_mem_option_slot(&mut mem_slot, &mut self.domains, reclaimers.mem);
        }
        res
    }

    #[inline(never)]
    fn transition_shell_to_constructed(
        slot: &mut ProcessSlotState<Mem, Ctx>,
        exec: ExecState,
        arena_capacity: u32,
        is_rehydrated: bool,
        mem_slot: &mut Option<Mem>,
        ctx_slot: &mut Option<Ctx>,
    ) {
        let SlotLifecycle::ShellReserved {
            pid,
            handle,
            epoch,
            role,
            domain,
            domain_handle,
            priority,
        } = slot.lifecycle
        else {
            unreachable!("validated ShellReserved above");
        };
        let Some(mem) = mem_slot.take() else {
            panic!("commit_constructed_from_slot requires Some(mem)");
        };
        let Some(ctx) = ctx_slot.take() else {
            panic!("commit_constructed_from_slot requires Some(ctx)");
        };

        slot.body = Some(LiveProcBody {
            pid,
            handle,
            epoch,
            role,
            domain,
            domain_handle,
            priority,
            exec,
            arena_capacity,
            poll_quota_tsc: 0,
            entry_endpoint: None,
            proactive_state0_pending: false,
            pending_teardown: false,
            pending_suspend: false,
            pending_poll_kind: if is_rehydrated {
                PollKind::Rehydrated
            } else {
                PollKind::Initial
            },
            pending_ready_mask: 0,
            last_poll_dispatch: None,
            enqueued_core: None,
            mem,
            ctx,
            delivered_msg: None,
            wake_result: None,
        });
        slot.lifecycle = SlotLifecycle::Live {
            phase: LivePhase::Constructed,
        };
    }

    /// Stack-lean variant of [`Self::rebind_capabilities`] writing woken waiters
    /// directly into `woken_out`.
    #[inline(never)]
    pub fn rebind_capabilities_into<R: CapReclaimer>(
        &mut self,
        target: (ProcessId, Epoch),
        caller: Option<(ProcessId, Epoch)>,
        mutations: &[SlotMutation],
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
        woken_out: &mut WokenWaiters,
    ) -> Result<usize, IpcError> {
        let (pid, epoch) = target;
        let (idx, target_domain) = {
            let (idx, slot) = self.processes.find_live_checked(pid, epoch)?;
            if matches!(
                slot.lifecycle,
                SlotLifecycle::Faulted { .. } | SlotLifecycle::Exited { .. }
            ) {
                return Err(IpcError::InvalidStateTransition);
            }
            (idx, slot.domain_handle().ok_or(IpcError::ProcessNotFound)?)
        };

        let mutated = self.apply_slot_mutations_for_idx(
            idx,
            target_domain,
            caller,
            mutations,
            resolve_grant,
            reclaimer,
        )?;

        // Wake the target if it was parked waiting on a slot that was mutated/revoked (`QA-014`).
        let mut mutated_mask = 0u64;
        for m in mutations {
            if !matches!(m.op, SlotOp::Keep) && m.target_slot.0 < 64 {
                mutated_mask |= 1u64 << m.target_slot.0;
            }
        }
        if mutated_mask != 0 {
            let wake_reason = match self.processes.slots[idx].phase() {
                Some(LivePhase::ParkedRecv { recv })
                    if recv.cap_slot.0 < 64 && (mutated_mask & (1u64 << recv.cap_slot.0)) != 0 =>
                {
                    let _ = self.endpoints.remove_waiter_by_pid(pid);
                    Some(WakeReason::RecvSlotRevoked)
                }
                Some(LivePhase::ParkedWaitSet { wait_ep_mask, .. })
                    if (*wait_ep_mask & mutated_mask) != 0 =>
                {
                    Some(WakeReason::EndpointWaitReady {
                        ready_mask: *wait_ep_mask & mutated_mask,
                    })
                }
                Some(LivePhase::QuiescentAwait { wait_ep_mask })
                    if (*wait_ep_mask & mutated_mask) != 0 =>
                {
                    Some(WakeReason::QuiescentReady {
                        ready_mask: *wait_ep_mask & mutated_mask,
                    })
                }
                _ => None,
            };
            if let Some(reason) = wake_reason {
                let Some((body, phase)) = self.processes.slots[idx].live_parts_mut() else {
                    unreachable!("parked slot holds LiveProcBody");
                };
                let prio = body.priority;
                if let WakeReason::QuiescentReady { ready_mask } = reason {
                    body.pending_poll_kind = PollKind::Ready;
                    body.pending_ready_mask |= ready_mask;
                }
                body.wake_result = Some(reason);
                *phase = LivePhase::Runnable;
                let res = self.enqueue_internal_if_local(idx, epoch, prio);
                assert!(res.is_ok(), "woken rebound waiter must not already be queued");
                woken_out.push(WokenProcess {
                    pid,
                    epoch,
                    priority: prio,
                    reason,
                });
            }
        }

        self.log_trace(
            trace_event::CAPABILITIES_REBOUND,
            TraceLevel::Info,
            &[pid.get(), epoch.get(), mutated as u64],
        );
        Ok(mutated)
    }

    /// Atomically apply [`SlotMutation`]s to a live process's [`CSpace`],
    /// waking it cleanly if a watched slot in `ParkedRecv` or `ParkedWaitSet` /
    /// `QuiescentAwait` was mutated or revoked (`QA-014` rule 3).
    pub fn rebind_capabilities<R: CapReclaimer>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        caller: Option<(ProcessId, Epoch)>,
        mutations: &[SlotMutation],
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<(usize, WokenWaiters), IpcError> {
        let mut woken = WokenWaiters::new();
        let mutated = self.rebind_capabilities_into(
            (pid, epoch),
            caller,
            mutations,
            resolve_grant,
            reclaimer,
            &mut woken,
        )?;
        Ok((mutated, woken))
    }

    /// Activate a `Constructed` or resume a `Suspended` process preserving its
    /// current [`Priority`].
    pub fn activate_process(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        entry_endpoint: EndpointId,
    ) -> Result<(), IpcError> {
        self.activate_inner(pid, epoch, entry_endpoint, None)
    }

    /// Activate a `Constructed` or resume a `Suspended` process with explicit
    /// [`Priority`].
    pub fn activate_process_with_priority(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        entry_endpoint: EndpointId,
        priority: Priority,
    ) -> Result<(), IpcError> {
        self.activate_inner(pid, epoch, entry_endpoint, Some(priority))
    }

    fn activate_inner(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        entry_endpoint: EndpointId,
        override_priority: Option<Priority>,
    ) -> Result<(), IpcError> {
        let (idx, was_suspended, is_stackless, priority) = {
            let (idx, slot) = self.processes.find_live_checked(pid, epoch)?;
            match slot.live_parts() {
                Some((body, LivePhase::Constructed)) => (
                    idx,
                    false,
                    body.exec.is_stackless(),
                    override_priority.unwrap_or(body.priority),
                ),
                Some((body, LivePhase::Suspended { .. })) => (
                    idx,
                    true,
                    body.exec.is_stackless(),
                    override_priority.unwrap_or(body.priority),
                ),
                _ => return Err(IpcError::InvalidStateTransition),
            }
        };

        self.enqueue_internal_if_local(idx, epoch, priority)?;

        let Some((body, phase)) = self.processes.slots[idx].live_parts_mut() else {
            unreachable!("Constructed or Suspended slot holds LiveProcBody");
        };
        body.priority = priority;
        body.entry_endpoint = Some(entry_endpoint);
        body.pending_teardown = false;
        if !was_suspended {
            body.proactive_state0_pending = is_stackless;
        }
        *phase = LivePhase::Runnable;

        if was_suspended {
            self.log_trace(
                trace_event::PROCESS_RESUMED,
                TraceLevel::Info,
                &[pid.get(), epoch.get(), entry_endpoint.get()],
            );
        } else {
            self.log_trace(
                trace_event::PROCESS_ACTIVATED,
                TraceLevel::Info,
                &[
                    pid.get(),
                    epoch.get(),
                    entry_endpoint.get(),
                    u64::from(is_stackless),
                ],
            );
        }
        Ok(())
    }

    /// Update a live process's scheduler [`Priority`].
    pub fn set_priority(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        priority: Priority,
    ) -> Result<(), IpcError> {
        let (idx, state, prev_priority) = {
            let (idx, slot) = self.processes.find_live_checked(pid, epoch)?;
            if matches!(
                slot.lifecycle,
                SlotLifecycle::Faulted { .. } | SlotLifecycle::Exited { .. }
            ) {
                return Err(IpcError::InvalidStateTransition);
            }
            (
                idx,
                slot.summary_state(),
                slot.priority().ok_or(IpcError::ProcessNotFound)?,
            )
        };

        if prev_priority == priority {
            return Ok(());
        }

        match state {
            ProcessState::Runnable => {
                self.remove_internal_if_local(idx);
                self.enqueue_internal_if_local(idx, epoch, priority)?;
            }
            ProcessState::ParkedOnEndpoint(_) => {
                self.endpoints.set_waiter_priority(pid, priority);
            }
            _ => {}
        }

        self.processes.slots[idx].set_priority_in_place(priority);
        self.log_trace(
            trace_event::PROCESS_PRIORITY_CHANGED,
            TraceLevel::Trace,
            &[
                pid.get(),
                epoch.get(),
                u64::from(prev_priority.as_u8()),
                u64::from(priority.as_u8()),
            ],
        );
        Ok(())
    }

    /// Pop the highest-priority runnable process in O(1) on core `0`,
    /// transitioning `Runnable -> Running`.
    pub fn dispatch_next(&mut self) -> Option<(ProcessId, Epoch, ExecState, bool)> {
        self.dispatch_next_on_core(0, 0)
    }

    /// Pop the highest-priority runnable process in O(1) on `core` with
    /// `deadline_tsc`, transitioning `Runnable -> Running` in-place (0 bytes moved).
    pub fn dispatch_next_on_core(
        &mut self,
        core: u32,
        deadline_tsc: u64,
    ) -> Option<(ProcessId, Epoch, ExecState, bool)> {
        while let Some(run_entry) = self.run_queue.dequeue() {
            if let Some(dispatched) = self.dispatch_slot_on_core_inner(
                run_entry.slot,
                None,
                core,
                deadline_tsc,
                run_entry.priority,
            ) {
                return Some(dispatched);
            }
        }
        None
    }

    /// Transition a specific `Runnable` process `slot_idx` popped or stolen from
    /// an external `PerCpu[c].local_runq` into `LivePhase::Running { core, mode }`
    /// under `KERNEL_STATE` (`QA-017` rule 1; 0 ABA window, 0 bytes moved).
    pub fn dispatch_slot_on_core(
        &mut self,
        slot_idx: usize,
        expected_epoch: Epoch,
        core: u32,
        deadline_tsc: u64,
    ) -> Option<(ProcessId, Epoch, ExecState, bool)> {
        let prio = self
            .processes
            .slots
            .get(slot_idx)
            .and_then(ProcessSlotState::priority)?;
        self.dispatch_slot_on_core_inner(slot_idx, Some(expected_epoch), core, deadline_tsc, prio)
    }

    fn dispatch_slot_on_core_inner(
        &mut self,
        slot_idx: usize,
        expected_epoch: Option<Epoch>,
        core: u32,
        deadline_tsc: u64,
        priority: Priority,
    ) -> Option<(ProcessId, Epoch, ExecState, bool)> {
        let (body, phase) = self.processes.slots.get_mut(slot_idx)?.live_parts_mut()?;
        if let Some(exp) = expected_epoch
            && body.epoch != exp
        {
            return None;
        }
        if !matches!(phase, LivePhase::Runnable) {
            return None;
        }
        if body.pending_teardown {
            body.enqueued_core = None;
            *phase = LivePhase::Suspended {
                was_quiescent: false,
            };
            return None;
        }
        let pid = body.pid;
        let epoch = body.epoch;
        let exec = body.exec;
        let is_proactive_state0 = body.proactive_state0_pending;
        body.proactive_state0_pending = false;
        body.enqueued_core = None;
        let mode = match body.exec {
            ExecState::Stackless(meta) => {
                body.last_poll_dispatch = Some(StacklessPollDispatch {
                    poll_kind: body.pending_poll_kind,
                    resume_state: meta.resume_state,
                    ready_ep_mask: body.pending_ready_mask,
                });
                body.pending_poll_kind = PollKind::Ready;
                body.pending_ready_mask = 0;
                RunningMode::StacklessPolling {
                    poll_deadline_tsc: deadline_tsc,
                }
            }
            ExecState::Stackful { .. } => {
                body.last_poll_dispatch = None;
                RunningMode::StackfulPreemptible {
                    slice_deadline_tsc: deadline_tsc,
                }
            }
        };
        *phase = LivePhase::Running { core, mode };

        self.log_trace(
            trace_event::PROCESS_DISPATCHED,
            TraceLevel::Trace,
            &[
                pid.get(),
                epoch.get(),
                u64::from(is_proactive_state0),
                u64::from(priority.as_u8()),
            ],
        );
        Some((pid, epoch, exec, is_proactive_state0))
    }

    /// Record which CPU's `PerCpu[c].local_runq` currently owns `slot_idx`.
    #[inline]
    pub fn set_enqueued_core(&mut self, slot_idx: usize, core: Option<u8>) {
        if let Some(body) = self
            .processes
            .slots
            .get_mut(slot_idx)
            .and_then(ProcessSlotState::body_mut)
        {
            body.enqueued_core = core;
        }
    }

    /// Read and clear `enqueued_core` for `slot_idx`.
    #[inline]
    pub fn take_enqueued_core(&mut self, slot_idx: usize) -> Option<u8> {
        self.processes
            .slots
            .get_mut(slot_idx)
            .and_then(ProcessSlotState::body_mut)
            .and_then(|body| body.enqueued_core.take())
    }

    /// Mark `(pid, epoch)` for cross-core teardown eviction if currently
    /// `LivePhase::Running { core, .. }`, returning `Some(core)` so the caller
    /// sends `IPI_WORK_WAKE_VECTOR (0x41)` and waits for `core` to exit Ring 3
    /// (`QA-017` rule 2).
    pub fn mark_pending_teardown(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<Option<u32>, IpcError> {
        let (idx, _) = self.processes.find_live_checked(pid, epoch)?;
        if let Some((body, LivePhase::Running { core, .. })) =
            self.processes.slots[idx].live_parts_mut()
        {
            body.pending_teardown = true;
            return Ok(Some(*core));
        }
        Ok(None)
    }

    /// Cooperatively yield or preempt a `Running` process (`QA-017` rule 2).
    ///
    /// If `body.pending_teardown` was set by a cross-core `DestroyProcess` /
    /// `RevokeDomain`, transitions `Running -> Suspended { was_quiescent: false }`
    /// and returns `Ok(None)` so it is NEVER re-enqueued onto any `local_runq`!
    /// Otherwise transitions `Running -> Runnable` and returns `Ok(Some((slot, epoch, priority)))`.
    pub fn yield_running_smp(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<Option<(usize, Epoch, Priority)>, IpcError> {
        let (idx, priority, pending_teardown) = {
            let (idx, slot) = self.processes.find_live_checked(pid, epoch)?;
            let Some((body, LivePhase::Running { .. })) = slot.live_parts() else {
                return Err(IpcError::InvalidStateTransition);
            };
            (idx, body.priority, body.pending_teardown)
        };
        if pending_teardown {
            let Some((body, phase)) = self.processes.slots[idx].live_parts_mut() else {
                unreachable!("Running slot holds LiveProcBody");
            };
            body.enqueued_core = None;
            *phase = LivePhase::Suspended {
                was_quiescent: false,
            };
            return Ok(None);
        }
        self.enqueue_internal_if_local(idx, epoch, priority)?;
        let Some((_, phase)) = self.processes.slots[idx].live_parts_mut() else {
            unreachable!("Running slot holds LiveProcBody");
        };
        *phase = LivePhase::Runnable;
        self.log_trace(
            trace_event::PROCESS_YIELDED,
            TraceLevel::Trace,
            &[pid.get(), epoch.get()],
        );
        Ok(Some((idx, epoch, priority)))
    }

    /// Cooperatively yield a `Running` process back to the FIFO tail of its
    /// priority queue in O(1) (`OpSelector::Yield`), in-place (0 bytes moved).
    pub fn yield_running(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        let _ = self.yield_running_smp(pid, epoch)?;
        Ok(())
    }

    fn apply_commit_construct_cspace<R: CapReclaimer>(
        &mut self,
        idx: usize,
        caller: Option<(ProcessId, Epoch)>,
        cs_spec: &ConstructCSpaceSpec,
        mutations: &[SlotMutation],
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<(), IpcError> {
        if let Some((caller_pid, caller_epoch)) = caller {
            let (caller_idx, _) = self.processes.find_live_checked(caller_pid, caller_epoch)?;
            let (target, caller_slot) = self.processes.split_two_mut(idx, caller_idx)?;
            let t_cs = target.cspace_mut().ok_or(IpcError::InvalidStateTransition)?;
            let c_cs = caller_slot
                .cspace_mut()
                .ok_or(IpcError::InvalidStateTransition)?;
            t_cs.commit_construct_with_scratch(
                &self.domains,
                cs_spec,
                mutations,
                Some(c_cs),
                resolve_grant,
                (reclaimer, &mut self.cspace_staged),
            )?;
        } else {
            let t_cs = self.processes.slots[idx]
                .cspace_mut()
                .ok_or(IpcError::InvalidStateTransition)?;
            t_cs.commit_construct_with_scratch(
                &self.domains,
                cs_spec,
                mutations,
                None,
                resolve_grant,
                (reclaimer, &mut self.cspace_staged),
            )?;
        }
        Ok(())
    }

    fn apply_slot_mutations_for_idx<R: CapReclaimer>(
        &mut self,
        idx: usize,
        target_domain: DomainHandle,
        caller: Option<(ProcessId, Epoch)>,
        mutations: &[SlotMutation],
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<usize, IpcError> {
        if let Some((caller_pid, caller_epoch)) = caller {
            let (caller_idx, _) = self.processes.find_live_checked(caller_pid, caller_epoch)?;
            let (target, caller_slot) = self.processes.split_two_mut(idx, caller_idx)?;
            let t_cs = target.cspace_mut().ok_or(IpcError::InvalidStateTransition)?;
            let c_cs = caller_slot
                .cspace_mut()
                .ok_or(IpcError::InvalidStateTransition)?;
            Ok(t_cs.apply_slot_mutations_with_scratch(
                &self.domains,
                target_domain,
                mutations,
                Some(c_cs),
                resolve_grant,
                (reclaimer, &mut self.cspace_staged),
            )?)
        } else {
            let t_cs = self.processes.slots[idx]
                .cspace_mut()
                .ok_or(IpcError::InvalidStateTransition)?;
            Ok(t_cs.apply_slot_mutations_with_scratch(
                &self.domains,
                target_domain,
                mutations,
                None,
                resolve_grant,
                (reclaimer, &mut self.cspace_staged),
            )?)
        }
    }

    /// Atomically commit `(next_state, arena_bump_off)`, validate every watched
    /// endpoint slot in `wait_ep_mask`, check for immediate readiness or deferred
    /// suspend/teardown, and park a `Running` stackless process into
    /// `QuiescentAwait` (`OpSelector::PollPark = 0x05`, `EXEC-MODEL-SPEC §3.1, §4.3`).
    pub fn poll_park_atomic(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        req: PollParkRequest,
    ) -> Result<PollParkOutcome, IpcError> {
        if req.wait_ep_mask == 0 {
            return Err(IpcError::InvalidArgument);
        }

        // Pass 1 (Pure Validation — Zero Side Effects, `QA-027 §2`).
        let (idx, priority, deferred_suspend) = self.validate_poll_park_pass1(pid, epoch, req)?;

        {
            let Some(body) = self.processes.slots[idx].body_mut() else {
                unreachable!("Running slot holds LiveProcBody");
            };
            if let Some(meta) = body.exec.frame_meta_mut() {
                meta.resume_state = req.next_state;
                meta.arena_bump_off = req.arena_bump_off;
            }
        }

        // `deferred_suspend` barrier BEFORE Pass 2 drains `irq_pending_bits`.
        if deferred_suspend {
            let Some((body, phase)) = self.processes.slots[idx].live_parts_mut() else {
                unreachable!("Running slot holds LiveProcBody");
            };
            body.pending_suspend = false;
            body.enqueued_core = None;
            *phase = LivePhase::Suspended {
                was_quiescent: true,
            };
            self.log_trace(
                trace_event::PROCESS_SUSPENDED,
                TraceLevel::Info,
                &[pid.get(), epoch.get()],
            );
            return Ok(PollParkOutcome::Suspended);
        }

        // Pass 2 (Atomic Readiness & Drain, `QA-027 §2`):
        let ready_mask = self.drain_poll_park_ready_mask(idx, req.wait_ep_mask)?;

        if ready_mask != 0 {
            self.enqueue_internal_if_local(idx, epoch, priority)?;
            let Some((body, phase)) = self.processes.slots[idx].live_parts_mut() else {
                unreachable!("Running slot holds LiveProcBody");
            };
            body.pending_poll_kind = PollKind::Ready;
            body.pending_ready_mask = ready_mask;
            body.wake_result = Some(WakeReason::QuiescentReady { ready_mask });
            *phase = LivePhase::Runnable;
            self.log_trace(
                trace_event::PROCESS_WAITSET_WOKEN,
                TraceLevel::Trace,
                &[pid.get(), epoch.get(), ready_mask],
            );
            return Ok(PollParkOutcome::ReadyImmediate { ready_mask });
        }

        let Some((_, phase)) = self.processes.slots[idx].live_parts_mut() else {
            unreachable!("Running slot holds LiveProcBody");
        };
        *phase = LivePhase::QuiescentAwait {
            wait_ep_mask: req.wait_ep_mask,
        };
        self.log_trace(
            trace_event::PROCESS_QUIESCENT,
            TraceLevel::Trace,
            &[pid.get(), epoch.get(), req.wait_ep_mask],
        );
        Ok(PollParkOutcome::Parked)
    }

    fn validate_poll_park_pass1(
        &self,
        pid: ProcessId,
        epoch: Epoch,
        req: PollParkRequest,
    ) -> Result<(usize, Priority, bool), IpcError> {
        let (idx, slot) = self.processes.find_live_checked(pid, epoch)?;
        let Some((
            body,
            LivePhase::Running {
                mode: RunningMode::StacklessPolling { .. },
                ..
            },
        )) = slot.live_parts()
        else {
            return Err(IpcError::InvalidStateTransition);
        };
        if !body.exec.is_stackless() {
            return Err(IpcError::InvalidStateTransition);
        }
        if req.arena_bump_off > body.arena_capacity {
            return Err(IpcError::InvalidArgument);
        }

        if req.wait_ep_mask == halos_abi::POLL_PARK_SELF_WAKE_MASK {
            // Cooperative immediate self-wake (`Opcode::YieldCoop`, `QA-019 §2`).
        } else if (req.wait_ep_mask & halos_abi::POLL_PARK_SELF_WAKE_MASK) != 0 {
            return Err(IpcError::Cap(CapError::KindMismatch));
        } else {
            let mut rem = req.wait_ep_mask;
            while rem != 0 {
                let s = rem.trailing_zeros();
                rem &= rem - 1;
                let entry = slot.cspace.get_raw(CapSlot(s))?;
                let KernelCap::Endpoint {
                    ep: ep_handle,
                    rights,
                } = &entry.cap
                else {
                    return Err(IpcError::Cap(CapError::KindMismatch));
                };
                if !EpRights::Recv.is_subset_of(*rights) {
                    return Err(IpcError::Cap(CapError::InvalidRights));
                }
                if !self.domains.is_live(entry.grant_domain) {
                    return Err(IpcError::StaleEpoch);
                }
                if let Some(ep) = self.endpoints.get_by_handle(*ep_handle)
                    && ep.open
                    && !ep.is_domain_permitted(body.domain_handle)
                {
                    return Err(IpcError::CrossDomainDenied);
                }
            }
        }
        Ok((
            idx,
            body.priority,
            body.pending_teardown || body.pending_suspend,
        ))
    }

    fn drain_poll_park_ready_mask(&self, idx: usize, wait_ep_mask: u64) -> Result<u64, IpcError> {
        if wait_ep_mask == halos_abi::POLL_PARK_SELF_WAKE_MASK {
            return Ok(halos_abi::POLL_PARK_SELF_WAKE_MASK);
        }
        let slot = &self.processes.slots[idx];
        if slot.body().is_none() {
            return Err(IpcError::InvalidStateTransition);
        }
        let mut ready = 0u64;
        let mut rem = wait_ep_mask;
        while rem != 0 {
            let s = rem.trailing_zeros();
            rem &= rem - 1;
            let entry = slot.cspace.get_raw(CapSlot(s))?;
            let KernelCap::Endpoint { ep: ep_handle, .. } = &entry.cap else {
                return Err(IpcError::Cap(CapError::KindMismatch));
            };
            match self.endpoints.get_by_handle(*ep_handle) {
                Some(ep) if ep.open => {
                    let irq_ready = ep.drain_irq_bits() != 0;
                    if !ep.is_mailbox_empty() || irq_ready {
                        ready |= 1u64 << s;
                    }
                }
                _ => {
                    ready |= 1u64 << s;
                }
            }
        }
        Ok(ready)
    }

    /// Convenience wrapper over [`Self::poll_park_atomic`] preserving the current
    /// `resume_state` and `arena_bump_off = 0` for an explicit non-zero `wait_ep_mask`.
    pub fn poll_park_mask(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        wait_ep_mask: u64,
    ) -> Result<PollParkOutcome, IpcError> {
        let current_state = match self.processes.find_live_checked(pid, epoch)?.1.body() {
            Some(body) => body.exec.frame_meta().map_or(0, |m| m.resume_state),
            None => return Err(IpcError::InvalidStateTransition),
        };
        self.poll_park_atomic(
            pid,
            epoch,
            PollParkRequest {
                next_state: current_state,
                wait_ep_mask,
                arena_bump_off: 0,
            },
        )
    }

    /// Wake a `QuiescentAwait` stackless process back onto [`BitmapRunQueue`].
    pub fn resume_quiescent(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        let (idx, priority) = {
            let (idx, slot) = self.processes.find_live_checked(pid, epoch)?;
            let Some((body, LivePhase::QuiescentAwait { .. })) = slot.live_parts() else {
                return Err(IpcError::InvalidStateTransition);
            };
            (idx, body.priority)
        };
        self.enqueue_internal_if_local(idx, epoch, priority)?;
        let Some((body, phase)) = self.processes.slots[idx].live_parts_mut() else {
            unreachable!("QuiescentAwait slot holds LiveProcBody");
        };
        body.pending_poll_kind = PollKind::Ready;
        *phase = LivePhase::Runnable;
        self.log_trace(
            trace_event::PROCESS_RESUMED,
            TraceLevel::Trace,
            &[pid.get(), epoch.get()],
        );
        Ok(())
    }

    /// Suspend a `Running`, `Runnable`, `QuiescentAwait`, `ParkedRecv`, or
    /// `ParkedWaitSet` process (`OpSelector::SuspendProcess`).
    ///
    /// For a stackless process currently executing on `CorePollStack`
    /// (`RunningMode::StacklessPolling`), sets `pending_suspend = true` and leaves
    /// it `Running` so it completes its bounded poll and parks cleanly into
    /// `Suspended { was_quiescent: true }` at `PollPark` (`EXEC-MODEL-SPEC §4.3`).
    pub fn suspend_process(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        let (idx, was_quiescent, defer_stackless) = {
            let (idx, slot) = self.processes.find_live_checked(pid, epoch)?;
            let Some(phase) = slot.phase() else {
                return Err(IpcError::InvalidStateTransition);
            };
            match phase {
                LivePhase::Running {
                    mode: RunningMode::StacklessPolling { .. },
                    ..
                } => (idx, true, true),
                LivePhase::Running { .. } | LivePhase::ParkedWaitSet { .. } => (idx, false, false),
                LivePhase::QuiescentAwait { .. } => (idx, true, false),
                LivePhase::Runnable => {
                    self.remove_internal_if_local(idx);
                    (idx, false, false)
                }
                LivePhase::ParkedRecv { .. } => {
                    self.endpoints.remove_waiter_by_pid(pid);
                    (idx, false, false)
                }
                _ => return Err(IpcError::InvalidStateTransition),
            }
        };

        let Some((body, phase)) = self.processes.slots[idx].live_parts_mut() else {
            unreachable!("suspendable slot holds LiveProcBody");
        };
        if defer_stackless {
            body.pending_suspend = true;
            return Ok(());
        }
        body.pending_suspend = false;
        body.enqueued_core = None;
        *phase = LivePhase::Suspended { was_quiescent };
        self.log_trace(
            trace_event::PROCESS_SUSPENDED,
            TraceLevel::Info,
            &[pid.get(), epoch.get()],
        );
        Ok(())
    }

    /// Resume a `Suspended` process back onto [`BitmapRunQueue`].
    pub fn resume_suspended(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        let (idx, priority) = {
            let (idx, slot) = self.processes.find_live_checked(pid, epoch)?;
            let Some((body, LivePhase::Suspended { .. })) = slot.live_parts() else {
                return Err(IpcError::InvalidStateTransition);
            };
            (idx, body.priority)
        };
        self.enqueue_internal_if_local(idx, epoch, priority)?;
        let Some((_, phase)) = self.processes.slots[idx].live_parts_mut() else {
            unreachable!("Suspended slot holds LiveProcBody");
        };
        *phase = LivePhase::Runnable;
        self.log_trace(
            trace_event::PROCESS_RESUMED,
            TraceLevel::Info,
            &[pid.get(), epoch.get()],
        );
        Ok(())
    }

    // ── Atomic Check-Then-Park `EndpointWait (0x06)` (`QA-014`) ──────────────

    /// Execute atomic check-then-park `OpSelector::EndpointWait (0x06)`
    /// (`EXEC-MODEL-SPEC §3.2`, `ARCH-QA-LOG QA-014`):
    ///
    /// 1. Rejects `ep_slot_mask == 0` with `IpcError::InvalidArgument`.
    /// 2. Rejects blocking waits (`Finite` / `Infinite`) **upfront** for stackless
    ///    callers with `IpcError::InvalidStateTransition` (`SyscallStatus::InvalidState`).
    /// 3. Validates **every** set bit `s in 0..64` upfront:
    ///    - Empty / non-`Endpoint` / missing `RECV` -> `InvalidCapability`.
    ///    - Revoked `grant_domain` -> `StaleEpoch`.
    ///    - Closed or recycled endpoint -> **sets bit `s` in `ready_mask`** (`PeerClosed`!).
    ///    - Live endpoint -> checks cross-domain (`CrossDomainDenied`); if
    ///      mailbox non-empty, sets bit `s` in `ready_mask`.
    /// 4. If `ready_mask != 0` -> `Ok(EndpointWaitOutcome::Ready(ready_mask))`.
    ///    If `ready_mask == 0` + `NonBlockingProbe` -> `Ok(EndpointWaitOutcome::WouldBlock)`.
    ///    If `ready_mask == 0` + `Finite`/`Infinite` -> atomically parks caller
    ///    in `ProcessSlotState::ParkedWaitSet` in the same critical section!
    pub fn endpoint_wait(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        ep_slot_mask: u64,
        timeout: WaitTimeout,
    ) -> Result<EndpointWaitOutcome, IpcError> {
        if ep_slot_mask == 0 {
            return Err(IpcError::InvalidArgument);
        }

        // Pass 1 (Pure Validation — Zero Side Effects, `QA-027 §2`).
        let (idx, pending_teardown) =
            self.validate_endpoint_wait_pass1(pid, epoch, ep_slot_mask, timeout)?;

        if pending_teardown {
            return match timeout {
                WaitTimeout::NonBlockingProbe => Ok(EndpointWaitOutcome::WouldBlock),
                WaitTimeout::Finite { .. } | WaitTimeout::Infinite => {
                    let Some((body, phase)) = self.processes.slots[idx].live_parts_mut() else {
                        unreachable!("Running slot holds LiveProcBody");
                    };
                    body.enqueued_core = None;
                    *phase = LivePhase::Suspended {
                        was_quiescent: false,
                    };
                    Ok(EndpointWaitOutcome::Parked)
                }
            };
        }

        // Pass 2 (Atomic Readiness & Drain, `QA-027 §2`).
        let ready_mask = self.drain_endpoint_wait_ready_mask(idx, ep_slot_mask)?;
        if ready_mask != 0 {
            return Ok(EndpointWaitOutcome::Ready(ready_mask));
        }

        let deadline_tsc = match timeout {
            WaitTimeout::NonBlockingProbe => return Ok(EndpointWaitOutcome::WouldBlock),
            WaitTimeout::Finite { deadline_tsc } => Some(deadline_tsc),
            WaitTimeout::Infinite => None,
        };

        let Some((_, phase)) = self.processes.slots[idx].live_parts_mut() else {
            unreachable!("Running slot holds LiveProcBody");
        };
        *phase = LivePhase::ParkedWaitSet {
            wait_ep_mask: ep_slot_mask,
            deadline_tsc,
        };
        self.log_trace(
            trace_event::PROCESS_WAITSET_PARKED,
            TraceLevel::Trace,
            &[pid.get(), epoch.get(), ep_slot_mask, deadline_tsc.unwrap_or(u64::MAX)],
        );
        Ok(EndpointWaitOutcome::Parked)
    }

    /// Validate that `ep_handle` refers to a live, open endpoint in a live domain.
    fn validate_open_endpoint_handle(
        &self,
        ep_handle: EndpointHandle,
    ) -> Result<&crate::endpoint::Endpoint, IpcError> {
        let ep_idx = ep_handle.slot_index();
        if ep_idx >= MAX_ENDPOINTS {
            return Err(IpcError::EndpointNotFound);
        }
        let ep = self.endpoints.endpoints_raw()[ep_idx]
            .endpoint
            .as_ref()
            .ok_or(IpcError::EndpointNotFound)?;
        if ep.handle != ep_handle {
            return Err(IpcError::StaleEpoch);
        }
        if !ep.open {
            return Err(IpcError::EndpointClosed);
        }
        if !self.domains.is_live(ep.domain_handle) {
            return Err(IpcError::Cap(CapError::DomainRevoked));
        }
        Ok(ep)
    }

    /// Latch hardware `CAP_IRQ` notification bit `signal_bit` (`0..64`) on an
    /// open endpoint and wake any matching `ParkedWaitSet` / `QuiescentAwait`
    /// waiters (`IOMMU-IO-SPEC §5.1`, `QA-027 §2`).
    ///
    /// - **Never** wakes `ParkedRecv` waiters (`ParkedRecv` requires an `IpcMessage` payload).
    /// - If at least one `ParkedWaitSet` / `QuiescentAwait` waiter is woken,
    ///   atomically drains `irq_pending_bits` into that wakeup delivery (zero double-wake).
    /// - If no waiter is currently parked (driver is `Running`/`Runnable`), leaves
    ///   `irq_pending_bits` latched so the next `EndpointWait` / `PollPark` returns
    ///   `Ready` immediately with zero lost wakeups.
    ///
    /// Stack-lean variant of [`Self::signal_endpoint_irq`] writing woken waiters
    /// directly into `woken_out`.
    #[inline(never)]
    pub fn signal_endpoint_irq_into(
        &mut self,
        ep_handle: EndpointHandle,
        signal_bit: u8,
        woken_out: &mut WokenWaiters,
    ) -> Result<(), IpcError> {
        if signal_bit >= 64 {
            return Err(IpcError::InvalidArgument);
        }
        let ep = self.validate_open_endpoint_handle(ep_handle)?;
        let _ = ep.signal_irq_bit(signal_bit)?;

        let prev_len = woken_out.len();
        self.wake_waitset_for_endpoint(ep_handle, woken_out);
        if woken_out.len() > prev_len
            && let Some(ep) = self.endpoints.get_by_handle(ep_handle)
        {
            let _ = ep.drain_irq_bits();
        }
        Ok(())
    }

    pub fn signal_endpoint_irq(
        &mut self,
        ep_handle: EndpointHandle,
        signal_bit: u8,
    ) -> Result<WokenWaiters, IpcError> {
        let mut woken = WokenWaiters::new();
        self.signal_endpoint_irq_into(ep_handle, signal_bit, &mut woken)?;
        Ok(woken)
    }

    /// Atomically drain (`swap(0, AcqRel)`) and return all pending IRQ bits on
    /// an open endpoint identified by its generational [`EndpointHandle`] (`QA-027 §2`).
    pub fn drain_endpoint_irq_bits_by_handle(
        &self,
        ep_handle: EndpointHandle,
    ) -> Result<u64, IpcError> {
        let ep = self.validate_open_endpoint_handle(ep_handle)?;
        Ok(ep.drain_irq_bits())
    }

    /// Atomically drain (`swap(0, AcqRel)`) and return all pending IRQ bits on
    /// the open `Endpoint(Recv)` capability in `(pid, epoch)`'s `slot` (`QA-027 §2`).
    pub fn drain_endpoint_irq_bits(
        &self,
        pid: ProcessId,
        epoch: Epoch,
        slot: CapSlot,
    ) -> Result<u64, IpcError> {
        let (_idx, proc_slot) = self.processes.find_live_checked(pid, epoch)?;
        let Some(body) = proc_slot.body() else {
            return Err(IpcError::InvalidStateTransition);
        };
        let (_ep_idx, ep_handle, _ep_id, _expected_dst) = self.endpoints.validate_endpoint_cap(
            &self.domains,
            &proc_slot.cspace,
            body.domain_handle,
            slot,
            EpRights::Recv,
        )?;
        let ep = self
            .endpoints
            .get_by_handle(ep_handle)
            .ok_or(IpcError::EndpointNotFound)?;
        Ok(ep.drain_irq_bits())
    }

    /// Stack-lean variant of [`Self::tick_deadlines`] writing woken waiters
    /// directly into `woken_out`.
    #[inline(never)]
    pub fn tick_deadlines_into(&mut self, now_tsc: u64, woken_out: &mut WokenWaiters) {
        for idx in 0..MAX_PROCESSES {
            if let Some((body, phase)) = self.processes.slots[idx].live_parts_mut()
                && matches!(
                    phase,
                    LivePhase::ParkedWaitSet {
                        deadline_tsc: Some(dl),
                        ..
                    } if now_tsc >= *dl
                )
            {
                let pid = body.pid;
                let epoch = body.epoch;
                let priority = body.priority;
                body.wake_result = Some(WakeReason::EndpointWaitTimedOut);
                *phase = LivePhase::Runnable;
                let res = self.enqueue_internal_if_local(idx, epoch, priority);
                assert!(res.is_ok(), "timed-out waiter must not already be queued");
                woken_out.push(WokenProcess {
                    pid,
                    epoch,
                    priority,
                    reason: WakeReason::EndpointWaitTimedOut,
                });
                self.log_trace(
                    trace_event::PROCESS_WAITSET_WOKEN,
                    TraceLevel::Trace,
                    &[pid.get(), epoch.get(), 0, now_tsc],
                );
            }
        }
    }

    /// Wake every `ParkedWaitSet` process whose finite `deadline_tsc <= now_tsc`,
    /// transitioning it to `Runnable` with `WakeReason::EndpointWaitTimedOut`
    /// and returning all woken processes (`QA-014` rule 3).
    pub fn tick_deadlines(&mut self, now_tsc: u64) -> WokenWaiters {
        let mut woken = WokenWaiters::new();
        self.tick_deadlines_into(now_tsc, &mut woken);
        woken
    }

    /// Returns `true` if any live process is parked in `ParkedWaitSet` with a
    /// finite deadline (`deadline_tsc.is_some()`).
    pub fn has_pending_finite_waiter(&self) -> bool {
        self.processes.slots.iter().any(|s| {
            matches!(
                s.phase(),
                Some(LivePhase::ParkedWaitSet {
                    deadline_tsc: Some(_),
                    ..
                })
            )
        })
    }

    // ── Two-Tier IPC Receive & Send (`QA-007`, `QA-013`, `QA-014`) ───────────

    /// Execute `OpSelector::EndpointRecv` with default full buffer capacity
    /// (`MAX_BULK_BYTES`, no parked user slices — ideal for standalone tests).
    pub fn park_on_recv<R: CapReclaimer>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        slot: CapSlot,
        mode: RecvMode,
        reclaimer: &mut R,
    ) -> Result<RecvOutcome, IpcError> {
        self.park_on_recv_with(
            pid,
            epoch,
            ParkRecvRequest {
                slot,
                mode,
                dst_cap: MAX_BULK_BYTES,
                dst_payload: None,
                dst_meta: None,
            },
            reclaimer,
            None,
        )
    }

    /// Execute `OpSelector::EndpointRecv` enforcing `req.dst_cap < msg.len()`
    /// preservation and storing `ParkedUserSliceMut` directly inside
    /// `ProcessSlotState::ParkedRecv` when blocking (`QA-013` rules 2 & 4).
    pub fn park_on_recv_with<R: CapReclaimer>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        req: ParkRecvRequest,
        reclaimer: &mut R,
        frame_alloc: Option<&FrameAllocator>,
    ) -> Result<RecvOutcome, IpcError> {
        if let Some(dst_payload) = req.dst_payload
            && dst_payload.len() < req.dst_cap
        {
            return Err(IpcError::InvalidArgument);
        }
        if let Some(dst_meta) = req.dst_meta
            && dst_meta.len() < RECV_META_WIRE_SIZE
        {
            return Err(IpcError::InvalidArgument);
        }
        if let (Some(dst_payload), Some(dst_meta)) = (req.dst_payload, req.dst_meta)
            && dst_payload.overlaps(&dst_meta)
        {
            return Err(IpcError::InvalidArgument);
        }
        let (idx, _) = self.processes.find_live_checked(pid, epoch)?;
        let (ep_handle, ep_id, outcome) = {
            let Some((cspace, body, LivePhase::Running { .. })) =
                self.processes.slots[idx].live_all_mut()
            else {
                return Err(IpcError::InvalidStateTransition);
            };
            // Stackless processes MUST NOT enter blocking ParkedRecv (`EXEC-MODEL §3.1`).
            if body.exec.is_stackless() && req.mode == RecvMode::Blocking {
                return Err(IpcError::InvalidStateTransition);
            }
            let mut caller = IpcCaller {
                cspace,
                domain_id: body.domain,
                domain_handle: body.domain_handle,
                pid,
                epoch,
                priority: body.priority,
            };
            self.endpoints.recv_with_endpoint(
                &self.domains,
                &mut caller,
                crate::endpoint::RecvRequest {
                    slot: req.slot,
                    mode: req.mode,
                    dst_cap: req.dst_cap,
                },
                reclaimer,
                frame_alloc,
            )?
        };

        match &outcome {
            RecvOutcome::Parked => {
                let pending_teardown = self.processes.slots[idx]
                    .body()
                    .is_some_and(|b| b.pending_teardown);
                if pending_teardown {
                    self.endpoints.remove_waiter_by_pid(pid);
                    let Some((body, phase)) = self.processes.slots[idx].live_parts_mut() else {
                        unreachable!("Running slot holds LiveProcBody");
                    };
                    body.enqueued_core = None;
                    *phase = LivePhase::Suspended {
                        was_quiescent: false,
                    };
                } else {
                    let Some((_, phase)) = self.processes.slots[idx].live_parts_mut() else {
                        unreachable!("Running slot holds LiveProcBody");
                    };
                    *phase = LivePhase::ParkedRecv {
                        recv: ParkedRecvDesc {
                            ep: ep_handle,
                            ep_id,
                            cap_slot: req.slot,
                            dst_cap: req.dst_cap,
                            dst_payload: req.dst_payload,
                            dst_meta: req.dst_meta,
                        },
                    };
                    self.log_trace(
                        trace_event::PROCESS_PARKED,
                        TraceLevel::Trace,
                        &[pid.get(), epoch.get(), ep_id.get()],
                    );
                }
            }
            RecvOutcome::Message(msg) => {
                self.log_trace(
                    trace_event::MESSAGE_RECEIVED,
                    TraceLevel::Trace,
                    &[pid.get(), epoch.get(), ep_id.get(), u64::from(msg.tag())],
                );
            }
            RecvOutcome::CapacityExceeded(_) | RecvOutcome::WouldBlock => {}
        }

        Ok(outcome)
    }

    fn validate_endpoint_wait_pass1(
        &self,
        pid: ProcessId,
        epoch: Epoch,
        ep_slot_mask: u64,
        timeout: WaitTimeout,
    ) -> Result<(usize, bool), IpcError> {
        let (idx, slot) = self.processes.find_live_checked(pid, epoch)?;
        let Some((body, LivePhase::Running { .. })) = slot.live_parts() else {
            return Err(IpcError::InvalidStateTransition);
        };
        if body.exec.is_stackless() && !matches!(timeout, WaitTimeout::NonBlockingProbe) {
            return Err(IpcError::InvalidStateTransition);
        }

        let mut rem = ep_slot_mask;
        while rem != 0 {
            let s = rem.trailing_zeros();
            rem &= rem - 1;
            let entry = slot.cspace.get_raw(CapSlot(s))?;
            match &entry.cap {
                KernelCap::Endpoint {
                    ep: ep_handle,
                    rights,
                } => {
                    if !EpRights::Recv.is_subset_of(*rights) {
                        return Err(IpcError::Cap(CapError::InvalidRights));
                    }
                    if !self.domains.is_live(entry.grant_domain) {
                        return Err(IpcError::StaleEpoch);
                    }
                    if let Some(ep) = self.endpoints.get_by_handle(*ep_handle)
                        && ep.open
                        && !ep.is_domain_permitted(body.domain_handle)
                    {
                        return Err(IpcError::CrossDomainDenied);
                    }
                }
                KernelCap::Authority { scope, rights } => {
                    if body.role != SlotRole::SupervisorCore {
                        return Err(IpcError::Cap(CapError::KindMismatch));
                    }
                    if !CapClass::OBSERVE.is_subset_of(*rights) {
                        return Err(IpcError::Cap(CapError::InvalidRights));
                    }
                    if !self.domains.is_live(entry.grant_domain)
                        || !authority_scope_is_live(&self.domains, &self.processes, *scope)
                    {
                        return Err(IpcError::StaleEpoch);
                    }
                }
                _ => return Err(IpcError::Cap(CapError::KindMismatch)),
            }
        }
        Ok((idx, body.pending_teardown))
    }

    fn drain_endpoint_wait_ready_mask(
        &self,
        idx: usize,
        ep_slot_mask: u64,
    ) -> Result<u64, IpcError> {
        let slot = &self.processes.slots[idx];
        if slot.body().is_none() {
            return Err(IpcError::InvalidStateTransition);
        }
        let mut ready = 0u64;
        let mut rem = ep_slot_mask;
        while rem != 0 {
            let s = rem.trailing_zeros();
            rem &= rem - 1;
            let entry = slot.cspace.get_raw(CapSlot(s))?;
            match &entry.cap {
                KernelCap::Endpoint { ep: ep_handle, .. } => {
                    match self.endpoints.get_by_handle(*ep_handle) {
                        Some(ep) if ep.open => {
                            let irq_ready = ep.drain_irq_bits() != 0;
                            if !ep.is_mailbox_empty() || irq_ready {
                                ready |= 1u64 << s;
                            }
                        }
                        _ => {
                            ready |= 1u64 << s;
                        }
                    }
                }
                KernelCap::Authority { .. } => {
                    if self.has_pending_kernel_event() {
                        ready |= 1u64 << s;
                    }
                }
                _ => return Err(IpcError::Cap(CapError::KindMismatch)),
            }
        }
        Ok(ready)
    }

    /// Execute a Tier-A inline `OpSelector::EndpointSend` (`0..=512` B, zero byte
    /// theft), returning `(SendOutcome, WokenWaiters)` (`QA-007`, `QA-013`, `QA-014`).
    pub fn send_message<R: CapReclaimer>(
        &mut self,
        sender_pid: ProcessId,
        sender_epoch: Epoch,
        req: SendRequest<'_>,
        reclaimer: &mut R,
    ) -> Result<(SendOutcome, WokenWaiters), IpcError> {
        let payload = OwnedIpcPayload::new_inline(req.payload)?;
        self.send_owned_message(
            sender_pid,
            sender_epoch,
            OwnedSendRequest {
                slot: req.slot,
                tag: req.tag,
                payload,
                cap_transfer: req.cap_transfer,
            },
            reclaimer,
            None,
        )
    }

    /// Execute a Two-Tier `OpSelector::EndpointSend` carrying a pre-staged
    /// [`OwnedIpcPayload`] (`TierAInline` `0..=512` B or armed `TierBBulk`
    /// `513..=65_536` B), handling direct rendezvous, undersized `ParkedRecv`
    /// (`CapacityExceeded` preserving message + `InFlightCapTransfer`), and
    /// `ParkedWaitSet` / `QuiescentAwait` wakeups (`QA-013`, `QA-014`).
    pub fn send_owned_message<R: CapReclaimer>(
        &mut self,
        sender_pid: ProcessId,
        sender_epoch: Epoch,
        req: OwnedSendRequest,
        reclaimer: &mut R,
        frame_alloc: Option<&FrameAllocator>,
    ) -> Result<(SendOutcome, WokenWaiters), IpcError> {
        let OwnedSendRequest {
            slot,
            tag,
            payload,
            cap_transfer,
        } = req;
        let validated = self.validate_running_sender(sender_pid, sender_epoch, slot);
        let (sender_idx, sender_domain_id, ep_idx, ep_handle, ep_id, expected_dst_domain) =
            match validated {
                Ok(v) => v,
                Err(err) => {
                    payload.reclaim(frame_alloc);
                    return Err(err);
                }
            };

        let msg = IpcMessage::from_owned(sender_pid, sender_domain_id, sender_epoch, tag, payload);
        let msg_len = msg.len();
        let mut woken = WokenWaiters::new();

        // Case 1: A `ParkedRecv` waiter exists on `ep_id`.
        if let Some((waiter_q_idx, waiter)) = self.endpoints.peek_best_waiter(ep_id) {
            let Some(waiter_proc_idx) = self.processes.find_live_idx(waiter.pid) else {
                msg.reclaim(frame_alloc);
                return Err(IpcError::ProcessNotFound);
            };
            let Some(recv_desc) = self.processes.slots[waiter_proc_idx].parked_recv() else {
                msg.reclaim(frame_alloc);
                return Err(IpcError::InvalidStateTransition);
            };
            if recv_desc.dst_payload.is_some() || recv_desc.dst_meta.is_some() {
                msg.reclaim(frame_alloc);
                return Err(IpcError::InvalidStateTransition);
            }
            if recv_desc.dst_cap >= msg_len {
                let outcome = self.deliver_owned_to_waiter(
                    (sender_pid, sender_idx, tag),
                    (ep_idx, ep_handle),
                    (waiter_q_idx, waiter_proc_idx, waiter),
                    (msg, cap_transfer),
                    (&mut woken, reclaimer, frame_alloc),
                )?;
                return Ok((outcome, woken));
            }
            // Case 1b: Undersized `ParkedRecv` (`waiter_dst_cap < msg_len`).
            let queued_len = self.enqueue_owned_with_cap_xfer(
                sender_idx,
                (ep_idx, ep_handle, expected_dst_domain),
                (msg, cap_transfer),
                Some((waiter_q_idx, waiter_proc_idx, waiter, msg_len)),
                (&mut woken, reclaimer, frame_alloc),
            )?;
            return Ok((SendOutcome::Enqueued { queued_len }, woken));
        }

        // Case 2: No `ParkedRecv` waiter — stage into mailbox.
        let queued_len = self.enqueue_owned_with_cap_xfer(
            sender_idx,
            (ep_idx, ep_handle, expected_dst_domain),
            (msg, cap_transfer),
            None,
            (&mut woken, reclaimer, frame_alloc),
        )?;

        self.log_trace(
            trace_event::MESSAGE_ENQUEUED,
            TraceLevel::Trace,
            &[
                sender_pid.get(),
                sender_epoch.get(),
                u64::from(tag),
                queued_len as u64,
            ],
        );
        Ok((SendOutcome::Enqueued { queued_len }, woken))
    }

    fn deliver_owned_to_waiter<R: CapReclaimer>(
        &mut self,
        sender: (ProcessId, usize, u32),
        ep: (usize, EndpointHandle),
        waiter_info: (usize, usize, crate::endpoint::EndpointWaiter),
        msg_info: (IpcMessage, Option<CapTransfer>),
        ctx: (&mut WokenWaiters, &mut R, Option<&FrameAllocator>),
    ) -> Result<SendOutcome, IpcError> {
        let (sender_pid, sender_idx, tag) = sender;
        let (ep_idx, ep_handle) = ep;
        let (waiter_q_idx, waiter_proc_idx, waiter) = waiter_info;
        let (mut msg, cap_transfer) = msg_info;
        let (woken, reclaimer, frame_alloc) = ctx;
        let bytes_len = u32::try_from(msg.len()).unwrap_or(u32::MAX);

        if let Some(xfer) = cap_transfer {
            let is_lease = matches!(xfer.mode, CapTransferMode::LeaseUntilReply { .. });
            let (sender_slot, waiter_slot) =
                match self.processes.split_two_mut(sender_idx, waiter_proc_idx) {
                    Ok(pair) => pair,
                    Err(err) => {
                        msg.reclaim(frame_alloc);
                        return Err(err);
                    }
                };
            let Some(s_cs) = sender_slot.cspace_mut() else {
                msg.reclaim(frame_alloc);
                return Err(IpcError::ProcessNotFound);
            };
            let Some(w_dom) = waiter_slot.domain_handle() else {
                msg.reclaim(frame_alloc);
                return Err(IpcError::ProcessNotFound);
            };
            let Some(w_cs) = waiter_slot.cspace_mut() else {
                msg.reclaim(frame_alloc);
                return Err(IpcError::ProcessNotFound);
            };
            match transfer_cap(s_cs, w_cs, &self.domains, w_dom, xfer, reclaimer) {
                Ok(installed_slot) => {
                    msg = msg.with_attached_cap(installed_slot, is_lease);
                }
                Err(err) => {
                    msg.reclaim(frame_alloc);
                    return Err(IpcError::Cap(err));
                }
            }
        }

        let _ = self.endpoints.take_waiter_at(ep_idx, waiter_q_idx);
        let Some((w_body, w_phase)) = self.processes.slots[waiter_proc_idx].live_parts_mut() else {
            unreachable!("ParkedRecv holds LiveProcBody");
        };
        let w_prio = w_body.priority;
        let reason = WakeReason::RecvDelivered { bytes_len };
        if let Some(prev) = w_body.delivered_msg.replace(msg) {
            prev.reclaim(frame_alloc);
        }
        w_body.wake_result = Some(reason);
        *w_phase = LivePhase::Runnable;
        let res = self.enqueue_internal_if_local(waiter_proc_idx, waiter.epoch, w_prio);
        assert!(res.is_ok(), "woken waiter slot must not already be queued");
        woken.push(WokenProcess {
            pid: waiter.pid,
            epoch: waiter.epoch,
            priority: w_prio,
            reason,
        });

        if let Some(s_cs) = self.processes.slots[sender_idx].cspace_mut() {
            s_cs.revoke_leases_for_endpoint(ep_handle, reclaimer);
        }

        self.log_trace(
            trace_event::PROCESS_WOKEN,
            TraceLevel::Trace,
            &[
                sender_pid.get(),
                waiter.pid.get(),
                waiter.epoch.get(),
                u64::from(tag),
            ],
        );
        Ok(SendOutcome::DeliveredToWaiter {
            woken_pid: waiter.pid,
            woken_epoch: waiter.epoch,
            bytes_len,
            msg: None,
        })
    }

    fn enqueue_owned_with_cap_xfer<R: CapReclaimer>(
        &mut self,
        sender_idx: usize,
        ep: (usize, EndpointHandle, DomainHandle),
        msg_info: (IpcMessage, Option<CapTransfer>),
        undersized_waiter: Option<(usize, usize, crate::endpoint::EndpointWaiter, usize)>,
        ctx: (&mut WokenWaiters, &mut R, Option<&FrameAllocator>),
    ) -> Result<usize, IpcError> {
        let (ep_idx, ep_handle, expected_dst_domain) = ep;
        let (msg, cap_transfer) = msg_info;
        let (woken, reclaimer, frame_alloc) = ctx;
        let bulk_frames = msg.payload.frame_count();

        if let Err(err) = self.endpoints.check_enqueue_capacity(ep_idx, bulk_frames) {
            msg.reclaim(frame_alloc);
            return Err(err);
        }
        let staged_xfer = match cap_transfer {
            Some(xfer) => {
                let Some(s_cs) = self.processes.slots[sender_idx].cspace_mut() else {
                    msg.reclaim(frame_alloc);
                    return Err(IpcError::ProcessNotFound);
                };
                match InFlightCapTransfer::stage(
                    s_cs,
                    &self.domains,
                    Some(expected_dst_domain),
                    xfer,
                    reclaimer,
                ) {
                    Ok(s) => Some(s),
                    Err(err) => {
                        msg.reclaim(frame_alloc);
                        return Err(IpcError::Cap(err));
                    }
                }
            }
            None => None,
        };

        if let Some((waiter_q_idx, waiter_proc_idx, waiter, msg_len)) = undersized_waiter {
            let _ = self.endpoints.take_waiter_at(ep_idx, waiter_q_idx);
            let Some((w_body, w_phase)) = self.processes.slots[waiter_proc_idx].live_parts_mut()
            else {
                unreachable!("ParkedRecv holds LiveProcBody");
            };
            let w_prio = w_body.priority;
            let required_len = u32::try_from(msg_len).unwrap_or(u32::MAX);
            let reason = WakeReason::RecvCapacityExceeded { required_len };
            w_body.wake_result = Some(reason);
            *w_phase = LivePhase::Runnable;
            let res = self.enqueue_internal_if_local(waiter_proc_idx, waiter.epoch, w_prio);
            assert!(
                res.is_ok(),
                "woken undersized waiter must not already be queued"
            );
            woken.push(WokenProcess {
                pid: waiter.pid,
                epoch: waiter.epoch,
                priority: w_prio,
                reason,
            });
        }

        let queued_len =
            self.endpoints
                .enqueue_at(ep_idx, msg, staged_xfer, reclaimer, frame_alloc)?;
        if let Some(s_cs) = self.processes.slots[sender_idx].cspace_mut() {
            s_cs.revoke_leases_for_endpoint(ep_handle, reclaimer);
        }
        self.wake_waitset_for_endpoint(ep_handle, woken);
        Ok(queued_len)
    }

    // ── Deterministic Fault, Exit, & Teardown Reclamation (`HALOS-MEMORY §7`) ──

    /// Report a hardware, watchdog, IOMMU, or capability fault, immediately
    /// draining `cspace` and reclaiming `LiveProcBody` in-place (zero 9 KiB slot
    /// copy on stack) and writing woken `SupervisorCore` waiters into `woken_out`.
    ///
    /// - For `SlotRole::Worker`: enqueues exact-once `KernelEvent::Fault` onto
    ///   the worker FIFO and wakes any parked `SupervisorCore` watching its
    ///   `Authority(OBSERVE)` slot (`QA-022 §3`).
    /// - For `SlotRole::SupervisorCore`: does **NOT** touch the worker
    ///   `KernelEvent` FIFO queue (`SENTINEL-SPEC §4.3.1`, `QA-022 §3`); Ring 0
    ///   subsequently invokes [`Self::latch_sentinel_fault`] upon `CoreRecovery`.
    #[inline(never)]
    pub fn report_fault_into<R: CapReclaimer, MR: MemReclaimer<Mem>>(
        &mut self,
        report: FaultReport,
        reclaimers: &mut KernelReclaimers<'_, R, MR>,
        woken_out: &mut WokenWaiters,
    ) -> Result<FaultNotification, IpcError> {
        let (idx, handle, role, domain, domain_handle, priority, entry_endpoint) = {
            let (idx, slot) = self.processes.find_live_checked(report.pid, report.epoch)?;
            if matches!(slot.lifecycle, SlotLifecycle::Faulted { .. }) {
                return Err(IpcError::AlreadyFaulted);
            }
            if matches!(slot.lifecycle, SlotLifecycle::Exited { .. }) {
                return Err(IpcError::InvalidStateTransition);
            }
            (
                idx,
                slot.handle().ok_or(IpcError::ProcessNotFound)?,
                slot.role().ok_or(IpcError::ProcessNotFound)?,
                slot.domain().ok_or(IpcError::ProcessNotFound)?,
                slot.domain_handle().ok_or(IpcError::ProcessNotFound)?,
                slot.priority().ok_or(IpcError::ProcessNotFound)?,
                slot.entry_endpoint(),
            )
        };

        self.remove_internal_if_local(idx);
        self.endpoints.remove_waiter_by_pid(report.pid);

        let notif = FaultNotification {
            pid: report.pid,
            epoch: report.epoch,
            fault: report.fault_kind,
            instruction_pointer: report.ip,
            timestamp: report.timestamp,
        };

        self.processes.slots[idx].lifecycle = SlotLifecycle::Faulted {
            pid: report.pid,
            handle,
            epoch: report.epoch,
            role,
            domain,
            domain_handle,
            priority,
            entry_endpoint,
            info: notif,
        };
        reclaim_slot_in_place(&mut self.processes.slots[idx], &mut self.domains, reclaimers);

        self.audit.push(TraceRecord::new(
            trace_event::PROCESS_FAULTED,
            TraceLevel::Error,
            report.timestamp,
            &[
                report.pid.get(),
                report.epoch.get(),
                report.fault_kind as u64,
                report.ip,
            ],
        ));

        if role == SlotRole::SupervisorCore {
            return Ok(notif);
        }

        // Process is irreversibly Faulted and reclaimed; even when the 128-entry
        // worker event FIFO is saturated, we MUST NOT return `Err` after tearing
        // down memory, and we MUST still wake any parked `SupervisorCore` waiter.
        let _pushed_fault = self.events.push(KernelEvent::Fault(notif));
        self.wake_supervisor_for_kernel_event_into(woken_out);
        Ok(notif)
    }

    pub fn report_fault_with<R: CapReclaimer, MR: MemReclaimer<Mem>>(
        &mut self,
        report: FaultReport,
        reclaimers: &mut KernelReclaimers<'_, R, MR>,
    ) -> Result<(FaultNotification, WokenWaiters), IpcError> {
        let mut woken = WokenWaiters::new();
        let notif = self.report_fault_into(report, reclaimers, &mut woken)?;
        Ok((notif, woken))
    }

    /// Stack-lean variant of [`Self::exit_process_with`] draining `cspace` and
    /// reclaiming `body` in-place and writing woken waiters into `woken_out`.
    #[inline(never)]
    pub fn exit_process_into<R: CapReclaimer, MR: MemReclaimer<Mem>>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        exit_code: i32,
        reclaimers: &mut KernelReclaimers<'_, R, MR>,
        woken_out: &mut WokenWaiters,
    ) -> Result<ProcessExit, IpcError> {
        let (idx, handle, role, domain, domain_handle, priority, entry_endpoint) = {
            let (idx, slot) = self.processes.find_live_checked(pid, epoch)?;
            if slot.role() == Some(SlotRole::SupervisorCore) {
                return Err(IpcError::Cap(CapError::InsufficientRights));
            }
            if matches!(
                slot.lifecycle,
                SlotLifecycle::Faulted { .. } | SlotLifecycle::Exited { .. }
            ) {
                return Err(IpcError::InvalidStateTransition);
            }
            (
                idx,
                slot.handle().ok_or(IpcError::ProcessNotFound)?,
                slot.role().ok_or(IpcError::ProcessNotFound)?,
                slot.domain().ok_or(IpcError::ProcessNotFound)?,
                slot.domain_handle().ok_or(IpcError::ProcessNotFound)?,
                slot.priority().ok_or(IpcError::ProcessNotFound)?,
                slot.entry_endpoint(),
            )
        };

        self.remove_internal_if_local(idx);
        self.endpoints.remove_waiter_by_pid(pid);

        let exit_ev = ProcessExit {
            pid,
            epoch,
            exit_code,
        };

        self.processes.slots[idx].lifecycle = SlotLifecycle::Exited {
            pid,
            handle,
            epoch,
            role,
            domain,
            domain_handle,
            priority,
            entry_endpoint,
            exit_code,
        };
        reclaim_slot_in_place(&mut self.processes.slots[idx], &mut self.domains, reclaimers);

        self.log_trace(
            trace_event::PROCESS_EXITED,
            TraceLevel::Info,
            &[pid.get(), epoch.get(), i64::from(exit_code).cast_unsigned()],
        );

        // Process is irreversibly Exited and reclaimed; even when the 128-entry
        // worker event FIFO is saturated, we MUST succeed and still wake any
        // parked `SupervisorCore` waiter so it drains the queue and reconciles.
        let _pushed_exit = self.events.push(KernelEvent::ProcessExited(exit_ev));
        self.wake_supervisor_for_kernel_event_into(woken_out);
        Ok(exit_ev)
    }

    /// Cleanly exit `(pid, epoch)`, immediately dropping `LiveProcBody`.
    ///
    /// - Rejects `SlotRole::SupervisorCore` fail-closed with
    ///   `IpcError::Cap(CapError::InsufficientRights)` (`PermissionDenied`)
    ///   BEFORE mutating any slot or memory state (`SENTINEL-SPEC §4.3.1`).
    /// - For `SlotRole::Worker`: transitions irreversibly to `Exited`, enqueues
    ///   `KernelEvent::ProcessExited` if space permits (never returning `Err`
    ///   after memory teardown when saturated), and wakes any parked
    ///   `SupervisorCore` watching its `Authority(OBSERVE)` slot (`QA-022 §3`).
    pub fn exit_process_with<R: CapReclaimer, MR: MemReclaimer<Mem>>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        exit_code: i32,
        reclaimers: &mut KernelReclaimers<'_, R, MR>,
    ) -> Result<(ProcessExit, WokenWaiters), IpcError> {
        let mut woken = WokenWaiters::new();
        let exit_ev = self.exit_process_into(pid, epoch, exit_code, reclaimers, &mut woken)?;
        Ok((exit_ev, woken))
    }

    /// Tear down `(pid, epoch)`, dropping any live `LiveProcBody` / `ShellReserved`
    /// `CSpace`, advancing the slot to `Empty { next_epoch: epoch + 1 }`.
    #[inline(never)]
    pub fn destroy_process_with<R: CapReclaimer, MR: MemReclaimer<Mem>>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        reclaimers: &mut KernelReclaimers<'_, R, MR>,
    ) -> Result<Epoch, IpcError> {
        let (idx, _) = self.processes.find_live_checked(pid, epoch)?;
        let next_epoch = epoch.checked_next().ok_or(IpcError::CapacityExceeded)?;

        self.remove_internal_if_local(idx);
        self.endpoints.remove_waiter_by_pid(pid);

        self.processes.slots[idx].lifecycle = SlotLifecycle::Empty { next_epoch };
        self.processes.live_count -= 1;
        reclaim_slot_in_place(&mut self.processes.slots[idx], &mut self.domains, reclaimers);

        self.log_trace(
            trace_event::PROCESS_DESTROYED,
            TraceLevel::Info,
            &[pid.get(), epoch.get()],
        );
        Ok(next_epoch)
    }

    /// Reset an already-drained [`KernelRuntime`] in-place with zero stack allocation
    /// (preserves `external_runq`). Panics if any live process or open endpoint remains.
    pub fn reset_empty_in_place(&mut self) {
        assert_eq!(
            self.processes.live_count, 0,
            "KernelRuntime::reset_empty_in_place requires 0 live processes"
        );
        for slot in &mut self.processes.slots {
            assert!(
                !slot.is_live(),
                "KernelRuntime::reset_empty_in_place found live slot"
            );
            assert!(
                slot.cspace.is_empty() && slot.body.is_none(),
                "KernelRuntime::reset_empty_in_place found undrained slot storage"
            );
            slot.lifecycle = SlotLifecycle::Empty {
                next_epoch: Epoch::INITIAL,
            };
        }
        while self.run_queue.dequeue().is_some() {}
        self.endpoints.reset_empty_in_place();
        self.domains.reset_in_place();
        self.audit.clear();
        while self.events.pop().is_some() {}
        self.pending_sentinel_fault = None;
        self.supervisor_recovery_seq = 0;
        self.audit_tick = 0;
        assert!(
            self.cspace_staged.is_empty(),
            "KernelRuntime::reset_empty_in_place found non-empty cspace_staged"
        );
    }

    /// Deterministically drain every live process and close every open endpoint
    /// so dropping [`KernelRuntime`] never panics on armed linear grants or
    /// `OwnedIpcPayload::TierBBulk` frames (`QA-004`, `QA-013`).
    #[inline(never)]
    pub fn drain_all_for_teardown_with<R: CapReclaimer, MR: MemReclaimer<Mem>>(
        &mut self,
        reclaimers: &mut KernelReclaimers<'_, R, MR>,
    ) {
        for idx in 0..MAX_PROCESSES {
            if let (Some(pid), Some(epoch)) = (
                self.processes.slots[idx].pid(),
                self.processes.slots[idx].epoch(),
            ) {
                let _destroyed = self.destroy_process_with(pid, epoch, reclaimers);
            }
        }
        self.drain_open_endpoints_for_teardown(reclaimers);
    }

    #[inline(never)]
    fn drain_open_endpoints_for_teardown<R: CapReclaimer, MR: MemReclaimer<Mem>>(
        &mut self,
        reclaimers: &mut KernelReclaimers<'_, R, MR>,
    ) {
        let mut evicted = EvictedWaiters::new();
        let mut woken = WokenWaiters::new();
        for idx in 0..MAX_ENDPOINTS {
            let open_id = match &self.endpoints.endpoints_raw()[idx].endpoint {
                Some(ep) if ep.open => Some(ep.id),
                _ => None,
            };
            if let Some(ep_id) = open_id {
                evicted.clear();
                woken.clear();
                let _closed = self.close_endpoint_into(
                    ep_id,
                    reclaimers.cap,
                    reclaimers.frames,
                    &mut evicted,
                    &mut woken,
                );
            }
        }
    }

    // ── Bidirectional Cross-Table Invariant Auditor ──────────────────────────

    pub fn verify_invariants(&self) -> Result<(), InvariantError> {
        self.verify_invariants_with_runq(
            |slot_idx| {
                self.run_queue
                    .nodes_raw()
                    .get(slot_idx)
                    .and_then(|n| n.map(|node| (node.epoch, node.priority)))
            },
            self.run_queue.len(),
        )
    }

    /// Audit all cross-table invariants across single-root [`ProcessTable`],
    /// [`EndpointTable`], [`DomainTable`], and either the internal `BitmapRunQueue`
    /// or Ring-0's disjoint union of `PerCpu[c].local_runq`s (`QA-017` rule 1).
    pub fn verify_invariants_with_runq(
        &self,
        lookup_slot: impl Fn(usize) -> Option<(Epoch, Priority)>,
        total_queued: usize,
    ) -> Result<(), InvariantError> {
        if !self.audit.is_structurally_valid() {
            return Err(InvariantError::AuditRingCorrupt);
        }
        if !self.events.is_structurally_valid() {
            return Err(InvariantError::EventQueueCorrupt);
        }
        self.run_queue.verify_invariants()?;
        if self.external_runq && !self.run_queue.is_empty() {
            return Err(InvariantError::RunQueueCountDrift);
        }

        self.verify_endpoint_table_invariants()?;
        let (parked_recv_processes, runnable_processes) = self.verify_process_table_invariants()?;
        self.verify_waiter_bijection(parked_recv_processes)?;
        self.verify_runq_bijection(lookup_slot, total_queued, runnable_processes)?;
        Ok(())
    }

    fn verify_endpoint_table_invariants(&self) -> Result<(), InvariantError> {
        let ep_slots = self.endpoints.endpoints_raw();
        for (i, slot_i) in ep_slots.iter().enumerate() {
            let Some(ep_i) = &slot_i.endpoint else {
                continue;
            };
            for slot_j in ep_slots.iter().skip(i + 1) {
                if let Some(ep_j) = &slot_j.endpoint
                    && ep_i.id == ep_j.id
                {
                    return Err(InvariantError::DuplicateEndpointId(ep_i.id));
                }
            }
            if slot_i.count_queued_bulk_frames() != ep_i.bulk_frames_held() {
                return Err(InvariantError::EndpointBulkFrameDrift(ep_i.id));
            }
            if ep_i.open {
                if ep_i.handle.slot_index() != i || ep_i.handle.epoch() != ep_i.epoch {
                    return Err(InvariantError::EndpointHandleMismatch(ep_i.id));
                }
                if !self.domains.is_live(ep_i.domain_handle) {
                    return Err(InvariantError::EndpointDomainNotLive(ep_i.id));
                }
            } else if !ep_i.is_mailbox_empty()
                || ep_i.waiter_count() != 0
                || ep_i.bulk_frames_held() != 0
                || ep_i.has_pending_irq()
            {
                return Err(InvariantError::ClosedEndpointHasMessages(ep_i.id));
            }
            if !ep_i.is_mailbox_empty() && ep_i.waiter_count() > 0 {
                return Err(InvariantError::MailboxNonEmptyWithWaiters(ep_i.id));
            }
        }
        Ok(())
    }

    fn verify_process_table_invariants(&self) -> Result<(usize, usize), InvariantError> {
        let proc_slots = self.processes.slots_raw();
        let mut live_counted = 0usize;
        let mut parked_recv_processes = 0usize;
        let mut runnable_processes = 0usize;

        for (i, slot) in proc_slots.iter().enumerate() {
            // Split-struct representation invariants across every slot state (`NIT-1`).
            let repr_ok = match &slot.lifecycle {
                SlotLifecycle::Empty { .. }
                | SlotLifecycle::Faulted { .. }
                | SlotLifecycle::Exited { .. } => {
                    slot.cspace.is_empty() && slot.cspace.layout().is_none() && slot.body.is_none()
                }
                SlotLifecycle::ShellReserved { .. } => slot.body.is_none(),
                SlotLifecycle::Live { .. } => slot.body.is_some(),
            };
            if !repr_ok {
                return Err(slot.pid().map_or(
                    InvariantError::LiveProcessCountDrift,
                    InvariantError::InvalidProcessMetadata,
                ));
            }
            if !slot.is_live() {
                continue;
            }
            live_counted += 1;
            let pid = slot.pid().ok_or(InvariantError::LiveProcessCountDrift)?;
            let handle = slot.handle().ok_or(InvariantError::LiveProcessCountDrift)?;
            let epoch = slot.epoch().ok_or(InvariantError::LiveProcessCountDrift)?;
            let dh = slot
                .domain_handle()
                .ok_or(InvariantError::LiveProcessCountDrift)?;

            if pid.slot_index() != i || handle.slot_index() != i || handle.epoch() != epoch {
                return Err(InvariantError::ProcessHandleMismatch(pid));
            }
            if !self.domains.is_live(dh) {
                return Err(InvariantError::ProcessDomainNotLive(pid));
            }

            if let Some((body, phase)) = slot.live_parts() {
                match phase {
                    LivePhase::QuiescentAwait { wait_ep_mask } => {
                        if !body.exec.is_stackless() || *wait_ep_mask == 0 {
                            return Err(InvariantError::InvalidProcessMetadata(pid));
                        }
                    }
                    LivePhase::ParkedRecv { .. } => {
                        if body.exec.is_stackless() {
                            return Err(InvariantError::InvalidProcessMetadata(pid));
                        }
                        parked_recv_processes += 1;
                    }
                    LivePhase::ParkedWaitSet { wait_ep_mask, .. } => {
                        if body.exec.is_stackless() || *wait_ep_mask == 0 {
                            return Err(InvariantError::InvalidProcessMetadata(pid));
                        }
                    }
                    LivePhase::Runnable => {
                        runnable_processes += 1;
                    }
                    LivePhase::Constructed
                    | LivePhase::Running { .. }
                    | LivePhase::Suspended { .. } => {}
                }
            }
        }

        if live_counted != self.processes.live_count() {
            return Err(InvariantError::LiveProcessCountDrift);
        }
        Ok((parked_recv_processes, runnable_processes))
    }

    fn verify_waiter_bijection(&self, parked_recv_processes: usize) -> Result<(), InvariantError> {
        let ep_slots = self.endpoints.endpoints_raw();
        let proc_slots = self.processes.slots_raw();
        let waiter_slots = self.endpoints.waiters_raw();
        let mut active_waiters = 0usize;
        for (i, w_slot) in waiter_slots.iter().enumerate() {
            let Some(w) = w_slot else {
                continue;
            };
            active_waiters += 1;

            for other_slot in waiter_slots.iter().skip(i + 1) {
                if let Some(other) = other_slot
                    && other.pid == w.pid
                {
                    return Err(InvariantError::DuplicateWaiterPid(w.pid));
                }
            }

            let ep = self
                .endpoints
                .get(w.endpoint)
                .ok_or(InvariantError::WaiterEndpointNotFound(w.endpoint))?;
            if !ep.open {
                return Err(InvariantError::WaiterOnClosedEndpoint(w.endpoint));
            }
            if ep.handle != w.endpoint_handle {
                return Err(InvariantError::WaiterEndpointHandleMismatch(w.pid));
            }
            if !ep.is_mailbox_empty() {
                return Err(InvariantError::MailboxNonEmptyWithWaiters(w.endpoint));
            }

            let proc_slot = self
                .processes
                .get(w.pid)
                .ok_or(InvariantError::WaiterProcessMissing(w.pid))?;
            if proc_slot.epoch() != Some(w.epoch) {
                return Err(InvariantError::WaiterEpochMismatch(w.pid));
            }
            if proc_slot.summary_state() != ProcessState::ParkedOnEndpoint(w.endpoint) {
                return Err(InvariantError::WaiterStateMismatch(w.pid));
            }
            if proc_slot.priority() != Some(w.priority) {
                return Err(InvariantError::WaiterPriorityMismatch(w.pid));
            }
        }

        if active_waiters != self.endpoints.active_waiter_count() {
            return Err(InvariantError::WaiterCountDrift);
        }

        for ep in ep_slots.iter().filter_map(|s| s.endpoint.as_ref()) {
            let actual = waiter_slots
                .iter()
                .flatten()
                .filter(|w| w.endpoint == ep.id)
                .count();
            if actual != ep.waiter_count() {
                return Err(InvariantError::EndpointWaiterCountDrift(ep.id));
            }
        }

        for slot in proc_slots {
            if let Some((body, LivePhase::ParkedRecv { recv })) = slot.live_parts() {
                let matches = waiter_slots
                    .iter()
                    .flatten()
                    .filter(|w| {
                        w.pid == body.pid
                            && w.endpoint == recv.ep_id
                            && w.epoch == body.epoch
                            && w.priority == body.priority
                    })
                    .count();
                if matches != 1 {
                    return Err(InvariantError::ParkedProcessMissingFromWaitQueue(body.pid));
                }
            }
        }
        if parked_recv_processes != active_waiters {
            return Err(InvariantError::WaiterCountDrift);
        }
        Ok(())
    }

    fn verify_runq_bijection(
        &self,
        lookup_slot: impl Fn(usize) -> Option<(Epoch, Priority)>,
        total_queued: usize,
        runnable_processes: usize,
    ) -> Result<(), InvariantError> {
        let proc_slots = self.processes.slots_raw();
        let mut active_rq = 0usize;
        for (slot_idx, proc_slot) in proc_slots.iter().enumerate() {
            let Some((_q_epoch, q_prio)) = lookup_slot(slot_idx) else {
                continue;
            };
            active_rq += 1;

            if !proc_slot.is_live() {
                return Err(InvariantError::RunQueueSlotMissing(slot_idx));
            }
            let pid = proc_slot
                .pid()
                .ok_or(InvariantError::RunQueueSlotMissing(slot_idx))?;
            if !matches!(proc_slot.phase(), Some(LivePhase::Runnable)) {
                return Err(InvariantError::RunQueueStateMismatch(pid));
            }
            if proc_slot.priority() != Some(q_prio) {
                return Err(InvariantError::RunQueuePriorityMismatch(pid));
            }
        }

        if active_rq != total_queued {
            return Err(InvariantError::RunQueueCountDrift);
        }

        for (slot_idx, proc_slot) in proc_slots.iter().enumerate() {
            if let Some((body, LivePhase::Runnable)) = proc_slot.live_parts() {
                let matched = matches!(
                    lookup_slot(slot_idx),
                    Some((_, prio)) if prio == body.priority
                );
                if !matched {
                    return Err(InvariantError::RunnableProcessMissingFromRunQueue(body.pid));
                }
            }
        }
        if runnable_processes != active_rq {
            return Err(InvariantError::RunQueueCountDrift);
        }
        Ok(())
    }

    // ── Internal Helpers ─────────────────────────────────────────────────────

    fn validate_running_sender(
        &self,
        sender_pid: ProcessId,
        sender_epoch: Epoch,
        slot: CapSlot,
    ) -> Result<(usize, DomainId, usize, EndpointHandle, EndpointId, DomainHandle), IpcError> {
        let (sender_idx, proc_slot) = self.processes.find_live_checked(sender_pid, sender_epoch)?;
        let Some((body, LivePhase::Running { .. })) = proc_slot.live_parts() else {
            return Err(IpcError::InvalidStateTransition);
        };
        let (ep_idx, ep_handle, ep_id, expected_dst_domain) =
            self.endpoints.validate_endpoint_cap(
                &self.domains,
                &proc_slot.cspace,
                body.domain_handle,
                slot,
                EpRights::Send,
            )?;
        Ok((
            sender_idx,
            body.domain,
            ep_idx,
            ep_handle,
            ep_id,
            expected_dst_domain,
        ))
    }

    fn wake_waitset_for_endpoint(&mut self, ep_handle: EndpointHandle, out: &mut WokenWaiters) {
        for idx in 0..MAX_PROCESSES {
            if let Some((cspace, body, phase)) = self.processes.slots[idx].live_all_mut() {
                let matched = match phase {
                    LivePhase::ParkedWaitSet { wait_ep_mask, .. } => {
                        let m = compute_matching_slot_mask(cspace, *wait_ep_mask, ep_handle);
                        if m != 0 { Some((m, false)) } else { None }
                    }
                    LivePhase::QuiescentAwait { wait_ep_mask } if *wait_ep_mask != 0 => {
                        let m = compute_matching_slot_mask(cspace, *wait_ep_mask, ep_handle);
                        if m != 0 { Some((m, true)) } else { None }
                    }
                    _ => None,
                };

                if let Some((ready_mask, is_quiescent)) = matched {
                    let pid = body.pid;
                    let epoch = body.epoch;
                    let priority = body.priority;
                    let reason = if is_quiescent {
                        body.pending_poll_kind = PollKind::Ready;
                        body.pending_ready_mask |= ready_mask;
                        WakeReason::QuiescentReady { ready_mask }
                    } else {
                        WakeReason::EndpointWaitReady { ready_mask }
                    };
                    body.wake_result = Some(reason);
                    *phase = LivePhase::Runnable;
                    let res = self.enqueue_internal_if_local(idx, epoch, priority);
                    assert!(res.is_ok(), "woken waitset process must not already be queued");
                    out.push(WokenProcess {
                        pid,
                        epoch,
                        priority,
                        reason,
                    });
                    self.log_trace(
                        trace_event::PROCESS_WAITSET_WOKEN,
                        TraceLevel::Trace,
                        &[pid.get(), epoch.get(), ready_mask],
                    );
                }
            }
        }
    }

    fn wake_evicted_recv_waiters(&mut self, evicted: &EvictedWaiters, out: &mut WokenWaiters) {
        for (pid, epoch) in evicted.iter() {
            if let Some(idx) = self.processes.find_live_idx(pid)
                && let Some((body, phase)) = self.processes.slots[idx].live_parts_mut()
                && body.epoch == epoch
                && matches!(phase, LivePhase::ParkedRecv { .. })
            {
                let priority = body.priority;
                body.wake_result = Some(WakeReason::RecvEndpointClosed);
                *phase = LivePhase::Runnable;
                let res = self.enqueue_internal_if_local(idx, epoch, priority);
                assert!(res.is_ok(), "evicted waiter slot must not already be queued");
                out.push(WokenProcess {
                    pid,
                    epoch,
                    priority,
                    reason: WakeReason::RecvEndpointClosed,
                });
            }
        }
    }

    fn log_trace(&mut self, event_id: u32, level: TraceLevel, args: &[u64]) {
        self.audit_tick = self.audit_tick.wrapping_add(1);
        self.audit
            .push(TraceRecord::new(event_id, level, self.audit_tick, args));
    }
}

/// Convenience wrappers for `KernelRuntime<(), ()>` (unit tests and memory-less runtimes).
impl KernelRuntime<(), ()> {
    pub fn commit_constructed<R: CapReclaimer>(
        &mut self,
        spec: CommitConstructedSpec<'_, (), ()>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<(), IpcError> {
        let mut mem_rec = NoopMemReclaimer;
        let mut reclaimers = KernelReclaimers {
            cap: reclaimer,
            mem: &mut mem_rec,
            frames: None,
        };
        self.commit_constructed_with(spec, resolve_grant, &mut reclaimers)
    }

    pub fn close_endpoint<R: CapReclaimer>(
        &mut self,
        id: EndpointId,
        reclaimer: &mut R,
    ) -> Result<(EvictedWaiters, WokenWaiters), IpcError> {
        self.close_endpoint_with(id, reclaimer, None)
    }

    pub fn teardown_domain_endpoints<R: CapReclaimer>(
        &mut self,
        domain: DomainHandle,
        reclaimer: &mut R,
    ) -> (EvictedWaiters, WokenWaiters) {
        self.teardown_domain_endpoints_with(domain, reclaimer, None)
    }

    pub fn revoke_domain_subtree<R: CapReclaimer>(
        &mut self,
        root: DomainHandle,
        revoked_out: &mut [Option<DomainHandle>; MAX_DOMAINS],
        reclaimer: &mut R,
    ) -> Result<(usize, WokenWaiters), IpcError> {
        let mut mem_rec = NoopMemReclaimer;
        let mut reclaimers = KernelReclaimers {
            cap: reclaimer,
            mem: &mut mem_rec,
            frames: None,
        };
        self.revoke_domain_subtree_with(root, revoked_out, &mut reclaimers)
    }

    pub fn report_fault<R: CapReclaimer>(
        &mut self,
        report: FaultReport,
        reclaimer: &mut R,
    ) -> Result<(FaultNotification, WokenWaiters), IpcError> {
        let mut mem_rec = NoopMemReclaimer;
        let mut reclaimers = KernelReclaimers {
            cap: reclaimer,
            mem: &mut mem_rec,
            frames: None,
        };
        self.report_fault_with(report, &mut reclaimers)
    }

    pub fn exit_process<R: CapReclaimer>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        exit_code: i32,
        reclaimer: &mut R,
    ) -> Result<(ProcessExit, WokenWaiters), IpcError> {
        let mut mem_rec = NoopMemReclaimer;
        let mut reclaimers = KernelReclaimers {
            cap: reclaimer,
            mem: &mut mem_rec,
            frames: None,
        };
        self.exit_process_with(pid, epoch, exit_code, &mut reclaimers)
    }

    pub fn destroy_process<R: CapReclaimer>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        reclaimer: &mut R,
    ) -> Result<Epoch, IpcError> {
        let mut mem_rec = NoopMemReclaimer;
        let mut reclaimers = KernelReclaimers {
            cap: reclaimer,
            mem: &mut mem_rec,
            frames: None,
        };
        self.destroy_process_with(pid, epoch, &mut reclaimers)
    }

    pub fn drain_all_for_teardown<R: CapReclaimer>(&mut self, reclaimer: &mut R) {
        let mut mem_rec = NoopMemReclaimer;
        let mut reclaimers = KernelReclaimers {
            cap: reclaimer,
            mem: &mut mem_rec,
            frames: None,
        };
        self.drain_all_for_teardown_with(&mut reclaimers);
    }
}

/// Request parameters for single-root [`KernelRuntime::send_user_va_message`]
/// (`QA-010`, `QA-013`).
#[derive(Copy, Clone, Debug)]
pub struct UserVaSendRequest {
    pub slot: CapSlot,
    pub tag: u32,
    pub src_va: VirtAddr,
    pub src_len: usize,
    pub cap_transfer: Option<CapTransfer>,
    pub core: usize,
}

/// Request parameters for single-root [`KernelRuntime::park_on_recv_user_va`]
/// (`QA-010`, `QA-013`).
#[derive(Copy, Clone, Debug)]
pub struct UserVaRecvRequest {
    pub slot: CapSlot,
    pub mode: RecvMode,
    pub dst_va: VirtAddr,
    pub dst_cap: usize,
    pub meta_va: VirtAddr,
}

/// Result of single-root [`KernelRuntime::park_on_recv_user_va`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum UserRecvOutcome {
    /// Queued message copied into caller's `dst_va` + 40-byte `RecvMeta`
    /// written to `meta_va` (with any `TierBBulk` frames disarmed & freed).
    Delivered(RecvMeta),
    /// Head message exceeded `dst_cap`; intact message + `InFlightCapTransfer`
    /// remain at queue head and required `len` was written to `meta_va`.
    CapacityExceeded(RecvMeta),
    /// Mailbox empty and `RecvMode::NonBlocking` requested.
    WouldBlock,
    /// Mailbox empty and `RecvMode::Blocking` transitioned caller to `ParkedRecv`.
    Parked,
}

enum UserVaRecvStep {
    Immediate(UserRecvOutcome),
    Parked {
        ep_handle: EndpointHandle,
        ep_id: EndpointId,
        parked_pair: (ParkedUserSliceMut, ParkedUserSliceMut),
    },
}

/// Bundled services for single-root user-VA Two-Tier IPC (`QA-010`, `QA-018` §4).
pub struct UserIpcServices<'a, M: PageMapper, R: CapReclaimer> {
    pub mapper: &'a mut M,
    pub frame_alloc: &'a FrameAllocator,
    pub reclaimer: &'a mut R,
    /// Active per-CPU Option B `CorePollStack` backing frames when the caller
    /// is running in [`RunningMode::StacklessPolling`]; `None` for stackful
    /// callers or persistent-only validation.
    pub poll_stack: Option<&'a ActivePollStackFrames>,
}

impl<R, Ctx> KernelRuntime<ProcessMemory<R>, Ctx> {
    /// Stack-lean variant of [`Self::send_user_va_message`] writing woken
    /// waiters directly into `woken_out` (zero 2 KiB `WokenWaiters` return copy).
    #[inline(never)]
    pub fn send_user_va_message_into<M: PageMapper<PublishedRoot = R>, RC: CapReclaimer>(
        &mut self,
        sender_pid: ProcessId,
        sender_epoch: Epoch,
        req: UserVaSendRequest,
        svc: &mut UserIpcServices<'_, M, RC>,
        woken_out: &mut WokenWaiters,
    ) -> Result<SendOutcome, IpcError> {
        if req.src_len > MAX_BULK_BYTES {
            return Err(IpcError::MessageTooLarge);
        }
        let (sender_idx, sender_domain_id, ep_idx, ep_handle, ep_id, expected_dst_domain) =
            self.validate_running_sender(sender_pid, sender_epoch, req.slot)?;

        let active_poll_stack = match self.processes.slots[sender_idx].phase() {
            Some(LivePhase::Running {
                mode: RunningMode::StacklessPolling { .. },
                ..
            }) => svc.poll_stack,
            _ => None,
        };

        // Case 1: A `ParkedRecv` waiter exists on `ep_id`.
        if let Some((waiter_q_idx, waiter)) = self.endpoints.peek_best_waiter(ep_id) {
            let waiter_proc_idx = self
                .processes
                .find_live_idx(waiter.pid)
                .ok_or(IpcError::ProcessNotFound)?;
            let recv_desc = *self.processes.slots[waiter_proc_idx]
                .parked_recv()
                .ok_or(IpcError::InvalidStateTransition)?;

            if recv_desc.dst_cap >= req.src_len {
                let waiter_info = (waiter_q_idx, waiter_proc_idx, waiter, recv_desc);
                return self.send_user_va_direct_rendezvous(
                    (sender_pid, sender_domain_id, sender_epoch, sender_idx),
                    (ep_idx, ep_handle),
                    &waiter_info,
                    req,
                    (svc.mapper, svc.reclaimer, active_poll_stack),
                    woken_out,
                );
            }
            let undersized = (waiter_q_idx, waiter_proc_idx, waiter, recv_desc);
            let queued_len = self.send_user_va_enqueue(
                (sender_pid, sender_domain_id, sender_epoch, sender_idx),
                (ep_idx, ep_handle, expected_dst_domain),
                req,
                Some(&undersized),
                (svc.mapper, svc.frame_alloc, svc.reclaimer, active_poll_stack),
                woken_out,
            )?;
            return Ok(SendOutcome::Enqueued { queued_len });
        }

        // Case 2: No `ParkedRecv` waiter — validate sender slice & stage into mailbox.
        let queued_len = self.send_user_va_enqueue(
            (sender_pid, sender_domain_id, sender_epoch, sender_idx),
            (ep_idx, ep_handle, expected_dst_domain),
            req,
            None,
            (svc.mapper, svc.frame_alloc, svc.reclaimer, active_poll_stack),
            woken_out,
        )?;
        self.log_trace(
            trace_event::MESSAGE_ENQUEUED,
            TraceLevel::Trace,
            &[
                sender_pid.get(),
                sender_epoch.get(),
                u64::from(req.tag),
                queued_len as u64,
            ],
        );
        Ok(SendOutcome::Enqueued { queued_len })
    }

    /// Single-root zero-allocation, zero-`CR3`-switch Two-Tier IPC send
    /// validating `req.src_va..req.src_va + req.src_len` directly against the
    /// sender's in-slot [`ProcessMemory`] (`QA-013`).
    pub fn send_user_va_message<M: PageMapper<PublishedRoot = R>, RC: CapReclaimer>(
        &mut self,
        sender_pid: ProcessId,
        sender_epoch: Epoch,
        req: UserVaSendRequest,
        svc: &mut UserIpcServices<'_, M, RC>,
    ) -> Result<(SendOutcome, WokenWaiters), IpcError> {
        let mut woken = WokenWaiters::new();
        let outcome =
            self.send_user_va_message_into(sender_pid, sender_epoch, req, svc, &mut woken)?;
        Ok((outcome, woken))
    }

    #[inline(never)]
    fn send_user_va_direct_rendezvous<M: PageMapper<PublishedRoot = R>, RC: CapReclaimer>(
        &mut self,
        sender: (ProcessId, DomainId, Epoch, usize),
        ep: (usize, EndpointHandle),
        waiter_info: &(
            usize,
            usize,
            crate::endpoint::EndpointWaiter,
            ParkedRecvDesc,
        ),
        req: UserVaSendRequest,
        io: (&mut M, &mut RC, Option<&ActivePollStackFrames>),
        woken: &mut WokenWaiters,
    ) -> Result<SendOutcome, IpcError> {
        let (sender_pid, sender_domain_id, sender_epoch, sender_idx) = sender;
        let (ep_idx, ep_handle) = ep;
        let &(waiter_q_idx, waiter_proc_idx, waiter, ref recv_desc) = waiter_info;
        let (mapper, reclaimer, active_poll_stack) = io;

        let tier_flag = if req.src_len <= MAX_MSG_BYTES {
            halos_abi::RecvFlags::TIER_A_INLINE
        } else {
            halos_abi::RecvFlags::TIER_B_BULK
        };
        let bytes_len = u32::try_from(req.src_len).map_err(|_| IpcError::MessageTooLarge)?;
        let mut meta = RecvMeta {
            sender_pid,
            sender_domain: sender_domain_id,
            sender_epoch,
            tag: req.tag,
            len: bytes_len,
            flags: tier_flag,
            leased_cap_slot: RECV_NO_LEASED_SLOT,
        };
        {
            let (sender_slot, waiter_slot) =
                self.processes.split_two_mut(sender_idx, waiter_proc_idx)?;
            let (sender_cs, sender_body) = sender_slot
                .live_cspace_and_body_mut()
                .ok_or(IpcError::ProcessNotFound)?;
            let src_payload = sender_body.mem.validate_user_read_with_poll_stack(
                mapper,
                req.src_va,
                req.src_len,
                active_poll_stack,
            )?;
            if let Some(xfer) = req.cap_transfer {
                let is_lease = matches!(xfer.mode, CapTransferMode::LeaseUntilReply { .. });
                let w_dom = waiter_slot
                    .domain_handle()
                    .ok_or(IpcError::ProcessNotFound)?;
                let w_cs = waiter_slot.cspace_mut().ok_or(IpcError::ProcessNotFound)?;
                let installed =
                    transfer_cap(sender_cs, w_cs, &self.domains, w_dom, xfer, reclaimer)?;
                meta.leased_cap_slot = installed.0;
                if is_lease {
                    meta.flags = meta.flags.union(halos_abi::RecvFlags::LEASE_ATTACHED);
                }
            }
            if let Some(dst_payload) = recv_desc.dst_payload {
                copy_user_to_user(mapper, &src_payload, &dst_payload)?;
            }
            if let Some(dst_meta) = recv_desc.dst_meta {
                let mut wire = [0u8; RECV_META_WIRE_SIZE];
                let _encoded = meta.encode_to_slice(&mut wire);
                dst_meta.copy_from_slice(mapper, &wire)?;
            }
        }

        let _ = self.endpoints.take_waiter_at(ep_idx, waiter_q_idx);
        let Some((w_body, w_phase)) = self.processes.slots[waiter_proc_idx].live_parts_mut() else {
            unreachable!("ParkedRecv holds LiveProcBody");
        };
        let w_prio = w_body.priority;
        let reason = WakeReason::RecvDelivered { bytes_len };
        w_body.wake_result = Some(reason);
        *w_phase = LivePhase::Runnable;
        let res = self.enqueue_internal_if_local(waiter_proc_idx, waiter.epoch, w_prio);
        assert!(res.is_ok(), "woken direct waiter must not already be queued");
        woken.push(WokenProcess {
            pid: waiter.pid,
            epoch: waiter.epoch,
            priority: w_prio,
            reason,
        });

        if let Some(s_cs) = self.processes.slots[sender_idx].cspace_mut() {
            s_cs.revoke_leases_for_endpoint(ep_handle, reclaimer);
        }
        self.log_trace(
            trace_event::PROCESS_WOKEN,
            TraceLevel::Trace,
            &[
                sender_pid.get(),
                waiter.pid.get(),
                waiter.epoch.get(),
                u64::from(req.tag),
            ],
        );
        Ok(SendOutcome::DeliveredToWaiter {
            woken_pid: waiter.pid,
            woken_epoch: waiter.epoch,
            bytes_len,
            msg: None,
        })
    }

    #[inline(never)]
    fn send_user_va_enqueue<M: PageMapper<PublishedRoot = R>, RC: CapReclaimer>(
        &mut self,
        sender: (ProcessId, DomainId, Epoch, usize),
        ep: (usize, EndpointHandle, DomainHandle),
        req: UserVaSendRequest,
        undersized_waiter: Option<&(
            usize,
            usize,
            crate::endpoint::EndpointWaiter,
            ParkedRecvDesc,
        )>,
        io: (
            &mut M,
            &FrameAllocator,
            &mut RC,
            Option<&ActivePollStackFrames>,
        ),
        woken: &mut WokenWaiters,
    ) -> Result<usize, IpcError> {
        let (sender_pid, sender_domain_id, sender_epoch, sender_idx) = sender;
        let (ep_idx, ep_handle, expected_dst_domain) = ep;
        let (mapper, frame_alloc, reclaimer, active_poll_stack) = io;

        let needed_bulk = if req.src_len <= MAX_MSG_BYTES {
            0
        } else {
            u32::try_from(req.src_len.div_ceil(halos_abi::FRAME_SIZE))
                .map_err(|_| IpcError::MessageTooLarge)?
        };
        let (owned_payload, staged_xfer) = {
            let (sender_cs, sender_body) = self.processes.slots[sender_idx]
                .live_cspace_and_body_mut()
                .ok_or(IpcError::ProcessNotFound)?;
            let src_payload = sender_body.mem.validate_user_read_with_poll_stack(
                mapper,
                req.src_va,
                req.src_len,
                active_poll_stack,
            )?;
            self.endpoints.check_enqueue_capacity(ep_idx, needed_bulk)?;
            let payload =
                stage_payload_from_user_slice(mapper, frame_alloc, req.core, &src_payload)?;
            let xfer = match req.cap_transfer {
                Some(x) => match InFlightCapTransfer::stage(
                    sender_cs,
                    &self.domains,
                    Some(expected_dst_domain),
                    x,
                    reclaimer,
                ) {
                    Ok(s) => Some(s),
                    Err(err) => {
                        payload.reclaim(Some(frame_alloc));
                        return Err(IpcError::Cap(err));
                    }
                },
                None => None,
            };
            (payload, xfer)
        };

        let msg = IpcMessage::from_owned(
            sender_pid,
            sender_domain_id,
            sender_epoch,
            req.tag,
            owned_payload,
        );

        if let Some(&(waiter_q_idx, waiter_proc_idx, waiter, ref recv_desc)) = undersized_waiter {
            if let Some(dst_meta) = recv_desc.dst_meta {
                let mut wire = [0u8; RECV_META_WIRE_SIZE];
                let _encoded = msg.meta.encode_to_slice(&mut wire);
                let _copied = dst_meta.copy_from_slice(mapper, &wire);
            }
            let _ = self.endpoints.take_waiter_at(ep_idx, waiter_q_idx);
            let Some((w_body, w_phase)) = self.processes.slots[waiter_proc_idx].live_parts_mut()
            else {
                unreachable!("ParkedRecv holds LiveProcBody");
            };
            let w_prio = w_body.priority;
            let required_len = u32::try_from(req.src_len).unwrap_or(u32::MAX);
            let reason = WakeReason::RecvCapacityExceeded { required_len };
            w_body.wake_result = Some(reason);
            *w_phase = LivePhase::Runnable;
            let res = self.enqueue_internal_if_local(waiter_proc_idx, waiter.epoch, w_prio);
            assert!(
                res.is_ok(),
                "woken undersized waiter must not already be queued"
            );
            woken.push(WokenProcess {
                pid: waiter.pid,
                epoch: waiter.epoch,
                priority: w_prio,
                reason,
            });
        }

        let queued_len =
            self.endpoints
                .enqueue_at(ep_idx, msg, staged_xfer, reclaimer, Some(frame_alloc))?;
        if let Some(s_cs) = self.processes.slots[sender_idx].cspace_mut() {
            s_cs.revoke_leases_for_endpoint(ep_handle, reclaimer);
        }
        self.wake_waitset_for_endpoint(ep_handle, woken);
        Ok(queued_len)
    }

    /// Single-root `EndpointRecv` validating `(dst_va, dst_cap)` and `meta_va`
    /// atomically against the caller's in-slot [`ProcessMemory`] (`QA-013`).
    pub fn park_on_recv_user_va<M: PageMapper<PublishedRoot = R>, RC: CapReclaimer>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        req: UserVaRecvRequest,
        svc: UserIpcServices<'_, M, RC>,
    ) -> Result<UserRecvOutcome, IpcError> {
        let (idx, _) = self.processes.find_live_checked(pid, epoch)?;
        match self.try_recv_or_stage_park_user_va(idx, pid, epoch, req, svc)? {
            UserVaRecvStep::Immediate(outcome) => Ok(outcome),
            UserVaRecvStep::Parked {
                ep_handle,
                ep_id,
                parked_pair,
            } => Ok(self.finish_park_on_recv_user_va(
                (idx, pid, epoch),
                req,
                (ep_handle, ep_id),
                &parked_pair,
            )),
        }
    }

    fn try_recv_or_stage_park_user_va<M: PageMapper<PublishedRoot = R>, RC: CapReclaimer>(
        &mut self,
        idx: usize,
        pid: ProcessId,
        epoch: Epoch,
        req: UserVaRecvRequest,
        svc: UserIpcServices<'_, M, RC>,
    ) -> Result<UserVaRecvStep, IpcError> {
        let UserIpcServices {
            mapper,
            frame_alloc,
            reclaimer,
            poll_stack,
        } = svc;
        let Some((cspace, body, LivePhase::Running { mode, .. })) =
            self.processes.slots[idx].live_all_mut()
        else {
            return Err(IpcError::InvalidStateTransition);
        };
        let active_poll_stack = match mode {
            RunningMode::StacklessPolling { .. } => poll_stack,
            RunningMode::StackfulPreemptible { .. } => None,
        };
        let (dst_slice, meta_slice) = body.mem.validate_user_write_pair_with_poll_stack(
            mapper,
            (req.dst_va, req.dst_cap),
            (req.meta_va, RECV_META_WIRE_SIZE),
            active_poll_stack,
        )?;
        // Fail-closed BEFORE touching endpoint wait queues: blocking receives
        // cannot park ephemeral `CorePollStack` buffers (`CorePollStackCannotPark`
        // -> `SyscallStatus::InvalidArgument`), and stackless processes cannot
        // enter `ParkedRecv` (`InvalidStateTransition`).
        let pre_parked = if req.mode == RecvMode::Blocking {
            let pair = (dst_slice.try_into_parked()?, meta_slice.try_into_parked()?);
            if body.exec.is_stackless() {
                return Err(IpcError::InvalidStateTransition);
            }
            Some(pair)
        } else {
            None
        };
        let mut caller = IpcCaller {
            cspace,
            domain_id: body.domain,
            domain_handle: body.domain_handle,
            pid,
            epoch,
            priority: body.priority,
        };
        let (ep_handle, ep_id, outcome) = self.endpoints.recv_with_endpoint(
            &self.domains,
            &mut caller,
            crate::endpoint::RecvRequest {
                slot: req.slot,
                mode: req.mode,
                dst_cap: req.dst_cap,
            },
            reclaimer,
            Some(frame_alloc),
        )?;
        match outcome {
            RecvOutcome::Message(msg) => {
                let meta = msg.meta;
                let copy_res = msg.payload.copy_to_user_slice(mapper, &dst_slice);
                msg.payload.reclaim(Some(frame_alloc));
                let _copied_payload = copy_res?;
                let mut wire = [0u8; RECV_META_WIRE_SIZE];
                let _encoded = meta.encode_to_slice(&mut wire);
                let _copied_meta = meta_slice.copy_from_slice(mapper, &wire)?;
                Ok(UserVaRecvStep::Immediate(UserRecvOutcome::Delivered(meta)))
            }
            RecvOutcome::CapacityExceeded(meta) => {
                let mut wire = [0u8; RECV_META_WIRE_SIZE];
                let _encoded = meta.encode_to_slice(&mut wire);
                let _copied_meta = meta_slice.copy_from_slice(mapper, &wire)?;
                Ok(UserVaRecvStep::Immediate(
                    UserRecvOutcome::CapacityExceeded(meta),
                ))
            }
            RecvOutcome::WouldBlock => Ok(UserVaRecvStep::Immediate(UserRecvOutcome::WouldBlock)),
            RecvOutcome::Parked => {
                let Some(parked_pair) = pre_parked else {
                    return Err(IpcError::InvalidStateTransition);
                };
                Ok(UserVaRecvStep::Parked {
                    ep_handle,
                    ep_id,
                    parked_pair,
                })
            }
        }
    }

    fn finish_park_on_recv_user_va(
        &mut self,
        proc_ref: (usize, ProcessId, Epoch),
        req: UserVaRecvRequest,
        ep: (EndpointHandle, EndpointId),
        parked_pair: &(ParkedUserSliceMut, ParkedUserSliceMut),
    ) -> UserRecvOutcome {
        let (idx, pid, epoch) = proc_ref;
        let (ep_handle, ep_id) = ep;
        let pending_teardown = self.processes.slots[idx]
            .body()
            .is_some_and(|b| b.pending_teardown);
        if pending_teardown {
            self.endpoints.remove_waiter_by_pid(pid);
            let Some((body, phase)) = self.processes.slots[idx].live_parts_mut() else {
                unreachable!("Running slot holds LiveProcBody");
            };
            body.enqueued_core = None;
            *phase = LivePhase::Suspended {
                was_quiescent: false,
            };
            return UserRecvOutcome::Parked;
        }
        let Some((_, phase)) = self.processes.slots[idx].live_parts_mut() else {
            unreachable!("Running slot holds LiveProcBody");
        };
        *phase = LivePhase::ParkedRecv {
            recv: ParkedRecvDesc {
                ep: ep_handle,
                ep_id,
                cap_slot: req.slot,
                dst_cap: req.dst_cap,
                dst_payload: Some(parked_pair.0),
                dst_meta: Some(parked_pair.1),
            },
        };
        self.log_trace(
            trace_event::PROCESS_PARKED,
            TraceLevel::Trace,
            &[pid.get(), epoch.get(), ep_id.get(), u64::from(req.slot.0)],
        );
        UserRecvOutcome::Parked
    }

    /// `QuiescentAwait`-only continuation frame capture (`EXEC-MODEL-SPEC §4.5`,
    /// `SENTINEL-SPEC §5.5`, `QA-018` §2).
    ///
    /// Succeeds **EXCLUSIVELY** when `(pid, epoch)` is in
    /// [`LivePhase::QuiescentAwait`] (never in `Suspended`, `Running`, `Runnable`,
    /// `Constructed`, `ParkedRecv`, `ParkedWaitSet`, `ShellReserved`, `Faulted`,
    /// or `Exited` — all return `Err(IpcError::InvalidStateTransition)` ->
    /// `SyscallStatus::InvalidState`).
    ///
    /// Uses `body.exec` as the single runtime source of truth for `resume_state`
    /// and `arena_bump_off` (committed by [`Self::poll_park_atomic`]).
    pub fn capture_frame<M: PageMapper<PublishedRoot = R>>(
        &self,
        pid: ProcessId,
        epoch: Epoch,
        mapper: &M,
        out: &mut [u8],
    ) -> Result<usize, IpcError> {
        let (_, slot) = self.processes.find_live_checked(pid, epoch)?;
        let Some((body, LivePhase::QuiescentAwait { .. })) = slot.live_parts() else {
            return Err(IpcError::InvalidStateTransition);
        };
        let Some(meta) = body.exec.frame_meta() else {
            return Err(IpcError::Mem(MemError::InvalidRootFrame));
        };
        body.mem
            .capture_frame_with_meta(meta, mapper, out)
            .map_err(IpcError::Mem)
    }
}

#[inline(never)]
fn reclaim_mem_option_slot<Mem, MR: MemReclaimer<Mem>>(
    mem_slot: &mut Option<Mem>,
    domains: &mut DomainTable,
    mem_reclaimer: &mut MR,
) {
    if let Some(mem) = mem_slot.take() {
        mem_reclaimer.reclaim_mem(mem, domains);
    }
}

#[inline(never)]
fn reclaim_body_slot<Mem, Ctx, R: CapReclaimer, MR: MemReclaimer<Mem>>(
    body_slot: &mut Option<LiveProcBody<Mem, Ctx>>,
    domains: &mut DomainTable,
    reclaimers: &mut KernelReclaimers<'_, R, MR>,
) {
    if let Some(body) = body_slot.take() {
        let LiveProcBody {
            mem,
            mut delivered_msg,
            ..
        } = body;
        if let Some(msg) = delivered_msg.take() {
            msg.reclaim(reclaimers.frames);
        }
        reclaimers.mem.reclaim_mem(mem, domains);
    }
}

#[inline(never)]
fn reclaim_slot_in_place<Mem, Ctx, R: CapReclaimer, MR: MemReclaimer<Mem>>(
    slot: &mut ProcessSlotState<Mem, Ctx>,
    domains: &mut DomainTable,
    reclaimers: &mut KernelReclaimers<'_, R, MR>,
) {
    // Drain CSpace in-place BEFORE touching `slot.body` so `CapReclaimer`
    // (including `reclaim_io_queue` -> `irq::unbind_all_for_bdf`) never runs
    // with a multi-KiB `LiveProcBody` on the stack!
    slot.cspace.drain_all(reclaimers.cap);
    if slot.body.is_some() {
        reclaim_body_slot(&mut slot.body, domains, reclaimers);
    }
}

#[inline(never)]
fn stage_payload_from_user_slice<M: PageMapper>(
    mapper: &mut M,
    frame_alloc: &FrameAllocator,
    core: usize,
    src: &halos_mem::ValidatedUserSlice<'_>,
) -> Result<OwnedIpcPayload, IpcError> {
    let len = src.len();
    if len <= MAX_MSG_BYTES {
        let mut buf = [0u8; MAX_MSG_BYTES];
        if len > 0 {
            let _ = src.copy_to_slice(mapper, &mut buf[..len])?;
        }
        OwnedIpcPayload::new_inline(&buf[..len])
    } else {
        OwnedIpcPayload::stage_bulk_from_slice(frame_alloc, core, mapper, src)
    }
}

fn compute_matching_slot_mask(
    cspace: &CSpace,
    wait_ep_mask: u64,
    target_ep: EndpointHandle,
) -> u64 {
    let mut ready = 0u64;
    let mut rem = wait_ep_mask;
    while rem != 0 {
        let s = rem.trailing_zeros();
        rem &= rem - 1;
        if let Ok(entry) = cspace.get_raw(CapSlot(s))
            && let KernelCap::Endpoint { ep, .. } = entry.cap
            && ep == target_ep
        {
            ready |= 1u64 << s;
        }
    }
    ready
}

#[inline]
fn authority_scope_is_live<Mem, Ctx>(
    domains: &DomainTable,
    processes: &ProcessTable<Mem, Ctx>,
    scope: AuthorityScope,
) -> bool {
    match scope {
        AuthorityScope::System => true,
        AuthorityScope::Domain(dh) => domains.is_live(dh),
        AuthorityScope::Process(ph) => processes.get_by_handle(ph).is_some(),
    }
}

fn compute_revoked_grant_slot_mask<Mem, Ctx>(
    domains: &DomainTable,
    processes: &ProcessTable<Mem, Ctx>,
    cspace: &CSpace,
    wait_ep_mask: u64,
) -> u64 {
    let mut revoked = 0u64;
    let mut rem = wait_ep_mask;
    while rem != 0 {
        let s = rem.trailing_zeros();
        rem &= rem - 1;
        if let Ok(entry) = cspace.get_raw(CapSlot(s)) {
            let grant_dead = !domains.is_live(entry.grant_domain);
            let scope_dead = matches!(
                entry.cap,
                KernelCap::Authority { scope, .. }
                    if !authority_scope_is_live(domains, processes, scope)
            );
            if grant_dead || scope_dead {
                revoked |= 1u64 << s;
            }
        }
    }
    revoked
}
