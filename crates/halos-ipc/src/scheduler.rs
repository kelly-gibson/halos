//! Kernel `ProcessTable`, live `DomainTable`, deterministic O(1)
//! `BitmapRunQueue` scheduler, stackless proactive state-0 poll + `PollPark`
//! (`QuiescentAwait`), atomic `SlotMutation` capability rebinding, automatic
//! `LeaseUntilReply` revocation, exact-once `KernelEvent` queue, and
//! bidirectional cross-table invariant auditor
//! (`SENTINEL-SPEC-v0_6_0.md §3, §5`, `HALOS-MEMORY-SPEC-v0_6_0.md §5`,
//! `ARCH-QA-LOG QA-003, QA-004, QA-006, QA-007`).

use halos_abi::{
    CAP_SLOT_HEAP, CapGrantSpec, CapSlot, CapTransferMode, DomainId, DomainPolicy,
    EndpointId, EpRights, Epoch, ExecModel, FaultKind, FaultNotification, KernelEvent, ProcessExit,
    ProcessId, ProcessSnapshotRecord, RecvMode, RegionId, ResumeContext, SlotMutation, TraceLevel,
    TraceRecord,
};
use halos_cap::{
    CSpace, CSpaceSlotEntry, CapError, CapReclaimer, DomainHandle, DomainTable, EndpointHandle,
    InFlightCapTransfer, MAX_DOMAINS, ProcessHandle, ProcessTag, TableMinter, transfer_cap,
};

use crate::audit::AuditRing;
use crate::endpoint::{
    EndpointTable, EvictedWaiters, IpcCaller, IpcMessage, MAX_ENDPOINTS, RecvOutcome, SendOutcome,
    SendRequest,
};
use crate::error::{InvariantError, IpcError};

/// System upper bound on concurrently live processes in [`ProcessTable`] and
/// [`BitmapRunQueue`].
pub const MAX_PROCESSES: usize = 64;

/// Number of fixed scheduler priority levels (`0` = highest, `63` = lowest).
pub const NUM_PRIORITIES: usize = 64;

/// Power-of-two capacity of the kernel's overwriting [`AuditRing`] of
/// [`TraceRecord`] entries (`SENTINEL §4.4, §8`).
pub const KERNEL_AUDIT_CAP: usize = 64;

/// Typed parameter bundle for [`KernelRuntime::create_process_shell`] (`QA-010`).
#[derive(Copy, Clone, Debug)]
pub struct CreateProcessShellSpec<'a> {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain: DomainHandle,
    pub caller: Option<(ProcessId, Epoch)>,
    pub initial_mutations: &'a [SlotMutation],
}

/// Typed parameter bundle for [`KernelRuntime::commit_constructed`] (`QA-010`).
#[derive(Copy, Clone, Debug)]
pub struct CommitConstructedSpec<'a> {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub exec: ExecModel,
    pub resume: ResumeContext,
    pub heap_region: Option<RegionId>,
    pub caller: Option<(ProcessId, Epoch)>,
    pub mutations: &'a [SlotMutation],
}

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

/// Structured audit event IDs emitted by [`KernelRuntime`] into its
/// [`AuditRing`].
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
}

/// Fixed scheduler priority level (`0` = highest, `63` = lowest).
///
/// Out-of-range levels (`>= NUM_PRIORITIES`) are structurally unrepresentable
/// via [`Priority::new`]. Ordering matches urgency: `HIGHEST < DEFAULT < LOWEST`.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct Priority(u8);

impl Priority {
    /// Highest scheduling priority (`0`).
    pub const HIGHEST: Self = Self(0);
    /// Default scheduling priority (`32`).
    pub const DEFAULT: Self = Self(32);
    /// Lowest scheduling priority (`63`).
    pub const LOWEST: Self = Self(63);

    /// Construct a valid [`Priority`] in `0..64`, returning `None` for any
    /// out-of-range level.
    #[inline]
    pub const fn new(level: u8) -> Option<Self> {
        if (level as usize) < NUM_PRIORITIES {
            Some(Self(level))
        } else {
            None
        }
    }

    /// Raw priority level in `0..64`.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self.0
    }

    /// Array index in `0..NUM_PRIORITIES`.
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

/// Kernel execution & lifecycle state of a process in [`ProcessTable`].
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ProcessState {
    /// `(pid, epoch)` reserved via `CreateProcess`; no address space yet.
    ShellReserved,
    /// `ConstructAddressSpace` committed; ready for `ActivateProcess`.
    Constructed,
    /// Admitted to the scheduler [`BitmapRunQueue`] waiting for dispatch.
    Runnable,
    /// Currently executing on a CPU core (single execution context per process).
    Running,
    /// Cooperatively parked stackless process via `OpSelector::PollPark`
    /// (sole valid state for `OpSelector::CaptureFrame`).
    QuiescentAwait,
    /// Blocked in `endpoint_recv(Blocking)` on the named [`EndpointId`].
    ParkedOnEndpoint(EndpointId),
    /// Explicitly suspended via `SuspendProcess`; not runnable or parked.
    Suspended,
    /// Hardware or capability fault detected; permanently halted with `CSpace`
    /// drained and metadata preserved for Sentinel-Core inspection (`SENTINEL §6.3`).
    Faulted,
    /// Cleanly exited via `OpSelector::ProcessExit`; `CSpace` drained and
    /// awaiting `DestroyProcess` reclamation.
    Exited,
    /// Torn down via `DestroyProcess`; `CSpace` cleared and slot eligible for
    /// strictly newer [`Epoch`] reuse.
    Destroyed,
}

impl ProcessState {
    /// Returns `true` if the process is live (not [`ProcessState::Destroyed`]).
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
            Self::ParkedOnEndpoint(_) => Some(halos_abi::ProcessState::ParkedOnEndpoint),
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
    /// Convert this live snapshot into the canonical 40-byte wire
    /// [`ProcessSnapshotRecord`] (`SENTINEL-SPEC v0.6.0` Table 5.2d).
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

/// Per-process kernel control block stored inside [`ProcessTable`].
///
/// Intentionally non-`Clone` because `cspace: CSpace` may contain armed linear
/// RAII grants (`QA-004`).
#[derive(Debug)]
pub struct ProcessEntry {
    pub pid: ProcessId,
    pub handle: ProcessHandle,
    pub epoch: Epoch,
    pub domain: DomainId,
    pub domain_handle: DomainHandle,
    pub state: ProcessState,
    pub priority: Priority,
    pub cspace: CSpace,
    pub exec: Option<ExecModel>,
    pub resume: Option<ResumeContext>,
    pub entry_endpoint: Option<EndpointId>,
    pub proactive_state0_pending: bool,
    delivered_msg: Option<IpcMessage>,
    fault_reported: bool,
    last_fault: Option<FaultNotification>,
    exit_code: Option<i32>,
}

impl ProcessEntry {
    /// Last recorded [`FaultNotification`] if this process has faulted.
    #[inline]
    pub const fn last_fault(&self) -> Option<FaultNotification> {
        self.last_fault
    }

    /// Recorded exit code if this process has cleanly exited.
    #[inline]
    pub const fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Peek at a copy-only message delivered directly when waking from a parked
    /// `endpoint_recv`.
    #[inline]
    pub const fn delivered_message(&self) -> Option<&IpcMessage> {
        self.delivered_msg.as_ref()
    }
}

/// Fixed-capacity kernel process table (`MAX_PROCESSES = 64`), keyed by
/// `(ProcessId, Epoch)` with a private [`TableMinter<ProcessTag>`] (`QA-003`).
///
/// Intentionally non-`Clone` (`QA-004`).
pub struct ProcessTable {
    minter: TableMinter<ProcessTag>,
    slots: [Option<ProcessEntry>; MAX_PROCESSES],
    live_count: usize,
}

impl core::fmt::Debug for ProcessTable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProcessTable")
            .field("live_count", &self.live_count)
            .finish()
    }
}

impl Default for ProcessTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTable {
    /// Construct an empty [`ProcessTable`] in a `const` context.
    #[allow(clippy::large_unopt_stack_frames)]
    #[inline]
    pub const fn new() -> Self {
        Self {
            minter: TableMinter::new(),
            slots: [const { None }; MAX_PROCESSES],
            live_count: 0,
        }
    }

    /// Maximum number of concurrently live processes.
    #[inline]
    pub const fn capacity() -> usize {
        MAX_PROCESSES
    }

    /// Number of currently live (non-`Destroyed`) processes.
    #[inline]
    pub const fn live_count(&self) -> usize {
        self.live_count
    }

    /// Count currently live processes belonging to `domain_handle`.
    pub fn live_count_in_domain(&self, domain_handle: DomainHandle) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|entry| entry.state.is_live() && entry.domain_handle == domain_handle)
            .count()
    }

    /// Look up any live process slot by [`ProcessId`].
    pub fn get(&self, pid: ProcessId) -> Option<&ProcessEntry> {
        self.find_live_idx(pid)
            .and_then(|idx| self.slots[idx].as_ref())
    }

    /// Look up a live process in $O(1)$ by its generational [`ProcessHandle`].
    #[inline]
    pub fn get_by_handle(&self, handle: ProcessHandle) -> Option<&ProcessEntry> {
        let idx = handle.slot_index();
        if idx >= MAX_PROCESSES {
            return None;
        }
        self.slots[idx]
            .as_ref()
            .filter(|entry| entry.state.is_live() && entry.handle == handle)
    }

    /// Look up a live process and validate its 64-bit [`Epoch`].
    pub fn get_live(&self, pid: ProcessId, epoch: Epoch) -> Result<&ProcessEntry, IpcError> {
        Ok(self.find_live_checked(pid, epoch)?.1)
    }

    /// Copy read-only snapshots of all live (non-`Destroyed`) processes into
    /// `out`, returning the exact number of snapshots written.
    pub fn snapshot_processes(&self, out: &mut [Option<ProcessSnapshot>]) -> usize {
        let mut written = 0usize;
        for entry in self.slots.iter().flatten() {
            if !entry.state.is_live() {
                continue;
            }
            if written >= out.len() {
                break;
            }
            out[written] = Some(ProcessSnapshot {
                pid: entry.pid,
                epoch: entry.epoch,
                domain: entry.domain,
                state: entry.state,
                priority: entry.priority,
                entry_endpoint: entry.entry_endpoint,
            });
            written += 1;
        }
        written
    }

    /// Write canonical 40-byte [`ProcessSnapshotRecord`] entries for all live
    /// processes into `out` (`OpSelector::QueryProcessTable`), returning the
    /// exact number written.
    pub fn snapshot_abi_records(&self, out: &mut [Option<ProcessSnapshotRecord>]) -> usize {
        let mut written = 0usize;
        for entry in self.slots.iter().flatten() {
            if !entry.state.is_live() {
                continue;
            }
            if written >= out.len() {
                break;
            }
            let snap = ProcessSnapshot {
                pid: entry.pid,
                epoch: entry.epoch,
                domain: entry.domain,
                state: entry.state,
                priority: entry.priority,
                entry_endpoint: entry.entry_endpoint,
            };
            if let Some(rec) = snap.to_abi_record() {
                out[written] = Some(rec);
                written += 1;
            }
        }
        written
    }

    /// Mutably look up a live process and validate its [`Epoch`].
    pub(crate) fn get_live_mut(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<&mut ProcessEntry, IpcError> {
        let (idx, _) = self.find_live_checked(pid, epoch)?;
        self.slots[idx].as_mut().ok_or(IpcError::ProcessNotFound)
    }

    /// Safe split-borrow of two distinct process slots (`a != b`) under
    /// `#![forbid(unsafe_code)]`.
    fn split_two_mut(
        &mut self,
        a: usize,
        b: usize,
    ) -> Result<(&mut ProcessEntry, &mut ProcessEntry), IpcError> {
        if a == b || a >= MAX_PROCESSES || b >= MAX_PROCESSES {
            return Err(IpcError::InvalidStateTransition);
        }
        if a < b {
            let (left, right) = self.slots.split_at_mut(b);
            let first = left[a].as_mut().ok_or(IpcError::ProcessNotFound)?;
            let second = right[0].as_mut().ok_or(IpcError::ProcessNotFound)?;
            Ok((first, second))
        } else {
            let (left, right) = self.slots.split_at_mut(a);
            let second = left[b].as_mut().ok_or(IpcError::ProcessNotFound)?;
            let first = right[0].as_mut().ok_or(IpcError::ProcessNotFound)?;
            Ok((first, second))
        }
    }

    fn find_live_checked(
        &self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<(usize, &ProcessEntry), IpcError> {
        let idx = self.find_live_idx(pid).ok_or(IpcError::ProcessNotFound)?;
        let entry = self.slots[idx].as_ref().ok_or(IpcError::ProcessNotFound)?;
        if entry.epoch != epoch {
            return Err(IpcError::StaleEpoch);
        }
        Ok((idx, entry))
    }

    fn find_slot_by_pid(&self, pid: ProcessId) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| matches!(slot, Some(entry) if entry.pid == pid))
    }

    fn find_live_idx(&self, pid: ProcessId) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| matches!(slot, Some(entry) if entry.pid == pid && entry.state.is_live()))
    }

    #[inline]
    fn slots_raw(&self) -> &[Option<ProcessEntry>; MAX_PROCESSES] {
        &self.slots
    }
}

/// One runnable process slot returned when dequeuing or removing from
/// [`BitmapRunQueue`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RunEntry {
    pub slot: usize,
    pub priority: Priority,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct RunNode {
    priority: Priority,
    prev: Option<u8>,
    next: Option<u8>,
}

/// Deterministic O(1) 64-level bitmap priority run queue (`NUM_PRIORITIES = 64`).
///
/// - Bit `p` of `bitmap` is `1` iff priority level `p` (`0` = highest, `63` = lowest)
///   is non-empty.
/// - Per-priority FIFO queues are intrusive doubly-linked index lists over
///   `nodes[slot]`, indexed directly by process-table slot (`0..MAX_PROCESSES`).
/// - `enqueue`, `dequeue` (`bitmap.trailing_zeros()`), and `remove_slot` are all
///   strictly O(1) with zero floating-point, zero heuristics, and zero allocation.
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
    /// Construct an empty [`BitmapRunQueue`].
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

    /// Number of currently queued runnable processes.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no processes are runnable.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Raw 64-bit active-priority occupancy bitmap (bit `p` = priority `p`).
    #[inline]
    pub const fn bitmap(&self) -> u64 {
        self.bitmap
    }

    /// Highest currently non-empty [`Priority`] in O(1), or `None` if empty.
    #[inline]
    pub const fn highest_priority(&self) -> Option<Priority> {
        if self.bitmap == 0 {
            None
        } else {
            Priority::new(self.bitmap.trailing_zeros() as u8)
        }
    }

    /// Append `slot` to the FIFO tail of `priority` in O(1).
    pub fn enqueue(&mut self, slot: usize, priority: Priority) -> Result<(), IpcError> {
        if slot >= MAX_PROCESSES {
            return Err(IpcError::RunQueueFull);
        }
        if self.nodes[slot].is_some() {
            return Err(IpcError::ProcessAlreadyExists);
        }

        let p = priority.as_index();
        let slot_u8 = slot as u8;
        let prev = self.tail[p];

        self.nodes[slot] = Some(RunNode {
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

    /// Pop the oldest runnable process slot from the highest non-empty priority
    /// level in O(1) via `bitmap.trailing_zeros()`.
    pub fn dequeue(&mut self) -> Option<RunEntry> {
        if self.bitmap == 0 {
            return None;
        }
        let p = self.bitmap.trailing_zeros() as usize;
        let head_idx = self.head[p]? as usize;
        self.remove_slot(head_idx)
    }

    /// Unlink and return the queued entry at `slot` in O(1).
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
            priority: node.priority,
        })
    }

    /// Returns `true` if `slot` is currently queued (O(1)).
    #[inline]
    pub const fn contains_slot(&self, slot: usize) -> bool {
        slot < MAX_PROCESSES && self.nodes[slot].is_some()
    }

    /// Audit every internal bitmap, head/tail, doubly-linked symmetry,
    /// acyclicity, orphan-node, and length invariant of this [`BitmapRunQueue`].
    pub fn verify_invariants(&self) -> Result<(), InvariantError> {
        let mut visited = [false; MAX_PROCESSES];
        let mut traversed = 0usize;

        for p in 0..NUM_PRIORITIES {
            let bit_set = (self.bitmap & (1u64 << p)) != 0;
            let (head_u8, tail_u8) = match (bit_set, self.head[p], self.tail[p]) {
                (false, None, None) => continue,
                (true, Some(h), Some(t)) => (h, t),
                _ => return Err(InvariantError::RunQueueBitmapMismatch(p as u8)),
            };

            let mut cur = head_u8;
            let mut expected_prev: Option<u8> = None;
            loop {
                let idx = cur as usize;
                if idx >= MAX_PROCESSES || visited[idx] {
                    return Err(InvariantError::RunQueueLinkCorrupt(p as u8));
                }
                visited[idx] = true;
                traversed += 1;

                let Some(node) = self.nodes[idx] else {
                    return Err(InvariantError::RunQueueLinkCorrupt(p as u8));
                };
                if node.priority.as_index() != p || node.prev != expected_prev {
                    return Err(InvariantError::RunQueueLinkCorrupt(p as u8));
                }

                match node.next {
                    Some(next_u8) => {
                        expected_prev = Some(cur);
                        cur = next_u8;
                    }
                    None => {
                        if cur != tail_u8 {
                            return Err(InvariantError::RunQueueLinkCorrupt(p as u8));
                        }
                        break;
                    }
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

/// Bounded FIFO queue delivering exact-once [`KernelEvent`] notifications to
/// Sentinel-Core (`SENTINEL §6.3`).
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

/// Integrated fixed-capacity HALOS v0.6.0 kernel runtime owning the live
/// authoritative [`DomainTable`], generational [`ProcessTable`] &
/// [`EndpointTable`], O(1) [`BitmapRunQueue`], overwriting [`AuditRing`], and
/// exact-once Sentinel-Core [`KernelEvent`] queue.
///
/// Always `const`-constructible in `static` kernel `.bss` storage per the
/// zero-alloc `#![no_std]` discipline (`SENTINEL §5.6`). Intentionally
/// non-`Clone` because `CSpace`s and endpoint mailboxes may hold armed linear
/// RAII grants (`QA-004`, `QA-007`).
#[allow(clippy::large_unopt_stack_frames)]
#[derive(Debug)]
pub struct KernelRuntime {
    domains: DomainTable,
    processes: ProcessTable,
    run_queue: BitmapRunQueue,
    endpoints: EndpointTable,
    audit: AuditRing<TraceRecord, KERNEL_AUDIT_CAP>,
    events: KernelEventQueue,
    audit_tick: u64,
}

impl Default for KernelRuntime {
    #[allow(clippy::large_unopt_stack_frames)]
    fn default() -> Self {
        Self::new()
    }
}

impl KernelRuntime {
    /// Construct a fresh [`KernelRuntime`] in a `const` context (suitable for
    /// `static` `.bss` storage with zero `CapSecret` and zero MACs).
    #[allow(clippy::large_unopt_stack_frames)]
    #[inline]
    pub const fn new() -> Self {
        Self::with_initial_domain_epoch(Epoch::INITIAL)
    }

    /// Construct a fresh [`KernelRuntime`] seeded with an explicit starting
    /// 64-bit `DomainTable` epoch (useful for testing `2^32` wraparound immunity).
    #[allow(clippy::large_unopt_stack_frames)]
    #[inline]
    pub const fn with_initial_domain_epoch(initial_epoch: Epoch) -> Self {
        Self {
            domains: DomainTable::with_initial_epoch(initial_epoch),
            processes: ProcessTable::new(),
            run_queue: BitmapRunQueue::new(),
            endpoints: EndpointTable::new(),
            audit: AuditRing::new(),
            events: KernelEventQueue::new(),
            audit_tick: 0,
        }
    }

    /// Borrow the authoritative Ring-0 [`DomainTable`].
    #[inline]
    pub const fn domains(&self) -> &DomainTable {
        &self.domains
    }

    /// Mutably borrow the live Ring-0 [`DomainTable`] (for frame-budget charging/crediting).
    #[inline]
    pub fn domains_mut(&mut self) -> &mut DomainTable {
        &mut self.domains
    }

    /// Borrow the kernel [`ProcessTable`].
    #[inline]
    pub const fn processes(&self) -> &ProcessTable {
        &self.processes
    }

    /// Borrow the kernel O(1) [`BitmapRunQueue`].
    #[inline]
    pub const fn run_queue(&self) -> &BitmapRunQueue {
        &self.run_queue
    }

    /// Borrow the kernel [`EndpointTable`].
    #[inline]
    pub const fn endpoints(&self) -> &EndpointTable {
        &self.endpoints
    }

    /// Borrow the kernel overwriting [`AuditRing`].
    #[inline]
    pub const fn audit(&self) -> &AuditRing<TraceRecord, KERNEL_AUDIT_CAP> {
        &self.audit
    }

    /// Mutably borrow the kernel overwriting [`AuditRing`] (e.g. to drain).
    #[inline]
    pub const fn audit_mut(&mut self) -> &mut AuditRing<TraceRecord, KERNEL_AUDIT_CAP> {
        &mut self.audit
    }

    /// Non-destructively peek at the oldest pending [`KernelEvent`] destined
    /// for Sentinel-Core.
    #[inline]
    pub fn peek_kernel_event(&self) -> Option<&KernelEvent> {
        self.events.peek()
    }

    /// Pop the oldest pending [`KernelEvent`] destined for Sentinel-Core.
    #[inline]
    pub fn pop_kernel_event(&mut self) -> Option<KernelEvent> {
        self.events.pop()
    }

    /// Push a [`KernelEvent`] (e.g. `KernelEvent::SentinelFault` on Core recovery).
    #[inline]
    pub fn push_kernel_event(&mut self, event: KernelEvent) -> Result<(), IpcError> {
        self.events.push(event)
    }

    /// Number of unconsumed [`KernelEvent`] notifications queued for
    /// Sentinel-Core.
    #[inline]
    pub const fn pending_event_count(&self) -> usize {
        self.events.len()
    }

    /// Copy read-only snapshots of all live processes into `out`.
    #[inline]
    pub fn snapshot_processes(&self, out: &mut [Option<ProcessSnapshot>]) -> usize {
        self.processes.snapshot_processes(out)
    }

    /// Copy canonical 40-byte [`ProcessSnapshotRecord`] entries into `out`,
    /// backing `OpSelector::QueryProcessTable`.
    #[inline]
    pub fn snapshot_abi_records(&self, out: &mut [Option<ProcessSnapshotRecord>]) -> usize {
        self.processes.snapshot_abi_records(out)
    }

    /// Borrow a live process's authoritative [`CSpace`] under its current epoch.
    pub fn cspace(&self, pid: ProcessId, epoch: Epoch) -> Result<&CSpace, IpcError> {
        Ok(&self.processes.get_live(pid, epoch)?.cspace)
    }

    /// Mutably borrow a live process's authoritative [`CSpace`] under its
    /// current epoch so the unified kernel PCB shares one `CSpace`.
    pub fn cspace_mut(&mut self, pid: ProcessId, epoch: Epoch) -> Result<&mut CSpace, IpcError> {
        Ok(&mut self.processes.get_live_mut(pid, epoch)?.cspace)
    }

    /// Simultaneously borrow `&DomainTable` and a live process's `&mut CSpace`
    /// plus its `DomainHandle` (for Ring-0 syscall handlers).
    pub fn domains_and_cspace_mut(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<(&DomainTable, DomainHandle, &mut CSpace), IpcError> {
        let entry = self.processes.get_live_mut(pid, epoch)?;
        Ok((&self.domains, entry.domain_handle, &mut entry.cspace))
    }

    /// Simultaneously borrow `&mut DomainTable`, the target process's
    /// `DomainHandle` and `&mut CSpace`, and an optional distinct caller's
    /// `&mut CSpace` for atomic `construct_address_space_with_rehydration`.
    pub fn construct_borrow_mut(
        &mut self,
        target: (ProcessId, Epoch),
        caller: Option<(ProcessId, Epoch)>,
    ) -> Result<(&mut DomainTable, DomainHandle, &mut CSpace, Option<&mut CSpace>), IpcError> {
        let (target_idx, target_domain) = {
            let (idx, entry) = self.processes.find_live_checked(target.0, target.1)?;
            (idx, entry.domain_handle)
        };
        match caller {
            Some((caller_pid, caller_epoch)) => {
                let (caller_idx, _) = self.processes.find_live_checked(caller_pid, caller_epoch)?;
                let (t_proc, c_proc) = self.processes.split_two_mut(target_idx, caller_idx)?;
                Ok((
                    &mut self.domains,
                    target_domain,
                    &mut t_proc.cspace,
                    Some(&mut c_proc.cspace),
                ))
            }
            None => {
                let t_proc = self.processes.slots[target_idx]
                    .as_mut()
                    .ok_or(IpcError::ProcessNotFound)?;
                Ok((&mut self.domains, target_domain, &mut t_proc.cspace, None))
            }
        }
    }

    // ── Domain Hierarchy Management (`HALOS-MEMORY §5.4`, `SENTINEL §3.3`) ───

    /// Create a top-level root failure domain in [`DomainTable`].
    pub fn create_root_domain(
        &mut self,
        id: DomainId,
        policy: DomainPolicy,
    ) -> Result<DomainHandle, IpcError> {
        Ok(self.domains.create_root(id, policy)?)
    }

    /// Derive a monotonically attenuated child failure domain from `parent`.
    pub fn create_child_domain(
        &mut self,
        parent: DomainHandle,
        child_id: DomainId,
        policy: DomainPolicy,
    ) -> Result<DomainHandle, IpcError> {
        Ok(self.domains.create_child(parent, child_id, policy)?)
    }

    /// Atomically revoke `root` and its entire descendant subtree:
    ///
    /// 1. Executes bounded iterative BFS `DomainTable::revoke_subtree` (which
    ///    immediately invalidates in $O(1)$ every capability originated by any
    ///    revoked domain, even those previously delegated into surviving domains!).
    /// 2. Tears down every endpoint owned by any revoked domain, disarming and
    ///    reclaiming all queued [`InFlightCapTransfer`] grants and waking any
    ///    surviving cross-domain waiters.
    /// 3. Destroys every live process belonging to any revoked domain, draining
    ///    all capabilities via `reclaimer` and purging them from `BitmapRunQueue`
    ///    and endpoint wait queues.
    pub fn revoke_domain_subtree<R: CapReclaimer>(
        &mut self,
        root: DomainHandle,
        revoked_out: &mut [Option<DomainHandle>; MAX_DOMAINS],
        reclaimer: &mut R,
    ) -> Result<usize, IpcError> {
        let count = self.domains.revoke_subtree(root, revoked_out)?;

        // First destroy every live process in any revoked domain so cross-domain
        // endpoint eviction never wakes a doomed process onto the run queue.
        for slot_idx in 0..MAX_PROCESSES {
            let doomed = match &self.processes.slots[slot_idx] {
                Some(entry) if entry.state.is_live() => revoked_out[..count]
                    .iter()
                    .flatten()
                    .any(|&rev| rev == entry.domain_handle),
                _ => false,
            };
            if doomed {
                let (pid, epoch) = {
                    let entry = self.processes.slots[slot_idx].as_ref().unwrap();
                    (entry.pid, entry.epoch)
                };
                self.destroy_process(pid, epoch, reclaimer)?;
            }
        }

        // Next close every endpoint owned by any revoked domain, revoke all
        // surviving `LeaseUntilReply` capabilities bound to those endpoints,
        // and wake any surviving cross-domain waiters cleanly.
        let mut closed_eps = [None; crate::endpoint::MAX_ENDPOINTS];
        for rev in revoked_out[..count].iter().flatten() {
            let n_closed = self
                .endpoints
                .collect_open_handles_for_domain(*rev, &mut closed_eps);
            let evicted = self.endpoints.teardown_domain_endpoints(*rev, reclaimer);
            for ep_h in closed_eps[..n_closed].iter().flatten() {
                self.revoke_all_leases_for_endpoint(*ep_h, reclaimer);
            }
            self.wake_evicted_waiters(&evicted);
        }

        self.log_trace(
            trace_event::DOMAIN_REVOKED,
            TraceLevel::Warn,
            &[root.slot() as u64, root.epoch().get(), count as u64],
        );
        Ok(count)
    }

    /// Revoke every `LeaseUntilReply` capability bound to `ep_handle` across
    /// all live processes so closing a reply endpoint prior to reply immediately
    /// invalidates every outstanding lease (`B-1.5`).
    fn revoke_all_leases_for_endpoint<R: CapReclaimer>(
        &mut self,
        ep_handle: EndpointHandle,
        reclaimer: &mut R,
    ) {
        for slot in &mut self.processes.slots {
            if let Some(entry) = slot
                && entry.state.is_live()
            {
                let _ = entry.cspace.revoke_leases_for_endpoint(ep_handle, reclaimer);
            }
        }
    }

    // ── Endpoint Management (`SENTINEL §3.5, §5.2`, `QA-003`, `QA-007`) ──────

    /// Create a strictly domain-scoped IPC endpoint and return its unforgeable
    /// generational [`EndpointHandle`].
    pub fn create_endpoint(
        &mut self,
        id: EndpointId,
        domain: DomainHandle,
        epoch: Epoch,
    ) -> Result<EndpointHandle, IpcError> {
        self.endpoints.create_endpoint(&self.domains, id, domain, epoch)
    }

    /// Create an explicitly cross-domain bridged IPC endpoint and return its
    /// unforgeable generational [`EndpointHandle`].
    pub fn create_bridged_endpoint(
        &mut self,
        id: EndpointId,
        domain: DomainHandle,
        peer_domain: DomainHandle,
        epoch: Epoch,
    ) -> Result<EndpointHandle, IpcError> {
        self.endpoints
            .create_bridged_endpoint(&self.domains, id, domain, peer_domain, epoch)
    }

    /// Resolve a live open [`EndpointId`] to its current generational [`EndpointHandle`].
    #[inline]
    pub fn resolve_endpoint_handle(&self, id: EndpointId) -> Option<EndpointHandle> {
        self.endpoints.resolve_handle(id)
    }

    /// Close an endpoint, disarming/reclaiming all queued [`InFlightCapTransfer`]s,
    /// revoking all outstanding `LeaseUntilReply` capabilities bound to it,
    /// and transitioning all evicted parked waiters back to `Runnable` on
    /// [`BitmapRunQueue`].
    pub fn close_endpoint<R: CapReclaimer>(
        &mut self,
        id: EndpointId,
        reclaimer: &mut R,
    ) -> Result<EvictedWaiters, IpcError> {
        let ep_handle = self.endpoints.open_handle_of(id);
        let evicted = self.endpoints.close_endpoint(id, reclaimer)?;
        if let Some(ep_h) = ep_handle {
            self.revoke_all_leases_for_endpoint(ep_h, reclaimer);
        }
        self.wake_evicted_waiters(&evicted);
        self.log_trace(
            trace_event::ENDPOINT_CLOSED,
            TraceLevel::Info,
            &[id.get(), evicted.len() as u64],
        );
        Ok(evicted)
    }

    /// Close every endpoint belonging to `domain`, disarming/reclaiming all
    /// queued [`InFlightCapTransfer`]s, revoking bound leases, and waking all
    /// evicted parked waiters.
    pub fn teardown_domain_endpoints<R: CapReclaimer>(
        &mut self,
        domain: DomainHandle,
        reclaimer: &mut R,
    ) -> EvictedWaiters {
        let mut closed_eps = [None; crate::endpoint::MAX_ENDPOINTS];
        let n_closed = self
            .endpoints
            .collect_open_handles_for_domain(domain, &mut closed_eps);
        let evicted = self.endpoints.teardown_domain_endpoints(domain, reclaimer);
        for ep_h in closed_eps[..n_closed].iter().flatten() {
            self.revoke_all_leases_for_endpoint(*ep_h, reclaimer);
        }
        self.wake_evicted_waiters(&evicted);
        self.log_trace(
            trace_event::ENDPOINT_CLOSED,
            TraceLevel::Warn,
            &[domain.slot() as u64, evicted.len() as u64],
        );
        evicted
    }

    /// Consume the copy-only [`IpcMessage`] delivered directly when waking a
    /// parked receiver via [`Self::send_message`].
    pub fn take_delivered_message(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<Option<IpcMessage>, IpcError> {
        Ok(self.processes.get_live_mut(pid, epoch)?.delivered_msg.take())
    }

    // ── Normative Lifecycle Operations (`SENTINEL §3.5, §5.2`, `EXEC-MODEL §4`) ──

    /// Reserve `(pid, epoch)` in [`ProcessState::ShellReserved`], enforce
    /// `DomainPolicy.max_processes`, and atomically apply `initial_mutations`
    /// into its [`CSpace`] (`SENTINEL §3.5, §5.2`, `QA-004`).
    ///
    /// Rejects duplicate live PIDs, non-monotonic epoch reuse after teardown,
    /// revoked domains, domain process-quota exhaustion, and any ceiling/slot
    /// violation without mutating state.
    pub fn create_process_shell<R: CapReclaimer>(
        &mut self,
        spec: CreateProcessShellSpec<'_>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<ProcessHandle, IpcError> {
        let CreateProcessShellSpec {
            pid,
            epoch,
            domain,
            caller,
            initial_mutations,
        } = spec;
        let domain_id = self.domains.domain_id_of(domain)?;
        let policy = self.domains.policy_of(domain)?;
        if self.processes.live_count_in_domain(domain) >= policy.max_processes as usize {
            return Err(IpcError::CapacityExceeded);
        }

        let caller_idx = match caller {
            Some((caller_pid, caller_epoch)) => {
                Some(self.processes.find_live_checked(caller_pid, caller_epoch)?.0)
            }
            None => None,
        };

        let target_idx = if let Some(idx) = self.processes.find_slot_by_pid(pid) {
            if let Some(existing) = &self.processes.slots[idx] {
                if existing.state.is_live() {
                    return Err(IpcError::ProcessAlreadyExists);
                }
                if epoch <= existing.epoch {
                    return Err(IpcError::StaleEpoch);
                }
            }
            idx
        } else {
            let mut free_idx = None;
            let mut destroyed_idx = None;
            for (idx, slot) in self.processes.slots.iter().enumerate() {
                match slot {
                    None if free_idx.is_none() => free_idx = Some(idx),
                    Some(entry) if !entry.state.is_live() && destroyed_idx.is_none() => {
                        destroyed_idx = Some(idx);
                    }
                    _ => {}
                }
            }
            free_idx
                .or(destroyed_idx)
                .ok_or(IpcError::ProcessTableFull)?
        };

        let mut cspace = CSpace::new();
        if !initial_mutations.is_empty() {
            let caller_cspace = match caller_idx {
                Some(ci) => self.processes.slots[ci].as_mut().map(|p| &mut p.cspace),
                None => None,
            };
            if let Err(err) = cspace.apply_slot_mutations(
                &self.domains,
                domain,
                initial_mutations,
                caller_cspace,
                resolve_grant,
                reclaimer,
            ) {
                cspace.drain_all(reclaimer);
                return Err(IpcError::Cap(err));
            }
        }

        let handle = self.processes.minter.mint(target_idx as u16, epoch);
        self.processes.slots[target_idx] = Some(ProcessEntry {
            pid,
            handle,
            epoch,
            domain: domain_id,
            domain_handle: domain,
            state: ProcessState::ShellReserved,
            priority: Priority::DEFAULT,
            cspace,
            exec: None,
            resume: None,
            entry_endpoint: None,
            proactive_state0_pending: false,
            delivered_msg: None,
            fault_reported: false,
            last_fault: None,
            exit_code: None,
        });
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

    /// Atomically commit address-space construction (`ShellReserved -> Constructed`),
    /// optionally installing immutable `CapSlot(0)` (`HEAP`), applying atomic
    /// `mutations`, and recording `exec` and `resume`
    /// (`SENTINEL §3.5, §5.2`, `HALOS-MEMORY §6.2`).
    pub fn commit_constructed<R: CapReclaimer>(
        &mut self,
        spec: CommitConstructedSpec<'_>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<(), IpcError> {
        let CommitConstructedSpec {
            pid,
            epoch,
            exec,
            resume,
            heap_region,
            caller,
            mutations,
        } = spec;
        if !exec_matches_resume(exec, resume) {
            return Err(IpcError::ExecModelMismatch);
        }

        let (idx, target_domain, heap_already_present) = {
            let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
            if entry.state != ProcessState::ShellReserved {
                return Err(IpcError::InvalidStateTransition);
            }
            (
                idx,
                entry.domain_handle,
                entry.cspace.get_raw(CAP_SLOT_HEAP).is_ok(),
            )
        };

        if !self.domains.is_live(target_domain) {
            return Err(IpcError::Cap(CapError::DomainRevoked));
        }
        if heap_region.is_some() && heap_already_present {
            return Err(IpcError::Cap(CapError::SlotOccupied));
        }

        // Apply slot mutations atomically first (if they fail, CSpace is 100% untouched).
        if !mutations.is_empty() {
            match caller {
                Some((caller_pid, caller_epoch)) => {
                    let (caller_idx, _) =
                        self.processes.find_live_checked(caller_pid, caller_epoch)?;
                    let (target, caller_proc) = self.processes.split_two_mut(idx, caller_idx)?;
                    target.cspace.apply_slot_mutations(
                        &self.domains,
                        target_domain,
                        mutations,
                        Some(&mut caller_proc.cspace),
                        resolve_grant,
                        reclaimer,
                    )?;
                }
                None => {
                    let target = self.processes.slots[idx]
                        .as_mut()
                        .ok_or(IpcError::ProcessNotFound)?;
                    target.cspace.apply_slot_mutations(
                        &self.domains,
                        target_domain,
                        mutations,
                        None,
                        resolve_grant,
                        reclaimer,
                    )?;
                }
            }
        }

        // Install mandatory immutable CapSlot(0) HEAP grant if supplied.
        if let Some(region) = heap_region {
            let target = self.processes.slots[idx]
                .as_mut()
                .ok_or(IpcError::ProcessNotFound)?;
            target.cspace.install_self_heap(
                &self.domains,
                target_domain,
                target_domain,
                pid,
                region,
                epoch,
            )?;
        }

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.exec = Some(exec);
            entry_mut.resume = Some(resume);
            entry_mut.state = ProcessState::Constructed;
        }

        self.log_trace(
            trace_event::PROCESS_CONSTRUCTED,
            TraceLevel::Info,
            &[pid.get(), epoch.get(), mutations.len() as u64],
        );
        Ok(())
    }

    /// Atomically apply [`SlotMutation`]s to a live process's [`CSpace`]
    /// (`OpSelector::RebindCapabilities`; `SENTINEL §3.5`, `HALOS-MEMORY §5.3`).
    ///
    /// Preserves `CapSlot(0)` (`HEAP`) and every untouched slot at its exact
    /// index; unconditionally rejects mutating Slot 0 with
    /// `CapError::HeapSlotImmutable` (`SyscallStatus::PermissionDenied`);
    /// rolls back 100% atomically on any failure.
    pub fn rebind_capabilities<R: CapReclaimer>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        caller: Option<(ProcessId, Epoch)>,
        mutations: &[SlotMutation],
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<usize, IpcError> {
        let (idx, target_domain) = {
            let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
            if matches!(entry.state, ProcessState::Faulted | ProcessState::Exited) {
                return Err(IpcError::InvalidStateTransition);
            }
            (idx, entry.domain_handle)
        };

        let mutated = match caller {
            Some((caller_pid, caller_epoch)) => {
                let (caller_idx, _) =
                    self.processes.find_live_checked(caller_pid, caller_epoch)?;
                let (target, caller_proc) = self.processes.split_two_mut(idx, caller_idx)?;
                target.cspace.apply_slot_mutations(
                    &self.domains,
                    target_domain,
                    mutations,
                    Some(&mut caller_proc.cspace),
                    resolve_grant,
                    reclaimer,
                )?
            }
            None => {
                let target = self.processes.slots[idx]
                    .as_mut()
                    .ok_or(IpcError::ProcessNotFound)?;
                target.cspace.apply_slot_mutations(
                    &self.domains,
                    target_domain,
                    mutations,
                    None,
                    resolve_grant,
                    reclaimer,
                )?
            }
        };

        self.log_trace(
            trace_event::CAPABILITIES_REBOUND,
            TraceLevel::Info,
            &[pid.get(), epoch.get(), mutated as u64],
        );
        Ok(mutated)
    }

    /// Activate a `Constructed` process preserving its current [`Priority`],
    /// enqueuing one unconditional proactive state-0 poll for stackless arms
    /// (`EXEC-MODEL §4.3`).
    pub fn activate_process(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        entry_endpoint: EndpointId,
    ) -> Result<(), IpcError> {
        self.activate_inner(pid, epoch, entry_endpoint, None)
    }

    /// Validate `Constructed`, assign `priority`, store `entry_endpoint`,
    /// transition to `Runnable` on [`BitmapRunQueue`] in O(1), and for
    /// stackless arms unconditionally enqueue one proactive state-0 poll.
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
        let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
        if entry.state != ProcessState::Constructed {
            return Err(IpcError::InvalidStateTransition);
        }
        let is_stackless = matches!(entry.exec, Some(ExecModel::Stackless { .. }));
        let priority = override_priority.unwrap_or(entry.priority);

        self.run_queue.enqueue(idx, priority)?;

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.priority = priority;
            entry_mut.entry_endpoint = Some(entry_endpoint);
            entry_mut.proactive_state0_pending = is_stackless;
            entry_mut.state = ProcessState::Runnable;
        }

        self.log_trace(
            trace_event::PROCESS_ACTIVATED,
            TraceLevel::Info,
            &[pid.get(), epoch.get(), entry_endpoint.get(), is_stackless as u64],
        );
        Ok(())
    }

    /// Update a live process's scheduler [`Priority`].
    pub fn set_priority(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        priority: Priority,
    ) -> Result<(), IpcError> {
        let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
        if matches!(entry.state, ProcessState::Faulted | ProcessState::Exited) {
            return Err(IpcError::InvalidStateTransition);
        }
        let (state, prev_priority) = (entry.state, entry.priority);

        if prev_priority == priority {
            return Ok(());
        }

        match state {
            ProcessState::Runnable => {
                self.run_queue.remove_slot(idx);
                self.run_queue.enqueue(idx, priority)?;
            }
            ProcessState::ParkedOnEndpoint(_) => {
                self.endpoints.set_waiter_priority(pid, priority);
            }
            _ => {}
        }

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.priority = priority;
        }
        self.log_trace(
            trace_event::PROCESS_PRIORITY_CHANGED,
            TraceLevel::Trace,
            &[
                pid.get(),
                epoch.get(),
                prev_priority.as_u8() as u64,
                priority.as_u8() as u64,
            ],
        );
        Ok(())
    }

    /// Pop the highest-priority (lowest [`Priority`] level, strict per-level
    /// FIFO) runnable process in O(1), transitioning `Runnable -> Running` and
    /// returning `(pid, epoch, ResumeContext, is_proactive_state0)`.
    pub fn dispatch_next(&mut self) -> Option<(ProcessId, Epoch, ResumeContext, bool)> {
        let run_entry = self.run_queue.dequeue()?;
        let (pid, epoch, resume, is_proactive_state0) = {
            let proc_mut = self.processes.slots[run_entry.slot].as_mut()?;
            if proc_mut.state != ProcessState::Runnable {
                return None;
            }
            let resume = proc_mut.resume?;
            let is_proactive_state0 = proc_mut.proactive_state0_pending;
            proc_mut.proactive_state0_pending = false;
            proc_mut.state = ProcessState::Running;
            (proc_mut.pid, proc_mut.epoch, resume, is_proactive_state0)
        };

        self.log_trace(
            trace_event::PROCESS_DISPATCHED,
            TraceLevel::Trace,
            &[
                pid.get(),
                epoch.get(),
                is_proactive_state0 as u64,
                run_entry.priority.as_u8() as u64,
            ],
        );
        Some((pid, epoch, resume, is_proactive_state0))
    }

    /// Cooperatively yield a `Running` process back to the FIFO tail of its
    /// priority queue in O(1) (`OpSelector::Yield`).
    pub fn yield_running(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        self.requeue_from_state(
            pid,
            epoch,
            ProcessState::Running,
            trace_event::PROCESS_YIELDED,
            TraceLevel::Trace,
        )
    }

    /// Cooperatively park a `Running` stackless process in
    /// [`ProcessState::QuiescentAwait`] (`OpSelector::PollPark`;
    /// `SENTINEL-SPEC v0.6.0` Table 5.2c/5.2d).
    ///
    /// Rejects stackful processes with `IpcError::InvalidStateTransition`
    /// (`SyscallStatus::InvalidState`).
    pub fn poll_park(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
        if entry.state != ProcessState::Running {
            return Err(IpcError::InvalidStateTransition);
        }
        if !matches!(entry.exec, Some(ExecModel::Stackless { .. })) {
            return Err(IpcError::InvalidStateTransition);
        }
        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.state = ProcessState::QuiescentAwait;
        }
        self.log_trace(
            trace_event::PROCESS_QUIESCENT,
            TraceLevel::Trace,
            &[pid.get(), epoch.get()],
        );
        Ok(())
    }

    /// Wake a `QuiescentAwait` stackless process back onto [`BitmapRunQueue`]
    /// in O(1) (e.g., when a watched endpoint becomes readable).
    pub fn resume_quiescent(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        self.requeue_from_state(
            pid,
            epoch,
            ProcessState::QuiescentAwait,
            trace_event::PROCESS_RESUMED,
            TraceLevel::Trace,
        )
    }

    /// Suspend a `Running`, `Runnable`, `QuiescentAwait`, or `ParkedOnEndpoint`
    /// process (`OpSelector::SuspendProcess`).
    pub fn suspend_process(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
        let prev_state = entry.state;

        match prev_state {
            ProcessState::Running | ProcessState::QuiescentAwait => {}
            ProcessState::Runnable => {
                self.run_queue.remove_slot(idx);
            }
            ProcessState::ParkedOnEndpoint(_) => {
                self.endpoints.remove_waiter_by_pid(pid);
            }
            _ => return Err(IpcError::InvalidStateTransition),
        }

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.state = ProcessState::Suspended;
        }
        self.log_trace(
            trace_event::PROCESS_SUSPENDED,
            TraceLevel::Info,
            &[pid.get(), epoch.get()],
        );
        Ok(())
    }

    /// Resume a `Suspended` process back onto the FIFO tail of its priority
    /// queue in [`BitmapRunQueue`] in O(1).
    pub fn resume_suspended(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        self.requeue_from_state(
            pid,
            epoch,
            ProcessState::Suspended,
            trace_event::PROCESS_RESUMED,
            TraceLevel::Info,
        )
    }

    /// Execute `OpSelector::EndpointRecv` on behalf of a currently `Running`
    /// process, popping any queued message (and installing any staged
    /// [`InFlightCapTransfer`] per `QA-007`) or parking in the endpoint wait queue.
    pub fn park_on_recv<R: CapReclaimer>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        slot: CapSlot,
        mode: RecvMode,
        reclaimer: &mut R,
    ) -> Result<RecvOutcome, IpcError> {
        let (idx, _) = self.processes.find_live_checked(pid, epoch)?;
        let outcome_with_ep = {
            let proc_mut = self.processes.slots[idx]
                .as_mut()
                .ok_or(IpcError::ProcessNotFound)?;
            if proc_mut.state != ProcessState::Running {
                return Err(IpcError::InvalidStateTransition);
            }
            let caller = IpcCaller {
                cspace: &mut proc_mut.cspace,
                domain_id: proc_mut.domain,
                domain_handle: proc_mut.domain_handle,
                pid,
                epoch,
                priority: proc_mut.priority,
            };
            self.endpoints
                .recv_with_endpoint(&self.domains, caller, slot, mode, reclaimer)?
        };

        let (ep_id, outcome) = outcome_with_ep;
        match outcome {
            RecvOutcome::Parked => {
                if let Some(proc_mut) = &mut self.processes.slots[idx] {
                    proc_mut.state = ProcessState::ParkedOnEndpoint(ep_id);
                }
                self.log_trace(
                    trace_event::PROCESS_PARKED,
                    TraceLevel::Trace,
                    &[pid.get(), epoch.get(), ep_id.get()],
                );
            }
            RecvOutcome::Message(msg) => {
                self.log_trace(
                    trace_event::MESSAGE_RECEIVED,
                    TraceLevel::Trace,
                    &[pid.get(), epoch.get(), ep_id.get(), msg.tag() as u64],
                );
            }
            RecvOutcome::WouldBlock => {}
        }

        Ok(outcome)
    }

    /// Execute a MAC-free capability-validated copy-only `OpSelector::EndpointSend`
    /// with optional [`CapTransfer`] (`Copy`, `Move`, or `LeaseUntilReply`) on
    /// behalf of a currently `Running` sender (`SENTINEL §3.5, §5.2`, `QA-007`).
    ///
    /// - **Rendezvous (`DeliveredToWaiter`):** Inspects the highest-priority
    ///   (FIFO tie-break) waiter in place and runs [`transfer_cap`] BEFORE
    ///   popping the waiter, so any error (`DomainCeilingExceeded`,
    ///   `SlotOccupied`, `RightsEscalation`, `LeaseCannotDelegate`, etc.)
    ///   leaves sender, waiter, and wait queue 100% untouched.
    /// - **Queued (`Enqueued`):** Checks mailbox capacity BEFORE staging
    ///   [`InFlightCapTransfer`] with upfront `expected_dst_domain` ceiling
    ///   validation (`QA-007`).
    /// - **Automatic `LeaseUntilReply` Revocation (`SENTINEL §3.5`):** On any
    ///   successful send targeting `ep_handle`, atomically revokes every
    ///   `LeaseUntilReply` capability in the sender's `CSpace` bound to
    ///   `ep_handle` before returning!
    pub fn send_message<R: CapReclaimer>(
        &mut self,
        sender_pid: ProcessId,
        sender_epoch: Epoch,
        req: SendRequest<'_>,
        reclaimer: &mut R,
    ) -> Result<SendOutcome, IpcError> {
        let SendRequest {
            slot,
            tag,
            payload,
            cap_transfer,
        } = req;
        let (sender_idx, sender_domain_id, sender_domain_handle, ep_idx, ep_handle, ep_id, expected_dst_domain) = {
            let (sender_idx, sender_ref) =
                self.processes.find_live_checked(sender_pid, sender_epoch)?;
            if sender_ref.state != ProcessState::Running {
                return Err(IpcError::InvalidStateTransition);
            }
            let (ep_idx, ep_handle, ep_id, expected_dst_domain) = self
                .endpoints
                .validate_endpoint_cap(
                    &self.domains,
                    &sender_ref.cspace,
                    sender_ref.domain_handle,
                    slot,
                    EpRights::Send,
                )?;
            (
                sender_idx,
                sender_ref.domain,
                sender_ref.domain_handle,
                ep_idx,
                ep_handle,
                ep_id,
                expected_dst_domain,
            )
        };

        let mut msg = IpcMessage::new(
            sender_pid,
            sender_domain_id,
            sender_epoch,
            tag,
            payload,
        )?;

        // Case 1: Direct rendezvous with a parked waiter (`QA-007` rule 2).
        if let Some((waiter_q_idx, waiter)) = self.endpoints.peek_best_waiter(ep_id) {
            let waiter_proc_idx = self
                .processes
                .find_live_idx(waiter.pid)
                .ok_or(IpcError::ProcessNotFound)?;

            if let Some(xfer) = cap_transfer {
                let is_lease = matches!(xfer.mode, CapTransferMode::LeaseUntilReply { .. });
                let (sender_proc, waiter_proc) =
                    self.processes.split_two_mut(sender_idx, waiter_proc_idx)?;
                let installed_slot = transfer_cap(
                    &mut sender_proc.cspace,
                    &mut waiter_proc.cspace,
                    &self.domains,
                    waiter_proc.domain_handle,
                    xfer,
                    reclaimer,
                )?;
                msg = msg.with_attached_cap(installed_slot, is_lease);
            }

            // Now commit the waiter pop, wake the waiter, and auto-revoke sender leases.
            let _ = self.endpoints.take_waiter_at(ep_idx, waiter_q_idx);
            if let Some(waiter_mut) = &mut self.processes.slots[waiter_proc_idx]
                && waiter_mut.epoch == waiter.epoch
            {
                let priority = waiter_mut.priority;
                waiter_mut.state = ProcessState::Runnable;
                waiter_mut.delivered_msg = Some(msg);
                let res = self.run_queue.enqueue(waiter_proc_idx, priority);
                assert!(res.is_ok(), "woken waiter slot must not already be queued");
            }
            if let Some(sender_mut) = &mut self.processes.slots[sender_idx] {
                sender_mut
                    .cspace
                    .revoke_leases_for_endpoint(ep_handle, reclaimer);
            }

            self.log_trace(
                trace_event::PROCESS_WOKEN,
                TraceLevel::Trace,
                &[
                    sender_pid.get(),
                    waiter.pid.get(),
                    waiter.epoch.get(),
                    tag as u64,
                ],
            );
            return Ok(SendOutcome::DeliveredToWaiter {
                woken_pid: waiter.pid,
                woken_epoch: waiter.epoch,
                msg,
            });
        }

        // Case 2: No waiter parked — verify mailbox capacity BEFORE staging CapTransfer (`QA-007`).
        if self.endpoints.is_mailbox_full_at(ep_idx)? {
            return Err(IpcError::MailboxFull);
        }

        let staged_xfer = match cap_transfer {
            Some(xfer) => {
                let sender_mut = self.processes.slots[sender_idx]
                    .as_mut()
                    .ok_or(IpcError::ProcessNotFound)?;
                Some(InFlightCapTransfer::stage(
                    &mut sender_mut.cspace,
                    &self.domains,
                    Some(expected_dst_domain),
                    xfer,
                    reclaimer,
                )?)
            }
            None => None,
        };

        let _ = sender_domain_handle; // already validated above
        let queued_len = self
            .endpoints
            .enqueue_at(ep_idx, msg, staged_xfer, reclaimer)?;

        if let Some(sender_mut) = &mut self.processes.slots[sender_idx] {
            sender_mut
                .cspace
                .revoke_leases_for_endpoint(ep_handle, reclaimer);
        }

        self.log_trace(
            trace_event::MESSAGE_ENQUEUED,
            TraceLevel::Trace,
            &[
                sender_pid.get(),
                sender_epoch.get(),
                tag as u64,
                queued_len as u64,
            ],
        );
        Ok(SendOutcome::Enqueued { queued_len })
    }

    /// Report a hardware, watchdog, IOMMU, or capability fault for
    /// `(pid, epoch)` (`SENTINEL §3.5, §5.6, §6.3`).
    ///
    /// Immediately purges the offending process from BOTH [`BitmapRunQueue`]
    /// and any [`EndpointTable`] wait queue, drains its [`CSpace`] via
    /// `reclaimer` (auto-revoking every `LeaseUntilReply` and reclaiming every
    /// armed linear grant immediately!), marks it [`ProcessState::Faulted`]
    /// while preserving metadata for inspection, and enqueues an exact-once
    /// [`KernelEvent::Fault`] for Sentinel-Core.
    pub fn report_fault<R: CapReclaimer>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        fault_kind: FaultKind,
        ip: u64,
        timestamp: u64,
        reclaimer: &mut R,
    ) -> Result<FaultNotification, IpcError> {
        let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
        if entry.state == ProcessState::Faulted || entry.fault_reported {
            return Err(IpcError::AlreadyFaulted);
        }
        if entry.state == ProcessState::Exited {
            return Err(IpcError::InvalidStateTransition);
        }

        // Unconditionally isolate and drain capabilities BEFORE pushing to the
        // Sentinel-Core event queue (SENTINEL §6.3): even if the event queue is
        // full, zero further instructions or hardware/leased grants survive.
        self.run_queue.remove_slot(idx);
        self.endpoints.remove_waiter_by_pid(pid);

        let notif = FaultNotification {
            pid,
            epoch,
            fault: fault_kind,
            instruction_pointer: ip,
            timestamp,
        };

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.cspace.drain_all(reclaimer);
            entry_mut.state = ProcessState::Faulted;
            entry_mut.proactive_state0_pending = false;
            entry_mut.delivered_msg = None;
            entry_mut.fault_reported = true;
            entry_mut.last_fault = Some(notif);
        }

        self.audit.push(TraceRecord::new(
            trace_event::PROCESS_FAULTED,
            TraceLevel::Error,
            timestamp,
            &[pid.get(), epoch.get(), fault_kind as u64, ip],
        ));

        self.events.push(KernelEvent::Fault(notif))?;
        Ok(notif)
    }

    /// Cleanly exit `(pid, epoch)` (`OpSelector::ProcessExit`), purging it from
    /// scheduler queues, draining its [`CSpace`] via `reclaimer` (revoking all
    /// `LeaseUntilReply` and linear grants), transitioning to
    /// [`ProcessState::Exited`], and enqueuing [`KernelEvent::ProcessExited`].
    pub fn exit_process<R: CapReclaimer>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        exit_code: i32,
        reclaimer: &mut R,
    ) -> Result<ProcessExit, IpcError> {
        let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
        if matches!(
            entry.state,
            ProcessState::Faulted | ProcessState::Exited | ProcessState::Destroyed
        ) {
            return Err(IpcError::InvalidStateTransition);
        }

        self.run_queue.remove_slot(idx);
        self.endpoints.remove_waiter_by_pid(pid);

        let exit_ev = ProcessExit {
            pid,
            epoch,
            exit_code,
        };

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.cspace.drain_all(reclaimer);
            entry_mut.state = ProcessState::Exited;
            entry_mut.proactive_state0_pending = false;
            entry_mut.delivered_msg = None;
            entry_mut.exit_code = Some(exit_code);
        }

        self.log_trace(
            trace_event::PROCESS_EXITED,
            TraceLevel::Info,
            &[pid.get(), epoch.get(), exit_code as u64],
        );

        self.events.push(KernelEvent::ProcessExited(exit_ev))?;
        Ok(exit_ev)
    }

    /// Tear down `(pid, epoch)`: immediately removes it from [`BitmapRunQueue`]
    /// (O(1)) and any [`EndpointTable`] wait queue, drains its [`CSpace`] via
    /// `reclaimer`, and marks it [`ProcessState::Destroyed`] (preserving its
    /// epoch watermark so only a strictly newer epoch may reuse `pid`).
    pub fn destroy_process<R: CapReclaimer>(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        reclaimer: &mut R,
    ) -> Result<(), IpcError> {
        let (idx, _) = self.processes.find_live_checked(pid, epoch)?;

        self.run_queue.remove_slot(idx);
        self.endpoints.remove_waiter_by_pid(pid);

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.cspace.drain_all(reclaimer);
            entry_mut.exec = None;
            entry_mut.resume = None;
            entry_mut.entry_endpoint = None;
            entry_mut.priority = Priority::DEFAULT;
            entry_mut.proactive_state0_pending = false;
            entry_mut.delivered_msg = None;
            entry_mut.fault_reported = false;
            entry_mut.last_fault = None;
            entry_mut.exit_code = None;
            entry_mut.state = ProcessState::Destroyed;
        }
        self.processes.live_count -= 1;

        self.log_trace(
            trace_event::PROCESS_DESTROYED,
            TraceLevel::Info,
            &[pid.get(), epoch.get()],
        );
        Ok(())
    }

    /// Deterministically drain every live process `CSpace` and close every open
    /// endpoint mailbox via `reclaimer` so dropping [`KernelRuntime`] in tests
    /// or clean shutdown never panics on an armed linear grant (`QA-004`).
    pub fn drain_all_for_teardown<R: CapReclaimer>(&mut self, reclaimer: &mut R) {
        for idx in 0..MAX_PROCESSES {
            let live = match &self.processes.slots[idx] {
                Some(entry) if entry.state.is_live() => Some((entry.pid, entry.epoch)),
                _ => None,
            };
            if let Some((pid, epoch)) = live {
                let _ = self.destroy_process(pid, epoch, reclaimer);
            }
        }
        for idx in 0..MAX_ENDPOINTS {
            let open_id = match &self.endpoints.endpoints_raw()[idx] {
                Some(ep) if ep.open => Some(ep.id),
                _ => None,
            };
            if let Some(ep_id) = open_id {
                let _ = self.close_endpoint(ep_id, reclaimer);
            }
        }
    }

    // ── Bidirectional Cross-Table Invariant Auditor ──────────────────────────

    /// Verify every structural, generational-handle, domain-liveness, and
    /// bidirectional bijection invariant across `DomainTable`, `ProcessTable`,
    /// `EndpointTable`, `BitmapRunQueue`, `KernelEventQueue`, and `AuditRing`.
    pub fn verify_invariants(&self) -> Result<(), InvariantError> {
        // 1. AuditRing, KernelEventQueue, and BitmapRunQueue internal structure.
        if !self.audit.is_structurally_valid() {
            return Err(InvariantError::AuditRingCorrupt);
        }
        if !self.events.is_structurally_valid() {
            return Err(InvariantError::EventQueueCorrupt);
        }
        self.run_queue.verify_invariants()?;

        // 2. EndpointTable uniqueness, handle/domain integrity, & closed cleanliness.
        let ep_slots = self.endpoints.endpoints_raw();
        for (i, slot_i) in ep_slots.iter().enumerate() {
            let Some(ep_i) = slot_i else {
                continue;
            };
            for slot_j in ep_slots.iter().skip(i + 1) {
                if let Some(ep_j) = slot_j
                    && ep_i.id == ep_j.id
                {
                    return Err(InvariantError::DuplicateEndpointId(ep_i.id));
                }
            }
            if ep_i.open {
                if ep_i.handle.slot_index() != i || ep_i.handle.epoch() != ep_i.epoch {
                    return Err(InvariantError::EndpointHandleMismatch(ep_i.id));
                }
                if !self.domains.is_live(ep_i.domain_handle) {
                    return Err(InvariantError::EndpointDomainNotLive(ep_i.id));
                }
            } else if !ep_i.is_mailbox_empty() || ep_i.waiter_count() != 0 {
                return Err(InvariantError::ClosedEndpointHasMessages(ep_i.id));
            }
            if !ep_i.is_mailbox_empty() && ep_i.waiter_count() > 0 {
                return Err(InvariantError::MailboxNonEmptyWithWaiters(ep_i.id));
            }
        }

        // 3. ProcessTable uniqueness, handle/domain integrity, live count, & metadata.
        let proc_slots = self.processes.slots_raw();
        let mut live_counted = 0usize;
        let mut parked_processes = 0usize;
        let mut runnable_processes = 0usize;

        for (i, slot_i) in proc_slots.iter().enumerate() {
            let Some(p_i) = slot_i else {
                continue;
            };
            if !p_i.state.is_live() {
                if !p_i.cspace.is_empty() {
                    return Err(InvariantError::InactiveProcessHasCaps(p_i.pid));
                }
                continue;
            }
            live_counted += 1;

            if p_i.handle.slot_index() != i || p_i.handle.epoch() != p_i.epoch {
                return Err(InvariantError::ProcessHandleMismatch(p_i.pid));
            }
            if !self.domains.is_live(p_i.domain_handle) {
                return Err(InvariantError::ProcessDomainNotLive(p_i.pid));
            }

            for slot_j in proc_slots.iter().skip(i + 1) {
                if let Some(p_j) = slot_j
                    && p_j.state.is_live()
                    && p_i.pid == p_j.pid
                {
                    return Err(InvariantError::DuplicateLivePid(p_i.pid));
                }
            }

            match p_i.state {
                ProcessState::ShellReserved => {
                    if p_i.exec.is_some() || p_i.resume.is_some() {
                        return Err(InvariantError::InvalidProcessMetadata(p_i.pid));
                    }
                }
                ProcessState::QuiescentAwait => match (p_i.exec, p_i.resume) {
                    (Some(ExecModel::Stackless { .. }), Some(ResumeContext::Stackless { .. })) => {}
                    _ => return Err(InvariantError::InvalidProcessMetadata(p_i.pid)),
                },
                ProcessState::Constructed
                | ProcessState::Runnable
                | ProcessState::Running
                | ProcessState::ParkedOnEndpoint(_)
                | ProcessState::Suspended => match (p_i.exec, p_i.resume) {
                    (Some(exec), Some(resume)) if exec_matches_resume(exec, resume) => {}
                    _ => return Err(InvariantError::InvalidProcessMetadata(p_i.pid)),
                },
                ProcessState::Faulted => {
                    if !p_i.fault_reported || p_i.last_fault.is_none() {
                        return Err(InvariantError::FaultedProcessMissingRecord(p_i.pid));
                    }
                    if !p_i.cspace.is_empty() {
                        return Err(InvariantError::InactiveProcessHasCaps(p_i.pid));
                    }
                }
                ProcessState::Exited => {
                    if p_i.exit_code.is_none() {
                        return Err(InvariantError::InvalidProcessMetadata(p_i.pid));
                    }
                    if !p_i.cspace.is_empty() {
                        return Err(InvariantError::InactiveProcessHasCaps(p_i.pid));
                    }
                }
                ProcessState::Destroyed => {}
            }

            if matches!(p_i.state, ProcessState::ParkedOnEndpoint(_)) {
                parked_processes += 1;
            }
            if p_i.state == ProcessState::Runnable {
                runnable_processes += 1;
            }
        }

        if live_counted != self.processes.live_count() {
            return Err(InvariantError::LiveProcessCountDrift);
        }

        // 4. Endpoint waiter bijection: every active waiter <-> ParkedOnEndpoint(ep).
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

            let proc_entry = self
                .processes
                .get(w.pid)
                .ok_or(InvariantError::WaiterProcessMissing(w.pid))?;
            if proc_entry.epoch != w.epoch {
                return Err(InvariantError::WaiterEpochMismatch(w.pid));
            }
            if proc_entry.state != ProcessState::ParkedOnEndpoint(w.endpoint) {
                return Err(InvariantError::WaiterStateMismatch(w.pid));
            }
            if proc_entry.priority != w.priority {
                return Err(InvariantError::WaiterPriorityMismatch(w.pid));
            }
        }

        if active_waiters != self.endpoints.active_waiter_count() {
            return Err(InvariantError::WaiterCountDrift);
        }

        for ep in ep_slots.iter().flatten() {
            let actual = waiter_slots
                .iter()
                .flatten()
                .filter(|w| w.endpoint == ep.id)
                .count();
            if actual != ep.waiter_count() {
                return Err(InvariantError::EndpointWaiterCountDrift(ep.id));
            }
        }

        for p in proc_slots.iter().flatten() {
            if let ProcessState::ParkedOnEndpoint(ep) = p.state {
                let matches = waiter_slots
                    .iter()
                    .flatten()
                    .filter(|w| {
                        w.pid == p.pid
                            && w.endpoint == ep
                            && w.epoch == p.epoch
                            && w.priority == p.priority
                    })
                    .count();
                if matches != 1 {
                    return Err(InvariantError::ParkedProcessMissingFromWaitQueue(p.pid));
                }
            }
        }
        if parked_processes != active_waiters {
            return Err(InvariantError::WaiterCountDrift);
        }

        // 5. BitmapRunQueue bijection: every queued node[slot] <-> live Runnable
        //    ProcessTable[slot] with matching priority.
        let rq_nodes = self.run_queue.nodes_raw();
        let mut active_rq = 0usize;
        for (slot_idx, node_slot) in rq_nodes.iter().enumerate() {
            let Some(node) = node_slot else {
                continue;
            };
            active_rq += 1;

            let proc_entry = proc_slots[slot_idx]
                .as_ref()
                .filter(|p| p.state.is_live())
                .ok_or(InvariantError::RunQueueSlotMissing(slot_idx))?;
            if proc_entry.state != ProcessState::Runnable {
                return Err(InvariantError::RunQueueStateMismatch(proc_entry.pid));
            }
            if proc_entry.priority != node.priority {
                return Err(InvariantError::RunQueuePriorityMismatch(proc_entry.pid));
            }
        }

        if active_rq != self.run_queue.len() {
            return Err(InvariantError::RunQueueCountDrift);
        }

        for (slot_idx, proc_slot) in proc_slots.iter().enumerate() {
            let Some(p) = proc_slot else {
                continue;
            };
            if p.state == ProcessState::Runnable {
                let matched = matches!(
                    rq_nodes[slot_idx],
                    Some(node) if node.priority == p.priority
                );
                if !matched {
                    return Err(InvariantError::RunnableProcessMissingFromRunQueue(p.pid));
                }
            }
        }
        if runnable_processes != active_rq {
            return Err(InvariantError::RunQueueCountDrift);
        }

        Ok(())
    }

    // ── Internal Helpers ─────────────────────────────────────────────────────

    fn requeue_from_state(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        expected: ProcessState,
        event_id: u32,
        level: TraceLevel,
    ) -> Result<(), IpcError> {
        let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
        if entry.state != expected {
            return Err(IpcError::InvalidStateTransition);
        }
        let priority = entry.priority;
        self.run_queue.enqueue(idx, priority)?;
        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.state = ProcessState::Runnable;
        }
        self.log_trace(event_id, level, &[pid.get(), epoch.get()]);
        Ok(())
    }

    fn wake_evicted_waiters(&mut self, evicted: &EvictedWaiters) {
        for (pid, epoch) in evicted.iter() {
            if let Some(idx) = self.processes.find_live_idx(pid)
                && let Some(entry_mut) = &mut self.processes.slots[idx]
                && entry_mut.epoch == epoch
                && matches!(entry_mut.state, ProcessState::ParkedOnEndpoint(_))
            {
                let priority = entry_mut.priority;
                entry_mut.state = ProcessState::Runnable;
                let res = self.run_queue.enqueue(idx, priority);
                assert!(res.is_ok(), "evicted waiter slot must not already be queued");
            }
        }
    }

    fn log_trace(&mut self, event_id: u32, level: TraceLevel, args: &[u64]) {
        self.audit_tick = self.audit_tick.wrapping_add(1);
        self.audit
            .push(TraceRecord::new(event_id, level, self.audit_tick, args));
    }
}

#[inline]
const fn exec_matches_resume(exec: ExecModel, resume: ResumeContext) -> bool {
    matches!(
        (exec, resume),
        (ExecModel::Stackless { .. }, ResumeContext::Stackless { .. })
            | (ExecModel::Stackful { .. }, ResumeContext::Stackful { .. })
    )
}
