//! Kernel `ProcessTable`, deterministic O(1) `BitmapRunQueue` scheduler,
//! stackless proactive state-0 poll driver, exact-once `KernelEvent` queue,
//! and bidirectional cross-table invariant auditor.
//!
//! Implements `EXEC-MODEL-SPEC v0.5.0 §4.2–§4.4` and `SENTINEL-SPEC v0.5.0
//! §5.3, §6.2–§6.3`.

use halos_abi::privileged::MAX_INSTALL_ENDPOINTS;
use halos_abi::{
    CapSlot, Capability, DomainId, EndpointId, Epoch, ExecModel, FaultKind, FaultNotification,
    KernelEvent, ProcessId, RecvMode, ResumeContext, TraceLevel, TraceRecord,
};
use halos_cap::{CSpace, CSpaceEntry, CSpaceKind, CapAuthority, CapError, CapSecret};

use crate::audit::AuditRing;
use crate::endpoint::{
    EndpointTable, EvictedWaiters, IpcCaller, IpcMessage, RecvOutcome, SendOutcome,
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
    /// Blocked in `endpoint_recv(Blocking)` on the named [`EndpointId`].
    ParkedOnEndpoint(EndpointId),
    /// Explicitly suspended via `SuspendProcess`; not runnable or parked.
    Suspended,
    /// Hardware or capability fault detected; permanently halted with metadata
    /// preserved for Sentinel-Core inspection (`SENTINEL §6.3`).
    Faulted,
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
}

/// Read-only snapshot of one live process for `OpSelector::QueryProcessTable`
/// and Sentinel-Core recovery reconciliation (`SENTINEL §6.3`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ProcessSnapshot {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain: DomainId,
    pub state: ProcessState,
    pub priority: Priority,
    pub entry_endpoint: Option<EndpointId>,
}

/// Per-process kernel control block stored inside [`ProcessTable`].
#[derive(Clone, Debug)]
pub struct ProcessEntry {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain: DomainId,
    pub state: ProcessState,
    pub priority: Priority,
    pub cspace: CSpace,
    pub exec: Option<ExecModel>,
    pub resume: Option<ResumeContext>,
    pub entry_endpoint: Option<EndpointId>,
    ipc_endpoints: [EndpointId; MAX_INSTALL_ENDPOINTS],
    ipc_endpoint_count: u32,
    pub proactive_state0_pending: bool,
    delivered_msg: Option<IpcMessage>,
    fault_reported: bool,
    last_fault: Option<FaultNotification>,
}

impl ProcessEntry {
    /// Active slice of IPC endpoints wired into this process at construction.
    #[inline]
    pub fn ipc_endpoints(&self) -> &[EndpointId] {
        let n = (self.ipc_endpoint_count as usize).min(MAX_INSTALL_ENDPOINTS);
        &self.ipc_endpoints[..n]
    }

    /// Last recorded [`FaultNotification`] if this process has faulted.
    #[inline]
    pub const fn last_fault(&self) -> Option<FaultNotification> {
        self.last_fault
    }

    /// Peek at a copy-only message delivered directly when waking from a parked
    /// `endpoint_recv`.
    #[inline]
    pub const fn delivered_message(&self) -> Option<&IpcMessage> {
        self.delivered_msg.as_ref()
    }
}

/// Fixed-capacity kernel process table (`MAX_PROCESSES = 64`), keyed by
/// `(ProcessId, Epoch)`.
#[derive(Clone, Debug)]
pub struct ProcessTable {
    slots: [Option<ProcessEntry>; MAX_PROCESSES],
    live_count: usize,
}

impl Default for ProcessTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTable {
    /// Construct an empty [`ProcessTable`].
    #[inline]
    pub const fn new() -> Self {
        Self {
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

    /// Look up any live process slot by [`ProcessId`].
    pub fn get(&self, pid: ProcessId) -> Option<&ProcessEntry> {
        self.find_live_idx(pid)
            .and_then(|idx| self.slots[idx].as_ref())
    }

    /// Look up a live process and validate its [`Epoch`].
    pub fn get_live(&self, pid: ProcessId, epoch: Epoch) -> Result<&ProcessEntry, IpcError> {
        Ok(self.find_live_checked(pid, epoch)?.1)
    }

    /// Copy read-only snapshots of all live (non-`Destroyed`) processes into
    /// `out`, returning the exact number of snapshots written.
    pub fn snapshot_processes(&self, out: &mut [ProcessSnapshot]) -> usize {
        let mut written = 0usize;
        for entry in self.slots.iter().flatten() {
            if !entry.state.is_live() {
                continue;
            }
            if written >= out.len() {
                break;
            }
            out[written] = ProcessSnapshot {
                pid: entry.pid,
                epoch: entry.epoch,
                domain: entry.domain,
                state: entry.state,
                priority: entry.priority,
                entry_endpoint: entry.entry_endpoint,
            };
            written += 1;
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

/// Integrated fixed-capacity kernel IPC, process table, stackless proactive
/// poll driver, O(1) bitmap run queue, audit ring, and Sentinel-Core event queue.
///
/// Always `const`-constructed in `static` kernel `.bss` storage per the
/// zero-alloc `#![no_std]` discipline (`SENTINEL §5.6`).
#[allow(clippy::large_unopt_stack_frames)]
#[derive(Clone, Debug)]
pub struct KernelRuntime {
    authority: CapAuthority,
    processes: ProcessTable,
    run_queue: BitmapRunQueue,
    endpoints: EndpointTable,
    audit: AuditRing<TraceRecord, KERNEL_AUDIT_CAP>,
    events: KernelEventQueue,
    audit_tick: u64,
}

impl KernelRuntime {
    /// Construct a fresh [`KernelRuntime`] backed by the kernel-private
    /// capability secret.
    #[inline]
    pub const fn new(secret: CapSecret) -> Self {
        Self::from_authority(CapAuthority::new(secret))
    }

    /// Construct a fresh [`KernelRuntime`] from an existing [`CapAuthority`].
    ///
    /// Intended for `const` / `static` initialization in kernel `.bss`.
    #[allow(clippy::large_unopt_stack_frames)]
    #[inline]
    pub const fn from_authority(authority: CapAuthority) -> Self {
        Self {
            authority,
            processes: ProcessTable::new(),
            run_queue: BitmapRunQueue::new(),
            endpoints: EndpointTable::new(),
            audit: AuditRing::new(),
            events: KernelEventQueue::new(),
            audit_tick: 0,
        }
    }

    /// Borrow the kernel capability minting/validation authority.
    #[inline]
    pub const fn authority(&self) -> &CapAuthority {
        &self.authority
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

    /// Number of unconsumed [`KernelEvent`] notifications queued for
    /// Sentinel-Core.
    #[inline]
    pub const fn pending_event_count(&self) -> usize {
        self.events.len()
    }

    /// Copy read-only snapshots of all live processes into `out`, backing
    /// `OpSelector::QueryProcessTable` for Sentinel-Core recovery reconciliation.
    #[inline]
    pub fn snapshot_processes(&self, out: &mut [ProcessSnapshot]) -> usize {
        self.processes.snapshot_processes(out)
    }

    /// Replace the kernel capability secret key before any live processes or
    /// open endpoints exist (e.g., during early boot entropy reseeding).
    pub fn reseed_secret(&mut self, secret: CapSecret) -> Result<(), IpcError> {
        if self.processes.live_count() != 0 || self.endpoints.open_count() != 0 {
            return Err(IpcError::InvalidStateTransition);
        }
        self.authority.reseed_secret(secret);
        Ok(())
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

    /// Simultaneously borrow `&CapAuthority` and a live process's `&mut CSpace`
    /// without cloning `CapSecret` onto the kernel stack.
    pub fn authority_and_cspace_mut(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<(&CapAuthority, &mut CSpace), IpcError> {
        let cspace = &mut self.processes.get_live_mut(pid, epoch)?.cspace;
        Ok((&self.authority, cspace))
    }

    /// Atomically replace a live process's [`CSpace`] preserving explicit slot
    /// indices after verifying every occupied slot against [`CapAuthority`].
    pub fn rebind_process_cspace(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        cspace: &CSpace,
    ) -> Result<usize, IpcError> {
        let (idx, _) = self.processes.find_live_checked(pid, epoch)?;
        for (_, entry) in cspace.iter() {
            let expected_epoch = match entry.kind {
                CSpaceKind::Authority => {
                    let grant = self.authority.decode_authority(entry.cap)?;
                    let is_ep = !grant
                        .class
                        .intersection(
                            halos_cap::CapClass::ENDPOINT_SEND
                                .union(halos_cap::CapClass::ENDPOINT_RECV),
                        )
                        .is_empty();
                    if is_ep {
                        let ep = self
                            .endpoints
                            .get(EndpointId(grant.subject))
                            .ok_or(IpcError::Cap(CapError::StaleEpoch))?;
                        if grant.epoch.low32() != ep.epoch.low32() {
                            return Err(IpcError::Cap(CapError::StaleEpoch));
                        }
                        ep.epoch
                    } else {
                        if grant.epoch.low32() != epoch.low32() {
                            return Err(IpcError::Cap(CapError::StaleEpoch));
                        }
                        epoch
                    }
                }
                CSpaceKind::Memory => {
                    let grant = self.authority.decode_memory(entry.cap)?;
                    if grant.epoch.low32() != epoch.low32() {
                        return Err(IpcError::Cap(CapError::StaleEpoch));
                    }
                    epoch
                }
                CSpaceKind::DeviceIo => {
                    let grant = self.authority.decode_device_io(entry.cap)?;
                    if grant.epoch.low32() != epoch.low32() {
                        return Err(IpcError::Cap(CapError::StaleEpoch));
                    }
                    epoch
                }
                CSpaceKind::Trace => {
                    let grant = self.authority.decode_trace(entry.cap)?;
                    if grant.epoch.low32() != epoch.low32() {
                        return Err(IpcError::Cap(CapError::StaleEpoch));
                    }
                    epoch
                }
            };
            entry.check_full_epoch(expected_epoch)?;
        }
        let count = cspace.len();
        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.cspace = cspace.clone();
        }
        self.log_trace(
            trace_event::CAPABILITIES_REBOUND,
            TraceLevel::Info,
            &[pid.0, epoch.0, count as u64],
        );
        Ok(count)
    }

    /// Create a strictly domain-scoped IPC endpoint.
    pub fn create_endpoint(
        &mut self,
        id: EndpointId,
        domain: DomainId,
        epoch: Epoch,
    ) -> Result<(), IpcError> {
        self.endpoints.create_endpoint(id, domain, epoch)
    }

    /// Create an explicitly cross-domain bridged IPC endpoint.
    pub fn create_bridged_endpoint(
        &mut self,
        id: EndpointId,
        domain: DomainId,
        peer_domain: DomainId,
        epoch: Epoch,
    ) -> Result<(), IpcError> {
        self.endpoints
            .create_bridged_endpoint(id, domain, peer_domain, epoch)
    }

    /// Close an endpoint and transition all evicted parked waiters back to
    /// `Runnable` on the scheduler [`BitmapRunQueue`].
    pub fn close_endpoint(&mut self, id: EndpointId) -> Result<EvictedWaiters, IpcError> {
        let evicted = self.endpoints.close_endpoint(id)?;
        self.wake_evicted_waiters(&evicted);
        self.log_trace(
            trace_event::ENDPOINT_CLOSED,
            TraceLevel::Info,
            &[id.0, evicted.len() as u64],
        );
        Ok(evicted)
    }

    /// Close every endpoint belonging to `domain` and wake all evicted parked
    /// waiters cleanly back onto the scheduler [`BitmapRunQueue`].
    pub fn teardown_domain_endpoints(&mut self, domain: DomainId) -> EvictedWaiters {
        let evicted = self.endpoints.teardown_domain_endpoints(domain);
        self.wake_evicted_waiters(&evicted);
        self.log_trace(
            trace_event::ENDPOINT_CLOSED,
            TraceLevel::Warn,
            &[domain.0, evicted.len() as u64],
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

    // ── Normative Lifecycle Operations (SENTINEL §5.3, EXEC-MODEL §4.2–§4.4) ──

    /// Reserve `(pid, epoch)` in [`ProcessState::ShellReserved`] and install
    /// authenticated `initial_caps` into its [`CSpace`] (`SENTINEL §5.3`).
    ///
    /// Rejects duplicate live PIDs, non-monotonic epoch reuse after teardown,
    /// and any unauthenticated/forged capability without mutating state.
    pub fn create_process_shell(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        domain: DomainId,
        initial_caps: &[Capability],
    ) -> Result<(), IpcError> {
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
        self.install_caps(&mut cspace, initial_caps, epoch)?;

        self.processes.slots[target_idx] = Some(ProcessEntry {
            pid,
            epoch,
            domain,
            state: ProcessState::ShellReserved,
            priority: Priority::DEFAULT,
            cspace,
            exec: None,
            resume: None,
            entry_endpoint: None,
            ipc_endpoints: [EndpointId(0); MAX_INSTALL_ENDPOINTS],
            ipc_endpoint_count: 0,
            proactive_state0_pending: false,
            delivered_msg: None,
            fault_reported: false,
            last_fault: None,
        });
        self.processes.live_count += 1;

        self.log_trace(
            trace_event::PROCESS_SHELL_CREATED,
            TraceLevel::Info,
            &[pid.0, epoch.0, domain.0, initial_caps.len() as u64],
        );
        Ok(())
    }

    /// Atomically commit address-space construction (`ShellReserved -> Constructed`),
    /// installing `install_caps` and recording `exec`, `resume`, and wired
    /// `ipc_endpoints` (`SENTINEL §5.3`).
    pub fn commit_constructed(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        exec: ExecModel,
        resume: ResumeContext,
        install_caps: &[Capability],
        ipc_endpoints: &[EndpointId],
    ) -> Result<(), IpcError> {
        if !exec_matches_resume(exec, resume) {
            return Err(IpcError::ExecModelMismatch);
        }
        if ipc_endpoints.len() > MAX_INSTALL_ENDPOINTS {
            return Err(IpcError::CapacityExceeded);
        }

        let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
        if entry.state != ProcessState::ShellReserved {
            return Err(IpcError::InvalidStateTransition);
        }

        // Stage capability installation atomically before mutating the slot;
        // skip the 2 KiB CSpace clone when no new caps are being installed.
        let staged_cspace = if install_caps.is_empty() {
            None
        } else {
            let mut staged = entry.cspace.clone();
            self.install_caps(&mut staged, install_caps, epoch)?;
            Some(staged)
        };

        let mut wired_endpoints = [EndpointId(0); MAX_INSTALL_ENDPOINTS];
        wired_endpoints[..ipc_endpoints.len()].copy_from_slice(ipc_endpoints);

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            if let Some(cspace) = staged_cspace {
                entry_mut.cspace = cspace;
            }
            entry_mut.exec = Some(exec);
            entry_mut.resume = Some(resume);
            entry_mut.ipc_endpoints = wired_endpoints;
            entry_mut.ipc_endpoint_count = ipc_endpoints.len() as u32;
            entry_mut.state = ProcessState::Constructed;
        }

        self.log_trace(
            trace_event::PROCESS_CONSTRUCTED,
            TraceLevel::Info,
            &[
                pid.0,
                epoch.0,
                install_caps.len() as u64,
                ipc_endpoints.len() as u64,
            ],
        );
        Ok(())
    }

    /// Activate a `Constructed` process preserving its current [`Priority`]
    /// (which defaults to [`Priority::DEFAULT`] in `create_process_shell`, or
    /// any priority configured via `set_priority` prior to activation),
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
    /// transition to `Runnable` on [`BitmapRunQueue`] in O(1), and **for
    /// stackless arms unconditionally enqueue one proactive state-0 poll**
    /// (`EXEC-MODEL §4.3`).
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
            &[pid.0, epoch.0, entry_endpoint.0, is_stackless as u64],
        );
        Ok(())
    }

    /// Update a live process's scheduler [`Priority`].
    ///
    /// If currently `Runnable`, atomically moves the process to the FIFO tail
    /// of the new priority queue in O(1). If `ParkedOnEndpoint`, updates its
    /// wait-queue priority immediately. Rejects `Faulted` processes.
    pub fn set_priority(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        priority: Priority,
    ) -> Result<(), IpcError> {
        let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
        if entry.state == ProcessState::Faulted {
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
                pid.0,
                epoch.0,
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
                pid.0,
                epoch.0,
                is_proactive_state0 as u64,
                run_entry.priority.as_u8() as u64,
            ],
        );
        Some((pid, epoch, resume, is_proactive_state0))
    }

    /// Cooperatively yield a `Running` process back to the FIFO tail of its
    /// priority queue in O(1) (`OpSelector::Yield`), providing natural
    /// round-robin scheduling within each priority level.
    pub fn yield_running(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        self.requeue_from_state(
            pid,
            epoch,
            ProcessState::Running,
            trace_event::PROCESS_YIELDED,
            TraceLevel::Trace,
        )
    }

    /// Suspend a `Running`, `Runnable`, or `ParkedOnEndpoint` process
    /// (`SENTINEL §5.3` `SuspendProcess`).
    pub fn suspend_process(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
        let prev_state = entry.state;

        match prev_state {
            ProcessState::Running => {}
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
            &[pid.0, epoch.0],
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

    /// Execute `endpoint_recv` on behalf of a currently `Running` process.
    ///
    /// If the target endpoint's mailbox is empty and `mode == RecvMode::Blocking`,
    /// parks `(pid, epoch, priority)` in the endpoint wait queue and transitions
    /// `Running -> ParkedOnEndpoint(ep)`.
    pub fn park_on_recv(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        slot: CapSlot,
        mode: RecvMode,
    ) -> Result<RecvOutcome, IpcError> {
        let (idx, proc_ref) = self.processes.find_live_checked(pid, epoch)?;
        if proc_ref.state != ProcessState::Running {
            return Err(IpcError::InvalidStateTransition);
        }
        let caller = IpcCaller {
            cspace: &proc_ref.cspace,
            domain: proc_ref.domain,
            pid,
            epoch,
            priority: proc_ref.priority,
        };
        let (ep_id, outcome) =
            self.endpoints
                .recv_with_endpoint(&self.authority, caller, slot, mode)?;

        match outcome {
            RecvOutcome::Parked => {
                if let Some(proc_mut) = &mut self.processes.slots[idx] {
                    proc_mut.state = ProcessState::ParkedOnEndpoint(ep_id);
                }
                self.log_trace(
                    trace_event::PROCESS_PARKED,
                    TraceLevel::Trace,
                    &[pid.0, epoch.0, ep_id.0],
                );
            }
            RecvOutcome::Message(msg) => {
                self.log_trace(
                    trace_event::MESSAGE_RECEIVED,
                    TraceLevel::Trace,
                    &[pid.0, epoch.0, ep_id.0, msg.tag as u64],
                );
            }
            RecvOutcome::WouldBlock => {}
        }

        Ok(outcome)
    }

    /// Execute a capability-validated copy-only `endpoint_send` on behalf of a
    /// currently `Running` sender.
    ///
    /// If a receiver is parked on the target endpoint, atomically removes the
    /// highest-priority (strict FIFO `enqueue_seq` tie-break) waiter, delivers
    /// the message to its pending buffer, and transitions it
    /// `ParkedOnEndpoint -> Runnable` on [`BitmapRunQueue`] in O(1).
    pub fn send_message(
        &mut self,
        sender_pid: ProcessId,
        sender_epoch: Epoch,
        slot: CapSlot,
        tag: u32,
        payload: &[u8],
    ) -> Result<SendOutcome, IpcError> {
        let (_, sender_ref) = self.processes.find_live_checked(sender_pid, sender_epoch)?;
        if sender_ref.state != ProcessState::Running {
            return Err(IpcError::InvalidStateTransition);
        }
        let caller = IpcCaller {
            cspace: &sender_ref.cspace,
            domain: sender_ref.domain,
            pid: sender_pid,
            epoch: sender_epoch,
            priority: sender_ref.priority,
        };
        let outcome = self
            .endpoints
            .send(&self.authority, caller, slot, tag, payload)?;

        match outcome {
            SendOutcome::DeliveredToWaiter {
                woken_pid,
                woken_epoch,
                msg,
            } => {
                if let Some(waiter_idx) = self.processes.find_live_idx(woken_pid)
                    && let Some(waiter_mut) = &mut self.processes.slots[waiter_idx]
                    && waiter_mut.epoch == woken_epoch
                {
                    let priority = waiter_mut.priority;
                    waiter_mut.state = ProcessState::Runnable;
                    waiter_mut.delivered_msg = Some(msg);
                    let res = self.run_queue.enqueue(waiter_idx, priority);
                    debug_assert!(res.is_ok(), "woken waiter slot must not already be queued");
                }
                self.log_trace(
                    trace_event::PROCESS_WOKEN,
                    TraceLevel::Trace,
                    &[sender_pid.0, woken_pid.0, woken_epoch.0, tag as u64],
                );
            }
            SendOutcome::Enqueued { queued_len } => {
                self.log_trace(
                    trace_event::MESSAGE_ENQUEUED,
                    TraceLevel::Trace,
                    &[sender_pid.0, sender_epoch.0, tag as u64, queued_len as u64],
                );
            }
        }

        Ok(outcome)
    }

    /// Report a hardware or capability fault for `(pid, epoch)` (`SENTINEL §6.3`).
    ///
    /// Immediately purges the offending process from BOTH the scheduler
    /// [`BitmapRunQueue`] (O(1)) AND any [`EndpointTable`] wait queue, marks it
    /// [`ProcessState::Faulted`] while preserving address-space metadata for
    /// inspection, and enqueues an exact-once [`KernelEvent::Fault`] for
    /// Sentinel-Core. Zero further instructions can execute.
    pub fn report_fault(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        fault_kind: FaultKind,
        ip: u64,
        timestamp: u64,
    ) -> Result<FaultNotification, IpcError> {
        let (idx, entry) = self.processes.find_live_checked(pid, epoch)?;
        if entry.state == ProcessState::Faulted || entry.fault_reported {
            return Err(IpcError::AlreadyFaulted);
        }

        // Unconditionally isolate and record the faulting process BEFORE
        // pushing to the Sentinel-Core event queue (SENTINEL §6.3): even if the
        // event queue is full, zero further instructions may execute.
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
            &[pid.0, epoch.0, fault_kind as u64, ip],
        ));

        self.events.push(KernelEvent::Fault(notif))?;
        Ok(notif)
    }

    /// Atomically rebind a live process's `CSpace` slots in-place under its
    /// current epoch (`SENTINEL §5.3` `RebindCapabilities`).
    ///
    /// If any capability in `new_caps` fails MAC verification or exceeds
    /// `MAX_CSPACE_SLOTS`, the existing `CSpace` is left untouched.
    pub fn rebind_capabilities(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        new_caps: &[Capability],
    ) -> Result<usize, IpcError> {
        let (idx, _) = self.processes.find_live_checked(pid, epoch)?;

        let mut staged = CSpace::new();
        self.install_caps(&mut staged, new_caps, epoch)?;
        let count = staged.len();

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.cspace = staged;
        }

        self.log_trace(
            trace_event::CAPABILITIES_REBOUND,
            TraceLevel::Info,
            &[pid.0, epoch.0, count as u64],
        );
        Ok(count)
    }

    /// Tear down `(pid, epoch)`: immediately removes it from [`BitmapRunQueue`]
    /// (O(1)) and any [`EndpointTable`] wait queue, clears its [`CSpace`], and
    /// marks it [`ProcessState::Destroyed`] (preserving its epoch watermark so
    /// only a strictly newer epoch may reuse `pid`).
    pub fn destroy_process(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        let (idx, _) = self.processes.find_live_checked(pid, epoch)?;

        self.run_queue.remove_slot(idx);
        self.endpoints.remove_waiter_by_pid(pid);

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.cspace.clear();
            entry_mut.exec = None;
            entry_mut.resume = None;
            entry_mut.entry_endpoint = None;
            entry_mut.ipc_endpoint_count = 0;
            entry_mut.priority = Priority::DEFAULT;
            entry_mut.proactive_state0_pending = false;
            entry_mut.delivered_msg = None;
            entry_mut.fault_reported = false;
            entry_mut.last_fault = None;
            entry_mut.state = ProcessState::Destroyed;
        }
        self.processes.live_count -= 1;

        self.log_trace(
            trace_event::PROCESS_DESTROYED,
            TraceLevel::Info,
            &[pid.0, epoch.0],
        );
        Ok(())
    }

    // ── Bidirectional Cross-Table Invariant Auditor ──────────────────────────

    /// Verify every structural and bidirectional bijection invariant across
    /// `ProcessTable`, `EndpointTable`, `BitmapRunQueue`, `KernelEventQueue`,
    /// and `AuditRing`:
    ///
    /// - Zero duplicate live PIDs and zero duplicate `EndpointId`s.
    /// - Exact bijection between active endpoint waiters and live processes in
    ///   `ProcessState::ParkedOnEndpoint(ep)` with matching `Epoch` & `Priority`.
    /// - No endpoint simultaneously has queued messages and parked waiters.
    /// - Complete [`BitmapRunQueue`] bitmap/head/tail/doubly-linked/acyclic
    ///   audit AND exact slot-for-slot bijection with `ProcessState::Runnable`
    ///   processes with matching `Epoch` & `Priority`.
    /// - Every `Destroyed` process has an empty `CSpace`; every `Faulted`
    ///   process has its recorded `FaultNotification`.
    pub fn verify_invariants(&self) -> Result<(), InvariantError> {
        // 1. AuditRing, KernelEventQueue, and BitmapRunQueue internal structure.
        if !self.audit.is_structurally_valid() {
            return Err(InvariantError::AuditRingCorrupt);
        }
        if !self.events.is_structurally_valid() {
            return Err(InvariantError::EventQueueCorrupt);
        }
        self.run_queue.verify_invariants()?;

        // 2. EndpointTable uniqueness & closed-endpoint cleanliness.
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
            if !ep_i.open && (!ep_i.is_mailbox_empty() || ep_i.waiter_count() != 0) {
                return Err(InvariantError::ClosedEndpointHasMessages(ep_i.id));
            }
            if !ep_i.is_mailbox_empty() && ep_i.waiter_count() > 0 {
                return Err(InvariantError::MailboxNonEmptyWithWaiters(ep_i.id));
            }
        }

        // 3. ProcessTable uniqueness, live count, and per-state metadata.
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
                    return Err(InvariantError::DestroyedProcessHasCaps(p_i.pid));
                }
                continue;
            }
            live_counted += 1;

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
                .ok_or(InvariantError::RunQueueProcessMissing(ProcessId(
                    slot_idx as u64,
                )))?;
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
        self.log_trace(event_id, level, &[pid.0, epoch.0]);
        Ok(())
    }

    fn wake_evicted_waiters(&mut self, evicted: &EvictedWaiters) {
        for &(pid, epoch) in evicted.as_slice() {
            if let Some(idx) = self.processes.find_live_idx(pid)
                && let Some(entry_mut) = &mut self.processes.slots[idx]
                && entry_mut.epoch == epoch
                && matches!(entry_mut.state, ProcessState::ParkedOnEndpoint(_))
            {
                let priority = entry_mut.priority;
                entry_mut.state = ProcessState::Runnable;
                let res = self.run_queue.enqueue(idx, priority);
                debug_assert!(res.is_ok(), "evicted waiter slot must not already be queued");
            }
        }
    }

    fn install_caps(
        &self,
        target: &mut CSpace,
        caps: &[Capability],
        proc_epoch: Epoch,
    ) -> Result<(), IpcError> {
        for &cap in caps {
            let entry = self.classify_cap_with_epoch(cap, proc_epoch)?;
            target.insert(entry)?;
        }
        Ok(())
    }

    fn classify_cap_with_epoch(
        &self,
        cap: Capability,
        proc_epoch: Epoch,
    ) -> Result<CSpaceEntry, IpcError> {
        if let Ok(grant) = self.authority.decode_authority(cap) {
            let is_ep = !grant
                .class
                .intersection(
                    halos_cap::CapClass::ENDPOINT_SEND.union(halos_cap::CapClass::ENDPOINT_RECV),
                )
                .is_empty();
            if is_ep {
                if let Some(ep) = self.endpoints.get(EndpointId(grant.subject))
                    && grant.epoch.low32() == ep.epoch.low32()
                {
                    return Ok(CSpaceEntry::authority_with_epoch(cap, ep.epoch));
                }
                return Err(IpcError::Cap(CapError::StaleEpoch));
            }
            if grant.epoch.low32() == proc_epoch.low32() {
                return Ok(CSpaceEntry::authority_with_epoch(cap, proc_epoch));
            }
            return Err(IpcError::Cap(CapError::StaleEpoch));
        }
        if let Ok(grant) = self.authority.decode_memory(cap) {
            if grant.epoch.low32() == proc_epoch.low32() {
                return Ok(CSpaceEntry::memory_with_epoch(cap, proc_epoch));
            }
            return Err(IpcError::Cap(CapError::StaleEpoch));
        }
        if let Ok(grant) = self.authority.decode_device_io(cap) {
            if grant.epoch.low32() == proc_epoch.low32() {
                return Ok(CSpaceEntry::device_io_with_epoch(cap, proc_epoch));
            }
            return Err(IpcError::Cap(CapError::StaleEpoch));
        }
        if let Ok(grant) = self.authority.decode_trace(cap) {
            if grant.epoch.low32() == proc_epoch.low32() {
                return Ok(CSpaceEntry::trace_with_epoch(cap, proc_epoch));
            }
            return Err(IpcError::Cap(CapError::StaleEpoch));
        }
        Err(IpcError::Cap(CapError::InvalidMac))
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
