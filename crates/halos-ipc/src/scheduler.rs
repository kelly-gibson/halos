//! Kernel `ProcessTable`, BORE-ready bounded `RunQueue`, stackless proactive
//! state-0 poll driver, exact-once `KernelEvent` queue, and bidirectional
//! cross-table invariant auditor.
//!
//! Implements `EXEC-MODEL-SPEC v0.5.0 §4.2–§4.4` and `SENTINEL-SPEC v0.5.0
//! §5.3, §6.2–§6.3`.

use halos_abi::privileged::MAX_INSTALL_ENDPOINTS;
use halos_abi::{
    CapSlot, Capability, DomainId, EndpointId, Epoch, ExecModel, FaultKind, FaultNotification,
    KernelEvent, ProcessId, RecvMode, ResumeContext, TraceLevel, TraceRecord,
};
use halos_cap::{CSpace, CSpaceEntry, CapAuthority, CapError, CapSecret};

use crate::audit::AuditRing;
use crate::endpoint::{EndpointTable, EvictedWaiters, IpcMessage, RecvOutcome, SendOutcome};
use crate::error::{InvariantError, IpcError};

/// System upper bound on concurrently live processes in [`ProcessTable`] and
/// [`RunQueue`].
pub const MAX_PROCESSES: usize = 64;

/// Power-of-two capacity of the kernel's overwriting [`AuditRing`] of
/// [`TraceRecord`] entries (`SENTINEL §4.4, §8`).
pub const KERNEL_AUDIT_CAP: usize = 64;

/// Power-of-two capacity of Sentinel-Core's exact-once [`KernelEvent`] queue
/// (`SENTINEL §6.3`).
pub const KERNEL_EVENT_QUEUE_CAP: usize = 64;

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
}

/// Kernel execution & lifecycle state of a process in [`ProcessTable`].
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ProcessState {
    /// `(pid, epoch)` reserved via `CreateProcess`; no address space yet.
    ShellReserved,
    /// `ConstructAddressSpace` committed; ready for `ActivateProcess`.
    Constructed,
    /// Admitted to the scheduler [`RunQueue`] waiting for dispatch.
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

/// Per-process kernel control block stored inside [`ProcessTable`].
#[derive(Clone, Debug)]
pub struct ProcessEntry {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain: DomainId,
    pub state: ProcessState,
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
        let idx = self.find_live_idx(pid).ok_or(IpcError::ProcessNotFound)?;
        let entry = self.slots[idx].as_ref().ok_or(IpcError::ProcessNotFound)?;
        if entry.epoch != epoch {
            return Err(IpcError::StaleEpoch);
        }
        Ok(entry)
    }

    /// Mutably look up a live process and validate its [`Epoch`].
    pub(crate) fn get_live_mut(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<&mut ProcessEntry, IpcError> {
        let idx = self.find_live_idx(pid).ok_or(IpcError::ProcessNotFound)?;
        let entry = self.slots[idx].as_mut().ok_or(IpcError::ProcessNotFound)?;
        if entry.epoch != epoch {
            return Err(IpcError::StaleEpoch);
        }
        Ok(entry)
    }

    fn find_slot_by_pid(&self, pid: ProcessId) -> Option<usize> {
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(entry) = slot
                && entry.pid == pid
            {
                return Some(idx);
            }
        }
        None
    }

    fn find_live_idx(&self, pid: ProcessId) -> Option<usize> {
        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(entry) = slot
                && entry.pid == pid
                && entry.state.is_live()
            {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    fn slots_raw(&self) -> &[Option<ProcessEntry>; MAX_PROCESSES] {
        &self.slots
    }
}

/// One runnable process queued in [`RunQueue`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RunEntry {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub enqueue_seq: u64,
}

/// Bounded scheduler run queue (`MAX_PROCESSES = 64`) with monotonic
/// `enqueue_seq: u64` FIFO tie-breaking and BORE-compatible score selection.
#[derive(Clone, Debug)]
pub struct RunQueue {
    entries: [Option<RunEntry>; MAX_PROCESSES],
    len: usize,
    next_seq: u64,
}

impl Default for RunQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl RunQueue {
    /// Create an empty [`RunQueue`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_PROCESSES],
            len: 0,
            next_seq: 1,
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

    /// Enqueue `(pid, epoch)` with a fresh monotonic `enqueue_seq`.
    pub fn push(&mut self, pid: ProcessId, epoch: Epoch) -> Result<u64, IpcError> {
        if self.find_idx(pid).is_some() {
            return Err(IpcError::ProcessAlreadyExists);
        }
        let free_idx = self
            .entries
            .iter()
            .position(|slot| slot.is_none())
            .ok_or(IpcError::RunQueueFull)?;
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries[free_idx] = Some(RunEntry {
            pid,
            epoch,
            enqueue_seq: seq,
        });
        self.len += 1;
        Ok(seq)
    }

    /// Pop the highest-priority runnable entry according to `score_fn`
    /// (**lowest score wins**), breaking ties strictly FIFO by `enqueue_seq`.
    pub fn pop_next<F>(&mut self, score_fn: F) -> Option<RunEntry>
    where
        F: Fn(ProcessId, Epoch) -> u64,
    {
        let mut best: Option<(usize, u64, u64)> = None;
        for (idx, slot) in self.entries.iter().enumerate() {
            let Some(entry) = slot else {
                continue;
            };
            let score = score_fn(entry.pid, entry.epoch);
            let replace = match best {
                None => true,
                Some((_, best_score, best_seq)) => {
                    score < best_score || (score == best_score && entry.enqueue_seq < best_seq)
                }
            };
            if replace {
                best = Some((idx, score, entry.enqueue_seq));
            }
        }
        let (best_idx, _, _) = best?;
        let entry = self.entries[best_idx].take()?;
        self.len -= 1;
        Some(entry)
    }

    /// Remove `pid` from the run queue if present.
    pub fn remove(&mut self, pid: ProcessId) -> Option<RunEntry> {
        let idx = self.find_idx(pid)?;
        let entry = self.entries[idx].take()?;
        self.len -= 1;
        Some(entry)
    }

    /// Returns `true` if `pid` is currently queued.
    pub fn contains(&self, pid: ProcessId) -> bool {
        self.find_idx(pid).is_some()
    }

    fn find_idx(&self, pid: ProcessId) -> Option<usize> {
        for (idx, slot) in self.entries.iter().enumerate() {
            if let Some(entry) = slot
                && entry.pid == pid
            {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    fn entries_raw(&self) -> &[Option<RunEntry>; MAX_PROCESSES] {
        &self.entries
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
        let mut occupied = 0usize;
        for slot in &self.buf {
            if slot.is_some() {
                occupied += 1;
            }
        }
        if occupied != self.len {
            return false;
        }
        for i in 0..self.len {
            let idx = (self.head + i) & KERNEL_EVENT_QUEUE_MASK;
            if self.buf[idx].is_none() {
                return false;
            }
        }
        true
    }
}

/// Integrated fixed-capacity kernel IPC, process table, stackless proactive
/// poll driver, scheduler run queue, audit ring, and Sentinel-Core event queue.
#[derive(Clone, Debug)]
pub struct KernelRuntime {
    authority: CapAuthority,
    processes: ProcessTable,
    run_queue: RunQueue,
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
    #[inline]
    pub const fn from_authority(authority: CapAuthority) -> Self {
        Self {
            authority,
            processes: ProcessTable::new(),
            run_queue: RunQueue::new(),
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

    /// Borrow the kernel [`RunQueue`].
    #[inline]
    pub const fn run_queue(&self) -> &RunQueue {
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
    /// `Runnable` on the scheduler [`RunQueue`].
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
    /// waiters cleanly back onto the scheduler [`RunQueue`].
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
        let proc_entry = self.processes.get_live_mut(pid, epoch)?;
        Ok(proc_entry.delivered_msg.take())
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
        for &cap in initial_caps {
            let entry = self.classify_cap(cap)?;
            cspace.insert(entry)?;
        }

        self.processes.slots[target_idx] = Some(ProcessEntry {
            pid,
            epoch,
            domain,
            state: ProcessState::ShellReserved,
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

        let idx = self
            .processes
            .find_live_idx(pid)
            .ok_or(IpcError::ProcessNotFound)?;
        let entry = self.processes.slots[idx]
            .as_ref()
            .ok_or(IpcError::ProcessNotFound)?;
        if entry.epoch != epoch {
            return Err(IpcError::StaleEpoch);
        }
        if entry.state != ProcessState::ShellReserved {
            return Err(IpcError::InvalidStateTransition);
        }

        // Stage capability installation atomically before mutating the slot.
        let mut staged_cspace = entry.cspace.clone();
        for &cap in install_caps {
            let cap_entry = self.classify_cap(cap)?;
            staged_cspace.insert(cap_entry)?;
        }

        let mut wired_endpoints = [EndpointId(0); MAX_INSTALL_ENDPOINTS];
        wired_endpoints[..ipc_endpoints.len()].copy_from_slice(ipc_endpoints);

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.cspace = staged_cspace;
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

    /// Validate `Constructed`, store `entry_endpoint`, transition to `Runnable`,
    /// and **for stackless arms unconditionally enqueue one proactive state-0
    /// poll** (`EXEC-MODEL §4.3`: first poll is NOT gated on an incoming message;
    /// `entry_endpoint` is only where the first `endpoint_recv` parks).
    pub fn activate_process(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        entry_endpoint: EndpointId,
    ) -> Result<(), IpcError> {
        let idx = self
            .processes
            .find_live_idx(pid)
            .ok_or(IpcError::ProcessNotFound)?;
        let is_stackless = {
            let entry = self.processes.slots[idx]
                .as_ref()
                .ok_or(IpcError::ProcessNotFound)?;
            if entry.epoch != epoch {
                return Err(IpcError::StaleEpoch);
            }
            if entry.state != ProcessState::Constructed {
                return Err(IpcError::InvalidStateTransition);
            }
            matches!(entry.exec, Some(ExecModel::Stackless { .. }))
        };

        self.run_queue.push(pid, epoch)?;

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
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

    /// Pop the highest-priority (lowest score, FIFO `enqueue_seq` tie-break)
    /// runnable process, transitioning `Runnable -> Running` and returning
    /// `(pid, epoch, ResumeContext, is_proactive_state0)`.
    pub fn dispatch_next<F>(&mut self, score_fn: F) -> Option<(ProcessId, Epoch, ResumeContext, bool)>
    where
        F: Fn(ProcessId, Epoch) -> u64,
    {
        let run_entry = self.run_queue.pop_next(score_fn)?;
        let idx = self.processes.find_live_idx(run_entry.pid)?;
        let (resume, is_proactive_state0) = {
            let proc_mut = self.processes.slots[idx].as_mut()?;
            let resume = proc_mut.resume?;
            let is_proactive_state0 = proc_mut.proactive_state0_pending;
            proc_mut.proactive_state0_pending = false;
            proc_mut.state = ProcessState::Running;
            (resume, is_proactive_state0)
        };

        self.log_trace(
            trace_event::PROCESS_DISPATCHED,
            TraceLevel::Trace,
            &[run_entry.pid.0, run_entry.epoch.0, is_proactive_state0 as u64],
        );
        Some((run_entry.pid, run_entry.epoch, resume, is_proactive_state0))
    }

    /// Cooperatively yield a `Running` process back to `Runnable` on the
    /// scheduler [`RunQueue`] (`OpSelector::Yield`).
    pub fn yield_running(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        let idx = self
            .processes
            .find_live_idx(pid)
            .ok_or(IpcError::ProcessNotFound)?;
        {
            let entry = self.processes.slots[idx]
                .as_ref()
                .ok_or(IpcError::ProcessNotFound)?;
            if entry.epoch != epoch {
                return Err(IpcError::StaleEpoch);
            }
            if entry.state != ProcessState::Running {
                return Err(IpcError::InvalidStateTransition);
            }
        }
        self.run_queue.push(pid, epoch)?;
        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.state = ProcessState::Runnable;
        }
        self.log_trace(
            trace_event::PROCESS_YIELDED,
            TraceLevel::Trace,
            &[pid.0, epoch.0],
        );
        Ok(())
    }

    /// Suspend a `Running`, `Runnable`, or `ParkedOnEndpoint` process
    /// (`SENTINEL §5.3` `SuspendProcess`).
    pub fn suspend_process(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        let idx = self
            .processes
            .find_live_idx(pid)
            .ok_or(IpcError::ProcessNotFound)?;
        let prev_state = {
            let entry = self.processes.slots[idx]
                .as_ref()
                .ok_or(IpcError::ProcessNotFound)?;
            if entry.epoch != epoch {
                return Err(IpcError::StaleEpoch);
            }
            entry.state
        };

        match prev_state {
            ProcessState::Running => {}
            ProcessState::Runnable => {
                self.run_queue.remove(pid);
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

    /// Resume a `Suspended` process back onto the scheduler [`RunQueue`].
    pub fn resume_suspended(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        let idx = self
            .processes
            .find_live_idx(pid)
            .ok_or(IpcError::ProcessNotFound)?;
        {
            let entry = self.processes.slots[idx]
                .as_ref()
                .ok_or(IpcError::ProcessNotFound)?;
            if entry.epoch != epoch {
                return Err(IpcError::StaleEpoch);
            }
            if entry.state != ProcessState::Suspended {
                return Err(IpcError::InvalidStateTransition);
            }
        }
        self.run_queue.push(pid, epoch)?;
        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.state = ProcessState::Runnable;
        }
        self.log_trace(
            trace_event::PROCESS_RESUMED,
            TraceLevel::Info,
            &[pid.0, epoch.0],
        );
        Ok(())
    }

    /// Execute `endpoint_recv` on behalf of a currently `Running` process.
    ///
    /// If the target endpoint's mailbox is empty and `mode == RecvMode::Blocking`,
    /// parks `(pid, epoch)` in the endpoint wait queue and transitions
    /// `Running -> ParkedOnEndpoint(ep)`.
    pub fn park_on_recv(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        slot: CapSlot,
        mode: RecvMode,
    ) -> Result<RecvOutcome, IpcError> {
        let idx = self
            .processes
            .find_live_idx(pid)
            .ok_or(IpcError::ProcessNotFound)?;

        let (ep_id, outcome) = {
            let proc_ref = self.processes.slots[idx]
                .as_ref()
                .ok_or(IpcError::ProcessNotFound)?;
            if proc_ref.epoch != epoch {
                return Err(IpcError::StaleEpoch);
            }
            if proc_ref.state != ProcessState::Running {
                return Err(IpcError::InvalidStateTransition);
            }
            self.endpoints.recv_with_endpoint(
                &self.authority,
                &proc_ref.cspace,
                proc_ref.domain,
                pid,
                epoch,
                slot,
                mode,
            )?
        };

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
    /// selected waiter (lowest `score_fn`, FIFO `enqueue_seq` tie-break),
    /// delivers the message to its pending buffer, and transitions it
    /// `ParkedOnEndpoint -> Runnable` on the [`RunQueue`].
    pub fn send_message<F>(
        &mut self,
        sender_pid: ProcessId,
        sender_epoch: Epoch,
        slot: CapSlot,
        tag: u32,
        payload: &[u8],
        score_fn: F,
    ) -> Result<SendOutcome, IpcError>
    where
        F: Fn(ProcessId, Epoch) -> u64,
    {
        let sender_idx = self
            .processes
            .find_live_idx(sender_pid)
            .ok_or(IpcError::ProcessNotFound)?;

        let outcome = {
            let sender_ref = self.processes.slots[sender_idx]
                .as_ref()
                .ok_or(IpcError::ProcessNotFound)?;
            if sender_ref.epoch != sender_epoch {
                return Err(IpcError::StaleEpoch);
            }
            if sender_ref.state != ProcessState::Running {
                return Err(IpcError::InvalidStateTransition);
            }
            self.endpoints.send(
                &self.authority,
                &sender_ref.cspace,
                sender_ref.domain,
                sender_pid,
                sender_epoch,
                slot,
                tag,
                payload,
                score_fn,
            )?
        };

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
                    waiter_mut.state = ProcessState::Runnable;
                    waiter_mut.delivered_msg = Some(msg);
                    let _ = self.run_queue.push(woken_pid, woken_epoch);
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
    /// [`RunQueue`] AND any [`EndpointTable`] wait queue, marks it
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
        let idx = self
            .processes
            .find_live_idx(pid)
            .ok_or(IpcError::ProcessNotFound)?;
        {
            let entry = self.processes.slots[idx]
                .as_ref()
                .ok_or(IpcError::ProcessNotFound)?;
            if entry.epoch != epoch {
                return Err(IpcError::StaleEpoch);
            }
            if entry.state == ProcessState::Faulted || entry.fault_reported {
                return Err(IpcError::AlreadyFaulted);
            }
        }
        if self.events.is_full() {
            return Err(IpcError::EventQueueFull);
        }

        // Purge from scheduler and endpoint wait queues immediately.
        self.run_queue.remove(pid);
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

        self.events.push(KernelEvent::Fault(notif))?;

        self.audit.push(TraceRecord::new(
            trace_event::PROCESS_FAULTED,
            TraceLevel::Error,
            timestamp,
            &[pid.0, epoch.0, fault_kind as u64, ip],
        ));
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
        let idx = self
            .processes
            .find_live_idx(pid)
            .ok_or(IpcError::ProcessNotFound)?;
        {
            let entry = self.processes.slots[idx]
                .as_ref()
                .ok_or(IpcError::ProcessNotFound)?;
            if entry.epoch != epoch {
                return Err(IpcError::StaleEpoch);
            }
        }

        let mut staged = CSpace::new();
        for &cap in new_caps {
            let cap_entry = self.classify_cap(cap)?;
            staged.insert(cap_entry)?;
        }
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

    /// Tear down `(pid, epoch)`: immediately removes it from [`RunQueue`] and
    /// any [`EndpointTable`] wait queue, clears its [`CSpace`], and marks it
    /// [`ProcessState::Destroyed`] (preserving its epoch watermark so only a
    /// strictly newer epoch may reuse `pid`).
    pub fn destroy_process(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), IpcError> {
        let idx = self
            .processes
            .find_live_idx(pid)
            .ok_or(IpcError::ProcessNotFound)?;
        {
            let entry = self.processes.slots[idx]
                .as_ref()
                .ok_or(IpcError::ProcessNotFound)?;
            if entry.epoch != epoch {
                return Err(IpcError::StaleEpoch);
            }
        }

        self.run_queue.remove(pid);
        self.endpoints.remove_waiter_by_pid(pid);

        if let Some(entry_mut) = &mut self.processes.slots[idx] {
            entry_mut.cspace.clear();
            entry_mut.exec = None;
            entry_mut.resume = None;
            entry_mut.entry_endpoint = None;
            entry_mut.ipc_endpoint_count = 0;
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
    /// `ProcessTable`, `EndpointTable`, `RunQueue`, `KernelEventQueue`, and
    /// `AuditRing`:
    ///
    /// - Zero duplicate live PIDs and zero duplicate `EndpointId`s.
    /// - Exact bijection between active endpoint waiters and live processes in
    ///   `ProcessState::ParkedOnEndpoint(ep)` with matching `Epoch`.
    /// - No endpoint simultaneously has queued messages and parked waiters.
    /// - Exact bijection between [`RunQueue`] entries and live processes in
    ///   `ProcessState::Runnable` with matching `Epoch` (no `Faulted`,
    ///   `Destroyed`, or `ParkedOnEndpoint` process can ever appear in `RunQueue`).
    /// - Every `Destroyed` process has an empty `CSpace`; every `Faulted`
    ///   process has its recorded `FaultNotification`.
    pub fn verify_invariants(&self) -> Result<(), InvariantError> {
        // 1. AuditRing and KernelEventQueue internal consistency.
        if !self.audit.is_structurally_valid() {
            return Err(InvariantError::AuditRingCorrupt);
        }
        if !self.events.is_structurally_valid() {
            return Err(InvariantError::EventQueueCorrupt);
        }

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

            // Zero duplicate live PIDs.
            for slot_j in proc_slots.iter().skip(i + 1) {
                if let Some(p_j) = slot_j
                    && p_j.state.is_live()
                    && p_i.pid == p_j.pid
                {
                    return Err(InvariantError::DuplicateLivePid(p_i.pid));
                }
            }

            // State-specific metadata consistency.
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
                | ProcessState::Suspended => {
                    match (p_i.exec, p_i.resume) {
                        (Some(exec), Some(resume)) if exec_matches_resume(exec, resume) => {}
                        _ => return Err(InvariantError::InvalidProcessMetadata(p_i.pid)),
                    }
                }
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

        // 4. Forward check: every active endpoint waiter -> open endpoint + live
        //    ParkedOnEndpoint(ep) process with matching epoch, zero duplicates.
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
        }

        if active_waiters != self.endpoints.active_waiter_count() {
            return Err(InvariantError::WaiterCountDrift);
        }

        // Per-endpoint cached waiter count check.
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

        // Reverse check: every ParkedOnEndpoint(ep) process appears exactly once
        // in `ep`'s wait queue with matching epoch.
        for p in proc_slots.iter().flatten() {
            if let ProcessState::ParkedOnEndpoint(ep) = p.state {
                let matches = waiter_slots
                    .iter()
                    .flatten()
                    .filter(|w| w.pid == p.pid && w.endpoint == ep && w.epoch == p.epoch)
                    .count();
                if matches != 1 {
                    return Err(InvariantError::ParkedProcessMissingFromWaitQueue(p.pid));
                }
            }
        }
        if parked_processes != active_waiters {
            return Err(InvariantError::WaiterCountDrift);
        }

        // 5. Forward check: every RunQueue entry -> live Runnable process with
        //    matching epoch, zero duplicates.
        let rq_slots = self.run_queue.entries_raw();
        let mut active_rq = 0usize;
        for (i, r_slot) in rq_slots.iter().enumerate() {
            let Some(r) = r_slot else {
                continue;
            };
            active_rq += 1;

            for other_slot in rq_slots.iter().skip(i + 1) {
                if let Some(other) = other_slot
                    && other.pid == r.pid
                {
                    return Err(InvariantError::DuplicateRunQueuePid(r.pid));
                }
            }

            let proc_entry = self
                .processes
                .get(r.pid)
                .ok_or(InvariantError::RunQueueProcessMissing(r.pid))?;
            if proc_entry.epoch != r.epoch {
                return Err(InvariantError::RunQueueEpochMismatch(r.pid));
            }
            if proc_entry.state != ProcessState::Runnable {
                return Err(InvariantError::RunQueueStateMismatch(r.pid));
            }
        }

        if active_rq != self.run_queue.len() {
            return Err(InvariantError::RunQueueCountDrift);
        }

        // Reverse check: every Runnable process appears exactly once in RunQueue.
        for p in proc_slots.iter().flatten() {
            if p.state == ProcessState::Runnable {
                let matches = rq_slots
                    .iter()
                    .flatten()
                    .filter(|r| r.pid == p.pid && r.epoch == p.epoch)
                    .count();
                if matches != 1 {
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

    fn wake_evicted_waiters(&mut self, evicted: &EvictedWaiters) {
        for &(pid, epoch) in evicted.as_slice() {
            if let Some(idx) = self.processes.find_live_idx(pid)
                && let Some(entry_mut) = &mut self.processes.slots[idx]
                && entry_mut.epoch == epoch
                && matches!(entry_mut.state, ProcessState::ParkedOnEndpoint(_))
            {
                entry_mut.state = ProcessState::Runnable;
                let _ = self.run_queue.push(pid, epoch);
            }
        }
    }

    fn classify_cap(&self, cap: Capability) -> Result<CSpaceEntry, IpcError> {
        if self.authority.decode_authority(cap).is_ok() {
            return Ok(CSpaceEntry::authority(cap));
        }
        if self.authority.decode_memory(cap).is_ok() {
            return Ok(CSpaceEntry::memory(cap));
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
