//! Unified kernel `ProcessControlBlock` coordinator (`KernelCoordinator`).
//!
//! Eliminates split `CSpace` ownership by pairing [`ProcessMemoryTable`]
//! (`X86PageTableRoot` mappings + physical frame reclamation) with
//! [`KernelRuntime`] (O(1) [`halos_ipc::BitmapRunQueue`] scheduler, IPC
//! endpoints, and the single authoritative per-process [`halos_cap::CSpace`]).

use halos_abi::privileged::MAX_INSTALL_ENDPOINTS;
use halos_abi::{
    Capability, DomainId, EndpointId, Epoch, FaultKind, FaultNotification, KernelEvent, ProcessId,
    ResumeContext,
};
use halos_cap::{CapClass, CapSecret};
use halos_ipc::{
    EvictedWaiters, InvariantError, IpcError, KernelRuntime, MAX_PROCESSES, Priority,
    ProcessSnapshot, ProcessState,
};
use halos_mem::{
    ConstructRequest, ConstructServices, MemError, ProcessMemoryTable, StagedFrame,
    construct_address_space_with_rehydration,
};
use halos_rt::FrameAllocator;

use crate::arch::paging::{X86PageMapper, X86PageTableRoot};

/// Unified error type returned by [`KernelCoordinator`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum KernelError {
    Mem(MemError),
    Ipc(IpcError),
}

impl From<MemError> for KernelError {
    #[inline]
    fn from(err: MemError) -> Self {
        Self::Mem(err)
    }
}

impl From<IpcError> for KernelError {
    #[inline]
    fn from(err: IpcError) -> Self {
        Self::Ipc(err)
    }
}

/// Unified kernel coordinator coupling [`ProcessMemoryTable`] (x86_64 hardware
/// page tables) and [`KernelRuntime`] (O(1) bitmap scheduler + single
/// authoritative `CSpace`).
pub struct KernelCoordinator<const MAX_PROCS: usize> {
    memory: ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
    runtime: KernelRuntime,
}

impl<const MAX_PROCS: usize> KernelCoordinator<MAX_PROCS> {
    /// Create a fresh [`KernelCoordinator`] seeded with kernel capability entropy.
    #[inline]
    pub const fn new(secret: CapSecret) -> Self {
        Self {
            memory: ProcessMemoryTable::new(),
            runtime: KernelRuntime::new(secret),
        }
    }

    /// Replace the kernel capability secret before any live processes or open
    /// endpoints exist (enables static zero-stack initialization + boot reseeding).
    #[inline]
    pub fn reseed_secret(&mut self, secret: CapSecret) -> Result<(), KernelError> {
        self.runtime.reseed_secret(secret)?;
        Ok(())
    }

    /// Borrow the underlying hardware [`ProcessMemoryTable`].
    #[inline]
    pub const fn memory(&self) -> &ProcessMemoryTable<X86PageTableRoot, MAX_PROCS> {
        &self.memory
    }

    /// Mutably borrow the underlying hardware [`ProcessMemoryTable`] for
    /// kernel-managed transient mappings (e.g., stackless poll stacks).
    #[inline]
    pub(crate) fn memory_mut(&mut self) -> &mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS> {
        &mut self.memory
    }

    /// Borrow the underlying [`KernelRuntime`].
    #[inline]
    pub const fn runtime(&self) -> &KernelRuntime {
        &self.runtime
    }

    /// Mutably borrow the underlying [`KernelRuntime`].
    #[inline]
    pub fn runtime_mut(&mut self) -> &mut KernelRuntime {
        &mut self.runtime
    }

    /// Create a strictly domain-scoped IPC endpoint.
    #[inline]
    pub fn create_endpoint(
        &mut self,
        id: EndpointId,
        domain: DomainId,
        epoch: Epoch,
    ) -> Result<(), KernelError> {
        self.runtime.create_endpoint(id, domain, epoch)?;
        Ok(())
    }

    /// Create an explicitly cross-domain bridged IPC endpoint.
    #[inline]
    pub fn create_bridged_endpoint(
        &mut self,
        id: EndpointId,
        domain: DomainId,
        peer_domain: DomainId,
        epoch: Epoch,
    ) -> Result<(), KernelError> {
        self.runtime
            .create_bridged_endpoint(id, domain, peer_domain, epoch)?;
        Ok(())
    }

    /// Close an IPC endpoint and wake any evicted parked waiters onto the run queue.
    #[inline]
    pub fn close_endpoint(&mut self, id: EndpointId) -> Result<EvictedWaiters, KernelError> {
        Ok(self.runtime.close_endpoint(id)?)
    }

    /// Non-destructively peek at the oldest pending [`KernelEvent`] destined
    /// for Sentinel-Core.
    #[inline]
    pub fn peek_kernel_event(&self) -> Option<&KernelEvent> {
        self.runtime.peek_kernel_event()
    }

    /// Pop the oldest pending [`KernelEvent`] destined for Sentinel-Core.
    #[inline]
    pub fn pop_kernel_event(&mut self) -> Option<KernelEvent> {
        self.runtime.pop_kernel_event()
    }

    /// Report a hardware or capability fault for `(pid, epoch)`, isolating the
    /// process immediately and queueing an exact-once [`KernelEvent::Fault`].
    #[inline]
    pub fn report_fault(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        fault_kind: FaultKind,
        ip: u64,
        timestamp: u64,
    ) -> Result<FaultNotification, KernelError> {
        Ok(self
            .runtime
            .report_fault(pid, epoch, fault_kind, ip, timestamp)?)
    }

    /// Reserve `(pid, epoch)` in `ShellReserved` and install `initial_caps` into
    /// its single authoritative `CSpace`.
    pub fn create_process_shell(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        domain: DomainId,
        initial_caps: &[Capability],
    ) -> Result<(), KernelError> {
        self.runtime
            .create_process_shell(pid, epoch, domain, initial_caps)?;
        Ok(())
    }

    /// Atomically construct a process address space directly into `KernelRuntime`'s
    /// single authoritative `CSpace` (zero split `CSpace` duplication, zero
    /// `CapSecret` stack clone) and commit both [`ProcessMemoryTable`] and
    /// [`KernelRuntime`].
    ///
    /// On any failure—including a failed `KernelRuntime::commit_constructed`—every
    /// staged physical frame and page table is reclaimed via `abort_commit`
    /// without advancing `slot.next_epoch`.
    pub fn construct_process(
        &mut self,
        req: &ConstructRequest<'_>,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
        staging: &mut [StagedFrame],
    ) -> Result<ResumeContext, KernelError> {
        self.construct_process_with_rehydration(req, None, mapper, frame_alloc, staging)
    }

    /// Atomically construct a process address space with optional stackless
    /// continuation `initial_frame` rehydration across arbitrary ASLR
    /// `synth_va_base` / `load_bias`.
    pub fn construct_process_with_rehydration(
        &mut self,
        req: &ConstructRequest<'_>,
        initial_frame: Option<&[u8]>,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
        staging: &mut [StagedFrame],
    ) -> Result<ResumeContext, KernelError> {
        // Validate shell precondition before allocating any physical frames.
        let entry = self.runtime.processes().get_live(req.pid, req.epoch)?;
        if entry.state != ProcessState::ShellReserved {
            return Err(KernelError::Ipc(IpcError::InvalidStateTransition));
        }
        if req.ipc_endpoints.len() > MAX_INSTALL_ENDPOINTS {
            return Err(KernelError::Ipc(IpcError::CapacityExceeded));
        }
        let proc_domain = entry.domain;

        // Validate every wired endpoint exists, is open, and permits `proc_domain`,
        // capturing each endpoint's authoritative live `ep.epoch` BEFORE allocating frames.
        let mut ep_epochs = [Epoch::INITIAL; MAX_INSTALL_ENDPOINTS];
        for (i, &ep_id) in req.ipc_endpoints.iter().enumerate() {
            let ep = self
                .runtime
                .endpoints()
                .get(ep_id)
                .ok_or(KernelError::Ipc(IpcError::EndpointNotFound))?;
            if !ep.open {
                return Err(KernelError::Ipc(IpcError::EndpointClosed));
            }
            if !ep.is_domain_permitted(proc_domain) {
                return Err(KernelError::Ipc(IpcError::CrossDomainDenied));
            }
            ep_epochs[i] = ep.epoch;
        }

        let (authority, cspace) = self.runtime.authority_and_cspace_mut(req.pid, req.epoch)?;
        let mut services = ConstructServices {
            mapper,
            frame_alloc,
            authority,
        };
        let resume = construct_address_space_with_rehydration(
            req,
            initial_frame,
            &mut self.memory,
            &mut services,
            staging,
            cspace,
        )?;

        // Stamp every wired IPC endpoint capability in `cspace` with its exact live
        // `ep.epoch` (preserving slot indices written into StartRecord/auxv without
        // disturbing non-endpoint authority caps sharing a numeric subject ID).
        let ep_class = CapClass::ENDPOINT_SEND.union(CapClass::ENDPOINT_RECV);
        for (&ep_id, &ep_epoch) in req.ipc_endpoints.iter().zip(ep_epochs.iter()) {
            if ep_epoch != req.epoch {
                cspace.rebind_authority_class_epoch(authority, ep_id.0, ep_class, ep_epoch);
            }
        }

        let exec = self
            .memory
            .get(req.pid, req.epoch)
            .ok_or(MemError::ProcessNotFound(req.pid))?
            .exec;

        // Pass `&[]` for `install_caps`: `construct_address_space_with_rehydration`
        // already bound HEAP, endpoint, and `req.install_caps` into `cspace`.
        if let Err(err) = self.runtime.commit_constructed(
            req.pid,
            req.epoch,
            exec,
            resume,
            &[],
            req.ipc_endpoints,
        ) {
            let _ = self
                .memory
                .abort_commit(req.pid, req.epoch, mapper, frame_alloc);
            return Err(KernelError::Ipc(err));
        }

        Ok(resume)
    }

    /// Capture the live stackless `Frame` bytes of a quiescent `(pid, epoch)`
    /// process into `out`.
    ///
    /// Strictly requires `ProcessState::Suspended` or `ProcessState::ParkedOnEndpoint(_)`;
    /// rejects `Running`, `Runnable`, `ShellReserved`, `Faulted`, `Destroyed`, or
    /// stackful processes.
    pub fn capture_process_frame(
        &self,
        pid: ProcessId,
        epoch: Epoch,
        mapper: &X86PageMapper,
        out: &mut [u8],
    ) -> Result<usize, KernelError> {
        let entry = self.runtime.processes().get_live(pid, epoch)?;
        if !matches!(
            entry.state,
            ProcessState::Suspended | ProcessState::ParkedOnEndpoint(_)
        ) {
            return Err(KernelError::Ipc(IpcError::InvalidStateTransition));
        }
        let pm = self
            .memory
            .get(pid, epoch)
            .ok_or(MemError::ProcessNotFound(pid))?;
        Ok(pm.capture_frame(mapper, out)?)
    }

    /// Activate a constructed process on the O(1) `BitmapRunQueue` at `priority`.
    pub fn activate_process(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        entry_endpoint: EndpointId,
        priority: Priority,
    ) -> Result<(), KernelError> {
        self.runtime
            .activate_process_with_priority(pid, epoch, entry_endpoint, priority)?;
        Ok(())
    }

    /// Update a live process's scheduler [`Priority`] in O(1).
    #[inline]
    pub fn set_priority(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        priority: Priority,
    ) -> Result<(), KernelError> {
        self.runtime.set_priority(pid, epoch, priority)?;
        Ok(())
    }

    /// Pop the highest-priority runnable process in O(1) from `BitmapRunQueue`.
    #[inline]
    pub fn dispatch_next(&mut self) -> Option<(ProcessId, Epoch, ResumeContext, bool)> {
        let dispatched = self.runtime.dispatch_next();
        if let Some((pid, epoch, _, is_stackless)) = dispatched
            && crate::kernel::htrace::is_provider_enabled(halos_trace::ProbeProvider::SCHED)
        {
            let domain = self
                .runtime
                .processes()
                .get_live(pid, epoch)
                .map_or(DomainId(0), |p| p.domain);
            crate::kernel::htrace::emit_probe(halos_trace::ProbeEvent::new(
                halos_trace::ProbeProvider::SCHED,
                halos_trace::probe_id::SCHED_SWITCH,
                pid,
                domain,
                [epoch.0, u64::from(is_stackless), 0, 0],
            ));
        }
        dispatched
    }

    /// Yield a `Running` process back to the FIFO tail of its priority queue in O(1).
    #[inline]
    pub fn yield_running(&mut self, pid: ProcessId, epoch: Epoch) -> Result<(), KernelError> {
        self.runtime.yield_running(pid, epoch)?;
        Ok(())
    }

    /// Copy read-only snapshots of all live processes into `out`, backing
    /// `OpSelector::QueryProcessTable`.
    #[inline]
    pub fn query_process_table(&self, out: &mut [ProcessSnapshot]) -> usize {
        self.runtime.snapshot_processes(out)
    }

    /// Atomically tear down `(pid, epoch)` across both [`KernelRuntime`] and
    /// [`ProcessMemoryTable`], reclaiming 100% of data and page-table frames.
    pub fn destroy_process(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<Epoch, KernelError> {
        let next_epoch = epoch.checked_next().ok_or(MemError::EpochExhausted)?;
        self.runtime.destroy_process(pid, epoch)?;
        crate::kernel::htrace::reset_process_cursors(pid);

        if self.memory.get(pid, epoch).is_some() {
            let mem_next = self
                .memory
                .destroy_process(pid, epoch, mapper, frame_alloc)?;
            debug_assert_eq!(mem_next, next_epoch);
        }

        Ok(next_epoch)
    }

    /// Audit cross-table invariants across [`KernelRuntime`] AND verify exact
    /// bijection between [`ProcessMemoryTable`] and live non-`ShellReserved`
    /// entries in [`KernelRuntime`].
    pub fn verify_invariants(&self) -> Result<(), InvariantError> {
        self.runtime.verify_invariants()?;

        let mut snaps = [ProcessSnapshot {
            pid: ProcessId(0),
            epoch: Epoch(0),
            domain: DomainId(0),
            state: ProcessState::Destroyed,
            priority: Priority::DEFAULT,
            entry_endpoint: None,
        }; MAX_PROCESSES];
        let count = self.runtime.snapshot_processes(&mut snaps);

        let mut expected_mem_live = 0usize;
        for snap in &snaps[..count] {
            if snap.state == ProcessState::ShellReserved {
                if self.memory.get_by_pid(snap.pid).is_some() {
                    return Err(InvariantError::InvalidProcessMetadata(snap.pid));
                }
            } else {
                if self.memory.get(snap.pid, snap.epoch).is_none() {
                    return Err(InvariantError::InvalidProcessMetadata(snap.pid));
                }
                expected_mem_live += 1;
            }
        }

        if self.memory.live_count() != expected_mem_live {
            return Err(InvariantError::LiveProcessCountDrift);
        }

        Ok(())
    }
}
