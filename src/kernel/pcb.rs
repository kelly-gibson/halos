//! Unified kernel `ProcessControlBlock` coordinator (`KernelCoordinator`),
//! production Ring-0 [`Ring0Reclaimer`], and centralized `CapGrantSpec` resolver.
//!
//! Eliminates split `CSpace` ownership, `CapSecret`, MAC re-signing, and fixed
//! `StagedFrame` arrays by pairing [`ProcessMemoryTable`] (`X86PageTableRoot`
//! mappings + `OwnedFrameChain` linear reclamation) with [`KernelRuntime`]
//! (live [`DomainTable`], O(1) `BitmapRunQueue` scheduler, generational
//! `EndpointTable`, and the single authoritative MAC-free [`CSpace`]).

use halos_abi::{
    CapClass, CapGrantSpec, DomainId, DomainPolicy, EndpointId, Epoch, FaultKind,
    FaultNotification, IoClass, KernelEvent, MAX_SLOT_MUTATIONS, ModuleId, MountRights, PciBdf,
    ProcessId, ResumeContext, SlotMutation, SlotOp, TraceClass, TraceScope, VolumeId,
};
use halos_cap::{
    AuthorityScope, BootImageHandle, CSpaceSlotEntry, CapError, CapReclaimer, DomainHandle,
    DomainTable, EndpointHandle, KernelCap, MAX_DOMAINS, OwnedDeviceGrant, OwnedIoQueueGrant,
    OwnedShutdownGrant, OwnedTraceSession, OwnedVfsMount, TraceSessionHandle, VfsMountHandle,
};
use halos_ipc::{
    CommitConstructedSpec, CreateProcessShellSpec, EvictedWaiters, InvariantError, IpcError,
    KernelRuntime, MAX_PROCESSES, Priority, ProcessSnapshot, ProcessState,
};
use halos_kmem::FrameAllocator;
use halos_mem::{
    ConstructRequest, MemError, ProcessMemoryTable, stage_address_space_for_commit,
};

use crate::arch::paging::{X86PageMapper, X86PageTableRoot};
use crate::arch::pci;
use crate::boot::modules::BootModuleRegistry;
use crate::kernel::htrace;
use crate::kernel::io_caps::{IoResourceTracker, MAX_IO_TRACKED_DEVICES};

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

/// Production Ring-0 [`CapReclaimer`] connecting every `CSpace` revocation,
/// `RebindCapabilities` overwrite, `LeaseUntilReply` auto-revocation, and
/// process/domain teardown unconditionally to hardware I/O (`IoResourceTracker`),
/// `ProcessMemory` `DmaPinned -> UserRam` unpinning, and HTrace
/// (`htrace::destroy_session`) (`HALOS-MEMORY §5.2`, `QA-004`, `QA-008`, `MF-2`).
pub struct Ring0Reclaimer<'a, const MAX_PROCS: usize> {
    io_tracker: &'a mut IoResourceTracker,
    memory: &'a mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
    mapper: &'a mut X86PageMapper,
    frame_alloc: &'a FrameAllocator,
    pending_credits: [(Option<DomainHandle>, u32); MAX_IO_TRACKED_DEVICES],
    credit_len: usize,
}

impl<'a, const MAX_PROCS: usize> Ring0Reclaimer<'a, MAX_PROCS> {
    /// Construct a full Ring-0 reclaimer wired to hardware I/O & page tables.
    #[inline]
    pub fn full(
        io_tracker: &'a mut IoResourceTracker,
        memory: &'a mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
        mapper: &'a mut X86PageMapper,
        frame_alloc: &'a FrameAllocator,
    ) -> Self {
        Self {
            io_tracker,
            memory,
            mapper,
            frame_alloc,
            pending_credits: [(None, 0); MAX_IO_TRACKED_DEVICES],
            credit_len: 0,
        }
    }

    /// Flush all deferred DMA frame credits accumulated during capability
    /// reclamation back into `domains` (`MF-4`).
    #[inline]
    pub fn flush_domain_credits(&mut self, domains: &mut DomainTable) {
        for slot in self.pending_credits[..self.credit_len].iter_mut() {
            if let (Some(dom), frames) = *slot {
                domains.credit_frames(dom, frames);
            }
            *slot = (None, 0);
        }
        self.credit_len = 0;
    }
}

impl<const MAX_PROCS: usize> CapReclaimer for Ring0Reclaimer<'_, MAX_PROCS> {
    fn reclaim_device_io(&mut self, bdf: PciBdf, _iommu_domain: DomainId, _rights: IoClass) {
        if let Some((dom, freed)) =
            self.io_tracker
                .reclaim_by_bdf(bdf, self.memory, self.mapper, self.frame_alloc)
            && self.credit_len < MAX_IO_TRACKED_DEVICES
        {
            self.pending_credits[self.credit_len] = (Some(dom), freed);
            self.credit_len += 1;
        }
    }

    fn reclaim_io_queue(&mut self, bdf: PciBdf, _queue_index: u16, _max_descriptors: u16) {
        if pci::virtio_blk_device().is_some_and(|d| d.bdf() == bdf) {
            let _ = pci::reset_virtio_blk_device(false);
        }
    }

    fn reclaim_trace_session(
        &mut self,
        handle: TraceSessionHandle,
        _scope: TraceScope,
        _owner_domain: DomainId,
        _ring_pages_per_cpu: u16,
        _exclude_owner_domain: bool,
        _rights: TraceClass,
    ) {
        htrace::destroy_session(handle);
    }

    fn reclaim_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: VolumeId,
        _volume_epoch: Epoch,
        _rights: MountRights,
    ) {
        // Persistent VfsMountRegistry lands in v0.6-M6.
    }

    fn reclaim_shutdown(&mut self) {}

    fn clone_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: VolumeId,
        _volume_epoch: Epoch,
        _new_rights: MountRights,
    ) -> Result<OwnedVfsMount, CapError> {
        Err(CapError::InvalidGrantSpec)
    }
}

/// Pre-resolved Ring-0 kernel handles for one batch of up to `MAX_SLOT_MUTATIONS`
/// `CapGrantSpec` entries (avoids overlapping borrows against `KernelRuntime`
/// while keeping grant resolution 100% centralized and auditable).
#[derive(Copy, Clone, Debug)]
pub struct ResolvedGrantTable {
    grant_domain: DomainHandle,
    target_domain_id: DomainId,
    endpoints: [Option<(EndpointId, EndpointHandle)>; MAX_SLOT_MUTATIONS],
    ep_len: usize,
    images: [Option<(ModuleId, BootImageHandle)>; MAX_SLOT_MUTATIONS],
    img_len: usize,
    supervisor_domains: [Option<(DomainId, DomainHandle)>; MAX_SLOT_MUTATIONS],
    dom_len: usize,
    trace_proc_domains: [Option<(ProcessId, DomainId)>; MAX_SLOT_MUTATIONS],
    trace_proc_len: usize,
    virtio_bdf: Option<PciBdf>,
}

impl ResolvedGrantTable {
    /// Pre-resolve all endpoint, boot-image, domain, and trace-target handles
    /// referenced by `mutations` from immutable views of `runtime` and `modules`.
    ///
    /// When `caller_rights` is `Some(rights)`, enforces caller supervisory
    /// privilege gates (`IPC_ROUTE`, `SANDBOX`, `SENTINEL_CORE`) fail-closed
    /// before any mutation executes.
    pub fn prepare(
        runtime: &KernelRuntime,
        modules: Option<&BootModuleRegistry>,
        grant_domain: DomainHandle,
        target_domain: DomainHandle,
        caller_rights: Option<CapClass>,
        mutations: &[SlotMutation],
    ) -> Result<Self, CapError> {
        let target_domain_id = runtime.domains().domain_id_of(target_domain)?;
        let mut out = Self {
            grant_domain,
            target_domain_id,
            endpoints: [None; MAX_SLOT_MUTATIONS],
            ep_len: 0,
            images: [None; MAX_SLOT_MUTATIONS],
            img_len: 0,
            supervisor_domains: [None; MAX_SLOT_MUTATIONS],
            dom_len: 0,
            trace_proc_domains: [None; MAX_SLOT_MUTATIONS],
            trace_proc_len: 0,
            virtio_bdf: pci::virtio_blk_device().map(|d| d.bdf()),
        };

        for m in mutations {
            let SlotOp::Replace(spec) = m.op else {
                continue;
            };
            match spec {
                CapGrantSpec::DelegateFromCaller { .. } => {}
                CapGrantSpec::MintEndpoint { endpoint, .. } => {
                    if let Some(cr) = caller_rights
                        && !CapClass::IPC_ROUTE.is_subset_of(cr)
                    {
                        return Err(CapError::InsufficientRights);
                    }
                    let ep_handle = runtime
                        .endpoints()
                        .resolve_handle(endpoint)
                        .ok_or(CapError::InvalidGrantSpec)?;
                    if !out.endpoints[..out.ep_len]
                        .iter()
                        .flatten()
                        .any(|&(id, _)| id == endpoint)
                        && out.ep_len < MAX_SLOT_MUTATIONS
                    {
                        out.endpoints[out.ep_len] = Some((endpoint, ep_handle));
                        out.ep_len += 1;
                    }
                }
                CapGrantSpec::MintImageRead { module_id } => {
                    if let Some(cr) = caller_rights
                        && !CapClass::CONSTRUCT.is_subset_of(cr)
                        && !CapClass::PROC_LIFECYCLE.is_subset_of(cr)
                    {
                        return Err(CapError::InsufficientRights);
                    }
                    let reg = modules.ok_or(CapError::InvalidGrantSpec)?;
                    let rec = reg.get(module_id).ok_or(CapError::InvalidGrantSpec)?;
                    if !out.images[..out.img_len]
                        .iter()
                        .flatten()
                        .any(|&(id, _)| id == module_id)
                        && out.img_len < MAX_SLOT_MUTATIONS
                    {
                        out.images[out.img_len] = Some((module_id, rec.handle));
                        out.img_len += 1;
                    }
                }
                CapGrantSpec::MintDeviceIo { bdf, rights, .. } => {
                    if let Some(cr) = caller_rights
                        && !CapClass::SANDBOX.is_subset_of(cr)
                    {
                        return Err(CapError::InsufficientRights);
                    }
                    if rights.is_empty() || out.virtio_bdf != Some(bdf) {
                        return Err(CapError::InvalidGrantSpec);
                    }
                }
                CapGrantSpec::MintIoQueue {
                    bdf,
                    max_descriptors,
                    ..
                } => {
                    if let Some(cr) = caller_rights
                        && !CapClass::SANDBOX.is_subset_of(cr)
                    {
                        return Err(CapError::InsufficientRights);
                    }
                    if max_descriptors == 0 || out.virtio_bdf != Some(bdf) {
                        return Err(CapError::InvalidGrantSpec);
                    }
                }
                CapGrantSpec::MintTraceSession { scope, rights, .. } => {
                    if let Some(cr) = caller_rights
                        && !CapClass::OBSERVE.is_subset_of(cr)
                    {
                        return Err(CapError::InsufficientRights);
                    }
                    if rights.is_empty() {
                        return Err(CapError::InvalidRights);
                    }
                    if let TraceScope::Process(target_pid) = scope {
                        let proc_dom = runtime
                            .processes()
                            .get(target_pid)
                            .filter(|p| p.state.is_live())
                            .map(|p| p.domain)
                            .ok_or(CapError::InvalidGrantSpec)?;
                        if out.trace_proc_len < MAX_SLOT_MUTATIONS {
                            out.trace_proc_domains[out.trace_proc_len] =
                                Some((target_pid, proc_dom));
                            out.trace_proc_len += 1;
                        }
                    }
                }
                CapGrantSpec::MintSupervisor {
                    target_domain: sup_dom,
                    rights,
                } => {
                    if let Some(cr) = caller_rights
                        && (!CapClass::SANDBOX.is_subset_of(cr) || !rights.is_subset_of(cr))
                    {
                        return Err(CapError::InsufficientRights);
                    }
                    let dh = runtime
                        .domains()
                        .lookup_by_id(sup_dom)
                        .ok_or(CapError::DomainNotFound)?;
                    if out.dom_len < MAX_SLOT_MUTATIONS {
                        out.supervisor_domains[out.dom_len] = Some((sup_dom, dh));
                        out.dom_len += 1;
                    }
                }
                CapGrantSpec::MintShutdown => {
                    if let Some(cr) = caller_rights
                        && !CapClass::SANDBOX.is_subset_of(cr)
                    {
                        return Err(CapError::InsufficientRights);
                    }
                }
                CapGrantSpec::MintVfsMount { .. } => {
                    return Err(CapError::InvalidGrantSpec);
                }
            }
        }
        Ok(out)
    }

    /// Resolve a single [`CapGrantSpec`] into an armed [`CSpaceSlotEntry`].
    pub fn resolve<R: CapReclaimer>(
        &self,
        spec: &CapGrantSpec,
        _reclaimer: &mut R,
    ) -> Result<CSpaceSlotEntry, CapError> {
        let cap = match *spec {
            CapGrantSpec::DelegateFromCaller { .. } => return Err(CapError::InvalidGrantSpec),
            CapGrantSpec::MintEndpoint { endpoint, rights } => {
                let (_, ep) = self.endpoints[..self.ep_len]
                    .iter()
                    .flatten()
                    .copied()
                    .find(|&(id, _)| id == endpoint)
                    .ok_or(CapError::InvalidGrantSpec)?;
                KernelCap::Endpoint { ep, rights }
            }
            CapGrantSpec::MintImageRead { module_id } => {
                let (_, image) = self.images[..self.img_len]
                    .iter()
                    .flatten()
                    .copied()
                    .find(|&(id, _)| id == module_id)
                    .ok_or(CapError::InvalidGrantSpec)?;
                KernelCap::ImageRead {
                    image,
                    module_id,
                    lease_reply_ep: None,
                }
            }
            CapGrantSpec::MintDeviceIo {
                bdf,
                iommu_domain,
                rights,
            } => {
                if rights.is_empty() || self.virtio_bdf != Some(bdf) {
                    return Err(CapError::InvalidGrantSpec);
                }
                KernelCap::DeviceIo {
                    grant: OwnedDeviceGrant::new(bdf, iommu_domain),
                    rights,
                }
            }
            CapGrantSpec::MintIoQueue {
                bdf,
                queue_index,
                max_descriptors,
            } => {
                if max_descriptors == 0 || self.virtio_bdf != Some(bdf) {
                    return Err(CapError::InvalidGrantSpec);
                }
                KernelCap::IoQueue {
                    grant: OwnedIoQueueGrant::new(bdf, queue_index, max_descriptors),
                }
            }
            CapGrantSpec::MintTraceSession {
                scope,
                rights,
                ring_pages_per_cpu,
                exclude_owner_domain,
            } => {
                if rights.is_empty() {
                    return Err(CapError::InvalidRights);
                }
                let handle = htrace::create_session(scope)?;
                let session = match scope {
                    TraceScope::System => OwnedTraceSession::new_system(
                        handle,
                        self.target_domain_id,
                        ring_pages_per_cpu,
                        exclude_owner_domain,
                    ),
                    TraceScope::Domain(dom) => OwnedTraceSession::new_domain(
                        handle,
                        dom,
                        self.target_domain_id,
                        ring_pages_per_cpu,
                        exclude_owner_domain,
                    ),
                    TraceScope::Process(target_pid) => {
                        let Some((_, proc_dom)) = self.trace_proc_domains[..self.trace_proc_len]
                            .iter()
                            .flatten()
                            .copied()
                            .find(|&(p, _)| p == target_pid)
                        else {
                            htrace::destroy_session(handle);
                            return Err(CapError::InvalidGrantSpec);
                        };
                        OwnedTraceSession::new_process(
                            handle,
                            target_pid,
                            proc_dom,
                            self.target_domain_id,
                            ring_pages_per_cpu,
                            exclude_owner_domain,
                        )
                    }
                };
                KernelCap::Trace { session, rights }
            }
            CapGrantSpec::MintSupervisor {
                target_domain,
                rights,
            } => {
                let (_, dh) = self.supervisor_domains[..self.dom_len]
                    .iter()
                    .flatten()
                    .copied()
                    .find(|&(id, _)| id == target_domain)
                    .ok_or(CapError::DomainNotFound)?;
                let scope = if target_domain.get() == 1 {
                    AuthorityScope::System
                } else {
                    AuthorityScope::Domain(dh)
                };
                KernelCap::Authority { scope, rights }
            }
            CapGrantSpec::MintShutdown => KernelCap::SystemShutdown {
                grant: OwnedShutdownGrant::new(),
            },
            CapGrantSpec::MintVfsMount { .. } => return Err(CapError::InvalidGrantSpec),
        };
        Ok(CSpaceSlotEntry::new(self.grant_domain, cap))
    }
}

/// Unified kernel coordinator coupling [`ProcessMemoryTable`] (x86_64 hardware
/// page tables), [`KernelRuntime`] (live `DomainTable`, O(1) bitmap scheduler,
/// generational endpoints, and single authoritative `CSpace`), and
/// [`IoResourceTracker`] (hardware MMIO/DMA ownership; `MF-2`).
pub struct KernelCoordinator<const MAX_PROCS: usize> {
    memory: ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
    runtime: KernelRuntime,
    io_tracker: IoResourceTracker,
}

impl<const MAX_PROCS: usize> Default for KernelCoordinator<MAX_PROCS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PROCS: usize> KernelCoordinator<MAX_PROCS> {
    /// Create a fresh MAC-free [`KernelCoordinator`] (const-evaluable for `.bss` statics).
    #[allow(clippy::large_unopt_stack_frames)]
    #[inline]
    pub const fn new() -> Self {
        Self {
            memory: ProcessMemoryTable::new(),
            runtime: KernelRuntime::new(),
            io_tracker: IoResourceTracker::new(),
        }
    }

    /// Borrow the underlying hardware [`ProcessMemoryTable`].
    #[inline]
    pub const fn memory(&self) -> &ProcessMemoryTable<X86PageTableRoot, MAX_PROCS> {
        &self.memory
    }

    /// Mutably borrow the underlying hardware [`ProcessMemoryTable`].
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

    /// Borrow the unified Ring-0 [`IoResourceTracker`].
    #[inline]
    pub const fn io_tracker(&self) -> &IoResourceTracker {
        &self.io_tracker
    }

    /// Simultaneously borrow `&mut KernelRuntime`, `&mut ProcessMemoryTable`,
    /// and `&mut IoResourceTracker` so `LiveKernelSession` can unconditionally
    /// construct a full [`Ring0Reclaimer`] with zero `unsafe`.
    #[inline]
    pub(crate) fn split_mut(
        &mut self,
    ) -> (
        &mut KernelRuntime,
        &mut ProcessMemoryTable<X86PageTableRoot, MAX_PROCS>,
        &mut IoResourceTracker,
    ) {
        (&mut self.runtime, &mut self.memory, &mut self.io_tracker)
    }

    /// Borrow the live Ring-0 [`DomainTable`].
    #[inline]
    pub const fn domains(&self) -> &DomainTable {
        self.runtime.domains()
    }

    /// Register a top-level root failure domain in the live Ring-0 [`DomainTable`].
    #[inline]
    pub fn create_root_domain(
        &mut self,
        id: DomainId,
        policy: DomainPolicy,
    ) -> Result<DomainHandle, KernelError> {
        Ok(self.runtime.create_root_domain(id, policy)?)
    }

    /// Derive a monotonically attenuated child failure domain in [`DomainTable`].
    #[inline]
    pub fn create_child_domain(
        &mut self,
        parent: DomainHandle,
        child_id: DomainId,
        policy: DomainPolicy,
    ) -> Result<DomainHandle, KernelError> {
        Ok(self.runtime.create_child_domain(parent, child_id, policy)?)
    }

    /// Revoke a failure domain and its entire descendant subtree, unconditionally
    /// running full [`Ring0Reclaimer`] (`IoResourceTracker` + `DmaPinned -> UserRam`
    /// unpinning + `htrace::destroy_session`) and tearing down all endpoints,
    /// processes, `CSpace` grants, and hardware `ProcessMemory` (`MF-2`, `MF-4`).
    pub fn revoke_domain_subtree(
        &mut self,
        root: DomainHandle,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<usize, KernelError> {
        // Snapshot live processes before revocation so we reclaim their ProcessMemory too.
        let mut snaps: [Option<ProcessSnapshot>; MAX_PROCESSES] = [None; MAX_PROCESSES];
        let snap_count = self.runtime.snapshot_processes(&mut snaps);

        let mut revoked: [Option<DomainHandle>; MAX_DOMAINS] = [None; MAX_DOMAINS];
        let count = {
            let mut reclaimer =
                Ring0Reclaimer::full(&mut self.io_tracker, &mut self.memory, mapper, frame_alloc);
            let res = self
                .runtime
                .revoke_domain_subtree(root, &mut revoked, &mut reclaimer);
            reclaimer.flush_domain_credits(self.runtime.domains_mut());
            res?
        };

        // Reclaim ProcessMemory (and any remaining IO ownership) for every destroyed process.
        for snap in snaps[..snap_count].iter().flatten() {
            let still_live = self
                .runtime
                .processes()
                .get_live(snap.pid, snap.epoch)
                .is_ok();
            if !still_live {
                self.io_tracker.cleanup_process(
                    snap.pid,
                    snap.epoch,
                    &mut self.memory,
                    self.runtime.domains_mut(),
                    (mapper, frame_alloc),
                );
                if self.memory.get(snap.pid, snap.epoch).is_some() {
                    let _ = self.memory.destroy_process(
                        snap.pid,
                        snap.epoch,
                        mapper,
                        frame_alloc,
                        self.runtime.domains_mut(),
                    );
                }
            }
        }
        Ok(count)
    }

    /// Create a strictly domain-scoped IPC endpoint.
    #[inline]
    pub fn create_endpoint(
        &mut self,
        id: EndpointId,
        domain: DomainHandle,
        epoch: Epoch,
    ) -> Result<EndpointHandle, KernelError> {
        Ok(self.runtime.create_endpoint(id, domain, epoch)?)
    }

    /// Create an explicitly cross-domain bridged IPC endpoint.
    #[inline]
    pub fn create_bridged_endpoint(
        &mut self,
        id: EndpointId,
        domain: DomainHandle,
        peer_domain: DomainHandle,
        epoch: Epoch,
    ) -> Result<EndpointHandle, KernelError> {
        Ok(self
            .runtime
            .create_bridged_endpoint(id, domain, peer_domain, epoch)?)
    }

    /// Close an IPC endpoint via full [`Ring0Reclaimer`] and wake any evicted
    /// parked waiters onto the run queue (`MF-2`).
    pub fn close_endpoint(
        &mut self,
        id: EndpointId,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<EvictedWaiters, KernelError> {
        let mut reclaimer =
            Ring0Reclaimer::full(&mut self.io_tracker, &mut self.memory, mapper, frame_alloc);
        let res = self.runtime.close_endpoint(id, &mut reclaimer);
        reclaimer.flush_domain_credits(self.runtime.domains_mut());
        Ok(res?)
    }

    /// Non-destructively peek at the oldest pending [`KernelEvent`].
    #[inline]
    pub fn peek_kernel_event(&self) -> Option<&KernelEvent> {
        self.runtime.peek_kernel_event()
    }

    /// Pop the oldest pending [`KernelEvent`].
    #[inline]
    pub fn pop_kernel_event(&mut self) -> Option<KernelEvent> {
        self.runtime.pop_kernel_event()
    }

    /// Report a hardware or capability fault for `(pid, epoch)`, unconditionally
    /// running full [`IoResourceTracker`] + [`Ring0Reclaimer`] `DmaPinned -> UserRam`
    /// unpinning & `CSpace` drain and queuing an exact-once `KernelEvent::Fault` (`MF-2`).
    pub fn report_fault(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        fault_kind: FaultKind,
        ip: u64,
        timestamp: u64,
        hw: (&mut X86PageMapper, &FrameAllocator),
    ) -> Result<FaultNotification, KernelError> {
        let (mapper, frame_alloc) = hw;
        self.io_tracker.cleanup_process(
            pid,
            epoch,
            &mut self.memory,
            self.runtime.domains_mut(),
            (mapper, frame_alloc),
        );
        let mut reclaimer =
            Ring0Reclaimer::full(&mut self.io_tracker, &mut self.memory, mapper, frame_alloc);
        let res = self
            .runtime
            .report_fault(pid, epoch, fault_kind, ip, timestamp, &mut reclaimer);
        reclaimer.flush_domain_credits(self.runtime.domains_mut());
        Ok(res?)
    }

    /// Reserve `(pid, epoch)` in `ShellReserved` and atomically apply
    /// `initial_mutations` into its single authoritative [`halos_cap::CSpace`]
    /// using a full [`Ring0Reclaimer`] (`MF-2`).
    pub fn create_process_shell(
        &mut self,
        spec: CreateProcessShellSpec<'_>,
        resolve_grant: impl FnMut(
            &CapGrantSpec,
            &mut Ring0Reclaimer<'_, MAX_PROCS>,
        ) -> Result<CSpaceSlotEntry, CapError>,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<(), KernelError> {
        let mut reclaimer =
            Ring0Reclaimer::full(&mut self.io_tracker, &mut self.memory, mapper, frame_alloc);
        let res = self
            .runtime
            .create_process_shell(spec, resolve_grant, &mut reclaimer);
        reclaimer.flush_domain_credits(self.runtime.domains_mut());
        let _ = res?;
        Ok(())
    }

    /// Atomically construct a process address space directly into `KernelRuntime`'s
    /// single authoritative `CSpace` (zero `StagedFrame` cap, zero `CapSecret`)
    /// and commit both [`ProcessMemoryTable`] and [`KernelRuntime`] using a full
    /// [`Ring0Reclaimer`] (`MF-2`, `MF-4`, `MF-5`).
    pub fn construct_process(
        &mut self,
        req: &ConstructRequest<'_>,
        caller: Option<(ProcessId, Epoch)>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(
            &CapGrantSpec,
            &mut Ring0Reclaimer<'_, MAX_PROCS>,
        ) -> Result<CSpaceSlotEntry, CapError>,
    ) -> Result<ResumeContext, KernelError> {
        self.construct_process_with_rehydration(req, (None, caller), hw, resolve_grant)
    }

    /// Atomically construct a process address space with optional stackless
    /// continuation `initial_frame` rehydration across arbitrary ASLR
    /// `synth_va_base` / `manifest.load_bias`.
    ///
    /// Commits `apply_slot_mutations` + `install_self_heap` ONLY as the final
    /// infallible step once memory staging & `write_virt_bytes` have succeeded,
    /// using a full [`Ring0Reclaimer`] (`MF-2`, `MF-4`, `MF-5`).
    pub fn construct_process_with_rehydration(
        &mut self,
        req: &ConstructRequest<'_>,
        context: (Option<&[u8]>, Option<(ProcessId, Epoch)>),
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(
            &CapGrantSpec,
            &mut Ring0Reclaimer<'_, MAX_PROCS>,
        ) -> Result<CSpaceSlotEntry, CapError>,
    ) -> Result<ResumeContext, KernelError> {
        let (initial_frame, caller) = context;
        let (mapper, frame_alloc) = hw;
        // Validate shell precondition before allocating any physical frames.
        let entry = self.runtime.processes().get_live(req.pid, req.epoch)?;
        if entry.state != ProcessState::ShellReserved {
            return Err(KernelError::Ipc(IpcError::InvalidStateTransition));
        }

        // Phase 1: Stage memory + write StartRecord/stack image without mutating CSpace or table!
        let staged = {
            let (domains, _target_domain, target_cspace, caller_cspace) = self
                .runtime
                .construct_borrow_mut((req.pid, req.epoch), caller)?;
            stage_address_space_for_commit(
                req,
                initial_frame,
                &self.memory,
                (mapper, frame_alloc, domains),
                (&*target_cspace, caller_cspace.as_deref()),
            )?
        };
        let heap_region_id = staged.heap_region_id();
        let exec = staged.exec();

        // Phase 2: Commit CSpace mutations + CapSlot(0) self-HEAP using a FULL Ring0Reclaimer!
        let cspace_res: Result<(), KernelError> = {
            let mut reclaimer =
                Ring0Reclaimer::full(&mut self.io_tracker, &mut self.memory, mapper, frame_alloc);
            let res = (|| -> Result<(), KernelError> {
                let (domains, _target_domain, target_cspace, caller_cspace) = self
                    .runtime
                    .construct_borrow_mut((req.pid, req.epoch), caller)?;
                target_cspace
                    .apply_slot_mutations(
                        domains,
                        req.target_domain,
                        req.install_mutations,
                        caller_cspace,
                        resolve_grant,
                        &mut reclaimer,
                    )
                    .map_err(|e| KernelError::Mem(e.into()))?;
                target_cspace
                    .install_self_heap(
                        domains,
                        req.target_domain,
                        req.grant_domain,
                        req.pid,
                        heap_region_id,
                        req.epoch,
                    )
                    .map_err(|e| KernelError::Mem(e.into()))?;
                Ok(())
            })();
            reclaimer.flush_domain_credits(self.runtime.domains_mut());
            res
        };
        if let Err(err) = cspace_res {
            staged.rollback(mapper, frame_alloc, self.runtime.domains_mut());
            return Err(err);
        }

        // Phase 3: Infallible ProcessMemoryTable & KernelRuntime publication!
        let resume = staged
            .commit(
                &mut self.memory,
                mapper,
                frame_alloc,
                self.runtime.domains_mut(),
            )
            .map_err(KernelError::Mem)?;

        let commit_res = {
            let mut reclaimer =
                Ring0Reclaimer::full(&mut self.io_tracker, &mut self.memory, mapper, frame_alloc);
            let res = self.runtime.commit_constructed(
                CommitConstructedSpec {
                    pid: req.pid,
                    epoch: req.epoch,
                    exec,
                    resume,
                    heap_region: None,
                    caller: None,
                    mutations: &[],
                },
                |_, _| Err(CapError::InvalidGrantSpec),
                &mut reclaimer,
            );
            reclaimer.flush_domain_credits(self.runtime.domains_mut());
            res
        };
        if let Err(err) = commit_res {
            let _ = self.memory.abort_commit(
                req.pid,
                req.epoch,
                mapper,
                frame_alloc,
                self.runtime.domains_mut(),
            );
            return Err(KernelError::Ipc(err));
        }

        Ok(resume)
    }

    /// Capture the live stackless `Frame` bytes of a quiescent `(pid, epoch)`
    /// process into `out`.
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
            ProcessState::QuiescentAwait
                | ProcessState::ParkedOnEndpoint(_)
                | ProcessState::Suspended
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
            && htrace::is_provider_enabled(halos_trace::ProbeProvider::SCHED)
        {
            let domain = self
                .runtime
                .processes()
                .get_live(pid, epoch)
                .ok()
                .map(|p| p.domain);
            htrace::emit_probe(halos_trace::ProbeEvent::new_optional(
                halos_trace::ProbeProvider::SCHED,
                halos_trace::probe_id::SCHED_SWITCH,
                Some(pid),
                domain,
                [epoch.get(), u64::from(is_stackless), 0, 0],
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

    /// Copy read-only snapshots of all live processes into `out`.
    #[inline]
    pub fn query_process_table(&self, out: &mut [Option<ProcessSnapshot>]) -> usize {
        self.runtime.snapshot_processes(out)
    }

    /// Atomically tear down `(pid, epoch)` across [`IoResourceTracker`],
    /// [`KernelRuntime`], and [`ProcessMemoryTable`], unconditionally running
    /// full [`Ring0Reclaimer`] `DmaPinned -> UserRam` unpinning, draining its
    /// `CSpace`, reclaiming 100% of data and page-table frames, and crediting
    /// `DomainTable` (`MF-2`, `MF-4`).
    pub fn destroy_process(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<Epoch, KernelError> {
        let next_epoch = epoch.checked_next().ok_or(MemError::EpochExhausted)?;
        self.io_tracker.cleanup_process(
            pid,
            epoch,
            &mut self.memory,
            self.runtime.domains_mut(),
            (mapper, frame_alloc),
        );
        {
            let mut reclaimer =
                Ring0Reclaimer::full(&mut self.io_tracker, &mut self.memory, mapper, frame_alloc);
            let res = self.runtime.destroy_process(pid, epoch, &mut reclaimer);
            reclaimer.flush_domain_credits(self.runtime.domains_mut());
            res?;
        }

        if self.memory.get(pid, epoch).is_some() {
            let mem_next = self.memory.destroy_process(
                pid,
                epoch,
                mapper,
                frame_alloc,
                self.runtime.domains_mut(),
            )?;
            debug_assert_eq!(mem_next, next_epoch);
        }

        Ok(next_epoch)
    }

    /// Audit cross-table invariants across [`KernelRuntime`] AND verify exact
    /// bijection between [`ProcessMemoryTable`] and live non-`ShellReserved`
    /// entries in [`KernelRuntime`].
    pub fn verify_invariants(&self) -> Result<(), InvariantError> {
        self.runtime.verify_invariants()?;

        let mut snaps: [Option<ProcessSnapshot>; MAX_PROCESSES] = [None; MAX_PROCESSES];
        let count = self.runtime.snapshot_processes(&mut snaps);

        let mut expected_mem_live = 0usize;
        for snap in snaps[..count].iter().flatten() {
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
