//! Single-root Ring-0 kernel coordinator (`KernelCoordinator`), production
//! [`Ring0CapReclaimer`] + [`Ring0MemReclaimer`], and centralized `CapGrantSpec`
//! resolver (`QA-011`, `QA-013`, `QA-015`).
//!
//! `ProcessMemoryTable` is permanently deleted: every live process's
//! [`ProcessMemory<X86PublishedRoot>`] and [`SavedProcessCtx`] live inline
//! inside [`Ring0Runtime`] (`KernelRuntime<ProcessMemory<X86PublishedRoot>, SavedProcessCtx>`).

use core::cell::Cell;

use halos_abi::{
    CORE_POLL_STACK_TOP_VA, CapClass, CapGrantSpec, DomainId, DomainPolicy, EndpointId, Epoch,
    FaultKind, FaultNotification, IoClass, KernelEvent, MAX_SLOT_MUTATIONS, ModuleId, MountRights,
    PciBdf, ProcessId, SentinelFaultEvent, SlotMutation, SlotOp, SyscallStatus, TraceClass,
    TraceScope, VolumeId,
};
use halos_cap::{
    AuthorityScope, BootImageHandle, CSpaceSlotEntry, CapError, CapReclaimer, DomainHandle,
    DomainTable, EndpointHandle, KernelCap, MAX_DOMAINS, OwnedDeviceGrant, OwnedIoQueueGrant,
    OwnedShutdownGrant, OwnedTraceSession, OwnedVfsMount, TraceSessionHandle, VfsMountHandle,
};
use halos_ipc::{
    CommitConstructedSpec, CreateProcessShellSpec, FaultReport, InvariantError, IpcError,
    KernelReclaimers, KernelRuntime, MemReclaimer, Priority, ProcessSlotState, ProcessSnapshot,
    SlotRole, WakeReason, WokenWaiters,
};
use halos_kmem::{FrameAllocator, OnceInit};
use halos_mem::{
    ConstructRequest, ExecState, MemError, ProcessMemory, TopologyStateFrames,
    reclaim_published_memory, reclaim_published_root_and_frames, stage_address_space_standalone,
};

use crate::arch::context::SavedProcessCtx;
use crate::arch::paging::{X86PageMapper, X86PublishedRoot};
use crate::arch::pci;
use crate::boot::modules::BootModuleRegistry;
use crate::kernel::htrace;
use crate::kernel::io_caps::{
    DeferredDomainCredits, DeferredIoReclaim, IoResetRecord, IoResourceTracker,
    MAX_IO_TRACKED_DEVICES,
};

/// Single-root Ring-0 kernel runtime embedding both [`ProcessMemory<X86PublishedRoot>`]
/// and [`SavedProcessCtx`] directly inside `ProcessSlotState` (`QA-013`, `QA-015`).
pub type Ring0Runtime = KernelRuntime<ProcessMemory<X86PublishedRoot>, SavedProcessCtx>;

/// Single boot-allocated 33-frame permanent `FrameState::KernelStatic`
/// `TopologyStateRegion` backing `SupervisorCore` across all recovery epochs
/// (`SENTINEL-SPEC §4.3.2`, `QA-023`, `QA-024 §4`).
static TOPOLOGY_STATE_FRAMES: OnceInit<TopologyStateFrames> = OnceInit::new();

/// Allocate and seal the single boot-lifetime 33-frame `TopologyStateFrames`
/// once per boot (idempotent if already initialized).
pub fn init_topology_state_frames(
    frame_alloc: &'static FrameAllocator,
    initial_core_epoch: Epoch,
) -> Result<&'static TopologyStateFrames, MemError> {
    if let Some(existing) = TOPOLOGY_STATE_FRAMES.get() {
        return Ok(existing);
    }
    let mut mapper = X86PageMapper::new(frame_alloc, crate::arch::core_id());
    let frames =
        TopologyStateFrames::allocate_kernel_static(frame_alloc, &mut mapper, initial_core_epoch)?;
    Ok(match TOPOLOGY_STATE_FRAMES.try_init(frames) {
        Ok(r) => r,
        Err(_) => TOPOLOGY_STATE_FRAMES
            .get()
            .expect("OnceInit already initialized"),
    })
}

/// Access the globally allocated 33-frame `TopologyStateFrames`, if initialized.
#[inline]
pub fn topology_state_frames() -> Option<&'static TopologyStateFrames> {
    TOPOLOGY_STATE_FRAMES.get()
}

/// Ensure the single boot-allocated `TopologyStateFrames` exists and reset all
/// 33 frames (zeroing Banks A/B and writing `KernelRecoveryHeader::cold_boot`)
/// between bare-metal `#[test_case]` runs so `leaked_frames == 0` holds
/// deterministically across every test (`QA-024 §4`).
#[cfg(test)]
pub fn reset_topology_state_frames_for_test(
    frame_alloc: &'static FrameAllocator,
    initial_core_epoch: Epoch,
) -> &'static TopologyStateFrames {
    use halos_mem::PageMapper;
    let topo = init_topology_state_frames(frame_alloc, initial_core_epoch)
        .expect("boot TopologyStateFrames allocation");
    let mut mapper = X86PageMapper::new(frame_alloc, crate::arch::core_id());
    for &frame in topo.all_frames() {
        mapper
            .zero_frame(frame)
            .expect("zero KernelStatic TopologyStateFrames frame");
    }
    let cold = halos_abi::KernelRecoveryHeader::cold_boot(initial_core_epoch);
    halos_mem::write_topology_recovery_header(&mut mapper, topo, &cold)
        .expect("reset Page 0 KernelRecoveryHeader::cold_boot");
    topo
}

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

/// Stack-local interior-mutable log sharing synchronous hardware-reset records
/// between [`Ring0CapReclaimer`] (fires first during `cspace.drain_all`) and
/// [`Ring0MemReclaimer`] / `flush_live_unpins` with zero globals and zero `unsafe`.
pub struct ResetOutcomeLog {
    entries: Cell<[Option<IoResetRecord>; MAX_IO_TRACKED_DEVICES]>,
}

impl Default for ResetOutcomeLog {
    fn default() -> Self {
        Self::new()
    }
}

impl ResetOutcomeLog {
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: Cell::new([None; MAX_IO_TRACKED_DEVICES]),
        }
    }

    #[inline]
    pub fn push(&self, rec: IoResetRecord) {
        let mut arr = self.entries.get();
        for slot in &mut arr {
            if slot.is_none() {
                *slot = Some(rec);
                break;
            }
        }
        self.entries.set(arr);
    }

    /// Scenario A (process teardown): prepare `mem`'s `DmaPinned` regions using
    /// any matching hardware-reset record and mark those records consumed.
    pub fn prepare_teardown(
        &self,
        mem: &mut ProcessMemory<X86PublishedRoot>,
        frame_alloc: &FrameAllocator,
    ) {
        let mut arr = self.entries.get();
        IoResourceTracker::prepare_mem_for_teardown(mem, &mut arr, frame_alloc);
        self.entries.set(arr);
    }

    /// Scenario B (live-process cap revocation, lock-safe SMP): detach & unmap
    /// `MmioBar`/`DmaPinned` regions on still-live processes while deferring targeted
    /// TLB shootdowns + physical DMA frees into `deferred_io` (`SIMPLIFY-1` / `QA-017`).
    pub fn flush_live_unpins_deferred(
        &self,
        runtime: &mut Ring0Runtime,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
        deferred_io: &mut DeferredIoReclaim,
    ) {
        let mut arr = self.entries.get();
        for slot in &mut arr {
            if let Some(rec) = slot.take()
                && let Ok((_domains, mem)) = runtime.domains_and_proc_mem_mut(rec.pid, rec.epoch)
            {
                IoResourceTracker::unpin_bdf_in_live_mem(
                    rec,
                    mem,
                    (mapper, frame_alloc, deferred_io),
                );
            }
        }
        self.entries.set(arr);
    }

    /// Scenario B synchronous helper (for single-core unit tests / standalone teardown):
    /// unpin & reclaim `MmioBar`/`DmaPinned` regions immediately.
    pub fn flush_live_unpins(
        &self,
        runtime: &mut Ring0Runtime,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) {
        let mut deferred_io = DeferredIoReclaim::new();
        self.flush_live_unpins_deferred(runtime, mapper, frame_alloc, &mut deferred_io);
        deferred_io.reclaim_sync(runtime.domains_mut(), frame_alloc);
    }
}

/// Production Ring-0 [`CapReclaimer`] connecting every `CSpace` revocation,
/// `RebindCapabilities` overwrite, `LeaseUntilReply` auto-revocation, and
/// process/domain teardown unconditionally to hardware I/O reset
/// (`IoResourceTracker::halt_and_detach_by_bdf`) and HTrace
/// (`htrace::destroy_session`) (`HALOS-MEMORY §5.2`, `QA-004`, `QA-008`, `MF-2`).
pub struct Ring0CapReclaimer<'a> {
    io_tracker: &'a mut IoResourceTracker,
    reset_log: &'a ResetOutcomeLog,
}

impl<'a> Ring0CapReclaimer<'a> {
    #[inline]
    pub fn new(io_tracker: &'a mut IoResourceTracker, reset_log: &'a ResetOutcomeLog) -> Self {
        Self {
            io_tracker,
            reset_log,
        }
    }
}

impl CapReclaimer for Ring0CapReclaimer<'_> {
    fn reclaim_device_io(&mut self, bdf: PciBdf, _iommu_domain: DomainId, _rights: IoClass) {
        if let Some(rec) = self.io_tracker.halt_and_detach_by_bdf(bdf) {
            self.reset_log.push(rec);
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

/// Production Ring-0 [`MemReclaimer`] invoked synchronously whenever a
/// `LiveProcBody<ProcessMemory<X86PublishedRoot>, SavedProcessCtx>` leaves its
/// single-root slot (`fault`, `exit`, `destroy`, `revoke_domain_subtree`, or
/// `commit_constructed_with` rollback; `QA-013`).
pub struct Ring0MemReclaimer<'a> {
    mapper: &'a mut X86PageMapper,
    frame_alloc: &'a FrameAllocator,
    reset_log: &'a ResetOutcomeLog,
}

impl<'a> Ring0MemReclaimer<'a> {
    #[inline]
    pub fn new(
        mapper: &'a mut X86PageMapper,
        frame_alloc: &'a FrameAllocator,
        reset_log: &'a ResetOutcomeLog,
    ) -> Self {
        Self {
            mapper,
            frame_alloc,
            reset_log,
        }
    }
}

impl MemReclaimer<ProcessMemory<X86PublishedRoot>> for Ring0MemReclaimer<'_> {
    fn reclaim_mem(
        &mut self,
        mut mem: ProcessMemory<X86PublishedRoot>,
        domains: &mut DomainTable,
    ) {
        self.reset_log.prepare_teardown(&mut mem, self.frame_alloc);
        reclaim_published_memory(mem, self.mapper, self.frame_alloc, domains);
    }
}

/// Stack-local single-process deferred reclamation holder (`QA-017` rule 2).
///
/// Extracts a dead [`ProcessMemory<X86PublishedRoot>`] from `ProcessSlotState`
/// while holding `KERNEL_STATE` without firing cross-core TLB shootdown IPIs
/// under the lock. After releasing `KERNEL_STATE`, [`Self::reclaim_outside_lock`]
/// executes the synchronous shootdown barrier and physical frame reclamation
/// (`reclaim_published_root_and_frames`) and returns `Some((domain, charged))`
/// so the caller credits `DomainTable` strictly AFTER physical frames are free!
pub struct DeferredMemSlot {
    mem: Option<ProcessMemory<X86PublishedRoot>>,
    pub io: DeferredIoReclaim,
}

impl Default for DeferredMemSlot {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl DeferredMemSlot {
    #[inline]
    pub const fn new() -> Self {
        Self {
            mem: None,
            io: DeferredIoReclaim::new(),
        }
    }

    /// Execute the batched targeted TLB shootdown (`<= 1` IPI) and return all
    /// `PageTable` + `UserRam` frames (plus any deferred live-unpin DMA frames)
    /// to `frame_alloc` STRICTLY OUTSIDE `KERNEL_STATE` (`QA-017` rule 2, `SIMPLIFY-1`).
    #[inline(never)]
    pub fn reclaim_outside_lock(
        self,
        frame_alloc: &'static FrameAllocator,
    ) -> (Option<(DomainHandle, u32)>, DeferredDomainCredits) {
        let mem_credit = self.mem.map(|mem| {
            let mut mapper = X86PageMapper::new(frame_alloc, crate::arch::core_id());
            reclaim_published_root_and_frames(mem, &mut mapper, frame_alloc)
        });
        let io_credits = if self.io.is_empty() {
            DeferredDomainCredits {
                entries: [None; crate::kernel::io_caps::MAX_IO_DMA_PAGES_PER_PROC],
                len: 0,
            }
        } else {
            self.io.reclaim_outside_lock(frame_alloc)
        };
        (mem_credit, io_credits)
    }
}

/// [`MemReclaimer`] capturing one dead [`ProcessMemory<X86PublishedRoot>`] into
/// a [`DeferredMemSlot`] for post-lock shootdown and frame reclamation (`QA-017` rule 2).
pub struct DeferredMemReclaimer<'a> {
    slot: &'a mut DeferredMemSlot,
    frame_alloc: &'a FrameAllocator,
    reset_log: &'a ResetOutcomeLog,
}

impl<'a> DeferredMemReclaimer<'a> {
    #[inline]
    pub fn new(
        slot: &'a mut DeferredMemSlot,
        frame_alloc: &'a FrameAllocator,
        reset_log: &'a ResetOutcomeLog,
    ) -> Self {
        Self {
            slot,
            frame_alloc,
            reset_log,
        }
    }
}

impl MemReclaimer<ProcessMemory<X86PublishedRoot>> for DeferredMemReclaimer<'_> {
    fn reclaim_mem(
        &mut self,
        mut mem: ProcessMemory<X86PublishedRoot>,
        _domains: &mut DomainTable,
    ) {
        self.reset_log.prepare_teardown(&mut mem, self.frame_alloc);
        assert!(
            self.slot.mem.is_none(),
            "DeferredMemSlot can hold at most one ProcessMemory per lock drop"
        );
        self.slot.mem = Some(mem);
    }
}

/// Pre-resolved Ring-0 kernel handles for one batch of up to `MAX_SLOT_MUTATIONS`
/// `CapGrantSpec` entries (avoids overlapping borrows against `Ring0Runtime`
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
    pub fn prepare(
        runtime: &Ring0Runtime,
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
                            .filter(|p| p.summary_state().is_live())
                            .and_then(|p| p.domain())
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
                    // QA-024 §2 Layer 2: `MintShutdown` is permitted ONLY when the
                    // loaded `HLOSSIG2` boot bundle carries `ARCH_FLAG_QUALIFICATION_IMAGE`.
                    if !modules.is_some_and(BootModuleRegistry::is_qualification_image) {
                        return Err(CapError::DomainCeilingExceeded);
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

/// Build the initial Ring-3 [`SavedProcessCtx`] directly from a published
/// [`ProcessMemory<X86PublishedRoot>`] (`Stackful` or `Stackless`).
///
/// For `ExecState::Stackless`, `scheduler_loop_entry` synthesizes fresh
/// `_halos_poll_entry` registers on every dispatch; we still validate
/// `meta.poll_entry` here so non-canonical entry points fail closed at construct time.
fn build_initial_ctx(mem: &ProcessMemory<X86PublishedRoot>) -> Result<SavedProcessCtx, MemError> {
    let mut ctx = match mem.exec {
        ExecState::Stackful {
            entry_ip,
            initial_sp,
            ..
        } => SavedProcessCtx::new_user(entry_ip.as_usize() as u64, initial_sp.as_usize() as u64),
        ExecState::Stackless(meta) => {
            let mut c = SavedProcessCtx::new_user(
                meta.poll_entry.as_usize() as u64,
                (CORE_POLL_STACK_TOP_VA - 8) as u64,
            );
            c.regs.rdi = mem.heap_range.start.as_usize() as u64;
            c.regs.rsi = meta.frame_va.as_usize() as u64;
            c
        }
    };
    if !ctx.regs.sanitize_for_ring3() {
        return Err(MemError::InvalidEntryPoint(ctx.regs.rip));
    }
    Ok(ctx)
}

struct ConstructOptions<'a> {
    initial_frame: Option<&'a [u8]>,
    caller: Option<(ProcessId, Epoch)>,
    topology_frames: Option<&'a TopologyStateFrames>,
}

/// Single-root Ring-0 kernel coordinator owning [`Ring0Runtime`]
/// (`KernelRuntime<ProcessMemory<X86PublishedRoot>, SavedProcessCtx>`) and
/// [`IoResourceTracker`] (`QA-013`, `QA-015`).
pub struct KernelCoordinator {
    runtime: Ring0Runtime,
    io_tracker: IoResourceTracker,
}

#[allow(clippy::new_without_default)]
impl KernelCoordinator {
    /// Create a fresh single-root [`KernelCoordinator`] (const-evaluable for `.bss` statics).
    #[allow(clippy::large_unopt_stack_frames)]
    #[inline]
    pub const fn new() -> Self {
        Self {
            runtime: KernelRuntime::new(),
            io_tracker: IoResourceTracker::new(),
        }
    }

    /// Create a [`KernelCoordinator`] configured for multi-core Ring-0 per-CPU
    /// `PerCpu[c].local_runq` scheduling (`QA-017` rule 1).
    #[allow(clippy::large_unopt_stack_frames)]
    #[inline]
    pub const fn new_per_cpu() -> Self {
        Self {
            runtime: KernelRuntime::new_per_cpu(),
            io_tracker: IoResourceTracker::new(),
        }
    }

    /// Borrow the underlying single-root [`Ring0Runtime`].
    #[inline]
    pub const fn runtime(&self) -> &Ring0Runtime {
        &self.runtime
    }

    /// Mutably borrow the underlying single-root [`Ring0Runtime`].
    #[inline]
    pub fn runtime_mut(&mut self) -> &mut Ring0Runtime {
        &mut self.runtime
    }

    /// Borrow the unified Ring-0 [`IoResourceTracker`].
    #[inline]
    pub const fn io_tracker(&self) -> &IoResourceTracker {
        &self.io_tracker
    }

    /// Simultaneously borrow `&mut Ring0Runtime` and `&mut IoResourceTracker`.
    #[inline]
    pub(crate) fn split_mut(&mut self) -> (&mut Ring0Runtime, &mut IoResourceTracker) {
        (&mut self.runtime, &mut self.io_tracker)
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
    /// reclaiming all endpoints, processes, `CSpace` grants, hardware I/O, and
    /// `ProcessMemory<X86PublishedRoot>` (`QA-013`, `QA-014`).
    pub fn revoke_domain_subtree(
        &mut self,
        root: DomainHandle,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<usize, KernelError> {
        let mut revoked: [Option<DomainHandle>; MAX_DOMAINS] = [None; MAX_DOMAINS];
        let reset_log = ResetOutcomeLog::new();
        let (count, _woken) = {
            let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &reset_log);
            let mut mem = Ring0MemReclaimer::new(mapper, frame_alloc, &reset_log);
            let mut reclaimers = KernelReclaimers {
                cap: &mut cap,
                mem: &mut mem,
                frames: Some(frame_alloc),
            };
            self.runtime
                .revoke_domain_subtree_with(root, &mut revoked, &mut reclaimers)?
        };
        reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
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

    /// Create a strictly domain-scoped IPC endpoint with explicit `bulk_frame_quota`.
    #[inline]
    pub fn create_endpoint_with_quota(
        &mut self,
        id: EndpointId,
        domain: DomainHandle,
        epoch: Epoch,
        bulk_frame_quota: u32,
    ) -> Result<EndpointHandle, KernelError> {
        Ok(self
            .runtime
            .create_endpoint_with_quota(id, domain, epoch, bulk_frame_quota)?)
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

    /// Create an explicitly cross-domain bridged IPC endpoint with explicit `bulk_frame_quota`.
    #[inline]
    pub fn create_bridged_endpoint_with_quota(
        &mut self,
        id: EndpointId,
        domain: DomainHandle,
        peer_domain: DomainHandle,
        epoch: Epoch,
        bulk_frame_quota: u32,
    ) -> Result<EndpointHandle, KernelError> {
        Ok(self.runtime.create_bridged_endpoint_with_quota(
            id,
            domain,
            peer_domain,
            epoch,
            bulk_frame_quota,
        )?)
    }

    /// Lock-safe SMP endpoint close (`QA-017`, `QA-022 §3`): reclaims queued Tier-B
    /// bulk frames and linear grants, defers any live-process DMA/MMIO unpin shootdowns
    /// into `deferred_io`, and returns `#[must_use] WokenWaiters` for per-CPU run-queue
    /// re-enqueuing (never discarded).
    pub fn close_endpoint_deferred(
        &mut self,
        id: EndpointId,
        hw: (&mut X86PageMapper, &FrameAllocator),
        deferred_io: &mut DeferredIoReclaim,
    ) -> Result<WokenWaiters, IpcError> {
        let (mapper, frame_alloc) = hw;
        let reset_log = ResetOutcomeLog::new();
        let (_evicted, woken) = {
            let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &reset_log);
            self.runtime
                .close_endpoint_with(id, &mut cap, Some(frame_alloc))?
        };
        reset_log.flush_live_unpins_deferred(
            &mut self.runtime,
            mapper,
            frame_alloc,
            deferred_io,
        );
        Ok(woken)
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

    /// Latch a `CoreRecovery` [`SentinelFaultEvent`] out-of-band from the worker
    /// FIFO queue (`SENTINEL-SPEC §4.3.1`, `QA-022 §3`) and return any woken
    /// `SupervisorCore` waiters.
    #[inline]
    pub fn latch_sentinel_fault(
        &mut self,
        fault: FaultKind,
        faulted_core_epoch: Epoch,
        new_core_epoch: Epoch,
    ) -> (SentinelFaultEvent, WokenWaiters) {
        self.runtime
            .latch_sentinel_fault(fault, faulted_core_epoch, new_core_epoch)
    }

    /// Enqueue a [`KernelEvent`] and return any woken `SupervisorCore` waiters
    /// (`QA-022 §3`).
    #[inline]
    pub fn push_kernel_event(&mut self, event: KernelEvent) -> Result<WokenWaiters, KernelError> {
        Ok(self.runtime.push_kernel_event(event)?)
    }

    /// Report a hardware or capability fault for `(pid, epoch)`, synchronously
    /// reclaiming hardware I/O, `CSpace`, `ProcessMemory<X86PublishedRoot>`,
    /// and any staged IPC bulk frames, queuing `KernelEvent::Fault` for workers
    /// (never for `SupervisorCore`), and returning any woken `SupervisorCore` waiters.
    pub fn report_fault(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        fault_kind: FaultKind,
        ip: u64,
        timestamp: u64,
        hw: (&mut X86PageMapper, &FrameAllocator),
    ) -> Result<(FaultNotification, WokenWaiters), KernelError> {
        let (mapper, frame_alloc) = hw;
        let reset_log = ResetOutcomeLog::new();
        let mut pre_resets = [None; MAX_IO_TRACKED_DEVICES];
        let n = self
            .io_tracker
            .halt_and_detach_for_process(pid, epoch, &mut pre_resets);
        for rec in pre_resets[..n].iter().flatten() {
            reset_log.push(*rec);
        }
        let (notif, woken) = {
            let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &reset_log);
            let mut mem = Ring0MemReclaimer::new(mapper, frame_alloc, &reset_log);
            let mut reclaimers = KernelReclaimers {
                cap: &mut cap,
                mem: &mut mem,
                frames: Some(frame_alloc),
            };
            self.runtime.report_fault_with(
                FaultReport {
                    pid,
                    epoch,
                    fault_kind,
                    ip,
                    timestamp,
                },
                &mut reclaimers,
            )?
        };
        reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
        Ok((notif, woken))
    }

    /// Lock-safe SMP fault reporting (`QA-017` rule 2, `QA-022 §3`): synchronously halts
    /// hardware I/O and drains `CSpace`, extracting `ProcessMemory<X86PublishedRoot>`
    /// into `deferred` so the caller drops `KERNEL_STATE` BEFORE running the TLB
    /// shootdown IPI and freeing physical frames. Returns any woken `SupervisorCore` waiters.
    pub fn report_fault_deferred(
        &mut self,
        report: FaultReport,
        hw: (&mut X86PageMapper, &FrameAllocator),
        deferred: &mut DeferredMemSlot,
    ) -> Result<(FaultNotification, WokenWaiters), KernelError> {
        let (mapper, frame_alloc) = hw;
        let reset_log = ResetOutcomeLog::new();
        let mut pre_resets = [None; MAX_IO_TRACKED_DEVICES];
        let n = self
            .io_tracker
            .halt_and_detach_for_process(report.pid, report.epoch, &mut pre_resets);
        for rec in pre_resets[..n].iter().flatten() {
            reset_log.push(*rec);
        }
        let (notif, woken) = {
            let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &reset_log);
            let mut mem = DeferredMemReclaimer::new(deferred, frame_alloc, &reset_log);
            let mut reclaimers = KernelReclaimers {
                cap: &mut cap,
                mem: &mut mem,
                frames: Some(frame_alloc),
            };
            self.runtime.report_fault_with(report, &mut reclaimers)?
        };
        reset_log.flush_live_unpins_deferred(
            &mut self.runtime,
            mapper,
            frame_alloc,
            &mut deferred.io,
        );
        Ok((notif, woken))
    }

    /// Lock-safe SMP process exit (`QA-017` rule 2, `QA-022 §3`): extracts
    /// `ProcessMemory<X86PublishedRoot>` into `deferred` so shootdown IPI and
    /// frame reclamation execute outside `KERNEL_STATE`. Returns any woken
    /// `SupervisorCore` waiters.
    pub fn exit_process_deferred(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        exit_code: i32,
        hw: (&mut X86PageMapper, &FrameAllocator),
        deferred: &mut DeferredMemSlot,
    ) -> Result<(halos_abi::ProcessExit, WokenWaiters), KernelError> {
        let (mapper, frame_alloc) = hw;
        let reset_log = ResetOutcomeLog::new();
        let mut pre_resets = [None; MAX_IO_TRACKED_DEVICES];
        let n = self
            .io_tracker
            .halt_and_detach_for_process(pid, epoch, &mut pre_resets);
        for rec in pre_resets[..n].iter().flatten() {
            reset_log.push(*rec);
        }
        let (exit_ev, woken) = {
            let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &reset_log);
            let mut mem = DeferredMemReclaimer::new(deferred, frame_alloc, &reset_log);
            let mut reclaimers = KernelReclaimers {
                cap: &mut cap,
                mem: &mut mem,
                frames: Some(frame_alloc),
            };
            self.runtime
                .exit_process_with(pid, epoch, exit_code, &mut reclaimers)?
        };
        reset_log.flush_live_unpins_deferred(
            &mut self.runtime,
            mapper,
            frame_alloc,
            &mut deferred.io,
        );
        Ok((exit_ev, woken))
    }

    /// Lock-safe SMP process destruction (`QA-017` rule 2): extracts `ProcessMemory<X86PublishedRoot>`
    /// into `deferred` so shootdown IPI and frame reclamation execute outside `KERNEL_STATE`.
    pub fn destroy_process_deferred(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        hw: (&mut X86PageMapper, &FrameAllocator),
        deferred: &mut DeferredMemSlot,
    ) -> Result<Epoch, KernelError> {
        let (mapper, frame_alloc) = hw;
        let reset_log = ResetOutcomeLog::new();
        let mut pre_resets = [None; MAX_IO_TRACKED_DEVICES];
        let n = self
            .io_tracker
            .halt_and_detach_for_process(pid, epoch, &mut pre_resets);
        for rec in pre_resets[..n].iter().flatten() {
            reset_log.push(*rec);
        }
        let next_epoch = {
            let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &reset_log);
            let mut mem = DeferredMemReclaimer::new(deferred, frame_alloc, &reset_log);
            let mut reclaimers = KernelReclaimers {
                cap: &mut cap,
                mem: &mut mem,
                frames: Some(frame_alloc),
            };
            self.runtime
                .destroy_process_with(pid, epoch, &mut reclaimers)?
        };
        reset_log.flush_live_unpins_deferred(
            &mut self.runtime,
            mapper,
            frame_alloc,
            &mut deferred.io,
        );
        Ok(next_epoch)
    }

    /// Reserve `(pid, epoch)` as a `SlotRole::Worker` in `ShellReserved` and atomically apply
    /// `initial_mutations` into its single authoritative [`halos_cap::CSpace`].
    pub fn create_process_shell(
        &mut self,
        spec: CreateProcessShellSpec<'_>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_>) -> Result<CSpaceSlotEntry, CapError>,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<(), KernelError> {
        self.create_process_shell_with_role(spec, SlotRole::Worker, resolve_grant, mapper, frame_alloc)
    }

    /// Reserve `(pid, epoch)` with an explicit [`SlotRole`] (`SupervisorCore` vs `Worker`)
    /// in `ShellReserved` and atomically apply `initial_mutations` (`SENTINEL-SPEC §4.3.1`).
    pub fn create_process_shell_with_role(
        &mut self,
        spec: CreateProcessShellSpec<'_>,
        role: SlotRole,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_>) -> Result<CSpaceSlotEntry, CapError>,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<(), KernelError> {
        let reset_log = ResetOutcomeLog::new();
        {
            let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &reset_log);
            let _ = self
                .runtime
                .create_process_shell_with_role(spec, role, resolve_grant, &mut cap)?;
        }
        reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
        Ok(())
    }

    /// Atomically construct a process address space (`X86StagingRoot` → `X86PublishedRoot`,
    /// 0 IPIs!) and commit both [`ProcessMemory<X86PublishedRoot>`] and
    /// [`SavedProcessCtx`] directly into single-root [`Ring0Runtime`].
    #[inline]
    pub fn construct_process(
        &mut self,
        req: &ConstructRequest<'_>,
        caller: Option<(ProcessId, Epoch)>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_>) -> Result<CSpaceSlotEntry, CapError>,
    ) -> Result<ExecState, KernelError> {
        self.construct_process_with_options(
            req,
            ConstructOptions {
                initial_frame: None,
                caller,
                topology_frames: None,
            },
            hw,
            resolve_grant,
        )
    }

    /// Atomically construct a `SlotRole::SupervisorCore` address space with the
    /// 33-frame `KernelStatic` `TopologyStateRegion` mapped at `TOPOLOGY_REGION_VA`
    /// during staging (**0 IPIs!**; `SENTINEL-SPEC §4.3.2`, `QA-024 §3`).
    #[inline]
    pub fn construct_supervisor_process(
        &mut self,
        req: &ConstructRequest<'_>,
        topology_frames: Option<&TopologyStateFrames>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_>) -> Result<CSpaceSlotEntry, CapError>,
    ) -> Result<ExecState, KernelError> {
        self.construct_process_with_options(
            req,
            ConstructOptions {
                initial_frame: None,
                caller: None,
                topology_frames,
            },
            hw,
            resolve_grant,
        )
    }

    #[inline(never)]
    fn stage_and_publish_into(
        &mut self,
        req: &ConstructRequest<'_>,
        initial_frame: Option<&[u8]>,
        caller: Option<(ProcessId, Epoch)>,
        topology_frames: Option<&TopologyStateFrames>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        out: &mut Option<ProcessMemory<X86PublishedRoot>>,
    ) -> Result<(halos_abi::RegionId, ExecState, u32), KernelError> {
        let (mapper, frame_alloc) = hw;
        let mut staged = {
            let (domains, _target_domain, target_cspace, caller_cspace) = self
                .runtime
                .construct_borrow_mut((req.pid, req.epoch), caller)?;
            stage_address_space_standalone(
                req,
                initial_frame,
                (mapper, frame_alloc, domains),
                (&*target_cspace, caller_cspace.as_deref()),
            )?
        };
        if let Some(topo) = topology_frames
            && let Err(err) = staged.map_topology_state_region(mapper, topo)
        {
            staged.rollback(mapper, frame_alloc, self.runtime.domains_mut());
            return Err(KernelError::Mem(err));
        }
        let heap_region_id = staged.heap_region_id();
        let exec = staged.exec();
        let arena_capacity = u32::try_from(staged.arena_capacity()).unwrap_or(u32::MAX);
        *out = Some(staged.publish_into_memory(mapper, frame_alloc, self.runtime.domains_mut())?);
        Ok((heap_region_id, exec, arena_capacity))
    }

    #[inline(never)]
    fn commit_published_into_runtime(
        &mut self,
        req: &ConstructRequest<'_>,
        meta: (
            halos_abi::RegionId,
            ExecState,
            u32,
            bool,
            Option<(ProcessId, Epoch)>,
        ),
        published_slot: &mut Option<ProcessMemory<X86PublishedRoot>>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_>) -> Result<CSpaceSlotEntry, CapError>,
    ) -> Result<ExecState, KernelError> {
        let (heap_region_id, exec, arena_capacity, is_rehydrated, caller) = meta;
        let (mapper, frame_alloc) = hw;
        let published = published_slot
            .take()
            .expect("stage_and_publish_into populated published_slot");

        // Build initial SavedProcessCtx inline (reclaiming `published` cleanly on error).
        let ctx = match build_initial_ctx(&published) {
            Ok(c) => c,
            Err(err) => {
                reclaim_published_memory(published, mapper, frame_alloc, self.runtime.domains_mut());
                return Err(KernelError::Mem(err));
            }
        };

        // Phase 3: Atomically commit CSpace mutations, self-HEAP CapSlot(0), CSpaceLayout,
        // `ProcessMemory<X86PublishedRoot>`, and `SavedProcessCtx` into single-root slot!
        let cspace_layout = req.manifest.validated_cspace_layout();
        let reset_log = ResetOutcomeLog::new();
        let commit_res = {
            let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &reset_log);
            let mut mem_rec = Ring0MemReclaimer::new(mapper, frame_alloc, &reset_log);
            let mut reclaimers = KernelReclaimers {
                cap: &mut cap,
                mem: &mut mem_rec,
                frames: Some(frame_alloc),
            };
            self.runtime.commit_constructed_with(
                CommitConstructedSpec {
                    pid: req.pid,
                    epoch: req.epoch,
                    exec,
                    heap_region: Some(heap_region_id),
                    arena_capacity,
                    is_rehydrated,
                    cspace_layout,
                    caller,
                    mutations: req.install_mutations,
                    mem: published,
                    ctx,
                },
                resolve_grant,
                &mut reclaimers,
            )
        };
        reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
        commit_res?;
        if let Ok(slot) = self.runtime.processes_mut().get_live_mut(req.pid, req.epoch)
            && let Some(body) = slot.body_mut()
        {
            body.poll_quota_tsc = req.budget.poll_quota_tsc;
        }
        Ok(exec)
    }

    /// Atomically construct a process address space with optional stackless
    /// continuation `initial_frame` rehydration across arbitrary ASLR
    /// `synth_va_base` / `manifest.load_bias`.
    #[inline]
    pub fn construct_process_with_rehydration(
        &mut self,
        req: &ConstructRequest<'_>,
        context: (Option<&[u8]>, Option<(ProcessId, Epoch)>),
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_>) -> Result<CSpaceSlotEntry, CapError>,
    ) -> Result<ExecState, KernelError> {
        self.construct_process_with_options(
            req,
            ConstructOptions {
                initial_frame: context.0,
                caller: context.1,
                topology_frames: None,
            },
            hw,
            resolve_grant,
        )
    }

    #[inline(never)]
    fn construct_process_with_options(
        &mut self,
        req: &ConstructRequest<'_>,
        options: ConstructOptions<'_>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_>) -> Result<CSpaceSlotEntry, CapError>,
    ) -> Result<ExecState, KernelError> {
        let ConstructOptions {
            initial_frame,
            caller,
            topology_frames,
        } = options;
        let (mapper, frame_alloc) = hw;
        // Validate shell precondition before allocating any physical frames.
        let slot = self.runtime.processes().get_live(req.pid, req.epoch)?;
        if !matches!(slot, ProcessSlotState::ShellReserved { .. }) {
            return Err(KernelError::Ipc(IpcError::InvalidStateTransition));
        }

        // Phase 1 & 2: Stage into X86StagingRoot (0 INVLPG, 0 IPIs), optionally map
        // TopologyStateRegion (0 IPIs), and publish to X86PublishedRoot BEFORE mutating CSpace.
        let mut published_slot: Option<ProcessMemory<X86PublishedRoot>> = None;
        let (heap_region_id, exec, arena_capacity) = self.stage_and_publish_into(
            req,
            initial_frame,
            caller,
            topology_frames,
            (mapper, frame_alloc),
            &mut published_slot,
        )?;
        self.commit_published_into_runtime(
            req,
            (
                heap_region_id,
                exec,
                arena_capacity,
                initial_frame.is_some(),
                caller,
            ),
            &mut published_slot,
            (mapper, frame_alloc),
            resolve_grant,
        )
    }

    /// Capture the live stackless continuation (`56`-byte `CapturedFrameHeader` +
    /// `frame_bytes`) of a strictly `QuiescentAwait` `(pid, epoch)` process into `out`
    /// (`EXEC-MODEL-SPEC §7`, `QA-018`).
    pub fn capture_process_frame(
        &self,
        pid: ProcessId,
        epoch: Epoch,
        mapper: &X86PageMapper,
        out: &mut [u8],
    ) -> Result<usize, KernelError> {
        Ok(self.runtime.capture_frame(pid, epoch, mapper, out)?)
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

    /// Wake any `ParkedWaitSet` processes whose finite TSC deadline has expired.
    #[inline]
    pub fn tick_deadlines(&mut self, now_tsc: u64) -> WokenWaiters {
        self.runtime.tick_deadlines(now_tsc)
    }

    /// Pop the highest-priority runnable process in O(1) from `BitmapRunQueue`,
    /// stamping any pending [`WakeReason`] onto its inline `SavedProcessCtx` `(RAX, RDX)`
    /// for stackful processes.
    pub fn dispatch_next(&mut self) -> Option<(ProcessId, Epoch, ExecState, bool)> {
        let dispatched = self.runtime.dispatch_next()?;
        self.finalize_dispatched_ctx(dispatched);
        Some(dispatched)
    }

    /// Transition a specific `Runnable` slot popped/stolen from `PerCpu[c].local_runq`
    /// into `LivePhase::Running { core, mode }` under `KERNEL_STATE`, stamping any
    /// pending [`WakeReason`] onto its inline `SavedProcessCtx` for stackful processes
    /// (`QA-017` rule 1).
    pub fn dispatch_slot_on_core(
        &mut self,
        slot_idx: usize,
        expected_epoch: Epoch,
        core: u32,
        deadline_tsc: u64,
    ) -> Option<(ProcessId, Epoch, ExecState, bool)> {
        let dispatched =
            self.runtime
                .dispatch_slot_on_core(slot_idx, expected_epoch, core, deadline_tsc)?;
        self.finalize_dispatched_ctx(dispatched);
        Some(dispatched)
    }

    fn finalize_dispatched_ctx(&mut self, dispatched: (ProcessId, Epoch, ExecState, bool)) {
        let (pid, epoch, exec, _is_proactive_state0) = dispatched;
        let is_stackless = matches!(exec, ExecState::Stackless(_));

        if let Ok(Some(reason)) = self.runtime.take_wake_result(pid, epoch) {
            let (rax, status) = match reason {
                WakeReason::RecvDelivered { bytes_len } => {
                    (u64::from(bytes_len), SyscallStatus::Ok)
                }
                WakeReason::RecvCapacityExceeded { .. } => (0, SyscallStatus::CapacityExceeded),
                WakeReason::RecvEndpointClosed => (0, SyscallStatus::NotFound),
                WakeReason::RecvSlotRevoked => (0, SyscallStatus::InvalidCapability),
                WakeReason::RecvDomainRevoked => (0, SyscallStatus::StaleEpoch),
                WakeReason::EndpointWaitReady { ready_mask } => (ready_mask, SyscallStatus::Ok),
                WakeReason::EndpointWaitTimedOut => (0, SyscallStatus::WouldBlock),
                WakeReason::QuiescentReady { ready_mask } => (ready_mask, SyscallStatus::Ok),
            };
            if !is_stackless
                && let Ok(slot) = self.runtime.processes_mut().get_live_mut(pid, epoch)
                && let Some(body) = slot.body_mut()
            {
                body.ctx.regs.rax = rax;
                body.ctx.regs.rdx = status as u64;
            }
            if htrace::is_provider_enabled(halos_trace::ProbeProvider::IPC)
                && matches!(
                    reason,
                    WakeReason::RecvDelivered { .. }
                        | WakeReason::RecvCapacityExceeded { .. }
                        | WakeReason::RecvEndpointClosed
                        | WakeReason::RecvSlotRevoked
                        | WakeReason::RecvDomainRevoked
                )
            {
                let domain = self
                    .runtime
                    .processes()
                    .get_live(pid, epoch)
                    .ok()
                    .and_then(|p| p.domain());
                let bytes = if status == SyscallStatus::Ok { rax } else { 0 };
                htrace::emit_probe(halos_trace::ProbeEvent::new_optional(
                    halos_trace::ProbeProvider::IPC,
                    halos_trace::probe_id::IPC_RECV,
                    Some(pid),
                    domain,
                    [0, bytes, 0, status as u64],
                ));
            }
        }

        if htrace::is_provider_enabled(halos_trace::ProbeProvider::SCHED) {
            let domain = self
                .runtime
                .processes()
                .get_live(pid, epoch)
                .ok()
                .and_then(|p| p.domain());
            htrace::emit_probe(halos_trace::ProbeEvent::new_optional(
                halos_trace::ProbeProvider::SCHED,
                halos_trace::probe_id::SCHED_SWITCH,
                Some(pid),
                domain,
                [epoch.get(), u64::from(is_stackless), 0, 0],
            ));
        }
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

    /// Atomically tear down `(pid, epoch)`, synchronously halting hardware I/O,
    /// draining `CSpace`, reclaiming `ProcessMemory<X86PublishedRoot>` (`<= 1` IPI),
    /// and advancing the process slot to `Empty { next_epoch }`.
    pub fn destroy_process(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<Epoch, KernelError> {
        let reset_log = ResetOutcomeLog::new();
        let mut pre_resets = [None; MAX_IO_TRACKED_DEVICES];
        let n = self
            .io_tracker
            .halt_and_detach_for_process(pid, epoch, &mut pre_resets);
        for rec in pre_resets[..n].iter().flatten() {
            reset_log.push(*rec);
        }
        let next_epoch = {
            let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &reset_log);
            let mut mem = Ring0MemReclaimer::new(mapper, frame_alloc, &reset_log);
            let mut reclaimers = KernelReclaimers {
                cap: &mut cap,
                mem: &mut mem,
                frames: Some(frame_alloc),
            };
            self.runtime
                .destroy_process_with(pid, epoch, &mut reclaimers)?
        };
        reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
        Ok(next_epoch)
    }

    /// Audit cross-table invariants across single-root [`Ring0Runtime`].
    #[inline]
    pub fn verify_invariants(&self) -> Result<(), InvariantError> {
        self.runtime.verify_invariants()
    }
}
