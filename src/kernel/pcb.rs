//! Single-root Ring-0 kernel coordinator (`KernelCoordinator`), production
//! [`Ring0CapReclaimer`] + [`Ring0MemReclaimer`], and centralized `CapGrantSpec`
//! resolver (`QA-011`, `QA-013`, `QA-015`).
//!
//! `ProcessMemoryTable` is permanently deleted: every live process's
//! [`ProcessMemory<X86PublishedRoot>`] and [`SavedProcessCtx`] live inline
//! inside [`Ring0Runtime`] (`KernelRuntime<ProcessMemory<X86PublishedRoot>, SavedProcessCtx>`).

use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicU64, Ordering};

use halos_abi::{
    CORE_POLL_STACK_TOP_VA, CapClass, CapGrantSpec, DomainId, DomainPolicy, EndpointId, Epoch,
    FaultKind, FaultNotification, IoClass, KernelEvent, MAX_SLOT_MUTATIONS, ModuleId, MountRights,
    NonZeroEpoch, PciBdf, ProcessId, SentinelFaultEvent, SlotMutation, SlotOp, SyscallStatus,
    TraceClass, TraceScope, TraceScopeCeiling, VolumeId,
};
use halos_cap::{
    AuthorityScope, BootImageHandle, CSpaceSlotEntry, CapError, CapReclaimer, DomainHandle,
    DomainTable, EndpointHandle, KernelCap, MAX_DOMAINS, OwnedDeviceGrant, OwnedIoQueueGrant,
    OwnedShutdownGrant, OwnedTraceSession, OwnedVfsMount, TraceSessionHandle, VfsMountHandle,
};
use halos_ipc::{
    CommitConstructedMeta, CreateProcessShellSpec, EvictedWaiters, FaultReport, InvariantError,
    IpcError, KernelReclaimers, KernelRuntime, MemReclaimer, Priority, ProcessSlotState,
    ProcessSnapshot, ProcessState, SlotRole, WakeReason, WokenWaiters,
};
use halos_kmem::{FrameAllocator, OnceInit, OwnedFrameChain};
use halos_mem::{
    ConstructRequest, ExecState, MemError, ProcessMemory, TopologyStateFrames,
    reclaim_published_memory, reclaim_published_root_and_frames, stage_and_publish_into_slot,
};

use crate::arch::context::SavedProcessCtx;
use crate::arch::iommu::{self, DetachedIommuDomain};
use crate::arch::paging::{X86PageMapper, X86PublishedRoot};
use crate::arch::pci;
use crate::boot::modules::BootModuleRegistry;
use crate::kernel::htrace;
use crate::kernel::io_caps::{
    DeferredDomainCredits, DeferredIoReclaim, IoResetRecord, IoResourceTracker,
    MAX_DEFERRED_IO_BATCH,
};
use crate::kernel::io_queue;
use crate::kernel::vfs_caps::VfsMountRegistry;

/// Kernel-wide monotonic 64-bit generation counter stamping every newly minted
/// [`OwnedDeviceGrant`] and [`OwnedIoQueueGrant`] (`NEW-MF-1`).
static NEXT_IO_GRANT_EPOCH: AtomicU64 = AtomicU64::new(1);

/// Allocate the next unique monotonic [`NonZeroEpoch`] for a newly minted
/// `DeviceIo` or `IoQueue` grant (`NEW-MF-1`).
#[inline]
pub fn alloc_io_grant_epoch() -> NonZeroEpoch {
    let raw = NEXT_IO_GRANT_EPOCH.fetch_add(1, Ordering::Relaxed);
    let Some(epoch) = NonZeroEpoch::new(raw) else {
        panic!("64-bit monotonic IO grant epoch never wraps to 0");
    };
    epoch
}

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
    if let Ok(r) = TOPOLOGY_STATE_FRAMES.try_init(frames) {
        Ok(r)
    } else {
        let Some(r) = TOPOLOGY_STATE_FRAMES.get() else {
            unreachable!("OnceInit already initialized");
        };
        Ok(r)
    }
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

/// Stack-local 16-byte interior-mutable handle sharing synchronous hardware-reset
/// records between [`Ring0CapReclaimer`] (fires first during `cspace.drain_all`)
/// and [`Ring0MemReclaimer`] / [`DeferredMemReclaimer`] / `flush_live_unpins`,
/// storing all records directly inside the caller's [`DeferredIoReclaim`] with
/// zero duplicate stack buffers, zero globals, and zero `unsafe` (`NEW-MF-2`).
pub struct ResetOutcomeLog<'a> {
    deferred_io: RefCell<&'a mut DeferredIoReclaim>,
}

impl<'a> ResetOutcomeLog<'a> {
    #[inline]
    pub fn new(deferred_io: &'a mut DeferredIoReclaim) -> Self {
        Self {
            deferred_io: RefCell::new(deferred_io),
        }
    }

    #[inline]
    pub fn push(&self, rec: IoResetRecord) {
        self.deferred_io.borrow_mut().push_reset_record(rec);
    }

    #[inline]
    pub fn push_detached_domain(&self, domain: DomainHandle, detached: DetachedIommuDomain) {
        self.deferred_io
            .borrow_mut()
            .push_detached_domain(domain, detached);
    }

    #[inline]
    pub fn push_deferred_chain(
        &self,
        domain: DomainHandle,
        chain: OwnedFrameChain,
        frame_alloc: &FrameAllocator,
    ) {
        self.deferred_io
            .borrow_mut()
            .push_dma_chain(domain, chain, frame_alloc);
    }

    #[inline]
    pub fn push_credit(&self, domain: DomainHandle, freed: u32) {
        self.deferred_io.borrow_mut().push_credit(domain, freed);
    }

    #[inline]
    pub fn push_detached_trace(&self, slot_idx: u16) {
        self.deferred_io.borrow_mut().push_detached_trace(slot_idx);
    }

    /// Synchronous helper strictly for single-core/test [`Ring0MemReclaimer`]:
    /// flush detached `IommuDomain`s and apply credits BEFORE `reclaim_published_memory`
    /// frees DMA RAM.
    #[inline(never)]
    pub fn flush_iommu_and_credits_sync(
        &self,
        domains: &mut DomainTable,
        frame_alloc: &FrameAllocator,
    ) {
        self.deferred_io
            .borrow_mut()
            .reclaim_sync(domains, frame_alloc);
    }

    /// Scenario A (process teardown): prepare `mem`'s `DmaPinned`/`IoQueuePool` regions
    /// using any matching hardware-reset record and mark those records consumed.
    pub fn prepare_teardown(
        &self,
        mem: &mut ProcessMemory<X86PublishedRoot>,
        frame_alloc: &FrameAllocator,
    ) {
        let mut deferred_io = self.deferred_io.borrow_mut();
        IoResourceTracker::prepare_mem_for_teardown(
            mem,
            deferred_io.reset_records_mut(),
            frame_alloc,
        );
    }

    /// Scenario B (live-process cap revocation, lock-safe SMP): detach/unmap
    /// `MmioBar`/`DmaPinned`/`IoQueuePool` regions on still-live processes directly
    /// into the bound [`DeferredIoReclaim`] (`SIMPLIFY-1` / `QA-017` / `NEW-MF-2`).
    #[inline(never)]
    pub fn flush_live_unpins(
        &self,
        runtime: &mut Ring0Runtime,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) {
        let mut deferred_io = self.deferred_io.borrow_mut();
        for _ in 0..MAX_DEFERRED_IO_BATCH {
            let Some(rec) = deferred_io.take_next_reset_record() else {
                break;
            };
            if let Ok((_domains, mem)) = runtime.domains_and_proc_mem_mut(rec.pid, rec.epoch) {
                IoResourceTracker::unpin_bdf_in_live_mem(
                    rec,
                    mem,
                    (mapper, frame_alloc, &mut deferred_io),
                );
            }
        }
    }
}

/// Production Ring-0 [`CapReclaimer`] connecting every `CSpace` revocation,
/// `RebindCapabilities` overwrite, `LeaseUntilReply` auto-revocation, and
/// process/domain teardown unconditionally to generation-bound hardware I/O reset
/// (`IoResourceTracker::halt_and_detach_by_grant`, `io_queue::halt_and_detach_by_grant`)
/// and `HTrace` (`htrace::destroy_session`) (`HALOS-MEMORY §5.2`, `QA-004`, `QA-008`,
/// `MF-2`, `NEW-MF-1`).
pub struct Ring0CapReclaimer<'a, 'b> {
    io_tracker: &'a mut IoResourceTracker,
    vfs_mounts: &'a mut VfsMountRegistry,
    reset_log: &'a ResetOutcomeLog<'b>,
}

impl<'a, 'b> Ring0CapReclaimer<'a, 'b> {
    #[inline]
    pub fn new(
        io_tracker: &'a mut IoResourceTracker,
        vfs_mounts: &'a mut VfsMountRegistry,
        reset_log: &'a ResetOutcomeLog<'b>,
    ) -> Self {
        Self {
            io_tracker,
            vfs_mounts,
            reset_log,
        }
    }

    /// Mint a fresh generation-tracked [`OwnedVfsMount`] in [`VfsMountRegistry`] (`QA-032 §4a`).
    #[inline]
    pub fn mint_vfs_mount(
        &mut self,
        volume_id: VolumeId,
        volume_epoch: Epoch,
        rights: MountRights,
    ) -> Result<OwnedVfsMount, CapError> {
        self.vfs_mounts.mint(volume_id, volume_epoch, rights)
    }
}

impl CapReclaimer for Ring0CapReclaimer<'_, '_> {
    fn reclaim_device_io(
        &mut self,
        bdf: PciBdf,
        _iommu_domain: DomainId,
        grant_epoch: NonZeroEpoch,
        _rights: IoClass,
    ) {
        if let Some((rec, detached)) = self.io_tracker.halt_and_detach_by_grant(bdf, grant_epoch) {
            self.reset_log.push(rec);
            if let Some((dom, d)) = detached {
                self.reset_log.push_detached_domain(dom, d);
            }
        }
    }

    fn reclaim_io_queue(
        &mut self,
        bdf: PciBdf,
        _queue_index: u16,
        _max_descriptors: u16,
        grant_epoch: NonZeroEpoch,
    ) {
        if let Some(frame_alloc) = crate::arch::paging::phys_frame_allocator()
            && let Some(outcome) = io_queue::halt_and_detach_by_grant(bdf, grant_epoch, frame_alloc)
        {
            self.reset_log.push(outcome.reset);
            if let Some((dom, chain)) = outcome.vring_chain {
                self.reset_log
                    .push_deferred_chain(dom, chain, frame_alloc);
            }
            if let Some((dom, d)) = outcome.detached_iommu {
                self.reset_log.push_detached_domain(dom, d);
            }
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
        if let Some(detached) = htrace::detach_session(handle) {
            self.reset_log.push_detached_trace(detached);
        }
    }

    fn reclaim_vfs_mount(
        &mut self,
        handle: VfsMountHandle,
        _volume_id: VolumeId,
        _volume_epoch: Epoch,
        _rights: MountRights,
    ) {
        self.vfs_mounts.release(handle);
    }

    fn reclaim_shutdown(&mut self) {}

    fn clone_vfs_mount(
        &mut self,
        handle: VfsMountHandle,
        volume_id: VolumeId,
        volume_epoch: Epoch,
        new_rights: MountRights,
    ) -> Result<OwnedVfsMount, CapError> {
        self.vfs_mounts
            .clone_grant(handle, volume_id, volume_epoch, new_rights)
    }
}

/// Single-core/test synchronous Ring-0 [`MemReclaimer`] (`revoke_domain_subtree`,
/// `report_fault`, `destroy_process`). Production SMP syscalls strictly use
/// [`DeferredMemReclaimer`] so ZERO IOTLB flushes or TLB shootdowns ever execute
/// while holding `KERNEL_STATE` (`QA-017`, `NEW-MF-2`).
pub struct Ring0MemReclaimer<'a, 'b> {
    mapper: &'a mut X86PageMapper,
    frame_alloc: &'a FrameAllocator,
    reset_log: &'a ResetOutcomeLog<'b>,
}

impl<'a, 'b> Ring0MemReclaimer<'a, 'b> {
    #[inline]
    pub fn new(
        mapper: &'a mut X86PageMapper,
        frame_alloc: &'a FrameAllocator,
        reset_log: &'a ResetOutcomeLog<'b>,
    ) -> Self {
        Self {
            mapper,
            frame_alloc,
            reset_log,
        }
    }
}

impl MemReclaimer<ProcessMemory<X86PublishedRoot>> for Ring0MemReclaimer<'_, '_> {
    fn reclaim_mem(
        &mut self,
        mut mem: ProcessMemory<X86PublishedRoot>,
        domains: &mut DomainTable,
    ) {
        // Hardware IOMMU IOTLB flush MUST execute BEFORE `reclaim_published_memory`
        // returns DMA / `IoQueuePool` frames to `FrameAllocator` (`IOMMU-IO-SPEC §3.3`).
        self.reset_log
            .flush_iommu_and_credits_sync(domains, self.frame_alloc);
        self.reset_log.prepare_teardown(&mut mem, self.frame_alloc);
        reclaim_published_memory(mem, self.mapper, self.frame_alloc, domains);
    }
}

/// Stack-local single-process deferred reclamation holder (`QA-017` rule 2, `NEW-MF-2`).
///
/// Extracts a dead or rolled-back [`ProcessMemory<X86PublishedRoot>`] while holding
/// `KERNEL_STATE` without firing cross-core TLB shootdown IPIs or hardware IOTLB
/// waits under the lock. After releasing `KERNEL_STATE`, [`Self::reclaim_outside_lock`]
/// executes hardware IOTLB/Context flushes FIRST, then the synchronous CPU shootdown
/// barrier and physical frame reclamation (`reclaim_published_root_and_frames`) in place.
pub struct DeferredMemSlot {
    pub mem: Option<ProcessMemory<X86PublishedRoot>>,
    pub staged_ctx: Option<SavedProcessCtx>,
    pub io: DeferredIoReclaim,
}

impl Default for DeferredMemSlot {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl DeferredMemSlot {
    /// Constant empty initializer avoiding return-value stack copies in debug builds.
    pub const EMPTY: Self = Self::new();

    #[inline]
    pub const fn new() -> Self {
        Self {
            mem: None,
            staged_ctx: None,
            io: DeferredIoReclaim::new(),
        }
    }

    /// Execute hardware IOTLB/Context invalidation & SLPT reclamation FIRST,
    /// then the batched targeted CPU TLB shootdown (`<= 1` IPI) and physical
    /// `PageTable` + `UserRam` + DMA/`IoQueuePool` frame free STRICTLY OUTSIDE
    /// `KERNEL_STATE` (`QA-017` rule 2, `IOMMU-IO-SPEC §3.3, §6.4`).
    #[inline(never)]
    pub fn reclaim_outside_lock(
        &mut self,
        frame_alloc: &'static FrameAllocator,
    ) -> (Option<(DomainHandle, u32)>, DeferredDomainCredits) {
        // Step 1: Flush hardware IOTLBs & detached IOMMU domains FIRST!
        let io_credits = if self.io.is_empty() {
            DeferredDomainCredits::empty()
        } else {
            self.io.reclaim_outside_lock(frame_alloc)
        };
        // Step 2: ONLY AFTER hardware IOTLB has zero cached DMA translations,
        // shoot down CPU TLB and free `ProcessMemory` PT/UserRam/DMA/IoQueuePool frames!
        let mem_credit = self.mem.take().map(|mem| {
            let mut mapper = X86PageMapper::new(frame_alloc, crate::arch::core_id());
            reclaim_published_root_and_frames(mem, &mut mapper, frame_alloc)
        });
        (mem_credit, io_credits)
    }

    /// Synchronous single-core/test helper: flush deferred I/O FIRST, then reclaim
    /// any extracted `ProcessMemory` and credit `domains`.
    #[inline(never)]
    pub fn reclaim_sync(
        &mut self,
        mapper: &mut X86PageMapper,
        domains: &mut DomainTable,
        frame_alloc: &FrameAllocator,
    ) {
        self.io.reclaim_sync(domains, frame_alloc);
        if let Some(mem) = self.mem.take() {
            reclaim_published_memory(mem, mapper, frame_alloc, domains);
        }
    }
}

/// [`MemReclaimer`] capturing one dead or rolled-back [`ProcessMemory<X86PublishedRoot>`]
/// into `DeferredMemSlot::mem` for post-lock shootdown and frame reclamation (`QA-017` rule 2).
pub struct DeferredMemReclaimer<'a, 'b> {
    mem_slot: &'a mut Option<ProcessMemory<X86PublishedRoot>>,
    frame_alloc: &'a FrameAllocator,
    reset_log: &'a ResetOutcomeLog<'b>,
}

impl<'a, 'b> DeferredMemReclaimer<'a, 'b> {
    #[inline]
    pub fn new(
        mem_slot: &'a mut Option<ProcessMemory<X86PublishedRoot>>,
        frame_alloc: &'a FrameAllocator,
        reset_log: &'a ResetOutcomeLog<'b>,
    ) -> Self {
        Self {
            mem_slot,
            frame_alloc,
            reset_log,
        }
    }
}

impl MemReclaimer<ProcessMemory<X86PublishedRoot>> for DeferredMemReclaimer<'_, '_> {
    fn reclaim_mem(
        &mut self,
        mut mem: ProcessMemory<X86PublishedRoot>,
        _domains: &mut DomainTable,
    ) {
        self.reset_log.prepare_teardown(&mut mem, self.frame_alloc);
        assert!(
            self.mem_slot.is_none(),
            "DeferredMemSlot can hold at most one ProcessMemory per lock drop"
        );
        *self.mem_slot = Some(mem);
    }
}

const PLACEHOLDER_DOMAIN_ID: DomainId = match DomainId::new(1) {
    Some(d) => d,
    None => unreachable!(),
};

/// Pre-resolved Ring-0 kernel handles for one batch of up to `MAX_SLOT_MUTATIONS`
/// `CapGrantSpec` entries (avoids overlapping borrows against `Ring0Runtime`
/// while keeping grant resolution 100% centralized and auditable).
#[derive(Debug)]
pub struct ResolvedGrantTable {
    grant_domain: Option<DomainHandle>,
    target_domain_handle: Option<DomainHandle>,
    target_domain_id: DomainId,
    unclaimed_trace_frames: Cell<u32>,
    endpoints: [Option<(EndpointId, EndpointHandle)>; MAX_SLOT_MUTATIONS],
    ep_len: usize,
    images: [Option<(ModuleId, BootImageHandle)>; MAX_SLOT_MUTATIONS],
    img_len: usize,
    supervisor_domains: [Option<(DomainId, DomainHandle)>; MAX_SLOT_MUTATIONS],
    dom_len: usize,
    trace_proc_domains: [Option<(ProcessId, DomainId)>; MAX_SLOT_MUTATIONS],
    trace_proc_len: usize,
}

impl Default for ResolvedGrantTable {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl ResolvedGrantTable {
    #[inline]
    pub const fn empty() -> Self {
        Self {
            grant_domain: None,
            target_domain_handle: None,
            target_domain_id: PLACEHOLDER_DOMAIN_ID,
            unclaimed_trace_frames: Cell::new(0),
            endpoints: [None; MAX_SLOT_MUTATIONS],
            ep_len: 0,
            images: [None; MAX_SLOT_MUTATIONS],
            img_len: 0,
            supervisor_domains: [None; MAX_SLOT_MUTATIONS],
            dom_len: 0,
            trace_proc_domains: [None; MAX_SLOT_MUTATIONS],
            trace_proc_len: 0,
        }
    }

    fn reset_for(
        &mut self,
        grant_domain: DomainHandle,
        target_domain: DomainHandle,
        target_domain_id: DomainId,
    ) {
        self.grant_domain = Some(grant_domain);
        self.target_domain_handle = Some(target_domain);
        self.target_domain_id = target_domain_id;
        self.unclaimed_trace_frames.set(0);
        self.ep_len = 0;
        self.img_len = 0;
        self.dom_len = 0;
        self.trace_proc_len = 0;
    }
    fn prepare_device_io_grant(
        caller_rights: Option<CapClass>,
        bdf: halos_abi::PciBdf,
        rights: IoClass,
    ) -> Result<(), CapError> {
        if let Some(cr) = caller_rights
            && !CapClass::SANDBOX.is_subset_of(cr)
        {
            return Err(CapError::InsufficientRights);
        }
        if rights.is_empty() {
            return Err(CapError::InvalidGrantSpec);
        }
        // Binding QA-028 §1: `require-iommu` (default) fails closed on DMA grants
        // whenever no hardware IOMMU is active, while permitting MMIO/IRQ-only grants.
        if cfg!(feature = "require-iommu") && rights.contains(IoClass::DMA) && !iommu::is_active() {
            return Err(CapError::DomainCeilingExceeded);
        }
        let desc = pci::find_by_bdf(bdf).ok_or(CapError::InvalidGrantSpec)?;
        if desc.is_bridge() || desc.in_rmrr || iommu::is_bdf_reserved_by_iommu(bdf) {
            return Err(CapError::InvalidGrantSpec);
        }
        if rights.contains(IoClass::MMIO) && desc.has_msix_virtio_collision() {
            return Err(CapError::InvalidGrantSpec);
        }
        Ok(())
    }

    fn prepare_io_queue_grant(
        modules: Option<&BootModuleRegistry>,
        caller_rights: Option<CapClass>,
        bdf: halos_abi::PciBdf,
        max_descriptors: u16,
    ) -> Result<(), CapError> {
        if let Some(cr) = caller_rights
            && !CapClass::SANDBOX.is_subset_of(cr)
        {
            return Err(CapError::InsufficientRights);
        }
        // Defense-in-depth (`QA-037 §3`): reject `MintIoQueue` whenever a signed
        // `HLOSSIG2` boot bundle does not explicitly authorize `ALLOW_PARAVIRT_IOQUEUE`.
        let blocked_by_signed_policy = match modules {
            Some(m) => m.signed && !m.allows_paravirt_ioqueue(),
            None => crate::boot::modules::boot_modules()
                .is_some_and(|m| m.signed && !m.allows_paravirt_ioqueue()),
        };
        if blocked_by_signed_policy {
            return Err(CapError::DomainCeilingExceeded);
        }
        if max_descriptors == 0 || max_descriptors > halos_abi::MAX_IO_QUEUE_SIZE {
            return Err(CapError::InvalidGrantSpec);
        }
        let desc = pci::find_by_bdf(bdf).ok_or(CapError::InvalidGrantSpec)?;
        if desc.is_bridge()
            || desc.in_rmrr
            || iommu::is_bdf_reserved_by_iommu(bdf)
            || !desc.is_virtio_modern()
        {
            return Err(CapError::InvalidGrantSpec);
        }
        Ok(())
    }

    fn prepare_trace_grant(
        &mut self,
        runtime: &Ring0Runtime,
        target_policy: DomainPolicy,
        caller_rights: Option<CapClass>,
        scope: TraceScope,
        rights: halos_abi::TraceClass,
        ring_pages_per_cpu: u16,
    ) -> Result<u32, CapError> {
        if let Some(cr) = caller_rights
            && !CapClass::OBSERVE.is_subset_of(cr)
        {
            return Err(CapError::InsufficientRights);
        }
        if rights.is_empty() {
            return Err(CapError::InvalidRights);
        }
        let (_, session_frames) =
            htrace::compute_session_frame_count(ring_pages_per_cpu)
                .ok_or(CapError::InvalidGrantSpec)?;
        if !rights.is_subset_of(target_policy.allowed_trace_classes) {
            return Err(CapError::DomainCeilingExceeded);
        }
        let proc_dom_opt = if let TraceScope::Process(target_pid) = scope {
            let proc_dom = runtime
                .processes()
                .get(target_pid)
                .filter(|p| p.summary_state().is_live())
                .and_then(ProcessSlotState::domain)
                .ok_or(CapError::InvalidGrantSpec)?;
            if self.trace_proc_len < MAX_SLOT_MUTATIONS {
                self.trace_proc_domains[self.trace_proc_len] = Some((target_pid, proc_dom));
                self.trace_proc_len += 1;
            }
            Some(proc_dom)
        } else {
            None
        };
        match target_policy.max_trace_scope {
            TraceScopeCeiling::None => return Err(CapError::DomainCeilingExceeded),
            TraceScopeCeiling::OwnDomain => match (scope, proc_dom_opt) {
                (TraceScope::Domain(dom), _) if dom == self.target_domain_id => {}
                (TraceScope::Process(_), Some(pd)) if pd == self.target_domain_id => {}
                _ => return Err(CapError::DomainCeilingExceeded),
            },
            TraceScopeCeiling::System => {}
        }
        Ok(session_frames)
    }

    fn prepare_endpoint_grant(
        &mut self,
        runtime: &Ring0Runtime,
        caller_rights: Option<CapClass>,
        endpoint: EndpointId,
    ) -> Result<(), CapError> {
        if let Some(cr) = caller_rights
            && !CapClass::IPC_ROUTE.is_subset_of(cr)
        {
            return Err(CapError::InsufficientRights);
        }
        let ep_handle = runtime
            .endpoints()
            .resolve_handle(endpoint)
            .ok_or(CapError::InvalidGrantSpec)?;
        if !self.endpoints[..self.ep_len]
            .iter()
            .flatten()
            .any(|&(id, _)| id == endpoint)
            && self.ep_len < MAX_SLOT_MUTATIONS
        {
            self.endpoints[self.ep_len] = Some((endpoint, ep_handle));
            self.ep_len += 1;
        }
        Ok(())
    }

    fn prepare_image_grant(
        &mut self,
        modules: Option<&BootModuleRegistry>,
        caller_rights: Option<CapClass>,
        module_id: halos_abi::ModuleId,
    ) -> Result<(), CapError> {
        if let Some(cr) = caller_rights
            && !CapClass::CONSTRUCT.is_subset_of(cr)
            && !CapClass::PROC_LIFECYCLE.is_subset_of(cr)
        {
            return Err(CapError::InsufficientRights);
        }
        let reg = modules.ok_or(CapError::InvalidGrantSpec)?;
        let rec = reg.get(module_id).ok_or(CapError::InvalidGrantSpec)?;
        if !self.images[..self.img_len]
            .iter()
            .flatten()
            .any(|&(id, _)| id == module_id)
            && self.img_len < MAX_SLOT_MUTATIONS
        {
            self.images[self.img_len] = Some((module_id, rec.handle));
            self.img_len += 1;
        }
        Ok(())
    }

    fn prepare_supervisor_grant(
        &mut self,
        runtime: &Ring0Runtime,
        caller_rights: Option<CapClass>,
        sup_dom: DomainId,
        rights: CapClass,
    ) -> Result<(), CapError> {
        if let Some(cr) = caller_rights
            && (!CapClass::SANDBOX.is_subset_of(cr) || !rights.is_subset_of(cr))
        {
            return Err(CapError::InsufficientRights);
        }
        let dh = runtime
            .domains()
            .lookup_by_id(sup_dom)
            .ok_or(CapError::DomainNotFound)?;
        if self.dom_len < MAX_SLOT_MUTATIONS {
            self.supervisor_domains[self.dom_len] = Some((sup_dom, dh));
            self.dom_len += 1;
        }
        Ok(())
    }

    /// Stack-lean in-place variant of [`Self::prepare`] writing resolved handles
    /// directly into `self` (typically `.bss` `PerCpu.scratch.resolved_grants`)
    /// with zero by-value return copies on Ring-0 call stacks.
    #[inline(never)]
    pub fn prepare_into(
        &mut self,
        runtime: &mut Ring0Runtime,
        modules: Option<&BootModuleRegistry>,
        domains: (DomainHandle, DomainHandle),
        caller_rights: Option<CapClass>,
        mutations: &[SlotMutation],
    ) -> Result<(), CapError> {
        let (grant_domain, target_domain) = domains;
        let target_domain_id = runtime.domains().domain_id_of(target_domain)?;
        let target_policy = runtime.domains().policy_of(target_domain)?;
        let mut total_trace_frames = 0u32;
        self.reset_for(grant_domain, target_domain, target_domain_id);

        for m in mutations {
            let SlotOp::Replace(spec) = m.op else {
                continue;
            };
            match spec {
                CapGrantSpec::DelegateFromCaller { .. } => {}
                CapGrantSpec::MintEndpoint { endpoint, .. } => {
                    self.prepare_endpoint_grant(runtime, caller_rights, endpoint)?;
                }
                CapGrantSpec::MintImageRead { module_id } => {
                    self.prepare_image_grant(modules, caller_rights, module_id)?;
                }
                CapGrantSpec::MintDeviceIo { bdf, rights, .. } => {
                    Self::prepare_device_io_grant(caller_rights, bdf, rights)?;
                }
                CapGrantSpec::MintIoQueue {
                    bdf,
                    max_descriptors,
                    ..
                } => {
                    Self::prepare_io_queue_grant(modules, caller_rights, bdf, max_descriptors)?;
                }
                CapGrantSpec::MintTraceSession {
                    scope,
                    rights,
                    ring_pages_per_cpu,
                    ..
                } => {
                    let session_frames = self.prepare_trace_grant(
                        runtime,
                        target_policy,
                        caller_rights,
                        scope,
                        rights,
                        ring_pages_per_cpu,
                    )?;
                    total_trace_frames = total_trace_frames
                        .checked_add(session_frames)
                        .ok_or(CapError::MemoryBudgetExceeded)?;
                }
                CapGrantSpec::MintSupervisor {
                    target_domain: sup_dom,
                    rights,
                } => {
                    self.prepare_supervisor_grant(runtime, caller_rights, sup_dom, rights)?;
                }
                CapGrantSpec::MintShutdown => {
                    if let Some(cr) = caller_rights
                        && !CapClass::SANDBOX.is_subset_of(cr)
                    {
                        return Err(CapError::InsufficientRights);
                    }
                    if !modules.is_some_and(BootModuleRegistry::is_qualification_image) {
                        return Err(CapError::DomainCeilingExceeded);
                    }
                }
                CapGrantSpec::MintVfsMount { .. } => {
                    if let Some(cr) = caller_rights
                        && !CapClass::SANDBOX.is_subset_of(cr)
                    {
                        return Err(CapError::InsufficientRights);
                    }
                    if !target_policy.allow_vfs_mount {
                        return Err(CapError::DomainCeilingExceeded);
                    }
                }
            }
        }

        if total_trace_frames > 0 {
            runtime
                .domains_mut()
                .charge_frames(target_domain, total_trace_frames)?;
            self.unclaimed_trace_frames.set(total_trace_frames);
        }

        Ok(())
    }

    /// Pre-resolve all endpoint, boot-image, domain, VFS-mount, and trace-session
    /// handles referenced by `mutations`, enforcing `DomainPolicy` ceilings and
    /// pre-charging `FrameState::TraceRing` memory frames against `target_domain`
    /// (`QA-032 §1c, §4b`).
    ///
    /// Callers MUST invoke [`Self::refund_unclaimed_trace_frames`] after the
    /// accompanying `apply_slot_mutations` call returns (`Ok` or `Err`).
    pub fn prepare(
        runtime: &mut Ring0Runtime,
        modules: Option<&BootModuleRegistry>,
        grant_domain: DomainHandle,
        target_domain: DomainHandle,
        caller_rights: Option<CapClass>,
        mutations: &[SlotMutation],
    ) -> Result<Self, CapError> {
        let mut out = Self::empty();
        out.prepare_into(
            runtime,
            modules,
            (grant_domain, target_domain),
            caller_rights,
            mutations,
        )?;
        Ok(out)
    }

    /// Take and zero any pre-charged `FrameState::TraceRing` frames not yet claimed by
    /// a successfully minted `TraceSession` (`QA-032 §1c`).
    #[inline]
    pub fn take_unclaimed_trace_frames(&self) -> u32 {
        self.unclaimed_trace_frames.replace(0)
    }

    /// Credit any pre-charged `FrameState::TraceRing` frames not claimed by a live
    /// `TraceSession` back to `target_domain` (`QA-032 §1c`).
    #[inline]
    pub fn refund_unclaimed_trace_frames(&self, domains: &mut DomainTable) {
        let rem = self.take_unclaimed_trace_frames();
        if rem > 0
            && let Some(target_domain_handle) = self.target_domain_handle
        {
            domains.credit_frames(target_domain_handle, rem);
        }
    }

    fn resolve_trace_session(
        &self,
        scope: TraceScope,
        rights: halos_abi::TraceClass,
        ring_pages_per_cpu: u16,
        exclude_owner_domain: bool,
    ) -> Result<KernelCap, CapError> {
        if rights.is_empty() {
            return Err(CapError::InvalidRights);
        }
        let target_domain_handle = self
            .target_domain_handle
            .ok_or(CapError::InvalidGrantSpec)?;
        let proc_dom_opt = if let TraceScope::Process(target_pid) = scope {
            let Some((_, proc_dom)) = self.trace_proc_domains[..self.trace_proc_len]
                .iter()
                .flatten()
                .copied()
                .find(|&(p, _)| p == target_pid)
            else {
                return Err(CapError::InvalidGrantSpec);
            };
            Some(proc_dom)
        } else {
            None
        };
        let frame_alloc = crate::arch::paging::phys_frame_allocator()
            .ok_or(CapError::MemoryBudgetExceeded)?;
        let (handle, norm_pages, allocated_frames) = htrace::create_session(
            scope,
            self.target_domain_id,
            target_domain_handle,
            ring_pages_per_cpu,
            exclude_owner_domain,
            frame_alloc,
        )?;
        let prev_unclaimed = self.unclaimed_trace_frames.get();
        assert!(
            prev_unclaimed >= allocated_frames,
            "ResolvedGrantTable unclaimed_trace_frames underflow ({prev_unclaimed} < {allocated_frames})"
        );
        self.unclaimed_trace_frames
            .set(prev_unclaimed - allocated_frames);
        let session = match scope {
            TraceScope::System => OwnedTraceSession::new_system(
                handle,
                self.target_domain_id,
                norm_pages,
                exclude_owner_domain,
            ),
            TraceScope::Domain(dom) => OwnedTraceSession::new_domain(
                handle,
                dom,
                self.target_domain_id,
                norm_pages,
                exclude_owner_domain,
            ),
            TraceScope::Process(target_pid) => {
                let Some(proc_dom) = proc_dom_opt else {
                    return Err(CapError::InvalidGrantSpec);
                };
                OwnedTraceSession::new_process(
                    handle,
                    target_pid,
                    proc_dom,
                    self.target_domain_id,
                    norm_pages,
                    exclude_owner_domain,
                )
            }
        };
        Ok(KernelCap::Trace { session, rights })
    }

    /// Resolve a single [`CapGrantSpec`] into an armed [`CSpaceSlotEntry`].
    pub fn resolve(
        &self,
        spec: &CapGrantSpec,
        reclaimer: &mut Ring0CapReclaimer<'_, '_>,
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
                Self::prepare_device_io_grant(None, bdf, rights)?;
                KernelCap::DeviceIo {
                    grant: OwnedDeviceGrant::mint(bdf, iommu_domain, alloc_io_grant_epoch()),
                    rights,
                }
            }
            CapGrantSpec::MintIoQueue {
                bdf,
                queue_index,
                max_descriptors,
            } => {
                Self::prepare_io_queue_grant(None, None, bdf, max_descriptors)?;
                KernelCap::IoQueue {
                    grant: OwnedIoQueueGrant::mint(
                        bdf,
                        queue_index,
                        max_descriptors,
                        alloc_io_grant_epoch(),
                    ),
                }
            }
            CapGrantSpec::MintTraceSession {
                scope,
                rights,
                ring_pages_per_cpu,
                exclude_owner_domain,
            } => self.resolve_trace_session(
                scope,
                rights,
                ring_pages_per_cpu,
                exclude_owner_domain,
            )?,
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
            CapGrantSpec::MintVfsMount {
                volume_id,
                volume_epoch,
                rights,
            } => {
                let mount = reclaimer.mint_vfs_mount(volume_id, volume_epoch, rights)?;
                KernelCap::VfsMount { mount }
            }
        };
        let grant_domain = self.grant_domain.ok_or(CapError::InvalidGrantSpec)?;
        Ok(CSpaceSlotEntry::new(grant_domain, cap))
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
    vfs_mounts: VfsMountRegistry,
}

impl KernelCoordinator {
    /// Static `.bss` constant empty single-root [`KernelCoordinator`] (`P10-R6`).
    pub const EMPTY: Self = Self {
        runtime: KernelRuntime::EMPTY,
        io_tracker: IoResourceTracker::new(),
        vfs_mounts: VfsMountRegistry::new(),
    };

    /// Static `.bss` constant [`KernelCoordinator`] configured for multi-core Ring-0
    /// per-CPU `PerCpu[c].local_runq` scheduling (`QA-017` rule 1, `P10-R6`).
    pub const EMPTY_PER_CPU: Self = Self {
        runtime: KernelRuntime::EMPTY_PER_CPU,
        io_tracker: IoResourceTracker::new(),
        vfs_mounts: VfsMountRegistry::new(),
    };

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

    /// Borrow the persistent Ring-0 [`VfsMountRegistry`] (`QA-032 §4a`).
    #[inline]
    pub const fn vfs_mounts(&self) -> &VfsMountRegistry {
        &self.vfs_mounts
    }

    /// Mutably borrow the persistent Ring-0 [`VfsMountRegistry`] (`QA-032 §4a`).
    #[inline]
    pub fn vfs_mounts_mut(&mut self) -> &mut VfsMountRegistry {
        &mut self.vfs_mounts
    }

    /// Simultaneously borrow `&mut Ring0Runtime`, `&mut IoResourceTracker`, and `&mut VfsMountRegistry`.
    #[inline]
    pub(crate) fn split_mut(
        &mut self,
    ) -> (
        &mut Ring0Runtime,
        &mut IoResourceTracker,
        &mut VfsMountRegistry,
    ) {
        (&mut self.runtime, &mut self.io_tracker, &mut self.vfs_mounts)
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
    /// Pre-halt every active `DeviceIo` and `IoQueue` owned by any live process inside
    /// `root`'s domain subtree (`MF-5`), strictly out-of-line so `revoke_domain_subtree`'s
    /// stack frame stays compact even in unoptimized debug builds.
    #[inline(never)]
    fn pre_halt_domain_subtree_io(
        &mut self,
        root: DomainHandle,
        frame_alloc: &FrameAllocator,
        reset_log: &ResetOutcomeLog<'_>,
    ) {
        let mut cursor = 0usize;
        loop {
            let mut batch: [Option<(ProcessId, Epoch)>; 8] = [None; 8];
            let mut batch_len = 0usize;
            {
                let domains = self.runtime.domains();
                let slots = self.runtime.processes().slots();
                while cursor < slots.len() && batch_len < batch.len() {
                    if let Some(body) = slots[cursor].body() {
                        let mut cur = Some(body.mem.domain);
                        let mut in_subtree = false;
                        for _ in 0..MAX_DOMAINS {
                            let Some(h) = cur else { break };
                            if h == root {
                                in_subtree = true;
                                break;
                            }
                            cur = domains.get(h).and_then(|d| d.parent);
                        }
                        if in_subtree {
                            batch[batch_len] = Some((body.mem.pid, body.mem.epoch));
                            batch_len += 1;
                        }
                    }
                    cursor += 1;
                }
            }
            if batch_len == 0 {
                break;
            }
            for &(pid, epoch) in batch[..batch_len].iter().flatten() {
                self.pre_halt_process_io(pid, epoch, frame_alloc, reset_log);
            }
        }
    }

    pub fn revoke_domain_subtree(
        &mut self,
        root: DomainHandle,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<usize, KernelError> {
        let mut revoked: [Option<DomainHandle>; MAX_DOMAINS] = [None; MAX_DOMAINS];
        let mut deferred_io = DeferredIoReclaim::EMPTY;
        let res = {
            let reset_log = ResetOutcomeLog::new(&mut deferred_io);
            // MF-5: Pre-halt every `DeviceIo` AND `IoQueue` owned by any live process inside
            // `root`'s domain subtree BEFORE `revoke_domain_subtree_with` tears down their
            // `ProcessMemory` (even if the `IoQueue` cap was `Move`d to a mailbox outside `root`!).
            self.pre_halt_domain_subtree_io(root, frame_alloc, &reset_log);
            let r = {
                let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &mut self.vfs_mounts, &reset_log);
                let mut mem = Ring0MemReclaimer::new(mapper, frame_alloc, &reset_log);
                let mut reclaimers = KernelReclaimers {
                    cap: &mut cap,
                    mem: &mut mem,
                    frames: Some(frame_alloc),
                };
                self.runtime
                    .revoke_domain_subtree_with(root, &mut revoked, &mut reclaimers)
            };
            reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
            r
        };
        deferred_io.reclaim_sync(self.runtime.domains_mut(), frame_alloc);
        let (count, _woken) = res?;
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

    /// Stack-lean variant of [`Self::close_endpoint_deferred`] writing evicted and
    /// woken waiters directly into caller buffers.
    #[inline(never)]
    pub fn close_endpoint_deferred_into(
        &mut self,
        id: EndpointId,
        hw: (&mut X86PageMapper, &FrameAllocator),
        deferred_io: &mut DeferredIoReclaim,
        evicted_scratch: &mut EvictedWaiters,
        woken_out: &mut WokenWaiters,
    ) -> Result<usize, IpcError> {
        let (mapper, frame_alloc) = hw;
        let reset_log = ResetOutcomeLog::new(deferred_io);
        let res = {
            let mut cap =
                Ring0CapReclaimer::new(&mut self.io_tracker, &mut self.vfs_mounts, &reset_log);
            self.runtime.close_endpoint_into(
                id,
                &mut cap,
                Some(frame_alloc),
                evicted_scratch,
                woken_out,
            )
        };
        reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
        res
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
        let mut evicted = EvictedWaiters::new();
        let mut woken = WokenWaiters::new();
        let _count =
            self.close_endpoint_deferred_into(id, hw, deferred_io, &mut evicted, &mut woken)?;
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

    /// Stack-lean variant of [`Self::latch_sentinel_fault`] writing woken
    /// `SupervisorCore` waiters directly into `woken_out`.
    #[inline]
    pub fn latch_sentinel_fault_into(
        &mut self,
        fault: FaultKind,
        faulted_core_epoch: Epoch,
        new_core_epoch: Epoch,
        woken_out: &mut WokenWaiters,
    ) -> SentinelFaultEvent {
        self.runtime
            .latch_sentinel_fault_into(fault, faulted_core_epoch, new_core_epoch, woken_out)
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

    #[inline(never)]
    fn pre_halt_process_io(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        frame_alloc: &FrameAllocator,
        reset_log: &ResetOutcomeLog<'_>,
    ) {
        self.io_tracker
            .halt_and_detach_for_process(pid, epoch, |rec, detached| {
                reset_log.push(rec);
                if let Some((dom, d)) = detached {
                    reset_log.push_detached_domain(dom, d);
                }
            });
        // MF-5: Also halt and detach every active `IO_QUEUE_TABLE` device whose setup
        // owner `(owner_pid, owner_epoch)` is terminating (even if `KernelCap::IoQueue`
        // was `Move`d into a mailbox or peer process!).
        io_queue::halt_and_detach_for_process(pid, epoch, frame_alloc, |outcome| {
            reset_log.push(outcome.reset);
            if let Some((dom, chain)) = outcome.vring_chain {
                reset_log.push_deferred_chain(dom, chain, frame_alloc);
            }
            if let Some((dom, d)) = outcome.detached_iommu {
                reset_log.push_detached_domain(dom, d);
            }
        });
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
        let mut deferred_io = DeferredIoReclaim::EMPTY;
        let res = {
            let reset_log = ResetOutcomeLog::new(&mut deferred_io);
            self.pre_halt_process_io(pid, epoch, frame_alloc, &reset_log);
            let r = {
                let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &mut self.vfs_mounts, &reset_log);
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
                )
            };
            reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
            r
        };
        deferred_io.reclaim_sync(self.runtime.domains_mut(), frame_alloc);
        Ok(res?)
    }

    /// Stack-lean variant of [`Self::report_fault_deferred`] writing woken waiters
    /// directly into `woken_out`.
    #[inline(never)]
    pub fn report_fault_deferred_into(
        &mut self,
        report: FaultReport,
        hw: (&mut X86PageMapper, &FrameAllocator),
        deferred: &mut DeferredMemSlot,
        woken_out: &mut WokenWaiters,
    ) -> Result<FaultNotification, KernelError> {
        let (mapper, frame_alloc) = hw;
        let reset_log = ResetOutcomeLog::new(&mut deferred.io);
        self.pre_halt_process_io(report.pid, report.epoch, frame_alloc, &reset_log);
        let res = {
            let mut cap =
                Ring0CapReclaimer::new(&mut self.io_tracker, &mut self.vfs_mounts, &reset_log);
            let mut mem = DeferredMemReclaimer::new(&mut deferred.mem, frame_alloc, &reset_log);
            let mut reclaimers = KernelReclaimers {
                cap: &mut cap,
                mem: &mut mem,
                frames: Some(frame_alloc),
            };
            self.runtime
                .report_fault_into(report, &mut reclaimers, woken_out)
        };
        reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
        Ok(res?)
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
        let mut woken = WokenWaiters::new();
        let notif = self.report_fault_deferred_into(report, hw, deferred, &mut woken)?;
        Ok((notif, woken))
    }

    /// Stack-lean variant of [`Self::exit_process_deferred`] writing woken waiters
    /// directly into `woken_out`.
    #[inline(never)]
    pub fn exit_process_deferred_into(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        exit_code: i32,
        hw: (&mut X86PageMapper, &FrameAllocator),
        deferred: &mut DeferredMemSlot,
        woken_out: &mut WokenWaiters,
    ) -> Result<halos_abi::ProcessExit, KernelError> {
        let (mapper, frame_alloc) = hw;
        let reset_log = ResetOutcomeLog::new(&mut deferred.io);
        self.pre_halt_process_io(pid, epoch, frame_alloc, &reset_log);
        let res = {
            let mut cap =
                Ring0CapReclaimer::new(&mut self.io_tracker, &mut self.vfs_mounts, &reset_log);
            let mut mem = DeferredMemReclaimer::new(&mut deferred.mem, frame_alloc, &reset_log);
            let mut reclaimers = KernelReclaimers {
                cap: &mut cap,
                mem: &mut mem,
                frames: Some(frame_alloc),
            };
            self.runtime
                .exit_process_into(pid, epoch, exit_code, &mut reclaimers, woken_out)
        };
        reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
        Ok(res?)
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
        let mut woken = WokenWaiters::new();
        let exit_ev =
            self.exit_process_deferred_into(pid, epoch, exit_code, hw, deferred, &mut woken)?;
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
        let reset_log = ResetOutcomeLog::new(&mut deferred.io);
        self.pre_halt_process_io(pid, epoch, frame_alloc, &reset_log);
        let res = {
            let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &mut self.vfs_mounts, &reset_log);
            let mut mem = DeferredMemReclaimer::new(&mut deferred.mem, frame_alloc, &reset_log);
            let mut reclaimers = KernelReclaimers {
                cap: &mut cap,
                mem: &mut mem,
                frames: Some(frame_alloc),
            };
            self.runtime
                .destroy_process_with(pid, epoch, &mut reclaimers)
        };
        reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
        Ok(res?)
    }

    /// Lock-safe SMP `CreateProcess` (`SlotRole::Worker`) deferring all IOTLB flushes,
    /// CPU TLB shootdowns, and DMA/SLPT frame frees into `deferred_io` on BOTH `Ok` and `Err`
    /// (`NEW-MF-1`, `NEW-MF-2`).
    pub fn create_process_shell_deferred(
        &mut self,
        spec: CreateProcessShellSpec<'_>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_, '_>) -> Result<CSpaceSlotEntry, CapError>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        deferred_io: &mut DeferredIoReclaim,
    ) -> Result<(), KernelError> {
        self.create_process_shell_with_role_deferred(
            spec,
            SlotRole::Worker,
            resolve_grant,
            hw,
            deferred_io,
        )
    }

    /// Lock-safe SMP `CreateProcess` with explicit [`SlotRole`], unconditionally draining
    /// `reset_log` into `deferred_io` on BOTH `Ok` and `Err` (`NEW-MF-1`, `NEW-MF-2`).
    pub fn create_process_shell_with_role_deferred(
        &mut self,
        spec: CreateProcessShellSpec<'_>,
        role: SlotRole,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_, '_>) -> Result<CSpaceSlotEntry, CapError>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        deferred_io: &mut DeferredIoReclaim,
    ) -> Result<(), KernelError> {
        let (mapper, frame_alloc) = hw;
        let reset_log = ResetOutcomeLog::new(deferred_io);
        let res = {
            let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &mut self.vfs_mounts, &reset_log);
            self.runtime
                .create_process_shell_with_role(spec, role, resolve_grant, &mut cap)
        };
        reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
        res.map(|_| ()).map_err(KernelError::from)
    }

    /// Reserve `(pid, epoch)` as a `SlotRole::Worker` in `ShellReserved` and atomically apply
    /// `initial_mutations` into its single authoritative [`halos_cap::CSpace`] (single-core/test sync helper).
    pub fn create_process_shell(
        &mut self,
        spec: CreateProcessShellSpec<'_>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_, '_>) -> Result<CSpaceSlotEntry, CapError>,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<(), KernelError> {
        self.create_process_shell_with_role(
            spec,
            SlotRole::Worker,
            resolve_grant,
            mapper,
            frame_alloc,
        )
    }

    /// Reserve `(pid, epoch)` with an explicit [`SlotRole`] (`SupervisorCore` vs `Worker`)
    /// in `ShellReserved` and atomically apply `initial_mutations` (`SENTINEL-SPEC §4.3.1`).
    pub fn create_process_shell_with_role(
        &mut self,
        spec: CreateProcessShellSpec<'_>,
        role: SlotRole,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_, '_>) -> Result<CSpaceSlotEntry, CapError>,
        mapper: &mut X86PageMapper,
        frame_alloc: &FrameAllocator,
    ) -> Result<(), KernelError> {
        let mut deferred_io = DeferredIoReclaim::EMPTY;
        let res = self.create_process_shell_with_role_deferred(
            spec,
            role,
            resolve_grant,
            (mapper, frame_alloc),
            &mut deferred_io,
        );
        deferred_io.reclaim_sync(self.runtime.domains_mut(), frame_alloc);
        res
    }

    /// Atomically construct a process address space (`X86StagingRoot` → `X86PublishedRoot`,
    /// 0 IPIs!) and commit both [`ProcessMemory<X86PublishedRoot>`] and
    /// [`SavedProcessCtx`] directly into single-root [`Ring0Runtime`] (single-core/test sync helper).
    #[inline]
    pub fn construct_process(
        &mut self,
        req: &ConstructRequest<'_>,
        caller: Option<(ProcessId, Epoch)>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_, '_>) -> Result<CSpaceSlotEntry, CapError>,
    ) -> Result<ExecState, KernelError> {
        self.construct_process_with_options_sync(
            req,
            &ConstructOptions {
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
    /// during staging (**0 IPIs!**; `SENTINEL-SPEC §4.3.2`, `QA-024 §3`) (boot/test sync helper).
    #[inline]
    pub fn construct_supervisor_process(
        &mut self,
        req: &ConstructRequest<'_>,
        topology_frames: Option<&TopologyStateFrames>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_, '_>) -> Result<CSpaceSlotEntry, CapError>,
    ) -> Result<ExecState, KernelError> {
        self.construct_process_with_options_sync(
            req,
            &ConstructOptions {
                initial_frame: None,
                caller: None,
                topology_frames,
            },
            hw,
            resolve_grant,
        )
    }

    /// Lock-safe SMP `SupervisorCore` construction deferring any displaced I/O grants
    /// and rollback `ProcessMemory` into `deferred` (`NEW-MF-2`).
    #[inline]
    pub fn construct_supervisor_process_deferred(
        &mut self,
        req: &ConstructRequest<'_>,
        topology_frames: Option<&TopologyStateFrames>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_, '_>) -> Result<CSpaceSlotEntry, CapError>,
        deferred: &mut DeferredMemSlot,
    ) -> Result<ExecState, KernelError> {
        self.construct_process_with_options_deferred(
            req,
            &ConstructOptions {
                initial_frame: None,
                caller: None,
                topology_frames,
            },
            hw,
            resolve_grant,
            deferred,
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
        let (domains, _target_domain, target_cspace, caller_cspace) = self
            .runtime
            .construct_borrow_mut((req.pid, req.epoch), caller)?;
        let (heap_region_id, exec, arena_capacity_usize) = stage_and_publish_into_slot(
            req,
            initial_frame,
            topology_frames,
            (mapper, frame_alloc, domains),
            (&*target_cspace, caller_cspace.as_deref()),
            out,
        )?;
        let arena_capacity = u32::try_from(arena_capacity_usize).unwrap_or(u32::MAX);
        Ok((heap_region_id, exec, arena_capacity))
    }

    #[inline(never)]
    fn commit_published_into_runtime_deferred(
        &mut self,
        req: &ConstructRequest<'_>,
        meta: (
            halos_abi::RegionId,
            ExecState,
            u32,
            bool,
            Option<(ProcessId, Epoch)>,
        ),
        hw: (&mut X86PageMapper, &FrameAllocator),
        deferred: &mut DeferredMemSlot,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_, '_>) -> Result<CSpaceSlotEntry, CapError>,
    ) -> Result<ExecState, KernelError> {
        let (heap_region_id, exec, arena_capacity, is_rehydrated, caller) = meta;
        let (mapper, frame_alloc) = hw;
        let Some(published_ref) = deferred.mem.as_ref() else {
            return Err(KernelError::Ipc(IpcError::InvalidStateTransition));
        };

        // Build initial SavedProcessCtx directly into `deferred.staged_ctx` so neither
        // `ProcessMemory` nor `SavedProcessCtx` sits on this stack frame during CSpace commit.
        deferred.staged_ctx = Some(build_initial_ctx(published_ref)?);

        // Phase 3: Atomically commit CSpace mutations, self-HEAP CapSlot(0), CSpaceLayout,
        // `ProcessMemory<X86PublishedRoot>`, and `SavedProcessCtx` into single-root slot!
        // On error, `deferred.mem` remains populated for post-lock deferred reclamation
        // (`NEW-MF-2`), with zero hardware IOTLB flushes or CPU shootdowns under `KERNEL_STATE`.
        let cspace_layout = req.manifest.validated_cspace_layout();
        let reset_log = ResetOutcomeLog::new(&mut deferred.io);
        let commit_res = {
            let mut cap =
                Ring0CapReclaimer::new(&mut self.io_tracker, &mut self.vfs_mounts, &reset_log);
            self.runtime.commit_constructed_from_slot(
                CommitConstructedMeta {
                    pid: req.pid,
                    epoch: req.epoch,
                    exec,
                    heap_region: Some(heap_region_id),
                    arena_capacity,
                    is_rehydrated,
                    cspace_layout,
                    caller,
                    mutations: req.install_mutations,
                },
                &mut deferred.mem,
                &mut deferred.staged_ctx,
                resolve_grant,
                &mut cap,
            )
        };
        if commit_res.is_err()
            && let Some(mem) = deferred.mem.as_mut()
        {
            reset_log.prepare_teardown(mem, frame_alloc);
        }
        reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
        commit_res?;
        if let Ok(slot) = self.runtime.processes_mut().get_live_mut(req.pid, req.epoch)
            && let Some(body) = slot.body_mut()
        {
            body.poll_quota_tsc = req.budget.poll_quota_tsc;
        }
        Ok(exec)
    }

    /// Lock-safe SMP `ConstructAddressSpace` with optional stackless continuation
    /// rehydration, deferring ALL hardware IOTLB flushes, CPU shootdowns, and rollback
    /// `ProcessMemory` frees into `deferred` strictly outside `KERNEL_STATE` (`NEW-MF-2`).
    #[inline]
    pub fn construct_process_with_rehydration_deferred(
        &mut self,
        req: &ConstructRequest<'_>,
        context: (Option<&[u8]>, Option<(ProcessId, Epoch)>),
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_, '_>) -> Result<CSpaceSlotEntry, CapError>,
        deferred: &mut DeferredMemSlot,
    ) -> Result<ExecState, KernelError> {
        self.construct_process_with_options_deferred(
            req,
            &ConstructOptions {
                initial_frame: context.0,
                caller: context.1,
                topology_frames: None,
            },
            hw,
            resolve_grant,
            deferred,
        )
    }

    /// Atomically construct a process address space with optional stackless
    /// continuation `initial_frame` rehydration across arbitrary ASLR
    /// `synth_va_base` / `manifest.load_bias` (single-core/test sync helper).
    #[inline]
    pub fn construct_process_with_rehydration(
        &mut self,
        req: &ConstructRequest<'_>,
        context: (Option<&[u8]>, Option<(ProcessId, Epoch)>),
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_, '_>) -> Result<CSpaceSlotEntry, CapError>,
    ) -> Result<ExecState, KernelError> {
        self.construct_process_with_options_sync(
            req,
            &ConstructOptions {
                initial_frame: context.0,
                caller: context.1,
                topology_frames: None,
            },
            hw,
            resolve_grant,
        )
    }

    #[inline(never)]
    fn construct_process_with_options_sync(
        &mut self,
        req: &ConstructRequest<'_>,
        options: &ConstructOptions<'_>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_, '_>) -> Result<CSpaceSlotEntry, CapError>,
    ) -> Result<ExecState, KernelError> {
        let (mapper, frame_alloc) = hw;
        let mut deferred = DeferredMemSlot::EMPTY;
        let res = self.construct_process_with_options_deferred(
            req,
            options,
            (mapper, frame_alloc),
            resolve_grant,
            &mut deferred,
        );
        deferred.reclaim_sync(mapper, self.runtime.domains_mut(), frame_alloc);
        res
    }

    #[inline(never)]
    fn construct_process_with_options_deferred(
        &mut self,
        req: &ConstructRequest<'_>,
        options: &ConstructOptions<'_>,
        hw: (&mut X86PageMapper, &FrameAllocator),
        resolve_grant: impl FnMut(&CapGrantSpec, &mut Ring0CapReclaimer<'_, '_>) -> Result<CSpaceSlotEntry, CapError>,
        deferred: &mut DeferredMemSlot,
    ) -> Result<ExecState, KernelError> {
        let ConstructOptions {
            initial_frame,
            caller,
            topology_frames,
        } = *options;
        let (mapper, frame_alloc) = hw;
        // Validate shell precondition before allocating any physical frames.
        let slot = self.runtime.processes().get_live(req.pid, req.epoch)?;
        if slot.summary_state() != ProcessState::ShellReserved {
            return Err(KernelError::Ipc(IpcError::InvalidStateTransition));
        }
        assert!(
            deferred.mem.is_none(),
            "construct_process_with_options_deferred requires empty deferred.mem"
        );

        // Phase 1 & 2: Stage into X86StagingRoot (0 INVLPG, 0 IPIs), optionally map
        // TopologyStateRegion (0 IPIs), and publish directly into `deferred.mem` BEFORE mutating CSpace.
        let (heap_region_id, exec, arena_capacity) = self.stage_and_publish_into(
            req,
            initial_frame,
            caller,
            topology_frames,
            (mapper, frame_alloc),
            &mut deferred.mem,
        )?;
        self.commit_published_into_runtime_deferred(
            req,
            (
                heap_region_id,
                exec,
                arena_capacity,
                initial_frame.is_some(),
                caller,
            ),
            (mapper, frame_alloc),
            deferred,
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

    /// Stack-lean variant of [`Self::tick_deadlines`] writing woken waiters into `woken_out`.
    #[inline]
    pub fn tick_deadlines_into(&mut self, now_tsc: u64, woken_out: &mut WokenWaiters) {
        self.runtime.tick_deadlines_into(now_tsc, woken_out);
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
                WakeReason::EndpointWaitReady { ready_mask }
                | WakeReason::QuiescentReady { ready_mask } => (ready_mask, SyscallStatus::Ok),
                WakeReason::EndpointWaitTimedOut => (0, SyscallStatus::WouldBlock),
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
                    .and_then(ProcessSlotState::domain);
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
                .and_then(ProcessSlotState::domain);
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
        let mut deferred_io = DeferredIoReclaim::EMPTY;
        let res = {
            let reset_log = ResetOutcomeLog::new(&mut deferred_io);
            self.pre_halt_process_io(pid, epoch, frame_alloc, &reset_log);
            let r = {
                let mut cap = Ring0CapReclaimer::new(&mut self.io_tracker, &mut self.vfs_mounts, &reset_log);
                let mut mem = Ring0MemReclaimer::new(mapper, frame_alloc, &reset_log);
                let mut reclaimers = KernelReclaimers {
                    cap: &mut cap,
                    mem: &mut mem,
                    frames: Some(frame_alloc),
                };
                self.runtime
                    .destroy_process_with(pid, epoch, &mut reclaimers)
            };
            reset_log.flush_live_unpins(&mut self.runtime, mapper, frame_alloc);
            r
        };
        deferred_io.reclaim_sync(self.runtime.domains_mut(), frame_alloc);
        Ok(res?)
    }

    /// Audit cross-table invariants across single-root [`Ring0Runtime`].
    #[inline]
    pub fn verify_invariants(&self) -> Result<(), InvariantError> {
        self.runtime.verify_invariants()
    }
}
