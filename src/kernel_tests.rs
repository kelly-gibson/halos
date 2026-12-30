//! Bare-metal Xen PVH kernel test suite (`cargo +nightly kernel-test`) for HALOS v0.6.0 (`v0.6-M3`).
//!
//! Covers all foundational hardware isolation, SMP, preemption, BLAKE3 recovery,
//! Tier-B IPC, Ed25519 signed-bundle, chaos soak, `HTrace` SMP/capability revocation,
//! plus all mandatory `v0.6-M1`, `v0.6-M2`, & `v0.6-M3` bare-metal exit gates:
//! 1. `x86_v06_m1_text_reloc_wx_and_pt_tls_rejection` (`NO-TEXT-RELOC-EVER`, `RelRo`, `Protection::None`, `PT_TLS`)
//! 2. `x86_v06_m1_domain_policy_berth_ceiling_and_lease_auto_revoke` (`DomainTable`, `BERTH_ZERO_PRIVILEGE`, `LeaseUntilReply`, `revoke_subtree`)
//! 3. `x86_v06_m1_dynamic_ram_and_unbounded_pt_chains` (`> 256 MiB` RAM, `> 64` PT frames in `OwnedFrameChain`, `0` leaks)
//! 4. `x86_v06_m2_typestate_zero_ipi_build_and_phys_map_slices` (`X86StagingRoot` 0-IPI build, `X86PublishedRoot` PCID + `<= 1` IPI destroy, `PHYS_MAP_BASE` `ValidatedUserSlice` Tier-A/Tier-B + MMIO/Guard/DMA rejection, `OpSelector::EndpointWait`)
//! 5. `x86_v06_m3_core_poll_stack_cross_domain_zero_scrub_4core` (Option B `PML4[255]` `CorePollStack`, `PTE.D` + `poll_stack_kernel_dirty` scrub, local `INVPCID` 0-IPI, fresh `_halos_poll_entry` regs, 4-core SMP stress)
//! 6. `x86_v06_m3_stackless_lapic_poll_timeout_watchdog` (calibrated xAPIC one-shot `PollTimeout` watchdog + post-timeout `CorePollStack` zero-scrub)
//! 7. `x86_v06_m3_quiescent_capture_rehydrate_and_schema_mismatch` (`QuiescentAwait`-only `CaptureFrame`, 56-byte `CapturedFrameHeader`, `CSpaceLayout` & `schema_hash` `SchemaMismatch`, cross-ASLR `PollKind::Rehydrated`)

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use halos_abi::privileged::{
    ImageParsed, KernelCommand, ManifestBuf, ProgramAbi, RebindCapabilitiesCmd, Relocation,
    RelocationKind, Segment, SegmentPerms, TlsTemplate,
};
use halos_abi::syscall::{POLL_PARK_SELF_WAKE_MASK, cap_invoke};
use halos_abi::wire::{WireCodec, WireReader, WireWriter};
use halos_abi::{
    BUNDLE_ENTRY_SIZE, BUNDLE_HASH_DOMAIN, BUNDLE_HEADER_SIZE, BUNDLE_MAGIC, BUNDLE_VERSION,
    BundleEntry, BundleError, BundleHeader, BundleKind, CAP_TRANSFER_WIRE_SIZE,
    CAPTURED_FRAME_HEADER_SIZE, CORE_POLL_STACK_PAGES, CORE_POLL_STACK_PML4_IDX,
    CORE_POLL_STACK_TOP_VA, CORE_POLL_STACK_VA, CSpaceSlotSpec, CapClass, CapGrantSpec, CapSlot,
    CapTransfer, CapTransferMode, CapturedFrameHeader, DomainBootSpec, DomainId, DomainPolicy,
    EndpointId, EpRights, Epoch, ExpectedCapKind, FRAME_SIZE, FaultKind, HALOS_ABI_DESC_V2_SIZE,
    HALOS_ELF_OSABI, HALOS_NOTE_NAME, HALOS_NOTE_TYPE_ABI_V2, HALOS_NOTE_TYPE_CSPACE_SCHEMA,
    HalosAbiDescV2, IoClass, KernelEvent, KernelRecoveryHeader, LifecycleState, ModuleId,
    OpSelector, PageRange, PciBdf, PollKind, ProcessId, Protection, RECV_META_WIRE_SIZE, RecvFlags,
    RecvMeta, RecvMode, RegionId, ResourceBudget, RightsAttenuation, SENTINEL_CORE_ELF_ENTRY_NAME,
    SENTINEL_CORE_MANIFEST_ENTRY_NAME, SLOT_FLAG_LEASE_TARGET, SLOT_FLAG_OPTIONAL,
    SYSTEM_TOPOLOGY_ENTRY_NAME, SlotMutation, SlotOp, SyscallStatus,
    SystemBootManifest, TOPOLOGY_BANK_HEADER_SIZE, TOPOLOGY_HDR_MAGIC, TOPOLOGY_REGION_VA,
    TOPOLOGY_STATE_HASH_DOMAIN, TopologyBankHeader, TopologyBankId, TraceClass, TraceLevel,
    TraceRecord, TraceScope, USER_SPACE_VA_LIMIT, VirtAddr, encode_boot_name, encode_name,
    write_entry, write_header,
};
use halos_berth::parse_elf64;
use halos_cap::{
    CSpace, CSpaceSlotEntry, CapError, DomainHandle, DomainTable, EndpointTag, KernelCap,
    TableMinter,
};
use halos_ipc::{
    CommitConstructedSpec, CreateProcessShellSpec, FaultReport, KernelRuntime, MAX_PROCESSES,
    PollParkOutcome, PollParkRequest, Priority, ProcessSnapshot, ProcessState, RecvOutcome,
    SlotRole,
};
use halos_kmem::{FrameAllocator, FrameMeta, FrameState, OwnedPhysFrame};
use halos_mem::{
    CacheMode, ConstructRequest, ConstructServices, DEFAULT_SYNTH_VA_BASE, ExecState, MemError,
    PageMapper, Region, SoftwarePageMapper, construct_address_space, read_virt_bytes,
    reclaim_published_memory, write_virt_bytes,
};
use halos_sentinel_core::{CoreController, CoreFactEvent, CorePolicyBounds};
use halos_vfs_svc::crypto::crc32c;
use crate::arch::x86::{Cr3, PageFaultErrorCode, PageTableFlags, interrupts};
use crate::serial::IrqSpinLock as Mutex;

use crate::arch::IrqSavedGuard;
use crate::arch::context::TrapFrame;
use crate::arch::entropy::{EntropySource, boot_entropy_seed, try_seed_boot_entropy};
use crate::arch::idt::{self, HardwareFaultRecord};
use crate::arch::paging::{
    KERNEL_VMA_BASE, PHYS_MAP_BASE, X86PageMapper, X86PublishedRoot, active_cr3_phys,
    alloc_guarded_kernel_stack, boot_cr3_phys, boot_stack_bottom_va, boot_stack_guard_va,
    direct_map_limit, is_pml4_entry_present, kernel_data_start_va, kernel_rodata_start_va,
    kernel_text_start_va, lookup_kernel_pte, phys_frame_allocator, pml4_entry_flags,
};
use crate::arch::percpu;
use crate::arch::syscall::{SyscallFrame, latest_trace_record, syscall_count};
use crate::arch::uaccess::{copy_from_validated, copy_to_validated};
use crate::boot::boot_info::boot_info;
use crate::boot::modules::{BootModuleError, BootModuleRegistry, verify_bundle_blake3};
use crate::boot::pvh_info::HVM_MEMMAP_TYPE_RAM;
use crate::kernel::ipc_bridge::{SyscallDisposition, dispatch_syscall_smp};
use crate::kernel::scheduler::{
    self, KERNEL_STATE, SmpRunConfig, enqueue_runnable_under_lock, reset_kernel_state_for_test,
    run_smp_scheduler,
};
use crate::kernel::{
    CoreRecoveryContext, CoreRecoveryError, KernelCoordinator, MeasuredCoreImage, MeasuredCoreSpec,
    ResolvedGrantTable, topology_state_frames,
};
use crate::{pvh_boot_info, serial_print, serial_println};

const fn pid(n: u64) -> ProcessId {
    match ProcessId::new(n) {
        Some(v) => v,
        None => panic!("ProcessId must be non-zero"),
    }
}

const fn dom(n: u64) -> DomainId {
    match DomainId::new(n) {
        Some(v) => v,
        None => panic!("DomainId must be non-zero"),
    }
}

const fn ep(n: u64) -> EndpointId {
    match EndpointId::new(n) {
        Some(v) => v,
        None => panic!("EndpointId must be non-zero"),
    }
}

const fn epc(n: u64) -> Epoch {
    match Epoch::new(n) {
        Some(v) => v,
        None => panic!("Epoch must be non-zero"),
    }
}

const CODE_VA: u64 = 0x0040_0000;
const DATA_VA: u64 = 0x0040_2000;
const STACK_VA: u64 = 0x0041_0000;

const DEFAULT_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 4096,
    stack_bytes: 0,
    max_regions: 8,
    poll_quota_tsc: 0,
};

const STACKFUL_DEFAULT_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 4096,
    stack_bytes: 4 * FRAME_SIZE as u64,
    max_regions: 12,
    poll_quota_tsc: 0,
};

const TEST_SCHEMA_HASH: [u8; 32] = [0x42; 32];

const EMPTY_MANIFEST: ManifestBuf = ManifestBuf::new(
    pid(1),
    Epoch::INITIAL,
    ProgramAbi::halos_native_stackless(64, 0, TEST_SCHEMA_HASH),
    0,
);

/// Populate `out.cspace_layout` with mandatory `CapSlot(0)` `SELF_HEAP` followed by
/// sorted `extra` slot specifications (`QA-018` §3).
fn set_manifest_cspace_slots(out: &mut ManifestBuf, extra: &[CSpaceSlotSpec]) {
    out.cspace_slot_count = 0;
    out.cspace_layout.fill(CSpaceSlotSpec::EMPTY);
    out.push_cspace_slot(CSpaceSlotSpec::SELF_HEAP).unwrap();
    for &spec in extra {
        out.push_cspace_slot(spec).unwrap();
    }
}

/// Populate `out` in place with a `HalosNative` + `Stackless` manifest (`frame_bytes = 64`),
/// one `ReadExecute` code segment at `code_va`, optional zeroed `ReadWrite` pages, and
/// mandatory `SELF_HEAP` `CSpaceLayout`.
fn fill_native_manifest(
    out: &mut ManifestBuf,
    target_pid: ProcessId,
    epoch: Epoch,
    code_va: u64,
    code_len: u64,
    rw_pages: &[u64],
) {
    *out = ManifestBuf::new(
        target_pid,
        epoch,
        ProgramAbi::halos_native_stackless(64, 0, TEST_SCHEMA_HASH),
        code_va,
    );
    set_manifest_cspace_slots(out, &[]);
    out.push_segment(Segment {
        virt_addr: code_va,
        file_size: code_len,
        mem_size: FRAME_SIZE as u64,
        source_offset: 0,
        perms: SegmentPerms::ReadExecute,
    })
    .unwrap();
    let mut i = 0;
    while i < rw_pages.len() {
        let start = rw_pages[i];
        let mut pages = 1u64;
        while i + usize::try_from(pages).unwrap() < rw_pages.len()
            && rw_pages[i + usize::try_from(pages).unwrap()] == start + pages * (FRAME_SIZE as u64)
        {
            pages += 1;
        }
        out.push_segment(Segment {
            virt_addr: start,
            file_size: 0,
            mem_size: pages * (FRAME_SIZE as u64),
            source_offset: 0,
            perms: SegmentPerms::ReadWrite,
        })
        .unwrap();
        i += usize::try_from(pages).unwrap();
    }
}

/// Populate `out` in place with a `HalosNative` + `Stackful(4 pages)` manifest,
/// one `ReadExecute` code segment, optional `ReadWrite` pages, and `extra_slots` in `CSpaceLayout`.
fn fill_stackful_native_manifest(
    out: &mut ManifestBuf,
    target_pid: ProcessId,
    epoch: Epoch,
    code_va: u64,
    code_len: u64,
    rw_pages: &[u64],
    extra_slots: &[CSpaceSlotSpec],
) {
    fill_native_manifest(out, target_pid, epoch, code_va, code_len, rw_pages);
    out.abi = ProgramAbi::halos_native_stackful(4);
    out.stack.size = 4 * FRAME_SIZE as u64;
    set_manifest_cspace_slots(out, extra_slots);
}

/// Encode `.note.halos` v2 (`HALOS_NOTE_TYPE_ABI_V2` + `HALOS_NOTE_TYPE_CSPACE_SCHEMA`)
/// into `dst` starting at `offset`, returning total bytes written.
fn write_halos_v2_notes(
    dst: &mut [u8],
    offset: usize,
    abi: ProgramAbi,
    cspace_specs: &[CSpaceSlotSpec],
) -> usize {
    let mut pos = offset;
    let name_len = HALOS_NOTE_NAME.len();
    let name_aligned = (name_len + 3) & !3;

    // Note 1: HALOS_NOTE_TYPE_ABI_V2 (44-byte HalosAbiDescV2)
    let abi_desc = HalosAbiDescV2::from_program_abi(abi).to_le_bytes();
    dst[pos..pos + 4].copy_from_slice(&u32::try_from(name_len).unwrap().to_le_bytes());
    dst[pos + 4..pos + 8].copy_from_slice(&u32::try_from(HALOS_ABI_DESC_V2_SIZE).unwrap().to_le_bytes());
    dst[pos + 8..pos + 12].copy_from_slice(&HALOS_NOTE_TYPE_ABI_V2.to_le_bytes());
    dst[pos + 12..pos + 12 + name_len].copy_from_slice(HALOS_NOTE_NAME);
    let desc_off = pos + 12 + name_aligned;
    dst[desc_off..desc_off + HALOS_ABI_DESC_V2_SIZE].copy_from_slice(&abi_desc);
    pos = desc_off + ((HALOS_ABI_DESC_V2_SIZE + 3) & !3);

    // Note 2: HALOS_NOTE_TYPE_CSPACE_SCHEMA (4 * K packed CSpaceSlotSpec entries)
    let cs_desc_len = cspace_specs.len() * 4;
    dst[pos..pos + 4].copy_from_slice(&u32::try_from(name_len).unwrap().to_le_bytes());
    dst[pos + 4..pos + 8].copy_from_slice(&u32::try_from(cs_desc_len).unwrap().to_le_bytes());
    dst[pos + 8..pos + 12].copy_from_slice(&HALOS_NOTE_TYPE_CSPACE_SCHEMA.to_le_bytes());
    dst[pos + 12..pos + 12 + name_len].copy_from_slice(HALOS_NOTE_NAME);
    let cs_off = pos + 12 + name_aligned;
    for (i, spec) in cspace_specs.iter().enumerate() {
        dst[cs_off + i * 4..cs_off + (i + 1) * 4].copy_from_slice(&spec.to_le_bytes());
    }
    pos = cs_off + cs_desc_len;
    pos - offset
}

#[inline(never)]
fn recover_core_sync(
    coord: &mut KernelCoordinator,
    measured: &MeasuredCoreImage<'_>,
    target: (ProcessId, Epoch, Priority),
    hw: (&mut X86PageMapper, &FrameAllocator),
    manifest_scratch: &mut ManifestBuf,
    topology_frames: Option<&halos_mem::TopologyStateFrames>,
) -> Result<crate::kernel::core_recovery::RecoveredCore, CoreRecoveryError> {
    static REC_SYNC_DEFERRED: Mutex<crate::kernel::pcb::DeferredMemSlot> =
        Mutex::new(crate::kernel::pcb::DeferredMemSlot::EMPTY);
    static REC_SYNC_WOKEN: Mutex<halos_ipc::WokenWaiters> =
        Mutex::new(halos_ipc::WokenWaiters::new());

    let (faulted_pid, faulted_epoch, priority) = target;
    let (mapper, frame_alloc) = hw;
    let mut deferred = REC_SYNC_DEFERRED.lock();
    let mut woken = REC_SYNC_WOKEN.lock();
    *woken = halos_ipc::WokenWaiters::new();
    let res = {
        let mut rec_ctx = CoreRecoveryContext {
            mapper,
            frame_alloc,
            manifest_scratch,
            topology_frames,
            deferred: &mut deferred,
        };
        crate::kernel::core_recovery::recover_sentinel_core_into(
            coord,
            measured,
            faulted_pid,
            faulted_epoch,
            priority,
            &mut rec_ctx,
            &mut woken,
        )
    };
    assert!(woken.is_empty());
    deferred.reclaim_sync(mapper, coord.runtime_mut().domains_mut(), frame_alloc);
    res
}

#[inline(never)]
fn close_ep_sync(
    coord: &mut KernelCoordinator,
    id: EndpointId,
    mapper: &mut X86PageMapper,
    frame_alloc: &FrameAllocator,
) -> Result<halos_ipc::WokenWaiters, halos_ipc::IpcError> {
    let mut deferred_io = crate::kernel::io_caps::DeferredIoReclaim::EMPTY;
    let res = coord.close_endpoint_deferred(id, (mapper, frame_alloc), &mut deferred_io);
    deferred_io.reclaim_sync(coord.runtime_mut().domains_mut(), frame_alloc);
    res
}

#[inline(never)]
fn close_ep_sync_count(
    coord: &mut KernelCoordinator,
    id: EndpointId,
    mapper: &mut X86PageMapper,
    frame_alloc: &FrameAllocator,
) -> Result<usize, halos_ipc::IpcError> {
    Ok(close_ep_sync(coord, id, mapper, frame_alloc)?.len())
}

fn ensure_domain(
    coord: &mut KernelCoordinator,
    domain: DomainId,
    policy: DomainPolicy,
) -> DomainHandle {
    if let Some(h) = coord.domains().lookup_by_id(domain) {
        return h;
    }
    coord.create_root_domain(domain, policy).unwrap()
}

struct WorkerSpec<'a> {
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainId,
    ep: EndpointId,
    priority: Priority,
    image: &'a [u8],
    rw_pages: &'a [u64],
    create_ep: bool,
}

fn spawn_coord_worker(
    coord: &mut KernelCoordinator,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    spec: &WorkerSpec<'_>,
) -> u64 {
    spawn_coord_worker_with_role(coord, mapper, phys_alloc, manifest, spec, SlotRole::Worker)
}

fn spawn_coord_worker_with_role(
    coord: &mut KernelCoordinator,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    spec: &WorkerSpec<'_>,
    role: SlotRole,
) -> u64 {
    let dom_handle = ensure_domain(coord, spec.domain, DomainPolicy::SENTINEL_CORE_ROOT);
    if spec.create_ep {
        coord
            .create_endpoint(spec.ep, dom_handle, spec.epoch)
            .unwrap();
    }
    coord
        .create_process_shell_with_role(
            CreateProcessShellSpec {
                pid: spec.pid,
                epoch: spec.epoch,
                domain: dom_handle,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &[],
            },
            role,
            |_, _| Err(CapError::InvalidGrantSpec),
            mapper,
            phys_alloc,
        )
        .unwrap();
    fill_stackful_native_manifest(
        manifest,
        spec.pid,
        spec.epoch,
        CODE_VA,
        spec.image.len() as u64,
        spec.rw_pages,
        &[],
    );
    manifest.abi = ProgramAbi::systemv_amd64(4);
    manifest.cspace_slot_count = 0;
    manifest.cspace_layout.fill(CSpaceSlotSpec::EMPTY);
    let mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: spec.ep,
            rights: EpRights::SendRecv,
        }),
    }];
    let resolved = ResolvedGrantTable::prepare(
        coord.runtime_mut(),
        None,
        dom_handle,
        dom_handle,
        None,
        &mutations,
    )
    .unwrap();
    let req = ConstructRequest {
        pid: spec.pid,
        epoch: spec.epoch,
        target_domain: dom_handle,
        grant_domain: dom_handle,
        manifest,
        budget: STACKFUL_DEFAULT_BUDGET,
        image_bytes: spec.image,
        install_mutations: &mutations,
        allow_systemv_amd64: true,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    coord
        .construct_process(
            &req,
            None,
            (mapper, phys_alloc),
            |s, r| resolved.resolve(s, r),
        )
        .unwrap();
    coord
        .activate_process(spec.pid, spec.epoch, spec.ep, spec.priority)
        .unwrap();
    coord
        .runtime()
        .proc_mem(spec.pid, spec.epoch)
        .unwrap()
        .space
        .root
        .pml4_phys()
}

fn destroy_coord_proc(
    coord: &mut KernelCoordinator,
    target_pid: ProcessId,
    epoch: Epoch,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
) -> Epoch {
    coord
        .destroy_process(target_pid, epoch, mapper, phys_alloc)
        .unwrap()
}

/// Test-only no-op `CapReclaimer` strictly for isolated standalone `KernelRuntime`
/// and `ProcessMemoryTable` unit tests without a `KernelCoordinator` (`MF-2`).
struct TestNoopReclaimer;

impl halos_cap::CapReclaimer for TestNoopReclaimer {
    fn reclaim_device_io(
        &mut self,
        _bdf: PciBdf,
        _iommu_domain: DomainId,
        _grant_epoch: Epoch,
        _rights: IoClass,
    ) {
    }
    fn reclaim_io_queue(
        &mut self,
        _bdf: PciBdf,
        _queue_index: u16,
        _max_descriptors: u16,
        _grant_epoch: Epoch,
    ) {
    }
    fn reclaim_trace_session(
        &mut self,
        handle: halos_cap::TraceSessionHandle,
        _scope: TraceScope,
        _owner_domain: DomainId,
        _ring_pages_per_cpu: u16,
        _exclude_owner_domain: bool,
        _rights: TraceClass,
    ) {
        if let Some(slot_idx) = crate::kernel::htrace::detach_session(handle)
            && let Some(fa) = phys_frame_allocator()
        {
            let mut credits = crate::kernel::io_caps::DeferredDomainCredits::empty();
            crate::kernel::htrace::reclaim_detached_sessions_outside_lock(
                1u16 << slot_idx,
                fa,
                &mut credits,
            );
        }
    }
    fn reclaim_vfs_mount(
        &mut self,
        _handle: halos_cap::VfsMountHandle,
        _volume_id: halos_abi::VolumeId,
        _volume_epoch: Epoch,
        _rights: halos_abi::MountRights,
    ) {
    }
    fn reclaim_shutdown(&mut self) {}
    fn clone_vfs_mount(
        &mut self,
        _handle: halos_cap::VfsMountHandle,
        _volume_id: halos_abi::VolumeId,
        _volume_epoch: Epoch,
        _new_rights: halos_abi::MountRights,
    ) -> Result<halos_cap::OwnedVfsMount, CapError> {
        Err(CapError::InvalidGrantSpec)
    }
}

/// Sequential-test static holder for `&'static BootModuleRegistry` installed into `KERNEL_STATE.modules`.
struct StaticTestRegistry(core::cell::UnsafeCell<BootModuleRegistry>);
// SAFETY: Bare-metal kernel tests execute sequentially on BSP and hold exclusive access when initializing.
unsafe impl Sync for StaticTestRegistry {}

impl StaticTestRegistry {
    const fn new() -> Self {
        Self(core::cell::UnsafeCell::new(BootModuleRegistry::empty()))
    }

    /// SAFETY: Kernel tests execute strictly sequentially on BSP and clear `KERNEL_STATE.modules`
    /// via `reset_kernel_state_for_test` before any reuse.
    unsafe fn load_static(&'static self, slice: &'static [u8]) -> &'static BootModuleRegistry {
        // SAFETY: Caller upholds `load_static`'s exclusive single-test initialization contract.
        let slot = unsafe { &mut *self.0.get() };
        load_bundle_into(slot, slice);
        slot
    }
}

/// Invoke the real SMP syscall dispatcher (`ipc_bridge::dispatch_syscall_smp`) directly
/// against `'static` `KERNEL_STATE` + `PerCpu.scratch` (`QA-017` rule 4).
fn test_dispatch_syscall(pid: ProcessId, epoch: Epoch, frame: &mut SyscallFrame) -> bool {
    let domain = {
        let st = KERNEL_STATE.lock();
        st.coord
            .runtime()
            .processes()
            .get_live(pid, epoch)
            .ok()
            .and_then(halos_ipc::ProcessSlotState::domain)
    };
    let tf = TrapFrame {
        rax: frame.selector,
        rdi: frame.arg0,
        rsi: frame.arg1,
        rdx: frame.arg2,
        r10: frame.arg3,
        r8: frame.arg4,
        r9: frame.arg5,
        rip: frame.user_rip,
        rflags: frame.user_rflags,
        ..TrapFrame::default()
    };
    let _irq = IrqSavedGuard::new();
    let res = dispatch_syscall_smp(percpu::current(), pid, epoch, domain, &tf);
    frame.ret_val = res.ret_val;
    frame.ret_status = res.status as u64;
    matches!(res.disposition, SyscallDisposition::Reschedule { .. })
}

/// Pop the next runnable process from `PerCpu[0].local_runq` and transition it to `Running`
/// in `'static` `KERNEL_STATE` (for single-core deterministic syscall unit tests).
fn global_dispatch_next() -> Option<(ProcessId, Epoch, ExecState, bool)> {
    let mut st = KERNEL_STATE.lock();
    let entry = percpu::by_id(0).local_runq.lock().dequeue()?;
    st.coord
        .dispatch_slot_on_core(entry.slot, entry.epoch, 0, 0)
}

/// Yield a `Running` process in `'static` `KERNEL_STATE` back onto `PerCpu[0].local_runq`.
fn global_yield_running(pid: ProcessId, epoch: Epoch) {
    let mut st = KERNEL_STATE.lock();
    if let Ok(Some((slot_idx, ep, prio))) = st.coord.runtime_mut().yield_running_smp(pid, epoch) {
        let _ = enqueue_runnable_under_lock(&mut st, slot_idx, ep, prio);
    }
}

/// Remove a process from any `PerCpu.local_runq` before destroying it directly in a unit test.
fn destroy_global_proc(
    st: &mut crate::kernel::scheduler::GlobalKernelState,
    pid: ProcessId,
    epoch: Epoch,
    mapper: &mut X86PageMapper,
    phys_alloc: &FrameAllocator,
) -> Epoch {
    scheduler::remove_from_runq_under_lock(st, pid.slot_index());
    st.coord
        .destroy_process(pid, epoch, mapper, phys_alloc)
        .expect("destroy_global_proc")
}

/// Spawn a Ring-3 worker inside `'static` `KERNEL_STATE` and enqueue it onto `PerCpu.local_runq`.
fn spawn_global_worker(
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    spec: &WorkerSpec<'_>,
) -> u64 {
    let mut st = KERNEL_STATE.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, crate::arch::core_id());
    let cr3 = spawn_coord_worker(&mut st.coord, &mut mapper, phys_alloc, manifest, spec);
    let _ = enqueue_runnable_under_lock(&mut st, spec.pid.slot_index(), spec.epoch, spec.priority);
    cr3
}

/// Spawn a single Ring-3 code stub in `'static` `KERNEL_STATE`, run it through the real
/// unified `TrapFrame` + `PerCpu` scheduler until hardware fault, destroy the faulted
/// slot cleanly (0 leaked frames), and return its [`HardwareFaultRecord`].
fn run_stub_until_fault(
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    spec: &WorkerSpec<'_>,
    entry_rip_override: Option<u64>,
    pre_write: impl FnOnce(&mut X86PageMapper, &X86PublishedRoot),
) -> HardwareFaultRecord {
    reset_kernel_state_for_test(phys_alloc);
    {
        let mut st = KERNEL_STATE.lock();
        st.single_core_only = true;
    }
    let _ = spawn_global_worker(phys_alloc, manifest, spec);
    {
        let mut st = KERNEL_STATE.lock();
        let mut mapper = X86PageMapper::new(phys_alloc, crate::arch::core_id());
        if let Ok(slot) = st
            .coord
            .runtime_mut()
            .processes_mut()
            .get_live_mut(spec.pid, spec.epoch)
            && let Some(body) = slot.body_mut()
        {
            pre_write(&mut mapper, &body.mem.space.root);
            if let Some(rip) = entry_rip_override {
                body.ctx.regs.rip = rip;
            }
        }
    }
    let stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0,
        stop_on_fault: true,
        max_preempt_ticks: 0,
        stop_when_idle: true,
        single_core_only: true,
    });
    let fault = stats.last_fault.expect("Ring-3 stub must fault");
    reset_kernel_state_for_test(phys_alloc);
    fault
}

fn unmap_and_free(
    mapper: &mut X86PageMapper,
    root: &mut X86PublishedRoot,
    phys_alloc: &FrameAllocator,
    entries: &mut [(usize, Option<OwnedPhysFrame>)],
) {
    for (va, frame_opt) in entries.iter_mut() {
        let frame = frame_opt.take().expect("owned frame present");
        let range = PageRange::new(VirtAddr(*va), FRAME_SIZE).expect("page-aligned VA");
        let unmapped = mapper.unmap_published_range(root, range).unwrap();
        assert_eq!(unmapped, 1);
        phys_alloc.free_frame(frame, FrameState::UserRam);
    }
}

/// Ring-3 stub: `movabs rax, addr; mov rax, [rax]` (13 bytes).
fn stub_read_u64(addr: u64) -> [u8; 13] {
    let mut s = [0u8; 13];
    s[0..2].copy_from_slice(&[0x48, 0xB8]);
    s[2..10].copy_from_slice(&addr.to_le_bytes());
    s[10..13].copy_from_slice(&[0x48, 0x8B, 0x00]);
    s
}

/// Ring-3 stub: `movabs rax, addr; mov qword ptr [rax], imm32` (17 bytes).
fn stub_write_u64(addr: u64, imm32: u32) -> [u8; 17] {
    let mut s = [0u8; 17];
    s[0..2].copy_from_slice(&[0x48, 0xB8]);
    s[2..10].copy_from_slice(&addr.to_le_bytes());
    s[10..13].copy_from_slice(&[0x48, 0xC7, 0x00]);
    s[13..17].copy_from_slice(&imm32.to_le_bytes());
    s
}

/// Ring-3 stub: `movabs rax, target; jmp rax` (12 bytes).
fn stub_jump_to(target: u64) -> [u8; 12] {
    let mut s = [0u8; 12];
    s[0..2].copy_from_slice(&[0x48, 0xB8]);
    s[2..10].copy_from_slice(&target.to_le_bytes());
    s[10..12].copy_from_slice(&[0xFF, 0xE0]);
    s
}

/// Ring-3 preemption worker loop with `std` (`DF=1`), GPR (`r12`/`r13`/`rbx`), and SSE (`xmm0`)
/// canary checks. Any `DF=1` Ring-0 copy corruption or GPR/FXSAVE clobber traps via `ud2`.
fn build_preempt_worker_stub(canary: u64) -> [u8; 66] {
    let mut s = [0u8; 66];
    s[0..2].copy_from_slice(&[0x49, 0xBC]); // movabs r12, canary
    s[2..10].copy_from_slice(&canary.to_le_bytes());
    s[10..12].copy_from_slice(&[0x49, 0xBD]); // movabs r13, !canary
    s[12..20].copy_from_slice(&(!canary).to_le_bytes());
    s[20..22].copy_from_slice(&[0x48, 0xBB]); // movabs rbx, DATA_VA
    s[22..30].copy_from_slice(&DATA_VA.to_le_bytes());
    s[30..35].copy_from_slice(&[0x66, 0x49, 0x0F, 0x6E, 0xC4]); // movq xmm0, r12
    s[35] = 0xFD; // std
    s[36..39].copy_from_slice(&[0x48, 0xFF, 0x03]); // inc qword ptr [rbx]
    s[39..44].copy_from_slice(&[0x66, 0x48, 0x0F, 0x7E, 0xC0]); // movq rax, xmm0
    s[44..47].copy_from_slice(&[0x4C, 0x39, 0xE0]); // cmp rax, r12
    s[47..49].copy_from_slice(&[0x75, 0x0F]); // jne .Lcorrupt (64)
    s[49..52].copy_from_slice(&[0x4C, 0x89, 0xE8]); // mov rax, r13
    s[52..55].copy_from_slice(&[0x48, 0xF7, 0xD0]); // not rax
    s[55..58].copy_from_slice(&[0x4C, 0x39, 0xE0]); // cmp rax, r12
    s[58..60].copy_from_slice(&[0x75, 0x04]); // jne .Lcorrupt (64)
    s[60..62].copy_from_slice(&[0xF3, 0x90]); // pause
    s[62..64].copy_from_slice(&[0xEB, 0xE3]); // jmp .Lloop (35)
    s[64..66].copy_from_slice(&[0x0F, 0x0B]); // ud2
    s
}

/// Ring-3 worker running `iterations` increments on `[DATA_VA]` (with `DF=1`), then `ud2` at +25.
fn build_faulting_worker_stub(iterations: u32) -> [u8; 27] {
    let mut s = [0u8; 27];
    s[0..2].copy_from_slice(&[0x48, 0xBB]); // movabs rbx, DATA_VA
    s[2..10].copy_from_slice(&DATA_VA.to_le_bytes());
    s[10] = 0xB9; // mov ecx, iterations
    s[11..15].copy_from_slice(&iterations.to_le_bytes());
    s[15] = 0xFD; // std
    s[16..19].copy_from_slice(&[0x48, 0xFF, 0x03]); // inc qword ptr [rbx]
    s[19..21].copy_from_slice(&[0xF3, 0x90]); // pause
    s[21..23].copy_from_slice(&[0xFF, 0xC9]); // dec ecx
    s[23..25].copy_from_slice(&[0x75, 0xF7]); // jnz .Lloop (16)
    s[25..27].copy_from_slice(&[0x0F, 0x0B]); // ud2
    s
}

#[derive(Copy, Clone)]
struct SyscallExpect {
    sel: u64,
    args: [u64; 6],
    expect_rax: u64,
    expect_rdx: u64,
}

struct R3Asm {
    buf: [u8; 2048],
    len: usize,
}

impl R3Asm {
    const fn new() -> Self {
        Self {
            buf: [0u8; 2048],
            len: 0,
        }
    }

    fn reset(&mut self) {
        self.len = 0;
    }

    fn emit(&mut self, bytes: &[u8]) {
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    fn mov_imm64(&mut self, rex: u8, op: u8, val: u64) {
        self.emit(&[rex, op]);
        self.emit(&val.to_le_bytes());
    }

    /// Emit `SYSCALL` with `(rax, rdi, rsi, rdx, r10, r8, r9)` and trap via `cli` (`#GP`)
    /// if `(RAX, RDX) != (expect_rax, expect_rdx)`.
    fn emit_syscall_expect(&mut self, call: SyscallExpect) {
        self.mov_imm64(0x48, 0xB8, call.sel); // movabs rax, sel
        self.mov_imm64(0x48, 0xBF, call.args[0]); // movabs rdi, arg0
        self.mov_imm64(0x48, 0xBE, call.args[1]); // movabs rsi, arg1
        self.mov_imm64(0x48, 0xBA, call.args[2]); // movabs rdx, arg2
        self.mov_imm64(0x49, 0xBA, call.args[3]); // movabs r10, arg3
        self.mov_imm64(0x49, 0xB8, call.args[4]); // movabs r8,  arg4
        self.mov_imm64(0x49, 0xB9, call.args[5]); // movabs r9,  arg5
        self.emit(&[0x0F, 0x05]); // syscall
        self.mov_imm64(0x48, 0xBB, call.expect_rax); // movabs rbx, expect_rax
        self.emit(&[0x48, 0x39, 0xD8]); // cmp rax, rbx
        self.emit(&[0x74, 0x01, 0xFA]); // je +1; cli (#GP mismatch)
        self.mov_imm64(0x48, 0xBB, call.expect_rdx); // movabs rbx, expect_rdx
        self.emit(&[0x48, 0x39, 0xDA]); // cmp rdx, rbx
        self.emit(&[0x74, 0x01, 0xFA]); // je +1; cli (#GP mismatch)
    }

    /// Emit `SYSCALL` with `(rax, rdi, rsi, rdx, r10, r8, r9)` and trap via `cli` (`#GP`)
    /// if `RDX != SyscallStatus::Ok (0)` (ignoring `RAX`, e.g., monotonic `Yield` counter).
    fn emit_syscall_expect_ok(&mut self, sel: u64, args: [u64; 6]) {
        self.mov_imm64(0x48, 0xB8, sel);
        self.mov_imm64(0x48, 0xBF, args[0]);
        self.mov_imm64(0x48, 0xBE, args[1]);
        self.mov_imm64(0x48, 0xBA, args[2]);
        self.mov_imm64(0x49, 0xBA, args[3]);
        self.mov_imm64(0x49, 0xB8, args[4]);
        self.mov_imm64(0x49, 0xB9, args[5]);
        self.emit(&[0x0F, 0x05]); // syscall
        self.emit(&[0x48, 0x85, 0xD2]); // test rdx, rdx
        self.emit(&[0x74, 0x01, 0xFA]); // jz +1; cli (#GP mismatch)
    }

    fn emit_ud2(&mut self) {
        self.emit(&[0x0F, 0x0B]);
    }

    /// Emit a short bounded `pause` spin loop using `r15d` so concurrent Ring-3 workers
    /// overlap on hardware cores and trigger real preemption / cross-core work-stealing.
    fn emit_busy_spin(&mut self, iters: u32) {
        self.emit(&[0x41, 0xBF]); // mov r15d, imm32
        self.emit(&iters.to_le_bytes());
        self.emit(&[0xF3, 0x90, 0x41, 0xFF, 0xCF, 0x75, 0xF9]); // pause; dec r15d; jnz -7
    }

    /// Emit a counted loop using callee-saved `r14d` (also verifies callee-saved register
    /// preservation across SYSCALL, `EndpointWait` parking, IRETQ, and cross-core migration).
    fn emit_loop(&mut self, count: u32, body: impl FnOnce(&mut Self)) {
        self.emit(&[0x41, 0xBE]); // mov r14d, imm32
        self.emit(&count.to_le_bytes());
        let top = self.len;
        body(self);
        self.emit(&[0x41, 0xFF, 0xCE]); // dec r14d
        let rel = i32::try_from(isize::try_from(top).unwrap() - (isize::try_from(self.len).unwrap() + 6)).unwrap();
        self.emit(&[0x0F, 0x85]); // jnz rel32
        self.emit(&rel.to_le_bytes());
    }

    /// Assert `*(va as *const u64) == expected` in Ring 3, trapping via `cli` (`#GP`) on mismatch.
    fn emit_check_mem_u64(&mut self, va: u64, expected: u64) {
        self.mov_imm64(0x49, 0xBB, va); // movabs r11, va
        self.emit(&[0x49, 0x8B, 0x03]); // mov rax, [r11]
        self.mov_imm64(0x48, 0xB9, expected); // movabs rcx, expected
        self.emit(&[0x48, 0x39, 0xC8]); // cmp rax, rcx
        self.emit(&[0x74, 0x01, 0xFA]); // je +1; cli
    }

    /// Fill `count` consecutive 64-bit words starting at `start_va` with `pattern` (register-only).
    fn emit_fill_qwords(&mut self, start_va: u64, count: u32, pattern: u64) {
        self.mov_imm64(0x49, 0xBB, start_va); // movabs r11, start_va
        self.mov_imm64(0x48, 0xB8, pattern); // movabs rax, pattern
        self.emit(&[0xB9]); // mov ecx, count
        self.emit(&count.to_le_bytes());
        self.emit(&[0x49, 0x89, 0x03]); // mov [r11], rax
        self.emit(&[0x49, 0x83, 0xC3, 0x08]); // add r11, 8
        self.emit(&[0xFF, 0xC9]); // dec ecx
        self.emit(&[0x75, 0xF5]); // jnz -11
    }

    /// Verify all `count` consecutive 64-bit words starting at `start_va` are strictly `0`
    /// using ONLY registers (zero stack touches!), trapping via `cli` (`#GP`) on any non-zero bit.
    fn emit_assert_zero_qwords(&mut self, start_va: u64, count: u32) {
        self.mov_imm64(0x49, 0xBB, start_va); // movabs r11, start_va
        self.emit(&[0x31, 0xC0]); // xor eax, eax
        self.emit(&[0xB9]); // mov ecx, count
        self.emit(&count.to_le_bytes());
        self.emit(&[0x49, 0x0B, 0x03]); // or rax, [r11]
        self.emit(&[0x49, 0x83, 0xC3, 0x08]); // add r11, 8
        self.emit(&[0xFF, 0xC9]); // dec ecx
        self.emit(&[0x75, 0xF5]); // jnz -11
        self.emit(&[0x48, 0x85, 0xC0, 0x74, 0x01, 0xFA]); // test rax, rax; jz +1; cli
    }

    /// Verify fresh `_halos_poll_entry` zeroed GPRs (`RAX|RBX|RCX|RBP|R9|R10|R12..R15 == 0`)
    /// and exact `(RSP, RDI, RSI, RDX, R8)` entry contract (`EXEC-MODEL-SPEC §4.3`, `QA-018 §2`).
    fn emit_assert_fresh_poll_regs(
        &mut self,
        stack_ptr: u64,
        arg_zero: u64,
        arg_one: u64,
        arg_two: u64,
        arg_three: u64,
    ) {
        // Verify all non-argument GPRs start strictly zeroed.
        self.emit(&[
            0x48, 0x09, 0xD8, // or rax, rbx
            0x48, 0x09, 0xC8, // or rax, rcx
            0x48, 0x09, 0xE8, // or rax, rbp
            0x4C, 0x09, 0xC8, // or rax, r9
            0x4C, 0x09, 0xD0, // or rax, r10
            0x4C, 0x09, 0xE0, // or rax, r12
            0x4C, 0x09, 0xE8, // or rax, r13
            0x4C, 0x09, 0xF0, // or rax, r14
            0x4C, 0x09, 0xF8, // or rax, r15
            0x48, 0x85, 0xC0, // test rax, rax
            0x74, 0x01, 0xFA, // jz +1; cli
        ]);
        self.mov_imm64(0x49, 0xBB, stack_ptr);
        self.emit(&[0x4C, 0x39, 0xDC, 0x74, 0x01, 0xFA]);
        self.mov_imm64(0x49, 0xBB, arg_zero);
        self.emit(&[0x4C, 0x39, 0xDF, 0x74, 0x01, 0xFA]);
        self.mov_imm64(0x49, 0xBB, arg_one);
        self.emit(&[0x4C, 0x39, 0xDE, 0x74, 0x01, 0xFA]);
        self.mov_imm64(0x49, 0xBB, arg_two);
        self.emit(&[0x4C, 0x39, 0xDA, 0x74, 0x01, 0xFA]);
        self.mov_imm64(0x49, 0xBB, arg_three);
        self.emit(&[0x4D, 0x39, 0xD8, 0x74, 0x01, 0xFA]);
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

#[inline(never)]
fn load_bundle_into(slot: &mut BootModuleRegistry, bytes: &'static [u8]) {
    slot.parse_into(bytes, None, crate::boot::modules::TRUSTED_MIN_ROLLBACK_SVN, false)
        .expect("verified HALOS_BUNDLE must load cleanly in Ring 0");
}

#[inline(never)]
fn rebind_slots_checked(
    coord: &mut KernelCoordinator,
    registry: Option<&BootModuleRegistry>,
    target_pid: ProcessId,
    epoch: Epoch,
    target_dom: DomainHandle,
    grant_dom: DomainHandle,
    muts: &[SlotMutation],
) {
    let resolved = ResolvedGrantTable::prepare(
        coord.runtime_mut(),
        registry,
        grant_dom,
        target_dom,
        None,
        muts,
    )
    .unwrap();
    let mut deferred_io = crate::kernel::io_caps::DeferredIoReclaim::EMPTY;
    let res = {
        let reset_log = crate::kernel::pcb::ResetOutcomeLog::new(&mut deferred_io);
        let (rt, io, vfs) = coord.split_mut();
        let mut reclaimer = crate::kernel::pcb::Ring0CapReclaimer::new(io, vfs, &reset_log);
        rt.rebind_capabilities(
            target_pid,
            epoch,
            None,
            muts,
            |s, r| resolved.resolve(s, r),
            &mut reclaimer,
        )
    };
    resolved.refund_unclaimed_trace_frames(coord.runtime_mut().domains_mut());
    if let Some(fa) = phys_frame_allocator() {
        deferred_io.reclaim_sync(coord.runtime_mut().domains_mut(), fa);
    }
    let (_, _) = res.unwrap();
}

#[inline]
fn make_frame(sel: OpSelector, args: [u64; 6]) -> SyscallFrame {
    SyscallFrame {
        selector: sel as u64,
        arg0: args[0],
        arg1: args[1],
        arg2: args[2],
        arg3: args[3],
        arg4: args[4],
        arg5: args[5],
        user_rip: CODE_VA,
        user_rflags: 0x202,
        ret_val: 0,
        ret_status: 0,
    }
}

#[test_case]
fn trivial_assertion() {
    serial_print!("trivial_assertion... ");
    assert_eq!(core::hint::black_box(1) + 1, 2);
    serial_println!("[ok]");
}

#[test_case]
fn pvh_start_info_and_memmap_valid() {
    serial_print!("pvh_start_info_and_memmap_valid... ");
    let info = pvh_boot_info().expect("PVH hvm_start_info must be valid");
    assert!(info.version() >= 1);
    let entries = info.memmap();
    assert_ne!(entries, []);
    let ram_regions = entries
        .iter()
        .filter(|e| e.entry_type == HVM_MEMMAP_TYPE_RAM)
        .count();
    assert!(ram_regions > 0);
    let boot = boot_info().expect("boot BootInfo singleton must be initialized");
    assert!(boot.total_usable_ram >= 64 * 1024 * 1024);
    serial_println!(
        "[ok] ({} RAM regions, {} MiB)",
        ram_regions,
        boot.total_usable_ram / (1024 * 1024)
    );
}

#[test_case]
fn halos_kmem_frame_allocator_in_pvh_guest() {
    static BITMAP: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
    static META: [FrameMeta; 100] = [const { FrameMeta::new(FrameState::Free) }; 100];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    serial_print!("halos_kmem_frame_allocator_in_pvh_guest... ");
    let alloc = FrameAllocator::new(&BITMAP, &META, 100, &HINTS);
    let f0 = alloc.alloc_frame_from(0, FrameState::UserRam).expect("frame 0");
    let f1 = alloc.alloc_frame_from(0, FrameState::UserRam).expect("frame 1");
    assert_ne!(f0.id(), f1.id());
    let f0_id = f0.id();
    alloc.free_frame(f0, FrameState::UserRam);
    let reused = alloc.alloc_frame_from(0, FrameState::UserRam).expect("reused frame");
    assert_eq!(reused.id(), f0_id);
    alloc.free_frame(reused, FrameState::UserRam);
    alloc.free_frame(f1, FrameState::UserRam);
    assert_eq!(alloc.free_frame_count(), 100);
    serial_println!("[ok]");
}

static E2E_MAPPER: Mutex<SoftwarePageMapper<16, 32>> = Mutex::new(SoftwarePageMapper::new());
static E2E_IPC_RT: Mutex<KernelRuntime> = Mutex::new(KernelRuntime::EMPTY);

#[inline(never)]
fn e2e_parse_and_validate_in_berth(
    ctrl: &mut CoreController,
    target_pid: ProcessId,
    epoch: Epoch,
    img: &[u8],
    wire: &mut [u8; 4096],
    out: &mut Option<ManifestBuf>,
) {
    let wire_len = {
        let parsed = parse_elf64(target_pid, epoch, img)
            .expect("Berth must parse valid HalosNative ELF64");
        assert_eq!(
            parsed.abi,
            ProgramAbi::halos_native_stackless(64, 0, TEST_SCHEMA_HASH)
        );
        let mut w = WireWriter::new(wire);
        parsed.encode(&mut w).unwrap();
        w.written().len()
    };
    let parsed_evt = {
        let manifest = ManifestBuf::decode(&mut WireReader::new(&wire[..wire_len])).unwrap();
        assert_eq!(manifest.entry_point, CODE_VA);
        ImageParsed {
            pid: target_pid,
            epoch,
            manifest,
        }
    };
    {
        let cmd = ctrl
            .on_berth_image_parsed(&parsed_evt, CapSlot(3), &[])
            .unwrap();
        assert!(matches!(cmd, KernelCommand::ConstructAddressSpace(_)));
    }
    *out = Some(parsed_evt.manifest);
}

#[inline(never)]
fn e2e_start_and_dispatch_parse(
    ctrl: &mut CoreController,
    domain: DomainId,
    entry_ep: EndpointId,
) -> (ProcessId, Epoch) {
    ctrl.topology_mut().create_domain(domain, false).unwrap();
    let (target_pid, epoch, create_cmd) = ctrl
        .begin_start_program(domain, DEFAULT_BUDGET, Some(entry_ep), 32, &[])
        .unwrap();
    assert!(matches!(create_cmd, KernelCommand::CreateProcess(_)));
    let _ = ctrl.dispatch_parse_image(target_pid, epoch, CapSlot(3)).unwrap();
    (target_pid, epoch)
}

#[inline(never)]
fn e2e_construct_step(
    ids: (ProcessId, Epoch, DomainId, EndpointId),
    validated_manifest: &ManifestBuf,
    img: &[u8],
    frame_alloc: &FrameAllocator,
    initial_free: usize,
    pm_out: &mut Option<halos_mem::ProcessMemory<halos_mem::mapper::SoftwarePublishedRoot<32>>>,
) -> (ExecState, u32) {
    let (target_pid, epoch, domain, entry_ep) = ids;
    let mut mapper = E2E_MAPPER.lock();
    let mut rt = E2E_IPC_RT.lock();
    let dom_h = rt
        .create_root_domain(domain, DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let ep_h = rt.create_endpoint(entry_ep, dom_h, epoch).unwrap();
    let mut reclaimer = TestNoopReclaimer;
    rt.create_process_shell(
        CreateProcessShellSpec {
            pid: target_pid,
            epoch,
            domain: dom_h,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &[],
        },
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut reclaimer,
    )
    .unwrap();

    let mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: entry_ep,
            rights: EpRights::SendRecv,
        }),
    }];
    let req = ConstructRequest {
        pid: target_pid,
        epoch,
        target_domain: dom_h,
        grant_domain: dom_h,
        manifest: validated_manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: img,
        install_mutations: &mutations,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };

    let pm = {
        let (domains, _, target_cspace, _) = rt.construct_borrow_mut((target_pid, epoch), None).unwrap();
        let mut services = ConstructServices {
            mapper: &mut *mapper,
            frame_alloc,
            domains,
            reclaimer: &mut reclaimer,
        };
        construct_address_space(
            &req,
            &mut services,
            target_cspace,
            None,
            |spec, _| match spec {
                CapGrantSpec::MintEndpoint { endpoint, rights } if *endpoint == entry_ep => Ok(
                    CSpaceSlotEntry::new(
                        dom_h,
                        KernelCap::Endpoint {
                            ep: ep_h,
                            rights: *rights,
                        },
                    ),
                ),
                _ => Err(CapError::InvalidGrantSpec),
            },
        )
        .expect("atomic constructor must succeed")
    };
    let exec = pm.exec;
    let arena_capacity = u32::try_from(pm.arena_capacity()).unwrap_or(u32::MAX);
    assert_eq!(rt.cspace(target_pid, epoch).unwrap().len(), 2);
    assert!(matches!(exec, ExecState::Stackless(_)));
    let (_, prot) = mapper
        .lookup_published(&pm.space.root, VirtAddr(usize::try_from(CODE_VA).unwrap()))
        .expect("RX code page mapped");
    assert_eq!(prot, Protection::ReadExecute);
    assert!(frame_alloc.free_frame_count() < initial_free);
    *pm_out = Some(pm);
    (exec, arena_capacity)
}

#[inline(never)]
fn e2e_commit_fault_and_reclaim_step(
    ctrl: &mut CoreController,
    ids: (ProcessId, Epoch, EndpointId),
    validated_manifest: &ManifestBuf,
    exec_info: (ExecState, u32),
    frame_alloc: &FrameAllocator,
    initial_free: usize,
    pm_slot: &mut Option<halos_mem::ProcessMemory<halos_mem::mapper::SoftwarePublishedRoot<32>>>,
) {
    let (target_pid, epoch, entry_ep) = ids;
    let (exec, arena_capacity) = exec_info;
    let mut mapper = E2E_MAPPER.lock();
    let mut rt = E2E_IPC_RT.lock();
    let mut reclaimer = TestNoopReclaimer;

    rt.commit_constructed(
        CommitConstructedSpec {
            pid: target_pid,
            epoch,
            exec,
            arena_capacity,
            is_rehydrated: false,
            cspace_layout: validated_manifest.validated_cspace_layout(),
            mem: (),
            ctx: (),
            caller: None,
            heap_region: None,
            mutations: &[],
        },
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut reclaimer,
    )
    .unwrap();
    let _ = ctrl.on_construct_committed(target_pid, epoch).unwrap();
    rt.activate_process(target_pid, epoch, entry_ep).unwrap();
    let (d_pid, d_epoch, _, is_state0) = rt.dispatch_next().expect("proactive state-0 poll");
    assert_eq!((d_pid, d_epoch, is_state0), (target_pid, epoch, true));
    ctrl.on_process_running(target_pid, epoch).unwrap();

    let (_, _) = rt
        .report_fault(
            FaultReport {
                pid: target_pid,
                epoch,
                fault_kind: FaultKind::PageFault,
                ip: CODE_VA,
                timestamp: 42,
            },
            &mut reclaimer,
        )
        .unwrap();
    assert_eq!(
        rt.processes().get(target_pid).unwrap().summary_state(),
        ProcessState::Faulted
    );
    let evt = rt.pop_kernel_event().expect("exact-once FaultNotification");
    assert!(rt.pop_kernel_event().is_none());
    let fact = ctrl.on_kernel_event(&evt).unwrap();
    assert!(matches!(
        fact,
        CoreFactEvent::ProcessFaulted {
            fault: FaultKind::PageFault,
            ..
        }
    ));
    assert_eq!(ctrl.topology().get_node(target_pid).unwrap().state, LifecycleState::Crashed);
    assert!(rt.verify_invariants().is_ok());
    assert!(ctrl.verify_invariants().is_ok());

    let pm = pm_slot.take().expect("pm populated");
    reclaim_published_memory(pm, &mut *mapper, frame_alloc, rt.domains_mut());
    assert_eq!(frame_alloc.free_frame_count(), initial_free);
}

#[test_case]
fn halos_v060_end_to_end_pvh_lifecycle() {
    static ELF_IMG: Mutex<[u8; 0x1040]> = Mutex::new([0u8; 0x1040]);
    static WIRE_BUF: Mutex<[u8; 4096]> = Mutex::new([0u8; 4096]);
    static CORE_CTRL: Mutex<CoreController> =
        Mutex::new(CoreController::new(CorePolicyBounds::v0_6_default()));
    static VALIDATED_MANIFEST: Mutex<Option<ManifestBuf>> = Mutex::new(None);
    static BITMAP: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; 16] = [const { FrameMeta::new(FrameState::Free) }; 16];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    static PM_SLOT: Mutex<Option<halos_mem::ProcessMemory<halos_mem::mapper::SoftwarePublishedRoot<32>>>> =
        Mutex::new(None);
    serial_print!("halos_v060_end_to_end_pvh_lifecycle... ");

    // Layout: Ehdr (0..64) | 2 Phdrs (64..176) | Note (176..208) | Code (0x1000..0x1040)
    let mut img = ELF_IMG.lock();
    img.fill(0);
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4..8].copy_from_slice(&[2, 1, 1, HALOS_ELF_OSABI]);
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&CODE_VA.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&2u16.to_le_bytes());

    let p0 = 64;
    img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[p0 + 8..p0 + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    img[p0 + 16..p0 + 24].copy_from_slice(&CODE_VA.to_le_bytes());
    img[p0 + 24..p0 + 32].copy_from_slice(&CODE_VA.to_le_bytes());
    img[p0 + 32..p0 + 40].copy_from_slice(&0x40u64.to_le_bytes());
    img[p0 + 40..p0 + 48].copy_from_slice(&0x100u64.to_le_bytes());
    img[p0 + 48..p0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    let n = 176;
    let notes_len = write_halos_v2_notes(
        &mut *img,
        n,
        ProgramAbi::halos_native_stackless(64, 0, TEST_SCHEMA_HASH),
        &[
            CSpaceSlotSpec::SELF_HEAP,
            CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0),
        ],
    );
    let p1 = 64 + 56;
    img[p1..p1 + 4].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
    img[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes());
    img[p1 + 8..p1 + 16].copy_from_slice(&(n as u64).to_le_bytes());
    img[p1 + 32..p1 + 40].copy_from_slice(&(notes_len as u64).to_le_bytes());
    img[p1 + 40..p1 + 48].copy_from_slice(&(notes_len as u64).to_le_bytes());
    img[p1 + 48..p1 + 56].copy_from_slice(&4u64.to_le_bytes());
    img[0x1000] = 0xC3;

    let frame_alloc = FrameAllocator::new(&BITMAP, &META, 16, &HINTS);
    let initial_free = frame_alloc.free_frame_count();
    let domain = dom(1);
    let entry_ep = ep(10);

    let mut ctrl = CORE_CTRL.lock();
    let (target_pid, epoch) = e2e_start_and_dispatch_parse(&mut ctrl, domain, entry_ep);

    let mut manifest_slot = VALIDATED_MANIFEST.lock();
    {
        let mut wire = WIRE_BUF.lock();
        e2e_parse_and_validate_in_berth(&mut ctrl, target_pid, epoch, &*img, &mut wire, &mut manifest_slot);
    }
    let validated_manifest = manifest_slot.as_ref().unwrap();

    let mut pm_slot = PM_SLOT.lock();
    let exec_info = e2e_construct_step(
        (target_pid, epoch, domain, entry_ep),
        validated_manifest,
        &*img,
        &frame_alloc,
        initial_free,
        &mut pm_slot,
    );
    e2e_commit_fault_and_reclaim_step(
        &mut ctrl,
        (target_pid, epoch, entry_ep),
        validated_manifest,
        exec_info,
        &frame_alloc,
        initial_free,
        &mut pm_slot,
    );
    serial_println!("[ok] (Berth->Core->Constructor->IPC->Fault->Teardown)");
}

const PVH_VFS_RAM_BLOCKS: usize = 256;
struct PvhRamBlockDev {
    blocks: [[u8; halos_vfs_svc::BLK_BLOCK_SIZE]; PVH_VFS_RAM_BLOCKS],
    flushes: u64,
}
impl PvhRamBlockDev {
    fn zero_all(&mut self) {
        for blk in &mut self.blocks {
            blk.fill(0);
        }
        self.flushes = 0;
    }
}
impl halos_vfs_svc::BlockDevice for PvhRamBlockDev {
    fn capacity_blocks(&self) -> u64 {
        PVH_VFS_RAM_BLOCKS as u64
    }
    fn read_block(
        &mut self,
        block_idx: u64,
        dst: &mut [u8; halos_vfs_svc::BLK_BLOCK_SIZE],
    ) -> Result<(), halos_vfs_svc::StorageError> {
        let idx = usize::try_from(block_idx).map_err(|_| halos_vfs_svc::StorageError::InvalidArgument)?;
        let src = self.blocks.get(idx).ok_or(halos_vfs_svc::StorageError::InvalidArgument)?;
        dst.copy_from_slice(src);
        Ok(())
    }
    fn write_block(
        &mut self,
        block_idx: u64,
        src: &[u8; halos_vfs_svc::BLK_BLOCK_SIZE],
    ) -> Result<(), halos_vfs_svc::StorageError> {
        let idx = usize::try_from(block_idx).map_err(|_| halos_vfs_svc::StorageError::InvalidArgument)?;
        let dst = self.blocks.get_mut(idx).ok_or(halos_vfs_svc::StorageError::InvalidArgument)?;
        dst.copy_from_slice(src);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), halos_vfs_svc::StorageError> {
        self.flushes += 1;
        Ok(())
    }
}

#[test_case]
fn halos_vfs_svc_in_pvh_guest() {
    use halos_abi::{VFS_WRITE_TRUNCATE, VolumeId};
    use halos_vfs_svc::{BLK_BLOCK_SIZE, FileId, SnapshotId, VfsBootMode, VfsEngine};
    static PVH_VFS_DEV: Mutex<PvhRamBlockDev> = Mutex::new(PvhRamBlockDev {
        blocks: [[0u8; BLK_BLOCK_SIZE]; PVH_VFS_RAM_BLOCKS],
        flushes: 0,
    });
    static PVH_VFS_LIVE: Mutex<VfsEngine<PVH_VFS_RAM_BLOCKS, 16>> = Mutex::new(VfsEngine::new());
    static PVH_VFS_REC: Mutex<VfsEngine<PVH_VFS_RAM_BLOCKS, 16>> = Mutex::new(VfsEngine::new());
    static PVH_VFS_IO_BUF: Mutex<[u8; 5000]> = Mutex::new([0u8; 5000]);

    serial_print!("halos_vfs_svc_in_pvh_guest... ");
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);



    let mut dev = PVH_VFS_DEV.lock();
    dev.zero_all();
    let mut live = PVH_VFS_LIVE.lock();
    let mut rec = PVH_VFS_REC.lock();
    let mut buf = PVH_VFS_IO_BUF.lock();

    let vol_id = VolumeId::new(0x0000_0001_0000_0007).unwrap();
    let uuid = [0x6Bu8; 16];
    let mount_rep = live.mount_or_format(&mut *dev, true, uuid).unwrap();
    assert_eq!(mount_rep.boot_mode, VfsBootMode::Formatted);

    let _ = live
        .create_volume(&mut *dev, vol_id, dom(7), Epoch::INITIAL)
        .unwrap();

    // Multi-block 5,000-byte CoW write spanning 2 × 4 KiB extents.
    for (i, b) in buf.iter_mut().enumerate() {
        *b = u8::try_from((i * 13 + 7) & 0xFF).unwrap();
    }
    let _ = live
        .write_file_range(&mut *dev, vol_id, FileId(1), 0, VFS_WRITE_TRUNCATE, &*buf)
        .unwrap();
    let _ = live
        .create_snapshot(&mut *dev, vol_id, SnapshotId(10))
        .unwrap();

    // Overwrite live file via CoW while keeping SnapshotId(10) immutable.
    let mut updated = [0u8; 128];
    updated[..21].copy_from_slice(b"halos-v06-cow-updated");
    let _ = live
        .write_file_range(
            &mut *dev,
            vol_id,
            FileId(1),
            0,
            VFS_WRITE_TRUNCATE,
            &updated,
        )
        .unwrap();

    let (expected_tx, expected_root) = live.merkle_root(vol_id).unwrap();
    let scrub_live = live.scrub_volume(&mut *dev, vol_id).unwrap();
    assert_eq!(scrub_live.corrupted_blocks, 0);
    assert_eq!(scrub_live.orphan_blocks, 0);
    assert_eq!(scrub_live.live_files, 1);
    assert_eq!(scrub_live.snapshots, 1);

    // Cold-boot WAL recovery onto fresh `VfsEngine` (`allow_blank_format = false`).
    let rec_rep = rec.mount_or_format(&mut *dev, false, [0u8; 16]).unwrap();
    assert_eq!(rec_rep.boot_mode, VfsBootMode::Recovered);
    assert!(rec_rep.replayed_wal_blocks >= 1);
    let (rec_tx, rec_root) = rec.merkle_root(vol_id).unwrap();
    assert_eq!((rec_tx, rec_root), (expected_tx, expected_root));

    let mut rd_live = [0u8; 128];
    let (_, live_len, copied_live) = rec
        .read_file_range(&mut *dev, vol_id, FileId(1), 0, &mut rd_live)
        .unwrap();
    assert_eq!((live_len, copied_live), (128, 128));
    assert_eq!(rd_live, updated);

    let mut rd_snap = [0u8; 5000];
    let (_, snap_len, copied_snap) = rec
        .read_snapshot_range(&mut *dev, vol_id, SnapshotId(10), FileId(1), 0, &mut rd_snap)
        .unwrap();
    assert_eq!((snap_len, copied_snap), (5000, 5000));
    assert_eq!(rd_snap, *buf);

    let _ = rec.checkpoint(&mut *dev).unwrap();
    let scrub_rec = rec.scrub_volume(&mut *dev, vol_id).unwrap();
    assert_eq!((scrub_rec.corrupted_blocks, scrub_rec.orphan_blocks), (0, 0));
    serial_println!("[ok] (v0.6.0 4KiB CoW VfsEngine + Snapshot + WAL Cold-Boot Recovery + Scrub)");
}

fn assert_hw_kernel_wx_and_pml4() {
    let bp_before = idt::breakpoint_hits();
    interrupts::int3();
    assert_eq!(idt::breakpoint_hits(), bp_before + 1);

    let master_cr3 = boot_cr3_phys();
    assert_eq!(Cr3::read_phys().as_u64(), master_cr3);
    for idx in 0..256 {
        assert!(!is_pml4_entry_present(master_cr3, idx), "PML4[{idx}] must be empty");
    }
    let dm_flags = pml4_entry_flags(master_cr3, 256).expect("PML4[256] direct-map");
    assert!(dm_flags.contains(PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE));
    assert!(!dm_flags.contains(PageTableFlags::USER_ACCESSIBLE));
    let hi_flags = pml4_entry_flags(master_cr3, 511).expect("PML4[511] higher-half");
    assert!(hi_flags.contains(PageTableFlags::PRESENT) && !hi_flags.contains(PageTableFlags::USER_ACCESSIBLE));

    let (_, text_flags) = lookup_kernel_pte(kernel_text_start_va()).expect(".text mapped");
    assert!(
        text_flags.contains(PageTableFlags::PRESENT)
            && !text_flags.contains(
                PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE | PageTableFlags::USER_ACCESSIBLE
            )
    );
    let (_, ro_flags) = lookup_kernel_pte(kernel_rodata_start_va()).expect(".rodata mapped");
    assert!(ro_flags.contains(PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE));
    assert!(!ro_flags.contains(PageTableFlags::WRITABLE) && !ro_flags.contains(PageTableFlags::USER_ACCESSIBLE));
    for va in [kernel_data_start_va(), boot_stack_bottom_va()] {
        let (_, f) = lookup_kernel_pte(va).expect("RW+NX kernel page mapped");
        assert!(f.contains(PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE));
        assert!(!f.contains(PageTableFlags::USER_ACCESSIBLE));
    }
    assert!(
        lookup_kernel_pte(boot_stack_guard_va()).is_none(),
        "_boot_stack_guard MUST be unmapped"
    );
}

#[test_case]
fn x86_hw_page_mapper_constructor_and_reclamation() {
    static HW_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    serial_print!("x86_hw_page_mapper_constructor_and_reclamation... ");

    assert_hw_kernel_wx_and_pml4();

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    assert!(free_before > 1024);


    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut domains = DomainTable::new();
    let dom_h = domains
        .create_root(dom(42), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let (target_pid, epoch) = (pid(42), Epoch::INITIAL);
    let mut manifest = HW_MANIFEST.lock();
    fill_native_manifest(&mut manifest, target_pid, epoch, CODE_VA, 16, &[]);
    set_manifest_cspace_slots(
        &mut manifest,
        &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0)],
    );

    let mut image = [0u8; 32];
    image[0..6].copy_from_slice(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]);

    let ep_minter = TableMinter::<EndpointTag>::new();
    let ep_handle = ep_minter.mint(9, Epoch::INITIAL);
    let mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: ep(9),
            rights: EpRights::SendRecv,
        }),
    }];
    let req = ConstructRequest {
        pid: target_pid,
        epoch,
        target_domain: dom_h,
        grant_domain: dom_h,
        manifest: &manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: &image,
        install_mutations: &mutations,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let mut cspace = CSpace::new();
    let mut reclaimer = TestNoopReclaimer;
    let pm = {
        let mut services = ConstructServices {
            mapper: &mut mapper,
            frame_alloc: phys_alloc,
            domains: &mut domains,
            reclaimer: &mut reclaimer,
        };
        construct_address_space(
            &req,
            &mut services,
            &mut cspace,
            None,
            |spec, _| match spec {
                CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                    dom_h,
                    KernelCap::Endpoint {
                        ep: ep_handle,
                        rights: *rights,
                    },
                )),
                _ => Err(CapError::InvalidGrantSpec),
            },
        )
        .expect("hardware X86PageMapper atomic constructor")
    };
    assert!(matches!(pm.exec, ExecState::Stackless(_)) && cspace.len() == 2);

    let (code_frame_id, code_prot) = mapper
        .lookup_published(&pm.space.root, VirtAddr(usize::try_from(CODE_VA).unwrap()))
        .expect("RX code page");
    assert_eq!(code_prot, Protection::ReadExecute);
    assert!(pm.space.root.intermediate_frame_count() >= 3);
    assert_hw_staging_bounds_rejected(&mut mapper, code_frame_id);

    let mut sr_bytes = [0u8; halos_mem::START_RECORD_BYTES];
    read_virt_bytes(&mapper, &pm.space.root, pm.heap_range.start.0 as u64, &mut sr_bytes).unwrap();
    let sr = halos_mem::decode_start_record_bytes(&sr_bytes).unwrap();
    assert_eq!(sr.handle_count, 2);

    reclaim_published_memory(pm, &mut mapper, phys_alloc, &mut domains);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (4K W^X kernel + guard unmapped + PML4[0] user 0x400000 + 0 leaks)");
}

fn assert_hw_staging_bounds_rejected(
    mapper: &mut X86PageMapper,
    code_frame_id: halos_kmem::PhysFrameId,
) {
    let mut probe_root = mapper.create_staging_root().unwrap();
    assert_eq!(
        mapper.map_staging_page(&mut probe_root, VirtAddr(0), code_frame_id, Protection::ReadOnly, CacheMode::WriteBack),
        Err(MemError::InvalidVirtualAddress(0))
    );
    assert_eq!(
        mapper.map_staging_page(&mut probe_root, VirtAddr(USER_SPACE_VA_LIMIT), code_frame_id, Protection::ReadOnly, CacheMode::WriteBack),
        Err(MemError::InvalidVirtualAddress(USER_SPACE_VA_LIMIT as u64))
    );
    mapper.destroy_staging_root(probe_root);
}

#[inline(never)]
fn r3_register_in_core(
    core_lock: &Mutex<CoreController>,
    domain: DomainId,
    entry_ep: EndpointId,
) -> (ProcessId, Epoch) {
    let mut ctrl = core_lock.lock();
    ctrl.topology_mut().create_domain(domain, false).unwrap();
    let (p, e, _) = ctrl
        .begin_start_program(domain, DEFAULT_BUDGET, Some(entry_ep), 32, &[])
        .unwrap();
    ctrl.topology_mut()
        .transition_state(p, LifecycleState::Parsing)
        .unwrap();
    ctrl.topology_mut()
        .transition_state(p, LifecycleState::Validated)
        .unwrap();
    let _ = ctrl.on_construct_committed(p, e).unwrap();
    ctrl.on_process_running(p, e).unwrap();
    (p, e)
}

fn verify_ring3_de_and_noncanonical_rsp_faults(
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
) {
    // Subtest: Ring-3 divide-by-zero (`#DE`) -> FaultKind::IllegalInstruction.
    #[rustfmt::skip]
    let de_stub: [u8; 12] = [
        0x31, 0xD2,
        0x31, 0xC9,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x48, 0xF7, 0xF1,
    ];
    let de_fault = run_stub_until_fault(
        phys_alloc,
        manifest,
        &WorkerSpec {
            pid: pid(59),
            epoch: Epoch::INITIAL,
            domain: dom(59),
            ep: ep(590),
            priority: Priority::DEFAULT,
            image: &de_stub,
            rw_pages: &[STACK_VA],
            create_ep: true,
        },
        None,
        |_, _| {},
    );
    assert!(de_fault.from_ring3);
    assert_eq!(de_fault.notification.fault, FaultKind::IllegalInstruction);
    assert_eq!(de_fault.notification.instruction_pointer, CODE_VA + 9);

    // Subtest: Ring-3 non-canonical RSP across `Yield` isolates cleanly as `CapabilityViolation`
    // before canonical `IRETQ` on next dispatch (zero Ring-0 #GP!).
    #[rustfmt::skip]
    let nc_stub: [u8; 18] = [
        0x48, 0xC7, 0xC4, 0xFF, 0xFF, 0xFF, 0xFF,
        0x48, 0xC7, 0xC0, 0x04, 0x00, 0x00, 0x00,
        0x0F, 0x05,
        0x0F, 0x0B,
    ];
    let nc_fault = run_stub_until_fault(
        phys_alloc,
        manifest,
        &WorkerSpec {
            pid: pid(58),
            epoch: Epoch::INITIAL,
            domain: dom(58),
            ep: ep(580),
            priority: Priority::DEFAULT,
            image: &nc_stub,
            rw_pages: &[STACK_VA],
            create_ep: true,
        },
        None,
        |_, _| {},
    );
    assert!(nc_fault.from_ring3);
    assert_eq!(nc_fault.notification.fault, FaultKind::CapabilityViolation);
    assert_eq!(nc_fault.notification.instruction_pointer, CODE_VA + 16);
}

#[test_case]
fn x86_ring3_syscall_and_ud_fault_to_notification() {
    static LIVE_CORE: Mutex<CoreController> =
        Mutex::new(CoreController::new(CorePolicyBounds::v0_6_default()));
    static R3_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    serial_print!("x86_ring3_syscall_and_ud_fault_to_notification... ");

    let phys_alloc = phys_frame_allocator().unwrap();
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let mut manifest = R3_MANIFEST.lock();

    // Place canonical wire-encoded TraceRecord at DATA_VA + 0x100 for OpSelector::Trace (3).
    let trace_rec = TraceRecord::new(0xCAFE, TraceLevel::Info, 0, &[0x11, 0x22, 0x33, 0x44]);
    let mut trace_wire = [0u8; 64];
    let trace_len = trace_rec.encode_to_slice(&mut trace_wire).unwrap();

    let mut stub = R3Asm::new();
    // 1. OpSelector::Trace (3): RDI = wire_ptr, RSI = wire_len -> returns event_id (0xCAFE), Ok (0).
    stub.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::Trace as u64,
        args: [DATA_VA + 0x100, trace_len as u64, 0, 0, 0, 0],
        expect_rax: 0xCAFE,
        expect_rdx: SyscallStatus::Ok as u64,
    });
    // 2. Privileged ConstructAddressSpace (0x101) with non-Authority CapSlot(0) -> InvalidCapability.
    stub.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::ConstructAddressSpace as u64,
        args: [0, 0, 0, 0, 0, 0],
        expect_rax: 0,
        expect_rdx: SyscallStatus::InvalidCapability as u64,
    });
    // 3. Privileged QueryProcessTable (0x106) with non-Authority CapSlot(0) -> InvalidCapability.
    stub.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::QueryProcessTable as u64,
        args: [0, 0, 0, 0, 0, 0],
        expect_rax: 0,
        expect_rdx: SyscallStatus::InvalidCapability as u64,
    });
    let ud2_rip = CODE_VA + (stub.len as u64);
    stub.emit_ud2();

    let (domain, entry_ep) = (dom(2), ep(20));
    let (target_pid, epoch) = r3_register_in_core(&LIVE_CORE, domain, entry_ep);

    {
        let mut st = KERNEL_STATE.lock();
        st.single_core_only = true;
    }
    let rw_pages = [DATA_VA, STACK_VA];
    let _ = spawn_global_worker(
        phys_alloc,
        &mut manifest,
        &WorkerSpec {
            pid: target_pid,
            epoch,
            domain,
            ep: entry_ep,
            priority: Priority::DEFAULT,
            image: stub.as_slice(),
            rw_pages: &rw_pages,
            create_ep: true,
        },
    );
    {
        let st = KERNEL_STATE.lock();
        let mut mapper = X86PageMapper::new(phys_alloc, 0);
        let pm = st.coord.runtime().proc_mem(target_pid, epoch).unwrap();
        write_virt_bytes(&mut mapper, &pm.space.root, DATA_VA + 0x100, &trace_wire[..trace_len])
            .unwrap();
    }

    let sc_before = syscall_count();
    let stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0,
        stop_on_fault: true,
        max_preempt_ticks: 0,
        stop_when_idle: true,
        single_core_only: true,
    });
    let fault = stats.last_fault.expect("Ring-3 ud2 must trigger #UD");

    assert_eq!(syscall_count(), sc_before + 3);
    let rec = latest_trace_record().expect("TraceRecord emitted by Ring-3 SYSCALL");
    assert_eq!((rec.event_id, rec.args()), (0xCAFE, &[0x11, 0x22, 0x33, 0x44][..]));

    assert!(fault.from_ring3 && fault.notification.timestamp > 0);
    assert_eq!(fault.notification.fault, FaultKind::IllegalInstruction);
    assert_eq!(fault.notification.instruction_pointer, ud2_rip);

    let evt = {
        let mut st = KERNEL_STATE.lock();
        assert_eq!(
            st.coord.runtime().processes().get(target_pid).unwrap().summary_state(),
            ProcessState::Faulted
        );
        assert!(st.verify_invariants_smp().is_ok());
        st.coord.pop_kernel_event().expect("exact-once KernelEvent::Fault")
    };
    let fact = LIVE_CORE.lock().on_kernel_event(&evt).unwrap();
    assert!(matches!(
        fact,
        CoreFactEvent::ProcessFaulted {
            fault: FaultKind::IllegalInstruction,
            ..
        }
    ));
    assert_eq!(
        LIVE_CORE.lock().topology().get_node(target_pid).unwrap().state,
        LifecycleState::Crashed
    );

    verify_ring3_de_and_noncanonical_rsp_faults(phys_alloc, &mut manifest);

    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (CPL=3 SYSCALL/IRETQ + #UD -> Crashed + #DE -> IllegalInstruction + non-canonical RSP -> CapabilityViolation)");
}

fn assert_iso_pf(
    f: HardwareFaultRecord,
    expected_cr2: u64,
    req: PageFaultErrorCode,
    forbid: PageFaultErrorCode,
) {
    assert!(f.from_ring3 && f.notification.fault == FaultKind::PageFault && f.cr2 == expected_cr2);
    let err = PageFaultErrorCode::from_bits_truncate(f.error_code);
    assert!(err.contains(req | PageFaultErrorCode::USER_MODE) && !err.intersects(forbid));
}

fn run_iso_pf(
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    epoch_n: u64,
    code: &[u8],
    pre: fn(&mut X86PageMapper, &X86PublishedRoot),
) -> HardwareFaultRecord {
    run_stub_until_fault(
        phys_alloc,
        manifest,
        &WorkerSpec {
            pid: pid(60),
            epoch: epc(epoch_n),
            domain: dom(60),
            ep: ep(600),
            priority: Priority::DEFAULT,
            image: code,
            rw_pages: &[STACK_VA],
            create_ep: true,
        },
        None,
        pre,
    )
}

fn build_dual_cr3_iso_stub(wire_len: usize, arg0_off: u64, new_tag: u64) -> R3Asm {
    let mut a = R3Asm::new();
    a.mov_imm64(0x48, 0xBB, DATA_VA);
    a.emit(&[0x48, 0x8B, 0x13]);
    a.mov_imm64(0x48, 0xB9, DATA_VA + 0x100 + arg0_off);
    a.emit(&[0x48, 0x89, 0x11]);
    a.mov_imm64(0x48, 0xB9, new_tag);
    a.emit(&[0x48, 0x89, 0x0B]);
    a.mov_imm64(0x48, 0xB8, OpSelector::Trace as u64);
    a.mov_imm64(0x48, 0xBF, DATA_VA + 0x100);
    a.mov_imm64(0x48, 0xBE, wire_len as u64);
    a.emit(&[0x0F, 0x05]); // syscall Trace
    a.mov_imm64(0x48, 0xB8, OpSelector::EndpointWait as u64);
    a.mov_imm64(0x48, 0xBF, 1u64 << 1); // ep_slot_mask = CapSlot(1)
    a.mov_imm64(0x48, 0xBE, u64::MAX); // WaitTimeout::Infinite
    a.mov_imm64(0x48, 0xBA, 0);
    a.mov_imm64(0x49, 0xBA, 0);
    a.mov_imm64(0x49, 0xB8, 0);
    a.mov_imm64(0x49, 0xB9, 0);
    a.emit(&[0x0F, 0x05, 0x0F, 0x0B]);
    a
}

fn verify_ring3_dual_cr3_isolation(
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
) {
    const SECRET_A: u64 = 0xAAAA_AAAA_1111_2222;
    const SECRET_B: u64 = 0xBBBB_BBBB_3333_4444;
    const MUTATED_A: u64 = 0xDEAD_AAAA_0000_0001;
    const MUTATED_B: u64 = 0xDEAD_BBBB_0000_0002;
    reset_kernel_state_for_test(phys_alloc);
    KERNEL_STATE.lock().single_core_only = true;

    let b_only_va = 0x0042_0000u64;
    let mut wire_a = [0u8; 64];
    let len_a = TraceRecord::new(0xA001, TraceLevel::Info, 0, &[0, 0, 0, 0])
        .encode_to_slice(&mut wire_a)
        .unwrap();
    let mut wire_b = [0u8; 64];
    let len_b = TraceRecord::new(0xB002, TraceLevel::Info, 0, &[0, 0, 0, 0])
        .encode_to_slice(&mut wire_b)
        .unwrap();

    let mut probe_wire = [0u8; 64];
    let probe_marker: u64 = 0x1122_3344_5566_7788;
    let probe_len = TraceRecord::new(0xA001, TraceLevel::Info, 0, &[probe_marker, 0, 0, 0])
        .encode_to_slice(&mut probe_wire)
        .unwrap();
    let arg0_off = probe_wire[..probe_len]
        .windows(8)
        .position(|w| w == probe_marker.to_le_bytes())
        .expect("locate args[0] offset in TraceRecord wire") as u64;

    let stub_a = build_dual_cr3_iso_stub(len_a, arg0_off, MUTATED_A);
    let stub_b = build_dual_cr3_iso_stub(len_b, arg0_off, MUTATED_B);

    let run_dual_worker = |manifest: &mut ManifestBuf, p: ProcessId, d: DomainId, e: EndpointId, img: &[u8], rw: &[u64], secret: u64, wire: &[u8]| -> u64 {
        let cr3 = spawn_global_worker(
            phys_alloc,
            manifest,
            &WorkerSpec { pid: p, epoch: epc(1), domain: d, ep: e, priority: Priority::DEFAULT, image: img, rw_pages: rw, create_ep: true },
        );
        {
            let st = KERNEL_STATE.lock();
            let mut mapper = X86PageMapper::new(phys_alloc, 0);
            let pm = st.coord.runtime().proc_mem(p, epc(1)).unwrap();
            write_virt_bytes(&mut mapper, &pm.space.root, DATA_VA, &secret.to_le_bytes()).unwrap();
            write_virt_bytes(&mut mapper, &pm.space.root, DATA_VA + 0x100, wire).unwrap();
        }
        let st_run = run_smp_scheduler(SmpRunConfig { timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: true });
        assert!(st_run.last_fault.is_none());
        cr3
    };

    let cr3_a = run_dual_worker(manifest, pid(61), dom(61), ep(611), stub_a.as_slice(), &[DATA_VA, STACK_VA], SECRET_A, &wire_a[..len_a]);
    let rec_a = latest_trace_record().expect("TraceRecord A");
    assert_eq!((rec_a.event_id, rec_a.args()[0]), (0xA001, SECRET_A));

    let cr3_b = run_dual_worker(manifest, pid(62), dom(62), ep(612), stub_b.as_slice(), &[DATA_VA, STACK_VA, b_only_va], SECRET_B, &wire_b[..len_b]);
    assert_ne!(cr3_a, cr3_b);
    let rec_b = latest_trace_record().expect("TraceRecord B");
    assert_eq!((rec_b.event_id, rec_b.args()[0]), (0xB002, SECRET_B));

    {
        let st = KERNEL_STATE.lock();
        let mapper = X86PageMapper::new(phys_alloc, 0);
        let pm_a = st.coord.runtime().proc_mem(pid(61), epc(1)).unwrap();
        let pm_b = st.coord.runtime().proc_mem(pid(62), epc(1)).unwrap();
        let (mut rb_a, mut rb_b) = ([0u8; 8], [0u8; 8]);
        read_virt_bytes(&mapper, &pm_a.space.root, DATA_VA, &mut rb_a).unwrap();
        read_virt_bytes(&mapper, &pm_b.space.root, DATA_VA, &mut rb_b).unwrap();
        assert_eq!((u64::from_le_bytes(rb_a), u64::from_le_bytes(rb_b)), (MUTATED_A, MUTATED_B));
    }

    assert_iso_pf(
        run_iso_pf(phys_alloc, manifest, 6, &stub_read_u64(b_only_va), |_, _| {}),
        b_only_va,
        PageFaultErrorCode::empty(),
        PageFaultErrorCode::PROTECTION_VIOLATION,
    );
}

#[test_case]
fn x86_ring3_guard_page_wx_and_kernel_isolation_page_faults() {
    static ISO_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    serial_print!("x86_ring3_guard_page_wx_and_kernel_isolation_page_faults... ");

    let phys_alloc = phys_frame_allocator().unwrap();
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let mut manifest = ISO_MANIFEST.lock();

    // Subtest A: Unmapped GUARD page write -> #PF (!PRESENT | WRITE | USER)
    let guard_addr = 0x0040_F008u64;
    assert_iso_pf(
        run_iso_pf(phys_alloc, &mut manifest, 1, &stub_write_u64(guard_addr, 0x99), |_, _| {}),
        guard_addr,
        PageFaultErrorCode::CAUSED_BY_WRITE,
        PageFaultErrorCode::PROTECTION_VIOLATION,
    );

    // Subtest B: Write into ReadExecute code page -> hardware W^X #PF
    assert_iso_pf(
        run_iso_pf(phys_alloc, &mut manifest, 2, &stub_write_u64(CODE_VA, 0x55), |_, _| {}),
        CODE_VA,
        PageFaultErrorCode::PROTECTION_VIOLATION | PageFaultErrorCode::CAUSED_BY_WRITE,
        PageFaultErrorCode::empty(),
    );

    // Subtest C: Jump into ReadWrite stack page -> hardware NX instruction-fetch #PF
    let fc = run_iso_pf(phys_alloc, &mut manifest, 3, &stub_jump_to(STACK_VA), |m, root| {
        write_virt_bytes(m, root, STACK_VA, &[0x90, 0xC3]).unwrap();
    });
    assert_eq!(fc.notification.instruction_pointer, STACK_VA);
    assert_iso_pf(
        fc,
        STACK_VA,
        PageFaultErrorCode::INSTRUCTION_FETCH | PageFaultErrorCode::PROTECTION_VIOLATION,
        PageFaultErrorCode::empty(),
    );

    // Subtest D & E: Ring-3 read of higher-half kernel `.text` and physical direct-map -> #PF
    let kernel_hi_addr = kernel_text_start_va();
    assert!(kernel_hi_addr >= KERNEL_VMA_BASE + 0x0010_0000);
    for (epoch_n, sup_addr) in [(4u64, kernel_hi_addr), (5u64, PHYS_MAP_BASE + 0x0010_0000)] {
        assert_iso_pf(
            run_iso_pf(phys_alloc, &mut manifest, epoch_n, &stub_read_u64(sup_addr), |_, _| {}),
            sup_addr,
            PageFaultErrorCode::PROTECTION_VIOLATION,
            PageFaultErrorCode::empty(),
        );
    }

    // Subtest F: Dual-CR3 physical isolation at the exact same user VAs (`0x0040_0000`/`0x0040_2000`).
    verify_ring3_dual_cr3_isolation(phys_alloc, &mut manifest);

    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (GUARD + W^X write/NX-exec + higher-half & direct-map isolation + dual-CR3 0x400000)");
}

#[test_case]
fn x86_m0_unified_pcb_bitmap_sched_and_entropy() {
    static COORD: Mutex<KernelCoordinator> = Mutex::new(KernelCoordinator::EMPTY);
    static MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    serial_print!("x86_m0_unified_pcb_bitmap_sched_and_entropy... ");

    assert!(boot_entropy_seed().is_some());
    let (seed1, src1) = try_seed_boot_entropy().expect("hardware RNG");
    let (seed2, src2) = try_seed_boot_entropy().expect("hardware RNG");
    assert_eq!(src1, src2);
    assert!(matches!(src1, EntropySource::Rdseed | EntropySource::Rdrand));
    assert_ne!(seed1, seed2);


    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut coord = COORD.lock();
    let mut manifest = MANIFEST.lock();

    let (domain, epoch) = (dom(3), Epoch::INITIAL);
    let (pid_low, pid_high) = (pid(21), pid(22));
    let (low_prio, high_prio) = (Priority::new(40).unwrap(), Priority::new(5).unwrap());
    let mut image = [0u8; 16];
    image[0] = 0xC3;

    for (p, e, prio) in [(pid_low, ep(30), low_prio), (pid_high, ep(31), high_prio)] {
        let _ = spawn_coord_worker(
            &mut coord,
            &mut mapper,
            phys_alloc,
            &mut manifest,
            &WorkerSpec {
                pid: p,
                epoch,
                domain,
                ep: e,
                priority: prio,
                image: &image,
                rw_pages: &[],
                create_ep: true,
            },
        );
        assert!(coord.runtime().proc_mem(p, epoch).unwrap().heap_region().is_some());
        assert_eq!(coord.runtime().cspace(p, epoch).unwrap().len(), 2);
    }

    let (d1_pid, d1_ep, _, _d1_s0) = coord.dispatch_next().expect("high-prio dispatch");
    assert_eq!((d1_pid, d1_ep), (pid_high, epoch));
    let (d2_pid, d2_ep, _, _d2_s0) = coord.dispatch_next().expect("low-prio dispatch");
    assert_eq!((d2_pid, d2_ep), (pid_low, epoch));
    assert!(coord.dispatch_next().is_none());

    let mut snaps: [Option<ProcessSnapshot>; 4] = [None; 4];
    assert_eq!(coord.query_process_table(&mut snaps), 2);
    assert!(snaps[..2].iter().flatten().any(|s| s.pid == pid_high && s.priority == high_prio && s.state == ProcessState::Running));
    assert!(snaps[..2].iter().flatten().any(|s| s.pid == pid_low && s.priority == low_prio && s.state == ProcessState::Running));
    assert!(coord.verify_invariants().is_ok());

    for p in [pid_high, pid_low] {
        assert_eq!(destroy_coord_proc(&mut coord, p, epoch, &mut mapper, phys_alloc), epc(2));
    }
    assert_eq!(coord.query_process_table(&mut snaps), 0);
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (entropy={:?} + single CSpace + O(1) BitmapRunQueue + 0 leaked frames)", src1);
}

fn verify_uaccess_negative_bounds(
    pm: &mut halos_mem::ProcessMemory<X86PublishedRoot>,
    mapper: &X86PageMapper,
    mapped_va: usize,
    unmapped_va: usize,
    ro_va: usize,
    epoch: Epoch,
) {
    let master_cr3 = boot_cr3_phys();
    // 2. Unmapped VA and cross-page boundary into unmapped page fail closed BEFORE any copy.
    assert!(matches!(
        pm.validate_user_read(mapper, VirtAddr(unmapped_va), 16),
        Err(MemError::UnmappedAddress(_))
    ));
    assert!(matches!(
        pm.validate_user_write(mapper, VirtAddr(unmapped_va), 16),
        Err(MemError::UnmappedAddress(_))
    ));
    assert!(matches!(
        pm.validate_user_read(mapper, VirtAddr(mapped_va + 4088), 16),
        Err(MemError::UnmappedAddress(_))
    ));
    assert_eq!(active_cr3_phys(), master_cr3);

    // 3. ReadExecute / non-writable user page: read succeeds, write fails with WriteToNonWritablePage.
    let mut ro_read = [0u8; 16];
    {
        let src = pm.validate_user_read(mapper, VirtAddr(ro_va), ro_read.len()).unwrap();
        copy_from_validated(&src, &mut ro_read).unwrap();
    }
    assert_eq!(&ro_read, b"IMMUTABLE-RO-TAG");
    assert!(matches!(
        pm.validate_user_write(mapper, VirtAddr(ro_va), 16),
        Err(MemError::WriteToNonWritablePage(_))
    ));
    assert_eq!(active_cr3_phys(), master_cr3);

    // 4. Reject out-of-range / wraparound / PML4[255] (`>= USER_SPACE_VA_LIMIT`).
    for bad_va in [
        0usize,
        0x100usize,
        USER_SPACE_VA_LIMIT,
        USER_SPACE_VA_LIMIT + 0x1000,
        usize::try_from(KERNEL_VMA_BASE).unwrap(),
        usize::try_from(PHYS_MAP_BASE).unwrap(),
        usize::MAX - 8,
    ] {
        assert!(
            pm.validate_user_read(mapper, VirtAddr(bad_va), 16).is_err(),
            "bad_va {bad_va:#x} must fail read validation"
        );
        assert!(
            pm.validate_user_write(mapper, VirtAddr(bad_va), 16).is_err(),
            "bad_va {bad_va:#x} must fail write validation"
        );
    }

    // 5. Dynamic `ProcessMemory.regions` MmioBar / Guard rejection (`QA-008`, `QA-013`).
    let mmio_range = pm.reserve_non_overlapping(FRAME_SIZE).unwrap();
    pm.attach_region(Region::new_mmio_bar(
        RegionId(50),
        epoch,
        mmio_range,
        PciBdf::new(0, 0, 4, 0).unwrap(),
        0,
    ))
    .unwrap();
    assert_eq!(
        pm.validate_user_read(mapper, mmio_range.start, 16).err(),
        Some(MemError::NonRamSliceAccess)
    );
    assert_eq!(
        pm.validate_user_write(mapper, mmio_range.start, 16).err(),
        Some(MemError::NonRamSliceAccess)
    );
    assert!(pm.validate_user_read(mapper, VirtAddr(mapped_va), 16).is_ok());
}

#[test_case]
fn x86_m1_uaccess_copy_and_pf_fixup() {
    static UACC_COORD: Mutex<KernelCoordinator> = Mutex::new(KernelCoordinator::EMPTY);
    static UACC_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    serial_print!("x86_m1_uaccess_copy_and_pf_fixup... ");

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let master_cr3 = boot_cr3_phys();
    assert_eq!(active_cr3_phys(), master_cr3);

    let mut coord = UACC_COORD.lock();
    let mut man = UACC_MANIFEST.lock();

    let target_pid = pid(15);
    let epoch = Epoch::INITIAL;
    let mapped_va = usize::try_from(DATA_VA).unwrap();
    let unmapped_va = mapped_va + FRAME_SIZE;
    let ro_va = usize::try_from(CODE_VA).unwrap();
    let img: [u8; 16] = *b"IMMUTABLE-RO-TAG";
    let _ = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut man,
        &WorkerSpec {
            pid: target_pid,
            epoch,
            domain: dom(15),
            ep: ep(15),
            priority: Priority::DEFAULT,
            image: &img,
            rw_pages: &[DATA_VA],
            create_ep: true,
        },
    );

    {
        let pm = coord.runtime_mut().proc_mem_mut(target_pid, epoch).unwrap();
        let payload = b"HALOS-v0.6.0-uaccess-roundtrip-payload-0123456789ABCDEF";
        let mut readback = [0u8; 55];
        {
            let dst = pm
                .validate_user_write(&mapper, VirtAddr(mapped_va + 64), payload.len())
                .unwrap();
            copy_to_validated(&dst, payload).unwrap();
        }
        {
            let src = pm
                .validate_user_read(&mapper, VirtAddr(mapped_va + 64), readback.len())
                .unwrap();
            copy_from_validated(&src, &mut readback).unwrap();
        }
        assert_eq!(&readback, payload);
        assert_eq!(active_cr3_phys(), master_cr3);
        verify_uaccess_negative_bounds(pm, &mapper, mapped_va, unmapped_va, ro_va, epoch);
    }
    let _ = destroy_coord_proc(&mut coord, target_pid, epoch, &mut mapper, phys_alloc);

    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (PHYS_MAP_BASE ValidatedUserSlice round-trip + unmapped/RO/VA-limit/MMIO rejection + 0 CR3 switches + 0 leaks)");
}

fn verify_scheduler_stack_guard(phys_alloc: &'static FrameAllocator) {
    let sched_stack = alloc_guarded_kernel_stack(phys_alloc, 8);
    assert!(lookup_kernel_pte(sched_stack.guard_va).is_none());
    let (_, bot_flags) = lookup_kernel_pte(sched_stack.bottom_va).expect("SchedulerStack bottom");
    assert!(bot_flags.contains(PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE));
    assert!(!bot_flags.contains(PageTableFlags::USER_ACCESSIBLE));
    assert!(lookup_kernel_pte(sched_stack.top_va - FRAME_SIZE as u64).is_some());
    let sched_desc = sched_stack.as_scheduler_stack(RegionId(99));
    assert_eq!(
        (sched_desc.base, sched_desc.limit, sched_desc.base - sched_desc.limit),
        (
            usize::try_from(sched_stack.top_va).unwrap(),
            usize::try_from(sched_stack.bottom_va).unwrap(),
            8 * FRAME_SIZE,
        )
    );
}

fn run_preempt_ticks(
    ticks: u64,
    stop_on_fault: bool,
) -> (u64, [Option<ProcessId>; 32], usize, Option<HardwareFaultRecord>) {
    {
        let mut st = KERNEL_STATE.lock();
        st.preemptions = 0;
        st.preempt_history_active = true;
        st.preempt_history = [None; 32];
        st.preempt_history_len = 0;
        st.per_proc_preempts = [0; MAX_PROCESSES];
    }
    let stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 62_500,
        stop_on_fault,
        max_preempt_ticks: ticks,
        stop_when_idle: true,
        single_core_only: true,
    });
    let st = KERNEL_STATE.lock();
    (stats.preemptions, st.preempt_history, st.preempt_history_len, stats.last_fault)
}

#[test_case]
fn x86_m1_lapic_timer_preemption_and_bitmap_sched() {
    static PREEMPT_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const CANARY_A: u64 = 0xAAAA_1111_2222_3333;
    const CANARY_B: u64 = 0xBBBB_4444_5555_6666;
    const CANARY_H: u64 = 0xCCCC_7777_8888_9999;
    serial_print!("x86_m1_lapic_timer_preemption_and_bitmap_sched... ");

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    verify_scheduler_stack_guard(phys_alloc);

    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let mut manifest = PREEMPT_MANIFEST.lock();
    let mapper = X86PageMapper::new(phys_alloc, 0);
    KERNEL_STATE.lock().single_core_only = true;

    let (domain, epoch) = (dom(10), Epoch::INITIAL);
    let rw_pages = [DATA_VA, STACK_VA];
    let spawn_slot = |manifest: &mut ManifestBuf, p: ProcessId, e: EndpointId, prio: Priority, img: &[u8]| {
        let _ = spawn_global_worker(
            phys_alloc,
            manifest,
            &WorkerSpec {
                pid: p,
                epoch,
                domain,
                ep: e,
                priority: prio,
                image: img,
                rw_pages: &rw_pages,
                create_ep: true,
            },
        );
    };
    let read_counter = |p: ProcessId| -> u64 {
        let st = KERNEL_STATE.lock();
        let mut buf = [0u8; 8];
        let pm = st.coord.runtime().proc_mem(p, epoch).unwrap();
        read_virt_bytes(&mapper, &pm.space.root, DATA_VA, &mut buf).unwrap();
        u64::from_le_bytes(buf)
    };
    let read_canaries = |p: ProcessId| -> (u64, u64) {
        let st = KERNEL_STATE.lock();
        let body = st.coord.runtime().processes().get_live(p, epoch).unwrap().body().unwrap();
        (body.ctx.regs.r12, body.ctx.regs.r13)
    };

    let (pid_a, pid_b, pid_h, pid_f) = (pid(31), pid(32), pid(33), pid(34));
    let eq_prio = Priority::new(10).unwrap();
    let (stub_a, stub_b) = (build_preempt_worker_stub(CANARY_A), build_preempt_worker_stub(CANARY_B));
    spawn_slot(&mut manifest, pid_a, ep(301), eq_prio, &stub_a);
    spawn_slot(&mut manifest, pid_b, ep(302), eq_prio, &stub_b);

    let (ticks_ab, hist_ab, len_ab, fault_ab) = run_preempt_ticks(8, true);
    assert!(fault_ab.is_none(), "Part A fault: {fault_ab:?}");
    assert_eq!((ticks_ab, len_ab), (8, 8));
    assert_eq!(
        [hist_ab[0], hist_ab[1], hist_ab[2], hist_ab[3], hist_ab[4], hist_ab[5], hist_ab[6], hist_ab[7]],
        [Some(pid_a), Some(pid_b), Some(pid_a), Some(pid_b), Some(pid_a), Some(pid_b), Some(pid_a), Some(pid_b)]
    );
    assert_eq!(read_canaries(pid_a), (CANARY_A, !CANARY_A));
    assert_eq!(read_canaries(pid_b), (CANARY_B, !CANARY_B));
    let (cnt_a, cnt_b) = (read_counter(pid_a), read_counter(pid_b));
    assert!(cnt_a > 0 && cnt_b > 0);

    let stub_h = build_preempt_worker_stub(CANARY_H);
    spawn_slot(&mut manifest, pid_h, ep(303), Priority::new(2).unwrap(), &stub_h);
    let (ticks_abh, hist_abh, len_abh, fault_abh) = run_preempt_ticks(6, true);
    assert!(fault_abh.is_none(), "Part B fault: {fault_abh:?}");
    assert_eq!((ticks_abh, len_abh), (6, 6));
    assert_eq!(&hist_abh[..6], &[Some(pid_h); 6]);
    assert_eq!(read_canaries(pid_h), (CANARY_H, !CANARY_H));
    let cnt_h = read_counter(pid_h);
    assert!(cnt_h > 0);
    {
        let mut deferred = crate::kernel::DeferredMemSlot::new();
        let next_ep = {
            let mut st = KERNEL_STATE.lock();
            scheduler::remove_from_runq_under_lock(&mut st, pid_h.slot_index());
            let mut m = X86PageMapper::new(phys_alloc, 0);
            st.coord.destroy_process_deferred(pid_h, epoch, (&mut m, phys_alloc), &mut deferred).unwrap()
        };
        scheduler::finish_deferred_reclaim(&mut deferred, phys_alloc);
        assert_eq!(next_ep, epc(2));
    }

    let stub_f = build_faulting_worker_stub(64);
    spawn_slot(&mut manifest, pid_f, ep(304), eq_prio, &stub_f);
    verify_preempt_mid_fault_isolated(pid_a, pid_b, pid_f);

    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (SchedulerStack guard + DF=1 8 FIFO ticks A={} B={} + 6 prio ticks H={} + mid-preempt #UD isolated + 0 leaks)",
        cnt_a, cnt_b, cnt_h
    );
}

fn verify_preempt_mid_fault_isolated(pid_a: ProcessId, pid_b: ProcessId, pid_f: ProcessId) {
    let (full_ticks, _, _, full_fault) = run_preempt_ticks(16, true);
    let mid_fault = full_fault.expect("preempted worker pid_f must fault");
    assert!(full_ticks >= 2 && mid_fault.from_ring3);
    assert_eq!(
        (mid_fault.notification.pid, mid_fault.notification.fault, mid_fault.notification.instruction_pointer),
        (pid_f, FaultKind::IllegalInstruction, CODE_VA + 25)
    );
    let mut st = KERNEL_STATE.lock();
    assert_eq!(st.coord.runtime().processes().get(pid_f).unwrap().summary_state(), ProcessState::Faulted);
    assert_eq!(st.coord.runtime().processes().get(pid_a).unwrap().summary_state(), ProcessState::Runnable);
    assert_eq!(st.coord.runtime().processes().get(pid_b).unwrap().summary_state(), ProcessState::Runnable);
    let evt = st.coord.pop_kernel_event().expect("KernelEvent::Fault queued for pid_f");
    assert!(matches!(evt, KernelEvent::Fault(n) if n.pid == pid_f && n.fault == FaultKind::IllegalInstruction));
    assert!(st.coord.pop_kernel_event().is_none());
    assert!(st.verify_invariants_smp().is_ok());
}

fn verify_blake3_core_recovery_reconcile(
    coord: &mut KernelCoordinator,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    scratch_manifest: &mut ManifestBuf,
    measured: &MeasuredCoreImage<'_>,
    tampered: &MeasuredCoreImage<'_>,
    pids: (ProcessId, ProcessId),
) {
    let (core_pid, worker_pid) = pids;
    let epoch1 = Epoch::INITIAL;
    let (d_pid, d_ep, _, _) = coord.dispatch_next().unwrap();
    assert_eq!((d_pid, d_ep), (core_pid, epoch1));
    let (_, _) = coord
        .report_fault(
            core_pid,
            epoch1,
            FaultKind::PageFault,
            CODE_VA,
            1234,
            (mapper, phys_alloc),
        )
        .unwrap();
    assert_eq!(coord.peek_kernel_event(), None, "SupervisorCore fault must NOT pollute worker FIFO");

    let mut deferred = crate::kernel::pcb::DeferredMemSlot::EMPTY;
    let mut rec_woken = halos_ipc::WokenWaiters::new();
    let recovered = {
        let mut rec_ctx = CoreRecoveryContext {
            mapper,
            frame_alloc: phys_alloc,
            manifest_scratch: scratch_manifest,
            topology_frames: None,
            deferred: &mut deferred,
        };
        assert_eq!(
            crate::kernel::core_recovery::recover_sentinel_core_into(
                coord,
                tampered,
                core_pid,
                epoch1,
                Priority::new(1).unwrap(),
                &mut rec_ctx,
                &mut rec_woken,
            ),
            Err(CoreRecoveryError::DigestMismatch),
        );
        assert_eq!(
            coord.runtime().processes().get(core_pid).unwrap().summary_state(),
            ProcessState::Faulted
        );

        crate::kernel::core_recovery::recover_sentinel_core_into(
            coord,
            measured,
            core_pid,
            epoch1,
            Priority::new(1).unwrap(),
            &mut rec_ctx,
            &mut rec_woken,
        )
        .expect("verified BLAKE3 Sentinel-Core recovery")
    };
    assert!(rec_woken.is_empty());
    deferred.reclaim_sync(mapper, coord.runtime_mut().domains_mut(), phys_alloc);
    assert_eq!((recovered.pid, recovered.new_epoch), (core_pid, epc(2)));
    assert_ne!(recovered.cr3_phys, 0);

    let mut snaps: [Option<ProcessSnapshot>; 4] = [None; 4];
    assert_eq!(coord.query_process_table(&mut snaps), 2);
    assert!(snaps[..2].iter().flatten().any(|s| s.pid == core_pid && s.epoch == epc(2) && s.state == ProcessState::Runnable));
    assert!(snaps[..2].iter().flatten().any(|s| s.pid == worker_pid && s.epoch == epc(1) && s.state == ProcessState::Runnable));

    let (rec_pid, rec_epoch, _, _) = coord.dispatch_next().expect("recovered Core dispatched");
    assert_eq!((rec_pid, rec_epoch), (core_pid, epc(2)));
    assert_eq!(coord.runtime().cspace(core_pid, epc(2)).unwrap().len(), 3);
    let mut noop_r = TestNoopReclaimer;
    assert_eq!(
        coord
            .runtime_mut()
            .park_on_recv(core_pid, epc(2), CapSlot(2), RecvMode::NonBlocking, &mut noop_r),
        Ok(RecvOutcome::WouldBlock)
    );
    assert!(coord.verify_invariants().is_ok());

    assert_eq!(destroy_coord_proc(coord, core_pid, epc(2), mapper, phys_alloc), epc(3));
    assert_eq!(destroy_coord_proc(coord, worker_pid, epc(1), mapper, phys_alloc), epc(2));
    assert!(coord.verify_invariants().is_ok());
}

#[test_case]
fn x86_m1_blake3_core_recovery_and_reconciliation() {
    static REC_COORD: Mutex<KernelCoordinator> = Mutex::new(KernelCoordinator::EMPTY);
    static CORE_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static WORKER_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static SCRATCH_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    serial_print!("x86_m1_blake3_core_recovery_and_reconciliation... ");

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut coord = REC_COORD.lock();
    let (mut core_manifest, mut worker_manifest, mut scratch_manifest) = (
        CORE_MANIFEST.lock(),
        WORKER_MANIFEST.lock(),
        SCRATCH_MANIFEST.lock(),
    );

    let (core_pid, worker_pid) = (pid(1), pid(50));
    let (core_domain, worker_domain) = (dom(1), dom(2));
    let (core_ep, worker_ep, epoch1) = (ep(1), ep(50), Epoch::INITIAL);
    let core_dom_h = ensure_domain(&mut coord, core_domain, DomainPolicy::SENTINEL_CORE_ROOT);
    let mut core_img = [0u8; 32];
    core_img[0..4].copy_from_slice(&[0x90, 0x90, 0x0F, 0x0B]);

    fill_native_manifest(&mut core_manifest, core_pid, epoch1, CODE_VA, core_img.len() as u64, &[]);
    set_manifest_cspace_slots(
        &mut core_manifest,
        &[
            CSpaceSlotSpec::new(
                1,
                ExpectedCapKind::SupervisorCore,
                CapClass::SENTINEL_CORE.bits(),
                0,
            ),
            CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSendRecv, 0, 0),
        ],
    );

    let measured = MeasuredCoreImage::measure(MeasuredCoreSpec {
        image_bytes: &core_img,
        manifest: &core_manifest,
        budget: DEFAULT_BUDGET,
        core_pid,
        core_domain,
        core_domain_handle: core_dom_h,
        core_entry_ep: core_ep,
        system_topology_mod: None,
        modules: None,
    });
    assert_eq!(measured.verify_integrity(), Ok(()));
    let mut tampered_img = core_img;
    tampered_img[0] ^= 0x01;
    let mut tampered = measured;
    tampered.image_bytes = &tampered_img;
    assert_eq!(tampered.verify_integrity(), Err(CoreRecoveryError::DigestMismatch));

    let _ = spawn_coord_worker_with_role(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut scratch_manifest,
        &WorkerSpec {
            pid: core_pid,
            epoch: epoch1,
            domain: core_domain,
            ep: core_ep,
            priority: Priority::new(1).unwrap(),
            image: &core_img,
            rw_pages: &[],
            create_ep: true,
        },
        SlotRole::SupervisorCore,
    );
    let _ = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut worker_manifest,
        &WorkerSpec {
            pid: worker_pid,
            epoch: epoch1,
            domain: worker_domain,
            ep: worker_ep,
            priority: Priority::new(20).unwrap(),
            image: &core_img[..4],
            rw_pages: &[],
            create_ep: true,
        },
    );

    verify_blake3_core_recovery_reconcile(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut scratch_manifest,
        &measured,
        &tampered,
        (core_pid, worker_pid),
    );
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (BLAKE3 fail-closed + epoch 1->2 recovery + rotated EP recv WouldBlock + worker reconciled + 0 leaks)");
}

#[test_case]
fn x86_m1_zero_leak_1000_cycle_stress() {
    static STRESS_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const CYCLES: u64 = 1000;
    serial_print!("x86_m1_zero_leak_1000_cycle_stress... ");


    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let mut manifest = STRESS_MANIFEST.lock();

    let (target_pid, domain, target_ep) = (pid(60), dom(60), ep(600));
    {
        let mut st = KERNEL_STATE.lock();
        st.single_core_only = true;
        let dom_h = ensure_domain(&mut st.coord, domain, DomainPolicy::SENTINEL_CORE_ROOT);
        st.coord.create_endpoint(target_ep, dom_h, Epoch::INITIAL).unwrap();
    }
    let unmapped_guard_addr = 0x0040_F008u64;
    let rw_pages = [STACK_VA];

    let img_ud: [u8; 2] = [0x0F, 0x0B];
    let img_pf = stub_write_u64(unmapped_guard_addr, 0x99);
    let tsc_start = idt::read_tsc();

    for cycle in 0..CYCLES {
        let epoch = epc(cycle + 1);
        let is_ud = (cycle & 1) == 0;
        let img: &[u8] = if is_ud { &img_ud } else { &img_pf };

        let _ = spawn_global_worker(
            phys_alloc,
            &mut manifest,
            &WorkerSpec {
                pid: target_pid,
                epoch,
                domain,
                ep: target_ep,
                priority: Priority::DEFAULT,
                image: img,
                rw_pages: &rw_pages,
                create_ep: false,
            },
        );
        let stats = run_smp_scheduler(SmpRunConfig {
            timer_quantum: 0,
            stop_on_fault: true,
            max_preempt_ticks: 0,
            stop_when_idle: true,
            single_core_only: true,
        });
        let fault = stats.last_fault.expect("Ring-3 stress cycle fault");
        assert!(fault.from_ring3);
        let expected_kind = if is_ud {
            FaultKind::IllegalInstruction
        } else {
            FaultKind::PageFault
        };
        assert_eq!(fault.notification.fault, expected_kind);
        if !is_ud {
            assert_eq!(fault.cr2, unmapped_guard_addr);
        }

        let mut deferred = crate::kernel::DeferredMemSlot::new();
        let next_ep = {
            let mut st = KERNEL_STATE.lock();
            let _ = st.coord.pop_kernel_event();
            let mut m = X86PageMapper::new(phys_alloc, 0);
            st.coord
                .destroy_process_deferred(target_pid, epoch, (&mut m, phys_alloc), &mut deferred)
                .unwrap()
        };
        scheduler::finish_deferred_reclaim(&mut deferred, phys_alloc);
        assert_eq!(next_ep, epc(cycle + 2));
    }

    let elapsed_tsc = idt::read_tsc().wrapping_sub(tsc_start);
    {
        let st = KERNEL_STATE.lock();
        assert!(st.verify_invariants_smp().is_ok());
    }
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (1000 cycles x [#UD/#PF] = 0 leaked frames, {} M cycles TSC)",
        elapsed_tsc / 1_000_000
    );
}

const M2_BULK_VA: u64 = 0x0042_0000;
const M2_BULK_VA_PAGE2: u64 = 0x0042_1000;
const M2_INLINE_VA: u64 = 0x0042_2000;
const M2_META_VA: u64 = M2_INLINE_VA + 2048;
const M2_UNMAPPED_VA: u64 = 0x0050_0000;

fn m2_build_and_verify_bundle(
    elf_payload: &[u8],
    man_payload: &[u8],
) -> (&'static BootModuleRegistry, ModuleId) {
    static mut TEST_BUNDLE_BUF: [u8; 512] = [0u8; 512];
    static M2_REGISTRY: StaticTestRegistry = StaticTestRegistry::new();
    let data_start = BUNDLE_HEADER_SIZE + 2 * BUNDLE_ENTRY_SIZE;
    let off1 = data_start as u64;
    let off2 = off1 + elf_payload.len() as u64;
    let total_len = usize::try_from(off2 + man_payload.len() as u64).unwrap();

    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let bundle_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(TEST_BUNDLE_BUF);
        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 2,
            total_size: total_len as u64,
            bundle_blake3: [0u8; 32],
        };
        let e1 = BundleEntry {
            name: encode_name("sentinel-core").unwrap(),
            kind: BundleKind::ElfImage,
            offset: off1,
            len: elf_payload.len() as u64,
            entry_blake3: halos_hash::hash(elf_payload),
        };
        let e2 = BundleEntry {
            name: encode_name("sentinel-core.manifest").unwrap(),
            kind: BundleKind::BootManifest,
            offset: off2,
            len: man_payload.len() as u64,
            entry_blake3: halos_hash::hash(man_payload),
        };
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut buf[BUNDLE_HEADER_SIZE..BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE], &e1).unwrap();
        write_entry(&mut buf[BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE..data_start], &e2).unwrap();
        buf[usize::try_from(off1).unwrap()..usize::try_from(off1).unwrap() + elf_payload.len()].copy_from_slice(elf_payload);
        buf[usize::try_from(off2).unwrap()..usize::try_from(off2).unwrap() + man_payload.len()].copy_from_slice(man_payload);

        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..total_len]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        &buf[..total_len]
    };

    // SAFETY: Test-private `StaticTestRegistry` is populated once on BSP with no concurrent readers.
    let registry = unsafe { M2_REGISTRY.load_static(bundle_slice) };
    assert_eq!(registry.len(), 2);
    let mod1 = registry.find_by_name("sentinel-core").expect("find sentinel-core");
    assert_eq!(mod1.kind, BundleKind::ElfImage);
    assert_eq!(mod1.bytes, elf_payload);
    assert_eq!(registry.read_slice(mod1.module_id, 5, 8), Some(&elf_payload[5..13]));
    assert!(registry.read_slice(mod1.module_id, (elf_payload.len() + 1) as u64, 4).is_none());
    let mod2 = registry.find_by_name("sentinel-core.manifest").expect("find manifest");
    assert_eq!(mod2.kind, BundleKind::BootManifest);
    assert_eq!(mod2.bytes, man_payload);

    let mut tbuf = [0u8; 512];
    tbuf[..total_len].copy_from_slice(bundle_slice);
    tbuf[usize::try_from(off1).unwrap()] ^= 0x01;
    let tampered_view = halos_abi::BundleView::parse(&tbuf[..total_len]).unwrap();
    assert_eq!(
        verify_bundle_blake3(&tampered_view).unwrap_err(),
        BootModuleError::BundleDigestMismatch
    );
    let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
    h.update(&tbuf[0..24]);
    h.update(&tbuf[BUNDLE_HEADER_SIZE..total_len]);
    tbuf[24..56].copy_from_slice(&h.finalize());
    let tampered_entry_view = halos_abi::BundleView::parse(&tbuf[..total_len]).unwrap();
    assert_eq!(
        verify_bundle_blake3(&tampered_entry_view).unwrap_err(),
        BootModuleError::EntryDigestMismatch(0)
    );
    (registry, mod1.module_id)
}

fn m2_build_tier_b_stubs(sender_asm: &mut R3Asm, recv_asm: &mut R3Asm, elf_len: u64) {
    *sender_asm = R3Asm::new();
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [1, M2_INLINE_VA, 300, 0x1111, 0, 0],
        expect_rax: 300,
        expect_rdx: 0,
    });
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [1, M2_BULK_VA, 8192, 0x2222, 0, 0],
        expect_rax: 8192,
        expect_rdx: 0,
    });
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [1, M2_INLINE_VA, 64, 0x3333, 0, 0],
        expect_rax: 64,
        expect_rdx: 0,
    });
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [1, M2_UNMAPPED_VA, 8192, 0xDEAD, 0, 0],
        expect_rax: 0,
        expect_rdx: SyscallStatus::InvalidArgument as u64,
    });
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [2, M2_BULK_VA, 8192, 0x4444, 0, 0],
        expect_rax: 8192,
        expect_rdx: 0,
    });
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointWait as u64,
        args: [1u64 << 3, u64::MAX, 0, 0, 0, 0],
        expect_rax: 0,
        expect_rdx: 0,
    });
    sender_asm.emit_ud2();

    *recv_asm = R3Asm::new();
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [1, M2_INLINE_VA, 512, 0, M2_META_VA, 0],
        expect_rax: 300,
        expect_rdx: 0,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [1, M2_BULK_VA, 8192, 0, M2_META_VA + 64, 0],
        expect_rax: 8192,
        expect_rdx: 0,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [1, M2_INLINE_VA + 512, 512, 0, M2_META_VA + 128, 0],
        expect_rax: 64,
        expect_rdx: 0,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [1, M2_INLINE_VA, 512, 0, M2_META_VA + 192, 0],
        expect_rax: 0,
        expect_rdx: SyscallStatus::WouldBlock as u64,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::CapInvoke as u64,
        args: [2, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0],
        expect_rax: elf_len,
        expect_rdx: 0,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::CapInvoke as u64,
        args: [2, cap_invoke::IMAGE_READ_SLICE, 0, M2_INLINE_VA + 1024, elf_len, 0],
        expect_rax: elf_len,
        expect_rdx: 0,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointWait as u64,
        args: [1u64 << 1, u64::MAX, 0, 0, 0, 0],
        expect_rax: 0,
        expect_rdx: 0,
    });
    recv_asm.emit_ud2();
}

fn m2_spawn_tier_b_pair(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    registry: &'static BootModuleRegistry,
    mod_id: ModuleId,
    stubs: (&[u8], &[u8]),
    payloads: (&[u8; 300], &[u8; 8192]),
) {
    let (domain, ep1, ep2) = (dom(70), ep(700), ep(701));
    let (sender_pid, receiver_pid, epoch1) = (pid(41), pid(42), Epoch::INITIAL);
    let rw_pages = [STACK_VA, M2_BULK_VA, M2_BULK_VA_PAGE2, M2_INLINE_VA];
    let mut st = KERNEL_STATE.lock();
    st.modules = Some(registry);
    st.single_core_only = true;
    let dom_h = ensure_domain(&mut st.coord, domain, DomainPolicy::SENTINEL_CORE_ROOT);
    let _ep1_h = st.coord.create_endpoint(ep1, dom_h, epoch1).unwrap();
    let _ep2_h = st.coord.create_endpoint(ep2, dom_h, epoch1).unwrap();
    let _park_h = st.coord.create_endpoint(ep(299), dom_h, epoch1).unwrap();

    let sender_cr3 = spawn_coord_worker(
        &mut st.coord,
        mapper,
        phys_alloc,
        manifest,
        &WorkerSpec {
            pid: sender_pid,
            epoch: epoch1,
            domain,
            ep: ep1,
            priority: Priority::DEFAULT,
            image: stubs.0,
            rw_pages: &rw_pages,
            create_ep: false,
        },
    );
    let receiver_cr3 = spawn_coord_worker(
        &mut st.coord,
        mapper,
        phys_alloc,
        manifest,
        &WorkerSpec {
            pid: receiver_pid,
            epoch: epoch1,
            domain,
            ep: ep1,
            priority: Priority::DEFAULT,
            image: stubs.1,
            rw_pages: &rw_pages,
            create_ep: false,
        },
    );
    assert_ne!(sender_cr3, receiver_cr3, "Sender and Receiver MUST have isolated hardware CR3s");

    rebind_slots_checked(
        &mut st.coord,
        Some(registry),
        sender_pid,
        epoch1,
        dom_h,
        dom_h,
        &[
            SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: ep2,
                    rights: EpRights::Send,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(3),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: ep(299),
                    rights: EpRights::Recv,
                }),
            },
        ],
    );
    rebind_slots_checked(
        &mut st.coord,
        Some(registry),
        receiver_pid,
        epoch1,
        dom_h,
        dom_h,
        &[SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id: mod_id }),
        }],
    );

    let s_frame = mapper.lookup_published(&st.coord.runtime().proc_mem(sender_pid, epoch1).unwrap().space.root, VirtAddr(usize::try_from(M2_BULK_VA).unwrap())).unwrap().0;
    let r_frame = mapper.lookup_published(&st.coord.runtime().proc_mem(receiver_pid, epoch1).unwrap().space.root, VirtAddr(usize::try_from(M2_BULK_VA).unwrap())).unwrap().0;
    assert_ne!(s_frame, r_frame, "zero shared memory: physical frames must be disjoint");

    {
        let s_pm = st.coord.runtime().proc_mem(sender_pid, epoch1).unwrap();
        write_virt_bytes(mapper, &s_pm.space.root, M2_INLINE_VA, payloads.0).unwrap();
        write_virt_bytes(mapper, &s_pm.space.root, M2_BULK_VA, payloads.1).unwrap();
    }
    st.coord.runtime_mut().suspend_process(receiver_pid, epoch1).unwrap();
    let _ = enqueue_runnable_under_lock(&mut st, sender_pid.slot_index(), epoch1, Priority::DEFAULT);
}

fn m2_verify_tier_b_readback_and_teardown(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    elf_payload: &[u8],
    tx_inline: &[u8; 300],
    tx_bulk: &[u8; 8192],
    rx_bulk: &mut [u8; 8192],
) {
    let (domain, ep1) = (dom(70), ep(700));
    let (sender_pid, receiver_pid, epoch1) = (pid(41), pid(42), Epoch::INITIAL);
    let mut rx_inline = [0u8; 300];
    let mut rx_inline2 = [0u8; 64];
    let mut rx_img = [0u8; 64];
    let mut rx_meta1 = [0u8; RECV_META_WIRE_SIZE];
    let mut rx_meta2 = [0u8; RECV_META_WIRE_SIZE];
    {
        let st = KERNEL_STATE.lock();
        let r_pm = st.coord.runtime().proc_mem(receiver_pid, epoch1).unwrap();
        read_virt_bytes(mapper, &r_pm.space.root, M2_INLINE_VA, &mut rx_inline).unwrap();
        read_virt_bytes(mapper, &r_pm.space.root, M2_INLINE_VA + 512, &mut rx_inline2).unwrap();
        read_virt_bytes(mapper, &r_pm.space.root, M2_INLINE_VA + 1024, &mut rx_img[..elf_payload.len()]).unwrap();
        read_virt_bytes(mapper, &r_pm.space.root, M2_META_VA, &mut rx_meta1).unwrap();
        read_virt_bytes(mapper, &r_pm.space.root, M2_META_VA + 64, &mut rx_meta2).unwrap();
        read_virt_bytes(mapper, &r_pm.space.root, M2_BULK_VA, rx_bulk).unwrap();
    }
    let m1 = RecvMeta::decode_exact(&rx_meta1).unwrap();
    let m2 = RecvMeta::decode_exact(&rx_meta2).unwrap();
    assert_eq!((m1.tag, m1.len, m1.sender_pid), (0x1111, 300, sender_pid));
    assert_eq!((m2.tag, m2.len, m2.sender_pid), (0x2222, 8192, sender_pid));
    assert!(m2.flags.contains(RecvFlags::TIER_B_BULK));
    assert_eq!(rx_inline, *tx_inline);
    assert_eq!(rx_inline2, tx_inline[..64]);
    assert_eq!(rx_bulk, tx_bulk);
    assert_eq!(&rx_img[..elf_payload.len()], elf_payload);

    let mut reclaimer = TestNoopReclaimer;
    {
        let mut st = KERNEL_STATE.lock();
        assert_eq!(destroy_coord_proc(&mut st.coord, sender_pid, epoch1, mapper, phys_alloc), epc(2));
        assert_eq!(destroy_coord_proc(&mut st.coord, receiver_pid, epoch1, mapper, phys_alloc), epc(2));
        let _ = spawn_coord_worker(
            &mut st.coord,
            mapper,
            phys_alloc,
            manifest,
            &WorkerSpec {
                pid: receiver_pid,
                epoch: epc(2),
                domain,
                ep: ep1,
                priority: Priority::DEFAULT,
                image: &[0x0F, 0x0B],
                rw_pages: &[STACK_VA],
                create_ep: false,
            },
        );
        let _ = enqueue_runnable_under_lock(&mut st, receiver_pid.slot_index(), epc(2), Priority::DEFAULT);
    }
    let (r_pid, r_ep, _, _) = global_dispatch_next().unwrap();
    assert_eq!((r_pid, r_ep), (receiver_pid, epc(2)));
    {
        let mut st = KERNEL_STATE.lock();
        assert_eq!(
            st.coord
                .runtime_mut()
                .park_on_recv(receiver_pid, epc(2), CapSlot(1), RecvMode::NonBlocking, &mut reclaimer),
            Ok(RecvOutcome::WouldBlock)
        );
        assert_eq!(destroy_coord_proc(&mut st.coord, receiver_pid, epc(2), mapper, phys_alloc), epc(3));
        let _ = close_ep_sync_count(&mut st.coord, ep1, mapper, phys_alloc).unwrap();
        assert!(st.verify_invariants_smp().is_ok());
    }
}

#[test_case]
fn x86_m2_tier_b_bulk_ipc_and_bundle_verify() {
    static M2_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M2_TX_BULK: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);
    static M2_RX_BULK: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);
    static M2_SENDER_ASM: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static M2_RECV_ASM: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    serial_print!("x86_m2_tier_b_bulk_ipc_and_bundle_verify... ");

    let elf_payload = b"\x7fELF-halos-m2-mock-sentinel-core-image";
    let man_payload = b"halos-m2-preparsed-manifest-wire-bytes";
    let (registry, mod1_id) = m2_build_and_verify_bundle(elf_payload, man_payload);

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut manifest = M2_MANIFEST.lock();

    let mut sender_asm = M2_SENDER_ASM.lock();
    let mut recv_asm = M2_RECV_ASM.lock();
    m2_build_tier_b_stubs(&mut sender_asm, &mut recv_asm, elf_payload.len() as u64);

    let mut tx_inline = [0u8; 300];
    for (i, b) in tx_inline.iter_mut().enumerate() {
        *b = u8::try_from((i * 37 + 11) & 0xFF).unwrap();
    }
    let mut tx_bulk = M2_TX_BULK.lock();
    for (i, b) in tx_bulk.iter_mut().enumerate() {
        *b = u8::try_from(((i * 131 + 17) ^ (i >> 8)) & 0xFF).unwrap();
    }

    m2_spawn_tier_b_pair(
        phys_alloc,
        &mut mapper,
        &mut manifest,
        registry,
        mod1_id,
        (sender_asm.as_slice(), recv_asm.as_slice()),
        (&tx_inline, &*tx_bulk),
    );

    let free_before_sends = phys_alloc.free_frame_count();
    let s_stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0,
        stop_on_fault: true,
        max_preempt_ticks: 0,
        stop_when_idle: true,
        single_core_only: true,
    });
    assert_eq!(s_stats.faults_handled, 0, "Sender Ring-3 must complete and PollPark cleanly");
    assert_eq!(phys_alloc.free_frame_count(), free_before_sends - 4);

    {
        let mut st = KERNEL_STATE.lock();
        st.coord
            .activate_process(pid(42), Epoch::INITIAL, ep(700), Priority::DEFAULT)
            .unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, pid(42).slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }
    let r_stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0,
        stop_on_fault: true,
        max_preempt_ticks: 0,
        stop_when_idle: true,
        single_core_only: true,
    });
    assert_eq!(r_stats.faults_handled, 0, "Receiver Ring-3 must complete and PollPark cleanly");
    assert_eq!(phys_alloc.free_frame_count(), free_before_sends - 2);
    {
        let mut st = KERNEL_STATE.lock();
        assert_eq!(close_ep_sync_count(&mut st.coord, ep(701), &mut mapper, phys_alloc).unwrap(), 0);
    }
    assert_eq!(phys_alloc.free_frame_count(), free_before_sends);

    let mut rx_bulk = M2_RX_BULK.lock();
    m2_verify_tier_b_readback_and_teardown(
        phys_alloc,
        &mut mapper,
        &mut manifest,
        elf_payload,
        &tx_inline,
        &tx_bulk,
        &mut rx_bulk,
    );
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (HALOS_BUNDLE BLAKE3 + Tier-A 300B + Tier-B 8192B + RecvMeta + #PF rollback + IMAGE_READ = 0 leaks)");
}

const M4_FRAMES_PER_CORE: usize = 64;

static M4_CORE_SEEN: [core::sync::atomic::AtomicBool; crate::arch::acpi::MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; crate::arch::acpi::MAX_CPUS];

static M4_ALLOCATED_FRAMES: [Mutex<[Option<OwnedPhysFrame>; M4_FRAMES_PER_CORE]>; crate::arch::acpi::MAX_CPUS] =
    [const { Mutex::new([const { None }; M4_FRAMES_PER_CORE]) }; crate::arch::acpi::MAX_CPUS];

#[inline]
const fn m4_frame_canary(core_id: usize, slot: usize) -> u64 {
    0x4D34_0000_0000_0000u64 | ((core_id as u64) << 32) | (slot as u64)
}

fn m4_parallel_alloc_worker(core_id: usize) {
    assert_eq!(crate::arch::gdt::active_core_id(), core_id);
    assert_eq!(crate::arch::core_id(), core_id);

    let phys_alloc = phys_frame_allocator().expect("FrameAllocator must be visible on every core");
    M4_CORE_SEEN[core_id].store(true, Ordering::Release);

    let mut slots = M4_ALLOCATED_FRAMES[core_id].lock();
    for (i, slot) in slots.iter_mut().enumerate() {
        let frame = phys_alloc
            .alloc_frame(FrameState::UserRam)
            .expect("parallel FrameAllocator::alloc_frame() exhausted");
        let phys = frame.id().byte_addr();
        let ptr = usize::try_from(crate::arch::paging::phys_to_virt(phys)).unwrap() as *mut u64;
        // SAFETY: Direct-map / kernel `.text` / MMIO virtual address is validly mapped and owned for this test check.
        unsafe {
            ptr.write_volatile(m4_frame_canary(core_id, i));
        }
        *slot = Some(frame);
    }
}

fn m4_parallel_free_worker(core_id: usize) {
    let phys_alloc = phys_frame_allocator().expect("FrameAllocator must be visible on every core");
    let mut slots = M4_ALLOCATED_FRAMES[core_id].lock();
    for (i, slot) in slots.iter_mut().enumerate() {
        let owned = slot
            .take()
            .unwrap_or_else(|| panic!("expected frame on core {core_id} slot {i}"));
        phys_alloc.free_frame(owned, FrameState::UserRam);
    }
}

#[test_case]
fn x86_m4_smp_multicore_bringup_frame_storm_and_tlb_shootdown() {
    static M4_ACTIVE_PUBLISHED_ROOT: AtomicUsize = AtomicUsize::new(0);
    fn m4_touch_published_root(core_id: usize) {
        let ptr = M4_ACTIVE_PUBLISHED_ROOT.load(Ordering::Acquire) as *const X86PublishedRoot;
        assert!(!ptr.is_null());
        // SAFETY: `ptr` points to a live pinned `X86PublishedRoot` installed for this AP test hook.
        let root = unsafe { &*ptr };
        // SAFETY: AP `core_id` temporarily enters the published root to stamp `ever_loaded_cpus`.
        unsafe {
            root.enter_published_root(core_id);
        }
        // SAFETY: Matches the immediate `enter_published_root(core_id)` above on the same core.
        unsafe {
            root.leave_published_root(core_id);
        }
    }
    serial_print!("x86_m4_smp_multicore_bringup_frame_storm_and_tlb_shootdown... ");

    let acpi = crate::arch::acpi::acpi_info().expect("ACPI MADT must be discovered on QEMU q35");
    assert!(acpi.rsdp_phys != 0 && acpi.lapic_phys_base != 0 && acpi.cpu_count >= 1);

    let online = crate::arch::smp::online_cpu_count();
    assert!(online >= 1 && online == acpi.cpu_count);
    for (c, seen) in M4_CORE_SEEN.iter().enumerate().take(online) {
        assert!(crate::arch::smp::is_cpu_online(c));
        seen.store(false, Ordering::Release);
    }

    let phys_alloc = phys_frame_allocator().expect("FrameAllocator initialized");
    let free_before = phys_alloc.free_frame_count();

    crate::arch::smp::run_on_all_aps(m4_parallel_alloc_worker);

    let total_frames = online * M4_FRAMES_PER_CORE;
    let mut all_frames = [0u64; crate::arch::acpi::MAX_CPUS * M4_FRAMES_PER_CORE];
    let mut idx = 0usize;
    for (c, seen) in M4_CORE_SEEN.iter().enumerate().take(online) {
        assert!(seen.load(Ordering::Acquire));
        let slots = M4_ALLOCATED_FRAMES[c].lock();
        for (i, slot) in slots.iter().enumerate() {
            let f = slot.as_ref().expect("allocated frame").id().0;
            assert!(f != 0);
            let phys = f * (FRAME_SIZE as u64);
            let ptr = usize::try_from(crate::arch::paging::phys_to_virt(phys)).unwrap() as *const u64;
            // SAFETY: Direct-map / kernel `.text` / MMIO virtual address is validly mapped and owned for this test check.
            assert_eq!(unsafe { ptr.read_volatile() }, m4_frame_canary(c, i));
            all_frames[idx] = f;
            idx += 1;
        }
    }
    assert_eq!(idx, total_frames);
    assert_eq!(phys_alloc.free_frame_count(), free_before - total_frames);

    let used = &mut all_frames[..total_frames];
    used.sort_unstable();
    for pair in used.windows(2) {
        assert_ne!(pair[0], pair[1], "duplicate frame allocated across SMP cores");
    }

    crate::arch::smp::run_on_all_aps(m4_parallel_free_worker);
    assert_eq!(phys_alloc.free_frame_count(), free_before);

    // Cross-core TLB shootdown IPIs.
    let acks_before = crate::arch::tlb::total_shootdown_acks();
    let probe_va = kernel_text_start_va();
    for _ in 0..4 {
        crate::arch::tlb::shootdown_page(probe_va);
        crate::arch::tlb::shootdown_all();
    }
    let acks_after_direct = crate::arch::tlb::total_shootdown_acks();
    let expected_direct_acks = 8u64 * (online as u64 - 1);
    assert_eq!(acks_after_direct - acks_before, expected_direct_acks);

    // X86StagingRoot (0 IPIs) -> X86PublishedRoot loaded on all CPUs -> unmap_published_range +
    // destroy_published_root (2 targeted IPI batches, 0 leaks).

    let ipis_before_stage = crate::arch::tlb::shootdown_ipi_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut staging = mapper.create_staging_root().expect("create_staging_root");
    let data_frame = phys_alloc.alloc_frame(FrameState::UserRam).expect("alloc user page");
    let data_fid = data_frame.id();
    let test_va = VirtAddr(0x0000_0000_0040_0000);
    mapper
        .map_staging_page(
            &mut staging,
            test_va,
            data_fid,
            Protection::ReadWrite,
            CacheMode::WriteBack,
        )
        .expect("map_staging_page");
    let mut root = mapper.publish_root(staging).expect("publish_root");
    assert_eq!(crate::arch::tlb::shootdown_ipi_count(), ipis_before_stage);
    assert_eq!(crate::arch::tlb::total_shootdown_acks(), acks_after_direct);

    // Load published root on all online cores so `ever_loaded_cpus` spans every core.
    M4_ACTIVE_PUBLISHED_ROOT.store(&raw const root as usize, Ordering::Release);
    crate::arch::smp::run_on_all_aps(m4_touch_published_root);
    M4_ACTIVE_PUBLISHED_ROOT.store(0, Ordering::Release);
    assert_eq!(root.active_cpus(), 0);
    assert_eq!(root.ever_loaded_cpus(), (1u64 << online) - 1);

    let unmapped = mapper
        .unmap_published_range(&mut root, PageRange::new(test_va, FRAME_SIZE).unwrap())
        .expect("unmap_published_range");
    assert_eq!(unmapped, 1);
    phys_alloc.free_frame(data_frame, FrameState::UserRam);
    mapper.destroy_published_root(root);

    let acks_after_mapper = crate::arch::tlb::total_shootdown_acks();
    let expected_mapper_acks = 2u64 * (online as u64 - 1);
    assert_eq!(acks_after_mapper - acks_after_direct, expected_mapper_acks);
    assert_eq!(phys_alloc.free_frame_count(), free_before);

    serial_println!(
        "[ok] (online={}/{} CPUs, {} unique parallel frames, 0 dupes, 0 leaks, +{} TLB shootdown acks)",
        online,
        acpi.cpu_count,
        total_frames,
        acks_after_mapper - acks_before,
    );
}

fn m5_verify_cpuid_and_cr4() -> crate::arch::security::SecurityFeatures {
    use crate::arch::security;
    let feat = security::features();
    let probed = security::probe_cpuid();
    assert_eq!(
        (
            feat.smep(),
            feat.smap(),
            feat.umip(),
            feat.pge(),
            feat.md_clear(),
            feat.invpcid(),
        ),
        (
            probed.smep(),
            probed.smap(),
            probed.umip(),
            probed.pge(),
            probed.md_clear(),
            probed.invpcid(),
        )
    );
    assert_eq!(
        feat.pcide(),
        probed.pcide() && (probed.invpcid() || probed.pge())
    );
    let cr4 = security::read_cr4_raw();
    if feat.smep() {
        assert_ne!(cr4 & security::CR4_SMEP, 0);
    }
    if feat.smap() {
        assert_ne!(cr4 & security::CR4_SMAP, 0);
        assert!(security::smap_enabled());
        assert_eq!(security::read_rflags_raw() & security::RFLAGS_AC, 0);
    }
    if feat.umip() {
        assert_ne!(cr4 & security::CR4_UMIP, 0);
    }
    if feat.pge() {
        assert_ne!(cr4 & security::CR4_PGE, 0);
    }
    if feat.pcide() {
        assert_ne!(cr4 & security::CR4_PCIDE, 0);
    }
    security::mds_clear_buffers();
    feat
}

fn m5_verify_umip_and_smap(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    feat: crate::arch::security::SecurityFeatures,
    free_before: usize,
) {
    use crate::arch::security;
    static M5_PROBE_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    if !feat.umip() && !feat.smap() {
        return;
    }
    let mut pman = M5_PROBE_MANIFEST.lock();
    let umip_stub: &[u8] = &[0x0F, 0x01, 0x04, 0x24, 0x0F, 0x0B];
    if feat.umip() {
        let fault = run_stub_until_fault(
            phys_alloc,
            &mut pman,
            &WorkerSpec {
                pid: pid(50),
                epoch: epc(1),
                domain: dom(50),
                ep: ep(500),
                priority: Priority::DEFAULT,
                image: umip_stub,
                rw_pages: &[STACK_VA],
                create_ep: true,
            },
            None,
            |_, _| {},
        );
        assert_eq!(fault.notification.fault, FaultKind::CapabilityViolation);
        assert_eq!(fault.notification.instruction_pointer, CODE_VA);
    }
    if feat.smap() {
        let mut staging = mapper.create_staging_root().expect("create SMAP probe root");
        let stack_frame = phys_alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
        let stack_fid = stack_frame.id();
        mapper.zero_frame(stack_fid).unwrap();
        mapper
            .map_staging_page(
                &mut staging,
                VirtAddr(usize::try_from(STACK_VA).unwrap()),
                stack_fid,
                Protection::ReadWrite,
                CacheMode::WriteBack,
            )
            .unwrap();
        let mut root = mapper.publish_root(staging).ok().unwrap();

        let msg = *b"HALOS-SMAP-VERIFIED!";
        let mut readback = [0u8; 20];
        write_virt_bytes(mapper, &root, STACK_VA + 64, &msg).unwrap();
        assert_eq!(security::read_rflags_raw() & security::RFLAGS_AC, 0);
        read_virt_bytes(mapper, &root, STACK_VA + 64, &mut readback).unwrap();
        assert_eq!(readback, msg);
        assert_eq!(security::read_rflags_raw() & security::RFLAGS_AC, 0);

        let unmapped_va = STACK_VA + (4 * FRAME_SIZE as u64);
        let mut probe = [0u8; 8];
        assert!(matches!(
            read_virt_bytes(mapper, &root, unmapped_va, &mut probe),
            Err(MemError::UnmappedAddress(_))
        ));
        assert_eq!(security::read_rflags_raw() & security::RFLAGS_AC, 0);

        unmap_and_free(
            mapper,
            &mut root,
            phys_alloc,
            &mut [(usize::try_from(STACK_VA).unwrap(), Some(stack_frame))],
        );
        mapper.destroy_published_root(root);

        let ac_ud2_stub: &[u8] = &[
            0x9C, 0x48, 0x81, 0x0C, 0x24, 0x00, 0x00, 0x04, 0x00, 0x9D, 0x0F, 0x0B,
        ];
        let ac_fault = run_stub_until_fault(
            phys_alloc,
            &mut pman,
            &WorkerSpec {
                pid: pid(50),
                epoch: epc(2),
                domain: dom(50),
                ep: ep(500),
                priority: Priority::DEFAULT,
                image: ac_ud2_stub,
                rw_pages: &[STACK_VA],
                create_ep: true,
            },
            None,
            |_, _| {},
        );
        assert_eq!(security::read_rflags_raw() & security::RFLAGS_AC, 0);
        assert_eq!(ac_fault.notification.fault, FaultKind::IllegalInstruction);
    }
    assert_eq!(phys_alloc.free_frame_count(), free_before);
}

fn m5_verify_aslr_epoch2_rehydration(
    coord: &mut KernelCoordinator,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    dom_h: DomainHandle,
    captured: &[u8],
    canary_bytes: &[u8; 16],
) {
    let (target_pid, target_ep, epoch1, epoch2) = (pid(51), ep(510), Epoch::INITIAL, epc(2));
    let mut image = [0u8; 32];
    image[0..6].copy_from_slice(&[0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3]);
    let mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: target_ep,
            rights: EpRights::SendRecv,
        }),
    }];
    coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: target_pid,
                epoch: epoch2,
                domain: dom_h,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            mapper,
            phys_alloc,
        )
        .unwrap();
    fill_native_manifest(manifest, target_pid, epoch2, CODE_VA, 16, &[]);
    set_manifest_cspace_slots(
        manifest,
        &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0)],
    );
    let resolved2 = ResolvedGrantTable::prepare(coord.runtime_mut(), None, dom_h, dom_h, None, &mutations).unwrap();
    let req2 = ConstructRequest {
        pid: target_pid,
        epoch: epoch2,
        target_domain: dom_h,
        grant_domain: dom_h,
        manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: &image,
        install_mutations: &mutations,
        allow_systemv_amd64: false,
        synth_va_base: 0x4010_0000,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: Some(epoch1),
    };
    coord
        .construct_process_with_rehydration(
            &req2,
            (Some(captured), None),
            (mapper, phys_alloc),
            |s, r| resolved2.resolve(s, r),
        )
        .unwrap();
    {
        let pm2 = coord.runtime().proc_mem(target_pid, epoch2).unwrap();
        assert_eq!(pm2.heap_range.start, VirtAddr(0x4010_0000));
        let ExecState::Stackless(meta2) = pm2.exec else {
            panic!("expected stackless");
        };
        assert_eq!(
            (meta2.resume_state, meta2.frame_bytes, meta2.poll_entry, meta2.arena_bump_off),
            (7, 64, VirtAddr(usize::try_from(CODE_VA).unwrap()), 0)
        );
        let mut body2 = [0u8; 16];
        read_virt_bytes(mapper, &pm2.space.root, meta2.frame_va.as_usize() as u64, &mut body2).unwrap();
        assert_eq!(body2, *canary_bytes);
    }
    assert_eq!(destroy_coord_proc(coord, target_pid, epoch2, mapper, phys_alloc), epc(3));
}

fn m5_capture_aslr_epoch1_frame(
    coord: &mut KernelCoordinator,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    dom_h: DomainHandle,
    captured: &mut [u8; 256],
    canary_bytes: &[u8; 16],
) -> usize {
    let (target_pid, target_ep, epoch1) = (pid(51), ep(510), Epoch::INITIAL);
    let mut image = [0u8; 32];
    image[0..6].copy_from_slice(&[0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3]);
    let mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: target_ep, rights: EpRights::SendRecv }),
    }];
    coord.create_process_shell(
        CreateProcessShellSpec { pid: target_pid, epoch: epoch1, domain: dom_h, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
        |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
    ).unwrap();
    fill_native_manifest(manifest, target_pid, epoch1, CODE_VA, 16, &[]);
    set_manifest_cspace_slots(manifest, &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0)]);
    let resolved1 = ResolvedGrantTable::prepare(coord.runtime_mut(), None, dom_h, dom_h, None, &mutations).unwrap();
    let req1 = ConstructRequest {
        pid: target_pid, epoch: epoch1, target_domain: dom_h, grant_domain: dom_h, manifest,
        budget: DEFAULT_BUDGET, image_bytes: &image, install_mutations: &mutations, allow_systemv_amd64: false,
        synth_va_base: 0x4000_0000, synth_va_limit: USER_SPACE_VA_LIMIT, core: 0, rehydrated_from_epoch: None,
    };
    let exec1 = coord.construct_process(&req1, None, (mapper, phys_alloc), |s, r| resolved1.resolve(s, r)).unwrap();
    assert!(matches!(exec1, ExecState::Stackless(_)));
    coord.activate_process(target_pid, epoch1, target_ep, Priority::DEFAULT).unwrap();
    assert!(coord.capture_process_frame(target_pid, epoch1, mapper, captured).is_err());

    let _ = coord.dispatch_next().unwrap();
    {
        let pm1 = coord.runtime().proc_mem(target_pid, epoch1).unwrap();
        assert_eq!(pm1.heap_range.start, VirtAddr(0x4000_0000));
        let ExecState::Stackless(meta1) = pm1.exec else { panic!("expected stackless"); };
        write_virt_bytes(mapper, &pm1.space.root, meta1.frame_va.as_usize() as u64, canary_bytes).unwrap();
    }
    assert_eq!(
        coord.runtime_mut().poll_park_atomic(target_pid, epoch1, PollParkRequest { next_state: 7, wait_ep_mask: 1u64 << 1, arena_bump_off: 64 }).unwrap(),
        PollParkOutcome::Parked
    );
    let cap_len = coord.capture_process_frame(target_pid, epoch1, mapper, captured).unwrap();
    assert_eq!(cap_len, CAPTURED_FRAME_HEADER_SIZE + 64);
    let cap_hdr = CapturedFrameHeader::decode_exact(&captured[..CAPTURED_FRAME_HEADER_SIZE]).unwrap();
    assert_eq!((cap_hdr.resume_state, cap_hdr.frame_bytes, cap_hdr.prior_epoch), (7, 64, epoch1));
    assert_eq!(destroy_coord_proc(coord, target_pid, epoch1, mapper, phys_alloc), epc(2));
    cap_len
}

#[test_case]
fn x86_m5_hardening_smap_umip_and_aslr_rehydration() {
    static M5_COORD: Mutex<KernelCoordinator> = Mutex::new(KernelCoordinator::EMPTY);
    static M5_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    serial_print!("x86_m5_hardening_smap_umip_and_aslr_rehydration... ");

    let feat = m5_verify_cpuid_and_cr4();
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    m5_verify_umip_and_smap(phys_alloc, &mut mapper, feat, free_before);

    let mut coord = M5_COORD.lock();
    let mut manifest = M5_MANIFEST.lock();
    let dom_h = ensure_domain(&mut coord, dom(51), DomainPolicy::SENTINEL_CORE_ROOT);
    coord.create_endpoint(ep(510), dom_h, Epoch::INITIAL).unwrap();
    let mut captured = [0u8; 256];
    let mut canary_bytes = [0u8; 16];
    canary_bytes[0..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    canary_bytes[8..16].copy_from_slice(&0xAABB_CCDD_EEFF_0011u64.to_le_bytes());

    let cap_len = m5_capture_aslr_epoch1_frame(
        &mut coord, &mut mapper, phys_alloc, &mut manifest, dom_h, &mut captured, &canary_bytes,
    );
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    m5_verify_aslr_epoch2_rehydration(
        &mut coord, &mut mapper, phys_alloc, &mut manifest, dom_h, &captured[..cap_len], &canary_bytes,
    );
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (SMEP={} SMAP={} UMIP={} PGE={} PCIDE={} MD_CLEAR={}, ASLR 0x40000000->0x40100000, 0 leaks)",
        feat.smep(), feat.smap(), feat.umip(), feat.pge(), feat.pcide(), feat.md_clear(),
    );
}

fn m6_build_signed_bundle(
    payload: &[u8],
    sk: &halos_sign::SigningKey,
    params: halos_sign::SignBundleParams,
) -> (&'static [u8], usize, usize, usize) {
    use halos_sign::{SIG_TRAILER_SIZE, sign_bundle_trailer_v2};
    static mut M6_SIGNED_BUF: [u8; 512] = [0u8; 512];
    let data_start = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
    let bundle_len = data_start + payload.len();
    let signed_len = bundle_len + SIG_TRAILER_SIZE;
    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let signed_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M6_SIGNED_BUF);
        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 1,
            total_size: bundle_len as u64,
            bundle_blake3: [0u8; 32],
        };
        let entry = BundleEntry {
            name: encode_name("sentinel-core.elf").unwrap(),
            kind: BundleKind::ElfImage,
            offset: data_start as u64,
            len: payload.len() as u64,
            entry_blake3: halos_hash::hash(payload),
        };
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut buf[BUNDLE_HEADER_SIZE..data_start], &entry).unwrap();
        buf[data_start..bundle_len].copy_from_slice(payload);
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..bundle_len]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        let trailer = sign_bundle_trailer_v2(sk, &hdr.bundle_blake3, params).unwrap();
        buf[bundle_len..signed_len].copy_from_slice(&trailer);
        &buf[..signed_len]
    };
    (signed_slice, data_start, bundle_len, signed_len)
}

#[test_case]
fn x86_m6_ed25519_signed_bundle_and_tamper_rejection() {
    use halos_sign::{ARCH_FLAG_X86_64, SignBundleParams, SignError, SigningKey};
    static mut M6_TAMPER_BUF: [u8; 512] = [0u8; 512];
    serial_print!("x86_m6_ed25519_signed_bundle_and_tamper_rejection... ");

    let payload = b"\x7fELF-halos-m6-ring0-ed25519-signed-core";
    let sk = SigningKey::from_bytes([0x5D; 32]);
    let pk = sk.verifying_key().to_bytes();
    let wrong_pk = SigningKey::from_bytes([0x5A; 32]).verifying_key().to_bytes();
    let params = SignBundleParams {
        rollback_svn: 1,
        target_arch_flags: ARCH_FLAG_X86_64,
        build_epoch: 1_700_000_000,
    };
    let (signed_slice, data_start, bundle_len, signed_len) =
        m6_build_signed_bundle(payload, &sk, params);

    let reg = BootModuleRegistry::parse_from_slice(signed_slice, Some(&pk)).unwrap();
    assert!(reg.signed && reg.signer_pubkey == Some(pk) && reg.len() == 1);
    assert_eq!(reg.boot_bundle_arch_flags(), ARCH_FLAG_X86_64);
    assert!(!reg.is_qualification_image());
    assert_eq!(reg.find_by_name("sentinel-core.elf").unwrap().bytes, payload);

    let reg_unpinned = BootModuleRegistry::parse_from_slice(signed_slice, None).unwrap();
    assert!(reg_unpinned.signed && reg_unpinned.signer_pubkey == Some(pk));

    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let bad_payload_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M6_TAMPER_BUF);
        buf[..signed_len].copy_from_slice(signed_slice);
        buf[data_start] ^= 0x01;
        &buf[..signed_len]
    };
    assert_eq!(
        BootModuleRegistry::parse_from_slice(bad_payload_slice, Some(&pk)).err(),
        Some(BootModuleError::InvalidSignature(SignError::DigestMismatch)),
    );

    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let forged_bundle_only_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M6_TAMPER_BUF);
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..bundle_len]);
        buf[24..56].copy_from_slice(&h.finalize());
        &buf[..signed_len]
    };
    assert_eq!(
        BootModuleRegistry::parse_from_slice(forged_bundle_only_slice, Some(&pk)).err(),
        Some(BootModuleError::InvalidSignature(SignError::EntryDigestMismatch(0))),
    );

    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let forged_digest_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M6_TAMPER_BUF);
        let new_entry_hash = halos_hash::hash(&buf[data_start..bundle_len]);
        let forged_entry = BundleEntry {
            name: encode_name("sentinel-core.elf").unwrap(),
            kind: BundleKind::ElfImage,
            offset: data_start as u64,
            len: payload.len() as u64,
            entry_blake3: new_entry_hash,
        };
        write_entry(&mut buf[BUNDLE_HEADER_SIZE..data_start], &forged_entry).unwrap();
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..bundle_len]);
        buf[24..56].copy_from_slice(&h.finalize());
        &buf[..signed_len]
    };
    assert_eq!(
        BootModuleRegistry::parse_from_slice(forged_digest_slice, Some(&pk)).err(),
        Some(BootModuleError::InvalidSignature(SignError::InvalidSignature)),
    );

    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let bad_sig_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M6_TAMPER_BUF);
        buf[..signed_len].copy_from_slice(signed_slice);
        buf[signed_len - 1] ^= 0x01;
        &buf[..signed_len]
    };
    assert!(matches!(
        BootModuleRegistry::parse_from_slice(bad_sig_slice, Some(&pk)),
        Err(BootModuleError::InvalidSignature(_))
    ));
    assert_eq!(
        BootModuleRegistry::parse_from_slice(signed_slice, Some(&wrong_pk)).err(),
        Some(BootModuleError::InvalidSignature(SignError::PublicKeyMismatch)),
    );
    assert_eq!(
        BootModuleRegistry::parse_from_slice(&signed_slice[..signed_len - 1], Some(&pk)).err(),
        Some(BootModuleError::InvalidSignature(SignError::TruncatedTrailer)),
    );

    serial_println!("[ok] (RFC 8032 Ed25519 Ring-0 verify + payload/digest/sig/key/truncation fail-closed)");
}

const CHAOS_BULK_VA: u64 = 0x0042_0000;
const CHAOS_BULK_VA_PAGE2: u64 = 0x0042_1000;
const CHAOS_INLINE_VA: u64 = 0x0042_2000;
const CHAOS_META_VA: u64 = CHAOS_INLINE_VA + 1024;

fn chaos_run_fault_cycle(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    epoch_a: &mut u64,
    img: &[u8],
    expected_kind: FaultKind,
) {
    let ep_cur = epc(*epoch_a);
    let _ = spawn_global_worker(
        phys_alloc,
        manifest,
        &WorkerSpec {
            pid: pid(43),
            epoch: ep_cur,
            domain: dom(80),
            ep: ep(800),
            priority: Priority::DEFAULT,
            image: img,
            rw_pages: &[STACK_VA],
            create_ep: false,
        },
    );
    let stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0,
        stop_on_fault: true,
        max_preempt_ticks: 0,
        stop_when_idle: true,
        single_core_only: true,
    });
    let fault = stats.last_fault.expect("chaos fault cycle");
    assert!(fault.from_ring3 && fault.notification.fault == expected_kind);
    let mut st = KERNEL_STATE.lock();
    let _ = st.coord.pop_kernel_event();
    assert_eq!(destroy_coord_proc(&mut st.coord, pid(43), ep_cur, mapper, phys_alloc), epc(*epoch_a + 1));
    *epoch_a += 1;
}

fn chaos_run_ipc_cycle(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    epochs: (&mut u64, &mut u64),
    stubs: (&[u8], &[u8]),
    tx: (&[u8; 300], &[u8; 8192]),
    rx_bulk: &mut [u8; 8192],
) {
    let (epoch_a, epoch_b) = epochs;
    let (ep_s, ep_r) = (epc(*epoch_a), epc(*epoch_b));
    let ipc_rw_pages = [STACK_VA, CHAOS_BULK_VA, CHAOS_BULK_VA_PAGE2, CHAOS_INLINE_VA];
    {
        let mut st = KERNEL_STATE.lock();
        let _ = spawn_coord_worker(
            &mut st.coord,
            mapper,
            phys_alloc,
            manifest,
            &WorkerSpec {
                pid: pid(43),
                epoch: ep_s,
                domain: dom(80),
                ep: ep(800),
                priority: Priority::DEFAULT,
                image: stubs.0,
                rw_pages: &ipc_rw_pages,
                create_ep: false,
            },
        );
        let _ = spawn_coord_worker(
            &mut st.coord,
            mapper,
            phys_alloc,
            manifest,
            &WorkerSpec {
                pid: pid(44),
                epoch: ep_r,
                domain: dom(80),
                ep: ep(800),
                priority: Priority::DEFAULT,
                image: stubs.1,
                rw_pages: &ipc_rw_pages,
                create_ep: false,
            },
        );
        {
            let s_pm = st.coord.runtime().proc_mem(pid(43), ep_s).unwrap();
            write_virt_bytes(mapper, &s_pm.space.root, CHAOS_INLINE_VA, tx.0).unwrap();
            write_virt_bytes(mapper, &s_pm.space.root, CHAOS_BULK_VA, tx.1).unwrap();
        }
        st.coord.runtime_mut().suspend_process(pid(44), ep_r).unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, pid(43).slot_index(), ep_s, Priority::DEFAULT);
    }

    let s_stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0,
        stop_on_fault: true,
        max_preempt_ticks: 0,
        stop_when_idle: true,
        single_core_only: true,
    });
    assert_eq!(s_stats.faults_handled, 0, "chaos IPC sender PollPark");

    {
        let mut st = KERNEL_STATE.lock();
        st.coord
            .activate_process(pid(44), ep_r, ep(800), Priority::DEFAULT)
            .unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, pid(44).slot_index(), ep_r, Priority::DEFAULT);
    }
    let r_stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0,
        stop_on_fault: true,
        max_preempt_ticks: 0,
        stop_when_idle: true,
        single_core_only: true,
    });
    assert_eq!(r_stats.faults_handled, 0, "chaos IPC receiver PollPark");

    let mut rx_inline = [0u8; 300];
    {
        let st = KERNEL_STATE.lock();
        let r_pm = st.coord.runtime().proc_mem(pid(44), ep_r).unwrap();
        read_virt_bytes(mapper, &r_pm.space.root, CHAOS_INLINE_VA, &mut rx_inline).unwrap();
        read_virt_bytes(mapper, &r_pm.space.root, CHAOS_BULK_VA, rx_bulk).unwrap();
    }
    assert_eq!(rx_inline, *tx.0);
    assert_eq!(rx_bulk, tx.1);

    let mut st = KERNEL_STATE.lock();
    assert_eq!(destroy_coord_proc(&mut st.coord, pid(43), ep_s, mapper, phys_alloc), epc(*epoch_a + 1));
    assert_eq!(destroy_coord_proc(&mut st.coord, pid(44), ep_r, mapper, phys_alloc), epc(*epoch_b + 1));
    *epoch_a += 1;
    *epoch_b += 1;
}

fn chaos_run_rehydrate_cycle(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    dom_h: DomainHandle,
    epoch_a: &mut u64,
    cycle: u64,
    bases: (usize, usize),
) {
    let img_ret: [u8; 6] = [0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3];
    let (pid_a, target_ep) = (pid(43), ep(800));
    let (ep1, ep2) = (epc(*epoch_a), epc(*epoch_a + 1));
    let (base_a, base_b) = bases;
    let state_val = ((cycle & 0xFF) as u32) + 1;
    let canary = 0xCAFE_0000_0000_0000u64 ^ (cycle.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: target_ep,
            rights: EpRights::SendRecv,
        }),
    }];
    let mut st = KERNEL_STATE.lock();
    let spawn_shell = |st: &mut crate::kernel::GlobalKernelState, m: &mut X86PageMapper, ep_v: Epoch| {
        st.coord
            .create_process_shell(
                CreateProcessShellSpec {
                    pid: pid_a,
                    epoch: ep_v,
                    domain: dom_h,
                    priority: Priority::DEFAULT,
                    caller: None,
                    initial_mutations: &[],
                },
                |_, _| Err(CapError::InvalidGrantSpec),
                m,
                phys_alloc,
            )
            .unwrap();
    };
    spawn_shell(&mut st, mapper, ep1);
    fill_native_manifest(manifest, pid_a, ep1, CODE_VA, img_ret.len() as u64, &[]);
    set_manifest_cspace_slots(manifest, &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0)]);
    let grants1 = ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, dom_h, dom_h, None, &muts).unwrap();
    let req1 = ConstructRequest {
        pid: pid_a, epoch: ep1, target_domain: dom_h, grant_domain: dom_h, manifest,
        budget: DEFAULT_BUDGET, image_bytes: &img_ret, install_mutations: &muts,
        allow_systemv_amd64: false, synth_va_base: base_a, synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&req1, None, (mapper, phys_alloc), |s, r| grants1.resolve(s, r)).unwrap();
    st.coord.activate_process(pid_a, ep1, target_ep, Priority::DEFAULT).unwrap();
    assert!(st.coord.dispatch_slot_on_core(pid_a.slot_index(), ep1, 0, 0).is_some());
    {
        let pm1 = st.coord.runtime().proc_mem(pid_a, ep1).unwrap();
        let ExecState::Stackless(meta1) = pm1.exec else { panic!("expected stackless"); };
        write_virt_bytes(mapper, &pm1.space.root, meta1.frame_va.as_usize() as u64, &canary.to_le_bytes()).unwrap();
    }
    assert_eq!(
        st.coord.runtime_mut().poll_park_atomic(pid_a, ep1, PollParkRequest { next_state: state_val, wait_ep_mask: 1u64 << 1, arena_bump_off: 0 }).unwrap(),
        PollParkOutcome::Parked
    );
    let mut captured = [0u8; CAPTURED_FRAME_HEADER_SIZE + 64];
    assert_eq!(st.coord.capture_process_frame(pid_a, ep1, mapper, &mut captured).unwrap(), CAPTURED_FRAME_HEADER_SIZE + 64);
    assert_eq!(destroy_coord_proc(&mut st.coord, pid_a, ep1, mapper, phys_alloc), ep2);

    spawn_shell(&mut st, mapper, ep2);
    fill_native_manifest(manifest, pid_a, ep2, CODE_VA, img_ret.len() as u64, &[]);
    set_manifest_cspace_slots(manifest, &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0)]);
    let grants2 = ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, dom_h, dom_h, None, &muts).unwrap();
    let req2 = ConstructRequest {
        pid: pid_a, epoch: ep2, target_domain: dom_h, grant_domain: dom_h, manifest,
        budget: DEFAULT_BUDGET, image_bytes: &img_ret, install_mutations: &muts,
        allow_systemv_amd64: false, synth_va_base: base_b, synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0, rehydrated_from_epoch: Some(ep1),
    };
    st.coord.construct_process_with_rehydration(&req2, (Some(&captured), None), (mapper, phys_alloc), |s, r| grants2.resolve(s, r)).unwrap();
    {
        let pm2 = st.coord.runtime().proc_mem(pid_a, ep2).unwrap();
        assert_eq!(pm2.heap_range.start, VirtAddr(base_b));
        let ExecState::Stackless(meta2) = pm2.exec else { panic!("expected stackless"); };
        assert_eq!(meta2.resume_state, state_val);
        let mut read_canary = [0u8; 8];
        read_virt_bytes(mapper, &pm2.space.root, meta2.frame_va.as_usize() as u64, &mut read_canary).unwrap();
        assert_eq!(u64::from_le_bytes(read_canary), canary);
    }
    assert_eq!(destroy_coord_proc(&mut st.coord, pid_a, ep2, mapper, phys_alloc), epc(*epoch_a + 2));
    *epoch_a += 2;
}

fn chaos_build_ipc_stubs() -> (R3Asm, R3Asm) {
    let mut sender_asm = R3Asm::new();
    sender_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointSend as u64, args: [1, CHAOS_INLINE_VA, 300, 0xA001, 0, 0], expect_rax: 300, expect_rdx: 0 });
    sender_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointSend as u64, args: [1, CHAOS_BULK_VA, 8192, 0xB002, 0, 0], expect_rax: 8192, expect_rdx: 0 });
    sender_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::ProcessExit as u64, args: [0; 6], expect_rax: 0, expect_rdx: 0 });
    sender_asm.emit_ud2();

    let mut recv_asm = R3Asm::new();
    recv_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointRecv as u64, args: [1, CHAOS_INLINE_VA, 512, 0, CHAOS_META_VA, 0], expect_rax: 300, expect_rdx: 0 });
    recv_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointRecv as u64, args: [1, CHAOS_BULK_VA, 8192, 0, CHAOS_META_VA + 64, 0], expect_rax: 8192, expect_rdx: 0 });
    recv_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointWait as u64, args: [1u64 << 1, u64::MAX, 0, 0, 0, 0], expect_rax: 0, expect_rdx: 0 });
    recv_asm.emit_ud2();
    (sender_asm, recv_asm)
}

#[test_case]
fn x86_m6_chaos_fault_injection_soak() {
    static CHAOS_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static CHAOS_TX_BULK: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);
    static CHAOS_RX_BULK: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);
    const CYCLES: u64 = 250;
    serial_print!("x86_m6_chaos_fault_injection_soak... ");

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut manifest = CHAOS_MANIFEST.lock();

    let dom_h = {
        let mut st = KERNEL_STATE.lock();
        st.single_core_only = true;
        let dh = ensure_domain(&mut st.coord, dom(80), DomainPolicy::SENTINEL_CORE_ROOT);
        st.coord.create_endpoint(ep(800), dh, Epoch::INITIAL).unwrap();
        dh
    };

    let img_pf_guard = stub_write_u64(0x0040_F008u64, 0x99);
    let img_pf_wx = stub_write_u64(CODE_VA, 0x55);
    let img_pf_null = stub_read_u64(0);
    let img_ud: [u8; 2] = [0x0F, 0x0B];
    #[rustfmt::skip]
    let img_de: [u8; 12] = [0x31, 0xD2, 0x31, 0xC9, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x48, 0xF7, 0xF1];
    #[rustfmt::skip]
    let img_nc_rsp: [u8; 18] = [0x48, 0xC7, 0xC4, 0xFF, 0xFF, 0xFF, 0xFF, 0x48, 0xC7, 0xC0, 0x04, 0x00, 0x00, 0x00, 0x0F, 0x05, 0x0F, 0x0B];
    let (sender_asm, recv_asm) = chaos_build_ipc_stubs();

    let mut tx_inline = [0u8; 300];
    for (i, b) in tx_inline.iter_mut().enumerate() {
        *b = u8::try_from((i * 29 + 7) & 0xFF).unwrap();
    }
    let mut tx_bulk = CHAOS_TX_BULK.lock();
    for (i, b) in tx_bulk.iter_mut().enumerate() {
        *b = u8::try_from(((i * 73 + 19) ^ (i >> 5)) & 0xFF).unwrap();
    }
    let mut rx_bulk = CHAOS_RX_BULK.lock();

    let mut rng: u64 = 0x5EED_C4A0_5000_0006;
    let mut next_rand = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let (mut epoch_a, mut epoch_b) = (1u64, 1u64);
    let (mut fault_cycles, mut ipc_cycles, mut rehydrate_cycles) = (0u64, 0u64, 0u64);
    let tsc_start = idt::read_tsc();

    for cycle in 0..CYCLES {
        let mode = (next_rand() % 8) as u8;
        match mode {
            0..=5 => {
                fault_cycles += 1;
                let (img, expected_kind): (&[u8], FaultKind) = match mode {
                    0 => (&img_pf_guard, FaultKind::PageFault),
                    1 => (&img_pf_wx, FaultKind::PageFault),
                    2 => (&img_pf_null, FaultKind::PageFault),
                    3 => (&img_ud, FaultKind::IllegalInstruction),
                    4 => (&img_de, FaultKind::IllegalInstruction),
                    _ => (&img_nc_rsp, FaultKind::CapabilityViolation),
                };
                chaos_run_fault_cycle(phys_alloc, &mut mapper, &mut manifest, &mut epoch_a, img, expected_kind);
            }
            6 => {
                ipc_cycles += 1;
                chaos_run_ipc_cycle(
                    phys_alloc, &mut mapper, &mut manifest, (&mut epoch_a, &mut epoch_b),
                    (sender_asm.as_slice(), recv_asm.as_slice()), (&tx_inline, &tx_bulk), &mut rx_bulk,
                );
            }
            _ => {
                rehydrate_cycles += 1;
                let base_a = 0x4000_0000usize + ((usize::try_from(next_rand()).unwrap() & 0x3F) << 16);
                let base_b = 0x4100_0000usize + ((usize::try_from(next_rand()).unwrap() & 0x3F) << 16);
                chaos_run_rehydrate_cycle(phys_alloc, &mut mapper, &mut manifest, dom_h, &mut epoch_a, cycle, (base_a, base_b));
            }
        }
        if (cycle + 1) % 25 == 0 {
            let st = KERNEL_STATE.lock();
            assert!(st.verify_invariants_smp().is_ok());
            assert_eq!(phys_alloc.free_frame_count(), free_before);
        }
    }

    let elapsed_tsc = idt::read_tsc().wrapping_sub(tsc_start);
    {
        let mut st = KERNEL_STATE.lock();
        let _ = close_ep_sync_count(&mut st.coord, ep(800), &mut mapper, phys_alloc).unwrap();
        assert!(st.verify_invariants_smp().is_ok());
    }
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] ({} chaos cycles: faults={}, ipc={}, aslr_rehydrate={}, avg={} cycles/restart, 0 leaks)",
        CYCLES, fault_cycles, ipc_cycles, rehydrate_cycles, elapsed_tsc / CYCLES,
    );
}

// ── M7 HTrace SMP Per-CPU Ring, Scope Confinement & Capability Revocation ──

const M7_PID_A: ProcessId = pid(701);
const M7_PID_B: ProcessId = pid(702);
const M7_PID_C: ProcessId = pid(703);
const M7_DOM_A: DomainId = dom(11);
const M7_DOM_B: DomainId = dom(22);

const M7_PER_BUCKET_EVENTS: usize = 8;
const M7_OVERFLOW_EVENTS_PER_CORE: usize = 1_200;

static M7_DRAIN_BUF: Mutex<[halos_trace::ProbeEvent; crate::arch::acpi::MAX_CPUS * 64]> =
    Mutex::new([const {
        halos_trace::ProbeEvent {
            timestamp_tsc: 0,
            pid: 0,
            domain: 0,
            probe_id: 0,
            provider: 0,
            cpu_id: 0,
            flags: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
        }
    }; crate::arch::acpi::MAX_CPUS * 64]);

fn m7_parallel_probe_worker(core_id: usize) {
    use halos_trace::{ProbeEvent, ProbeProvider, probe_id};

    assert_eq!(crate::arch::core_id(), core_id);
    for i in 0..M7_PER_BUCKET_EVENTS {
        let seq = ((core_id as u64) << 16) | (i as u64);
        crate::kernel::htrace::emit_probe(ProbeEvent::new(
            ProbeProvider::SYSCALL,
            probe_id::SYSCALL_EXIT,
            M7_PID_A,
            M7_DOM_A,
            [seq, 100 + i as u64, 1u64 << (i % 6), core_id as u64],
        ));
        crate::kernel::htrace::emit_probe(ProbeEvent::new(
            ProbeProvider::IPC,
            probe_id::IPC_SEND,
            M7_PID_B,
            M7_DOM_B,
            [seq, 200 + i as u64, 1u64 << (i % 6), core_id as u64],
        ));
        crate::kernel::htrace::emit_probe(ProbeEvent::new(
            ProbeProvider::USDT,
            probe_id::USDT_USER,
            M7_PID_C,
            M7_DOM_B,
            [seq, 300 + i as u64, 1u64 << (i % 6), core_id as u64],
        ));
    }
}

fn m7_overflow_probe_worker(core_id: usize) {
    use halos_trace::{ProbeEvent, ProbeProvider, probe_id};

    for i in 0..M7_OVERFLOW_EVENTS_PER_CORE {
        crate::kernel::htrace::emit_probe(ProbeEvent::new(
            ProbeProvider::SYSCALL,
            probe_id::SYSCALL_EXIT,
            M7_PID_B,
            M7_DOM_B,
            [i as u64, core_id as u64, 0, 0],
        ));
    }
}

fn m7_drain_all_test(
    h: halos_cap::TraceSessionHandle,
    buf: &mut [halos_trace::ProbeEvent],
    mut visit: impl FnMut(&halos_trace::ProbeEvent),
) -> (usize, u64) {
    let mut total_read = 0usize;
    let mut total_missed = 0u64;
    loop {
        let (n, m) = crate::kernel::htrace::drain_session_events_for_test(h, buf).unwrap();
        total_read += n;
        total_missed += m;
        for evt in &buf[..n] {
            visit(evt);
        }
        if n == 0 && m == 0 {
            break;
        }
    }
    (total_read, total_missed)
}

fn m7_verify_smp_overflow_and_reclaim(
    sessions: [halos_cap::TraceSessionHandle; 3],
    drain_buf: &mut [halos_trace::ProbeEvent],
    slots_per_cpu: usize,
    online: usize,
    phys_alloc: &'static FrameAllocator,
) -> u64 {
    use crate::kernel::htrace;
    use crate::kernel::io_caps::DeferredDomainCredits;
    use halos_trace::ProbeProvider;
    let [h_sys, h_pid_a, h_dom_b] = sessions;
    crate::arch::smp::run_on_all_aps(m7_overflow_probe_worker);

    let (sys_ov_read, sys_ov_missed) = m7_drain_all_test(h_sys, drain_buf, |_| {});
    assert_eq!(sys_ov_read, slots_per_cpu * online);
    assert_eq!(
        sys_ov_missed,
        ((M7_OVERFLOW_EVENTS_PER_CORE - slots_per_cpu) * online) as u64
    );

    let (pid_ov_read, pid_ov_missed) = m7_drain_all_test(h_pid_a, drain_buf, |_| {});
    assert_eq!((pid_ov_read, pid_ov_missed), (0, 0));

    let mut detached_mask = 0u16;
    for h in [h_sys, h_pid_a, h_dom_b] {
        if let Some(idx) = htrace::detach_session(h) {
            detached_mask |= 1u16 << idx;
        }
    }
    let mut credits = DeferredDomainCredits::empty();
    htrace::reclaim_detached_sessions_outside_lock(detached_mask, phys_alloc, &mut credits);
    assert_eq!(htrace::active_session_count(), 0);
    assert_eq!(htrace::enabled_mask(), ProbeProvider::NONE);
    sys_ov_missed
}

#[test_case]
fn x86_m7_htrace_per_cpu_ring_smp_and_scope_confinement() {
    use crate::kernel::htrace::{self, ResolvedNotifyUpdate};
    use halos_trace::{AggKey, AggregationTableV2, ProbeEvent, ProbeProvider, probe_id};
    static M7_AGG_V2: Mutex<AggregationTableV2> = Mutex::new(AggregationTableV2::new());

    serial_print!("x86_m7_htrace_per_cpu_ring_smp_and_scope_confinement... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let online = crate::arch::smp::online_cpu_count();
    assert!(online >= 1);
    assert_eq!(htrace::enabled_mask(), ProbeProvider::NONE);

    let (dom_h_sys, dom_h_a, dom_h_b) = {
        let mut st = KERNEL_STATE.lock();
        let hs = st.coord.create_root_domain(dom(700), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        let ha = st.coord.create_child_domain(hs, M7_DOM_A, DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        let hb = st.coord.create_child_domain(hs, M7_DOM_B, DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        (hs, ha, hb)
    };
    let (h_sys, pages_sys, _) = htrace::create_session(TraceScope::System, dom(700), dom_h_sys, 16, false, phys_alloc).unwrap();
    let (h_pid_a, _, _) = htrace::create_session(TraceScope::Process(M7_PID_A), M7_DOM_A, dom_h_a, 16, false, phys_alloc).unwrap();
    let (h_dom_b, _, _) = htrace::create_session(TraceScope::Domain(M7_DOM_B), M7_DOM_B, dom_h_b, 16, false, phys_alloc).unwrap();
    let slots_per_cpu = (pages_sys as usize) * htrace::SLOTS_PER_TRACE_PAGE;
    assert_eq!(slots_per_cpu, 1024);

    htrace::emit_probe(ProbeEvent::new(ProbeProvider::SYSCALL, probe_id::SYSCALL_EXIT, M7_PID_A, M7_DOM_A, [1, 2, 3, 4]));
    let mut drain_buf = M7_DRAIN_BUF.lock();
    assert_eq!(htrace::drain_session_events_for_test(h_sys, &mut *drain_buf).unwrap(), (0, 0));

    let active_mask = ProbeProvider::SYSCALL.union(ProbeProvider::IPC).union(ProbeProvider::USDT);
    for h in [h_sys, h_pid_a, h_dom_b] {
        htrace::commit_session_config(h, Some(active_mask), ResolvedNotifyUpdate::Keep).unwrap();
    }
    crate::arch::smp::run_on_all_aps(m7_parallel_probe_worker);

    let expected_total = 3 * M7_PER_BUCKET_EVENTS * online;
    let mut per_core_counts = [0usize; crate::arch::acpi::MAX_CPUS];
    let mut agg = M7_AGG_V2.lock();
    agg.reset();

    let (sys_read, sys_missed) = m7_drain_all_test(h_sys, &mut *drain_buf, |evt| {
        let c = evt.cpu_id as usize;
        assert!(c < online && evt.timestamp_tsc != 0);
        per_core_counts[c] += 1;
        assert!(agg.record_quantize(0, AggKey::new(u64::from(evt.probe_id), 0), evt.arg2));
    });
    assert_eq!((sys_missed, sys_read), (0, expected_total));
    for &cnt in per_core_counts.iter().take(online) {
        assert_eq!(cnt, 3 * M7_PER_BUCKET_EVENTS);
    }
    assert_eq!(agg.len(), 3);
    assert_eq!(
        agg.get(0, AggKey::new(u64::from(probe_id::SYSCALL_EXIT), 0)).unwrap().count,
        (M7_PER_BUCKET_EVENTS * online) as u64
    );

    let (pid_a_read, pid_a_missed) = m7_drain_all_test(h_pid_a, &mut *drain_buf, |evt| {
        assert_eq!((evt.pid, evt.domain), (M7_PID_A.get(), M7_DOM_A.get()));
    });
    assert_eq!((pid_a_missed, pid_a_read), (0, M7_PER_BUCKET_EVENTS * online));

    let (dom_b_read, dom_b_missed) = m7_drain_all_test(h_dom_b, &mut *drain_buf, |evt| {
        assert_eq!(evt.domain, M7_DOM_B.get());
        assert_ne!(evt.pid, M7_PID_A.get());
    });
    assert_eq!((dom_b_missed, dom_b_read), (0, 2 * M7_PER_BUCKET_EVENTS * online));

    let sys_ov_missed = m7_verify_smp_overflow_and_reclaim(
        [h_sys, h_pid_a, h_dom_b],
        &mut *drain_buf,
        slots_per_cpu,
        online,
        phys_alloc,
    );
    drop(agg);
    drop(drain_buf);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);

    serial_println!(
        "[ok] (online={} CPUs, sys={}, pid_a={}, dom_b={}, overflow_missed={}, 0 leaks)",
        online, sys_read, pid_a_read, dom_b_read, sys_ov_missed,
    );
}

const M7_CAP_BUF_VA: u64 = 0x0000_0000_0050_0000;
const M7_CAP_STATUS_VA: u64 = M7_CAP_BUF_VA + 2048;
const M7_CAP_MISSED_VA: u64 = M7_CAP_BUF_VA + 2112;
const M7_CAP_TRACE_WIRE_VA: u64 = M7_CAP_BUF_VA + 2200;
const M7_CAP_CMD_WIRE_VA: u64 = M7_CAP_BUF_VA + 2500;
const M7_CAP_UNMAPPED_VA: u64 = 0x0000_0000_0099_0000;

fn m7_cap_run_core_rebind(io_mapper: &mut X86PageMapper, cmd: &RebindCapabilitiesCmd) -> SyscallStatus {
    let mut wire = [0u8; 256];
    let len = cmd.encode_to_slice(&mut wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(1), Epoch::INITIAL).unwrap();
        write_virt_bytes(io_mapper, &pm.space.root, M7_CAP_CMD_WIRE_VA, &wire[..len]).unwrap();
    }
    let mut f = make_frame(OpSelector::RebindCapabilities, [2, M7_CAP_CMD_WIRE_VA, len as u64, 0, 0, 0]);
    test_dispatch_syscall(pid(1), Epoch::INITIAL, &mut f);
    SyscallStatus::from_u64(f.ret_status).unwrap()
}

fn m7_cap_emit_usdt(io_mapper: &mut X86PageMapper, caller_pid: ProcessId, event_id: u32, args: &[u64; 4]) {
    let mut wire = [0u8; 64];
    let len = TraceRecord::new(event_id, TraceLevel::Info, 0, args).encode_to_slice(&mut wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(caller_pid, Epoch::INITIAL).unwrap();
        write_virt_bytes(io_mapper, &pm.space.root, M7_CAP_TRACE_WIRE_VA, &wire[..len]).unwrap();
    }
    let mut f = make_frame(OpSelector::Trace, [M7_CAP_TRACE_WIRE_VA, len as u64, 0, 0, 0, 0]);
    test_dispatch_syscall(caller_pid, Epoch::INITIAL, &mut f);
    assert_eq!(f.ret_status, SyscallStatus::Ok as u64);
}

fn m7_cap_install_and_configure(io_mapper: &mut X86PageMapper, sessions_before: usize) {
    use crate::kernel::htrace;
    use halos_trace::{ProbeProvider, TraceSessionStatus};
    let (pid_worker, pid_tracer, e1) = (pid(2), pid(3), Epoch::INITIAL);
    let (worker_proc_slot, worker_dom_slot, tracer_sys_slot) = (CapSlot(3), CapSlot(4), CapSlot(3));
    {
        let mut cmd = RebindCapabilitiesCmd::new(pid_worker, e1);
        cmd.push_mutation(SlotMutation {
            target_slot: worker_proc_slot,
            op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                scope: TraceScope::Process(pid_worker), rights: TraceClass::ALL, ring_pages_per_cpu: 16, exclude_owner_domain: false,
            }),
        }).unwrap();
        cmd.push_mutation(SlotMutation {
            target_slot: worker_dom_slot,
            op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                scope: TraceScope::Domain(dom(20)), rights: TraceClass::READ_RING, ring_pages_per_cpu: 16, exclude_owner_domain: false,
            }),
        }).unwrap();
        assert_eq!(m7_cap_run_core_rebind(io_mapper, &cmd), SyscallStatus::Ok);
    }
    {
        let mut cmd = RebindCapabilitiesCmd::new(pid_tracer, e1);
        cmd.push_mutation(SlotMutation {
            target_slot: tracer_sys_slot,
            op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                scope: TraceScope::System, rights: TraceClass::ALL, ring_pages_per_cpu: 16, exclude_owner_domain: false,
            }),
        }).unwrap();
        assert_eq!(m7_cap_run_core_rebind(io_mapper, &cmd), SyscallStatus::Ok);
    }
    assert_eq!(htrace::active_session_count(), sessions_before + 3);

    let mut f_ro = make_frame(OpSelector::CapInvoke, [u64::from(worker_dom_slot.0), cap_invoke::TRACE_SESSION_CONFIGURE, u64::from(ProbeProvider::ALL.bits()), 0, 0, 0]);
    test_dispatch_syscall(pid_worker, e1, &mut f_ro);
    assert_eq!(f_ro.ret_status, SyscallStatus::PermissionDenied as u64);
    assert_eq!(htrace::enabled_mask(), ProbeProvider::NONE);

    let mut f_proc_cfg = make_frame(OpSelector::CapInvoke, [u64::from(worker_proc_slot.0), cap_invoke::TRACE_SESSION_CONFIGURE, u64::from(ProbeProvider::USDT.bits()), 0, 0, 0]);
    test_dispatch_syscall(pid_worker, e1, &mut f_proc_cfg);
    assert_eq!(f_proc_cfg.ret_status, SyscallStatus::Ok as u64);
    assert_eq!(f_proc_cfg.ret_val, u64::from(ProbeProvider::USDT.bits()));
    assert_eq!(htrace::enabled_mask(), ProbeProvider::USDT);

    let mut f_cfg_fault = make_frame(OpSelector::CapInvoke, [u64::from(tracer_sys_slot.0), cap_invoke::TRACE_SESSION_CONFIGURE, u64::from(ProbeProvider::ALL.bits()), M7_CAP_UNMAPPED_VA, cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE as u64, 0]);
    test_dispatch_syscall(pid_tracer, e1, &mut f_cfg_fault);
    assert_eq!(f_cfg_fault.ret_status, SyscallStatus::InvalidArgument as u64);
    assert_eq!(htrace::enabled_mask(), ProbeProvider::USDT);

    let mask_want = ProbeProvider::USDT.union(ProbeProvider::CAP).union(ProbeProvider::FAULT);
    let mut f_cfg = make_frame(OpSelector::CapInvoke, [u64::from(tracer_sys_slot.0), cap_invoke::TRACE_SESSION_CONFIGURE, u64::from(mask_want.bits()), M7_CAP_STATUS_VA, cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE as u64, 0]);
    test_dispatch_syscall(pid_tracer, e1, &mut f_cfg);
    assert_eq!(f_cfg.ret_status, SyscallStatus::Ok as u64);
    assert_eq!(f_cfg.ret_val, u64::from(mask_want.bits()));

    let mut st_bytes = [0u8; cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE];
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid_tracer, e1).unwrap();
        read_virt_bytes(io_mapper, &pm.space.root, M7_CAP_STATUS_VA, &mut st_bytes).unwrap();
    }
    let st_dec = TraceSessionStatus::decode_bytes(&st_bytes).expect("valid 40-byte TraceSessionStatus");
    assert_eq!(st_dec.session_provider_mask, mask_want.bits());
    assert_eq!(st_dec.ring_slots_per_cpu, (16 * htrace::SLOTS_PER_TRACE_PAGE) as u64);
}

fn m7_cap_verify_drain_and_revoke(io_mapper: &mut X86PageMapper, sessions_before: usize) {
    use crate::kernel::htrace;
    use halos_trace::{PROBE_EVENT_WIRE_SIZE, ProbeEvent, probe_id};
    let (pid_worker, pid_tracer, e1) = (pid(2), pid(3), Epoch::INITIAL);
    let (worker_proc_slot, tracer_sys_slot) = (CapSlot(3), CapSlot(3));

    m7_cap_emit_usdt(io_mapper, pid_worker, 0x7001, &[0xAAAA, 0xBBBB, 0xCCCC, 0]);
    m7_cap_emit_usdt(io_mapper, pid_tracer, 0x7002, &[0xDDDD, 0xEEEE, 0xFFFF, 0]);

    let mut f_bad_m = make_frame(OpSelector::CapInvoke, [u64::from(worker_proc_slot.0), cap_invoke::TRACE_SESSION_DRAIN, M7_CAP_BUF_VA, (16 * PROBE_EVENT_WIRE_SIZE) as u64, 16, M7_CAP_UNMAPPED_VA]);
    test_dispatch_syscall(pid_worker, e1, &mut f_bad_m);
    assert_eq!(f_bad_m.ret_status, SyscallStatus::InvalidArgument as u64);

    let mut f_drain_w = make_frame(OpSelector::CapInvoke, [u64::from(worker_proc_slot.0), cap_invoke::TRACE_SESSION_DRAIN, M7_CAP_BUF_VA, (16 * PROBE_EVENT_WIRE_SIZE) as u64, 16, M7_CAP_MISSED_VA]);
    test_dispatch_syscall(pid_worker, e1, &mut f_drain_w);
    assert_eq!(f_drain_w.ret_status, SyscallStatus::Ok as u64);
    let (w_count, _) = cap_invoke::unpack_trace_drain_rax(f_drain_w.ret_val);
    assert!(w_count >= 1);
    let mut found_w = false;
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid_worker, e1).unwrap();
        for i in 0..(w_count as usize) {
            let mut raw = [0u8; PROBE_EVENT_WIRE_SIZE];
            read_virt_bytes(io_mapper, &pm.space.root, M7_CAP_BUF_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut raw).unwrap();
            let evt = ProbeEvent::decode_bytes(&raw).unwrap();
            assert_eq!(evt.pid, pid_worker.get());
            if evt.probe_id == probe_id::USDT_USER && evt.arg0 == 0x7001 { found_w = true; }
        }
    }
    assert!(found_w);

    let mut f_drain_t = make_frame(OpSelector::CapInvoke, [u64::from(tracer_sys_slot.0), cap_invoke::TRACE_SESSION_DRAIN, M7_CAP_BUF_VA, (32 * PROBE_EVENT_WIRE_SIZE) as u64, 32, M7_CAP_MISSED_VA]);
    test_dispatch_syscall(pid_tracer, e1, &mut f_drain_t);
    assert_eq!(f_drain_t.ret_status, SyscallStatus::Ok as u64);
    let (t_count, _) = cap_invoke::unpack_trace_drain_rax(f_drain_t.ret_val);
    let (mut saw_w, mut saw_t) = (false, false);
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid_tracer, e1).unwrap();
        for i in 0..(t_count as usize) {
            let mut raw = [0u8; PROBE_EVENT_WIRE_SIZE];
            read_virt_bytes(io_mapper, &pm.space.root, M7_CAP_BUF_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut raw).unwrap();
            let evt = ProbeEvent::decode_bytes(&raw).unwrap();
            if evt.probe_id == probe_id::USDT_USER && evt.arg0 == 0x7001 { saw_w = true; }
            if evt.probe_id == probe_id::USDT_USER && evt.arg0 == 0x7002 { saw_t = true; }
        }
    }
    assert!(saw_w && saw_t);

    {
        let mut cmd = RebindCapabilitiesCmd::new(pid_tracer, e1);
        cmd.push_mutation(SlotMutation { target_slot: tracer_sys_slot, op: SlotOp::Revoke }).unwrap();
        assert_eq!(m7_cap_run_core_rebind(io_mapper, &cmd), SyscallStatus::Ok);
    }
    assert_eq!(htrace::active_session_count(), sessions_before + 2);
    let mut f_rev = make_frame(OpSelector::CapInvoke, [u64::from(tracer_sys_slot.0), cap_invoke::TRACE_SESSION_CONFIGURE, 0, 0, 0, 0]);
    test_dispatch_syscall(pid_tracer, e1, &mut f_rev);
    assert_eq!(f_rev.ret_status, SyscallStatus::InvalidCapability as u64);

    m7_cap_emit_usdt(io_mapper, pid_worker, 0x7099, &[0xDEAD, 0, 0, 0]);
    {
        let mut cmd = RebindCapabilitiesCmd::new(pid_tracer, e1);
        cmd.push_mutation(SlotMutation {
            target_slot: tracer_sys_slot,
            op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                scope: TraceScope::System, rights: TraceClass::ALL, ring_pages_per_cpu: 16, exclude_owner_domain: false,
            }),
        }).unwrap();
        assert_eq!(m7_cap_run_core_rebind(io_mapper, &cmd), SyscallStatus::Ok);
    }
    let mut f_remaining = make_frame(OpSelector::CapInvoke, [u64::from(tracer_sys_slot.0), cap_invoke::TRACE_SESSION_DRAIN, M7_CAP_BUF_VA, (16 * PROBE_EVENT_WIRE_SIZE) as u64, 16, M7_CAP_MISSED_VA]);
    test_dispatch_syscall(pid_tracer, e1, &mut f_remaining);
    let (rem_cnt, _) = cap_invoke::unpack_trace_drain_rax(f_remaining.ret_val);
    let st = KERNEL_STATE.lock();
    let pm = st.coord.runtime().proc_mem(pid_tracer, e1).unwrap();
    for i in 0..(rem_cnt as usize) {
        let mut raw = [0u8; PROBE_EVENT_WIRE_SIZE];
        read_virt_bytes(io_mapper, &pm.space.root, M7_CAP_BUF_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut raw).unwrap();
        assert_ne!(ProbeEvent::decode_bytes(&raw).unwrap().arg0, 0x7099);
    }
}

#[test_case]
fn x86_m7_htrace_cap_revocation_and_wx_intact() {
    use crate::arch::security;
    use crate::kernel::htrace;
    use halos_trace::ProbeProvider;
    static M7_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    serial_print!("x86_m7_htrace_cap_revocation_and_wx_intact... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let cr4_before = security::read_cr4_raw();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut io_mapper = X86PageMapper::new(phys_alloc, 0);
    let mut manifest = M7_MANIFEST.lock();

    let (pid_core, pid_worker, pid_tracer) = (pid(1), pid(2), pid(3));
    let (dom_core, dom_worker, dom_tracer) = (dom(10), dom(20), dom(30));
    let (ep_core, ep_worker, ep_tracer) = (ep(701), ep(702), ep(703));
    let (e1, e2) = (Epoch::INITIAL, epc(2));
    let nop_img: [u8; 4] = [0x90, 0x90, 0x0F, 0x0B];

    {
        let mut st = KERNEL_STATE.lock();
        st.single_core_only = true;
        let dom_core_h = ensure_domain(&mut st.coord, dom_core, DomainPolicy::SENTINEL_CORE_ROOT);
        let dom_worker_h = ensure_domain(&mut st.coord, dom_worker, DomainPolicy::SENTINEL_CORE_ROOT);
        let dom_tracer_h = ensure_domain(&mut st.coord, dom_tracer, DomainPolicy::SENTINEL_CORE_ROOT);
        st.coord.create_endpoint(ep_core, dom_core_h, e1).unwrap();
        st.coord.create_endpoint(ep_worker, dom_worker_h, e1).unwrap();
        st.coord.create_endpoint(ep_tracer, dom_tracer_h, e1).unwrap();
        for (p, d, e) in [(pid_core, dom_core, ep_core), (pid_worker, dom_worker, ep_worker), (pid_tracer, dom_tracer, ep_tracer)] {
            let _ = spawn_coord_worker(
                &mut st.coord, &mut mapper, phys_alloc, &mut manifest,
                &WorkerSpec { pid: p, epoch: e1, domain: d, ep: e, priority: Priority::DEFAULT, image: &nop_img, rw_pages: &[M7_CAP_BUF_VA], create_ep: false },
            );
            let _ = enqueue_runnable_under_lock(&mut st, p.slot_index(), e1, Priority::DEFAULT);
        }
        rebind_slots_checked(
            &mut st.coord, None, pid_core, e1, dom_core_h, dom_core_h,
            &[SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: dom_core, rights: CapClass::SENTINEL_CORE }) }],
        );
    }

    let sessions_before = htrace::active_session_count();
    assert_eq!(htrace::enabled_mask(), ProbeProvider::NONE);
    m7_cap_install_and_configure(&mut io_mapper, sessions_before);
    m7_cap_verify_drain_and_revoke(&mut io_mapper, sessions_before);

    {
        let mut st = KERNEL_STATE.lock();
        assert_eq!(destroy_global_proc(&mut st, pid_worker, e1, &mut mapper, phys_alloc), e2);
        assert_eq!(destroy_global_proc(&mut st, pid_tracer, e1, &mut mapper, phys_alloc), e2);
        assert_eq!(destroy_global_proc(&mut st, pid_core, e1, &mut mapper, phys_alloc), e2);
        let _ = close_ep_sync_count(&mut st.coord, ep_core, &mut mapper, phys_alloc).unwrap();
        let _ = close_ep_sync_count(&mut st.coord, ep_worker, &mut mapper, phys_alloc).unwrap();
        let _ = close_ep_sync_count(&mut st.coord, ep_tracer, &mut mapper, phys_alloc).unwrap();
        assert!(st.verify_invariants_smp().is_ok());
    }

    assert_eq!(htrace::enabled_mask(), ProbeProvider::NONE);
    assert_eq!(htrace::active_session_count(), sessions_before);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(security::read_cr4_raw(), cr4_before);
    let (_, text_flags) = lookup_kernel_pte(kernel_text_start_va()).expect(".text mapped");
    assert!(text_flags.contains(PageTableFlags::PRESENT) && !text_flags.contains(PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE | PageTableFlags::USER_ACCESSIBLE));
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (TraceSession 40B QA-009 + proc-scope denied + atomic revoke + reclaimer cleanup + W^X intact + 0 leaks)");
}

// ═══════════════════════════════════════════════════════════════════════════════
// HALOS v0.6-M1 MANDATORY BARE-METAL EXIT GATE TESTS
// ═══════════════════════════════════════════════════════════════════════════════

fn build_single_entry_test_bundle(buf: &mut [u8; 256], name: &str, payload: &[u8]) -> usize {
    let data_start = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
    let total_len = data_start + payload.len();
    let mut hdr = BundleHeader {
        magic: BUNDLE_MAGIC,
        version: BUNDLE_VERSION,
        entry_count: 1,
        total_size: total_len as u64,
        bundle_blake3: [0u8; 32],
    };
    let e = BundleEntry {
        name: encode_name(name).unwrap(),
        kind: BundleKind::ElfImage,
        offset: data_start as u64,
        len: payload.len() as u64,
        entry_blake3: halos_hash::hash(payload),
    };
    write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
    write_entry(&mut buf[BUNDLE_HEADER_SIZE..data_start], &e).unwrap();
    buf[data_start..total_len].copy_from_slice(payload);
    let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
    h.update(&buf[0..24]);
    h.update(&buf[BUNDLE_HEADER_SIZE..total_len]);
    hdr.bundle_blake3 = h.finalize();
    write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
    total_len
}

#[inline(never)]
fn m1_expect_construct_err(
    dom_h: DomainHandle,
    manifest: &ManifestBuf,
    image: &[u8],
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    domains: &mut DomainTable,
    expected: MemError,
) {
    let mut cspace = CSpace::new();
    let mut reclaimer = TestNoopReclaimer;
    let req = ConstructRequest {
        pid: pid(1),
        epoch: Epoch::INITIAL,
        target_domain: dom_h,
        grant_domain: dom_h,
        manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: image,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let mut services = ConstructServices {
        mapper,
        frame_alloc: phys_alloc,
        domains,
        reclaimer: &mut reclaimer,
    };
    assert_eq!(
        construct_address_space(&req, &mut services, &mut cspace, None, |_, _| Err(CapError::InvalidGrantSpec)).err(),
        Some(expected)
    );
}

fn m1_verify_relro_reloc_and_readonly(
    dom_h: DomainHandle,
    manifest: &mut ManifestBuf,
    image: &[u8],
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    domains: &mut DomainTable,
) {
    let mut reclaimer = TestNoopReclaimer;
    *manifest = ManifestBuf::new(pid(1), Epoch::INITIAL, ProgramAbi::halos_native_stackless(64, 0, TEST_SCHEMA_HASH), CODE_VA);
    set_manifest_cspace_slots(manifest, &[]);
    manifest.load_bias = 0x0010_0000;
    manifest.push_segment(Segment { virt_addr: CODE_VA, file_size: 16, mem_size: FRAME_SIZE as u64, source_offset: 0, perms: SegmentPerms::ReadExecute }).unwrap();
    manifest.push_segment(Segment { virt_addr: DATA_VA, file_size: 16, mem_size: FRAME_SIZE as u64, source_offset: 0, perms: SegmentPerms::RelRo }).unwrap();
    manifest.push_relocation(Relocation { at_virt_addr: DATA_VA + 8, kind: RelocationKind::Relative64, addend: 0x2000 }).unwrap();
    let mut cspace = CSpace::new();
    let req = ConstructRequest {
        pid: pid(1), epoch: Epoch::INITIAL, target_domain: dom_h, grant_domain: dom_h,
        manifest, budget: DEFAULT_BUDGET, image_bytes: image, install_mutations: &[],
        allow_systemv_amd64: false, synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0, rehydrated_from_epoch: None,
    };
    let pm = {
        let mut services = ConstructServices { mapper, frame_alloc: phys_alloc, domains, reclaimer: &mut reclaimer };
        construct_address_space(&req, &mut services, &mut cspace, None, |_, _| Err(CapError::InvalidGrantSpec))
            .expect("RelRo segment must relocate via PHYS_MAP_BASE and map final ReadOnly")
    };
    let biased_relro_va = DATA_VA + manifest.load_bias;
    let (_, prot) = mapper.lookup_published(&pm.space.root, VirtAddr(usize::try_from(biased_relro_va).unwrap())).expect("RelRo page mapped");
    assert_eq!(prot, Protection::ReadOnly, "RelRo MUST be mapped final ReadOnly");
    let mut reloc_bytes = [0u8; 8];
    read_virt_bytes(mapper, &pm.space.root, biased_relro_va + 8, &mut reloc_bytes).unwrap();
    assert_eq!(u64::from_le_bytes(reloc_bytes), manifest.load_bias + 0x2000);
    assert!(matches!(
        pm.validate_user_write(mapper, VirtAddr(usize::try_from(biased_relro_va).unwrap()), 8),
        Err(MemError::WriteToNonWritablePage(_))
    ));
    reclaim_published_memory(pm, mapper, phys_alloc, domains);
}

#[test_case]
fn x86_v06_m1_text_reloc_wx_and_pt_tls_rejection() {
    static M1_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M1_DOMAINS: Mutex<DomainTable> = Mutex::new(DomainTable::new());
    serial_print!("x86_v06_m1_text_reloc_wx_and_pt_tls_rejection... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut domains = M1_DOMAINS.lock();
    let dom_h = domains.create_root(dom(901), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let mut manifest = M1_MANIFEST.lock();
    let mut image = [0u8; 64];
    image[0..2].copy_from_slice(&[0x0F, 0x0B]);

    // 1. Protection::None rejected
    {
        let mut root = mapper.create_staging_root().unwrap();
        let f = phys_alloc.alloc_frame(FrameState::UserRam).unwrap();
        assert_eq!(
            mapper.map_staging_page(&mut root, VirtAddr(usize::try_from(CODE_VA).unwrap()), f.id(), Protection::None, CacheMode::WriteBack),
            Err(MemError::InvalidProtection)
        );
        phys_alloc.free_frame(f, FrameState::UserRam);
        mapper.destroy_staging_root(root);
        assert_eq!(phys_alloc.free_frame_count(), free_before);
    }

    let reset_base = |m: &mut ManifestBuf| {
        *m = ManifestBuf::new(pid(1), Epoch::INITIAL, ProgramAbi::halos_native_stackless(64, 0, TEST_SCHEMA_HASH), CODE_VA);
        set_manifest_cspace_slots(m, &[]);
        m.push_segment(Segment { virt_addr: CODE_VA, file_size: 16, mem_size: FRAME_SIZE as u64, source_offset: 0, perms: SegmentPerms::ReadExecute }).unwrap();
    };

    // 2. Relocation targeting .text rejected
    reset_base(&mut manifest);
    manifest.push_relocation(Relocation { at_virt_addr: CODE_VA + 8, kind: RelocationKind::Relative64, addend: 0x1234 }).unwrap();
    m1_expect_construct_err(dom_h, &manifest, &image, &mut mapper, phys_alloc, &mut domains, MemError::TextRelocationForbidden { index: 0 });
    assert_eq!(phys_alloc.free_frame_count(), free_before);

    // 3. Relocation targeting .rodata rejected
    reset_base(&mut manifest);
    manifest.push_segment(Segment { virt_addr: DATA_VA, file_size: 16, mem_size: FRAME_SIZE as u64, source_offset: 0, perms: SegmentPerms::ReadOnly }).unwrap();
    manifest.push_relocation(Relocation { at_virt_addr: DATA_VA, kind: RelocationKind::Absolute64, addend: 0xDEAD_BEEF }).unwrap();
    m1_expect_construct_err(dom_h, &manifest, &image, &mut mapper, phys_alloc, &mut domains, MemError::TextRelocationForbidden { index: 0 });
    assert_eq!(phys_alloc.free_frame_count(), free_before);

    // 4. PT_TLS on stackless rejected
    reset_base(&mut manifest);
    manifest.tls = Some(TlsTemplate { source_offset: 0, file_size: 16, mem_size: 32, align: 16 });
    m1_expect_construct_err(dom_h, &manifest, &image, &mut mapper, phys_alloc, &mut domains, MemError::TlsForbiddenInStackless);
    assert_eq!(phys_alloc.free_frame_count(), free_before);

    // 5. RelRo relocated in PHYS_MAP_BASE -> final ReadOnly
    m1_verify_relro_reloc_and_readonly(dom_h, &mut manifest, &image, &mut mapper, phys_alloc, &mut domains);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (NO-TEXT-RELOC-EVER + RelRo PHYS_MAP_BASE->RO + Protection::None + PT_TLS rejected + 0 leaks)");
}

fn m1_lease_assert_berth_ceilings(
    st: &mut crate::kernel::GlobalKernelState,
    registry: &'static BootModuleRegistry,
    phys_alloc: &'static FrameAllocator,
    core_dom_h: DomainHandle,
    berth_dom_h: DomainHandle,
) {
    let mut reclaimer = TestNoopReclaimer;
    let trace_sessions_before = crate::kernel::htrace::active_session_count();
    for forbidden_spec in [
        CapGrantSpec::MintSupervisor { target_domain: dom(911), rights: CapClass::CONSTRUCT },
        CapGrantSpec::MintDeviceIo { bdf: PciBdf::new(0, 0, 4, 0).unwrap(), iommu_domain: dom(911), rights: IoClass::MMIO },
        CapGrantSpec::MintTraceSession { scope: TraceScope::System, rights: TraceClass::READ_RING, ring_pages_per_cpu: 16, exclude_owner_domain: false },
    ] {
        let muts = [SlotMutation { target_slot: CapSlot(4), op: SlotOp::Replace(forbidden_spec) }];
        let res = match forbidden_spec {
            CapGrantSpec::MintSupervisor { rights, .. } => st.coord.runtime_mut().rebind_capabilities(
                pid(11), Epoch::INITIAL, None, &muts,
                |_, _| Ok(CSpaceSlotEntry::new(core_dom_h, KernelCap::Authority { scope: halos_cap::AuthorityScope::Domain(berth_dom_h), rights })),
                &mut reclaimer,
            ),
            CapGrantSpec::MintDeviceIo { bdf, iommu_domain, rights } => st.coord.runtime_mut().rebind_capabilities(
                pid(11), Epoch::INITIAL, None, &muts,
                |_, _| Ok(CSpaceSlotEntry::new(core_dom_h, KernelCap::DeviceIo { grant: halos_cap::OwnedDeviceGrant::mint(bdf, iommu_domain, crate::kernel::pcb::alloc_io_grant_epoch()), rights })),
                &mut reclaimer,
            ),
            CapGrantSpec::MintTraceSession { .. } => match ResolvedGrantTable::prepare(st.coord.runtime_mut(), Some(registry), core_dom_h, berth_dom_h, None, &muts) {
                Err(e) => Err(halos_ipc::IpcError::Cap(e)),
                Ok(resolved) => {
                    let mut deferred_io = crate::kernel::io_caps::DeferredIoReclaim::EMPTY;
                    let r = {
                        let reset_log = crate::kernel::pcb::ResetOutcomeLog::new(&mut deferred_io);
                        let (rt, io, vfs) = st.coord.split_mut();
                        let mut cap = crate::kernel::pcb::Ring0CapReclaimer::new(io, vfs, &reset_log);
                        rt.rebind_capabilities(pid(11), Epoch::INITIAL, None, &muts, |s, r| resolved.resolve(s, r), &mut cap)
                    };
                    resolved.refund_unclaimed_trace_frames(st.coord.runtime_mut().domains_mut());
                    deferred_io.reclaim_sync(st.coord.runtime_mut().domains_mut(), phys_alloc);
                    r
                }
            },
            _ => unreachable!(),
        };
        assert_eq!(res.err(), Some(halos_ipc::IpcError::Cap(CapError::DomainCeilingExceeded)), "BERTH_ZERO_PRIVILEGE MUST reject forbidden capability");
    }
    assert_eq!(crate::kernel::htrace::active_session_count(), trace_sessions_before, "rejected TraceSession grant must be reclaimed with 0 leaks");
}

fn m1_lease_setup_core_and_berth(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    registry: &'static BootModuleRegistry,
    mod_id: ModuleId,
    buf_va: u64,
) -> (DomainHandle, DomainHandle) {
    let (core_pid, berth_pid, cmd_ep, reply_ep) = (pid(10), pid(11), ep(910), ep(911));
    let nop_img: [u8; 2] = [0x0F, 0x0B];
    let mut st = KERNEL_STATE.lock();
    st.modules = Some(registry);
    st.single_core_only = true;
    let core_dom_h = st.coord.create_root_domain(dom(910), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let berth_dom_h = st.coord.create_child_domain(core_dom_h, dom(911), DomainPolicy::BERTH_ZERO_PRIVILEGE).unwrap();
    let sub_parent_h = st.coord.create_child_domain(core_dom_h, dom(912), DomainPolicy::LOGIC_SANDBOX).unwrap();
    let sub_child_h = st.coord.create_child_domain(sub_parent_h, dom(913), DomainPolicy::BERTH_ZERO_PRIVILEGE).unwrap();
    st.coord.create_bridged_endpoint(cmd_ep, berth_dom_h, core_dom_h, Epoch::INITIAL).unwrap();
    st.coord.create_bridged_endpoint(reply_ep, core_dom_h, berth_dom_h, Epoch::INITIAL).unwrap();

    for (p, dh, ep_a, rights_a, ep_b, rights_b) in [
        (core_pid, core_dom_h, cmd_ep, EpRights::Send, reply_ep, EpRights::Recv),
        (berth_pid, berth_dom_h, cmd_ep, EpRights::Recv, reply_ep, EpRights::Send),
    ] {
        st.coord.create_process_shell(
            CreateProcessShellSpec { pid: p, epoch: Epoch::INITIAL, domain: dh, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
            |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
        ).unwrap();
        fill_native_manifest(manifest, p, Epoch::INITIAL, CODE_VA, nop_img.len() as u64, &[buf_va]);
        let kind_a = if rights_a == EpRights::Send { ExpectedCapKind::EndpointSend } else { ExpectedCapKind::EndpointRecv };
        let kind_b = if rights_b == EpRights::Send { ExpectedCapKind::EndpointSend } else { ExpectedCapKind::EndpointRecv };
        let img_flags = if p == berth_pid { SLOT_FLAG_OPTIONAL | SLOT_FLAG_LEASE_TARGET } else { SLOT_FLAG_OPTIONAL };
        set_manifest_cspace_slots(manifest, &[
            CSpaceSlotSpec::new(1, kind_a, 0, 0),
            CSpaceSlotSpec::new(2, kind_b, 0, 0),
            CSpaceSlotSpec::new(3, ExpectedCapKind::ImageRead, 0, img_flags),
        ]);
        let muts = [
            SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep_a, rights: rights_a }) },
            SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep_b, rights: rights_b }) },
        ];
        let resolved = ResolvedGrantTable::prepare(st.coord.runtime_mut(), Some(registry), dh, core_dom_h, None, &muts).unwrap();
        let req = ConstructRequest {
            pid: p, epoch: Epoch::INITIAL, target_domain: dh, grant_domain: core_dom_h, manifest,
            budget: DEFAULT_BUDGET, image_bytes: &nop_img, install_mutations: &muts, allow_systemv_amd64: false,
            synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT, core: 0, rehydrated_from_epoch: None,
        };
        st.coord.construct_process(&req, None, (mapper, phys_alloc), |s, r| resolved.resolve(s, r)).unwrap();
        st.coord.activate_process(p, Epoch::INITIAL, ep_a, Priority::DEFAULT).unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, p.slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }

    m1_lease_assert_berth_ceilings(&mut st, registry, phys_alloc, core_dom_h, berth_dom_h);
    rebind_slots_checked(
        &mut st.coord, Some(registry), core_pid, Epoch::INITIAL, core_dom_h, core_dom_h,
        &[SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id: mod_id }) }],
    );
    (sub_parent_h, sub_child_h)
}

#[test_case]
fn x86_v06_m1_domain_policy_berth_ceiling_and_lease_auto_revoke() {
    static mut M1_LEASE_BUNDLE: [u8; 256] = [0u8; 256];
    static M1_LEASE_REG: StaticTestRegistry = StaticTestRegistry::new();
    static M1_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const BUF_VA: u64 = 0x0050_0000;
    const XFER_VA: u64 = BUF_VA + 256;
    const META_VA: u64 = BUF_VA + 512;
    serial_print!("x86_v06_m1_domain_policy_berth_ceiling_and_lease_auto_revoke... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let img_payload = b"HALOS-V06-M1-LEASED-IMAGE-BYTES!";
    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let bundle_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M1_LEASE_BUNDLE);
        let total = build_single_entry_test_bundle(buf, "test.elf", img_payload);
        &buf[..total]
    };
    // SAFETY: Test-private `StaticTestRegistry` is populated once on BSP with no concurrent readers.
    let registry = unsafe { M1_LEASE_REG.load_static(bundle_slice) };
    let mod_rec = registry.find_by_name("test.elf").unwrap();

    reset_kernel_state_for_test(phys_alloc);
    let mut manifest = M1_MANIFEST.lock();
    let mut io_mapper = X86PageMapper::new(phys_alloc, 0);
    let (core_pid, berth_pid, cmd_ep, reply_ep) = (pid(10), pid(11), ep(910), ep(911));
    let (sub_parent_h, sub_child_h) = m1_lease_setup_core_and_berth(
        phys_alloc, &mut mapper, &mut manifest, registry, mod_rec.module_id, BUF_VA,
    );

    assert_eq!(global_dispatch_next().unwrap().0, core_pid);
    {
        let xfer = CapTransfer {
            src_slot: CapSlot(3),
            mode: CapTransferMode::LeaseUntilReply { reply_ep_slot: CapSlot(2), dst_lease_slot: CapSlot(3) },
            attenuate_rights: RightsAttenuation::ImageRead,
        };
        let mut xfer_wire = [0u8; CAP_TRANSFER_WIRE_SIZE];
        xfer.encode_to_slice(&mut xfer_wire).unwrap();
        {
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(core_pid, Epoch::INITIAL).unwrap();
            write_virt_bytes(&mut io_mapper, &pm.space.root, BUF_VA, b"PARSE!").unwrap();
            write_virt_bytes(&mut io_mapper, &pm.space.root, XFER_VA, &xfer_wire).unwrap();
        }
        let mut f_send = make_frame(OpSelector::EndpointSend, [1, BUF_VA, 6, 0xB001, XFER_VA, 0]);
        test_dispatch_syscall(core_pid, Epoch::INITIAL, &mut f_send);
        assert_eq!(f_send.ret_status, SyscallStatus::Ok as u64);
    }

    global_yield_running(core_pid, Epoch::INITIAL);
    assert_eq!(global_dispatch_next().unwrap().0, berth_pid);
    {
        let mut f_recv = make_frame(OpSelector::EndpointRecv, [1, BUF_VA, 64, 0, META_VA, 0]);
        test_dispatch_syscall(berth_pid, Epoch::INITIAL, &mut f_recv);
        assert_eq!(f_recv.ret_status, SyscallStatus::Ok as u64);
        let mut meta_bytes = [0u8; RECV_META_WIRE_SIZE];
        {
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(berth_pid, Epoch::INITIAL).unwrap();
            read_virt_bytes(&io_mapper, &pm.space.root, META_VA, &mut meta_bytes).unwrap();
        }
        let meta = RecvMeta::decode_exact(&meta_bytes).unwrap();
        assert!(meta.flags.contains(RecvFlags::LEASE_ATTACHED) && meta.leased_cap_slot == 3);

        let mut f_len = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0]);
        test_dispatch_syscall(berth_pid, Epoch::INITIAL, &mut f_len);
        assert_eq!((f_len.ret_status, f_len.ret_val), (SyscallStatus::Ok as u64, img_payload.len() as u64));

        {
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(berth_pid, Epoch::INITIAL).unwrap();
            write_virt_bytes(&mut io_mapper, &pm.space.root, BUF_VA, b"DONE!").unwrap();
        }
        let mut f_reply = make_frame(OpSelector::EndpointSend, [2, BUF_VA, 5, 0xB002, 0, 0]);
        test_dispatch_syscall(berth_pid, Epoch::INITIAL, &mut f_reply);
        assert_eq!(f_reply.ret_status, SyscallStatus::Ok as u64);

        let mut f_post = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0]);
        test_dispatch_syscall(berth_pid, Epoch::INITIAL, &mut f_post);
        assert_eq!(f_post.ret_status, SyscallStatus::InvalidCapability as u64, "LeaseUntilReply cap MUST be auto-revoked upon reply");
    }

    {
        let mut st = KERNEL_STATE.lock();
        assert_eq!(destroy_global_proc(&mut st, berth_pid, Epoch::INITIAL, &mut mapper, phys_alloc), epc(2));
        assert_eq!(destroy_global_proc(&mut st, core_pid, Epoch::INITIAL, &mut mapper, phys_alloc), epc(2));
        assert!(st.coord.domains().is_live(sub_parent_h) && st.coord.domains().is_live(sub_child_h));
        assert_eq!(st.coord.revoke_domain_subtree(sub_parent_h, &mut mapper, phys_alloc).unwrap(), 2);
        assert!(!st.coord.domains().is_live(sub_parent_h) && !st.coord.domains().is_live(sub_child_h));
        let _ = close_ep_sync_count(&mut st.coord, cmd_ep, &mut mapper, phys_alloc).unwrap();
        let _ = close_ep_sync_count(&mut st.coord, reply_ep, &mut mapper, phys_alloc).unwrap();
        assert!(st.verify_invariants_smp().is_ok());
    }
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (BERTH_ZERO_PRIVILEGE ceiling + LeaseUntilReply auto-revoke + revoke_subtree=2 + 0 leaks)");
}

#[test_case]
fn x86_v06_m1_dynamic_ram_and_unbounded_pt_chains() {
    const STRIDED_PAGES: usize = 72;
    const BASE_VA: usize = 0x0000_0000_0040_0000;
    const STRIDE_2MIB: usize = 2 * 1024 * 1024;
    serial_print!("x86_v06_m1_dynamic_ram_and_unbounded_pt_chains... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let total_frames = phys_alloc.frame_count();
    let free_before = phys_alloc.free_frame_count();

    // 1. Prove old 256 MiB (`MAX_PHYS_FRAMES = 65_536`) ceiling is lifted (`-m 512M` -> ~131,072 frames)!
    assert!(
        total_frames > 65_536,
        "dynamic RAM allocator must support > 256 MiB (got {total_frames} frames)"
    );
    assert!(
        direct_map_limit() >= 4 * 1024 * 1024 * 1024,
        "dynamic direct map must cover >= 4 GiB"
    );

    // 2. Prove old `MAX_PT_FRAMES = 64` ceiling is lifted: map 72 distinct 2 MiB-strided pages
    //    so a single X86PageTableRoot allocates > 72 intermediate PT frames into its OwnedFrameChain!

    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let ipis_before = crate::arch::tlb::shootdown_ipi_count();
    let mut staging = mapper.create_staging_root().expect("create_staging_root");
    let mut frames: [Option<OwnedPhysFrame>; STRIDED_PAGES] = [const { None }; STRIDED_PAGES];

    for (i, slot) in frames.iter_mut().enumerate() {
        let frame = phys_alloc
            .alloc_frame(FrameState::UserRam)
            .expect("alloc strided user frame");
        let fid = frame.id();
        mapper.zero_frame(fid).unwrap();
        let canary = 0xC0DE_0601_0000_0000u64 | (i as u64);
        mapper.write_frame(fid, 0, &canary.to_le_bytes()).unwrap();
        let va = VirtAddr(BASE_VA + i * STRIDE_2MIB);
        mapper
            .map_staging_page(&mut staging, va, fid, Protection::ReadWrite, CacheMode::WriteBack)
            .expect("map 2 MiB-strided page beyond old 64-PT cap");
        *slot = Some(frame);
    }
    let mut root = mapper.publish_root(staging).expect("publish_root");
    assert_eq!(crate::arch::tlb::shootdown_ipi_count(), ipis_before);

    let pt_count = root.intermediate_frame_count();
    assert!(
        pt_count > 70,
        "OwnedFrameChain must hold > 70 PT frames (> old 64-frame cap), got {pt_count}"
    );

    // Verify every single mapping & canary readback, then unmap and free all user frames.
    for (i, slot) in frames.iter_mut().enumerate() {
        let frame = slot.take().expect("owned strided frame");
        let expected_fid = frame.id();
        let va = VirtAddr(BASE_VA + i * STRIDE_2MIB);
        let (found_fid, prot) = mapper.lookup_published(&root, va).expect("lookup strided page");
        assert_eq!((found_fid, prot), (expected_fid, Protection::ReadWrite));
        let mut rb = [0u8; 8];
        mapper.read_frame(found_fid, 0, &mut rb).unwrap();
        assert_eq!(u64::from_le_bytes(rb), 0xC0DE_0601_0000_0000u64 | (i as u64));

        let unmapped = mapper
            .unmap_published_range(&mut root, PageRange::new(va, FRAME_SIZE).unwrap())
            .unwrap();
        assert_eq!(unmapped, 1);
        phys_alloc.free_frame(frame, FrameState::UserRam);
    }

    // Destroying root frees the entire unbounded OwnedFrameChain + PML4 -> exact 0 leaked frames!
    mapper.destroy_published_root(root);
    assert_eq!(
        phys_alloc.free_frame_count(),
        free_before,
        "unbounded OwnedFrameChain teardown must leak 0 frames"
    );

    serial_println!(
        "[ok] (total_frames={} [>65536], pt_chain_frames={} [>64], 0 leaks)",
        total_frames,
        pt_count,
    );
}

const M1_IO_BUF_VA: u64 = 0x0052_0000;
const M1_IO_INFO_VA: u64 = M1_IO_BUF_VA;
const M1_IO_DMA_INFO_VA: u64 = M1_IO_BUF_VA + 128;
const M1_IO_DRAIN_BUF_VA: u64 = M1_IO_BUF_VA + 512;
const M1_IO_WIRE_VA: u64 = M1_IO_BUF_VA + 2048;

fn m1_io_setup_procs(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
) -> (DomainHandle, DomainHandle) {
    let (core_dom, drv1_dom, drv2_dom) = (dom(940), dom(941), dom(942));
    let (core_pid, drv1_pid, drv2_pid) = (pid(12), pid(13), pid(14));
    let (core_ep, drv1_ep, drv2_ep) = (ep(940), ep(941), ep(942));
    let nop_img: [u8; 2] = [0x0F, 0x0B];
    let mut st = KERNEL_STATE.lock();
    st.single_core_only = true;
    let core_dom_h = st.coord.create_root_domain(core_dom, DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let drv1_dom_h = st.coord.create_child_domain(core_dom_h, drv1_dom, DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let drv2_dom_h = st.coord.create_child_domain(core_dom_h, drv2_dom, DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    st.coord.create_endpoint(core_ep, core_dom_h, Epoch::INITIAL).unwrap();
    st.coord.create_endpoint(drv1_ep, drv1_dom_h, Epoch::INITIAL).unwrap();
    st.coord.create_endpoint(drv2_ep, drv2_dom_h, Epoch::INITIAL).unwrap();

    for (p, dh, e_id, is_core) in [(core_pid, core_dom_h, core_ep, true), (drv1_pid, drv1_dom_h, drv1_ep, false), (drv2_pid, drv2_dom_h, drv2_ep, false)] {
        st.coord.create_process_shell(
            CreateProcessShellSpec { pid: p, epoch: Epoch::INITIAL, domain: dh, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
            |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
        ).unwrap();
        fill_native_manifest(manifest, p, Epoch::INITIAL, CODE_VA, nop_img.len() as u64, &[M1_IO_BUF_VA]);
        if is_core {
            set_manifest_cspace_slots(manifest, &[
                CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0),
                CSpaceSlotSpec::new(2, ExpectedCapKind::SupervisorCore, CapClass::SENTINEL_CORE.bits(), 0),
            ]);
        } else {
            set_manifest_cspace_slots(manifest, &[
                CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0),
                CSpaceSlotSpec::new(3, ExpectedCapKind::DeviceIo, IoClass::MMIO.union(IoClass::DMA).bits(), SLOT_FLAG_OPTIONAL),
                CSpaceSlotSpec::new(4, ExpectedCapKind::TraceSession, TraceClass::ALL.bits(), SLOT_FLAG_OPTIONAL),
            ]);
        }
        let muts_core = [
            SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e_id, rights: EpRights::SendRecv }) },
            SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: core_dom, rights: CapClass::SENTINEL_CORE }) },
        ];
        let muts_drv = [SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e_id, rights: EpRights::SendRecv }) }];
        let muts: &[SlotMutation] = if is_core { &muts_core } else { &muts_drv };
        let resolved = ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, dh, core_dom_h, None, muts).unwrap();
        let req = ConstructRequest {
            pid: p, epoch: Epoch::INITIAL, target_domain: dh, grant_domain: core_dom_h, manifest,
            budget: DEFAULT_BUDGET, image_bytes: &nop_img, install_mutations: muts, allow_systemv_amd64: false,
            synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT, core: 0, rehydrated_from_epoch: None,
        };
        st.coord.construct_process(&req, None, (mapper, phys_alloc), |s, r| resolved.resolve(s, r)).unwrap();
        st.coord.activate_process(p, Epoch::INITIAL, e_id, Priority::DEFAULT).unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, p.slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }
    (drv1_dom_h, drv2_dom_h)
}

fn m1_io_run_rebind(io_mapper: &mut X86PageMapper, cmd: &RebindCapabilitiesCmd) -> SyscallStatus {
    let mut wire = [0u8; 256];
    let len = cmd.encode_to_slice(&mut wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(12), Epoch::INITIAL).unwrap();
        write_virt_bytes(io_mapper, &pm.space.root, M1_IO_WIRE_VA, &wire[..len]).unwrap();
    }
    let mut f = make_frame(OpSelector::RebindCapabilities, [2, M1_IO_WIRE_VA, len as u64, 0, 0, 0]);
    test_dispatch_syscall(pid(12), Epoch::INITIAL, &mut f);
    SyscallStatus::from_u64(f.ret_status).unwrap()
}

fn m1_io_verify_dma_reuse_and_mmio_guards(
    io_mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
) {
    use halos_abi::{DMA_GRANT_INFO_WIRE_SIZE, DmaGrantInfo, DmaPerm, PCI_BAR_MAP_INFO_WIRE_SIZE, PciBarMapInfo};
    use halos_trace::PROBE_EVENT_WIRE_SIZE;
    let drv1_pid = pid(13);

    let mut f_mmio = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IO_MAP_MMIO, 4, M1_IO_INFO_VA, PCI_BAR_MAP_INFO_WIRE_SIZE as u64, 0]);
    test_dispatch_syscall(drv1_pid, Epoch::INITIAL, &mut f_mmio);
    assert_eq!(f_mmio.ret_status, SyscallStatus::Ok as u64);
    let mmio_va = f_mmio.ret_val;
    let mut bar_bytes = [0u8; PCI_BAR_MAP_INFO_WIRE_SIZE];
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(drv1_pid, Epoch::INITIAL).unwrap();
        read_virt_bytes(io_mapper, &pm.space.root, M1_IO_INFO_VA, &mut bar_bytes).unwrap();
    }
    assert_eq!(PciBarMapInfo::decode_exact(&bar_bytes).unwrap().mmio_base_va, mmio_va);

    let mut frames_after_warmup = None;
    for cycle in 0..40u32 {
        let mut f_alloc = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IO_ALLOC_DMA, 1, DmaPerm::Bidirectional as u64, M1_IO_DMA_INFO_VA, DMA_GRANT_INFO_WIRE_SIZE as u64]);
        test_dispatch_syscall(drv1_pid, Epoch::INITIAL, &mut f_alloc);
        assert_eq!(f_alloc.ret_status, SyscallStatus::Ok as u64, "MF-1: 40 sequential IO_ALLOC_DMA + IO_FREE_DMA cycles must never exhaust region slots");
        let mut dma_bytes = [0u8; DMA_GRANT_INFO_WIRE_SIZE];
        {
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(drv1_pid, Epoch::INITIAL).unwrap();
            read_virt_bytes(io_mapper, &pm.space.root, M1_IO_DMA_INFO_VA, &mut dma_bytes).unwrap();
        }
        let dma_info = DmaGrantInfo::decode_exact(&dma_bytes).unwrap();
        assert_eq!(dma_info.iova.0, f_alloc.ret_val);

        let mut f_free = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IO_FREE_DMA, dma_info.region_id, 0, 0, 0]);
        test_dispatch_syscall(drv1_pid, Epoch::INITIAL, &mut f_free);
        assert_eq!((f_free.ret_status, f_free.ret_val), (SyscallStatus::Ok as u64, 1));
        if cycle == 0 { frames_after_warmup = Some(phys_alloc.free_frame_count()); }
    }
    assert_eq!(phys_alloc.free_frame_count(), frames_after_warmup.unwrap(), "MF-1: 40 DMA alloc/free cycles must leak 0 frames");

    let mut f_trace_mmio = make_frame(OpSelector::Trace, [mmio_va, 32, 0, 0, 0, 0]);
    test_dispatch_syscall(drv1_pid, Epoch::INITIAL, &mut f_trace_mmio);
    assert_eq!(f_trace_mmio.ret_status, SyscallStatus::InvalidArgument as u64);

    let mut f_drain_dst_mmio = make_frame(OpSelector::CapInvoke, [4, cap_invoke::TRACE_SESSION_DRAIN, mmio_va, PROBE_EVENT_WIRE_SIZE as u64, 1, 0]);
    test_dispatch_syscall(drv1_pid, Epoch::INITIAL, &mut f_drain_dst_mmio);
    assert_eq!(f_drain_dst_mmio.ret_status, SyscallStatus::InvalidArgument as u64);

    let mut f_drain_missed_mmio = make_frame(OpSelector::CapInvoke, [4, cap_invoke::TRACE_SESSION_DRAIN, M1_IO_DRAIN_BUF_VA, PROBE_EVENT_WIRE_SIZE as u64, 1, mmio_va]);
    test_dispatch_syscall(drv1_pid, Epoch::INITIAL, &mut f_drain_missed_mmio);
    assert_eq!(f_drain_missed_mmio.ret_status, SyscallStatus::InvalidArgument as u64);

    let mut f_pin1 = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IO_ALLOC_DMA, 1, DmaPerm::DevWrite as u64, M1_IO_DMA_INFO_VA, DMA_GRANT_INFO_WIRE_SIZE as u64]);
    test_dispatch_syscall(drv1_pid, Epoch::INITIAL, &mut f_pin1);
    assert_eq!(f_pin1.ret_status, SyscallStatus::Ok as u64);
}

#[test_case]
fn x86_v06_m1_io_dma_reuse_fault_revoke_and_mmio_trace_guard() {
    use crate::arch::pci::MockPciFunctionGuard;
    use crate::kernel::htrace;
    use halos_abi::{DMA_GRANT_INFO_WIRE_SIZE, DmaPerm, PciBdf};
    static IO_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    serial_print!("x86_v06_m1_io_dma_reuse_fault_revoke_and_mmio_trace_guard... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let sessions_before = htrace::active_session_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut io_mapper = X86PageMapper::new(phys_alloc, 0);

    let mock_bdf = PciBdf::new(0, 0, 28, 0).unwrap();
    let mock_dev = MockPciFunctionGuard::synthetic_virtio_blk(mock_bdf, 0xFE00_0000, FRAME_SIZE as u64, None);
    let _mock_guard = MockPciFunctionGuard::install(&mock_dev);

    reset_kernel_state_for_test(phys_alloc);
    let mut manifest = IO_MANIFEST.lock();
    let (core_pid, drv1_pid, drv2_pid) = (pid(12), pid(13), pid(14));
    let (core_ep, drv1_ep, drv2_ep) = (ep(940), ep(941), ep(942));
    let (drv1_dom_h, drv2_dom_h) = m1_io_setup_procs(phys_alloc, &mut mapper, &mut manifest);

    {
        let mut cmd = RebindCapabilitiesCmd::new(drv1_pid, Epoch::INITIAL);
        cmd.push_mutation(SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf: mock_bdf, iommu_domain: dom(941), rights: IoClass::MMIO.union(IoClass::DMA) }) }).unwrap();
        cmd.push_mutation(SlotMutation { target_slot: CapSlot(4), op: SlotOp::Replace(CapGrantSpec::MintTraceSession { scope: TraceScope::Process(drv1_pid), rights: TraceClass::ALL, ring_pages_per_cpu: 16, exclude_owner_domain: false }) }).unwrap();
        if cfg!(feature = "require-iommu") && !crate::arch::iommu::is_active() {
            assert_eq!(m1_io_run_rebind(&mut io_mapper, &cmd), SyscallStatus::PermissionDenied);
            drop(manifest);
            reset_kernel_state_for_test(phys_alloc);
            assert_eq!(phys_alloc.free_frame_count(), free_before);
            assert_eq!(htrace::active_session_count(), sessions_before);
            serial_println!("[ok] (require-iommu fail-closed on DeviceIo(DMA) verified, 0 leaks)");
            return;
        }
        assert_eq!(m1_io_run_rebind(&mut io_mapper, &cmd), SyscallStatus::Ok);
        m1_io_verify_dma_reuse_and_mmio_guards(&mut io_mapper, phys_alloc);
    }

    while let Some((p, _, _, _)) = global_dispatch_next() {
        if p == drv1_pid { break; }
        global_yield_running(p, Epoch::INITIAL);
    }
    {
        let mut st = KERNEL_STATE.lock();
        let (_, _) = st.coord.report_fault(drv1_pid, Epoch::INITIAL, FaultKind::PageFault, CODE_VA, 9001, (&mut mapper, phys_alloc)).unwrap();
        let _ = st.coord.pop_kernel_event();
        assert_eq!(st.coord.destroy_process(drv1_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));
        assert_eq!(st.coord.domains().used_memory_frames(drv1_dom_h), Ok(0));
    }
    {
        let mut cmd = RebindCapabilitiesCmd::new(drv2_pid, Epoch::INITIAL);
        cmd.push_mutation(SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf: mock_bdf, iommu_domain: dom(942), rights: IoClass::MMIO.union(IoClass::DMA) }) }).unwrap();
        assert_eq!(m1_io_run_rebind(&mut io_mapper, &cmd), SyscallStatus::Ok);
        let mut f_pin2 = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IO_ALLOC_DMA, 1, DmaPerm::DevRead as u64, M1_IO_DMA_INFO_VA, DMA_GRANT_INFO_WIRE_SIZE as u64]);
        test_dispatch_syscall(drv2_pid, Epoch::INITIAL, &mut f_pin2);
        assert_eq!(f_pin2.ret_status, SyscallStatus::Ok as u64);
    }
    {
        let mut st = KERNEL_STATE.lock();
        scheduler::remove_from_runq_under_lock(&mut st, drv2_pid.slot_index());
        assert_eq!(st.coord.revoke_domain_subtree(drv2_dom_h, &mut mapper, phys_alloc).unwrap(), 1);
        assert!(!st.coord.domains().is_live(drv2_dom_h));
        assert_eq!(destroy_global_proc(&mut st, core_pid, Epoch::INITIAL, &mut mapper, phys_alloc), epc(2));
        let _ = close_ep_sync_count(&mut st.coord, core_ep, &mut mapper, phys_alloc).unwrap();
        let _ = close_ep_sync_count(&mut st.coord, drv1_ep, &mut mapper, phys_alloc).unwrap();
        assert!(close_ep_sync_count(&mut st.coord, drv2_ep, &mut mapper, phys_alloc).is_err());
        assert!(st.verify_invariants_smp().is_ok());
    }
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(htrace::active_session_count(), sessions_before);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (MF-1 40x DMA reuse + MF-2 fault/revoke DmaPinned unpin + MF-3 Trace/Drain MMIO guard + 0 leaks)");
}

fn mf45_setup_core_and_target(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    registry: &'static BootModuleRegistry,
    mod_id: ModuleId,
    img_payload: &[u8],
    wire_va: u64,
) -> DomainHandle {
    let (core_dom, berth_dom) = (dom(950), dom(951));
    let (core_pid, target_pid) = (pid(16), pid(17));
    let (core_ep, delegate_ep) = (ep(950), ep(951));
    let mut st = KERNEL_STATE.lock();
    st.modules = Some(registry);
    st.single_core_only = true;
    let core_dom_h = st.coord.create_root_domain(core_dom, DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let berth_dom_h = st.coord.create_child_domain(core_dom_h, berth_dom, DomainPolicy::BERTH_ZERO_PRIVILEGE).unwrap();
    st.coord.create_endpoint(core_ep, core_dom_h, Epoch::INITIAL).unwrap();
    st.coord.create_bridged_endpoint(delegate_ep, berth_dom_h, core_dom_h, Epoch::INITIAL).unwrap();

    st.coord.create_process_shell(
        CreateProcessShellSpec { pid: core_pid, epoch: Epoch::INITIAL, domain: core_dom_h, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
        |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
    ).unwrap();
    fill_native_manifest(manifest, core_pid, Epoch::INITIAL, CODE_VA, 2, &[wire_va]);
    set_manifest_cspace_slots(manifest, &[
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::SupervisorCore, CapClass::SENTINEL_CORE.bits(), 0),
        CSpaceSlotSpec::new(3, ExpectedCapKind::ImageRead, 0, 0),
        CSpaceSlotSpec::new(4, ExpectedCapKind::EndpointRecv, 0, 0),
    ]);
    let core_muts = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: core_ep, rights: EpRights::SendRecv }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: core_dom, rights: CapClass::SENTINEL_CORE }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id: mod_id }) },
        SlotMutation { target_slot: CapSlot(4), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: delegate_ep, rights: EpRights::Recv }) },
    ];
    let resolved_core = ResolvedGrantTable::prepare(st.coord.runtime_mut(), Some(registry), core_dom_h, core_dom_h, None, &core_muts).unwrap();
    let req_core = ConstructRequest {
        pid: core_pid, epoch: Epoch::INITIAL, target_domain: core_dom_h, grant_domain: core_dom_h, manifest,
        budget: DEFAULT_BUDGET, image_bytes: img_payload, install_mutations: &core_muts, allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT, core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&req_core, None, (mapper, phys_alloc), |s, r| resolved_core.resolve(s, r)).unwrap();
    st.coord.activate_process(core_pid, Epoch::INITIAL, core_ep, Priority::DEFAULT).unwrap();
    st.coord.create_process_shell(
        CreateProcessShellSpec { pid: target_pid, epoch: Epoch::INITIAL, domain: berth_dom_h, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
        |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
    ).unwrap();
    berth_dom_h
}

#[test_case]
fn x86_v06_m1_domain_frame_budget_and_rollback_atomic_construct() {
    use halos_abi::privileged::ConstructAddressSpaceCmd;
    static mut MF45_BUNDLE: [u8; 256] = [0u8; 256];
    static MF45_REG: StaticTestRegistry = StaticTestRegistry::new();
    static MF45_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static MF45_CMD: Mutex<ConstructAddressSpaceCmd> = Mutex::new(ConstructAddressSpaceCmd::new(pid(1), Epoch::INITIAL, CapSlot(0), EMPTY_MANIFEST, DEFAULT_BUDGET));
    static MF45_WIRE: Mutex<[u8; 4096]> = Mutex::new([0u8; 4096]);
    const WIRE_VA: u64 = 0x0054_0000;
    serial_print!("x86_v06_m1_domain_frame_budget_and_rollback_atomic_construct... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut io_mapper = X86PageMapper::new(phys_alloc, 0);
    let img_payload = [0x0F, 0x0B, 0x90, 0x90, 0xC3, 0x90, 0x90, 0x90];
    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let bundle_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(MF45_BUNDLE);
        let total = build_single_entry_test_bundle(buf, "budget.elf", &img_payload);
        &buf[..total]
    };
    // SAFETY: Test-private `StaticTestRegistry` is populated once on BSP with no concurrent readers.
    let registry = unsafe { MF45_REG.load_static(bundle_slice) };
    let mod_rec = registry.find_by_name("budget.elf").unwrap();

    reset_kernel_state_for_test(phys_alloc);
    let mut manifest = MF45_MANIFEST.lock();
    let (core_pid, target_pid, core_ep, delegate_ep) = (pid(16), pid(17), ep(950), ep(951));
    let berth_dom_h = mf45_setup_core_and_target(
        phys_alloc, &mut mapper, &mut manifest, registry, mod_rec.module_id, &img_payload, WIRE_VA,
    );
    let free_before_attempts = phys_alloc.free_frame_count();

    {
        let mut cmd = MF45_CMD.lock();
        let mut wire = MF45_WIRE.lock();
        cmd.pid = target_pid;
        cmd.epoch = Epoch::INITIAL;
        cmd.source_image_slot = CapSlot(0);
        cmd.synth_va_base = 0;
        cmd.budget = DEFAULT_BUDGET;
        cmd.mutation_count = 0;
        cmd.rehydrate_frame = None;
        fill_native_manifest(&mut cmd.manifest, target_pid, Epoch::INITIAL, CODE_VA, 8, &[]);
        let len_slot0 = cmd.encode_to_slice(&mut *wire).unwrap();
        {
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(core_pid, Epoch::INITIAL).unwrap();
            write_virt_bytes(&mut io_mapper, &pm.space.root, WIRE_VA, &wire[..len_slot0]).unwrap();
        }
        let mut f_slot0 = make_frame(OpSelector::ConstructAddressSpace, [2, WIRE_VA, len_slot0 as u64, 0, 0, 0]);
        test_dispatch_syscall(core_pid, Epoch::INITIAL, &mut f_slot0);
        assert_eq!(f_slot0.ret_status, SyscallStatus::InvalidCapability as u64);
        assert_eq!(phys_alloc.free_frame_count(), free_before_attempts);

        cmd.source_image_slot = CapSlot(3);
        cmd.manifest.push_segment(Segment { virt_addr: 0x0080_0000, file_size: 0, mem_size: 520 * (FRAME_SIZE as u64), source_offset: 0, perms: SegmentPerms::ReadWrite }).unwrap();
        cmd.push_mutation(SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::DelegateFromCaller { caller_slot: CapSlot(4), move_from_caller: true, attenuate_rights: RightsAttenuation::Keep }),
        }).unwrap();
        let len_oom = cmd.encode_to_slice(&mut *wire).unwrap();
        {
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(core_pid, Epoch::INITIAL).unwrap();
            write_virt_bytes(&mut io_mapper, &pm.space.root, WIRE_VA, &wire[..len_oom]).unwrap();
        }
        let mut f_oom = make_frame(OpSelector::ConstructAddressSpace, [2, WIRE_VA, len_oom as u64, 0, 0, 0]);
        test_dispatch_syscall(core_pid, Epoch::INITIAL, &mut f_oom);
        assert_eq!(f_oom.ret_status, SyscallStatus::OutOfMemory as u64);
    }

    {
        let mut st = KERNEL_STATE.lock();
        assert_eq!(st.coord.domains().used_memory_frames(berth_dom_h), Ok(0));
        assert!(st.coord.runtime().cspace(core_pid, Epoch::INITIAL).unwrap().get_live(st.coord.domains(), CapSlot(4)).is_ok());
        assert_eq!(st.coord.runtime().cspace(target_pid, Epoch::INITIAL).unwrap().len(), 0);
        assert_eq!(phys_alloc.free_frame_count(), free_before_attempts);
        assert_eq!(st.coord.destroy_process(target_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));
        assert_eq!(st.coord.destroy_process(core_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));
        let _ = close_ep_sync_count(&mut st.coord, core_ep, &mut mapper, phys_alloc).unwrap();
        let _ = close_ep_sync_count(&mut st.coord, delegate_ep, &mut mapper, phys_alloc).unwrap();
        assert!(st.verify_invariants_smp().is_ok());
    }
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (MF-4 BERTH 512-frame OutOfMemory + MF-5 slot-0 closed & rollback-atomic CSpace + 0 leaks)");
}

fn verify_epoch_wrap_core_recovery(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    boundaries: (Epoch, Epoch, Epoch),
) {
    static WRAP_COORD: Mutex<KernelCoordinator> = Mutex::new(KernelCoordinator::EMPTY);
    static WRAP_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static WRAP_SCRATCH: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    let (boundary_m1, boundary_0, boundary_plus_one) = boundaries;
    let mut wcoord = WRAP_COORD.lock();
    let mut wmanifest = WRAP_MANIFEST.lock();
    let mut wscratch = WRAP_SCRATCH.lock();
    let (w_pid, w_dom, w_ep) = (pid(18), dom(960), ep(960));
    let w_dom_h = ensure_domain(&mut wcoord, w_dom, DomainPolicy::SENTINEL_CORE_ROOT);
    let w_img: [u8; 4] = [0x90, 0x90, 0x0F, 0x0B];
    fill_native_manifest(&mut wmanifest, w_pid, boundary_m1, CODE_VA, w_img.len() as u64, &[]);
    set_manifest_cspace_slots(&mut wmanifest, &[
        CSpaceSlotSpec::new(1, ExpectedCapKind::SupervisorCore, CapClass::SENTINEL_CORE.bits(), 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSendRecv, 0, 0),
    ]);
    let measured = MeasuredCoreImage::measure(MeasuredCoreSpec {
        image_bytes: &w_img, manifest: &wmanifest, budget: DEFAULT_BUDGET, core_pid: w_pid,
        core_domain: w_dom, core_domain_handle: w_dom_h, core_entry_ep: w_ep, system_topology_mod: None, modules: None,
    });
    let _ = spawn_coord_worker_with_role(
        &mut wcoord, mapper, phys_alloc, &mut wscratch,
        &WorkerSpec { pid: w_pid, epoch: boundary_m1, domain: w_dom, ep: w_ep, priority: Priority::new(1).unwrap(), image: &w_img, rw_pages: &[], create_ep: true },
        SlotRole::SupervisorCore,
    );
    let _ = wcoord.dispatch_next().unwrap();
    let (_, _) = wcoord.report_fault(w_pid, boundary_m1, FaultKind::PageFault, CODE_VA, 1, (mapper, phys_alloc)).unwrap();
    let r1 = recover_core_sync(&mut wcoord, &measured, (w_pid, boundary_m1, Priority::new(1).unwrap()), (mapper, phys_alloc), &mut wscratch, None).unwrap();
    assert_eq!(r1.new_epoch, boundary_0);
    let _ = wcoord.dispatch_next().unwrap();
    let (_, _) = wcoord.report_fault(w_pid, boundary_0, FaultKind::PageFault, CODE_VA, 2, (mapper, phys_alloc)).unwrap();
    let r2 = recover_core_sync(&mut wcoord, &measured, (w_pid, boundary_0, Priority::new(1).unwrap()), (mapper, phys_alloc), &mut wscratch, None).unwrap();
    assert_eq!(r2.new_epoch, boundary_plus_one);
    assert_eq!(wcoord.destroy_process(w_pid, boundary_plus_one, mapper, phys_alloc).unwrap(), epc((1u64 << 32) + 2));
    let _ = close_ep_sync_count(&mut wcoord, w_ep, mapper, phys_alloc).unwrap();
}

#[test_case]
fn x86_v06_m1_epoch_64bit_wraparound() {
    static WRAP_DT: Mutex<DomainTable> = Mutex::new(DomainTable::with_initial_epoch(epc((1u64 << 32) - 2)));
    static WRAP_CS: Mutex<CSpace> = Mutex::new(CSpace::new());
    serial_print!("x86_v06_m1_epoch_64bit_wraparound... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let boundary_m1 = epc((1u64 << 32) - 1);
    let boundary_0 = epc(1u64 << 32);
    let boundary_plus_one = epc((1u64 << 32) + 1);

    let mut dt = WRAP_DT.lock();
    let mut rev_out = [None; 64];
    let h1 = dt.create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    assert_eq!(h1.epoch(), boundary_m1);
    let h2 = dt.create_root(dom(2), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    assert_eq!(h2.epoch(), boundary_0);
    let h3 = dt.create_root(dom(3), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    assert_eq!(h3.epoch(), boundary_plus_one);
    assert_eq!(dt.revoke_subtree(h1, &mut rev_out).unwrap(), 1);
    assert_eq!(dt.revoke_subtree(h2, &mut rev_out).unwrap(), 1);
    assert!(!dt.is_live(h1) && !dt.is_live(h2) && dt.is_live(h3));

    let mut cs = WRAP_CS.lock();
    let mut noop = TestNoopReclaimer;
    cs.install_at(&dt, h3, CapSlot(1), CSpaceSlotEntry::new(h3, KernelCap::Memory { owner_pid: pid(7), region: RegionId(1), epoch: boundary_m1, rights: Protection::ReadWrite }), &mut noop).unwrap();
    cs.install_at(&dt, h3, CapSlot(2), CSpaceSlotEntry::new(h3, KernelCap::Memory { owner_pid: pid(7), region: RegionId(1), epoch: boundary_0, rights: Protection::ReadWrite }), &mut noop).unwrap();
    match &cs.get_live(&dt, CapSlot(1)).unwrap().cap {
        KernelCap::Memory { epoch, .. } => assert_eq!(*epoch, boundary_m1),
        _ => panic!("expected Memory cap"),
    }
    match &cs.get_live(&dt, CapSlot(2)).unwrap().cap {
        KernelCap::Memory { epoch, .. } => assert_eq!(*epoch, boundary_0),
        _ => panic!("expected Memory cap"),
    }

    verify_epoch_wrap_core_recovery(phys_alloc, &mut mapper, (boundary_m1, boundary_0, boundary_plus_one));
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (A-1.6: DomainTable + CSpace + recover_sentinel_core across 2^32-1 -> 2^32 -> 2^32+1 + 0 leaks)");
}

#[inline(never)]
fn adv_write_elf(
    buf: &mut [u8; 8192],
    second_flags: u32,
    rela_target_va: Option<u64>,
    add_pt_tls: bool,
) -> usize {
    buf.fill(0);
    let phnum: u16 = if add_pt_tls { 4 } else { 3 };
    let shnum: u16 = if rela_target_va.is_some() { 2 } else { 0 };
    let shoff: u64 = if rela_target_va.is_some() { 0x1800 } else { 0 };
    buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    buf[4] = 2;
    buf[5] = 1;
    buf[6] = 1;
    buf[7] = HALOS_ELF_OSABI;
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&CODE_VA.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[40..48].copy_from_slice(&shoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&phnum.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&shnum.to_le_bytes());

    let write_phdr = |b: &mut [u8], idx: usize, ptype: u32, pflags: u32, off: u64, va: u64, fsz: u64, msz: u64, align: u64| {
        let o = 64 + idx * 56;
        b[o..o + 4].copy_from_slice(&ptype.to_le_bytes());
        b[o + 4..o + 8].copy_from_slice(&pflags.to_le_bytes());
        b[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
        b[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
        b[o + 24..o + 32].copy_from_slice(&va.to_le_bytes());
        b[o + 32..o + 40].copy_from_slice(&fsz.to_le_bytes());
        b[o + 40..o + 48].copy_from_slice(&msz.to_le_bytes());
        b[o + 48..o + 56].copy_from_slice(&align.to_le_bytes());
    };
    let n = 0x200;
    let notes_len = write_halos_v2_notes(buf, n, ProgramAbi::halos_native_stackless(64, 0, TEST_SCHEMA_HASH), &[CSpaceSlotSpec::SELF_HEAP]);
    write_phdr(buf, 0, 1, 5, 0x1000, CODE_VA, 16, 4096, 0x1000);
    write_phdr(buf, 1, 1, second_flags, 0x1000, DATA_VA, 16, 4096, 0x1000);
    write_phdr(buf, 2, 4, 4, n as u64, 0, notes_len as u64, notes_len as u64, 4);
    if add_pt_tls {
        write_phdr(buf, 3, 7, 4, 0x1000, DATA_VA, 16, 32, 16);
    }
    buf[0x1000] = 0xC3;

    if let Some(target_va) = rela_target_va {
        let ro = 0x1400;
        buf[ro..ro + 8].copy_from_slice(&target_va.to_le_bytes());
        buf[ro + 8..ro + 16].copy_from_slice(&1u64.to_le_bytes());
        buf[ro + 16..ro + 24].copy_from_slice(&0x1234i64.to_le_bytes());
        let s1 = 0x1840;
        buf[s1 + 4..s1 + 8].copy_from_slice(&4u32.to_le_bytes());
        buf[s1 + 24..s1 + 32].copy_from_slice(&0x1400u64.to_le_bytes());
        buf[s1 + 32..s1 + 40].copy_from_slice(&24u64.to_le_bytes());
        buf[s1 + 48..s1 + 56].copy_from_slice(&8u64.to_le_bytes());
        buf[s1 + 56..s1 + 64].copy_from_slice(&24u64.to_le_bytes());
        0x1900
    } else {
        0x1100
    }
}

fn adv_setup_core_and_target(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    adv_reg: &'static BootModuleRegistry,
    mod_id: ModuleId,
    adv_img_bytes: &[u8],
    wire_va: u64,
) {
    let (adv_dom, core_p, tgt_p, core_e) = (dom(965), pid(19), pid(20), ep(965));
    let mut st = KERNEL_STATE.lock();
    st.modules = Some(adv_reg);
    st.single_core_only = true;
    let adv_dom_h = ensure_domain(&mut st.coord, adv_dom, DomainPolicy::SENTINEL_CORE_ROOT);
    st.coord.create_endpoint(core_e, adv_dom_h, Epoch::INITIAL).unwrap();
    st.coord.create_process_shell(
        CreateProcessShellSpec { pid: core_p, epoch: Epoch::INITIAL, domain: adv_dom_h, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
        |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
    ).unwrap();
    fill_native_manifest(manifest, core_p, Epoch::INITIAL, CODE_VA, 16, &[wire_va]);
    set_manifest_cspace_slots(manifest, &[
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::SupervisorCore, CapClass::SENTINEL_CORE.bits(), 0),
        CSpaceSlotSpec::new(3, ExpectedCapKind::ImageRead, 0, 0),
    ]);
    let cmuts = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: core_e, rights: EpRights::SendRecv }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: adv_dom, rights: CapClass::SENTINEL_CORE }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id: mod_id }) },
    ];
    let grants_c = ResolvedGrantTable::prepare(st.coord.runtime_mut(), Some(adv_reg), adv_dom_h, adv_dom_h, None, &cmuts).unwrap();
    let req_c = ConstructRequest {
        pid: core_p, epoch: Epoch::INITIAL, target_domain: adv_dom_h, grant_domain: adv_dom_h, manifest,
        budget: DEFAULT_BUDGET, image_bytes: adv_img_bytes, install_mutations: &cmuts, allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT, core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&req_c, None, (mapper, phys_alloc), |s, r| grants_c.resolve(s, r)).unwrap();
    st.coord.activate_process(core_p, Epoch::INITIAL, core_e, Priority::DEFAULT).unwrap();
    st.coord.create_process_shell(
        CreateProcessShellSpec { pid: tgt_p, epoch: Epoch::INITIAL, domain: adv_dom_h, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
        |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
    ).unwrap();
}

#[test_case]
fn x86_v06_m1_3layer_adversarial_elf_rejection() {
    use halos_abi::privileged::ConstructAddressSpaceCmd;
    use halos_sentinel_core::validate_manifest;
    static ADV_ELF: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);
    static ADV_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static ADV_CMD: Mutex<ConstructAddressSpaceCmd> = Mutex::new(ConstructAddressSpaceCmd::new(pid(1), Epoch::INITIAL, CapSlot(0), EMPTY_MANIFEST, DEFAULT_BUDGET));
    static ADV_WIRE: Mutex<[u8; 4096]> = Mutex::new([0u8; 4096]);
    static mut ADV_BUNDLE: [u8; 256] = [0u8; 256];
    static ADV_REG: StaticTestRegistry = StaticTestRegistry::new();
    const ADV_WIRE_VA: u64 = 0x0056_0000;
    serial_print!("x86_v06_m1_3layer_adversarial_elf_rejection... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut io_mapper = X86PageMapper::new(phys_alloc, 0);
    let adv_img_bytes = [0xC3u8; 16];
    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let adv_bundle_slice: &'static [u8] = unsafe {
        let b = &mut *core::ptr::addr_of_mut!(ADV_BUNDLE);
        let total = build_single_entry_test_bundle(b, "adv.elf", &adv_img_bytes);
        &b[..total]
    };
    // SAFETY: Test-private `StaticTestRegistry` is populated once on BSP with no concurrent readers.
    let adv_reg = unsafe { ADV_REG.load_static(adv_bundle_slice) };
    let adv_mod = adv_reg.find_by_name("adv.elf").unwrap();

    reset_kernel_state_for_test(phys_alloc);
    let (mut elf_buf, mut manifest, mut cmd, mut wire) = (ADV_ELF.lock(), ADV_MANIFEST.lock(), ADV_CMD.lock(), ADV_WIRE.lock());
    let (core_p, tgt_p, core_e) = (pid(19), pid(20), ep(965));
    adv_setup_core_and_target(phys_alloc, &mut mapper, &mut manifest, adv_reg, adv_mod.module_id, &adv_img_bytes, ADV_WIRE_VA);

    let free_before_adv = phys_alloc.free_frame_count();
    let bounds = CorePolicyBounds::v0_6_default();
    let cases: [(u32, SegmentPerms, Option<u64>, bool, SyscallStatus); 4] = [
        (6, SegmentPerms::ReadWrite, Some(CODE_VA + 8), false, SyscallStatus::PermissionDenied),
        (4, SegmentPerms::ReadOnly, Some(DATA_VA + 8), false, SyscallStatus::PermissionDenied),
        (6, SegmentPerms::ReadWrite, Some(DATA_VA + 4092), false, SyscallStatus::PermissionDenied),
        (6, SegmentPerms::ReadWrite, None, true, SyscallStatus::InvalidArgument),
    ];

    for (pflags, perms, reloc_va, is_tls, expected_status) in cases {
        let elf_len = adv_write_elf(&mut elf_buf, pflags, reloc_va, is_tls);
        assert!(parse_elf64(tgt_p, Epoch::INITIAL, &elf_buf[..elf_len]).is_err(), "Layer 1 must reject adversarial ELF");

        cmd.pid = tgt_p;
        cmd.epoch = Epoch::INITIAL;
        cmd.source_image_slot = CapSlot(3);
        cmd.synth_va_base = 0;
        cmd.budget = DEFAULT_BUDGET;
        cmd.mutation_count = 0;
        cmd.rehydrate_frame = None;
        fill_native_manifest(&mut cmd.manifest, tgt_p, Epoch::INITIAL, CODE_VA, 16, &[]);
        cmd.manifest.push_segment(Segment { virt_addr: DATA_VA, file_size: 16, mem_size: FRAME_SIZE as u64, source_offset: 0, perms }).unwrap();
        if let Some(va) = reloc_va {
            cmd.manifest.push_relocation(Relocation { at_virt_addr: va, kind: RelocationKind::Absolute64, addend: 0x1234 }).unwrap();
        }
        if is_tls {
            cmd.manifest.tls = Some(TlsTemplate { source_offset: 0, file_size: 16, mem_size: 32, align: 16 });
        }
        assert!(validate_manifest(&cmd.manifest, &DEFAULT_BUDGET, &bounds).is_err(), "Layer 2 must reject adversarial manifest");

        let wlen = cmd.encode_to_slice(&mut *wire).unwrap();
        {
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(core_p, Epoch::INITIAL).unwrap();
            write_virt_bytes(&mut io_mapper, &pm.space.root, ADV_WIRE_VA, &wire[..wlen]).unwrap();
        }
        let mut f = make_frame(OpSelector::ConstructAddressSpace, [2, ADV_WIRE_VA, wlen as u64, 0, 0, 0]);
        test_dispatch_syscall(core_p, Epoch::INITIAL, &mut f);
        assert_eq!(f.ret_status, expected_status as u64, "Layer 3 must reject adversarial manifest");
        assert_eq!(phys_alloc.free_frame_count(), free_before_adv);
    }

    {
        let mut st = KERNEL_STATE.lock();
        assert_eq!(st.coord.destroy_process(tgt_p, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));
        assert_eq!(st.coord.destroy_process(core_p, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));
        let _ = close_ep_sync_count(&mut st.coord, core_e, &mut mapper, phys_alloc).unwrap();
        assert!(st.verify_invariants_smp().is_ok());
    }
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (B-2.2/B-1.5: 3-layer rejection of Abs64->.text, Abs64->.rodata, 8B straddle, stackless PT_TLS + 0 leaks)");
}

const CD_BUF_VA: u64 = 0x0058_0000;
const CD_XFER_VA: u64 = CD_BUF_VA + 256;
const CD_META_VA: u64 = CD_BUF_VA + 512;
const CD_WIRE_VA: u64 = CD_BUF_VA + 1024;

fn cd_spawn_berth_pair(
    st: &mut crate::kernel::GlobalKernelState,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    reg: &'static BootModuleRegistry,
    manifest: &mut ManifestBuf,
    doms: (DomainHandle, DomainHandle, DomainHandle),
) {
    let (c_dom_h, b1_dom_h, b2_dom_h) = doms;
    let nop_img: [u8; 2] = [0x0F, 0x0B];
    for (bp, bdh, cep, rep) in [
        (pid(24), b1_dom_h, ep(970), ep(971)),
        (pid(25), b2_dom_h, ep(972), ep(973)),
    ] {
        st.coord.create_process_shell(
            CreateProcessShellSpec { pid: bp, epoch: Epoch::INITIAL, domain: bdh, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
            |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
        ).unwrap();
        fill_native_manifest(manifest, bp, Epoch::INITIAL, CODE_VA, 2, &[CD_BUF_VA]);
        set_manifest_cspace_slots(manifest, &[
            CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
            CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSend, 0, 0),
            CSpaceSlotSpec::new(3, ExpectedCapKind::ImageRead, 0, SLOT_FLAG_OPTIONAL | SLOT_FLAG_LEASE_TARGET),
        ]);
        let bmuts = [
            SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: cep, rights: EpRights::Recv }) },
            SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: rep, rights: EpRights::Send }) },
        ];
        let grants_b = ResolvedGrantTable::prepare(st.coord.runtime_mut(), Some(reg), bdh, c_dom_h, None, &bmuts).unwrap();
        let req_b = ConstructRequest {
            pid: bp, epoch: Epoch::INITIAL, target_domain: bdh, grant_domain: c_dom_h, manifest,
            budget: DEFAULT_BUDGET, image_bytes: &nop_img, install_mutations: &bmuts, allow_systemv_amd64: false,
            synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT, core: 0, rehydrated_from_epoch: None,
        };
        st.coord.construct_process(&req_b, None, (mapper, phys_alloc), |s, r| grants_b.resolve(s, r)).unwrap();
        st.coord.activate_process(bp, Epoch::INITIAL, cep, Priority::DEFAULT).unwrap();
        let _ = enqueue_runnable_under_lock(st, bp.slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }
}

#[inline(never)]
fn setup_lease_byzantine_procs(
    phys_alloc: &'static FrameAllocator,
    reg: &'static BootModuleRegistry,
    mod_id: ModuleId,
    bdf: halos_abi::PciBdf,
    manifest: &mut ManifestBuf,
) {
    let (c_dom, b1_dom, b2_dom, c_pid) = (dom(970), dom(971), dom(972), pid(23));
    let (cmd1_ep, rep1_ep, cmd2_ep, rep2_ep) = (ep(970), ep(971), ep(972), ep(973));
    let nop_img: [u8; 2] = [0x0F, 0x0B];
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut st = KERNEL_STATE.lock();
    st.modules = Some(reg);
    st.single_core_only = true;
    let c_dom_h = st.coord.create_root_domain(c_dom, DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let b1_dom_h = st.coord.create_child_domain(c_dom_h, b1_dom, DomainPolicy::BERTH_ZERO_PRIVILEGE).unwrap();
    let b2_dom_h = st.coord.create_child_domain(c_dom_h, b2_dom, DomainPolicy::BERTH_ZERO_PRIVILEGE).unwrap();
    st.coord.create_bridged_endpoint(cmd1_ep, b1_dom_h, c_dom_h, Epoch::INITIAL).unwrap();
    st.coord.create_bridged_endpoint(rep1_ep, c_dom_h, b1_dom_h, Epoch::INITIAL).unwrap();
    st.coord.create_bridged_endpoint(cmd2_ep, b2_dom_h, c_dom_h, Epoch::INITIAL).unwrap();
    st.coord.create_bridged_endpoint(rep2_ep, c_dom_h, b2_dom_h, Epoch::INITIAL).unwrap();

    st.coord.create_process_shell(
        CreateProcessShellSpec { pid: c_pid, epoch: Epoch::INITIAL, domain: c_dom_h, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
        |_, _| Err(CapError::InvalidGrantSpec), &mut mapper, phys_alloc,
    ).unwrap();
    fill_native_manifest(manifest, c_pid, Epoch::INITIAL, CODE_VA, 2, &[CD_BUF_VA]);
    set_manifest_cspace_slots(manifest, &[
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSend, 0, 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSend, 0, 0),
        CSpaceSlotSpec::new(3, ExpectedCapKind::ImageRead, 0, 0),
        CSpaceSlotSpec::new(4, ExpectedCapKind::SupervisorCore, CapClass::SENTINEL_CORE.bits(), 0),
        CSpaceSlotSpec::new(5, ExpectedCapKind::DeviceIo, IoClass::MMIO.bits(), 0),
        CSpaceSlotSpec::new(6, ExpectedCapKind::EndpointRecv, 0, 0),
        CSpaceSlotSpec::new(7, ExpectedCapKind::EndpointRecv, 0, 0),
    ]);
    let core_muts = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: cmd1_ep, rights: EpRights::Send }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: cmd2_ep, rights: EpRights::Send }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id: mod_id }) },
        SlotMutation { target_slot: CapSlot(4), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: c_dom, rights: CapClass::SENTINEL_CORE }) },
        SlotMutation { target_slot: CapSlot(5), op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf, iommu_domain: c_dom, rights: IoClass::MMIO }) },
        SlotMutation { target_slot: CapSlot(6), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: rep1_ep, rights: EpRights::Recv }) },
        SlotMutation { target_slot: CapSlot(7), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: rep2_ep, rights: EpRights::Recv }) },
    ];
    let grants_core = ResolvedGrantTable::prepare(st.coord.runtime_mut(), Some(reg), c_dom_h, c_dom_h, None, &core_muts).unwrap();
    let req_core = ConstructRequest {
        pid: c_pid, epoch: Epoch::INITIAL, target_domain: c_dom_h, grant_domain: c_dom_h, manifest,
        budget: DEFAULT_BUDGET, image_bytes: &nop_img, install_mutations: &core_muts, allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT, core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&req_core, None, (&mut mapper, phys_alloc), |s, r| grants_core.resolve(s, r)).unwrap();
    st.coord.activate_process(c_pid, Epoch::INITIAL, cmd1_ep, Priority::DEFAULT).unwrap();
    let _ = enqueue_runnable_under_lock(&mut st, c_pid.slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    cd_spawn_berth_pair(&mut st, &mut mapper, phys_alloc, reg, manifest, (c_dom_h, b1_dom_h, b2_dom_h));
}

fn cd_run_byzantine_and_send_leases(
    io_mapper: &mut X86PageMapper,
    bdf: halos_abi::PciBdf,
    sessions_before: usize,
) {
    let (c_pid, b1_pid, b1_dom) = (pid(23), pid(24), dom(971));
    for forbidden in [
        CapGrantSpec::MintSupervisor { target_domain: b1_dom, rights: CapClass::CONSTRUCT },
        CapGrantSpec::MintDeviceIo { bdf, iommu_domain: b1_dom, rights: IoClass::MMIO },
        CapGrantSpec::MintTraceSession { scope: TraceScope::System, rights: TraceClass::READ_RING, ring_pages_per_cpu: 16, exclude_owner_domain: false },
    ] {
        let mut rcmd = RebindCapabilitiesCmd::new(b1_pid, Epoch::INITIAL);
        rcmd.push_mutation(SlotMutation { target_slot: CapSlot(4), op: SlotOp::Replace(forbidden) }).unwrap();
        let mut w = [0u8; 256];
        let wlen = rcmd.encode_to_slice(&mut w).unwrap();
        {
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(c_pid, Epoch::INITIAL).unwrap();
            write_virt_bytes(io_mapper, &pm.space.root, CD_WIRE_VA, &w[..wlen]).unwrap();
        }
        let mut f_rb = make_frame(OpSelector::RebindCapabilities, [4, CD_WIRE_VA, wlen as u64, 0, 0, 0]);
        test_dispatch_syscall(c_pid, Epoch::INITIAL, &mut f_rb);
        assert_eq!(f_rb.ret_status, SyscallStatus::PermissionDenied as u64);
    }
    assert_eq!(crate::kernel::htrace::active_session_count(), sessions_before);

    for (src_slot, mode, atten) in [
        (CapSlot(4), CapTransferMode::Copy { dst_slot: CapSlot(4) }, RightsAttenuation::Authority(CapClass::CONSTRUCT)),
        (CapSlot(5), CapTransferMode::Move { dst_slot: CapSlot(4) }, RightsAttenuation::DeviceIo(IoClass::MMIO)),
    ] {
        let xfer = CapTransfer { src_slot, mode, attenuate_rights: atten };
        let mut xw = [0u8; CAP_TRANSFER_WIRE_SIZE];
        xfer.encode_to_slice(&mut xw).unwrap();
        {
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(c_pid, Epoch::INITIAL).unwrap();
            write_virt_bytes(io_mapper, &pm.space.root, CD_BUF_VA, b"BYZ").unwrap();
            write_virt_bytes(io_mapper, &pm.space.root, CD_XFER_VA, &xw).unwrap();
        }
        let mut f_byz = make_frame(OpSelector::EndpointSend, [1, CD_BUF_VA, 3, 0xD001, CD_XFER_VA, 0]);
        test_dispatch_syscall(c_pid, Epoch::INITIAL, &mut f_byz);
        assert_eq!(f_byz.ret_status, SyscallStatus::PermissionDenied as u64);
    }

    for (ep_slot, rep_slot) in [(1u64, CapSlot(6)), (2u64, CapSlot(7))] {
        let xfer = CapTransfer {
            src_slot: CapSlot(3),
            mode: CapTransferMode::LeaseUntilReply { reply_ep_slot: rep_slot, dst_lease_slot: CapSlot(3) },
            attenuate_rights: RightsAttenuation::ImageRead,
        };
        let mut xw = [0u8; CAP_TRANSFER_WIRE_SIZE];
        xfer.encode_to_slice(&mut xw).unwrap();
        {
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(c_pid, Epoch::INITIAL).unwrap();
            write_virt_bytes(io_mapper, &pm.space.root, CD_BUF_VA, b"GO").unwrap();
            write_virt_bytes(io_mapper, &pm.space.root, CD_XFER_VA, &xw).unwrap();
        }
        let mut f_send = make_frame(OpSelector::EndpointSend, [ep_slot, CD_BUF_VA, 2, 0xC001, CD_XFER_VA, 0]);
        test_dispatch_syscall(c_pid, Epoch::INITIAL, &mut f_send);
        assert_eq!(f_send.ret_status, SyscallStatus::Ok as u64);
    }
}

#[test_case]
fn x86_v06_m1_lease_fault_close_and_byzantine_syscalls() {
    use crate::arch::pci::MockPciFunctionGuard;
    use crate::kernel::htrace;
    use halos_abi::PciBdf;
    static mut CD_BUNDLE: [u8; 256] = [0u8; 256];
    static CD_REG: StaticTestRegistry = StaticTestRegistry::new();
    static CD_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    serial_print!("x86_v06_m1_lease_fault_close_and_byzantine_syscalls... ");

    let bdf = PciBdf::new(0, 0, 29, 0).unwrap();
    let mock_dev = MockPciFunctionGuard::synthetic_virtio_blk(bdf, 0xFE00_0000, FRAME_SIZE as u64, None);
    let _mock_guard = MockPciFunctionGuard::install(&mock_dev);

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let sessions_before = htrace::active_session_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut io_mapper = X86PageMapper::new(phys_alloc, 0);
    let payload = b"HALOS-MF7-LEASE-AND-BYZANTINE";
    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let cd_bundle_slice: &'static [u8] = unsafe {
        let b = &mut *core::ptr::addr_of_mut!(CD_BUNDLE);
        let total = build_single_entry_test_bundle(b, "lease.elf", payload);
        &b[..total]
    };
    // SAFETY: Test-private `StaticTestRegistry` is populated once on BSP with no concurrent readers.
    let reg = unsafe { CD_REG.load_static(cd_bundle_slice) };
    let mod_rec = reg.find_by_name("lease.elf").unwrap();

    reset_kernel_state_for_test(phys_alloc);
    let mut manifest = CD_MANIFEST.lock();
    let (c_pid, b1_pid, b2_pid) = (pid(23), pid(24), pid(25));
    let (cmd1_ep, rep1_ep, cmd2_ep, rep2_ep) = (ep(970), ep(971), ep(972), ep(973));
    setup_lease_byzantine_procs(phys_alloc, reg, mod_rec.module_id, bdf, &mut manifest);

    assert_eq!(global_dispatch_next().unwrap().0, c_pid);
    cd_run_byzantine_and_send_leases(&mut io_mapper, bdf, sessions_before);

    global_yield_running(c_pid, Epoch::INITIAL);
    assert_eq!(global_dispatch_next().unwrap().0, b1_pid);
    {
        let mut f_r1 = make_frame(OpSelector::EndpointRecv, [1, CD_BUF_VA, 32, 0, CD_META_VA, 0]);
        test_dispatch_syscall(b1_pid, Epoch::INITIAL, &mut f_r1);
        let mut f_len1 = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0]);
        test_dispatch_syscall(b1_pid, Epoch::INITIAL, &mut f_len1);
        assert_eq!(f_r1.ret_status, SyscallStatus::Ok as u64);
        assert_eq!((f_len1.ret_status, f_len1.ret_val), (SyscallStatus::Ok as u64, payload.len() as u64));
    }
    {
        let mut st = KERNEL_STATE.lock();
        let (_, _) = st.coord.report_fault(b1_pid, Epoch::INITIAL, FaultKind::IllegalInstruction, CODE_VA, 55, (&mut mapper, phys_alloc)).unwrap();
        let _ = st.coord.pop_kernel_event();
        assert_eq!(st.coord.runtime().cspace(b1_pid, Epoch::INITIAL).err(), Some(halos_ipc::IpcError::InvalidStateTransition));
        assert_eq!(st.coord.destroy_process(b1_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));
    }

    assert_eq!(global_dispatch_next().unwrap().0, b2_pid);
    {
        let mut f_r2 = make_frame(OpSelector::EndpointRecv, [1, CD_BUF_VA, 32, 0, CD_META_VA, 0]);
        test_dispatch_syscall(b2_pid, Epoch::INITIAL, &mut f_r2);
        let mut f_len2 = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0]);
        test_dispatch_syscall(b2_pid, Epoch::INITIAL, &mut f_len2);
        assert_eq!(f_r2.ret_status, SyscallStatus::Ok as u64);
        assert_eq!((f_len2.ret_status, f_len2.ret_val), (SyscallStatus::Ok as u64, payload.len() as u64));
    }
    {
        let mut st = KERNEL_STATE.lock();
        let _ = close_ep_sync_count(&mut st.coord, rep2_ep, &mut mapper, phys_alloc).unwrap();
    }
    {
        let mut f_post = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0]);
        test_dispatch_syscall(b2_pid, Epoch::INITIAL, &mut f_post);
        assert_eq!(f_post.ret_status, SyscallStatus::InvalidCapability as u64);
    }
    {
        let mut st = KERNEL_STATE.lock();
        assert_eq!(destroy_global_proc(&mut st, b2_pid, Epoch::INITIAL, &mut mapper, phys_alloc), epc(2));
        assert_eq!(destroy_global_proc(&mut st, c_pid, Epoch::INITIAL, &mut mapper, phys_alloc), epc(2));
        let _ = close_ep_sync_count(&mut st.coord, cmd1_ep, &mut mapper, phys_alloc).unwrap();
        let _ = close_ep_sync_count(&mut st.coord, rep1_ep, &mut mapper, phys_alloc).unwrap();
        let _ = close_ep_sync_count(&mut st.coord, cmd2_ep, &mut mapper, phys_alloc).unwrap();
        assert!(st.verify_invariants_smp().is_ok());
    }
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(htrace::active_session_count(), sessions_before);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (B-1.5 fault/close_ep lease auto-revoke + A-1.9 Byzantine Rebind/CapTransfer PermissionDenied + 0 leaks)"
    );
}

// ═══════════════════════════════════════════════════════════════════════════════
// HALOS v0.6-M2 WAVE 2a MANDATORY BARE-METAL EXIT GATE TEST
// ═══════════════════════════════════════════════════════════════════════════════

const M2A_BULK_BASE_VA: u64 = 0x0060_0000;
const M2A_BULK_REGION_BYTES: u64 = 18 * (FRAME_SIZE as u64);
const M2A_META_VA: u64 = 0x0064_0000;
const M2A_INFO_VA: u64 = M2A_META_VA + 256;
const M2A_DMA_INFO_VA: u64 = M2A_META_VA + 512;

static M2A_AP_ROOT_PTR: AtomicUsize = AtomicUsize::new(0);

fn m2a_enter_leave_root_on_ap(core_id: usize) {
    let ptr = M2A_AP_ROOT_PTR.load(Ordering::Acquire) as *const X86PublishedRoot;
    assert!(!ptr.is_null());
    // SAFETY: `ptr` points to a live pinned `X86PublishedRoot` installed for this AP test hook.
    let root = unsafe { &*ptr };
    // SAFETY: AP `core_id` temporarily enters the published root to stamp `ever_loaded_cpus`.
    unsafe { root.enter_published_root(core_id); }
    // SAFETY: Matches the immediate `enter_published_root(core_id)` above on the same core.
    unsafe { root.leave_published_root(core_id); }
}

fn m2a_spawn_proc(
    st: &mut crate::kernel::scheduler::GlobalKernelState,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    dom_h: DomainHandle,
    spec: (ProcessId, halos_abi::PciBdf, bool, bool, bool),
) {
    let (p, mock_bdf, can_dma, with_device, enqueue) = spec;
    let nop_img: [u8; 4] = [0x90, 0x90, 0x0F, 0x0B];
    st.coord.create_process_shell(
        CreateProcessShellSpec { pid: p, epoch: Epoch::INITIAL, domain: dom_h, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
        |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
    ).unwrap();
    *manifest = ManifestBuf::new(p, Epoch::INITIAL, ProgramAbi::systemv_amd64(16), CODE_VA);
    manifest.stack.size = 64 * 1024;
    manifest.push_segment(Segment { virt_addr: CODE_VA, file_size: nop_img.len() as u64, mem_size: FRAME_SIZE as u64, source_offset: 0, perms: SegmentPerms::ReadExecute }).unwrap();
    manifest.push_segment(Segment { virt_addr: M2A_BULK_BASE_VA, file_size: 0, mem_size: M2A_BULK_REGION_BYTES, source_offset: 0, perms: SegmentPerms::ReadWrite }).unwrap();
    manifest.push_segment(Segment { virt_addr: M2A_META_VA, file_size: 0, mem_size: FRAME_SIZE as u64, source_offset: 0, perms: SegmentPerms::ReadWrite }).unwrap();
    let muts_dev = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(980), rights: EpRights::SendRecv }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(981), rights: EpRights::SendRecv }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf: mock_bdf, iommu_domain: dom(980), rights: if can_dma { IoClass::MMIO.union(IoClass::DMA) } else { IoClass::MMIO } }) },
    ];
    let muts: &[SlotMutation] = if with_device { &muts_dev } else { &muts_dev[..2] };
    let resolved = ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, dom_h, dom_h, None, muts).unwrap();
    let req = ConstructRequest {
        pid: p, epoch: Epoch::INITIAL, target_domain: dom_h, grant_domain: dom_h, manifest,
        budget: ResourceBudget { arena_bytes: 4096, stack_bytes: 64 * 1024, max_regions: 12, poll_quota_tsc: 0 },
        image_bytes: &nop_img, install_mutations: muts, allow_systemv_amd64: true,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT, core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&req, None, (mapper, phys_alloc), |s, r| resolved.resolve(s, r)).unwrap();
    st.coord.activate_process(p, Epoch::INITIAL, ep(980), Priority::DEFAULT).unwrap();
    if enqueue {
        let _ = enqueue_runnable_under_lock(st, p.slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }
}

fn m2a_verify_direct_rendezvous(
    phys_alloc: &'static FrameAllocator,
    io_mapper: &mut X86PageMapper,
    master_cr3: u64,
    tx_64k: &mut [u8; 65_536],
    rx_64k: &mut [u8; 65_536],
) {
    let (sender_pid, receiver_pid) = (pid(26), pid(27));
    let mut tx_512 = [0u8; 512];
    for (i, b) in tx_512.iter_mut().enumerate() {
        *b = u8::try_from((i * 53 + 7) & 0xFF).unwrap();
    }
    for (i, b) in tx_64k.iter_mut().enumerate() {
        *b = u8::try_from(((i * 197 + 29) ^ (i >> 7)) & 0xFF).unwrap();
    }
    let (src_64k_va, dst_64k_va) = (M2A_BULK_BASE_VA + 211, M2A_BULK_BASE_VA + 137);
    {
        let st = KERNEL_STATE.lock();
        let s_pm = st.coord.runtime().proc_mem(sender_pid, Epoch::INITIAL).unwrap();
        write_virt_bytes(io_mapper, &s_pm.space.root, M2A_META_VA, &tx_512).unwrap();
        write_virt_bytes(io_mapper, &s_pm.space.root, src_64k_va, tx_64k).unwrap();
    }
    assert_eq!(global_dispatch_next().unwrap().0, sender_pid);
    global_yield_running(sender_pid, Epoch::INITIAL);
    assert_eq!(global_dispatch_next().unwrap().0, receiver_pid);

    let mut f_park = make_frame(OpSelector::EndpointRecv, [1, M2A_META_VA, 512, RecvMode::Blocking as u64, M2A_META_VA + 1024, 0]);
    assert!(test_dispatch_syscall(receiver_pid, Epoch::INITIAL, &mut f_park));
    assert_eq!(global_dispatch_next().unwrap().0, sender_pid);
    let free_before_direct = phys_alloc.free_frame_count();
    let mut f_send = make_frame(OpSelector::EndpointSend, [1, M2A_META_VA, 512, 0xA512, 0, 0]);
    test_dispatch_syscall(sender_pid, Epoch::INITIAL, &mut f_send);
    assert_eq!((f_send.ret_status, f_send.ret_val), (SyscallStatus::Ok as u64, 512));
    assert_eq!((active_cr3_phys(), phys_alloc.free_frame_count()), (master_cr3, free_before_direct));
    global_yield_running(sender_pid, Epoch::INITIAL);
    assert_eq!(global_dispatch_next().unwrap().0, receiver_pid);
    {
        let st = KERNEL_STATE.lock();
        let body = st.coord.runtime().processes().get_live(receiver_pid, Epoch::INITIAL).unwrap().body().unwrap();
        assert_eq!((body.ctx.regs.rax, body.ctx.regs.rdx), (512, SyscallStatus::Ok as u64));
        let (mut rx_512, mut meta_raw) = ([0u8; 512], [0u8; RECV_META_WIRE_SIZE]);
        read_virt_bytes(io_mapper, &body.mem.space.root, M2A_META_VA, &mut rx_512).unwrap();
        read_virt_bytes(io_mapper, &body.mem.space.root, M2A_META_VA + 1024, &mut meta_raw).unwrap();
        assert_eq!(rx_512, tx_512);
        let m = RecvMeta::decode_exact(&meta_raw).unwrap();
        assert_eq!((m.tag, m.len, m.sender_pid), (0xA512, 512, sender_pid));
        assert!(!m.flags.contains(RecvFlags::TIER_B_BULK));
    }

    let mut f_park64 = make_frame(OpSelector::EndpointRecv, [1, dst_64k_va, 65_536, RecvMode::Blocking as u64, M2A_META_VA + 1024, 0]);
    assert!(test_dispatch_syscall(receiver_pid, Epoch::INITIAL, &mut f_park64));
    assert_eq!(global_dispatch_next().unwrap().0, sender_pid);
    let mut f_send64 = make_frame(OpSelector::EndpointSend, [1, src_64k_va, 65_536, 0xB640, 0, 0]);
    test_dispatch_syscall(sender_pid, Epoch::INITIAL, &mut f_send64);
    assert_eq!((f_send64.ret_status, f_send64.ret_val), (SyscallStatus::Ok as u64, 65_536));
    assert_eq!((active_cr3_phys(), phys_alloc.free_frame_count()), (master_cr3, free_before_direct));
    global_yield_running(sender_pid, Epoch::INITIAL);
    assert_eq!(global_dispatch_next().unwrap().0, receiver_pid);
    {
        let st = KERNEL_STATE.lock();
        let body = st.coord.runtime().processes().get_live(receiver_pid, Epoch::INITIAL).unwrap().body().unwrap();
        assert_eq!((body.ctx.regs.rax, body.ctx.regs.rdx), (65_536, SyscallStatus::Ok as u64));
        read_virt_bytes(io_mapper, &body.mem.space.root, dst_64k_va, rx_64k).unwrap();
        assert_eq!(rx_64k, tx_64k);
        let mut meta_raw = [0u8; RECV_META_WIRE_SIZE];
        read_virt_bytes(io_mapper, &body.mem.space.root, M2A_META_VA + 1024, &mut meta_raw).unwrap();
        let m = RecvMeta::decode_exact(&meta_raw).unwrap();
        assert_eq!((m.tag, m.len, m.sender_pid), (0xB640, 65_536, sender_pid));
        assert!(m.flags.contains(RecvFlags::TIER_B_BULK));
    }
}

fn m2a_verify_non_ram_rejection(io_mapper: &X86PageMapper, can_dma: bool) {
    use halos_abi::{DMA_GRANT_INFO_WIRE_SIZE, DmaPerm, PCI_BAR_MAP_INFO_WIRE_SIZE};
    let (sender_pid, receiver_pid) = (pid(26), pid(27));
    global_yield_running(receiver_pid, Epoch::INITIAL);
    assert_eq!(global_dispatch_next().unwrap().0, sender_pid);

    let mut f_mmio = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IO_MAP_MMIO, 4, M2A_INFO_VA, PCI_BAR_MAP_INFO_WIRE_SIZE as u64, 0]);
    test_dispatch_syscall(sender_pid, Epoch::INITIAL, &mut f_mmio);
    assert_eq!(f_mmio.ret_status, SyscallStatus::Ok as u64);
    let mmio_va = f_mmio.ret_val;

    let mut dma_va_opt = None;
    if can_dma {
        let mut f_dma = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IO_ALLOC_DMA, 1, DmaPerm::Bidirectional as u64, M2A_DMA_INFO_VA, DMA_GRANT_INFO_WIRE_SIZE as u64]);
        test_dispatch_syscall(sender_pid, Epoch::INITIAL, &mut f_dma);
        assert_eq!(f_dma.ret_status, SyscallStatus::Ok as u64);
        let mut dma_bytes = [0u8; DMA_GRANT_INFO_WIRE_SIZE];
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(sender_pid, Epoch::INITIAL).unwrap();
        read_virt_bytes(io_mapper, &pm.space.root, M2A_DMA_INFO_VA, &mut dma_bytes).unwrap();
        dma_va_opt = Some(halos_abi::DmaGrantInfo::decode_exact(&dma_bytes).unwrap().user_va);
    }
    let guard_va = {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(sender_pid, Epoch::INITIAL).unwrap();
        let ExecState::Stackful { stack_region, .. } = pm.exec else { panic!("expected stackful process"); };
        (pm.region(stack_region).expect("stack region present").pages.start.as_usize() - FRAME_SIZE) as u64
    };
    let straddle_va = M2A_BULK_BASE_VA + M2A_BULK_REGION_BYTES - 16;
    for bad_va in [Some(mmio_va), Some(guard_va), dma_va_opt, Some(straddle_va)].into_iter().flatten() {
        let mut f_s = make_frame(OpSelector::EndpointSend, [1, bad_va, 32, 0xBAD1, 0, 0]);
        test_dispatch_syscall(sender_pid, Epoch::INITIAL, &mut f_s);
        assert_eq!(f_s.ret_status, SyscallStatus::InvalidArgument as u64);
        let mut f_r = make_frame(OpSelector::EndpointRecv, [1, bad_va, 32, 0, M2A_META_VA + 1024, 0]);
        test_dispatch_syscall(sender_pid, Epoch::INITIAL, &mut f_r);
        assert_eq!(f_r.ret_status, SyscallStatus::InvalidArgument as u64);
        let mut f_t = make_frame(OpSelector::Trace, [bad_va, 32, 0, 0, 0, 0]);
        test_dispatch_syscall(sender_pid, Epoch::INITIAL, &mut f_t);
        assert_eq!(f_t.ret_status, SyscallStatus::InvalidArgument as u64);
    }
}

fn m2a_verify_endpoint_wait_matrix(
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
) {
    let (sender_pid, receiver_pid, ep_b) = (pid(26), pid(27), ep(981));
    let mut f_q = make_frame(OpSelector::EndpointSend, [1, M2A_META_VA, 16, 0xE001, 0, 0]);
    test_dispatch_syscall(sender_pid, Epoch::INITIAL, &mut f_q);
    assert_eq!(f_q.ret_status, SyscallStatus::Ok as u64);
    global_yield_running(sender_pid, Epoch::INITIAL);
    assert_eq!(global_dispatch_next().unwrap().0, receiver_pid);

    let mut f_w = make_frame(OpSelector::EndpointWait, [1u64 << 1, u64::MAX, 0, 0, 0, 0]);
    assert!(!test_dispatch_syscall(receiver_pid, Epoch::INITIAL, &mut f_w));
    assert_eq!((f_w.ret_status, f_w.ret_val), (SyscallStatus::Ok as u64, 1u64 << 1));

    let mut f_d = make_frame(OpSelector::EndpointRecv, [1, M2A_META_VA, 64, 0, M2A_META_VA + 1024, 0]);
    test_dispatch_syscall(receiver_pid, Epoch::INITIAL, &mut f_d);
    assert_eq!((f_d.ret_status, f_d.ret_val), (SyscallStatus::Ok as u64, 16));

    let mut f_nb = make_frame(OpSelector::EndpointWait, [1u64 << 1, 0, 0, 0, 0, 0]);
    assert!(!test_dispatch_syscall(receiver_pid, Epoch::INITIAL, &mut f_nb));
    assert_eq!((f_nb.ret_status, f_nb.ret_val), (SyscallStatus::WouldBlock as u64, 0));

    let mut f_park = make_frame(OpSelector::EndpointWait, [1u64 << 1, u64::MAX, 0, 0, 0, 0]);
    assert!(test_dispatch_syscall(receiver_pid, Epoch::INITIAL, &mut f_park));
    assert_eq!(KERNEL_STATE.lock().coord.runtime().processes().get(receiver_pid).unwrap().summary_state(), ProcessState::ParkedWaitSet);

    assert_eq!(global_dispatch_next().unwrap().0, sender_pid);
    let mut f_wake = make_frame(OpSelector::EndpointSend, [1, M2A_META_VA, 12, 0xE002, 0, 0]);
    test_dispatch_syscall(sender_pid, Epoch::INITIAL, &mut f_wake);
    assert_eq!(f_wake.ret_status, SyscallStatus::Ok as u64);
    global_yield_running(sender_pid, Epoch::INITIAL);
    assert_eq!(global_dispatch_next().unwrap().0, receiver_pid);
    {
        let st = KERNEL_STATE.lock();
        let body = st.coord.runtime().processes().get_live(receiver_pid, Epoch::INITIAL).unwrap().body().unwrap();
        assert_eq!((body.ctx.regs.rax, body.ctx.regs.rdx), (1u64 << 1, SyscallStatus::Ok as u64));
    }
    let mut f_dr = make_frame(OpSelector::EndpointRecv, [1, M2A_META_VA, 64, 0, M2A_META_VA + 1024, 0]);
    test_dispatch_syscall(receiver_pid, Epoch::INITIAL, &mut f_dr);
    assert_eq!((f_dr.ret_status, f_dr.ret_val), (SyscallStatus::Ok as u64, 12));

    let mut f_fin = make_frame(OpSelector::EndpointWait, [1u64 << 1, 1_000, 0, 0, 0, 0]);
    assert!(test_dispatch_syscall(receiver_pid, Epoch::INITIAL, &mut f_fin));
    {
        let mut st = KERNEL_STATE.lock();
        assert!(st.coord.runtime().has_pending_finite_waiter());
        let woken_to = st.coord.tick_deadlines(u64::MAX);
        assert_eq!(woken_to.len(), 1);
        let _ = crate::kernel::scheduler::enqueue_woken_under_lock(&mut st, &woken_to);
    }
    assert_eq!(global_dispatch_next().unwrap().0, sender_pid);
    global_yield_running(sender_pid, Epoch::INITIAL);
    assert_eq!(global_dispatch_next().unwrap().0, receiver_pid);
    {
        let st = KERNEL_STATE.lock();
        let body = st.coord.runtime().processes().get_live(receiver_pid, Epoch::INITIAL).unwrap().body().unwrap();
        assert_eq!((body.ctx.regs.rax, body.ctx.regs.rdx), (0, SyscallStatus::WouldBlock as u64));
    }

    let mut f_w2 = make_frame(OpSelector::EndpointWait, [1u64 << 2, u64::MAX, 0, 0, 0, 0]);
    assert!(test_dispatch_syscall(receiver_pid, Epoch::INITIAL, &mut f_w2));
    {
        let mut st = KERNEL_STATE.lock();
        let woken = close_ep_sync(&mut st.coord, ep_b, mapper, phys_alloc).unwrap();
        let _ = crate::kernel::scheduler::enqueue_woken_under_lock(&mut st, &woken);
    }
    assert_eq!(global_dispatch_next().unwrap().0, sender_pid);
    global_yield_running(sender_pid, Epoch::INITIAL);
    assert_eq!(global_dispatch_next().unwrap().0, receiver_pid);
    {
        let st = KERNEL_STATE.lock();
        let body = st.coord.runtime().processes().get_live(receiver_pid, Epoch::INITIAL).unwrap().body().unwrap();
        assert_eq!((body.ctx.regs.rax, body.ctx.regs.rdx), (1u64 << 2, SyscallStatus::Ok as u64));
    }
    let mut f_closed = make_frame(OpSelector::EndpointRecv, [2, M2A_META_VA, 64, 0, M2A_META_VA + 1024, 0]);
    test_dispatch_syscall(receiver_pid, Epoch::INITIAL, &mut f_closed);
    assert_eq!(f_closed.ret_status, SyscallStatus::NotFound as u64);
}

#[test_case]
fn x86_v06_m2_typestate_zero_ipi_build_and_phys_map_slices() {
    use crate::arch::pci::MockPciFunctionGuard;
    use crate::arch::tlb;
    use halos_abi::PciBdf;
    static M2A_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M2A_TX_64K: Mutex<[u8; 65_536]> = Mutex::new([0u8; 65_536]);
    static M2A_RX_64K: Mutex<[u8; 65_536]> = Mutex::new([0u8; 65_536]);
    serial_print!("x86_v06_m2_typestate_zero_ipi_build_and_phys_map_slices... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let online = crate::arch::smp::online_cpu_count();
    let master_cr3 = boot_cr3_phys();
    assert_eq!(active_cr3_phys(), master_cr3);

    let mock_bdf = PciBdf::new(0, 0, 30, 0).unwrap();
    let mock_dev = MockPciFunctionGuard::synthetic_virtio_blk(mock_bdf, 0xFE00_1000, FRAME_SIZE as u64, None);
    let _mock_guard = MockPciFunctionGuard::install(&mock_dev);
    let can_dma = crate::arch::iommu::is_active() || !cfg!(feature = "require-iommu");

    reset_kernel_state_for_test(phys_alloc);
    let (mut manifest, mut tx_64k, mut rx_64k) = (M2A_MANIFEST.lock(), M2A_TX_64K.lock(), M2A_RX_64K.lock());
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut io_mapper = X86PageMapper::new(phys_alloc, 0);
    let (sender_pid, receiver_pid, probe_pid) = (pid(26), pid(27), pid(28));

    let ipis_before_construct = tlb::shootdown_ipi_count();
    {
        let mut st = KERNEL_STATE.lock();
        st.single_core_only = true;
        let dom_h = ensure_domain(&mut st.coord, dom(980), DomainPolicy::SENTINEL_CORE_ROOT);
        st.coord.create_endpoint(ep(980), dom_h, Epoch::INITIAL).unwrap();
        st.coord.create_endpoint(ep(981), dom_h, Epoch::INITIAL).unwrap();
        m2a_spawn_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, dom_h, (sender_pid, mock_bdf, can_dma, true, true));
        m2a_spawn_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, dom_h, (receiver_pid, mock_bdf, can_dma, false, true));
        m2a_spawn_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, dom_h, (probe_pid, mock_bdf, can_dma, false, false));
        assert_eq!(tlb::shootdown_ipi_count(), ipis_before_construct);

        let ipis_before_unloaded = tlb::shootdown_ipi_count();
        assert_eq!(st.coord.destroy_process(probe_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));
        assert_eq!(tlb::shootdown_ipi_count(), ipis_before_unloaded);
    }

    m2a_verify_direct_rendezvous(phys_alloc, &mut io_mapper, master_cr3, &mut rx_64k, &mut tx_64k);
    m2a_verify_non_ram_rejection(&io_mapper, can_dma);
    m2a_verify_endpoint_wait_matrix(&mut mapper, phys_alloc);

    {
        let st = KERNEL_STATE.lock();
        let r_root = &st.coord.runtime().proc_mem(receiver_pid, Epoch::INITIAL).unwrap().space.root;
        M2A_AP_ROOT_PTR.store(core::ptr::from_ref::<X86PublishedRoot>(r_root) as usize, Ordering::Release);
        crate::arch::smp::run_on_all_aps(m2a_enter_leave_root_on_ap);
        M2A_AP_ROOT_PTR.store(0, Ordering::Release);
        assert_eq!((r_root.active_cpus(), r_root.ever_loaded_cpus()), (0, (1u64 << online) - 1));
    }
    let ipis_before_remote = tlb::shootdown_ipi_count();
    {
        let mut st = KERNEL_STATE.lock();
        assert_eq!(destroy_global_proc(&mut st, receiver_pid, Epoch::INITIAL, &mut mapper, phys_alloc), epc(2));
    }
    let destroy_ipis = tlb::shootdown_ipi_count() - ipis_before_remote;
    assert_eq!(destroy_ipis, u64::from(online > 1));
    {
        let mut st = KERNEL_STATE.lock();
        assert_eq!(destroy_global_proc(&mut st, sender_pid, Epoch::INITIAL, &mut mapper, phys_alloc), epc(2));
        let _ = close_ep_sync_count(&mut st.coord, ep(980), &mut mapper, phys_alloc).unwrap();
        assert!(st.verify_invariants_smp().is_ok());
    }
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (0-IPI build, {}-IPI remote destroy [<=1], 512B+64KiB 17-page PHYS_MAP_BASE rendezvous, MMIO/Guard/DMA rejected, EndpointWait ready/park/timeout/PeerClosed, 0 leaks)",
        destroy_ipis
    );
}

// ═══════════════════════════════════════════════════════════════════════════════
// HALOS v0.6-M2 WAVE 2b MANDATORY LIVE 4-CORE SMP CONTENTION GATE
// ═══════════════════════════════════════════════════════════════════════════════

const M2B_BULK_VA: u64 = 0x0060_0000;
const M2B_BULK_LEN: u64 = 65_536;
const M2B_INLINE_VA: u64 = 0x0062_0000;
const M2B_META_VA: u64 = M2B_INLINE_VA + 2048;
const M2B_SUP_WIRE_VA: u64 = 0x0064_0000;
const M2B_INLINE_CANARY: u64 = 0x5120_CAFE_BABE_0001;
const M2B_BULK_TAIL_CANARY: u64 = 0x6400_BEEF_DEAD_FFFF;
const M2B_ROUNDS: u32 = 4;

static M2B_AP_ROOT_PTR: AtomicUsize = AtomicUsize::new(0);

fn m2b_enter_leave_root_on_ap(core_id: usize) {
    let ptr = M2B_AP_ROOT_PTR.load(Ordering::Acquire) as *const X86PublishedRoot;
    assert!(!ptr.is_null());
    // SAFETY: `ptr` points to a live pinned `X86PublishedRoot` installed for this AP test hook.
    let root = unsafe { &*ptr };
    // SAFETY: AP `core_id` temporarily enters the published root to stamp `ever_loaded_cpus`.
    unsafe { root.enter_published_root(core_id); }
    // SAFETY: Matches the immediate `enter_published_root(core_id)` above on the same core.
    unsafe { root.leave_published_root(core_id); }
}

fn m2b_build_worker_asms(sender_asm: &mut R3Asm, recv_asm: &mut R3Asm, fault_asm: &mut R3Asm) {
    sender_asm.reset();
    sender_asm.emit_loop(M2B_ROUNDS, |a| {
        a.emit_busy_spin(4_000);
        a.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointSend as u64, args: [1, M2B_INLINE_VA, 512, 0x5120, 0, 0], expect_rax: 512, expect_rdx: 0 });
        a.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointSend as u64, args: [1, M2B_BULK_VA, M2B_BULK_LEN, 0x6400, 0, 0], expect_rax: M2B_BULK_LEN, expect_rdx: 0 });
        a.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointWait as u64, args: [1u64 << 2, u64::MAX, 0, 0, 0, 0], expect_rax: 1u64 << 2, expect_rdx: 0 });
        a.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointRecv as u64, args: [2, M2B_INLINE_VA + 1024, 64, 0, M2B_META_VA, 0], expect_rax: 16, expect_rdx: 0 });
        a.emit_syscall_expect_ok(OpSelector::Yield as u64, [0; 6]);
    });
    sender_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::ProcessExit as u64, args: [0; 6], expect_rax: 0, expect_rdx: 0 });
    sender_asm.emit_ud2();

    recv_asm.reset();
    recv_asm.emit_loop(M2B_ROUNDS, |a| {
        a.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointWait as u64, args: [1u64 << 1, u64::MAX, 0, 0, 0, 0], expect_rax: 1u64 << 1, expect_rdx: 0 });
        a.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointRecv as u64, args: [1, M2B_INLINE_VA, 512, RecvMode::Blocking as u64, M2B_META_VA, 0], expect_rax: 512, expect_rdx: 0 });
        a.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointRecv as u64, args: [1, M2B_BULK_VA, M2B_BULK_LEN, RecvMode::Blocking as u64, M2B_META_VA + 64, 0], expect_rax: M2B_BULK_LEN, expect_rdx: 0 });
        a.emit_check_mem_u64(M2B_INLINE_VA, M2B_INLINE_CANARY);
        a.emit_check_mem_u64(M2B_BULK_VA + M2B_BULK_LEN - 8, M2B_BULK_TAIL_CANARY);
        a.emit_busy_spin(4_000);
        a.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointSend as u64, args: [2, M2B_INLINE_VA, 16, 0xAC00, 0, 0], expect_rax: 16, expect_rdx: 0 });
        a.emit_syscall_expect_ok(OpSelector::Yield as u64, [0; 6]);
    });
    recv_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::ProcessExit as u64, args: [0; 6], expect_rax: 0, expect_rdx: 0 });
    recv_asm.emit_ud2();

    fault_asm.reset();
    fault_asm.emit_busy_spin(3_000);
    fault_asm.emit_syscall_expect_ok(OpSelector::Yield as u64, [0; 6]);
    fault_asm.emit_busy_spin(3_000);
    fault_asm.emit_ud2();
}

fn m2b_build_sup_asm(
    sup_asm: &mut R3Asm,
    sup_wire_page: &mut [u8; FRAME_SIZE],
    dyn_victim_pids: &[ProcessId; 3],
) {
    use halos_abi::privileged::ConstructAddressSpaceCmd;
    static M2B_SUP_CMD: Mutex<ConstructAddressSpaceCmd> = Mutex::new(ConstructAddressSpaceCmd::new(pid(1), Epoch::INITIAL, CapSlot(0), EMPTY_MANIFEST, DEFAULT_BUDGET));
    sup_wire_page.fill(0);
    sup_asm.reset();
    let mut cmd = M2B_SUP_CMD.lock();
    let mut wire_off = 0usize;
    let (domain, fault_ep) = (dom(990), ep(998));
    for (idx, &vpid) in dyn_victim_pids.iter().enumerate() {
        let create_cmd = halos_abi::privileged::CreateProcessCmd::new(vpid, Epoch::INITIAL, domain, 10);
        let create_va = M2B_SUP_WIRE_VA + wire_off as u64;
        let create_len = create_cmd.encode_to_slice(&mut sup_wire_page[wire_off..]).unwrap();
        wire_off = (wire_off + create_len + 7) & !7;

        cmd.pid = vpid;
        cmd.epoch = Epoch::INITIAL;
        cmd.source_image_slot = CapSlot(2);
        cmd.synth_va_base = 0;
        cmd.budget = ResourceBudget { arena_bytes: 4096, stack_bytes: 8 * 1024, max_regions: 8, poll_quota_tsc: 0 };
        cmd.mutation_count = 0;
        cmd.rehydrate_frame = None;
        fill_native_manifest(&mut cmd.manifest, vpid, Epoch::INITIAL, CODE_VA, 4, &[]);
        cmd.manifest.abi = ProgramAbi::halos_rune_stackful(2);
        cmd.manifest.stack.size = 8 * 1024;
        let construct_va = M2B_SUP_WIRE_VA + wire_off as u64;
        let construct_len = cmd.encode_to_slice(&mut sup_wire_page[wire_off..]).unwrap();
        wire_off = (wire_off + construct_len + 7) & !7;

        sup_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::CreateProcess as u64, args: [1, create_va, create_len as u64, 0, 0, 0], expect_rax: vpid.get(), expect_rdx: 0 });
        sup_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::ConstructAddressSpace as u64, args: [1, construct_va, construct_len as u64, 0, 0, 0], expect_rax: vpid.get(), expect_rdx: 0 });
        sup_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::ActivateProcess as u64, args: [1, vpid.get(), Epoch::INITIAL.get(), fault_ep.get(), 0, 0], expect_rax: vpid.get(), expect_rdx: 0 });
        sup_asm.emit_busy_spin(8_000);
        if idx == 0 {
            sup_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::SuspendProcess as u64, args: [1, vpid.get(), Epoch::INITIAL.get(), 0, 0, 0], expect_rax: vpid.get(), expect_rdx: 0 });
            sup_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::ActivateProcess as u64, args: [1, vpid.get(), Epoch::INITIAL.get(), fault_ep.get(), 0, 0], expect_rax: vpid.get(), expect_rdx: 0 });
            sup_asm.emit_busy_spin(8_000);
        }
        sup_asm.emit_syscall_expect_ok(OpSelector::DestroyProcess as u64, [1, vpid.get(), Epoch::INITIAL.get(), 0, 0, 0]);
    }
    sup_asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::ProcessExit as u64, args: [0; 6], expect_rax: 0, expect_rdx: 0 });
    sup_asm.emit_ud2();
}

fn m2b_spawn_smp_worker(
    st: &mut crate::kernel::scheduler::GlobalKernelState,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    dom_h: DomainHandle,
    spec: (ProcessId, EndpointId, Option<EndpointId>, bool, bool),
    image: &[u8],
) {
    let (p, ep1, ep2, map_bulk, enqueue_core0) = spec;
    st.coord.create_process_shell(
        CreateProcessShellSpec { pid: p, epoch: Epoch::INITIAL, domain: dom_h, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
        |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
    ).unwrap();
    *manifest = ManifestBuf::new(p, Epoch::INITIAL, ProgramAbi::systemv_amd64(4), CODE_VA);
    manifest.stack.size = 16 * 1024;
    manifest.push_segment(Segment { virt_addr: CODE_VA, file_size: image.len() as u64, mem_size: FRAME_SIZE as u64, source_offset: 0, perms: SegmentPerms::ReadExecute }).unwrap();
    if map_bulk {
        manifest.push_segment(Segment { virt_addr: M2B_BULK_VA, file_size: 0, mem_size: M2B_BULK_LEN, source_offset: 0, perms: SegmentPerms::ReadWrite }).unwrap();
        manifest.push_segment(Segment { virt_addr: M2B_INLINE_VA, file_size: 0, mem_size: FRAME_SIZE as u64, source_offset: 0, perms: SegmentPerms::ReadWrite }).unwrap();
    }
    let muts2 = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep1, rights: EpRights::SendRecv }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep2.unwrap_or(ep1), rights: EpRights::SendRecv }) },
    ];
    let muts: &[SlotMutation] = if ep2.is_some() { &muts2 } else { &muts2[..1] };
    let resolved = ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, dom_h, dom_h, None, muts).unwrap();
    let req = ConstructRequest {
        pid: p, epoch: Epoch::INITIAL, target_domain: dom_h, grant_domain: dom_h, manifest,
        budget: ResourceBudget { arena_bytes: 4096, stack_bytes: 16 * 1024, max_regions: 12, poll_quota_tsc: 0 },
        image_bytes: image, install_mutations: muts, allow_systemv_amd64: true,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT, core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&req, None, (mapper, phys_alloc), |s, r| resolved.resolve(s, r)).unwrap();
    if enqueue_core0 {
        st.coord.activate_process(p, Epoch::INITIAL, ep1, Priority::DEFAULT).unwrap();
        let mut rq0 = percpu::by_id(0).local_runq.lock();
        rq0.enqueue_with_epoch(p.slot_index(), Epoch::INITIAL, Priority::DEFAULT).unwrap();
        st.coord.runtime_mut().set_enqueued_core(p.slot_index(), Some(0));
    }
}

fn m2b_spawn_all_smp_procs(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    victim_reg: &'static BootModuleRegistry,
    victim_mod_id: ModuleId,
    asms: (&[u8], &[u8], &[u8], &[u8]),
    seeds: (&[u8; 512], &[u8; FRAME_SIZE], &[u8; FRAME_SIZE]),
) {
    let (domain, fault_ep, sup_pid, probe_pid) = (dom(990), ep(998), pid(41), pid(40));
    let req_eps = [ep(990), ep(991), ep(992), ep(993)];
    let ack_eps = [ep(994), ep(995), ep(996), ep(997)];
    let sender_pids = [pid(30), pid(31), pid(32), pid(33)];
    let recv_pids = [pid(34), pid(35), pid(36), pid(37)];
    let fault_pids = [pid(38), pid(39)];

    let mut st = KERNEL_STATE.lock();
    st.modules = Some(victim_reg);
    st.single_core_only = false;
    let dom_h = ensure_domain(&mut st.coord, domain, DomainPolicy::SENTINEL_CORE_ROOT);
    for &e in req_eps.iter().chain(ack_eps.iter()) {
        st.coord.create_endpoint(e, dom_h, Epoch::INITIAL).unwrap();
    }
    st.coord.create_endpoint(fault_ep, dom_h, Epoch::INITIAL).unwrap();

    for i in 0..4 {
        m2b_spawn_smp_worker(&mut st, mapper, phys_alloc, manifest, dom_h, (sender_pids[i], req_eps[i], Some(ack_eps[i]), true, true), asms.0);
        {
            let pm = st.coord.runtime().proc_mem(sender_pids[i], Epoch::INITIAL).unwrap();
            write_virt_bytes(mapper, &pm.space.root, M2B_INLINE_VA, seeds.0).unwrap();
            write_virt_bytes(mapper, &pm.space.root, M2B_BULK_VA + M2B_BULK_LEN - FRAME_SIZE as u64, seeds.1).unwrap();
        }
        m2b_spawn_smp_worker(&mut st, mapper, phys_alloc, manifest, dom_h, (recv_pids[i], req_eps[i], Some(ack_eps[i]), true, true), asms.1);
    }
    for &fp in &fault_pids {
        m2b_spawn_smp_worker(&mut st, mapper, phys_alloc, manifest, dom_h, (fp, fault_ep, None, false, true), asms.2);
    }
    m2b_spawn_smp_worker(&mut st, mapper, phys_alloc, manifest, dom_h, (probe_pid, fault_ep, None, false, false), &[0x0F, 0x0B]);

    st.coord.create_process_shell(
        CreateProcessShellSpec { pid: sup_pid, epoch: Epoch::INITIAL, domain: dom_h, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
        |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
    ).unwrap();
    fill_native_manifest(manifest, sup_pid, Epoch::INITIAL, CODE_VA, asms.3.len() as u64, &[M2B_SUP_WIRE_VA]);
    manifest.abi = ProgramAbi::systemv_amd64(4);
    manifest.cspace_slot_count = 0;
    manifest.cspace_layout.fill(CSpaceSlotSpec::EMPTY);
    manifest.stack.size = 16 * 1024;
    let sup_muts = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: domain, rights: CapClass::SENTINEL_CORE }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id: victim_mod_id }) },
    ];
    let resolved_sup = ResolvedGrantTable::prepare(st.coord.runtime_mut(), Some(victim_reg), dom_h, dom_h, None, &sup_muts).unwrap();
    let sup_req = ConstructRequest {
        pid: sup_pid, epoch: Epoch::INITIAL, target_domain: dom_h, grant_domain: dom_h, manifest,
        budget: ResourceBudget { arena_bytes: 4096, stack_bytes: 16 * 1024, max_regions: 12, poll_quota_tsc: 0 },
        image_bytes: asms.3, install_mutations: &sup_muts, allow_systemv_amd64: true,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT, core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&sup_req, None, (mapper, phys_alloc), |s, r| resolved_sup.resolve(s, r)).unwrap();
    {
        let pm = st.coord.runtime().proc_mem(sup_pid, Epoch::INITIAL).unwrap();
        write_virt_bytes(mapper, &pm.space.root, M2B_SUP_WIRE_VA, seeds.2).unwrap();
    }
    st.coord.activate_process(sup_pid, Epoch::INITIAL, fault_ep, Priority::DEFAULT).unwrap();
    let mut rq0 = percpu::by_id(0).local_runq.lock();
    rq0.enqueue_with_epoch(sup_pid.slot_index(), Epoch::INITIAL, Priority::DEFAULT).unwrap();
    st.coord.runtime_mut().set_enqueued_core(sup_pid.slot_index(), Some(0));
}

#[test_case]
fn x86_v06_m2_smp_4core_concurrent_ring3_ipc_and_steal() {
    use crate::arch::tlb;
    static M2B_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M2B_SENDER_ASM: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static M2B_RECV_ASM: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static M2B_FAULT_ASM: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static M2B_SUP_ASM: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static M2B_BULK_PAGE: Mutex<[u8; FRAME_SIZE]> = Mutex::new([0u8; FRAME_SIZE]);
    static mut M2B_VICTIM_BUNDLE: [u8; 256] = [0u8; 256];
    static M2B_VICTIM_REG: StaticTestRegistry = StaticTestRegistry::new();
    static M2B_SUP_WIRE_PAGE: Mutex<[u8; FRAME_SIZE]> = Mutex::new([0u8; FRAME_SIZE]);
    serial_print!("x86_v06_m2_smp_4core_concurrent_ring3_ipc_and_steal... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let online_cpus = crate::arch::smp::online_cpu_count();
    assert!(online_cpus >= 2, "SMP contention gate requires >= 2 online CPUs");

    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let victim_bundle_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M2B_VICTIM_BUNDLE);
        let total = build_single_entry_test_bundle(buf, "smp-victim.bin", &[0xF3, 0x90, 0xEB, 0xFC]);
        &buf[..total]
    };
    // SAFETY: Test-private `StaticTestRegistry` is populated once on BSP with no concurrent readers.
    let victim_reg = unsafe { M2B_VICTIM_REG.load_static(victim_bundle_slice) };
    let victim_mod = victim_reg.find_by_name("smp-victim.bin").unwrap();

    let (mut sender_asm, mut recv_asm, mut fault_asm) = (M2B_SENDER_ASM.lock(), M2B_RECV_ASM.lock(), M2B_FAULT_ASM.lock());
    m2b_build_worker_asms(&mut sender_asm, &mut recv_asm, &mut fault_asm);
    let dyn_victim_pids = [pid(42), pid(43), pid(44)];
    let (mut sup_wire_page, mut sup_asm) = (M2B_SUP_WIRE_PAGE.lock(), M2B_SUP_ASM.lock());
    m2b_build_sup_asm(&mut sup_asm, &mut sup_wire_page, &dyn_victim_pids);

    let mut manifest = M2B_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut bulk_tail = M2B_BULK_PAGE.lock();
    bulk_tail.fill(0xA5);
    bulk_tail[FRAME_SIZE - 8..FRAME_SIZE].copy_from_slice(&M2B_BULK_TAIL_CANARY.to_le_bytes());
    let mut inline_seed = [0u8; 512];
    inline_seed.fill(0x5A);
    inline_seed[0..8].copy_from_slice(&M2B_INLINE_CANARY.to_le_bytes());

    let ipis_before_construct = tlb::shootdown_ipi_count();
    m2b_spawn_all_smp_procs(
        phys_alloc, &mut mapper, &mut manifest, victim_reg, victim_mod.module_id,
        (sender_asm.as_slice(), recv_asm.as_slice(), fault_asm.as_slice(), sup_asm.as_slice()),
        (&inline_seed, &bulk_tail, &sup_wire_page),
    );
    assert_eq!(tlb::shootdown_ipi_count(), ipis_before_construct);

    let stats = run_smp_scheduler(SmpRunConfig { timer_quantum: 50_000, stop_on_fault: false, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: false });
    for (c, &dispatches) in stats.per_cpu_dispatches.iter().enumerate().take(online_cpus) {
        assert!(dispatches > 0, "SMP contention gate: core {c} dispatched 0 slices");
    }
    assert_eq!(stats.faults_handled, 2, "exactly 2 ud2 workers must fault");

    let (probe_pid, sup_pid) = (pid(40), pid(41));
    {
        let st = KERNEL_STATE.lock();
        for p in [pid(30), pid(31), pid(32), pid(33), pid(34), pid(35), pid(36), pid(37), sup_pid] {
            assert_eq!(st.coord.runtime().processes().get(p).unwrap().summary_state(), ProcessState::Exited);
        }
        for fp in [pid(38), pid(39)] {
            assert_eq!(st.coord.runtime().processes().get(fp).unwrap().summary_state(), ProcessState::Faulted);
        }
        for vpid in dyn_victim_pids {
            assert!(st.coord.runtime().processes().get(vpid).is_none());
        }
        assert!(st.verify_invariants_smp().is_ok());
        let p_root = &st.coord.runtime().proc_mem(probe_pid, Epoch::INITIAL).unwrap().space.root;
        M2B_AP_ROOT_PTR.store(core::ptr::from_ref::<X86PublishedRoot>(p_root) as usize, Ordering::Release);
        crate::arch::smp::run_on_all_aps(m2b_enter_leave_root_on_ap);
        M2B_AP_ROOT_PTR.store(0, Ordering::Release);
        assert_eq!(p_root.active_cpus(), 0);
    }

    let ipis_before_destroy = tlb::shootdown_ipi_count();
    assert_eq!(KERNEL_STATE.lock().coord.destroy_process(probe_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));
    let destroy_ipis = tlb::shootdown_ipi_count() - ipis_before_destroy;
    assert!(destroy_ipis <= 1);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (online_cpus={}, cpu_dispatches={:?}, slices={}, preempts={}, faults={}, destroy_ipis={}, 3 live cross-core spawn/destroy victims, 0 staging IPIs, 0 leaks)",
        online_cpus, &stats.per_cpu_dispatches[..online_cpus], stats.slices, stats.preemptions, stats.faults_handled, destroy_ipis
    );
}

fn m2_build_quota_abi_asm(
    asm_buf: &mut R3Asm,
    domain: DomainId,
    quota_ep: EndpointId,
    bad_quota_ep: EndpointId,
    rebind_len: usize,
) {
    const TX_VA: u64 = 0x0060_0000;
    const RX_VA: u64 = 0x0061_0000;
    const META_VA: u64 = 0x0062_0000;
    const REBIND_VA: u64 = 0x0062_0400;
    const PAYLOAD_CANARY: u64 = 0xCAFE_4096_DEAD_BEEF;
    asm_buf.reset();
    asm_buf.emit_syscall_expect(SyscallExpect { sel: OpSelector::CapInvoke as u64, args: [1, cap_invoke::CREATE_ENDPOINT, bad_quota_ep.get(), domain.get(), 0, u64::from(halos_ipc::MAX_ENDPOINT_BULK_QUOTA) + 1], expect_rax: 0, expect_rdx: SyscallStatus::InvalidArgument as u64 });
    asm_buf.emit_syscall_expect(SyscallExpect { sel: OpSelector::CapInvoke as u64, args: [1, cap_invoke::CREATE_ENDPOINT, quota_ep.get(), domain.get(), 0, 2], expect_rax: quota_ep.get(), expect_rdx: SyscallStatus::Ok as u64 });
    asm_buf.emit_syscall_expect(SyscallExpect { sel: OpSelector::RebindCapabilities as u64, args: [1, REBIND_VA, rebind_len as u64, 0, 0, 0], expect_rax: 1, expect_rdx: SyscallStatus::Ok as u64 });
    asm_buf.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointSend as u64, args: [2, TX_VA, 4096, 0x4096, 0, 0], expect_rax: 4096, expect_rdx: SyscallStatus::Ok as u64 });
    asm_buf.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointSend as u64, args: [2, TX_VA, 8192, 0x8192, 0, 0], expect_rax: 0, expect_rdx: SyscallStatus::CapacityExceeded as u64 });
    asm_buf.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointRecv as u64, args: [2, RX_VA, 64, RecvMode::NonBlocking as u64, META_VA, 0], expect_rax: 0, expect_rdx: SyscallStatus::CapacityExceeded as u64 });
    asm_buf.emit_check_mem_u64(META_VA + 24, (4096u64 << 32) | 0x4096u64);
    asm_buf.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointRecv as u64, args: [2, RX_VA, 4096, RecvMode::NonBlocking as u64, META_VA + 64, 0], expect_rax: 4096, expect_rdx: SyscallStatus::Ok as u64 });
    asm_buf.emit_check_mem_u64(RX_VA, PAYLOAD_CANARY);
    asm_buf.emit_syscall_expect(SyscallExpect { sel: OpSelector::ProcessExit as u64, args: [0; 6], expect_rax: 0, expect_rdx: 0 });
    asm_buf.emit_ud2();
}

#[test_case]
fn x86_v06_m2_endpoint_recv_capacity_exceeded_and_create_endpoint_quota() {
    const TX_VA: u64 = 0x0060_0000;
    const RX_VA: u64 = 0x0061_0000;
    const META_VA: u64 = 0x0062_0000;
    const REBIND_VA: u64 = 0x0062_0400;
    const PAYLOAD_CANARY: u64 = 0xCAFE_4096_DEAD_BEEF;
    static ABI_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static ABI_ASM: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static ABI_TX_PAGE: Mutex<[u8; FRAME_SIZE]> = Mutex::new([0u8; FRAME_SIZE]);
    serial_print!("x86_v06_m2_endpoint_recv_capacity_exceeded_and_create_endpoint_quota... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let (domain, worker_pid, ctrl_ep, quota_ep, bad_quota_ep) = (dom(995), pid(50), ep(999), ep(1000), ep(1001));

    let mut rebind_cmd = halos_abi::privileged::RebindCapabilitiesCmd::new(worker_pid, Epoch::INITIAL);
    rebind_cmd.push_mutation(SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: quota_ep, rights: EpRights::SendRecv }) }).unwrap();
    let mut rebind_wire = [0u8; 128];
    let rebind_len = rebind_cmd.encode_to_slice(&mut rebind_wire).unwrap();

    let mut asm_buf = ABI_ASM.lock();
    m2_build_quota_abi_asm(&mut asm_buf, domain, quota_ep, bad_quota_ep, rebind_len);

    let mut manifest = ABI_MANIFEST.lock();
    let mut tx_page = ABI_TX_PAGE.lock();
    tx_page.fill(0x3C);
    tx_page[0..8].copy_from_slice(&PAYLOAD_CANARY.to_le_bytes());

    {
        let mut st = KERNEL_STATE.lock();
        st.single_core_only = true;
        let dom_h = ensure_domain(&mut st.coord, domain, DomainPolicy::SENTINEL_CORE_ROOT);
        st.coord.create_endpoint(ctrl_ep, dom_h, Epoch::INITIAL).unwrap();
        let mut mapper = X86PageMapper::new(phys_alloc, 0);
        st.coord.create_process_shell(
            CreateProcessShellSpec { pid: worker_pid, epoch: Epoch::INITIAL, domain: dom_h, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
            |_, _| Err(CapError::InvalidGrantSpec), &mut mapper, phys_alloc,
        ).unwrap();
        *manifest = ManifestBuf::new(worker_pid, Epoch::INITIAL, ProgramAbi::systemv_amd64(4), CODE_VA);
        manifest.stack.size = 16 * 1024;
        manifest.push_segment(Segment { virt_addr: CODE_VA, file_size: asm_buf.len as u64, mem_size: FRAME_SIZE as u64, source_offset: 0, perms: SegmentPerms::ReadExecute }).unwrap();
        for &(va, sz) in &[(TX_VA, 8192u64), (RX_VA, 4096u64), (META_VA, 4096u64)] {
            manifest.push_segment(Segment { virt_addr: va, file_size: 0, mem_size: sz, source_offset: 0, perms: SegmentPerms::ReadWrite }).unwrap();
        }
        let muts = [SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: domain, rights: CapClass::SENTINEL_CORE }) }];
        let resolved = ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, dom_h, dom_h, None, &muts).unwrap();
        let req = ConstructRequest {
            pid: worker_pid, epoch: Epoch::INITIAL, target_domain: dom_h, grant_domain: dom_h, manifest: &manifest,
            budget: ResourceBudget { arena_bytes: 4096, stack_bytes: 16 * 1024, max_regions: 12, poll_quota_tsc: 0 },
            image_bytes: asm_buf.as_slice(), install_mutations: &muts, allow_systemv_amd64: true,
            synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT, core: 0, rehydrated_from_epoch: None,
        };
        st.coord.construct_process(&req, None, (&mut mapper, phys_alloc), |s, r| resolved.resolve(s, r)).unwrap();
        {
            let pm = st.coord.runtime().proc_mem(worker_pid, Epoch::INITIAL).unwrap();
            write_virt_bytes(&mut mapper, &pm.space.root, TX_VA, &*tx_page).unwrap();
            write_virt_bytes(&mut mapper, &pm.space.root, REBIND_VA, &rebind_wire[..rebind_len]).unwrap();
        }
        st.coord.activate_process(worker_pid, Epoch::INITIAL, ctrl_ep, Priority::DEFAULT).unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, worker_pid.slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }

    let stats = run_smp_scheduler(SmpRunConfig { timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: true });
    assert_eq!(stats.faults_handled, 0, "ABI/quota test must not fault");
    {
        let st = KERNEL_STATE.lock();
        assert_eq!(st.coord.runtime().processes().get(worker_pid).unwrap().summary_state(), ProcessState::Exited);
        assert!(st.verify_invariants_smp().is_ok());
    }
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (CREATE_ENDPOINT R9=bulk_quota + RAX=ep_id + CapacityExceeded RAX=0/RecvMeta.len + retry + 0 leaks)");
}

#[test_case]
fn x86_v06_m2_ring3_trap_flag_debug_exception_containment() {
    static TF_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    serial_print!("x86_v06_m2_ring3_trap_flag_debug_exception_containment... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();

    let mut manifest = TF_MANIFEST.lock();

    // Adversarial Ring-3 machine code setting RFLAGS.TF = 1 via unprivileged POPFQ:
    //   pushfq                       (0x9C)
    //   or qword ptr [rsp], 0x100    (0x48, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00)
    //   popfq                        (0x9D)
    //   nop                          (0x90)  <- executes, then triggers #DB (vector 1) on next insn!
    //   nop                          (0x90)
    //   ud2                          (0x0F, 0x0B)
    let tf_code: [u8; 14] = [
        0x9C,
        0x48, 0x81, 0x0C, 0x24, 0x00, 0x01, 0x00, 0x00,
        0x9D,
        0x90,
        0x90,
        0x0F, 0x0B,
    ];

    let target_pid = pid(51);
    {
        let mut st = KERNEL_STATE.lock();
        st.single_core_only = true;
    }
    let _ = spawn_global_worker(
        phys_alloc,
        &mut manifest,
        &WorkerSpec {
            pid: target_pid,
            epoch: Epoch::INITIAL,
            domain: dom(996),
            ep: ep(1002),
            priority: Priority::DEFAULT,
            image: &tf_code,
            rw_pages: &[],
            create_ep: true,
        },
    );

    let stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0,
        stop_on_fault: true,
        max_preempt_ticks: 0,
        stop_when_idle: true,
        single_core_only: true,
    });
    assert_eq!(stats.faults_handled, 1, "Ring-3 TF=1 #DB must be caught cleanly");
    let fault = stats.last_fault.expect("last_fault populated on #DB");
    assert!(fault.from_ring3, "#DB must originate from Ring 3");
    assert_eq!(
        fault.notification.fault,
        FaultKind::CapabilityViolation,
        "Ring-3 #DB (vector 1) must isolate as CapabilityViolation (not #UD/#NP/#DF)"
    );
    assert_eq!(
        fault.notification.instruction_pointer,
        CODE_VA + 11,
        "#DB must fire immediately after the first nop following popfq"
    );
    {
        let st = KERNEL_STATE.lock();
        assert_eq!(
            st.coord.runtime().processes().get(target_pid).unwrap().summary_state(),
            ProcessState::Faulted
        );
        assert!(st.verify_invariants_smp().is_ok());
    }
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (Ring-3 pushfq/TF=1/popfq -> #DB isolated cleanly, 0 #NP/#DF, 0 leaks)");
}

// ============================================================================
// HALOS v0.6.0 Milestone v0.6-M3 Mandatory Bare-Metal Hardware Exit Gates
// ============================================================================

/// Helper: spawn a `HalosNative` + `Stackless` process inside `KERNEL_STATE` with
/// Option B `CorePollStack` (`0` per-process stack frames, `PML4[255] == 0` at rest)
/// and `CSpaceLayout = [SELF_HEAP, CapSlot(1) = EndpointSendRecv]`.
#[inline(never)]
fn spawn_m3_stackless_actor(
    st: &mut crate::kernel::scheduler::GlobalKernelState,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    spec: (ProcessId, Epoch, DomainId, EndpointId, ResourceBudget, u64),
    image: &[u8],
    enqueue_core: Option<usize>,
) -> (u64, u64, u64) {
    let (p, epoch, dom_id, ep_id, budget, synth_base) = spec;
    let dom_h = ensure_domain(&mut st.coord, dom_id, DomainPolicy::SENTINEL_CORE_ROOT);
    if st.coord.runtime().endpoints().get(ep_id).is_none() {
        st.coord.create_endpoint(ep_id, dom_h, epoch).unwrap();
    }
    st.coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: p,
                epoch,
                domain: dom_h,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            mapper,
            phys_alloc,
        )
        .unwrap();
    fill_native_manifest(manifest, p, epoch, CODE_VA, image.len() as u64, &[]);
    set_manifest_cspace_slots(
        manifest,
        &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0)],
    );
    let muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: ep_id,
            rights: EpRights::SendRecv,
        }),
    }];
    let resolved =
        ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, dom_h, dom_h, None, &muts).unwrap();
    let req = ConstructRequest {
        pid: p,
        epoch,
        target_domain: dom_h,
        grant_domain: dom_h,
        manifest,
        budget,
        image_bytes: image,
        install_mutations: &muts,
        allow_systemv_amd64: false,
        synth_va_base: usize::try_from(synth_base).unwrap(),
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let exec = st
        .coord
        .construct_process(&req, None, (mapper, phys_alloc), |s, r| {
            resolved.resolve(s, r)
        })
        .unwrap();
    let ExecState::Stackless(meta) = exec else {
        panic!("expected ExecState::Stackless");
    };
    let pm = st.coord.runtime().proc_mem(p, epoch).unwrap();
    // Option B invariant: 0 per-process stack regions and PML4[255] == 0 at rest!
    assert!(
        !pm.regions_iter()
            .any(|r| r.attrs.contains(halos_abi::RegionAttrs::STACK)),
        "Option B stackless process MUST allocate 0 per-process stack regions"
    );
    assert!(
        !is_pml4_entry_present(pm.space.root.pml4_phys(), CORE_POLL_STACK_PML4_IDX),
        "PML4[255] MUST be 0 at rest"
    );
    let cr3_phys = pm.space.root.pml4_phys();
    let heap_start = pm.heap_range.start.as_usize() as u64;
    let frame_va = meta.frame_va.as_usize() as u64;
    st.coord
        .activate_process(p, epoch, ep_id, Priority::DEFAULT)
        .unwrap();
    if let Some(target_core) = enqueue_core {
        let mut rq = percpu::by_id(target_core).local_runq.lock();
        rq.enqueue_with_epoch(p.slot_index(), epoch, Priority::DEFAULT)
            .unwrap();
        st.coord
            .runtime_mut()
            .set_enqueued_core(p.slot_index(), Some(u8::try_from(target_core).unwrap()));
    }
    (cr3_phys, heap_start, frame_va)
}

fn assert_core0_poll_stack_zeroed(msg: &str) {
    let cps0 = percpu::by_id(0).core_poll_stack();
    for &frame_id in &cps0.stack_frames {
        let mut page_buf = [0u8; 64];
        let phys = frame_id.0 * (FRAME_SIZE as u64);
        for off in (0..FRAME_SIZE).step_by(64) {
            // SAFETY: Direct-mapped physical frame slice `[phys + off, +64)` is mapped, valid, and non-overlapping with the stack buffer.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    usize::try_from(crate::arch::paging::phys_to_virt(phys + off as u64)).unwrap() as *const u8,
                    page_buf.as_mut_ptr(),
                    64,
                );
            }
            assert!(page_buf.iter().all(|&b| b == 0), "{msg}");
        }
    }
}

fn build_m3_t1_actor_a(asm_a: &mut R3Asm, heap_a: u64, start_rec_sz: u64) {
    asm_a.reset();
    asm_a.emit_assert_fresh_poll_regs(
        (CORE_POLL_STACK_TOP_VA - 8) as u64,
        heap_a,
        heap_a + start_rec_sz,
        PollKind::Initial.pack_rdx(0),
        0,
    );
    asm_a.emit_fill_qwords(
        CORE_POLL_STACK_VA as u64,
        u32::try_from((CORE_POLL_STACK_PAGES * FRAME_SIZE) / 8).unwrap(),
        0xA5A5_5A5A_DEAD_BEEF,
    );
    asm_a.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [1, (CORE_POLL_STACK_VA + 0x100) as u64, 64, 0x3301, 0, 0],
        expect_rax: 64,
        expect_rdx: SyscallStatus::Ok as u64,
    });
    asm_a.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [
            1,
            (CORE_POLL_STACK_VA + 0x200) as u64,
            64,
            RecvMode::NonBlocking as u64,
            (CORE_POLL_STACK_VA + 0x300) as u64,
            0,
        ],
        expect_rax: 64,
        expect_rdx: SyscallStatus::Ok as u64,
    });
    asm_a.emit_check_mem_u64((CORE_POLL_STACK_VA + 0x200) as u64, 0xA5A5_5A5A_DEAD_BEEF);
    asm_a.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [
            1,
            (CORE_POLL_STACK_VA + 0x200) as u64,
            64,
            RecvMode::Blocking as u64,
            (CORE_POLL_STACK_VA + 0x300) as u64,
            0,
        ],
        expect_rax: 0,
        expect_rdx: SyscallStatus::InvalidArgument as u64,
    });
    asm_a.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::PollPark as u64,
        args: [3, 1u64 << 1, 64, 0, 0, 0],
        expect_rax: 0,
        expect_rdx: 0,
    });
    asm_a.emit_ud2();
}

fn build_m3_t1_actors_b_c(asm_b: &mut R3Asm, asm_c: &mut R3Asm) {
    asm_b.reset();
    asm_b.emit_assert_zero_qwords(
        CORE_POLL_STACK_VA as u64,
        u32::try_from((CORE_POLL_STACK_PAGES * FRAME_SIZE) / 8).unwrap(),
    );
    asm_b.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::PollPark as u64,
        args: [1, 1u64 << 1, 0, 0, 0, 0],
        expect_rax: 0,
        expect_rdx: 0,
    });
    asm_b.emit_ud2();

    asm_c.reset();
    asm_c.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [
            1,
            CORE_POLL_STACK_VA as u64,
            64,
            RecvMode::NonBlocking as u64,
            (CORE_POLL_STACK_VA + 0x100) as u64,
            0,
        ],
        expect_rax: 64,
        expect_rdx: SyscallStatus::Ok as u64,
    });
    asm_c.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::PollPark as u64,
        args: [1, 1u64 << 1, 0, 0, 0, 0],
        expect_rax: 0,
        expect_rdx: 0,
    });
    asm_c.emit_ud2();
}

fn run_m3_t1_phys_map_dirty_scrub(
    pid_b: ProcessId,
    pid_c: ProcessId,
    ep_b: EndpointId,
    ep_c: EndpointId,
    cr3_c: u64,
) {
    {
        let mut st = KERNEL_STATE.lock();
        let mut reclaimer = TestNoopReclaimer;
        let secret = [0xEEu8; 64];
        st.coord.activate_process(pid_c, Epoch::INITIAL, ep_c, Priority::DEFAULT).unwrap();
        assert!(st.coord.dispatch_slot_on_core(pid_c.slot_index(), Epoch::INITIAL, 0, 0).is_some());
        let (_, _) = st
            .coord
            .runtime_mut()
            .send_message(
                pid_c,
                Epoch::INITIAL,
                halos_ipc::SendRequest {
                    slot: CapSlot(1),
                    tag: 0x5EC0,
                    payload: &secret,
                    cap_transfer: None,
                },
                &mut reclaimer,
            )
            .unwrap();
        let (slot_idx, ep_r, prio) = st
            .coord
            .runtime_mut()
            .yield_running_smp(pid_c, Epoch::INITIAL)
            .unwrap()
            .unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, slot_idx, ep_r, prio);
    }
    let stats_c = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0,
        stop_on_fault: true,
        max_preempt_ticks: 0,
        stop_when_idle: true,
        single_core_only: true,
    });
    assert_eq!(stats_c.faults_handled, 0, "Actor C PHYS_MAP_BASE recv + PollPark must succeed");
    assert!(!is_pml4_entry_present(cr3_c, CORE_POLL_STACK_PML4_IDX));
    assert_core0_poll_stack_zeroed(
        "QA-020: PHYS_MAP_BASE-written CorePollStack page MUST be 100% zeroed after PollPark",
    );
    {
        let mut st = KERNEL_STATE.lock();
        st.coord.runtime_mut().suspend_process(pid_b, Epoch::INITIAL).unwrap();
        st.coord.activate_process(pid_b, Epoch::INITIAL, ep_b, Priority::DEFAULT).unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, pid_b.slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }
    let stats_b2 = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0,
        stop_on_fault: true,
        max_preempt_ticks: 0,
        stop_when_idle: true,
        single_core_only: true,
    });
    assert_eq!(
        stats_b2.faults_handled, 0,
        "Domain B MUST observe 100% zeroed CorePollStack after Actor C PHYS_MAP_BASE write"
    );
}

fn run_m3_t1_smp_stress(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    heap_a: u64,
) {
    static M3_T1_ASM_SMP: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    reset_kernel_state_for_test(phys_alloc);
    let mut asm_smp = M3_T1_ASM_SMP.lock();
    asm_smp.reset();
    asm_smp.emit(&[0x49, 0x89, 0xD6]);
    asm_smp.emit_assert_zero_qwords(
        CORE_POLL_STACK_VA as u64,
        u32::try_from((CORE_POLL_STACK_PAGES * FRAME_SIZE) / 8).unwrap(),
    );
    asm_smp.emit_fill_qwords(
        CORE_POLL_STACK_VA as u64,
        u32::try_from((CORE_POLL_STACK_PAGES * FRAME_SIZE) / 8).unwrap(),
        0x55AA_33CC_1122_3344,
    );
    asm_smp.emit(&[0x45, 0x89, 0xF0]);
    asm_smp.emit(&[0x41, 0x83, 0xF8, 0x02]);
    let je_exit_pos = asm_smp.len;
    asm_smp.emit(&[0x74, 0x00]);
    asm_smp.emit(&[0x45, 0x8D, 0x78, 0x01]);
    asm_smp.mov_imm64(0x48, 0xB8, OpSelector::PollPark as u64);
    asm_smp.emit(&[0x4C, 0x89, 0xFF]);
    asm_smp.mov_imm64(0x48, 0xBE, POLL_PARK_SELF_WAKE_MASK);
    asm_smp.emit(&[0x31, 0xD2]);
    asm_smp.emit(&[0x45, 0x31, 0xD2]);
    asm_smp.emit(&[0x45, 0x31, 0xC0]);
    asm_smp.emit(&[0x45, 0x31, 0xC9]);
    asm_smp.emit(&[0x0F, 0x05, 0x0F, 0x0B]);
    let exit_label = asm_smp.len;
    asm_smp.buf[je_exit_pos + 1] = u8::try_from(exit_label - (je_exit_pos + 2)).unwrap();
    asm_smp.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::ProcessExit as u64,
        args: [0; 6],
        expect_rax: 0,
        expect_rdx: 0,
    });
    asm_smp.emit_ud2();

    let online = crate::arch::smp::online_cpu_count().clamp(1, 4);
    {
        let mut st = KERNEL_STATE.lock();
        st.single_core_only = false;
        for i in 0..8usize {
            let _ = spawn_m3_stackless_actor(
                &mut st,
                mapper,
                phys_alloc,
                manifest,
                (
                    pid(30 + i as u64),
                    Epoch::INITIAL,
                    dom(1200 + (i % 4) as u64),
                    ep(1200 + i as u64),
                    DEFAULT_BUDGET,
                    heap_a + (i as u64) * 0x10_0000,
                ),
                asm_smp.as_slice(),
                Some(i % online),
            );
        }
    }
    let smp_stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0,
        stop_on_fault: true,
        max_preempt_ticks: 0,
        stop_when_idle: true,
        single_core_only: false,
    });
    assert_eq!(
        smp_stats.faults_handled, 0,
        "all 8 SMP stackless actors must observe 0x00 CorePollStack across all 24 cross-domain polls"
    );
    assert_eq!(smp_stats.slices, 24, "8 actors x 3 polls each = 24 stackless slices");
}

#[test_case]
fn x86_v06_m3_core_poll_stack_cross_domain_zero_scrub_4core() {
    use crate::arch::tlb;
    static M3_T1_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M3_T1_ASM_A: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static M3_T1_ASM_B: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static M3_T1_ASM_C: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    const START_RECORD_SIZE_ALIGNED: u64 = core::mem::size_of::<halos_abi::StartRecord>() as u64;
    const HEAP_A: u64 = 0x4000_0000;
    const HEAP_B: u64 = 0x4010_0000;
    const HEAP_C: u64 = 0x4020_0000;

    serial_print!("x86_v06_m3_core_poll_stack_cross_domain_zero_scrub_4core... ");
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    let (pid_a, pid_b, pid_c) = (pid(21), pid(22), pid(23));
    let (dom_a, dom_b, dom_c) = (dom(1101), dom(1102), dom(1103));
    let (ep_a, ep_b, ep_c) = (ep(1101), ep(1102), ep(1103));

    let mut asm_a = M3_T1_ASM_A.lock();
    build_m3_t1_actor_a(&mut asm_a, HEAP_A, START_RECORD_SIZE_ALIGNED);
    let mut asm_b = M3_T1_ASM_B.lock();
    let mut asm_c = M3_T1_ASM_C.lock();
    build_m3_t1_actors_b_c(&mut asm_b, &mut asm_c);

    let mut manifest = M3_T1_MANIFEST.lock();
    let (cr3_a, cr3_b, cr3_c) = {
        let mut st = KERNEL_STATE.lock();
        st.single_core_only = true;
        let (ca, ha, fa) = spawn_m3_stackless_actor(
            &mut st, &mut mapper, phys_alloc, &mut manifest,
            (pid_a, Epoch::INITIAL, dom_a, ep_a, DEFAULT_BUDGET, HEAP_A), asm_a.as_slice(), Some(0),
        );
        assert_eq!((ha, fa), (HEAP_A, HEAP_A + START_RECORD_SIZE_ALIGNED));
        let (cb, _, _) = spawn_m3_stackless_actor(
            &mut st, &mut mapper, phys_alloc, &mut manifest,
            (pid_b, Epoch::INITIAL, dom_b, ep_b, DEFAULT_BUDGET, HEAP_B), asm_b.as_slice(), None,
        );
        let (cc, _, _) = spawn_m3_stackless_actor(
            &mut st, &mut mapper, phys_alloc, &mut manifest,
            (pid_c, Epoch::INITIAL, dom_c, ep_c, DEFAULT_BUDGET, HEAP_C), asm_c.as_slice(), None,
        );
        st.coord.runtime_mut().suspend_process(pid_b, Epoch::INITIAL).unwrap();
        st.coord.runtime_mut().suspend_process(pid_c, Epoch::INITIAL).unwrap();
        (ca, cb, cc)
    };

    let ipis_before_poll = tlb::shootdown_ipi_count();
    let stats_a = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: true,
    });
    assert_eq!(stats_a.faults_handled, 0, "Actor A must pass fresh-reg check, CorePollStack IPC, and PollPark");
    assert_eq!(tlb::shootdown_ipi_count(), ipis_before_poll, "Option B CorePollStack PollPark MUST fire 0 remote TLB shootdown IPIs");
    assert!(!is_pml4_entry_present(cr3_a, CORE_POLL_STACK_PML4_IDX), "PML4[255] MUST be cleared to 0 after PollPark");

    {
        let mut st = KERNEL_STATE.lock();
        st.coord.activate_process(pid_b, Epoch::INITIAL, ep_b, Priority::DEFAULT).unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, pid_b.slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }
    let stats_b = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: true,
    });
    assert_eq!(stats_b.faults_handled, 0, "Domain B MUST observe 100% zeroed 16 KiB CorePollStack after Domain A PollPark");
    assert!(!is_pml4_entry_present(cr3_b, CORE_POLL_STACK_PML4_IDX));

    run_m3_t1_phys_map_dirty_scrub(pid_b, pid_c, ep_b, ep_c, cr3_c);
    run_m3_t1_smp_stress(phys_alloc, &mut mapper, &mut manifest, HEAP_A);

    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (0 per-proc stack frames, PML4[255]==0 at rest, 0 IPIs, PTE.D + PHYS_MAP_BASE dirty scrub 16KiB==0, 4-core SMP 24/24 polls, 0 leaks)"
    );
}

fn build_m3_watchdog_asms(runaway_asm: &mut R3Asm, healthy_asm: &mut R3Asm) -> u64 {
    runaway_asm.reset();
    runaway_asm.emit_fill_qwords(
        CORE_POLL_STACK_VA as u64,
        u32::try_from((CORE_POLL_STACK_PAGES * FRAME_SIZE) / 8).unwrap(),
        0xDDDD_DDDD_DDDD_DDDD,
    );
    let hang_rip = CODE_VA + runaway_asm.len as u64;
    runaway_asm.emit(&[0xEB, 0xFE]);

    healthy_asm.reset();
    healthy_asm.emit_assert_zero_qwords(
        CORE_POLL_STACK_VA as u64,
        u32::try_from((CORE_POLL_STACK_PAGES * FRAME_SIZE) / 8).unwrap(),
    );
    healthy_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::ProcessExit as u64,
        args: [0; 6],
        expect_rax: 0,
        expect_rdx: 0,
    });
    healthy_asm.emit_ud2();
    hang_rip
}

#[test_case]
fn x86_v06_m3_stackless_lapic_poll_timeout_watchdog() {
    static M3_T2_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M3_T2_RUNAWAY: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static M3_T2_HEALTHY: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    serial_print!("x86_v06_m3_stackless_lapic_poll_timeout_watchdog... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    let (runaway_pid, healthy_pid) = (pid(24), pid(25));
    let (dom_runaway, dom_healthy) = (dom(1110), dom(1111));
    let (ep_runaway, ep_healthy) = (ep(1110), ep(1111));

    let mut runaway_asm = M3_T2_RUNAWAY.lock();
    let mut healthy_asm = M3_T2_HEALTHY.lock();
    let hang_rip = build_m3_watchdog_asms(&mut runaway_asm, &mut healthy_asm);

    let short_quota_tsc = u32::try_from(crate::arch::us_to_tsc(250)).unwrap_or(500_000).max(1);
    let runaway_budget = ResourceBudget {
        arena_bytes: 4096, stack_bytes: 0, max_regions: 8, poll_quota_tsc: short_quota_tsc,
    };

    let mut manifest = M3_T2_MANIFEST.lock();
    {
        let mut st = KERNEL_STATE.lock();
        st.single_core_only = true;
        let _ = spawn_m3_stackless_actor(
            &mut st, &mut mapper, phys_alloc, &mut manifest,
            (runaway_pid, Epoch::INITIAL, dom_runaway, ep_runaway, runaway_budget, 0x4000_0000),
            runaway_asm.as_slice(), Some(0),
        );
        let _ = spawn_m3_stackless_actor(
            &mut st, &mut mapper, phys_alloc, &mut manifest,
            (healthy_pid, Epoch::INITIAL, dom_healthy, ep_healthy, DEFAULT_BUDGET, 0x4010_0000),
            healthy_asm.as_slice(), None,
        );
        st.coord.runtime_mut().suspend_process(healthy_pid, Epoch::INITIAL).unwrap();
    }

    let stats_to = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: true,
    });
    assert_eq!(stats_to.faults_handled, 1, "runaway stackless poll MUST fault");
    let fault = stats_to.last_fault.expect("last_fault populated on PollTimeout");
    assert!(fault.from_ring3);
    assert_eq!((fault.notification.pid, fault.notification.fault, fault.notification.instruction_pointer), (runaway_pid, FaultKind::PollTimeout, hang_rip));

    {
        let mut st = KERNEL_STATE.lock();
        match st.coord.pop_kernel_event().expect("KernelEvent::Fault queued") {
            KernelEvent::Fault(notif) => assert_eq!((notif.pid, notif.fault), (runaway_pid, FaultKind::PollTimeout)),
            other => panic!("expected KernelEvent::Fault(PollTimeout), got {other:?}"),
        }
        assert_eq!(st.coord.runtime().processes().get(runaway_pid).unwrap().summary_state(), ProcessState::Faulted);
    }
    assert_core0_poll_stack_zeroed("PollTimeout exit MUST ungraft and zero-scrub all dirty CorePollStack pages");

    {
        let mut st = KERNEL_STATE.lock();
        st.coord.activate_process(healthy_pid, Epoch::INITIAL, ep_healthy, Priority::DEFAULT).unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, healthy_pid.slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }
    let stats_ok = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: true,
    });
    assert_eq!(stats_ok.faults_handled, 0, "healthy actor after PollTimeout MUST see 100% zeroed CorePollStack and exit cleanly");

    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (calibrated LAPIC one-shot PollTimeout(4) @ {:#x} + 16KiB scrub + healthy next poll + 0 leaks)",
        hang_rip
    );
}

fn build_m3_rehydrate_actor_asm(actor_asm: &mut R3Asm, canary_0: u64, canary_1: u64, rehyd_marker: u64) {
    actor_asm.reset();
    actor_asm.emit(&[0x49, 0x89, 0xF6]);
    actor_asm.mov_imm64(0x49, 0xBB, PollKind::Initial.pack_rdx(0));
    actor_asm.emit(&[0x4C, 0x39, 0xDA]);
    let jne_rehyd_pos = actor_asm.len;
    actor_asm.emit(&[0x0F, 0x85, 0, 0, 0, 0]);
    actor_asm.mov_imm64(0x48, 0xB8, canary_0);
    actor_asm.emit(&[0x49, 0x89, 0x06]);
    actor_asm.mov_imm64(0x48, 0xB8, canary_1);
    actor_asm.emit(&[0x49, 0x89, 0x46, 0x08]);
    actor_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::PollPark as u64,
        args: [42, 1u64 << 1, 256, 0, 0, 0],
        expect_rax: 0,
        expect_rdx: 0,
    });
    actor_asm.emit_ud2();

    let rehyd_label = actor_asm.len;
    let rel32 = i32::try_from(isize::try_from(rehyd_label).unwrap() - (isize::try_from(jne_rehyd_pos).unwrap() + 6)).unwrap();
    actor_asm.buf[jne_rehyd_pos + 2..jne_rehyd_pos + 6].copy_from_slice(&rel32.to_le_bytes());

    actor_asm.mov_imm64(0x49, 0xBB, PollKind::Rehydrated.pack_rdx(42));
    actor_asm.emit(&[0x4C, 0x39, 0xDA, 0x74, 0x01, 0xFA]);
    actor_asm.emit(&[0x49, 0x8B, 0x06]);
    actor_asm.mov_imm64(0x49, 0xBB, canary_0);
    actor_asm.emit(&[0x4C, 0x39, 0xD8, 0x74, 0x01, 0xFA]);
    actor_asm.emit(&[0x49, 0x8B, 0x46, 0x08]);
    actor_asm.mov_imm64(0x49, 0xBB, canary_1);
    actor_asm.emit(&[0x4C, 0x39, 0xD8, 0x74, 0x01, 0xFA]);
    actor_asm.mov_imm64(0x48, 0xB8, rehyd_marker);
    actor_asm.emit(&[0x49, 0x89, 0x46, 0x10]);
    actor_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::PollPark as u64,
        args: [99, 1u64 << 1, 0, 0, 0, 0],
        expect_rax: 0,
        expect_rdx: 0,
    });
    actor_asm.emit_ud2();
}

fn m3_dispatch_construct_cmd(
    io_mapper: &mut X86PageMapper,
    sup_pid: ProcessId,
    wire: &mut [u8; 4096],
    cmd: &halos_abi::privileged::ConstructAddressSpaceCmd,
    sup_wire_va: u64,
) -> SyscallFrame {
    let encoded_len = cmd.encode_to_slice(wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(sup_pid, Epoch::INITIAL).unwrap();
        write_virt_bytes(io_mapper, &pm.space.root, sup_wire_va, &wire[..encoded_len]).unwrap();
    }
    let mut frame = make_frame(
        OpSelector::ConstructAddressSpace,
        [1, sup_wire_va, encoded_len as u64, 0, 0, 0],
    );
    test_dispatch_syscall(sup_pid, Epoch::INITIAL, &mut frame);
    frame
}

fn m3_t3_setup_sup_and_actor_shell(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    reg: &'static BootModuleRegistry,
    actor_mod_id: ModuleId,
    ids: (ProcessId, ProcessId, DomainId, EndpointId, EndpointId),
    sup_vas: (u64, u64),
) -> DomainHandle {
    let (sup_pid, actor_pid, domain, sup_ep, actor_ep) = ids;
    let (sup_wire_va, sup_cap_va) = sup_vas;
    let mut st = KERNEL_STATE.lock();
    st.modules = Some(reg);
    st.single_core_only = true;
    let dh = ensure_domain(&mut st.coord, domain, DomainPolicy::SENTINEL_CORE_ROOT);
    st.coord.create_endpoint(sup_ep, dh, Epoch::INITIAL).unwrap();
    st.coord.create_endpoint(actor_ep, dh, Epoch::INITIAL).unwrap();

    st.coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: sup_pid, epoch: Epoch::INITIAL, domain: dh, priority: Priority::DEFAULT,
                caller: None, initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
        )
        .unwrap();
    fill_stackful_native_manifest(
        manifest, sup_pid, Epoch::INITIAL, CODE_VA, 2, &[sup_wire_va, sup_cap_va],
        &[
            CSpaceSlotSpec::new(1, ExpectedCapKind::SupervisorCore, CapClass::SENTINEL_CORE.bits(), 0),
            CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0),
        ],
    );
    let sup_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: domain, rights: CapClass::SENTINEL_CORE }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id: actor_mod_id }),
        },
    ];
    let res_sup = ResolvedGrantTable::prepare(st.coord.runtime_mut(), Some(reg), dh, dh, None, &sup_muts).unwrap();
    let sup_req = ConstructRequest {
        pid: sup_pid, epoch: Epoch::INITIAL, target_domain: dh, grant_domain: dh,
        manifest, budget: STACKFUL_DEFAULT_BUDGET, image_bytes: &[0x90, 0xC3],
        install_mutations: &sup_muts, allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0, rehydrated_from_epoch: None,
    };
    st.coord
        .construct_process(&sup_req, None, (mapper, phys_alloc), |s, r| res_sup.resolve(s, r))
        .unwrap();
    st.coord.activate_process(sup_pid, Epoch::INITIAL, sup_ep, Priority::DEFAULT).unwrap();
    st.coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: actor_pid, epoch: Epoch::INITIAL, domain: dh, priority: Priority::DEFAULT,
                caller: None, initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
        )
        .unwrap();
    dh
}

fn m3_t3_verify_cspace_and_construct_ep1(
    phys_alloc: &'static FrameAllocator,
    io_mapper: &mut X86PageMapper,
    cmd: &mut halos_abi::privileged::ConstructAddressSpaceCmd,
    wire: &mut [u8; 4096],
    sup_pid: ProcessId,
    actor: (ProcessId, EndpointId, u64),
    sup_wire_va: u64,
) {
    let (actor_pid, actor_ep, actor_len) = actor;
    let free_after_shell = phys_alloc.free_frame_count();
    cmd.pid = actor_pid;
    cmd.epoch = Epoch::INITIAL;
    cmd.source_image_slot = CapSlot(2);
    cmd.synth_va_base = 0x4000_0000;
    cmd.budget = DEFAULT_BUDGET;
    cmd.mutation_count = 0;
    cmd.rehydrate_frame = None;
    fill_native_manifest(&mut cmd.manifest, actor_pid, Epoch::INITIAL, CODE_VA, actor_len, &[]);

    cmd.manifest.cspace_slot_count = 0;
    cmd.manifest.cspace_layout.fill(CSpaceSlotSpec::EMPTY);
    let f_empty = m3_dispatch_construct_cmd(io_mapper, sup_pid, wire, cmd, sup_wire_va);
    assert_eq!(f_empty.ret_status, SyscallStatus::SchemaMismatch as u64, "HalosNative without CSpaceLayout MUST return SchemaMismatch");
    assert_eq!(phys_alloc.free_frame_count(), free_after_shell);

    set_manifest_cspace_slots(&mut cmd.manifest, &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSend, 0, 0)]);
    cmd.mutation_count = 0;
    cmd.push_mutation(SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: actor_ep, rights: EpRights::Recv }),
    }).unwrap();
    let f_bad_slot = m3_dispatch_construct_cmd(io_mapper, sup_pid, wire, cmd, sup_wire_va);
    assert_eq!(f_bad_slot.ret_status, SyscallStatus::SchemaMismatch as u64, "mismatched slot kind against CSpaceLayout MUST return SchemaMismatch");
    assert_eq!(phys_alloc.free_frame_count(), free_after_shell);

    set_manifest_cspace_slots(&mut cmd.manifest, &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0)]);
    cmd.mutation_count = 0;
    cmd.push_mutation(SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: actor_ep, rights: EpRights::SendRecv }),
    }).unwrap();
    let f_ok1 = m3_dispatch_construct_cmd(io_mapper, sup_pid, wire, cmd, sup_wire_va);
    assert_eq!(f_ok1.ret_status, SyscallStatus::Ok as u64);
}

fn m3_t3_verify_capture_and_run_ep1(
    io_mapper: &X86PageMapper,
    sup_pid: ProcessId,
    actor_pid: ProcessId,
    actor_ep: EndpointId,
    sup_cap_va: u64,
    canaries: (u64, u64),
) -> [u8; CAPTURED_FRAME_HEADER_SIZE + 64] {
    let assert_cap_invalid = |msg: &str| {
        let mut f = make_frame(OpSelector::CaptureFrame, [1, actor_pid.get(), Epoch::INITIAL.get(), sup_cap_va, 256, 0]);
        test_dispatch_syscall(sup_pid, Epoch::INITIAL, &mut f);
        assert_eq!(f.ret_status, SyscallStatus::InvalidState as u64, "{msg}");
    };
    assert_cap_invalid("Constructed must reject CaptureFrame");
    {
        let mut st = KERNEL_STATE.lock();
        st.coord.activate_process(actor_pid, Epoch::INITIAL, actor_ep, Priority::DEFAULT).unwrap();
    }
    assert_cap_invalid("Runnable must reject CaptureFrame");
    {
        let mut st = KERNEL_STATE.lock();
        st.coord.runtime_mut().suspend_process(actor_pid, Epoch::INITIAL).unwrap();
    }
    assert_cap_invalid("CaptureFrame MUST reject Suspended processes (QuiescentAwait-only)");
    {
        let mut st = KERNEL_STATE.lock();
        st.coord.activate_process(actor_pid, Epoch::INITIAL, actor_ep, Priority::DEFAULT).unwrap();
        assert!(st.coord.dispatch_slot_on_core(actor_pid.slot_index(), Epoch::INITIAL, 0, 0).is_some());
    }
    assert_cap_invalid("CaptureFrame MUST reject Running processes");

    {
        let mut st = KERNEL_STATE.lock();
        st.coord.yield_running(actor_pid, Epoch::INITIAL).unwrap();
        if let Ok(slot) = st.coord.runtime_mut().processes_mut().get_live_mut(actor_pid, Epoch::INITIAL)
            && let Some(body) = slot.body_mut()
        {
            body.pending_poll_kind = PollKind::Initial;
        }
        st.coord.runtime_mut().suspend_process(sup_pid, Epoch::INITIAL).unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, actor_pid.slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }
    let stats_ep1 = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: true,
    });
    assert_eq!(stats_ep1.faults_handled, 0, "actor_pid epoch 1 proactive Ring-3 poll + PollPark(42) must succeed");

    let mut f_cap_ok = make_frame(OpSelector::CaptureFrame, [1, actor_pid.get(), Epoch::INITIAL.get(), sup_cap_va, 256, 0]);
    test_dispatch_syscall(sup_pid, Epoch::INITIAL, &mut f_cap_ok);
    assert_eq!(f_cap_ok.ret_status, SyscallStatus::Ok as u64);
    assert_eq!(f_cap_ok.ret_val, (CAPTURED_FRAME_HEADER_SIZE + 64) as u64);

    let mut captured_buf = [0u8; CAPTURED_FRAME_HEADER_SIZE + 64];
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(sup_pid, Epoch::INITIAL).unwrap();
        read_virt_bytes(io_mapper, &pm.space.root, sup_cap_va, &mut captured_buf).unwrap();
    }
    let cap_hdr = CapturedFrameHeader::decode_exact(&captured_buf[..CAPTURED_FRAME_HEADER_SIZE]).unwrap();
    assert_eq!((cap_hdr.resume_state, cap_hdr.frame_bytes, cap_hdr.prior_epoch, cap_hdr.schema_hash), (42, 64, Epoch::INITIAL, TEST_SCHEMA_HASH));
    assert_eq!(u64::from_le_bytes(captured_buf[CAPTURED_FRAME_HEADER_SIZE..CAPTURED_FRAME_HEADER_SIZE + 8].try_into().unwrap()), canaries.0);
    assert_eq!(u64::from_le_bytes(captured_buf[CAPTURED_FRAME_HEADER_SIZE + 8..CAPTURED_FRAME_HEADER_SIZE + 16].try_into().unwrap()), canaries.1);
    captured_buf
}

fn m3_t3_verify_rehydrate_ep2(
    phys_alloc: &'static FrameAllocator,
    io_mapper: &mut X86PageMapper,
    cmd: &mut halos_abi::privileged::ConstructAddressSpaceCmd,
    wire: &mut [u8; 4096],
    captured_buf: &[u8; CAPTURED_FRAME_HEADER_SIZE + 64],
    ids: (ProcessId, ProcessId, Epoch, EndpointId, u64),
    vas_marker: (u64, u64, u64),
) {
    let (sup_pid, actor_pid, epoch2, actor_ep, actor_len) = ids;
    let (sup_wire_va, sup_cap_va, rehyd_marker) = vas_marker;
    let free_before_bad_rehyd = phys_alloc.free_frame_count();
    let mut corrupted_buf = *captured_buf;
    corrupted_buf[24] ^= 0x01;
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(sup_pid, Epoch::INITIAL).unwrap();
        write_virt_bytes(io_mapper, &pm.space.root, sup_cap_va + 256, &corrupted_buf).unwrap();
    }
    cmd.pid = actor_pid;
    cmd.epoch = epoch2;
    cmd.source_image_slot = CapSlot(2);
    cmd.synth_va_base = 0x4020_0000;
    cmd.budget = DEFAULT_BUDGET;
    cmd.rehydrate_frame = Some(halos_abi::privileged::RehydrationSliceRef {
        ptr: sup_cap_va + 256,
        len: u32::try_from(corrupted_buf.len()).unwrap(),
    });
    fill_native_manifest(&mut cmd.manifest, actor_pid, epoch2, CODE_VA, actor_len, &[]);
    set_manifest_cspace_slots(&mut cmd.manifest, &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0)]);
    cmd.mutation_count = 0;
    cmd.push_mutation(SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: actor_ep, rights: EpRights::SendRecv }),
    }).unwrap();
    let f_bad_rehyd = m3_dispatch_construct_cmd(io_mapper, sup_pid, wire, cmd, sup_wire_va);
    assert_eq!(f_bad_rehyd.ret_status, SyscallStatus::SchemaMismatch as u64, "corrupted schema_hash in CapturedFrameHeader MUST fail with SchemaMismatch");
    assert_eq!(phys_alloc.free_frame_count(), free_before_bad_rehyd);

    cmd.rehydrate_frame = Some(halos_abi::privileged::RehydrationSliceRef {
        ptr: sup_cap_va,
        len: u32::try_from(captured_buf.len()).unwrap(),
    });
    let f_good_rehyd = m3_dispatch_construct_cmd(io_mapper, sup_pid, wire, cmd, sup_wire_va);
    assert_eq!(f_good_rehyd.ret_status, SyscallStatus::Ok as u64);

    {
        let mut st = KERNEL_STATE.lock();
        let body = st.coord.runtime().processes().get_live(actor_pid, epoch2).unwrap().body().unwrap();
        let ExecState::Stackless(meta2) = body.exec else { panic!("expected stackless"); };
        assert_eq!((meta2.resume_state, meta2.arena_bump_off), (42, 0));
        assert_eq!(body.mem.heap_range.start, VirtAddr(0x4020_0000));
        st.coord.activate_process(actor_pid, epoch2, actor_ep, Priority::DEFAULT).unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, actor_pid.slot_index(), epoch2, Priority::DEFAULT);
    }
    let stats_ep2 = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: true,
    });
    assert_eq!(stats_ep2.faults_handled, 0, "rehydrated actor_pid epoch 2 MUST receive PollKind::Rehydrated(42) and intact frame bytes");
    {
        let st = KERNEL_STATE.lock();
        let body = st.coord.runtime().processes().get_live(actor_pid, epoch2).unwrap().body().unwrap();
        let ExecState::Stackless(meta2) = body.exec else { panic!("expected stackless"); };
        assert_eq!(meta2.resume_state, 99);
        let mut marker_bytes = [0u8; 8];
        read_virt_bytes(io_mapper, &body.mem.space.root, meta2.frame_va.as_usize() as u64 + 16, &mut marker_bytes).unwrap();
        assert_eq!(u64::from_le_bytes(marker_bytes), rehyd_marker);
    }
}

#[test_case]
fn x86_v06_m3_quiescent_capture_rehydrate_and_schema_mismatch() {
    use halos_abi::privileged::ConstructAddressSpaceCmd;
    static M3_T3_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M3_T3_CMD: Mutex<ConstructAddressSpaceCmd> = Mutex::new(ConstructAddressSpaceCmd::new(
        pid(1), Epoch::INITIAL, CapSlot(0), EMPTY_MANIFEST, DEFAULT_BUDGET,
    ));
    static M3_T3_WIRE: Mutex<[u8; 4096]> = Mutex::new([0u8; 4096]);
    static M3_T3_ACTOR: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static mut M3_T3_BUNDLE: [u8; 2048] = [0u8; 2048];
    const CANARY_0: u64 = 0xCAFE_BABE_1234_5678;
    const CANARY_1: u64 = 0x9988_7766_5544_3322;
    const REHYDRATED_MARKER: u64 = 0xFACE_FEED_0000_0001;
    const SUP_WIRE_VA: u64 = 0x0058_0000;
    const SUP_CAP_VA: u64 = 0x0059_0000;
    static M3_T3_REG: StaticTestRegistry = StaticTestRegistry::new();

    serial_print!("x86_v06_m3_quiescent_capture_rehydrate_and_schema_mismatch... ");
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut io_mapper = X86PageMapper::new(phys_alloc, 0);

    let mut actor_asm = M3_T3_ACTOR.lock();
    build_m3_rehydrate_actor_asm(&mut actor_asm, CANARY_0, CANARY_1, REHYDRATED_MARKER);
    let actor_bytes = actor_asm.as_slice();
    let data_start = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
    let total_len = data_start + actor_bytes.len();
    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let bundle_slice: &'static [u8] = unsafe {
        let b = &mut *core::ptr::addr_of_mut!(M3_T3_BUNDLE);
        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC, version: BUNDLE_VERSION, entry_count: 1,
            total_size: total_len as u64, bundle_blake3: [0u8; 32],
        };
        let entry = BundleEntry {
            name: encode_name("actor.elf").unwrap(), kind: BundleKind::ElfImage,
            offset: data_start as u64, len: actor_bytes.len() as u64, entry_blake3: halos_hash::hash(actor_bytes),
        };
        write_header(&mut b[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut b[BUNDLE_HEADER_SIZE..data_start], &entry).unwrap();
        b[data_start..total_len].copy_from_slice(actor_bytes);
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&b[0..24]);
        h.update(&b[BUNDLE_HEADER_SIZE..total_len]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut b[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        &b[..total_len]
    };
    // SAFETY: Test-private `StaticTestRegistry` is populated once on BSP with no concurrent readers.
    let reg = unsafe { M3_T3_REG.load_static(bundle_slice) };
    let actor_mod = reg.find_by_name("actor.elf").unwrap();

    let (sup_pid, actor_pid) = (pid(26), pid(27));
    let (domain, sup_ep, actor_ep) = (dom(1120), ep(1120), ep(1121));
    let mut manifest = M3_T3_MANIFEST.lock();
    let mut cmd = M3_T3_CMD.lock();
    let mut wire = M3_T3_WIRE.lock();

    let dom_h = m3_t3_setup_sup_and_actor_shell(
        phys_alloc, &mut mapper, &mut manifest, reg, actor_mod.module_id,
        (sup_pid, actor_pid, domain, sup_ep, actor_ep), (SUP_WIRE_VA, SUP_CAP_VA),
    );
    m3_t3_verify_cspace_and_construct_ep1(
        phys_alloc, &mut io_mapper, &mut cmd, &mut wire, sup_pid,
        (actor_pid, actor_ep, actor_bytes.len() as u64), SUP_WIRE_VA,
    );
    let captured_buf = m3_t3_verify_capture_and_run_ep1(
        &io_mapper, sup_pid, actor_pid, actor_ep, SUP_CAP_VA, (CANARY_0, CANARY_1),
    );

    let epoch2 = {
        let mut st = KERNEL_STATE.lock();
        let next = destroy_coord_proc(&mut st.coord, actor_pid, Epoch::INITIAL, &mut mapper, phys_alloc);
        assert_eq!(next, epc(2));
        st.coord
            .create_process_shell(
                CreateProcessShellSpec {
                    pid: actor_pid, epoch: next, domain: dom_h, priority: Priority::DEFAULT,
                    caller: None, initial_mutations: &[],
                },
                |_, _| Err(CapError::InvalidGrantSpec), &mut mapper, phys_alloc,
            )
            .unwrap();
        next
    };
    m3_t3_verify_rehydrate_ep2(
        phys_alloc, &mut io_mapper, &mut cmd, &mut wire, &captured_buf,
        (sup_pid, actor_pid, epoch2, actor_ep, actor_bytes.len() as u64),
        (SUP_WIRE_VA, SUP_CAP_VA, REHYDRATED_MARKER),
    );

    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (CSpaceLayout SchemaMismatch + QuiescentAwait-only CaptureFrame 56B+64B + corrupt schema_hash rejected + cross-ASLR PollKind::Rehydrated(42->99) + 0 leaks)"
    );
}

/// Build a canonical bootable `HALOS_BUNDLE` v2 (`sentinel-core.elf`,
/// `sentinel-core.manifest`, and `system.topology`) inside `buf`, returning
/// `(bundle_len, bundle_blake3)`.
fn build_bootable_v2_bundle_into(
    buf: &mut [u8],
    core_elf: &[u8],
    core_manifest: &[u8],
    topology_bytes: &[u8],
) -> (usize, [u8; 32]) {
    let data_start = BUNDLE_HEADER_SIZE + 3 * BUNDLE_ENTRY_SIZE;
    let off0 = data_start;
    let off1 = off0 + core_elf.len();
    let off2 = off1 + core_manifest.len();
    let total = off2 + topology_bytes.len();
    assert!(total + halos_sign::SIG_TRAILER_SIZE <= buf.len());

    let mut hdr = BundleHeader {
        magic: BUNDLE_MAGIC,
        version: BUNDLE_VERSION,
        entry_count: 3,
        total_size: total as u64,
        bundle_blake3: [0u8; 32],
    };
    let e0 = BundleEntry {
        name: encode_name(SENTINEL_CORE_ELF_ENTRY_NAME).unwrap(),
        kind: BundleKind::ElfImage,
        offset: off0 as u64,
        len: core_elf.len() as u64,
        entry_blake3: halos_hash::hash(core_elf),
    };
    let e1 = BundleEntry {
        name: encode_name(SENTINEL_CORE_MANIFEST_ENTRY_NAME).unwrap(),
        kind: BundleKind::BootManifest,
        offset: off1 as u64,
        len: core_manifest.len() as u64,
        entry_blake3: halos_hash::hash(core_manifest),
    };
    let e2 = BundleEntry {
        name: encode_name(SYSTEM_TOPOLOGY_ENTRY_NAME).unwrap(),
        kind: BundleKind::SystemTopology,
        offset: off2 as u64,
        len: topology_bytes.len() as u64,
        entry_blake3: halos_hash::hash(topology_bytes),
    };

    write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
    write_entry(
        &mut buf[BUNDLE_HEADER_SIZE..BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE],
        &e0,
    )
    .unwrap();
    write_entry(
        &mut buf[BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE..BUNDLE_HEADER_SIZE + 2 * BUNDLE_ENTRY_SIZE],
        &e1,
    )
    .unwrap();
    write_entry(
        &mut buf[BUNDLE_HEADER_SIZE + 2 * BUNDLE_ENTRY_SIZE..data_start],
        &e2,
    )
    .unwrap();
    buf[off0..off1].copy_from_slice(core_elf);
    buf[off1..off2].copy_from_slice(core_manifest);
    buf[off2..total].copy_from_slice(topology_bytes);

    let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
    h.update(&buf[0..24]);
    h.update(&buf[BUNDLE_HEADER_SIZE..total]);
    hdr.bundle_blake3 = h.finalize();
    write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
    (total, hdr.bundle_blake3)
}

/// Encode a minimal valid `SystemBootManifest` into `out`, with optional
/// `allow_shutdown` root policy and optional `BootGrantKind::SystemShutdown`.
fn encode_test_system_topology(out: &mut [u8], allow_shutdown: bool) -> usize {
    static TEST_TOPO_SCRATCH: Mutex<SystemBootManifest> = Mutex::new(
        SystemBootManifest::empty(
            match ModuleId::new(1) {
                Some(m) => m,
                None => unreachable!(),
            },
            match ModuleId::new(1) {
                Some(m) => m,
                None => unreachable!(),
            },
        ),
    );
    let mut topo = TEST_TOPO_SCRATCH.lock();
    *topo = SystemBootManifest::empty(ModuleId::new(1).unwrap(), ModuleId::new(2).unwrap());
    let mut root_pol = DomainPolicy::SENTINEL_CORE_ROOT;
    root_pol.allow_shutdown = allow_shutdown;
    topo.push_domain(DomainBootSpec {
        id: dom(1),
        parent: None,
        name: encode_boot_name("sentinel-core").unwrap(),
        policy: root_pol,
    })
    .unwrap();
    topo.push_domain(DomainBootSpec {
        id: dom(2),
        parent: Some(dom(1)),
        name: encode_boot_name("berth").unwrap(),
        policy: DomainPolicy::BERTH_ZERO_PRIVILEGE,
    })
    .unwrap();
    topo.push_endpoint(halos_abi::EndpointBootSpec {
        id: ep(20),
        owner_domain: dom(2),
        peer_domain: Some(dom(1)),
        tier_b_bulk_quota: 4,
    })
    .unwrap();
    topo.push_service(halos_abi::ServiceBootSpec {
        name: encode_boot_name("berth").unwrap(),
        elf_module: ModuleId::new(1).unwrap(),
        domain: dom(2),
        group: None,
        budget: ResourceBudget {
            arena_bytes: 64 * 1024,
            stack_bytes: 64 * 1024,
            max_regions: 12,
            poll_quota_tsc: 1_000_000,
        },
        priority: 16,
        placement: halos_abi::PlacementHint {
            preferred_core: None,
        },
        entry_endpoint: ep(20),
        boot_wave: 0,
    })
    .unwrap();
    assert!(topo.validate().is_ok());
    let mut w = WireWriter::new(out);
    topo.encode(&mut w).unwrap();
    w.written().len()
}

fn m4_sign_v2_bundle_into(
    buf: &mut [u8],
    core_elf: &[u8],
    core_manifest: &[u8],
    topo: &[u8],
    sk: &halos_sign::SigningKey,
    params: halos_sign::SignBundleParams,
) -> (usize, usize) {
    let (blen, blake3) = build_bootable_v2_bundle_into(buf, core_elf, core_manifest, topo);
    let trailer = halos_sign::sign_bundle_trailer_v2(sk, &blake3, params).unwrap();
    assert_eq!(trailer.len(), halos_sign::SIG_TRAILER_SIZE);
    assert_eq!(&trailer[0..8], b"HLOSSIG2");
    let slen = blen + halos_sign::SIG_TRAILER_SIZE;
    buf[blen..slen].copy_from_slice(&trailer);
    (blen, slen)
}

fn m4_verify_hlossig2_tamper_cases(
    reg: &mut BootModuleRegistry,
    signed_slice: &'static [u8],
    bundle_len: usize,
    pk: &[u8; 32],
    wrong_pk: &[u8; 32],
) {
    use halos_sign::SignError;
    static mut M4_TAMPER_BUF: [u8; 2048] = [0u8; 2048];
    let signed_len = signed_slice.len();
    let copy_and_mutate = |mutate: fn(&mut [u8], usize)| -> &'static [u8] {
        // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
        unsafe {
            let buf = &mut *core::ptr::addr_of_mut!(M4_TAMPER_BUF);
            buf[..signed_len].copy_from_slice(signed_slice);
            mutate(buf, bundle_len);
            &buf[..signed_len]
        }
    };

    let flipped = copy_and_mutate(|b, _| b[BUNDLE_HEADER_SIZE + 3 * BUNDLE_ENTRY_SIZE] ^= 0x01);
    assert_eq!(reg.parse_into(flipped, Some(pk), 3, true).err(), Some(BootModuleError::InvalidSignature(SignError::DigestMismatch)));
    assert_eq!(reg.parse_into(signed_slice, Some(wrong_pk), 3, true).err(), Some(BootModuleError::InvalidSignature(SignError::PublicKeyMismatch)));

    let bad_flags = copy_and_mutate(|b, bl| b[bl + 24] |= 0x10);
    assert_eq!(reg.parse_into(bad_flags, Some(pk), 1, true).err(), Some(BootModuleError::InvalidSignature(SignError::InvalidArchFlags)));
    assert_eq!(reg.parse_into(signed_slice, Some(pk), 4, true).err(), Some(BootModuleError::InvalidSignature(SignError::RollbackSvnTooLow)));

    let bad_rsv = copy_and_mutate(|b, bl| b[bl + 28] = 1);
    assert_eq!(reg.parse_into(bad_rsv, Some(pk), 1, true).err(), Some(BootModuleError::InvalidSignature(SignError::NonZeroReserved)));

    let small_r = copy_and_mutate(|b, bl| {
        b[bl + 72..bl + 104].fill(0);
        b[bl + 72] = 1;
    });
    assert!(matches!(
        reg.parse_into(small_r, Some(pk), 1, true),
        Err(BootModuleError::InvalidSignature(SignError::SmallOrderKey | SignError::InvalidSignature))
    ));

    let legacy_136 = copy_and_mutate(|b, bl| b[bl + 7] = b'1');
    assert_eq!(reg.parse_into(legacy_136, Some(pk), 1, true).err(), Some(BootModuleError::InvalidSignature(SignError::BadTrailerMagic)));
    let legacy_104 = &legacy_136[..bundle_len + 104];
    assert_eq!(reg.parse_into(legacy_104, Some(pk), 1, true).err(), Some(BootModuleError::InvalidSignature(SignError::BadTrailerMagic)));
}

fn m4_verify_hlossig2_step5_and_notopo(
    reg: &mut BootModuleRegistry,
    sk: &halos_sign::SigningKey,
    pk: &[u8; 32],
    core_elf: &[u8],
    core_manifest: &[u8],
    topo_qual: &[u8],
) {
    use halos_sign::{ARCH_FLAG_REQ_HARDWARE_IOMMU, ARCH_FLAG_X86_64, SIG_TRAILER_SIZE, SignBundleParams, sign_bundle_trailer_v2};
    static mut M4_PROD_BAD_BUF: [u8; 2048] = [0u8; 2048];
    static mut M4_IOMMU_BUF: [u8; 2048] = [0u8; 2048];
    static mut M4_NOTOPO_BUF: [u8; 512] = [0u8; 512];

    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let prod_bad_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M4_PROD_BAD_BUF);
        let (_, slen) = m4_sign_v2_bundle_into(
            buf, core_elf, core_manifest, topo_qual, sk,
            SignBundleParams { rollback_svn: 1, target_arch_flags: ARCH_FLAG_X86_64, build_epoch: 1_700_000_000 },
        );
        &buf[..slen]
    };
    assert_eq!(reg.parse_into(prod_bad_slice, Some(pk), 1, true).err(), Some(BootModuleError::QualificationGrantInProductionBundle));

    let mut topo_prod = [0u8; 512];
    let topo_prod_len = encode_test_system_topology(&mut topo_prod, false);
    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let iommu_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M4_IOMMU_BUF);
        let (_, slen) = m4_sign_v2_bundle_into(
            buf, core_elf, core_manifest, &topo_prod[..topo_prod_len], sk,
            SignBundleParams { rollback_svn: 1, target_arch_flags: ARCH_FLAG_X86_64 | ARCH_FLAG_REQ_HARDWARE_IOMMU, build_epoch: 1_700_000_000 },
        );
        &buf[..slen]
    };
    if crate::arch::iommu::is_active() {
        assert_eq!(reg.parse_into(iommu_slice, Some(pk), 1, true), Ok(()), "ARCH_FLAG_REQ_HARDWARE_IOMMU must succeed when hardware IOMMU is active");
    } else {
        assert_eq!(reg.parse_into(iommu_slice, Some(pk), 1, true).err(), Some(BootModuleError::HardwareIommuRequired));
    }

    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let notopo_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M4_NOTOPO_BUF);
        let dstart = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
        let total = dstart + core_elf.len();
        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC, version: BUNDLE_VERSION, entry_count: 1,
            total_size: total as u64, bundle_blake3: [0u8; 32],
        };
        let e0 = BundleEntry {
            name: encode_name(SENTINEL_CORE_ELF_ENTRY_NAME).unwrap(), kind: BundleKind::ElfImage,
            offset: dstart as u64, len: core_elf.len() as u64, entry_blake3: halos_hash::hash(core_elf),
        };
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut buf[BUNDLE_HEADER_SIZE..dstart], &e0).unwrap();
        buf[dstart..total].copy_from_slice(core_elf);
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..total]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        let trailer = sign_bundle_trailer_v2(
            sk, &hdr.bundle_blake3,
            SignBundleParams { rollback_svn: 1, target_arch_flags: ARCH_FLAG_X86_64, build_epoch: 1_700_000_000 },
        ).unwrap();
        buf[total..total + SIG_TRAILER_SIZE].copy_from_slice(&trailer);
        &buf[..total + SIG_TRAILER_SIZE]
    };
    assert_eq!(reg.parse_into(notopo_slice, Some(pk), 1, true).err(), Some(BootModuleError::Parse(BundleError::MissingOrDuplicateSystemTopology)));
}

#[test_case]
fn x86_v06_m4_hlossig2_verify_tamper_wrong_key_and_svn_downgrade() {
    use halos_sign::{ARCH_FLAG_QUALIFICATION_IMAGE, ARCH_FLAG_X86_64, SignBundleParams, SigningKey, derive_key_id};
    static mut M4_QUAL_BUF: [u8; 2048] = [0u8; 2048];
    static M4_H_REG: Mutex<BootModuleRegistry> = Mutex::new(BootModuleRegistry::empty());

    serial_print!("x86_v06_m4_hlossig2_verify_tamper_wrong_key_and_svn_downgrade... ");
    let core_elf = b"\x7fELF-halos-v06-m4-hlossig2-core";
    let core_manifest = b"HMAN-v06-m4-test-manifest";
    let mut topo_qual_bytes = [0u8; 512];
    let topo_qual_len = encode_test_system_topology(&mut topo_qual_bytes, true);

    let sk = SigningKey::from_bytes([0x5D; 32]);
    let pk = sk.verifying_key().to_bytes();
    let wrong_pk = SigningKey::from_bytes([0x5E; 32]).verifying_key().to_bytes();

    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let (bundle_len, signed_slice): (usize, &'static [u8]) = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M4_QUAL_BUF);
        let (blen, slen) = m4_sign_v2_bundle_into(
            buf, core_elf, core_manifest, &topo_qual_bytes[..topo_qual_len], &sk,
            SignBundleParams { rollback_svn: 3, target_arch_flags: ARCH_FLAG_X86_64 | ARCH_FLAG_QUALIFICATION_IMAGE, build_epoch: 1_700_000_000 },
        );
        (blen, &buf[..slen])
    };

    let mut reg = M4_H_REG.lock();
    reg.parse_into(signed_slice, Some(&pk), 3, true).unwrap();
    assert!(reg.signed);
    assert_eq!((reg.signer_pubkey, reg.key_id, reg.rollback_svn), (Some(pk), Some(derive_key_id(&pk)), 3));
    assert_eq!(reg.boot_bundle_arch_flags(), ARCH_FLAG_X86_64 | ARCH_FLAG_QUALIFICATION_IMAGE);
    assert!(reg.is_qualification_image());
    assert!(reg.system_topology().is_some());

    m4_verify_hlossig2_tamper_cases(&mut reg, signed_slice, bundle_len, &pk, &wrong_pk);
    m4_verify_hlossig2_step5_and_notopo(&mut reg, &sk, &pk, core_elf, core_manifest, &topo_qual_bytes[..topo_qual_len]);

    serial_println!(
        "[ok] (136B HLOSSIG2 + HALOS_BUNDLE v2 + tamper/key/flags/SVN/reserved/small-R/v1/Step-5 fail-closed)"
    );
}

fn build_m4_core_recovery_asm(topo_len: usize, bank_a_payload: &[u8; 32]) -> R3Asm {
    let mut bank_a_hdr = TopologyBankHeader::new(TopologyBankId::BankA, 1, Epoch::INITIAL, 32, [0u8; 32]);
    let mut bh = halos_hash::Hasher::new_derive_key(TOPOLOGY_STATE_HASH_DOMAIN);
    bh.update(&bank_a_hdr.authenticated_prefix_bytes());
    bh.update(bank_a_payload);
    bank_a_hdr.bank_blake3 = bh.finalize();
    let mut bank_a_bytes = [0u8; TOPOLOGY_BANK_HEADER_SIZE + 32];
    bank_a_bytes[..TOPOLOGY_BANK_HEADER_SIZE].copy_from_slice(&bank_a_hdr.to_bytes());
    bank_a_bytes[TOPOLOGY_BANK_HEADER_SIZE..].copy_from_slice(bank_a_payload);

    let mut core_asm = R3Asm::new();
    core_asm.mov_imm64(0x48, 0xB8, TOPOLOGY_REGION_VA as u64);
    core_asm.emit(&[0x8B, 0x40, 0x0C, 0x85, 0xC0, 0x0F, 0x85]);
    let jnz_patch_pos = core_asm.len;
    core_asm.emit(&[0, 0, 0, 0]);

    // Epoch 1 branch
    core_asm.mov_imm64(0x48, 0xBB, (TOPOLOGY_REGION_VA + FRAME_SIZE) as u64);
    for (idx, chunk) in bank_a_bytes.as_chunks::<8>().0.iter().enumerate() {
        core_asm.mov_imm64(0x48, 0xB8, u64::from_le_bytes(*chunk));
        core_asm.emit(&[0x48, 0x89, 0x43, u8::try_from(idx * 8).unwrap()]);
    }
    core_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::CommitTopologyRegion as u64,
        args: [1, TopologyBankId::BankA as u64, 1, 0, 0, 0], expect_rax: 1, expect_rdx: SyscallStatus::Ok as u64,
    });
    core_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [2, DATA_VA, 8, 0x4401, 0, 0], expect_rax: 8, expect_rdx: SyscallStatus::Ok as u64,
    });
    core_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointWait as u64,
        args: [1u64 << 1, u64::MAX, 0, 0, 0, 0], expect_rax: 1u64 << 1, expect_rdx: SyscallStatus::Ok as u64,
    });
    core_asm.emit_ud2();

    // Epoch 2 branch
    let rel32 = i32::try_from(core_asm.len).unwrap() - i32::try_from(jnz_patch_pos + 4).unwrap();
    core_asm.buf[jnz_patch_pos..jnz_patch_pos + 4].copy_from_slice(&rel32.to_le_bytes());
    emit_m4_core_epoch2_branch(&mut core_asm, topo_len);
    core_asm
}

fn emit_m4_core_epoch2_branch(core_asm: &mut R3Asm, topo_len: usize) {
    core_asm.mov_imm64(0x48, 0xBB, TOPOLOGY_REGION_VA as u64);
    core_asm.mov_imm64(0x48, 0xB9, DATA_VA + 0x400);
    for i in 0..5u8 {
        core_asm.emit(&[0x48, 0x8B, 0x43, i * 8, 0x48, 0x89, 0x41, i * 8]);
    }
    core_asm.mov_imm64(0x48, 0xBB, (TOPOLOGY_REGION_VA + FRAME_SIZE + TOPOLOGY_BANK_HEADER_SIZE) as u64);
    core_asm.mov_imm64(0x48, 0xB9, DATA_VA + 0x440);
    for i in 0..4u8 {
        core_asm.emit(&[0x48, 0x8B, 0x43, i * 8, 0x48, 0x89, 0x41, i * 8]);
    }
    core_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::CapInvoke as u64,
        args: [3, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0], expect_rax: topo_len as u64, expect_rdx: SyscallStatus::Ok as u64,
    });
    core_asm.mov_imm64(0x48, 0xBB, DATA_VA + 0x18);
    core_asm.emit(&[0x48, 0x89, 0x03]);
    core_asm.emit_syscall_expect_ok(OpSelector::CapInvoke as u64, [1, cap_invoke::POP_KERNEL_EVENT, DATA_VA + 0x100, 64, 0, 0]);
    core_asm.mov_imm64(0x48, 0xBB, DATA_VA);
    core_asm.emit(&[0x48, 0x89, 0x03]);
    core_asm.emit_syscall_expect_ok(OpSelector::CapInvoke as u64, [1, cap_invoke::POP_KERNEL_EVENT, DATA_VA + 0x200, 64, 0, 0]);
    core_asm.mov_imm64(0x48, 0xBB, DATA_VA + 0x08);
    core_asm.emit(&[0x48, 0x89, 0x03]);
    core_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::ActivateProcess as u64,
        args: [1, 3, 1, 103, 0, 0], expect_rax: 3, expect_rdx: SyscallStatus::Ok as u64,
    });
    core_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointWait as u64,
        args: [1u64 << 1, u64::MAX, 0, 0, 0, 0], expect_rax: 1u64 << 1, expect_rdx: SyscallStatus::Ok as u64,
    });
    core_asm.emit_syscall_expect_ok(OpSelector::CapInvoke as u64, [1, cap_invoke::POP_KERNEL_EVENT, DATA_VA + 0x300, 64, 0, 0]);
    core_asm.mov_imm64(0x48, 0xBB, DATA_VA + 0x10);
    core_asm.emit(&[0x48, 0x89, 0x03]);
    core_asm.emit_syscall_expect_ok(OpSelector::EndpointWait as u64, [1u64 << 2, u64::MAX, 0, 0, 0, 0]);
    core_asm.emit_ud2();
}

fn spawn_m4_recovery_workers(
    st: &mut crate::kernel::scheduler::GlobalKernelState,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    worker_manifest: &mut ManifestBuf,
    doms: (DomainHandle, DomainHandle),
) {
    let (core_dom_h, worker_dom_h) = doms;
    let mut w1_asm = R3Asm::new();
    w1_asm.emit_syscall_expect_ok(
        OpSelector::EndpointRecv as u64,
        [1, DATA_VA, 64, RecvMode::Blocking as u64, DATA_VA + 0x100, 0],
    );
    w1_asm.emit_ud2();
    let mut w2_asm = R3Asm::new();
    w2_asm.emit_ud2();

    st.coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: pid(2), epoch: Epoch::INITIAL, domain: worker_dom_h,
                priority: Priority::DEFAULT, caller: None, initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
        )
        .unwrap();
    fill_stackful_native_manifest(
        worker_manifest, pid(2), Epoch::INITIAL, CODE_VA, w1_asm.len as u64, &[DATA_VA],
        &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0)],
    );
    let w1_muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(1), rights: EpRights::Recv }),
    }];
    let resolved_w1 = ResolvedGrantTable::prepare(
        st.coord.runtime_mut(), None, core_dom_h, worker_dom_h, None, &w1_muts,
    ).unwrap();
    let w1_req = ConstructRequest {
        pid: pid(2), epoch: Epoch::INITIAL, target_domain: worker_dom_h, grant_domain: core_dom_h,
        manifest: worker_manifest, budget: STACKFUL_DEFAULT_BUDGET, image_bytes: w1_asm.as_slice(),
        install_mutations: &w1_muts, allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&w1_req, None, (mapper, phys_alloc), |s, r| resolved_w1.resolve(s, r)).unwrap();
    st.coord.activate_process(pid(2), Epoch::INITIAL, ep(1), Priority::DEFAULT).unwrap();

    st.coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: pid(3), epoch: Epoch::INITIAL, domain: worker_dom_h,
                priority: Priority::DEFAULT, caller: None, initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
        )
        .unwrap();
    fill_stackful_native_manifest(worker_manifest, pid(3), Epoch::INITIAL, CODE_VA, w2_asm.len as u64, &[], &[]);
    let w2_req = ConstructRequest {
        pid: pid(3), epoch: Epoch::INITIAL, target_domain: worker_dom_h, grant_domain: core_dom_h,
        manifest: worker_manifest, budget: STACKFUL_DEFAULT_BUDGET, image_bytes: w2_asm.as_slice(),
        install_mutations: &[], allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&w2_req, None, (mapper, phys_alloc), |_, _| Err(CapError::InvalidGrantSpec)).unwrap();
}

#[inline(never)]
fn setup_m4_core_recovery_smp(
    phys_alloc: &'static FrameAllocator,
    reg_ref: &'static BootModuleRegistry,
    sys_topo_mod: ModuleId,
    topo_len: usize,
    topo_frames: &halos_mem::TopologyStateFrames,
    core_budget: ResourceBudget,
    bank_a_payload: &[u8; 32],
) {
    static M4_CORE_CODE: Mutex<[u8; 2048]> = Mutex::new([0u8; 2048]);
    static M4_CORE_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M4_WORKER_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let core_asm = build_m4_core_recovery_asm(topo_len, bank_a_payload);
    let mut core_code_guard = M4_CORE_CODE.lock();
    let core_len = core_asm.len;
    core_code_guard[..core_len].copy_from_slice(core_asm.as_slice());
    // SAFETY: `M4_CORE_CODE` is a `'static` `.bss` buffer initialized once and immutable for the duration of this test.
    let core_code_static: &'static [u8] = unsafe { core::slice::from_raw_parts(core_code_guard.as_ptr(), core_len) };

    let mut core_manifest_guard = M4_CORE_MANIFEST.lock();
    fill_stackful_native_manifest(
        &mut core_manifest_guard, pid(1), Epoch::INITIAL, CODE_VA, core_len as u64, &[DATA_VA],
        &[
            CSpaceSlotSpec::new(1, ExpectedCapKind::SupervisorCore, CapClass::SENTINEL_CORE.bits(), 0),
            CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSendRecv, 0, 0),
            CSpaceSlotSpec::new(3, ExpectedCapKind::ImageRead, 0, 0),
        ],
    );
    let core_manifest_ptr = core::ptr::from_ref::<ManifestBuf>(&*core_manifest_guard);
    // SAFETY: `M4_CORE_MANIFEST` is a `'static` item immutable for the duration of this test.
    let core_manifest_static: &'static ManifestBuf = unsafe { &*core_manifest_ptr };

    let mut worker_manifest = M4_WORKER_MANIFEST.lock();
    let mut st = KERNEL_STATE.lock();
    st.modules = Some(reg_ref);
    let core_dom_h = st.coord.create_root_domain(dom(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let worker_dom_h = st.coord.create_child_domain(core_dom_h, dom(2), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let _ = st.coord.create_bridged_endpoint(ep(1), core_dom_h, worker_dom_h, Epoch::INITIAL).unwrap();
    let _ = st.coord.create_endpoint(ep(103), worker_dom_h, Epoch::INITIAL).unwrap();

    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    st.coord
        .create_process_shell_with_role(
            CreateProcessShellSpec {
                pid: pid(1), epoch: Epoch::INITIAL, domain: core_dom_h,
                priority: Priority::DEFAULT, caller: None, initial_mutations: &[],
            },
            SlotRole::SupervisorCore, |_, _| Err(CapError::InvalidGrantSpec), &mut mapper, phys_alloc,
        )
        .unwrap();
    let (core_muts_buf, core_mut_n) = crate::kernel::core_recovery::build_core_initial_mutations(dom(1), ep(1), Some(sys_topo_mod));
    let core_muts = &core_muts_buf[..core_mut_n];
    let resolved_core = ResolvedGrantTable::prepare(
        st.coord.runtime_mut(), Some(reg_ref), core_dom_h, core_dom_h, None, core_muts,
    ).unwrap();
    let core_req = ConstructRequest {
        pid: pid(1), epoch: Epoch::INITIAL, target_domain: core_dom_h, grant_domain: core_dom_h,
        manifest: core_manifest_static, budget: core_budget, image_bytes: core_code_static,
        install_mutations: core_muts, allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0, rehydrated_from_epoch: None,
    };
    st.coord
        .construct_supervisor_process(&core_req, Some(topo_frames), (&mut mapper, phys_alloc), |s, r| resolved_core.resolve(s, r))
        .unwrap();
    st.coord.activate_process(pid(1), Epoch::INITIAL, ep(1), Priority::DEFAULT).unwrap();
    st.core_recovery_image = Some(MeasuredCoreImage::measure(MeasuredCoreSpec {
        image_bytes: core_code_static, manifest: core_manifest_static, budget: core_budget,
        core_pid: pid(1), core_domain: dom(1), core_domain_handle: core_dom_h,
        core_entry_ep: ep(1), system_topology_mod: Some(sys_topo_mod), modules: Some(reg_ref),
    }));

    spawn_m4_recovery_workers(&mut st, &mut mapper, phys_alloc, &mut worker_manifest, (core_dom_h, worker_dom_h));
    let _ = enqueue_runnable_under_lock(&mut st, pid(2).slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    let _ = enqueue_runnable_under_lock(&mut st, pid(1).slot_index(), Epoch::INITIAL, Priority::DEFAULT);
}

#[inline(never)]
fn verify_core_recovery_u32_max_boundary(
    phys_alloc: &'static FrameAllocator,
    core_budget: ResourceBudget,
    topo_frames: &halos_mem::TopologyStateFrames,
) {
    static BOUND_COORD: Mutex<KernelCoordinator> = Mutex::new(KernelCoordinator::EMPTY);
    static BOUND_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static BOUND_SCRATCH: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    let mut bcoord = BOUND_COORD.lock();
    let mut bman = BOUND_MANIFEST.lock();
    let mut bscr = BOUND_SCRATCH.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let e_max32 = epc(u64::from(u32::MAX));
    let e_2p32 = epc(u64::from(u32::MAX) + 1);
    let b_dom_h = ensure_domain(&mut bcoord, dom(1), DomainPolicy::SENTINEL_CORE_ROOT);
    let b_img: [u8; 4] = [0x90, 0x90, 0x0F, 0x0B];
    fill_stackful_native_manifest(
        &mut bman, pid(1), e_max32, CODE_VA, b_img.len() as u64, &[],
        &[
            CSpaceSlotSpec::new(1, ExpectedCapKind::SupervisorCore, CapClass::SENTINEL_CORE.bits(), 0),
            CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSendRecv, 0, 0),
        ],
    );
    let measured = MeasuredCoreImage::measure(MeasuredCoreSpec {
        image_bytes: &b_img, manifest: &bman, budget: core_budget,
        core_pid: pid(1), core_domain: dom(1), core_domain_handle: b_dom_h,
        core_entry_ep: ep(1), system_topology_mod: None, modules: None,
    });
    let _ = spawn_coord_worker_with_role(
        &mut bcoord, &mut mapper, phys_alloc, &mut bscr,
        &WorkerSpec {
            pid: pid(1), epoch: e_max32, domain: dom(1), ep: ep(1),
            priority: Priority::DEFAULT, image: &b_img, rw_pages: &[], create_ep: true,
        },
        SlotRole::SupervisorCore,
    );
    let _ = bcoord.dispatch_next().unwrap();
    let (_, _) = bcoord.report_fault(pid(1), e_max32, FaultKind::IllegalInstruction, CODE_VA, 9, (&mut mapper, phys_alloc)).unwrap();
    let rec = recover_core_sync(
        &mut bcoord, &measured, (pid(1), e_max32, Priority::DEFAULT),
        (&mut mapper, phys_alloc), &mut bscr, Some(topo_frames),
    ).expect("64-bit u32::MAX -> 2^32 CoreRecovery");
    assert_eq!(rec.new_epoch, e_2p32);
    let hdr_after = halos_mem::record_core_recovery_header(&mut mapper, topo_frames, FaultKind::IllegalInstruction, e_2p32).unwrap();
    assert_eq!((hdr_after.current_core_epoch, hdr_after.active_bank()), (1u64 << 32, Some(TopologyBankId::BankA)));
    let _ = destroy_coord_proc(&mut bcoord, pid(1), e_2p32, &mut mapper, phys_alloc);
    let _ = close_ep_sync_count(&mut bcoord, ep(1), &mut mapper, phys_alloc).unwrap();
}

fn verify_m4_reborn_core_epoch2(phys_alloc: &'static FrameAllocator, topo_len: usize, bank_a_payload: &[u8; 32]) {
    let st = KERNEL_STATE.lock();
    let mapper = X86PageMapper::new(phys_alloc, 0);
    let pm = st.coord.runtime().proc_mem(pid(1), epc(2)).expect("reborn Core Epoch(2) must be live");

    let mut hdr_raw = [0u8; 40];
    read_virt_bytes(&mapper, &pm.space.root, DATA_VA + 0x400, &mut hdr_raw).unwrap();
    let rec_hdr = KernelRecoveryHeader::from_le_bytes(&hdr_raw).expect("valid KernelRecoveryHeader");
    assert_eq!(
        (rec_hdr.magic, rec_hdr.active_bank(), rec_hdr.recovery_count, rec_hdr.committed_seq, rec_hdr.current_core_epoch, rec_hdr.last_fault()),
        (TOPOLOGY_HDR_MAGIC, Some(TopologyBankId::BankA), 1, 1, 2, Some(FaultKind::IllegalInstruction))
    );

    let mut payload_rb = [0u8; 32];
    read_virt_bytes(&mapper, &pm.space.root, DATA_VA + 0x440, &mut payload_rb).unwrap();
    assert_eq!(&payload_rb, bank_a_payload, "Bank A payload must survive CoreRecovery intact");

    let mut raw_lens = [0u8; 32];
    read_virt_bytes(&mapper, &pm.space.root, DATA_VA, &mut raw_lens).unwrap();
    let len1 = usize::try_from(u64::from_le_bytes(raw_lens[0..8].try_into().unwrap())).unwrap();
    let len2 = usize::try_from(u64::from_le_bytes(raw_lens[8..16].try_into().unwrap())).unwrap();
    let len3 = usize::try_from(u64::from_le_bytes(raw_lens[16..24].try_into().unwrap())).unwrap();
    let img_len = usize::try_from(u64::from_le_bytes(raw_lens[24..32].try_into().unwrap())).unwrap();
    assert_eq!(img_len, topo_len, "CapSlot(3) system.topology ImageRead must survive recovery");

    let (mut e1_buf, mut e2_buf, mut e3_buf) = ([0u8; 64], [0u8; 64], [0u8; 64]);
    read_virt_bytes(&mapper, &pm.space.root, DATA_VA + 0x100, &mut e1_buf[..len1]).unwrap();
    read_virt_bytes(&mapper, &pm.space.root, DATA_VA + 0x200, &mut e2_buf[..len2]).unwrap();
    read_virt_bytes(&mapper, &pm.space.root, DATA_VA + 0x300, &mut e3_buf[..len3]).unwrap();

    match KernelEvent::decode_exact(&e1_buf[..len1]).expect("decode Event #1") {
        KernelEvent::SentinelFault(sf) => {
            assert_eq!((sf.fault, sf.faulted_core_epoch, sf.new_core_epoch, sf.recovery_seq), (FaultKind::IllegalInstruction, epc(1), epc(2), 1));
        }
        other => panic!("Event #1 must be SentinelFault, got {other:?}"),
    }
    match KernelEvent::decode_exact(&e2_buf[..len2]).expect("decode Event #2") {
        KernelEvent::Fault(f) => assert_eq!((f.pid, f.epoch, f.fault), (pid(2), epc(1), FaultKind::IllegalInstruction)),
        other => panic!("Event #2 must be Worker 1 Fault, got {other:?}"),
    }
    match KernelEvent::decode_exact(&e3_buf[..len3]).expect("decode Event #3") {
        KernelEvent::Fault(f) => assert_eq!((f.pid, f.epoch, f.fault), (pid(3), epc(1), FaultKind::IllegalInstruction)),
        other => panic!("Event #3 must be Worker 2 Fault, got {other:?}"),
    }
}

#[test_case]
fn x86_v06_m4_core_recovery_preserves_worker_fifo_and_topology_region_4core() {
    use halos_sign::{ARCH_FLAG_X86_64, SignBundleParams, SigningKey};
    static mut M4_CORE_BUNDLE_BUF: [u8; 2048] = [0u8; 2048];
    static M4_CORE_REG: Mutex<BootModuleRegistry> = Mutex::new(BootModuleRegistry::empty());
    const BANK_A_PAYLOAD: [u8; 32] = *b"HALOS-M4-LIVE-TOPOLOGY-BANK-A!!!";

    serial_print!("x86_v06_m4_core_recovery_preserves_worker_fifo_and_topology_region_4core... ");
    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    assert!(crate::arch::smp::online_cpu_count() >= 2, "M4 SMP CoreRecovery test requires online_cpus >= 2");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let topo_frames = topology_state_frames().expect("boot KernelStatic TopologyStateFrames");

    let mut topo_wire = [0u8; 512];
    let topo_len = encode_test_system_topology(&mut topo_wire, false);
    let sk = SigningKey::from_bytes([0x5D; 32]);
    let pk = sk.verifying_key().to_bytes();
    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let signed_bundle: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M4_CORE_BUNDLE_BUF);
        let (_, slen) = m4_sign_v2_bundle_into(
            buf, b"\x7fELF-core", b"HMAN-core", &topo_wire[..topo_len], &sk,
            SignBundleParams { rollback_svn: 1, target_arch_flags: ARCH_FLAG_X86_64, build_epoch: 1_700_000_000 },
        );
        &buf[..slen]
    };
    let (sys_topo_mod, reg_ref): (ModuleId, &'static BootModuleRegistry) = {
        let mut slot = M4_CORE_REG.lock();
        slot.parse_into(signed_bundle, Some(&pk), 1, true).expect("bootable v2 bundle");
        let mid = slot.system_topology().unwrap().module_id;
        let slot_ptr = core::ptr::from_ref::<BootModuleRegistry>(&*slot);
        // SAFETY: `M4_CORE_REG` is a `'static` item and never overwritten while `KERNEL_STATE` references it.
        (mid, unsafe { &*slot_ptr })
    };

    let core_budget = ResourceBudget { arena_bytes: 32 * 1024, stack_bytes: 16 * 1024, max_regions: 24, poll_quota_tsc: 0 };
    setup_m4_core_recovery_smp(phys_alloc, reg_ref, sys_topo_mod, topo_len, topo_frames, core_budget, &BANK_A_PAYLOAD);

    let stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 500_000, stop_on_fault: false, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: false,
    });
    assert_eq!(stats.core_recoveries, 1, "expected exactly 1 live CoreRecovery");
    assert_eq!(stats.faults_handled, 3, "expected exactly 3 faults (Worker 1 #UD + Core Epoch 1 #UD + Worker 2 #UD)");

    verify_m4_reborn_core_epoch2(phys_alloc, topo_len, &BANK_A_PAYLOAD);
    verify_core_recovery_u32_max_boundary(phys_alloc, core_budget, topo_frames);

    reset_kernel_state_for_test(phys_alloc);
    *M4_CORE_REG.lock() = BootModuleRegistry::empty();
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (4-core SMP CommitTopologyRegion 0x109 + #UD CoreRecovery + SentinelFault-first + 0 lost worker faults + OBSERVE EndpointWait wakeup + 2^32 boundary + 0 leaks)"
    );
}

#[inline(never)]
fn spawn_shutdown_actor(
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    mint_reg: &'static BootModuleRegistry,
    active_reg: &'static BootModuleRegistry,
    actor: (ProcessId, DomainId, EndpointId),
    code: &[u8],
) {
    let (actor_pid, actor_dom, actor_ep) = actor;
    let mut st = KERNEL_STATE.lock();
    let root_h = st.coord.create_root_domain(dom(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let target_dom_h = if actor_dom == dom(1) {
        root_h
    } else {
        st.coord.create_child_domain(root_h, actor_dom, DomainPolicy::SENTINEL_CORE_ROOT).unwrap()
    };
    let _ = st.coord.create_endpoint(actor_ep, target_dom_h, epc(1)).unwrap();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    st.coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: actor_pid, epoch: epc(1), domain: target_dom_h,
                priority: Priority::DEFAULT, caller: None, initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec), &mut mapper, phys_alloc,
        )
        .unwrap();
    fill_stackful_native_manifest(
        manifest, actor_pid, epc(1), CODE_VA, code.len() as u64, &[],
        &[
            CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0),
            CSpaceSlotSpec::new(2, ExpectedCapKind::SystemShutdown, 0, 0),
        ],
    );
    let muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: actor_ep, rights: EpRights::SendRecv }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintShutdown),
        },
    ];
    let resolved = ResolvedGrantTable::prepare(
        st.coord.runtime_mut(), Some(mint_reg), root_h, target_dom_h, Some(CapClass::SENTINEL_CORE), &muts,
    ).unwrap();
    let req = ConstructRequest {
        pid: actor_pid, epoch: epc(1), target_domain: target_dom_h, grant_domain: root_h,
        manifest, budget: STACKFUL_DEFAULT_BUDGET, image_bytes: code,
        install_mutations: &muts, allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&req, None, (&mut mapper, phys_alloc), |s, r| resolved.resolve(s, r)).unwrap();
    st.coord.activate_process(actor_pid, epc(1), actor_ep, Priority::DEFAULT).unwrap();
    st.modules = Some(active_reg);
    let _ = enqueue_runnable_under_lock(&mut st, actor_pid.slot_index(), epc(1), Priority::DEFAULT);
}

fn m4_verify_shutdown_denial_cases(
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    prod_reg: &'static BootModuleRegistry,
    qual_reg: &'static BootModuleRegistry,
) {
    let mut no_cap_asm = R3Asm::new();
    no_cap_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::CapInvoke as u64, args: [1, cap_invoke::SYSTEM_SHUTDOWN, 0, 0, 0, 0],
        expect_rax: 0, expect_rdx: SyscallStatus::InvalidCapability as u64,
    });
    no_cap_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::CapInvoke as u64, args: [2, cap_invoke::SYSTEM_SHUTDOWN, 0, 0, 0, 0],
        expect_rax: 0, expect_rdx: SyscallStatus::InvalidCapability as u64,
    });
    no_cap_asm.emit_syscall_expect_ok(OpSelector::ProcessExit as u64, [0; 6]);
    {
        let mut st = KERNEL_STATE.lock();
        st.modules = Some(qual_reg);
        let root_h = st.coord.create_root_domain(dom(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        let mint_mut = [SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintShutdown) }];
        assert_eq!(
            ResolvedGrantTable::prepare(st.coord.runtime_mut(), Some(prod_reg), root_h, root_h, Some(CapClass::SANDBOX), &mint_mut).err(),
            Some(CapError::DomainCeilingExceeded),
            "MintShutdown MUST fail closed when is_qualification_image() == false"
        );
    }
    let _ = spawn_global_worker(
        phys_alloc, manifest,
        &WorkerSpec {
            pid: pid(11), epoch: epc(1), domain: dom(1), ep: ep(110),
            priority: Priority::DEFAULT, image: no_cap_asm.as_slice(), rw_pages: &[], create_ep: true,
        },
    );
    let st_nocap = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: false,
    });
    assert_eq!((st_nocap.faults_handled, st_nocap.shutdown_requested), (0, None));

    let mut prod_deny_asm = R3Asm::new();
    prod_deny_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::CapInvoke as u64, args: [2, cap_invoke::SYSTEM_SHUTDOWN, 0, 0, 0, 0],
        expect_rax: 0, expect_rdx: SyscallStatus::PermissionDenied as u64,
    });
    prod_deny_asm.emit_syscall_expect_ok(OpSelector::ProcessExit as u64, [0; 6]);
    reset_kernel_state_for_test(phys_alloc);
    spawn_shutdown_actor(phys_alloc, manifest, qual_reg, prod_reg, (pid(12), dom(1), ep(120)), prod_deny_asm.as_slice());
    let st_proddeny = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: false,
    });
    assert_eq!((st_proddeny.faults_handled, st_proddeny.shutdown_requested), (0, None));

    reset_kernel_state_for_test(phys_alloc);
    {
        let mut st = KERNEL_STATE.lock();
        st.modules = Some(qual_reg);
        let root_h = st.coord.create_root_domain(dom(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        let mut no_sd_pol = DomainPolicy::SENTINEL_CORE_ROOT;
        no_sd_pol.allow_shutdown = false;
        let child_h = st.coord.create_child_domain(root_h, dom(14), no_sd_pol).unwrap();
        let mut mapper = X86PageMapper::new(phys_alloc, 0);
        let muts = [SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintShutdown) }];
        let resolved = ResolvedGrantTable::prepare(
            st.coord.runtime_mut(), Some(qual_reg), root_h, child_h, Some(CapClass::SENTINEL_CORE), &muts,
        ).unwrap();
        let err = st.coord.create_process_shell(
            CreateProcessShellSpec {
                pid: pid(13), epoch: epc(1), domain: child_h,
                priority: Priority::DEFAULT, caller: None, initial_mutations: &muts,
            },
            |s, r| resolved.resolve(s, r), &mut mapper, phys_alloc,
        );
        assert!(err.is_err(), "allow_shutdown=false domain MUST reject MintShutdown");
    }
}

#[test_case]
fn x86_v06_m4_system_shutdown_cap_and_arch_flag_gate() {
    use halos_sign::{ARCH_FLAG_QUALIFICATION_IMAGE, ARCH_FLAG_X86_64, SignBundleParams, SigningKey};
    static mut M4_SD_PROD_BUF: [u8; 2048] = [0u8; 2048];
    static mut M4_SD_QUAL_BUF: [u8; 2048] = [0u8; 2048];
    static M4_SD_PROD_REG: Mutex<BootModuleRegistry> = Mutex::new(BootModuleRegistry::empty());
    static M4_SD_QUAL_REG: Mutex<BootModuleRegistry> = Mutex::new(BootModuleRegistry::empty());
    static M4_SD_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    serial_print!("x86_v06_m4_system_shutdown_cap_and_arch_flag_gate... ");
    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();

    let (mut topo_prod, mut topo_qual) = ([0u8; 512], [0u8; 512]);
    let topo_prod_len = encode_test_system_topology(&mut topo_prod, false);
    let topo_qual_len = encode_test_system_topology(&mut topo_qual, true);
    let sk = SigningKey::from_bytes([0x5D; 32]);
    let pk = sk.verifying_key().to_bytes();

    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let prod_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M4_SD_PROD_BUF);
        let (_, slen) = m4_sign_v2_bundle_into(
            buf, b"\x7fELF-core", b"HMAN-core", &topo_prod[..topo_prod_len], &sk,
            SignBundleParams { rollback_svn: 1, target_arch_flags: ARCH_FLAG_X86_64, build_epoch: 1_700_000_000 },
        );
        &buf[..slen]
    };
    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let qual_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M4_SD_QUAL_BUF);
        let (_, slen) = m4_sign_v2_bundle_into(
            buf, b"\x7fELF-core", b"HMAN-core", &topo_qual[..topo_qual_len], &sk,
            SignBundleParams { rollback_svn: 1, target_arch_flags: ARCH_FLAG_X86_64 | ARCH_FLAG_QUALIFICATION_IMAGE, build_epoch: 1_700_000_000 },
        );
        &buf[..slen]
    };

    let prod_reg: &'static BootModuleRegistry = {
        let mut slot = M4_SD_PROD_REG.lock();
        slot.parse_into(prod_slice, Some(&pk), 1, true).unwrap();
        assert!(!slot.is_qualification_image());
        let slot_ptr = core::ptr::from_ref::<BootModuleRegistry>(&*slot);
        // SAFETY: `M4_SD_PROD_REG` is a `'static` item immutable while referenced in this test.
        unsafe { &*slot_ptr }
    };
    let qual_reg: &'static BootModuleRegistry = {
        let mut slot = M4_SD_QUAL_REG.lock();
        slot.parse_into(qual_slice, Some(&pk), 1, true).unwrap();
        assert!(slot.is_qualification_image());
        let slot_ptr = core::ptr::from_ref::<BootModuleRegistry>(&*slot);
        // SAFETY: `M4_SD_QUAL_REG` is a `'static` item immutable while referenced in this test.
        unsafe { &*slot_ptr }
    };

    let mut manifest = M4_SD_MANIFEST.lock();
    m4_verify_shutdown_denial_cases(phys_alloc, &mut manifest, prod_reg, qual_reg);

    for &expected_code in &[0u32, 7u32] {
        reset_kernel_state_for_test(phys_alloc);
        let mut ok_asm = R3Asm::new();
        ok_asm.emit_syscall_expect_ok(OpSelector::CapInvoke as u64, [2, cap_invoke::SYSTEM_SHUTDOWN, u64::from(expected_code), 0, 0, 0]);
        ok_asm.emit_ud2();
        spawn_shutdown_actor(phys_alloc, &mut manifest, qual_reg, qual_reg, (pid(14), dom(15), ep(140)), ok_asm.as_slice());
        let st_ok = run_smp_scheduler(SmpRunConfig {
            timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: false, single_core_only: false,
        });
        assert_eq!((st_ok.faults_handled, st_ok.shutdown_requested), (0, Some((pid(14), expected_code))));
        assert!(KERNEL_STATE.lock().verify_invariants_smp().is_ok(), "SMP invariants must hold cleanly after SYSTEM_SHUTDOWN (0x30)");
    }

    reset_kernel_state_for_test(phys_alloc);
    *M4_SD_PROD_REG.lock() = BootModuleRegistry::empty();
    *M4_SD_QUAL_REG.lock() = BootModuleRegistry::empty();
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (SYSTEM_SHUTDOWN 0x30: missing cap InvalidCapability + non-qual mint/invoke PermissionDenied + allow_shutdown=false rejected + authorized exit 0 & 7 + 0 leaks)"
    );
}

fn m4_spawn_exit_test_worker(
    st: &mut crate::kernel::scheduler::GlobalKernelState,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    doms: (DomainHandle, DomainHandle),
    worker_pid: ProcessId,
    worker_code: &[u8],
) {
    let (root_h, wdom_h) = doms;
    st.coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: worker_pid, epoch: epc(1), domain: wdom_h,
                priority: Priority::DEFAULT, caller: None, initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
        )
        .unwrap();
    fill_stackful_native_manifest(manifest, worker_pid, epc(1), CODE_VA, worker_code.len() as u64, &[], &[]);
    let req = ConstructRequest {
        pid: worker_pid, epoch: epc(1), target_domain: wdom_h, grant_domain: root_h,
        manifest, budget: STACKFUL_DEFAULT_BUDGET, image_bytes: worker_code,
        install_mutations: &[], allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&req, None, (mapper, phys_alloc), |_, _| Err(CapError::InvalidGrantSpec)).unwrap();
    st.coord.activate_process(worker_pid, epc(1), ep(2), Priority::DEFAULT).unwrap();
    let _ = enqueue_runnable_under_lock(st, worker_pid.slot_index(), epc(1), Priority::DEFAULT);
}

fn m4_setup_supervisor_core_exit_test(
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    core_code: &[u8],
    worker_code: &[u8],
) {
    let mut st = KERNEL_STATE.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let root_h = st.coord.create_root_domain(dom(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let wdom_h = st.coord.create_child_domain(root_h, dom(2), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    st.coord.create_endpoint(ep(1), root_h, epc(1)).unwrap();
    st.coord.create_endpoint(ep(2), wdom_h, epc(1)).unwrap();

    let core_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: dom(1), rights: CapClass::SENTINEL_CORE }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(1), rights: EpRights::SendRecv }),
        },
    ];
    let core_grants = ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, root_h, root_h, None, &core_muts).unwrap();
    st.coord
        .create_process_shell_with_role(
            CreateProcessShellSpec {
                pid: pid(1), epoch: epc(1), domain: root_h,
                priority: Priority::new(1).unwrap(), caller: None, initial_mutations: &[],
            },
            SlotRole::SupervisorCore, |_, _| Err(CapError::InvalidGrantSpec), &mut mapper, phys_alloc,
        )
        .unwrap();
    fill_stackful_native_manifest(
        manifest, pid(1), epc(1), CODE_VA, core_code.len() as u64, &[],
        &[
            CSpaceSlotSpec::new(1, ExpectedCapKind::SupervisorCore, CapClass::SENTINEL_CORE.bits(), 0),
            CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSendRecv, 0, 0),
        ],
    );
    let core_req = ConstructRequest {
        pid: pid(1), epoch: epc(1), target_domain: root_h, grant_domain: root_h,
        manifest, budget: STACKFUL_DEFAULT_BUDGET, image_bytes: core_code,
        install_mutations: &core_muts, allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&core_req, None, (&mut mapper, phys_alloc), |s, r| core_grants.resolve(s, r)).unwrap();
    st.single_core_only = true;
    st.coord.activate_process(pid(1), epc(1), ep(1), Priority::new(1).unwrap()).unwrap();
    let _ = enqueue_runnable_under_lock(&mut st, pid(1).slot_index(), epc(1), Priority::new(1).unwrap());
    m4_spawn_exit_test_worker(&mut st, &mut mapper, phys_alloc, manifest, (root_h, wdom_h), pid(2), worker_code);
}

#[test_case]
fn x86_v06_m4_process_exit_event_queue_full_and_supervisor_core_denied() {
    use halos_abi::{KernelEvent, ProcessExit};
    use halos_ipc::KERNEL_EVENT_QUEUE_CAP;
    static M4_EXIT_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    serial_print!("x86_v06_m4_process_exit_event_queue_full_and_supervisor_core_denied... ");
    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let mut manifest = M4_EXIT_MANIFEST.lock();

    let mut core_asm = R3Asm::new();
    core_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::ProcessExit as u64, args: [0; 6],
        expect_rax: 0, expect_rdx: SyscallStatus::PermissionDenied as u64,
    });
    core_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointWait as u64, args: [1u64 << 1, u64::MAX, 0, 0, 0, 0],
        expect_rax: 1u64 << 1, expect_rdx: SyscallStatus::Ok as u64,
    });
    core_asm.emit_syscall_expect_ok(OpSelector::EndpointWait as u64, [1u64 << 2, u64::MAX, 0, 0, 0, 0]);
    core_asm.emit_ud2();

    let mut worker_exit_asm = R3Asm::new();
    worker_exit_asm.emit_syscall_expect_ok(OpSelector::ProcessExit as u64, [42, 0, 0, 0, 0, 0]);
    worker_exit_asm.emit_ud2();

    m4_setup_supervisor_core_exit_test(phys_alloc, &mut manifest, core_asm.as_slice(), worker_exit_asm.as_slice());

    let st1 = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: true,
    });
    assert_eq!(st1.faults_handled, 0, "SupervisorCore ProcessExit denial + Worker ProcessExit wakeup must not fault");
    {
        let st = KERNEL_STATE.lock();
        assert_eq!(st.coord.runtime().processes().get(pid(1)).unwrap().summary_state(), ProcessState::ParkedWaitSet);
        assert_eq!(st.coord.runtime().processes().get(pid(2)).unwrap().summary_state(), ProcessState::Exited);
        assert_eq!(st.coord.runtime().worker_event_count(), 1);
        assert!(st.verify_invariants_smp().is_ok());
    }

    {
        let mut st = KERNEL_STATE.lock();
        let mut mapper = X86PageMapper::new(phys_alloc, 0);
        let root_h = st.coord.domains().lookup_by_id(dom(1)).unwrap();
        let wdom_h = st.coord.domains().lookup_by_id(dom(2)).unwrap();
        while st.coord.runtime().worker_event_count() < KERNEL_EVENT_QUEUE_CAP {
            let woken = st.coord
                .push_kernel_event(KernelEvent::ProcessExited(ProcessExit { pid: pid(2), epoch: epc(1), exit_code: 0 }))
                .expect("saturate worker event FIFO");
            let _ = crate::kernel::scheduler::enqueue_woken_under_lock(&mut st, &woken);
        }
        assert_eq!(st.coord.runtime().worker_event_count(), KERNEL_EVENT_QUEUE_CAP);
        m4_spawn_exit_test_worker(&mut st, &mut mapper, phys_alloc, &mut manifest, (root_h, wdom_h), pid(3), worker_exit_asm.as_slice());
    }

    let st2 = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: false,
    });
    assert_eq!(st2.faults_handled, 0, "Worker ProcessExit under saturated EventQueue (128) must not fault or panic");
    {
        let st = KERNEL_STATE.lock();
        assert_eq!(st.coord.runtime().processes().get(pid(3)).unwrap().summary_state(), ProcessState::Exited);
        assert_eq!(st.coord.runtime().worker_event_count(), KERNEL_EVENT_QUEUE_CAP);
        assert!(st.verify_invariants_smp().is_ok());
    }

    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (ProcessExit: SupervisorCore PermissionDenied + OBSERVE wakeup + saturated 128-event FIFO 0 panics + 0 leaks)"
    );
}


// ═══════════════════════════════════════════════════════════════════════════════
// HALOS v0.6-M5 WAVE 2a MANDATORY LIVE HARDWARE IOMMU / PCIe / MSI-X / IoQueue TESTS
// ═══════════════════════════════════════════════════════════════════════════════

struct M5ProcSpec<'a> {
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainHandle,
    grant_domain: DomainHandle,
    ep: Option<EndpointId>,
    image: &'a [u8],
    rw_pages: &'a [u64],
    cspace: &'a [CSpaceSlotSpec],
    muts: &'a [SlotMutation],
}

fn spawn_m5_stackful_proc(
    st: &mut crate::kernel::scheduler::GlobalKernelState,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    spec: &M5ProcSpec<'_>,
) {
    st.coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: spec.pid,
                epoch: spec.epoch,
                domain: spec.domain,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            mapper,
            phys_alloc,
        )
        .unwrap();
    fill_stackful_native_manifest(
        manifest, spec.pid, spec.epoch, CODE_VA, spec.image.len() as u64, spec.rw_pages, spec.cspace,
    );
    let resolved = ResolvedGrantTable::prepare(
        st.coord.runtime_mut(), None, spec.grant_domain, spec.domain, None, spec.muts,
    )
    .unwrap();
    let req = ConstructRequest {
        pid: spec.pid, epoch: spec.epoch, target_domain: spec.domain, grant_domain: spec.grant_domain,
        manifest, budget: STACKFUL_DEFAULT_BUDGET, image_bytes: spec.image,
        install_mutations: spec.muts, allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE, synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0, rehydrated_from_epoch: None,
    };
    st.coord
        .construct_process(&req, None, (mapper, phys_alloc), |s, r| resolved.resolve(s, r))
        .unwrap();
    if let Some(entry_ep) = spec.ep {
        st.coord.activate_process(spec.pid, spec.epoch, entry_ep, Priority::DEFAULT).unwrap();
    }
}

fn m5_alloc_dma_grant(
    mapper: &X86PageMapper,
    proc_id: ProcessId,
    epoch: Epoch,
    slot: u64,
    pages_perm: (u64, halos_abi::DmaPerm),
    out_va: u64,
) -> halos_abi::DmaGrantInfo {
    use halos_abi::{DMA_GRANT_INFO_WIRE_SIZE, DmaGrantInfo, WireCodec};
    let mut f = make_frame(
        OpSelector::CapInvoke,
        [slot, cap_invoke::IO_ALLOC_DMA, pages_perm.0, pages_perm.1 as u64, out_va, DMA_GRANT_INFO_WIRE_SIZE as u64],
    );
    test_dispatch_syscall(proc_id, epoch, &mut f);
    assert_eq!(f.ret_status, SyscallStatus::Ok as u64);
    let mut buf = [0u8; DMA_GRANT_INFO_WIRE_SIZE];
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(proc_id, epoch).unwrap();
        read_virt_bytes(mapper, &pm.space.root, out_va, &mut buf).unwrap();
    }
    let info = DmaGrantInfo::decode_exact(&buf).unwrap();
    assert_eq!(info.iova.0, f.ret_val);
    info
}

fn m5_poll_io_queue_cqe(
    mapper: &X86PageMapper,
    proc_id: ProcessId,
    cqe_va: u64,
    expected_cookie: u64,
) {
    use halos_abi::{IO_QUEUE_CQE_WIRE_SIZE, IoQueueCqe, WireCodec};
    let mut cqe = None;
    for _ in 0..200_000u32 {
        let mut f_cmp = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_QUEUE_COMPLETE, 0, cqe_va, 1, 0]);
        test_dispatch_syscall(proc_id, Epoch::INITIAL, &mut f_cmp);
        assert_eq!(f_cmp.ret_status, SyscallStatus::Ok as u64);
        if f_cmp.ret_val == 1 {
            let mut cqe_buf = [0u8; IO_QUEUE_CQE_WIRE_SIZE];
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(proc_id, Epoch::INITIAL).unwrap();
            read_virt_bytes(mapper, &pm.space.root, cqe_va, &mut cqe_buf).unwrap();
            cqe = Some(IoQueueCqe::decode_exact(&cqe_buf).unwrap());
            break;
        }
        core::hint::spin_loop();
    }
    assert_eq!(cqe.expect("VirtIO-Blk IoQueue CQE must arrive").req_cookie, expected_cookie);
}

#[test_case]
fn x86_v06_m5_vtd_active_ecam_registry_and_require_iommu_gate() {
    use crate::arch::{iommu, pci};
    use halos_abi::{
        CapClass, CapGrantSpec, CapSlot, DomainPolicy, IoClass, PCI_BAR_MAP_INFO_WIRE_SIZE,
        SlotMutation, SlotOp,
    };
    static M5_T1_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const BUF_VA: u64 = 0x0058_0000;

    serial_print!("x86_v06_m5_vtd_active_ecam_registry_and_require_iommu_gate... ");
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    reset_kernel_state_for_test(phys_alloc);

    assert!(pci::used_ecam(), "Q35 MCFG PCIe ECAM must be active");
    assert!(pci::function_count() >= 4, "Q35 PCIe registry must enumerate multiple functions, found {}", pci::function_count());
    let blk = pci::first_virtio_blk().expect("live QEMU virtio-blk-pci (0x1AF4:0x1042) present");
    assert_eq!((blk.vendor_id, blk.device_id), (0x1AF4, 0x1042));
    assert!(blk.is_virtio_modern() && blk.bars[4].is_some());
    assert!(blk.msix.expect("QEMU virtio-blk-pci must expose PCIe MSI-X capability").table_size >= 2);
    let cmd = pci::read_command(blk.bdf).expect("ECAM PCI COMMAND read");
    assert_eq!(cmd & pci::PCI_CMD_BUS_MASTER, 0, "Boot posture MUST keep PCI_CMD_BUS_MASTER == 0 before driver grant");
    assert_ne!(cmd & pci::PCI_CMD_INTX_DISABLE, 0, "Boot posture MUST set PCI_CMD_INTX_DISABLE == 1");

    let mut manifest = M5_T1_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    {
        let mut st = KERNEL_STATE.lock();
        let root_h = st.coord.create_root_domain(dom(501), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        st.coord.create_endpoint(ep(501), root_h, Epoch::INITIAL).unwrap();
        let muts = [
            SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: dom(501), rights: CapClass::SENTINEL_CORE }),
            },
            SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf: blk.bdf, iommu_domain: dom(501), rights: IoClass::MMIO.union(IoClass::IRQ) }),
            },
        ];
        spawn_m5_stackful_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, &M5ProcSpec {
            pid: pid(30), epoch: Epoch::INITIAL, domain: root_h, grant_domain: root_h, ep: Some(ep(501)),
            image: &[0x0F, 0x0B], rw_pages: &[BUF_VA],
            cspace: &[
                CSpaceSlotSpec::new(1, ExpectedCapKind::SupervisorCore, CapClass::SENTINEL_CORE.bits(), 0),
                CSpaceSlotSpec::new(2, ExpectedCapKind::DeviceIo, IoClass::MMIO.union(IoClass::IRQ).bits(), SLOT_FLAG_OPTIONAL),
            ],
            muts: &muts,
        });

        let dma_mut = [SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf: blk.bdf, iommu_domain: dom(501), rights: IoClass::MMIO.union(IoClass::DMA) }),
        }];
        let iq_mut = [SlotMutation {
            target_slot: CapSlot(4),
            op: SlotOp::Replace(CapGrantSpec::MintIoQueue { bdf: blk.bdf, queue_index: 0, max_descriptors: 64 }),
        }];
        assert!(ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, root_h, root_h, None, &iq_mut).is_ok());
        if iommu::is_active() {
            assert!(ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, root_h, root_h, None, &dma_mut).is_ok());
        } else if cfg!(feature = "require-iommu") {
            assert_eq!(
                ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, root_h, root_h, None, &dma_mut).err(),
                Some(CapError::DomainCeilingExceeded),
            );
        }
    }

    let mut f_find = make_frame(OpSelector::CapInvoke, [1, cap_invoke::FIND_PCI_DEVICE, 0x1AF4, 0x1042, 0, 0x0001_0000]);
    test_dispatch_syscall(pid(30), Epoch::INITIAL, &mut f_find);
    assert_eq!((f_find.ret_status, f_find.ret_val), (SyscallStatus::Ok as u64, u64::from(blk.bdf.to_u32())));

    let mut f_miss = make_frame(OpSelector::CapInvoke, [1, cap_invoke::FIND_PCI_DEVICE, 0x1AF4, 0x1042, 1, 0]);
    test_dispatch_syscall(pid(30), Epoch::INITIAL, &mut f_miss);
    assert_eq!(f_miss.ret_status, SyscallStatus::NotFound as u64);

    let mut f_mmio = make_frame(OpSelector::CapInvoke, [2, cap_invoke::IO_MAP_MMIO, 4, BUF_VA, PCI_BAR_MAP_INFO_WIRE_SIZE as u64, 0]);
    test_dispatch_syscall(pid(30), Epoch::INITIAL, &mut f_mmio);
    assert_eq!(f_mmio.ret_status, SyscallStatus::Ok as u64);
    assert_eq!(pci::read_command(blk.bdf).unwrap() & pci::PCI_CMD_BUS_MASTER, 0);

    if iommu::is_active() {
        assert_eq!(iommu::backend_kind(), iommu::IommuBackendKind::IntelVtd);
        let st = iommu::vtd_primary_status().expect("VT-d primary unit status");
        assert!(st.te_enabled() && st.qi_enabled() && st.ir_enabled() && iommu::is_interrupt_remapping_active());
    }

    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (ecam=true, funcs={}, blk={:#x}, iommu={:?}, ir={}, bm_mmio_only=0, 0 leaks)",
        pci::function_count(), blk.bdf.to_u32(), iommu::backend_kind(), iommu::is_interrupt_remapping_active(),
    );
}

#[test_case]
fn x86_v06_m5_msix_table_pba_ring3_exclusion_and_collision_gate() {
    use crate::arch::pci::{self, MockPciFunctionGuard, MsixCapInfo};
    use halos_abi::{
        CapGrantSpec, CapSlot, DomainPolicy, FaultKind, IoClass, PCI_BAR_MAP_INFO_WIRE_SIZE,
        PciBdf, SlotMutation, SlotOp,
    };
    static M5_T2_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const BUF_VA: u64 = 0x0059_0000;

    serial_print!("x86_v06_m5_msix_table_pba_ring3_exclusion_and_collision_gate... ");
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    reset_kernel_state_for_test(phys_alloc);

    let split_bdf = PciBdf::new(0, 0, 26, 0).unwrap();
    let _split_guard = MockPciFunctionGuard::install(&MockPciFunctionGuard::synthetic_virtio_blk(
        split_bdf, 0xFE10_0000, (3 * FRAME_SIZE) as u64,
        Some(MsixCapInfo {
            cap_off: 0x60, table_bar: 4, table_offset: u32::try_from(FRAME_SIZE).unwrap(),
            pba_bar: 4, pba_offset: u32::try_from(2 * FRAME_SIZE).unwrap(), table_size: 4, kernel_table_va: 0,
        }),
    ));
    let collide_bdf = PciBdf::new(0, 0, 27, 0).unwrap();
    let _collide_guard = MockPciFunctionGuard::install(&MockPciFunctionGuard::synthetic_virtio_blk(
        collide_bdf, 0xFE20_0000, FRAME_SIZE as u64,
        Some(MsixCapInfo {
            cap_off: 0x60, table_bar: 4, table_offset: 0x800,
            pba_bar: 4, pba_offset: 0x900, table_size: 4, kernel_table_va: 0,
        }),
    ));

    let mut manifest = M5_T2_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut r3_probe_code = [0u8; 17];
    r3_probe_code[0..2].copy_from_slice(&[0x48, 0xB8]);
    r3_probe_code[2..10].copy_from_slice(&BUF_VA.to_le_bytes());
    r3_probe_code[10..17].copy_from_slice(&[0x48, 0x8B, 0x00, 0x8B, 0x00, 0x0F, 0x0B]);

    let real_blk = pci::first_virtio_blk().expect("real VirtIO-Blk present");
    let real_msix_bar = real_blk.msix.expect("real VirtIO-Blk MSI-X").table_bar;
    {
        let mut st = KERNEL_STATE.lock();
        let dom_h = st.coord.create_root_domain(dom(502), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        st.coord.create_endpoint(ep(502), dom_h, Epoch::INITIAL).unwrap();
        let bad_mut = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf: collide_bdf, iommu_domain: dom(502), rights: IoClass::MMIO }),
        }];
        assert_eq!(ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, dom_h, dom_h, None, &bad_mut).err(), Some(CapError::InvalidGrantSpec));

        let muts = [
            SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf: split_bdf, iommu_domain: dom(502), rights: IoClass::MMIO }) },
            SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf: real_blk.bdf, iommu_domain: dom(502), rights: IoClass::MMIO }) },
        ];
        spawn_m5_stackful_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, &M5ProcSpec {
            pid: pid(31), epoch: Epoch::INITIAL, domain: dom_h, grant_domain: dom_h, ep: Some(ep(502)),
            image: &r3_probe_code, rw_pages: &[BUF_VA],
            cspace: &[
                CSpaceSlotSpec::new(1, ExpectedCapKind::DeviceIo, IoClass::MMIO.bits(), 0),
                CSpaceSlotSpec::new(2, ExpectedCapKind::DeviceIo, IoClass::MMIO.bits(), 0),
            ],
            muts: &muts,
        });
        let _ = enqueue_runnable_under_lock(&mut st, pid(31).slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }

    if real_blk.bars[real_msix_bar as usize].is_some() && real_msix_bar != 4 {
        let mut f_bad_bar = make_frame(OpSelector::CapInvoke, [2, cap_invoke::IO_MAP_MMIO, u64::from(real_msix_bar), BUF_VA + 256, PCI_BAR_MAP_INFO_WIRE_SIZE as u64, 0]);
        test_dispatch_syscall(pid(31), Epoch::INITIAL, &mut f_bad_bar);
        assert_eq!(f_bad_bar.ret_status, SyscallStatus::PermissionDenied as u64);
    }

    let mut f_map = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_MAP_MMIO, 4, BUF_VA + 256, PCI_BAR_MAP_INFO_WIRE_SIZE as u64, 0]);
    test_dispatch_syscall(pid(31), Epoch::INITIAL, &mut f_map);
    assert_eq!(f_map.ret_status, SyscallStatus::Ok as u64);
    let mmio_va = f_map.ret_val;
    let msix_table_va = mmio_va + (FRAME_SIZE as u64);
    let msix_pba_va = mmio_va + (2 * FRAME_SIZE) as u64;
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(31), Epoch::INITIAL).unwrap();
        assert!(mapper.lookup_published(&pm.space.root, VirtAddr(usize::try_from(mmio_va).unwrap())).is_some());
        assert!(mapper.lookup_published(&pm.space.root, VirtAddr(usize::try_from(msix_table_va).unwrap())).is_none());
        assert!(mapper.lookup_published(&pm.space.root, VirtAddr(usize::try_from(msix_pba_va).unwrap())).is_none());
        write_virt_bytes(&mut mapper, &pm.space.root, BUF_VA, &msix_table_va.to_le_bytes()).unwrap();
    }

    let stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: 0, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: false,
    });
    let lf = stats.last_fault.expect("Ring-3 read of excluded MSI-X page must #PF");
    assert_eq!((lf.notification.pid, lf.notification.fault, lf.cr2), (pid(31), FaultKind::PageFault, msix_table_va));

    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (MSI-X Table/PBA NOT PRESENT -> Ring-3 #PF @ {:#x} + collision fail-closed + 0 leaks)", msix_table_va);
}

fn m5_t3_setup_io_queue(
    mapper: &mut X86PageMapper,
    proc_id: ProcessId,
    req_va: u64,
    out_va: u64,
) -> halos_abi::IoQueueSetupInfo {
    use crate::arch::iommu;
    use halos_abi::{
        IO_QUEUE_SETUP_INFO_WIRE_SIZE, IO_QUEUE_SETUP_REQ_WIRE_SIZE, IoQueueSetupInfo,
        IoQueueSetupReq, VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_VERSION_1, VIRTIO_RING_F_INDIRECT_DESC,
        WireCodec,
    };
    let setup_req = IoQueueSetupReq {
        requested_features: VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC,
        pool_pages: 4, queue_count: 1, queue_sizes: [64, 0, 0, 0],
        notify_ep_slot: u32::MAX, flags: 0, reserved: 0,
    };
    let mut setup_wire = [0u8; IO_QUEUE_SETUP_REQ_WIRE_SIZE];
    setup_req.encode_to_slice(&mut setup_wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(proc_id, Epoch::INITIAL).unwrap();
        write_virt_bytes(mapper, &pm.space.root, req_va, &setup_wire).unwrap();
    }
    let mut f_setup = make_frame(
        OpSelector::CapInvoke,
        [1, cap_invoke::IO_QUEUE_SETUP, req_va, IO_QUEUE_SETUP_REQ_WIRE_SIZE as u64, out_va, IO_QUEUE_SETUP_INFO_WIRE_SIZE as u64],
    );
    test_dispatch_syscall(proc_id, Epoch::INITIAL, &mut f_setup);
    assert_eq!(f_setup.ret_status, SyscallStatus::Ok as u64);
    let mut info_wire = [0u8; IO_QUEUE_SETUP_INFO_WIRE_SIZE];
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(proc_id, Epoch::INITIAL).unwrap();
        read_virt_bytes(mapper, &pm.space.root, out_va, &mut info_wire).unwrap();
    }
    let info = IoQueueSetupInfo::decode_exact(&info_wire).unwrap();
    assert_eq!((f_setup.ret_val, info.pool_byte_len), (info.pool_user_va, u32::try_from(4 * FRAME_SIZE).unwrap()));
    assert_ne!(info.negotiated_features & VIRTIO_F_VERSION_1, 0);
    assert_eq!(info.negotiated_features & VIRTIO_RING_F_INDIRECT_DESC, 0);
    if iommu::is_active() {
        assert_ne!(info.negotiated_features & VIRTIO_F_ACCESS_PLATFORM, 0);
    } else {
        assert_eq!(info.negotiated_features & VIRTIO_F_ACCESS_PLATFORM, 0);
    }
    info
}

fn m5_t3_verify_sector1_write_readback(
    mapper: &mut X86PageMapper,
    proc_id: ProcessId,
    info: &halos_abi::IoQueueSetupInfo,
    chain_va: u64,
    cqe_va: u64,
) {
    use halos_abi::{IO_BUF_FLAG_DEV_READ, IO_BUF_FLAG_DEV_WRITE, IoQueueBufSeg, IoQueueChainWire, WireCodec};
    let (hdr_off, data_wr_off, status_off, data_rd_off): (u32, u32, u32, u32) =
        (0, u32::try_from(FRAME_SIZE).unwrap() - 128, 8192, 12288);

    let mut pattern = [0u8; 512];
    for (i, b) in pattern.iter_mut().enumerate() {
        *b = (u8::try_from(i & 0xFF).unwrap().wrapping_mul(37)).wrapping_add(0x5A);
    }
    let mut wr_hdr = [0u8; 16];
    wr_hdr[0..4].copy_from_slice(&1u32.to_le_bytes());
    wr_hdr[8..16].copy_from_slice(&1u64.to_le_bytes());
    let wr_chain = IoQueueChainWire::new(0x1111_2222, &[
        IoQueueBufSeg { pool_offset: hdr_off, byte_len: 16, buf_flags: IO_BUF_FLAG_DEV_READ },
        IoQueueBufSeg { pool_offset: data_wr_off, byte_len: 512, buf_flags: IO_BUF_FLAG_DEV_READ },
        IoQueueBufSeg { pool_offset: status_off, byte_len: 1, buf_flags: IO_BUF_FLAG_DEV_WRITE },
    ]).unwrap();
    let mut chain_wire = [0u8; 128];
    let wr_len = wr_chain.encode_to_slice(&mut chain_wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(proc_id, Epoch::INITIAL).unwrap();
        write_virt_bytes(mapper, &pm.space.root, info.pool_user_va + u64::from(hdr_off), &wr_hdr).unwrap();
        write_virt_bytes(mapper, &pm.space.root, info.pool_user_va + u64::from(data_wr_off), &pattern).unwrap();
        write_virt_bytes(mapper, &pm.space.root, info.pool_user_va + u64::from(status_off), &[0xFF]).unwrap();
        write_virt_bytes(mapper, &pm.space.root, chain_va, &chain_wire[..wr_len]).unwrap();
    }
    let mut f_sub = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_QUEUE_SUBMIT, 0, chain_va, 1, 0]);
    test_dispatch_syscall(proc_id, Epoch::INITIAL, &mut f_sub);
    assert_eq!((f_sub.ret_status, f_sub.ret_val), (SyscallStatus::Ok as u64, 1));
    m5_poll_io_queue_cqe(mapper, proc_id, cqe_va, 0x1111_2222);

    let mut wr_st = [0xFFu8; 1];
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(proc_id, Epoch::INITIAL).unwrap();
        read_virt_bytes(mapper, &pm.space.root, info.pool_user_va + u64::from(status_off), &mut wr_st).unwrap();
    }
    assert_eq!(wr_st[0], 0, "VIRTIO_BLK_S_OK expected for sector-1 write");

    let mut rd_hdr = [0u8; 16];
    rd_hdr[8..16].copy_from_slice(&1u64.to_le_bytes());
    let rd_chain = IoQueueChainWire::new(0x3333_4444, &[
        IoQueueBufSeg { pool_offset: hdr_off, byte_len: 16, buf_flags: IO_BUF_FLAG_DEV_READ },
        IoQueueBufSeg { pool_offset: data_rd_off, byte_len: 512, buf_flags: IO_BUF_FLAG_DEV_WRITE },
        IoQueueBufSeg { pool_offset: status_off, byte_len: 1, buf_flags: IO_BUF_FLAG_DEV_WRITE },
    ]).unwrap();
    let rd_len = rd_chain.encode_to_slice(&mut chain_wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(proc_id, Epoch::INITIAL).unwrap();
        write_virt_bytes(mapper, &pm.space.root, info.pool_user_va + u64::from(hdr_off), &rd_hdr).unwrap();
        write_virt_bytes(mapper, &pm.space.root, info.pool_user_va + u64::from(status_off), &[0xFF]).unwrap();
        write_virt_bytes(mapper, &pm.space.root, chain_va, &chain_wire[..rd_len]).unwrap();
    }
    let mut f_sub2 = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_QUEUE_SUBMIT, 0, chain_va, 1, 0]);
    test_dispatch_syscall(proc_id, Epoch::INITIAL, &mut f_sub2);
    assert_eq!(f_sub2.ret_status, SyscallStatus::Ok as u64);
    m5_poll_io_queue_cqe(mapper, proc_id, cqe_va, 0x3333_4444);

    let (mut readback, mut rd_st) = ([0u8; 512], [0xFFu8; 1]);
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(proc_id, Epoch::INITIAL).unwrap();
        read_virt_bytes(mapper, &pm.space.root, info.pool_user_va + u64::from(data_rd_off), &mut readback).unwrap();
        read_virt_bytes(mapper, &pm.space.root, info.pool_user_va + u64::from(status_off), &mut rd_st).unwrap();
    }
    assert_eq!(rd_st[0], 0, "VIRTIO_BLK_S_OK expected for sector-1 read");
    assert_eq!(readback, pattern, "Live VirtIO-Blk IoQueue sector-1 readback MUST match cross-page write bit-for-bit");
}

#[test_case]
fn x86_v06_m5_io_queue_firecracker_virtio_blk_live_sector_io() {
    use crate::arch::{iommu, pci};
    use crate::kernel::{io_queue, irq};
    use halos_abi::{
        CapGrantSpec, CapSlot, DomainPolicy, IO_BUF_FLAG_DEV_READ, IoQueueBufSeg,
        IoQueueChainWire, SlotMutation, SlotOp, WireCodec,
    };
    static M5_T3_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const BUF_VA: u64 = 0x005A_0000;
    const REQ_VA: u64 = BUF_VA;
    const OUT_VA: u64 = BUF_VA + 128;
    const CHAIN_VA: u64 = BUF_VA + 256;
    const CQE_VA: u64 = BUF_VA + 512;
    const CFG_VA: u64 = BUF_VA + 768;

    serial_print!("x86_v06_m5_io_queue_firecracker_virtio_blk_live_sector_io... ");
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    reset_kernel_state_for_test(phys_alloc);
    let blk = pci::first_virtio_blk().expect("live QEMU virtio-blk-pci present");
    let mut manifest = M5_T3_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    {
        let mut st = KERNEL_STATE.lock();
        let dom_h = st.coord.create_root_domain(dom(503), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        st.coord.create_endpoint(ep(503), dom_h, Epoch::INITIAL).unwrap();
        let muts = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintIoQueue { bdf: blk.bdf, queue_index: 0, max_descriptors: 64 }),
        }];
        spawn_m5_stackful_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, &M5ProcSpec {
            pid: pid(32), epoch: Epoch::INITIAL, domain: dom_h, grant_domain: dom_h, ep: Some(ep(503)),
            image: &[0x0F, 0x0B], rw_pages: &[BUF_VA],
            cspace: &[CSpaceSlotSpec::new(1, ExpectedCapKind::IoQueue, 0, 0)], muts: &muts,
        });
    }

    let mut f_cfg = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_READ_DEVICE_CFG, 0, CFG_VA, 8, 0]);
    test_dispatch_syscall(pid(32), Epoch::INITIAL, &mut f_cfg);
    assert_eq!((f_cfg.ret_status, f_cfg.ret_val), (SyscallStatus::Ok as u64, 8));
    let mut cap_bytes = [0u8; 8];
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(32), Epoch::INITIAL).unwrap();
        read_virt_bytes(&mapper, &pm.space.root, CFG_VA, &mut cap_bytes).unwrap();
    }
    let capacity_sectors = u64::from_le_bytes(cap_bytes);
    assert!(capacity_sectors >= 2048);

    let mut f_cfg_oob = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_READ_DEVICE_CFG, 257, CFG_VA, 8, 0]);
    test_dispatch_syscall(pid(32), Epoch::INITIAL, &mut f_cfg_oob);
    assert_eq!(f_cfg_oob.ret_status, SyscallStatus::InvalidArgument as u64);

    let info = m5_t3_setup_io_queue(&mut mapper, pid(32), REQ_VA, OUT_VA);
    let oob_chain = IoQueueChainWire::new(0xBAD1, &[IoQueueBufSeg {
        pool_offset: info.pool_byte_len - 16, byte_len: 64, buf_flags: IO_BUF_FLAG_DEV_READ,
    }]).unwrap();
    let mut oob_wire = [0u8; 64];
    let oob_len = oob_chain.encode_to_slice(&mut oob_wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(32), Epoch::INITIAL).unwrap();
        write_virt_bytes(&mut mapper, &pm.space.root, CHAIN_VA, &oob_wire[..oob_len]).unwrap();
    }
    let mut f_oob = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_QUEUE_SUBMIT, 0, CHAIN_VA, 1, 0]);
    test_dispatch_syscall(pid(32), Epoch::INITIAL, &mut f_oob);
    assert_eq!(f_oob.ret_status, SyscallStatus::PermissionDenied as u64);

    m5_t3_verify_sector1_write_readback(&mut mapper, pid(32), &info, CHAIN_VA, CQE_VA);

    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    assert!(!io_queue::has_active_devices() && irq::active_route_count() == 0);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (sectors={}, iommu={}, INDIRECT_DESC stripped, cross-page write+readback 512B match, 0 leaks)", capacity_sectors, iommu::is_active());
}

fn m5_t4_setup_and_stage_driver(
    mapper: &mut X86PageMapper,
    req_out_chain: (u64, u64, u64),
) -> u8 {
    use crate::kernel::irq;
    use halos_abi::{
        IO_BUF_FLAG_DEV_READ, IO_BUF_FLAG_DEV_WRITE, IO_IRQ_VECTOR_MAX, IO_IRQ_VECTOR_MIN,
        IO_QUEUE_SETUP_INFO_WIRE_SIZE, IO_QUEUE_SETUP_REQ_WIRE_SIZE, IoQueueBufSeg,
        IoQueueChainWire, IoQueueSetupInfo, IoQueueSetupReq, VIRTIO_F_VERSION_1, WireCodec,
    };
    let (req_va, out_va, chain_va) = req_out_chain;
    let setup_req = IoQueueSetupReq {
        requested_features: VIRTIO_F_VERSION_1, pool_pages: 2, queue_count: 1,
        queue_sizes: [32, 0, 0, 0], notify_ep_slot: u32::MAX, flags: 0, reserved: 0,
    };
    let mut setup_wire = [0u8; IO_QUEUE_SETUP_REQ_WIRE_SIZE];
    setup_req.encode_to_slice(&mut setup_wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(33), Epoch::INITIAL).unwrap();
        write_virt_bytes(mapper, &pm.space.root, req_va, &setup_wire).unwrap();
    }
    let mut f_setup = make_frame(
        OpSelector::CapInvoke,
        [2, cap_invoke::IO_QUEUE_SETUP, req_va, IO_QUEUE_SETUP_REQ_WIRE_SIZE as u64, out_va, IO_QUEUE_SETUP_INFO_WIRE_SIZE as u64],
    );
    test_dispatch_syscall(pid(33), Epoch::INITIAL, &mut f_setup);
    assert_eq!(f_setup.ret_status, SyscallStatus::Ok as u64);
    let mut info_wire = [0u8; IO_QUEUE_SETUP_INFO_WIRE_SIZE];
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(33), Epoch::INITIAL).unwrap();
        read_virt_bytes(mapper, &pm.space.root, out_va, &mut info_wire).unwrap();
    }
    let info = IoQueueSetupInfo::decode_exact(&info_wire).unwrap();

    let mut f_bind = make_frame(OpSelector::CapInvoke, [2, cap_invoke::IO_BIND_IRQ, 0, 1, 3, 0]);
    test_dispatch_syscall(pid(33), Epoch::INITIAL, &mut f_bind);
    assert_eq!(f_bind.ret_status, SyscallStatus::Ok as u64);
    let bound_vec = u8::try_from(f_bind.ret_val).unwrap();
    assert!((IO_IRQ_VECTOR_MIN..=IO_IRQ_VECTOR_MAX).contains(&bound_vec));
    assert_eq!(irq::active_route_count(), 1);

    let rd_hdr = [0u8; 16];
    let rd_chain = IoQueueChainWire::new(0xCAFE_BABE, &[
        IoQueueBufSeg { pool_offset: 0, byte_len: 16, buf_flags: IO_BUF_FLAG_DEV_READ },
        IoQueueBufSeg { pool_offset: 512, byte_len: 512, buf_flags: IO_BUF_FLAG_DEV_WRITE },
        IoQueueBufSeg { pool_offset: 1024, byte_len: 1, buf_flags: IO_BUF_FLAG_DEV_WRITE },
    ]).unwrap();
    let mut chain_wire = [0u8; 128];
    let chain_len = rd_chain.encode_to_slice(&mut chain_wire).unwrap();
    {
        let mut st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(33), Epoch::INITIAL).unwrap();
        write_virt_bytes(mapper, &pm.space.root, info.pool_user_va, &rd_hdr).unwrap();
        write_virt_bytes(mapper, &pm.space.root, info.pool_user_va + 1024, &[0xFF]).unwrap();
        write_virt_bytes(mapper, &pm.space.root, chain_va, &chain_wire[..chain_len]).unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, pid(33).slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }
    bound_vec
}

#[test_case]
fn x86_v06_m5_live_hardware_msix_irq_delivery_and_endpoint_wait() {
    use crate::arch::{iommu, pci};
    use crate::kernel::irq;
    use halos_abi::{CapGrantSpec, CapSlot, DomainPolicy, EpRights, SlotMutation, SlotOp, TraceClass, TraceScope};
    use halos_trace::{PROBE_EVENT_WIRE_SIZE, ProbeEvent, ProbeProvider, probe_id};
    static M5_T4_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const BUF_VA: u64 = 0x005B_0000;
    const REQ_VA: u64 = BUF_VA;
    const OUT_VA: u64 = BUF_VA + 128;
    const CHAIN_VA: u64 = BUF_VA + 256;
    const DRAIN_VA: u64 = BUF_VA + 1024;
    static M5_T4_ASM: Mutex<R3Asm> = Mutex::new(R3Asm::new());

    serial_print!("x86_v06_m5_live_hardware_msix_irq_delivery_and_endpoint_wait... ");
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    reset_kernel_state_for_test(phys_alloc);
    let blk = pci::first_virtio_blk().expect("live QEMU virtio-blk-pci present");
    let mut manifest = M5_T4_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    let mut asm = M5_T4_ASM.lock();
    asm.reset();
    asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::CapInvoke as u64, args: [2, cap_invoke::IO_QUEUE_SUBMIT, 0, CHAIN_VA, 1, 0], expect_rdx: SyscallStatus::Ok as u64, expect_rax: 1 });
    asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointWait as u64, args: [1u64 << 1, 2_000_000_000, 0, 0, 0, 0], expect_rdx: SyscallStatus::Ok as u64, expect_rax: 1u64 << 1 });
    asm.emit_syscall_expect(SyscallExpect { sel: OpSelector::CapInvoke as u64, args: [2, cap_invoke::IO_ACK_IRQ, 0, 0, 0, 0], expect_rdx: SyscallStatus::Ok as u64, expect_rax: 0 });
    asm.emit_syscall_expect_ok(OpSelector::ProcessExit as u64, [0; 6]);

    {
        let mut st = KERNEL_STATE.lock();
        let dom_h = st.coord.create_root_domain(dom(504), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        st.coord.create_endpoint(ep(504), dom_h, Epoch::INITIAL).unwrap();
        st.coord.create_endpoint(ep(505), dom_h, Epoch::INITIAL).unwrap();
        let obs_muts = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintTraceSession { scope: TraceScope::System, rights: TraceClass::ALL, ring_pages_per_cpu: 16, exclude_owner_domain: false }),
        }];
        spawn_m5_stackful_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, &M5ProcSpec {
            pid: pid(34), epoch: Epoch::INITIAL, domain: dom_h, grant_domain: dom_h, ep: None,
            image: &[0x0F, 0x0B], rw_pages: &[BUF_VA],
            cspace: &[CSpaceSlotSpec::new(1, ExpectedCapKind::TraceSession, TraceClass::ALL.bits(), 0)], muts: &obs_muts,
        });
        let drv_muts = [
            SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(504), rights: EpRights::Recv }) },
            SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintIoQueue { bdf: blk.bdf, queue_index: 0, max_descriptors: 64 }) },
        ];
        spawn_m5_stackful_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, &M5ProcSpec {
            pid: pid(33), epoch: Epoch::INITIAL, domain: dom_h, grant_domain: dom_h, ep: Some(ep(504)),
            image: asm.as_slice(), rw_pages: &[BUF_VA],
            cspace: &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0), CSpaceSlotSpec::new(2, ExpectedCapKind::IoQueue, 0, 0)],
            muts: &drv_muts,
        });
    }

    let mut f_tr = make_frame(OpSelector::CapInvoke, [1, cap_invoke::TRACE_SESSION_CONFIGURE, u64::from(ProbeProvider::IO.bits()), 0, 0, 0]);
    test_dispatch_syscall(pid(34), Epoch::INITIAL, &mut f_tr);
    assert_eq!(f_tr.ret_status, SyscallStatus::Ok as u64);

    let bound_vec = m5_t4_setup_and_stage_driver(&mut mapper, (REQ_VA, OUT_VA, CHAIN_VA));
    let stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: crate::kernel::DEFAULT_SMP_TIMER_QUANTUM, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: true, single_core_only: false,
    });
    assert_eq!(
        KERNEL_STATE.lock().coord.runtime().processes().get(pid(33)).unwrap().summary_state(),
        ProcessState::Exited,
        "Driver pid(33) must wake from EndpointWait on real hardware MSI-X IRQ and exit cleanly (last_fault={:?})",
        stats.last_fault,
    );
    assert_eq!(irq::active_route_count(), 0);

    let mut f_drain = make_frame(OpSelector::CapInvoke, [1, cap_invoke::TRACE_SESSION_DRAIN, DRAIN_VA, (16 * PROBE_EVENT_WIRE_SIZE) as u64, 16, 0]);
    test_dispatch_syscall(pid(34), Epoch::INITIAL, &mut f_drain);
    assert_eq!(f_drain.ret_status, SyscallStatus::Ok as u64);
    let (n_events, _) = cap_invoke::unpack_trace_drain_rax(f_drain.ret_val);
    let saw_irq_deliver = {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(34), Epoch::INITIAL).unwrap();
        (0..(n_events as usize)).any(|i| {
            let mut ebuf = [0u8; PROBE_EVENT_WIRE_SIZE];
            read_virt_bytes(&mapper, &pm.space.root, DRAIN_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut ebuf).unwrap();
            let ev = ProbeEvent::decode_bytes(&ebuf).unwrap();
            ev.probe_id == probe_id::IO_IRQ_DELIVER && ev.arg0 == u64::from(blk.bdf.to_u32()) && ev.arg1 == u64::from(bound_vec) && ev.arg2 == 3
        })
    };
    assert!(saw_irq_deliver, "HTrace must record real hardware io:irq_deliver (0x0802) for vector {bound_vec:#x}");

    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (MSI-X vec={:#x}, ir={}, EndpointWait woken, io:irq_deliver=1, 0 leaked vecs/frames)", bound_vec, iommu::is_interrupt_remapping_active());
}

#[test_case]
fn x86_v06_m5_iommu_multipage_dma_and_htrace_io_probes() {
    use crate::arch::{iommu, pci};
    use halos_abi::{
        CapGrantSpec, CapSlot, DMA_GRANT_INFO_WIRE_SIZE, DmaPerm, DomainPolicy, IOVA_ARENA_BASE,
        IoClass, SlotMutation, SlotOp, TraceClass, TraceScope,
    };
    use halos_trace::{PROBE_EVENT_WIRE_SIZE, ProbeEvent, ProbeProvider, probe_id};
    static M5_T5_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const BUF_VA: u64 = 0x005C_0000;
    const DMA_OUT_VA: u64 = BUF_VA;
    const DRAIN_VA: u64 = BUF_VA + 256;

    serial_print!("x86_v06_m5_iommu_multipage_dma_and_htrace_io_probes... ");
    if !iommu::is_active() {
        serial_println!("[ok] (skipped: no active hardware IOMMU in this runner mode)");
        return;
    }

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    reset_kernel_state_for_test(phys_alloc);
    let blk = pci::first_virtio_blk().expect("live QEMU virtio-blk-pci present");
    let mut manifest = M5_T5_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    {
        let mut st = KERNEL_STATE.lock();
        let dom_h = st.coord.create_root_domain(dom(505), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        st.coord.create_endpoint(ep(506), dom_h, Epoch::INITIAL).unwrap();
        let muts = [
            SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf: blk.bdf, iommu_domain: dom(505), rights: IoClass::MMIO.union(IoClass::DMA) }) },
            SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintTraceSession { scope: TraceScope::System, rights: TraceClass::ALL, ring_pages_per_cpu: 16, exclude_owner_domain: false }) },
        ];
        spawn_m5_stackful_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, &M5ProcSpec {
            pid: pid(35), epoch: Epoch::INITIAL, domain: dom_h, grant_domain: dom_h, ep: Some(ep(506)),
            image: &[0x0F, 0x0B], rw_pages: &[BUF_VA],
            cspace: &[
                CSpaceSlotSpec::new(1, ExpectedCapKind::DeviceIo, IoClass::MMIO.union(IoClass::DMA).bits(), 0),
                CSpaceSlotSpec::new(2, ExpectedCapKind::TraceSession, TraceClass::ALL.bits(), 0),
            ],
            muts: &muts,
        });
    }

    let mut f_tr = make_frame(OpSelector::CapInvoke, [2, cap_invoke::TRACE_SESSION_CONFIGURE, u64::from(ProbeProvider::IO.bits()), 0, 0, 0]);
    test_dispatch_syscall(pid(35), Epoch::INITIAL, &mut f_tr);
    assert_eq!(f_tr.ret_status, SyscallStatus::Ok as u64);

    for bad_pages in [0u64, 65u64] {
        let mut f_bad = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_ALLOC_DMA, bad_pages, DmaPerm::Bidirectional as u64, DMA_OUT_VA, DMA_GRANT_INFO_WIRE_SIZE as u64]);
        test_dispatch_syscall(pid(35), Epoch::INITIAL, &mut f_bad);
        assert_eq!(f_bad.ret_status, SyscallStatus::InvalidArgument as u64);
    }

    let mut regions = [(0u64, 0u64, 0u64); 2];
    for (idx, (pages, perm)) in [(8u64, DmaPerm::DevRead), (64u64, DmaPerm::Bidirectional)].into_iter().enumerate() {
        let info = m5_alloc_dma_grant(&mapper, pid(35), Epoch::INITIAL, 1, (pages, perm), DMA_OUT_VA);
        assert!(info.iova.0 >= IOVA_ARENA_BASE);
        assert_eq!((info.byte_len, info.perm), (u32::try_from(usize::try_from(pages).unwrap() * FRAME_SIZE).unwrap(), perm));
        assert!(iommu::lookup_bdf_iova(blk.bdf, halos_abi::IoVa(info.iova.0 - 4096)).is_none());
        assert!(iommu::lookup_bdf_iova(blk.bdf, halos_abi::IoVa(info.iova.0 + u64::from(info.byte_len))).is_none());
        assert_eq!(iommu::lookup_bdf_iova(blk.bdf, info.iova).expect("SLPT leaf present").1, perm);
        regions[idx] = (info.region_id, info.iova.0, pages);
    }

    for (rid, iova, pages) in regions {
        let mut f_f = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_FREE_DMA, rid, 0, 0, 0]);
        test_dispatch_syscall(pid(35), Epoch::INITIAL, &mut f_f);
        assert_eq!((f_f.ret_status, f_f.ret_val), (SyscallStatus::Ok as u64, pages));
        assert!(iommu::lookup_bdf_iova(blk.bdf, halos_abi::IoVa(iova)).is_none());
    }

    let mut f_drain = make_frame(OpSelector::CapInvoke, [2, cap_invoke::TRACE_SESSION_DRAIN, DRAIN_VA, (16 * PROBE_EVENT_WIRE_SIZE) as u64, 16, 0]);
    test_dispatch_syscall(pid(35), Epoch::INITIAL, &mut f_drain);
    assert_eq!(f_drain.ret_status, SyscallStatus::Ok as u64);
    let (n_ev, _) = cap_invoke::unpack_trace_drain_rax(f_drain.ret_val);
    let (mut maps, mut unmaps) = (0usize, 0usize);
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(35), Epoch::INITIAL).unwrap();
        for i in 0..(n_ev as usize) {
            let mut ebuf = [0u8; PROBE_EVENT_WIRE_SIZE];
            read_virt_bytes(&mapper, &pm.space.root, DRAIN_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut ebuf).unwrap();
            let ev = ProbeEvent::decode_bytes(&ebuf).unwrap();
            if ev.probe_id == probe_id::IO_DMA_MAP { maps += 1; } else if ev.probe_id == probe_id::IO_DMA_UNMAP { unmaps += 1; }
        }
    }
    assert_eq!((maps, unmaps), (2, 2));

    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (8p DevRead + 64p Bidir guarded IoVa>=4GiB, IO_FREE_DMA RAX=8/64, io:dma_map/unmap=2/2, 0 leaks)");
}

fn m5_t6_stage_virtio_blk_in(
    mapper: &mut X86PageMapper,
    kernel_common_va: u64,
    q_user_va: u64,
    q_iova: u64,
    target_dma_addr: u64,
    drv_ep: Epoch,
) -> u16 {
    use core::ptr;
    use core::sync::atomic::{Ordering, fence};
    use halos_abi::{VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_VERSION_1};

    let hdr = [0u8; 16];
    let mut descs = [0u8; 48];
    descs[0..8].copy_from_slice(&(q_iova + 0x3000).to_le_bytes());
    descs[8..12].copy_from_slice(&16u32.to_le_bytes());
    descs[12..14].copy_from_slice(&1u16.to_le_bytes());
    descs[14..16].copy_from_slice(&1u16.to_le_bytes());
    descs[16..24].copy_from_slice(&target_dma_addr.to_le_bytes());
    descs[24..28].copy_from_slice(&512u32.to_le_bytes());
    descs[28..30].copy_from_slice(&3u16.to_le_bytes());
    descs[30..32].copy_from_slice(&2u16.to_le_bytes());
    descs[32..40].copy_from_slice(&(q_iova + 0x3100).to_le_bytes());
    descs[40..44].copy_from_slice(&1u32.to_le_bytes());
    descs[44..46].copy_from_slice(&2u16.to_le_bytes());
    let mut avail = [0u8; 8];
    avail[2..4].copy_from_slice(&1u16.to_le_bytes());
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(38), drv_ep).unwrap();
        write_virt_bytes(mapper, &pm.space.root, q_user_va, &descs).unwrap();
        write_virt_bytes(mapper, &pm.space.root, q_user_va + 0x1000, &avail).unwrap();
        write_virt_bytes(mapper, &pm.space.root, q_user_va + 0x3000, &hdr).unwrap();
        write_virt_bytes(mapper, &pm.space.root, q_user_va + 0x3100, &[0xFF]).unwrap();
    }

    let cva = usize::try_from(kernel_common_va).unwrap();
    let mmio_w8 = |off: usize, v: u8| {
        // SAFETY: `cva + off` lies within the mapped VirtIO 1.2 PCI COMMON_CFG MMIO BAR.
        unsafe { ptr::write_volatile((cva + off) as *mut u8, v) };
    };
    let mmio_w16 = |off: usize, v: u16| {
        // SAFETY: `cva + off` lies within the mapped VirtIO 1.2 PCI COMMON_CFG MMIO BAR.
        unsafe { ptr::write_volatile((cva + off) as *mut u16, v) };
    };
    let mmio_w32 = |off: usize, v: u32| {
        // SAFETY: `cva + off` lies within the mapped VirtIO 1.2 PCI COMMON_CFG MMIO BAR.
        unsafe { ptr::write_volatile((cva + off) as *mut u32, v) };
    };
    let lo32 = |v: u64| u32::try_from(v & 0xFFFF_FFFF).unwrap();
    let hi32 = |v: u64| u32::try_from(v >> 32).unwrap();

    mmio_w8(0x14, 0);
    fence(Ordering::SeqCst);
    mmio_w8(0x14, 1 | 2);
    let feats = VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM;
    mmio_w32(0x08, 0);
    mmio_w32(0x0C, lo32(feats));
    mmio_w32(0x08, 1);
    mmio_w32(0x0C, hi32(feats));
    mmio_w8(0x14, 1 | 2 | 8);
    fence(Ordering::SeqCst);
    // SAFETY: `cva + 0x14` is the VirtIO 1.2 device_status MMIO register.
    assert_ne!(unsafe { ptr::read_volatile((cva + 0x14) as *const u8) } & 8, 0);
    mmio_w16(0x16, 0);
    mmio_w16(0x18, 16);
    // SAFETY: `cva + 0x1E` is the VirtIO 1.2 queue_notify_off MMIO register.
    let notify_off = unsafe { ptr::read_volatile((cva + 0x1E) as *const u16) };
    mmio_w32(0x20, lo32(q_iova));
    mmio_w32(0x24, hi32(q_iova));
    mmio_w32(0x28, lo32(q_iova + 0x1000));
    mmio_w32(0x2C, hi32(q_iova + 0x1000));
    mmio_w32(0x30, lo32(q_iova + 0x2000));
    mmio_w32(0x34, hi32(q_iova + 0x2000));
    fence(Ordering::SeqCst);
    mmio_w16(0x1C, 1);
    mmio_w8(0x14, 1 | 2 | 8 | 4);
    fence(Ordering::SeqCst);
    notify_off
}

struct M5T6AttackCtx {
    bdf: halos_abi::PciBdf,
    kernel_common_va: u64,
    drv_dom_h: DomainHandle,
    buf_va: u64,
    kernel_text_va: u64,
    kernel_text_phys: u64,
    kernel_text_snapshot: [u8; 64],
    foreign_phys: u64,
    foreign_va: u64,
}

fn m5_t6_run_single_attack(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    ctx: &M5T6AttackCtx,
    attack_idx: u32,
    cur_epoch: Epoch,
) -> (Epoch, u64) {
    use core::ptr;
    use crate::arch::iommu;
    use halos_abi::{
        CapGrantSpec, CapSlot, DmaPerm, FaultKind, IoClass, PCI_BAR_MAP_INFO_WIRE_SIZE,
        PciBarMapInfo, SlotMutation, SlotOp, WireCodec,
    };
    let (bar_out_va, dma_out_va, doorbell_ptr_va) = (ctx.buf_va, ctx.buf_va + 128, ctx.buf_va + 256);
    let mut drv_code = [0u8; 22];
    drv_code[0..2].copy_from_slice(&[0x48, 0xB8]);
    drv_code[2..10].copy_from_slice(&doorbell_ptr_va.to_le_bytes());
    drv_code[10..22].copy_from_slice(&[0x48, 0x8B, 0x00, 0x66, 0xC7, 0x00, 0x00, 0x00, 0xF3, 0x90, 0xEB, 0xFC]);
    {
        let mut st = KERNEL_STATE.lock();
        let muts = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf: ctx.bdf, iommu_domain: dom(507), rights: IoClass::MMIO.union(IoClass::DMA) }),
        }];
        spawn_m5_stackful_proc(&mut st, mapper, phys_alloc, manifest, &M5ProcSpec {
            pid: pid(38), epoch: cur_epoch, domain: ctx.drv_dom_h, grant_domain: ctx.drv_dom_h, ep: Some(ep(509)),
            image: &drv_code, rw_pages: &[ctx.buf_va],
            cspace: &[CSpaceSlotSpec::new(1, ExpectedCapKind::DeviceIo, IoClass::MMIO.union(IoClass::DMA).bits(), 0)],
            muts: &muts,
        });
    }

    let mut f_bar = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_MAP_MMIO, 4, bar_out_va, PCI_BAR_MAP_INFO_WIRE_SIZE as u64, 0]);
    test_dispatch_syscall(pid(38), cur_epoch, &mut f_bar);
    assert_eq!(f_bar.ret_status, SyscallStatus::Ok as u64);
    let mut bar_wire = [0u8; PCI_BAR_MAP_INFO_WIRE_SIZE];
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(38), cur_epoch).unwrap();
        read_virt_bytes(mapper, &pm.space.root, bar_out_va, &mut bar_wire).unwrap();
    }
    let bar_info = PciBarMapInfo::decode_exact(&bar_wire).unwrap();
    let q_info = m5_alloc_dma_grant(mapper, pid(38), cur_epoch, 1, (4, DmaPerm::Bidirectional), dma_out_va);
    let ro_info = m5_alloc_dma_grant(mapper, pid(38), cur_epoch, 1, (1, DmaPerm::DevRead), dma_out_va);
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(38), cur_epoch).unwrap();
        write_virt_bytes(mapper, &pm.space.root, ro_info.user_va, &[0x5Au8; 512]).unwrap();
    }
    let attack_target = match attack_idx {
        0 => ctx.kernel_text_phys,
        1 => ctx.foreign_phys,
        2 => ro_info.iova.0 + FRAME_SIZE as u64,
        _ => ro_info.iova.0,
    };
    let notify_off = m5_t6_stage_virtio_blk_in(mapper, ctx.kernel_common_va, q_info.user_va, q_info.iova.0, attack_target, cur_epoch);
    let doorbell_va = bar_info.mmio_base_va + u64::from(bar_info.notify_cfg_off) + u64::from(notify_off) * u64::from(bar_info.notify_off_multiplier);

    let faults_before = iommu::dma_fault_count();
    {
        let mut st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(38), cur_epoch).unwrap();
        write_virt_bytes(mapper, &pm.space.root, doorbell_ptr_va, &doorbell_va.to_le_bytes()).unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, pid(38).slot_index(), cur_epoch, Priority::DEFAULT);
        if st.coord.runtime().processes().get(pid(37)).unwrap().body().is_some_and(|b| b.enqueued_core.is_none()) {
            let _ = enqueue_runnable_under_lock(&mut st, pid(37).slot_index(), Epoch::INITIAL, Priority::DEFAULT);
        }
    }
    let stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: crate::kernel::DEFAULT_SMP_TIMER_QUANTUM, stop_on_fault: true, max_preempt_ticks: 0, stop_when_idle: false, single_core_only: false,
    });
    let lf = stats.last_fault.expect("Hardware VT-d must fire IDT 0x42 DmaViolation");
    assert_eq!((lf.notification.pid, lf.notification.fault), (pid(38), FaultKind::DmaViolation));
    let delta_faults = iommu::dma_fault_count() - faults_before;
    assert!(delta_faults > 0);
    // SAFETY: Direct-map / kernel `.text` virtual address is validly mapped and owned for this test check.
    assert_eq!(unsafe { ptr::read_volatile(usize::try_from(ctx.kernel_text_va).unwrap() as *const [u8; 64]) }, ctx.kernel_text_snapshot);
    let foreign_ok = (0..FRAME_SIZE).all(|i| {
        // SAFETY: Direct-map foreign canary frame is validly mapped and owned by this test.
        unsafe { ptr::read_volatile((usize::try_from(ctx.foreign_va).unwrap() + i) as *const u8) == 0xA5 }
    });
    assert!(foreign_ok);
    if attack_idx == 3 {
        assert_eq!(lf.cr2 & !0xFFFu64, ro_info.iova.0);
    }
    {
        let st = KERNEL_STATE.lock();
        assert_ne!(st.coord.runtime().processes().get(pid(37)).unwrap().summary_state(), ProcessState::Faulted);
        assert_eq!(st.coord.runtime().processes().get(pid(38)).unwrap().summary_state(), ProcessState::Faulted);
    }
    let mut deferred = crate::kernel::pcb::DeferredMemSlot::new();
    let next_ep = {
        let mut st = KERNEL_STATE.lock();
        crate::kernel::scheduler::remove_from_runq_under_lock(&mut st, pid(38).slot_index());
        st.coord.destroy_process_deferred(pid(38), cur_epoch, (mapper, phys_alloc), &mut deferred).unwrap()
    };
    crate::kernel::scheduler::finish_deferred_reclaim(&mut deferred, phys_alloc);
    (next_ep, delta_faults)
}

fn m5_t6_verify_epoch5_recovery(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    blk: &crate::arch::pci::PciFunctionDesc,
    drv_dom_h: DomainHandle,
    cur_epoch: Epoch,
    buf_va: u64,
) {
    use core::ptr;
    use core::sync::atomic::{Ordering, fence};
    use halos_abi::{CapGrantSpec, CapSlot, DmaPerm, IoClass, PCI_BAR_MAP_INFO_WIRE_SIZE, SlotMutation, SlotOp};
    let vc = blk.virtio.expect("VirtIO 1.2 caps");
    {
        let mut st = KERNEL_STATE.lock();
        let muts = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf: blk.bdf, iommu_domain: dom(507), rights: IoClass::MMIO.union(IoClass::DMA) }),
        }];
        spawn_m5_stackful_proc(&mut st, mapper, phys_alloc, manifest, &M5ProcSpec {
            pid: pid(38), epoch: cur_epoch, domain: drv_dom_h, grant_domain: drv_dom_h, ep: Some(ep(509)),
            image: &[0x0F, 0x0B], rw_pages: &[buf_va],
            cspace: &[CSpaceSlotSpec::new(1, ExpectedCapKind::DeviceIo, IoClass::MMIO.union(IoClass::DMA).bits(), 0)],
            muts: &muts,
        });
    }
    let mut f_bar = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_MAP_MMIO, 4, buf_va, PCI_BAR_MAP_INFO_WIRE_SIZE as u64, 0]);
    test_dispatch_syscall(pid(38), cur_epoch, &mut f_bar);
    assert_eq!(f_bar.ret_status, SyscallStatus::Ok as u64);
    let q_info = m5_alloc_dma_grant(mapper, pid(38), cur_epoch, 1, (4, DmaPerm::Bidirectional), buf_va + 128);
    let dw_info = m5_alloc_dma_grant(mapper, pid(38), cur_epoch, 1, (1, DmaPerm::DevWrite), buf_va + 128);
    let notify_off = m5_t6_stage_virtio_blk_in(mapper, vc.kernel_common_va, q_info.user_va, q_info.iova.0, dw_info.iova.0, cur_epoch);
    // SAFETY: `doorbell` lies inside the mapped VirtIO 1.2 PCI NOTIFY MMIO BAR for queue 0.
    unsafe {
        let doorbell = usize::try_from(vc.kernel_notify_va).unwrap() + (notify_off as usize) * (vc.notify_off_multiplier as usize);
        fence(Ordering::SeqCst);
        ptr::write_volatile(doorbell as *mut u16, 0u16);
    }
    let mut recovered_ok = false;
    for _ in 0..200_000u32 {
        let (mut used_idx_b, mut st_b) = ([0u8; 2], [0xFFu8; 1]);
        {
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(pid(38), cur_epoch).unwrap();
            read_virt_bytes(mapper, &pm.space.root, q_info.user_va + 0x2002, &mut used_idx_b).unwrap();
            read_virt_bytes(mapper, &pm.space.root, q_info.user_va + 0x3100, &mut st_b).unwrap();
        }
        if u16::from_le_bytes(used_idx_b) == 1 && st_b[0] == 0 {
            recovered_ok = true;
            break;
        }
        core::hint::spin_loop();
    }
    assert!(recovered_ok, "Epoch 5 recovery: legitimate DeviceIo VirtIO-Blk DMA read through VT-d MUST succeed!");
}

#[test_case]
fn x86_v06_m5_hardware_rogue_dma_vtd_containment_all_4_vectors() {
    use core::ptr;
    use crate::arch::paging::{KERNEL_VMA_BASE, phys_to_virt};
    use crate::arch::{iommu, pci};
    use halos_abi::{CapGrantSpec, CapSlot, DomainPolicy, SlotMutation, SlotOp, TraceClass, TraceScope};
    use halos_kmem::FrameState;
    use halos_trace::{PROBE_EVENT_WIRE_SIZE, ProbeEvent, ProbeProvider, probe_id};
    static M5_T6_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const BUF_VA: u64 = 0x005D_0000;
    const DRAIN_VA: u64 = BUF_VA + 512;

    serial_print!("x86_v06_m5_hardware_rogue_dma_vtd_containment_all_4_vectors... ");
    if !iommu::is_active() {
        serial_println!("[ok] (skipped: hardware VT-d not enabled in this runner mode)");
        return;
    }

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    reset_kernel_state_for_test(phys_alloc);
    let blk = pci::first_virtio_blk().expect("live QEMU virtio-blk-pci present");
    let vc = blk.virtio.expect("VirtIO 1.2 caps");
    assert_ne!(vc.kernel_common_va, 0);

    let foreign_frame = phys_alloc.alloc_frame_from(0, FrameState::UserRam).expect("foreign canary frame");
    let foreign_phys = foreign_frame.phys_addr();
    let foreign_va = phys_to_virt(foreign_phys);
    // SAFETY: Direct-map virtual address for newly allocated test frame is valid and owned.
    unsafe { ptr::write_bytes(usize::try_from(foreign_va).unwrap() as *mut u8, 0xA5, FRAME_SIZE); }
    let kernel_text_va = crate::arch::pci::used_ecam as *const () as usize as u64;
    let kernel_text_phys = kernel_text_va - KERNEL_VMA_BASE;
    // SAFETY: Kernel `.text` virtual address is validly mapped and immutable.
    let kernel_text_snapshot = unsafe { ptr::read_volatile(usize::try_from(kernel_text_va).unwrap() as *const [u8; 64]) };

    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut manifest = M5_T6_MANIFEST.lock();
    let drv_dom_h = {
        let mut st = KERNEL_STATE.lock();
        let root_h = st.coord.create_root_domain(dom(506), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        let drv_h = st.coord.create_child_domain(root_h, dom(507), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        st.coord.create_endpoint(ep(507), root_h, Epoch::INITIAL).unwrap();
        st.coord.create_endpoint(ep(508), root_h, Epoch::INITIAL).unwrap();
        st.coord.create_endpoint(ep(509), drv_h, Epoch::INITIAL).unwrap();
        let obs_muts = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintTraceSession { scope: TraceScope::System, rights: TraceClass::ALL, ring_pages_per_cpu: 16, exclude_owner_domain: false }),
        }];
        spawn_m5_stackful_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, &M5ProcSpec {
            pid: pid(36), epoch: Epoch::INITIAL, domain: root_h, grant_domain: root_h, ep: Some(ep(507)),
            image: &[0x0F, 0x0B], rw_pages: &[BUF_VA],
            cspace: &[CSpaceSlotSpec::new(1, ExpectedCapKind::TraceSession, TraceClass::ALL.bits(), 0)], muts: &obs_muts,
        });
        spawn_m5_stackful_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, &M5ProcSpec {
            pid: pid(37), epoch: Epoch::INITIAL, domain: root_h, grant_domain: root_h, ep: Some(ep(508)),
            image: &[0xF3, 0x90, 0xEB, 0xFC], rw_pages: &[], cspace: &[], muts: &[],
        });
        drv_h
    };

    let mut f_tr = make_frame(OpSelector::CapInvoke, [1, cap_invoke::TRACE_SESSION_CONFIGURE, u64::from(ProbeProvider::FAULT.bits() | ProbeProvider::IO.bits()), 0, 0, 0]);
    test_dispatch_syscall(pid(36), Epoch::INITIAL, &mut f_tr);
    assert_eq!(f_tr.ret_status, SyscallStatus::Ok as u64);

    let ctx = M5T6AttackCtx {
        bdf: blk.bdf, kernel_common_va: vc.kernel_common_va, drv_dom_h, buf_va: BUF_VA,
        kernel_text_va, kernel_text_phys, kernel_text_snapshot, foreign_phys, foreign_va,
    };
    let mut cur_epoch = Epoch::INITIAL;
    let free_before_attacks = phys_alloc.free_frame_count();
    let mut total_iommu_faults = 0u64;
    for attack_idx in 0..4u32 {
        let (next_ep, delta) = m5_t6_run_single_attack(phys_alloc, &mut mapper, &mut manifest, &ctx, attack_idx, cur_epoch);
        assert_eq!(phys_alloc.free_frame_count(), free_before_attacks);
        cur_epoch = next_ep;
        total_iommu_faults += delta;
    }

    let mut f_drain = make_frame(OpSelector::CapInvoke, [1, cap_invoke::TRACE_SESSION_DRAIN, DRAIN_VA, (32 * PROBE_EVENT_WIRE_SIZE) as u64, 32, 0]);
    test_dispatch_syscall(pid(36), Epoch::INITIAL, &mut f_drain);
    assert_eq!(f_drain.ret_status, SyscallStatus::Ok as u64);
    let (n_ev, _) = cap_invoke::unpack_trace_drain_rax(f_drain.ret_val);
    let iommu_probes = {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(36), Epoch::INITIAL).unwrap();
        (0..(n_ev as usize)).filter(|&i| {
            let mut ebuf = [0u8; PROBE_EVENT_WIRE_SIZE];
            read_virt_bytes(&mapper, &pm.space.root, DRAIN_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut ebuf).unwrap();
            ProbeEvent::decode_bytes(&ebuf).unwrap().probe_id == probe_id::FAULT_IOMMU_DMA
        }).count()
    };
    assert!(iommu_probes >= 4);

    m5_t6_verify_epoch5_recovery(phys_alloc, &mut mapper, &mut manifest, &blk, drv_dom_h, cur_epoch, BUF_VA);

    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    phys_alloc.free_frame(foreign_frame, FrameState::UserRam);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (4/4 rogue-DMA vectors blocked by VT-d [kernel.text, foreign RAM, guard IoVa, DevRead-only], hw_faults={}, probes={}, bystander alive, 0 bytes corrupted, epoch 5 recovery OK, 0 leaks)",
        total_iommu_faults, iommu_probes
    );
}

fn mf1_verify_oom_and_no_underflow(
    mapper: &mut X86PageMapper,
    iq_dom_h: DomainHandle,
    dma_dom_opt: Option<DomainHandle>,
    req_va: u64,
    out_va: u64,
) {
    use crate::arch::iommu;
    use halos_abi::{
        DMA_GRANT_INFO_WIRE_SIZE, DmaPerm, IO_QUEUE_SETUP_INFO_WIRE_SIZE,
        IO_QUEUE_SETUP_REQ_WIRE_SIZE, IoQueueSetupReq, VIRTIO_F_VERSION_1, WireCodec,
    };
    let iq_used_base = KERNEL_STATE.lock().coord.domains().used_memory_frames(iq_dom_h).unwrap();
    let iq_headroom = 32u32.saturating_sub(iq_used_base);
    assert!(iq_headroom >= 10, "expected >= 10 frames of headroom, got {iq_headroom}");
    let leave_cases: &[u32] = if iommu::is_active() { &[2, 6, 10] } else { &[1, 2] };
    for &leave_frames in leave_cases {
        let setup_req = IoQueueSetupReq {
            requested_features: VIRTIO_F_VERSION_1,
            pool_pages: iq_headroom.saturating_sub(leave_frames).max(1),
            queue_count: 1, queue_sizes: [32, 0, 0, 0], notify_ep_slot: u32::MAX, flags: 0, reserved: 0,
        };
        let mut wire = [0u8; IO_QUEUE_SETUP_REQ_WIRE_SIZE];
        setup_req.encode_to_slice(&mut wire).unwrap();
        {
            let st = KERNEL_STATE.lock();
            let pm = st.coord.runtime().proc_mem(pid(41), Epoch::INITIAL).unwrap();
            write_virt_bytes(mapper, &pm.space.root, req_va, &wire).unwrap();
        }
        let mut f_iq = make_frame(
            OpSelector::CapInvoke,
            [1, cap_invoke::IO_QUEUE_SETUP, req_va, IO_QUEUE_SETUP_REQ_WIRE_SIZE as u64, out_va, IO_QUEUE_SETUP_INFO_WIRE_SIZE as u64],
        );
        test_dispatch_syscall(pid(41), Epoch::INITIAL, &mut f_iq);
        assert_eq!(f_iq.ret_status, SyscallStatus::OutOfMemory as u64);
        assert!(KERNEL_STATE.lock().coord.domains().used_memory_frames(iq_dom_h).unwrap() >= iq_used_base);
    }

    if let Some(dma_dom_h) = dma_dom_opt {
        let dma_used_base = KERNEL_STATE.lock().coord.domains().used_memory_frames(dma_dom_h).unwrap();
        let tight_pages = u64::from(32u32.saturating_sub(dma_used_base).saturating_sub(2).max(1));
        let mut prev_used = dma_used_base;
        for _ in 0..5u32 {
            let mut f_dma = make_frame(
                OpSelector::CapInvoke,
                [1, cap_invoke::IO_ALLOC_DMA, tight_pages, DmaPerm::DevWrite as u64, out_va, DMA_GRANT_INFO_WIRE_SIZE as u64],
            );
            test_dispatch_syscall(pid(42), Epoch::INITIAL, &mut f_dma);
            assert_eq!(f_dma.ret_status, SyscallStatus::OutOfMemory as u64);
            let used_now = KERNEL_STATE.lock().coord.domains().used_memory_frames(dma_dom_h).unwrap();
            assert!(used_now >= prev_used);
            prev_used = used_now;
        }
    }
}

#[test_case]
fn x86_v06_m5_audit_mf1_io_queue_quota_and_dma_no_underflow() {
    use crate::arch::{iommu, pci};
    use halos_abi::{CapGrantSpec, CapSlot, DomainPolicy, IoClass, SlotMutation, SlotOp};
    static MF1_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const BUF_VA: u64 = 0x005E_0000;

    serial_print!("x86_v06_m5_audit_mf1_io_queue_quota_and_dma_no_underflow... ");
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    reset_kernel_state_for_test(phys_alloc);
    let blk = pci::first_virtio_blk().expect("live QEMU virtio-blk-pci present");
    let mut manifest = MF1_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    let (iq_dom_h, dma_dom_opt) = {
        let mut st = KERNEL_STATE.lock();
        let root_h = st.coord.create_root_domain(dom(560), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        let mut tight = DomainPolicy::SENTINEL_CORE_ROOT;
        tight.max_memory_frames = 32;
        let iq_dom_h = st.coord.create_child_domain(root_h, dom(561), tight).unwrap();
        let dma_dom_h = st.coord.create_child_domain(root_h, dom(562), tight).unwrap();
        st.coord.create_endpoint(ep(561), iq_dom_h, Epoch::INITIAL).unwrap();
        st.coord.create_endpoint(ep(562), dma_dom_h, Epoch::INITIAL).unwrap();

        let muts_iq = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintIoQueue { bdf: blk.bdf, queue_index: 0, max_descriptors: 64 }),
        }];
        spawn_m5_stackful_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, &M5ProcSpec {
            pid: pid(41), epoch: Epoch::INITIAL, domain: iq_dom_h, grant_domain: iq_dom_h, ep: Some(ep(561)),
            image: &[0x0F, 0x0B], rw_pages: &[BUF_VA],
            cspace: &[CSpaceSlotSpec::new(1, ExpectedCapKind::IoQueue, 0, 0)], muts: &muts_iq,
        });

        let muts_dma = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf: blk.bdf, iommu_domain: dom(562), rights: IoClass::MMIO.union(IoClass::DMA) }),
        }];
        let dma_dom_opt = if iommu::is_active() || !cfg!(feature = "require-iommu") {
            spawn_m5_stackful_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, &M5ProcSpec {
                pid: pid(42), epoch: Epoch::INITIAL, domain: dma_dom_h, grant_domain: dma_dom_h, ep: Some(ep(562)),
                image: &[0x0F, 0x0B], rw_pages: &[BUF_VA],
                cspace: &[CSpaceSlotSpec::new(1, ExpectedCapKind::DeviceIo, IoClass::MMIO.union(IoClass::DMA).bits(), 0)],
                muts: &muts_dma,
            });
            Some(dma_dom_h)
        } else {
            assert_eq!(ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, dma_dom_h, dma_dom_h, None, &muts_dma).err(), Some(CapError::DomainCeilingExceeded));
            None
        };
        (iq_dom_h, dma_dom_opt)
    };

    mf1_verify_oom_and_no_underflow(&mut mapper, iq_dom_h, dma_dom_opt, BUF_VA, BUF_VA + 128);

    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (IO_QUEUE_SETUP OOM 0-panic + 5x IO_ALLOC_DMA 0-underflow + 0 leaks)");
}

#[test_case]
fn x86_v06_m5_audit_mf2_virtio_iommu_and_mf7_amdvi_layout() {
    use crate::arch::iommu::amdvi::{
        DEV_TAB_ENTRIES_PER_PAGE, MAX_DEV_TAB_PAGES, dev_tab_pages_for_max_req_id,
        encode_dev_tab_base,
    };
    use crate::arch::iommu::virtio_iommu::{
        VIRTIO_IOMMU_CFG_BYPASS_OFF, VIRTIO_IOMMU_REQ_TAIL_STATUS_OFF, VirtioIommuConfig,
        VirtioIommuReqTail,
    };

    serial_print!("x86_v06_m5_audit_mf2_virtio_iommu_and_mf7_amdvi_layout... ");

    // MF-2: VirtIO 1.2 §5.13.4 & §5.13.6 exact struct layout assertions.
    assert_eq!(VIRTIO_IOMMU_CFG_BYPASS_OFF, 0x24);
    assert_eq!(core::mem::offset_of!(VirtioIommuConfig, bypass), 0x24);
    assert_eq!(core::mem::size_of::<VirtioIommuConfig>(), 0x28);
    assert_eq!(VIRTIO_IOMMU_REQ_TAIL_STATUS_OFF, 0);
    assert_eq!(core::mem::offset_of!(VirtioIommuReqTail, status), 0);
    assert_eq!(core::mem::size_of::<VirtioIommuReqTail>(), 4);

    // MF-7: AMD-Vi full DeviceTable sizing up to 512 contiguous 4 KiB pages (2 MiB / 65,536 BDFs).
    assert_eq!(DEV_TAB_ENTRIES_PER_PAGE, 128);
    assert_eq!(MAX_DEV_TAB_PAGES, 512);
    assert_eq!(dev_tab_pages_for_max_req_id(0x0000), 2);
    assert_eq!(dev_tab_pages_for_max_req_id(0x00FF), 2); // Full bus 0 (dev 0..31)
    assert_eq!(dev_tab_pages_for_max_req_id(0x0100), 3); // Bus 1 dev 0
    assert_eq!(dev_tab_pages_for_max_req_id(0xFFFF), 512); // Full 16-bit Requester ID space
    assert_eq!(encode_dev_tab_base(0x1234_5000, 512), 0x1234_51FF);
    assert_eq!(encode_dev_tab_base(0x000A_0000, 2), 0x000A_0001);

    serial_println!("[ok] (virtio-iommu bypass=0x24/status=+0, AMD-Vi DTE up to 512 pages / 2 MiB)");
}

#[test_case]
fn x86_v06_m5_audit_mf3_case_b_endpoint_wait_no_zombie() {
    use crate::arch::percpu;
    use crate::kernel::ipc_bridge::{SyscallDisposition, dispatch_syscall_smp};
    use crate::kernel::scheduler::{
        SmpRunConfig, enqueue_runnable_under_lock, latch_pending_async_fault_for_test,
        run_smp_scheduler,
    };
    use halos_abi::{CapGrantSpec, CapSlot, DomainPolicy, EpRights, SlotMutation, SlotOp};
    static MF3_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const BUF_VA: u64 = 0x005F_0000;

    serial_print!("x86_v06_m5_audit_mf3_case_b_endpoint_wait_no_zombie... ");
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    reset_kernel_state_for_test(phys_alloc);
    let mut manifest = MF3_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    {
        let mut st = KERNEL_STATE.lock();
        let dom_h = st.coord.create_root_domain(dom(565), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        st.coord.create_endpoint(ep(565), dom_h, Epoch::INITIAL).unwrap();
        let muts = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(565), rights: EpRights::Recv }),
        }];
        for p_num in [43u64, 44u64] {
            spawn_m5_stackful_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, &M5ProcSpec {
                pid: pid(p_num), epoch: Epoch::INITIAL, domain: dom_h, grant_domain: dom_h, ep: Some(ep(565)),
                image: &[0x0F, 0x0B], rw_pages: &[BUF_VA],
                cspace: &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0)], muts: &muts,
            });
        }
    }

    let cpu = percpu::current();
    {
        let mut st = KERNEL_STATE.lock();
        let disp = st.coord.dispatch_slot_on_core(pid(43).slot_index(), Epoch::INITIAL, 0, 0).expect("dispatch pid(43)");
        assert_eq!(disp.0, pid(43));
        if let Ok(slot) = st.coord.runtime().processes().get_live(pid(43), Epoch::INITIAL)
            && let Some(body) = slot.body()
        {
            cpu.set_current_proc(pid(43), Epoch::INITIAL, Some(body.domain));
            // SAFETY: Published root is live and matches `cpu.set_current_proc(...)` on CPU 0.
            unsafe { body.mem.space.root.enter_published_root(0); }
        }
    }
    latch_pending_async_fault_for_test(pid(43), Epoch::INITIAL, FaultKind::DmaViolation, 0x1_0000_2000, 0x05);
    let tf_wait = TrapFrame {
        rax: OpSelector::EndpointWait as u64, rdi: 1u64 << 1, rsi: u64::MAX, rip: CODE_VA, ..TrapFrame::default()
    };
    let disp_res = {
        let _irq = IrqSavedGuard::new();
        dispatch_syscall_smp(cpu, pid(43), Epoch::INITIAL, Some(dom(565)), &tf_wait)
    };
    assert!(matches!(disp_res.disposition, SyscallDisposition::Reschedule { already_left_root: true }));
    assert!(cpu.current_proc().is_none());
    {
        let st = KERNEL_STATE.lock();
        assert_eq!(st.coord.runtime().processes().get(pid(43)).unwrap().summary_state(), ProcessState::Faulted);
        let lf = st.last_fault.expect("last_fault recorded");
        assert_eq!((lf.notification.pid, lf.notification.fault, lf.cr2), (pid(43), FaultKind::DmaViolation, 0x1_0000_2000));
    }

    latch_pending_async_fault_for_test(pid(44), Epoch::INITIAL, FaultKind::DmaViolation, 0x1_0000_4000, 0x06);
    {
        let mut st = KERNEL_STATE.lock();
        let _ = enqueue_runnable_under_lock(&mut st, pid(44).slot_index(), Epoch::INITIAL, Priority::DEFAULT);
    }
    let stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: crate::kernel::DEFAULT_SMP_TIMER_QUANTUM, stop_on_fault: false,
        max_preempt_ticks: 0, stop_when_idle: true, single_core_only: false,
    });
    assert_eq!((stats.last_fault.unwrap().notification.pid, stats.last_fault.unwrap().notification.fault), (pid(44), FaultKind::DmaViolation));
    assert_eq!(KERNEL_STATE.lock().coord.runtime().processes().get(pid(44)).unwrap().summary_state(), ProcessState::Faulted);

    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (Case B EndpointWait(Infinite) & dispatch barriers isolate DmaViolation immediately, 0 zombies, 0 leaks)");
}

#[test_case]
fn x86_v06_m5_audit_mf4_irq_unbind_over_16_vectors() {
    use crate::arch::iommu;
    use crate::arch::pci::{MockPciFunctionGuard, MsixCapInfo};
    use crate::kernel::irq;
    use halos_abi::{DomainPolicy, PciBdf};
    const NUM_VECS: u16 = 24;

    serial_print!("x86_v06_m5_audit_mf4_irq_unbind_over_16_vectors... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    reset_kernel_state_for_test(phys_alloc);

    let mock_bdf = PciBdf::new(0, 0, 29, 0).unwrap();
    let msix = MsixCapInfo {
        cap_off: 0x60,
        table_bar: 4,
        table_offset: 0x2000,
        pba_bar: 4,
        pba_offset: 0x3000,
        table_size: 24,
        kernel_table_va: 0,
    };
    let _mock_guard = MockPciFunctionGuard::install(&MockPciFunctionGuard::synthetic_virtio_blk(
        mock_bdf,
        0xFEBF_0000,
        0x4000,
        Some(msix),
    ));

    let ep_h = {
        let mut st = KERNEL_STATE.lock();
        let dom_h = st
            .coord
            .create_root_domain(dom(568), DomainPolicy::SENTINEL_CORE_ROOT)
            .unwrap();
        st.coord.create_endpoint(ep(568), dom_h, Epoch::INITIAL).unwrap()
    };

    let routes_before = irq::active_route_count();
    let irtes_before = iommu::vtd_irte_in_use_count();

    // Bind 24 vectors (`> 16`!) on the same BDF.
    for q in 0..NUM_VECS {
        let vec = irq::bind_irq(mock_bdf, q, (pid(45), Epoch::INITIAL), (ep_h, ep(568), u8::try_from(q).unwrap()))
            .expect("bind IRQ vector > 16");
        assert!(vec >= halos_abi::IO_IRQ_VECTOR_MIN);
    }
    assert_eq!(irq::active_route_count(), routes_before + (NUM_VECS as usize));
    if iommu::is_interrupt_remapping_active() {
        let now = iommu::vtd_irte_in_use_count();
        assert_eq!(
            now,
            irtes_before + (NUM_VECS as usize),
            "MF-4: 24 real VT-d IRTEs must be allocated (vtd_status={:?}, before={})",
            iommu::vtd_primary_status(),
            irtes_before,
        );
    }

    let unbound = irq::unbind_all_for_bdf(mock_bdf);
    assert_eq!(
        unbound,
        NUM_VECS as usize,
        "MF-4: unbind_all_for_bdf MUST unbind all 24 vectors (not truncate at 16!)"
    );
    assert_eq!(
        irq::active_route_count(),
        routes_before,
        "MF-4: 0 leaked IRQ route slots"
    );
    assert_eq!(
        iommu::vtd_irte_in_use_count(),
        irtes_before,
        "MF-4: 0 leaked VT-d IRTE slots"
    );

    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (24/24 vectors + 24/24 VT-d IRTEs reclaimed cleanly, 0 leaks)");
}

#[test_case]
fn x86_v06_m5_audit_mf5_moved_io_queue_halt_on_exit() {
    use crate::arch::{iommu, pci};
    use crate::kernel::io_queue;
    use halos_abi::{
        CAP_TRANSFER_WIRE_SIZE, CapGrantSpec, CapSlot, CapTransfer, CapTransferMode, DomainPolicy,
        EpRights, IO_QUEUE_SETUP_INFO_WIRE_SIZE, IO_QUEUE_SETUP_REQ_WIRE_SIZE, IoQueueSetupReq,
        RightsAttenuation, SlotMutation, SlotOp, VIRTIO_F_VERSION_1, WireCodec,
    };
    static MF5_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const BUF_VA: u64 = 0x0060_0000;
    const REQ_VA: u64 = BUF_VA;
    const OUT_VA: u64 = BUF_VA + 128;
    const MSG_VA: u64 = BUF_VA + 256;
    const XFER_VA: u64 = BUF_VA + 384;

    serial_print!("x86_v06_m5_audit_mf5_moved_io_queue_halt_on_exit... ");
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    reset_kernel_state_for_test(phys_alloc);
    let blk = pci::first_virtio_blk().expect("live QEMU virtio-blk-pci present");
    let mut manifest = MF5_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    {
        let mut st = KERNEL_STATE.lock();
        let dom_h = st.coord.create_root_domain(dom(570), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        st.coord.create_endpoint(ep(570), dom_h, Epoch::INITIAL).unwrap();
        let muts = [
            SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintIoQueue { bdf: blk.bdf, queue_index: 0, max_descriptors: 64 }) },
            SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(570), rights: EpRights::SendRecv }) },
        ];
        spawn_m5_stackful_proc(&mut st, &mut mapper, phys_alloc, &mut manifest, &M5ProcSpec {
            pid: pid(46), epoch: Epoch::INITIAL, domain: dom_h, grant_domain: dom_h, ep: Some(ep(570)),
            image: &[0x0F, 0x0B], rw_pages: &[BUF_VA],
            cspace: &[CSpaceSlotSpec::new(1, ExpectedCapKind::IoQueue, 0, 0), CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSendRecv, 0, 0)],
            muts: &muts,
        });
        let _ = st.coord.dispatch_slot_on_core(pid(46).slot_index(), Epoch::INITIAL, 0, 0).expect("dispatch pid(46) into Running");
    }

    let setup_req = IoQueueSetupReq {
        requested_features: VIRTIO_F_VERSION_1, pool_pages: 4, queue_count: 1,
        queue_sizes: [32, 0, 0, 0], notify_ep_slot: u32::MAX, flags: 0, reserved: 0,
    };
    let mut setup_wire = [0u8; IO_QUEUE_SETUP_REQ_WIRE_SIZE];
    setup_req.encode_to_slice(&mut setup_wire).unwrap();
    let transfer = CapTransfer {
        src_slot: CapSlot(1), mode: CapTransferMode::Move { dst_slot: CapSlot(3) },
        attenuate_rights: RightsAttenuation::Keep,
    };
    let mut xfer_wire = [0u8; CAP_TRANSFER_WIRE_SIZE];
    transfer.encode_to_slice(&mut xfer_wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(46), Epoch::INITIAL).unwrap();
        write_virt_bytes(&mut mapper, &pm.space.root, REQ_VA, &setup_wire).unwrap();
        write_virt_bytes(&mut mapper, &pm.space.root, MSG_VA, b"move-iq!").unwrap();
        write_virt_bytes(&mut mapper, &pm.space.root, XFER_VA, &xfer_wire).unwrap();
    }
    let mut f_setup = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_QUEUE_SETUP, REQ_VA, IO_QUEUE_SETUP_REQ_WIRE_SIZE as u64, OUT_VA, IO_QUEUE_SETUP_INFO_WIRE_SIZE as u64]);
    test_dispatch_syscall(pid(46), Epoch::INITIAL, &mut f_setup);
    assert_eq!(f_setup.ret_status, SyscallStatus::Ok as u64);
    assert!(io_queue::is_active_for_bdf(blk.bdf) && (pci::read_command(blk.bdf).unwrap_or(0) & pci::PCI_CMD_BUS_MASTER) != 0);
    if iommu::is_active() {
        assert!(iommu::domain_id_for_bdf(blk.bdf).is_some());
    }

    let mut f_send = make_frame(OpSelector::EndpointSend, [2, MSG_VA, 8, 0x55AA, XFER_VA, 0]);
    test_dispatch_syscall(pid(46), Epoch::INITIAL, &mut f_send);
    assert_eq!(f_send.ret_status, SyscallStatus::Ok as u64);
    let mut f_exit = make_frame(OpSelector::ProcessExit, [0; 6]);
    test_dispatch_syscall(pid(46), Epoch::INITIAL, &mut f_exit);

    assert!(!io_queue::is_active_for_bdf(blk.bdf));
    assert_eq!(pci::read_command(blk.bdf).unwrap_or(0) & pci::PCI_CMD_BUS_MASTER, 0);
    assert!(iommu::domain_id_for_bdf(blk.bdf).is_none());

    let mut deferred_io = crate::kernel::io_caps::DeferredIoReclaim::new();
    {
        let mut st = KERNEL_STATE.lock();
        let _closed = st.coord.close_endpoint_deferred(ep(570), (&mut mapper, phys_alloc), &mut deferred_io).unwrap();
    }
    crate::kernel::scheduler::finish_deferred_io_reclaim(&mut deferred_io, phys_alloc);

    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (Move'd IoQueue halted on owner exit, BUS_MASTER=0, IOMMU detached, idempotent mailbox close, 0 leaks)");
}

#[inline(never)]
fn mf1_destroy_proc(
    target: ProcessId,
    epoch: Epoch,
    phys_alloc: &'static FrameAllocator,
) -> Epoch {
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut deferred = crate::kernel::pcb::DeferredMemSlot::EMPTY;
    let next_ep = {
        let mut st = KERNEL_STATE.lock();
        st.coord
            .destroy_process_deferred(target, epoch, (&mut mapper, phys_alloc), &mut deferred)
            .unwrap()
    };
    crate::kernel::scheduler::finish_deferred_reclaim(&mut deferred, phys_alloc);
    next_ep
}

#[inline(never)]
fn mf1_close_ep(id: EndpointId, phys_alloc: &'static FrameAllocator) {
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut deferred_io = crate::kernel::io_caps::DeferredIoReclaim::EMPTY;
    {
        let mut st = KERNEL_STATE.lock();
        let _closed = st
            .coord
            .close_endpoint_deferred(id, (&mut mapper, phys_alloc), &mut deferred_io)
            .unwrap();
    }
    crate::kernel::scheduler::finish_deferred_io_reclaim(&mut deferred_io, phys_alloc);
}

#[inline(never)]
fn mf1_spawn_proc(
    dom_h: halos_cap::DomainHandle,
    target_pid: ProcessId,
    epoch: Epoch,
    entry_ep: EndpointId,
    muts: &[SlotMutation],
    slots: &[CSpaceSlotSpec],
    phys_alloc: &'static FrameAllocator,
) {
    const BUF_VA: u64 = 0x0060_0000;
    static MF1_SPAWN_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    let mut manifest = MF1_SPAWN_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let nop_img: [u8; 2] = [0x0F, 0x0B];
    let mut st = KERNEL_STATE.lock();
    let resolved =
        ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, dom_h, dom_h, None, muts).unwrap();
    st.coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: target_pid,
                epoch,
                domain: dom_h,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: muts,
            },
            |s, r| resolved.resolve(s, r),
            &mut mapper,
            phys_alloc,
        )
        .unwrap();
    fill_stackful_native_manifest(&mut manifest, target_pid, epoch, 0x40_0000, 2, &[BUF_VA], slots);
    let req = ConstructRequest {
        pid: target_pid,
        epoch,
        target_domain: dom_h,
        grant_domain: dom_h,
        manifest: &manifest,
        budget: STACKFUL_DEFAULT_BUDGET,
        image_bytes: &nop_img,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: 0x0040_0000,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    st.coord
        .construct_process(&req, None, (&mut mapper, phys_alloc), |_, _| {
            Err(CapError::InvalidGrantSpec)
        })
        .unwrap();
    st.coord
        .activate_process(target_pid, epoch, entry_ep, Priority::DEFAULT)
        .unwrap();
    st.coord
        .dispatch_slot_on_core(target_pid.slot_index(), epoch, 0, 0)
        .unwrap();
}

#[inline(never)]
fn mf1_trigger_failing_create(
    sup_pid: ProcessId,
    bad_pid: ProcessId,
    dom_id: DomainId,
    grant_spec: CapGrantSpec,
    phys_alloc: &'static FrameAllocator,
) {
    use halos_abi::privileged::CreateProcessCmd;
    use halos_abi::WireCodec;
    const CMD_VA: u64 = 0x0060_0200;
    static MF1_BAD_WIRE: Mutex<[u8; 1024]> = Mutex::new([0u8; 1024]);
    let mut wire = MF1_BAD_WIRE.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    let mut bad_cmd = CreateProcessCmd::new(bad_pid, epc(1), dom_id, 32);
    bad_cmd
        .push_mutation(SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(grant_spec),
        })
        .unwrap();
    bad_cmd
        .push_mutation(SlotMutation {
            target_slot: CapSlot(0),
            op: SlotOp::Revoke,
        })
        .unwrap();
    let len = bad_cmd.encode_to_slice(&mut *wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(sup_pid, Epoch::INITIAL).unwrap();
        write_virt_bytes(&mut mapper, &pm.space.root, CMD_VA, &wire[..len]).unwrap();
    }
    let mut frame = make_frame(OpSelector::CreateProcess, [1, CMD_VA, len as u64, 0, 0, 0]);
    test_dispatch_syscall(sup_pid, Epoch::INITIAL, &mut frame);
    assert_ne!(
        frame.ret_status,
        SyscallStatus::Ok as u64,
        "failing CreateProcess with slot-0 Revoke MUST fail closed"
    );
}

fn mf1_setup_io_queue_ep(
    mapper: &mut X86PageMapper,
    drv_pid: ProcessId,
    epoch: Epoch,
    setup_wire: &[u8],
    req_out: (u64, u64),
) {
    use halos_abi::{IO_QUEUE_SETUP_INFO_WIRE_SIZE, IO_QUEUE_SETUP_REQ_WIRE_SIZE};
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(drv_pid, epoch).unwrap();
        write_virt_bytes(mapper, &pm.space.root, req_out.0, setup_wire).unwrap();
    }
    let mut f = make_frame(
        OpSelector::CapInvoke,
        [1, cap_invoke::IO_QUEUE_SETUP, req_out.0, IO_QUEUE_SETUP_REQ_WIRE_SIZE as u64, req_out.1, IO_QUEUE_SETUP_INFO_WIRE_SIZE as u64],
    );
    test_dispatch_syscall(drv_pid, epoch, &mut f);
    assert_eq!(f.ret_status, SyscallStatus::Ok as u64);
}

#[inline(never)]
fn mf1_part_a_io_queue(
    dom_h: halos_cap::DomainHandle,
    sup_pid: ProcessId,
    drv_pid: ProcessId,
    bad_pid: ProcessId,
    bdf: PciBdf,
    phys_alloc: &'static FrameAllocator,
) {
    use crate::arch::{iommu, pci};
    use crate::kernel::{io_queue, irq};
    use halos_abi::{
        CAP_TRANSFER_WIRE_SIZE, CapGrantSpec, CapSlot, CapTransfer, CapTransferMode, EpRights,
        IO_QUEUE_SETUP_REQ_WIRE_SIZE, IoQueueSetupReq, RightsAttenuation, SlotMutation, SlotOp,
        VIRTIO_F_VERSION_1, WireCodec,
    };
    const BUF_VA: u64 = 0x0060_0000;
    const OUT_VA: u64 = BUF_VA + 128;
    const MSG_VA: u64 = BUF_VA + 256;
    const XFER_VA: u64 = BUF_VA + 384;
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    let iq_muts_ep1 = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintIoQueue { bdf, queue_index: 0, max_descriptors: 64 }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(580), rights: EpRights::SendRecv }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(581), rights: EpRights::SendRecv }) },
    ];
    mf1_spawn_proc(dom_h, drv_pid, epc(1), ep(589), &iq_muts_ep1, &[
        CSpaceSlotSpec::new(1, ExpectedCapKind::IoQueue, 0, 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSendRecv, 0, 0),
        CSpaceSlotSpec::new(3, ExpectedCapKind::EndpointSendRecv, 0, 0),
    ], phys_alloc);

    let mut setup_wire = [0u8; IO_QUEUE_SETUP_REQ_WIRE_SIZE];
    IoQueueSetupReq {
        requested_features: VIRTIO_F_VERSION_1, pool_pages: 4, queue_count: 1,
        queue_sizes: [32, 0, 0, 0], notify_ep_slot: 3, flags: 0, reserved: 0,
    }.encode_to_slice(&mut setup_wire).unwrap();
    let mut xfer_wire = [0u8; CAP_TRANSFER_WIRE_SIZE];
    CapTransfer {
        src_slot: CapSlot(1), mode: CapTransferMode::Move { dst_slot: CapSlot(4) },
        attenuate_rights: RightsAttenuation::Keep,
    }.encode_to_slice(&mut xfer_wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(drv_pid, epc(1)).unwrap();
        write_virt_bytes(&mut mapper, &pm.space.root, MSG_VA, b"stale-iq").unwrap();
        write_virt_bytes(&mut mapper, &pm.space.root, XFER_VA, &xfer_wire).unwrap();
    }
    mf1_setup_io_queue_ep(&mut mapper, drv_pid, epc(1), &setup_wire, (BUF_VA, OUT_VA));
    assert!(io_queue::is_active_for_bdf(bdf) && irq::has_route_for_bdf(bdf));

    let mut f_send1 = make_frame(OpSelector::EndpointSend, [2, MSG_VA, 8, 0x1111, XFER_VA, 0]);
    test_dispatch_syscall(drv_pid, epc(1), &mut f_send1);
    assert_eq!(f_send1.ret_status, SyscallStatus::Ok as u64);
    let mut f_exit1 = make_frame(OpSelector::ProcessExit, [0; 6]);
    test_dispatch_syscall(drv_pid, epc(1), &mut f_exit1);
    assert!(!io_queue::is_active_for_bdf(bdf));
    assert_eq!(mf1_destroy_proc(drv_pid, epc(1), phys_alloc), epc(2));

    let iq_muts_ep2 = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintIoQueue { bdf, queue_index: 0, max_descriptors: 64 }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(581), rights: EpRights::SendRecv }) },
    ];
    mf1_spawn_proc(dom_h, drv_pid, epc(2), ep(589), &iq_muts_ep2, &[
        CSpaceSlotSpec::new(1, ExpectedCapKind::IoQueue, 0, 0),
        CSpaceSlotSpec::new(3, ExpectedCapKind::EndpointSendRecv, 0, 0),
    ], phys_alloc);
    mf1_setup_io_queue_ep(&mut mapper, drv_pid, epc(2), &setup_wire, (BUF_VA, OUT_VA));
    let (iq_iommu_ep2, iq_routes_ep2) = (iommu::domain_id_for_bdf(bdf), irq::active_route_count());

    mf1_close_ep(ep(580), phys_alloc);
    assert_eq!(io_queue::owner_of_bdf(bdf), Some((drv_pid, epc(2))));
    assert_ne!(pci::read_command(bdf).unwrap_or(0) & pci::PCI_CMD_BUS_MASTER, 0);
    assert_eq!((irq::active_route_count(), iommu::domain_id_for_bdf(bdf)), (iq_routes_ep2, iq_iommu_ep2));

    mf1_trigger_failing_create(sup_pid, bad_pid, dom(580), CapGrantSpec::MintIoQueue { bdf, queue_index: 0, max_descriptors: 64 }, phys_alloc);
    assert_eq!(io_queue::owner_of_bdf(bdf), Some((drv_pid, epc(2))));
    assert_ne!(pci::read_command(bdf).unwrap_or(0) & pci::PCI_CMD_BUS_MASTER, 0);
    assert_eq!((irq::active_route_count(), iommu::domain_id_for_bdf(bdf)), (iq_routes_ep2, iq_iommu_ep2));

    let mut f_comp = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_QUEUE_COMPLETE, 0, OUT_VA, 1, 0]);
    test_dispatch_syscall(drv_pid, epc(2), &mut f_comp);
    assert_eq!(f_comp.ret_status, SyscallStatus::Ok as u64);
    assert_eq!(mf1_destroy_proc(drv_pid, epc(2), phys_alloc), epc(3));
    assert!(!io_queue::is_active_for_bdf(bdf) && !irq::has_route_for_bdf(bdf) && iommu::domain_id_for_bdf(bdf).is_none());
}

fn mf1_activate_device_io_ep(
    mapper: &X86PageMapper,
    drv_pid: ProcessId,
    epoch: Epoch,
    out_va: u64,
) -> Option<u64> {
    use crate::arch::iommu;
    use halos_abi::{DmaPerm, PCI_BAR_MAP_INFO_WIRE_SIZE};
    let mut f_mmio = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_MAP_MMIO, 4, out_va, PCI_BAR_MAP_INFO_WIRE_SIZE as u64, 0]);
    test_dispatch_syscall(drv_pid, epoch, &mut f_mmio);
    assert_eq!(f_mmio.ret_status, SyscallStatus::Ok as u64);
    let mut f_irq = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_BIND_IRQ, 0, 3, 0, 0]);
    test_dispatch_syscall(drv_pid, epoch, &mut f_irq);
    assert_eq!(f_irq.ret_status, SyscallStatus::Ok as u64);
    if iommu::is_active() {
        Some(m5_alloc_dma_grant(mapper, drv_pid, epoch, 1, (2, DmaPerm::Bidirectional), out_va).region_id)
    } else {
        None
    }
}

#[inline(never)]
fn mf1_part_b_device_io(
    dom_h: halos_cap::DomainHandle,
    sup_pid: ProcessId,
    drv_pid: ProcessId,
    bad_pid: ProcessId,
    bdf: PciBdf,
    phys_alloc: &'static FrameAllocator,
) {
    use crate::arch::{iommu, pci};
    use crate::kernel::irq;
    use halos_abi::{
        CAP_TRANSFER_WIRE_SIZE, CapGrantSpec, CapSlot, CapTransfer, CapTransferMode, EpRights,
        IoClass, RightsAttenuation, SlotMutation, SlotOp, WireCodec,
    };
    const BUF_VA: u64 = 0x0060_0000;
    const OUT_VA: u64 = BUF_VA + 128;
    const MSG_VA: u64 = BUF_VA + 256;
    const XFER_VA: u64 = BUF_VA + 384;
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    let dev_rights = if iommu::is_active() { IoClass::MMIO.union(IoClass::DMA).union(IoClass::IRQ) } else { IoClass::MMIO.union(IoClass::IRQ) };
    let dev_muts_ep3 = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf, iommu_domain: dom(580), rights: dev_rights }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(582), rights: EpRights::SendRecv }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(583), rights: EpRights::SendRecv }) },
    ];
    mf1_spawn_proc(dom_h, drv_pid, epc(3), ep(589), &dev_muts_ep3, &[
        CSpaceSlotSpec::new(1, ExpectedCapKind::DeviceIo, dev_rights.0, 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSendRecv, 0, 0),
        CSpaceSlotSpec::new(3, ExpectedCapKind::EndpointSendRecv, 0, 0),
    ], phys_alloc);

    let mut xfer_wire = [0u8; CAP_TRANSFER_WIRE_SIZE];
    CapTransfer {
        src_slot: CapSlot(1), mode: CapTransferMode::Move { dst_slot: CapSlot(4) },
        attenuate_rights: RightsAttenuation::Keep,
    }.encode_to_slice(&mut xfer_wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(drv_pid, epc(3)).unwrap();
        write_virt_bytes(&mut mapper, &pm.space.root, MSG_VA, b"stale-dv").unwrap();
        write_virt_bytes(&mut mapper, &pm.space.root, XFER_VA, &xfer_wire).unwrap();
    }
    let _ = mf1_activate_device_io_ep(&mapper, drv_pid, epc(3), OUT_VA);

    let mut f_send3 = make_frame(OpSelector::EndpointSend, [2, MSG_VA, 8, 0x2222, XFER_VA, 0]);
    test_dispatch_syscall(drv_pid, epc(3), &mut f_send3);
    assert_eq!(f_send3.ret_status, SyscallStatus::Ok as u64);
    let mut f_exit3 = make_frame(OpSelector::ProcessExit, [0; 6]);
    test_dispatch_syscall(drv_pid, epc(3), &mut f_exit3);
    assert!(KERNEL_STATE.lock().coord.io_tracker().owner_of_bdf(bdf).is_none());
    assert_eq!(mf1_destroy_proc(drv_pid, epc(3), phys_alloc), epc(4));

    let dev_muts_ep4 = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf, iommu_domain: dom(580), rights: dev_rights }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(583), rights: EpRights::SendRecv }) },
    ];
    mf1_spawn_proc(dom_h, drv_pid, epc(4), ep(589), &dev_muts_ep4, &[
        CSpaceSlotSpec::new(1, ExpectedCapKind::DeviceIo, dev_rights.0, 0),
        CSpaceSlotSpec::new(3, ExpectedCapKind::EndpointSendRecv, 0, 0),
    ], phys_alloc);
    let dma_region_ep4 = mf1_activate_device_io_ep(&mapper, drv_pid, epc(4), OUT_VA);
    let (dev_iommu_ep4, dev_routes_ep4) = (iommu::domain_id_for_bdf(bdf), irq::active_route_count());

    mf1_close_ep(ep(582), phys_alloc);
    assert_eq!(KERNEL_STATE.lock().coord.io_tracker().owner_of_bdf(bdf), Some((drv_pid, epc(4))));
    assert_eq!((irq::active_route_count(), iommu::domain_id_for_bdf(bdf)), (dev_routes_ep4, dev_iommu_ep4));
    if iommu::is_active() {
        assert_ne!(pci::read_command(bdf).unwrap_or(0) & pci::PCI_CMD_BUS_MASTER, 0);
    }

    mf1_trigger_failing_create(sup_pid, bad_pid, dom(580), CapGrantSpec::MintDeviceIo { bdf, iommu_domain: dom(580), rights: dev_rights }, phys_alloc);
    assert_eq!(KERNEL_STATE.lock().coord.io_tracker().owner_of_bdf(bdf), Some((drv_pid, epc(4))));
    assert_eq!((irq::active_route_count(), iommu::domain_id_for_bdf(bdf)), (dev_routes_ep4, dev_iommu_ep4));

    let mut f_ack = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_ACK_IRQ, 0, 0, 0, 0]);
    test_dispatch_syscall(drv_pid, epc(4), &mut f_ack);
    assert_eq!(f_ack.ret_status, SyscallStatus::Ok as u64);
    if let Some(reg_id) = dma_region_ep4 {
        let mut f_free = make_frame(OpSelector::CapInvoke, [1, cap_invoke::IO_FREE_DMA, reg_id, 0, 0, 0]);
        test_dispatch_syscall(drv_pid, epc(4), &mut f_free);
        assert_eq!((f_free.ret_status, f_free.ret_val), (SyscallStatus::Ok as u64, 2));
    }
}

#[test_case]
fn x86_v06_m5_audit_new_mf1_generation_bound_grant_reclaim() {
    use crate::arch::pci;
    use halos_abi::{CapClass, CapGrantSpec, CapSlot, DomainPolicy, SlotMutation, SlotOp};

    serial_print!("x86_v06_m5_audit_new_mf1_generation_bound_grant_reclaim... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    reset_kernel_state_for_test(phys_alloc);

    let blk = pci::first_virtio_blk().expect("live QEMU virtio-blk-pci present");
    let dom_h = {
        let mut st = KERNEL_STATE.lock();
        let dh = st
            .coord
            .create_root_domain(dom(580), DomainPolicy::SENTINEL_CORE_ROOT)
            .unwrap();
        st.coord.create_endpoint(ep(580), dh, Epoch::INITIAL).unwrap();
        st.coord.create_endpoint(ep(581), dh, Epoch::INITIAL).unwrap();
        st.coord.create_endpoint(ep(582), dh, Epoch::INITIAL).unwrap();
        st.coord.create_endpoint(ep(583), dh, Epoch::INITIAL).unwrap();
        st.coord.create_endpoint(ep(589), dh, Epoch::INITIAL).unwrap();
        dh
    };

    let sup_muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
            target_domain: dom(580),
            rights: CapClass::SENTINEL_CORE,
        }),
    }];
    mf1_spawn_proc(
        dom_h,
        pid(47),
        Epoch::INITIAL,
        ep(589),
        &sup_muts,
        &[CSpaceSlotSpec::new(
            1,
            ExpectedCapKind::SupervisorCore,
            CapClass::SENTINEL_CORE.0,
            0,
        )],
        phys_alloc,
    );

    mf1_part_a_io_queue(dom_h, pid(47), pid(48), pid(49), blk.bdf, phys_alloc);
    mf1_part_b_device_io(dom_h, pid(47), pid(48), pid(49), blk.bdf, phys_alloc);

    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(
        phys_alloc.free_frame_count(),
        free_before,
        "NEW-MF-1: zero leaked frames after cross-epoch stale grant drops and failed mint unwinds"
    );
    serial_println!("[ok] (cross-epoch Move'd IoQueue & DeviceIo drops + failed CreateProcess mint unwinds preserve live driver, 0 leaks)");
}

fn mf2_dispatch_create_move_slot(
    mapper: &mut X86PageMapper,
    wire: &mut [u8; 4096],
    caller_pid: ProcessId,
    target_pid: ProcessId,
    dom_id: DomainId,
    caller_slot: CapSlot,
    cmd_va: u64,
) {
    use halos_abi::privileged::CreateProcessCmd;
    use halos_abi::{CapGrantSpec, RightsAttenuation, SlotMutation, SlotOp, WireCodec};
    let mut cp = CreateProcessCmd::new(target_pid, Epoch::INITIAL, dom_id, 32);
    cp.push_mutation(SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::DelegateFromCaller {
            caller_slot, move_from_caller: true, attenuate_rights: RightsAttenuation::Keep,
        }),
    }).unwrap();
    let len = cp.encode_to_slice(wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(caller_pid, Epoch::INITIAL).unwrap();
        write_virt_bytes(mapper, &pm.space.root, cmd_va, &wire[..len]).unwrap();
    }
    let mut f = make_frame(OpSelector::CreateProcess, [1, cmd_va, len as u64, 0, 0, 0]);
    test_dispatch_syscall(caller_pid, Epoch::INITIAL, &mut f);
    assert_eq!(f.ret_status, SyscallStatus::Ok as u64);
}

fn mf2_dispatch_construct_revoke(
    mapper: &mut X86PageMapper,
    cmd: &mut halos_abi::privileged::ConstructAddressSpaceCmd,
    wire: &mut [u8; 4096],
    pids: (ProcessId, ProcessId),
    layout_ep: (ExpectedCapKind, EpRights),
    vas: (u64, u64),
) -> SyscallStatus {
    use halos_abi::{CapGrantSpec, SlotMutation, SlotOp, WireCodec};
    cmd.pid = pids.1;
    cmd.epoch = Epoch::INITIAL;
    cmd.source_image_slot = CapSlot(2);
    cmd.synth_va_base = vas.0;
    cmd.budget = DEFAULT_BUDGET;
    cmd.mutation_count = 0;
    cmd.rehydrate_frame = None;
    fill_native_manifest(&mut cmd.manifest, pids.1, Epoch::INITIAL, vas.0, 4, &[]);
    set_manifest_cspace_slots(&mut cmd.manifest, &[CSpaceSlotSpec::new(2, layout_ep.0, 0, 0)]);
    cmd.push_mutation(SlotMutation { target_slot: CapSlot(1), op: SlotOp::Revoke }).unwrap();
    cmd.push_mutation(SlotMutation {
        target_slot: CapSlot(2),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(590), rights: layout_ep.1 }),
    }).unwrap();
    let len = cmd.encode_to_slice(wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pids.0, Epoch::INITIAL).unwrap();
        write_virt_bytes(mapper, &pm.space.root, vas.1, &wire[..len]).unwrap();
    }
    let mut f = make_frame(OpSelector::ConstructAddressSpace, [1, vas.1, len as u64, 0, 0, 0]);
    test_dispatch_syscall(pids.0, Epoch::INITIAL, &mut f);
    SyscallStatus::from_u64(f.ret_status).unwrap()
}

fn mf2_setup_caller_proc(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    reg: &'static BootModuleRegistry,
    img_mod_id: ModuleId,
    bdf: PciBdf,
    vas: (u64, u64),
) {
    use crate::arch::iommu;
    use halos_abi::{CapClass, CapGrantSpec, DomainPolicy, IoClass, SlotMutation, SlotOp};
    let dev_rights = if iommu::is_active() { IoClass::MMIO.union(IoClass::DMA) } else { IoClass::MMIO };
    let child_img: [u8; 4] = [0x90, 0x90, 0x0F, 0x0B];
    let mut st = KERNEL_STATE.lock();
    st.modules = Some(reg);
    let dh = st.coord.create_root_domain(dom(590), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    st.coord.create_endpoint(ep(590), dh, Epoch::INITIAL).unwrap();
    let muts = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: dom(590), rights: CapClass::SENTINEL_CORE }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id: img_mod_id }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintIoQueue { bdf, queue_index: 0, max_descriptors: 64 }) },
        SlotMutation { target_slot: CapSlot(4), op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf, iommu_domain: dom(590), rights: dev_rights }) },
    ];
    let resolved = ResolvedGrantTable::prepare(st.coord.runtime_mut(), Some(reg), dh, dh, None, &muts).unwrap();
    st.coord.create_process_shell(
        CreateProcessShellSpec { pid: pid(50), epoch: Epoch::INITIAL, domain: dh, priority: Priority::DEFAULT, caller: None, initial_mutations: &muts },
        |s, r| resolved.resolve(s, r), mapper, phys_alloc,
    ).unwrap();
    fill_stackful_native_manifest(manifest, pid(50), Epoch::INITIAL, vas.0, 4, &[vas.1], &[
        CSpaceSlotSpec::new(1, ExpectedCapKind::SupervisorCore, CapClass::SENTINEL_CORE.0, 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0),
        CSpaceSlotSpec::new(3, ExpectedCapKind::IoQueue, 0, 0),
        CSpaceSlotSpec::new(4, ExpectedCapKind::DeviceIo, dev_rights.0, 0),
    ]);
    let req = ConstructRequest {
        pid: pid(50), epoch: Epoch::INITIAL, target_domain: dh, grant_domain: dh, manifest,
        budget: STACKFUL_DEFAULT_BUDGET, image_bytes: &child_img, install_mutations: &[],
        allow_systemv_amd64: false, synth_va_base: usize::try_from(vas.0).unwrap(),
        synth_va_limit: USER_SPACE_VA_LIMIT, core: 0, rehydrated_from_epoch: None,
    };
    st.coord.construct_process(&req, None, (mapper, phys_alloc), |_, _| Err(CapError::InvalidGrantSpec)).unwrap();
    st.coord.activate_process(pid(50), Epoch::INITIAL, ep(590), Priority::DEFAULT).unwrap();
    st.coord.dispatch_slot_on_core(pid(50).slot_index(), Epoch::INITIAL, 0, 0).unwrap();
}

#[test_case]
fn x86_v06_m5_audit_new_mf2_deferred_create_and_construct_io_reclaim() {
    use crate::arch::{iommu, pci};
    use crate::kernel::io_caps::{MAX_DEFERRED_IO_BATCH, MAX_IO_TRACKED_DEVICES};
    use crate::kernel::io_queue::{self, MAX_IO_QUEUE_DEVICES};
    use halos_abi::privileged::ConstructAddressSpaceCmd;
    use halos_abi::{
        DMA_GRANT_INFO_WIRE_SIZE, DmaPerm, EpRights, ExpectedCapKind,
        IO_QUEUE_SETUP_INFO_WIRE_SIZE, IO_QUEUE_SETUP_REQ_WIRE_SIZE, IoQueueSetupReq,
        PCI_BAR_MAP_INFO_WIRE_SIZE, VIRTIO_F_VERSION_1, WireCodec,
    };
    static mut MF2_BUNDLE: [u8; 256] = [0u8; 256];
    static MF2_REG: StaticTestRegistry = StaticTestRegistry::new();
    static MF2_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static MF2_CMD: Mutex<ConstructAddressSpaceCmd> = Mutex::new(ConstructAddressSpaceCmd::new(
        pid(1), Epoch::INITIAL, CapSlot(0), EMPTY_MANIFEST, DEFAULT_BUDGET,
    ));
    static MF2_WIRE: Mutex<[u8; 4096]> = Mutex::new([0u8; 4096]);
    const BUF_VA: u64 = 0x0060_0000;
    const OUT_VA: u64 = BUF_VA + 128;
    const CMD_VA: u64 = BUF_VA + 512;
    const LOCAL_CODE_VA: u64 = 0x0040_0000;

    serial_print!("x86_v06_m5_audit_new_mf2_deferred_create_and_construct_io_reclaim... ");
    assert_eq!(MAX_DEFERRED_IO_BATCH, MAX_IO_TRACKED_DEVICES + MAX_IO_QUEUE_DEVICES);
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    reset_kernel_state_for_test(phys_alloc);
    let blk = pci::first_virtio_blk().expect("live QEMU virtio-blk-pci present");
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    // SAFETY: Single-threaded bare-metal test has exclusive access to this test-private static bundle buffer.
    let bundle_slice: &'static [u8] = unsafe {
        let b = &mut *core::ptr::addr_of_mut!(MF2_BUNDLE);
        let len = build_single_entry_test_bundle(b, "mf2.elf", &[0x90, 0x90, 0x0F, 0x0B]);
        &b[..len]
    };
    // SAFETY: Test-private `StaticTestRegistry` is populated once on BSP with no concurrent readers.
    let reg = unsafe { MF2_REG.load_static(bundle_slice) };
    let img_mod_id = reg.find_by_name("mf2.elf").unwrap().module_id;
    let mut manifest = MF2_MANIFEST.lock();
    let mut construct_cmd = MF2_CMD.lock();
    let mut wire = MF2_WIRE.lock();

    mf2_setup_caller_proc(phys_alloc, &mut mapper, &mut manifest, reg, img_mod_id, blk.bdf, (LOCAL_CODE_VA, BUF_VA));

    let mut setup_wire = [0u8; IO_QUEUE_SETUP_REQ_WIRE_SIZE];
    IoQueueSetupReq {
        requested_features: VIRTIO_F_VERSION_1, pool_pages: 4, queue_count: 1,
        queue_sizes: [32, 0, 0, 0], notify_ep_slot: u32::MAX, flags: 0, reserved: 0,
    }.encode_to_slice(&mut setup_wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(50), Epoch::INITIAL).unwrap();
        write_virt_bytes(&mut mapper, &pm.space.root, BUF_VA, &setup_wire).unwrap();
    }
    let mut f_iq = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IO_QUEUE_SETUP, BUF_VA, IO_QUEUE_SETUP_REQ_WIRE_SIZE as u64, OUT_VA, IO_QUEUE_SETUP_INFO_WIRE_SIZE as u64]);
    test_dispatch_syscall(pid(50), Epoch::INITIAL, &mut f_iq);
    assert_eq!(f_iq.ret_status, SyscallStatus::Ok as u64);
    assert!(io_queue::is_active_for_bdf(blk.bdf));

    mf2_dispatch_create_move_slot(&mut mapper, &mut wire, pid(50), pid(51), dom(590), CapSlot(3), CMD_VA);
    assert!(io_queue::is_active_for_bdf(blk.bdf));
    assert_eq!(
        mf2_dispatch_construct_revoke(&mut mapper, &mut construct_cmd, &mut wire, (pid(50), pid(51)), (ExpectedCapKind::EndpointSend, EpRights::Send), (LOCAL_CODE_VA, CMD_VA)),
        SyscallStatus::Ok
    );
    assert!(!io_queue::is_active_for_bdf(blk.bdf) && (pci::read_command(blk.bdf).unwrap_or(0) & pci::PCI_CMD_BUS_MASTER) == 0 && iommu::domain_id_for_bdf(blk.bdf).is_none());

    let mut f_mmio = make_frame(OpSelector::CapInvoke, [4, cap_invoke::IO_MAP_MMIO, 4, OUT_VA, PCI_BAR_MAP_INFO_WIRE_SIZE as u64, 0]);
    test_dispatch_syscall(pid(50), Epoch::INITIAL, &mut f_mmio);
    assert_eq!(f_mmio.ret_status, SyscallStatus::Ok as u64);
    if iommu::is_active() {
        let mut f_dma = make_frame(OpSelector::CapInvoke, [4, cap_invoke::IO_ALLOC_DMA, 4, DmaPerm::Bidirectional as u64, OUT_VA, DMA_GRANT_INFO_WIRE_SIZE as u64]);
        test_dispatch_syscall(pid(50), Epoch::INITIAL, &mut f_dma);
        assert_eq!(f_dma.ret_status, SyscallStatus::Ok as u64);
    }

    mf2_dispatch_create_move_slot(&mut mapper, &mut wire, pid(50), pid(52), dom(590), CapSlot(4), CMD_VA);
    let free_before_rollback = phys_alloc.free_frame_count();
    assert_eq!(
        mf2_dispatch_construct_revoke(&mut mapper, &mut construct_cmd, &mut wire, (pid(50), pid(52)), (ExpectedCapKind::EndpointSend, EpRights::Recv), (LOCAL_CODE_VA, CMD_VA)),
        SyscallStatus::SchemaMismatch
    );
    assert_eq!(phys_alloc.free_frame_count(), free_before_rollback);
    assert_eq!(
        mf2_dispatch_construct_revoke(&mut mapper, &mut construct_cmd, &mut wire, (pid(50), pid(52)), (ExpectedCapKind::EndpointRecv, EpRights::Recv), (LOCAL_CODE_VA, CMD_VA)),
        SyscallStatus::Ok
    );
    assert!(KERNEL_STATE.lock().coord.io_tracker().owner_of_bdf(blk.bdf).is_none() && iommu::domain_id_for_bdf(blk.bdf).is_none());

    drop(wire);
    drop(construct_cmd);
    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (MAX_DEFERRED_IO_BATCH=24, CreateProcess Move -> ConstructAddressSpace Revoke & SchemaMismatch rollback outside KERNEL_STATE, 0 leaks)");
}

// ═══════════════════════════════════════════════════════════════════════════════
// HALOS v0.6-M6 MANDATORY BARE-METAL HARDWARE EXIT GATE TESTS (`QA-031`, `QA-032`)
// ═══════════════════════════════════════════════════════════════════════════════

const M6_T1_PID_A: ProcessId = pid(41);
const M6_T1_PID_B: ProcessId = pid(42);
const M6_T1_DOM_A: DomainId = dom(601);
const M6_T1_DOM_B: DomainId = dom(602);
const M6_T1_OVERFLOW_PER_CORE: usize = 1_300;
const M6_T1_SMALL_PER_CORE: usize = 5;

fn m6_t1_smp_overflow_worker(core_id: usize) {
    use halos_trace::{ProbeEvent, ProbeProvider, probe_id};

    for i in 0..M6_T1_SMALL_PER_CORE {
        crate::kernel::htrace::emit_probe(ProbeEvent::new(
            ProbeProvider::USDT,
            probe_id::USDT_USER,
            M6_T1_PID_A,
            M6_T1_DOM_A,
            [0xA100 + i as u64, core_id as u64, 0, 0],
        ));
    }
    for i in 0..M6_T1_OVERFLOW_PER_CORE {
        crate::kernel::htrace::emit_probe(ProbeEvent::new(
            ProbeProvider::USDT,
            probe_id::USDT_USER,
            M6_T1_PID_B,
            M6_T1_DOM_B,
            [0xB200 + i as u64, core_id as u64, 0, 0],
        ));
    }
}

fn m6_dispatch_rebind(
    mapper: &mut X86PageMapper,
    core_pid: ProcessId,
    auth_slot: u64,
    cmd_va: u64,
    cmd: &RebindCapabilitiesCmd,
) -> SyscallStatus {
    let mut wire = [0u8; 256];
    let len = cmd.encode_to_slice(&mut wire).unwrap();
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(core_pid, Epoch::INITIAL).unwrap();
        write_virt_bytes(mapper, &pm.space.root, cmd_va, &wire[..len]).unwrap();
    }
    let mut f = make_frame(OpSelector::RebindCapabilities, [auth_slot, cmd_va, len as u64, 0, 0, 0]);
    test_dispatch_syscall(core_pid, Epoch::INITIAL, &mut f);
    SyscallStatus::from_u64(f.ret_status).unwrap()
}

fn m6_t1_build_asms(
    asm_cons: &mut R3Asm,
    asm_prod: &mut R3Asm,
    vas: (u64, u64, u64),
) -> ([u8; 64], usize) {
    use halos_abi::TraceNotifyBindOp;
    use halos_trace::PROBE_EVENT_WIRE_SIZE;
    let (drain_va, missed_va, trace_wire_va) = vas;
    asm_cons.reset();
    asm_cons.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointWait as u64, args: [1u64 << 1, 2_000_000_000, 0, 0, 0, 0],
        expect_rax: 1u64 << 1, expect_rdx: SyscallStatus::Ok as u64,
    });
    asm_cons.emit_syscall_expect_ok(
        OpSelector::CapInvoke as u64,
        [2, cap_invoke::TRACE_SESSION_DRAIN, drain_va, (16 * PROBE_EVENT_WIRE_SIZE) as u64, 16, missed_va],
    );
    asm_cons.emit(&[0x3D, 0x04, 0x00, 0x00, 0x00, 0x73, 0x01, 0xFA]);
    asm_cons.emit_syscall_expect_ok(
        OpSelector::CapInvoke as u64,
        [2, cap_invoke::TRACE_SESSION_CONFIGURE, cap_invoke::TRACE_CONFIGURE_QUERY, 0, 0, cap_invoke::pack_trace_notify_bind(TraceNotifyBindOp::Unbind).unwrap()],
    );
    asm_cons.emit_syscall_expect_ok(OpSelector::ProcessExit as u64, [0; 6]);
    asm_cons.emit_ud2();

    let mut prod_trace_wire = [0u8; 64];
    let prod_trace_len = TraceRecord::new(0x6610, TraceLevel::Info, 0, &[11, 22, 33, 44])
        .encode_to_slice(&mut prod_trace_wire).unwrap();
    asm_prod.reset();
    for _ in 0..4 {
        asm_prod.emit_syscall_expect_ok(OpSelector::Yield as u64, [0; 6]);
    }
    for _ in 0..16 {
        asm_prod.emit_syscall_expect_ok(OpSelector::Trace as u64, [trace_wire_va, prod_trace_len as u64, 0, 0, 0, 0]);
    }
    asm_prod.emit_syscall_expect_ok(OpSelector::ProcessExit as u64, [0; 6]);
    asm_prod.emit_ud2();
    (prod_trace_wire, prod_trace_len)
}

fn m6_t1_verify_policy_and_rollbacks(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    alpha_dom: DomainHandle,
    dom_tiny_h: DomainHandle,
    cmd_va: u64,
) {
    use crate::kernel::htrace;
    let e1 = Epoch::INITIAL;
    let (used_a_before, free_chk) = (KERNEL_STATE.lock().coord.domains().get(alpha_dom).unwrap().used_memory_frames, phys_alloc.free_frame_count());
    let mut cmd_sys_deny = RebindCapabilitiesCmd::new(M6_T1_PID_A, e1);
    cmd_sys_deny.push_mutation(SlotMutation {
        target_slot: CapSlot(2),
        op: SlotOp::Replace(CapGrantSpec::MintTraceSession { scope: TraceScope::System, rights: TraceClass::ALL, ring_pages_per_cpu: 16, exclude_owner_domain: false }),
    }).unwrap();
    assert_eq!(m6_dispatch_rebind(mapper, pid(40), 2, cmd_va, &cmd_sys_deny), SyscallStatus::PermissionDenied);

    {
        let mut st = KERNEL_STATE.lock();
        let oom_mut = [SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintTraceSession { scope: TraceScope::Domain(dom(604)), rights: TraceClass::ALL, ring_pages_per_cpu: 32, exclude_owner_domain: false }),
        }];
        assert_eq!(ResolvedGrantTable::prepare(st.coord.runtime_mut(), None, dom_tiny_h, dom_tiny_h, None, &oom_mut).err(), Some(CapError::MemoryBudgetExceeded));
        assert_eq!(st.coord.domains().get(dom_tiny_h).unwrap().used_memory_frames, 0);
    }

    let mint_a = SlotMutation {
        target_slot: CapSlot(2),
        op: SlotOp::Replace(CapGrantSpec::MintTraceSession { scope: TraceScope::Domain(M6_T1_DOM_A), rights: TraceClass::ALL, ring_pages_per_cpu: 16, exclude_owner_domain: false }),
    };
    let rev_bad = SlotMutation { target_slot: CapSlot(0), op: SlotOp::Revoke };
    for pair in [[mint_a, rev_bad], [rev_bad, mint_a]] {
        let mut cmd_rb = RebindCapabilitiesCmd::new(M6_T1_PID_A, e1);
        cmd_rb.push_mutation(pair[0]).unwrap();
        cmd_rb.push_mutation(pair[1]).unwrap();
        assert_ne!(m6_dispatch_rebind(mapper, pid(40), 2, cmd_va, &cmd_rb), SyscallStatus::Ok);
    }
    assert_eq!((htrace::active_session_count(), phys_alloc.free_frame_count()), (0, free_chk));
    assert_eq!(KERNEL_STATE.lock().coord.domains().get(alpha_dom).unwrap().used_memory_frames, used_a_before);
}

fn m6_t1_verify_exclude_and_smp_overflow(
    mapper: &mut X86PageMapper,
    online: usize,
    vas: (u64, u64, u64, u64),
    prod_trace: &[u8],
) {
    use halos_trace::{PROBE_EVENT_WIRE_SIZE, ProbeEvent, ProbeProvider, TraceSessionStatus};
    let (status_va, missed_va, trace_wire_va, drain_va) = vas;
    let (pid_a, pid_b, pid_t, e1) = (M6_T1_PID_A, M6_T1_PID_B, pid(43), Epoch::INITIAL);
    for p in [pid_a, pid_b, pid_t] {
        let mut f_cfg = make_frame(OpSelector::CapInvoke, [2, cap_invoke::TRACE_SESSION_CONFIGURE, u64::from(ProbeProvider::USDT.bits()), status_va, cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE as u64, 0]);
        test_dispatch_syscall(p, e1, &mut f_cfg);
        assert_eq!(f_cfg.ret_status, SyscallStatus::Ok as u64);
        let mut st_raw = [0u8; cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE];
        read_virt_bytes(mapper, &KERNEL_STATE.lock().coord.runtime().proc_mem(p, e1).unwrap().space.root, status_va, &mut st_raw).unwrap();
        let st_dec = TraceSessionStatus::decode_bytes(&st_raw).unwrap();
        assert_eq!((st_dec.session_provider_mask, st_dec.online_cpus, st_dec.ring_slots_per_cpu), (ProbeProvider::USDT.bits(), u32::try_from(online).unwrap(), 1024));
    }

    for (p, ev_id) in [(pid_t, 0x6601u32), (pid_a, 0x6602), (pid_b, 0x6603)] {
        let mut wire = [0u8; 64];
        let len = TraceRecord::new(ev_id, TraceLevel::Info, 0, &[1, 2, 3, 4]).encode_to_slice(&mut wire).unwrap();
        write_virt_bytes(mapper, &KERNEL_STATE.lock().coord.runtime().proc_mem(p, e1).unwrap().space.root, trace_wire_va, &wire[..len]).unwrap();
        let mut f = make_frame(OpSelector::Trace, [trace_wire_va, len as u64, 0, 0, 0, 0]);
        test_dispatch_syscall(p, e1, &mut f);
        assert_eq!(f.ret_status, SyscallStatus::Ok as u64);
    }
    write_virt_bytes(mapper, &KERNEL_STATE.lock().coord.runtime().proc_mem(pid_a, e1).unwrap().space.root, trace_wire_va, prod_trace).unwrap();

    let mut f_dt = make_frame(OpSelector::CapInvoke, [2, cap_invoke::TRACE_SESSION_DRAIN, drain_va, (16 * PROBE_EVENT_WIRE_SIZE) as u64, 16, missed_va]);
    test_dispatch_syscall(pid_t, e1, &mut f_dt);
    assert_eq!((f_dt.ret_status, cap_invoke::unpack_trace_drain_rax(f_dt.ret_val)), (SyscallStatus::Ok as u64, (2, 0)));
    let (mut saw_a, mut saw_b) = (false, false);
    {
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid_t, e1).unwrap();
        for i in 0..2usize {
            let mut raw = [0u8; PROBE_EVENT_WIRE_SIZE];
            read_virt_bytes(mapper, &pm.space.root, drain_va + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut raw).unwrap();
            let ev = ProbeEvent::decode_bytes(&raw).unwrap();
            assert_ne!(ev.domain, dom(603).get());
            saw_a |= ev.arg0 == 0x6602;
            saw_b |= ev.arg0 == 0x6603;
        }
    }
    assert!(saw_a && saw_b);
    for p in [pid_a, pid_b] {
        let mut f_d = make_frame(OpSelector::CapInvoke, [2, cap_invoke::TRACE_SESSION_DRAIN, drain_va, (16 * PROBE_EVENT_WIRE_SIZE) as u64, 16, missed_va]);
        test_dispatch_syscall(p, e1, &mut f_d);
        assert_eq!(cap_invoke::unpack_trace_drain_rax(f_d.ret_val), (1, 0));
    }

    crate::arch::smp::run_on_all_aps(m6_t1_smp_overflow_worker);

    let mut alpha_drain = make_frame(OpSelector::CapInvoke, [2, cap_invoke::TRACE_SESSION_DRAIN, drain_va, (64 * PROBE_EVENT_WIRE_SIZE) as u64, 64, missed_va]);
    test_dispatch_syscall(pid_a, e1, &mut alpha_drain);
    assert_eq!((alpha_drain.ret_status, cap_invoke::unpack_trace_drain_rax(alpha_drain.ret_val)), (SyscallStatus::Ok as u64, (u32::try_from(M6_T1_SMALL_PER_CORE * online).unwrap(), 0)));

    let (mut total_b_read, mut total_b_missed) = (0u64, 0u64);
    for _ in 0..8 {
        let mut beta_drain = make_frame(OpSelector::CapInvoke, [2, cap_invoke::TRACE_SESSION_DRAIN, drain_va, (1024 * PROBE_EVENT_WIRE_SIZE) as u64, 0, missed_va]);
        test_dispatch_syscall(pid_b, e1, &mut beta_drain);
        assert_eq!(beta_drain.ret_status, SyscallStatus::Ok as u64);
        let (cnt, _) = cap_invoke::unpack_trace_drain_rax(beta_drain.ret_val);
        let mut m_bytes = [0u8; 8];
        read_virt_bytes(mapper, &KERNEL_STATE.lock().coord.runtime().proc_mem(pid_b, e1).unwrap().space.root, missed_va, &mut m_bytes).unwrap();
        let missed_u64 = u64::from_le_bytes(m_bytes);
        total_b_read += u64::from(cnt);
        total_b_missed += missed_u64;
        if cnt == 0 && missed_u64 == 0 { break; }
    }
    assert_eq!((total_b_read, total_b_missed), ((1024 * online) as u64, ((M6_T1_OVERFLOW_PER_CORE - 1024) * online) as u64));

    for _ in 0..8 {
        let mut sys_drain = make_frame(OpSelector::CapInvoke, [2, cap_invoke::TRACE_SESSION_DRAIN, drain_va, (1024 * PROBE_EVENT_WIRE_SIZE) as u64, 0, 0]);
        test_dispatch_syscall(pid_t, e1, &mut sys_drain);
        if cap_invoke::unpack_trace_drain_rax(sys_drain.ret_val).0 == 0 { break; }
    }
}

fn m6_t1_verify_watermark_and_run_smp(alpha_dom: DomainHandle, trace_dom: DomainHandle) {
    use halos_abi::TraceNotifyBindOp;
    use halos_trace::ProbeProvider;
    let (pid_core, pid_a, pid_b, pid_t, e1) = (pid(40), M6_T1_PID_A, M6_T1_PID_B, pid(43), Epoch::INITIAL);
    let neg_cases = [
        (cap_invoke::pack_trace_notify_bind(TraceNotifyBindOp::Bind { ep_slot: CapSlot(1), signal_bit: 5, watermark: 1025 }).unwrap(), SyscallStatus::InvalidArgument),
        (0x1234u64, SyscallStatus::InvalidArgument),
        (cap_invoke::pack_trace_notify_bind(TraceNotifyBindOp::Bind { ep_slot: CapSlot(9), signal_bit: 5, watermark: 4 }).unwrap(), SyscallStatus::InvalidCapability),
    ];
    for (r9, expected) in neg_cases {
        let mut f = make_frame(OpSelector::CapInvoke, [2, cap_invoke::TRACE_SESSION_CONFIGURE, cap_invoke::TRACE_CONFIGURE_QUERY, 0, 0, r9]);
        test_dispatch_syscall(pid_t, e1, &mut f);
        assert_eq!(f.ret_status, expected as u64);
    }
    let good_bind = cap_invoke::pack_trace_notify_bind(TraceNotifyBindOp::Bind { ep_slot: CapSlot(1), signal_bit: 5, watermark: 4 }).unwrap();
    let mut f_bind = make_frame(OpSelector::CapInvoke, [2, cap_invoke::TRACE_SESSION_CONFIGURE, u64::from(ProbeProvider::USDT.bits()), 0, 0, good_bind]);
    test_dispatch_syscall(pid_t, e1, &mut f_bind);
    assert_eq!(f_bind.ret_status, SyscallStatus::Ok as u64);

    {
        let mut st = KERNEL_STATE.lock();
        st.coord.runtime_mut().suspend_process(pid_core, e1).unwrap();
        st.coord.runtime_mut().suspend_process(pid_b, e1).unwrap();
        let _ = enqueue_runnable_under_lock(&mut st, pid_t.slot_index(), e1, Priority::DEFAULT);
        let _ = enqueue_runnable_under_lock(&mut st, pid_a.slot_index(), e1, Priority::DEFAULT);
    }
    let stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: crate::kernel::DEFAULT_SMP_TIMER_QUANTUM, stop_on_fault: true,
        max_preempt_ticks: 0, stop_when_idle: true, single_core_only: false,
    });
    assert_eq!(stats.faults_handled, 0, "Ring-3 watermark EndpointWait must exit with 0 faults (last_fault={:?})", stats.last_fault);
    let st = KERNEL_STATE.lock();
    assert_eq!(st.coord.runtime().processes().get(pid_t).unwrap().summary_state(), ProcessState::Exited);
    assert_eq!(st.coord.runtime().processes().get(pid_a).unwrap().summary_state(), ProcessState::Exited);
    assert_eq!((st.coord.domains().get(alpha_dom).unwrap().used_memory_frames, st.coord.domains().get(trace_dom).unwrap().used_memory_frames), (0, 0));
}

#[test_case]
fn x86_v06_m6_htrace_4core_smp_confinement_watermark_and_reclaim() {
    use crate::kernel::htrace;
    use halos_abi::TraceScopeCeiling;
    use halos_trace::ProbeProvider;
    static M6_T1_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M6_T1_ASM_CONS: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static M6_T1_ASM_PROD: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    const SCRATCH_VA: u64 = 0x0050_0000;
    const DRAIN_VA: u64 = 0x0051_0000;

    serial_print!("x86_v06_m6_htrace_4core_smp_confinement_watermark_and_reclaim... ");
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let online = crate::arch::smp::online_cpu_count();
    assert!(online >= 1 && htrace::active_session_count() == 0 && htrace::enabled_mask() == ProbeProvider::NONE);

    let mut manifest = M6_T1_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut drain_rw_pages = [0u64; 17];
    drain_rw_pages[0] = SCRATCH_VA;
    for (i, slot) in drain_rw_pages[1..].iter_mut().enumerate() {
        *slot = DRAIN_VA + (i as u64) * (FRAME_SIZE as u64);
    }
    let mut asm_cons = M6_T1_ASM_CONS.lock();
    let mut asm_prod = M6_T1_ASM_PROD.lock();
    let (prod_trace_wire, prod_trace_len) = m6_t1_build_asms(&mut asm_cons, &mut asm_prod, (DRAIN_VA, SCRATCH_VA + 640, SCRATCH_VA + 768));

    let (alpha_dom, beta_dom, trace_dom, dom_tiny_h) = {
        let mut st = KERNEL_STATE.lock();
        let root_h = st.coord.create_root_domain(dom(600), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
        let mut own_pol = DomainPolicy::SENTINEL_CORE_ROOT;
        own_pol.max_trace_scope = TraceScopeCeiling::OwnDomain;
        own_pol.allowed_trace_classes = TraceClass::ALL;
        own_pol.max_memory_frames = 512;
        let mut sys_pol = own_pol;
        sys_pol.max_trace_scope = TraceScopeCeiling::System;
        let mut tiny_pol = own_pol;
        tiny_pol.max_memory_frames = 16;

        let ha = st.coord.create_child_domain(root_h, M6_T1_DOM_A, own_pol).unwrap();
        let hb = st.coord.create_child_domain(root_h, M6_T1_DOM_B, own_pol).unwrap();
        let ht = st.coord.create_child_domain(root_h, dom(603), sys_pol).unwrap();
        let htiny = st.coord.create_child_domain(root_h, dom(604), tiny_pol).unwrap();
        for (e, dh) in [(ep(600), root_h), (ep(601), ha), (ep(602), hb), (ep(603), ht)] {
            st.coord.create_endpoint(e, dh, Epoch::INITIAL).unwrap();
        }
        let nop_img: [u8; 4] = [0x90, 0x90, 0x0F, 0x0B];
        for (p, d, e, img, pages) in [
            (pid(40), dom(600), ep(600), nop_img.as_slice(), &drain_rw_pages[..1]),
            (M6_T1_PID_A, M6_T1_DOM_A, ep(601), asm_prod.as_slice(), &drain_rw_pages[..]),
            (M6_T1_PID_B, M6_T1_DOM_B, ep(602), nop_img.as_slice(), &drain_rw_pages[..]),
            (pid(43), dom(603), ep(603), asm_cons.as_slice(), &drain_rw_pages[..]),
        ] {
            let _ = spawn_coord_worker(&mut st.coord, &mut mapper, phys_alloc, &mut manifest, &WorkerSpec {
                pid: p, epoch: Epoch::INITIAL, domain: d, ep: e, priority: Priority::DEFAULT, image: img, rw_pages: pages, create_ep: false,
            });
        }
        rebind_slots_checked(&mut st.coord, None, pid(40), Epoch::INITIAL, root_h, root_h, &[SlotMutation {
            target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: dom(600), rights: CapClass::SENTINEL_CORE }),
        }]);
        let pm = st.coord.runtime().proc_mem(M6_T1_PID_A, Epoch::INITIAL).unwrap();
        write_virt_bytes(&mut mapper, &pm.space.root, SCRATCH_VA + 768, &prod_trace_wire[..prod_trace_len]).unwrap();
        (ha, hb, ht, htiny)
    };

    m6_t1_verify_policy_and_rollbacks(phys_alloc, &mut mapper, alpha_dom, dom_tiny_h, SCRATCH_VA);

    let used_a_pre_mint = KERNEL_STATE.lock().coord.domains().get(alpha_dom).unwrap().used_memory_frames;
    for (target_pid, scope, exclude_owner) in [
        (M6_T1_PID_A, TraceScope::Domain(M6_T1_DOM_A), false),
        (M6_T1_PID_B, TraceScope::Domain(M6_T1_DOM_B), false),
        (pid(43), TraceScope::System, true),
    ] {
        let mut cmd = RebindCapabilitiesCmd::new(target_pid, Epoch::INITIAL);
        cmd.push_mutation(SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintTraceSession { scope, rights: TraceClass::ALL, ring_pages_per_cpu: 16, exclude_owner_domain: exclude_owner }),
        }).unwrap();
        assert_eq!(m6_dispatch_rebind(&mut mapper, pid(40), 2, SCRATCH_VA, &cmd), SyscallStatus::Ok);
    }
    assert_eq!(htrace::active_session_count(), 3);
    assert_eq!(KERNEL_STATE.lock().coord.domains().get(alpha_dom).unwrap().used_memory_frames, used_a_pre_mint + u32::try_from(16 * online).unwrap());

    m6_t1_verify_exclude_and_smp_overflow(&mut mapper, online, (SCRATCH_VA + 512, SCRATCH_VA + 640, SCRATCH_VA + 768, DRAIN_VA), &prod_trace_wire[..prod_trace_len]);
    m6_t1_verify_watermark_and_run_smp(alpha_dom, trace_dom);
    assert_eq!(htrace::active_session_count(), 1);
    {
        let mut st = KERNEL_STATE.lock();
        let _ = destroy_global_proc(&mut st, M6_T1_PID_B, Epoch::INITIAL, &mut mapper, phys_alloc);
        assert_eq!(st.coord.domains().get(beta_dom).unwrap().used_memory_frames, 0);
    }
    assert_eq!((htrace::active_session_count(), htrace::enabled_mask()), (0, ProbeProvider::NONE));

    drop(asm_prod);
    drop(asm_cons);
    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (online={} CPUs, 0 wrap oracle, exact dom_b missed={}, exclude_owner_domain=1, watermark EndpointWait woken, 0 leaks)", online, (M6_T1_OVERFLOW_PER_CORE - 1024) * online);
}

fn m6_t2_build_asms(
    asm_s1: &mut R3Asm,
    asm_s2: &mut R3Asm,
    asm_stackless: &mut R3Asm,
    buf_va: u64,
    trace_len: usize,
) {
    let (tx_va, rx_va, meta_va, trace_va) = (buf_va, buf_va + 64, buf_va + 128, buf_va + 256);
    asm_s1.reset();
    asm_s1.emit_syscall_expect_ok(OpSelector::Trace as u64, [trace_va, trace_len as u64, 0, 0, 0, 0]);
    asm_s1.emit_syscall_expect_ok(OpSelector::Yield as u64, [0; 6]);
    asm_s1.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointWait as u64, args: [1u64 << 1, 2_000_000_000, 0, 0, 0, 0], expect_rax: 1u64 << 1, expect_rdx: SyscallStatus::Ok as u64 });
    asm_s1.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointRecv as u64, args: [1, rx_va, 64, RecvMode::NonBlocking as u64, meta_va, 0], expect_rax: 16, expect_rdx: SyscallStatus::Ok as u64 });
    asm_s1.emit_syscall_expect_ok(OpSelector::ProcessExit as u64, [0; 6]);
    asm_s1.emit_ud2();

    asm_s2.reset();
    for _ in 0..4 {
        asm_s2.emit_syscall_expect_ok(OpSelector::Yield as u64, [0; 6]);
    }
    asm_s2.emit_syscall_expect(SyscallExpect { sel: OpSelector::EndpointSend as u64, args: [1, tx_va, 16, 0x1234, 0, 0], expect_rax: 16, expect_rdx: SyscallStatus::Ok as u64 });
    asm_s2.emit_syscall_expect_ok(OpSelector::ProcessExit as u64, [0; 6]);
    asm_s2.emit_ud2();

    asm_stackless.reset();
    asm_stackless.emit(&[0x85, 0xD2]);
    let jne_exit_pos = asm_stackless.len;
    asm_stackless.emit(&[0x75, 0x00]);
    asm_stackless.emit_syscall_expect_ok(OpSelector::PollPark as u64, [1, POLL_PARK_SELF_WAKE_MASK, 0, 0, 0, 0]);
    asm_stackless.emit_ud2();
    let sl_exit_label = asm_stackless.len;
    asm_stackless.buf[jne_exit_pos + 1] = u8::try_from(sl_exit_label - (jne_exit_pos + 2)).unwrap();
    asm_stackless.emit_syscall_expect_ok(OpSelector::ProcessExit as u64, [0; 6]);
    asm_stackless.emit_ud2();
}

fn m6_t2_setup_actors(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    asms: (&[u8], &[u8], &[u8]),
    obs_pages: &[u64; 5],
    trace_slice: &[u8],
) {
    let e1 = Epoch::INITIAL;
    let nop_img: [u8; 4] = [0x90, 0x90, 0x0F, 0x0B];
    let mut st = KERNEL_STATE.lock();
    let h_obs = st.coord.create_root_domain(dom(610), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let h_act = st.coord.create_child_domain(h_obs, dom(611), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    for (e, dh) in [(ep(610), h_obs), (ep(611), h_act), (ep(612), h_act), (ep(613), h_act)] {
        st.coord.create_endpoint(e, dh, e1).unwrap();
    }
    for (p, d, e, img, pages) in [
        (pid(44), dom(610), ep(610), nop_img.as_slice(), &obs_pages[..]),
        (pid(45), dom(611), ep(611), nop_img.as_slice(), &obs_pages[..]),
        (pid(46), dom(611), ep(612), asms.0, &obs_pages[..1]),
        (pid(47), dom(611), ep(612), asms.1, &obs_pages[..1]),
    ] {
        let _ = spawn_coord_worker(&mut st.coord, mapper, phys_alloc, manifest, &WorkerSpec {
            pid: p, epoch: e1, domain: d, ep: e, priority: Priority::DEFAULT, image: img, rw_pages: pages, create_ep: false,
        });
    }
    let _ = spawn_m3_stackless_actor(
        &mut st, mapper, phys_alloc, manifest,
        (pid(48), e1, dom(611), ep(613), DEFAULT_BUDGET, DEFAULT_SYNTH_VA_BASE as u64), asms.2, None,
    );
    rebind_slots_checked(&mut st.coord, None, pid(44), e1, h_obs, h_obs, &[SlotMutation {
        target_slot: CapSlot(2),
        op: SlotOp::Replace(CapGrantSpec::MintTraceSession { scope: TraceScope::System, rights: TraceClass::ALL, ring_pages_per_cpu: 16, exclude_owner_domain: true }),
    }]);
    rebind_slots_checked(&mut st.coord, None, pid(45), e1, h_act, h_obs, &[
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: dom(611), rights: CapClass::SENTINEL_CORE }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintTraceSession { scope: TraceScope::System, rights: TraceClass::ALL, ring_pages_per_cpu: 16, exclude_owner_domain: false }) },
    ]);
    let pm1 = st.coord.runtime().proc_mem(pid(46), e1).unwrap();
    write_virt_bytes(mapper, &pm1.space.root, obs_pages[0] + 256, trace_slice).unwrap();
    let pm2 = st.coord.runtime().proc_mem(pid(47), e1).unwrap();
    write_virt_bytes(mapper, &pm2.space.root, obs_pages[0], b"M6-PAIRED-SYSCAL").unwrap();
}

fn m6_t2_verify_events(events: &[halos_trace::ProbeEvent]) -> usize {
    use halos_trace::{ProbeEvent, probe_id};
    let mut open_entry: [Option<ProbeEvent>; crate::arch::acpi::MAX_CPUS] = [None; crate::arch::acpi::MAX_CPUS];
    let mut paired_count = 0usize;
    let mut flags = 0u16;
    for ev in events {
        let c = ev.cpu_id as usize;
        assert!(c < crate::arch::acpi::MAX_CPUS);
        match ev.probe_id {
            probe_id::SYSCALL_ENTRY => {
                assert!(open_entry[c].is_none(), "Nested/unpaired syscall:entry on cpu {c}");
                open_entry[c] = Some(*ev);
            }
            probe_id::SYSCALL_EXIT => {
                let entry = open_entry[c].take().expect("Orphan syscall:exit without matching syscall:entry");
                assert_eq!((entry.pid, entry.cpu_id, entry.arg0), (ev.pid, ev.cpu_id, ev.arg0));
                assert!(ev.timestamp_tsc >= entry.timestamp_tsc);
                assert_eq!(ev.arg2, ev.timestamp_tsc.wrapping_sub(entry.timestamp_tsc));
                paired_count += 1;
                match OpSelector::from_u64(entry.arg0) {
                    Some(OpSelector::Trace) => flags |= 1 << 0,
                    Some(OpSelector::Yield) => flags |= 1 << 1,
                    Some(OpSelector::EndpointWait) => flags |= 1 << 2,
                    Some(OpSelector::EndpointRecv) => flags |= 1 << 3,
                    Some(OpSelector::EndpointSend) => flags |= 1 << 4,
                    Some(OpSelector::PollPark) => flags |= 1 << 5,
                    Some(OpSelector::ProcessExit) => flags |= 1 << 6,
                    Some(OpSelector::RebindCapabilities) => flags |= 1 << 7,
                    Some(OpSelector::CapInvoke) if entry.arg2 == cap_invoke::TRACE_SESSION_CONFIGURE => flags |= 1 << 8,
                    Some(OpSelector::CapInvoke) if entry.arg2 == cap_invoke::TRACE_SESSION_DRAIN => flags |= 1 << 9,
                    _ => {}
                }
            }
            probe_id::IPC_RECV if (ev.pid, ev.arg0, ev.arg1, ev.arg2, ev.arg3) == (pid(46).get(), 1, 16, pid(47).get(), dom(611).get()) => flags |= 1 << 10,
            probe_id::IPC_WAIT if (ev.pid, ev.arg0) == (pid(46).get(), 1u64 << 1) => flags |= 1 << 11,
            probe_id::SCHED_POLL_PARK if (ev.pid, ev.arg0, ev.arg1, ev.arg2) == (pid(48).get(), Epoch::INITIAL.get(), 1, POLL_PARK_SELF_WAKE_MASK) => flags |= 1 << 12,
            probe_id::CAP_SLOT_MUTATE if (ev.arg0, ev.arg2) == (pid(46).get(), 1) => flags |= 1 << 13,
            _ => {}
        }
    }
    assert!(open_entry.iter().all(Option::is_none), "Unpaired trailing syscall:entry");
    assert_eq!(flags, (1u16 << 14) - 1, "missing paired syscall or SDT probe bit in mask {flags:#06x}");
    paired_count
}

#[test_case]
fn x86_v06_m6_htrace_paired_syscall_entry_exit_and_sdt_probes() {
    use crate::kernel::htrace;
    use halos_trace::{PROBE_EVENT_WIRE_SIZE, ProbeEvent, ProbeProvider};
    static M6_T2_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M6_T2_ASM_S1: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static M6_T2_ASM_S2: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static M6_T2_ASM_SL: Mutex<R3Asm> = Mutex::new(R3Asm::new());
    static M6_T2_EVENTS: Mutex<[ProbeEvent; 512]> = Mutex::new([const {
        ProbeEvent { timestamp_tsc: 0, pid: 0, domain: 0, probe_id: 0, provider: 0, cpu_id: 0, flags: 0, arg0: 0, arg1: 0, arg2: 0, arg3: 0 }
    }; 512]);
    const BUF_VA: u64 = 0x0052_0000;
    const DRAIN_VA: u64 = 0x0053_0000;

    serial_print!("x86_v06_m6_htrace_paired_syscall_entry_exit_and_sdt_probes... ");
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let mut manifest = M6_T2_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let e1 = Epoch::INITIAL;

    let mut obs_pages = [0u64; 5];
    obs_pages[0] = BUF_VA;
    for (i, slot) in obs_pages[1..].iter_mut().enumerate() {
        *slot = DRAIN_VA + (i as u64) * (FRAME_SIZE as u64);
    }
    let mut trace_wire = [0u8; 64];
    let trace_len = TraceRecord::new(0x6201, TraceLevel::Info, 0, &[1, 2, 3, 4]).encode_to_slice(&mut trace_wire).unwrap();

    let mut asm_s1 = M6_T2_ASM_S1.lock();
    let mut asm_s2 = M6_T2_ASM_S2.lock();
    let mut asm_stackless = M6_T2_ASM_SL.lock();
    m6_t2_build_asms(&mut asm_s1, &mut asm_s2, &mut asm_stackless, BUF_VA, trace_len);
    m6_t2_setup_actors(phys_alloc, &mut mapper, &mut manifest, (asm_s1.as_slice(), asm_s2.as_slice(), asm_stackless.as_slice()), &obs_pages, &trace_wire[..trace_len]);

    let want_mask = ProbeProvider::SYSCALL.union(ProbeProvider::IPC).union(ProbeProvider::SCHED).union(ProbeProvider::CAP);
    let mut f_cfg = make_frame(OpSelector::CapInvoke, [2, cap_invoke::TRACE_SESSION_CONFIGURE, u64::from(want_mask.bits()), 0, 0, 0]);
    test_dispatch_syscall(pid(44), e1, &mut f_cfg);
    assert_eq!(f_cfg.ret_status, SyscallStatus::Ok as u64);

    let mut rcmd = RebindCapabilitiesCmd::new(pid(46), e1);
    rcmd.push_mutation(SlotMutation { target_slot: CapSlot(5), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(612), rights: EpRights::Recv }) }).unwrap();
    assert_eq!(m6_dispatch_rebind(&mut mapper, pid(45), 2, BUF_VA + 512, &rcmd), SyscallStatus::Ok);

    let mut f_q = make_frame(OpSelector::CapInvoke, [3, cap_invoke::TRACE_SESSION_CONFIGURE, cap_invoke::TRACE_CONFIGURE_QUERY, 0, 0, 0]);
    test_dispatch_syscall(pid(45), e1, &mut f_q);
    assert_eq!(f_q.ret_status, SyscallStatus::Ok as u64);
    let mut f_d = make_frame(OpSelector::CapInvoke, [3, cap_invoke::TRACE_SESSION_DRAIN, DRAIN_VA, (16 * PROBE_EVENT_WIRE_SIZE) as u64, 16, 0]);
    test_dispatch_syscall(pid(45), e1, &mut f_d);
    assert_eq!(f_d.ret_status, SyscallStatus::Ok as u64);

    {
        let mut st = KERNEL_STATE.lock();
        st.coord.runtime_mut().suspend_process(pid(44), e1).unwrap();
        st.coord.runtime_mut().suspend_process(pid(45), e1).unwrap();
        for p in [pid(46), pid(47), pid(48)] {
            let _ = enqueue_runnable_under_lock(&mut st, p.slot_index(), e1, Priority::DEFAULT);
        }
    }
    let stats = run_smp_scheduler(SmpRunConfig {
        timer_quantum: crate::kernel::DEFAULT_SMP_TIMER_QUANTUM, stop_on_fault: true,
        max_preempt_ticks: 0, stop_when_idle: true, single_core_only: false,
    });
    assert_eq!(stats.faults_handled, 0, "M6 paired-syscall Ring-3 actors must complete with 0 faults (last_fault={:?})", stats.last_fault);
    {
        let st = KERNEL_STATE.lock();
        for p in [pid(46), pid(47), pid(48)] {
            assert_eq!(st.coord.runtime().processes().get(p).unwrap().summary_state(), ProcessState::Exited);
        }
    }

    let mut events = M6_T2_EVENTS.lock();
    let mut ev_len = 0usize;
    loop {
        let mut f_dr = make_frame(OpSelector::CapInvoke, [2, cap_invoke::TRACE_SESSION_DRAIN, DRAIN_VA, (64 * PROBE_EVENT_WIRE_SIZE) as u64, 64, 0]);
        test_dispatch_syscall(pid(44), e1, &mut f_dr);
        assert_eq!(f_dr.ret_status, SyscallStatus::Ok as u64);
        let (cnt, missed) = cap_invoke::unpack_trace_drain_rax(f_dr.ret_val);
        assert_eq!(missed, 0);
        if cnt == 0 { break; }
        let st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(pid(44), e1).unwrap();
        for i in 0..(cnt as usize) {
            let mut raw = [0u8; PROBE_EVENT_WIRE_SIZE];
            read_virt_bytes(&mapper, &pm.space.root, DRAIN_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut raw).unwrap();
            events[ev_len] = ProbeEvent::decode_bytes(&raw).unwrap();
            ev_len += 1;
        }
    }
    let paired_count = m6_t2_verify_events(&events[..ev_len]);

    drop(events);
    drop(asm_stackless);
    drop(asm_s2);
    drop(asm_s1);
    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!((htrace::active_session_count(), phys_alloc.free_frame_count()), (0, free_before));
    serial_println!("[ok] ({} paired entry/exit across all dispositions + ipc:recv/wait + sched:poll_park + cap:slot_mutate + 0 leaks)", paired_count);
}

fn m6_t3_call_verify(
    caller_pid: ProcessId,
    ep_slot: u64,
    sender: (u64, u64),
    r8: u64,
    vol_raw: u64,
) -> (u64, SyscallStatus) {
    let mut f = make_frame(OpSelector::CapInvoke, [ep_slot, cap_invoke::VFS_VERIFY_CLIENT_MOUNT, sender.0, sender.1, r8, vol_raw]);
    test_dispatch_syscall(caller_pid, Epoch::INITIAL, &mut f);
    (f.ret_val, SyscallStatus::from_u64(f.ret_status).unwrap())
}

fn m6_t3_transfer_mount(
    mapper: &mut X86PageMapper,
    from_pid: ProcessId,
    to_pid: ProcessId,
    rights: halos_abi::MountRights,
    buf_va: u64,
) -> SyscallStatus {
    let e1 = Epoch::INITIAL;
    let (xfer_va, msg_va, meta_va) = (buf_va + 512, buf_va + 640, buf_va + 768);
    let xfer = CapTransfer {
        src_slot: CapSlot(3), mode: CapTransferMode::Copy { dst_slot: CapSlot(3) },
        attenuate_rights: RightsAttenuation::VfsMount(rights),
    };
    let mut xwire = [0u8; CAP_TRANSFER_WIRE_SIZE];
    assert_eq!(xfer.encode_to_slice(&mut xwire).unwrap(), CAP_TRANSFER_WIRE_SIZE);
    {
        let mut st = KERNEL_STATE.lock();
        let pm = st.coord.runtime().proc_mem(from_pid, e1).unwrap();
        write_virt_bytes(mapper, &pm.space.root, xfer_va, &xwire).unwrap();
        write_virt_bytes(mapper, &pm.space.root, msg_va, b"mnt").unwrap();
        assert!(st.coord.dispatch_slot_on_core(from_pid.slot_index(), e1, 0, 0).is_some());
    }
    let mut f_send = make_frame(OpSelector::EndpointSend, [1, msg_va, 3, 0x7100, xfer_va, 0]);
    test_dispatch_syscall(from_pid, e1, &mut f_send);
    let _yielded = KERNEL_STATE.lock().coord.runtime_mut().yield_running_smp(from_pid, e1);
    let send_st = SyscallStatus::from_u64(f_send.ret_status).unwrap();
    if send_st != SyscallStatus::Ok {
        return send_st;
    }
    assert!(KERNEL_STATE.lock().coord.dispatch_slot_on_core(to_pid.slot_index(), e1, 0, 0).is_some());
    let mut f_recv = make_frame(OpSelector::EndpointRecv, [1, msg_va, 16, RecvMode::NonBlocking as u64, meta_va, 0]);
    test_dispatch_syscall(to_pid, e1, &mut f_recv);
    let _yielded = KERNEL_STATE.lock().coord.runtime_mut().yield_running_smp(to_pid, e1);
    SyscallStatus::from_u64(f_recv.ret_status).unwrap()
}

fn m6_t3_setup_world(
    phys_alloc: &'static FrameAllocator,
    mapper: &mut X86PageMapper,
    manifest: &mut ManifestBuf,
    buf_va: u64,
    vol_other: halos_abi::VolumeId,
    vol_epoch: Epoch,
) {
    use halos_abi::MountRights;
    let e1 = Epoch::INITIAL;
    let nop_img: [u8; 4] = [0x90, 0x90, 0x0F, 0x0B];
    let mut st = KERNEL_STATE.lock();
    let h_core = st.coord.create_root_domain(dom(620), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let mut vfs_pol = DomainPolicy::SENTINEL_CORE_ROOT;
    vfs_pol.allow_vfs_mount = true;
    let mut no_vfs_pol = DomainPolicy::SENTINEL_CORE_ROOT;
    no_vfs_pol.allow_vfs_mount = false;
    let h_vfs = st.coord.create_child_domain(h_core, dom(621), vfs_pol).unwrap();
    let h_cli = st.coord.create_child_domain(h_core, dom(622), vfs_pol).unwrap();
    let h_novfs = st.coord.create_child_domain(h_core, dom(623), no_vfs_pol).unwrap();
    let h_peer = st.coord.create_child_domain(h_core, dom(624), vfs_pol).unwrap();
    let h_ephem = st.coord.create_child_domain(h_core, dom(625), vfs_pol).unwrap();

    st.coord.create_endpoint(ep(620), h_core, e1).unwrap();
    st.coord.create_bridged_endpoint(ep(621), h_vfs, h_cli, e1).unwrap();
    st.coord.create_endpoint(ep(622), h_novfs, e1).unwrap();
    st.coord.create_endpoint(ep(623), h_cli, e1).unwrap();
    st.coord.create_bridged_endpoint(ep(624), h_peer, h_vfs, e1).unwrap();
    st.coord.create_endpoint(ep(625), h_vfs, e1).unwrap();

    for (p, d, e) in [
        (pid(50), dom(620), ep(620)), (pid(51), dom(621), ep(621)), (pid(52), dom(623), ep(622)),
        (pid(53), dom(622), ep(623)), (pid(54), dom(622), ep(623)), (pid(55), dom(622), ep(623)),
        (pid(57), dom(622), ep(623)),
    ] {
        let _ = spawn_coord_worker(&mut st.coord, mapper, phys_alloc, manifest, &WorkerSpec {
            pid: p, epoch: e1, domain: d, ep: e, priority: Priority::DEFAULT, image: &nop_img, rw_pages: &[buf_va], create_ep: false,
        });
    }
    st.coord.create_process_shell(
        CreateProcessShellSpec { pid: pid(56), epoch: e1, domain: h_cli, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
        |_, _| Err(CapError::InvalidGrantSpec), mapper, phys_alloc,
    ).unwrap();
    rebind_slots_checked(&mut st.coord, None, pid(50), e1, h_core, h_core, &[
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: dom(620), rights: CapClass::SENTINEL_CORE }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: dom(620), rights: CapClass::PROC_LIFECYCLE }) },
    ]);
    rebind_slots_checked(&mut st.coord, None, pid(51), e1, h_vfs, h_core, &[
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(621), rights: EpRights::Send }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(624), rights: EpRights::Recv }) },
        SlotMutation { target_slot: CapSlot(4), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep(625), rights: EpRights::Recv }) },
        SlotMutation { target_slot: CapSlot(5), op: SlotOp::Replace(CapGrantSpec::MintSupervisor { target_domain: dom(621), rights: CapClass::OBSERVE }) },
    ]);
    let _ = close_ep_sync_count(&mut st.coord, ep(625), mapper, phys_alloc).unwrap();
    rebind_slots_checked(&mut st.coord, None, pid(57), e1, h_cli, h_ephem, &[SlotMutation {
        target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintVfsMount { volume_id: vol_other, volume_epoch: vol_epoch, rights: MountRights::ReadOnly }),
    }]);
    let _ = st.coord.revoke_domain_subtree(h_ephem, mapper, phys_alloc).unwrap();
}

fn m6_t3_verify_negative_matrix(
    vol_high: halos_abi::VolumeId,
    vol_same_low32: halos_abi::VolumeId,
    vol_other: halos_abi::VolumeId,
) {
    use halos_abi::MountRights;
    let (pid_vfs, pid_no_vfs, pid_a, pid_shell, pid_rev) = (pid(51), pid(52), pid(53), pid(56), pid(57));
    let e1 = Epoch::INITIAL.get();
    let r8_ro = cap_invoke::pack_vfs_verify_r8(CapSlot(3), MountRights::ReadOnly);
    let cases = [
        (pid_vfs, 1u64, pid(59).get(), e1, r8_ro, vol_high.get(), SyscallStatus::NotFound),
        (pid_vfs, 1, pid_a.get(), 999, r8_ro, vol_high.get(), SyscallStatus::StaleEpoch),
        (pid_vfs, 1, pid_shell.get(), e1, r8_ro, vol_high.get(), SyscallStatus::InvalidState),
        (pid_vfs, 1, pid_a.get(), e1, r8_ro, vol_other.get(), SyscallStatus::InvalidCapability),
        (pid_vfs, 1, pid_a.get(), e1, r8_ro, vol_same_low32.get(), SyscallStatus::InvalidCapability),
        (pid_vfs, 1, pid_a.get(), e1, cap_invoke::pack_vfs_verify_r8(CapSlot(0), MountRights::ReadOnly), vol_high.get(), SyscallStatus::InvalidCapability),
        (pid_vfs, 1, pid_a.get(), e1, cap_invoke::pack_vfs_verify_r8(CapSlot(64), MountRights::ReadOnly), vol_high.get(), SyscallStatus::InvalidCapability),
        (pid_vfs, 1, pid_a.get(), e1, cap_invoke::pack_vfs_verify_r8(CapSlot(9), MountRights::ReadOnly), vol_high.get(), SyscallStatus::InvalidCapability),
        (pid_vfs, 1, pid_a.get(), e1, cap_invoke::pack_vfs_verify_r8(CapSlot(1), MountRights::ReadOnly), vol_high.get(), SyscallStatus::InvalidCapability),
        (pid_vfs, 1, 0, e1, r8_ro, vol_high.get(), SyscallStatus::InvalidArgument),
        (pid_vfs, 1, pid_a.get(), 0, r8_ro, vol_high.get(), SyscallStatus::InvalidArgument),
        (pid_vfs, 1, pid_a.get(), e1, r8_ro | (1u64 << 40), vol_high.get(), SyscallStatus::InvalidArgument),
        (pid_vfs, 1, pid_a.get(), e1, (3u64 << 32) | 3, vol_high.get(), SyscallStatus::InvalidArgument),
        (pid_vfs, 1, pid_a.get(), e1, r8_ro, 0, SyscallStatus::InvalidArgument),
        (pid_no_vfs, 1, pid_a.get(), e1, r8_ro, vol_high.get(), SyscallStatus::PermissionDenied),
        (pid_vfs, 2, pid_a.get(), e1, r8_ro, vol_high.get(), SyscallStatus::PermissionDenied),
        (pid_vfs, 3, pid_a.get(), e1, r8_ro, vol_high.get(), SyscallStatus::PermissionDenied),
        (pid_vfs, 4, pid_a.get(), e1, r8_ro, vol_high.get(), SyscallStatus::NotFound),
        (pid_vfs, 5, pid_a.get(), e1, r8_ro, vol_high.get(), SyscallStatus::InvalidCapability),
        (pid_vfs, 1, pid_rev.get(), e1, r8_ro, vol_other.get(), SyscallStatus::StaleEpoch),
    ];
    for (caller, slot, sp, se, r8, vol, expected) in cases {
        assert_eq!(m6_t3_call_verify(caller, slot, (sp, se), r8, vol), (0, expected));
    }
}

#[test_case]
fn x86_v06_m6_vfs_mount_cap_and_verify_client_mount_matrix() {
    use halos_abi::{MountRights, VolumeId};
    static M6_T3_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    const BUF_VA: u64 = 0x0054_0000;

    serial_print!("x86_v06_m6_vfs_mount_cap_and_verify_client_mount_matrix... ");
    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    reset_kernel_state_for_test(phys_alloc);
    let free_before = phys_alloc.free_frame_count();
    let mut manifest = M6_T3_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    let vol_high = VolumeId::new(0x0000_0005_DEAD_BEEF).unwrap();
    let vol_same_low32 = VolumeId::new(0x0000_0009_DEAD_BEEF).unwrap();
    let vol_other = VolumeId::new(0x0000_0006_CAFE_BABE).unwrap();
    let vol_epoch = Epoch::new(77).unwrap();
    let (pid_core, pid_vfs, pid_no_vfs, pid_a, pid_b, pid_c) = (pid(50), pid(51), pid(52), pid(53), pid(54), pid(55));
    let e1 = Epoch::INITIAL;

    m6_t3_setup_world(phys_alloc, &mut mapper, &mut manifest, BUF_VA, vol_other, vol_epoch);

    let mut cmd_no_vfs = RebindCapabilitiesCmd::new(pid_no_vfs, e1);
    cmd_no_vfs.push_mutation(SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintVfsMount { volume_id: vol_high, volume_epoch: vol_epoch, rights: MountRights::ReadOnly }) }).unwrap();
    assert_eq!(m6_dispatch_rebind(&mut mapper, pid_core, 2, BUF_VA, &cmd_no_vfs), SyscallStatus::PermissionDenied);

    let mut cmd_a = RebindCapabilitiesCmd::new(pid_a, e1);
    cmd_a.push_mutation(SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintVfsMount { volume_id: vol_high, volume_epoch: vol_epoch, rights: MountRights::SnapshotAdmin }) }).unwrap();
    assert_eq!(m6_dispatch_rebind(&mut mapper, pid_core, 3, BUF_VA, &cmd_a), SyscallStatus::PermissionDenied);
    assert_eq!(m6_dispatch_rebind(&mut mapper, pid_core, 2, BUF_VA, &cmd_a), SyscallStatus::Ok);

    let mount_handle = {
        let st = KERNEL_STATE.lock();
        assert_eq!(st.coord.vfs_mounts().active_count(), 2);
        let entry = st.coord.runtime().cspace(pid_a, e1).unwrap().get_live(st.coord.domains(), CapSlot(3)).unwrap();
        let KernelCap::VfsMount { mount } = &entry.cap else { panic!("expected VfsMount"); };
        assert_eq!(st.coord.vfs_mounts().refcount_of(mount.handle()), 1);
        mount.handle()
    };

    assert_eq!(m6_t3_transfer_mount(&mut mapper, pid_a, pid_b, MountRights::ReadWrite, BUF_VA), SyscallStatus::Ok);
    assert_eq!(KERNEL_STATE.lock().coord.vfs_mounts().refcount_of(mount_handle), 2);
    assert_eq!(m6_t3_transfer_mount(&mut mapper, pid_b, pid_c, MountRights::SnapshotAdmin, BUF_VA), SyscallStatus::PermissionDenied);
    assert_eq!(m6_t3_transfer_mount(&mut mapper, pid_b, pid_c, MountRights::ReadOnly, BUF_VA), SyscallStatus::Ok);
    assert_eq!(KERNEL_STATE.lock().coord.vfs_mounts().refcount_of(mount_handle), 3);

    let (r8_ro, r8_read_write, r8_sa) = (
        cap_invoke::pack_vfs_verify_r8(CapSlot(3), MountRights::ReadOnly),
        cap_invoke::pack_vfs_verify_r8(CapSlot(3), MountRights::ReadWrite),
        cap_invoke::pack_vfs_verify_r8(CapSlot(3), MountRights::SnapshotAdmin),
    );
    for (p, r8, expected) in [
        (pid_a, r8_ro, (vol_epoch.get(), SyscallStatus::Ok)),
        (pid_a, r8_read_write, (vol_epoch.get(), SyscallStatus::Ok)),
        (pid_a, r8_sa, (vol_epoch.get(), SyscallStatus::Ok)),
        (pid_b, r8_ro, (vol_epoch.get(), SyscallStatus::Ok)),
        (pid_b, r8_read_write, (vol_epoch.get(), SyscallStatus::Ok)),
        (pid_b, r8_sa, (0, SyscallStatus::PermissionDenied)),
        (pid_c, r8_ro, (vol_epoch.get(), SyscallStatus::Ok)),
        (pid_c, r8_read_write, (0, SyscallStatus::PermissionDenied)),
        (pid_c, r8_sa, (0, SyscallStatus::PermissionDenied)),
    ] {
        assert_eq!(m6_t3_call_verify(pid_vfs, 1, (p.get(), e1.get()), r8, vol_high.get()), expected);
    }
    m6_t3_verify_negative_matrix(vol_high, vol_same_low32, vol_other);

    {
        let mut st = KERNEL_STATE.lock();
        let _fault = st.coord.report_fault(pid_c, e1, FaultKind::PageFault, CODE_VA, 1, (&mut mapper, phys_alloc)).unwrap();
        assert_eq!(st.coord.vfs_mounts().refcount_of(mount_handle), 2);
    }
    assert_eq!(m6_t3_call_verify(pid_vfs, 1, (pid_c.get(), e1.get()), r8_ro, vol_high.get()), (0, SyscallStatus::InvalidState));
    let mut f_exit = make_frame(OpSelector::ProcessExit, [0; 6]);
    test_dispatch_syscall(pid_b, e1, &mut f_exit);
    assert_eq!((f_exit.ret_status, KERNEL_STATE.lock().coord.vfs_mounts().refcount_of(mount_handle)), (SyscallStatus::Ok as u64, 1));
    assert_eq!(m6_t3_call_verify(pid_vfs, 1, (pid_b.get(), e1.get()), r8_ro, vol_high.get()), (0, SyscallStatus::InvalidState));
    assert_eq!(m6_t3_call_verify(pid_vfs, 1, (pid_a.get(), e1.get()), r8_sa, vol_high.get()), (vol_epoch.get(), SyscallStatus::Ok));

    let mut cmd_rev = RebindCapabilitiesCmd::new(pid_a, e1);
    cmd_rev.push_mutation(SlotMutation { target_slot: CapSlot(3), op: SlotOp::Revoke }).unwrap();
    assert_eq!(m6_dispatch_rebind(&mut mapper, pid_core, 2, BUF_VA, &cmd_rev), SyscallStatus::Ok);
    assert_eq!(m6_t3_call_verify(pid_vfs, 1, (pid_a.get(), e1.get()), r8_ro, vol_high.get()), (0, SyscallStatus::InvalidCapability));
    assert_eq!(KERNEL_STATE.lock().coord.vfs_mounts().refcount_of(mount_handle), 0);

    drop(manifest);
    reset_kernel_state_for_test(phys_alloc);
    assert_eq!((KERNEL_STATE.lock().coord.vfs_mounts().active_count(), phys_alloc.free_frame_count()), (0, free_before));
    serial_println!("[ok] (64-bit VolumeId>2^32, SnapshotAdmin->RW->RO attenuation + refcount 1->2->3->2->1->0, 14-case 0x25 fail-closed matrix, 0 leaks)");
}
