//! Ring-3 HALOS **Sentinel-Core** Reactive Supervisory Daemon (`SENTINEL-SPEC-v0_6_0.md §4`,
//! `BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §1.3`, `ARCH-QA-LOG QA-022, QA-024, QA-025`).
//!
//! Runs in Ring 3 inside its own isolated `CR3` and `DomainId(1)` (`SlotRole::SupervisorCore`)
//! with **ZERO ELF parsing** (no `halos-berth`), **ZERO Rune VM execution** (no `halos-rune-vm`),
//! **ZERO boot-module filename sniffing**, **ZERO hardcoded worker PIDs**, and **ZERO
//! `syscall_yield` busy-spin loops**:
//! - Instantiates live [`halos_sentinel_core::CoreController`] in `.bss` (`ClaimOnceStatic`).
//! - Decodes declarative `SystemBootManifest` (`*b"HTOPOMAN"`) from `CapSlot(3)`.
//! - Persists every topology transition across double-buffered BLAKE3-verified
//!   `TopologyStateRegion` (`TOPOLOGY_REGION_VA`) via `OpSelector::CommitTopologyRegion (0x109)`.
//! - Recovers transparently across live `CoreRecovery` (`recovery_count > 0`) by popping
//!   `KernelEvent::SentinelFault` first, hydrating the active bank, reconciling live typed
//!   `QueryProcessTable` snapshots, rebinding `sentinel-logic` in-place, and draining all
//!   preserved worker `KernelEvent`s with zero dropped faults.
//! - Parks cleanly in `OpSelector::EndpointWait (0x06)` watching `Authority(OBSERVE)` +
//!   `CORE_ENTRY_EP` + optional manifest-declared control endpoint.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

#[cfg(feature = "fault-injection")]
use halos_abi::CORE_FAULT_TRIGGER_TAG;
use halos_abi::privileged::{
    BERTH_PARSE_REQ_WIRE_SIZE, BerthEvent, BerthParseReq, ConstructAddressSpaceCmd,
    CreateProcessCmd, DecodedBerthEvent, ExecFlavour, ManageDomainCmd, ManageDomainOp,
    ManifestBuf, ProgramAbi, RebindCapabilitiesCmd, RehydrationSliceRef,
};
use halos_abi::syscall::{PROCESS_SNAPSHOT_WIRE_SIZE, ProcessSnapshotRecord, cap_invoke};
use halos_abi::{
    BootGrantKind, CAPTURED_FRAME_HEADER_SIZE, CAPTURED_FRAME_MAGIC, CAPTURED_FRAME_MAX_WIRE_SIZE,
    CAPTURED_FRAME_VERSION, CORE_CTRL_HOTSWAP_POLICY_TAG, CORE_CTRL_LOOKUP_SVC_TAG,
    CORE_CTRL_REBIND_TRACE_SESSION_TAG, CORE_CTRL_REHYDRATE_SVC_TAG, CORE_CTRL_REPLY_TAG,
    CORE_CTRL_REVOKE_VFS_MOUNT_TAG, CORE_CTRL_STATUS_TAG, CORE_CTRL_TRACE_CMD_TAG,
    CORE_CTRL_VFS_STATUS_TAG, CSpaceLayout,
    CSpaceSlotSpec, CapClass, CapGrantSpec, CapSlot, CapTransfer, CapTransferMode,
    CapturedFrameHeader, DeviceIsolationMode, DomainId, EdgeKind, EndpointId, EpRights, Epoch,
    ExpectedCapKind, HtraceSymbolRecord, KernelEvent, KernelRecoveryHeader, LOGIC_ACTION_REPLY_TAG,
    LOGIC_LOAD_REPLY_TAG, LOGIC_LOAD_UNIT_TAG, LOGIC_POLICY_EVENT_TAG, LifecycleState,
    LogicActionReply, LogicLoadReply, LogicLoadReq, LogicPolicyReq, MAX_BOOT_DEVICE_BINDINGS,
    MAX_BOOT_DOMAINS, MAX_BOOT_SERVICES, MAX_SLOT_MUTATIONS, ModuleId, OpSelector, PciBdf,
    PolicyEventKind, ProcessId, ProcessState, RecvMode, ResourceBudget, RightsAttenuation,
    SLOT_FLAG_OPTIONAL, SlotMutation, SlotOp, StorageError, SyscallStatus, SystemBootManifest,
    TOPOLOGY_BANK_BYTES, TOPOLOGY_RECOVERY_HEADER_SIZE, TOPOLOGY_REGION_VA, TRACE_CTRL_REPLY_TAG,
    TRACE_CTRL_REPLY_WIRE_SIZE, TRACE_CTRL_TAG, TRACE_RING_DEFAULT_PAGES_PER_CPU, TopologyBankId,
    TraceClass, TraceCtrlCmd, TraceCtrlReply, TraceLevel, TraceRecord, TraceScope,
    VFS_ADMIN_REPLY_TAG, VFS_ADMIN_TAG, VfsAdminCmd, VfsAdminReply, WireCodec, ct_eq_32,
};
use halos_hash::Hasher;
use halos_rt::{
    CSpaceSchemaNote, ClaimOnceStatic, EndpointRecvRole, EndpointSendRecvRole, EndpointSendRole,
    IMAGE_READ_CHUNK_BYTES, ImageReadRole, SupervisorCoreRole, TYPED_SLOT_HEAP, TraceSessionRole,
    TypedSlot, parse_stackful_auxv, read_image_cap, syscall_activate_process, syscall_cap_invoke,
    syscall_capture_frame, syscall_commit_topology_region, syscall_create_endpoint,
    syscall_destroy_process, syscall_endpoint_wait, syscall_find_pci_device, syscall_privileged,
    syscall_query_process_table, syscall_recv, syscall_send, syscall_trace,
    syscall_trace_configure,
};
use halos_sentinel_core::{
    AppliedAction, AppliedActionBatch, CoreController, CoreError, LogicRebindEndpoints,
    ReconcileReport,
};

const SLOT_CORE_AUTH: TypedSlot<SupervisorCoreRole> = TypedSlot::new(CapSlot(1));
const SLOT_CORE_ENTRY: TypedSlot<EndpointSendRecvRole> = TypedSlot::new(CapSlot(2));
const SLOT_CORE_IMG_SCRATCH: TypedSlot<ImageReadRole> = TypedSlot::new(CapSlot(3));
const SLOT_CORE_TRACE_SCRATCH: TypedSlot<TraceSessionRole> = TypedSlot::new(CapSlot(4));

const CORE_SEND_POOL_START: u32 = 5;
const CORE_SEND_POOL_END: u32 = 34;
const CORE_RECV_POOL_START: u32 = 34;
const CORE_RECV_POOL_END: u32 = 64;

const fn build_core_cspace_specs() -> [CSpaceSlotSpec; 64] {
    let mut specs = [CSpaceSlotSpec::SELF_HEAP; 64];
    specs[0] = TYPED_SLOT_HEAP.default_spec();
    specs[1] = SLOT_CORE_AUTH.spec(CapClass::SENTINEL_CORE.0, 0);
    specs[2] = SLOT_CORE_ENTRY.default_spec();
    specs[3] = SLOT_CORE_IMG_SCRATCH.spec(0, SLOT_FLAG_OPTIONAL);
    specs[4] = SLOT_CORE_TRACE_SCRATCH.spec(TraceClass::CONFIGURE.0, SLOT_FLAG_OPTIONAL);
    let mut i = CORE_SEND_POOL_START as usize;
    while i < CORE_SEND_POOL_END as usize {
        specs[i] =
            CSpaceSlotSpec::new(i as u8, ExpectedCapKind::EndpointSend, 0, SLOT_FLAG_OPTIONAL);
        i += 1;
    }
    while i < CORE_RECV_POOL_END as usize {
        specs[i] =
            CSpaceSlotSpec::new(i as u8, ExpectedCapKind::EndpointRecv, 0, SLOT_FLAG_OPTIONAL);
        i += 1;
    }
    specs
}

halos_rt::halos_note_stackful!(16);
#[used]
#[unsafe(link_section = ".note.halos")]
static __HALOS_CSPACE_SCHEMA_NOTE: CSpaceSchemaNote<64> =
    CSpaceSchemaNote::new(build_core_cspace_specs());
halos_rt::halos_entry_stackful!(sentinel_core_main);

const CORE_PID: ProcessId = match ProcessId::new(1) {
    Some(p) => p,
    None => unreachable!(),
};
const CORE_DOMAIN: DomainId = match DomainId::new(1) {
    Some(d) => d,
    None => unreachable!(),
};
const DEFAULT_MOD_ID: ModuleId = match ModuleId::new(1) {
    Some(m) => m,
    None => unreachable!(),
};

const BERTH_LEASE_SLOT: CapSlot = CapSlot(3);
const BERTH_PARSE_REQ_TAG: u32 = 0xB001;
const BERTH_PARSE_REPLY_TAG: u32 = 0xB002;
const LOGIC_EVAL_FUEL: u32 = 5_000;
const MAX_CONSECUTIVE_LOGIC_FAILS: u32 = 3;
const MAX_SNAPSHOTS: usize = 64;

// Structured Ring-3 SupervisorCore trace IDs.
const TRACE_CORE_SYSTEM_READY: u32 = 0x1000;
const TRACE_CORE_RECOVERED: u32 = 0x1002;
const TRACE_CORE_ABORT: u32 = 0x10EE;
#[cfg(feature = "fault-injection")]
const TRACE_CORE_FAULT_INJECT: u32 = 0x10FF;

// Alternate page-aligned ASLR synthesized bases (< USER_SPACE_VA_LIMIT).
const ASLR_SYNTH_BASES: [u64; 4] = [
    0x0000_0000_6000_0000,
    0x0000_0000_6400_0000,
    0x0000_0000_6800_0000,
    0x0000_0000_6C00_0000,
];

const EMPTY_MANIFEST: ManifestBuf =
    ManifestBuf::new(CORE_PID, Epoch::INITIAL, ProgramAbi::systemv_amd64(1), 0);
const EMPTY_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 65_536,
    stack_bytes: 65_536,
    max_regions: 12,
    poll_quota_tsc: 0,
};

// Static `.bss` state keeping Core's stack usage minimal (< 4 KiB peak).
static CORE_CTRL: ClaimOnceStatic<CoreController> =
    ClaimOnceStatic::new(CoreController::with_default_supervisor_policy());
static BOOT_MANIFEST: ClaimOnceStatic<SystemBootManifest> =
    ClaimOnceStatic::new(SystemBootManifest::empty(DEFAULT_MOD_ID, DEFAULT_MOD_ID));
static TOPOLOGY_WIRE_BUF: ClaimOnceStatic<[u8; 32_768]> = ClaimOnceStatic::new([0u8; 32_768]);
static WIRE_TX: ClaimOnceStatic<[u8; 8_192]> = ClaimOnceStatic::new([0u8; 8_192]);
static WIRE_RX: ClaimOnceStatic<[u8; 8_192]> = ClaimOnceStatic::new([0u8; 8_192]);
static MANIFEST_SCRATCH: ClaimOnceStatic<ManifestBuf> = ClaimOnceStatic::new(EMPTY_MANIFEST);
static CONSTRUCT_SCRATCH: ClaimOnceStatic<ConstructAddressSpaceCmd> = ClaimOnceStatic::new(
    ConstructAddressSpaceCmd::new(
        CORE_PID,
        Epoch::INITIAL,
        SLOT_CORE_IMG_SCRATCH.slot(),
        EMPTY_MANIFEST,
        EMPTY_BUDGET,
    ),
);
static APPLIED_BATCH: ClaimOnceStatic<AppliedActionBatch> =
    ClaimOnceStatic::new(AppliedActionBatch::empty());
static RECONCILE_REPORT: ClaimOnceStatic<ReconcileReport> =
    ClaimOnceStatic::new(ReconcileReport::empty());
static SNAP_WIRE: ClaimOnceStatic<[u8; MAX_SNAPSHOTS * PROCESS_SNAPSHOT_WIRE_SIZE]> =
    ClaimOnceStatic::new([0u8; MAX_SNAPSHOTS * PROCESS_SNAPSHOT_WIRE_SIZE]);
static CAPTURE_BUF: ClaimOnceStatic<[u8; CAPTURED_FRAME_MAX_WIRE_SIZE]> =
    ClaimOnceStatic::new([0u8; CAPTURED_FRAME_MAX_WIRE_SIZE]);
static CSPACE_CACHE: ClaimOnceStatic<[Option<CSpaceLayout>; MAX_BOOT_SERVICES]> =
    ClaimOnceStatic::new([None; MAX_BOOT_SERVICES]);
static ELF_DIGEST_CACHE: ClaimOnceStatic<[Option<[u8; 32]>; MAX_BOOT_SERVICES]> =
    ClaimOnceStatic::new([None; MAX_BOOT_SERVICES]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { asm!("ud2", options(noreturn)) }
}

#[inline(never)]
fn abort_step(step: u64, detail: u64) -> ! {
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_CORE_ABORT,
        TraceLevel::Error,
        0,
        &[step, detail, 0, 0],
    ));
    unsafe { asm!("ud2", options(noreturn)) }
}

fn read_recovery_header() -> KernelRecoveryHeader {
    let mut raw = [0u8; TOPOLOGY_RECOVERY_HEADER_SIZE];
    let src = core::ptr::with_exposed_provenance::<u8>(TOPOLOGY_REGION_VA);
    for (i, byte) in raw.iter_mut().enumerate() {
        // SAFETY: Ring 0 maps Page 0 of `TopologyStateRegion` (`Protection::ReadOnly`)
        // at `TOPOLOGY_REGION_VA` for the entire lifetime of `SupervisorCore`.
        *byte = unsafe { core::ptr::read_volatile(src.add(i)) };
    }
    KernelRecoveryHeader::from_le_bytes(&raw).unwrap_or_else(|| abort_step(1, 0))
}

fn read_bank_and_hydrate(
    ctrl: &mut CoreController,
    bank: TopologyBankId,
    expected_seq: u64,
) {
    let ptr = core::ptr::with_exposed_provenance::<u8>(bank.bank_va());
    // SAFETY: Ring 0 maps the 64 KiB bank at `bank.bank_va()` for `SupervisorCore`.
    // No mutable alias exists while `hydrate_from_bank` reads this slice.
    let slice = unsafe { core::slice::from_raw_parts(ptr, TOPOLOGY_BANK_BYTES) };
    if let Err(err) = ctrl.hydrate_from_bank(slice, bank, expected_seq) {
        abort_step(2, core_err_code(err));
    }
}

fn commit_topology(ctrl: &CoreController, core_epoch: Epoch) -> (TopologyBankId, u64) {
    let hdr = read_recovery_header();
    let (next_bank, next_seq) =
        CoreController::next_inactive_bank(&hdr).unwrap_or_else(|e| abort_step(3, core_err_code(e)));
    let ptr = core::ptr::with_exposed_provenance_mut::<[u8; TOPOLOGY_BANK_BYTES]>(
        next_bank.bank_va(),
    );
    {
        // SAFETY: `next_bank` is the inactive 64 KiB RW bank mapped at `next_bank.bank_va()`;
        // this exclusive borrow ends strictly before `syscall_commit_topology_region`.
        let bank_mut = unsafe { &mut *ptr };
        if let Err(err) = ctrl.serialize_to_bank(next_bank, next_seq, core_epoch, bank_mut) {
            abort_step(4, core_err_code(err));
        }
    }
    let committed = syscall_commit_topology_region(
        SLOT_CORE_AUTH.slot(),
        next_bank as u32,
        next_seq,
    )
    .unwrap_or_else(|st| abort_step(5, st as u64));
    (next_bank, committed)
}

const fn core_err_code(err: CoreError) -> u64 {
    match err {
        CoreError::Topology(_) => 1,
        CoreError::Validation(_) => 2,
        CoreError::StaleEpoch { .. } => 3,
        CoreError::ManifestIdentityMismatch { .. } => 4,
        CoreError::TooManyMutations { .. } => 5,
        CoreError::PidSpaceExhausted => 6,
        CoreError::LogicVmFailed(_) => 7,
        CoreError::ImmutableHeapSlot => 8,
        CoreError::InvalidActionBatch => 9,
        CoreError::InvalidTopologyBank => 10,
        CoreError::TopologyBankIntegrityMismatch => 11,
        CoreError::TopologyInvariantViolation(_) => 12,
        CoreError::InvalidRecoveryHeader => 13,
    }
}

#[derive(Copy, Clone)]
struct StructuralRoles {
    berth_idx: usize,
    berth_cmd_ep: EndpointId,
    berth_reply_ep: EndpointId,
    logic_idx: usize,
    logic_cmd_ep: EndpointId,
    logic_reply_ep: EndpointId,
    logic_policy_slot: CapSlot,
    trace_pair: Option<(usize, EndpointId, EndpointId)>,
    vfs_pair: Option<(usize, EndpointId, EndpointId)>,
    ctrl_pair: Option<(EndpointId, EndpointId)>,
}

/// Purely structural role discovery from `SystemBootManifest` (`QA-025 §1`, `QA-033 §1c, §2a`):
/// ZERO filename sniffing and ZERO `ServiceBootSpec.name` string comparisons!
fn discover_structural_roles(manifest: &SystemBootManifest) -> StructuralRoles {
    let services = manifest.services();
    let endpoints = manifest.endpoints();

    let berth_idx = services
        .iter()
        .position(|s| s.boot_wave == 0)
        .unwrap_or_else(|| abort_step(10, 1));
    let berth_dom = services[berth_idx].domain;
    let berth_cmd_ep = endpoints
        .iter()
        .find(|e| e.owner_domain == berth_dom && e.peer_domain == Some(CORE_DOMAIN))
        .map(|e| e.id)
        .unwrap_or_else(|| abort_step(10, 2));
    let berth_reply_ep = endpoints
        .iter()
        .find(|e| e.owner_domain == CORE_DOMAIN && e.peer_domain == Some(berth_dom))
        .map(|e| e.id)
        .unwrap_or_else(|| abort_step(10, 3));

    let policy_grant = manifest
        .slot_grants()
        .iter()
        .find(|g| {
            matches!(
                g.grant,
                BootGrantKind::ImageRead { module_id } if module_id == manifest.supervision_policy_unit
            )
        })
        .unwrap_or_else(|| abort_step(10, 4));
    let logic_idx = policy_grant.service_idx as usize;
    let logic_dom = services[logic_idx].domain;
    let logic_cmd_ep = endpoints
        .iter()
        .find(|e| e.owner_domain == logic_dom && e.peer_domain == Some(CORE_DOMAIN))
        .map(|e| e.id)
        .unwrap_or_else(|| abort_step(10, 5));
    let logic_reply_ep = endpoints
        .iter()
        .find(|e| e.owner_domain == CORE_DOMAIN && e.peer_domain == Some(logic_dom))
        .map(|e| e.id)
        .unwrap_or_else(|| abort_step(10, 6));

    // Structural discovery of autonomous HTrace daemon: unique service holding a boot
    // `BootGrantKind::TraceSession` grant with a `CORE_DOMAIN`-bridged control endpoint pair.
    let trace_pair = manifest.slot_grants().iter().find_map(|g| {
        if !matches!(g.grant, BootGrantKind::TraceSession { .. }) {
            return None;
        }
        let idx = g.service_idx as usize;
        let dom = services.get(idx)?.domain;
        let ctrl_ep = services[idx].entry_endpoint;
        let ep_spec = manifest.find_endpoint(ctrl_ep)?;
        if ep_spec.owner_domain != dom || ep_spec.peer_domain != Some(CORE_DOMAIN) {
            return None;
        }
        let reply_ep = endpoints
            .iter()
            .find(|e| e.owner_domain == CORE_DOMAIN && e.peer_domain == Some(dom))?
            .id;
        Some((idx, ctrl_ep, reply_ep))
    });
    let trace_dom = trace_pair.map(|(idx, _, _)| services[idx].domain);

    // Structural discovery of persistent VFS daemon: unique service whose domain permits
    // `allow_vfs_mount`, holds ZERO `BootGrantKind::VfsMount` grants of its own, and
    // bridges its `entry_endpoint` (`admin_ep`) with `CORE_DOMAIN` (`QA-033 §1c`).
    let vfs_pair = services.iter().enumerate().find_map(|(idx, svc)| {
        if idx == berth_idx || idx == logic_idx || Some(svc.domain) == trace_dom {
            return None;
        }
        let dom_spec = manifest.find_domain(svc.domain)?;
        if !dom_spec.policy.allow_vfs_mount {
            return None;
        }
        let holds_vfs_mount = manifest.slot_grants().iter().any(|g| {
            g.service_idx as usize == idx && matches!(g.grant, BootGrantKind::VfsMount { .. })
        });
        if holds_vfs_mount {
            return None;
        }
        let admin_ep = svc.entry_endpoint;
        let ep_spec = manifest.find_endpoint(admin_ep)?;
        if ep_spec.owner_domain != svc.domain || ep_spec.peer_domain != Some(CORE_DOMAIN) {
            return None;
        }
        let reply_ep = endpoints
            .iter()
            .find(|e| e.owner_domain == CORE_DOMAIN && e.peer_domain == Some(svc.domain))?
            .id;
        Some((idx, admin_ep, reply_ep))
    });
    let vfs_dom = vfs_pair.map(|(idx, _, _)| services[idx].domain);

    // Optional control endpoint pair (present in `qual.toml`, absent in `production.toml`):
    // bridged between `CORE_DOMAIN` and a peer domain with `allow_shutdown == true`.
    let ctrl_pair = endpoints.iter().find_map(|recv_ep| {
        let peer_dom = recv_ep.peer_domain?;
        if recv_ep.owner_domain != CORE_DOMAIN
            || peer_dom == berth_dom
            || peer_dom == logic_dom
            || Some(peer_dom) == trace_dom
            || Some(peer_dom) == vfs_dom
            || !manifest
                .find_domain(peer_dom)
                .is_some_and(|d| d.policy.allow_shutdown)
        {
            return None;
        }
        let reply_ep = endpoints
            .iter()
            .find(|e| e.owner_domain == peer_dom && e.peer_domain == Some(CORE_DOMAIN))?;
        Some((recv_ep.id, reply_ep.id))
    });

    StructuralRoles {
        berth_idx,
        berth_cmd_ep,
        berth_reply_ep,
        logic_idx,
        logic_cmd_ep,
        logic_reply_ep,
        logic_policy_slot: policy_grant.target_slot,
        trace_pair,
        vfs_pair,
        ctrl_pair,
    }
}

struct CoreDaemon<'a> {
    core_epoch: Epoch,
    roles: StructuralRoles,
    next_send_slot: u32,
    next_recv_slot: u32,
    berth_send_slot: CapSlot,
    berth_recv_slot: CapSlot,
    logic_send_slot: CapSlot,
    logic_recv_slot: CapSlot,
    trace_ctrl_send_slot: Option<CapSlot>,
    trace_ctrl_recv_slot: Option<CapSlot>,
    vfs_admin_send_slot: Option<CapSlot>,
    vfs_admin_recv_slot: Option<CapSlot>,
    ctrl_recv_slot: Option<CapSlot>,
    ctrl_send_slot: Option<CapSlot>,
    active_policy_slot: CapSlot,
    last_sentinel_fault_seq: u32,
    consecutive_logic_fails: u32,
    aslr_cursor: usize,
    resolved_bdfs: [Option<PciBdf>; MAX_BOOT_DEVICE_BINDINGS],
    service_pids: [Option<ProcessId>; MAX_BOOT_SERVICES],
    ctrl: &'a mut CoreController,
    manifest: &'a SystemBootManifest,
    wire_tx: &'a mut [u8; 8_192],
    wire_rx: &'a mut [u8; 8_192],
    manifest_scratch: &'a mut ManifestBuf,
    construct_cmd: &'a mut ConstructAddressSpaceCmd,
    applied_batch: &'a mut AppliedActionBatch,
    reconcile_report: &'a mut ReconcileReport,
    snap_wire: &'a mut [u8; MAX_SNAPSHOTS * PROCESS_SNAPSHOT_WIRE_SIZE],
    capture_buf: &'a mut [u8; CAPTURED_FRAME_MAX_WIRE_SIZE],
    cspace_cache: &'a mut [Option<CSpaceLayout>; MAX_BOOT_SERVICES],
    elf_digest_cache: &'a mut [Option<[u8; 32]>; MAX_BOOT_SERVICES],
}

impl CoreDaemon<'_> {
    fn alloc_send_slot(&mut self) -> CapSlot {
        let s = self.next_send_slot;
        if s >= CORE_SEND_POOL_END {
            abort_step(11, s as u64);
        }
        self.next_send_slot = s + 1;
        TypedSlot::<EndpointSendRole>::new(CapSlot(s)).slot()
    }

    fn alloc_recv_slot(&mut self) -> CapSlot {
        let s = self.next_recv_slot;
        if s >= CORE_RECV_POOL_END {
            abort_step(11, 0x100 | s as u64);
        }
        self.next_recv_slot = s + 1;
        TypedSlot::<EndpointRecvRole>::new(CapSlot(s)).slot()
    }

    fn rebind_slots(
        &self,
        target_pid: ProcessId,
        target_epoch: Epoch,
        mutations: &[SlotMutation],
    ) -> Result<(), SyscallStatus> {
        let mut cmd = RebindCapabilitiesCmd::new(target_pid, target_epoch);
        for &m in mutations {
            cmd.push_mutation(m)
                .map_err(|_| SyscallStatus::CapacityExceeded)?;
        }
        let mut buf = [0u8; 512];
        let len = cmd
            .encode_to_slice(&mut buf)
            .map_err(|_| SyscallStatus::InvalidArgument)?;
        syscall_privileged(
            OpSelector::RebindCapabilities,
            SLOT_CORE_AUTH.slot(),
            &buf[..len],
        )?;
        Ok(())
    }

    fn stage_core_image(&self, module_id: ModuleId) -> CapSlot {
        self.rebind_slots(
            CORE_PID,
            self.core_epoch,
            &[SlotMutation {
                target_slot: SLOT_CORE_IMG_SCRATCH.slot(),
                op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id }),
            }],
        )
        .unwrap_or_else(|st| abort_step(12, st as u64));
        SLOT_CORE_IMG_SCRATCH.slot()
    }

    fn install_core_ep(&mut self, endpoint: EndpointId, rights: EpRights) -> CapSlot {
        let slot = match rights {
            EpRights::Send => self.alloc_send_slot(),
            EpRights::Recv => self.alloc_recv_slot(),
            EpRights::SendRecv => abort_step(13, 1),
        };
        self.rebind_slots(
            CORE_PID,
            self.core_epoch,
            &[SlotMutation {
                target_slot: slot,
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint, rights }),
            }],
        )
        .unwrap_or_else(|st| abort_step(13, st as u64));
        slot
    }

    fn install_core_ipc_slots(&mut self) {
        self.berth_send_slot = self.install_core_ep(self.roles.berth_cmd_ep, EpRights::Send);
        self.berth_recv_slot = self.install_core_ep(self.roles.berth_reply_ep, EpRights::Recv);
        self.logic_send_slot = self.install_core_ep(self.roles.logic_cmd_ep, EpRights::Send);
        self.logic_recv_slot = self.install_core_ep(self.roles.logic_reply_ep, EpRights::Recv);
        if let Some((_, trace_cmd, trace_reply)) = self.roles.trace_pair {
            self.trace_ctrl_send_slot = Some(self.install_core_ep(trace_cmd, EpRights::Send));
            self.trace_ctrl_recv_slot = Some(self.install_core_ep(trace_reply, EpRights::Recv));
        }
        if let Some((_, vfs_admin, vfs_reply)) = self.roles.vfs_pair {
            self.vfs_admin_send_slot = Some(self.install_core_ep(vfs_admin, EpRights::Send));
            self.vfs_admin_recv_slot = Some(self.install_core_ep(vfs_reply, EpRights::Recv));
        }
        if let Some((ctrl_recv, ctrl_reply)) = self.roles.ctrl_pair {
            self.ctrl_recv_slot = Some(self.install_core_ep(ctrl_recv, EpRights::Recv));
            self.ctrl_send_slot = Some(self.install_core_ep(ctrl_reply, EpRights::Send));
        }
    }

    fn send_vfs_admin(&mut self, cmd: &VfsAdminCmd) -> VfsAdminReply {
        let Some(send_slot) = self.vfs_admin_send_slot else {
            return VfsAdminReply::Err(StorageError::InvalidCapability);
        };
        let Some(recv_slot) = self.vfs_admin_recv_slot else {
            return VfsAdminReply::Err(StorageError::InvalidCapability);
        };
        let mut req_buf = [0u8; 128];
        let req_len = cmd
            .encode_to_slice(&mut req_buf)
            .unwrap_or_else(|_| abort_step(60, 1));
        syscall_send(send_slot, VFS_ADMIN_TAG, &req_buf[..req_len], None, 0)
            .unwrap_or_else(|st| abort_step(60, 0x100 | st as u64));
        let (tag, rlen) = self.wait_and_recv(recv_slot);
        if tag != VFS_ADMIN_REPLY_TAG {
            abort_step(60, 0x200 | tag as u64);
        }
        VfsAdminReply::decode_exact(&self.wire_rx[..rlen]).unwrap_or_else(|_| abort_step(60, 0x300))
    }

    /// Pre-activation VFS volume & mount-grant provisioning (`QA-033 §1c`):
    /// runs strictly AFTER `ConstructAddressSpace(client)` and BEFORE `ActivateProcess(client)`.
    fn provision_vfs_mounts_for_service(
        &mut self,
        svc_idx: usize,
        pid: ProcessId,
        old_epoch: Option<Epoch>,
        new_epoch: Epoch,
    ) {
        if self.vfs_admin_send_slot.is_none() {
            return;
        }
        let svc_domain = self.manifest.services()[svc_idx].domain;
        let mut grants = [(
            CapSlot(0),
            halos_abi::VolumeId::new(1).unwrap(),
            Epoch::INITIAL,
            halos_abi::MountRights::ReadOnly,
        ); 8];
        let mut g_count = 0usize;
        for g in self.manifest.slot_grants() {
            if g.service_idx as usize != svc_idx {
                continue;
            }
            if let BootGrantKind::VfsMount {
                volume_id,
                volume_epoch,
                rights,
            } = g.grant
                && g_count < grants.len()
            {
                grants[g_count] = (g.target_slot, volume_id, volume_epoch, rights);
                g_count += 1;
            }
        }
        if g_count == 0 {
            return;
        }
        if let Some(old_ep) = old_epoch {
            let _ = self.send_vfs_admin(&VfsAdminCmd::RevokeProcessGrants {
                client_pid: pid,
                client_epoch: old_ep,
            });
        }
        for &(cap_slot, volume_id, volume_epoch, rights) in &grants[..g_count] {
            match self.send_vfs_admin(&VfsAdminCmd::CreateVolume {
                volume_id,
                owner_domain: svc_domain,
                initial_epoch: volume_epoch,
            }) {
                VfsAdminReply::Ok { .. }
                | VfsAdminReply::Err(StorageError::DuplicateVolume) => {}
                VfsAdminReply::Err(e) => abort_step(61, e as u64),
                VfsAdminReply::Status { .. } => abort_step(61, 0xFF),
            }
            match self.send_vfs_admin(&VfsAdminCmd::RegisterMountGrant {
                client_pid: pid,
                client_domain: svc_domain,
                client_epoch: new_epoch,
                cap_slot,
                volume_id,
                volume_epoch,
                rights,
            }) {
                VfsAdminReply::Ok { .. } => {}
                VfsAdminReply::Err(e) => abort_step(62, e as u64),
                VfsAdminReply::Status { .. } => abort_step(62, 0xFF),
            }
        }
    }

    fn compute_module_blake3(&mut self, module_id: ModuleId) -> [u8; 32] {
        let slot = self.stage_core_image(module_id);
        let Ok(total_len_u64) = syscall_cap_invoke(slot, cap_invoke::IMAGE_READ_LEN, 0, 0, 0) else {
            return [0u8; 32];
        };
        let total_len = total_len_u64 as usize;
        let mut hasher = Hasher::new();
        let mut offset = 0usize;
        while offset < total_len {
            let chunk = (total_len - offset).min(IMAGE_READ_CHUNK_BYTES);
            let dst_ptr = self.wire_rx.as_mut_ptr().expose_provenance() as u64;
            let Ok(n_u64) = syscall_cap_invoke(
                slot,
                cap_invoke::IMAGE_READ_SLICE,
                offset as u64,
                dst_ptr,
                chunk as u64,
            ) else {
                break;
            };
            let n = (n_u64 as usize).min(chunk);
            if n == 0 {
                break;
            }
            hasher.update(&self.wire_rx[..n]);
            offset += n;
        }
        hasher.finalize()
    }

    fn send_trace_ctrl(&mut self, cmd: &TraceCtrlCmd) -> TraceCtrlReply {
        let Some(send_slot) = self.trace_ctrl_send_slot else {
            return TraceCtrlReply {
                status: SyscallStatus::NotFound as u32,
                ..Default::default()
            };
        };
        let Some(recv_slot) = self.trace_ctrl_recv_slot else {
            return TraceCtrlReply {
                status: SyscallStatus::NotFound as u32,
                ..Default::default()
            };
        };
        let mut req_buf = [0u8; 160];
        let req_len = cmd
            .encode_to_slice(&mut req_buf)
            .unwrap_or_else(|_| abort_step(63, 1));
        syscall_send(send_slot, TRACE_CTRL_TAG, &req_buf[..req_len], None, 0)
            .unwrap_or_else(|st| abort_step(63, 0x100 | st as u64));
        let (tag, rlen) = self.wait_and_recv(recv_slot);
        if tag != TRACE_CTRL_REPLY_TAG || rlen != TRACE_CTRL_REPLY_WIRE_SIZE {
            abort_step(63, 0x200 | tag as u64);
        }
        TraceCtrlReply::decode_exact(&self.wire_rx[..rlen])
            .unwrap_or_else(|_| abort_step(63, 0x300))
    }

    fn register_core_symbol(&mut self) {
        if self.trace_ctrl_send_slot.is_none() {
            return;
        }
        let Some((trace_idx, _, _)) = self.roles.trace_pair else {
            return;
        };
        if self.service_pids[trace_idx].is_none() {
            return;
        }
        let name = self.manifest.domains()[0].name_str().unwrap_or("core");
        if let Some(rec) = HtraceSymbolRecord::new(CORE_PID, self.core_epoch, CORE_DOMAIN, name, [0u8; 32]) {
            let reply = self.send_trace_ctrl(&TraceCtrlCmd::RegisterSymbol(rec));
            if reply.status != 0 {
                abort_step(64, reply.status as u64);
            }
        }
    }

    fn register_service_symbol(&mut self, svc_idx: usize, pid: ProcessId, epoch: Epoch) {
        if self.trace_ctrl_send_slot.is_none() {
            return;
        }
        let Some((trace_idx, _, _)) = self.roles.trace_pair else {
            return;
        };
        if self.service_pids[trace_idx].is_none() {
            return;
        }
        let svc = self.manifest.services()[svc_idx];
        let digest = match self.elf_digest_cache[svc_idx] {
            Some(d) => d,
            None => {
                let d = self.compute_module_blake3(svc.elf_module);
                self.elf_digest_cache[svc_idx] = Some(d);
                d
            }
        };
        let name = svc.name_str().unwrap_or("svc");
        if let Some(rec) = HtraceSymbolRecord::new(pid, epoch, svc.domain, name, digest) {
            let reply = self.send_trace_ctrl(&TraceCtrlCmd::RegisterSymbol(rec));
            if reply.status != 0 {
                abort_step(65, reply.status as u64);
            }
        }
    }

    fn resolve_device_bindings(&mut self) {
        for (idx, binding) in self.manifest.device_bindings().iter().enumerate() {
            let rule = binding.match_rule;
            if let Ok(bdf) = syscall_find_pci_device(
                SLOT_CORE_AUTH.slot(),
                rule.vendor_id,
                rule.device_id,
                rule.instance_ordinal,
                rule.class_code_mask,
            ) {
                self.resolved_bdfs[idx] = Some(bdf);
            }
        }
    }

    fn build_service_slot_mutations(
        &self,
        svc_idx: usize,
        out: &mut [SlotMutation; MAX_SLOT_MUTATIONS],
    ) -> usize {
        let mut count = 0usize;
        for g in self.manifest.slot_grants() {
            if g.service_idx as usize != svc_idx {
                continue;
            }
            if count >= MAX_SLOT_MUTATIONS {
                abort_step(14, count as u64);
            }
            let grant = match g.grant {
                BootGrantKind::Endpoint { endpoint, rights } => {
                    CapGrantSpec::MintEndpoint { endpoint, rights }
                }
                BootGrantKind::ImageRead { module_id } => {
                    CapGrantSpec::MintImageRead { module_id }
                }
                BootGrantKind::DeviceBinding { binding_idx } => {
                    let bi = binding_idx as usize;
                    let bdf = self.resolved_bdfs[bi].unwrap_or_else(|| abort_step(14, 0x200 | bi as u64));
                    match self.manifest.device_bindings()[bi].isolation {
                        DeviceIsolationMode::HardwareIommu {
                            iommu_domain,
                            rights,
                        } => CapGrantSpec::MintDeviceIo {
                            bdf,
                            iommu_domain,
                            rights,
                        },
                        DeviceIsolationMode::ParavirtIoQueue {
                            queue_index,
                            max_descriptors,
                        } => CapGrantSpec::MintIoQueue {
                            bdf,
                            queue_index,
                            max_descriptors,
                        },
                    }
                }
                BootGrantKind::TraceSession {
                    scope,
                    rights,
                    ring_pages_per_cpu,
                    exclude_owner_domain,
                } => CapGrantSpec::MintTraceSession {
                    scope,
                    rights,
                    ring_pages_per_cpu,
                    exclude_owner_domain,
                },
                BootGrantKind::VfsMount {
                    volume_id,
                    volume_epoch,
                    rights,
                } => CapGrantSpec::MintVfsMount {
                    volume_id,
                    volume_epoch,
                    rights,
                },
                BootGrantKind::SystemShutdown => CapGrantSpec::MintShutdown,
            };
            out[count] = SlotMutation {
                target_slot: g.target_slot,
                op: SlotOp::Replace(grant),
            };
            count += 1;
        }
        count
    }

    fn exec_create_process(&self, cmd: &CreateProcessCmd) {
        let mut buf = [0u8; 256];
        let len = cmd
            .encode_to_slice(&mut buf)
            .unwrap_or_else(|_| abort_step(15, 1));
        syscall_privileged(OpSelector::CreateProcess, SLOT_CORE_AUTH.slot(), &buf[..len])
            .unwrap_or_else(|st| abort_step(15, st as u64));
    }

    fn exec_construct_cmd(&mut self, elf_mod_id: ModuleId, synth_va_base: u64, rehydrate: Option<&[u8]>) {
        let img_slot = self.stage_core_image(elf_mod_id);
        self.construct_cmd.source_image_slot = img_slot;
        self.construct_cmd.synth_va_base = synth_va_base;
        self.construct_cmd.rehydrate_frame = rehydrate.map(|slice| RehydrationSliceRef {
            ptr: slice.as_ptr().expose_provenance() as u64,
            len: slice.len() as u32,
        });
        let len = self
            .construct_cmd
            .encode_to_slice(self.wire_tx)
            .unwrap_or_else(|_| abort_step(16, 1));
        syscall_privileged(
            OpSelector::ConstructAddressSpace,
            SLOT_CORE_AUTH.slot(),
            &self.wire_tx[..len],
        )
        .unwrap_or_else(|st| abort_step(16, 0x100 | st as u64));
    }

    /// Block via `EndpointWait` (ZERO `syscall_yield`) until one message arrives on `recv_slot`.
    fn wait_and_recv(&mut self, recv_slot: CapSlot) -> (u32, usize) {
        let mask = 1u64 << recv_slot.0;
        loop {
            match syscall_recv(recv_slot, RecvMode::NonBlocking, self.wire_rx) {
                Ok(meta) => return (meta.tag, meta.len as usize),
                Err(SyscallStatus::WouldBlock) => {
                    let _ = syscall_endpoint_wait(mask, u64::MAX);
                }
                Err(st) => abort_step(17, st as u64),
            }
        }
    }

    /// Ask `berth` to parse `elf_mod_id` using `CapTransferMode::LeaseUntilReply`
    /// and decode the returned `ManifestBuf` directly into `self.manifest_scratch`.
    fn parse_via_berth(&mut self, target_pid: ProcessId, target_epoch: Epoch, elf_mod_id: ModuleId) {
        let img_slot = self.stage_core_image(elf_mod_id);
        let req = BerthParseReq {
            pid: target_pid,
            epoch: target_epoch,
            img_cap_slot: BERTH_LEASE_SLOT,
            reply_ep_slot: 0,
            flags: 0,
        };
        let mut req_buf = [0u8; BERTH_PARSE_REQ_WIRE_SIZE];
        let req_len = req
            .encode_to_slice(&mut req_buf)
            .unwrap_or_else(|_| abort_step(18, 1));
        let xfer = CapTransfer {
            src_slot: img_slot,
            mode: CapTransferMode::LeaseUntilReply {
                reply_ep_slot: self.berth_recv_slot,
                dst_lease_slot: BERTH_LEASE_SLOT,
            },
            attenuate_rights: RightsAttenuation::ImageRead,
        };
        syscall_send(
            self.berth_send_slot,
            BERTH_PARSE_REQ_TAG,
            &req_buf[..req_len],
            Some(&xfer),
            0,
        )
        .unwrap_or_else(|st| abort_step(18, 0x100 | st as u64));

        let (tag, len) = self.wait_and_recv(self.berth_recv_slot);
        if tag != BERTH_PARSE_REPLY_TAG {
            abort_step(18, 0x200 | tag as u64);
        }
        match BerthEvent::decode_exact_into(&self.wire_rx[..len], self.manifest_scratch) {
            Ok(DecodedBerthEvent::ImageParsed { pid, epoch })
                if pid == target_pid && epoch == target_epoch => {}
            Ok(DecodedBerthEvent::ParseFailed(pf)) => abort_step(18, 0x300 | pf.reason as u64),
            _ => abort_step(18, 0x400),
        }
    }

    fn load_bootstrap_manifest(&mut self, pid: ProcessId, epoch: Epoch) {
        let slot = self.stage_core_image(self.manifest.bootstrap_manifest_module);
        let len = read_image_cap(slot, self.wire_rx).unwrap_or_else(|st| abort_step(19, st as u64));
        self.manifest_scratch
            .decode_exact_into(&self.wire_rx[..len])
            .unwrap_or_else(|_| abort_step(19, 0x200));
        self.manifest_scratch.pid = pid;
        self.manifest_scratch.epoch = epoch;
    }

    fn spawn_service_cold(&mut self, svc_idx: usize) {
        let svc = self.manifest.services()[svc_idx];
        let (pid, epoch, create_cmd) = self
            .ctrl
            .begin_start_program(
                svc.domain,
                svc.budget,
                Some(svc.entry_endpoint),
                svc.priority,
                &[],
            )
            .unwrap_or_else(|e| abort_step(20, core_err_code(e)));
        let halos_abi::privileged::KernelCommand::CreateProcess(cmd) = create_cmd else {
            abort_step(20, 0x99);
        };
        self.exec_create_process(&cmd);

        self.ctrl
            .dispatch_parse_image(pid, epoch, BERTH_LEASE_SLOT)
            .unwrap_or_else(|e| abort_step(21, core_err_code(e)));

        if svc_idx == self.roles.berth_idx {
            self.load_bootstrap_manifest(pid, epoch);
        } else {
            self.parse_via_berth(pid, epoch, svc.elf_module);
        }
        self.cspace_cache[svc_idx] = self.manifest_scratch.validated_cspace_layout();

        let mut muts = [SlotMutation::EMPTY; MAX_SLOT_MUTATIONS];
        let mut_count = self.build_service_slot_mutations(svc_idx, &mut muts);
        self.ctrl
            .on_berth_manifest_parsed_into(
                pid,
                epoch,
                self.manifest_scratch,
                SLOT_CORE_IMG_SCRATCH.slot(),
                &muts[..mut_count],
                self.construct_cmd,
            )
            .unwrap_or_else(|e| abort_step(22, core_err_code(e)));

        self.exec_construct_cmd(svc.elf_module, 0, None);

        // Pre-activation VFS volume & mount grant provisioning (`QA-033 §1c`):
        // guaranteed to complete strictly before client enters Ring 3.
        self.provision_vfs_mounts_for_service(svc_idx, pid, None, epoch);

        let act_cmd = self
            .ctrl
            .on_construct_committed(pid, epoch)
            .unwrap_or_else(|e| abort_step(23, core_err_code(e)));
        commit_topology(self.ctrl, self.core_epoch);

        let halos_abi::privileged::KernelCommand::ActivateProcess(act) = act_cmd else {
            abort_step(23, 0x99);
        };
        syscall_activate_process(SLOT_CORE_AUTH.slot(), act.pid, act.epoch, act.entry_endpoint)
            .unwrap_or_else(|st| abort_step(24, st as u64));
        self.ctrl
            .on_process_running(pid, epoch)
            .unwrap_or_else(|e| abort_step(25, core_err_code(e)));
        commit_topology(self.ctrl, self.core_epoch);
        self.service_pids[svc_idx] = Some(pid);

        // Synchronize with VFS daemon startup mount/format before any later-wave client spawns.
        if let Some((vfs_idx, _, _)) = self.roles.vfs_pair
            && svc_idx == vfs_idx
        {
            match self.send_vfs_admin(&VfsAdminCmd::QueryStatus) {
                VfsAdminReply::Status { .. } => {}
                _ => abort_step(66, 1),
            }
        }
    }

    fn send_logic_load_unit(&mut self, unit_cap_slot: CapSlot) -> LogicLoadReply {
        let req = LogicLoadReq { unit_cap_slot };
        let mut buf = [0u8; 16];
        let len = req
            .encode_to_slice(&mut buf)
            .unwrap_or_else(|_| abort_step(26, 1));
        syscall_send(self.logic_send_slot, LOGIC_LOAD_UNIT_TAG, &buf[..len], None, 0)
            .unwrap_or_else(|st| abort_step(26, 0x100 | st as u64));
        let (tag, rlen) = self.wait_and_recv(self.logic_recv_slot);
        if tag != LOGIC_LOAD_REPLY_TAG {
            abort_step(26, 0x200 | tag as u64);
        }
        let reply = LogicLoadReply::decode_exact(&self.wire_rx[..rlen])
            .unwrap_or_else(|_| abort_step(26, 0x300));
        if reply.status == 0 {
            self.active_policy_slot = unit_cap_slot;
        }
        reply
    }

    fn send_logic_policy_event(&mut self, event: &halos_abi::PolicyEvent) -> LogicActionReply {
        let req = LogicPolicyReq {
            event: *event,
            fuel: LOGIC_EVAL_FUEL,
        };
        let len = req
            .encode_to_slice(self.wire_tx)
            .unwrap_or_else(|_| abort_step(27, 1));
        syscall_send(
            self.logic_send_slot,
            LOGIC_POLICY_EVENT_TAG,
            &self.wire_tx[..len],
            None,
            0,
        )
        .unwrap_or_else(|st| abort_step(27, 0x100 | st as u64));
        let (tag, rlen) = self.wait_and_recv(self.logic_recv_slot);
        if tag != LOGIC_ACTION_REPLY_TAG {
            abort_step(27, 0x200 | tag as u64);
        }
        LogicActionReply::decode_exact(&self.wire_rx[..rlen])
            .unwrap_or_else(|_| abort_step(27, 0x300))
    }

    fn service_idx_by_pid(&self, pid: ProcessId) -> Option<usize> {
        self.service_pids
            .iter()
            .take(self.manifest.services().len())
            .position(|&p| p == Some(pid))
    }

    fn service_idx_by_entry_ep(&self, ep: EndpointId) -> Option<usize> {
        self.manifest
            .services()
            .iter()
            .position(|s| s.entry_endpoint == ep)
    }

    fn has_depends_on_dependents(&self, target_svc_idx: usize) -> bool {
        self.manifest.edges().iter().any(|e| {
            e.kind == EdgeKind::DependsOn && e.to_service_idx as usize == target_svc_idx
        })
    }

    /// Rotate all endpoints bridging `target_dom` and its `DependsOn` dependents
    /// (`CLOSE_ENDPOINT` + `CREATE_ENDPOINT`), advancing endpoint epochs so stale
    /// client caps deterministically fail with `SyscallStatus::StaleEpoch` (`QA-025 §3`).
    fn rotate_dependent_endpoints(&self, target_svc_idx: usize) {
        let target_dom = self.manifest.services()[target_svc_idx].domain;
        for ep in self.manifest.endpoints() {
            let touches_dependent = self.manifest.edges().iter().any(|edge| {
                if edge.kind != EdgeKind::DependsOn || edge.to_service_idx as usize != target_svc_idx
                {
                    return false;
                }
                let dep_dom = self.manifest.services()[edge.from_service_idx as usize].domain;
                (ep.owner_domain == target_dom && ep.peer_domain == Some(dep_dom))
                    || (ep.owner_domain == dep_dom && ep.peer_domain == Some(target_dom))
            });
            if touches_dependent {
                let _ = syscall_cap_invoke(
                    SLOT_CORE_AUTH.slot(),
                    cap_invoke::CLOSE_ENDPOINT,
                    ep.id.get(),
                    0,
                    0,
                );
                syscall_create_endpoint(
                    SLOT_CORE_AUTH.slot(),
                    ep.id,
                    ep.owner_domain,
                    ep.peer_domain,
                    ep.tier_b_bulk_quota as u32,
                )
                .unwrap_or_else(|st| abort_step(28, st as u64));
            }
        }
    }

    /// Unconditionally rebind exact manifest-declared `g.target_slot`s IN-PLACE on every
    /// live `DependsOn` dependent of `target_svc_idx` (`QA-033 §1b`, superseding `QA-025 §3`
    /// optional-slot redirection so optional secondary client endpoints are never clobbered!).
    fn rebind_depends_on_dependents(&mut self, target_svc_idx: usize) {
        let target_dom = self.manifest.services()[target_svc_idx].domain;
        let edge_count = self.manifest.edges().len();
        for e_idx in 0..edge_count {
            let edge = self.manifest.edges()[e_idx];
            if edge.kind != EdgeKind::DependsOn || edge.to_service_idx as usize != target_svc_idx {
                continue;
            }
            let dep_idx = edge.from_service_idx as usize;
            let Some(dep_pid) = self.service_pids[dep_idx] else {
                continue;
            };
            let Some(dep_node) = self.ctrl.topology().get_node(dep_pid).copied() else {
                continue;
            };
            if dep_node.state != LifecycleState::Running {
                continue;
            }

            let mut muts = [SlotMutation::EMPTY; 8];
            let mut mut_count = 0usize;
            for g in self.manifest.slot_grants() {
                if g.service_idx as usize != dep_idx {
                    continue;
                }
                if let BootGrantKind::Endpoint { endpoint, rights } = g.grant
                    && let Some(ep_spec) = self.manifest.find_endpoint(endpoint)
                    && (ep_spec.owner_domain == target_dom
                        || ep_spec.peer_domain == Some(target_dom))
                    && mut_count < muts.len()
                {
                    muts[mut_count] = SlotMutation {
                        target_slot: g.target_slot,
                        op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint, rights }),
                    };
                    mut_count += 1;
                }
            }
            if mut_count > 0 {
                let _ = self.rebind_slots(dep_pid, dep_node.epoch, &muts[..mut_count]);
            }
        }
    }

    /// Reconstruct and activate a service already transitioned to `LifecycleState::Restarting`
    /// at `(pid, new_epoch)`, optionally rehydrating from `rehydrate_bytes` at `synth_va_base`.
    fn finish_service_restart(
        &mut self,
        svc_idx: usize,
        pid: ProcessId,
        old_epoch: Epoch,
        new_epoch: Epoch,
        synth_va_base: u64,
        rehydrate_bytes: Option<(usize, [u8; 32])>,
    ) {
        let svc = self.manifest.services()[svc_idx];
        let _ = syscall_destroy_process(SLOT_CORE_AUTH.slot(), pid, old_epoch);

        let has_deps = self.has_depends_on_dependents(svc_idx);
        if has_deps {
            self.rotate_dependent_endpoints(svc_idx);
        }

        let create_cmd = CreateProcessCmd::new(pid, new_epoch, svc.domain, svc.priority);
        self.exec_create_process(&create_cmd);

        if svc_idx == self.roles.berth_idx {
            self.load_bootstrap_manifest(pid, new_epoch);
        } else {
            self.parse_via_berth(pid, new_epoch, svc.elf_module);
        }
        self.cspace_cache[svc_idx] = self.manifest_scratch.validated_cspace_layout();
        if let Some((_, expected_hash)) = rehydrate_bytes
            && let ExecFlavour::Stackless { schema_hash, .. } = self.manifest_scratch.abi.flavour
            && !ct_eq_32(&expected_hash, &schema_hash)
        {
            abort_step(34, 1);
        }

        let mut muts = [SlotMutation::EMPTY; MAX_SLOT_MUTATIONS];
        let mut_count = self.build_service_slot_mutations(svc_idx, &mut muts);
        self.ctrl
            .begin_reconstruct_into(
                pid,
                new_epoch,
                self.manifest_scratch,
                SLOT_CORE_IMG_SCRATCH.slot(),
                &muts[..mut_count],
                self.construct_cmd,
            )
            .unwrap_or_else(|e| abort_step(29, core_err_code(e)));

        // Stage image & encode `ConstructAddressSpaceCmd` (with optional rehydration slice).
        let img_slot = self.stage_core_image(svc.elf_module);
        self.construct_cmd.source_image_slot = img_slot;
        self.construct_cmd.synth_va_base = synth_va_base;
        self.construct_cmd.rehydrate_frame = rehydrate_bytes.map(|(len, _)| RehydrationSliceRef {
            ptr: self.capture_buf.as_ptr().expose_provenance() as u64,
            len: len as u32,
        });
        let wire_len = self
            .construct_cmd
            .encode_to_slice(self.wire_tx)
            .unwrap_or_else(|_| abort_step(29, 0x200));
        syscall_privileged(
            OpSelector::ConstructAddressSpace,
            SLOT_CORE_AUTH.slot(),
            &self.wire_tx[..wire_len],
        )
        .unwrap_or_else(|st| abort_step(29, 0x300 | st as u64));

        // Pre-activation VFS mount re-provisioning on client restart (`QA-033 §1c`).
        self.provision_vfs_mounts_for_service(svc_idx, pid, Some(old_epoch), new_epoch);

        let act_cmd = self
            .ctrl
            .on_construct_committed(pid, new_epoch)
            .unwrap_or_else(|e| abort_step(30, core_err_code(e)));
        commit_topology(self.ctrl, self.core_epoch);

        let halos_abi::privileged::KernelCommand::ActivateProcess(act) = act_cmd else {
            abort_step(30, 0x99);
        };
        syscall_activate_process(SLOT_CORE_AUTH.slot(), act.pid, act.epoch, act.entry_endpoint)
            .unwrap_or_else(|st| abort_step(31, st as u64));
        self.ctrl
            .on_process_running(pid, new_epoch)
            .unwrap_or_else(|e| abort_step(32, core_err_code(e)));
        commit_topology(self.ctrl, self.core_epoch);

        if has_deps {
            self.rebind_depends_on_dependents(svc_idx);
        }
        self.register_service_symbol(svc_idx, pid, new_epoch);
    }

    fn execute_applied_batch(&mut self) {
        let count = self.applied_batch.len();
        for idx in 0..count {
            let Some(action) = self.applied_batch.actions[idx] else {
                continue;
            };
            match action {
                AppliedAction::RestartProcess {
                    pid,
                    old_epoch,
                    new_epoch,
                    ..
                } => {
                    if let Some(svc_idx) = self.service_idx_by_pid(pid) {
                        self.finish_service_restart(svc_idx, pid, old_epoch, new_epoch, 0, None);
                    }
                }
                AppliedAction::TeardownProcess { pid, epoch, .. } => {
                    let _ = syscall_destroy_process(SLOT_CORE_AUTH.slot(), pid, epoch);
                    commit_topology(self.ctrl, self.core_epoch);
                }
                AppliedAction::RebindSlots { .. } => {
                    if let Some(cmd) = action.rebind_cmd() {
                        let len = cmd
                            .encode_to_slice(self.wire_tx)
                            .unwrap_or_else(|_| abort_step(33, 1));
                        let _ = syscall_privileged(
                            OpSelector::RebindCapabilities,
                            SLOT_CORE_AUTH.slot(),
                            &self.wire_tx[..len],
                        );
                        commit_topology(self.ctrl, self.core_epoch);
                    }
                }
                AppliedAction::StartProgram { .. } => {
                    commit_topology(self.ctrl, self.core_epoch);
                }
            }
        }
    }

    fn handle_worker_kernel_event(&mut self, ev: &KernelEvent) {
        let fact = match self.ctrl.on_kernel_event(ev) {
            Ok(f) => f,
            Err(CoreError::StaleEpoch { .. }) => return,
            Err(_) => return,
        };
        commit_topology(self.ctrl, self.core_epoch);

        let (kind, pid, reason_code, ts) = match fact {
            halos_sentinel_core::CoreFactEvent::ProcessFaulted {
                pid,
                fault,
                timestamp,
                ..
            } => (PolicyEventKind::Fault, pid, fault as u32, timestamp),
            halos_sentinel_core::CoreFactEvent::ProcessExited { pid, exit_code, .. } => {
                (PolicyEventKind::Exit, pid, exit_code as u32, 0)
            }
            halos_sentinel_core::CoreFactEvent::SentinelFaulted { recovery_seq, .. } => {
                self.last_sentinel_fault_seq = recovery_seq;
                return;
            }
            _ => return,
        };

        // If `sentinel-logic` itself faulted, reconstruct it directly and reload active policy (`SENTINEL-SPEC §4.2`).
        if self.service_pids[self.roles.logic_idx] == Some(pid) && kind == PolicyEventKind::Fault {
            let Some(node) = self.ctrl.topology().get_node(pid).copied() else {
                return;
            };
            if let Ok(new_epoch) = self
                .ctrl
                .topology_mut()
                .transition_state(pid, LifecycleState::Restarting)
            {
                self.finish_service_restart(
                    self.roles.logic_idx,
                    pid,
                    node.epoch,
                    new_epoch,
                    0,
                    None,
                );
                let _ = self.send_logic_load_unit(self.active_policy_slot);
            }
            return;
        }

        let Ok(policy_ev) = self.ctrl.build_policy_event(kind, pid, reason_code, ts) else {
            return;
        };
        let reply = self.send_logic_policy_event(&policy_ev);
        match self
            .ctrl
            .validate_and_apply_action_batch(&reply, self.applied_batch)
        {
            Ok(()) => {
                self.consecutive_logic_fails = 0;
                self.execute_applied_batch();
            }
            Err(CoreError::LogicVmFailed(_)) => {
                // Bounded fail-safe cold-restart fallback (`SENTINEL-SPEC §4.2`).
                self.consecutive_logic_fails = self.consecutive_logic_fails.saturating_add(1);
                if kind == PolicyEventKind::Fault
                    && self.consecutive_logic_fails <= MAX_CONSECUTIVE_LOGIC_FAILS
                    && let Some(svc_idx) = self.service_idx_by_pid(pid)
                    && let Some(node) = self.ctrl.topology().get_node(pid).copied()
                    && let Ok(new_epoch) = self
                        .ctrl
                        .topology_mut()
                        .transition_state(pid, LifecycleState::Restarting)
                {
                    self.finish_service_restart(svc_idx, pid, node.epoch, new_epoch, 0, None);
                }
            }
            Err(_) => {}
        }
    }

    fn drain_kernel_events(&mut self) {
        let mut ev_buf = [0u8; 64];
        loop {
            match syscall_cap_invoke(
                SLOT_CORE_AUTH.slot(),
                cap_invoke::POP_KERNEL_EVENT,
                ev_buf.as_mut_ptr().expose_provenance() as u64,
                ev_buf.len() as u64,
                0,
            ) {
                Ok(n) => {
                    let len = (n as usize).min(ev_buf.len());
                    if let Ok(ev) = KernelEvent::decode_exact(&ev_buf[..len]) {
                        self.handle_worker_kernel_event(&ev);
                    }
                }
                Err(SyscallStatus::WouldBlock) => break,
                Err(_) => break,
            }
        }
    }

    fn send_ctrl_reply(&self, payload: &[u8]) {
        if let Some(send_slot) = self.ctrl_send_slot {
            let _ = syscall_send(send_slot, CORE_CTRL_REPLY_TAG, payload, None, 0);
        }
    }

    fn handle_control_message(&mut self, tag: u32, len: usize) {
        match tag {
            CORE_CTRL_STATUS_TAG => {
                let hdr = read_recovery_header();
                let running_count = self
                    .ctrl
                    .topology()
                    .nodes()
                    .filter(|n| n.state == LifecycleState::Running)
                    .count() as u32;
                let mut out = [0u8; 48];
                out[0..4].copy_from_slice(&0u32.to_le_bytes());
                out[4..8].copy_from_slice(&hdr.recovery_count.to_le_bytes());
                out[8..12].copy_from_slice(&hdr.active_bank.to_le_bytes());
                out[12..16].copy_from_slice(&hdr.last_fault_kind.to_le_bytes());
                out[16..24].copy_from_slice(&hdr.committed_seq.to_le_bytes());
                out[24..32].copy_from_slice(&hdr.current_core_epoch.to_le_bytes());
                out[32..36].copy_from_slice(&running_count.to_le_bytes());
                out[36..40].copy_from_slice(&self.last_sentinel_fault_seq.to_le_bytes());
                out[40..44].copy_from_slice(&(self.manifest.services().len() as u32).to_le_bytes());
                out[44..48].copy_from_slice(&0u32.to_le_bytes());
                self.send_ctrl_reply(&out);
            }

            CORE_CTRL_LOOKUP_SVC_TAG => {
                let mut out = [0u8; 32];
                if len < 8 {
                    out[0..4].copy_from_slice(&1u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                }
                let ep_raw = read_u64_le(self.wire_rx, 0);
                let Some(ep_id) = EndpointId::new(ep_raw) else {
                    out[0..4].copy_from_slice(&2u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let Some(svc_idx) = self.service_idx_by_entry_ep(ep_id) else {
                    out[0..4].copy_from_slice(&3u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let Some(pid) = self.service_pids[svc_idx] else {
                    out[0..4].copy_from_slice(&4u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let Some(node) = self.ctrl.topology().get_node(pid).copied() else {
                    out[0..4].copy_from_slice(&5u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                out[0..4].copy_from_slice(&0u32.to_le_bytes());
                out[4..8].copy_from_slice(&(node.state as u32).to_le_bytes());
                out[8..16].copy_from_slice(&node.pid.get().to_le_bytes());
                out[16..24].copy_from_slice(&node.epoch.get().to_le_bytes());
                out[24..32].copy_from_slice(&node.domain.get().to_le_bytes());
                self.send_ctrl_reply(&out);
            }

            CORE_CTRL_HOTSWAP_POLICY_TAG => {
                let mut out = [0u8; 16];
                if len < 4 {
                    out[0..4].copy_from_slice(&1u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                }
                let slot_raw = read_u32_le(self.wire_rx, 0);
                let reply = self.send_logic_load_unit(CapSlot(slot_raw));
                out[0..4].copy_from_slice(&reply.status.to_le_bytes());
                out[4..8].copy_from_slice(&reply.unit_len.to_le_bytes());
                out[8..12].copy_from_slice(&reply.global_slots.to_le_bytes());
                out[12..16].copy_from_slice(&slot_raw.to_le_bytes());
                self.send_ctrl_reply(&out);
            }

            CORE_CTRL_REHYDRATE_SVC_TAG => {
                let mut out = [0u8; 36];
                if len < 8 {
                    out[0..4].copy_from_slice(&1u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                }
                let ep_raw = read_u64_le(self.wire_rx, 0);
                let Some(ep_id) = EndpointId::new(ep_raw) else {
                    out[0..4].copy_from_slice(&2u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let Some(svc_idx) = self.service_idx_by_entry_ep(ep_id) else {
                    out[0..4].copy_from_slice(&3u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let Some(pid) = self.service_pids[svc_idx] else {
                    out[0..4].copy_from_slice(&4u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let Some(node) = self.ctrl.topology().get_node(pid).copied() else {
                    out[0..4].copy_from_slice(&5u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                if node.state != LifecycleState::Running {
                    out[0..4].copy_from_slice(&6u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                }

                // Wait cleanly for `QuiescentAwait` via bounded `EndpointWait` (ZERO `syscall_yield`).
                let mut captured_len = 0usize;
                let mut cap_ok = false;
                for _ in 0..64 {
                    match syscall_capture_frame(
                        SLOT_CORE_AUTH.slot(),
                        pid,
                        node.epoch,
                        self.capture_buf,
                    ) {
                        Ok(n) => {
                            captured_len = n;
                            cap_ok = true;
                            break;
                        }
                        Err(SyscallStatus::InvalidState) => {
                            let _ = syscall_endpoint_wait(SLOT_CORE_ENTRY.slot_bit(), 500_000);
                        }
                        Err(st) => {
                            out[0..4].copy_from_slice(&(100 + st as u32).to_le_bytes());
                            self.send_ctrl_reply(&out);
                            return;
                        }
                    }
                }
                if !cap_ok || captured_len < CAPTURED_FRAME_HEADER_SIZE {
                    out[0..4].copy_from_slice(&7u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                }
                let Ok(hdr) = CapturedFrameHeader::decode_exact(
                    &self.capture_buf[..CAPTURED_FRAME_HEADER_SIZE],
                ) else {
                    out[0..4].copy_from_slice(&8u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                if hdr.magic != CAPTURED_FRAME_MAGIC
                    || hdr.version != CAPTURED_FRAME_VERSION
                    || hdr.prior_epoch != node.epoch
                    || CAPTURED_FRAME_HEADER_SIZE + hdr.frame_bytes as usize != captured_len
                {
                    out[0..4].copy_from_slice(&9u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                }

                // Transition Running -> Crashed -> Restarting in CoreController and rotate ASLR base.
                if self
                    .ctrl
                    .topology_mut()
                    .transition_state(pid, LifecycleState::Crashed)
                    .is_err()
                {
                    out[0..4].copy_from_slice(&10u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                }
                let Ok(new_epoch) = self
                    .ctrl
                    .topology_mut()
                    .transition_state(pid, LifecycleState::Restarting)
                else {
                    out[0..4].copy_from_slice(&11u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };

                self.aslr_cursor = (self.aslr_cursor + 1) % ASLR_SYNTH_BASES.len();
                let new_synth_base = ASLR_SYNTH_BASES[self.aslr_cursor];

                self.finish_service_restart(
                    svc_idx,
                    pid,
                    node.epoch,
                    new_epoch,
                    new_synth_base,
                    Some((captured_len, hdr.schema_hash)),
                );

                out[0..4].copy_from_slice(&0u32.to_le_bytes());
                out[4..12].copy_from_slice(&node.epoch.get().to_le_bytes());
                out[12..20].copy_from_slice(&new_epoch.get().to_le_bytes());
                out[20..24].copy_from_slice(&(captured_len as u32).to_le_bytes());
                out[24..32].copy_from_slice(&new_synth_base.to_le_bytes());
                out[32..36].copy_from_slice(&hdr.frame_bytes.to_le_bytes());
                self.send_ctrl_reply(&out);
            }

            CORE_CTRL_REBIND_TRACE_SESSION_TAG => {
                let mut out = [0u8; 24];
                if len < 16 {
                    out[0..4].copy_from_slice(&1u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                }
                let ep_raw = read_u64_le(self.wire_rx, 0);
                let target_slot = CapSlot(read_u32_le(self.wire_rx, 8));
                let action = read_u32_le(self.wire_rx, 12);
                let Some(ep_id) = EndpointId::new(ep_raw) else {
                    out[0..4].copy_from_slice(&2u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let Some(svc_idx) = self.service_idx_by_entry_ep(ep_id) else {
                    out[0..4].copy_from_slice(&3u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let Some(pid) = self.service_pids[svc_idx] else {
                    out[0..4].copy_from_slice(&4u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let Some(node) = self.ctrl.topology().get_node(pid).copied() else {
                    out[0..4].copy_from_slice(&5u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let op = match action {
                    0 => SlotOp::Revoke,
                    1 => SlotOp::Replace(CapGrantSpec::MintTraceSession {
                        scope: TraceScope::Process(pid),
                        rights: TraceClass::READ_RING.union(TraceClass::CONFIGURE),
                        ring_pages_per_cpu: TRACE_RING_DEFAULT_PAGES_PER_CPU,
                        exclude_owner_domain: false,
                    }),
                    2 => SlotOp::Replace(CapGrantSpec::MintTraceSession {
                        scope: TraceScope::Process(pid),
                        rights: TraceClass::READ_RING,
                        ring_pages_per_cpu: TRACE_RING_DEFAULT_PAGES_PER_CPU,
                        exclude_owner_domain: false,
                    }),
                    _ => {
                        out[0..4].copy_from_slice(&6u32.to_le_bytes());
                        self.send_ctrl_reply(&out);
                        return;
                    }
                };
                match self.rebind_slots(
                    pid,
                    node.epoch,
                    &[SlotMutation {
                        target_slot,
                        op,
                    }],
                ) {
                    Ok(()) => {
                        let mut final_mask = 0u64;
                        if action == 0 {
                            // Query final global HTrace provider mask using temporary scratch cap.
                            if self
                                .rebind_slots(
                                    CORE_PID,
                                    self.core_epoch,
                                    &[SlotMutation {
                                        target_slot: SLOT_CORE_TRACE_SCRATCH.slot(),
                                        op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                                            scope: TraceScope::System,
                                            rights: TraceClass::CONFIGURE,
                                            ring_pages_per_cpu: TRACE_RING_DEFAULT_PAGES_PER_CPU,
                                            exclude_owner_domain: true,
                                        }),
                                    }],
                                )
                                .is_ok()
                            {
                                if let Ok(mask) = syscall_trace_configure(
                                    SLOT_CORE_TRACE_SCRATCH.slot(),
                                    cap_invoke::TRACE_CONFIGURE_QUERY,
                                    None,
                                ) {
                                    final_mask = mask as u64;
                                }
                                let _ = self.rebind_slots(
                                    CORE_PID,
                                    self.core_epoch,
                                    &[SlotMutation {
                                        target_slot: SLOT_CORE_TRACE_SCRATCH.slot(),
                                        op: SlotOp::Revoke,
                                    }],
                                );
                            }
                        }
                        out[0..4].copy_from_slice(&0u32.to_le_bytes());
                        out[4..8].copy_from_slice(&action.to_le_bytes());
                        out[8..16].copy_from_slice(&pid.get().to_le_bytes());
                        out[16..24].copy_from_slice(&final_mask.to_le_bytes());
                        self.send_ctrl_reply(&out);
                    }
                    Err(st) => {
                        out[0..4].copy_from_slice(&(st as u32).to_le_bytes());
                        self.send_ctrl_reply(&out);
                    }
                }
            }

            CORE_CTRL_REVOKE_VFS_MOUNT_TAG => {
                let mut out = [0u8; 8];
                if len < 12 {
                    out[0..4].copy_from_slice(&1u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                }
                let ep_raw = read_u64_le(self.wire_rx, 0);
                let target_slot = CapSlot(read_u32_le(self.wire_rx, 8));
                let Some(ep_id) = EndpointId::new(ep_raw) else {
                    out[0..4].copy_from_slice(&2u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let Some(svc_idx) = self.service_idx_by_entry_ep(ep_id) else {
                    out[0..4].copy_from_slice(&3u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let Some(pid) = self.service_pids[svc_idx] else {
                    out[0..4].copy_from_slice(&4u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                let Some(node) = self.ctrl.topology().get_node(pid).copied() else {
                    out[0..4].copy_from_slice(&5u32.to_le_bytes());
                    self.send_ctrl_reply(&out);
                    return;
                };
                // Revoke ONLY in Ring-0 CSpace (do NOT call `VfsAdminCmd::RevokeProcessGrants`)
                // so qualification proves real-time `VFS_VERIFY_CLIENT_MOUNT (0x25)` denial!
                let status = match self.rebind_slots(
                    pid,
                    node.epoch,
                    &[SlotMutation {
                        target_slot,
                        op: SlotOp::Revoke,
                    }],
                ) {
                    Ok(()) => 0u32,
                    Err(st) => st as u32,
                };
                out[0..4].copy_from_slice(&status.to_le_bytes());
                out[4..8].copy_from_slice(&target_slot.0.to_le_bytes());
                self.send_ctrl_reply(&out);
            }

            CORE_CTRL_TRACE_CMD_TAG => {
                let reply = match TraceCtrlCmd::decode_exact(&self.wire_rx[..len]) {
                    Ok(cmd) => self.send_trace_ctrl(&cmd),
                    Err(_) => TraceCtrlReply {
                        status: SyscallStatus::InvalidArgument as u32,
                        ..Default::default()
                    },
                };
                let mut out = [0u8; TRACE_CTRL_REPLY_WIRE_SIZE];
                if let Ok(n) = reply.encode_to_slice(&mut out) {
                    self.send_ctrl_reply(&out[..n]);
                }
            }

            CORE_CTRL_VFS_STATUS_TAG => {
                let mut out = [0u8; 60];
                match self.send_vfs_admin(&VfsAdminCmd::QueryStatus) {
                    VfsAdminReply::Status {
                        boot_mode,
                        tx_seq,
                        checkpoint_lsn,
                        head_lsn,
                        sb_gen,
                        total_blocks,
                        allocated_blocks,
                        volume_count,
                    } => {
                        out[0..4].copy_from_slice(&0u32.to_le_bytes());
                        out[4..8].copy_from_slice(&(boot_mode as u32).to_le_bytes());
                        out[8..16].copy_from_slice(&tx_seq.to_le_bytes());
                        out[16..24].copy_from_slice(&checkpoint_lsn.to_le_bytes());
                        out[24..32].copy_from_slice(&head_lsn.to_le_bytes());
                        out[32..40].copy_from_slice(&sb_gen.to_le_bytes());
                        out[40..48].copy_from_slice(&total_blocks.to_le_bytes());
                        out[48..56].copy_from_slice(&allocated_blocks.to_le_bytes());
                        out[56..60].copy_from_slice(&volume_count.to_le_bytes());
                    }
                    VfsAdminReply::Err(e) => {
                        out[0..4].copy_from_slice(&(100 + e as u32).to_le_bytes());
                    }
                    VfsAdminReply::Ok { .. } => {
                        out[0..4].copy_from_slice(&1u32.to_le_bytes());
                    }
                }
                self.send_ctrl_reply(&out);
            }

            #[cfg(feature = "fault-injection")]
            CORE_FAULT_TRIGGER_TAG => {
                halos_abi::mark_fault_injection_active();
                let _ = syscall_trace(&TraceRecord::new(
                    TRACE_CORE_FAULT_INJECT,
                    TraceLevel::Warn,
                    0,
                    &[self.core_epoch.get(), 0xC0FF, 0, 0],
                ));
                // Intentional `#UD` exercising live Ring-0 `CoreRecovery` (`QA-025 §4`).
                unsafe { asm!("ud2", options(noreturn)) }
            }

            _ => {}
        }
    }

    fn cold_boot(&mut self) {
        let mut dom_epochs = [Epoch::INITIAL; MAX_BOOT_DOMAINS];

        // 1. Register root + derive all declared child domains in Ring 0 and CoreController.
        for (idx, d) in self.manifest.domains().iter().enumerate() {
            self.ctrl
                .topology_mut()
                .create_domain(d.id, true)
                .unwrap_or_else(|_| abort_step(40, d.id.get()));
            if idx == 0 {
                // `QA-026 §2`: `DomainTable::new().create_root(CORE_DOMAIN, ...)` always
                // mints `ROOT_CORE_DOMAIN_EPOCH` (`Epoch(2)`).
                dom_epochs[0] = halos_abi::ROOT_CORE_DOMAIN_EPOCH;
                continue;
            }
            let parent_id = d.parent.unwrap_or_else(|| abort_step(40, 0x100));
            let parent_pos = self
                .manifest
                .domains()
                .iter()
                .position(|p| p.id == parent_id)
                .unwrap_or_else(|| abort_step(40, 0x200));
            let cmd = ManageDomainCmd {
                op: ManageDomainOp::Derive {
                    domain: d.id,
                    parent: parent_id,
                    parent_epoch: dom_epochs[parent_pos],
                    policy: d.policy,
                },
            };
            let mut buf = [0u8; 64];
            let len = cmd
                .encode_to_slice(&mut buf)
                .unwrap_or_else(|_| abort_step(40, 0x300));
            let ep_raw = syscall_privileged(
                OpSelector::ManageDomain,
                SLOT_CORE_AUTH.slot(),
                &buf[..len],
            )
            .unwrap_or_else(|st| abort_step(40, 0x400 | st as u64));
            dom_epochs[idx] = Epoch::new(ep_raw).unwrap_or(Epoch::INITIAL);
        }

        // 2. Create all declared IPC endpoints and supervision groups.
        for ep in self.manifest.endpoints() {
            syscall_create_endpoint(
                SLOT_CORE_AUTH.slot(),
                ep.id,
                ep.owner_domain,
                ep.peer_domain,
                ep.tier_b_bulk_quota as u32,
            )
            .unwrap_or_else(|st| abort_step(41, st as u64));
        }
        for grp in self.manifest.groups() {
            self.ctrl
                .topology_mut()
                .create_group(grp.id, grp.domain)
                .unwrap_or_else(|_| abort_step(42, grp.id.get()));
        }

        // 3. Install Core's own IPC slots & discover hardware PCIe devices.
        self.install_core_ipc_slots();
        self.resolve_device_bindings();

        // 4. Spawn all services in ascending `boot_wave` order via `CoreController`.
        //    Push `TopologySymbolBatch` synchronously as soon as the HTrace daemon is live
        //    so `TraceSession` configuration strictly happens-before Wave 3 & `0x1000` (`QA-033 §2a`).
        let mut core_symbols_pushed = false;
        let max_wave = self
            .manifest
            .services()
            .iter()
            .map(|s| s.boot_wave)
            .max()
            .unwrap_or(0);
        for wave in 0..=max_wave {
            for svc_idx in 0..self.manifest.services().len() {
                if self.manifest.services()[svc_idx].boot_wave == wave {
                    self.spawn_service_cold(svc_idx);
                    if core_symbols_pushed
                        && let Some(pid) = self.service_pids[svc_idx]
                    {
                        self.register_service_symbol(svc_idx, pid, Epoch::INITIAL);
                    }
                }
            }
            if !core_symbols_pushed
                && let Some((trace_idx, _, _)) = self.roles.trace_pair
                && self.service_pids[trace_idx].is_some()
            {
                self.register_core_symbol();
                for s_idx in 0..self.manifest.services().len() {
                    if let Some(pid) = self.service_pids[s_idx] {
                        self.register_service_symbol(s_idx, pid, Epoch::INITIAL);
                    }
                }
                core_symbols_pushed = true;
            }
        }

        // 5. Wire ordered supervision groups & topology edges in `CoreController` and commit.
        for grp in self.manifest.groups() {
            for &member_svc_idx in grp.members() {
                if let Some(pid) = self.service_pids[member_svc_idx as usize] {
                    self.ctrl
                        .topology_mut()
                        .add_to_group(pid, grp.id)
                        .unwrap_or_else(|_| abort_step(43, pid.get()));
                }
            }
        }
        for edge in self.manifest.edges() {
            if let (Some(from_pid), Some(to_pid)) = (
                self.service_pids[edge.from_service_idx as usize],
                self.service_pids[edge.to_service_idx as usize],
            ) {
                self.ctrl
                    .topology_mut()
                    .create_edge(from_pid, to_pid, edge.kind)
                    .unwrap_or_else(|_| abort_step(44, from_pid.get()));
            }
        }
        let (_, seq) = commit_topology(self.ctrl, self.core_epoch);

        // 6. Load supervision policy unit into `sentinel-logic`.
        let load_reply = self.send_logic_load_unit(self.roles.logic_policy_slot);
        if load_reply.status != 0 {
            abort_step(45, load_reply.status as u64);
        }

        let running_count = self
            .ctrl
            .topology()
            .nodes()
            .filter(|n| n.state == LifecycleState::Running)
            .count() as u64;
        let _ = syscall_trace(&TraceRecord::new(
            TRACE_CORE_SYSTEM_READY,
            TraceLevel::Info,
            0,
            &[
                running_count,
                self.manifest.services().len() as u64,
                seq,
                self.core_epoch.get(),
            ],
        ));
        if self.roles.ctrl_pair.is_none() && self.trace_ctrl_send_slot.is_some() {
            let _ = self.send_trace_ctrl(&TraceCtrlCmd::FlushNow);
        }
    }

    fn warm_recovery(&mut self, hdr: KernelRecoveryHeader) {
        // 1. Pop `KernelEvent::SentinelFault` FIRST (`SENTINEL-SPEC §4.3.1`, `QA-022 §3`).
        let mut ev_buf = [0u8; 64];
        let n = syscall_cap_invoke(
            SLOT_CORE_AUTH.slot(),
            cap_invoke::POP_KERNEL_EVENT,
            ev_buf.as_mut_ptr().expose_provenance() as u64,
            ev_buf.len() as u64,
            0,
        )
        .unwrap_or_else(|st| abort_step(50, st as u64)) as usize;
        let first_ev = KernelEvent::decode_exact(&ev_buf[..n]).unwrap_or_else(|_| abort_step(50, 1));
        let KernelEvent::SentinelFault(sf) = first_ev else {
            abort_step(50, 2);
        };
        let _ = self.ctrl.on_kernel_event(&first_ev);
        self.last_sentinel_fault_seq = sf.recovery_seq;

        // 2. Hydrate `CoreController` from Ring-0-committed active `TopologyBank`.
        let (active_bank, committed_seq) =
            CoreController::committed_recovery_bank(&hdr).unwrap_or_else(|e| abort_step(51, core_err_code(e)));
        read_bank_and_hydrate(self.ctrl, active_bank, committed_seq);

        // 3. Reconstruct `service_pids` map structurally by `(domain, entry_endpoint)`.
        for (svc_idx, svc) in self.manifest.services().iter().enumerate() {
            for node in self.ctrl.topology().nodes() {
                if node.domain == svc.domain && node.entry_endpoint == Some(svc.entry_endpoint) {
                    self.service_pids[svc_idx] = Some(node.pid);
                    break;
                }
            }
        }
        self.resolve_device_bindings();

        // 4. Query live Ring-0 `ProcessTable` and reconcile typed `ProcessState` snapshots.
        let rec_count = syscall_query_process_table(SLOT_CORE_AUTH.slot(), self.snap_wire)
            .unwrap_or_else(|st| abort_step(52, st as u64))
            .min(MAX_SNAPSHOTS);
        let empty_snap = ProcessSnapshotRecord {
            pid: CORE_PID,
            epoch: Epoch::INITIAL,
            domain: CORE_DOMAIN,
            state: ProcessState::ShellReserved,
            priority: 0,
            entry_endpoint: 0,
        };
        let mut snaps = [empty_snap; MAX_SNAPSHOTS];
        let mut decoded_snaps = 0usize;
        for i in 0..rec_count {
            let off = i * PROCESS_SNAPSHOT_WIRE_SIZE;
            if let Ok(rec) = ProcessSnapshotRecord::decode_exact(
                &self.snap_wire[off..off + PROCESS_SNAPSHOT_WIRE_SIZE],
            ) {
                snaps[decoded_snaps] = rec;
                decoded_snaps += 1;
            }
        }
        self.ctrl
            .reconcile_live_snapshots(&snaps[..decoded_snaps], self.reconcile_report)
            .unwrap_or_else(|e| abort_step(53, core_err_code(e)));

        // Issue any pending activations discovered during reconciliation.
        let act_count = self.reconcile_report.activation_count;
        for i in 0..act_count {
            if let Some(act) = self.reconcile_report.activations[i] {
                let _ = syscall_activate_process(
                    SLOT_CORE_AUTH.slot(),
                    act.pid,
                    act.epoch,
                    act.entry_endpoint,
                );
                let _ = self.ctrl.on_process_running(act.pid, act.epoch);
            }
        }

        // 5. Reinstall Core's own CSpace IPC slots & atomically rebind `sentinel-logic` in-place
        //    (`QA-025 §2`), UNLESS `sentinel-logic` faulted concurrently with `sentinel-core`
        //    (in which case `drain_kernel_events()` restarts and reloads it cleanly first).
        self.install_core_ipc_slots();
        let logic_alive = if let Some(logic_pid) = self.service_pids[self.roles.logic_idx]
            && let Some(logic_node) = self.ctrl.topology().get_node(logic_pid).copied()
            && logic_node.state == LifecycleState::Running
            && !self
                .reconcile_report
                .pending_kernel_event_pids()
                .contains(&Some(logic_pid))
        {
            let rebind_cmd = CoreController::build_logic_rebind_cmd(LogicRebindEndpoints {
                logic_pid,
                logic_epoch: logic_node.epoch,
                req_ep_slot: CapSlot(1),
                req_ep_id: self.roles.logic_cmd_ep,
                reply_ep_slot: CapSlot(2),
                reply_ep_id: self.roles.logic_reply_ep,
            })
            .unwrap_or_else(|e| abort_step(54, core_err_code(e)));
            let len = rebind_cmd
                .encode_to_slice(self.wire_tx)
                .unwrap_or_else(|_| abort_step(54, 1));
            syscall_privileged(
                OpSelector::RebindCapabilities,
                SLOT_CORE_AUTH.slot(),
                &self.wire_tx[..len],
            )
            .unwrap_or_else(|st| abort_step(54, 0x100 | st as u64));
            true
        } else {
            false
        };

        // 6. Commit reconciled bank via `0x109`, publish Core's new epoch symbol to HTrace,
        //    deliver `CoreRecovered` to `sentinel-logic` when live, and drain preserved worker faults.
        commit_topology(self.ctrl, self.core_epoch);
        self.register_core_symbol();

        if logic_alive {
            let recovered_ev = CoreController::build_core_recovered_event(
                CORE_PID,
                self.core_epoch,
                CORE_DOMAIN,
                sf.fault,
                0,
            );
            let reply = self.send_logic_policy_event(&recovered_ev);
            if self
                .ctrl
                .validate_and_apply_action_batch(&reply, self.applied_batch)
                .is_ok()
            {
                self.execute_applied_batch();
            }
        }

        let _ = syscall_trace(&TraceRecord::new(
            TRACE_CORE_RECOVERED,
            TraceLevel::Info,
            0,
            &[
                sf.recovery_seq as u64,
                sf.faulted_core_epoch.get(),
                sf.new_core_epoch.get(),
                self.reconcile_report.running_confirmed as u64,
            ],
        ));
    }

    fn run_reactive_loop(&mut self) -> ! {
        let mut wait_mask = SLOT_CORE_AUTH.slot_bit() | SLOT_CORE_ENTRY.slot_bit();
        if let Some(ctrl_recv) = self.ctrl_recv_slot {
            wait_mask |= 1u64 << ctrl_recv.0;
        }

        loop {
            // 1. Drain all pending Ring-0 worker `KernelEvent`s first (FIFO preserved across CoreRecovery).
            self.drain_kernel_events();

            // 2. Drain any pending control requests on the manifest-declared control endpoint.
            if let Some(ctrl_recv) = self.ctrl_recv_slot {
                loop {
                    match syscall_recv(ctrl_recv, RecvMode::NonBlocking, self.wire_rx) {
                        Ok(meta) => {
                            self.handle_control_message(meta.tag, meta.len as usize);
                            // Drain any worker faults that arrived while servicing the request.
                            self.drain_kernel_events();
                        }
                        Err(SyscallStatus::WouldBlock) => break,
                        Err(_) => break,
                    }
                }
            }

            // 3. Park cleanly in Ring 0 (`OpSelector::EndpointWait = 0x06`, ZERO busy-spin!).
            let _ = syscall_endpoint_wait(wait_mask, u64::MAX);
        }
    }
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

extern "C" fn sentinel_core_main(initial_sp: *const u64) -> ! {
    let Some(_start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        abort_step(0, 1)
    };

    let hdr = read_recovery_header();
    let core_epoch = Epoch::new(hdr.current_core_epoch).unwrap_or(Epoch::INITIAL);

    // Decode declarative `SystemBootManifest` (`*b"HTOPOMAN"`) from `CapSlot(3)`
    // (`ImageRead("system.topology")`, installed symmetrically by Ring 0 on cold boot & CoreRecovery).
    let topo_wire = TOPOLOGY_WIRE_BUF.claim_or_abort().into_mut();
    let topo_len = read_image_cap(SLOT_CORE_IMG_SCRATCH.slot(), topo_wire)
        .unwrap_or_else(|st| abort_step(6, st as u64));
    let manifest = BOOT_MANIFEST.claim_or_abort().into_mut();
    manifest
        .decode_exact_into(&topo_wire[..topo_len])
        .unwrap_or_else(|_| abort_step(7, 1));
    manifest.validate().unwrap_or_else(|_| abort_step(7, 2));

    let roles = discover_structural_roles(manifest);
    let mut daemon = CoreDaemon {
        core_epoch,
        roles,
        next_send_slot: CORE_SEND_POOL_START,
        next_recv_slot: CORE_RECV_POOL_START,
        berth_send_slot: CapSlot(0),
        berth_recv_slot: CapSlot(0),
        logic_send_slot: CapSlot(0),
        logic_recv_slot: CapSlot(0),
        trace_ctrl_send_slot: None,
        trace_ctrl_recv_slot: None,
        vfs_admin_send_slot: None,
        vfs_admin_recv_slot: None,
        ctrl_recv_slot: None,
        ctrl_send_slot: None,
        active_policy_slot: roles.logic_policy_slot,
        last_sentinel_fault_seq: 0,
        consecutive_logic_fails: 0,
        aslr_cursor: 0,
        resolved_bdfs: [None; MAX_BOOT_DEVICE_BINDINGS],
        service_pids: [None; MAX_BOOT_SERVICES],
        ctrl: CORE_CTRL.claim_or_abort().into_mut(),
        manifest,
        wire_tx: WIRE_TX.claim_or_abort().into_mut(),
        wire_rx: WIRE_RX.claim_or_abort().into_mut(),
        manifest_scratch: MANIFEST_SCRATCH.claim_or_abort().into_mut(),
        construct_cmd: CONSTRUCT_SCRATCH.claim_or_abort().into_mut(),
        applied_batch: APPLIED_BATCH.claim_or_abort().into_mut(),
        reconcile_report: RECONCILE_REPORT.claim_or_abort().into_mut(),
        snap_wire: SNAP_WIRE.claim_or_abort().into_mut(),
        capture_buf: CAPTURE_BUF.claim_or_abort().into_mut(),
        cspace_cache: CSPACE_CACHE.claim_or_abort().into_mut(),
        elf_digest_cache: ELF_DIGEST_CACHE.claim_or_abort().into_mut(),
    };

    if hdr.recovery_count == 0 {
        daemon.cold_boot();
    } else {
        daemon.warm_recovery(hdr);
    }

    daemon.run_reactive_loop();
}
