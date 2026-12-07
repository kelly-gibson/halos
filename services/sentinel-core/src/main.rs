//! Ring-3 HALOS **Sentinel-Core** supervisory service (`SENTINEL-SPEC v0.6.0`).
//!
//! Runs in Ring 3 inside its own isolated `CR3` and `DomainId(1)` with **ZERO
//! ELF parsing** (does not link `halos-berth`) and **ZERO Rune VM execution**
//! (does not link `halos-rune-vm`). Drives M2, M3, M4, M5, and M7 strictly via
//! pure slot-capability `SYSCALL`s, live Ring-0 `DomainTable` (`ManageDomain`),
//! `DomainPolicy::BERTH_ZERO_PRIVILEGE`, `CapTransferMode::LeaseUntilReply`,
//! atomic `SlotMutation` (`CreateProcessCmd`, `ConstructAddressSpaceCmd`,
//! `RebindCapabilitiesCmd`), and hardware PCIe `FIND_PCI_DEVICE` discovery.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

use halos_abi::privileged::{
    BERTH_PARSE_REQ_WIRE_SIZE, BerthEvent, BerthParseReq, ConstructAddressSpaceCmd,
    CreateProcessCmd, DecodedBerthEvent, ExecFlavour, ManageDomainCmd, ManageDomainOp, ManifestBuf,
    ProgramAbi, RebindCapabilitiesCmd, RehydrationSliceRef, RuntimeSubstrate,
};
use halos_abi::syscall::{PROCESS_SNAPSHOT_WIRE_SIZE, ProcessSnapshotRecord, cap_invoke};
#[cfg(feature = "fault-injection")]
use halos_abi::LOGIC_FAULT_TRIGGER_TAG;
use halos_abi::{
    CAPTURED_FRAME_HEADER_SIZE, CAPTURED_FRAME_MAGIC, CAPTURED_FRAME_VERSION, CSpaceSlotSpec,
    CapClass, CapGrantSpec, CapSlot, CapTransfer, CapTransferMode, CapturedFrameHeader, DomainId,
    DomainPolicy, EndpointId, EpRights, Epoch, ExpectedCapKind, FaultKind, GroupId, HandleKind,
    IoClass, KernelEvent, LOGIC_ACTION_REPLY_TAG, LOGIC_LOAD_REPLY_TAG, LOGIC_LOAD_UNIT_TAG,
    LOGIC_POLICY_EVENT_TAG, LogicActionReply, LogicLoadReply, LogicLoadReq, LogicPolicyReq,
    LogicVmStatus, ModuleId, OpSelector, PciBdf, PolicyEvent, PolicyEventKind, ProcessId,
    ProcessState, RecvMode, ResourceBudget, RestartMode, RightsAttenuation, SLOT_FLAG_OPTIONAL,
    SlotMutation, SlotOp, SyscallStatus, TopologyAction, TraceClass, TraceLevel, TraceRecord,
    TraceScope, TraceScopeCeiling, VFS_CMD_TAG, VFS_FILE_BLOCK_SIZE, VFS_REPLY_TAG,
    VFS_REPLY_WIRE_SIZE, VfsBootMode, VfsClientCmd, VfsReply, WireCodec, ct_eq_32,
};
use halos_rt::{
    CSpaceSchemaNote, ClaimOnceStatic, EndpointRecvRole, EndpointSendRecvRole, EndpointSendRole,
    ImageReadRole, SupervisorCoreRole, TYPED_SLOT_HEAP, TraceSessionRole, TypedSlot,
    find_handle_nth, parse_stackful_auxv, read_image_cap, syscall_activate_process,
    syscall_cap_invoke, syscall_capture_frame, syscall_create_endpoint, syscall_destroy_process,
    syscall_find_pci_device, syscall_privileged, syscall_query_process_table, syscall_recv,
    syscall_send, syscall_trace, syscall_trace_configure, syscall_yield,
};
use halos_sentinel_core::{CorePolicyBounds, Topology, validate_manifest};

/// Declarative `.note.halos` v2 `CSpaceLayout` (`0x4841_0003`, `QA-021 §3a`):
/// - Slot 0: `HeapGrant` (`ReadWrite`)
/// - Slot 1: `SupervisorCore` (`CapClass::SENTINEL_CORE`)
/// - Slot 2: `CORE_ENTRY_EP` (`EndpointSendRecv`)
/// - Slot 3: `CORE_IMG_SCRATCH_SLOT` (`ImageRead | OPTIONAL`)
/// - Slot 4: `CORE_TRACE_SCRATCH_SLOT` (`TraceSession(CONFIGURE) | OPTIONAL`)
/// - Slots 5..=33: `EndpointSend | OPTIONAL` (`next_send_slot` pool)
/// - Slots 34..=63: `EndpointRecv | OPTIONAL` (`next_recv_slot` pool)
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
        specs[i] = CSpaceSlotSpec::new(i as u8, ExpectedCapKind::EndpointSend, 0, SLOT_FLAG_OPTIONAL);
        i += 1;
    }
    while i < CORE_RECV_POOL_END as usize {
        specs[i] = CSpaceSlotSpec::new(i as u8, ExpectedCapKind::EndpointRecv, 0, SLOT_FLAG_OPTIONAL);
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

const fn pid(raw: u64) -> ProcessId {
    match ProcessId::new(raw) {
        Some(v) => v,
        None => panic!("ProcessId must be non-zero"),
    }
}

const fn dom(raw: u64) -> DomainId {
    match DomainId::new(raw) {
        Some(v) => v,
        None => panic!("DomainId must be non-zero"),
    }
}

const fn ep(raw: u64) -> EndpointId {
    match EndpointId::new(raw) {
        Some(v) => v,
        None => panic!("EndpointId must be non-zero"),
    }
}

const fn epc(raw: u64) -> Epoch {
    match Epoch::new(raw) {
        Some(v) => v,
        None => panic!("Epoch must be non-zero"),
    }
}

const fn grp(raw: u64) -> GroupId {
    match GroupId::new(raw) {
        Some(v) => v,
        None => panic!("GroupId must be non-zero"),
    }
}

const CORE_PID: ProcessId = pid(1);
const BERTH_PID: ProcessId = pid(2);
const ECHO_PID: ProcessId = pid(3);
const LOGIC_PID: ProcessId = pid(4);
const WORKER_A_PID: ProcessId = pid(5);
const WORKER_B_PID: ProcessId = pid(6);
const SURVIVOR_PID: ProcessId = pid(7);
const RUNE_SL_PID: ProcessId = pid(8);
const RUNE_SF_PID: ProcessId = pid(9);
const VIRTIO_BLK_PID: ProcessId = pid(10);
const VFS_SVC_PID: ProcessId = pid(11);
const TRACE_SVC_PID: ProcessId = pid(12);
const HOSTILE_TARGET_PID: ProcessId = pid(99);

const CORE_DOMAIN: DomainId = dom(1);
const BERTH_DOMAIN: DomainId = dom(2);
const ECHO_DOMAIN: DomainId = dom(3);
const LOGIC_DOMAIN: DomainId = dom(4);
const GROUP2_DOMAIN: DomainId = dom(5);
const SURVIVOR_DOMAIN: DomainId = dom(7);
const RUNE_SL_DOMAIN: DomainId = dom(8);
const RUNE_SF_DOMAIN: DomainId = dom(9);
const VIRTIO_BLK_DOMAIN: DomainId = dom(10);
const VFS_SVC_DOMAIN: DomainId = dom(11);
const TRACE_SVC_DOMAIN: DomainId = dom(12);

const BERTH_CMD_EP: EndpointId = ep(20);
const BERTH_REPLY_EP: EndpointId = ep(21);
const ECHO_REQ_EP: EndpointId = ep(30);
const ECHO_REPLY_EP: EndpointId = ep(31);
const LOGIC_CMD_EP: EndpointId = ep(40);
const LOGIC_REPLY_EP: EndpointId = ep(41);
const WORKER_A_REQ_EP: EndpointId = ep(50);
const WORKER_A_REPLY_EP: EndpointId = ep(51);
const WORKER_B_REQ_EP: EndpointId = ep(52);
const WORKER_B_REPLY_EP: EndpointId = ep(53);
const SURVIVOR_REQ_EP: EndpointId = ep(54);
const SURVIVOR_REPLY_EP: EndpointId = ep(55);
const RUNE_SL_CMD_EP: EndpointId = ep(60);
const RUNE_SL_REPLY_EP: EndpointId = ep(61);
const RUNE_SF_CMD_EP: EndpointId = ep(62);
const RUNE_SF_REPLY_EP: EndpointId = ep(63);
const VFS_CMD_EP: EndpointId = ep(70);
const VFS_REPLY_EP: EndpointId = ep(71);
const BLK_REQ_EP: EndpointId = ep(72);
const BLK_REPLY_EP: EndpointId = ep(73);
const TRACE_CMD_EP: EndpointId = ep(80);
const TRACE_REPLY_EP: EndpointId = ep(81);

// Core CSpace layout (`QA-021 §3a`):
//   Slot 0 = HEAP (immutable)
//   Slot 1 = SupervisorCore authority (`SLOT_CORE_AUTH`)
//   Slot 2 = CORE_ENTRY_EP (`SLOT_CORE_ENTRY`)
//   Slot 3 = CORE_IMG_SCRATCH_SLOT (`SLOT_CORE_IMG_SCRATCH`)
//   Slot 4 = CORE_TRACE_SCRATCH_SLOT (`SLOT_CORE_TRACE_SCRATCH`)
//   Slots 5..=33 = Core `EndpointSend` pool (`alloc_send_slot`)
//   Slots 34..=63 = Core `EndpointRecv` pool (`alloc_recv_slot`)
const CORE_IMG_SCRATCH_SLOT: CapSlot = SLOT_CORE_IMG_SCRATCH.slot();
const CORE_TRACE_SCRATCH_SLOT: CapSlot = SLOT_CORE_TRACE_SCRATCH.slot();
const BERTH_LEASE_SLOT: CapSlot = CapSlot(3);
const DEFAULT_PRIORITY: u8 = 32;

const WORKER_DOMAIN_POLICY: DomainPolicy = DomainPolicy {
    allowed_cap_classes: CapClass(
        CapClass::ENDPOINT_SEND.0 | CapClass::ENDPOINT_RECV.0 | CapClass::IMAGE_READ.0,
    ),
    allowed_io_classes: IoClass::NONE,
    allow_io_queue: false,
    allowed_trace_classes: TraceClass::NONE,
    max_trace_scope: TraceScopeCeiling::None,
    allow_vfs_mount: false,
    allow_shutdown: false,
    _pad: 0,
    max_processes: 8,
    max_memory_frames: 2048,
};

const ECHO_OBSERVABLE_POLICY: DomainPolicy = DomainPolicy {
    allowed_cap_classes: CapClass(
        CapClass::ENDPOINT_SEND.0 | CapClass::ENDPOINT_RECV.0 | CapClass::IMAGE_READ.0,
    ),
    allowed_io_classes: IoClass::NONE,
    allow_io_queue: false,
    allowed_trace_classes: TraceClass::ALL,
    max_trace_scope: TraceScopeCeiling::OwnDomain,
    allow_vfs_mount: false,
    allow_shutdown: false,
    _pad: 0,
    max_processes: 4,
    max_memory_frames: 1024,
};

const VIRTIO_BLK_DOMAIN_POLICY: DomainPolicy = DomainPolicy {
    allowed_cap_classes: CapClass(
        CapClass::ENDPOINT_SEND.0 | CapClass::ENDPOINT_RECV.0 | CapClass::IMAGE_READ.0,
    ),
    allowed_io_classes: IoClass(IoClass::MMIO.0 | IoClass::DMA.0),
    allow_io_queue: false,
    allowed_trace_classes: TraceClass::NONE,
    max_trace_scope: TraceScopeCeiling::None,
    allow_vfs_mount: false,
    allow_shutdown: false,
    _pad: 0,
    max_processes: 2,
    max_memory_frames: 1024,
};

const TRACE_SVC_DOMAIN_POLICY: DomainPolicy = DomainPolicy {
    allowed_cap_classes: CapClass(
        CapClass::ENDPOINT_SEND.0 | CapClass::ENDPOINT_RECV.0 | CapClass::IMAGE_READ.0,
    ),
    allowed_io_classes: IoClass::NONE,
    allow_io_queue: false,
    allowed_trace_classes: TraceClass::ALL,
    max_trace_scope: TraceScopeCeiling::System,
    allow_vfs_mount: false,
    allow_shutdown: false,
    _pad: 0,
    max_processes: 2,
    max_memory_frames: 1024,
};

const BERTH_PARSE_REQ_TAG: u32 = 0xB001;
const BERTH_PARSE_REPLY_TAG: u32 = 0xB002;
const ECHO_PING_TAG: u32 = 0xE001;
const ECHO_PONG_TAG: u32 = 0xE002;
const ECHO_SCOPE_PROOF_TAG: u32 = 0xE007;
const ECHO_SCOPE_PROOF_REPLY_TAG: u32 = 0xE008;
const ECHO_FAULT_TAG: u32 = 0xE0FF;
const TRACE_CMD_LOAD_UNIT: u32 = 0x7A01;
const TRACE_CMD_CONFIGURE: u32 = 0x7A02;
const TRACE_CMD_DRAIN_AND_EVAL: u32 = 0x7A03;
const TRACE_CMD_PROBE_REVOKED: u32 = 0x7A04;
const TRACE_REPLY_LOAD: u32 = 0x7A11;
const TRACE_REPLY_CONFIGURE: u32 = 0x7A12;
const TRACE_REPLY_DRAIN: u32 = 0x7A13;
const TRACE_REPLY_REVOKED: u32 = 0x7A14;
const RUNE_SL_CMD_ADD_TAG: u32 = 1;
const RUNE_SL_CMD_STOP_TAG: u32 = 2;
const RUNE_SL_REPLY_TAG: u32 = 0xC002;
const RUNE_SF_RUN_TAG: u32 = 0xC011;
const RUNE_SF_REPLY_TAG: u32 = 0xC012;

// Structured Ring-3 trace milestone IDs observed by kernel Init.
const TRACE_CORE_START: u32 = 0x1001;
const TRACE_GATE1_BERTH_SPAWNED: u32 = 0x1010;
const TRACE_GATE1_ECHO_PARSED: u32 = 0x1011;
const TRACE_GATE1_PASSED: u32 = 0x1012;
const TRACE_GATE2_ECHO_FAULT_OBSERVED: u32 = 0x1020;
const TRACE_GATE2_STALE_CAP_REJECTED: u32 = 0x1021;
const TRACE_GATE2_PASSED: u32 = 0x1022;
const TRACE_GATE3_HOSTILE_REJECTED: u32 = 0x1030;
const TRACE_GATE3_BERTH_CRASH_OBSERVED: u32 = 0x1031;
const TRACE_GATE3_PASSED: u32 = 0x1032;
const TRACE_CORE_TRIGGER_SELF_FAULT: u32 = 0x1040;
const TRACE_GATE4_RECONCILED: u32 = 0x1041;
const TRACE_M3_STEP1_LOGIC_READY: u32 = 0x5101;
const TRACE_M3_STEP2_GROUP_RESTART: u32 = 0x5201;
const TRACE_M3_STEP2_ESCALATED: u32 = 0x5202;
const TRACE_M3_STEP3_LIVE_REBIND_HOTSWAP: u32 = 0x5300;
const TRACE_M3_STEP3_HOTSWAP_PASSED: u32 = 0x5301;
const TRACE_M3_STEP4_STACKLESS_OK: u32 = 0x5401;
const TRACE_M3_STEP4_STACKFUL_OK: u32 = 0x5402;
const TRACE_M4_SERVICES_READY: u32 = 0x6001;
const TRACE_M4_MERKLE_ROOT: u32 = 0x6010;
const TRACE_M4_BOOT1_FORMATTED: u32 = 0x6011;
#[cfg(feature = "fault-injection")]
const TRACE_M4_GATE2_BLK_CRASH_RECOVERED: u32 = 0x6020;
const TRACE_M4_BOOT2_RECOVERED: u32 = 0x6030;
const TRACE_M4_SCRUB_AND_FILES_OK: u32 = 0x6040;
const TRACE_M5_SERVICES_READY: u32 = 0x7001;
const TRACE_M5_NATIVE_CAPTURED: u32 = 0x7010;
const TRACE_M5_NATIVE_REHYDRATED_OK: u32 = 0x7011;
const TRACE_M5_RUNE_CAPTURED: u32 = 0x7020;
const TRACE_M5_RUNE_REHYDRATED_OK: u32 = 0x7021;
const CORE_M2_ALL_GATES_PASSED: u32 = 0x10FF;
const CORE_M3_ALL_GATES_PASSED: u32 = 0x50FF;
const CORE_M4_ALL_GATES_PASSED: u32 = 0x60FF;
const CORE_M5_ALL_GATES_PASSED: u32 = 0x70FF;
const CORE_M7_ALL_GATES_PASSED: u32 = 0x80FF;
const HTRACE_EVENT_GATE1: u32 = 0x8100;
const HTRACE_EVENT_SCOPE_PROOF: u32 = 0x8104;
const HTRACE_EVENT_REVOCATION: u32 = 0x8105;
const TRACE_M7_WORKLOAD_USDT: u32 = 0x7050;
const TRACE_CORE_ABORT: u32 = 0x1FFF;

// HTrace provider bitmask (SYSCALL | IPC | CAP | LIFECYCLE | USDT).
const HTRACE_M7_PROVIDER_MASK: u32 = 0x01 | 0x02 | 0x08 | 0x20 | 0x40;

const BERTH_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 64 * 1024,
    stack_bytes: 64 * 1024,
    max_regions: 16,
    poll_quota_tsc: 0,
};

const LOGIC_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 64 * 1024,
    stack_bytes: 64 * 1024,
    max_regions: 16,
    poll_quota_tsc: 0,
};

const ECHO_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 64 * 1024,
    stack_bytes: 0,
    max_regions: 16,
    poll_quota_tsc: 0,
};

const EMPTY_MANIFEST: ManifestBuf =
    ManifestBuf::new(CORE_PID, Epoch::INITIAL, ProgramAbi::systemv_amd64(1), 0);

// Static `.bss` buffers & authoritative topology graph (claimed ONCE in `sentinel_core_main`).
static TOPOLOGY: ClaimOnceStatic<Topology> = ClaimOnceStatic::new(Topology::new());
static SNAP_BUF: ClaimOnceStatic<[u8; 64 * PROCESS_SNAPSHOT_WIRE_SIZE]> =
    ClaimOnceStatic::new([0u8; 64 * PROCESS_SNAPSHOT_WIRE_SIZE]);
static WIRE_TX: ClaimOnceStatic<[u8; 8192]> = ClaimOnceStatic::new([0u8; 8192]);
static WIRE_RX: ClaimOnceStatic<[u8; 8192]> = ClaimOnceStatic::new([0u8; 8192]);
static BERTH_MANIFEST_WIRE: ClaimOnceStatic<[u8; 4096]> = ClaimOnceStatic::new([0u8; 4096]);
static MANIFEST_SCRATCH: ClaimOnceStatic<ManifestBuf> = ClaimOnceStatic::new(EMPTY_MANIFEST);
static ECHO_MANIFEST_SAVED: ClaimOnceStatic<ManifestBuf> = ClaimOnceStatic::new(EMPTY_MANIFEST);
static LOGIC_MANIFEST_SAVED: ClaimOnceStatic<ManifestBuf> = ClaimOnceStatic::new(EMPTY_MANIFEST);
static VBLK_MANIFEST_SAVED: ClaimOnceStatic<ManifestBuf> = ClaimOnceStatic::new(EMPTY_MANIFEST);
static CONSTRUCT_CMD_SCRATCH: ClaimOnceStatic<ConstructAddressSpaceCmd> = ClaimOnceStatic::new(
    ConstructAddressSpaceCmd::new(
        CORE_PID,
        Epoch::INITIAL,
        CORE_IMG_SCRATCH_SLOT,
        EMPTY_MANIFEST,
        ECHO_BUDGET,
    ),
);
static BULK_TX: ClaimOnceStatic<[u8; 1024]> = ClaimOnceStatic::new([0u8; 1024]);
static BULK_RX: ClaimOnceStatic<[u8; 1028]> = ClaimOnceStatic::new([0u8; 1028]);

struct CoreCtx<'a> {
    auth: CapSlot,
    core_epoch: Epoch,
    next_send_slot: u32,
    next_recv_slot: u32,
    topo: &'a mut Topology,
    wire_tx: &'a mut [u8; 8192],
    wire_rx: &'a mut [u8; 8192],
    berth_manifest_wire: &'a mut [u8; 4096],
    manifest_scratch: &'a mut ManifestBuf,
    echo_manifest: &'a mut ManifestBuf,
    logic_manifest: &'a mut ManifestBuf,
    vblk_manifest: &'a mut ManifestBuf,
    construct_cmd: &'a mut ConstructAddressSpaceCmd,
    bulk_tx: &'a mut [u8; 1024],
    bulk_rx: &'a mut [u8; 1028],
}

struct ConstructSpec<'a> {
    pid: ProcessId,
    epoch: Epoch,
    manifest: &'a ManifestBuf,
    budget: ResourceBudget,
    elf_mod_id: ModuleId,
    synth_va_base: u64,
    initial_frame: Option<&'a [u8]>,
    mutations: &'a [SlotMutation],
}

impl CoreCtx<'_> {
    fn alloc_send_slot(&mut self) -> TypedSlot<EndpointSendRole> {
        let s = self.next_send_slot;
        if s >= CORE_SEND_POOL_END {
            abort_step(9, s as u64);
        }
        self.next_send_slot = s + 1;
        TypedSlot::new(CapSlot(s))
    }

    fn alloc_recv_slot(&mut self) -> TypedSlot<EndpointRecvRole> {
        let s = self.next_recv_slot;
        if s >= CORE_RECV_POOL_END {
            abort_step(9, 0x100 | (s as u64));
        }
        self.next_recv_slot = s + 1;
        TypedSlot::new(CapSlot(s))
    }

    fn ensure_domain(&self, domain: DomainId, policy: DomainPolicy) {
        let cmd = ManageDomainCmd {
            op: ManageDomainOp::Register { domain, policy },
        };
        let mut buf = [0u8; 64];
        let len = cmd
            .encode_to_slice(&mut buf)
            .unwrap_or_else(|_| abort_step(11, 1));
        match syscall_privileged(OpSelector::ManageDomain, self.auth, &buf[..len]) {
            Ok(_) | Err(SyscallStatus::AlreadyExists) => {}
            Err(st) => abort_step(11, 0x100 | (st as u64)),
        }
    }

    fn rebind_mutations(&self, target_pid: ProcessId, target_epoch: Epoch, muts: &[SlotMutation]) {
        let mut cmd = RebindCapabilitiesCmd::new(target_pid, target_epoch);
        for &m in muts {
            if cmd.push_mutation(m).is_err() {
                abort_step(13, 1);
            }
        }
        let mut buf = [0u8; 512];
        let len = cmd
            .encode_to_slice(&mut buf)
            .unwrap_or_else(|_| abort_step(13, 2));
        if let Err(st) = syscall_privileged(OpSelector::RebindCapabilities, self.auth, &buf[..len]) {
            abort_step(13, st as u64);
        }
    }

    /// Atomically install `ImageRead { module_id }` into Core's own `CORE_IMG_SCRATCH_SLOT`.
    fn stage_core_image(&self, module_id: ModuleId) -> CapSlot {
        self.rebind_mutations(
            CORE_PID,
            self.core_epoch,
            &[SlotMutation {
                target_slot: CORE_IMG_SCRATCH_SLOT,
                op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id }),
            }],
        );
        CORE_IMG_SCRATCH_SLOT
    }

    /// Atomically install a directional endpoint capability into Core's own CSpace
    /// (`5..=33` for `Send`, `34..=63` for `Recv`) and return its slot.
    fn install_core_ep(&mut self, endpoint: EndpointId, rights: EpRights) -> CapSlot {
        let slot = match rights {
            EpRights::Send => self.alloc_send_slot().slot(),
            EpRights::Recv => self.alloc_recv_slot().slot(),
            EpRights::SendRecv => abort_step(9, 0x200),
        };
        self.rebind_mutations(
            CORE_PID,
            self.core_epoch,
            &[SlotMutation {
                target_slot: slot,
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint, rights }),
            }],
        );
        slot
    }

    fn create_bridged_ep(&self, ep_id: EndpointId, owner_domain: DomainId, peer_domain: DomainId) {
        match syscall_create_endpoint(self.auth, ep_id, owner_domain, Some(peer_domain), 0) {
            Ok(created) if created == ep_id => {}
            Ok(other) => abort_step(11, other.get()),
            Err(st) => abort_step(11, st as u64),
        }
    }

    fn close_ep(&self, ep_id: EndpointId) {
        if let Err(st) = syscall_cap_invoke(self.auth, cap_invoke::CLOSE_ENDPOINT, ep_id.get(), 0, 0)
        {
            abort_step(12, st as u64);
        }
    }

    fn cmd_create_process(&self, target_pid: ProcessId, epoch: Epoch, domain: DomainId) {
        let mut buf = [0u8; 64];
        let cmd = CreateProcessCmd::new(target_pid, epoch, domain, DEFAULT_PRIORITY);
        let len = cmd
            .encode_to_slice(&mut buf)
            .unwrap_or_else(|_| abort_step(15, 1));
        if let Err(st) = syscall_privileged(OpSelector::CreateProcess, self.auth, &buf[..len]) {
            abort_step(15, st as u64);
        }
    }

    fn cmd_construct_with_mutations(&mut self, spec: &ConstructSpec<'_>) {
        let img_slot = self.stage_core_image(spec.elf_mod_id);
        let cmd = &mut *self.construct_cmd;
        cmd.pid = spec.pid;
        cmd.epoch = spec.epoch;
        cmd.source_image_slot = img_slot;
        cmd.synth_va_base = spec.synth_va_base;
        cmd.manifest = *spec.manifest;
        cmd.budget = spec.budget;
        cmd.mutation_count = 0;
        cmd.rehydrate_frame = spec.initial_frame.map(|slice| RehydrationSliceRef {
            ptr: slice.as_ptr() as usize as u64,
            len: slice.len() as u32,
        });
        for &m in spec.mutations {
            if cmd.push_mutation(m).is_err() {
                abort_step(16, 1);
            }
        }
        let len = cmd
            .encode_to_slice(self.wire_tx)
            .unwrap_or_else(|_| abort_step(16, 2));
        if let Err(st) = syscall_privileged(
            OpSelector::ConstructAddressSpace,
            self.auth,
            &self.wire_tx[..len],
        ) {
            abort_step(16, 0x300 | (st as u64));
        }
    }

    fn cmd_activate_process(&self, target_pid: ProcessId, epoch: Epoch, entry_ep: EndpointId) {
        if let Err(st) = syscall_activate_process(self.auth, target_pid, epoch, Some(entry_ep)) {
            abort_step(17, st as u64);
        }
    }

    fn cmd_destroy_process(&self, target_pid: ProcessId, epoch: Epoch) {
        if let Err(st) = syscall_destroy_process(self.auth, target_pid, epoch) {
            abort_step(18, st as u64);
        }
    }

    /// Send a `BerthParseReq` with a `CapTransferMode::LeaseUntilReply` leasing
    /// `img_mod_id` into Berth's `BERTH_LEASE_SLOT` (auto-revoked on Berth reply!).
    fn send_berth_parse_req_leased(
        &self,
        berth_cmd_slot: CapSlot,
        berth_reply_slot: CapSlot,
        target_pid: ProcessId,
        target_epoch: Epoch,
        img_mod_id: ModuleId,
        flags: u32,
    ) {
        let img_slot = self.stage_core_image(img_mod_id);
        let mut buf = [0u8; BERTH_PARSE_REQ_WIRE_SIZE];
        let req = BerthParseReq {
            pid: target_pid,
            epoch: target_epoch,
            img_cap_slot: BERTH_LEASE_SLOT,
            reply_ep_slot: 0,
            flags,
        };
        let len = req
            .encode_to_slice(&mut buf)
            .unwrap_or_else(|_| abort_step(20, 1));
        let xfer = CapTransfer {
            src_slot: img_slot,
            mode: CapTransferMode::LeaseUntilReply {
                reply_ep_slot: berth_reply_slot,
                dst_lease_slot: BERTH_LEASE_SLOT,
            },
            attenuate_rights: RightsAttenuation::ImageRead,
        };
        if let Err(st) = syscall_send(berth_cmd_slot, BERTH_PARSE_REQ_TAG, &buf[..len], Some(&xfer), 0)
        {
            abort_step(20, st as u64);
        }
    }

    fn spawn_rehydrated_elf(
        &mut self,
        params: &SpawnParams<'_>,
        synth_va_base: u64,
        initial_frame: Option<&[u8]>,
    ) -> (CapSlot, CapSlot) {
        self.cmd_create_process(params.pid, params.epoch, params.domain);
        let mutations = [
            SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: params.req_ep,
                    rights: EpRights::Recv,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: params.reply_ep,
                    rights: EpRights::Send,
                }),
            },
        ];
        self.cmd_construct_with_mutations(&ConstructSpec {
            pid: params.pid,
            epoch: params.epoch,
            manifest: params.manifest,
            budget: params.budget,
            elf_mod_id: params.elf_mod_id,
            synth_va_base,
            initial_frame,
            mutations: &mutations,
        });
        self.cmd_activate_process(params.pid, params.epoch, params.req_ep);

        let send = self.install_core_ep(params.req_ep, EpRights::Send);
        let recv = self.install_core_ep(params.reply_ep, EpRights::Recv);
        (send, recv)
    }

    /// Spawn `apps/rune-stackless` with its mandatory pre-activation Slot 3
    /// `ImageRead(unit_mod_id)` installed atomically inside `ConstructAddressSpace`
    /// (`ARCH-QA-LOG QA-021 §1c`).
    fn spawn_rune_stackless(
        &mut self,
        params: &SpawnParams<'_>,
        unit_mod_id: ModuleId,
        synth_va_base: u64,
        initial_frame: Option<&[u8]>,
    ) -> (CapSlot, CapSlot) {
        self.cmd_create_process(params.pid, params.epoch, params.domain);
        let mutations = [
            SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: params.req_ep,
                    rights: EpRights::Recv,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: params.reply_ep,
                    rights: EpRights::Send,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(3),
                op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                    module_id: unit_mod_id,
                }),
            },
        ];
        self.cmd_construct_with_mutations(&ConstructSpec {
            pid: params.pid,
            epoch: params.epoch,
            manifest: params.manifest,
            budget: params.budget,
            elf_mod_id: params.elf_mod_id,
            synth_va_base,
            initial_frame,
            mutations: &mutations,
        });
        self.cmd_activate_process(params.pid, params.epoch, params.req_ep);

        let send = self.install_core_ep(params.req_ep, EpRights::Send);
        let recv = self.install_core_ep(params.reply_ep, EpRights::Recv);
        (send, recv)
    }

    fn spawn_parsed_elf(&mut self, params: &SpawnParams<'_>) -> (CapSlot, CapSlot) {
        self.spawn_rehydrated_elf(params, 0, None)
    }

    fn spawn_berth_from_prebaked(
        &mut self,
        berth_epoch: Epoch,
        berth_elf_mod: ModuleId,
        man_len: usize,
    ) -> (CapSlot, CapSlot) {
        let mut manifest = EMPTY_MANIFEST;
        manifest
            .decode_exact_into(&self.berth_manifest_wire[..man_len])
            .unwrap_or_else(|_| abort_step(21, 1));
        manifest.pid = BERTH_PID;
        manifest.epoch = berth_epoch;

        if validate_manifest(&manifest, &BERTH_BUDGET, &CorePolicyBounds::v0_6_default()).is_err() {
            abort_step(21, 2);
        }

        self.spawn_parsed_elf(&SpawnParams {
            pid: BERTH_PID,
            epoch: berth_epoch,
            domain: BERTH_DOMAIN,
            manifest: &manifest,
            budget: BERTH_BUDGET,
            req_ep: BERTH_CMD_EP,
            reply_ep: BERTH_REPLY_EP,
            elf_mod_id: berth_elf_mod,
        })
    }

    fn bootstrap_berth(
        &mut self,
        berth_elf_mod: ModuleId,
        berth_manifest_mod: ModuleId,
    ) -> (CapSlot, CapSlot, usize) {
        self.ensure_domain(BERTH_DOMAIN, DomainPolicy::BERTH_ZERO_PRIVILEGE);

        let berth_man_slot = self.stage_core_image(berth_manifest_mod);
        let man_len = read_image_cap(berth_man_slot, self.berth_manifest_wire)
            .unwrap_or_else(|st| abort_step(30, st as u64));

        self.create_bridged_ep(BERTH_CMD_EP, BERTH_DOMAIN, CORE_DOMAIN);
        self.create_bridged_ep(BERTH_REPLY_EP, CORE_DOMAIN, BERTH_DOMAIN);
        let (berth_cmd, berth_reply) =
            self.spawn_berth_from_prebaked(Epoch::INITIAL, berth_elf_mod, man_len);
        (berth_cmd, berth_reply, man_len)
    }

    fn parse_elf_via_berth(
        &mut self,
        berth_cmd: CapSlot,
        berth_reply: CapSlot,
        target_pid: ProcessId,
        elf_mod_id: ModuleId,
        out_manifest: &mut ManifestBuf,
    ) -> usize {
        self.send_berth_parse_req_leased(
            berth_cmd,
            berth_reply,
            target_pid,
            Epoch::INITIAL,
            elf_mod_id,
            0,
        );

        let meta = match syscall_recv(berth_reply, RecvMode::Blocking, self.wire_rx) {
            Ok(m) => m,
            Err(st) => abort_step(70, st as u64),
        };
        let len = meta.len as usize;
        if meta.tag != BERTH_PARSE_REPLY_TAG {
            abort_step(70, meta.tag as u64);
        }
        match BerthEvent::decode_exact_into(&self.wire_rx[..len], out_manifest) {
            Ok(DecodedBerthEvent::ImageParsed { pid, epoch })
                if pid == target_pid && epoch == Epoch::INITIAL =>
            {
                len
            }
            _ => abort_step(71, target_pid.get()),
        }
    }

    fn echo_ping_pong(
        &mut self,
        send_slot: CapSlot,
        recv_slot: CapSlot,
        payload: &[u8],
        expected_counter: u32,
    ) -> u32 {
        if let Err(st) = syscall_send(send_slot, ECHO_PING_TAG, payload, None, 0) {
            abort_step(22, st as u64);
        }
        let meta = match syscall_recv(recv_slot, RecvMode::Blocking, self.bulk_rx) {
            Ok(m) => m,
            Err(st) => abort_step(23, st as u64),
        };
        let len = meta.len as usize;
        if meta.tag != ECHO_PONG_TAG || len != payload.len() + 4 {
            abort_step(24, ((meta.tag as u64) << 32) | (len as u64));
        }
        let counter = u32::from_le_bytes([
            self.bulk_rx[0],
            self.bulk_rx[1],
            self.bulk_rx[2],
            self.bulk_rx[3],
        ]);
        if counter != expected_counter || &self.bulk_rx[4..len] != payload {
            abort_step(25, counter as u64);
        }
        counter
    }
}

struct SpawnParams<'a> {
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainId,
    manifest: &'a ManifestBuf,
    budget: ResourceBudget,
    req_ep: EndpointId,
    reply_ep: EndpointId,
    elf_mod_id: ModuleId,
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    abort_step(0xFFFF, 0xFFFF)
}

fn trace_info(event_id: u32, args: &[u64; 4]) {
    let _ = syscall_trace(&TraceRecord::new(event_id, TraceLevel::Info, 0, args));
}

fn trace_warn(event_id: u32, args: &[u64; 4]) {
    let _ = syscall_trace(&TraceRecord::new(event_id, TraceLevel::Warn, 0, args));
}

fn abort_step(step: u64, code: u64) -> ! {
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_CORE_ABORT,
        TraceLevel::Error,
        0,
        &[step, code, 0, 0],
    ));
    unsafe { asm!("ud2", options(noreturn)) }
}

fn decode_snapshot(buf: &[u8], index: usize) -> ProcessSnapshotRecord {
    let base = index * PROCESS_SNAPSHOT_WIRE_SIZE;
    ProcessSnapshotRecord::decode_exact(&buf[base..base + PROCESS_SNAPSHOT_WIRE_SIZE])
        .unwrap_or_else(|_| abort_step(5, index as u64))
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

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

fn try_find_module(auth: CapSlot, name: &str) -> Option<ModuleId> {
    match syscall_cap_invoke(
        auth,
        cap_invoke::FIND_BOOT_MODULE,
        name.as_ptr() as usize as u64,
        name.len() as u64,
        0,
    ) {
        Ok(id) => u32::try_from(id).ok().and_then(ModuleId::new),
        Err(SyscallStatus::NotFound) => None,
        Err(st) => abort_step(10, st as u64),
    }
}

fn find_module(auth: CapSlot, name: &str) -> ModuleId {
    match try_find_module(auth, name) {
        Some(id) => id,
        None => abort_step(10, SyscallStatus::NotFound as u64),
    }
}

fn wait_for_fault_event(
    auth: CapSlot,
    expected_pid: ProcessId,
    expected_epoch: Epoch,
) -> (FaultKind, u64) {
    let mut evt_buf = [0u8; 64];
    for _ in 0..256 {
        match syscall_cap_invoke(
            auth,
            cap_invoke::POP_KERNEL_EVENT,
            evt_buf.as_mut_ptr() as usize as u64,
            evt_buf.len() as u64,
            0,
        ) {
            Ok(n) => {
                if let Ok(KernelEvent::Fault(f)) = KernelEvent::decode_exact(&evt_buf[..n as usize])
                    && f.pid == expected_pid
                    && f.epoch == expected_epoch
                {
                    return (f.fault, f.instruction_pointer);
                }
            }
            Err(SyscallStatus::WouldBlock) => {
                let _ = syscall_yield();
            }
            Err(st) => abort_step(19, st as u64),
        }
    }
    abort_step(19, 0xDEAD)
}

fn wait_for_exit_event(auth: CapSlot, expected_pid: ProcessId, expected_epoch: Epoch) -> i32 {
    let mut evt_buf = [0u8; 64];
    for _ in 0..512 {
        match syscall_cap_invoke(
            auth,
            cap_invoke::POP_KERNEL_EVENT,
            evt_buf.as_mut_ptr() as usize as u64,
            evt_buf.len() as u64,
            0,
        ) {
            Ok(n) => {
                if let Ok(KernelEvent::ProcessExited(ex)) =
                    KernelEvent::decode_exact(&evt_buf[..n as usize])
                    && ex.pid == expected_pid
                    && ex.epoch == expected_epoch
                {
                    return ex.exit_code;
                }
            }
            Err(SyscallStatus::WouldBlock) => {
                let _ = syscall_yield();
            }
            Err(st) => abort_step(19, 0x100 | (st as u64)),
        }
    }
    abort_step(19, 0xE017)
}

/// Capture a stackless process's continuation strictly in `LivePhase::QuiescentAwait`
/// (ZERO `SuspendProcess`!), retrying transiently on `InvalidState` while a remote
/// SMP core finishes unwinding its `poll_step` into `OpSelector::PollPark` (`QA-021 §3b`).
fn capture_quiescent_frame(
    auth: CapSlot,
    target_pid: ProcessId,
    target_epoch: Epoch,
    expected_schema_hash: &[u8; 32],
    expected_frame_bytes: u32,
    dst: &mut [u8],
    err_step: u64,
) -> (usize, CapturedFrameHeader) {
    let mut cap_len = 0usize;
    let mut captured = false;
    for _ in 0..2_048 {
        match syscall_capture_frame(auth, target_pid, target_epoch, dst) {
            Ok(n) => {
                cap_len = n;
                captured = true;
                break;
            }
            Err(SyscallStatus::InvalidState) => {
                let _ = syscall_yield();
            }
            Err(st) => abort_step(err_step, st as u64),
        }
    }
    if !captured || cap_len < CAPTURED_FRAME_HEADER_SIZE {
        abort_step(err_step, 0xF000 | (cap_len as u64));
    }
    let hdr = CapturedFrameHeader::decode_exact(&dst[..CAPTURED_FRAME_HEADER_SIZE])
        .unwrap_or_else(|_| abort_step(err_step, 0xF100));
    if hdr.magic != CAPTURED_FRAME_MAGIC
        || hdr.version != CAPTURED_FRAME_VERSION
        || hdr.prior_epoch != target_epoch
        || hdr.frame_bytes != expected_frame_bytes
        || cap_len != CAPTURED_FRAME_HEADER_SIZE + (expected_frame_bytes as usize)
        || !ct_eq_32(&hdr.schema_hash, expected_schema_hash)
    {
        abort_step(
            err_step,
            ((cap_len as u64) << 32) | ((hdr.resume_state as u64) << 16) | (hdr.frame_bytes as u64),
        );
    }
    (cap_len, hdr)
}

/// Persist an arbitrary-length captured stackless continuation image across
/// contiguous `VFS_FILE_BLOCK_SIZE` (64 B) files starting at `base_file_id`.
fn vfs_write_frame_chunks(vfs_send: CapSlot, vfs_recv: CapSlot, base_file_id: u32, payload: &[u8]) {
    let mut offset = 0usize;
    let mut idx = 0u32;
    while offset < payload.len() {
        let mut block = [0u8; VFS_FILE_BLOCK_SIZE];
        let take = (payload.len() - offset).min(VFS_FILE_BLOCK_SIZE);
        block[..take].copy_from_slice(&payload[offset..offset + take]);
        let _ = send_vfs_cmd(
            vfs_send,
            vfs_recv,
            &VfsClientCmd::WriteFile {
                file_id: base_file_id + idx,
                data: block,
            },
        );
        offset += take;
        idx += 1;
    }
}

/// Reassemble an arbitrary-length captured stackless continuation image from
/// contiguous `VFS_FILE_BLOCK_SIZE` (64 B) files starting at `base_file_id`.
fn vfs_read_frame_chunks(vfs_send: CapSlot, vfs_recv: CapSlot, base_file_id: u32, dst: &mut [u8]) {
    let mut offset = 0usize;
    let mut idx = 0u32;
    while offset < dst.len() {
        let rep = send_vfs_cmd(
            vfs_send,
            vfs_recv,
            &VfsClientCmd::ReadFile {
                file_id: base_file_id + idx,
            },
        );
        let take = (dst.len() - offset).min(VFS_FILE_BLOCK_SIZE);
        dst[offset..offset + take].copy_from_slice(&rep.file_data[..take]);
        offset += take;
        idx += 1;
    }
}

fn rune_sl_send_add(send_ep: CapSlot, reply_ep: CapSlot, w0: i64, w1: i64, err_step: u64) -> (i64, i64) {
    let mut tx = [0u8; 16];
    tx[0..8].copy_from_slice(&w0.to_le_bytes());
    tx[8..16].copy_from_slice(&w1.to_le_bytes());
    if let Err(st) = syscall_send(send_ep, RUNE_SL_CMD_ADD_TAG, &tx, None, 0) {
        abort_step(err_step, st as u64);
    }
    let mut rx = [0u8; 32];
    let meta = match syscall_recv(reply_ep, RecvMode::Blocking, &mut rx) {
        Ok(m) => m,
        Err(st) => abort_step(err_step, 0x100 | (st as u64)),
    };
    let len = meta.len as usize;
    if meta.tag != RUNE_SL_REPLY_TAG || len < 16 {
        abort_step(err_step, ((meta.tag as u64) << 32) | (len as u64));
    }
    (read_u64_le(&rx, 0) as i64, read_u64_le(&rx, 8) as i64)
}

fn run_fresh_boot_gates(ctx: &mut CoreCtx<'_>) -> ! {
    let berth_elf_mod = find_module(ctx.auth, "berth.elf");
    let berth_manifest_mod = find_module(ctx.auth, "berth.manifest");
    let echo_elf_mod = find_module(ctx.auth, "echo-stackless.elf");
    let hostile_elf_mod = find_module(ctx.auth, "bad-hostile.elf");

    // ── GATE 1: 3-Actor Ring-3 Walkthrough (Core -> Berth [LeaseUntilReply] -> Echo-Stackless) ──
    let (berth_cmd_e1, berth_reply_e1, man_len) =
        ctx.bootstrap_berth(berth_elf_mod, berth_manifest_mod);
    trace_info(
        TRACE_GATE1_BERTH_SPAWNED,
        &[
            BERTH_PID.get(),
            1,
            berth_cmd_e1.0 as u64,
            berth_reply_e1.0 as u64,
        ],
    );

    ctx.ensure_domain(ECHO_DOMAIN, WORKER_DOMAIN_POLICY);
    ctx.create_bridged_ep(ECHO_REQ_EP, ECHO_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(ECHO_REPLY_EP, CORE_DOMAIN, ECHO_DOMAIN);

    let mut echo_manifest = EMPTY_MANIFEST;
    let reply_len = ctx.parse_elf_via_berth(
        berth_cmd_e1,
        berth_reply_e1,
        ECHO_PID,
        echo_elf_mod,
        &mut echo_manifest,
    );
    *ctx.echo_manifest = echo_manifest;
    trace_info(
        TRACE_GATE1_ECHO_PARSED,
        &[
            ECHO_PID.get(),
            1,
            echo_manifest.segment_count as u64,
            reply_len as u64,
        ],
    );

    if validate_manifest(&echo_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_6_default()).is_err() {
        abort_step(33, 1);
    }
    let (echo_send_e1, echo_recv_e1) = ctx.spawn_parsed_elf(&SpawnParams {
        pid: ECHO_PID,
        epoch: Epoch::INITIAL,
        domain: ECHO_DOMAIN,
        manifest: &echo_manifest,
        budget: ECHO_BUDGET,
        req_ep: ECHO_REQ_EP,
        reply_ep: ECHO_REPLY_EP,
        elf_mod_id: echo_elf_mod,
    });

    let c1 = ctx.echo_ping_pong(echo_send_e1, echo_recv_e1, b"HALOS-M2-PING-E1", 2);

    for (i, b) in ctx.bulk_tx.iter_mut().enumerate() {
        *b = (((i * 73 + 19) ^ (i >> 3)) & 0xFF) as u8;
    }
    let mut bulk_copy = [0u8; 1024];
    bulk_copy.copy_from_slice(ctx.bulk_tx);
    let c2 = ctx.echo_ping_pong(echo_send_e1, echo_recv_e1, &bulk_copy, 3);
    trace_info(TRACE_GATE1_PASSED, &[16, 1024, c1 as u64, c2 as u64]);

    // ── GATE 2: Ring-3 `#PF` Fault, Stale-Epoch Cap Proof, & Restart at Epoch(2) ──
    if let Err(st) = syscall_send(echo_send_e1, ECHO_FAULT_TAG, b"FAULT", None, 0) {
        abort_step(40, st as u64);
    }
    let (fault_kind, fault_ip) = wait_for_fault_event(ctx.auth, ECHO_PID, Epoch::INITIAL);
    if fault_kind != FaultKind::PageFault {
        abort_step(41, fault_kind as u64);
    }
    trace_info(
        TRACE_GATE2_ECHO_FAULT_OBSERVED,
        &[ECHO_PID.get(), 1, fault_kind as u64, fault_ip],
    );

    ctx.cmd_destroy_process(ECHO_PID, Epoch::INITIAL);
    ctx.close_ep(ECHO_REQ_EP);
    ctx.close_ep(ECHO_REPLY_EP);
    ctx.create_bridged_ep(ECHO_REQ_EP, ECHO_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(ECHO_REPLY_EP, CORE_DOMAIN, ECHO_DOMAIN);

    match syscall_send(echo_send_e1, ECHO_PING_TAG, b"STALE-E1", None, 0) {
        Err(SyscallStatus::StaleEpoch) => {
            trace_info(
                TRACE_GATE2_STALE_CAP_REJECTED,
                &[SyscallStatus::StaleEpoch as u64, 0, 0, 0],
            );
        }
        other => abort_step(42, other.err().map_or(0, |s| s as u64)),
    }

    echo_manifest.epoch = epc(2);
    let (echo_send_e2, echo_recv_e2) = ctx.spawn_parsed_elf(&SpawnParams {
        pid: ECHO_PID,
        epoch: epc(2),
        domain: ECHO_DOMAIN,
        manifest: &echo_manifest,
        budget: ECHO_BUDGET,
        req_ep: ECHO_REQ_EP,
        reply_ep: ECHO_REPLY_EP,
        elf_mod_id: echo_elf_mod,
    });

    let c_e2 = ctx.echo_ping_pong(echo_send_e2, echo_recv_e2, b"HALOS-M2-PING-E2", 2);
    trace_info(TRACE_GATE2_PASSED, &[2, c_e2 as u64, 0, 0]);

    // ── GATE 3: Berth Compromise Containment (Hostile ELF + `#UD` Crash & Restart) ──
    ctx.send_berth_parse_req_leased(
        berth_cmd_e1,
        berth_reply_e1,
        HOSTILE_TARGET_PID,
        Epoch::INITIAL,
        hostile_elf_mod,
        0,
    );
    let h_meta = match syscall_recv(berth_reply_e1, RecvMode::Blocking, ctx.wire_rx) {
        Ok(m) => m,
        Err(st) => abort_step(50, st as u64),
    };
    if h_meta.tag != BERTH_PARSE_REPLY_TAG {
        abort_step(50, h_meta.tag as u64);
    }
    let parse_err_disc = match BerthEvent::decode_exact_into(
        &ctx.wire_rx[..h_meta.len as usize],
        ctx.manifest_scratch,
    ) {
        Ok(DecodedBerthEvent::ParseFailed(pf))
            if pf.pid == HOSTILE_TARGET_PID && pf.epoch == Epoch::INITIAL =>
        {
            pf.reason as u64
        }
        _ => abort_step(51, 1),
    };
    trace_info(TRACE_GATE3_HOSTILE_REJECTED, &[parse_err_disc, 0, 0, 0]);

    ctx.send_berth_parse_req_leased(
        berth_cmd_e1,
        berth_reply_e1,
        HOSTILE_TARGET_PID,
        Epoch::INITIAL,
        hostile_elf_mod,
        1,
    );
    let (b_fault_kind, b_fault_ip) = wait_for_fault_event(ctx.auth, BERTH_PID, Epoch::INITIAL);
    if b_fault_kind != FaultKind::IllegalInstruction {
        abort_step(52, b_fault_kind as u64);
    }
    trace_info(
        TRACE_GATE3_BERTH_CRASH_OBSERVED,
        &[BERTH_PID.get(), 1, b_fault_kind as u64, b_fault_ip],
    );

    ctx.cmd_destroy_process(BERTH_PID, Epoch::INITIAL);
    ctx.close_ep(BERTH_CMD_EP);
    ctx.close_ep(BERTH_REPLY_EP);
    ctx.create_bridged_ep(BERTH_CMD_EP, BERTH_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(BERTH_REPLY_EP, CORE_DOMAIN, BERTH_DOMAIN);

    let (berth_cmd_e2, berth_reply_e2) =
        ctx.spawn_berth_from_prebaked(epc(2), berth_elf_mod, man_len);

    ctx.send_berth_parse_req_leased(
        berth_cmd_e2,
        berth_reply_e2,
        ECHO_PID,
        epc(2),
        echo_elf_mod,
        0,
    );
    let r2_meta = match syscall_recv(berth_reply_e2, RecvMode::Blocking, ctx.wire_rx) {
        Ok(m) => m,
        Err(st) => abort_step(53, st as u64),
    };
    if r2_meta.tag != BERTH_PARSE_REPLY_TAG {
        abort_step(53, r2_meta.tag as u64);
    }
    let reparsed_segs = match BerthEvent::decode_exact_into(
        &ctx.wire_rx[..r2_meta.len as usize],
        ctx.manifest_scratch,
    ) {
        Ok(DecodedBerthEvent::ImageParsed { pid, epoch })
            if pid == ECHO_PID && epoch == epc(2) =>
        {
            ctx.manifest_scratch.segment_count as u64
        }
        _ => abort_step(54, 1),
    };
    trace_info(TRACE_GATE3_PASSED, &[2, reparsed_segs, 0, 0]);

    // ── GATE 4 Trigger: Deliberate Core Self-Fault while Berth & Echo are LIVE! ──
    trace_warn(TRACE_CORE_TRIGGER_SELF_FAULT, &[1, 3, 0, 0]);
    unsafe { asm!("ud2", options(noreturn)) }
}

fn run_recovery_boot_gate(ctx: &mut CoreCtx<'_>, snap_buf: &[u8], snap_count: usize) -> ! {
    let my_epoch = ctx.core_epoch.get();
    if try_find_module(ctx.auth, "sentinel-logic.elf").is_some() {
        let mut live_non_core = 0u64;
        let mut found_berth_epoch = 0u64;
        let mut found_survivor_epoch = 0u64;
        for i in 0..snap_count {
            let s = decode_snapshot(snap_buf, i);
            if s.pid != CORE_PID && !matches!(s.state, ProcessState::Faulted | ProcessState::Exited) {
                live_non_core += 1;
            }
            if s.pid == BERTH_PID && !matches!(s.state, ProcessState::Faulted | ProcessState::Exited) {
                found_berth_epoch = s.epoch.get();
            } else if s.pid == SURVIVOR_PID && !matches!(s.state, ProcessState::Faulted | ProcessState::Exited) {
                found_survivor_epoch = s.epoch.get();
            }
        }
        if my_epoch < 2 || live_non_core == 0 {
            abort_step(61, (my_epoch << 16) | live_non_core);
        }
        trace_info(
            TRACE_GATE4_RECONCILED,
            &[my_epoch, live_non_core, found_berth_epoch, found_survivor_epoch],
        );
        trace_info(
            CORE_M3_ALL_GATES_PASSED,
            &[my_epoch, live_non_core, found_berth_epoch, found_survivor_epoch],
        );
        loop {
            let _ = syscall_yield();
        }
    }

    // M2 Gate 4 recovery reconciliation.
    let mut found_berth_epoch = 0u64;
    let mut found_echo_epoch = 0u64;
    let mut found_echo_ep = 0u64;

    for i in 0..snap_count {
        let s = decode_snapshot(snap_buf, i);
        if s.pid == BERTH_PID && s.domain == BERTH_DOMAIN && !matches!(s.state, ProcessState::Faulted | ProcessState::Exited) {
            found_berth_epoch = s.epoch.get();
        } else if s.pid == ECHO_PID && s.domain == ECHO_DOMAIN && !matches!(s.state, ProcessState::Faulted | ProcessState::Exited)
        {
            found_echo_epoch = s.epoch.get();
            found_echo_ep = s.entry_endpoint;
        }
    }

    if my_epoch != 2
        || found_berth_epoch != 2
        || found_echo_epoch != 2
        || found_echo_ep != ECHO_REQ_EP.get()
    {
        abort_step(
            60,
            (my_epoch << 16) | (found_echo_epoch << 8) | found_berth_epoch,
        );
    }

    trace_info(
        TRACE_GATE4_RECONCILED,
        &[my_epoch, snap_count as u64, found_echo_epoch, found_berth_epoch],
    );

    let echo_send = ctx.install_core_ep(ECHO_REQ_EP, EpRights::Send);
    let echo_recv = ctx.install_core_ep(ECHO_REPLY_EP, EpRights::Recv);
    let c_post = ctx.echo_ping_pong(echo_send, echo_recv, b"HALOS-M2-POST-RECOVERY", 3);

    trace_info(
        CORE_M2_ALL_GATES_PASSED,
        &[my_epoch, c_post as u64, snap_count as u64, 0],
    );

    loop {
        let _ = syscall_yield();
    }
}

fn logic_try_load_unit(
    logic_cmd: CapSlot,
    logic_reply: CapSlot,
    unit_slot: CapSlot,
) -> LogicLoadReply {
    let mut tx = [0u8; 16];
    let req = LogicLoadReq {
        unit_cap_slot: unit_slot,
    };
    let tx_len = req.encode_to_slice(&mut tx).unwrap_or_else(|_| abort_step(72, 1));
    if let Err(st) = syscall_send(logic_cmd, LOGIC_LOAD_UNIT_TAG, &tx[..tx_len], None, 0) {
        abort_step(72, st as u64);
    }
    let mut rx = [0u8; 32];
    let meta = match syscall_recv(logic_reply, RecvMode::Blocking, &mut rx) {
        Ok(m) => m,
        Err(st) => abort_step(73, st as u64),
    };
    let len = meta.len as usize;
    if meta.tag != LOGIC_LOAD_REPLY_TAG {
        abort_step(73, ((meta.tag as u64) << 32) | (len as u64));
    }
    LogicLoadReply::decode_exact(&rx[..len]).unwrap_or_else(|_| abort_step(73, 0xBAD))
}

fn logic_load_unit(
    ctx: &CoreCtx<'_>,
    logic_epoch: Epoch,
    logic_cmd: CapSlot,
    logic_reply: CapSlot,
    target_slot: CapSlot,
    unit_mod_id: ModuleId,
) -> LogicLoadReply {
    ctx.rebind_mutations(
        LOGIC_PID,
        logic_epoch,
        &[SlotMutation {
            target_slot,
            op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                module_id: unit_mod_id,
            }),
        }],
    );
    let reply = logic_try_load_unit(logic_cmd, logic_reply, target_slot);
    if reply.status != 0 {
        abort_step(74, reply.status as u64);
    }
    reply
}

fn logic_eval_event(
    logic_cmd: CapSlot,
    logic_reply: CapSlot,
    req: &LogicPolicyReq,
) -> LogicActionReply {
    let mut tx = [0u8; 512];
    let tx_len = req.encode_to_slice(&mut tx).unwrap_or_else(|_| abort_step(75, 1));
    if let Err(st) = syscall_send(logic_cmd, LOGIC_POLICY_EVENT_TAG, &tx[..tx_len], None, 0) {
        abort_step(75, st as u64);
    }
    let mut rx = [0u8; 4096];
    let meta = match syscall_recv(logic_reply, RecvMode::Blocking, &mut rx) {
        Ok(m) => m,
        Err(st) => abort_step(76, st as u64),
    };
    let len = meta.len as usize;
    if meta.tag != LOGIC_ACTION_REPLY_TAG {
        abort_step(76, ((meta.tag as u64) << 32) | (len as u64));
    }
    LogicActionReply::decode_exact(&rx[..len]).unwrap_or_else(|_| abort_step(76, 0xBAD))
}

#[derive(Copy, Clone)]
struct WorkerSpec {
    pid: ProcessId,
    domain: DomainId,
    req_ep: EndpointId,
    reply_ep: EndpointId,
}

fn spawn_echo_worker(
    ctx: &mut CoreCtx<'_>,
    spec: &WorkerSpec,
    epoch: Epoch,
    echo_elf_mod: ModuleId,
) -> (CapSlot, CapSlot) {
    let mut manifest = *ctx.echo_manifest;
    manifest.pid = spec.pid;
    manifest.epoch = epoch;

    ctx.spawn_parsed_elf(&SpawnParams {
        pid: spec.pid,
        epoch,
        domain: spec.domain,
        manifest: &manifest,
        budget: ECHO_BUDGET,
        req_ep: spec.req_ep,
        reply_ep: spec.reply_ep,
        elf_mod_id: echo_elf_mod,
    })
}

fn rotate_worker_eps(ctx: &CoreCtx<'_>, spec: &WorkerSpec) {
    ctx.close_ep(spec.req_ep);
    ctx.close_ep(spec.reply_ep);
    ctx.create_bridged_ep(spec.req_ep, spec.domain, CORE_DOMAIN);
    ctx.create_bridged_ep(spec.reply_ep, CORE_DOMAIN, spec.domain);
}

fn run_m3_supervision_gates(ctx: &mut CoreCtx<'_>, logic_elf_mod: ModuleId) -> ! {
    let berth_elf_mod = find_module(ctx.auth, "berth.elf");
    let berth_manifest_mod = find_module(ctx.auth, "berth.manifest");
    let echo_elf_mod = find_module(ctx.auth, "echo-stackless.elf");
    let default_policy_mod = find_module(ctx.auth, "default_policy.unit");
    let policy_v2_mod = find_module(ctx.auth, "policy_v2.unit");
    let rune_sl_elf_mod = find_module(ctx.auth, "rune-stackless.elf");
    let counter_unit_mod = find_module(ctx.auth, "counter.unit");
    let rune_sf_elf_mod = find_module(ctx.auth, "rune-stackful.elf");
    let worker_unit_mod = find_module(ctx.auth, "worker.unit");

    // ── M3 STEP 1: Spawn Ring-3 Berth & Ring-3 Sentinel-Logic (Epoch 1) ──
    let (berth_cmd, berth_reply, _man_len) =
        ctx.bootstrap_berth(berth_elf_mod, berth_manifest_mod);

    let mut logic_manifest = EMPTY_MANIFEST;
    let _ = ctx.parse_elf_via_berth(
        berth_cmd,
        berth_reply,
        LOGIC_PID,
        logic_elf_mod,
        &mut logic_manifest,
    );
    *ctx.logic_manifest = logic_manifest;
    if logic_manifest.abi != ProgramAbi::halos_native_stackful(16)
        || validate_manifest(&logic_manifest, &LOGIC_BUDGET, &CorePolicyBounds::v0_6_default())
            .is_err()
    {
        abort_step(81, 1);
    }

    ctx.ensure_domain(LOGIC_DOMAIN, DomainPolicy::LOGIC_SANDBOX);
    ctx.create_bridged_ep(LOGIC_CMD_EP, LOGIC_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(LOGIC_REPLY_EP, CORE_DOMAIN, LOGIC_DOMAIN);
    let (logic_cmd_e1, logic_reply_e1) = ctx.spawn_parsed_elf(&SpawnParams {
        pid: LOGIC_PID,
        epoch: Epoch::INITIAL,
        domain: LOGIC_DOMAIN,
        manifest: &logic_manifest,
        budget: LOGIC_BUDGET,
        req_ep: LOGIC_CMD_EP,
        reply_ep: LOGIC_REPLY_EP,
        elf_mod_id: logic_elf_mod,
    });

    // Load `default_policy.unit` into Ring-3 Sentinel-Logic Slot 3 via atomic RebindCapabilities.
    let v1_unit_slot = CapSlot(3);
    let v1_reply = logic_load_unit(
        ctx,
        Epoch::INITIAL,
        logic_cmd_e1,
        logic_reply_e1,
        v1_unit_slot,
        default_policy_mod,
    );
    if v1_reply.unit_len == 0 || v1_reply.global_slots != 6 {
        abort_step(
            82,
            ((v1_reply.unit_len as u64) << 16) | (v1_reply.global_slots as u64),
        );
    }

    let fuel_probe = logic_eval_event(
        logic_cmd_e1,
        logic_reply_e1,
        &LogicPolicyReq {
            event: PolicyEvent::new(
                PolicyEventKind::Fault,
                HOSTILE_TARGET_PID,
                Epoch::INITIAL,
                GROUP2_DOMAIN,
                Some(grp(99)),
                0,
                1,
            ),
            fuel: 3,
        },
    );
    if fuel_probe.vm_status != LogicVmStatus::FuelExhausted || !fuel_probe.batch.is_empty() {
        abort_step(83, fuel_probe.vm_status as u64);
    }
    trace_info(
        TRACE_M3_STEP1_LOGIC_READY,
        &[
            LOGIC_PID.get(),
            1,
            v1_reply.unit_len as u64,
            v1_reply.global_slots as u64,
        ],
    );

    // ── M3 STEP 2: Topology-Backed OTP `one_for_all` Group 2 Restart + Escalation (Gate 3) ──
    let mut echo_manifest = EMPTY_MANIFEST;
    let _ = ctx.parse_elf_via_berth(
        berth_cmd,
        berth_reply,
        WORKER_A_PID,
        echo_elf_mod,
        &mut echo_manifest,
    );
    *ctx.echo_manifest = echo_manifest;
    if validate_manifest(&echo_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_6_default()).is_err() {
        abort_step(84, 1);
    }

    let workers = [
        WorkerSpec {
            pid: WORKER_A_PID,
            domain: GROUP2_DOMAIN,
            req_ep: WORKER_A_REQ_EP,
            reply_ep: WORKER_A_REPLY_EP,
        },
        WorkerSpec {
            pid: WORKER_B_PID,
            domain: GROUP2_DOMAIN,
            req_ep: WORKER_B_REQ_EP,
            reply_ep: WORKER_B_REPLY_EP,
        },
    ];

    ctx.ensure_domain(GROUP2_DOMAIN, WORKER_DOMAIN_POLICY);
    let g2_id = grp(2);
    if ctx.topo.create_domain(GROUP2_DOMAIN, true).is_err()
        || ctx.topo.create_group(g2_id, GROUP2_DOMAIN).is_err()
    {
        abort_step(84, 2);
    }
    for spec in &workers {
        if ctx
            .topo
            .create_node(
                spec.pid,
                Epoch::INITIAL,
                GROUP2_DOMAIN,
                ECHO_BUDGET,
                Some(spec.req_ep),
            )
            .is_err()
            || ctx.topo.add_to_group(spec.pid, g2_id).is_err()
        {
            abort_step(84, 3);
        }
        ctx.create_bridged_ep(spec.req_ep, spec.domain, CORE_DOMAIN);
        ctx.create_bridged_ep(spec.reply_ep, CORE_DOMAIN, spec.domain);
    }
    if ctx.topo.verify_invariants().is_err() {
        abort_step(84, 4);
    }

    let mut worker_eps = [
        spawn_echo_worker(ctx, &workers[0], Epoch::INITIAL, echo_elf_mod),
        spawn_echo_worker(ctx, &workers[1], Epoch::INITIAL, echo_elf_mod),
    ];

    let _ = ctx.echo_ping_pong(worker_eps[0].0, worker_eps[0].1, b"G2-WA-E1", 2);
    let _ = ctx.echo_ping_pong(worker_eps[1].0, worker_eps[1].1, b"G2-WB-E1", 2);

    for attempt in 1..=3u64 {
        let cur_epoch = epc(attempt);
        if let Err(st) = syscall_send(worker_eps[0].0, ECHO_FAULT_TAG, b"G2-FAULT", None, 0) {
            abort_step(85, st as u64);
        }
        let (fkind, _fip) = wait_for_fault_event(ctx.auth, workers[0].pid, cur_epoch);
        if fkind != FaultKind::PageFault {
            abort_step(86, fkind as u64);
        }

        // Populate ordered `group_members` directly from authoritative `Topology` (zero PID math!).
        let members = ctx
            .topo
            .group_members(g2_id)
            .unwrap_or_else(|_| abort_step(87, 1));
        let mut member_pids = [CORE_PID; 4];
        let mut member_count = 0usize;
        for m in members.iter().flatten() {
            if member_count < member_pids.len() {
                member_pids[member_count] = *m;
                member_count += 1;
            }
        }
        if member_count != 2 {
            abort_step(87, member_count as u64);
        }

        let policy_ev = PolicyEvent::new(
            PolicyEventKind::Fault,
            workers[0].pid,
            cur_epoch,
            GROUP2_DOMAIN,
            Some(g2_id),
            fkind as u32,
            attempt * 100,
        )
        .with_group_members(&member_pids[..member_count])
        .unwrap_or_else(|_| abort_step(87, 2));

        let reply = logic_eval_event(
            logic_cmd_e1,
            logic_reply_e1,
            &LogicPolicyReq {
                event: policy_ev,
                fuel: 10_000,
            },
        );
        if reply.vm_status != LogicVmStatus::Ok {
            abort_step(87, reply.vm_status as u64);
        }
        let actions = reply.batch.actions();

        if attempt <= 2 {
            if actions.len() != 2 {
                abort_step(88, actions.len() as u64);
            }
            let next_epoch = epc(attempt + 1);
            let mut restarted = 0usize;
            for act in actions.iter().flatten() {
                let TopologyAction::RestartProcess {
                    target,
                    mode,
                    reason_hint,
                } = *act
                else {
                    abort_step(88, 1);
                };
                if mode != RestartMode::RehydrateIfAvailable || reason_hint != 0x2001 {
                    abort_step(88, reason_hint as u64);
                }
                let idx = workers
                    .iter()
                    .position(|w| w.pid == target)
                    .unwrap_or_else(|| abort_step(88, target.get()));
                ctx.cmd_destroy_process(workers[idx].pid, cur_epoch);
                rotate_worker_eps(ctx, &workers[idx]);
                worker_eps[idx] = spawn_echo_worker(ctx, &workers[idx], next_epoch, echo_elf_mod);
                let _ = ctx.echo_ping_pong(worker_eps[idx].0, worker_eps[idx].1, b"G2-OK", 2);

                if ctx.topo.destroy_node(target).is_err()
                    || ctx
                        .topo
                        .create_node(
                            target,
                            next_epoch,
                            GROUP2_DOMAIN,
                            ECHO_BUDGET,
                            Some(workers[idx].req_ep),
                        )
                        .is_err()
                    || ctx.topo.add_to_group(target, g2_id).is_err()
                {
                    abort_step(88, 3);
                }
                restarted += 1;
            }
            if restarted != 2 || ctx.topo.verify_invariants().is_err() {
                abort_step(88, 4);
            }

            trace_info(
                TRACE_M3_STEP2_GROUP_RESTART,
                &[
                    g2_id.get(),
                    next_epoch.get(),
                    0x2001,
                    restarted as u64,
                ],
            );
        } else {
            if actions.len() != 2 {
                abort_step(89, actions.len() as u64);
            }
            let mut torn_down = 0usize;
            for act in actions.iter().flatten() {
                let TopologyAction::TeardownProcess {
                    target,
                    reason_hint,
                } = *act
                else {
                    abort_step(89, 1);
                };
                if reason_hint != 0x20FF {
                    abort_step(89, reason_hint as u64);
                }
                let idx = workers
                    .iter()
                    .position(|w| w.pid == target)
                    .unwrap_or_else(|| abort_step(89, target.get()));
                ctx.cmd_destroy_process(workers[idx].pid, cur_epoch);
                ctx.close_ep(workers[idx].req_ep);
                ctx.close_ep(workers[idx].reply_ep);
                if ctx.topo.destroy_node(target).is_err() {
                    abort_step(89, 3);
                }
                torn_down += 1;
            }
            if torn_down != 2
                || !ctx.topo.group_members(g2_id).is_ok_and(|m| m.is_empty())
                || ctx.topo.verify_invariants().is_err()
            {
                abort_step(89, 4);
            }

            trace_info(
                TRACE_M3_STEP2_ESCALATED,
                &[g2_id.get(), attempt, 0x20FF, torn_down as u64],
            );
        }
    }

    // ── M3 STEP 3: Atomic `RebindCapabilities` Policy Hot-Swap + Logic Crash Containment (Gate 4) ──
    let survivor = WorkerSpec {
        pid: SURVIVOR_PID,
        domain: SURVIVOR_DOMAIN,
        req_ep: SURVIVOR_REQ_EP,
        reply_ep: SURVIVOR_REPLY_EP,
    };
    ctx.ensure_domain(SURVIVOR_DOMAIN, WORKER_DOMAIN_POLICY);
    ctx.create_bridged_ep(survivor.req_ep, survivor.domain, CORE_DOMAIN);
    ctx.create_bridged_ep(survivor.reply_ep, CORE_DOMAIN, survivor.domain);
    let (surv_send, surv_recv) = spawn_echo_worker(ctx, &survivor, Epoch::INITIAL, echo_elf_mod);

    let s1 = ctx.echo_ping_pong(surv_send, surv_recv, b"SURV-BEFORE", 2);

    // 3a. Atomic zero-race live hot-swap: revoke Slot 3 (`default_policy.unit`) and install
    //     Slot 4 (`policy_v2.unit`) in ONE `RebindCapabilitiesCmd` while Slots 0 (HEAP), 1, 2
    //     stay completely untouched!
    let v2_live_slot = CapSlot(4);
    ctx.rebind_mutations(
        LOGIC_PID,
        Epoch::INITIAL,
        &[
            SlotMutation {
                target_slot: v1_unit_slot,
                op: SlotOp::Revoke,
            },
            SlotMutation {
                target_slot: v2_live_slot,
                op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                    module_id: policy_v2_mod,
                }),
            },
        ],
    );

    let revoked_reply = logic_try_load_unit(logic_cmd_e1, logic_reply_e1, v1_unit_slot);
    if revoked_reply.status == 0 {
        abort_step(90, 0xE001);
    }

    let live_v2_reply = logic_try_load_unit(logic_cmd_e1, logic_reply_e1, v2_live_slot);
    if live_v2_reply.status != 0 || live_v2_reply.unit_len == 0 || live_v2_reply.global_slots != 1 {
        abort_step(90, 0xE002);
    }
    let live_v2_rep = logic_eval_event(
        logic_cmd_e1,
        logic_reply_e1,
        &LogicPolicyReq {
            event: PolicyEvent::new(
                PolicyEventKind::Fault,
                SURVIVOR_PID,
                Epoch::INITIAL,
                SURVIVOR_DOMAIN,
                Some(grp(1)),
                FaultKind::PageFault as u32,
                800,
            ),
            fuel: 10_000,
        },
    );
    if live_v2_rep.vm_status != LogicVmStatus::Ok
        || live_v2_rep.batch.len() != 1
        || live_v2_rep.batch.actions()[0]
            != Some(TopologyAction::RestartProcess {
                target: SURVIVOR_PID,
                mode: RestartMode::RehydrateIfAvailable,
                reason_hint: 0x5002,
            })
    {
        abort_step(90, 0xE003);
    }
    trace_info(
        TRACE_M3_STEP3_LIVE_REBIND_HOTSWAP,
        &[
            v1_unit_slot.0 as u64,
            revoked_reply.status as u64,
            v2_live_slot.0 as u64,
            0x5002,
        ],
    );

    // 3b. Crash Ring-3 Sentinel-Logic (`Epoch(1)`) via hardware `#UD` + replace at `Epoch(2)`!
    #[cfg(feature = "fault-injection")]
    let s2 = {
        if let Err(st) =
            syscall_send(logic_cmd_e1, LOGIC_FAULT_TRIGGER_TAG, &0u32.to_le_bytes(), None, 0)
        {
            abort_step(91, st as u64);
        }
        let (logic_fkind, _logic_fip) = wait_for_fault_event(ctx.auth, LOGIC_PID, Epoch::INITIAL);
        if logic_fkind != FaultKind::IllegalInstruction {
            abort_step(91, logic_fkind as u64);
        }

        let s2 = ctx.echo_ping_pong(surv_send, surv_recv, b"SURV-DURING", 3);

        ctx.cmd_destroy_process(LOGIC_PID, Epoch::INITIAL);
        ctx.close_ep(LOGIC_CMD_EP);
        ctx.close_ep(LOGIC_REPLY_EP);
        ctx.create_bridged_ep(LOGIC_CMD_EP, LOGIC_DOMAIN, CORE_DOMAIN);
        ctx.create_bridged_ep(LOGIC_REPLY_EP, CORE_DOMAIN, LOGIC_DOMAIN);

        if syscall_send(logic_cmd_e1, LOGIC_FAULT_TRIGGER_TAG, &0u32.to_le_bytes(), None, 0)
            != Err(SyscallStatus::StaleEpoch)
        {
            abort_step(92, 1);
        }

        let mut logic_manifest_e2 = *ctx.logic_manifest;
        logic_manifest_e2.pid = LOGIC_PID;
        logic_manifest_e2.epoch = epc(2);
        let (logic_cmd_e2, logic_reply_e2) = ctx.spawn_parsed_elf(&SpawnParams {
            pid: LOGIC_PID,
            epoch: epc(2),
            domain: LOGIC_DOMAIN,
            manifest: &logic_manifest_e2,
            budget: LOGIC_BUDGET,
            req_ep: LOGIC_CMD_EP,
            reply_ep: LOGIC_REPLY_EP,
            elf_mod_id: logic_elf_mod,
        });

        let v2_e2_reply = logic_load_unit(
            ctx,
            epc(2),
            logic_cmd_e2,
            logic_reply_e2,
            CapSlot(3),
            policy_v2_mod,
        );
        if v2_e2_reply.unit_len == 0 || v2_e2_reply.global_slots != 1 {
            abort_step(93, v2_e2_reply.unit_len as u64);
        }

        let dec_v2 = logic_eval_event(
            logic_cmd_e2,
            logic_reply_e2,
            &LogicPolicyReq {
                event: PolicyEvent::new(
                    PolicyEventKind::Fault,
                    SURVIVOR_PID,
                    Epoch::INITIAL,
                    SURVIVOR_DOMAIN,
                    Some(grp(1)),
                    FaultKind::PageFault as u32,
                    900,
                ),
                fuel: 10_000,
            },
        );
        if dec_v2.vm_status != LogicVmStatus::Ok
            || dec_v2.batch.len() != 1
            || dec_v2.batch.actions()[0]
                != Some(TopologyAction::RestartProcess {
                    target: SURVIVOR_PID,
                    mode: RestartMode::RehydrateIfAvailable,
                    reason_hint: 0x5002,
                })
        {
            abort_step(94, 1);
        }
        s2
    };
    #[cfg(not(feature = "fault-injection"))]
    let s2 = ctx.echo_ping_pong(surv_send, surv_recv, b"SURV-DURING", 3);

    let s3 = ctx.echo_ping_pong(surv_send, surv_recv, b"SURV-AFTER", 4);
    trace_info(
        TRACE_M3_STEP3_HOTSWAP_PASSED,
        &[s1 as u64, s2 as u64, s3 as u64, 0x5002],
    );

    // ── M3 STEP 4: Dual-Flavour Ring-3 Rune Execution (Gate 6) ──
    // 4a. `(HalosRune, Stackless)` (`counter.unit` loaded ONCE per epoch at Slot 3,
    //     genuinely parking in `QuiescentAwait` via `await ipc_recv(CMD_RECV_EP)`)
    let mut sl_manifest = EMPTY_MANIFEST;
    let _ = ctx.parse_elf_via_berth(
        berth_cmd,
        berth_reply,
        RUNE_SL_PID,
        rune_sl_elf_mod,
        &mut sl_manifest,
    );
    let sl_frame_bytes = match sl_manifest.abi.flavour {
        ExecFlavour::Stackless {
            frame_bytes,
            initial_state: 0,
            schema_hash,
        } if sl_manifest.abi.substrate == RuntimeSubstrate::HalosRune
            && frame_bytes == 160
            && schema_hash != [0u8; 32] =>
        {
            frame_bytes
        }
        _ => abort_step(95, 1),
    };
    if validate_manifest(&sl_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_6_default()).is_err() {
        abort_step(95, 2);
    }

    ctx.ensure_domain(RUNE_SL_DOMAIN, WORKER_DOMAIN_POLICY);
    ctx.create_bridged_ep(RUNE_SL_CMD_EP, RUNE_SL_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(RUNE_SL_REPLY_EP, CORE_DOMAIN, RUNE_SL_DOMAIN);
    let (sl_send, sl_recv) = ctx.spawn_rune_stackless(
        &SpawnParams {
            pid: RUNE_SL_PID,
            epoch: Epoch::INITIAL,
            domain: RUNE_SL_DOMAIN,
            manifest: &sl_manifest,
            budget: ECHO_BUDGET,
            req_ep: RUNE_SL_CMD_EP,
            reply_ep: RUNE_SL_REPLY_EP,
            elf_mod_id: rune_sl_elf_mod,
        },
        counter_unit_mod,
        0,
        None,
    );

    // CMD_ADD(w0=0, w1=7): counter = 10 + 0 + 5 = 15, step = 12.
    let (c1, s1_step) = rune_sl_send_add(sl_send, sl_recv, 0, 7, 96);
    if c1 != 15 || s1_step != 12 {
        abort_step(96, ((c1 as u64) << 16) | (s1_step as u64 & 0xFFFF));
    }
    // CMD_ADD(w0=12, w1=0): counter = 15 + 12 + 12 = 39, step = 12.
    let (c2, s2_step) = rune_sl_send_add(sl_send, sl_recv, 12, 0, 97);
    if c2 != 39 || s2_step != 12 {
        abort_step(97, ((c2 as u64) << 16) | (s2_step as u64 & 0xFFFF));
    }
    // CMD_STOP: clean `PollDisposition::Exit(39)` -> `KernelEvent::ProcessExited(39)`.
    if let Err(st) = syscall_send(sl_send, RUNE_SL_CMD_STOP_TAG, &[], None, 0) {
        abort_step(98, st as u64);
    }
    let sl_exit_code = wait_for_exit_event(ctx.auth, RUNE_SL_PID, Epoch::INITIAL);
    if sl_exit_code != 39 {
        abort_step(98, 0x1000 | (sl_exit_code as u32 as u64));
    }
    let sl_result = sl_exit_code as i64;
    trace_info(
        TRACE_M3_STEP4_STACKLESS_OK,
        &[
            c1 as u64,
            c2 as u64,
            sl_frame_bytes as u64,
            sl_result as u64,
        ],
    );

    // 4b. `(HalosRune, Stackful { stack_pages: 16 })` (`worker.unit` at CSpace slot 2)
    let mut sf_manifest = EMPTY_MANIFEST;
    let _ = ctx.parse_elf_via_berth(
        berth_cmd,
        berth_reply,
        RUNE_SF_PID,
        rune_sf_elf_mod,
        &mut sf_manifest,
    );
    if sf_manifest.abi != ProgramAbi::halos_rune_stackful(16)
        || validate_manifest(&sf_manifest, &LOGIC_BUDGET, &CorePolicyBounds::v0_6_default())
            .is_err()
    {
        abort_step(99, 1);
    }

    ctx.ensure_domain(RUNE_SF_DOMAIN, WORKER_DOMAIN_POLICY);
    ctx.create_bridged_ep(RUNE_SF_CMD_EP, RUNE_SF_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(RUNE_SF_REPLY_EP, CORE_DOMAIN, RUNE_SF_DOMAIN);
    ctx.cmd_create_process(RUNE_SF_PID, Epoch::INITIAL, RUNE_SF_DOMAIN);
    // Slot 0 = HEAP, Slot 1 = RUNE_SF_CMD_EP (Recv), Slot 2 = worker.unit (`WORKER_IMG`), Slot 3 = RUNE_SF_REPLY_EP (Send).
    let sf_unit_slot = CapSlot(2);
    let sf_reply_slot_in_child = CapSlot(3);
    ctx.cmd_construct_with_mutations(&ConstructSpec {
        pid: RUNE_SF_PID,
        epoch: Epoch::INITIAL,
        manifest: &sf_manifest,
        budget: LOGIC_BUDGET,
        elf_mod_id: rune_sf_elf_mod,
        synth_va_base: 0,
        initial_frame: None,
        mutations: &[
            SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: RUNE_SF_CMD_EP,
                    rights: EpRights::Recv,
                }),
            },
            SlotMutation {
                target_slot: sf_unit_slot,
                op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                    module_id: worker_unit_mod,
                }),
            },
            SlotMutation {
                target_slot: sf_reply_slot_in_child,
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: RUNE_SF_REPLY_EP,
                    rights: EpRights::Send,
                }),
            },
        ],
    });
    ctx.cmd_activate_process(RUNE_SF_PID, Epoch::INITIAL, RUNE_SF_CMD_EP);

    let sf_send = ctx.install_core_ep(RUNE_SF_CMD_EP, EpRights::Send);
    let sf_recv = ctx.install_core_ep(RUNE_SF_REPLY_EP, EpRights::Recv);

    let mut sf_req = [0u8; 8];
    sf_req[0..4].copy_from_slice(&sf_unit_slot.0.to_le_bytes());
    sf_req[4..8].copy_from_slice(&sf_reply_slot_in_child.0.to_le_bytes());
    if let Err(st) = syscall_send(sf_send, RUNE_SF_RUN_TAG, &sf_req, None, 0) {
        abort_step(101, st as u64);
    }

    let mut sf_rx = [0u8; 32];
    let sf_meta = match syscall_recv(sf_recv, RecvMode::Blocking, &mut sf_rx) {
        Ok(m) => m,
        Err(st) => abort_step(102, st as u64),
    };
    let sf_len = sf_meta.len as usize;
    if sf_meta.tag != RUNE_SF_REPLY_TAG || sf_len < 24 {
        abort_step(102, ((sf_meta.tag as u64) << 32) | (sf_len as u64));
    }
    let sf_status = read_u32_le(&sf_rx, 0);
    let sf_cap_status = read_u32_le(&sf_rx, 4);
    let sf_unit_len = read_u64_le(&sf_rx, 8);
    let sf_result = read_u64_le(&sf_rx, 16) as i64;
    if sf_status != 0
        || sf_cap_status != SyscallStatus::Ok as u32
        || sf_unit_len <= 64
        || sf_result != 55 + sf_unit_len as i64
    {
        abort_step(
            103,
            ((sf_status as u64) << 32)
                | ((sf_cap_status as u64) << 16)
                | (sf_result as u64 & 0xFFFF),
        );
    }
    trace_info(
        TRACE_M3_STEP4_STACKFUL_OK,
        &[
            sf_cap_status as u64,
            sf_unit_len,
            sf_result as u64,
            sf_unit_slot.0 as u64,
        ],
    );

    trace_info(
        CORE_M3_ALL_GATES_PASSED,
        &[0x0003, sl_result as u64, sf_result as u64, 0x5002],
    );

    loop {
        let _ = syscall_yield();
    }
}

fn try_send_vfs_cmd(vfs_send: CapSlot, vfs_recv: CapSlot, cmd: &VfsClientCmd) -> VfsReply {
    let mut tx = [0u8; 128];
    let len = cmd
        .encode_to_slice(&mut tx)
        .unwrap_or_else(|_| abort_step(110, 1));
    if let Err(st) = syscall_send(vfs_send, VFS_CMD_TAG, &tx[..len], None, 0) {
        abort_step(111, st as u64);
    }
    let mut rx = [0u8; VFS_REPLY_WIRE_SIZE];
    let meta = match syscall_recv(vfs_recv, RecvMode::Blocking, &mut rx) {
        Ok(m) => m,
        Err(st) => abort_step(112, st as u64),
    };
    let rlen = meta.len as usize;
    if meta.tag != VFS_REPLY_TAG || rlen != VFS_REPLY_WIRE_SIZE {
        abort_step(113, ((meta.tag as u64) << 32) | (rlen as u64));
    }
    VfsReply::decode_exact(&rx).unwrap_or_else(|_| abort_step(114, 1))
}

fn send_vfs_cmd(vfs_send: CapSlot, vfs_recv: CapSlot, cmd: &VfsClientCmd) -> VfsReply {
    let reply = try_send_vfs_cmd(vfs_send, vfs_recv, cmd);
    if reply.status != 0 {
        abort_step(115, ((reply.status as u64) << 32) | (reply.aux1 & 0xFFFF_FFFF));
    }
    reply
}

fn spawn_virtio_blk(
    ctx: &mut CoreCtx<'_>,
    epoch: Epoch,
    manifest: &ManifestBuf,
    elf_mod_id: ModuleId,
    virtio_bdf: PciBdf,
) {
    ctx.cmd_create_process(VIRTIO_BLK_PID, epoch, VIRTIO_BLK_DOMAIN);
    // Slot 0 = HEAP, Slot 1 = BLK_REQ_EP, Slot 2 = BLK_REPLY_EP, Slot 3 = DeviceIo(virtio_bdf).
    ctx.cmd_construct_with_mutations(&ConstructSpec {
        pid: VIRTIO_BLK_PID,
        epoch,
        manifest,
        budget: LOGIC_BUDGET,
        elf_mod_id,
        synth_va_base: 0,
        initial_frame: None,
        mutations: &[
            SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: BLK_REQ_EP,
                    rights: EpRights::Recv,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: BLK_REPLY_EP,
                    rights: EpRights::Send,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(3),
                op: SlotOp::Replace(CapGrantSpec::MintDeviceIo {
                    bdf: virtio_bdf,
                    iommu_domain: VIRTIO_BLK_DOMAIN,
                    rights: IoClass(IoClass::MMIO.0 | IoClass::DMA.0),
                }),
            },
        ],
    });
    ctx.cmd_activate_process(VIRTIO_BLK_PID, epoch, BLK_REQ_EP);
}

fn merkle_words(root: &[u8; 32]) -> [u64; 4] {
    [
        read_u64_le(root, 0),
        read_u64_le(root, 8),
        read_u64_le(root, 16),
        read_u64_le(root, 24),
    ]
}

fn expected_m4_file(prefix: &[u8], fill: u8) -> [u8; VFS_FILE_BLOCK_SIZE] {
    let mut out = [fill; VFS_FILE_BLOCK_SIZE];
    let n = prefix.len().min(VFS_FILE_BLOCK_SIZE);
    out[..n].copy_from_slice(&prefix[..n]);
    out
}

fn verify_m4_files_and_scrub(vfs_send: CapSlot, vfs_recv: CapSlot, expected_root: &[u8; 32]) {
    let f1_rep = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::ReadFile { file_id: 1 });
    let exp1 = expected_m4_file(b"HALOS-M4-FILE1-PERSISTENT-MERKLE-LEAF-V1", 0x11);
    if f1_rep.file_data != exp1 || &f1_rep.merkle_root != expected_root {
        abort_step(125, 1);
    }

    let f2_rep = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::ReadFile { file_id: 2 });
    let exp2 = expected_m4_file(b"HALOS-M4-FILE2-COW-OVERWRITTEN-V2", 0x22);
    if f2_rep.file_data != exp2 || &f2_rep.merkle_root != expected_root {
        abort_step(125, 2);
    }

    let f3_rep = try_send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::ReadFile { file_id: 3 });
    let f99_rep = try_send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::ReadFile { file_id: 99 });
    if f3_rep.status == 0 || f99_rep.status == 0 {
        abort_step(125, 4);
    }

    let scrub_rep = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::ScrubAndAudit);
    if &scrub_rep.merkle_root != expected_root || scrub_rep.aux0 == 0 || scrub_rep.aux1 != 2 {
        abort_step(125, 3);
    }

    trace_info(
        TRACE_M4_SCRUB_AND_FILES_OK,
        &[
            scrub_rep.aux0,
            scrub_rep.aux1,
            read_u64_le(&f1_rep.file_data, 0),
            read_u64_le(&f2_rep.file_data, 0),
        ],
    );
}

struct StorageBootstrap {
    berth_cmd: CapSlot,
    berth_reply: CapSlot,
    vfs_send: CapSlot,
    vfs_recv: CapSlot,
    virtio_bdf: PciBdf,
}

fn bootstrap_storage_services(
    ctx: &mut CoreCtx<'_>,
    vblk_elf_mod: ModuleId,
    err_step: u64,
) -> StorageBootstrap {
    let berth_elf_mod = find_module(ctx.auth, "berth.elf");
    let berth_manifest_mod = find_module(ctx.auth, "berth.manifest");
    let vfs_elf_mod = find_module(ctx.auth, "vfs-svc.elf");

    // Discover real VirtIO-blk hardware `PciBdf` via `FIND_PCI_DEVICE` (`QA-008`, zero wildcard!).
    let virtio_bdf = syscall_find_pci_device(ctx.auth, 0x1AF4, 0, 0, 0)
        .unwrap_or_else(|st| abort_step(err_step, 0x100 | (st as u64)));

    let (berth_cmd, berth_reply, _man_len) =
        ctx.bootstrap_berth(berth_elf_mod, berth_manifest_mod);

    let mut vblk_manifest = EMPTY_MANIFEST;
    let _ = ctx.parse_elf_via_berth(
        berth_cmd,
        berth_reply,
        VIRTIO_BLK_PID,
        vblk_elf_mod,
        &mut vblk_manifest,
    );
    *ctx.vblk_manifest = vblk_manifest;
    if validate_manifest(&vblk_manifest, &LOGIC_BUDGET, &CorePolicyBounds::v0_6_default()).is_err()
    {
        abort_step(err_step, 1);
    }

    let mut vfs_manifest = EMPTY_MANIFEST;
    let _ = ctx.parse_elf_via_berth(
        berth_cmd,
        berth_reply,
        VFS_SVC_PID,
        vfs_elf_mod,
        &mut vfs_manifest,
    );
    if validate_manifest(&vfs_manifest, &LOGIC_BUDGET, &CorePolicyBounds::v0_6_default()).is_err() {
        abort_step(err_step, 2);
    }

    ctx.ensure_domain(VIRTIO_BLK_DOMAIN, VIRTIO_BLK_DOMAIN_POLICY);
    ctx.ensure_domain(VFS_SVC_DOMAIN, WORKER_DOMAIN_POLICY);
    ctx.create_bridged_ep(VFS_CMD_EP, VFS_SVC_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(VFS_REPLY_EP, CORE_DOMAIN, VFS_SVC_DOMAIN);
    ctx.create_bridged_ep(BLK_REQ_EP, VIRTIO_BLK_DOMAIN, VFS_SVC_DOMAIN);
    ctx.create_bridged_ep(BLK_REPLY_EP, VFS_SVC_DOMAIN, VIRTIO_BLK_DOMAIN);

    spawn_virtio_blk(ctx, Epoch::INITIAL, &vblk_manifest, vblk_elf_mod, virtio_bdf);

    ctx.cmd_create_process(VFS_SVC_PID, Epoch::INITIAL, VFS_SVC_DOMAIN);
    // Slot 0 = HEAP, Slot 1 = VFS_CMD_EP, Slot 2 = VFS_REPLY_EP, Slot 3 = BLK_REQ_EP (Send), Slot 4 = BLK_REPLY_EP (Recv).
    ctx.cmd_construct_with_mutations(&ConstructSpec {
        pid: VFS_SVC_PID,
        epoch: Epoch::INITIAL,
        manifest: &vfs_manifest,
        budget: LOGIC_BUDGET,
        elf_mod_id: vfs_elf_mod,
        synth_va_base: 0,
        initial_frame: None,
        mutations: &[
            SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: VFS_CMD_EP,
                    rights: EpRights::Recv,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: VFS_REPLY_EP,
                    rights: EpRights::Send,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(3),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: BLK_REQ_EP,
                    rights: EpRights::Send,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(4),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: BLK_REPLY_EP,
                    rights: EpRights::Recv,
                }),
            },
        ],
    });
    ctx.cmd_activate_process(VFS_SVC_PID, Epoch::INITIAL, VFS_CMD_EP);

    let vfs_send = ctx.install_core_ep(VFS_CMD_EP, EpRights::Send);
    let vfs_recv = ctx.install_core_ep(VFS_REPLY_EP, EpRights::Recv);

    StorageBootstrap {
        berth_cmd,
        berth_reply,
        vfs_send,
        vfs_recv,
        virtio_bdf,
    }
}

fn run_m4_storage_gates(ctx: &mut CoreCtx<'_>, vblk_elf_mod: ModuleId) -> ! {
    let StorageBootstrap {
        vfs_send,
        vfs_recv,
        virtio_bdf: _virtio_bdf,
        ..
    } = bootstrap_storage_services(ctx, vblk_elf_mod, 120);

    trace_info(
        TRACE_M4_SERVICES_READY,
        &[VIRTIO_BLK_PID.get(), VFS_SVC_PID.get(), 1, 1],
    );

    let init_reply = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::InitOrRecover);
    let root_words = merkle_words(&init_reply.merkle_root);
    trace_info(TRACE_M4_MERKLE_ROOT, &root_words);

    if init_reply.boot_mode == VfsBootMode::Formatted as u32 {
        trace_info(
            TRACE_M4_BOOT1_FORMATTED,
            &[init_reply.boot_mode as u64, init_reply.aux0, init_reply.aux1, 0],
        );

        #[cfg(feature = "fault-injection")]
        {
            let _ = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::TriggerBlkFault);
            let (fault_kind, _fault_ip) =
                wait_for_fault_event(ctx.auth, VIRTIO_BLK_PID, Epoch::INITIAL);
            if fault_kind != FaultKind::IllegalInstruction {
                abort_step(122, fault_kind as u64);
            }

            ctx.cmd_destroy_process(VIRTIO_BLK_PID, Epoch::INITIAL);
            ctx.close_ep(BLK_REQ_EP);
            ctx.close_ep(BLK_REPLY_EP);
            ctx.create_bridged_ep(BLK_REQ_EP, VIRTIO_BLK_DOMAIN, VFS_SVC_DOMAIN);
            ctx.create_bridged_ep(BLK_REPLY_EP, VFS_SVC_DOMAIN, VIRTIO_BLK_DOMAIN);

            let mut vblk_manifest = *ctx.vblk_manifest;
            vblk_manifest.epoch = epc(2);
            spawn_virtio_blk(ctx, epc(2), &vblk_manifest, vblk_elf_mod, _virtio_bdf);

            let new_blk_req = CapSlot(5);
            let new_blk_reply = CapSlot(6);
            ctx.rebind_mutations(
                VFS_SVC_PID,
                Epoch::INITIAL,
                &[
                    SlotMutation {
                        target_slot: new_blk_req,
                        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                            endpoint: BLK_REQ_EP,
                            rights: EpRights::Send,
                        }),
                    },
                    SlotMutation {
                        target_slot: new_blk_reply,
                        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                            endpoint: BLK_REPLY_EP,
                            rights: EpRights::Recv,
                        }),
                    },
                ],
            );
            let rebind_rep = send_vfs_cmd(
                vfs_send,
                vfs_recv,
                &VfsClientCmd::RebindBlockDriver {
                    blk_req_slot: new_blk_req,
                    blk_reply_slot: new_blk_reply,
                },
            );
            if rebind_rep.aux1 != SyscallStatus::StaleEpoch as u64 || rebind_rep.aux0 < 16 {
                abort_step(123, rebind_rep.aux1);
            }

            let reload_rep = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::VerifyDiskReload);
            if reload_rep.merkle_root != init_reply.merkle_root {
                abort_step(124, 1);
            }
            trace_info(
                TRACE_M4_GATE2_BLK_CRASH_RECOVERED,
                &[fault_kind as u64, 2, rebind_rep.aux1, reload_rep.aux0],
            );
        }

        verify_m4_files_and_scrub(vfs_send, vfs_recv, &init_reply.merkle_root);

        trace_info(
            CORE_M4_ALL_GATES_PASSED,
            &[1, root_words[0], root_words[1], 2],
        );
    } else if init_reply.boot_mode == VfsBootMode::Recovered as u32 {
        let committed_txs = init_reply.aux0;
        let discarded_uncommitted = init_reply.aux1 >> 32;
        let truncated_tail_bytes = init_reply.aux1 & 0xFFFF_FFFF;
        if committed_txs != 4 || discarded_uncommitted != 1 || truncated_tail_bytes == 0 {
            abort_step(126, (committed_txs << 16) | truncated_tail_bytes);
        }
        trace_info(
            TRACE_M4_BOOT2_RECOVERED,
            &[
                init_reply.boot_mode as u64,
                committed_txs,
                discarded_uncommitted,
                truncated_tail_bytes,
            ],
        );

        verify_m4_files_and_scrub(vfs_send, vfs_recv, &init_reply.merkle_root);

        let ckpt_rep = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::Checkpoint);
        if ckpt_rep.merkle_root != init_reply.merkle_root {
            abort_step(127, 1);
        }

        trace_info(
            CORE_M4_ALL_GATES_PASSED,
            &[2, root_words[0], root_words[1], truncated_tail_bytes],
        );
    } else {
        abort_step(128, init_reply.boot_mode as u64);
    }

    loop {
        let _ = syscall_yield();
    }
}

fn run_m5_rehydration_gates(
    ctx: &mut CoreCtx<'_>,
    vblk_elf_mod: ModuleId,
    rune_sl_elf_mod: ModuleId,
) -> ! {
    let echo_elf_mod = find_module(ctx.auth, "echo-stackless.elf");
    let counter_unit_mod = find_module(ctx.auth, "counter.unit");

    let StorageBootstrap {
        berth_cmd,
        berth_reply,
        vfs_send,
        vfs_recv,
        ..
    } = bootstrap_storage_services(ctx, vblk_elf_mod, 130);

    let init_reply = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::InitOrRecover);
    trace_info(
        TRACE_M5_SERVICES_READY,
        &[
            VIRTIO_BLK_PID.get(),
            VFS_SVC_PID.get(),
            init_reply.boot_mode as u64,
            init_reply.aux0,
        ],
    );

    // ── M5 Gate 1a: `(HalosNative, Stackless)` (`echo-stackless`) QuiescentAwait Capture & Cross-ASLR Rehydration ──
    let mut echo_manifest = EMPTY_MANIFEST;
    let _ = ctx.parse_elf_via_berth(
        berth_cmd,
        berth_reply,
        ECHO_PID,
        echo_elf_mod,
        &mut echo_manifest,
    );
    let (echo_frame_bytes, echo_schema_hash) = match echo_manifest.abi.flavour {
        ExecFlavour::Stackless {
            frame_bytes,
            initial_state: 0,
            schema_hash,
        } if echo_manifest.abi.substrate == RuntimeSubstrate::HalosNative
            && frame_bytes == 16
            && schema_hash != [0u8; 32] =>
        {
            (frame_bytes, schema_hash)
        }
        _ => abort_step(132, 1),
    };
    if validate_manifest(&echo_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_6_default()).is_err() {
        abort_step(132, 2);
    }

    ctx.ensure_domain(ECHO_DOMAIN, WORKER_DOMAIN_POLICY);
    ctx.create_bridged_ep(ECHO_REQ_EP, ECHO_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(ECHO_REPLY_EP, CORE_DOMAIN, ECHO_DOMAIN);
    let (echo_send_e1, echo_recv_e1) = ctx.spawn_rehydrated_elf(
        &SpawnParams {
            pid: ECHO_PID,
            epoch: Epoch::INITIAL,
            domain: ECHO_DOMAIN,
            manifest: &echo_manifest,
            budget: ECHO_BUDGET,
            req_ep: ECHO_REQ_EP,
            reply_ep: ECHO_REPLY_EP,
            elf_mod_id: echo_elf_mod,
        },
        0x4000_0000,
        None,
    );

    let _ = ctx.echo_ping_pong(echo_send_e1, echo_recv_e1, b"M5-NATIVE-PING-1", 2);
    let _ = ctx.echo_ping_pong(echo_send_e1, echo_recv_e1, b"M5-NATIVE-PING-2", 3);

    // Capture strictly in `QuiescentAwait` (ZERO `SuspendProcess`!) using canonical 56B `CapturedFrameHeader` v2.
    let mut native_frame = [0u8; 256];
    let (native_cap_len, native_hdr_e1) = capture_quiescent_frame(
        ctx.auth,
        ECHO_PID,
        Epoch::INITIAL,
        &echo_schema_hash,
        echo_frame_bytes,
        &mut native_frame,
        133,
    );
    if native_hdr_e1.resume_state != 1 {
        abort_step(134, native_hdr_e1.resume_state as u64);
    }
    trace_info(
        TRACE_M5_NATIVE_CAPTURED,
        &[
            native_cap_len as u64,
            native_hdr_e1.resume_state as u64,
            native_hdr_e1.prior_epoch.get(),
            native_hdr_e1.frame_bytes as u64,
        ],
    );

    vfs_write_frame_chunks(vfs_send, vfs_recv, 42, &native_frame[..native_cap_len]);

    ctx.cmd_destroy_process(ECHO_PID, Epoch::INITIAL);
    ctx.close_ep(ECHO_REQ_EP);
    ctx.close_ep(ECHO_REPLY_EP);
    ctx.create_bridged_ep(ECHO_REQ_EP, ECHO_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(ECHO_REPLY_EP, CORE_DOMAIN, ECHO_DOMAIN);

    let mut native_frame_restored = [0u8; 256];
    vfs_read_frame_chunks(
        vfs_send,
        vfs_recv,
        42,
        &mut native_frame_restored[..native_cap_len],
    );
    if native_frame_restored[..native_cap_len] != native_frame[..native_cap_len] {
        abort_step(135, 1);
    }

    echo_manifest.epoch = epc(2);
    let (echo_send_e2, echo_recv_e2) = ctx.spawn_rehydrated_elf(
        &SpawnParams {
            pid: ECHO_PID,
            epoch: epc(2),
            domain: ECHO_DOMAIN,
            manifest: &echo_manifest,
            budget: ECHO_BUDGET,
            req_ep: ECHO_REQ_EP,
            reply_ep: ECHO_REPLY_EP,
            elf_mod_id: echo_elf_mod,
        },
        0x4020_0000,
        Some(&native_frame_restored[..native_cap_len]),
    );

    let c4 = ctx.echo_ping_pong(echo_send_e2, echo_recv_e2, b"M5-REHYDRATED-NATIVE", 4);

    let mut native_frame_e2 = [0u8; 256];
    let (e2_cap_len, native_hdr_e2) = capture_quiescent_frame(
        ctx.auth,
        ECHO_PID,
        epc(2),
        &echo_schema_hash,
        echo_frame_bytes,
        &mut native_frame_e2,
        136,
    );
    if native_hdr_e2.resume_state != 1 {
        abort_step(136, native_hdr_e2.resume_state as u64);
    }
    trace_info(
        TRACE_M5_NATIVE_REHYDRATED_OK,
        &[
            c4 as u64,
            e2_cap_len as u64,
            native_hdr_e1.prior_epoch.get(),
            native_hdr_e2.prior_epoch.get(),
        ],
    );

    // ── M5 Gate 1b: `(HalosRune, Stackless)` (`rune-stackless` + `counter.unit`) Cross-ASLR Rehydration ──
    let mut sl_manifest = EMPTY_MANIFEST;
    let _ = ctx.parse_elf_via_berth(
        berth_cmd,
        berth_reply,
        RUNE_SL_PID,
        rune_sl_elf_mod,
        &mut sl_manifest,
    );
    let (sl_frame_bytes, sl_schema_hash) = match sl_manifest.abi.flavour {
        ExecFlavour::Stackless {
            frame_bytes,
            initial_state: 0,
            schema_hash,
        } if sl_manifest.abi.substrate == RuntimeSubstrate::HalosRune
            && frame_bytes == 160
            && schema_hash != [0u8; 32] =>
        {
            (frame_bytes, schema_hash)
        }
        _ => abort_step(137, 1),
    };
    if validate_manifest(&sl_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_6_default()).is_err() {
        abort_step(137, 2);
    }

    ctx.ensure_domain(RUNE_SL_DOMAIN, WORKER_DOMAIN_POLICY);
    ctx.create_bridged_ep(RUNE_SL_CMD_EP, RUNE_SL_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(RUNE_SL_REPLY_EP, CORE_DOMAIN, RUNE_SL_DOMAIN);
    let (sl_send_e1, sl_recv_e1) = ctx.spawn_rune_stackless(
        &SpawnParams {
            pid: RUNE_SL_PID,
            epoch: Epoch::INITIAL,
            domain: RUNE_SL_DOMAIN,
            manifest: &sl_manifest,
            budget: ECHO_BUDGET,
            req_ep: RUNE_SL_CMD_EP,
            reply_ep: RUNE_SL_REPLY_EP,
            elf_mod_id: rune_sl_elf_mod,
        },
        counter_unit_mod,
        0x4000_0000,
        None,
    );

    // Step 1 in Epoch(1): CMD_ADD(w0=0, w1=7) -> counter=15, step=12, parks cleanly in QuiescentAwait!
    let (r1_counter, r1_step) = rune_sl_send_add(sl_send_e1, sl_recv_e1, 0, 7, 138);
    if r1_counter != 15 || r1_step != 12 {
        abort_step(140, ((r1_counter as u64) << 16) | (r1_step as u64 & 0xFFFF));
    }

    // Capture strictly in `QuiescentAwait` (ZERO `SuspendProcess`!) using canonical 56B `CapturedFrameHeader` v2.
    let mut rune_frame = [0u8; 512];
    let (rune_cap_len, rune_hdr_e1) = capture_quiescent_frame(
        ctx.auth,
        RUNE_SL_PID,
        Epoch::INITIAL,
        &sl_schema_hash,
        sl_frame_bytes,
        &mut rune_frame,
        141,
    );
    if rune_hdr_e1.resume_state != 1 {
        abort_step(142, rune_hdr_e1.resume_state as u64);
    }
    trace_info(
        TRACE_M5_RUNE_CAPTURED,
        &[
            rune_cap_len as u64,
            rune_hdr_e1.resume_state as u64,
            r1_counter as u64,
            r1_step as u64,
        ],
    );

    vfs_write_frame_chunks(vfs_send, vfs_recv, 44, &rune_frame[..rune_cap_len]);

    ctx.cmd_destroy_process(RUNE_SL_PID, Epoch::INITIAL);
    ctx.close_ep(RUNE_SL_CMD_EP);
    ctx.close_ep(RUNE_SL_REPLY_EP);
    ctx.create_bridged_ep(RUNE_SL_CMD_EP, RUNE_SL_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(RUNE_SL_REPLY_EP, CORE_DOMAIN, RUNE_SL_DOMAIN);

    let mut rune_frame_restored = [0u8; 512];
    vfs_read_frame_chunks(
        vfs_send,
        vfs_recv,
        44,
        &mut rune_frame_restored[..rune_cap_len],
    );
    if rune_frame_restored[..rune_cap_len] != rune_frame[..rune_cap_len] {
        abort_step(143, 1);
    }

    // Rehydrate into Epoch(2) at distinct ASLR base `0x4030_0000` with mandatory Slot 3 `counter.unit`!
    sl_manifest.epoch = epc(2);
    let (sl_send_e2, sl_recv_e2) = ctx.spawn_rune_stackless(
        &SpawnParams {
            pid: RUNE_SL_PID,
            epoch: epc(2),
            domain: RUNE_SL_DOMAIN,
            manifest: &sl_manifest,
            budget: ECHO_BUDGET,
            req_ep: RUNE_SL_CMD_EP,
            reply_ep: RUNE_SL_REPLY_EP,
            elf_mod_id: rune_sl_elf_mod,
        },
        counter_unit_mod,
        0x4030_0000,
        Some(&rune_frame_restored[..rune_cap_len]),
    );

    // Step 2 in Epoch(2): CMD_ADD(w0=12, w1=0) -> counter = 15 + 12 + 12 = 39, step = 12!
    let (r2_counter, r2_step) = rune_sl_send_add(sl_send_e2, sl_recv_e2, 12, 0, 144);
    if r2_counter != 39 || r2_step != 12 {
        abort_step(146, ((r2_counter as u64) << 16) | (r2_step as u64 & 0xFFFF));
    }
    if let Err(st) = syscall_send(sl_send_e2, RUNE_SL_CMD_STOP_TAG, &[], None, 0) {
        abort_step(146, 0x1000 | (st as u64));
    }
    let s2_exit = wait_for_exit_event(ctx.auth, RUNE_SL_PID, epc(2));
    if s2_exit != 39 {
        abort_step(146, 0x2000 | (s2_exit as u32 as u64));
    }
    let s2_result = s2_exit as i64;
    trace_info(
        TRACE_M5_RUNE_REHYDRATED_OK,
        &[
            rune_hdr_e1.resume_state as u64,
            r1_counter as u64,
            r2_counter as u64,
            s2_result as u64,
        ],
    );

    let scrub_rep = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::ScrubAndAudit);
    let root_words = merkle_words(&scrub_rep.merkle_root);

    trace_info(
        CORE_M5_ALL_GATES_PASSED,
        &[c4 as u64, s2_result as u64, root_words[0], scrub_rep.aux1],
    );

    loop {
        let _ = syscall_yield();
    }
}

struct TraceDrainReply {
    status: u32,
    drained_total: u32,
    matched_total: u32,
    agg_keys: u32,
    syscall_matches: u32,
    usdt_matches: u32,
    ipc_matches: u32,
    cap_matches: u32,
    lifecycle_matches: u32,
    non_zero_buckets: u32,
}

fn trace_svc_load_unit(
    cmd_ep: CapSlot,
    reply_ep: CapSlot,
    unit_slot: CapSlot,
    script_ver: u32,
) -> (u32, u32, u32, u32) {
    let mut tx = [0u8; 16];
    tx[0..4].copy_from_slice(&unit_slot.0.to_le_bytes());
    tx[4..8].copy_from_slice(&script_ver.to_le_bytes());
    tx[8..16].copy_from_slice(&TRACE_SVC_PID.get().to_le_bytes());
    if let Err(st) = syscall_send(cmd_ep, TRACE_CMD_LOAD_UNIT, &tx, None, 0) {
        abort_step(150, st as u64);
    }
    let mut rx = [0u8; 32];
    let meta = match syscall_recv(reply_ep, RecvMode::Blocking, &mut rx) {
        Ok(m) => m,
        Err(st) => abort_step(151, st as u64),
    };
    let len = meta.len as usize;
    if meta.tag != TRACE_REPLY_LOAD || len < 16 {
        abort_step(151, ((meta.tag as u64) << 32) | (len as u64));
    }
    (
        read_u32_le(&rx, 0),
        read_u32_le(&rx, 4),
        read_u32_le(&rx, 8),
        read_u32_le(&rx, 12),
    )
}

fn trace_svc_configure(
    cmd_ep: CapSlot,
    reply_ep: CapSlot,
    trace_slot: CapSlot,
    mask: u32,
    is_query: bool,
) -> (u32, u32, u32, u32) {
    let mut tx = [0u8; 12];
    tx[0..4].copy_from_slice(&trace_slot.0.to_le_bytes());
    tx[4..8].copy_from_slice(&mask.to_le_bytes());
    tx[8..12].copy_from_slice(&u32::from(is_query).to_le_bytes());
    if let Err(st) = syscall_send(cmd_ep, TRACE_CMD_CONFIGURE, &tx, None, 0) {
        abort_step(152, st as u64);
    }
    let mut rx = [0u8; 32];
    let meta = match syscall_recv(reply_ep, RecvMode::Blocking, &mut rx) {
        Ok(m) => m,
        Err(st) => abort_step(153, st as u64),
    };
    let len = meta.len as usize;
    if meta.tag != TRACE_REPLY_CONFIGURE || len < 32 {
        abort_step(153, ((meta.tag as u64) << 32) | (len as u64));
    }
    (
        read_u32_le(&rx, 0),
        read_u32_le(&rx, 4),
        read_u32_le(&rx, 8),
        read_u32_le(&rx, 12),
    )
}

fn trace_svc_drain(
    cmd_ep: CapSlot,
    reply_ep: CapSlot,
    trace_slot: CapSlot,
    max_rounds: u32,
    emit_summary: bool,
) -> TraceDrainReply {
    let mut tx = [0u8; 12];
    tx[0..4].copy_from_slice(&trace_slot.0.to_le_bytes());
    tx[4..8].copy_from_slice(&max_rounds.to_le_bytes());
    tx[8..12].copy_from_slice(&u32::from(emit_summary).to_le_bytes());
    if let Err(st) = syscall_send(cmd_ep, TRACE_CMD_DRAIN_AND_EVAL, &tx, None, 0) {
        abort_step(154, st as u64);
    }
    let mut rx = [0u8; 64];
    let meta = match syscall_recv(reply_ep, RecvMode::Blocking, &mut rx) {
        Ok(m) => m,
        Err(st) => abort_step(155, st as u64),
    };
    let len = meta.len as usize;
    if meta.tag != TRACE_REPLY_DRAIN || len < 48 {
        abort_step(155, ((meta.tag as u64) << 32) | (len as u64));
    }
    TraceDrainReply {
        status: read_u32_le(&rx, 0),
        drained_total: read_u32_le(&rx, 4),
        matched_total: read_u32_le(&rx, 8),
        agg_keys: read_u32_le(&rx, 12),
        syscall_matches: read_u32_le(&rx, 24),
        usdt_matches: read_u32_le(&rx, 28),
        ipc_matches: read_u32_le(&rx, 32),
        cap_matches: read_u32_le(&rx, 36),
        lifecycle_matches: read_u32_le(&rx, 40),
        non_zero_buckets: read_u32_le(&rx, 44),
    }
}

fn trace_svc_probe_revoked(
    cmd_ep: CapSlot,
    reply_ep: CapSlot,
    revoked_slot: CapSlot,
) -> (u32, u32) {
    if let Err(st) =
        syscall_send(cmd_ep, TRACE_CMD_PROBE_REVOKED, &revoked_slot.0.to_le_bytes(), None, 0)
    {
        abort_step(156, st as u64);
    }
    let mut rx = [0u8; 32];
    let meta = match syscall_recv(reply_ep, RecvMode::Blocking, &mut rx) {
        Ok(m) => m,
        Err(st) => abort_step(157, st as u64),
    };
    let len = meta.len as usize;
    if meta.tag != TRACE_REPLY_REVOKED || len < 16 {
        abort_step(157, ((meta.tag as u64) << 32) | (len as u64));
    }
    (read_u32_le(&rx, 0), read_u32_le(&rx, 4))
}

fn run_m7_htrace_gates(ctx: &mut CoreCtx<'_>, trace_svc_elf_mod: ModuleId) -> ! {
    let berth_elf_mod = find_module(ctx.auth, "berth.elf");
    let berth_manifest_mod = find_module(ctx.auth, "berth.manifest");
    let echo_elf_mod = find_module(ctx.auth, "echo-stackless.elf");
    let trace_v1_mod = find_module(ctx.auth, "trace_v1.unit");
    let trace_v2_mod = find_module(ctx.auth, "trace_v2.unit");

    let (berth_cmd, berth_reply, _man_len) =
        ctx.bootstrap_berth(berth_elf_mod, berth_manifest_mod);

    let mut trace_manifest = EMPTY_MANIFEST;
    let _ = ctx.parse_elf_via_berth(
        berth_cmd,
        berth_reply,
        TRACE_SVC_PID,
        trace_svc_elf_mod,
        &mut trace_manifest,
    );
    if validate_manifest(&trace_manifest, &LOGIC_BUDGET, &CorePolicyBounds::v0_6_default()).is_err()
    {
        abort_step(160, 1);
    }

    let mut echo_manifest = EMPTY_MANIFEST;
    let _ = ctx.parse_elf_via_berth(
        berth_cmd,
        berth_reply,
        ECHO_PID,
        echo_elf_mod,
        &mut echo_manifest,
    );
    if validate_manifest(&echo_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_6_default()).is_err() {
        abort_step(160, 2);
    }

    // ── M7 GATE 1: Dynamic Enable & Strict W^X (Zero Runtime `.text` Patching) ──
    ctx.ensure_domain(TRACE_SVC_DOMAIN, TRACE_SVC_DOMAIN_POLICY);
    ctx.create_bridged_ep(TRACE_CMD_EP, TRACE_SVC_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(TRACE_REPLY_EP, CORE_DOMAIN, TRACE_SVC_DOMAIN);
    let (trace_cmd, trace_reply) = ctx.spawn_parsed_elf(&SpawnParams {
        pid: TRACE_SVC_PID,
        epoch: Epoch::INITIAL,
        domain: TRACE_SVC_DOMAIN,
        manifest: &trace_manifest,
        budget: LOGIC_BUDGET,
        req_ep: TRACE_CMD_EP,
        reply_ep: TRACE_REPLY_EP,
        elf_mod_id: trace_svc_elf_mod,
    });

    let trace_cap_slot = CapSlot(3);
    let v1_unit_slot = CapSlot(4);
    ctx.rebind_mutations(
        TRACE_SVC_PID,
        Epoch::INITIAL,
        &[
            SlotMutation {
                target_slot: trace_cap_slot,
                op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                    scope: TraceScope::System,
                    rights: TraceClass::ALL,
                    ring_pages_per_cpu: 1,
                    exclude_owner_domain: false,
                }),
            },
            SlotMutation {
                target_slot: v1_unit_slot,
                op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                    module_id: trace_v1_mod,
                }),
            },
        ],
    );

    let (q_st, initial_mask, _q_cpus, _q_cap) =
        trace_svc_configure(trace_cmd, trace_reply, trace_cap_slot, 0, true);
    if q_st != 0 || initial_mask != 0 {
        abort_step(162, ((q_st as u64) << 32) | (initial_mask as u64));
    }

    let (l1_st, l1_len, l1_ver, l1_hs) =
        trace_svc_load_unit(trace_cmd, trace_reply, v1_unit_slot, 1);
    if l1_st != 0 || l1_len == 0 || l1_ver != 1 || l1_hs != 0 {
        abort_step(163, ((l1_st as u64) << 32) | (l1_len as u64));
    }

    let (cfg_st, active_mask, online_cpus, ring_cap) = trace_svc_configure(
        trace_cmd,
        trace_reply,
        trace_cap_slot,
        HTRACE_M7_PROVIDER_MASK,
        false,
    );
    if cfg_st != 0 || active_mask != HTRACE_M7_PROVIDER_MASK || online_cpus == 0 || ring_cap == 0 {
        abort_step(164, ((cfg_st as u64) << 32) | (active_mask as u64));
    }
    trace_info(
        HTRACE_EVENT_GATE1,
        &[
            initial_mask as u64,
            active_mask as u64,
            online_cpus as u64,
            ring_cap as u64,
        ],
    );

    // ── M7 GATE 2: Ring-3 Rune `trace_v1.unit` Profiling + Log2 `quantize` ──
    ctx.ensure_domain(ECHO_DOMAIN, ECHO_OBSERVABLE_POLICY);
    ctx.ensure_domain(GROUP2_DOMAIN, WORKER_DOMAIN_POLICY);
    ctx.create_bridged_ep(ECHO_REQ_EP, ECHO_DOMAIN, CORE_DOMAIN);
    ctx.create_bridged_ep(ECHO_REPLY_EP, CORE_DOMAIN, ECHO_DOMAIN);
    let (echo_send, echo_recv) = ctx.spawn_parsed_elf(&SpawnParams {
        pid: ECHO_PID,
        epoch: Epoch::INITIAL,
        domain: ECHO_DOMAIN,
        manifest: &echo_manifest,
        budget: ECHO_BUDGET,
        req_ep: ECHO_REQ_EP,
        reply_ep: ECHO_REPLY_EP,
        elf_mod_id: echo_elf_mod,
    });

    let _ = ctx.echo_ping_pong(echo_send, echo_recv, b"HALOS-M7-PING-1", 2);
    let _ = ctx.echo_ping_pong(echo_send, echo_recv, b"HALOS-M7-PING-2-LONGER-PAYLOAD!!", 3);
    trace_info(TRACE_M7_WORKLOAD_USDT, &[24, 1, 0, 0]);
    trace_info(TRACE_M7_WORKLOAD_USDT, &[192, 2, 0, 0]);
    let w1 = trace_svc_drain(trace_cmd, trace_reply, trace_cap_slot, 4, false);
    if w1.status != 0 {
        abort_step(165, w1.status as u64);
    }

    let _ = ctx.echo_ping_pong(echo_send, echo_recv, b"HALOS-M7-PING-3", 4);
    let mut bulk_copy = [0u8; 1024];
    for (i, b) in bulk_copy.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(37) ^ 0xA5) & 0xFF) as u8;
    }
    let _ = ctx.echo_ping_pong(echo_send, echo_recv, &bulk_copy, 5);
    trace_info(TRACE_M7_WORKLOAD_USDT, &[1024, 3, 0, 0]);

    let v1_rep = trace_svc_drain(trace_cmd, trace_reply, trace_cap_slot, 4, true);
    if v1_rep.status != 0
        || v1_rep.drained_total == 0
        || v1_rep.matched_total == 0
        || v1_rep.agg_keys < 2
        || v1_rep.syscall_matches == 0
        || v1_rep.usdt_matches == 0
        || v1_rep.ipc_matches != 0
        || v1_rep.non_zero_buckets == 0
    {
        abort_step(
            166,
            ((v1_rep.syscall_matches as u64) << 32)
                | ((v1_rep.usdt_matches as u64) << 16)
                | (v1_rep.non_zero_buckets as u64),
        );
    }

    // ── M7 GATE 3a: Live Zero-Restart Hot-Swap (`trace_v1.unit` -> `trace_v2.unit`) ──
    let v2_unit_slot = CapSlot(5);
    ctx.rebind_mutations(
        TRACE_SVC_PID,
        Epoch::INITIAL,
        &[SlotMutation {
            target_slot: v2_unit_slot,
            op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                module_id: trace_v2_mod,
            }),
        }],
    );
    let (l2_st, l2_len, l2_ver, l2_hs) =
        trace_svc_load_unit(trace_cmd, trace_reply, v2_unit_slot, 2);
    if l2_st != 0 || l2_len == 0 || l2_ver != 2 || l2_hs != 1 {
        abort_step(167, ((l2_st as u64) << 32) | (l2_hs as u64));
    }

    // Install Process-scoped TraceSession into `echo-stackless` Slot 3 (emits `CAP_REBIND` probe!).
    let echo_trace_slot = CapSlot(3);
    ctx.rebind_mutations(
        ECHO_PID,
        Epoch::INITIAL,
        &[SlotMutation {
            target_slot: echo_trace_slot,
            op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                scope: TraceScope::Process(ECHO_PID),
                rights: TraceClass::ALL,
                ring_pages_per_cpu: 1,
                exclude_owner_domain: false,
            }),
        }],
    );

    let _ = ctx.echo_ping_pong(echo_send, echo_recv, b"HALOS-M7-V2-IPC-1", 6);
    let _ = ctx.echo_ping_pong(echo_send, echo_recv, b"HALOS-M7-V2-IPC-2-AUDIT-BYTES", 7);
    ctx.cmd_create_process(WORKER_A_PID, Epoch::INITIAL, GROUP2_DOMAIN);
    ctx.cmd_destroy_process(WORKER_A_PID, Epoch::INITIAL);

    let v2_rep = trace_svc_drain(trace_cmd, trace_reply, trace_cap_slot, 4, true);
    if v2_rep.status != 0
        || v2_rep.matched_total == 0
        || v2_rep.ipc_matches == 0
        || v2_rep.cap_matches == 0
        || v2_rep.lifecycle_matches == 0
        || v2_rep.syscall_matches != 0
        || v2_rep.usdt_matches != 0
        || v2_rep.non_zero_buckets == 0
    {
        abort_step(
            169,
            ((v2_rep.ipc_matches as u64) << 32)
                | ((v2_rep.cap_matches as u64) << 16)
                | (v2_rep.lifecycle_matches as u64),
        );
    }

    // ── M7 GATE 3b: Process-Scoped Isolation Proof (`ECHO_PID`, `foreign_leaks == 0`) ──
    trace_info(TRACE_M7_WORKLOAD_USDT, &[0xBEEF, 99, 0, 0]);
    let mut scope_req = [0u8; 12];
    scope_req[0..4].copy_from_slice(&echo_trace_slot.0.to_le_bytes());
    scope_req[4..12].copy_from_slice(&ECHO_PID.get().to_le_bytes());
    if let Err(st) = syscall_send(echo_send, ECHO_SCOPE_PROOF_TAG, &scope_req, None, 0) {
        abort_step(170, st as u64);
    }
    let mut scope_rx = [0u8; 32];
    let sp_meta = match syscall_recv(echo_recv, RecvMode::Blocking, &mut scope_rx) {
        Ok(m) => m,
        Err(st) => abort_step(171, st as u64),
    };
    let sp_len = sp_meta.len as usize;
    if sp_meta.tag != ECHO_SCOPE_PROOF_REPLY_TAG || sp_len < 20 {
        abort_step(171, ((sp_meta.tag as u64) << 32) | (sp_len as u64));
    }
    let sp_drain_st = read_u32_le(&scope_rx, 0);
    let sp_cfg_st = read_u32_le(&scope_rx, 4);
    let sp_own_events = read_u32_le(&scope_rx, 8);
    let sp_foreign_leaks = read_u32_le(&scope_rx, 12);
    if sp_drain_st != SyscallStatus::Ok as u32
        || sp_cfg_st != SyscallStatus::PermissionDenied as u32
        || sp_own_events == 0
        || sp_foreign_leaks != 0
    {
        abort_step(
            172,
            ((sp_cfg_st as u64) << 32)
                | ((sp_foreign_leaks as u64) << 16)
                | (sp_own_events as u64),
        );
    }
    trace_info(
        HTRACE_EVENT_SCOPE_PROOF,
        &[
            ECHO_PID.get(),
            sp_own_events as u64,
            sp_foreign_leaks as u64,
            1,
        ],
    );

    // ── M7 GATE 4: Instant Atomic `RebindCapabilities` Revocation & Zero-Leak Teardown ──
    // Atomically revoke ONLY `trace_cap_slot` (Slot 3) — destroying its Ring-0
    // `TraceSession` via `CapReclaimer` while keeping Slot 0 (HEAP) and control
    // IPC endpoints (Slots 1 & 2) 100% live!
    ctx.rebind_mutations(
        TRACE_SVC_PID,
        Epoch::INITIAL,
        &[SlotMutation {
            target_slot: trace_cap_slot,
            op: SlotOp::Revoke,
        }],
    );

    let (rev_drain_st, rev_cfg_st) =
        trace_svc_probe_revoked(trace_cmd, trace_reply, trace_cap_slot);
    let valid_revoked = |st: u32| {
        st == SyscallStatus::InvalidCapability as u32 || st == SyscallStatus::StaleEpoch as u32
    };
    if !valid_revoked(rev_drain_st) || !valid_revoked(rev_cfg_st) {
        abort_step(174, ((rev_drain_st as u64) << 32) | (rev_cfg_st as u64));
    }

    // Cleanly reset global `HTRACE_ENABLED_MASK = 0` via a temporary Core TraceSession cap,
    // then immediately revoke it.
    ctx.rebind_mutations(
        CORE_PID,
        ctx.core_epoch,
        &[SlotMutation {
            target_slot: CORE_TRACE_SCRATCH_SLOT,
            op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                scope: TraceScope::System,
                rights: TraceClass::CONFIGURE,
                ring_pages_per_cpu: 1,
                exclude_owner_domain: false,
            }),
        }],
    );
    if let Err(st) = syscall_trace_configure(CORE_TRACE_SCRATCH_SLOT, 0, None) {
        abort_step(176, st as u64);
    }
    let final_mask = match syscall_trace_configure(
        CORE_TRACE_SCRATCH_SLOT,
        cap_invoke::TRACE_CONFIGURE_QUERY,
        None,
    ) {
        Ok(m) => m,
        Err(st) => abort_step(177, st as u64),
    };
    if final_mask != 0 {
        abort_step(178, final_mask as u64);
    }
    ctx.rebind_mutations(
        CORE_PID,
        ctx.core_epoch,
        &[SlotMutation {
            target_slot: CORE_TRACE_SCRATCH_SLOT,
            op: SlotOp::Revoke,
        }],
    );

    trace_info(
        HTRACE_EVENT_REVOCATION,
        &[
            TRACE_SVC_PID.get(),
            rev_drain_st as u64,
            rev_cfg_st as u64,
            final_mask as u64,
        ],
    );

    trace_info(
        CORE_M7_ALL_GATES_PASSED,
        &[
            v1_rep.matched_total as u64,
            v2_rep.matched_total as u64,
            sp_own_events as u64,
            final_mask as u64,
        ],
    );

    loop {
        let _ = syscall_yield();
    }
}

extern "C" fn sentinel_core_main(initial_sp: *const u64) -> ! {
    let Some(start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        abort_step(1, 0);
    };
    let Some(core_entry_ep) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        abort_step(2, 0);
    };
    let Some(core_auth_slot) = find_handle_nth(start_info.handles(), HandleKind::Authority, 0)
    else {
        abort_step(3, 0);
    };
    if core_auth_slot != SLOT_CORE_AUTH.slot() || core_entry_ep != SLOT_CORE_ENTRY.slot() {
        abort_step(3, 1);
    }

    let snap_buf = SNAP_BUF.claim_or_abort().into_mut();
    let count = match syscall_query_process_table(core_auth_slot, snap_buf) {
        Ok(n) => n,
        Err(st) => abort_step(4, st as u64),
    };

    let mut my_epoch = Epoch::INITIAL;
    for i in 0..count {
        let s = decode_snapshot(snap_buf, i);
        if s.pid == CORE_PID {
            my_epoch = s.epoch;
        }
    }

    trace_info(
        TRACE_CORE_START,
        &[my_epoch.get(), count as u64, core_auth_slot.0 as u64, 0],
    );

    let mut ctx = CoreCtx {
        auth: core_auth_slot,
        core_epoch: my_epoch,
        next_send_slot: CORE_SEND_POOL_START,
        next_recv_slot: CORE_RECV_POOL_START,
        topo: TOPOLOGY.claim_or_abort().into_mut(),
        wire_tx: WIRE_TX.claim_or_abort().into_mut(),
        wire_rx: WIRE_RX.claim_or_abort().into_mut(),
        berth_manifest_wire: BERTH_MANIFEST_WIRE.claim_or_abort().into_mut(),
        manifest_scratch: MANIFEST_SCRATCH.claim_or_abort().into_mut(),
        echo_manifest: ECHO_MANIFEST_SAVED.claim_or_abort().into_mut(),
        logic_manifest: LOGIC_MANIFEST_SAVED.claim_or_abort().into_mut(),
        vblk_manifest: VBLK_MANIFEST_SAVED.claim_or_abort().into_mut(),
        construct_cmd: CONSTRUCT_CMD_SCRATCH.claim_or_abort().into_mut(),
        bulk_tx: BULK_TX.claim_or_abort().into_mut(),
        bulk_rx: BULK_RX.claim_or_abort().into_mut(),
    };

    if count <= 1 {
        if let Some(trace_svc_elf_mod) = try_find_module(core_auth_slot, "trace-svc.elf") {
            run_m7_htrace_gates(&mut ctx, trace_svc_elf_mod)
        } else if let Some(vblk_elf_mod) = try_find_module(core_auth_slot, "virtio-blk.elf") {
            if let Some(rune_sl_elf_mod) = try_find_module(core_auth_slot, "rune-stackless.elf") {
                run_m5_rehydration_gates(&mut ctx, vblk_elf_mod, rune_sl_elf_mod)
            } else {
                run_m4_storage_gates(&mut ctx, vblk_elf_mod)
            }
        } else if let Some(logic_elf_mod) = try_find_module(core_auth_slot, "sentinel-logic.elf") {
            run_m3_supervision_gates(&mut ctx, logic_elf_mod)
        } else {
            run_fresh_boot_gates(&mut ctx)
        }
    } else {
        run_recovery_boot_gate(&mut ctx, snap_buf, count)
    }
}
