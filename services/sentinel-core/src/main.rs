//! Ring-3 HALOS **Sentinel-Core** supervisory service (`SENTINEL-SPEC v0.5.0`).
//!
//! Runs in Ring 3 inside its own isolated `CR3` and `DomainId(1)` with **ZERO
//! ELF parsing** (does not link `halos-berth`) and **ZERO Rune VM execution**
//! (does not link `halos-rune-vm`). Drives both Milestone M2 (4-gate) and
//! Milestone M3 (6-gate OTP supervision + live `RebindCapabilities` policy
//! hot-swap + dual-flavour Rune execution) strictly via hardware `SYSCALL`s,
//! backed by the authoritative `halos_sentinel_core::Topology` graph and
//! canonical `halos_abi::logic` `WireCodec` envelopes.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

use halos_abi::privileged::{
    ActivateProcess, BERTH_PARSE_REQ_WIRE_SIZE, BerthEvent, BerthParseReq, CreateProcess,
    DecodedBerthEvent, DestroyProcess, MAX_INSTALL_CAPS, MAX_INSTALL_ENDPOINTS, ManifestBuf,
    ProgramAbi, RebindCapabilities, RuneMode, SuspendProcess,
};
use halos_abi::syscall::{PROCESS_SNAPSHOT_WIRE_SIZE, ProcessSnapshotRecord, cap_invoke};
use halos_abi::{
    CapSlot, Capability, Decision, DomainId, EVENT_KIND_FAULT, EndpointId, Epoch, FaultKind,
    GroupId, HandleKind, KernelEvent, LOGIC_DECISION_REPLY_TAG, LOGIC_FAULT_TRIGGER_TAG,
    LOGIC_LOAD_REPLY_TAG, LOGIC_LOAD_UNIT_TAG, LOGIC_POLICY_EVENT_TAG, LogicDecisionReply,
    LogicLoadReply, LogicLoadReq, LogicPolicyReq, LogicProposalKind, LogicVmStatus, OpSelector,
    PolicyEvent, ProcessId, RecvMode, ResourceBudget, SyscallStatus, TraceClass, TraceLevel,
    TraceScope, VFS_CMD_TAG, VFS_FILE_BLOCK_SIZE, VFS_REPLY_TAG, VFS_REPLY_WIRE_SIZE, VfsBootMode,
    VfsClientCmd, VfsReply, WireCodec, WireWriter,
};
use halos_rt::{
    SingleThreadStatic, find_handle_nth, parse_stackful_auxv, read_image_cap, syscall_cap_invoke,
    syscall_cap_invoke5, syscall_capture_frame, syscall_construct_rehydrated,
    syscall_mint_trace_cap, syscall_privileged, syscall_query_process_table, syscall_recv,
    syscall_send, syscall_trace, syscall_trace_configure, syscall_yield,
};
use halos_sentinel_core::{CorePolicyBounds, Topology, validate_manifest};

halos_rt::halos_note_stackful!();
halos_rt::halos_entry_stackful!(sentinel_core_main);

const CORE_PID: ProcessId = ProcessId(1);
const BERTH_PID: ProcessId = ProcessId(2);
const ECHO_PID: ProcessId = ProcessId(3);
const LOGIC_PID: ProcessId = ProcessId(4);
const WORKER_A_PID: ProcessId = ProcessId(5);
const WORKER_B_PID: ProcessId = ProcessId(6);
const SURVIVOR_PID: ProcessId = ProcessId(7);
const RUNE_SL_PID: ProcessId = ProcessId(8);
const RUNE_SF_PID: ProcessId = ProcessId(9);
const VIRTIO_BLK_PID: ProcessId = ProcessId(10);
const VFS_SVC_PID: ProcessId = ProcessId(11);
const TRACE_SVC_PID: ProcessId = ProcessId(12);

const CORE_DOMAIN: u64 = 1;
const BERTH_DOMAIN: u64 = 2;
const ECHO_DOMAIN: u64 = 3;
const LOGIC_DOMAIN: u64 = 4;
const GROUP2_DOMAIN: u64 = 5;
const SURVIVOR_DOMAIN: u64 = 7;
const RUNE_SL_DOMAIN: u64 = 8;
const RUNE_SF_DOMAIN: u64 = 9;
const VIRTIO_BLK_DOMAIN: u64 = 10;
const VFS_SVC_DOMAIN: u64 = 11;
const TRACE_SVC_DOMAIN: u64 = 12;

const BERTH_CMD_EP: EndpointId = EndpointId(20);
const BERTH_REPLY_EP: EndpointId = EndpointId(21);
const ECHO_REQ_EP: EndpointId = EndpointId(30);
const ECHO_REPLY_EP: EndpointId = EndpointId(31);
const LOGIC_CMD_EP: EndpointId = EndpointId(40);
const LOGIC_REPLY_EP: EndpointId = EndpointId(41);
const WORKER_A_REQ_EP: EndpointId = EndpointId(50);
const WORKER_A_REPLY_EP: EndpointId = EndpointId(51);
const WORKER_B_REQ_EP: EndpointId = EndpointId(52);
const WORKER_B_REPLY_EP: EndpointId = EndpointId(53);
const SURVIVOR_REQ_EP: EndpointId = EndpointId(54);
const SURVIVOR_REPLY_EP: EndpointId = EndpointId(55);
const RUNE_SL_CMD_EP: EndpointId = EndpointId(60);
const RUNE_SL_REPLY_EP: EndpointId = EndpointId(61);
const RUNE_SF_CMD_EP: EndpointId = EndpointId(62);
const RUNE_SF_REPLY_EP: EndpointId = EndpointId(63);
const VFS_CMD_EP: EndpointId = EndpointId(70);
const VFS_REPLY_EP: EndpointId = EndpointId(71);
const BLK_REQ_EP: EndpointId = EndpointId(72);
const BLK_REPLY_EP: EndpointId = EndpointId(73);
const TRACE_CMD_EP: EndpointId = EndpointId(80);
const TRACE_REPLY_EP: EndpointId = EndpointId(81);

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
const RUNE_SL_RUN_TAG: u32 = 0xC001;
const RUNE_SL_REPLY_TAG: u32 = 0xC002;
const RUNE_STEP_ONCE_TAG: u32 = 0xA002;
const RUNE_RESUME_TO_DONE_TAG: u32 = 0xA003;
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

// HTrace provider bitmask (`HTRACE-SPEC-v0_5_0`: SYSCALL | IPC | CAP | LIFECYCLE | USDT).
const HTRACE_M7_PROVIDER_MASK: u32 = 0x01 | 0x02 | 0x08 | 0x20 | 0x40;

const BERTH_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 64 * 1024,
    stack_bytes: 64 * 1024,
    max_regions: 16,
};

const LOGIC_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 64 * 1024,
    stack_bytes: 64 * 1024,
    max_regions: 16,
};

const ECHO_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 64 * 1024,
    stack_bytes: 0,
    max_regions: 16,
};

const EMPTY_MANIFEST: ManifestBuf =
    ManifestBuf::new(ProcessId(0), Epoch::INITIAL, ProgramAbi::SystemVAmd64, 0);

// Static `.bss` buffers & authoritative topology graph (keeping Ring-3 stack tiny).
static TOPOLOGY: SingleThreadStatic<Topology> = SingleThreadStatic::new(Topology::new());
static SNAP_BUF: SingleThreadStatic<[u8; 64 * PROCESS_SNAPSHOT_WIRE_SIZE]> =
    SingleThreadStatic::new([0u8; 64 * PROCESS_SNAPSHOT_WIRE_SIZE]);
static WIRE_TX: SingleThreadStatic<[u8; 8192]> = SingleThreadStatic::new([0u8; 8192]);
static WIRE_RX: SingleThreadStatic<[u8; 8192]> = SingleThreadStatic::new([0u8; 8192]);
static BERTH_MANIFEST_WIRE: SingleThreadStatic<[u8; 4096]> = SingleThreadStatic::new([0u8; 4096]);
static MANIFEST_SCRATCH: SingleThreadStatic<ManifestBuf> = SingleThreadStatic::new(EMPTY_MANIFEST);
static ECHO_MANIFEST_SAVED: SingleThreadStatic<ManifestBuf> =
    SingleThreadStatic::new(EMPTY_MANIFEST);
static LOGIC_MANIFEST_SAVED: SingleThreadStatic<ManifestBuf> =
    SingleThreadStatic::new(EMPTY_MANIFEST);
static VBLK_MANIFEST_SAVED: SingleThreadStatic<ManifestBuf> =
    SingleThreadStatic::new(EMPTY_MANIFEST);
static BULK_TX: SingleThreadStatic<[u8; 1024]> = SingleThreadStatic::new([0u8; 1024]);
static BULK_RX: SingleThreadStatic<[u8; 1028]> = SingleThreadStatic::new([0u8; 1028]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    abort_step(0xFFFF, 0xFFFF)
}

fn abort_step(step: u64, code: u64) -> ! {
    let _ = syscall_trace(TRACE_CORE_ABORT, TraceLevel::Error, &[step, code, 0, 0]);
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

fn encode_construct_wire(
    buf: &mut [u8],
    pid: ProcessId,
    epoch: Epoch,
    manifest: &ManifestBuf,
    budget: ResourceBudget,
    endpoints: &[EndpointId],
) -> Result<usize, ()> {
    let mut w = WireWriter::new(buf);
    pid.encode(&mut w).map_err(|_| ())?;
    epoch.encode(&mut w).map_err(|_| ())?;
    manifest.encode(&mut w).map_err(|_| ())?;
    budget.encode(&mut w).map_err(|_| ())?;
    let empty_caps: [Capability; 0] = [];
    w.write_bounded_slice(&empty_caps, 0, MAX_INSTALL_CAPS)
        .map_err(|_| ())?;
    w.write_bounded_slice(endpoints, endpoints.len() as u32, MAX_INSTALL_ENDPOINTS)
        .map_err(|_| ())?;
    Ok(w.pos())
}

fn try_find_module(auth: CapSlot, name: &str) -> Option<u64> {
    match syscall_cap_invoke(
        auth,
        cap_invoke::FIND_BOOT_MODULE,
        name.as_ptr() as usize as u64,
        name.len() as u64,
        0,
    ) {
        Ok(id) => Some(id),
        Err(SyscallStatus::NotFound) => None,
        Err(st) => abort_step(10, st as u64),
    }
}

fn find_module(auth: CapSlot, name: &str) -> u64 {
    match try_find_module(auth, name) {
        Some(id) => id,
        None => abort_step(10, SyscallStatus::NotFound as u64),
    }
}

fn create_bridged_ep(auth: CapSlot, ep: EndpointId, domain: u64, peer: u64) {
    if let Err(st) = syscall_cap_invoke(auth, cap_invoke::CREATE_ENDPOINT, ep.0, domain, peer) {
        abort_step(11, st as u64);
    }
}

fn close_ep(auth: CapSlot, ep: EndpointId) {
    if let Err(st) = syscall_cap_invoke(auth, cap_invoke::CLOSE_ENDPOINT, ep.0, 0, 0) {
        abort_step(12, st as u64);
    }
}

fn mint_ep_cap(
    auth: CapSlot,
    target_pid: ProcessId,
    target_epoch: Epoch,
    ep: EndpointId,
    perms: u64,
) -> CapSlot {
    match syscall_cap_invoke5(
        auth,
        cap_invoke::MINT_ENDPOINT_CAP,
        target_pid.0,
        ep.0,
        perms,
        target_epoch.0,
    ) {
        Ok(slot) => CapSlot(slot as u32),
        Err(st) => abort_step(13, st as u64),
    }
}

fn mint_image_cap(auth: CapSlot, target_pid: ProcessId, target_epoch: Epoch, mod_id: u64) -> CapSlot {
    match syscall_cap_invoke(
        auth,
        cap_invoke::MINT_IMAGE_CAP,
        target_pid.0,
        target_epoch.0,
        mod_id,
    ) {
        Ok(slot) => CapSlot(slot as u32),
        Err(st) => abort_step(14, st as u64),
    }
}

fn mint_device_io_cap(
    auth: CapSlot,
    target_pid: ProcessId,
    target_epoch: Epoch,
    device_id: u64,
    io_rights: u64,
) -> CapSlot {
    match syscall_cap_invoke5(
        auth,
        cap_invoke::MINT_DEVICE_IO_CAP,
        target_pid.0,
        target_epoch.0,
        device_id,
        io_rights,
    ) {
        Ok(slot) => CapSlot(slot as u32),
        Err(st) => abort_step(14, 0x100 | (st as u64)),
    }
}

fn cmd_create_process(auth: CapSlot, pid: ProcessId, epoch: Epoch, domain: u64) {
    let mut buf = [0u8; 64];
    let cmd = CreateProcess::new(pid, epoch);
    let len = cmd.encode_to_slice(&mut buf).unwrap_or_else(|_| abort_step(15, 1));
    if let Err(st) = syscall_privileged(OpSelector::CreateProcess, auth, &buf[..len], domain) {
        abort_step(15, st as u64);
    }
}

fn cmd_construct_process(
    auth: CapSlot,
    pid: ProcessId,
    epoch: Epoch,
    manifest: &ManifestBuf,
    budget: ResourceBudget,
    endpoints: &[EndpointId],
    elf_mod_id: u64,
) {
    let tx = unsafe { WIRE_TX.get_mut() };
    let len = encode_construct_wire(tx, pid, epoch, manifest, budget, endpoints)
        .unwrap_or_else(|_| abort_step(16, 1));
    if let Err(st) =
        syscall_privileged(OpSelector::ConstructAddressSpace, auth, &tx[..len], elf_mod_id)
    {
        abort_step(16, st as u64);
    }
}

fn cmd_activate_process(auth: CapSlot, pid: ProcessId, epoch: Epoch, entry_ep: EndpointId) {
    let mut buf = [0u8; 32];
    let cmd = ActivateProcess {
        pid,
        epoch,
        entry_endpoint: entry_ep,
    };
    let len = cmd.encode_to_slice(&mut buf).unwrap_or_else(|_| abort_step(17, 1));
    if let Err(st) = syscall_privileged(OpSelector::ActivateProcess, auth, &buf[..len], 0) {
        abort_step(17, st as u64);
    }
}

fn cmd_destroy_process(auth: CapSlot, pid: ProcessId, epoch: Epoch) {
    let mut buf = [0u8; 32];
    let cmd = DestroyProcess { pid, epoch };
    let len = cmd.encode_to_slice(&mut buf).unwrap_or_else(|_| abort_step(18, 1));
    if let Err(st) = syscall_privileged(OpSelector::DestroyProcess, auth, &buf[..len], 0) {
        abort_step(18, st as u64);
    }
}

fn cmd_suspend_process(auth: CapSlot, pid: ProcessId, epoch: Epoch) {
    let mut buf = [0u8; 32];
    let cmd = SuspendProcess { pid, epoch };
    let len = cmd.encode_to_slice(&mut buf).unwrap_or_else(|_| abort_step(18, 3));
    if let Err(st) = syscall_privileged(OpSelector::SuspendProcess, auth, &buf[..len], 0) {
        abort_step(18, 0x200 | (st as u64));
    }
}

fn cmd_rebind_empty_caps(auth: CapSlot, pid: ProcessId, epoch: Epoch) {
    let mut buf = [0u8; 64];
    let cmd = RebindCapabilities::new(pid, epoch);
    let len = cmd.encode_to_slice(&mut buf).unwrap_or_else(|_| abort_step(18, 2));
    if let Err(st) = syscall_privileged(OpSelector::RebindCapabilities, auth, &buf[..len], 0) {
        abort_step(18, st as u64);
    }
}

/// Parameters for [`spawn_parsed_elf`], deduplicating `CreateProcess ->
/// ConstructAddressSpace -> ActivateProcess -> mint_ep_cap` across M2 & M3.
struct SpawnParams<'a> {
    pid: ProcessId,
    epoch: Epoch,
    domain: u64,
    manifest: &'a ManifestBuf,
    budget: ResourceBudget,
    req_ep: EndpointId,
    reply_ep: EndpointId,
    elf_mod_id: u64,
}

fn spawn_parsed_elf(
    auth: CapSlot,
    core_epoch: Epoch,
    params: &SpawnParams<'_>,
) -> (CapSlot, CapSlot) {
    spawn_rehydrated_elf(auth, core_epoch, params, 0, None)
}

fn spawn_rehydrated_elf(
    auth: CapSlot,
    core_epoch: Epoch,
    params: &SpawnParams<'_>,
    synth_va_base: usize,
    initial_frame: Option<&[u8]>,
) -> (CapSlot, CapSlot) {
    cmd_create_process(auth, params.pid, params.epoch, params.domain);
    let tx = unsafe { WIRE_TX.get_mut() };
    let len = encode_construct_wire(
        tx,
        params.pid,
        params.epoch,
        params.manifest,
        params.budget,
        &[params.req_ep, params.reply_ep],
    )
    .unwrap_or_else(|_| abort_step(16, 2));
    if let Err(st) = syscall_construct_rehydrated(
        auth,
        &tx[..len],
        params.elf_mod_id,
        synth_va_base,
        initial_frame,
    ) {
        abort_step(16, 0x300 | (st as u64));
    }
    cmd_activate_process(auth, params.pid, params.epoch, params.req_ep);

    let send = mint_ep_cap(auth, CORE_PID, core_epoch, params.req_ep, 1);
    let recv = mint_ep_cap(auth, CORE_PID, core_epoch, params.reply_ep, 2);
    (send, recv)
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

fn send_berth_parse_req(
    berth_cmd_slot: CapSlot,
    pid: ProcessId,
    epoch: Epoch,
    img_slot: CapSlot,
    flags: u32,
) {
    let mut buf = [0u8; BERTH_PARSE_REQ_WIRE_SIZE];
    let req = BerthParseReq {
        pid,
        epoch,
        img_cap_slot: img_slot,
        reply_ep_slot: 0, // use Berth's own reply_ep
        flags,
    };
    let len = req
        .encode_to_slice(&mut buf)
        .unwrap_or_else(|_| abort_step(20, 1));
    if let Err(st) = syscall_send(berth_cmd_slot, BERTH_PARSE_REQ_TAG, &buf[..len]) {
        abort_step(20, st as u64);
    }
}

fn spawn_berth_from_prebaked(
    auth: CapSlot,
    core_epoch: Epoch,
    berth_epoch: Epoch,
    berth_elf_mod: u64,
    prebaked_wire: &[u8],
) -> (CapSlot, CapSlot) {
    let manifest = unsafe { MANIFEST_SCRATCH.get_mut() };
    manifest
        .decode_exact_into(prebaked_wire)
        .unwrap_or_else(|_| abort_step(21, 1));
    manifest.pid = BERTH_PID;
    manifest.epoch = berth_epoch;

    if validate_manifest(manifest, &BERTH_BUDGET, &CorePolicyBounds::v0_5_default()).is_err() {
        abort_step(21, 2);
    }

    spawn_parsed_elf(
        auth,
        core_epoch,
        &SpawnParams {
            pid: BERTH_PID,
            epoch: berth_epoch,
            domain: BERTH_DOMAIN,
            manifest,
            budget: BERTH_BUDGET,
            req_ep: BERTH_CMD_EP,
            reply_ep: BERTH_REPLY_EP,
            elf_mod_id: berth_elf_mod,
        },
    )
}

/// Shared M2 & M3 helper: read `berth.manifest` via `read_image_cap`, create
/// bridged Berth IPC endpoints, and spawn Ring-3 Berth (`Epoch(1)`).
fn bootstrap_berth(
    auth: CapSlot,
    core_epoch: Epoch,
    berth_elf_mod: u64,
    berth_manifest_mod: u64,
) -> (CapSlot, CapSlot, usize) {
    let berth_man_slot = mint_image_cap(auth, CORE_PID, core_epoch, berth_manifest_mod);
    let man_buf = unsafe { BERTH_MANIFEST_WIRE.get_mut() };
    let man_len = read_image_cap(berth_man_slot, man_buf).unwrap_or_else(|st| abort_step(30, st as u64));

    create_bridged_ep(auth, BERTH_CMD_EP, BERTH_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, BERTH_REPLY_EP, CORE_DOMAIN, BERTH_DOMAIN);
    let (berth_cmd, berth_reply) = spawn_berth_from_prebaked(
        auth,
        core_epoch,
        Epoch(1),
        berth_elf_mod,
        &man_buf[..man_len],
    );
    (berth_cmd, berth_reply, man_len)
}

fn echo_ping_pong(
    send_slot: CapSlot,
    recv_slot: CapSlot,
    payload: &[u8],
    expected_counter: u32,
) -> u32 {
    if let Err(st) = syscall_send(send_slot, ECHO_PING_TAG, payload) {
        abort_step(22, st as u64);
    }
    let rx = unsafe { BULK_RX.get_mut() };
    let (tag, len) = match syscall_recv(recv_slot, RecvMode::Blocking, rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(23, st as u64),
    };
    if tag != ECHO_PONG_TAG || len != payload.len() + 4 {
        abort_step(24, ((tag as u64) << 32) | (len as u64));
    }
    let counter = u32::from_le_bytes([rx[0], rx[1], rx[2], rx[3]]);
    if counter != expected_counter || &rx[4..len] != payload {
        abort_step(25, counter as u64);
    }
    counter
}

fn run_fresh_boot_gates(auth: CapSlot) -> ! {
    let core_epoch = Epoch(1);

    let berth_elf_mod = find_module(auth, "berth.elf");
    let berth_manifest_mod = find_module(auth, "berth.manifest");
    let echo_elf_mod = find_module(auth, "echo-stackless.elf");
    let hostile_elf_mod = find_module(auth, "bad-hostile.elf");

    // ── GATE 1: 3-Actor Ring-3 Walkthrough (Core -> Berth -> Echo-Stackless) ──
    let (berth_cmd_e1, berth_reply_e1, man_len) =
        bootstrap_berth(auth, core_epoch, berth_elf_mod, berth_manifest_mod);
    let _ = syscall_trace(
        TRACE_GATE1_BERTH_SPAWNED,
        TraceLevel::Info,
        &[BERTH_PID.0, 1, berth_cmd_e1.0 as u64, berth_reply_e1.0 as u64],
    );

    create_bridged_ep(auth, ECHO_REQ_EP, ECHO_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, ECHO_REPLY_EP, CORE_DOMAIN, ECHO_DOMAIN);

    let echo_manifest = unsafe { ECHO_MANIFEST_SAVED.get_mut() };
    let reply_len = parse_elf_via_berth(
        auth,
        berth_cmd_e1,
        berth_reply_e1,
        ECHO_PID,
        echo_elf_mod,
        echo_manifest,
    );
    let _ = syscall_trace(
        TRACE_GATE1_ECHO_PARSED,
        TraceLevel::Info,
        &[
            ECHO_PID.0,
            1,
            echo_manifest.segment_count as u64,
            reply_len as u64,
        ],
    );

    if validate_manifest(echo_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_5_default()).is_err() {
        abort_step(33, 1);
    }
    let (echo_send_e1, echo_recv_e1) = spawn_parsed_elf(
        auth,
        core_epoch,
        &SpawnParams {
            pid: ECHO_PID,
            epoch: Epoch(1),
            domain: ECHO_DOMAIN,
            manifest: echo_manifest,
            budget: ECHO_BUDGET,
            req_ep: ECHO_REQ_EP,
            reply_ep: ECHO_REPLY_EP,
            elf_mod_id: echo_elf_mod,
        },
    );

    // Tier-A cross-CR3 ping-pong (`counter == 2`).
    let c1 = echo_ping_pong(echo_send_e1, echo_recv_e1, b"HALOS-M2-PING-E1", 2);

    // Tier-B (1024 B > 511 B) cross-CR3 copy-only bulk IPC ping-pong (`counter == 3`).
    let bulk_tx = unsafe { BULK_TX.get_mut() };
    for (i, b) in bulk_tx.iter_mut().enumerate() {
        *b = (((i * 73 + 19) ^ (i >> 3)) & 0xFF) as u8;
    }
    let c2 = echo_ping_pong(echo_send_e1, echo_recv_e1, bulk_tx, 3);
    let _ = syscall_trace(
        TRACE_GATE1_PASSED,
        TraceLevel::Info,
        &[16, 1024, c1 as u64, c2 as u64],
    );

    // ── GATE 2: Ring-3 `#PF` Fault, Stale-Epoch Cap Proof, & Restart at Epoch(2) ──
    if let Err(st) = syscall_send(echo_send_e1, ECHO_FAULT_TAG, b"FAULT") {
        abort_step(40, st as u64);
    }
    let (fault_kind, fault_ip) = wait_for_fault_event(auth, ECHO_PID, Epoch(1));
    if fault_kind != FaultKind::PageFault {
        abort_step(41, fault_kind as u64);
    }
    let _ = syscall_trace(
        TRACE_GATE2_ECHO_FAULT_OBSERVED,
        TraceLevel::Info,
        &[ECHO_PID.0, 1, fault_kind as u64, fault_ip],
    );

    cmd_destroy_process(auth, ECHO_PID, Epoch(1));
    close_ep(auth, ECHO_REQ_EP);
    close_ep(auth, ECHO_REPLY_EP);
    create_bridged_ep(auth, ECHO_REQ_EP, ECHO_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, ECHO_REPLY_EP, CORE_DOMAIN, ECHO_DOMAIN);

    match syscall_send(echo_send_e1, ECHO_PING_TAG, b"STALE-E1") {
        Err(SyscallStatus::StaleEpoch) => {
            let _ = syscall_trace(
                TRACE_GATE2_STALE_CAP_REJECTED,
                TraceLevel::Info,
                &[SyscallStatus::StaleEpoch as u64, 0, 0, 0],
            );
        }
        other => abort_step(42, other.err().map_or(0, |s| s as u64)),
    }

    echo_manifest.epoch = Epoch(2);
    let (echo_send_e2, echo_recv_e2) = spawn_parsed_elf(
        auth,
        core_epoch,
        &SpawnParams {
            pid: ECHO_PID,
            epoch: Epoch(2),
            domain: ECHO_DOMAIN,
            manifest: echo_manifest,
            budget: ECHO_BUDGET,
            req_ep: ECHO_REQ_EP,
            reply_ep: ECHO_REPLY_EP,
            elf_mod_id: echo_elf_mod,
        },
    );

    let c_e2 = echo_ping_pong(echo_send_e2, echo_recv_e2, b"HALOS-M2-PING-E2", 2);
    let _ = syscall_trace(TRACE_GATE2_PASSED, TraceLevel::Info, &[2, c_e2 as u64, 0, 0]);

    // ── GATE 3: Berth Compromise Containment (Hostile ELF + `#UD` Crash & Restart) ──
    let rx = unsafe { WIRE_RX.get_mut() };
    let hostile_slot = mint_image_cap(auth, BERTH_PID, Epoch(1), hostile_elf_mod);
    send_berth_parse_req(berth_cmd_e1, ProcessId(99), Epoch(1), hostile_slot, 0);
    let (h_tag, h_len) = match syscall_recv(berth_reply_e1, RecvMode::Blocking, rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(50, st as u64),
    };
    if h_tag != BERTH_PARSE_REPLY_TAG {
        abort_step(50, h_tag as u64);
    }
    let scratch = unsafe { MANIFEST_SCRATCH.get_mut() };
    let parse_err_disc = match BerthEvent::decode_exact_into(&rx[..h_len], scratch) {
        Ok(DecodedBerthEvent::ParseFailed(pf))
            if pf.pid == ProcessId(99) && pf.epoch == Epoch(1) =>
        {
            pf.reason as u64
        }
        _ => abort_step(51, 1),
    };
    let _ = syscall_trace(
        TRACE_GATE3_HOSTILE_REJECTED,
        TraceLevel::Info,
        &[parse_err_disc, 0, 0, 0],
    );

    send_berth_parse_req(berth_cmd_e1, ProcessId(99), Epoch(1), hostile_slot, 1);
    let (b_fault_kind, b_fault_ip) = wait_for_fault_event(auth, BERTH_PID, Epoch(1));
    if b_fault_kind != FaultKind::IllegalInstruction {
        abort_step(52, b_fault_kind as u64);
    }
    let _ = syscall_trace(
        TRACE_GATE3_BERTH_CRASH_OBSERVED,
        TraceLevel::Info,
        &[BERTH_PID.0, 1, b_fault_kind as u64, b_fault_ip],
    );

    cmd_destroy_process(auth, BERTH_PID, Epoch(1));
    close_ep(auth, BERTH_CMD_EP);
    close_ep(auth, BERTH_REPLY_EP);
    create_bridged_ep(auth, BERTH_CMD_EP, BERTH_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, BERTH_REPLY_EP, CORE_DOMAIN, BERTH_DOMAIN);

    let man_wire = &unsafe { BERTH_MANIFEST_WIRE.get_mut() }[..man_len];
    let (berth_cmd_e2, berth_reply_e2) =
        spawn_berth_from_prebaked(auth, core_epoch, Epoch(2), berth_elf_mod, man_wire);

    let berth_e2_img_slot = mint_image_cap(auth, BERTH_PID, Epoch(2), echo_elf_mod);
    send_berth_parse_req(berth_cmd_e2, ECHO_PID, Epoch(2), berth_e2_img_slot, 0);
    let (r2_tag, r2_len) = match syscall_recv(berth_reply_e2, RecvMode::Blocking, rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(53, st as u64),
    };
    if r2_tag != BERTH_PARSE_REPLY_TAG {
        abort_step(53, r2_tag as u64);
    }
    let reparsed_segs = match BerthEvent::decode_exact_into(&rx[..r2_len], scratch) {
        Ok(DecodedBerthEvent::ImageParsed { pid, epoch })
            if pid == ECHO_PID && epoch == Epoch(2) =>
        {
            scratch.segment_count as u64
        }
        _ => abort_step(54, 1),
    };
    let _ = syscall_trace(TRACE_GATE3_PASSED, TraceLevel::Info, &[2, reparsed_segs, 0, 0]);

    // ── GATE 4 Trigger: Deliberate Core Self-Fault while Berth & Echo are LIVE! ──
    let _ = syscall_trace(TRACE_CORE_TRIGGER_SELF_FAULT, TraceLevel::Warn, &[1, 3, 0, 0]);
    unsafe { asm!("ud2", options(noreturn)) }
}

fn run_recovery_boot_gate(auth: CapSlot, my_epoch: u64, snap_buf: &[u8], snap_count: usize) -> ! {
    // M3-aware recovery: reconcile whatever live processes `QueryProcessTable` reports
    // when running under an M3 bundle (`sentinel-logic.elf` present).
    if try_find_module(auth, "sentinel-logic.elf").is_some() {
        let mut live_non_core = 0u64;
        let mut found_berth_epoch = 0u64;
        let mut found_survivor_epoch = 0u64;
        for i in 0..snap_count {
            let s = decode_snapshot(snap_buf, i);
            if s.pid != CORE_PID && s.state != 7 {
                live_non_core += 1;
            }
            if s.pid == BERTH_PID && s.state != 7 {
                found_berth_epoch = s.epoch.0;
            } else if s.pid == SURVIVOR_PID && s.state != 7 {
                found_survivor_epoch = s.epoch.0;
            }
        }
        if my_epoch < 2 || live_non_core == 0 {
            abort_step(61, (my_epoch << 16) | live_non_core);
        }
        let _ = syscall_trace(
            TRACE_GATE4_RECONCILED,
            TraceLevel::Info,
            &[my_epoch, live_non_core, found_berth_epoch, found_survivor_epoch],
        );
        let _ = syscall_trace(
            CORE_M3_ALL_GATES_PASSED,
            TraceLevel::Info,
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
        if s.pid == BERTH_PID && s.domain.0 == BERTH_DOMAIN && s.state != 7 {
            found_berth_epoch = s.epoch.0;
        } else if s.pid == ECHO_PID && s.domain.0 == ECHO_DOMAIN && s.state != 7 {
            found_echo_epoch = s.epoch.0;
            found_echo_ep = s.entry_endpoint;
        }
    }

    if my_epoch != 2
        || found_berth_epoch != 2
        || found_echo_epoch != 2
        || found_echo_ep != ECHO_REQ_EP.0
    {
        abort_step(
            60,
            (my_epoch << 16) | (found_echo_epoch << 8) | found_berth_epoch,
        );
    }

    let _ = syscall_trace(
        TRACE_GATE4_RECONCILED,
        TraceLevel::Info,
        &[my_epoch, snap_count as u64, found_echo_epoch, found_berth_epoch],
    );

    let core_epoch = Epoch(my_epoch);
    let echo_send = mint_ep_cap(auth, CORE_PID, core_epoch, ECHO_REQ_EP, 1);
    let echo_recv = mint_ep_cap(auth, CORE_PID, core_epoch, ECHO_REPLY_EP, 2);
    let c_post = echo_ping_pong(echo_send, echo_recv, b"HALOS-M2-POST-RECOVERY", 3);

    let _ = syscall_trace(
        CORE_M2_ALL_GATES_PASSED,
        TraceLevel::Info,
        &[my_epoch, c_post as u64, snap_count as u64, 0],
    );

    loop {
        let _ = syscall_yield();
    }
}

fn parse_elf_via_berth(
    auth: CapSlot,
    berth_cmd: CapSlot,
    berth_reply: CapSlot,
    target_pid: ProcessId,
    elf_mod_id: u64,
    out_manifest: &mut ManifestBuf,
) -> usize {
    let img_slot = mint_image_cap(auth, BERTH_PID, Epoch(1), elf_mod_id);
    send_berth_parse_req(berth_cmd, target_pid, Epoch(1), img_slot, 0);

    let rx = unsafe { WIRE_RX.get_mut() };
    let (tag, len) = match syscall_recv(berth_reply, RecvMode::Blocking, rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(70, st as u64),
    };
    if tag != BERTH_PARSE_REPLY_TAG {
        abort_step(70, tag as u64);
    }
    match BerthEvent::decode_exact_into(&rx[..len], out_manifest) {
        Ok(DecodedBerthEvent::ImageParsed { pid, epoch })
            if pid == target_pid && epoch == Epoch(1) =>
        {
            len
        }
        _ => abort_step(71, target_pid.0),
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
    if let Err(st) = syscall_send(logic_cmd, LOGIC_LOAD_UNIT_TAG, &tx[..tx_len]) {
        abort_step(72, st as u64);
    }
    let mut rx = [0u8; 32];
    let (tag, len) = match syscall_recv(logic_reply, RecvMode::Blocking, &mut rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(73, st as u64),
    };
    if tag != LOGIC_LOAD_REPLY_TAG {
        abort_step(73, ((tag as u64) << 32) | (len as u64));
    }
    LogicLoadReply::decode_exact(&rx[..len]).unwrap_or_else(|_| abort_step(73, 0xBAD))
}

fn logic_load_unit(
    auth: CapSlot,
    logic_epoch: Epoch,
    logic_cmd: CapSlot,
    logic_reply: CapSlot,
    unit_mod_id: u64,
) -> (CapSlot, LogicLoadReply) {
    let unit_slot = mint_image_cap(auth, LOGIC_PID, logic_epoch, unit_mod_id);
    let reply = logic_try_load_unit(logic_cmd, logic_reply, unit_slot);
    if reply.status != 0 {
        abort_step(74, reply.status as u64);
    }
    (unit_slot, reply)
}

fn logic_eval_event(
    logic_cmd: CapSlot,
    logic_reply: CapSlot,
    req: &LogicPolicyReq,
) -> LogicDecisionReply {
    let mut tx = [0u8; 64];
    let tx_len = req.encode_to_slice(&mut tx).unwrap_or_else(|_| abort_step(75, 1));
    if let Err(st) = syscall_send(logic_cmd, LOGIC_POLICY_EVENT_TAG, &tx[..tx_len]) {
        abort_step(75, st as u64);
    }
    let mut rx = [0u8; 256];
    let (tag, len) = match syscall_recv(logic_reply, RecvMode::Blocking, &mut rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(76, st as u64),
    };
    if tag != LOGIC_DECISION_REPLY_TAG {
        abort_step(76, ((tag as u64) << 32) | (len as u64));
    }
    LogicDecisionReply::decode_exact(&rx[..len]).unwrap_or_else(|_| abort_step(76, 0xBAD))
}

#[derive(Copy, Clone)]
struct WorkerSpec {
    pid: ProcessId,
    domain: u64,
    req_ep: EndpointId,
    reply_ep: EndpointId,
}

fn spawn_echo_worker(
    auth: CapSlot,
    spec: &WorkerSpec,
    epoch: Epoch,
    echo_elf_mod: u64,
) -> (CapSlot, CapSlot) {
    let manifest = unsafe { ECHO_MANIFEST_SAVED.get_mut() };
    manifest.pid = spec.pid;
    manifest.epoch = epoch;

    spawn_parsed_elf(
        auth,
        Epoch(1),
        &SpawnParams {
            pid: spec.pid,
            epoch,
            domain: spec.domain,
            manifest,
            budget: ECHO_BUDGET,
            req_ep: spec.req_ep,
            reply_ep: spec.reply_ep,
            elf_mod_id: echo_elf_mod,
        },
    )
}

fn rotate_worker_eps(auth: CapSlot, spec: &WorkerSpec) {
    close_ep(auth, spec.req_ep);
    close_ep(auth, spec.reply_ep);
    create_bridged_ep(auth, spec.req_ep, spec.domain, CORE_DOMAIN);
    create_bridged_ep(auth, spec.reply_ep, CORE_DOMAIN, spec.domain);
}

fn run_m3_supervision_gates(auth: CapSlot, logic_elf_mod: u64) -> ! {
    let core_epoch = Epoch(1);

    // Discover all M3 boot modules by exact name (zero hardcoded indices).
    let berth_elf_mod = find_module(auth, "berth.elf");
    let berth_manifest_mod = find_module(auth, "berth.manifest");
    let echo_elf_mod = find_module(auth, "echo-stackless.elf");
    let default_policy_mod = find_module(auth, "default_policy.unit");
    let policy_v2_mod = find_module(auth, "policy_v2.unit");
    let rune_sl_elf_mod = find_module(auth, "rune-stackless.elf");
    let counter_unit_mod = find_module(auth, "counter.unit");
    let rune_sf_elf_mod = find_module(auth, "rune-stackful.elf");
    let worker_unit_mod = find_module(auth, "worker.unit");

    // ── M3 STEP 1: Spawn Ring-3 Berth & Ring-3 Sentinel-Logic (Epoch 1) ──
    let (berth_cmd, berth_reply, _man_len) =
        bootstrap_berth(auth, core_epoch, berth_elf_mod, berth_manifest_mod);

    let logic_manifest = unsafe { LOGIC_MANIFEST_SAVED.get_mut() };
    let _ = parse_elf_via_berth(
        auth,
        berth_cmd,
        berth_reply,
        LOGIC_PID,
        logic_elf_mod,
        logic_manifest,
    );
    if logic_manifest.abi != ProgramAbi::HalosRune(RuneMode::Stackful)
        || validate_manifest(logic_manifest, &LOGIC_BUDGET, &CorePolicyBounds::v0_5_default())
            .is_err()
    {
        abort_step(81, 1);
    }

    create_bridged_ep(auth, LOGIC_CMD_EP, LOGIC_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, LOGIC_REPLY_EP, CORE_DOMAIN, LOGIC_DOMAIN);
    let (logic_cmd_e1, logic_reply_e1) = spawn_parsed_elf(
        auth,
        core_epoch,
        &SpawnParams {
            pid: LOGIC_PID,
            epoch: Epoch(1),
            domain: LOGIC_DOMAIN,
            manifest: logic_manifest,
            budget: LOGIC_BUDGET,
            req_ep: LOGIC_CMD_EP,
            reply_ep: LOGIC_REPLY_EP,
            elf_mod_id: logic_elf_mod,
        },
    );

    // Load `default_policy.unit` into Ring-3 Sentinel-Logic (Epoch 1) via CAP_IMAGE_READ.
    let (v1_unit_slot, v1_reply) = logic_load_unit(
        auth,
        Epoch(1),
        logic_cmd_e1,
        logic_reply_e1,
        default_policy_mod,
    );
    if v1_reply.unit_len == 0 || v1_reply.global_slots != 6 {
        abort_step(
            82,
            ((v1_reply.unit_len as u64) << 16) | (v1_reply.global_slots as u64),
        );
    }

    // Prove deterministic fuel-exhaustion containment + atomic globals rollback!
    let fuel_probe = logic_eval_event(
        logic_cmd_e1,
        logic_reply_e1,
        &LogicPolicyReq {
            event: PolicyEvent {
                kind: EVENT_KIND_FAULT,
                pid: ProcessId(99),
                epoch: Epoch(1),
                group_id: GroupId(99),
                fault_kind: 0,
                timestamp: 1,
            },
            fuel: 3,
        },
    );
    if fuel_probe.vm_status != LogicVmStatus::FuelExhausted {
        abort_step(83, fuel_probe.vm_status as u64);
    }
    let _ = syscall_trace(
        TRACE_M3_STEP1_LOGIC_READY,
        TraceLevel::Info,
        &[
            LOGIC_PID.0,
            1,
            v1_reply.unit_len as u64,
            v1_reply.global_slots as u64,
        ],
    );

    // ── M3 STEP 2: Topology-Backed OTP `one_for_all` Group 2 Restart + Escalation (Gate 3) ──
    let echo_manifest = unsafe { ECHO_MANIFEST_SAVED.get_mut() };
    let _ = parse_elf_via_berth(
        auth,
        berth_cmd,
        berth_reply,
        WORKER_A_PID,
        echo_elf_mod,
        echo_manifest,
    );
    if validate_manifest(echo_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_5_default()).is_err() {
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

    // Register Group 2 and its member nodes inside the authoritative `Topology` graph.
    let topo = unsafe { TOPOLOGY.get_mut() };
    let g2_id = GroupId(2);
    let g2_dom = DomainId(GROUP2_DOMAIN);
    if topo.create_domain(g2_dom, true).is_err() || topo.create_group(g2_id, g2_dom).is_err() {
        abort_step(84, 2);
    }
    for spec in &workers {
        if topo
            .create_node(spec.pid, Epoch(1), g2_dom, ECHO_BUDGET, spec.req_ep)
            .is_err()
            || topo.add_to_group(spec.pid, g2_id).is_err()
        {
            abort_step(84, 3);
        }
        create_bridged_ep(auth, spec.req_ep, spec.domain, CORE_DOMAIN);
        create_bridged_ep(auth, spec.reply_ep, CORE_DOMAIN, spec.domain);
    }
    if topo.verify_invariants().is_err() {
        abort_step(84, 4);
    }

    let mut worker_eps = [
        spawn_echo_worker(auth, &workers[0], Epoch(1), echo_elf_mod),
        spawn_echo_worker(auth, &workers[1], Epoch(1), echo_elf_mod),
    ];

    let _ = echo_ping_pong(worker_eps[0].0, worker_eps[0].1, b"G2-WA-E1", 2);
    let _ = echo_ping_pong(worker_eps[1].0, worker_eps[1].1, b"G2-WB-E1", 2);

    // Three faults in Group 2 (`one_for_all`, `MAX_RESTARTS = 2` within window):
    //   - Attempt 1 (Epoch 1 -> Epoch 2): RestartGroup(2, 0x2001) queried via `Topology`
    //   - Attempt 2 (Epoch 2 -> Epoch 3): RestartGroup(2, 0x2001) queried via `Topology`
    //   - Attempt 3 (Epoch 3 -> Escalate): Escalate(2, 0x20FF) + propose_teardown via `Topology`
    for attempt in 1..=3u64 {
        let cur_epoch = Epoch(attempt);
        if let Err(st) = syscall_send(worker_eps[0].0, ECHO_FAULT_TAG, b"G2-FAULT") {
            abort_step(85, st as u64);
        }
        let (fkind, _fip) = wait_for_fault_event(auth, workers[0].pid, cur_epoch);
        if fkind != FaultKind::PageFault {
            abort_step(86, fkind as u64);
        }

        let dec = logic_eval_event(
            logic_cmd_e1,
            logic_reply_e1,
            &LogicPolicyReq {
                event: PolicyEvent {
                    kind: EVENT_KIND_FAULT,
                    pid: workers[0].pid,
                    epoch: cur_epoch,
                    group_id: g2_id,
                    fault_kind: fkind as u32,
                    timestamp: attempt * 100,
                },
                fuel: 10_000,
            },
        );
        if dec.vm_status != LogicVmStatus::Ok || dec.proposals_overflowed {
            abort_step(87, dec.vm_status as u64);
        }
        let props = dec.proposals();

        if attempt <= 2 {
            let Decision::RestartGroup { group_id, reason } = dec.decision else {
                abort_step(88, 1);
            };
            if group_id != g2_id
                || reason != 0x2001
                || props.len() != 1
                || props[0].kind != LogicProposalKind::Restart
                || props[0].target_pid != workers[0].pid
            {
                abort_step(88, reason as u64);
            }

            // Query group membership directly from `halos_sentinel_core::Topology`.
            let members = topo.group_members(group_id).unwrap_or_else(|_| abort_step(88, 2));
            let mut member_pids = [ProcessId(0); 4];
            let member_count = members.len();
            if member_count != 2 {
                abort_step(88, member_count as u64);
            }
            member_pids[..member_count].copy_from_slice(members);

            let next_epoch = Epoch(attempt + 1);
            for &mpid in &member_pids[..member_count] {
                let idx = workers
                    .iter()
                    .position(|w| w.pid == mpid)
                    .unwrap_or_else(|| abort_step(88, mpid.0));
                cmd_destroy_process(auth, workers[idx].pid, cur_epoch);
                rotate_worker_eps(auth, &workers[idx]);
                worker_eps[idx] = spawn_echo_worker(auth, &workers[idx], next_epoch, echo_elf_mod);
                let _ = echo_ping_pong(worker_eps[idx].0, worker_eps[idx].1, b"G2-OK", 2);

                if topo.destroy_node(mpid).is_err()
                    || topo
                        .create_node(mpid, next_epoch, g2_dom, ECHO_BUDGET, workers[idx].req_ep)
                        .is_err()
                    || topo.add_to_group(mpid, group_id).is_err()
                {
                    abort_step(88, 3);
                }
            }
            if topo.verify_invariants().is_err() {
                abort_step(88, 4);
            }

            let _ = syscall_trace(
                TRACE_M3_STEP2_GROUP_RESTART,
                TraceLevel::Info,
                &[group_id.0, next_epoch.0, reason as u64, props.len() as u64],
            );
        } else {
            let Decision::Escalate { group_id, reason } = dec.decision else {
                abort_step(89, 1);
            };
            if group_id != g2_id
                || reason != 0x20FF
                || props.len() != 1
                || props[0].kind != LogicProposalKind::Teardown
                || props[0].reason_hint != 0x20FF
            {
                abort_step(89, reason as u64);
            }

            // Query group members from `Topology` and tear down cleanly.
            let members = topo.group_members(group_id).unwrap_or_else(|_| abort_step(89, 2));
            let mut member_pids = [ProcessId(0); 4];
            let member_count = members.len();
            if member_count != 2 {
                abort_step(89, member_count as u64);
            }
            member_pids[..member_count].copy_from_slice(members);

            for &mpid in &member_pids[..member_count] {
                let idx = workers
                    .iter()
                    .position(|w| w.pid == mpid)
                    .unwrap_or_else(|| abort_step(89, mpid.0));
                cmd_destroy_process(auth, workers[idx].pid, cur_epoch);
                close_ep(auth, workers[idx].req_ep);
                close_ep(auth, workers[idx].reply_ep);
                if topo.destroy_node(mpid).is_err() {
                    abort_step(89, 3);
                }
            }
            if !topo.group_members(group_id).is_ok_and(|m| m.is_empty())
                || topo.verify_invariants().is_err()
            {
                abort_step(89, 4);
            }

            let _ = syscall_trace(
                TRACE_M3_STEP2_ESCALATED,
                TraceLevel::Info,
                &[group_id.0, attempt, reason as u64, props[0].kind as u64],
            );
        }
    }

    // ── M3 STEP 3: Live `RebindCapabilities` Policy Hot-Swap + Logic Crash Containment (Gate 4) ──
    let survivor = WorkerSpec {
        pid: SURVIVOR_PID,
        domain: SURVIVOR_DOMAIN,
        req_ep: SURVIVOR_REQ_EP,
        reply_ep: SURVIVOR_REPLY_EP,
    };
    create_bridged_ep(auth, survivor.req_ep, survivor.domain, CORE_DOMAIN);
    create_bridged_ep(auth, survivor.reply_ep, CORE_DOMAIN, survivor.domain);
    let (surv_send, surv_recv) = spawn_echo_worker(auth, &survivor, Epoch(1), echo_elf_mod);

    // Ping survivor BEFORE hot-swap & Logic crash (counter == 2).
    let s1 = echo_ping_pong(surv_send, surv_recv, b"SURV-BEFORE", 2);

    // 3a. LIVE zero-crash hot-swap via `OpSelector::RebindCapabilities` on live `Epoch(1)` Logic!
    // Atomically revoke `sentinel-logic`'s entire CSpace (revoking old `default_policy.unit` slot),
    // then re-mint `policy_v2.unit` (slot 0) + active `LOGIC_CMD_EP` (slot 1) + `LOGIC_REPLY_EP` (slot 2).
    cmd_rebind_empty_caps(auth, LOGIC_PID, Epoch(1));
    let v2_live_slot = mint_image_cap(auth, LOGIC_PID, Epoch(1), policy_v2_mod);
    let re_cmd_slot = mint_ep_cap(auth, LOGIC_PID, Epoch(1), LOGIC_CMD_EP, 3);
    let re_reply_slot = mint_ep_cap(auth, LOGIC_PID, Epoch(1), LOGIC_REPLY_EP, 3);
    if re_cmd_slot != CapSlot(1) || re_reply_slot != CapSlot(2) || v2_live_slot == v1_unit_slot {
        abort_step(
            90,
            ((re_cmd_slot.0 as u64) << 16)
                | ((re_reply_slot.0 as u64) << 8)
                | (v2_live_slot.0 as u64),
        );
    }

    // Prove old `default_policy.unit` capability slot is genuinely REVOKED live!
    let revoked_reply = logic_try_load_unit(logic_cmd_e1, logic_reply_e1, v1_unit_slot);
    if revoked_reply.status == 0 {
        abort_step(90, 0xE001);
    }

    // Hot-swap to `policy_v2.unit` on the LIVE `Epoch(1)` worker with ZERO restart & ZERO downtime!
    let live_v2_reply = logic_try_load_unit(logic_cmd_e1, logic_reply_e1, v2_live_slot);
    if live_v2_reply.status != 0 || live_v2_reply.unit_len == 0 || live_v2_reply.global_slots != 1 {
        abort_step(90, 0xE002);
    }
    let live_v2_dec = logic_eval_event(
        logic_cmd_e1,
        logic_reply_e1,
        &LogicPolicyReq {
            event: PolicyEvent {
                kind: EVENT_KIND_FAULT,
                pid: SURVIVOR_PID,
                epoch: Epoch(1),
                group_id: GroupId(1),
                fault_kind: FaultKind::PageFault as u32,
                timestamp: 800,
            },
            fuel: 10_000,
        },
    );
    if live_v2_dec.vm_status != LogicVmStatus::Ok
        || live_v2_dec.decision
            != (Decision::Restart {
                pid: SURVIVOR_PID,
                reason: 0x5002,
            })
        || live_v2_dec.proposals().len() != 1
        || live_v2_dec.proposals()[0].reason_hint != 0x5002
    {
        abort_step(90, 0xE003);
    }
    let _ = syscall_trace(
        TRACE_M3_STEP3_LIVE_REBIND_HOTSWAP,
        TraceLevel::Info,
        &[
            v1_unit_slot.0 as u64,
            revoked_reply.status as u64,
            v2_live_slot.0 as u64,
            0x5002,
        ],
    );

    // 3b. Crash Ring-3 Sentinel-Logic (`Epoch(1)`) via real hardware `#UD` + replace at `Epoch(2)`!
    if let Err(st) = syscall_send(logic_cmd_e1, LOGIC_FAULT_TRIGGER_TAG, &0u32.to_le_bytes()) {
        abort_step(91, st as u64);
    }
    let (logic_fkind, _logic_fip) = wait_for_fault_event(auth, LOGIC_PID, Epoch(1));
    if logic_fkind != FaultKind::IllegalInstruction {
        abort_step(91, logic_fkind as u64);
    }

    // Ping survivor WHILE Sentinel-Logic is dead (zero downtime, counter == 3)!
    let s2 = echo_ping_pong(surv_send, surv_recv, b"SURV-DURING", 3);

    // Destroy faulted Logic (Epoch 1), rotate Logic endpoints, prove stale Epoch 1 cap fails!
    cmd_destroy_process(auth, LOGIC_PID, Epoch(1));
    close_ep(auth, LOGIC_CMD_EP);
    close_ep(auth, LOGIC_REPLY_EP);
    create_bridged_ep(auth, LOGIC_CMD_EP, LOGIC_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, LOGIC_REPLY_EP, CORE_DOMAIN, LOGIC_DOMAIN);

    if syscall_send(logic_cmd_e1, LOGIC_FAULT_TRIGGER_TAG, &0u32.to_le_bytes())
        != Err(SyscallStatus::StaleEpoch)
    {
        abort_step(92, 1);
    }

    // Reconstruct & activate fresh Sentinel-Logic (`Epoch(2)`) with `policy_v2.unit`!
    let logic_manifest_e2 = unsafe { LOGIC_MANIFEST_SAVED.get_mut() };
    logic_manifest_e2.pid = LOGIC_PID;
    logic_manifest_e2.epoch = Epoch(2);
    let (logic_cmd_e2, logic_reply_e2) = spawn_parsed_elf(
        auth,
        core_epoch,
        &SpawnParams {
            pid: LOGIC_PID,
            epoch: Epoch(2),
            domain: LOGIC_DOMAIN,
            manifest: logic_manifest_e2,
            budget: LOGIC_BUDGET,
            req_ep: LOGIC_CMD_EP,
            reply_ep: LOGIC_REPLY_EP,
            elf_mod_id: logic_elf_mod,
        },
    );

    let (_v2_e2_slot, v2_e2_reply) = logic_load_unit(
        auth,
        Epoch(2),
        logic_cmd_e2,
        logic_reply_e2,
        policy_v2_mod,
    );
    if v2_e2_reply.unit_len == 0 || v2_e2_reply.global_slots != 1 {
        abort_step(93, v2_e2_reply.unit_len as u64);
    }

    let dec_v2 = logic_eval_event(
        logic_cmd_e2,
        logic_reply_e2,
        &LogicPolicyReq {
            event: PolicyEvent {
                kind: EVENT_KIND_FAULT,
                pid: SURVIVOR_PID,
                epoch: Epoch(1),
                group_id: GroupId(1),
                fault_kind: FaultKind::PageFault as u32,
                timestamp: 900,
            },
            fuel: 10_000,
        },
    );
    if dec_v2.vm_status != LogicVmStatus::Ok
        || dec_v2.decision
            != (Decision::Restart {
                pid: SURVIVOR_PID,
                reason: 0x5002,
            })
        || dec_v2.proposals().len() != 1
        || dec_v2.proposals()[0].reason_hint != 0x5002
    {
        abort_step(94, 1);
    }

    // Ping survivor AFTER hot-swap & Logic replacement -> STILL Epoch(1) with `2 -> 3 -> 4`!
    let s3 = echo_ping_pong(surv_send, surv_recv, b"SURV-AFTER", 4);
    let _ = syscall_trace(
        TRACE_M3_STEP3_HOTSWAP_PASSED,
        TraceLevel::Info,
        &[s1 as u64, s2 as u64, s3 as u64, 0x5002],
    );

    // ── M3 STEP 4: Dual-Flavour Ring-3 Rune Execution (Gate 6) ──
    // 4a. `HalosRune(Stackless { root_frame_size: 32, initial_state: 0 })` (`counter.unit`)
    let sl_manifest = unsafe { MANIFEST_SCRATCH.get_mut() };
    let _ = parse_elf_via_berth(
        auth,
        berth_cmd,
        berth_reply,
        RUNE_SL_PID,
        rune_sl_elf_mod,
        sl_manifest,
    );
    if sl_manifest.abi
        != ProgramAbi::HalosRune(RuneMode::Stackless {
            root_frame_size: 32,
            initial_state: 0,
        })
        || validate_manifest(sl_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_5_default()).is_err()
    {
        abort_step(95, 1);
    }

    create_bridged_ep(auth, RUNE_SL_CMD_EP, RUNE_SL_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, RUNE_SL_REPLY_EP, CORE_DOMAIN, RUNE_SL_DOMAIN);
    let (sl_send, sl_recv) = spawn_parsed_elf(
        auth,
        core_epoch,
        &SpawnParams {
            pid: RUNE_SL_PID,
            epoch: Epoch(1),
            domain: RUNE_SL_DOMAIN,
            manifest: sl_manifest,
            budget: ECHO_BUDGET,
            req_ep: RUNE_SL_CMD_EP,
            reply_ep: RUNE_SL_REPLY_EP,
            elf_mod_id: rune_sl_elf_mod,
        },
    );

    let sl_unit_slot = mint_image_cap(auth, RUNE_SL_PID, Epoch(1), counter_unit_mod);
    if let Err(st) = syscall_send(sl_send, RUNE_SL_RUN_TAG, &sl_unit_slot.0.to_le_bytes()) {
        abort_step(96, st as u64);
    }
    let mut sl_rx = [0u8; 32];
    let (sl_tag, sl_len) = match syscall_recv(sl_recv, RecvMode::Blocking, &mut sl_rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(97, st as u64),
    };
    if sl_tag != RUNE_SL_REPLY_TAG || sl_len < 24 {
        abort_step(97, ((sl_tag as u64) << 32) | (sl_len as u64));
    }
    let sl_status = read_u32_le(&sl_rx, 0);
    let sl_final_state = read_u32_le(&sl_rx, 4);
    let sl_suspends = read_u32_le(&sl_rx, 8);
    let sl_frame_size = read_u32_le(&sl_rx, 12);
    let sl_result = read_u64_le(&sl_rx, 16) as i64;
    if sl_status != 0
        || sl_final_state != u32::MAX
        || sl_suspends != 2
        || sl_frame_size != 32
        || sl_result != 39
    {
        abort_step(
            98,
            ((sl_status as u64) << 32) | (sl_result as u64 & 0xFFFF_FFFF),
        );
    }
    let _ = syscall_trace(
        TRACE_M3_STEP4_STACKLESS_OK,
        TraceLevel::Info,
        &[
            sl_final_state as u64,
            sl_suspends as u64,
            sl_frame_size as u64,
            sl_result as u64,
        ],
    );

    // 4b. `HalosRune(Stackful)` (`worker.unit` with real kernel-validated `CapInvoke` at CSpace slot 2)
    let sf_manifest = unsafe { MANIFEST_SCRATCH.get_mut() };
    let _ = parse_elf_via_berth(
        auth,
        berth_cmd,
        berth_reply,
        RUNE_SF_PID,
        rune_sf_elf_mod,
        sf_manifest,
    );
    if sf_manifest.abi != ProgramAbi::HalosRune(RuneMode::Stackful)
        || validate_manifest(sf_manifest, &LOGIC_BUDGET, &CorePolicyBounds::v0_5_default())
            .is_err()
    {
        abort_step(99, 1);
    }

    create_bridged_ep(auth, RUNE_SF_CMD_EP, RUNE_SF_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, RUNE_SF_REPLY_EP, CORE_DOMAIN, RUNE_SF_DOMAIN);
    cmd_create_process(auth, RUNE_SF_PID, Epoch(1), RUNE_SF_DOMAIN);
    // Wire only `RUNE_SF_CMD_EP` at construction (slot 0 = HEAP, slot 1 = CMD_EP)
    // so `mint_image_cap(worker.unit)` lands deterministically at CSpace slot 2 (`WORKER_CAP_SLOT`)!
    cmd_construct_process(
        auth,
        RUNE_SF_PID,
        Epoch(1),
        sf_manifest,
        LOGIC_BUDGET,
        &[RUNE_SF_CMD_EP],
        rune_sf_elf_mod,
    );
    let sf_unit_slot = mint_image_cap(auth, RUNE_SF_PID, Epoch(1), worker_unit_mod);
    if sf_unit_slot.0 != 2 {
        abort_step(100, sf_unit_slot.0 as u64);
    }
    let sf_reply_slot_in_child = mint_ep_cap(auth, RUNE_SF_PID, Epoch(1), RUNE_SF_REPLY_EP, 1);
    cmd_activate_process(auth, RUNE_SF_PID, Epoch(1), RUNE_SF_CMD_EP);

    let sf_send = mint_ep_cap(auth, CORE_PID, core_epoch, RUNE_SF_CMD_EP, 1);
    let sf_recv = mint_ep_cap(auth, CORE_PID, core_epoch, RUNE_SF_REPLY_EP, 2);

    let mut sf_req = [0u8; 8];
    sf_req[0..4].copy_from_slice(&sf_unit_slot.0.to_le_bytes());
    sf_req[4..8].copy_from_slice(&sf_reply_slot_in_child.0.to_le_bytes());
    if let Err(st) = syscall_send(sf_send, RUNE_SF_RUN_TAG, &sf_req) {
        abort_step(101, st as u64);
    }

    let mut sf_rx = [0u8; 32];
    let (sf_tag, sf_len) = match syscall_recv(sf_recv, RecvMode::Blocking, &mut sf_rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(102, st as u64),
    };
    if sf_tag != RUNE_SF_REPLY_TAG || sf_len < 24 {
        abort_step(102, ((sf_tag as u64) << 32) | (sf_len as u64));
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
    let _ = syscall_trace(
        TRACE_M3_STEP4_STACKFUL_OK,
        TraceLevel::Info,
        &[
            sf_cap_status as u64,
            sf_unit_len,
            sf_result as u64,
            sf_unit_slot.0 as u64,
        ],
    );

    // ── M3 STEP 5: Completion (`CORE_M3_ALL_GATES_PASSED = 0x50FF`) ──
    let _ = syscall_trace(
        CORE_M3_ALL_GATES_PASSED,
        TraceLevel::Info,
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
    if let Err(st) = syscall_send(vfs_send, VFS_CMD_TAG, &tx[..len]) {
        abort_step(111, st as u64);
    }
    let mut rx = [0u8; VFS_REPLY_WIRE_SIZE];
    let (tag, rlen) = match syscall_recv(vfs_recv, RecvMode::Blocking, &mut rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(112, st as u64),
    };
    if tag != VFS_REPLY_TAG || rlen != VFS_REPLY_WIRE_SIZE {
        abort_step(113, ((tag as u64) << 32) | (rlen as u64));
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

fn spawn_virtio_blk(auth: CapSlot, epoch: Epoch, manifest: &ManifestBuf, elf_mod_id: u64) {
    cmd_create_process(auth, VIRTIO_BLK_PID, epoch, VIRTIO_BLK_DOMAIN);
    cmd_construct_process(
        auth,
        VIRTIO_BLK_PID,
        epoch,
        manifest,
        LOGIC_BUDGET,
        &[BLK_REQ_EP, BLK_REPLY_EP],
        elf_mod_id,
    );
    // Grant capability-scoped `IoClass::MMIO | IoClass::DMA` (`0x03`) for device_id=0.
    // Slot 0 = HEAP, slot 1 = BLK_REQ_EP, slot 2 = BLK_REPLY_EP -> slot 3 = DeviceIo.
    let io_slot = mint_device_io_cap(auth, VIRTIO_BLK_PID, epoch, 0, 0x03);
    if io_slot.0 != 3 {
        abort_step(116, io_slot.0 as u64);
    }
    cmd_activate_process(auth, VIRTIO_BLK_PID, epoch, BLK_REQ_EP);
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

    // Verify deleted File 3 and uncommitted crash File 99 are absent (`[MF-6]`).
    let f3_rep = try_send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::ReadFile { file_id: 3 });
    let f99_rep = try_send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::ReadFile { file_id: 99 });
    if f3_rep.status == 0 || f99_rep.status == 0 {
        abort_step(125, 4);
    }

    let scrub_rep = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::ScrubAndAudit);
    if &scrub_rep.merkle_root != expected_root || scrub_rep.aux0 == 0 || scrub_rep.aux1 != 2 {
        abort_step(125, 3);
    }

    let _ = syscall_trace(
        TRACE_M4_SCRUB_AND_FILES_OK,
        TraceLevel::Info,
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
}

fn bootstrap_storage_services(
    auth: CapSlot,
    core_epoch: Epoch,
    vblk_elf_mod: u64,
    err_step: u64,
) -> StorageBootstrap {
    let berth_elf_mod = find_module(auth, "berth.elf");
    let berth_manifest_mod = find_module(auth, "berth.manifest");
    let vfs_elf_mod = find_module(auth, "vfs-svc.elf");

    let (berth_cmd, berth_reply, _man_len) =
        bootstrap_berth(auth, core_epoch, berth_elf_mod, berth_manifest_mod);

    let vblk_manifest = unsafe { VBLK_MANIFEST_SAVED.get_mut() };
    let _ = parse_elf_via_berth(
        auth,
        berth_cmd,
        berth_reply,
        VIRTIO_BLK_PID,
        vblk_elf_mod,
        vblk_manifest,
    );
    if validate_manifest(vblk_manifest, &LOGIC_BUDGET, &CorePolicyBounds::v0_5_default()).is_err() {
        abort_step(err_step, 1);
    }

    let vfs_manifest = unsafe { MANIFEST_SCRATCH.get_mut() };
    let _ = parse_elf_via_berth(
        auth,
        berth_cmd,
        berth_reply,
        VFS_SVC_PID,
        vfs_elf_mod,
        vfs_manifest,
    );
    if validate_manifest(vfs_manifest, &LOGIC_BUDGET, &CorePolicyBounds::v0_5_default()).is_err() {
        abort_step(err_step, 2);
    }

    create_bridged_ep(auth, VFS_CMD_EP, VFS_SVC_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, VFS_REPLY_EP, CORE_DOMAIN, VFS_SVC_DOMAIN);
    create_bridged_ep(auth, BLK_REQ_EP, VIRTIO_BLK_DOMAIN, VFS_SVC_DOMAIN);
    create_bridged_ep(auth, BLK_REPLY_EP, VFS_SVC_DOMAIN, VIRTIO_BLK_DOMAIN);

    spawn_virtio_blk(auth, Epoch(1), vblk_manifest, vblk_elf_mod);

    cmd_create_process(auth, VFS_SVC_PID, Epoch(1), VFS_SVC_DOMAIN);
    cmd_construct_process(
        auth,
        VFS_SVC_PID,
        Epoch(1),
        vfs_manifest,
        LOGIC_BUDGET,
        &[VFS_CMD_EP, VFS_REPLY_EP],
        vfs_elf_mod,
    );
    let blk_req_slot = mint_ep_cap(auth, VFS_SVC_PID, Epoch(1), BLK_REQ_EP, 1);
    let blk_reply_slot = mint_ep_cap(auth, VFS_SVC_PID, Epoch(1), BLK_REPLY_EP, 2);
    if blk_req_slot.0 != 3 || blk_reply_slot.0 != 4 {
        abort_step(
            err_step + 1,
            ((blk_req_slot.0 as u64) << 16) | (blk_reply_slot.0 as u64),
        );
    }
    cmd_activate_process(auth, VFS_SVC_PID, Epoch(1), VFS_CMD_EP);

    let vfs_send = mint_ep_cap(auth, CORE_PID, core_epoch, VFS_CMD_EP, 1);
    let vfs_recv = mint_ep_cap(auth, CORE_PID, core_epoch, VFS_REPLY_EP, 2);

    StorageBootstrap {
        berth_cmd,
        berth_reply,
        vfs_send,
        vfs_recv,
    }
}

fn run_m4_storage_gates(auth: CapSlot, vblk_elf_mod: u64) -> ! {
    let core_epoch = Epoch(1);
    let StorageBootstrap {
        vfs_send, vfs_recv, ..
    } = bootstrap_storage_services(auth, core_epoch, vblk_elf_mod, 120);
    let vblk_manifest = unsafe { VBLK_MANIFEST_SAVED.get_mut() };

    let _ = syscall_trace(
        TRACE_M4_SERVICES_READY,
        TraceLevel::Info,
        &[VIRTIO_BLK_PID.0, VFS_SVC_PID.0, 1, 1],
    );

    // 4. Send `InitOrRecover`: Boot 1 formats & flushes WAL; Boot 2 replays WAL & sweeps torn tail!
    let init_reply = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::InitOrRecover);
    let root_words = merkle_words(&init_reply.merkle_root);
    let _ = syscall_trace(TRACE_M4_MERKLE_ROOT, TraceLevel::Info, &root_words);

    if init_reply.boot_mode == VfsBootMode::Formatted as u32 {
        // ── BOOT 1: Cold Disk Format + Flush + Exit Gate #2 Driver Crash & Epoch(2) Recovery ──
        let _ = syscall_trace(
            TRACE_M4_BOOT1_FORMATTED,
            TraceLevel::Info,
            &[init_reply.boot_mode as u64, init_reply.aux0, init_reply.aux1, 0],
        );

        // Trigger deliberate `#UD` crash inside Ring-3 `virtio-blk` (`Epoch(1)`).
        let _ = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::TriggerBlkFault);
        let (fault_kind, _fault_ip) = wait_for_fault_event(auth, VIRTIO_BLK_PID, Epoch(1));
        if fault_kind != FaultKind::IllegalInstruction {
            abort_step(122, fault_kind as u64);
        }

        // Destroy faulted `virtio-blk` Epoch(1), close & recreate block endpoints at Epoch(2).
        cmd_destroy_process(auth, VIRTIO_BLK_PID, Epoch(1));
        close_ep(auth, BLK_REQ_EP);
        close_ep(auth, BLK_REPLY_EP);
        create_bridged_ep(auth, BLK_REQ_EP, VIRTIO_BLK_DOMAIN, VFS_SVC_DOMAIN);
        create_bridged_ep(auth, BLK_REPLY_EP, VFS_SVC_DOMAIN, VIRTIO_BLK_DOMAIN);

        // Restart Ring-3 `virtio-blk` at `Epoch(2)` with fresh `DeviceIo` cap + fresh DMA frames.
        vblk_manifest.epoch = Epoch(2);
        spawn_virtio_blk(auth, Epoch(2), vblk_manifest, vblk_elf_mod);

        // Mint fresh Epoch(2) endpoint caps into live `vfs-svc`, verify stale Epoch(1) rejection,
        // rebind, and reload & verify persisted disk blocks through restarted `virtio-blk` Epoch(2)!
        let new_blk_req = mint_ep_cap(auth, VFS_SVC_PID, Epoch(1), BLK_REQ_EP, 1);
        let new_blk_reply = mint_ep_cap(auth, VFS_SVC_PID, Epoch(1), BLK_REPLY_EP, 2);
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
        let _ = syscall_trace(
            TRACE_M4_GATE2_BLK_CRASH_RECOVERED,
            TraceLevel::Info,
            &[fault_kind as u64, 2, rebind_rep.aux1, reload_rep.aux0],
        );

        verify_m4_files_and_scrub(vfs_send, vfs_recv, &init_reply.merkle_root);

        let _ = syscall_trace(
            CORE_M4_ALL_GATES_PASSED,
            TraceLevel::Info,
            &[1, root_words[0], root_words[1], 2],
        );
    } else if init_reply.boot_mode == VfsBootMode::Recovered as u32 {
        // ── BOOT 2: Cold-Reboot WAL Replay + Torn-Tail Sweep + Exact Merkle Verification ──
        let committed_txs = init_reply.aux0;
        let discarded_uncommitted = init_reply.aux1 >> 32;
        let truncated_tail_bytes = init_reply.aux1 & 0xFFFF_FFFF;
        if committed_txs != 4 || discarded_uncommitted != 1 || truncated_tail_bytes == 0 {
            abort_step(126, (committed_txs << 16) | truncated_tail_bytes);
        }
        let _ = syscall_trace(
            TRACE_M4_BOOT2_RECOVERED,
            TraceLevel::Info,
            &[
                init_reply.boot_mode as u64,
                committed_txs,
                discarded_uncommitted,
                truncated_tail_bytes,
            ],
        );

        verify_m4_files_and_scrub(vfs_send, vfs_recv, &init_reply.merkle_root);

        // Compact WAL cleanly (sweeping torn tail on disk) while preserving exact Merkle root.
        let ckpt_rep = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::Checkpoint);
        if ckpt_rep.merkle_root != init_reply.merkle_root {
            abort_step(127, 1);
        }

        let _ = syscall_trace(
            CORE_M4_ALL_GATES_PASSED,
            TraceLevel::Info,
            &[2, root_words[0], root_words[1], truncated_tail_bytes],
        );
    } else {
        abort_step(128, init_reply.boot_mode as u64);
    }

    loop {
        let _ = syscall_yield();
    }
}

fn run_m5_rehydration_gates(auth: CapSlot, vblk_elf_mod: u64, rune_sl_elf_mod: u64) -> ! {
    let core_epoch = Epoch(1);

    let echo_elf_mod = find_module(auth, "echo-stackless.elf");
    let counter_unit_mod = find_module(auth, "counter.unit");

    // 1. Bootstrap Ring-3 Berth, VirtIO-Blk, and Persistent CoW Merkle VFS.
    let StorageBootstrap {
        berth_cmd,
        berth_reply,
        vfs_send,
        vfs_recv,
    } = bootstrap_storage_services(auth, core_epoch, vblk_elf_mod, 130);

    let init_reply = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::InitOrRecover);
    let _ = syscall_trace(
        TRACE_M5_SERVICES_READY,
        TraceLevel::Info,
        &[
            VIRTIO_BLK_PID.0,
            VFS_SVC_PID.0,
            init_reply.boot_mode as u64,
            init_reply.aux0,
        ],
    );

    // ── M5 Gate 1a: `HalosNative` (`echo-stackless`) Checkpoint-to-VFS & Cross-ASLR Rehydration ──
    let echo_manifest = unsafe { ECHO_MANIFEST_SAVED.get_mut() };
    let _ = parse_elf_via_berth(
        auth,
        berth_cmd,
        berth_reply,
        ECHO_PID,
        echo_elf_mod,
        echo_manifest,
    );
    if echo_manifest.abi
        != (ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        })
        || validate_manifest(echo_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_5_default()).is_err()
    {
        abort_step(132, 1);
    }

    create_bridged_ep(auth, ECHO_REQ_EP, ECHO_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, ECHO_REPLY_EP, CORE_DOMAIN, ECHO_DOMAIN);
    let (echo_send_e1, echo_recv_e1) = spawn_rehydrated_elf(
        auth,
        core_epoch,
        &SpawnParams {
            pid: ECHO_PID,
            epoch: Epoch(1),
            domain: ECHO_DOMAIN,
            manifest: echo_manifest,
            budget: ECHO_BUDGET,
            req_ep: ECHO_REQ_EP,
            reply_ep: ECHO_REPLY_EP,
            elf_mod_id: echo_elf_mod,
        },
        0x4000_0000,
        None,
    );

    // Advance `echo-stackless` counter from 1 -> 2 -> 3.
    let _ = echo_ping_pong(echo_send_e1, echo_recv_e1, b"M5-NATIVE-PING-1", 2);
    let _ = echo_ping_pong(echo_send_e1, echo_recv_e1, b"M5-NATIVE-PING-2", 3);

    // Suspend & capture live 64-byte flat `Frame`.
    cmd_suspend_process(auth, ECHO_PID, Epoch(1));
    let mut native_frame = [0u8; VFS_FILE_BLOCK_SIZE];
    let native_cap_len = match syscall_capture_frame(auth, ECHO_PID, Epoch(1), &mut native_frame) {
        Ok(n) => n,
        Err(st) => abort_step(133, st as u64),
    };
    let native_state_e1 = read_u32_le(&native_frame, 0);
    let native_counter_e1 = read_u64_le(&native_frame, 16);
    let native_heap_e1 = read_u64_le(&native_frame, 24);
    if native_cap_len != 64
        || native_state_e1 != 3
        || native_counter_e1 != 3
        || (native_heap_e1 & !0xFFF) != 0x4000_0000
    {
        abort_step(
            134,
            ((native_cap_len as u64) << 32) | ((native_state_e1 as u64) << 16) | native_counter_e1,
        );
    }
    let _ = syscall_trace(
        TRACE_M5_NATIVE_CAPTURED,
        TraceLevel::Info,
        &[
            native_cap_len as u64,
            native_state_e1 as u64,
            native_counter_e1,
            native_heap_e1,
        ],
    );

    // Persist 64-byte captured frame into Ring-3 `vfs-svc` as `FileId(42)` (backed by VirtIO-Blk WAL + Flush).
    let _ = send_vfs_cmd(
        vfs_send,
        vfs_recv,
        &VfsClientCmd::WriteFile {
            file_id: 42,
            data: native_frame,
        },
    );

    // Destroy `echo-stackless` Epoch(1) and rotate its IPC endpoints cleanly.
    cmd_destroy_process(auth, ECHO_PID, Epoch(1));
    close_ep(auth, ECHO_REQ_EP);
    close_ep(auth, ECHO_REPLY_EP);
    create_bridged_ep(auth, ECHO_REQ_EP, ECHO_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, ECHO_REPLY_EP, CORE_DOMAIN, ECHO_DOMAIN);

    // Read captured frame back from `vfs-svc` (`FileId(42)`) and verify byte-for-byte integrity.
    let vfs_native_read = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::ReadFile { file_id: 42 });
    if vfs_native_read.file_data != native_frame {
        abort_step(135, 1);
    }

    // Rehydrate `echo-stackless` (`Epoch(2)`) at shifted ASLR base `0x4020_0000`!
    echo_manifest.epoch = Epoch(2);
    let (echo_send_e2, echo_recv_e2) = spawn_rehydrated_elf(
        auth,
        core_epoch,
        &SpawnParams {
            pid: ECHO_PID,
            epoch: Epoch(2),
            domain: ECHO_DOMAIN,
            manifest: echo_manifest,
            budget: ECHO_BUDGET,
            req_ep: ECHO_REQ_EP,
            reply_ep: ECHO_REPLY_EP,
            elf_mod_id: echo_elf_mod,
        },
        0x4020_0000,
        Some(&vfs_native_read.file_data),
    );

    // Verify seamless state continuity (`3 -> 4`) across destroy + VFS checkpoint + ASLR shift!
    let c4 = echo_ping_pong(echo_send_e2, echo_recv_e2, b"M5-REHYDRATED-NATIVE", 4);

    // Suspend & capture Epoch(2) frame to verify shifted ASLR `HEAP` (`0x4020_0000`) & `counter == 4`.
    cmd_suspend_process(auth, ECHO_PID, Epoch(2));
    let mut native_frame_e2 = [0u8; VFS_FILE_BLOCK_SIZE];
    let e2_cap_len = match syscall_capture_frame(auth, ECHO_PID, Epoch(2), &mut native_frame_e2) {
        Ok(n) => n,
        Err(st) => abort_step(136, st as u64),
    };
    let native_heap_e2 = read_u64_le(&native_frame_e2, 24);
    let native_counter_e2 = read_u64_le(&native_frame_e2, 16);
    if e2_cap_len != 64
        || native_counter_e2 != 4
        || (native_heap_e2 & !0xFFF) != 0x4020_0000
    {
        abort_step(136, native_heap_e2);
    }
    let _ = syscall_trace(
        TRACE_M5_NATIVE_REHYDRATED_OK,
        TraceLevel::Info,
        &[c4 as u64, native_counter_e2, native_heap_e1, native_heap_e2],
    );

    // ── M5 Gate 1b: `HalosRune(Stackless)` (`rune-stackless`) Cross-ASLR Rehydration ──
    let sl_manifest = unsafe { MANIFEST_SCRATCH.get_mut() };
    let _ = parse_elf_via_berth(
        auth,
        berth_cmd,
        berth_reply,
        RUNE_SL_PID,
        rune_sl_elf_mod,
        sl_manifest,
    );
    if sl_manifest.abi
        != ProgramAbi::HalosRune(RuneMode::Stackless {
            root_frame_size: 32,
            initial_state: 0,
        })
        || validate_manifest(sl_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_5_default()).is_err()
    {
        abort_step(137, 1);
    }

    create_bridged_ep(auth, RUNE_SL_CMD_EP, RUNE_SL_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, RUNE_SL_REPLY_EP, CORE_DOMAIN, RUNE_SL_DOMAIN);
    let (sl_send_e1, sl_recv_e1) = spawn_rehydrated_elf(
        auth,
        core_epoch,
        &SpawnParams {
            pid: RUNE_SL_PID,
            epoch: Epoch(1),
            domain: RUNE_SL_DOMAIN,
            manifest: sl_manifest,
            budget: ECHO_BUDGET,
            req_ep: RUNE_SL_CMD_EP,
            reply_ep: RUNE_SL_REPLY_EP,
            elf_mod_id: rune_sl_elf_mod,
        },
        0x4000_0000,
        None,
    );

    // Step `counter.unit` ONCE: assert `initial_state == 0 -> new_state == 1` (`Pending`).
    let sl_unit_e1 = mint_image_cap(auth, RUNE_SL_PID, Epoch(1), counter_unit_mod);
    if let Err(st) = syscall_send(sl_send_e1, RUNE_STEP_ONCE_TAG, &sl_unit_e1.0.to_le_bytes()) {
        abort_step(138, st as u64);
    }
    let mut sl_rx = [0u8; 32];
    let (s1_tag, s1_len) = match syscall_recv(sl_recv_e1, RecvMode::Blocking, &mut sl_rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(139, st as u64),
    };
    if s1_tag != RUNE_SL_REPLY_TAG || s1_len < 24 {
        abort_step(139, ((s1_tag as u64) << 32) | (s1_len as u64));
    }
    let s1_status = read_u32_le(&sl_rx, 0);
    let s1_init_state = read_u32_le(&sl_rx, 4);
    let s1_new_state = read_u32_le(&sl_rx, 8);
    let s1_suspends = read_u32_le(&sl_rx, 12);
    let s1_result = read_u64_le(&sl_rx, 16) as i64;
    if s1_status != 0
        || s1_init_state != 0
        || s1_new_state != 1
        || s1_suspends != 1
        || s1_result != 0
    {
        abort_step(
            140,
            ((s1_status as u64) << 32)
                | ((s1_init_state as u64) << 16)
                | (s1_new_state as u64),
        );
    }

    // Suspend & capture live 32-byte Rune `#[sentinelproc]` flat `Frame`.
    cmd_suspend_process(auth, RUNE_SL_PID, Epoch(1));
    let mut rune_frame_block = [0u8; VFS_FILE_BLOCK_SIZE];
    let rune_cap_len =
        match syscall_capture_frame(auth, RUNE_SL_PID, Epoch(1), &mut rune_frame_block[..32]) {
            Ok(n) => n,
            Err(st) => abort_step(141, st as u64),
        };
    let rune_state_e1 = read_u32_le(&rune_frame_block, 0);
    let rune_hoisted_counter = read_u64_le(&rune_frame_block, 16) as i64;
    let rune_hoisted_step = read_u64_le(&rune_frame_block, 24) as i64;
    if rune_cap_len != 32
        || rune_state_e1 != 1
        || rune_hoisted_counter != 10
        || rune_hoisted_step != 5
    {
        abort_step(
            142,
            ((rune_cap_len as u64) << 32)
                | ((rune_state_e1 as u64) << 16)
                | (rune_hoisted_counter as u64 & 0xFFFF),
        );
    }
    let _ = syscall_trace(
        TRACE_M5_RUNE_CAPTURED,
        TraceLevel::Info,
        &[
            rune_cap_len as u64,
            rune_state_e1 as u64,
            rune_hoisted_counter as u64,
            rune_hoisted_step as u64,
        ],
    );

    // Persist captured 32-byte Rune frame into Ring-3 `vfs-svc` as `FileId(43)`.
    let _ = send_vfs_cmd(
        vfs_send,
        vfs_recv,
        &VfsClientCmd::WriteFile {
            file_id: 43,
            data: rune_frame_block,
        },
    );

    // Destroy `rune-stackless` Epoch(1) and rotate its IPC endpoints cleanly.
    cmd_destroy_process(auth, RUNE_SL_PID, Epoch(1));
    close_ep(auth, RUNE_SL_CMD_EP);
    close_ep(auth, RUNE_SL_REPLY_EP);
    create_bridged_ep(auth, RUNE_SL_CMD_EP, RUNE_SL_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, RUNE_SL_REPLY_EP, CORE_DOMAIN, RUNE_SL_DOMAIN);

    // Read captured Rune frame back from `vfs-svc` (`FileId(43)`) and verify exact match.
    let vfs_rune_read = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::ReadFile { file_id: 43 });
    if vfs_rune_read.file_data[..32] != rune_frame_block[..32] {
        abort_step(143, 1);
    }

    // Rehydrate `rune-stackless` (`Epoch(2)`) at shifted ASLR base `0x4030_0000`!
    sl_manifest.epoch = Epoch(2);
    let (sl_send_e2, sl_recv_e2) = spawn_rehydrated_elf(
        auth,
        core_epoch,
        &SpawnParams {
            pid: RUNE_SL_PID,
            epoch: Epoch(2),
            domain: RUNE_SL_DOMAIN,
            manifest: sl_manifest,
            budget: ECHO_BUDGET,
            req_ep: RUNE_SL_CMD_EP,
            reply_ep: RUNE_SL_REPLY_EP,
            elf_mod_id: rune_sl_elf_mod,
        },
        0x4030_0000,
        Some(&vfs_rune_read.file_data[..32]),
    );

    let sl_unit_e2 = mint_image_cap(auth, RUNE_SL_PID, Epoch(2), counter_unit_mod);
    if let Err(st) = syscall_send(
        sl_send_e2,
        RUNE_RESUME_TO_DONE_TAG,
        &sl_unit_e2.0.to_le_bytes(),
    ) {
        abort_step(144, st as u64);
    }
    let (s2_tag, s2_len) = match syscall_recv(sl_recv_e2, RecvMode::Blocking, &mut sl_rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(145, st as u64),
    };
    if s2_tag != RUNE_SL_REPLY_TAG || s2_len < 24 {
        abort_step(145, ((s2_tag as u64) << 32) | (s2_len as u64));
    }
    let s2_status = read_u32_le(&sl_rx, 0);
    let s2_init_state = read_u32_le(&sl_rx, 4);
    let s2_final_state = read_u32_le(&sl_rx, 8);
    let s2_rem_suspends = read_u32_le(&sl_rx, 12);
    let s2_result = read_u64_le(&sl_rx, 16) as i64;
    if s2_status != 0
        || s2_init_state != 1
        || s2_final_state != u32::MAX
        || s2_rem_suspends != 1
        || s2_result != 39
    {
        abort_step(
            146,
            ((s2_status as u64) << 32)
                | ((s2_init_state as u64) << 16)
                | (s2_result as u64 & 0xFFFF),
        );
    }
    let _ = syscall_trace(
        TRACE_M5_RUNE_REHYDRATED_OK,
        TraceLevel::Info,
        &[
            s2_init_state as u64,
            s2_final_state as u64,
            s2_rem_suspends as u64,
            s2_result as u64,
        ],
    );

    // Final VFS scrub & Merkle audit after persisting both producer-agnostic checkpoints.
    let scrub_rep = send_vfs_cmd(vfs_send, vfs_recv, &VfsClientCmd::ScrubAndAudit);
    let root_words = merkle_words(&scrub_rep.merkle_root);

    let _ = syscall_trace(
        CORE_M5_ALL_GATES_PASSED,
        TraceLevel::Info,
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
    tx[8..16].copy_from_slice(&TRACE_SVC_PID.0.to_le_bytes());
    if let Err(st) = syscall_send(cmd_ep, TRACE_CMD_LOAD_UNIT, &tx) {
        abort_step(150, st as u64);
    }
    let mut rx = [0u8; 32];
    let (tag, len) = match syscall_recv(reply_ep, RecvMode::Blocking, &mut rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(151, st as u64),
    };
    if tag != TRACE_REPLY_LOAD || len < 16 {
        abort_step(151, ((tag as u64) << 32) | (len as u64));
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
    if let Err(st) = syscall_send(cmd_ep, TRACE_CMD_CONFIGURE, &tx) {
        abort_step(152, st as u64);
    }
    let mut rx = [0u8; 32];
    let (tag, len) = match syscall_recv(reply_ep, RecvMode::Blocking, &mut rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(153, st as u64),
    };
    if tag != TRACE_REPLY_CONFIGURE || len < 32 {
        abort_step(153, ((tag as u64) << 32) | (len as u64));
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
    if let Err(st) = syscall_send(cmd_ep, TRACE_CMD_DRAIN_AND_EVAL, &tx) {
        abort_step(154, st as u64);
    }
    let mut rx = [0u8; 64];
    let (tag, len) = match syscall_recv(reply_ep, RecvMode::Blocking, &mut rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(155, st as u64),
    };
    if tag != TRACE_REPLY_DRAIN || len < 48 {
        abort_step(155, ((tag as u64) << 32) | (len as u64));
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
    if let Err(st) = syscall_send(cmd_ep, TRACE_CMD_PROBE_REVOKED, &revoked_slot.0.to_le_bytes()) {
        abort_step(156, st as u64);
    }
    let mut rx = [0u8; 32];
    let (tag, len) = match syscall_recv(reply_ep, RecvMode::Blocking, &mut rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(157, st as u64),
    };
    if tag != TRACE_REPLY_REVOKED || len < 16 {
        abort_step(157, ((tag as u64) << 32) | (len as u64));
    }
    (read_u32_le(&rx, 0), read_u32_le(&rx, 4))
}

fn run_m7_htrace_gates(auth: CapSlot, trace_svc_elf_mod: u64) -> ! {
    let core_epoch = Epoch(1);

    let berth_elf_mod = find_module(auth, "berth.elf");
    let berth_manifest_mod = find_module(auth, "berth.manifest");
    let echo_elf_mod = find_module(auth, "echo-stackless.elf");
    let trace_v1_mod = find_module(auth, "trace_v1.unit");
    let trace_v2_mod = find_module(auth, "trace_v2.unit");

    // Bootstrap Berth and parse `trace-svc.elf` & `echo-stackless.elf` in Ring 3.
    let (berth_cmd, berth_reply, _man_len) =
        bootstrap_berth(auth, core_epoch, berth_elf_mod, berth_manifest_mod);

    let trace_manifest = unsafe { LOGIC_MANIFEST_SAVED.get_mut() };
    let _ = parse_elf_via_berth(
        auth,
        berth_cmd,
        berth_reply,
        TRACE_SVC_PID,
        trace_svc_elf_mod,
        trace_manifest,
    );
    if validate_manifest(trace_manifest, &LOGIC_BUDGET, &CorePolicyBounds::v0_5_default()).is_err()
    {
        abort_step(160, 1);
    }

    let echo_manifest = unsafe { ECHO_MANIFEST_SAVED.get_mut() };
    let _ = parse_elf_via_berth(
        auth,
        berth_cmd,
        berth_reply,
        ECHO_PID,
        echo_elf_mod,
        echo_manifest,
    );
    if validate_manifest(echo_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_5_default()).is_err() {
        abort_step(160, 2);
    }

    // ── M7 GATE 1: Dynamic Enable & Strict W^X (Zero Runtime `.text` Patching) ──
    create_bridged_ep(auth, TRACE_CMD_EP, TRACE_SVC_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, TRACE_REPLY_EP, CORE_DOMAIN, TRACE_SVC_DOMAIN);
    let (trace_cmd, trace_reply) = spawn_parsed_elf(
        auth,
        core_epoch,
        &SpawnParams {
            pid: TRACE_SVC_PID,
            epoch: Epoch(1),
            domain: TRACE_SVC_DOMAIN,
            manifest: trace_manifest,
            budget: LOGIC_BUDGET,
            req_ep: TRACE_CMD_EP,
            reply_ep: TRACE_REPLY_EP,
            elf_mod_id: trace_svc_elf_mod,
        },
    );

    let trace_cap_slot = match syscall_mint_trace_cap(
        auth,
        TRACE_SVC_PID,
        Epoch(1),
        TraceScope::System,
        TraceClass::ALL,
    ) {
        Ok(slot) => slot,
        Err(st) => abort_step(161, st as u64),
    };
    let v1_unit_slot = mint_image_cap(auth, TRACE_SVC_PID, Epoch(1), trace_v1_mod);

    // Confirm boot default `HTRACE_ENABLED_MASK == 0` via `TRACE_CONFIGURE_QUERY`.
    let (q_st, initial_mask, _q_cpus, _q_cap) =
        trace_svc_configure(trace_cmd, trace_reply, trace_cap_slot, 0, true);
    if q_st != 0 || initial_mask != 0 {
        abort_step(162, ((q_st as u64) << 32) | (initial_mask as u64));
    }

    // Load & BLAKE3-verify `trace_v1.unit` in Ring-3 `trace-svc`.
    let (l1_st, l1_len, l1_ver, l1_hs) =
        trace_svc_load_unit(trace_cmd, trace_reply, v1_unit_slot, 1);
    if l1_st != 0 || l1_len == 0 || l1_ver != 1 || l1_hs != 0 {
        abort_step(163, ((l1_st as u64) << 32) | (l1_len as u64));
    }

    // Dynamically enable SYSCALL | IPC | CAP | LIFECYCLE | USDT (`0x6B`).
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
    let _ = syscall_trace(
        HTRACE_EVENT_GATE1,
        TraceLevel::Info,
        &[
            initial_mask as u64,
            active_mask as u64,
            online_cpus as u64,
            ring_cap as u64,
        ],
    );

    // ── M7 GATE 2: Ring-3 Rune `trace_v1.unit` Profiling + Log2 `quantize` ──
    create_bridged_ep(auth, ECHO_REQ_EP, ECHO_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, ECHO_REPLY_EP, CORE_DOMAIN, ECHO_DOMAIN);
    let (echo_send, echo_recv) = spawn_parsed_elf(
        auth,
        core_epoch,
        &SpawnParams {
            pid: ECHO_PID,
            epoch: Epoch(1),
            domain: ECHO_DOMAIN,
            manifest: echo_manifest,
            budget: ECHO_BUDGET,
            req_ep: ECHO_REQ_EP,
            reply_ep: ECHO_REPLY_EP,
            elf_mod_id: echo_elf_mod,
        },
    );

    // Drive real Ring-3 IPC + syscall + USDT traffic across two drain waves.
    let _ = echo_ping_pong(echo_send, echo_recv, b"HALOS-M7-PING-1", 2);
    let _ = echo_ping_pong(echo_send, echo_recv, b"HALOS-M7-PING-2-LONGER-PAYLOAD!!", 3);
    let _ = syscall_trace(TRACE_M7_WORKLOAD_USDT, TraceLevel::Info, &[24, 1, 0, 0]);
    let _ = syscall_trace(TRACE_M7_WORKLOAD_USDT, TraceLevel::Info, &[192, 2, 0, 0]);
    let w1 = trace_svc_drain(trace_cmd, trace_reply, trace_cap_slot, 4, false);
    if w1.status != 0 {
        abort_step(165, w1.status as u64);
    }

    let _ = echo_ping_pong(echo_send, echo_recv, b"HALOS-M7-PING-3", 4);
    let bulk_tx = unsafe { BULK_TX.get_mut() };
    for (i, b) in bulk_tx.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(37) ^ 0xA5) & 0xFF) as u8;
    }
    let _ = echo_ping_pong(echo_send, echo_recv, bulk_tx, 5);
    let _ = syscall_trace(TRACE_M7_WORKLOAD_USDT, TraceLevel::Info, &[1024, 3, 0, 0]);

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
    let v2_unit_slot = mint_image_cap(auth, TRACE_SVC_PID, Epoch(1), trace_v2_mod);
    let (l2_st, l2_len, l2_ver, l2_hs) =
        trace_svc_load_unit(trace_cmd, trace_reply, v2_unit_slot, 2);
    if l2_st != 0 || l2_len == 0 || l2_ver != 2 || l2_hs != 1 {
        abort_step(167, ((l2_st as u64) << 32) | (l2_hs as u64));
    }

    // Mint Process-scoped TraceCap into `echo-stackless` (emits `CAP_MINT` probe!)
    // Deliberately include `TraceClass::ALL` to prove Ring 0 rejects `TRACE_CONFIGURE`
    // strictly on `grant.scope != TraceScope::System`.
    let echo_trace_slot = match syscall_mint_trace_cap(
        auth,
        ECHO_PID,
        Epoch(1),
        TraceScope::Process(ECHO_PID),
        TraceClass::ALL,
    ) {
        Ok(slot) => slot,
        Err(st) => abort_step(168, st as u64),
    };

    // Drive fresh IPC + LIFECYCLE probes under `trace_v2.unit`.
    let _ = echo_ping_pong(echo_send, echo_recv, b"HALOS-M7-V2-IPC-1", 6);
    let _ = echo_ping_pong(echo_send, echo_recv, b"HALOS-M7-V2-IPC-2-AUDIT-BYTES", 7);
    cmd_create_process(auth, WORKER_A_PID, Epoch(1), GROUP2_DOMAIN);
    cmd_destroy_process(auth, WORKER_A_PID, Epoch(1));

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
    // Emit concurrent foreign-PID (`pid=1`) probes right before `echo-stackless` drains.
    let _ = syscall_trace(TRACE_M7_WORKLOAD_USDT, TraceLevel::Info, &[0xBEEF, 99, 0, 0]);
    let mut scope_req = [0u8; 12];
    scope_req[0..4].copy_from_slice(&echo_trace_slot.0.to_le_bytes());
    scope_req[4..12].copy_from_slice(&ECHO_PID.0.to_le_bytes());
    if let Err(st) = syscall_send(echo_send, ECHO_SCOPE_PROOF_TAG, &scope_req) {
        abort_step(170, st as u64);
    }
    let mut scope_rx = [0u8; 32];
    let (sp_tag, sp_len) = match syscall_recv(echo_recv, RecvMode::Blocking, &mut scope_rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(171, st as u64),
    };
    if sp_tag != ECHO_SCOPE_PROOF_REPLY_TAG || sp_len < 20 {
        abort_step(171, ((sp_tag as u64) << 32) | (sp_len as u64));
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
    let _ = syscall_trace(
        HTRACE_EVENT_SCOPE_PROOF,
        TraceLevel::Info,
        &[
            ECHO_PID.0,
            sp_own_events as u64,
            sp_foreign_leaks as u64,
            1,
        ],
    );

    // ── M7 GATE 4: Instant `RebindCapabilities` Revocation & Zero-Leak Teardown ──
    // Atomically wipe `trace-svc`'s CSpace (revoking `trace_cap_slot` and purging
    // its kernel consumer cursors), then re-mint only slot 0 (`trace_v2_mod`) and
    // its control IPC endpoints (slots 1 & 2) so it can report the exact fail-closed errors.
    cmd_rebind_empty_caps(auth, TRACE_SVC_PID, Epoch(1));
    let _re_v2_slot = mint_image_cap(auth, TRACE_SVC_PID, Epoch(1), trace_v2_mod);
    let re_cmd_slot = mint_ep_cap(auth, TRACE_SVC_PID, Epoch(1), TRACE_CMD_EP, 3);
    let re_reply_slot = mint_ep_cap(auth, TRACE_SVC_PID, Epoch(1), TRACE_REPLY_EP, 3);
    if re_cmd_slot != CapSlot(1) || re_reply_slot != CapSlot(2) || trace_cap_slot.0 <= 2 {
        abort_step(
            173,
            ((re_cmd_slot.0 as u64) << 16)
                | ((re_reply_slot.0 as u64) << 8)
                | (trace_cap_slot.0 as u64),
        );
    }

    let (rev_drain_st, rev_cfg_st) =
        trace_svc_probe_revoked(trace_cmd, trace_reply, trace_cap_slot);
    let valid_revoked = |st: u32| {
        st == SyscallStatus::InvalidCapability as u32 || st == SyscallStatus::StaleEpoch as u32
    };
    if !valid_revoked(rev_drain_st) || !valid_revoked(rev_cfg_st) {
        abort_step(174, ((rev_drain_st as u64) << 32) | (rev_cfg_st as u64));
    }

    // Cleanly reset global `HTRACE_ENABLED_MASK = 0` via a temporary Core TraceCap.
    let core_trace_slot = match syscall_mint_trace_cap(
        auth,
        CORE_PID,
        core_epoch,
        TraceScope::System,
        TraceClass::CONFIGURE,
    ) {
        Ok(slot) => slot,
        Err(st) => abort_step(175, st as u64),
    };
    if let Err(st) = syscall_trace_configure(core_trace_slot, 0, None) {
        abort_step(176, st as u64);
    }
    let final_mask = match syscall_trace_configure(
        core_trace_slot,
        cap_invoke::TRACE_CONFIGURE_QUERY,
        None,
    ) {
        Ok(m) => m,
        Err(st) => abort_step(177, st as u64),
    };
    if final_mask != 0 {
        abort_step(178, final_mask as u64);
    }

    let _ = syscall_trace(
        HTRACE_EVENT_REVOCATION,
        TraceLevel::Info,
        &[
            TRACE_SVC_PID.0,
            rev_drain_st as u64,
            rev_cfg_st as u64,
            final_mask as u64,
        ],
    );

    let _ = syscall_trace(
        CORE_M7_ALL_GATES_PASSED,
        TraceLevel::Info,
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
    let Some(_core_entry_ep) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        abort_step(2, 0);
    };
    let Some(core_auth_slot) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 1) else {
        abort_step(3, 0);
    };

    let snap_buf = unsafe { SNAP_BUF.get_mut() };
    let count = match syscall_query_process_table(core_auth_slot, snap_buf) {
        Ok(n) => n,
        Err(st) => abort_step(4, st as u64),
    };

    let mut my_epoch = 0u64;
    for i in 0..count {
        let s = decode_snapshot(snap_buf, i);
        if s.pid == CORE_PID {
            my_epoch = s.epoch.0;
        }
    }

    let _ = syscall_trace(
        TRACE_CORE_START,
        TraceLevel::Info,
        &[my_epoch, count as u64, core_auth_slot.0 as u64, 0],
    );

    if count <= 1 {
        if let Some(trace_svc_elf_mod) = try_find_module(core_auth_slot, "trace-svc.elf") {
            run_m7_htrace_gates(core_auth_slot, trace_svc_elf_mod)
        } else if let Some(vblk_elf_mod) = try_find_module(core_auth_slot, "virtio-blk.elf") {
            if let Some(rune_sl_elf_mod) = try_find_module(core_auth_slot, "rune-stackless.elf") {
                run_m5_rehydration_gates(core_auth_slot, vblk_elf_mod, rune_sl_elf_mod)
            } else {
                run_m4_storage_gates(core_auth_slot, vblk_elf_mod)
            }
        } else if let Some(logic_elf_mod) = try_find_module(core_auth_slot, "sentinel-logic.elf") {
            run_m3_supervision_gates(core_auth_slot, logic_elf_mod)
        } else {
            run_fresh_boot_gates(core_auth_slot)
        }
    } else {
        run_recovery_boot_gate(core_auth_slot, my_epoch, snap_buf, count)
    }
}
