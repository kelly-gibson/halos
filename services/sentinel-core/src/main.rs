//! Ring-3 HALOS **Sentinel-Core** supervisory service (`SENTINEL-SPEC v0.5.0`).
//!
//! Runs in Ring 3 inside its own isolated `CR3` and `DomainId(1)` with **ZERO
//! ELF parsing** (does not link `halos-berth`). Drives the entire Milestone M2
//! 4-gate live verification strictly via hardware `SYSCALL`s:
//! - **Gate 1**: Spawns Ring-3 `berth` from pre-baked `berth.manifest`, delegates
//!   live ELF64 parsing of `echo-stackless.elf` to Ring-3 `berth`, independently
//!   validates the returned `ManifestBuf` via `halos-sentinel-core`, constructs &
//!   activates Ring-3 `echo-stackless`, and verifies cross-CR3 Tier-A + Tier-B IPC.
//! - **Gate 2**: Triggers a real Ring-3 `#PF` in `echo-stackless`, observes
//!   `KernelEvent::Fault`, tears down `Epoch(1)`, rotates endpoints to `Epoch(2)`,
//!   proves stale `Epoch(1)` endpoint cap returns `SyscallStatus::StaleEpoch`, and
//!   restarts `echo-stackless` at `Epoch(2)`.
//! - **Gate 3**: Feeds a hostile ELF64 (`bad-hostile.elf`) to Ring-3 `berth`
//!   (`BerthEvent::ParseFailed`), then triggers a `#UD` crash in `berth`, observes
//!   `FaultKind::IllegalInstruction`, restarts `berth` at `Epoch(2)`, and proves
//!   restarted `berth` parses `echo-stackless.elf` cleanly.
//! - **Gate 4**: Triggers a deliberate Ring-3 `#UD` self-fault in `sentinel-core`
//!   while `berth` and `echo-stackless` remain live; upon BLAKE3-verified kernel
//!   recovery at `Epoch(2)`, reconciles the live process table via
//!   `OpSelector::QueryProcessTable` and completes a post-recovery ping-pong with
//!   the untouched live `echo-stackless` (`Epoch(2)`, continuous counter).

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

use halos_abi::privileged::{
    ActivateProcess, BERTH_PARSE_REQ_WIRE_SIZE, BerthEvent, BerthParseReq, CreateProcess,
    DecodedBerthEvent, DestroyProcess, MAX_INSTALL_CAPS, MAX_INSTALL_ENDPOINTS, ManifestBuf,
    ProgramAbi,
};
use halos_abi::syscall::{PROCESS_SNAPSHOT_WIRE_SIZE, ProcessSnapshotRecord, cap_invoke};
use halos_abi::{
    CapSlot, Capability, EndpointId, Epoch, FaultKind, HandleKind, KernelEvent, OpSelector,
    ProcessId, RecvMode, ResourceBudget, SyscallStatus, TraceLevel, WireCodec, WireWriter,
};
use halos_rt::{
    SingleThreadStatic, find_handle_nth, parse_stackful_auxv, syscall_cap_invoke,
    syscall_cap_invoke5, syscall_privileged, syscall_query_process_table, syscall_recv,
    syscall_send, syscall_trace, syscall_yield,
};
use halos_sentinel_core::{CorePolicyBounds, validate_manifest};

halos_rt::halos_note_stackful!();
halos_rt::halos_entry_stackful!(sentinel_core_main);

const CORE_PID: ProcessId = ProcessId(1);
const BERTH_PID: ProcessId = ProcessId(2);
const ECHO_PID: ProcessId = ProcessId(3);

const CORE_DOMAIN: u64 = 1;
const BERTH_DOMAIN: u64 = 2;
const ECHO_DOMAIN: u64 = 3;

const BERTH_CMD_EP: EndpointId = EndpointId(20);
const BERTH_REPLY_EP: EndpointId = EndpointId(21);
const ECHO_REQ_EP: EndpointId = EndpointId(30);
const ECHO_REPLY_EP: EndpointId = EndpointId(31);

const BERTH_PARSE_REQ_TAG: u32 = 0xB001;
const BERTH_PARSE_REPLY_TAG: u32 = 0xB002;
const ECHO_PING_TAG: u32 = 0xE001;
const ECHO_PONG_TAG: u32 = 0xE002;
const ECHO_FAULT_TAG: u32 = 0xE0FF;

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
const CORE_M2_ALL_GATES_PASSED: u32 = 0x10FF;
const TRACE_CORE_ABORT: u32 = 0x1FFF;

const BERTH_BUDGET: ResourceBudget = ResourceBudget {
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

// Static `.bss` buffers avoiding large Ring-3 stack allocations.
static SNAP_BUF: SingleThreadStatic<[u8; 64 * PROCESS_SNAPSHOT_WIRE_SIZE]> =
    SingleThreadStatic::new([0u8; 64 * PROCESS_SNAPSHOT_WIRE_SIZE]);
static WIRE_TX: SingleThreadStatic<[u8; 8192]> = SingleThreadStatic::new([0u8; 8192]);
static WIRE_RX: SingleThreadStatic<[u8; 8192]> = SingleThreadStatic::new([0u8; 8192]);
static BERTH_MANIFEST_WIRE: SingleThreadStatic<[u8; 4096]> = SingleThreadStatic::new([0u8; 4096]);
static MANIFEST_SCRATCH: SingleThreadStatic<ManifestBuf> = SingleThreadStatic::new(EMPTY_MANIFEST);
static ECHO_MANIFEST_SAVED: SingleThreadStatic<ManifestBuf> =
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

fn find_module(auth: CapSlot, name: &str) -> u64 {
    match syscall_cap_invoke(
        auth,
        cap_invoke::FIND_BOOT_MODULE,
        name.as_ptr() as usize as u64,
        name.len() as u64,
        0,
    ) {
        Ok(id) => id,
        Err(st) => abort_step(10, st as u64),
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

fn wait_for_fault_event(auth: CapSlot, expected_pid: ProcessId, expected_epoch: Epoch) -> (FaultKind, u64) {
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

    cmd_create_process(auth, BERTH_PID, berth_epoch, BERTH_DOMAIN);
    cmd_construct_process(
        auth,
        BERTH_PID,
        berth_epoch,
        manifest,
        BERTH_BUDGET,
        &[BERTH_CMD_EP, BERTH_REPLY_EP],
        berth_elf_mod,
    );
    cmd_activate_process(auth, BERTH_PID, berth_epoch, BERTH_CMD_EP);

    let cmd_send = mint_ep_cap(auth, CORE_PID, core_epoch, BERTH_CMD_EP, 1);
    let reply_recv = mint_ep_cap(auth, CORE_PID, core_epoch, BERTH_REPLY_EP, 2);
    (cmd_send, reply_recv)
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

    // Discover BLAKE3-verified boot module IDs by name (zero hardcoded indices).
    let berth_elf_mod = find_module(auth, "berth.elf");
    let berth_manifest_mod = find_module(auth, "berth.manifest");
    let echo_elf_mod = find_module(auth, "echo-stackless.elf");
    let hostile_elf_mod = find_module(auth, "bad-hostile.elf");

    // Read pre-baked `berth.manifest` wire bytes via `CAP_IMAGE_READ` (ZERO ELF parsing in Core!).
    let berth_man_slot = mint_image_cap(auth, CORE_PID, core_epoch, berth_manifest_mod);
    let man_len = match syscall_cap_invoke(berth_man_slot, cap_invoke::IMAGE_READ_LEN, 0, 0, 0) {
        Ok(n) if (n as usize) <= 4096 => n as usize,
        _ => abort_step(30, 1),
    };
    let man_wire = &mut unsafe { BERTH_MANIFEST_WIRE.get_mut() }[..man_len];
    match syscall_cap_invoke(
        berth_man_slot,
        cap_invoke::IMAGE_READ_SLICE,
        0,
        man_wire.as_mut_ptr() as usize as u64,
        man_len as u64,
    ) {
        Ok(n) if n as usize == man_len => {}
        _ => abort_step(30, 2),
    }

    // Create explicitly cross-domain bridged IPC endpoints (Domain 1 <-> 2, Domain 1 <-> 3).
    create_bridged_ep(auth, BERTH_CMD_EP, BERTH_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, BERTH_REPLY_EP, CORE_DOMAIN, BERTH_DOMAIN);
    create_bridged_ep(auth, ECHO_REQ_EP, ECHO_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, ECHO_REPLY_EP, CORE_DOMAIN, ECHO_DOMAIN);

    // ── GATE 1: 3-Actor Ring-3 Walkthrough (Core -> Berth -> Echo-Stackless) ──
    let (berth_cmd_e1, berth_reply_e1) =
        spawn_berth_from_prebaked(auth, core_epoch, Epoch(1), berth_elf_mod, man_wire);
    let _ = syscall_trace(
        TRACE_GATE1_BERTH_SPAWNED,
        TraceLevel::Info,
        &[BERTH_PID.0, 1, berth_cmd_e1.0 as u64, berth_reply_e1.0 as u64],
    );

    // Delegate live ELF64 parsing of `echo-stackless.elf` to unprivileged Ring-3 Berth!
    let berth_echo_img_slot = mint_image_cap(auth, BERTH_PID, Epoch(1), echo_elf_mod);
    cmd_create_process(auth, ECHO_PID, Epoch(1), ECHO_DOMAIN);
    send_berth_parse_req(berth_cmd_e1, ECHO_PID, Epoch(1), berth_echo_img_slot, 0);

    let rx = unsafe { WIRE_RX.get_mut() };
    let (reply_tag, reply_len) = match syscall_recv(berth_reply_e1, RecvMode::Blocking, rx) {
        Ok(pair) => pair,
        Err(st) => abort_step(31, st as u64),
    };
    if reply_tag != BERTH_PARSE_REPLY_TAG {
        abort_step(31, reply_tag as u64);
    }

    let echo_manifest = unsafe { ECHO_MANIFEST_SAVED.get_mut() };
    match BerthEvent::decode_exact_into(&rx[..reply_len], echo_manifest) {
        Ok(DecodedBerthEvent::ImageParsed { pid, epoch })
            if pid == ECHO_PID && epoch == Epoch(1) => {}
        _ => abort_step(32, 1),
    }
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

    // Core independently validates Berth's emitted manifest before constructing Echo!
    if validate_manifest(echo_manifest, &ECHO_BUDGET, &CorePolicyBounds::v0_5_default()).is_err() {
        abort_step(33, 1);
    }
    cmd_construct_process(
        auth,
        ECHO_PID,
        Epoch(1),
        echo_manifest,
        ECHO_BUDGET,
        &[ECHO_REQ_EP, ECHO_REPLY_EP],
        echo_elf_mod,
    );
    cmd_activate_process(auth, ECHO_PID, Epoch(1), ECHO_REQ_EP);

    let echo_send_e1 = mint_ep_cap(auth, CORE_PID, core_epoch, ECHO_REQ_EP, 1);
    let echo_recv_e1 = mint_ep_cap(auth, CORE_PID, core_epoch, ECHO_REPLY_EP, 2);

    // Tier-A cross-CR3 ping-pong (`counter == 2`, zero artificial yield barrier!).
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

    // Prove stale Epoch(1) endpoint capability is rejected with `SyscallStatus::StaleEpoch`!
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

    // Reconstruct & activate `echo-stackless` at Epoch(2).
    echo_manifest.epoch = Epoch(2);
    cmd_create_process(auth, ECHO_PID, Epoch(2), ECHO_DOMAIN);
    cmd_construct_process(
        auth,
        ECHO_PID,
        Epoch(2),
        echo_manifest,
        ECHO_BUDGET,
        &[ECHO_REQ_EP, ECHO_REPLY_EP],
        echo_elf_mod,
    );
    cmd_activate_process(auth, ECHO_PID, Epoch(2), ECHO_REQ_EP);

    let echo_send_e2 = mint_ep_cap(auth, CORE_PID, core_epoch, ECHO_REQ_EP, 1);
    let echo_recv_e2 = mint_ep_cap(auth, CORE_PID, core_epoch, ECHO_REPLY_EP, 2);

    let c_e2 = echo_ping_pong(echo_send_e2, echo_recv_e2, b"HALOS-M2-PING-E2", 2);
    let _ = syscall_trace(TRACE_GATE2_PASSED, TraceLevel::Info, &[2, c_e2 as u64, 0, 0]);

    // ── GATE 3: Berth Compromise Containment (Hostile ELF + `#UD` Crash & Restart) ──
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

    // Trigger deliberate `#UD` crash in Ring-3 Berth!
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

    // Tear down crashed Berth, rotate its endpoints, and restart Berth at Epoch(2).
    cmd_destroy_process(auth, BERTH_PID, Epoch(1));
    close_ep(auth, BERTH_CMD_EP);
    close_ep(auth, BERTH_REPLY_EP);
    create_bridged_ep(auth, BERTH_CMD_EP, BERTH_DOMAIN, CORE_DOMAIN);
    create_bridged_ep(auth, BERTH_REPLY_EP, CORE_DOMAIN, BERTH_DOMAIN);

    let (berth_cmd_e2, berth_reply_e2) =
        spawn_berth_from_prebaked(auth, core_epoch, Epoch(2), berth_elf_mod, man_wire);

    // Prove restarted Berth (`Epoch(2)`) parses `echo-stackless.elf` cleanly again!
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
        abort_step(60, (my_epoch << 16) | (found_echo_epoch << 8) | found_berth_epoch);
    }

    let _ = syscall_trace(
        TRACE_GATE4_RECONCILED,
        TraceLevel::Info,
        &[my_epoch, snap_count as u64, found_echo_epoch, found_berth_epoch],
    );

    // Mint fresh endpoint capabilities into recovered Core's CSpace and communicate
    // directly with the UNTOUCHED live `echo-stackless` (`Epoch(2)`) -> counter MUST be 3!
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
        run_fresh_boot_gates(core_auth_slot)
    } else {
        run_recovery_boot_gate(core_auth_slot, my_epoch, snap_buf, count)
    }
}
