//! Unprivileged Ring-3 HALOS **Qualification Gate Runner** (`apps/qual-runner`,
//! `DomainId(15)`, `BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §4.1`, `ARCH-QA-LOG QA-022, QA-025`).
//!
//! Exercises ALL unified v0.6.0 live qualification suites concurrently on 4-core SMP
//! against the ONE unified multi-service OS image (`deploy/topologies/qual.toml`):
//! 1. HTrace probe v1 initialization (`trace-svc`, dynamic PID lookup — ZERO hardcoded PIDs).
//! 2. Native stackless (`echo-stackless`), Rune stackless (`rune-stackless` / `counter.unit`),
//!    and Rune stackful (`rune-stackful` / `stackful_worker.unit`) execution + cross-ASLR
//!    `QuiescentAwait`-only `CaptureFrame` / `RehydrateFrame` state continuity.
//! 3. Persistent CoW Merkle VFS (`vfs-svc` over `virtio-blk`, 2-boot cold-reboot persistence)
//!    + driver crash-isolation (`#[cfg(feature = "fault-injection")]` `TriggerBlkFault` ->
//!      autonomous `DependsOn` endpoint rotation + `SyscallStatus::StaleEpoch` + rebind).
//! 4. OTP supervision (`one_for_all` Group 2, `rest_for_one` Group 3), live policy hot-swap
//!    (`policy_v2.unit`), and adversarial simultaneous worker-fault + `CoreRecovery`
//!    (`#[cfg(feature = "fault-injection")]` `CORE_FAULT_TRIGGER_TAG = 0xC0FF`), verifying
//!    `recovery_count >= 1`, `0` lost worker faults, bank restoration, and `sentinel-logic` rebind.
//! 5. HTrace live probe hot-swap (`v1 -> v2`), process-scoped confinement on `echo-stackless`,
//!    and `TraceSession` revocation (`final_mask == 0`).
//! 6. Authorized `CapInvoke::SYSTEM_SHUTDOWN (0x30)` (`ExpectedCapKind::SystemShutdown = 10`).

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

#[cfg(feature = "fault-injection")]
use halos_abi::{
    CORE_CTRL_HOTSWAP_POLICY_TAG, CORE_FAULT_TRIGGER_TAG, ECHO_FAULT_TAG, LifecycleState,
};
use halos_abi::{
    CORE_CTRL_LOOKUP_SVC_TAG, CORE_CTRL_REBIND_TRACE_SESSION_TAG, CORE_CTRL_REHYDRATE_SVC_TAG,
    CORE_CTRL_REPLY_TAG, CORE_CTRL_STATUS_TAG, CapSlot, RecvMode, SyscallStatus, TraceLevel,
    TraceRecord, VFS_CMD_TAG, VFS_FILE_BLOCK_SIZE, VFS_REPLY_TAG, VFS_REPLY_WIRE_SIZE, VfsBootMode,
    VfsClientCmd, VfsReply, WireCodec,
};
use halos_rt::{
    ClaimOnceStatic, EndpointRecvRole, EndpointSendRole, SystemShutdownRole, TYPED_SLOT_HEAP,
    TypedSlot, parse_stackful_auxv, syscall_endpoint_wait, syscall_recv, syscall_send,
    syscall_system_shutdown, syscall_trace,
};

// Declarative `.note.halos` v2 `CSpaceLayout` (`0x4841_0003`) matching `deploy/topologies/qual.toml`.
const SLOT_CTRL_REPLY: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
const SLOT_SHUTDOWN: TypedSlot<SystemShutdownRole> = TypedSlot::new(CapSlot(2));
const SLOT_ECHO_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(3));
const SLOT_ECHO_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(4));
const SLOT_RUNE_SL_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(5));
const SLOT_RUNE_SL_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(6));
const SLOT_RUNE_SF_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(7));
const SLOT_RUNE_SF_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(8));
const SLOT_VFS_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(9));
const SLOT_VFS_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(10));
const SLOT_TRACE_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(11));
const SLOT_TRACE_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(12));
const SLOT_CORE_CTRL_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(13));
const SLOT_G2A_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(14));
const SLOT_G2A_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(15));
const SLOT_G2B_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(16));
const SLOT_G2B_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(17));
const SLOT_G3A_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(18));
const SLOT_G3A_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(19));
const SLOT_G3B_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(20));
const SLOT_G3B_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(21));

halos_rt::halos_note_stackful!(16);
halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_CTRL_REPLY.default_spec(),
    SLOT_SHUTDOWN.default_spec(),
    SLOT_ECHO_SEND.default_spec(),
    SLOT_ECHO_RECV.default_spec(),
    SLOT_RUNE_SL_SEND.default_spec(),
    SLOT_RUNE_SL_RECV.default_spec(),
    SLOT_RUNE_SF_SEND.default_spec(),
    SLOT_RUNE_SF_RECV.default_spec(),
    SLOT_VFS_SEND.default_spec(),
    SLOT_VFS_RECV.default_spec(),
    SLOT_TRACE_SEND.default_spec(),
    SLOT_TRACE_RECV.default_spec(),
    SLOT_CORE_CTRL_SEND.default_spec(),
    SLOT_G2A_SEND.default_spec(),
    SLOT_G2A_RECV.default_spec(),
    SLOT_G2B_SEND.default_spec(),
    SLOT_G2B_RECV.default_spec(),
    SLOT_G3A_SEND.default_spec(),
    SLOT_G3A_RECV.default_spec(),
    SLOT_G3B_SEND.default_spec(),
    SLOT_G3B_RECV.default_spec(),
]);
halos_rt::halos_entry_stackful!(qual_runner_main);

// Declared manifest `entry_endpoint` identifiers (from `deploy/topologies/qual.toml`;
// used strictly as service lookup keys — ZERO hardcoded PIDs!).
const EP_ECHO_STACKLESS: u64 = 30;
#[cfg(feature = "fault-injection")]
const EP_WORKER_G2_A: u64 = 50;
#[cfg(feature = "fault-injection")]
const EP_WORKER_G2_B: u64 = 52;
#[cfg(feature = "fault-injection")]
const EP_WORKER_G3_A: u64 = 54;
#[cfg(feature = "fault-injection")]
const EP_WORKER_G3_B: u64 = 56;
const EP_RUNE_STACKLESS: u64 = 60;
#[cfg(feature = "fault-injection")]
const EP_VIRTIO_BLK: u64 = 72;
const EP_TRACE_SVC: u64 = 80;

// Service IPC tags matching the live Ring-3 services.
const ECHO_PING_TAG: u32 = 0xE001;
const ECHO_PONG_TAG: u32 = 0xE002;
const ECHO_SCOPE_PROOF_TAG: u32 = 0xE007;
const ECHO_SCOPE_PROOF_REPLY_TAG: u32 = 0xE008;

const RUNE_SL_CMD_ADD: u32 = 1;
const RUNE_SL_REPLY_TAG: u32 = 0xC002;
const RUNE_SF_RUN_TAG: u32 = 0xC011;
const RUNE_SF_REPLY_TAG: u32 = 0xC012;

const TRACE_CMD_LOAD_UNIT: u32 = 0x7A01;
const TRACE_CMD_CONFIGURE: u32 = 0x7A02;
const TRACE_CMD_DRAIN_AND_EVAL: u32 = 0x7A03;
const TRACE_CMD_PROBE_REVOKED: u32 = 0x7A04;
const TRACE_REPLY_LOAD: u32 = 0x7A11;
const TRACE_REPLY_CONFIGURE: u32 = 0x7A12;
const TRACE_REPLY_DRAIN: u32 = 0x7A13;
const TRACE_REPLY_REVOKED: u32 = 0x7A14;

// Structured qualification & HTrace audit trace IDs.
const TRACE_M4_MERKLE_ROOT: u32 = 0x6010;
const TRACE_M4_BOOT1_FORMATTED: u32 = 0x6011;
#[cfg(feature = "fault-injection")]
const TRACE_M4_GATE2_BLK_CRASH_RECOVERED: u32 = 0x6020;
const TRACE_M4_BOOT2_RECOVERED: u32 = 0x6030;
#[cfg(feature = "fault-injection")]
const TRACE_QUAL_OTP_AND_CORE_RECOVERY_OK: u32 = 0x6040;
const TRACE_QUAL_ACTORS_REHYDRATION_OK: u32 = 0x6050;
const TRACE_QUAL_ALL_PASSED: u32 = 0x60FF;
const TRACE_QUAL_FAILED: u32 = 0x60EE;

const HTRACE_EVENT_INIT: u32 = 0x8100;
const HTRACE_EVENT_SCOPE_PROOF: u32 = 0x8104;
const HTRACE_EVENT_REVOCATION: u32 = 0x8105;

const HTRACE_ALL_PROVIDERS_MASK: u32 = 0x7F;

static RX_BUF: ClaimOnceStatic<[u8; 512]> = ClaimOnceStatic::new([0u8; 512]);
static TX_BUF: ClaimOnceStatic<[u8; 512]> = ClaimOnceStatic::new([0u8; 512]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = syscall_system_shutdown(SLOT_SHUTDOWN, 0xFFFF);
    unsafe { asm!("ud2", options(noreturn)) }
}

fn fail(code: u32, detail0: u64, detail1: u64) -> ! {
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_QUAL_FAILED,
        TraceLevel::Error,
        0,
        &[code as u64, detail0, detail1, 0],
    ));
    let _ = syscall_system_shutdown(SLOT_SHUTDOWN, code.max(1));
    unsafe { asm!("ud2", options(noreturn)) }
}

#[inline]
fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u64(buf: &[u8], off: usize) -> u64 {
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

#[inline]
fn read_i64(buf: &[u8], off: usize) -> i64 {
    i64::from_le_bytes([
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

fn wait_recv(slot: TypedSlot<EndpointRecvRole>, buf: &mut [u8]) -> (u32, usize) {
    let mask = slot.slot_bit();
    loop {
        match syscall_recv(slot.slot(), RecvMode::NonBlocking, buf) {
            Ok(meta) => return (meta.tag, meta.len as usize),
            Err(SyscallStatus::WouldBlock) => {
                let _ = syscall_endpoint_wait(mask, u64::MAX);
            }
            Err(st) => fail(10, slot.raw() as u64, st as u64),
        }
    }
}

#[cfg(feature = "fault-injection")]
fn sleep_briefly() {
    let _ = syscall_endpoint_wait(SLOT_CTRL_REPLY.slot_bit(), 1_000_000);
}

#[derive(Copy, Clone)]
struct CoreStatus {
    recovery_count: u32,
    active_bank: u32,
    committed_seq: u64,
    core_epoch: u64,
    running_count: u32,
    last_sentinel_fault_seq: u32,
    total_services: u32,
}

#[derive(Copy, Clone)]
struct SvcInfo {
    state: u32,
    pid: u64,
    epoch: u64,
    domain: u64,
}

fn query_core_status(rx: &mut [u8]) -> CoreStatus {
    if let Err(st) = syscall_send(SLOT_CORE_CTRL_SEND.slot(), CORE_CTRL_STATUS_TAG, &[], None, 0) {
        fail(11, st as u64, 0);
    }
    let (tag, len) = wait_recv(SLOT_CTRL_REPLY, rx);
    if tag != CORE_CTRL_REPLY_TAG || len < 48 || read_u32(rx, 0) != 0 {
        fail(12, tag as u64, len as u64);
    }
    CoreStatus {
        recovery_count: read_u32(rx, 4),
        active_bank: read_u32(rx, 8),
        committed_seq: read_u64(rx, 16),
        core_epoch: read_u64(rx, 24),
        running_count: read_u32(rx, 32),
        last_sentinel_fault_seq: read_u32(rx, 36),
        total_services: read_u32(rx, 40),
    }
}

fn lookup_service(entry_ep: u64, rx: &mut [u8]) -> SvcInfo {
    let req = entry_ep.to_le_bytes();
    if let Err(st) = syscall_send(
        SLOT_CORE_CTRL_SEND.slot(),
        CORE_CTRL_LOOKUP_SVC_TAG,
        &req,
        None,
        0,
    ) {
        fail(13, entry_ep, st as u64);
    }
    let (tag, len) = wait_recv(SLOT_CTRL_REPLY, rx);
    if tag != CORE_CTRL_REPLY_TAG || len < 32 || read_u32(rx, 0) != 0 {
        fail(14, entry_ep, read_u32(rx, 0) as u64);
    }
    SvcInfo {
        state: read_u32(rx, 4),
        pid: read_u64(rx, 8),
        epoch: read_u64(rx, 16),
        domain: read_u64(rx, 24),
    }
}

#[cfg(feature = "fault-injection")]
fn wait_service_epoch_running(entry_ep: u64, min_epoch: u64, rx: &mut [u8]) -> SvcInfo {
    for _ in 0..200 {
        let info = lookup_service(entry_ep, rx);
        if info.state == LifecycleState::Running as u32 && info.epoch >= min_epoch {
            return info;
        }
        sleep_briefly();
    }
    let last = lookup_service(entry_ep, rx);
    fail(15, entry_ep, (last.epoch << 8) | last.state as u64);
}

#[cfg(feature = "fault-injection")]
fn hotswap_policy(unit_slot: u32, rx: &mut [u8]) -> u32 {
    let req = unit_slot.to_le_bytes();
    if let Err(st) = syscall_send(
        SLOT_CORE_CTRL_SEND.slot(),
        CORE_CTRL_HOTSWAP_POLICY_TAG,
        &req,
        None,
        0,
    ) {
        fail(16, unit_slot as u64, st as u64);
    }
    let (tag, len) = wait_recv(SLOT_CTRL_REPLY, rx);
    if tag != CORE_CTRL_REPLY_TAG || len < 16 || read_u32(rx, 0) != 0 {
        fail(17, tag as u64, read_u32(rx, 0) as u64);
    }
    read_u32(rx, 4)
}

fn rehydrate_service(entry_ep: u64, rx: &mut [u8]) -> (u64, u64, u32, u64) {
    let req = entry_ep.to_le_bytes();
    if let Err(st) = syscall_send(
        SLOT_CORE_CTRL_SEND.slot(),
        CORE_CTRL_REHYDRATE_SVC_TAG,
        &req,
        None,
        0,
    ) {
        fail(18, entry_ep, st as u64);
    }
    let (tag, len) = wait_recv(SLOT_CTRL_REPLY, rx);
    if tag != CORE_CTRL_REPLY_TAG || len < 36 || read_u32(rx, 0) != 0 {
        fail(19, entry_ep, read_u32(rx, 0) as u64);
    }
    (
        read_u64(rx, 4),
        read_u64(rx, 12),
        read_u32(rx, 20),
        read_u64(rx, 24),
    )
}

fn rebind_trace_session(entry_ep: u64, target_slot: u32, action: u32, rx: &mut [u8]) -> (u64, u64) {
    let mut req = [0u8; 16];
    req[0..8].copy_from_slice(&entry_ep.to_le_bytes());
    req[8..12].copy_from_slice(&target_slot.to_le_bytes());
    req[12..16].copy_from_slice(&action.to_le_bytes());
    if let Err(st) = syscall_send(
        SLOT_CORE_CTRL_SEND.slot(),
        CORE_CTRL_REBIND_TRACE_SESSION_TAG,
        &req,
        None,
        0,
    ) {
        fail(20, entry_ep, st as u64);
    }
    let (tag, len) = wait_recv(SLOT_CTRL_REPLY, rx);
    if tag != CORE_CTRL_REPLY_TAG || len < 24 || read_u32(rx, 0) != 0 {
        fail(21, entry_ep, read_u32(rx, 0) as u64);
    }
    (read_u64(rx, 8), read_u64(rx, 16))
}

fn echo_ping(
    send_slot: TypedSlot<EndpointSendRole>,
    recv_slot: TypedSlot<EndpointRecvRole>,
    msg: &[u8],
    rx: &mut [u8],
) -> u32 {
    if let Err(st) = syscall_send(send_slot.slot(), ECHO_PING_TAG, msg, None, 0) {
        fail(30, send_slot.raw() as u64, st as u64);
    }
    let (tag, len) = wait_recv(recv_slot, rx);
    if tag != ECHO_PONG_TAG || len != 4 + msg.len() || &rx[4..4 + msg.len()] != msg {
        fail(31, tag as u64, len as u64);
    }
    read_u32(rx, 0)
}

fn rune_sl_add(w0: u64, w1: u64, rx: &mut [u8]) -> (i64, i64) {
    let mut req = [0u8; 16];
    req[0..8].copy_from_slice(&w0.to_le_bytes());
    req[8..16].copy_from_slice(&w1.to_le_bytes());
    if let Err(st) = syscall_send(SLOT_RUNE_SL_SEND.slot(), RUNE_SL_CMD_ADD, &req, None, 0) {
        fail(32, st as u64, 0);
    }
    let (tag, len) = wait_recv(SLOT_RUNE_SL_RECV, rx);
    if tag != RUNE_SL_REPLY_TAG || len < 16 {
        fail(33, tag as u64, len as u64);
    }
    (read_i64(rx, 0), read_i64(rx, 8))
}

fn vfs_call(cmd: &VfsClientCmd, tx: &mut [u8], rx: &mut [u8]) -> VfsReply {
    let Ok(wlen) = cmd.encode_to_slice(tx) else {
        fail(40, 1, 0);
    };
    if let Err(st) = syscall_send(SLOT_VFS_SEND.slot(), VFS_CMD_TAG, &tx[..wlen], None, 0) {
        fail(41, st as u64, 0);
    }
    let (tag, len) = wait_recv(SLOT_VFS_RECV, rx);
    if tag != VFS_REPLY_TAG || len != VFS_REPLY_WIRE_SIZE {
        fail(42, tag as u64, len as u64);
    }
    VfsReply::decode_exact(&rx[..len]).unwrap_or_else(|_| fail(43, len as u64, 0))
}

fn trace_configure(slot: u32, mask: u32, is_query: bool, rx: &mut [u8]) -> (u32, u32, u32) {
    let mut req = [0u8; 12];
    req[0..4].copy_from_slice(&slot.to_le_bytes());
    req[4..8].copy_from_slice(&mask.to_le_bytes());
    req[8..12].copy_from_slice(&u32::from(is_query).to_le_bytes());
    if let Err(st) = syscall_send(SLOT_TRACE_SEND.slot(), TRACE_CMD_CONFIGURE, &req, None, 0) {
        fail(50, st as u64, 0);
    }
    let (tag, len) = wait_recv(SLOT_TRACE_RECV, rx);
    if tag != TRACE_REPLY_CONFIGURE || len < 32 || read_u32(rx, 0) != 0 {
        fail(51, tag as u64, read_u32(rx, 0) as u64);
    }
    (read_u32(rx, 4), read_u32(rx, 8), read_u32(rx, 12))
}

fn trace_load_unit(unit_slot: u32, ver: u32, trace_svc_pid: u64, rx: &mut [u8]) -> (u32, u32) {
    let mut req = [0u8; 16];
    req[0..4].copy_from_slice(&unit_slot.to_le_bytes());
    req[4..8].copy_from_slice(&ver.to_le_bytes());
    req[8..16].copy_from_slice(&trace_svc_pid.to_le_bytes());
    if let Err(st) = syscall_send(SLOT_TRACE_SEND.slot(), TRACE_CMD_LOAD_UNIT, &req, None, 0) {
        fail(52, st as u64, 0);
    }
    let (tag, len) = wait_recv(SLOT_TRACE_RECV, rx);
    if tag != TRACE_REPLY_LOAD || len < 16 || read_u32(rx, 0) != 0 {
        fail(53, tag as u64, read_u32(rx, 0) as u64);
    }
    (read_u32(rx, 4), read_u32(rx, 12))
}

fn trace_drain_eval(trace_slot: u32, rounds: u32, emit_summary: bool, rx: &mut [u8]) -> (u32, u32, u32) {
    let mut req = [0u8; 12];
    req[0..4].copy_from_slice(&trace_slot.to_le_bytes());
    req[4..8].copy_from_slice(&rounds.to_le_bytes());
    req[8..12].copy_from_slice(&u32::from(emit_summary).to_le_bytes());
    if let Err(st) = syscall_send(SLOT_TRACE_SEND.slot(), TRACE_CMD_DRAIN_AND_EVAL, &req, None, 0) {
        fail(54, st as u64, 0);
    }
    let (tag, len) = wait_recv(SLOT_TRACE_RECV, rx);
    if tag != TRACE_REPLY_DRAIN || len < 48 || read_u32(rx, 0) != 0 {
        fail(55, tag as u64, read_u32(rx, 0) as u64);
    }
    (read_u32(rx, 4), read_u32(rx, 8), read_u32(rx, 44))
}

fn trace_probe_revoked(trace_slot: u32, rx: &mut [u8]) -> (u32, u32) {
    let req = trace_slot.to_le_bytes();
    if let Err(st) = syscall_send(SLOT_TRACE_SEND.slot(), TRACE_CMD_PROBE_REVOKED, &req, None, 0) {
        fail(56, st as u64, 0);
    }
    let (tag, len) = wait_recv(SLOT_TRACE_RECV, rx);
    if tag != TRACE_REPLY_REVOKED || len < 16 {
        fail(57, tag as u64, len as u64);
    }
    (read_u32(rx, 0), read_u32(rx, 4))
}

fn merkle_root_words(root: &[u8; 32]) -> [u64; 4] {
    [
        read_u64(root, 0),
        read_u64(root, 8),
        read_u64(root, 16),
        read_u64(root, 24),
    ]
}

extern "C" fn qual_runner_main(initial_sp: *const u64) -> ! {
    let Some(_start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        fail(1, 0, 0);
    };

    let rx = RX_BUF.claim_or_abort().into_mut();
    let tx = TX_BUF.claim_or_abort().into_mut();

    // ── Suite 0: Synchronize on `sentinel-core` cold boot completion ──
    let init_status = query_core_status(rx);
    if init_status.recovery_count != 0
        || init_status.core_epoch != 1
        || init_status.committed_seq == 0
        || init_status.active_bank > 1
        || init_status.last_sentinel_fault_seq != 0
        || init_status.running_count != init_status.total_services
    {
        fail(
            100,
            init_status.running_count as u64,
            init_status.total_services as u64,
        );
    }

    // ── Suite 1: Initialize HTrace v1 (`trace_syscall_latency.unit`, dynamic PID) ──
    let trace_svc = lookup_service(EP_TRACE_SVC, rx);
    if trace_svc.state != 5 || trace_svc.epoch != 1 || trace_svc.domain == 0 {
        fail(109, trace_svc.pid, trace_svc.state as u64);
    }
    let (initial_mask, online_cpus, ring_cap) = trace_configure(3, 0, true, rx);
    if initial_mask != 0 || online_cpus == 0 || ring_cap == 0 {
        fail(110, initial_mask as u64, online_cpus as u64);
    }
    let (active_mask, _, _) = trace_configure(3, HTRACE_ALL_PROVIDERS_MASK, false, rx);
    if active_mask != HTRACE_ALL_PROVIDERS_MASK {
        fail(111, active_mask as u64, 0);
    }
    let _ = syscall_trace(&TraceRecord::new(
        HTRACE_EVENT_INIT,
        TraceLevel::Info,
        0,
        &[
            initial_mask as u64,
            active_mask as u64,
            online_cpus as u64,
            ring_cap as u64,
        ],
    ));
    let (v1_len, _) = trace_load_unit(4, 1, trace_svc.pid, rx);
    if v1_len == 0 {
        fail(112, 0, 0);
    }

    // ── Suite 2: Stackless & Stackful Actors + Cross-ASLR Quiescent Rehydration (M3/M5) ──
    let c1 = echo_ping(SLOT_ECHO_SEND, SLOT_ECHO_RECV, b"HALOS-V06-ECHO-1", rx);
    let c2 = echo_ping(SLOT_ECHO_SEND, SLOT_ECHO_RECV, b"HALOS-V06-ECHO-2", rx);
    if c1 != 2 || c2 != 3 {
        fail(200, c1 as u64, c2 as u64);
    }
    let (echo_old_ep, echo_new_ep, echo_cap_len, echo_va) = rehydrate_service(EP_ECHO_STACKLESS, rx);
    if echo_old_ep != 1 || echo_new_ep != 2 || echo_cap_len <= 56 || echo_va == 0 {
        fail(201, echo_old_ep, echo_new_ep);
    }
    let c3 = echo_ping(SLOT_ECHO_SEND, SLOT_ECHO_RECV, b"HALOS-V06-REHYDRATED", rx);
    if c3 != 4 {
        fail(202, c3 as u64, 4);
    }

    let (r_cnt1, r_step1) = rune_sl_add(7, 3, rx);
    if r_cnt1 != 22 || r_step1 != 8 {
        fail(210, r_cnt1 as u64, r_step1 as u64);
    }
    let (r_old_ep, r_new_ep, r_cap_len, r_va) = rehydrate_service(EP_RUNE_STACKLESS, rx);
    if r_old_ep != 1 || r_new_ep != 2 || r_cap_len <= 56 || r_va == 0 {
        fail(211, r_old_ep, r_new_ep);
    }
    let (r_cnt2, r_step2) = rune_sl_add(4, 2, rx);
    if r_cnt2 != 34 || r_step2 != 10 {
        fail(212, r_cnt2 as u64, r_step2 as u64);
    }

    // Rune Stackful (`stackful_worker.unit` on `CapSlot(2)`).
    let sf_req = 2u32.to_le_bytes();
    if let Err(st) = syscall_send(SLOT_RUNE_SF_SEND.slot(), RUNE_SF_RUN_TAG, &sf_req, None, 0) {
        fail(220, st as u64, 0);
    }
    let (sf_tag, sf_len) = wait_recv(SLOT_RUNE_SF_RECV, rx);
    if sf_tag != RUNE_SF_REPLY_TAG || sf_len < 24 {
        fail(221, sf_tag as u64, sf_len as u64);
    }
    let sf_status = read_u32(rx, 0);
    let sf_cap_st = read_u32(rx, 4);
    let sf_unit_len = read_u64(rx, 8);
    let sf_result = read_i64(rx, 16);
    if sf_status != 0 || sf_cap_st != 0 || sf_unit_len == 0 || sf_result != 55 + sf_unit_len as i64 {
        fail(222, sf_status as u64, sf_result as u64);
    }

    let _ = syscall_trace(&TraceRecord::new(
        TRACE_QUAL_ACTORS_REHYDRATION_OK,
        TraceLevel::Info,
        0,
        &[c3 as u64, r_cnt2 as u64, sf_result as u64, echo_va],
    ));

    // ── Suite 3: Persistent CoW Merkle VFS + Driver Crash-Isolation (M4) ──
    let vfs_init = vfs_call(&VfsClientCmd::InitOrRecover, tx, rx);
    if vfs_init.status != 0 {
        fail(300, vfs_init.status as u64, vfs_init.boot_mode as u64);
    }
    let merkle_words = merkle_root_words(&vfs_init.merkle_root);
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_M4_MERKLE_ROOT,
        TraceLevel::Info,
        0,
        &merkle_words,
    ));

    let boot_mode = vfs_init.boot_mode;
    if boot_mode == VfsBootMode::Formatted as u32 {
        let _ = syscall_trace(&TraceRecord::new(
            TRACE_M4_BOOT1_FORMATTED,
            TraceLevel::Info,
            0,
            &[vfs_init.aux0, vfs_init.aux1, merkle_words[0], merkle_words[1]],
        ));
        let f1 = vfs_call(&VfsClientCmd::ReadFile { file_id: 1 }, tx, rx);
        if f1.status != 0 || f1.file_data[..15] != *b"HALOS-M4-FILE1-" {
            fail(301, f1.status as u64, 1);
        }
        let f2 = vfs_call(&VfsClientCmd::ReadFile { file_id: 2 }, tx, rx);
        if f2.status != 0 || f2.file_data[..15] != *b"HALOS-M4-FILE2-" {
            fail(302, f2.status as u64, 2);
        }
        let scrub = vfs_call(&VfsClientCmd::ScrubAndAudit, tx, rx);
        if scrub.status != 0 || scrub.merkle_root != vfs_init.merkle_root {
            fail(303, scrub.status as u64, 0);
        }

        #[cfg(feature = "fault-injection")]
        {
            halos_abi::mark_fault_injection_active();
            let blk_before = lookup_service(EP_VIRTIO_BLK, rx);
            let trig = vfs_call(&VfsClientCmd::TriggerBlkFault, tx, rx);
            if trig.status != 0 {
                fail(310, trig.status as u64, 0);
            }
            // Wait for autonomous `default_policy.rn` restart + `DependsOn` endpoint rotation/rebind!
            let blk_after = wait_service_epoch_running(EP_VIRTIO_BLK, blk_before.epoch + 1, rx);

            let rebind = vfs_call(
                &VfsClientCmd::RebindBlockDriver {
                    blk_req_slot: CapSlot(5),
                    blk_reply_slot: CapSlot(6),
                },
                tx,
                rx,
            );
            if rebind.status != 0 || rebind.aux1 != SyscallStatus::StaleEpoch as u64 {
                fail(311, rebind.status as u64, rebind.aux1);
            }
            let reload = vfs_call(&VfsClientCmd::VerifyDiskReload, tx, rx);
            if reload.status != 0 || reload.merkle_root != vfs_init.merkle_root {
                fail(312, reload.status as u64, 0);
            }
            let _ = syscall_trace(&TraceRecord::new(
                TRACE_M4_GATE2_BLK_CRASH_RECOVERED,
                TraceLevel::Info,
                0,
                &[blk_before.epoch, blk_after.epoch, rebind.aux0, rebind.aux1],
            ));
        }
    } else if boot_mode == VfsBootMode::Recovered as u32 {
        let scrub = vfs_call(&VfsClientCmd::ScrubAndAudit, tx, rx);
        if scrub.status != 0 || scrub.merkle_root != vfs_init.merkle_root {
            fail(320, scrub.status as u64, 0);
        }
        let ckpt = vfs_call(&VfsClientCmd::Checkpoint, tx, rx);
        if ckpt.status != 0 || ckpt.merkle_root != vfs_init.merkle_root {
            fail(321, ckpt.status as u64, 0);
        }
        let mut new_file = [0x44u8; VFS_FILE_BLOCK_SIZE];
        new_file[..16].copy_from_slice(b"HALOS-V06-BOOT2!");
        let wr = vfs_call(
            &VfsClientCmd::WriteFile {
                file_id: 4,
                data: new_file,
            },
            tx,
            rx,
        );
        if wr.status != 0 {
            fail(322, wr.status as u64, 0);
        }
        let rd = vfs_call(&VfsClientCmd::ReadFile { file_id: 4 }, tx, rx);
        if rd.status != 0 || rd.file_data != new_file {
            fail(323, rd.status as u64, 0);
        }
        let _ = syscall_trace(&TraceRecord::new(
            TRACE_M4_BOOT2_RECOVERED,
            TraceLevel::Info,
            0,
            &[vfs_init.aux0, vfs_init.aux1, ckpt.aux0, ckpt.aux1],
        ));
    } else {
        fail(304, boot_mode as u64, 0);
    }

    // ── Suite 4: OTP Supervision (`one_for_all`, `rest_for_one`), Live Policy Hot-Swap, & CoreRecovery ──
    #[cfg(feature = "fault-injection")]
    let post_recovery_count: u32 = {
        // 4a. Group 2 (`one_for_all`): faulting `worker-g2-a` MUST restart BOTH `g2-a` and `g2-b`.
        if echo_ping(SLOT_G2A_SEND, SLOT_G2A_RECV, b"G2A-PRE", rx) != 2
            || echo_ping(SLOT_G2B_SEND, SLOT_G2B_RECV, b"G2B-PRE", rx) != 2
        {
            fail(400, 0, 0);
        }
        let g2a_pre = lookup_service(EP_WORKER_G2_A, rx);
        let g2b_pre = lookup_service(EP_WORKER_G2_B, rx);
        let _ = syscall_send(SLOT_G2A_SEND.slot(), ECHO_FAULT_TAG, &[], None, 0);
        let _ = wait_service_epoch_running(EP_WORKER_G2_A, g2a_pre.epoch + 1, rx);
        let _ = wait_service_epoch_running(EP_WORKER_G2_B, g2b_pre.epoch + 1, rx);
        if echo_ping(SLOT_G2A_SEND, SLOT_G2A_RECV, b"G2A-POST", rx) != 2
            || echo_ping(SLOT_G2B_SEND, SLOT_G2B_RECV, b"G2B-POST", rx) != 2
        {
            fail(401, 0, 0);
        }

        // 4b. Group 3 (`rest_for_one`): faulting downstream `g3-b` spares upstream `g3-a`;
        //     faulting upstream `g3-a` restarts BOTH `g3-a` and downstream `g3-b`.
        if echo_ping(SLOT_G3A_SEND, SLOT_G3A_RECV, b"G3A-PRE", rx) != 2
            || echo_ping(SLOT_G3B_SEND, SLOT_G3B_RECV, b"G3B-PRE", rx) != 2
        {
            fail(410, 0, 0);
        }
        let g3a_pre = lookup_service(EP_WORKER_G3_A, rx);
        let g3b_pre = lookup_service(EP_WORKER_G3_B, rx);
        let _ = syscall_send(SLOT_G3B_SEND.slot(), ECHO_FAULT_TAG, &[], None, 0);
        let g3b_mid = wait_service_epoch_running(EP_WORKER_G3_B, g3b_pre.epoch + 1, rx);
        let g3a_mid = lookup_service(EP_WORKER_G3_A, rx);
        if g3a_mid.epoch != g3a_pre.epoch || echo_ping(SLOT_G3A_SEND, SLOT_G3A_RECV, b"G3A-SPARED", rx) != 3 {
            fail(411, g3a_mid.epoch, g3a_pre.epoch);
        }
        let _ = syscall_send(SLOT_G3A_SEND.slot(), ECHO_FAULT_TAG, &[], None, 0);
        let _ = wait_service_epoch_running(EP_WORKER_G3_A, g3a_mid.epoch + 1, rx);
        let _ = wait_service_epoch_running(EP_WORKER_G3_B, g3b_mid.epoch + 1, rx);
        if echo_ping(SLOT_G3A_SEND, SLOT_G3A_RECV, b"G3A-POST", rx) != 2
            || echo_ping(SLOT_G3B_SEND, SLOT_G3B_RECV, b"G3B-POST", rx) != 2
        {
            fail(412, 0, 0);
        }

        // 4c. Live Policy Hot-Swap (`policy_v2.unit` on `sentinel-logic` `CapSlot(4)`).
        let policy_v2_len = hotswap_policy(4, rx);
        if policy_v2_len == 0 {
            fail(420, 0, 0);
        }

        // 4d. Adversarial Simultaneous Worker-Fault + `CoreRecovery` (`0xC0FF`):
        //     Proves `recovery_count >= 1`, `0` lost worker faults, bank restoration,
        //     `sentinel-logic` rebind, and continued worker liveness!
        let echo_pre = lookup_service(EP_ECHO_STACKLESS, rx);
        let _ = syscall_send(SLOT_ECHO_SEND.slot(), ECHO_FAULT_TAG, &[], None, 0);
        let _ = syscall_send(
            SLOT_CORE_CTRL_SEND.slot(),
            CORE_FAULT_TRIGGER_TAG,
            &[],
            None,
            0,
        );

        let mut recovered_status = None;
        for _ in 0..200 {
            sleep_briefly();
            let st = query_core_status(rx);
            if st.recovery_count >= 1
                && st.core_epoch >= 2
                && st.last_sentinel_fault_seq >= 1
                && st.running_count == st.total_services
            {
                recovered_status = Some(st);
                break;
            }
        }
        let Some(rec_st) = recovered_status else {
            fail(430, 0, 0);
        };
        let echo_post = wait_service_epoch_running(EP_ECHO_STACKLESS, echo_pre.epoch + 1, rx);
        let echo_post_cnt = echo_ping(SLOT_ECHO_SEND, SLOT_ECHO_RECV, b"POST-CORE-REC", rx);
        if echo_post_cnt != 2 {
            fail(431, echo_post.epoch, echo_post_cnt as u64);
        }
        let _ = syscall_trace(&TraceRecord::new(
            TRACE_QUAL_OTP_AND_CORE_RECOVERY_OK,
            TraceLevel::Info,
            0,
            &[
                rec_st.recovery_count as u64,
                rec_st.core_epoch,
                rec_st.active_bank as u64,
                echo_post.epoch,
            ],
        ));
        rec_st.recovery_count
    };
    #[cfg(not(feature = "fault-injection"))]
    let post_recovery_count: u32 = 0;

    // ── Suite 5: HTrace v1 Drain, Live Hot-Swap (`v1 -> v2`), Scope Confinement, & Revocation (M7) ──
    let (v1_drained, v1_matched, v1_buckets) = trace_drain_eval(3, 8, true, rx);
    if v1_drained == 0 || v1_matched == 0 || v1_buckets == 0 {
        fail(500, v1_drained as u64, v1_matched as u64);
    }

    let (v2_len, is_hotswap) = trace_load_unit(5, 2, trace_svc.pid, rx);
    if v2_len == 0 || is_hotswap != 1 {
        fail(501, v2_len as u64, is_hotswap as u64);
    }

    // Mint process-scoped `TraceSession(READ_RING)` onto `echo-stackless` `CapSlot(3)`
    // (also generates real CAP + IPC + LIFECYCLE probes for `trace_ipc_audit.unit` v2!).
    let (echo_pid, _) = rebind_trace_session(EP_ECHO_STACKLESS, 3, 1, rx);
    let _ = echo_ping(SLOT_ECHO_SEND, SLOT_ECHO_RECV, b"HTRACE-V2-TRAFFIC", rx);

    let mut scope_req = [0u8; 12];
    scope_req[0..4].copy_from_slice(&3u32.to_le_bytes());
    scope_req[4..12].copy_from_slice(&echo_pid.to_le_bytes());
    if let Err(st) = syscall_send(SLOT_ECHO_SEND.slot(), ECHO_SCOPE_PROOF_TAG, &scope_req, None, 0)
    {
        fail(510, st as u64, 0);
    }
    let (sp_tag, sp_len) = wait_recv(SLOT_ECHO_RECV, rx);
    if sp_tag != ECHO_SCOPE_PROOF_REPLY_TAG || sp_len < 20 {
        fail(511, sp_tag as u64, sp_len as u64);
    }
    let drain_st = read_u32(rx, 0);
    let config_st = read_u32(rx, 4);
    let own_events = read_u32(rx, 8);
    let foreign_leaks = read_u32(rx, 12);
    let config_denied = config_st != SyscallStatus::Ok as u32;
    if drain_st != 0 || !config_denied || own_events == 0 || foreign_leaks != 0 {
        fail(512, ((drain_st as u64) << 32) | config_st as u64, ((own_events as u64) << 32) | foreign_leaks as u64);
    }
    let _ = syscall_trace(&TraceRecord::new(
        HTRACE_EVENT_SCOPE_PROOF,
        TraceLevel::Info,
        0,
        &[
            echo_pid,
            own_events as u64,
            foreign_leaks as u64,
            u64::from(config_denied),
        ],
    ));

    let (v2_drained, v2_matched, v2_buckets) = trace_drain_eval(3, 8, true, rx);
    if v2_drained == 0 || v2_matched == 0 || v2_buckets == 0 {
        fail(520, v2_drained as u64, v2_matched as u64);
    }

    // Revoke `trace-svc` `CapSlot(3)` (`TraceSession`) + `echo-stackless` `CapSlot(3)` and prove fail-closed!
    let (_, _) = rebind_trace_session(EP_ECHO_STACKLESS, 3, 0, rx);
    let (revoked_trace_pid, final_mask) = rebind_trace_session(EP_TRACE_SVC, 3, 0, rx);
    let (rev_drain_st, rev_cfg_st) = trace_probe_revoked(3, rx);
    let revoked_ok = matches!(rev_drain_st, 2 | 3) && matches!(rev_cfg_st, 2 | 3);
    if !revoked_ok || final_mask != 0 {
        fail(
            530,
            ((rev_drain_st as u64) << 32) | rev_cfg_st as u64,
            final_mask,
        );
    }
    let _ = syscall_trace(&TraceRecord::new(
        HTRACE_EVENT_REVOCATION,
        TraceLevel::Info,
        0,
        &[
            revoked_trace_pid,
            rev_drain_st as u64,
            rev_cfg_st as u64,
            final_mask,
        ],
    ));

    // ── Final Attestation & Authorized `CapInvoke::SYSTEM_SHUTDOWN (0x30)` ──
    let fi_flag: u64 = if cfg!(feature = "fault-injection") { 1 } else { 0 };
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_QUAL_ALL_PASSED,
        TraceLevel::Info,
        0,
        &[5, post_recovery_count as u64, boot_mode as u64, fi_flag],
    ));
    let _ = syscall_system_shutdown(SLOT_SHUTDOWN, 0);
    fail(999, 0, 0);
}
