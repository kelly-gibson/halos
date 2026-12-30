//! Unprivileged Ring-3 HALOS **Qualification Gate & Power-Cut Runner** (`apps/qual-runner`,
//! `DomainId(15)`, `BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §4.1`, `VFS-SPEC-v0_6_0.md §6`,
//! `HTRACE-SPEC-v0_6_0.md §8`, `ARCH-QA-LOG QA-022, QA-025, QA-031, QA-033`).
//!
//! Exercises ALL unified v0.6.0 live qualification suites concurrently on 4-core SMP VT-d KVM
//! against the ONE signed multi-service OS image (`deploy/topologies/qual.toml`):
//! - **Power-Cut Mode (`QA-033 §3c`):** Activated automatically when `virtio-console`
//!   Port 0 (`halos.powercut`) is attached and delivers `"POWERCUT"` / `"POWERCUT_AUDIT"`.
//! - **Suite 1:** Autonomous `services/trace-svc` verification (`TraceCtrlCmd::FlushNow` via `0xC007`).
//! - **Suite 2:** Stackless/Stackful actors + cross-ASLR `QuiescentAwait` rehydration.
//! - **Suite 3:** Production 4 KiB `CoW` Merkle `services/vfs-svc` (64 B / 4 KiB / 64 KiB `CoW`
//!   files, snapshots, `ProveFile` cryptographic verification, `Scrub`, `Checkpoint`,
//!   cross-domain & post-`Revoke` Ring-0 `0x25` confinement, live mid-tx `virtio-blk` `#UD`
//!   transparent recovery, and 2-boot cold-reboot 32-byte Merkle root equality).
//! - **Suite 3b:** Live Hardware `VirtIO` 1.2 Suite (10,000 pipelined 4 KiB `virtio-blk` I/Os
//!   on disjoint blocks `3584..3684`, `virtio-rng`, `virtio-console` `WriteHtrace` rejection,
//!   and `virtio-net` SLIRP ARP TX+RX).
//! - **Suite 4:** OTP supervision (`one_for_all`, `rest_for_one`), policy hot-swap, and
//!   simultaneous worker-fault + `CoreRecovery`.
//! - **Suite 5:** Live `HTrace` v0.6.0 binary `HTRACE02` suite (`v1` syscall latency ->
//!   `HotSwapUnit(v2)` IPC/CAP/LIFECYCLE + `echo-stackless` process-scoped confinement ->
//!   `HotSwapUnit(trap)` transactional `StepEffects` rollback -> `0x60FF` + final `FlushNow`
//!   -> `TraceSession` revocation & `final_mask == 0` -> `SYSTEM_SHUTDOWN`).

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

#[cfg(feature = "fault-injection")]
use halos_abi::{
    CORE_CTRL_HOTSWAP_POLICY_TAG, CORE_FAULT_TRIGGER_TAG, ECHO_FAULT_TAG, LifecycleState,
};
use halos_abi::{
    BLK_BLOCK_SIZE, BLK_REQ_HEADER_WIRE_SIZE, BLK_REQ_TAG, BLK_RESP_HEADER_WIRE_SIZE, BLK_RESP_TAG,
    BlkOp, BlkReqHeader, BlkRespHeader, CONSOLE_REQ_HEADER_WIRE_SIZE, CONSOLE_REQ_TAG,
    CONSOLE_RESP_HEADER_WIRE_SIZE, CONSOLE_RESP_TAG, CORE_CTRL_LOOKUP_SVC_TAG,
    CORE_CTRL_REBIND_TRACE_SESSION_TAG, CORE_CTRL_REHYDRATE_SVC_TAG, CORE_CTRL_REPLY_TAG,
    CORE_CTRL_REVOKE_VFS_MOUNT_TAG, CORE_CTRL_STATUS_TAG, CORE_CTRL_TRACE_CMD_TAG,
    CORE_CTRL_VFS_STATUS_TAG, CapSlot, ConsoleOp, ConsoleReqHeader, ConsoleRespHeader, FileId,
    MountRights, NET_REQ_HEADER_WIRE_SIZE, NET_REQ_TAG, NET_RESP_HEADER_WIRE_SIZE, NET_RESP_TAG,
    NetOp, NetReqHeader, NetRespHeader, RNG_REQ_HEADER_WIRE_SIZE, RNG_REQ_TAG,
    RNG_RESP_HEADER_WIRE_SIZE, RNG_RESP_TAG, RecvMode, RngOp, RngReqHeader, RngRespHeader,
    SLOT_FLAG_OPTIONAL, SnapshotId, StorageError, SyscallStatus, TRACE_CTRL_REPLY_WIRE_SIZE,
    TraceCtrlCmd, TraceCtrlReply, TraceLevel, TraceRecord, VFS_CMD_TAG, VFS_MAX_INLINE_DATA,
    VFS_PROOF_STEP_WIRE_SIZE, VFS_REPLY_TAG, VFS_WRITE_TRUNCATE, VfsBootMode, VfsProofStep,
    VfsRequest, VfsRequestHeader, VfsResponseHeader, WireCodec, decode_vfs_response,
    encode_vfs_request,
};
use halos_rt::{
    ClaimOnceStatic, EndpointRecvRole, EndpointSendRole, SystemShutdownRole, TYPED_SLOT_HEAP,
    TypedSlot, VfsMountRole, parse_stackful_auxv, syscall_endpoint_wait, syscall_recv,
    syscall_send, syscall_system_shutdown, syscall_trace,
};
use halos_vfs_svc::merkle::{MAX_MERKLE_DEPTH, MerkleProof, ProofStep, verify_proof};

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
const SLOT_VFS_MOUNT: TypedSlot<VfsMountRole> = TypedSlot::new(CapSlot(11));
const SLOT_VFS_MOUNT_REVOKABLE: TypedSlot<VfsMountRole> = TypedSlot::new(CapSlot(12));
const SLOT_CORE_CTRL_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(13));
const SLOT_G2A_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(14));
const SLOT_G2A_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(15));
const SLOT_G2B_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(16));
const SLOT_G2B_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(17));
const SLOT_G3A_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(18));
const SLOT_G3A_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(19));
const SLOT_G3B_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(20));
const SLOT_G3B_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(21));
const SLOT_BLK_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(22));
const SLOT_BLK_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(23));
const SLOT_CON_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(24));
const SLOT_CON_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(25));
const SLOT_RNG_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(26));
const SLOT_RNG_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(27));
const SLOT_NET_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(28));
const SLOT_NET_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(29));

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
    SLOT_VFS_MOUNT.spec(MountRights::SnapshotAdmin as u8, 0),
    SLOT_VFS_MOUNT_REVOKABLE.spec(MountRights::ReadOnly as u8, SLOT_FLAG_OPTIONAL),
    SLOT_CORE_CTRL_SEND.default_spec(),
    SLOT_G2A_SEND.default_spec(),
    SLOT_G2A_RECV.default_spec(),
    SLOT_G2B_SEND.default_spec(),
    SLOT_G2B_RECV.default_spec(),
    SLOT_G3A_SEND.default_spec(),
    SLOT_G3A_RECV.default_spec(),
    SLOT_G3B_SEND.default_spec(),
    SLOT_G3B_RECV.default_spec(),
    SLOT_BLK_SEND.default_spec(),
    SLOT_BLK_RECV.default_spec(),
    SLOT_CON_SEND.default_spec(),
    SLOT_CON_RECV.default_spec(),
    SLOT_RNG_SEND.default_spec(),
    SLOT_RNG_RECV.default_spec(),
    SLOT_NET_SEND.default_spec(),
    SLOT_NET_RECV.default_spec(),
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
#[cfg(feature = "fault-injection")]
const EP_VIRTIO_CONSOLE: u64 = 100;
const EP_TRACE_SVC: u64 = 80;
const EP_QUAL_RUNNER: u64 = 90;

// Service IPC tags matching the live Ring-3 services.
const ECHO_PING_TAG: u32 = 0xE001;
const ECHO_PONG_TAG: u32 = 0xE002;
const ECHO_SCOPE_PROOF_TAG: u32 = 0xE007;
const ECHO_SCOPE_PROOF_REPLY_TAG: u32 = 0xE008;
const ECHO_VFS_CROSS_DOMAIN_ATTACK_TAG: u32 = 0xE009;
const ECHO_VFS_CROSS_DOMAIN_REPLY_TAG: u32 = 0xE00A;

const RUNE_SL_CMD_ADD: u32 = 1;
const RUNE_SL_REPLY_TAG: u32 = 0xC002;
const RUNE_SF_RUN_TAG: u32 = 0xC011;
const RUNE_SF_REPLY_TAG: u32 = 0xC012;

// Structured qualification USDT audit IDs (streamed via binary `HTRACE02` `ProbeEventBatch`).
const TRACE_M4_MERKLE_ROOT: u32 = 0x6010;
const TRACE_M4_BOOT1_FORMATTED: u32 = 0x6011;
#[cfg(feature = "fault-injection")]
const TRACE_M4_GATE2_BLK_CRASH_RECOVERED: u32 = 0x6020;
const TRACE_M4_BOOT2_RECOVERED: u32 = 0x6030;
#[cfg(feature = "fault-injection")]
const TRACE_QUAL_OTP_AND_CORE_RECOVERY_OK: u32 = 0x6040;
const TRACE_QUAL_ACTORS_REHYDRATION_OK: u32 = 0x6050;
const TRACE_M5_VIRTIO_SUITE_OK: u32 = 0x6060;
const TRACE_QUAL_HTRACE_SUITE_OK: u32 = 0x6070;
const TRACE_QUAL_ALL_PASSED: u32 = 0x60FF;
const TRACE_QUAL_FAILED: u32 = 0x60EE;

const TRACE_HTRACE_NORMAL_USDT: u32 = 0x81ED;
const TRACE_HTRACE_TRAP_USDT: u32 = 0x81EE;

const BLK_MSG_MAX: usize = BLK_REQ_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE;
const VFS_BUF_MAX: usize = 65_536;

static RX_BUF: ClaimOnceStatic<[u8; 512]> = ClaimOnceStatic::new([0u8; 512]);
static TX_BUF: ClaimOnceStatic<[u8; 512]> = ClaimOnceStatic::new([0u8; 512]);
static BLK_TX_BUF: ClaimOnceStatic<[u8; BLK_MSG_MAX]> = ClaimOnceStatic::new([0u8; BLK_MSG_MAX]);
static BLK_RX_BUF: ClaimOnceStatic<[u8; BLK_MSG_MAX]> = ClaimOnceStatic::new([0u8; BLK_MSG_MAX]);
static VFS_TX_BUF: ClaimOnceStatic<[u8; VFS_BUF_MAX]> = ClaimOnceStatic::new([0u8; VFS_BUF_MAX]);
static VFS_RX_BUF: ClaimOnceStatic<[u8; VFS_BUF_MAX]> = ClaimOnceStatic::new([0u8; VFS_BUF_MAX]);
static DATA_SCRATCH: ClaimOnceStatic<[u8; VFS_MAX_INLINE_DATA]> =
    ClaimOnceStatic::new([0u8; VFS_MAX_INLINE_DATA]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _shut = syscall_system_shutdown(SLOT_SHUTDOWN, 0xFFFF);
    // SAFETY: Fallback trap if system shutdown returns unexpectedly.
    unsafe { asm!("ud2", options(noreturn)) }
}

fn fail(code: u32, detail0: u64, detail1: u64) -> ! {
    let _traced = syscall_trace(&TraceRecord::new(
        TRACE_QUAL_FAILED,
        TraceLevel::Error,
        0,
        &[u64::from(code), detail0, detail1, 0],
    ));
    let _shut = syscall_system_shutdown(SLOT_SHUTDOWN, code.max(1));
    // SAFETY: Fallback trap if system shutdown returns unexpectedly.
    unsafe { asm!("ud2", options(noreturn)) }
}

#[inline]
fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: `rdtsc` is an unprivileged x86_64 timestamp read with no memory side effects.
    unsafe {
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    (u64::from(hi) << 32) | u64::from(lo)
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
                let _waited = syscall_endpoint_wait(mask, u64::MAX);
            }
            Err(st) => fail(10, u64::from(slot.raw()), st as u64),
        }
    }
}

fn sleep_ms(ms: u64) {
    let _waited = syscall_endpoint_wait(SLOT_CTRL_REPLY.slot_bit(), ms.saturating_mul(1_000_000));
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
struct VfsEngineInfo {
    boot_mode: u32,
    tx_seq: u64,
    checkpoint_lsn: u64,
    head_lsn: u64,
    sb_gen: u64,
    total_blocks: u64,
    allocated_blocks: u64,
    volume_count: u32,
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
        fail(12, u64::from(tag), len as u64);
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

fn query_vfs_status(rx: &mut [u8]) -> VfsEngineInfo {
    if let Err(st) = syscall_send(
        SLOT_CORE_CTRL_SEND.slot(),
        CORE_CTRL_VFS_STATUS_TAG,
        &[],
        None,
        0,
    ) {
        fail(12, 0x80 | st as u64, 0);
    }
    let (tag, len) = wait_recv(SLOT_CTRL_REPLY, rx);
    if tag != CORE_CTRL_REPLY_TAG || len < 60 || read_u32(rx, 0) != 0 {
        fail(12, 0x90 | u64::from(tag), u64::from(read_u32(rx, 0)));
    }
    VfsEngineInfo {
        boot_mode: read_u32(rx, 4),
        tx_seq: read_u64(rx, 8),
        checkpoint_lsn: read_u64(rx, 16),
        head_lsn: read_u64(rx, 24),
        sb_gen: read_u64(rx, 32),
        total_blocks: read_u64(rx, 40),
        allocated_blocks: read_u64(rx, 48),
        volume_count: read_u32(rx, 56),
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
        fail(14, entry_ep, u64::from(read_u32(rx, 0)));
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
    for _ in 0..250 {
        let info = lookup_service(entry_ep, rx);
        if info.state == LifecycleState::Running as u32 && info.epoch >= min_epoch {
            return info;
        }
        sleep_ms(1);
    }
    let last = lookup_service(entry_ep, rx);
    fail(15, entry_ep, (last.epoch << 8) | u64::from(last.state));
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
        fail(16, u64::from(unit_slot), st as u64);
    }
    let (tag, len) = wait_recv(SLOT_CTRL_REPLY, rx);
    if tag != CORE_CTRL_REPLY_TAG || len < 16 || read_u32(rx, 0) != 0 {
        fail(17, u64::from(tag), u64::from(read_u32(rx, 0)));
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
        fail(19, entry_ep, u64::from(read_u32(rx, 0)));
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
        fail(21, entry_ep, u64::from(read_u32(rx, 0)));
    }
    (read_u64(rx, 8), read_u64(rx, 16))
}

fn revoke_vfs_mount(entry_ep: u64, target_slot: u32, rx: &mut [u8]) {
    let mut req = [0u8; 12];
    req[0..8].copy_from_slice(&entry_ep.to_le_bytes());
    req[8..12].copy_from_slice(&target_slot.to_le_bytes());
    if let Err(st) = syscall_send(
        SLOT_CORE_CTRL_SEND.slot(),
        CORE_CTRL_REVOKE_VFS_MOUNT_TAG,
        &req,
        None,
        0,
    ) {
        fail(22, u64::from(target_slot), st as u64);
    }
    let (tag, len) = wait_recv(SLOT_CTRL_REPLY, rx);
    if tag != CORE_CTRL_REPLY_TAG || len < 8 || read_u32(rx, 0) != 0 {
        fail(23, u64::from(tag), u64::from(read_u32(rx, 0)));
    }
}

fn send_trace_ctrl_via_core(cmd: &TraceCtrlCmd, tx: &mut [u8], rx: &mut [u8]) -> TraceCtrlReply {
    let wlen = cmd.encode_to_slice(tx).unwrap_or_else(|_| fail(24, 1, 0));
    if let Err(st) = syscall_send(
        SLOT_CORE_CTRL_SEND.slot(),
        CORE_CTRL_TRACE_CMD_TAG,
        &tx[..wlen],
        None,
        0,
    ) {
        fail(24, 2, st as u64);
    }
    let (tag, len) = wait_recv(SLOT_CTRL_REPLY, rx);
    if tag != CORE_CTRL_REPLY_TAG || len != TRACE_CTRL_REPLY_WIRE_SIZE {
        fail(25, u64::from(tag), len as u64);
    }
    TraceCtrlReply::decode_exact(&rx[..len]).unwrap_or_else(|_| fail(26, len as u64, 0))
}

fn echo_ping(
    send_slot: TypedSlot<EndpointSendRole>,
    recv_slot: TypedSlot<EndpointRecvRole>,
    msg: &[u8],
    rx: &mut [u8],
) -> u32 {
    if let Err(st) = syscall_send(send_slot.slot(), ECHO_PING_TAG, msg, None, 0) {
        fail(30, u64::from(send_slot.raw()), st as u64);
    }
    let (tag, len) = wait_recv(recv_slot, rx);
    if tag != ECHO_PONG_TAG || len != 4 + msg.len() || &rx[4..4 + msg.len()] != msg {
        fail(31, u64::from(tag), len as u64);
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
        fail(33, u64::from(tag), len as u64);
    }
    (read_i64(rx, 0), read_i64(rx, 8))
}

// ── Production 4 KiB CoW Merkle VFS Client Helpers ──

fn vfs_call<'a>(
    header: VfsRequestHeader,
    data: &[u8],
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &'a mut [u8; VFS_BUF_MAX],
) -> (VfsResponseHeader, &'a [u8]) {
    let env = VfsRequest { header, data };
    let wlen = encode_vfs_request(&env, vfs_tx).unwrap_or_else(|_| fail(40, 1, 0));
    if let Err(st) = syscall_send(SLOT_VFS_SEND.slot(), VFS_CMD_TAG, &vfs_tx[..wlen], None, 0) {
        fail(41, st as u64, 0);
    }
    let (tag, rlen) = wait_recv(SLOT_VFS_RECV, vfs_rx);
    if tag != VFS_REPLY_TAG || rlen > vfs_rx.len() {
        fail(42, u64::from(tag), rlen as u64);
    }
    let resp = decode_vfs_response(&vfs_rx[..rlen]).unwrap_or_else(|_| fail(43, rlen as u64, 0));
    (resp.header, resp.data)
}

fn fill_vfs_pattern(buf: &mut [u8], file_id: u64, seed: u64) {
    if buf.len() >= 16 {
        buf[0..8].copy_from_slice(&file_id.to_le_bytes());
        buf[8..16].copy_from_slice(&seed.to_le_bytes());
    }
    let base = (file_id.wrapping_mul(131) ^ seed.wrapping_mul(37)).to_le_bytes()[0];
    let skip = 16.min(buf.len());
    for (i, b) in buf.iter_mut().enumerate().skip(skip) {
        let hi = (i >> 8).to_le_bytes()[0];
        let lo = i.to_le_bytes()[0];
        *b = base.wrapping_add(hi.wrapping_mul(29)).wrapping_add(lo);
    }
}

fn verify_vfs_pattern(buf: &[u8], file_id: u64, seed: u64) -> bool {
    if buf.len() >= 16 && (read_u64(buf, 0) != file_id || read_u64(buf, 8) != seed) {
        return false;
    }
    let base = (file_id.wrapping_mul(131) ^ seed.wrapping_mul(37)).to_le_bytes()[0];
    for (i, &b) in buf.iter().enumerate().skip(16.min(buf.len())) {
        let hi = (i >> 8).to_le_bytes()[0];
        let lo = i.to_le_bytes()[0];
        let exp = base.wrapping_add(hi.wrapping_mul(29)).wrapping_add(lo);
        if b != exp {
            return false;
        }
    }
    true
}

fn verify_self_describing_vfs_pattern(buf: &[u8], expected_file_id: u64) -> bool {
    if buf.len() < 16 {
        return false;
    }
    let fid = read_u64(buf, 0);
    let seed = read_u64(buf, 8);
    fid == expected_file_id && verify_vfs_pattern(buf, fid, seed)
}

fn emit_merkle_root_usdt(root: &[u8; 32]) {
    let w0 = read_u64(root, 0);
    let w1 = read_u64(root, 8);
    let w2 = read_u64(root, 16);
    let w3 = read_u64(root, 24);
    let _traced0 = syscall_trace(&TraceRecord::new(
        TRACE_M4_MERKLE_ROOT,
        TraceLevel::Info,
        0,
        &[0, w0, w1, 0],
    ));
    let _traced1 = syscall_trace(&TraceRecord::new(
        TRACE_M4_MERKLE_ROOT,
        TraceLevel::Info,
        0,
        &[1, w2, w3, 0],
    ));
}

fn verify_prove_file(
    cap_slot: CapSlot,
    file_id: FileId,
    expected_byte_len: u64,
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
) -> [u8; 32] {
    let (hdr, payload) = vfs_call(
        VfsRequestHeader::ProveFile { cap_slot, file_id },
        &[],
        vfs_tx,
        vfs_rx,
    );
    let VfsResponseHeader::FileProof {
        file_id: got_fid,
        byte_len,
        file_merkle_root,
        domain_merkle_root,
        proof_depth,
        leaf_count,
    } = hdr
    else {
        fail(305, 1, 0);
    };
    if got_fid != file_id
        || byte_len != expected_byte_len
        || usize::from(proof_depth) > MAX_MERKLE_DEPTH
        || payload.len() != usize::from(proof_depth) * VFS_PROOF_STEP_WIRE_SIZE
    {
        fail(305, 2, byte_len);
    }
    let mut proof = MerkleProof {
        steps: [ProofStep::default(); MAX_MERKLE_DEPTH],
        len: proof_depth,
        leaf_count,
    };
    for (i, dst_step) in proof
        .steps
        .iter_mut()
        .enumerate()
        .take(usize::from(proof_depth))
    {
        let off = i * VFS_PROOF_STEP_WIRE_SIZE;
        let step = VfsProofStep::decode_exact(&payload[off..off + VFS_PROOF_STEP_WIRE_SIZE])
            .unwrap_or_else(|_| fail(305, 3, i as u64));
        *dst_step = step;
    }
    if !verify_proof(&file_merkle_root, &proof, &domain_merkle_root) {
        fail(305, 4, file_id.0);
    }
    domain_merkle_root
}

// ── Console Port-0 Helpers (used for `verify_vfs_powercut.sh` & M5 console check) ──

fn console_query_ports(req_id: u64, tx: &mut [u8], rx: &mut [u8]) -> ConsoleRespHeader {
    let req = ConsoleReqHeader {
        req_id,
        op: ConsoleOp::QueryPorts,
        port_id: 0,
        flags: 0,
    };
    let n = req
        .encode_to_slice(&mut tx[..CONSOLE_REQ_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(370, 1, 0));
    if let Err(st) = syscall_send(SLOT_CON_SEND.slot(), CONSOLE_REQ_TAG, &tx[..n], None, 0) {
        fail(370, 2, st as u64);
    }
    let (ctag, clen) = wait_recv(SLOT_CON_RECV, rx);
    if ctag != CONSOLE_RESP_TAG || clen != CONSOLE_RESP_HEADER_WIRE_SIZE {
        fail(370, 3, (u64::from(ctag) << 32) | clen as u64);
    }
    ConsoleRespHeader::decode_exact(&rx[..CONSOLE_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(370, 4, 0))
}

fn console_write_port0(req_id: u64, data: &[u8], tx: &mut [u8], rx: &mut [u8]) {
    let req = ConsoleReqHeader {
        req_id,
        op: ConsoleOp::WritePort,
        port_id: 0,
        flags: 0,
    };
    let hlen = req
        .encode_to_slice(&mut tx[..CONSOLE_REQ_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(372, 1, 0));
    tx[hlen..hlen + data.len()].copy_from_slice(data);
    if let Err(st) = syscall_send(
        SLOT_CON_SEND.slot(),
        CONSOLE_REQ_TAG,
        &tx[..hlen + data.len()],
        None,
        0,
    ) {
        fail(372, 2, st as u64);
    }
    let (tag, len) = wait_recv(SLOT_CON_RECV, rx);
    if tag != CONSOLE_RESP_TAG || len < CONSOLE_RESP_HEADER_WIRE_SIZE {
        fail(372, 3, u64::from(tag));
    }
    let resp = ConsoleRespHeader::decode_exact(&rx[..CONSOLE_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(372, 4, 0));
    if resp.req_id != req_id || resp.status != 0 {
        fail(372, 5, u64::from(resp.status));
    }
}

fn console_read_port0(req_id: u64, tx: &mut [u8], rx: &mut [u8]) -> usize {
    let req = ConsoleReqHeader {
        req_id,
        op: ConsoleOp::ReadPort,
        port_id: 0,
        flags: 0,
    };
    let hlen = req
        .encode_to_slice(&mut tx[..CONSOLE_REQ_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(373, 1, 0));
    if let Err(st) = syscall_send(SLOT_CON_SEND.slot(), CONSOLE_REQ_TAG, &tx[..hlen], None, 0) {
        fail(373, 2, st as u64);
    }
    let (tag, len) = wait_recv(SLOT_CON_RECV, rx);
    if tag != CONSOLE_RESP_TAG || len < CONSOLE_RESP_HEADER_WIRE_SIZE {
        fail(373, 3, u64::from(tag));
    }
    let resp = ConsoleRespHeader::decode_exact(&rx[..CONSOLE_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(373, 4, 0));
    if resp.req_id != req_id || resp.status != 0 {
        fail(373, 5, u64::from(resp.status));
    }
    len - CONSOLE_RESP_HEADER_WIRE_SIZE
}

// ── Compact no_std ASCII Formatter for Power-Cut Port 0 Protocol ──

struct LineBuf {
    buf: [u8; 384],
    len: usize,
}

impl LineBuf {
    const fn new() -> Self {
        Self {
            buf: [0u8; 384],
            len: 0,
        }
    }

    fn push_str(&mut self, s: &str) {
        let b = s.as_bytes();
        let take = b.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + take].copy_from_slice(&b[..take]);
        self.len += take;
    }

    fn push_u64(&mut self, mut v: u64) {
        let mut tmp = [0u8; 20];
        let mut n = 0usize;
        if v == 0 {
            self.push_str("0");
            return;
        }
        while v > 0 {
            let digit = (v % 10).to_le_bytes()[0];
            tmp[n] = b'0' + digit;
            v /= 10;
            n += 1;
        }
        while n > 0 {
            n -= 1;
            if self.len < self.buf.len() {
                self.buf[self.len] = tmp[n];
                self.len += 1;
            }
        }
    }

    fn push_hex32(&mut self, bytes: &[u8; 32]) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for &b in bytes {
            if self.len + 2 <= self.buf.len() {
                self.buf[self.len] = HEX[(b >> 4) as usize];
                self.buf[self.len + 1] = HEX[(b & 0x0F) as usize];
                self.len += 2;
            }
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

fn audit_powercut_recovery(
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
    rx: &mut [u8; 512],
) -> (u64, [u8; 32], u64, u64, u64, u64, VfsEngineInfo) {
    let tsc_start = read_tsc();
    let (mr_hdr, _) = vfs_call(
        VfsRequestHeader::MerkleRoot {
            cap_slot: SLOT_VFS_MOUNT.slot(),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    let VfsResponseHeader::MerkleRoot {
        tx_seq,
        merkle_root,
    } = mr_hdr
    else {
        fail(600, 1, 0);
    };

    let (sc_hdr, _) = vfs_call(
        VfsRequestHeader::Scrub {
            cap_slot: SLOT_VFS_MOUNT.slot(),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    let VfsResponseHeader::ScrubReport(scrub) = sc_hdr else {
        fail(600, 2, 0);
    };
    let scrub_clean = u64::from(scrub.is_clean());

    let mut data_ok = 1u64;
    let mut file101_len = 0u64;
    for fid in [101u64, 102, 103] {
        let (stat_hdr, _) = vfs_call(
            VfsRequestHeader::StatFile {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                file_id: FileId(fid),
            },
            &[],
            vfs_tx,
            vfs_rx,
        );
        if let VfsResponseHeader::FileStat(stat) = stat_hdr {
            if fid == 101 {
                file101_len = stat.byte_len;
            }
            let want = usize::try_from(stat.byte_len)
                .unwrap_or(VFS_MAX_INLINE_DATA)
                .min(VFS_MAX_INLINE_DATA);
            if want > 0 {
                let (read_hdr, read_data) = vfs_call(
                    VfsRequestHeader::ReadFileRange {
                        cap_slot: SLOT_VFS_MOUNT.slot(),
                        file_id: FileId(fid),
                        offset: 0,
                        max_len: u32::try_from(want).unwrap_or(u32::MAX),
                    },
                    &[],
                    vfs_tx,
                    vfs_rx,
                );
                match read_hdr {
                    VfsResponseHeader::ReadData { data_len, .. }
                        if data_len as usize == want
                            && read_data.len() == want
                            && verify_self_describing_vfs_pattern(read_data, fid) => {}
                    _ => {
                        data_ok = 0;
                    }
                }
            }
        }
    }
    let elapsed_us = read_tsc().saturating_sub(tsc_start) / 2_000;
    let vfs_st = query_vfs_status(rx);
    if vfs_st.tx_seq != tx_seq || vfs_st.total_blocks < 128 || vfs_st.volume_count == 0 {
        fail(600, 3, vfs_st.tx_seq);
    }
    (
        tx_seq,
        merkle_root,
        elapsed_us,
        scrub_clean,
        data_ok,
        file101_len,
        vfs_st,
    )
}

fn powercut_write_pattern(
    file_id: FileId,
    len: usize,
    seed: u64,
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
    scratch: &mut [u8; VFS_MAX_INLINE_DATA],
) -> VfsResponseHeader {
    let slice = &mut scratch[..len];
    fill_vfs_pattern(slice, file_id.0, seed);
    let data_len = u32::try_from(len).unwrap_or(u32::MAX);
    vfs_call(
        VfsRequestHeader::WriteFileRange {
            cap_slot: SLOT_VFS_MOUNT.slot(),
            file_id,
            offset: 0,
            flags: VFS_WRITE_TRUNCATE,
            data_len,
        },
        slice,
        vfs_tx,
        vfs_rx,
    )
    .0
}

fn execute_powercut_step(
    op_kind: u64,
    op_idx: u64,
    snap1_exists: &mut bool,
    file103_exists: &mut bool,
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
    scratch: &mut [u8; VFS_MAX_INLINE_DATA],
) -> VfsResponseHeader {
    let seed = op_idx + 1;
    match op_kind {
        0 => powercut_write_pattern(FileId(101), VFS_MAX_INLINE_DATA, seed, vfs_tx, vfs_rx, scratch),
        1 => powercut_write_pattern(FileId(102), 16_384, seed, vfs_tx, vfs_rx, scratch),
        2 => {
            let hdr_req = if *snap1_exists {
                VfsRequestHeader::DeleteSnapshot {
                    cap_slot: SLOT_VFS_MOUNT.slot(),
                    snap_id: SnapshotId(1),
                }
            } else {
                VfsRequestHeader::CreateSnapshot {
                    cap_slot: SLOT_VFS_MOUNT.slot(),
                    snap_id: SnapshotId(1),
                }
            };
            let res = vfs_call(hdr_req, &[], vfs_tx, vfs_rx).0;
            if matches!(res, VfsResponseHeader::Ok { .. }) {
                *snap1_exists = !*snap1_exists;
            }
            res
        }
        3 => powercut_write_pattern(FileId(101), 32_768, seed, vfs_tx, vfs_rx, scratch),
        4 => {
            let res = powercut_write_pattern(FileId(103), 8_192, seed, vfs_tx, vfs_rx, scratch);
            if matches!(res, VfsResponseHeader::Ok { .. }) {
                *file103_exists = true;
            }
            res
        }
        5 => {
            let res = if *file103_exists {
                vfs_call(
                    VfsRequestHeader::DeleteFile {
                        cap_slot: SLOT_VFS_MOUNT.slot(),
                        file_id: FileId(103),
                    },
                    &[],
                    vfs_tx,
                    vfs_rx,
                )
                .0
            } else {
                powercut_write_pattern(FileId(103), 4_096, seed, vfs_tx, vfs_rx, scratch)
            };
            if matches!(res, VfsResponseHeader::Ok { .. }) {
                *file103_exists = !*file103_exists;
            }
            res
        }
        6 => powercut_write_pattern(FileId(102), 24_576, seed, vfs_tx, vfs_rx, scratch),
        _ => vfs_call(
            VfsRequestHeader::Checkpoint {
                cap_slot: SLOT_VFS_MOUNT.slot(),
            },
            &[],
            vfs_tx,
            vfs_rx,
        )
        .0,
    }
}

fn finish_powercut_audit_only(
    tx_seq: u64,
    vfs_st: VfsEngineInfo,
    con_req_id: u64,
    tx: &mut [u8; 512],
    rx: &mut [u8; 512],
) -> ! {
    let mut done_line = LineBuf::new();
    done_line.push_str("AUDIT_OK tx_seq=");
    done_line.push_u64(tx_seq);
    done_line.push_str(" sb_gen=");
    done_line.push_u64(vfs_st.sb_gen);
    done_line.push_str(" head_lsn=");
    done_line.push_u64(vfs_st.head_lsn);
    done_line.push_str(" alloc=");
    done_line.push_u64(vfs_st.allocated_blocks);
    done_line.push_str("\n");
    console_write_port0(con_req_id, done_line.as_bytes(), tx, rx);
    let _shut = syscall_system_shutdown(SLOT_SHUTDOWN, 0);
    fail(699, 0, 0);
}

fn probe_powercut_initial_state(
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
) -> (bool, bool) {
    let snap1_exists = matches!(
        vfs_call(
            VfsRequestHeader::ReadSnapshotRange {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                snap_id: SnapshotId(1),
                file_id: FileId(101),
                offset: 0,
                max_len: 16,
            },
            &[],
            vfs_tx,
            vfs_rx,
        )
        .0,
        VfsResponseHeader::ReadData { .. } | VfsResponseHeader::Err(StorageError::FileNotFound)
    );
    let file103_exists = matches!(
        vfs_call(
            VfsRequestHeader::StatFile {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                file_id: FileId(103),
            },
            &[],
            vfs_tx,
            vfs_rx,
        )
        .0,
        VfsResponseHeader::FileStat(_)
    );
    (snap1_exists, file103_exists)
}

/// 100-Iteration Real External Host `SIGKILL` Power-Cut Torture Mode (`QA-033 §3c`).
fn run_vfs_powercut_mode(
    audit_only: bool,
    tx: &mut [u8; 512],
    rx: &mut [u8; 512],
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
    scratch: &mut [u8; VFS_MAX_INLINE_DATA],
) -> ! {
    let mut con_req_id = 100u64;
    let (mut tx_seq, merkle_root, elapsed_us, scrub_clean, data_ok, file101_len, mut vfs_st) =
        audit_powercut_recovery(vfs_tx, vfs_rx, rx);

    let mut line = LineBuf::new();
    line.push_str("RECOVERED elapsed_us=");
    line.push_u64(elapsed_us);
    line.push_str(" tx_seq=");
    line.push_u64(tx_seq);
    line.push_str(" sb_gen=");
    line.push_u64(vfs_st.sb_gen);
    line.push_str(" head_lsn=");
    line.push_u64(vfs_st.head_lsn);
    line.push_str(" ckpt_lsn=");
    line.push_u64(vfs_st.checkpoint_lsn);
    line.push_str(" alloc=");
    line.push_u64(vfs_st.allocated_blocks);
    line.push_str(" scrub_clean=");
    line.push_u64(scrub_clean);
    line.push_str(" data_ok=");
    line.push_u64(data_ok);
    line.push_str(" merkle=");
    line.push_hex32(&merkle_root);
    line.push_str("\n");
    con_req_id += 1;
    console_write_port0(con_req_id, line.as_bytes(), tx, rx);

    if audit_only {
        if file101_len > 0 {
            let _root =
                verify_prove_file(SLOT_VFS_MOUNT.slot(), FileId(101), file101_len, vfs_tx, vfs_rx);
        }
        finish_powercut_audit_only(tx_seq, vfs_st, con_req_id + 1, tx, rx);
    }

    let (mut snap1_exists, mut file103_exists) = probe_powercut_initial_state(vfs_tx, vfs_rx);

    let mut op_idx = tx_seq;
    loop {
        let op_kind = op_idx % 8;
        let mut start_line = LineBuf::new();
        start_line.push_str("START tx_before=");
        start_line.push_u64(tx_seq);
        start_line.push_str(" sb_before=");
        start_line.push_u64(vfs_st.sb_gen);
        start_line.push_str(" op=");
        start_line.push_u64(op_kind);
        start_line.push_str("\n");
        con_req_id += 1;
        console_write_port0(con_req_id, start_line.as_bytes(), tx, rx);

        let hdr = execute_powercut_step(
            op_kind,
            op_idx,
            &mut snap1_exists,
            &mut file103_exists,
            vfs_tx,
            vfs_rx,
            scratch,
        );
        let VfsResponseHeader::Ok {
            tx_seq: new_tx,
            merkle_root: new_root,
        } = hdr
        else {
            fail(610, op_kind, op_idx);
        };
        tx_seq = new_tx;
        vfs_st = query_vfs_status(rx);

        let mut ack_line = LineBuf::new();
        ack_line.push_str("ACK tx_seq=");
        ack_line.push_u64(tx_seq);
        ack_line.push_str(" sb_gen=");
        ack_line.push_u64(vfs_st.sb_gen);
        ack_line.push_str(" head_lsn=");
        ack_line.push_u64(vfs_st.head_lsn);
        ack_line.push_str(" alloc=");
        ack_line.push_u64(vfs_st.allocated_blocks);
        ack_line.push_str(" merkle=");
        ack_line.push_hex32(&new_root);
        ack_line.push_str("\n");
        con_req_id += 1;
        console_write_port0(con_req_id, ack_line.as_bytes(), tx, rx);

        op_idx = op_idx.wrapping_add(1);
    }
}

/// Detect whether `scripts/verify_vfs_powercut.sh` attached Port 0 (`halos.powercut`).
/// On all normal boots `(aux & QUERY_AUX_PORT0_ADDED) == 0`, returning immediately with 0 wait!
fn maybe_enter_powercut_mode(
    tx: &mut [u8; 512],
    rx: &mut [u8; 512],
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
    scratch: &mut [u8; VFS_MAX_INLINE_DATA],
) {
    let q = console_query_ports(90, tx, rx);
    if q.status != 0 || !ConsoleRespHeader::query_aux_has_port0(q.aux) {
        return;
    }

    // Port 0 (`halos.powercut`) is attached! Wait for host handshake line (`POWERCUT` or `POWERCUT_AUDIT`).
    let mut cmd_buf = [0u8; 64];
    let mut cmd_len = 0usize;
    let mut req_id = 91u64;
    for _ in 0..2000 {
        req_id += 1;
        let got = console_read_port0(req_id, tx, rx);
        if got > 0 {
            let chunk = &rx[CONSOLE_RESP_HEADER_WIRE_SIZE..CONSOLE_RESP_HEADER_WIRE_SIZE + got];
            for &b in chunk {
                if b == b'\n' || b == b'\r' {
                    if cmd_len > 0 {
                        if &cmd_buf[..cmd_len] == b"POWERCUT" {
                            run_vfs_powercut_mode(false, tx, rx, vfs_tx, vfs_rx, scratch);
                        }
                        if &cmd_buf[..cmd_len] == b"POWERCUT_AUDIT" {
                            run_vfs_powercut_mode(true, tx, rx, vfs_tx, vfs_rx, scratch);
                        }
                        cmd_len = 0;
                    }
                } else if cmd_len < cmd_buf.len() {
                    cmd_buf[cmd_len] = b;
                    cmd_len += 1;
                }
            }
        } else {
            sleep_ms(1);
        }
    }
}

fn run_suite2_actors_and_rehydration(rx: &mut [u8; 512]) {
    let c1 = echo_ping(SLOT_ECHO_SEND, SLOT_ECHO_RECV, b"HALOS-V06-ECHO-1", rx);
    let c2 = echo_ping(SLOT_ECHO_SEND, SLOT_ECHO_RECV, b"HALOS-V06-ECHO-2", rx);
    if c1 != 2 || c2 != 3 {
        fail(200, u64::from(c1), u64::from(c2));
    }
    let (echo_old_ep, echo_new_ep, echo_cap_len, echo_va) = rehydrate_service(EP_ECHO_STACKLESS, rx);
    if echo_old_ep != 1 || echo_new_ep != 2 || echo_cap_len <= 56 || echo_va == 0 {
        fail(201, echo_old_ep, echo_new_ep);
    }
    let c3 = echo_ping(SLOT_ECHO_SEND, SLOT_ECHO_RECV, b"HALOS-V06-REHYDRATED", rx);
    if c3 != 4 {
        fail(202, u64::from(c3), 4);
    }

    let (r_cnt1, r_step1) = rune_sl_add(7, 3, rx);
    if r_cnt1 != 22 || r_step1 != 8 {
        fail(210, r_cnt1.cast_unsigned(), r_step1.cast_unsigned());
    }
    let (r_old_ep, r_new_ep, r_cap_len, r_va) = rehydrate_service(EP_RUNE_STACKLESS, rx);
    if r_old_ep != 1 || r_new_ep != 2 || r_cap_len <= 56 || r_va == 0 {
        fail(211, r_old_ep, r_new_ep);
    }
    let (r_cnt2, r_step2) = rune_sl_add(4, 2, rx);
    if r_cnt2 != 34 || r_step2 != 10 {
        fail(212, r_cnt2.cast_unsigned(), r_step2.cast_unsigned());
    }

    let sf_req = 2u32.to_le_bytes();
    if let Err(st) = syscall_send(SLOT_RUNE_SF_SEND.slot(), RUNE_SF_RUN_TAG, &sf_req, None, 0) {
        fail(220, st as u64, 0);
    }
    let (sf_tag, sf_len) = wait_recv(SLOT_RUNE_SF_RECV, rx);
    if sf_tag != RUNE_SF_REPLY_TAG || sf_len < 24 {
        fail(221, u64::from(sf_tag), sf_len as u64);
    }
    let sf_status = read_u32(rx, 0);
    let sf_cap_st = read_u32(rx, 4);
    let sf_unit_len = read_u64(rx, 8);
    let sf_result = read_i64(rx, 16);
    let expected_res = 55 + i64::try_from(sf_unit_len).unwrap_or(0);
    if sf_status != 0 || sf_cap_st != 0 || sf_unit_len == 0 || sf_result != expected_res {
        fail(222, u64::from(sf_status), sf_result.cast_unsigned());
    }

    let _traced = syscall_trace(&TraceRecord::new(
        TRACE_QUAL_ACTORS_REHYDRATION_OK,
        TraceLevel::Info,
        0,
        &[
            u64::from(c3),
            r_cnt2.cast_unsigned(),
            sf_result.cast_unsigned(),
            echo_va,
        ],
    ));
}

fn run_suite3_boot1_writes(
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
    scratch: &mut [u8; VFS_MAX_INLINE_DATA],
) {
    let max_inline_u32 = u32::try_from(VFS_MAX_INLINE_DATA).unwrap_or(u32::MAX);

    let f1_slice = &mut scratch[..64];
    fill_vfs_pattern(f1_slice, 1, 1001);
    let (h, _) = vfs_call(
        VfsRequestHeader::WriteFileRange {
            cap_slot: SLOT_VFS_MOUNT.slot(),
            file_id: FileId(1),
            offset: 0,
            flags: VFS_WRITE_TRUNCATE,
            data_len: 64,
        },
        f1_slice,
        vfs_tx,
        vfs_rx,
    );
    if !matches!(h, VfsResponseHeader::Ok { .. }) {
        fail(301, 1, 0);
    }

    let f2_v1 = &mut scratch[..4_096];
    fill_vfs_pattern(f2_v1, 2, 2001);
    let (h, _) = vfs_call(
        VfsRequestHeader::WriteFileRange {
            cap_slot: SLOT_VFS_MOUNT.slot(),
            file_id: FileId(2),
            offset: 0,
            flags: VFS_WRITE_TRUNCATE,
            data_len: 4_096,
        },
        f2_v1,
        vfs_tx,
        vfs_rx,
    );
    if !matches!(h, VfsResponseHeader::Ok { .. }) {
        fail(301, 2, 0);
    }

    fill_vfs_pattern(scratch, 3, 3001);
    let (h, _) = vfs_call(
        VfsRequestHeader::WriteFileRange {
            cap_slot: SLOT_VFS_MOUNT.slot(),
            file_id: FileId(3),
            offset: 0,
            flags: VFS_WRITE_TRUNCATE,
            data_len: max_inline_u32,
        },
        scratch,
        vfs_tx,
        vfs_rx,
    );
    if !matches!(h, VfsResponseHeader::Ok { .. }) {
        fail(301, 3, 0);
    }
    let tail_slice = &mut scratch[..4_096];
    fill_vfs_pattern(tail_slice, 3, 3002);
    let (h, _) = vfs_call(
        VfsRequestHeader::WriteFileRange {
            cap_slot: SLOT_VFS_MOUNT.slot(),
            file_id: FileId(3),
            offset: VFS_MAX_INLINE_DATA as u64,
            flags: 0,
            data_len: 4_096,
        },
        tail_slice,
        vfs_tx,
        vfs_rx,
    );
    if !matches!(h, VfsResponseHeader::Ok { .. }) {
        fail(301, 4, 0);
    }
    let (st3, _) = vfs_call(
        VfsRequestHeader::StatFile {
            cap_slot: SLOT_VFS_MOUNT.slot(),
            file_id: FileId(3),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    match st3 {
        VfsResponseHeader::FileStat(s) if s.byte_len == 65_536 && s.extent_count == 16 => {}
        _ => fail(301, 5, 0),
    }
}

fn vfs_expect_ok(
    hdr: VfsRequestHeader,
    data: &[u8],
    step: u32,
    sub: u64,
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
) {
    let (resp, _) = vfs_call(hdr, data, vfs_tx, vfs_rx);
    if !matches!(resp, VfsResponseHeader::Ok { .. }) {
        fail(step, sub, 0);
    }
}

fn vfs_snap_op(
    hdr: VfsRequestHeader,
    sub: u64,
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
) {
    vfs_expect_ok(hdr, &[], 302, sub, vfs_tx, vfs_rx);
}

fn run_suite3_boot1_snapshots(
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
    scratch: &mut [u8; VFS_MAX_INLINE_DATA],
) {
    let cap = SLOT_VFS_MOUNT.slot();
    vfs_snap_op(
        VfsRequestHeader::CreateSnapshot {
            cap_slot: cap,
            snap_id: SnapshotId(1),
        },
        1,
        vfs_tx,
        vfs_rx,
    );
    let f2_v2 = &mut scratch[..4_096];
    fill_vfs_pattern(f2_v2, 2, 2002);
    vfs_expect_ok(
        VfsRequestHeader::WriteFileRange {
            cap_slot: cap,
            file_id: FileId(2),
            offset: 0,
            flags: VFS_WRITE_TRUNCATE,
            data_len: 4_096,
        },
        f2_v2,
        302,
        2,
        vfs_tx,
        vfs_rx,
    );
    let (rd_snap, snap_data) = vfs_call(
        VfsRequestHeader::ReadSnapshotRange {
            cap_slot: cap,
            snap_id: SnapshotId(1),
            file_id: FileId(2),
            offset: 0,
            max_len: 4_096,
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    if !matches!(rd_snap, VfsResponseHeader::ReadData { data_len: 4_096, .. })
        || !verify_vfs_pattern(snap_data, 2, 2001)
    {
        fail(302, 3, 0);
    }
    vfs_snap_op(
        VfsRequestHeader::CreateSnapshot {
            cap_slot: cap,
            snap_id: SnapshotId(2),
        },
        4,
        vfs_tx,
        vfs_rx,
    );
    vfs_snap_op(
        VfsRequestHeader::RestoreSnapshot {
            cap_slot: cap,
            snap_id: SnapshotId(1),
        },
        5,
        vfs_tx,
        vfs_rx,
    );
    let (rd_r1, d_r1) = vfs_call(
        VfsRequestHeader::ReadFileRange {
            cap_slot: cap,
            file_id: FileId(2),
            offset: 0,
            max_len: 4_096,
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    if !matches!(rd_r1, VfsResponseHeader::ReadData { data_len: 4_096, .. })
        || !verify_vfs_pattern(d_r1, 2, 2001)
    {
        fail(302, 6, 0);
    }
    vfs_snap_op(
        VfsRequestHeader::RestoreSnapshot {
            cap_slot: cap,
            snap_id: SnapshotId(2),
        },
        7,
        vfs_tx,
        vfs_rx,
    );
    vfs_snap_op(
        VfsRequestHeader::DeleteSnapshot {
            cap_slot: cap,
            snap_id: SnapshotId(2),
        },
        8,
        vfs_tx,
        vfs_rx,
    );
}

fn run_suite3_boot1_writes_and_snapshots(
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
    scratch: &mut [u8; VFS_MAX_INLINE_DATA],
) {
    run_suite3_boot1_writes(vfs_tx, vfs_rx, scratch);
    run_suite3_boot1_snapshots(vfs_tx, vfs_rx, scratch);
}

fn run_suite3_boot1_cap_confinement(
    rx: &mut [u8; 512],
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
) {
    let (forged_hdr, _) = vfs_call(
        VfsRequestHeader::MerkleRoot {
            cap_slot: CapSlot(31),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    if forged_hdr != VfsResponseHeader::Err(StorageError::InvalidCapability) {
        fail(306, 1, 0);
    }

    let claimed = SLOT_VFS_MOUNT.raw().to_le_bytes();
    if let Err(st) = syscall_send(
        SLOT_ECHO_SEND.slot(),
        ECHO_VFS_CROSS_DOMAIN_ATTACK_TAG,
        &claimed,
        None,
        0,
    ) {
        fail(306, 2, st as u64);
    }
    let (xtag, xlen) = wait_recv(SLOT_ECHO_RECV, rx);
    if xtag != ECHO_VFS_CROSS_DOMAIN_REPLY_TAG
        || xlen < 8
        || read_u32(rx, 0) != 1
        || read_u32(rx, 4) != StorageError::InvalidCapability as u32
    {
        fail(306, 3, u64::from(read_u32(rx, 4)));
    }

    let (ro_ok, _) = vfs_call(
        VfsRequestHeader::MerkleRoot {
            cap_slot: SLOT_VFS_MOUNT_REVOKABLE.slot(),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    if !matches!(ro_ok, VfsResponseHeader::MerkleRoot { .. }) {
        fail(306, 4, 0);
    }
    let (ro_deny, _) = vfs_call(
        VfsRequestHeader::WriteFileRange {
            cap_slot: SLOT_VFS_MOUNT_REVOKABLE.slot(),
            file_id: FileId(99),
            offset: 0,
            flags: 0,
            data_len: 16,
        },
        &[0xAA; 16],
        vfs_tx,
        vfs_rx,
    );
    if ro_deny != VfsResponseHeader::Err(StorageError::InsufficientRights) {
        fail(306, 5, 0);
    }

    revoke_vfs_mount(EP_QUAL_RUNNER, SLOT_VFS_MOUNT_REVOKABLE.raw(), rx);
    let (rev_deny, _) = vfs_call(
        VfsRequestHeader::MerkleRoot {
            cap_slot: SLOT_VFS_MOUNT_REVOKABLE.slot(),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    if rev_deny != VfsResponseHeader::Err(StorageError::InvalidCapability) {
        fail(306, 6, 0);
    }
}

fn run_suite3_boot1_confinement_and_crash(
    tx: &mut [u8; 512],
    rx: &mut [u8; 512],
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
    scratch: &mut [u8; VFS_MAX_INLINE_DATA],
) {
    let _proved = verify_prove_file(SLOT_VFS_MOUNT.slot(), FileId(3), 65_536, vfs_tx, vfs_rx);
    let (sc_hdr, _) = vfs_call(
        VfsRequestHeader::Scrub {
            cap_slot: SLOT_VFS_MOUNT.slot(),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    match sc_hdr {
        VfsResponseHeader::ScrubReport(r)
            if r.is_clean() && r.blocks_checked > 0 && r.live_files == 3 && r.snapshots == 1 => {}
        _ => fail(303, 1, 0),
    }
    let (ck_hdr, _) = vfs_call(
        VfsRequestHeader::Checkpoint {
            cap_slot: SLOT_VFS_MOUNT.slot(),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    if !matches!(ck_hdr, VfsResponseHeader::Ok { .. }) {
        fail(303, 2, 0);
    }

    run_suite3_boot1_cap_confinement(rx, vfs_tx, vfs_rx);

    #[cfg(feature = "fault-injection")]
    run_suite3_boot1_blk_crash(tx, rx, vfs_tx, vfs_rx, scratch);
    #[cfg(not(feature = "fault-injection"))]
    {
        _ = (tx, scratch);
    }

    let (mr1, _) = vfs_call(
        VfsRequestHeader::MerkleRoot {
            cap_slot: SLOT_VFS_MOUNT.slot(),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    let VfsResponseHeader::MerkleRoot {
        tx_seq: boot1_tx,
        merkle_root: boot1_root,
    } = mr1
    else {
        fail(313, 1, 0);
    };
    emit_merkle_root_usdt(&boot1_root);
    let _traced = syscall_trace(&TraceRecord::new(
        TRACE_M4_BOOT1_FORMATTED,
        TraceLevel::Info,
        0,
        &[boot1_tx, read_u64(&boot1_root, 0), read_u64(&boot1_root, 8), 0],
    ));
}

#[cfg(feature = "fault-injection")]
fn run_suite3_boot1_blk_crash(
    tx: &mut [u8; 512],
    rx: &mut [u8; 512],
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
    scratch: &mut [u8; VFS_MAX_INLINE_DATA],
) {
    let max_inline_u32 = u32::try_from(VFS_MAX_INLINE_DATA).unwrap_or(u32::MAX);
    halos_abi::mark_fault_injection_active();
    let blk_before = lookup_service(EP_VIRTIO_BLK, rx);

    fill_vfs_pattern(scratch, 4, 4001);
    let req = VfsRequest {
        header: VfsRequestHeader::WriteFileRange {
            cap_slot: SLOT_VFS_MOUNT.slot(),
            file_id: FileId(4),
            offset: 0,
            flags: VFS_WRITE_TRUNCATE,
            data_len: max_inline_u32,
        },
        data: scratch,
    };
    let wlen = encode_vfs_request(&req, vfs_tx).unwrap_or_else(|_| fail(310, 1, 0));
    if let Err(st) = syscall_send(SLOT_VFS_SEND.slot(), VFS_CMD_TAG, &vfs_tx[..wlen], None, 0) {
        fail(310, 2, st as u64);
    }

    let fault_req = BlkReqHeader {
        req_id: 0xDEAD_0001,
        op: BlkOp::FaultTrigger,
        block_idx: 0,
    };
    let flen = fault_req
        .encode_to_slice(&mut tx[..BLK_REQ_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(310, 3, 0));
    if let Err(st) = syscall_send(SLOT_BLK_SEND.slot(), BLK_REQ_TAG, &tx[..flen], None, 0) {
        fail(310, 4, st as u64);
    }

    let (rtag, rlen) = wait_recv(SLOT_VFS_RECV, vfs_rx);
    if rtag != VFS_REPLY_TAG {
        fail(311, u64::from(rtag), rlen as u64);
    }
    let resp = decode_vfs_response(&vfs_rx[..rlen]).unwrap_or_else(|_| fail(311, 2, rlen as u64));
    let VfsResponseHeader::Ok { tx_seq: f4_tx, .. } = resp.header else {
        fail(311, 3, 0);
    };

    let blk_after = wait_service_epoch_running(EP_VIRTIO_BLK, blk_before.epoch + 1, rx);

    let (rd4, d4) = vfs_call(
        VfsRequestHeader::ReadFileRange {
            cap_slot: SLOT_VFS_MOUNT.slot(),
            file_id: FileId(4),
            offset: 0,
            max_len: max_inline_u32,
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    if !matches!(
        rd4,
        VfsResponseHeader::ReadData { data_len, .. } if data_len as usize == VFS_MAX_INLINE_DATA
    ) || !verify_vfs_pattern(d4, 4, 4001)
    {
        fail(312, 1, 0);
    }
    let (sc4, _) = vfs_call(
        VfsRequestHeader::Scrub {
            cap_slot: SLOT_VFS_MOUNT.slot(),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    if !matches!(sc4, VfsResponseHeader::ScrubReport(r) if r.is_clean()) {
        fail(312, 2, 0);
    }
    let _traced = syscall_trace(&TraceRecord::new(
        TRACE_M4_GATE2_BLK_CRASH_RECOVERED,
        TraceLevel::Info,
        0,
        &[blk_before.epoch, blk_after.epoch, f4_tx, 0],
    ));
}

fn verify_boot2_file_range(
    file_id: u64,
    offset: u64,
    len: u32,
    seed: u64,
    sub: u64,
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
) {
    let (hdr, data) = vfs_call(
        VfsRequestHeader::ReadFileRange {
            cap_slot: SLOT_VFS_MOUNT.slot(),
            file_id: FileId(file_id),
            offset,
            max_len: len,
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    if !matches!(hdr, VfsResponseHeader::ReadData { data_len, .. } if data_len == len)
        || !verify_vfs_pattern(data, file_id, seed)
    {
        fail(321, sub, 0);
    }
}

fn verify_suite3_boot2_reads(
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
) {
    let max_inline_u32 = u32::try_from(VFS_MAX_INLINE_DATA).unwrap_or(u32::MAX);

    verify_boot2_file_range(1, 0, 64, 1001, 1, vfs_tx, vfs_rx);
    verify_boot2_file_range(2, 0, 4_096, 2002, 2, vfs_tx, vfs_rx);

    let (snap_hdr, snap_data) = vfs_call(
        VfsRequestHeader::ReadSnapshotRange {
            cap_slot: SLOT_VFS_MOUNT.slot(),
            snap_id: SnapshotId(1),
            file_id: FileId(2),
            offset: 0,
            max_len: 4_096,
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    if !matches!(snap_hdr, VfsResponseHeader::ReadData { data_len: 4_096, .. })
        || !verify_vfs_pattern(snap_data, 2, 2001)
    {
        fail(321, 3, 0);
    }

    verify_boot2_file_range(3, 0, max_inline_u32, 3001, 4, vfs_tx, vfs_rx);
    verify_boot2_file_range(3, VFS_MAX_INLINE_DATA as u64, 4_096, 3002, 5, vfs_tx, vfs_rx);

    #[cfg(feature = "fault-injection")]
    verify_boot2_file_range(4, 0, max_inline_u32, 4001, 6, vfs_tx, vfs_rx);
}

fn run_suite3_boot2_recovery(
    vfs_init_status: VfsEngineInfo,
    vfs_tx: &mut [u8; VFS_BUF_MAX],
    vfs_rx: &mut [u8; VFS_BUF_MAX],
    scratch: &mut [u8; VFS_MAX_INLINE_DATA],
) {
    let (mr2, _) = vfs_call(
        VfsRequestHeader::MerkleRoot {
            cap_slot: SLOT_VFS_MOUNT.slot(),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    let VfsResponseHeader::MerkleRoot {
        tx_seq: boot2_tx,
        merkle_root: boot2_root,
    } = mr2
    else {
        fail(320, 1, 0);
    };
    emit_merkle_root_usdt(&boot2_root);

    verify_suite3_boot2_reads(vfs_tx, vfs_rx);

    let proved_root = verify_prove_file(SLOT_VFS_MOUNT.slot(), FileId(3), 65_536, vfs_tx, vfs_rx);
    if proved_root != boot2_root {
        fail(322, 1, 0);
    }
    let (sc2, _) = vfs_call(
        VfsRequestHeader::Scrub {
            cap_slot: SLOT_VFS_MOUNT.slot(),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    if !matches!(sc2, VfsResponseHeader::ScrubReport(r) if r.is_clean()) {
        fail(322, 2, 0);
    }

    let f5 = &mut scratch[..4_096];
    fill_vfs_pattern(f5, 5, 5001);
    let (wr5, _) = vfs_call(
        VfsRequestHeader::WriteFileRange {
            cap_slot: SLOT_VFS_MOUNT.slot(),
            file_id: FileId(5),
            offset: 0,
            flags: VFS_WRITE_TRUNCATE,
            data_len: 4_096,
        },
        f5,
        vfs_tx,
        vfs_rx,
    );
    if !matches!(wr5, VfsResponseHeader::Ok { .. }) {
        fail(323, 1, 0);
    }
    let (ck2, _) = vfs_call(
        VfsRequestHeader::Checkpoint {
            cap_slot: SLOT_VFS_MOUNT.slot(),
        },
        &[],
        vfs_tx,
        vfs_rx,
    );
    if !matches!(ck2, VfsResponseHeader::Ok { .. }) {
        fail(323, 2, 0);
    }
    let _traced = syscall_trace(&TraceRecord::new(
        TRACE_M4_BOOT2_RECOVERED,
        TraceLevel::Info,
        0,
        &[boot2_tx, vfs_init_status.sb_gen, vfs_init_status.head_lsn, 0],
    ));
}

#[cfg(feature = "fault-injection")]
fn run_suite4_otp_and_core_recovery(rx: &mut [u8; 512]) -> u32 {
    if echo_ping(SLOT_G2A_SEND, SLOT_G2A_RECV, b"G2A-PRE", rx) != 2
        || echo_ping(SLOT_G2B_SEND, SLOT_G2B_RECV, b"G2B-PRE", rx) != 2
    {
        fail(400, 0, 0);
    }
    let first_g2_pre = lookup_service(EP_WORKER_G2_A, rx);
    let second_g2_pre = lookup_service(EP_WORKER_G2_B, rx);
    let _sent = syscall_send(SLOT_G2A_SEND.slot(), ECHO_FAULT_TAG, &[], None, 0);
    let _a = wait_service_epoch_running(EP_WORKER_G2_A, first_g2_pre.epoch + 1, rx);
    let _b = wait_service_epoch_running(EP_WORKER_G2_B, second_g2_pre.epoch + 1, rx);
    if echo_ping(SLOT_G2A_SEND, SLOT_G2A_RECV, b"G2A-POST", rx) != 2
        || echo_ping(SLOT_G2B_SEND, SLOT_G2B_RECV, b"G2B-POST", rx) != 2
    {
        fail(401, 0, 0);
    }

    if echo_ping(SLOT_G3A_SEND, SLOT_G3A_RECV, b"G3A-PRE", rx) != 2
        || echo_ping(SLOT_G3B_SEND, SLOT_G3B_RECV, b"G3B-PRE", rx) != 2
    {
        fail(410, 0, 0);
    }
    let first_g3_pre = lookup_service(EP_WORKER_G3_A, rx);
    let second_g3_pre = lookup_service(EP_WORKER_G3_B, rx);
    let _sent = syscall_send(SLOT_G3B_SEND.slot(), ECHO_FAULT_TAG, &[], None, 0);
    let second_g3_mid = wait_service_epoch_running(EP_WORKER_G3_B, second_g3_pre.epoch + 1, rx);
    let first_g3_mid = lookup_service(EP_WORKER_G3_A, rx);
    if first_g3_mid.epoch != first_g3_pre.epoch
        || echo_ping(SLOT_G3A_SEND, SLOT_G3A_RECV, b"G3A-SPARED", rx) != 3
    {
        fail(411, first_g3_mid.epoch, first_g3_pre.epoch);
    }
    let _sent = syscall_send(SLOT_G3A_SEND.slot(), ECHO_FAULT_TAG, &[], None, 0);
    let _a = wait_service_epoch_running(EP_WORKER_G3_A, first_g3_mid.epoch + 1, rx);
    let _b = wait_service_epoch_running(EP_WORKER_G3_B, second_g3_mid.epoch + 1, rx);
    if echo_ping(SLOT_G3A_SEND, SLOT_G3A_RECV, b"G3A-POST", rx) != 2
        || echo_ping(SLOT_G3B_SEND, SLOT_G3B_RECV, b"G3B-POST", rx) != 2
    {
        fail(412, 0, 0);
    }

    let policy_v2_len = hotswap_policy(4, rx);
    if policy_v2_len == 0 {
        fail(420, 0, 0);
    }

    let echo_pre = lookup_service(EP_ECHO_STACKLESS, rx);
    let _sent = syscall_send(SLOT_ECHO_SEND.slot(), ECHO_FAULT_TAG, &[], None, 0);
    let _sent_core = syscall_send(
        SLOT_CORE_CTRL_SEND.slot(),
        CORE_FAULT_TRIGGER_TAG,
        &[],
        None,
        0,
    );

    let mut recovered_status = None;
    for _ in 0..250 {
        sleep_ms(1);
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
        fail(431, echo_post.epoch, u64::from(echo_post_cnt));
    }
    let _traced = syscall_trace(&TraceRecord::new(
        TRACE_QUAL_OTP_AND_CORE_RECOVERY_OK,
        TraceLevel::Info,
        0,
        &[
            u64::from(rec_st.recovery_count),
            rec_st.core_epoch,
            u64::from(rec_st.active_bank),
            echo_post.epoch,
        ],
    ));
    rec_st.recovery_count
}

fn verify_suite5_echo_scope_isolation(rx: &mut [u8; 512]) -> (u32, u32, u64) {
    let (echo_pid, _) = rebind_trace_session(EP_ECHO_STACKLESS, 3, 2, rx);
    let mut scope_req = [0u8; 16];
    scope_req[0..4].copy_from_slice(&3u32.to_le_bytes());
    scope_req[4..12].copy_from_slice(&echo_pid.to_le_bytes());
    scope_req[12..16].copy_from_slice(&0u32.to_le_bytes());
    if let Err(st) = syscall_send(SLOT_ECHO_SEND.slot(), ECHO_SCOPE_PROOF_TAG, &scope_req, None, 0)
    {
        fail(510, st as u64, 0);
    }
    let (mode0_tag, mode0_len) = wait_recv(SLOT_ECHO_RECV, rx);
    if mode0_tag != ECHO_SCOPE_PROOF_REPLY_TAG || mode0_len < 24 || read_u32(rx, 4) == 0 {
        fail(511, u64::from(mode0_tag), u64::from(read_u32(rx, 4)));
    }

    let (echo_pid_check, _) = rebind_trace_session(EP_ECHO_STACKLESS, 3, 1, rx);
    if echo_pid_check != echo_pid {
        fail(512, echo_pid_check, echo_pid);
    }
    let _ping = echo_ping(SLOT_ECHO_SEND, SLOT_ECHO_RECV, b"HTRACE-V2-TRAFFIC", rx);
    for seq in 0..64u64 {
        let _traced = syscall_trace(&TraceRecord::new(
            TRACE_HTRACE_NORMAL_USDT,
            TraceLevel::Info,
            0,
            &[seq, 1, 0, 0],
        ));
    }
    scope_req[12..16].copy_from_slice(&1u32.to_le_bytes());
    if let Err(st) = syscall_send(SLOT_ECHO_SEND.slot(), ECHO_SCOPE_PROOF_TAG, &scope_req, None, 0)
    {
        fail(513, st as u64, 0);
    }
    let (mode1_tag, mode1_len) = wait_recv(SLOT_ECHO_RECV, rx);
    if mode1_tag != ECHO_SCOPE_PROOF_REPLY_TAG || mode1_len < 24 {
        fail(514, u64::from(mode1_tag), mode1_len as u64);
    }
    let drain_st = read_u32(rx, 0);
    let config_st = read_u32(rx, 4);
    let own_events = read_u32(rx, 8);
    let foreign_leaks = read_u32(rx, 12);
    let missed = read_u64(rx, 16);
    if drain_st != 0 || config_st != 0 || own_events < 8 || foreign_leaks != 0 || missed != 0 {
        fail(
            515,
            (u64::from(drain_st) << 32) | u64::from(config_st),
            (u64::from(own_events) << 32) | (u64::from(foreign_leaks) | (missed & 0xFFFF)),
        );
    }
    (own_events, foreign_leaks, missed)
}

fn run_suite5_htrace_and_shutdown(
    initial_unit_blake3: [u8; 32],
    post_recovery_count: u32,
    boot_mode: u32,
    tx: &mut [u8; 512],
    rx: &mut [u8; 512],
) -> ! {
    let flush_v1 = send_trace_ctrl_via_core(&TraceCtrlCmd::FlushNow, tx, rx);
    if flush_v1.status != 0 || flush_v1.active_unit_blake3 != initial_unit_blake3 {
        fail(500, u64::from(flush_v1.status), flush_v1.frames_flushed);
    }

    let swap_v2 = send_trace_ctrl_via_core(
        &TraceCtrlCmd::HotSwapUnit {
            unit_cap_slot: CapSlot(8),
        },
        tx,
        rx,
    );
    if swap_v2.status != 0 || swap_v2.active_unit_blake3 == initial_unit_blake3 {
        fail(501, u64::from(swap_v2.status), 0);
    }
    let swapped_unit_blake3 = swap_v2.active_unit_blake3;

    let (own_events, foreign_leaks, missed) = verify_suite5_echo_scope_isolation(rx);

    let flush_v2 = send_trace_ctrl_via_core(&TraceCtrlCmd::FlushNow, tx, rx);
    if flush_v2.status != 0 || flush_v2.active_unit_blake3 != swapped_unit_blake3 {
        fail(520, u64::from(flush_v2.status), flush_v2.frames_flushed);
    }

    let swap_trap = send_trace_ctrl_via_core(
        &TraceCtrlCmd::HotSwapUnit {
            unit_cap_slot: CapSlot(9),
        },
        tx,
        rx,
    );
    if swap_trap.status != 0 || swap_trap.active_unit_blake3 == swapped_unit_blake3 {
        fail(521, u64::from(swap_trap.status), 0);
    }
    let _traced1 = syscall_trace(&TraceRecord::new(
        TRACE_HTRACE_NORMAL_USDT,
        TraceLevel::Info,
        0,
        &[1, 2, 3, 0],
    ));
    let _traced2 = syscall_trace(&TraceRecord::new(
        TRACE_HTRACE_TRAP_USDT,
        TraceLevel::Warn,
        0,
        &[0, 0xDEAD, 0, 0],
    ));
    let _traced3 = syscall_trace(&TraceRecord::new(
        TRACE_QUAL_HTRACE_SUITE_OK,
        TraceLevel::Info,
        0,
        &[u64::from(own_events), u64::from(foreign_leaks), missed, 1],
    ));

    let fi_flag = u64::from(cfg!(feature = "fault-injection"));
    let _traced_all = syscall_trace(&TraceRecord::new(
        TRACE_QUAL_ALL_PASSED,
        TraceLevel::Info,
        0,
        &[5, u64::from(post_recovery_count), u64::from(boot_mode), fi_flag],
    ));
    let final_flush = send_trace_ctrl_via_core(&TraceCtrlCmd::FlushNow, tx, rx);
    if final_flush.status != 0 {
        fail(525, u64::from(final_flush.status), 0);
    }

    let (_, _) = rebind_trace_session(EP_ECHO_STACKLESS, 3, 0, rx);
    let (_, final_mask) = rebind_trace_session(EP_TRACE_SVC, 1, 0, rx);
    let post_rev = send_trace_ctrl_via_core(
        &TraceCtrlCmd::SetProviderMask {
            provider_mask: 0xFF,
        },
        tx,
        rx,
    );
    if final_mask != 0 || post_rev.status == 0 || post_rev.active_provider_mask != 0 {
        fail(530, u64::from(post_rev.status), final_mask);
    }

    let _shut = syscall_system_shutdown(SLOT_SHUTDOWN, 0);
    fail(999, 0, 0);
}

extern "C" fn qual_runner_main(initial_sp: *const u64) -> ! {
    // SAFETY: Kernel prepares a valid System V auxv initial stack block at `initial_sp`.
    let Some(_start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        fail(1, 0, 0);
    };

    let rx = RX_BUF.claim_or_abort().into_mut();
    let tx = TX_BUF.claim_or_abort().into_mut();
    let vfs_tx = VFS_TX_BUF.claim_or_abort().into_mut();
    let vfs_rx = VFS_RX_BUF.claim_or_abort().into_mut();
    let scratch = DATA_SCRATCH.claim_or_abort().into_mut();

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
            u64::from(init_status.running_count),
            u64::from(init_status.total_services),
        );
    }

    maybe_enter_powercut_mode(tx, rx, vfs_tx, vfs_rx, scratch);

    let trace_svc = lookup_service(EP_TRACE_SVC, rx);
    if trace_svc.state != 5 || trace_svc.epoch != 1 || trace_svc.domain == 0 {
        fail(109, trace_svc.pid, u64::from(trace_svc.state));
    }
    let init_flush = send_trace_ctrl_via_core(&TraceCtrlCmd::FlushNow, tx, rx);
    if init_flush.status != 0
        || init_flush.active_provider_mask != 0xFF
        || init_flush.frames_flushed == 0
        || init_flush.active_unit_blake3 == [0u8; 32]
    {
        fail(
            110,
            u64::from(init_flush.status),
            u64::from(init_flush.active_provider_mask),
        );
    }
    let v1_unit_blake3 = init_flush.active_unit_blake3;

    run_suite2_actors_and_rehydration(rx);

    let vfs_init_status = query_vfs_status(rx);
    let boot_mode = vfs_init_status.boot_mode;
    if boot_mode == VfsBootMode::Formatted as u32 {
        run_suite3_boot1_writes_and_snapshots(vfs_tx, vfs_rx, scratch);
        run_suite3_boot1_confinement_and_crash(tx, rx, vfs_tx, vfs_rx, scratch);
    } else if boot_mode == VfsBootMode::Recovered as u32 {
        run_suite3_boot2_recovery(vfs_init_status, vfs_tx, vfs_rx, scratch);
    } else {
        fail(304, u64::from(boot_mode), 0);
    }

    run_m5_virtio_suite(tx, rx);

    #[cfg(feature = "fault-injection")]
    let post_recovery_count = run_suite4_otp_and_core_recovery(rx);
    #[cfg(not(feature = "fault-injection"))]
    let post_recovery_count: u32 = 0;

    run_suite5_htrace_and_shutdown(v1_unit_blake3, post_recovery_count, boot_mode, tx, rx);
}

#[derive(Copy, Clone)]
struct BlkInflightSlot {
    req_id: u64,
    block_idx: u64,
    round: u64,
    is_read: bool,
}

fn fill_m5_block_pattern(buf: &mut [u8], round: u64, block_idx: u64) {
    buf[0..8].copy_from_slice(&round.to_le_bytes());
    buf[8..16].copy_from_slice(&block_idx.to_le_bytes());
    let seed = (round ^ block_idx.wrapping_mul(31)).to_le_bytes()[0];
    for (i, b) in buf[16..BLK_BLOCK_SIZE].iter_mut().enumerate() {
        let hi = (i >> 4).to_le_bytes()[0];
        let lo = (i & 0x0F).to_le_bytes()[0];
        *b = seed.wrapping_add(hi.wrapping_mul(17)).wrapping_add(lo);
    }
}

fn verify_m5_block_pattern(buf: &[u8], round: u64, block_idx: u64) -> bool {
    if buf.len() != BLK_BLOCK_SIZE {
        return false;
    }
    if read_u64(buf, 0) != round || read_u64(buf, 8) != block_idx {
        return false;
    }
    let seed = (round ^ block_idx.wrapping_mul(31)).to_le_bytes()[0];
    for (i, &b) in buf[16..BLK_BLOCK_SIZE].iter().enumerate() {
        let hi = (i >> 4).to_le_bytes()[0];
        let lo = (i & 0x0F).to_le_bytes()[0];
        let expected = seed.wrapping_add(hi.wrapping_mul(17)).wrapping_add(lo);
        if b != expected {
            return false;
        }
    }
    true
}

const M5_BLK_PIPELINE_DEPTH: usize = 8;
const M5_BLK_ROUNDS: u64 = 50;
const M5_BLK_BLOCKS_PER_ROUND: u64 = 100;
const M5_BLK_BASE_BLOCK: u64 = 3584;

fn drain_one_m5_blk(
    inflight: &mut [Option<BlkInflightSlot>; M5_BLK_PIPELINE_DEPTH],
    in_flight_cnt: &mut usize,
    completed: &mut u64,
    rx_buf: &mut [u8; BLK_MSG_MAX],
) {
    let (rtag, rlen) = wait_recv(SLOT_BLK_RECV, rx_buf);
    if rtag != BLK_RESP_TAG || rlen < BLK_RESP_HEADER_WIRE_SIZE {
        fail(351, (u64::from(rtag) << 32) | rlen as u64, *completed);
    }
    let resp = BlkRespHeader::decode_exact(&rx_buf[..BLK_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(352, rlen as u64, *completed));
    if resp.status != 0 {
        fail(353, u64::from(resp.status), resp.req_id);
    }
    let Some(slot) = inflight
        .iter_mut()
        .find(|s| s.is_some_and(|e| e.req_id == resp.req_id))
    else {
        fail(354, resp.req_id, *completed);
    };
    let Some(entry) = slot.take() else {
        fail(354, resp.req_id, *completed);
    };
    *in_flight_cnt -= 1;
    if entry.is_read {
        if rlen != BLK_MSG_MAX
            || !verify_m5_block_pattern(
                &rx_buf[BLK_RESP_HEADER_WIRE_SIZE..BLK_MSG_MAX],
                entry.round,
                entry.block_idx,
            )
        {
            fail(355, entry.round, entry.block_idx);
        }
    } else if rlen != BLK_RESP_HEADER_WIRE_SIZE {
        fail(356, rlen as u64, entry.req_id);
    }
    *completed += 1;
}

fn run_m5_virtio_blk() -> (u64, u64) {
    let blk_tx = BLK_TX_BUF.claim_or_abort().into_mut();
    let blk_rx = BLK_RX_BUF.claim_or_abort().into_mut();

    let cap_req = BlkReqHeader {
        req_id: 1,
        op: BlkOp::Capacity,
        block_idx: 0,
    };
    let cap_req_len = cap_req
        .encode_to_slice(&mut blk_tx[..BLK_REQ_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(350, 1, 0));
    if let Err(st) = syscall_send(SLOT_BLK_SEND.slot(), BLK_REQ_TAG, &blk_tx[..cap_req_len], None, 0)
    {
        fail(350, 2, st as u64);
    }
    let (cap_tag, cap_reply_len) = wait_recv(SLOT_BLK_RECV, blk_rx);
    if cap_tag != BLK_RESP_TAG || cap_reply_len != BLK_RESP_HEADER_WIRE_SIZE {
        fail(350, 3, (u64::from(cap_tag) << 32) | cap_reply_len as u64);
    }
    let cap_resp = BlkRespHeader::decode_exact(&blk_rx[..BLK_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(350, 4, 0));
    if cap_resp.req_id != 1
        || cap_resp.status != 0
        || cap_resp.capacity_blocks < M5_BLK_BASE_BLOCK + M5_BLK_BLOCKS_PER_ROUND
    {
        fail(350, 5, cap_resp.capacity_blocks);
    }

    let mut next_req_id: u64 = 2;
    let mut completed_blk_ios: u64 = 0;

    for round in 0..M5_BLK_ROUNDS {
        let mut inflight: [Option<BlkInflightSlot>; M5_BLK_PIPELINE_DEPTH] =
            [None; M5_BLK_PIPELINE_DEPTH];
        let mut in_flight_cnt = 0usize;
        for is_read in [false, true] {
            for off in 0..M5_BLK_BLOCKS_PER_ROUND {
                while in_flight_cnt >= M5_BLK_PIPELINE_DEPTH {
                    drain_one_m5_blk(&mut inflight, &mut in_flight_cnt, &mut completed_blk_ios, blk_rx);
                }
                let block_idx = M5_BLK_BASE_BLOCK + off;
                let req_id = next_req_id;
                next_req_id += 1;
                let hdr = BlkReqHeader {
                    req_id,
                    op: if is_read { BlkOp::Read } else { BlkOp::Write },
                    block_idx,
                };
                let err_code = if is_read { 358 } else { 357 };
                let _enc = hdr
                    .encode_to_slice(&mut blk_tx[..BLK_REQ_HEADER_WIRE_SIZE])
                    .unwrap_or_else(|_| fail(err_code, 1, req_id));
                let send_slice = if is_read {
                    &blk_tx[..BLK_REQ_HEADER_WIRE_SIZE]
                } else {
                    fill_m5_block_pattern(
                        &mut blk_tx[BLK_REQ_HEADER_WIRE_SIZE..BLK_MSG_MAX],
                        round,
                        block_idx,
                    );
                    &blk_tx[..]
                };
                loop {
                    match syscall_send(SLOT_BLK_SEND.slot(), BLK_REQ_TAG, send_slice, None, 0) {
                        Ok(_) => break,
                        Err(SyscallStatus::WouldBlock) => {
                            drain_one_m5_blk(
                                &mut inflight,
                                &mut in_flight_cnt,
                                &mut completed_blk_ios,
                                blk_rx,
                            );
                        }
                        Err(st) => fail(err_code, 2, st as u64),
                    }
                }
                let free_slot = inflight
                    .iter_mut()
                    .find(|s| s.is_none())
                    .unwrap_or_else(|| fail(err_code, 3, req_id));
                *free_slot = Some(BlkInflightSlot {
                    req_id,
                    block_idx,
                    round,
                    is_read,
                });
                in_flight_cnt += 1;
            }
            while in_flight_cnt > 0 {
                drain_one_m5_blk(&mut inflight, &mut in_flight_cnt, &mut completed_blk_ios, blk_rx);
            }
        }
    }
    if completed_blk_ios != 10_000 {
        fail(359, completed_blk_ios, 10_000);
    }
    (completed_blk_ios, cap_resp.capacity_blocks)
}

fn run_m5_virtio_rng(tx: &mut [u8; 512], rx: &mut [u8; 512]) {
    let mut rng_sample1 = [0u8; 32];
    for &(req_id, req_bytes) in &[(1u64, 32u16), (2u64, 64u16)] {
        let req = RngReqHeader {
            req_id,
            op: RngOp::GetEntropy,
            byte_len: req_bytes,
        };
        let n = req
            .encode_to_slice(&mut tx[..RNG_REQ_HEADER_WIRE_SIZE])
            .unwrap_or_else(|_| fail(360, 1, req_id));
        if let Err(st) = syscall_send(SLOT_RNG_SEND.slot(), RNG_REQ_TAG, &tx[..n], None, 0) {
            fail(360, 2, st as u64);
        }
        let (rtag, rlen) = wait_recv(SLOT_RNG_RECV, rx);
        if rtag != RNG_RESP_TAG || rlen != RNG_RESP_HEADER_WIRE_SIZE + usize::from(req_bytes) {
            fail(360, 3, (u64::from(rtag) << 32) | rlen as u64);
        }
        let resp = RngRespHeader::decode_exact(&rx[..RNG_RESP_HEADER_WIRE_SIZE])
            .unwrap_or_else(|_| fail(360, 4, req_id));
        if resp.req_id != req_id || resp.status != 0 || resp.byte_len != u32::from(req_bytes) {
            fail(360, 5, u64::from(resp.status));
        }
        let entropy = &rx[RNG_RESP_HEADER_WIRE_SIZE..rlen];
        if !entropy.iter().any(|&b| b != 0) {
            fail(360, 6, req_id);
        }
        if req_id == 1 {
            rng_sample1.copy_from_slice(&entropy[..32]);
        } else if entropy[..32] == rng_sample1 {
            fail(360, 7, req_id);
        }
    }
}

fn run_m5_virtio_console(tx: &mut [u8; 512], rx: &mut [u8; 512]) -> u32 {
    const FORBIDDEN_BYTES: &[u8] = b"REJECTED-ALT-CLIENT";

    let q_resp = console_query_ports(1, tx, rx);
    let (is_multiport, htrace_port) = ConsoleRespHeader::unpack_query_aux(q_resp.aux);
    let Some(htrace_port_id) = htrace_port else {
        fail(370, 5, (u64::from(q_resp.status) << 32) | u64::from(q_resp.aux));
    };
    if q_resp.req_id != 1 || q_resp.status != 0 || !is_multiport {
        fail(370, 6, (u64::from(q_resp.status) << 32) | u64::from(q_resp.aux));
    }

    let w_req = ConsoleReqHeader {
        req_id: 2,
        op: ConsoleOp::WriteHtrace,
        port_id: htrace_port_id,
        flags: 0,
    };
    let w_hdr_len = w_req
        .encode_to_slice(&mut tx[..CONSOLE_REQ_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(371, 1, 0));
    tx[w_hdr_len..w_hdr_len + FORBIDDEN_BYTES.len()].copy_from_slice(FORBIDDEN_BYTES);
    if let Err(st) = syscall_send(
        SLOT_CON_SEND.slot(),
        CONSOLE_REQ_TAG,
        &tx[..w_hdr_len + FORBIDDEN_BYTES.len()],
        None,
        0,
    ) {
        fail(371, 2, st as u64);
    }
    let (wtag, wlen) = wait_recv(SLOT_CON_RECV, rx);
    if wtag != CONSOLE_RESP_TAG || wlen != CONSOLE_RESP_HEADER_WIRE_SIZE {
        fail(371, 3, (u64::from(wtag) << 32) | wlen as u64);
    }
    let w_resp = ConsoleRespHeader::decode_exact(&rx[..CONSOLE_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(371, 4, 0));
    if w_resp.req_id != 2 || w_resp.status != 7 {
        fail(371, 5, (u64::from(w_resp.status) << 32) | u64::from(w_resp.aux));
    }
    let _drained = console_read_port0(3, tx, rx);

    #[cfg(feature = "fault-injection")]
    {
        halos_abi::mark_fault_injection_active();
        let con_before = lookup_service(EP_VIRTIO_CONSOLE, rx);
        let pre_flush = send_trace_ctrl_via_core(&TraceCtrlCmd::FlushNow, tx, rx);
        if pre_flush.status != 0 {
            fail(372, 1, u64::from(pre_flush.status));
        }
        let crash_req = ConsoleReqHeader {
            req_id: 0xDEAD_0002,
            op: ConsoleOp::FaultTrigger,
            port_id: 0,
            flags: 0,
        };
        let crash_len = crash_req
            .encode_to_slice(&mut tx[..CONSOLE_REQ_HEADER_WIRE_SIZE])
            .unwrap_or_else(|_| fail(372, 2, 0));
        if let Err(st) = syscall_send(SLOT_CON_SEND.slot(), CONSOLE_REQ_TAG, &tx[..crash_len], None, 0)
        {
            fail(372, 3, st as u64);
        }
        let con_after = wait_service_epoch_running(EP_VIRTIO_CONSOLE, con_before.epoch + 1, rx);
        if con_after.epoch <= con_before.epoch {
            fail(372, 4, con_after.epoch);
        }
        let post_flush = send_trace_ctrl_via_core(&TraceCtrlCmd::FlushNow, tx, rx);
        if post_flush.status != 0 || post_flush.frames_flushed <= pre_flush.frames_flushed {
            fail(
                372,
                5,
                (u64::from(post_flush.status) << 32) | (post_flush.frames_flushed & 0xFFFF_FFFF),
            );
        }
        let q_after = console_query_ports(4, tx, rx);
        let (mp_after, hport_after) = ConsoleRespHeader::unpack_query_aux(q_after.aux);
        if q_after.status != 0 || !mp_after || hport_after.is_none() {
            fail(372, 6, (u64::from(q_after.status) << 32) | u64::from(q_after.aux));
        }
    }

    htrace_port_id
}

fn build_arp_request_frame(frame: &mut [u8], mac: [u8; 6], guest_ip: [u8; 4], gw_ip: [u8; 4]) {
    frame.fill(0);
    frame[0..6].copy_from_slice(&[0xFF; 6]);
    frame[6..12].copy_from_slice(&mac);
    frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&1u16.to_be_bytes());
    frame[22..28].copy_from_slice(&mac);
    frame[28..32].copy_from_slice(&guest_ip);
    frame[32..38].copy_from_slice(&[0u8; 6]);
    frame[38..42].copy_from_slice(&gw_ip);
}

fn poll_arp_reply(
    mac: [u8; 6],
    guest_ip: [u8; 4],
    gw_ip: [u8; 4],
    tx: &mut [u8; 512],
    rx: &mut [u8; 512],
) {
    const ARP_FRAME_LEN: usize = 42;
    let mut rx_req_id = 3u64;
    for _ in 0..200 {
        let n_rx = NetReqHeader {
            req_id: rx_req_id,
            op: NetOp::PollRx,
            flags: 0,
        };
        let n_rx_len = n_rx
            .encode_to_slice(&mut tx[..NET_REQ_HEADER_WIRE_SIZE])
            .unwrap_or_else(|_| fail(382, 1, 0));
        if let Err(st) = syscall_send(SLOT_NET_SEND.slot(), NET_REQ_TAG, &tx[..n_rx_len], None, 0) {
            fail(382, 2, st as u64);
        }
        let (rxtag, rxlen) = wait_recv(SLOT_NET_RECV, rx);
        if rxtag != NET_RESP_TAG || rxlen < NET_RESP_HEADER_WIRE_SIZE {
            fail(382, 3, (u64::from(rxtag) << 32) | rxlen as u64);
        }
        let rx_resp = NetRespHeader::decode_exact(&rx[..NET_RESP_HEADER_WIRE_SIZE])
            .unwrap_or_else(|_| fail(382, 4, 0));
        if rx_resp.req_id != rx_req_id || rx_resp.status != 0 {
            fail(382, 5, (u64::from(rx_resp.status) << 32) | u64::from(rx_resp.frame_len));
        }
        rx_req_id += 1;
        if rx_resp.frame_len > 0 {
            let pkt = &rx[NET_RESP_HEADER_WIRE_SIZE..rxlen];
            if pkt.len() >= ARP_FRAME_LEN
                && pkt[0..6] == mac
                && pkt[12..14] == 0x0806u16.to_be_bytes()
                && pkt[20..22] == 2u16.to_be_bytes()
                && pkt[28..32] == gw_ip
                && pkt[38..42] == guest_ip
            {
                return;
            }
        } else {
            sleep_ms(5);
        }
    }
    fail(382, 6, rx_req_id);
}

fn run_m5_virtio_net(tx: &mut [u8; 512], rx: &mut [u8; 512]) {
    const ARP_FRAME_LEN: usize = 42;
    const ARP_FRAME_LEN_U32: u32 = 42;
    const GUEST_IP: [u8; 4] = [10, 0, 2, 15];
    const GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];

    let n_q = NetReqHeader {
        req_id: 1,
        op: NetOp::QueryInfo,
        flags: 0,
    };
    let n_q_len = n_q
        .encode_to_slice(&mut tx[..NET_REQ_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(380, 1, 0));
    if let Err(st) = syscall_send(SLOT_NET_SEND.slot(), NET_REQ_TAG, &tx[..n_q_len], None, 0) {
        fail(380, 2, st as u64);
    }
    let (ntag, nlen) = wait_recv(SLOT_NET_RECV, rx);
    if ntag != NET_RESP_TAG || nlen != NET_RESP_HEADER_WIRE_SIZE {
        fail(380, 3, (u64::from(ntag) << 32) | nlen as u64);
    }
    let n_info = NetRespHeader::decode_exact(&rx[..NET_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(380, 4, 0));
    if n_info.req_id != 1
        || n_info.status != 0
        || n_info.has_mac != 1
        || !n_info.mac.iter().any(|&b| b != 0)
    {
        fail(380, 5, (u64::from(n_info.status) << 32) | u64::from(n_info.has_mac));
    }

    let n_tx = NetReqHeader {
        req_id: 2,
        op: NetOp::TxFrame,
        flags: 0,
    };
    let n_tx_hdr_len = n_tx
        .encode_to_slice(&mut tx[..NET_REQ_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(381, 1, 0));
    build_arp_request_frame(
        &mut tx[n_tx_hdr_len..n_tx_hdr_len + ARP_FRAME_LEN],
        n_info.mac,
        GUEST_IP,
        GATEWAY_IP,
    );

    if let Err(st) = syscall_send(
        SLOT_NET_SEND.slot(),
        NET_REQ_TAG,
        &tx[..n_tx_hdr_len + ARP_FRAME_LEN],
        None,
        0,
    ) {
        fail(381, 2, st as u64);
    }
    let (txtag, txlen) = wait_recv(SLOT_NET_RECV, rx);
    if txtag != NET_RESP_TAG || txlen != NET_RESP_HEADER_WIRE_SIZE {
        fail(381, 3, (u64::from(txtag) << 32) | txlen as u64);
    }
    let tx_resp = NetRespHeader::decode_exact(&rx[..NET_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(381, 4, 0));
    if tx_resp.req_id != 2 || tx_resp.status != 0 || tx_resp.frame_len != ARP_FRAME_LEN_U32 {
        fail(381, 5, (u64::from(tx_resp.status) << 32) | u64::from(tx_resp.frame_len));
    }

    poll_arp_reply(n_info.mac, GUEST_IP, GATEWAY_IP, tx, rx);
}

fn run_m5_virtio_suite(tx: &mut [u8; 512], rx: &mut [u8; 512]) {
    let (completed_blk_ios, capacity_blocks) = run_m5_virtio_blk();
    run_m5_virtio_rng(tx, rx);
    let htrace_port_id = run_m5_virtio_console(tx, rx);
    run_m5_virtio_net(tx, rx);

    let _traced = syscall_trace(&TraceRecord::new(
        TRACE_M5_VIRTIO_SUITE_OK,
        TraceLevel::Info,
        0,
        &[completed_blk_ios, 0xF, u64::from(htrace_port_id), capacity_blocks],
    ));
}
