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
//! - **Suite 3:** Production 4 KiB CoW Merkle `services/vfs-svc` (64 B / 4 KiB / 64 KiB CoW
//!   files, snapshots, `ProveFile` cryptographic verification, `Scrub`, `Checkpoint`,
//!   cross-domain & post-`Revoke` Ring-0 `0x25` confinement, live mid-tx `virtio-blk` `#UD`
//!   transparent recovery, and 2-boot cold-reboot 32-byte Merkle root equality).
//! - **Suite 3b:** Live Hardware VirtIO 1.2 Suite (10,000 pipelined 4 KiB `virtio-blk` I/Os
//!   on disjoint blocks `3584..3684`, `virtio-rng`, `virtio-console` `WriteHtrace` rejection,
//!   and `virtio-net` SLIRP ARP TX+RX).
//! - **Suite 4:** OTP supervision (`one_for_all`, `rest_for_one`), policy hot-swap, and
//!   simultaneous worker-fault + `CoreRecovery`.
//! - **Suite 5:** Live HTrace v0.6.0 binary `HTRACE02` suite (`v1` syscall latency ->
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
fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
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

fn sleep_ms(ms: u64) {
    let _ = syscall_endpoint_wait(SLOT_CTRL_REPLY.slot_bit(), ms.saturating_mul(1_000_000));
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
        fail(12, 0x90 | tag as u64, read_u32(rx, 0) as u64);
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
    for _ in 0..250 {
        let info = lookup_service(entry_ep, rx);
        if info.state == LifecycleState::Running as u32 && info.epoch >= min_epoch {
            return info;
        }
        sleep_ms(1);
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
        fail(22, target_slot as u64, st as u64);
    }
    let (tag, len) = wait_recv(SLOT_CTRL_REPLY, rx);
    if tag != CORE_CTRL_REPLY_TAG || len < 8 || read_u32(rx, 0) != 0 {
        fail(23, tag as u64, read_u32(rx, 0) as u64);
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
        fail(25, tag as u64, len as u64);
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
        fail(42, tag as u64, rlen as u64);
    }
    let resp = decode_vfs_response(&vfs_rx[..rlen]).unwrap_or_else(|_| fail(43, rlen as u64, 0));
    (resp.header, resp.data)
}

fn fill_vfs_pattern(buf: &mut [u8], file_id: u64, seed: u64) {
    if buf.len() >= 16 {
        buf[0..8].copy_from_slice(&file_id.to_le_bytes());
        buf[8..16].copy_from_slice(&seed.to_le_bytes());
    }
    let base = ((file_id.wrapping_mul(131)) ^ (seed.wrapping_mul(37))) as u8;
    let skip = 16.min(buf.len());
    for (i, b) in buf.iter_mut().enumerate().skip(skip) {
        *b = base
            .wrapping_add(((i >> 8) as u8).wrapping_mul(29))
            .wrapping_add((i & 0xFF) as u8);
    }
}

fn verify_vfs_pattern(buf: &[u8], file_id: u64, seed: u64) -> bool {
    if buf.len() >= 16 && (read_u64(buf, 0) != file_id || read_u64(buf, 8) != seed) {
        return false;
    }
    let base = ((file_id.wrapping_mul(131)) ^ (seed.wrapping_mul(37))) as u8;
    for (i, &b) in buf.iter().enumerate().skip(16.min(buf.len())) {
        let exp = base
            .wrapping_add(((i >> 8) as u8).wrapping_mul(29))
            .wrapping_add((i & 0xFF) as u8);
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
    // Split 32-byte BLAKE3 Merkle root across two lossless 16-byte halves so all 256 bits
    // survive Ring-0 `ProbeEvent { arg0 = 0x6010, arg1 = part, arg2 = lo, arg3 = hi }`!
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_M4_MERKLE_ROOT,
        TraceLevel::Info,
        0,
        &[0, w0, w1, 0],
    ));
    let _ = syscall_trace(&TraceRecord::new(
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
        fail(370, 3, ((ctag as u64) << 32) | clen as u64);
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
        fail(372, 3, tag as u64);
    }
    let resp = ConsoleRespHeader::decode_exact(&rx[..CONSOLE_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(372, 4, 0));
    if resp.req_id != req_id || resp.status != 0 {
        fail(372, 5, resp.status as u64);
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
        fail(373, 3, tag as u64);
    }
    let resp = ConsoleRespHeader::decode_exact(&rx[..CONSOLE_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(373, 4, 0));
    if resp.req_id != req_id || resp.status != 0 {
        fail(373, 5, resp.status as u64);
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
            tmp[n] = b'0' + (v % 10) as u8;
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

    // 1. Deterministic recovery audit: MerkleRoot + Scrub + full file pattern check.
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
        mut tx_seq,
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
        let (st_hdr, _) = vfs_call(
            VfsRequestHeader::StatFile {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                file_id: FileId(fid),
            },
            &[],
            vfs_tx,
            vfs_rx,
        );
        if let VfsResponseHeader::FileStat(stat) = st_hdr {
            if fid == 101 {
                file101_len = stat.byte_len;
            }
            let want = (stat.byte_len as usize).min(VFS_MAX_INLINE_DATA);
            if want > 0 {
                let (rd_hdr, rd_data) = vfs_call(
                    VfsRequestHeader::ReadFileRange {
                        cap_slot: SLOT_VFS_MOUNT.slot(),
                        file_id: FileId(fid),
                        offset: 0,
                        max_len: want as u32,
                    },
                    &[],
                    vfs_tx,
                    vfs_rx,
                );
                match rd_hdr {
                    VfsResponseHeader::ReadData { data_len, .. }
                        if data_len as usize == want
                            && rd_data.len() == want
                            && verify_self_describing_vfs_pattern(rd_data, fid) => {}
                    _ => {
                        data_ok = 0;
                    }
                }
            }
        }
    }
    let tsc_end = read_tsc();
    // Conservative TSC-to-us conversion (2.0 GHz nominal KVM host).
    let elapsed_us = tsc_end.saturating_sub(tsc_start) / 2_000;

    let mut vfs_st = query_vfs_status(rx);
    if vfs_st.tx_seq != tx_seq || vfs_st.total_blocks < 128 || vfs_st.volume_count == 0 {
        fail(600, 3, vfs_st.tx_seq);
    }

    // Report `RECOVERED` line to host harness over Port 0.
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
            let _ = verify_prove_file(SLOT_VFS_MOUNT.slot(), FileId(101), file101_len, vfs_tx, vfs_rx);
        }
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
        con_req_id += 1;
        console_write_port0(con_req_id, done_line.as_bytes(), tx, rx);
        let _ = syscall_system_shutdown(SLOT_SHUTDOWN, 0);
        fail(699, 0, 0);
    }

    // Determine whether SnapshotId(1) & FileId(103) currently exist so every loop step is 1 tx!
    let mut snap1_exists = matches!(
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
    let mut file103_exists = matches!(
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

    // 2. Continuous multi-block CoW/Snapshot/WAL/Checkpoint torture loop until host SIGKILL!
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

        let (hdr, _) = match op_kind {
            0 => {
                // 61,440 B (15 × 4 KiB CoW blocks + depth-1 ExtentIndexBlock!)
                fill_vfs_pattern(scratch, 101, op_idx + 1);
                vfs_call(
                    VfsRequestHeader::WriteFileRange {
                        cap_slot: SLOT_VFS_MOUNT.slot(),
                        file_id: FileId(101),
                        offset: 0,
                        flags: VFS_WRITE_TRUNCATE,
                        data_len: VFS_MAX_INLINE_DATA as u32,
                    },
                    scratch,
                    vfs_tx,
                    vfs_rx,
                )
            }
            1 => {
                // 16,384 B (4 × 4 KiB CoW blocks)
                let slice = &mut scratch[..16_384];
                fill_vfs_pattern(slice, 102, op_idx + 1);
                vfs_call(
                    VfsRequestHeader::WriteFileRange {
                        cap_slot: SLOT_VFS_MOUNT.slot(),
                        file_id: FileId(102),
                        offset: 0,
                        flags: VFS_WRITE_TRUNCATE,
                        data_len: 16_384,
                    },
                    slice,
                    vfs_tx,
                    vfs_rx,
                )
            }
            2 => {
                if !snap1_exists {
                    let res = vfs_call(
                        VfsRequestHeader::CreateSnapshot {
                            cap_slot: SLOT_VFS_MOUNT.slot(),
                            snap_id: SnapshotId(1),
                        },
                        &[],
                        vfs_tx,
                        vfs_rx,
                    );
                    if matches!(res.0, VfsResponseHeader::Ok { .. }) {
                        snap1_exists = true;
                    }
                    res
                } else {
                    let res = vfs_call(
                        VfsRequestHeader::DeleteSnapshot {
                            cap_slot: SLOT_VFS_MOUNT.slot(),
                            snap_id: SnapshotId(1),
                        },
                        &[],
                        vfs_tx,
                        vfs_rx,
                    );
                    if matches!(res.0, VfsResponseHeader::Ok { .. }) {
                        snap1_exists = false;
                    }
                    res
                }
            }
            3 => {
                // 32,768 B (8 × 4 KiB CoW overwrite while SnapshotId(1) pins old extents!)
                let slice = &mut scratch[..32_768];
                fill_vfs_pattern(slice, 101, op_idx + 1);
                vfs_call(
                    VfsRequestHeader::WriteFileRange {
                        cap_slot: SLOT_VFS_MOUNT.slot(),
                        file_id: FileId(101),
                        offset: 0,
                        flags: VFS_WRITE_TRUNCATE,
                        data_len: 32_768,
                    },
                    slice,
                    vfs_tx,
                    vfs_rx,
                )
            }
            4 => {
                // 8,192 B write on ephemeral FileId(103)
                let slice = &mut scratch[..8_192];
                fill_vfs_pattern(slice, 103, op_idx + 1);
                let res = vfs_call(
                    VfsRequestHeader::WriteFileRange {
                        cap_slot: SLOT_VFS_MOUNT.slot(),
                        file_id: FileId(103),
                        offset: 0,
                        flags: VFS_WRITE_TRUNCATE,
                        data_len: 8_192,
                    },
                    slice,
                    vfs_tx,
                    vfs_rx,
                );
                if matches!(res.0, VfsResponseHeader::Ok { .. }) {
                    file103_exists = true;
                }
                res
            }
            5 => {
                if file103_exists {
                    let res = vfs_call(
                        VfsRequestHeader::DeleteFile {
                            cap_slot: SLOT_VFS_MOUNT.slot(),
                            file_id: FileId(103),
                        },
                        &[],
                        vfs_tx,
                        vfs_rx,
                    );
                    if matches!(res.0, VfsResponseHeader::Ok { .. }) {
                        file103_exists = false;
                    }
                    res
                } else {
                    let slice = &mut scratch[..4_096];
                    fill_vfs_pattern(slice, 103, op_idx + 1);
                    let res = vfs_call(
                        VfsRequestHeader::WriteFileRange {
                            cap_slot: SLOT_VFS_MOUNT.slot(),
                            file_id: FileId(103),
                            offset: 0,
                            flags: VFS_WRITE_TRUNCATE,
                            data_len: 4_096,
                        },
                        slice,
                        vfs_tx,
                        vfs_rx,
                    );
                    if matches!(res.0, VfsResponseHeader::Ok { .. }) {
                        file103_exists = true;
                    }
                    res
                }
            }
            6 => {
                // 24,576 B (6 × 4 KiB CoW blocks) on FileId(102)
                let slice = &mut scratch[..24_576];
                fill_vfs_pattern(slice, 102, op_idx + 1);
                vfs_call(
                    VfsRequestHeader::WriteFileRange {
                        cap_slot: SLOT_VFS_MOUNT.slot(),
                        file_id: FileId(102),
                        offset: 0,
                        flags: VFS_WRITE_TRUNCATE,
                        data_len: 24_576,
                    },
                    slice,
                    vfs_tx,
                    vfs_rx,
                )
            }
            _ => {
                // Explicit alternating SuperblockV2 Checkpoint + O(1) WAL tail reclaim!
                vfs_call(
                    VfsRequestHeader::Checkpoint {
                        cap_slot: SLOT_VFS_MOUNT.slot(),
                    },
                    &[],
                    vfs_tx,
                    vfs_rx,
                )
            }
        };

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

extern "C" fn qual_runner_main(initial_sp: *const u64) -> ! {
    let Some(_start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        fail(1, 0, 0);
    };

    let rx = RX_BUF.claim_or_abort().into_mut();
    let tx = TX_BUF.claim_or_abort().into_mut();
    let vfs_tx = VFS_TX_BUF.claim_or_abort().into_mut();
    let vfs_rx = VFS_RX_BUF.claim_or_abort().into_mut();
    let scratch = DATA_SCRATCH.claim_or_abort().into_mut();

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

    // Check optional `halos.powercut` Port 0 (`verify_vfs_powercut.sh`, 0 ms wait on normal boots).
    maybe_enter_powercut_mode(tx, rx, vfs_tx, vfs_rx, scratch);

    // ── Suite 1: Verify Autonomous `services/trace-svc` Health (`QA-033 §2a`) ──
    let trace_svc = lookup_service(EP_TRACE_SVC, rx);
    if trace_svc.state != 5 || trace_svc.epoch != 1 || trace_svc.domain == 0 {
        fail(109, trace_svc.pid, trace_svc.state as u64);
    }
    let init_flush = send_trace_ctrl_via_core(&TraceCtrlCmd::FlushNow, tx, rx);
    if init_flush.status != 0
        || init_flush.active_provider_mask != 0xFF
        || init_flush.frames_flushed == 0
        || init_flush.active_unit_blake3 == [0u8; 32]
    {
        fail(
            110,
            init_flush.status as u64,
            init_flush.active_provider_mask as u64,
        );
    }
    let v1_unit_blake3 = init_flush.active_unit_blake3;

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

    // ── Suite 3: Production 4 KiB CoW Merkle VFS + Confinement + Mid-Tx Crash Recovery ──
    let vfs_init_status = query_vfs_status(rx);
    let boot_mode = vfs_init_status.boot_mode;

    if boot_mode == VfsBootMode::Formatted as u32 {
        // 3a. Multi-block CoW writes: 64 B (`FileId(1)`), 4 KiB (`FileId(2)`), 64 KiB (`FileId(3)`).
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

        // Write full 64 KiB (`65,536` B) across two range writes (`61,440` B + `4,096` B).
        fill_vfs_pattern(scratch, 3, 3001);
        let (h, _) = vfs_call(
            VfsRequestHeader::WriteFileRange {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                file_id: FileId(3),
                offset: 0,
                flags: VFS_WRITE_TRUNCATE,
                data_len: VFS_MAX_INLINE_DATA as u32,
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

        // 3b. O(1) CoW Snapshots: CreateSnapshot(1) -> overwrite FileId(2) v2 -> ReadSnapshotRange
        //     sees v1 while ReadFileRange sees v2 -> CreateSnapshot(2) -> Restore(1) -> Restore(2) -> Delete(2).
        let (h, _) = vfs_call(
            VfsRequestHeader::CreateSnapshot {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                snap_id: SnapshotId(1),
            },
            &[],
            vfs_tx,
            vfs_rx,
        );
        if !matches!(h, VfsResponseHeader::Ok { .. }) {
            fail(302, 1, 0);
        }
        let f2_v2 = &mut scratch[..4_096];
        fill_vfs_pattern(f2_v2, 2, 2002);
        let (h, _) = vfs_call(
            VfsRequestHeader::WriteFileRange {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                file_id: FileId(2),
                offset: 0,
                flags: VFS_WRITE_TRUNCATE,
                data_len: 4_096,
            },
            f2_v2,
            vfs_tx,
            vfs_rx,
        );
        if !matches!(h, VfsResponseHeader::Ok { .. }) {
            fail(302, 2, 0);
        }
        let (rd_snap, snap_data) = vfs_call(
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
        if !matches!(rd_snap, VfsResponseHeader::ReadData { data_len: 4_096, .. })
            || !verify_vfs_pattern(snap_data, 2, 2001)
        {
            fail(302, 3, 0);
        }
        let (h, _) = vfs_call(
            VfsRequestHeader::CreateSnapshot {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                snap_id: SnapshotId(2),
            },
            &[],
            vfs_tx,
            vfs_rx,
        );
        if !matches!(h, VfsResponseHeader::Ok { .. }) {
            fail(302, 4, 0);
        }
        let (h, _) = vfs_call(
            VfsRequestHeader::RestoreSnapshot {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                snap_id: SnapshotId(1),
            },
            &[],
            vfs_tx,
            vfs_rx,
        );
        if !matches!(h, VfsResponseHeader::Ok { .. }) {
            fail(302, 5, 0);
        }
        let (rd_r1, d_r1) = vfs_call(
            VfsRequestHeader::ReadFileRange {
                cap_slot: SLOT_VFS_MOUNT.slot(),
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
        let (h, _) = vfs_call(
            VfsRequestHeader::RestoreSnapshot {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                snap_id: SnapshotId(2),
            },
            &[],
            vfs_tx,
            vfs_rx,
        );
        if !matches!(h, VfsResponseHeader::Ok { .. }) {
            fail(302, 7, 0);
        }
        let (h, _) = vfs_call(
            VfsRequestHeader::DeleteSnapshot {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                snap_id: SnapshotId(2),
            },
            &[],
            vfs_tx,
            vfs_rx,
        );
        if !matches!(h, VfsResponseHeader::Ok { .. }) {
            fail(302, 8, 0);
        }

        // 3c. Cryptographic `ProveFile` Merkle inclusion proof + `Scrub` + `Checkpoint`.
        let _ = verify_prove_file(SLOT_VFS_MOUNT.slot(), FileId(3), 65_536, vfs_tx, vfs_rx);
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

        // 3d. Cross-Domain & Ring-0 `0x25` VFS Confinement Proofs (`VFS-SPEC §6(3)`):
        // (i) Forged CapSlot(31) -> InvalidCapability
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

        // (ii) Genuine cross-domain attack from `echo-stackless` (`DomainId(3)`) claiming our CapSlot(11)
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
            fail(306, 3, read_u32(rx, 4) as u64);
        }

        // (iii) ReadOnly mount (`CapSlot(12)`) permits `MerkleRoot`, denies `WriteFileRange`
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

        // (iv) Revoke `CapSlot(12)` ONLY in Ring 0 (`0xC006`) -> immediate `0x25` InvalidCapability denial!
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

        // 3e. Live Mid-Transaction `virtio-blk` `#UD` Crash + Transparent `epoch + 1` Recovery
        //     while committing a 61,440 B CoW file (`FileId(4)`) — ZERO `RebindBlockDriver`!
        #[cfg(feature = "fault-injection")]
        {
            halos_abi::mark_fault_injection_active();
            let blk_before = lookup_service(EP_VIRTIO_BLK, rx);

            // Stage 61,440 B CoW WriteFileRange(FileId(4)) and send to `vfs-svc`...
            fill_vfs_pattern(scratch, 4, 4001);
            let req = VfsRequest {
                header: VfsRequestHeader::WriteFileRange {
                    cap_slot: SLOT_VFS_MOUNT.slot(),
                    file_id: FileId(4),
                    offset: 0,
                    flags: VFS_WRITE_TRUNCATE,
                    data_len: VFS_MAX_INLINE_DATA as u32,
                },
                data: scratch,
            };
            let wlen = encode_vfs_request(&req, vfs_tx).unwrap_or_else(|_| fail(310, 1, 0));
            if let Err(st) =
                syscall_send(SLOT_VFS_SEND.slot(), VFS_CMD_TAG, &vfs_tx[..wlen], None, 0)
            {
                fail(310, 2, st as u64);
            }

            // ...and IMMEDIATELY kill `virtio-blk` (`BlkOp::FaultTrigger`) while `vfs-svc` is mid-tx!
            let fault_req = BlkReqHeader {
                req_id: 0xDEAD_0001,
                op: BlkOp::FaultTrigger,
                block_idx: 0,
            };
            let flen = fault_req
                .encode_to_slice(&mut tx[..BLK_REQ_HEADER_WIRE_SIZE])
                .unwrap_or_else(|_| fail(310, 3, 0));
            if let Err(st) =
                syscall_send(SLOT_BLK_SEND.slot(), BLK_REQ_TAG, &tx[..flen], None, 0)
            {
                fail(310, 4, st as u64);
            }

            // Await `vfs-svc` reply: MUST commit transparently across `virtio-blk` epoch + 1!
            let (rtag, rlen) = wait_recv(SLOT_VFS_RECV, vfs_rx);
            if rtag != VFS_REPLY_TAG {
                fail(311, rtag as u64, rlen as u64);
            }
            let resp =
                decode_vfs_response(&vfs_rx[..rlen]).unwrap_or_else(|_| fail(311, 2, rlen as u64));
            let VfsResponseHeader::Ok { tx_seq: f4_tx, .. } = resp.header else {
                fail(311, 3, 0);
            };

            let blk_after = wait_service_epoch_running(EP_VIRTIO_BLK, blk_before.epoch + 1, rx);

            // Read back full 61,440 B of `FileId(4)` + clean `Scrub`!
            let (rd4, d4) = vfs_call(
                VfsRequestHeader::ReadFileRange {
                    cap_slot: SLOT_VFS_MOUNT.slot(),
                    file_id: FileId(4),
                    offset: 0,
                    max_len: VFS_MAX_INLINE_DATA as u32,
                },
                &[],
                vfs_tx,
                vfs_rx,
            );
            if !matches!(
                rd4,
                VfsResponseHeader::ReadData {
                    data_len,
                    ..
                } if data_len as usize == VFS_MAX_INLINE_DATA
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
            let _ = syscall_trace(&TraceRecord::new(
                TRACE_M4_GATE2_BLK_CRASH_RECOVERED,
                TraceLevel::Info,
                0,
                &[blk_before.epoch, blk_after.epoch, f4_tx, 0],
            ));
        }

        // Record authoritative final Boot 1 32-byte Merkle root for Boot 2 cold-reboot comparison!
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
        let _ = syscall_trace(&TraceRecord::new(
            TRACE_M4_BOOT1_FORMATTED,
            TraceLevel::Info,
            0,
            &[
                boot1_tx,
                read_u64(&boot1_root, 0),
                read_u64(&boot1_root, 8),
                0,
            ],
        ));
    } else if boot_mode == VfsBootMode::Recovered as u32 {
        // Boot 2: verify exact cold-reboot 32-byte Merkle root FIRST before writing new files!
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

        // Verify FileId(1), FileId(2) v2, SnapshotId(1) FileId(2) v1, FileId(3) 64 KiB, & FileId(4)!
        let (rd1, d1) = vfs_call(
            VfsRequestHeader::ReadFileRange {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                file_id: FileId(1),
                offset: 0,
                max_len: 64,
            },
            &[],
            vfs_tx,
            vfs_rx,
        );
        if !matches!(rd1, VfsResponseHeader::ReadData { data_len: 64, .. })
            || !verify_vfs_pattern(d1, 1, 1001)
        {
            fail(321, 1, 0);
        }

        let (rd2, d2) = vfs_call(
            VfsRequestHeader::ReadFileRange {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                file_id: FileId(2),
                offset: 0,
                max_len: 4_096,
            },
            &[],
            vfs_tx,
            vfs_rx,
        );
        if !matches!(rd2, VfsResponseHeader::ReadData { data_len: 4_096, .. })
            || !verify_vfs_pattern(d2, 2, 2002)
        {
            fail(321, 2, 0);
        }

        let (rds1, ds1) = vfs_call(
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
        if !matches!(rds1, VfsResponseHeader::ReadData { data_len: 4_096, .. })
            || !verify_vfs_pattern(ds1, 2, 2001)
        {
            fail(321, 3, 0);
        }

        let (rd3a, d3a) = vfs_call(
            VfsRequestHeader::ReadFileRange {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                file_id: FileId(3),
                offset: 0,
                max_len: VFS_MAX_INLINE_DATA as u32,
            },
            &[],
            vfs_tx,
            vfs_rx,
        );
        if !matches!(
            rd3a,
            VfsResponseHeader::ReadData { data_len, .. } if data_len as usize == VFS_MAX_INLINE_DATA
        ) || !verify_vfs_pattern(d3a, 3, 3001)
        {
            fail(321, 4, 0);
        }
        let (rd3b, d3b) = vfs_call(
            VfsRequestHeader::ReadFileRange {
                cap_slot: SLOT_VFS_MOUNT.slot(),
                file_id: FileId(3),
                offset: VFS_MAX_INLINE_DATA as u64,
                max_len: 4_096,
            },
            &[],
            vfs_tx,
            vfs_rx,
        );
        if !matches!(rd3b, VfsResponseHeader::ReadData { data_len: 4_096, .. })
            || !verify_vfs_pattern(d3b, 3, 3002)
        {
            fail(321, 5, 0);
        }

        #[cfg(feature = "fault-injection")]
        {
            let (rd4, d4) = vfs_call(
                VfsRequestHeader::ReadFileRange {
                    cap_slot: SLOT_VFS_MOUNT.slot(),
                    file_id: FileId(4),
                    offset: 0,
                    max_len: VFS_MAX_INLINE_DATA as u32,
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
                fail(321, 6, 0);
            }
        }

        let proved_root =
            verify_prove_file(SLOT_VFS_MOUNT.slot(), FileId(3), 65_536, vfs_tx, vfs_rx);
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

        // Write post-recovery FileId(5) (4 KiB) + Checkpoint + Scrub.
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
        let _ = syscall_trace(&TraceRecord::new(
            TRACE_M4_BOOT2_RECOVERED,
            TraceLevel::Info,
            0,
            &[boot2_tx, vfs_init_status.sb_gen, vfs_init_status.head_lsn, 0],
        ));
    } else {
        fail(304, boot_mode as u64, 0);
    }

    // ── Suite 3b: Live Hardware VirtIO 1.2 Suite (Block 3584..3684, RNG, Console, Net; M5) ──
    run_m5_virtio_suite(tx, rx);

    // ── Suite 4: OTP Supervision (`one_for_all`, `rest_for_one`), Live Policy Hot-Swap, & CoreRecovery ──
    #[cfg(feature = "fault-injection")]
    let post_recovery_count: u32 = {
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
        if g3a_mid.epoch != g3a_pre.epoch
            || echo_ping(SLOT_G3A_SEND, SLOT_G3A_RECV, b"G3A-SPARED", rx) != 3
        {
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

        let policy_v2_len = hotswap_policy(4, rx);
        if policy_v2_len == 0 {
            fail(420, 0, 0);
        }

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

    // ── Suite 5: Autonomous HTrace v0.6.0 Binary `HTRACE02` Suite (`QA-033 §2`) ──
    // 5a. Flush v1 (`trace_syscall_latency.unit`: paired syscall:entry/exit quantize + lquantize).
    let v1_flush = send_trace_ctrl_via_core(&TraceCtrlCmd::FlushNow, tx, rx);
    if v1_flush.status != 0 || v1_flush.active_unit_blake3 != v1_unit_blake3 {
        fail(500, v1_flush.status as u64, v1_flush.frames_flushed);
    }

    // 5b. Live zero-restart `HotSwapUnit` -> `trace_ipc_audit.unit` (`CapSlot(8)`).
    let swap_v2 = send_trace_ctrl_via_core(
        &TraceCtrlCmd::HotSwapUnit {
            unit_cap_slot: CapSlot(8),
        },
        tx,
        rx,
    );
    if swap_v2.status != 0 || swap_v2.active_unit_blake3 == v1_unit_blake3 {
        fail(501, swap_v2.status as u64, 0);
    }
    let v2_unit_blake3 = swap_v2.active_unit_blake3;

    // 5c. Process-scoped `TraceSession` confinement on `echo-stackless` (`CapSlot(3)`):
    // First mint `READ_RING`-only (`action = 2`) and prove `CONFIGURE` is denied.
    let (echo_pid, _) = rebind_trace_session(EP_ECHO_STACKLESS, 3, 2, rx);
    let mut scope_req = [0u8; 16];
    scope_req[0..4].copy_from_slice(&3u32.to_le_bytes());
    scope_req[4..12].copy_from_slice(&echo_pid.to_le_bytes());
    scope_req[12..16].copy_from_slice(&0u32.to_le_bytes()); // mode 0: negative CONFIGURE check
    if let Err(st) = syscall_send(SLOT_ECHO_SEND.slot(), ECHO_SCOPE_PROOF_TAG, &scope_req, None, 0)
    {
        fail(510, st as u64, 0);
    }
    let (sp_tag, sp_len) = wait_recv(SLOT_ECHO_RECV, rx);
    if sp_tag != ECHO_SCOPE_PROOF_REPLY_TAG || sp_len < 24 || read_u32(rx, 4) == 0 {
        fail(511, sp_tag as u64, read_u32(rx, 4) as u64);
    }

    // Now mint `READ_RING | CONFIGURE` (`action = 1`, `ring_pages_per_cpu = 16`, `Process(echo_pid)`)
    // and drive a foreign syscall/USDT flood from `qual-runner` while `echo-stackless` captures!
    let (echo_pid2, _) = rebind_trace_session(EP_ECHO_STACKLESS, 3, 1, rx);
    if echo_pid2 != echo_pid {
        fail(512, echo_pid2, echo_pid);
    }
    let _ = echo_ping(SLOT_ECHO_SEND, SLOT_ECHO_RECV, b"HTRACE-V2-TRAFFIC", rx);
    for seq in 0..64u64 {
        let _ = syscall_trace(&TraceRecord::new(
            TRACE_HTRACE_NORMAL_USDT,
            TraceLevel::Info,
            0,
            &[seq, 1, 0, 0],
        ));
    }
    scope_req[12..16].copy_from_slice(&1u32.to_le_bytes()); // mode 1: full own-scope proof
    if let Err(st) = syscall_send(SLOT_ECHO_SEND.slot(), ECHO_SCOPE_PROOF_TAG, &scope_req, None, 0)
    {
        fail(513, st as u64, 0);
    }
    let (sp2_tag, sp2_len) = wait_recv(SLOT_ECHO_RECV, rx);
    if sp2_tag != ECHO_SCOPE_PROOF_REPLY_TAG || sp2_len < 24 {
        fail(514, sp2_tag as u64, sp2_len as u64);
    }
    let drain_st = read_u32(rx, 0);
    let config_st = read_u32(rx, 4);
    let own_events = read_u32(rx, 8);
    let foreign_leaks = read_u32(rx, 12);
    let missed = read_u64(rx, 16);
    if drain_st != 0 || config_st != 0 || own_events < 8 || foreign_leaks != 0 || missed != 0 {
        fail(
            515,
            ((drain_st as u64) << 32) | config_st as u64,
            ((own_events as u64) << 32) | (foreign_leaks as u64 | (missed & 0xFFFF)),
        );
    }

    let v2_flush = send_trace_ctrl_via_core(&TraceCtrlCmd::FlushNow, tx, rx);
    if v2_flush.status != 0 || v2_flush.active_unit_blake3 != v2_unit_blake3 {
        fail(520, v2_flush.status as u64, v2_flush.frames_flushed);
    }

    // 5d. Live `HotSwapUnit` -> `trace_trap_rollback.unit` (`CapSlot(9)`):
    //     emit normal USDT (`0x81ED`) + deliberate DivisionByZero trap USDT (`0x81EE`, `arg1 = 0`)!
    let swap_trap = send_trace_ctrl_via_core(
        &TraceCtrlCmd::HotSwapUnit {
            unit_cap_slot: CapSlot(9),
        },
        tx,
        rx,
    );
    if swap_trap.status != 0 || swap_trap.active_unit_blake3 == v2_unit_blake3 {
        fail(521, swap_trap.status as u64, 0);
    }
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_HTRACE_NORMAL_USDT,
        TraceLevel::Info,
        0,
        &[1, 2, 3, 0],
    ));
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_HTRACE_TRAP_USDT,
        TraceLevel::Warn,
        0,
        &[0, 0xDEAD, 0, 0],
    ));
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_QUAL_HTRACE_SUITE_OK,
        TraceLevel::Info,
        0,
        &[own_events as u64, foreign_leaks as u64, missed, 1],
    ));

    // ── Final Attestation (`0x60FF`) + Final `FlushNow` BEFORE Revocation & `SYSTEM_SHUTDOWN`! ──
    let fi_flag: u64 = if cfg!(feature = "fault-injection") { 1 } else { 0 };
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_QUAL_ALL_PASSED,
        TraceLevel::Info,
        0,
        &[5, post_recovery_count as u64, boot_mode as u64, fi_flag],
    ));
    let final_flush = send_trace_ctrl_via_core(&TraceCtrlCmd::FlushNow, tx, rx);
    if final_flush.status != 0 {
        fail(525, final_flush.status as u64, 0);
    }

    // 5e. Revoke BOTH `echo-stackless` `CapSlot(3)` AND `trace-svc` `CapSlot(1)`, proving
    //     fail-closed `SetProviderMask` denial + `final_mask == 0` + 0 leaked `TraceRing` frames!
    let (_, _) = rebind_trace_session(EP_ECHO_STACKLESS, 3, 0, rx);
    let (_, final_mask) = rebind_trace_session(EP_TRACE_SVC, 1, 0, rx);
    let post_rev = send_trace_ctrl_via_core(
        &TraceCtrlCmd::SetProviderMask {
            provider_mask: 0xFF,
        },
        tx,
        rx,
    );
    if final_mask != 0
        || post_rev.status == 0
        || post_rev.active_provider_mask != 0
    {
        fail(530, post_rev.status as u64, final_mask);
    }

    let _ = syscall_system_shutdown(SLOT_SHUTDOWN, 0);
    fail(999, 0, 0);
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
    let seed = ((round ^ block_idx.wrapping_mul(31)) & 0xFF) as u8;
    for (i, b) in buf[16..BLK_BLOCK_SIZE].iter_mut().enumerate() {
        *b = seed
            .wrapping_add(((i >> 4) as u8).wrapping_mul(17))
            .wrapping_add((i & 0x0F) as u8);
    }
}

fn verify_m5_block_pattern(buf: &[u8], round: u64, block_idx: u64) -> bool {
    if buf.len() != BLK_BLOCK_SIZE {
        return false;
    }
    if read_u64(buf, 0) != round || read_u64(buf, 8) != block_idx {
        return false;
    }
    let seed = ((round ^ block_idx.wrapping_mul(31)) & 0xFF) as u8;
    for (i, &b) in buf[16..BLK_BLOCK_SIZE].iter().enumerate() {
        let expected = seed
            .wrapping_add(((i >> 4) as u8).wrapping_mul(17))
            .wrapping_add((i & 0x0F) as u8);
        if b != expected {
            return false;
        }
    }
    true
}

fn run_m5_virtio_suite(tx: &mut [u8; 512], rx: &mut [u8; 512]) {
    let blk_tx = BLK_TX_BUF.claim_or_abort().into_mut();
    let blk_rx = BLK_RX_BUF.claim_or_abort().into_mut();
    let mut drivers_ok_mask: u64 = 0;

    // 1. `virtio-blk`: 10,000 pipelined 4 KiB I/Os on disjoint blocks `3584..3684`
    //    (`QA-033 §1c`, strictly disjoint from `VfsService<3072, 64, 64>` blocks `0..3072`!).
    const PIPELINE_DEPTH: usize = 8;
    const ROUNDS: u64 = 50;
    const BLOCKS_PER_ROUND: u64 = 100;
    const BASE_BLOCK: u64 = 3584;

    let cap_req = BlkReqHeader {
        req_id: 1,
        op: BlkOp::Capacity,
        block_idx: 0,
    };
    let cap_len = cap_req
        .encode_to_slice(&mut blk_tx[..BLK_REQ_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(350, 1, 0));
    if let Err(st) = syscall_send(SLOT_BLK_SEND.slot(), BLK_REQ_TAG, &blk_tx[..cap_len], None, 0) {
        fail(350, 2, st as u64);
    }
    let (cap_tag, cap_rlen) = wait_recv(SLOT_BLK_RECV, blk_rx);
    if cap_tag != BLK_RESP_TAG || cap_rlen != BLK_RESP_HEADER_WIRE_SIZE {
        fail(350, 3, ((cap_tag as u64) << 32) | cap_rlen as u64);
    }
    let cap_resp = BlkRespHeader::decode_exact(&blk_rx[..BLK_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(350, 4, 0));
    if cap_resp.req_id != 1
        || cap_resp.status != 0
        || cap_resp.capacity_blocks < BASE_BLOCK + BLOCKS_PER_ROUND
    {
        fail(350, 5, cap_resp.capacity_blocks);
    }

    let mut next_req_id: u64 = 2;
    let mut completed_blk_ios: u64 = 0;

    let drain_one_blk = |inflight: &mut [Option<BlkInflightSlot>; PIPELINE_DEPTH],
                         in_flight_cnt: &mut usize,
                         completed: &mut u64,
                         rx_buf: &mut [u8; BLK_MSG_MAX]| {
        let (rtag, rlen) = wait_recv(SLOT_BLK_RECV, rx_buf);
        if rtag != BLK_RESP_TAG || rlen < BLK_RESP_HEADER_WIRE_SIZE {
            fail(351, ((rtag as u64) << 32) | rlen as u64, *completed);
        }
        let resp = BlkRespHeader::decode_exact(&rx_buf[..BLK_RESP_HEADER_WIRE_SIZE])
            .unwrap_or_else(|_| fail(352, rlen as u64, *completed));
        if resp.status != 0 {
            fail(353, resp.status as u64, resp.req_id);
        }
        let Some(slot) = inflight
            .iter_mut()
            .find(|s| s.is_some_and(|e| e.req_id == resp.req_id))
        else {
            fail(354, resp.req_id, *completed);
        };
        let entry = slot.take().unwrap();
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
    };

    for round in 0..ROUNDS {
        let mut inflight: [Option<BlkInflightSlot>; PIPELINE_DEPTH] = [None; PIPELINE_DEPTH];
        let mut in_flight_cnt = 0usize;
        for off in 0..BLOCKS_PER_ROUND {
            while in_flight_cnt >= PIPELINE_DEPTH {
                drain_one_blk(
                    &mut inflight,
                    &mut in_flight_cnt,
                    &mut completed_blk_ios,
                    blk_rx,
                );
            }
            let block_idx = BASE_BLOCK + off;
            let req_id = next_req_id;
            next_req_id += 1;
            let hdr = BlkReqHeader {
                req_id,
                op: BlkOp::Write,
                block_idx,
            };
            let _ = hdr
                .encode_to_slice(&mut blk_tx[..BLK_REQ_HEADER_WIRE_SIZE])
                .unwrap_or_else(|_| fail(357, 1, req_id));
            fill_m5_block_pattern(
                &mut blk_tx[BLK_REQ_HEADER_WIRE_SIZE..BLK_MSG_MAX],
                round,
                block_idx,
            );
            loop {
                match syscall_send(SLOT_BLK_SEND.slot(), BLK_REQ_TAG, blk_tx, None, 0) {
                    Ok(_) => break,
                    Err(SyscallStatus::WouldBlock) => {
                        drain_one_blk(
                            &mut inflight,
                            &mut in_flight_cnt,
                            &mut completed_blk_ios,
                            blk_rx,
                        );
                    }
                    Err(st) => fail(357, 2, st as u64),
                }
            }
            let free_slot = inflight
                .iter_mut()
                .find(|s| s.is_none())
                .unwrap_or_else(|| fail(357, 3, req_id));
            *free_slot = Some(BlkInflightSlot {
                req_id,
                block_idx,
                round,
                is_read: false,
            });
            in_flight_cnt += 1;
        }
        while in_flight_cnt > 0 {
            drain_one_blk(
                &mut inflight,
                &mut in_flight_cnt,
                &mut completed_blk_ios,
                blk_rx,
            );
        }

        for off in 0..BLOCKS_PER_ROUND {
            while in_flight_cnt >= PIPELINE_DEPTH {
                drain_one_blk(
                    &mut inflight,
                    &mut in_flight_cnt,
                    &mut completed_blk_ios,
                    blk_rx,
                );
            }
            let block_idx = BASE_BLOCK + off;
            let req_id = next_req_id;
            next_req_id += 1;
            let hdr = BlkReqHeader {
                req_id,
                op: BlkOp::Read,
                block_idx,
            };
            let _ = hdr
                .encode_to_slice(&mut blk_tx[..BLK_REQ_HEADER_WIRE_SIZE])
                .unwrap_or_else(|_| fail(358, 1, req_id));
            loop {
                match syscall_send(
                    SLOT_BLK_SEND.slot(),
                    BLK_REQ_TAG,
                    &blk_tx[..BLK_REQ_HEADER_WIRE_SIZE],
                    None,
                    0,
                ) {
                    Ok(_) => break,
                    Err(SyscallStatus::WouldBlock) => {
                        drain_one_blk(
                            &mut inflight,
                            &mut in_flight_cnt,
                            &mut completed_blk_ios,
                            blk_rx,
                        );
                    }
                    Err(st) => fail(358, 2, st as u64),
                }
            }
            let free_slot = inflight
                .iter_mut()
                .find(|s| s.is_none())
                .unwrap_or_else(|| fail(358, 3, req_id));
            *free_slot = Some(BlkInflightSlot {
                req_id,
                block_idx,
                round,
                is_read: true,
            });
            in_flight_cnt += 1;
        }
        while in_flight_cnt > 0 {
            drain_one_blk(
                &mut inflight,
                &mut in_flight_cnt,
                &mut completed_blk_ios,
                blk_rx,
            );
        }
    }
    if completed_blk_ios != 10_000 {
        fail(359, completed_blk_ios, 10_000);
    }
    drivers_ok_mask |= 0x1;

    // 2. `virtio-rng`: Live DevWrite-only CSPRNG entropy.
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
        if rtag != RNG_RESP_TAG || rlen != RNG_RESP_HEADER_WIRE_SIZE + req_bytes as usize {
            fail(360, 3, ((rtag as u64) << 32) | rlen as u64);
        }
        let resp = RngRespHeader::decode_exact(&rx[..RNG_RESP_HEADER_WIRE_SIZE])
            .unwrap_or_else(|_| fail(360, 4, req_id));
        if resp.req_id != req_id || resp.status != 0 || resp.byte_len != u32::from(req_bytes) {
            fail(360, 5, resp.status as u64);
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
    drivers_ok_mask |= 0x2;

    // 3. `virtio-console`: Multiport discovery of `"halos.htrace.v2"` + fail-closed `WriteHtrace`
    //    rejection on secondary client (`QA-033 §2a`: preserves 100% pure binary `HTRACE02`!).
    let q_resp = console_query_ports(1, tx, rx);
    let (is_multiport, htrace_port) = ConsoleRespHeader::unpack_query_aux(q_resp.aux);
    let Some(htrace_port_id) = htrace_port else {
        fail(
            370,
            5,
            ((q_resp.status as u64) << 32) | q_resp.aux as u64,
        );
    };
    if q_resp.req_id != 1 || q_resp.status != 0 || !is_multiport {
        fail(
            370,
            6,
            ((q_resp.status as u64) << 32) | q_resp.aux as u64,
        );
    }

    // Prove secondary client (`SLOT_ALT_REQ`) CANNOT inject bytes into `"halos.htrace.v2"`.
    const FORBIDDEN_BYTES: &[u8] = b"REJECTED-ALT-CLIENT";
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
        fail(371, 3, ((wtag as u64) << 32) | wlen as u64);
    }
    let w_resp = ConsoleRespHeader::decode_exact(&rx[..CONSOLE_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(371, 4, 0));
    if w_resp.req_id != 2 || w_resp.status != 7 {
        fail(371, 5, ((w_resp.status as u64) << 32) | w_resp.aux as u64);
    }
    let _ = console_read_port0(3, tx, rx);
    drivers_ok_mask |= 0x4;

    // 4. `virtio-net`: `COMMON_CONFIG_GENERATION`-checked MAC discovery + SLIRP ARP TX & RX.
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
        fail(380, 3, ((ntag as u64) << 32) | nlen as u64);
    }
    let n_info = NetRespHeader::decode_exact(&rx[..NET_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(380, 4, 0));
    if n_info.req_id != 1
        || n_info.status != 0
        || n_info.has_mac != 1
        || !n_info.mac.iter().any(|&b| b != 0)
    {
        fail(
            380,
            5,
            ((n_info.status as u64) << 32) | u64::from(n_info.has_mac),
        );
    }

    const ARP_FRAME_LEN: usize = 42;
    const GUEST_IP: [u8; 4] = [10, 0, 2, 15];
    const GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];

    let n_tx = NetReqHeader {
        req_id: 2,
        op: NetOp::TxFrame,
        flags: 0,
    };
    let n_tx_hdr_len = n_tx
        .encode_to_slice(&mut tx[..NET_REQ_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(381, 1, 0));
    let frame = &mut tx[n_tx_hdr_len..n_tx_hdr_len + ARP_FRAME_LEN];
    frame.fill(0);
    frame[0..6].copy_from_slice(&[0xFF; 6]);
    frame[6..12].copy_from_slice(&n_info.mac);
    frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&1u16.to_be_bytes());
    frame[22..28].copy_from_slice(&n_info.mac);
    frame[28..32].copy_from_slice(&GUEST_IP);
    frame[32..38].copy_from_slice(&[0u8; 6]);
    frame[38..42].copy_from_slice(&GATEWAY_IP);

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
        fail(381, 3, ((txtag as u64) << 32) | txlen as u64);
    }
    let tx_resp = NetRespHeader::decode_exact(&rx[..NET_RESP_HEADER_WIRE_SIZE])
        .unwrap_or_else(|_| fail(381, 4, 0));
    if tx_resp.req_id != 2 || tx_resp.status != 0 || tx_resp.frame_len != ARP_FRAME_LEN as u32 {
        fail(
            381,
            5,
            ((tx_resp.status as u64) << 32) | tx_resp.frame_len as u64,
        );
    }

    let mut arp_reply_received = false;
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
            fail(382, 3, ((rxtag as u64) << 32) | rxlen as u64);
        }
        let rx_resp = NetRespHeader::decode_exact(&rx[..NET_RESP_HEADER_WIRE_SIZE])
            .unwrap_or_else(|_| fail(382, 4, 0));
        if rx_resp.req_id != rx_req_id || rx_resp.status != 0 {
            fail(
                382,
                5,
                ((rx_resp.status as u64) << 32) | rx_resp.frame_len as u64,
            );
        }
        rx_req_id += 1;
        if rx_resp.frame_len > 0 {
            let pkt = &rx[NET_RESP_HEADER_WIRE_SIZE..rxlen];
            if pkt.len() >= ARP_FRAME_LEN
                && pkt[0..6] == n_info.mac
                && pkt[12..14] == 0x0806u16.to_be_bytes()
                && pkt[20..22] == 2u16.to_be_bytes()
                && pkt[28..32] == GATEWAY_IP
                && pkt[38..42] == GUEST_IP
            {
                arp_reply_received = true;
                break;
            }
        } else {
            sleep_ms(5);
        }
    }
    if !arp_reply_received {
        fail(382, 6, rx_req_id);
    }
    drivers_ok_mask |= 0x8;

    let _ = syscall_trace(&TraceRecord::new(
        TRACE_M5_VIRTIO_SUITE_OK,
        TraceLevel::Info,
        0,
        &[
            completed_blk_ios,
            drivers_ok_mask,
            htrace_port_id as u64,
            cap_resp.capacity_blocks,
        ],
    ));
}
