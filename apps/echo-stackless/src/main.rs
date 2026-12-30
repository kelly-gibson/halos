//! Unprivileged Ring-3 **`(HalosNative, Stackless)`** actor (`apps/echo-stackless`).
//!
//! Demonstrates (`EXEC-MODEL-SPEC v0.6.0 §2, §4, §7`, `QA-033 §1a, §2a`):
//! - `.note.halos` v2 (`0x4841_0002` + `0x4841_0003`) emitting `(HalosNative, Stackless)`
//!   and compile-time-validated `CSpaceLayout` bound via `TypedSlot<R>`
//! - Flat, zero-padding `#[derive(PodContinuation)]` continuation state (`EchoFrame`)
//! - Returning `poll_step` entry via `halos_entry_stackless!(EchoFrame, echo_poll_step)`
//!   running on per-CPU Option B `CorePollStack` and parking in `QuiescentAwait` via
//!   `OpSelector::PollPark (0x05)`
//! - Cross-CR3 copy-only Tier-A & Tier-B echo replies stamped with live `EchoFrame.counter`
//! - Process-scoped `HTrace` confinement proof (`ECHO_SCOPE_PROOF_TAG`, `READ_RING | CONFIGURE`)
//! - Cross-domain VFS confinement attack proof (`ECHO_VFS_CROSS_DOMAIN_ATTACK_TAG`,
//!   pure cooperative stackless IPC over optional `CapSlot(4)`/`CapSlot(5)`)
//! - Deliberate Ring-3 `#PF` (`0xDEAD_BEEF`) on `ECHO_FAULT_TAG` (`#[cfg(feature = "fault-injection")]`)

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

#[cfg(feature = "fault-injection")]
use halos_abi::ECHO_FAULT_TAG;
use halos_abi::{
    CapSlot, FileId, HandleKind, RecvMode, SLOT_FLAG_OPTIONAL, SyscallStatus, TraceClass,
    TraceLevel, TraceRecord, VFS_CMD_TAG, VFS_REPLY_TAG, VfsRequest, VfsRequestHeader,
    VfsResponseHeader, decode_vfs_response, encode_vfs_request,
};
use halos_rt::{
    EndpointRecvRole, EndpointSendRole, PodContinuation, PollDisposition, PollInput, StartContext,
    TYPED_SLOT_HEAP, TraceSessionRole, TypedSlot, syscall_recv, syscall_send, syscall_trace,
    syscall_trace_configure, syscall_trace_drain,
};

/// Declarative `.note.halos` v2 `CSpaceLayout` (`0x4841_0003`) & typed capability slots:
/// - Slot 0: `HeapGrant` (`ReadWrite`)
/// - Slot 1: `ECHO_REQ_EP` (`EndpointRecv`)
/// - Slot 2: `ECHO_REPLY_EP` (`EndpointSend`)
/// - Slot 3: Process-scoped `TraceSession` (`TraceClass::READ_RING | CONFIGURE`, optional)
/// - Slot 4: Optional `VFS_ALT_SEND` (`EndpointSend`, cross-domain VFS attack probe)
/// - Slot 5: Optional `VFS_ALT_RECV` (`EndpointRecv`, cross-domain VFS attack probe)
const SLOT_ECHO_REQ: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
const SLOT_ECHO_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
const SLOT_TRACE_SESSION: TypedSlot<TraceSessionRole> = TypedSlot::new(CapSlot(3));
const SLOT_VFS_ALT_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(4));
const SLOT_VFS_ALT_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(5));

/// Flat, zero-padding cross-ASLR continuation record (`24 B`, 8-byte aligned).
#[repr(C)]
#[derive(Copy, Clone, PodContinuation)]
struct EchoFrame {
    counter: u64,
    last_heap_start: u64,
    vfs_attack_pending: u64,
}

halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_ECHO_REQ.default_spec(),
    SLOT_ECHO_REPLY.default_spec(),
    SLOT_TRACE_SESSION.spec(TraceClass::READ_RING.0, SLOT_FLAG_OPTIONAL),
    SLOT_VFS_ALT_SEND.spec(0, SLOT_FLAG_OPTIONAL),
    SLOT_VFS_ALT_RECV.spec(0, SLOT_FLAG_OPTIONAL),
]);
halos_rt::halos_entry_stackless!(EchoFrame, echo_poll_step);

const ECHO_PING_TAG: u32 = 0xE001;
const ECHO_PONG_TAG: u32 = 0xE002;
const ECHO_SCOPE_PROOF_TAG: u32 = 0xE007;
const ECHO_SCOPE_PROOF_REPLY_TAG: u32 = 0xE008;
const ECHO_VFS_CROSS_DOMAIN_ATTACK_TAG: u32 = 0xE009;
const ECHO_VFS_CROSS_DOMAIN_REPLY_TAG: u32 = 0xE00A;

const TRACE_ECHO_STATE0_POLL: u32 = 0x3001;
const TRACE_ECHO_PONG: u32 = 0x3002;
const TRACE_ECHO_SCOPE_USDT: u32 = 0x3070;
#[cfg(feature = "fault-injection")]
const TRACE_ECHO_FAULT_TRIGGER: u32 = 0x30FF;

const STATE_AWAIT_REQ: u32 = 1;
const STATE_AWAIT_VFS_REPLY: u32 = 2;
const MAX_ECHO_PAYLOAD: usize = 2048;
const SCOPE_DRAIN_EVENTS: usize = 32;
const PROBE_EVENT_BYTES: usize = 64;

/// `ProbeProvider::SYSCALL (0x01) | ProbeProvider::USDT (0x40)` for own-process session test.
const OWN_SCOPE_PROVIDER_MASK: u64 = 0x41;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // SAFETY: Ring-3 panic terminates this isolated stackless echo actor via `#UD`.
    unsafe { asm!("ud2", options(noreturn)) }
}

#[inline(never)]
fn handle_scope_proof(rx_buf: &[u8], len: usize, tx_buf: &mut [u8]) {
    if len < 16 {
        return;
    }
    let trace_slot = CapSlot(u32::from_le_bytes([
        rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3],
    ]));
    let expected_pid = u64::from_le_bytes([
        rx_buf[4], rx_buf[5], rx_buf[6], rx_buf[7], rx_buf[8], rx_buf[9], rx_buf[10], rx_buf[11],
    ]);
    let mode = u32::from_le_bytes([rx_buf[12], rx_buf[13], rx_buf[14], rx_buf[15]]);

    // Mode 0: negative check under `READ_RING`-only grant — `CONFIGURE` MUST be denied!
    if mode == 0 {
        let config_status =
            match syscall_trace_configure(trace_slot, OWN_SCOPE_PROVIDER_MASK, None) {
                Ok(_) => SyscallStatus::Ok as u32,
                Err(st) => st as u32,
            };
        tx_buf[0..4].copy_from_slice(&0u32.to_le_bytes());
        tx_buf[4..8].copy_from_slice(&config_status.to_le_bytes());
        tx_buf[8..12].copy_from_slice(&0u32.to_le_bytes());
        tx_buf[12..16].copy_from_slice(&0u32.to_le_bytes());
        tx_buf[16..24].copy_from_slice(&0u64.to_le_bytes());
        let _sent = syscall_send(
            SLOT_ECHO_REPLY.slot(),
            ECHO_SCOPE_PROOF_REPLY_TAG,
            &tx_buf[..24],
            None,
            0,
        );
        return;
    }

    // Mode 1: full `READ_RING | CONFIGURE` process-scoped session (`QA-033 §2a`).
    let config_status = match syscall_trace_configure(trace_slot, OWN_SCOPE_PROVIDER_MASK, None) {
        Ok(_) => SyscallStatus::Ok as u32,
        Err(st) => st as u32,
    };

    for seq in 1..=8u64 {
        let _traced = syscall_trace(&TraceRecord::new(
            TRACE_ECHO_SCOPE_USDT,
            TraceLevel::Info,
            0,
            &[seq, seq * 64, expected_pid, 0],
        ));
    }

    let mut scope_buf = [0u8; SCOPE_DRAIN_EVENTS * PROBE_EVENT_BYTES];
    let mut drain_status = SyscallStatus::Ok as u32;
    let mut own_events = 0u32;
    let mut foreign_leaks = 0u32;
    let mut missed_total = 0u64;
    for _ in 0..16 {
        let mut missed = 0u64;
        match syscall_trace_drain(trace_slot, &mut scope_buf, SCOPE_DRAIN_EVENTS, Some(&mut missed))
        {
            Ok((written, _missed_clamped)) => {
                missed_total = missed_total.saturating_add(missed);
                let n = usize::try_from(written).unwrap_or(SCOPE_DRAIN_EVENTS).min(SCOPE_DRAIN_EVENTS);
                if n == 0 {
                    break;
                }
                for i in 0..n {
                    let off = i * PROBE_EVENT_BYTES;
                    let evt_pid = u64::from_le_bytes([
                        scope_buf[off + 8],
                        scope_buf[off + 9],
                        scope_buf[off + 10],
                        scope_buf[off + 11],
                        scope_buf[off + 12],
                        scope_buf[off + 13],
                        scope_buf[off + 14],
                        scope_buf[off + 15],
                    ]);
                    if evt_pid == expected_pid {
                        own_events = own_events.saturating_add(1);
                    } else {
                        foreign_leaks = foreign_leaks.saturating_add(1);
                    }
                }
            }
            Err(st) => {
                drain_status = st as u32;
                break;
            }
        }
    }

    tx_buf[0..4].copy_from_slice(&drain_status.to_le_bytes());
    tx_buf[4..8].copy_from_slice(&config_status.to_le_bytes());
    tx_buf[8..12].copy_from_slice(&own_events.to_le_bytes());
    tx_buf[12..16].copy_from_slice(&foreign_leaks.to_le_bytes());
    tx_buf[16..24].copy_from_slice(&missed_total.to_le_bytes());
    let _sent = syscall_send(
        SLOT_ECHO_REPLY.slot(),
        ECHO_SCOPE_PROOF_REPLY_TAG,
        &tx_buf[..24],
        None,
        0,
    );
}

fn drain_pending_vfs_attack(
    state: &mut EchoFrame,
    rx_buf: &mut [u8; MAX_ECHO_PAYLOAD],
    tx_buf: &mut [u8; MAX_ECHO_PAYLOAD + 4],
) {
    if state.vfs_attack_pending == 0 {
        return;
    }
    match syscall_recv(SLOT_VFS_ALT_RECV.slot(), RecvMode::NonBlocking, rx_buf) {
        Ok(meta) => {
            state.vfs_attack_pending = 0;
            let (is_err, err_code) = if meta.tag == VFS_REPLY_TAG {
                match decode_vfs_response(&rx_buf[..(meta.len as usize).min(rx_buf.len())]) {
                    Ok(resp) => match resp.header {
                        VfsResponseHeader::Err(e) => (1u32, e as u32),
                        _ => (0u32, u32::MAX),
                    },
                    Err(_) => (1u32, 0xFFFF),
                }
            } else {
                (1u32, 0xFFFE)
            };
            tx_buf[0..4].copy_from_slice(&is_err.to_le_bytes());
            tx_buf[4..8].copy_from_slice(&err_code.to_le_bytes());
            let _sent = syscall_send(
                SLOT_ECHO_REPLY.slot(),
                ECHO_VFS_CROSS_DOMAIN_REPLY_TAG,
                &tx_buf[..8],
                None,
                0,
            );
        }
        Err(SyscallStatus::WouldBlock) => {}
        Err(_) => {
            state.vfs_attack_pending = 0;
            tx_buf[0..4].copy_from_slice(&1u32.to_le_bytes());
            tx_buf[4..8].copy_from_slice(&0xFFFDu32.to_le_bytes());
            let _sent = syscall_send(
                SLOT_ECHO_REPLY.slot(),
                ECHO_VFS_CROSS_DOMAIN_REPLY_TAG,
                &tx_buf[..8],
                None,
                0,
            );
        }
    }
}

fn dispatch_echo_msg(
    tag: u32,
    len: usize,
    heap_start: u64,
    state: &mut EchoFrame,
    rx_buf: &[u8; MAX_ECHO_PAYLOAD],
    tx_buf: &mut [u8; MAX_ECHO_PAYLOAD + 4],
) -> bool {
    match tag {
        ECHO_PING_TAG => {
            let copy_len = len.min(MAX_ECHO_PAYLOAD);
            state.counter = state.counter.wrapping_add(1);
            state.last_heap_start = heap_start;
            let counter_u32 = u32::from_le_bytes([
                state.counter.to_le_bytes()[0],
                state.counter.to_le_bytes()[1],
                state.counter.to_le_bytes()[2],
                state.counter.to_le_bytes()[3],
            ]);

            tx_buf[0..4].copy_from_slice(&counter_u32.to_le_bytes());
            tx_buf[4..4 + copy_len].copy_from_slice(&rx_buf[..copy_len]);
            let _sent = syscall_send(
                SLOT_ECHO_REPLY.slot(),
                ECHO_PONG_TAG,
                &tx_buf[..4 + copy_len],
                None,
                0,
            );
            let _traced = syscall_trace(&TraceRecord::new(
                TRACE_ECHO_PONG,
                TraceLevel::Info,
                0,
                &[state.counter, copy_len as u64, heap_start, 0],
            ));
        }
        ECHO_SCOPE_PROOF_TAG => {
            handle_scope_proof(rx_buf, len, tx_buf);
        }
        ECHO_VFS_CROSS_DOMAIN_ATTACK_TAG => {
            let claimed_slot = if len >= 4 {
                u32::from_le_bytes([rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3]])
            } else {
                11
            };
            let req = VfsRequest {
                header: VfsRequestHeader::ReadFileRange {
                    cap_slot: CapSlot(claimed_slot),
                    file_id: FileId(1),
                    offset: 0,
                    max_len: 64,
                },
                data: &[],
            };
            if let Ok(wlen) = encode_vfs_request(&req, tx_buf)
                && syscall_send(
                    SLOT_VFS_ALT_SEND.slot(),
                    VFS_CMD_TAG,
                    &tx_buf[..wlen],
                    None,
                    0,
                )
                .is_ok()
            {
                state.vfs_attack_pending = 1;
                return true;
            }
            tx_buf[0..4].copy_from_slice(&1u32.to_le_bytes());
            tx_buf[4..8].copy_from_slice(&0xFFFCu32.to_le_bytes());
            let _sent = syscall_send(
                SLOT_ECHO_REPLY.slot(),
                ECHO_VFS_CROSS_DOMAIN_REPLY_TAG,
                &tx_buf[..8],
                None,
                0,
            );
        }
        #[cfg(feature = "fault-injection")]
        ECHO_FAULT_TAG => {
            halos_abi::mark_fault_injection_active();
            let _traced = syscall_trace(&TraceRecord::new(
                TRACE_ECHO_FAULT_TRIGGER,
                TraceLevel::Warn,
                0,
                &[0xDEAD_BEEF, 0, 0, 0],
            ));
            // SAFETY: Fault-injection test intentionally reads an unmapped address (`0xDEAD_BEEF`)
            // to trigger a Ring-3 `#PF` caught by the kernel fault handler.
            let _fault_val = unsafe {
                core::ptr::read_volatile(core::ptr::with_exposed_provenance::<u64>(0xDEAD_BEEF))
            };
            // SAFETY: Fallback trap if fault read unexpectedly returns; terminates Ring-3 actor.
            unsafe { core::arch::asm!("ud2", options(noreturn)) }
        }
        _ => {}
    }
    false
}

fn echo_poll_step(ctx: &StartContext, state: &mut EchoFrame, input: PollInput) -> PollDisposition {
    if ctx.find_handle(HandleKind::Endpoint, 0) != Some(SLOT_ECHO_REQ.slot())
        || ctx.find_handle(HandleKind::Endpoint, 1) != Some(SLOT_ECHO_REPLY.slot())
    {
        return PollDisposition::Exit(-1);
    }

    let heap_start = ctx.heap_start().as_usize() as u64;

    match input {
        PollInput::Initial => {
            state.counter = 1;
            state.last_heap_start = heap_start;
            state.vfs_attack_pending = 0;
            let _traced = syscall_trace(&TraceRecord::new(
                TRACE_ECHO_STATE0_POLL,
                TraceLevel::Info,
                0,
                &[
                    u64::from(SLOT_ECHO_REQ.raw()),
                    u64::from(SLOT_ECHO_REPLY.raw()),
                    heap_start,
                    state.counter,
                ],
            ));
        }
        PollInput::Rehydrated { .. } => {
            state.last_heap_start = heap_start;
            let _traced = syscall_trace(&TraceRecord::new(
                TRACE_ECHO_STATE0_POLL,
                TraceLevel::Info,
                0,
                &[
                    u64::from(SLOT_ECHO_REQ.raw()),
                    u64::from(SLOT_ECHO_REPLY.raw()),
                    heap_start,
                    state.counter,
                ],
            ));
        }
        PollInput::Ready { .. } => {}
    }

    let mut rx_buf = [0u8; MAX_ECHO_PAYLOAD];
    let mut tx_buf = [0u8; MAX_ECHO_PAYLOAD + 4];
    drain_pending_vfs_attack(state, &mut rx_buf, &mut tx_buf);

    for _ in 0..8 {
        let meta = match syscall_recv(SLOT_ECHO_REQ.slot(), RecvMode::NonBlocking, &mut rx_buf) {
            Ok(m) => m,
            Err(
                SyscallStatus::NotFound
                | SyscallStatus::StaleEpoch
                | SyscallStatus::InvalidCapability,
            ) => return PollDisposition::Exit(0),
            Err(_) => break,
        };
        let len = meta.len as usize;
        if dispatch_echo_msg(meta.tag, len, heap_start, state, &rx_buf, &mut tx_buf) {
            break;
        }
    }

    if state.vfs_attack_pending != 0 {
        PollDisposition::WaitEndpoints {
            mask: SLOT_ECHO_REQ.slot_bit() | SLOT_VFS_ALT_RECV.slot_bit(),
            next_state: STATE_AWAIT_VFS_REPLY,
        }
    } else {
        PollDisposition::WaitEndpoints {
            mask: SLOT_ECHO_REQ.slot_bit(),
            next_state: STATE_AWAIT_REQ,
        }
    }
}
