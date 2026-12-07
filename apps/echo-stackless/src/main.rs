//! Unprivileged Ring-3 **`(HalosNative, Stackless)`** actor (`apps/echo-stackless`).
//!
//! Demonstrates (`EXEC-MODEL-SPEC v0.6.0 §2, §4, §7`):
//! - `.note.halos` v2 (`0x4841_0002` + `0x4841_0003`) emitting `(HalosNative, Stackless)`
//!   and compile-time-validated `CSpaceLayout` bound via `TypedSlot<R>`
//! - Flat, zero-padding `#[derive(PodContinuation)]` continuation state (`EchoFrame`)
//! - Returning `poll_step` entry via `halos_entry_stackless!(EchoFrame, echo_poll_step)`
//!   running on per-CPU Option B `CorePollStack` and parking in `QuiescentAwait` via
//!   `OpSelector::PollPark (0x05)`
//! - Cross-CR3 copy-only Tier-A & Tier-B echo replies stamped with live `EchoFrame.counter`
//! - M7 process-scoped HTrace confinement proof (`ECHO_SCOPE_PROOF_TAG`)
//! - Deliberate Ring-3 `#PF` (`0xDEAD_BEEF`) on `ECHO_FAULT_TAG` (Gate 2 proof)

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

#[cfg(feature = "fault-injection")]
use halos_abi::ECHO_FAULT_TAG;
use halos_abi::syscall::cap_invoke;
use halos_abi::{
    CapSlot, HandleKind, RecvMode, SLOT_FLAG_OPTIONAL, SyscallStatus, TraceClass, TraceLevel,
    TraceRecord,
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
/// - Slot 3: Process-scoped `TraceSession` (`TraceClass::ALL`, optional for M7 Gate 3b)
const SLOT_ECHO_REQ: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
const SLOT_ECHO_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
const SLOT_TRACE_SESSION: TypedSlot<TraceSessionRole> = TypedSlot::new(CapSlot(3));

/// Flat, zero-padding cross-ASLR continuation record (`16 B`, 8-byte aligned).
///
/// Survives `CaptureFrame` (`QuiescentAwait`) -> `ConstructAddressSpace` rehydration
/// across differing ASLR `synth_va_base` addresses with zero pointer fix-ups and
/// zero user-space `FrameHeader` bytes.
#[repr(C)]
#[derive(Copy, Clone, PodContinuation)]
struct EchoFrame {
    counter: u64,
    last_heap_start: u64,
}

halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_ECHO_REQ.default_spec(),
    SLOT_ECHO_REPLY.default_spec(),
    SLOT_TRACE_SESSION.spec(TraceClass::READ_RING.0, SLOT_FLAG_OPTIONAL),
]);
halos_rt::halos_entry_stackless!(EchoFrame, echo_poll_step);

const ECHO_PING_TAG: u32 = 0xE001;
const ECHO_PONG_TAG: u32 = 0xE002;
const ECHO_SCOPE_PROOF_TAG: u32 = 0xE007;
const ECHO_SCOPE_PROOF_REPLY_TAG: u32 = 0xE008;

const TRACE_ECHO_STATE0_POLL: u32 = 0x3001;
const TRACE_ECHO_PONG: u32 = 0x3002;
const TRACE_ECHO_SCOPE_USDT: u32 = 0x3070;
#[cfg(feature = "fault-injection")]
const TRACE_ECHO_FAULT_TRIGGER: u32 = 0x30FF;

const STATE_AWAIT_REQ: u32 = 1;
const MAX_ECHO_PAYLOAD: usize = 2048;
const SCOPE_DRAIN_EVENTS: usize = 32;
const PROBE_EVENT_BYTES: usize = 64;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { asm!("ud2", options(noreturn)) }
}

#[inline(never)]
fn handle_scope_proof(rx_buf: &[u8], len: usize, tx_buf: &mut [u8]) {
    if len < 12 {
        return;
    }
    let trace_slot = CapSlot(u32::from_le_bytes([
        rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3],
    ]));
    let expected_pid = u64::from_le_bytes([
        rx_buf[4], rx_buf[5], rx_buf[6], rx_buf[7], rx_buf[8], rx_buf[9], rx_buf[10], rx_buf[11],
    ]);

    // Emit own-PID USDT probes to guarantee non-empty process-scoped capture.
    for seq in 1..=3u64 {
        let _ = syscall_trace(&TraceRecord::new(
            TRACE_ECHO_SCOPE_USDT,
            TraceLevel::Info,
            0,
            &[seq, seq * 64, expected_pid, 0],
        ));
    }

    // 1. Prove Process-scoped TraceSession is denied TRACE_CONFIGURE.
    let config_status =
        match syscall_trace_configure(trace_slot, cap_invoke::TRACE_CONFIGURE_QUERY, None) {
            Ok(_) => SyscallStatus::Ok as u32,
            Err(st) => st as u32,
        };

    // 2. Drain and audit every event's PID field (offset 8..16 in 64 B ProbeEvent).
    let mut scope_buf = [0u8; SCOPE_DRAIN_EVENTS * PROBE_EVENT_BYTES];
    let mut drain_status = SyscallStatus::Ok as u32;
    let mut own_events = 0u32;
    let mut foreign_leaks = 0u32;
    let mut total_events = 0u32;
    for _ in 0..4 {
        match syscall_trace_drain(trace_slot, &mut scope_buf, SCOPE_DRAIN_EVENTS, None) {
            Ok((written, _missed)) => {
                let n = (written as usize).min(SCOPE_DRAIN_EVENTS);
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
                    total_events = total_events.saturating_add(1);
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
    tx_buf[16..20].copy_from_slice(&total_events.to_le_bytes());
    let _ = syscall_send(
        SLOT_ECHO_REPLY.slot(),
        ECHO_SCOPE_PROOF_REPLY_TAG,
        &tx_buf[..20],
        None,
        0,
    );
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
            let _ = syscall_trace(&TraceRecord::new(
                TRACE_ECHO_STATE0_POLL,
                TraceLevel::Info,
                0,
                &[
                    SLOT_ECHO_REQ.raw() as u64,
                    SLOT_ECHO_REPLY.raw() as u64,
                    heap_start,
                    state.counter,
                ],
            ));
        }
        PollInput::Rehydrated { .. } => {
            // Preserve rehydrated `state.counter`; record the fresh ASLR `heap_start`.
            state.last_heap_start = heap_start;
            let _ = syscall_trace(&TraceRecord::new(
                TRACE_ECHO_STATE0_POLL,
                TraceLevel::Info,
                0,
                &[
                    SLOT_ECHO_REQ.raw() as u64,
                    SLOT_ECHO_REPLY.raw() as u64,
                    heap_start,
                    state.counter,
                ],
            ));
        }
        PollInput::Ready { .. } => {}
    }

    let mut rx_buf = [0u8; MAX_ECHO_PAYLOAD];
    let mut tx_buf = [0u8; MAX_ECHO_PAYLOAD + 4];

    // Drain any ready message(s) non-blockingly, then unwind CorePollStack into QuiescentAwait.
    for _ in 0..8 {
        let meta = match syscall_recv(SLOT_ECHO_REQ.slot(), RecvMode::NonBlocking, &mut rx_buf) {
            Ok(m) => m,
            Err(SyscallStatus::WouldBlock) => break,
            Err(
                SyscallStatus::NotFound
                | SyscallStatus::StaleEpoch
                | SyscallStatus::InvalidCapability,
            ) => return PollDisposition::Exit(0),
            Err(_) => break,
        };
        let len = meta.len as usize;

        match meta.tag {
            ECHO_PING_TAG => {
                let copy_len = len.min(MAX_ECHO_PAYLOAD);
                state.counter = state.counter.wrapping_add(1);
                state.last_heap_start = heap_start;
                let counter_u32 = state.counter as u32;

                tx_buf[0..4].copy_from_slice(&counter_u32.to_le_bytes());
                tx_buf[4..4 + copy_len].copy_from_slice(&rx_buf[..copy_len]);
                let _ = syscall_send(
                    SLOT_ECHO_REPLY.slot(),
                    ECHO_PONG_TAG,
                    &tx_buf[..4 + copy_len],
                    None,
                    0,
                );
                let _ = syscall_trace(&TraceRecord::new(
                    TRACE_ECHO_PONG,
                    TraceLevel::Info,
                    0,
                    &[state.counter, copy_len as u64, heap_start, 0],
                ));
            }
            ECHO_SCOPE_PROOF_TAG => {
                handle_scope_proof(&rx_buf, len, &mut tx_buf);
            }
            #[cfg(feature = "fault-injection")]
            ECHO_FAULT_TAG => {
                halos_abi::mark_fault_injection_active();
                let _ = syscall_trace(&TraceRecord::new(
                    TRACE_ECHO_FAULT_TRIGGER,
                    TraceLevel::Warn,
                    0,
                    &[0xDEAD_BEEF, 0, 0, 0],
                ));
                // Gate 2: Real hardware Ring-3 `#PF` at unmapped address `0xDEAD_BEEF`.
                let _ = unsafe { core::ptr::read_volatile(0xDEAD_BEEF as *const u64) };
                unsafe { core::arch::asm!("ud2", options(noreturn)) }
            }
            _ => {}
        }
    }

    PollDisposition::WaitEndpoints {
        mask: SLOT_ECHO_REQ.slot_bit(),
        next_state: STATE_AWAIT_REQ,
    }
}
