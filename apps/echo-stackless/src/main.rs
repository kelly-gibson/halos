//! Unprivileged Ring-3 **`ProgramAbi::HalosNative` stackless actor** (`echo-stackless`).
//!
//! Demonstrates:
//! - `.note.halos` `HalosNative { root_frame_size: 64, initial_state: 0 }` ABI
//! - `StartRecord` parsing + `ProcessArena` initialization (`halos-rt`)
//! - Tagged `Reactor` + `SyscallEndpointPoller` + `endpoint_recv` actor loop (zero
//!   throwaway probe buffer; handles both empty and pre-queued mailboxes on state-0)
//! - Cross-CR3 copy-only Tier-A & Tier-B echo replies stamped with live `FrameHeader.state`
//! - Deliberate Ring-3 `#PF` (`0xDEAD_BEEF`) on `ECHO_FAULT_TAG` (Gate 2 proof)

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;
use core::pin::pin;

use halos_abi::syscall::cap_invoke;
use halos_abi::{
    CapSlot, FrameHeader, HandleKind, StartRecord, SyscallStatus, TraceLevel, TraceRecord,
};
use halos_rt::{
    ClaimOnceStatic, ProcessArena, Reactor, SyscallEndpointPoller, endpoint_recv, find_handle_nth,
    init_process_arena, parse_start_record, syscall_send, syscall_trace, syscall_trace_configure,
    syscall_trace_drain, syscall_yield,
};

halos_rt::halos_note_native!(64, 0);
halos_rt::halos_entry_native!(echo_main);

const ECHO_PING_TAG: u32 = 0xE001;
const ECHO_PONG_TAG: u32 = 0xE002;
const ECHO_SCOPE_PROOF_TAG: u32 = 0xE007;
const ECHO_SCOPE_PROOF_REPLY_TAG: u32 = 0xE008;
const ECHO_FAULT_TAG: u32 = 0xE0FF;

const TRACE_ECHO_STATE0_POLL: u32 = 0x3001;
const TRACE_ECHO_PONG: u32 = 0x3002;
const TRACE_ECHO_SCOPE_USDT: u32 = 0x3070;
const TRACE_ECHO_FAULT_TRIGGER: u32 = 0x30FF;

const MAX_ECHO_PAYLOAD: usize = 2048;
const SCOPE_DRAIN_EVENTS: usize = 32;
const PROBE_EVENT_BYTES: usize = 64;

static PROCESS_ARENA_SLOT: ClaimOnceStatic<Option<ProcessArena>> =
    ClaimOnceStatic::new(None);
static RX_BUF: ClaimOnceStatic<[u8; MAX_ECHO_PAYLOAD]> =
    ClaimOnceStatic::new([0u8; MAX_ECHO_PAYLOAD]);
static TX_BUF: ClaimOnceStatic<[u8; MAX_ECHO_PAYLOAD + 4]> =
    ClaimOnceStatic::new([0u8; MAX_ECHO_PAYLOAD + 4]);
static SCOPE_DRAIN_BUF: ClaimOnceStatic<[u8; SCOPE_DRAIN_EVENTS * PROBE_EVENT_BYTES]> =
    ClaimOnceStatic::new([0u8; SCOPE_DRAIN_EVENTS * PROBE_EVENT_BYTES]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { asm!("ud2", options(noreturn)) }
}

extern "C" fn echo_main(start_record_ptr: *const StartRecord, frame_ptr: *mut FrameHeader) -> ! {
    if start_record_ptr.is_null()
        || frame_ptr.is_null()
        || !start_record_ptr.is_aligned()
        || !frame_ptr.is_aligned()
    {
        unsafe { asm!("ud2", options(noreturn)) }
    }

    let start_ref = unsafe { &*start_record_ptr };
    let Ok(validated) = parse_start_record(start_ref) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    let frame_size = unsafe { (*frame_ptr).size as usize };
    if frame_size < 64 {
        unsafe { asm!("ud2", options(noreturn)) }
    }

    // Initialize the process-local bump arena from the constructor's StartRecord.
    {
        let slot = PROCESS_ARENA_SLOT.claim_or_abort().into_mut();
        *slot = Some(unsafe { validated.init_arena_mapped() });
        if let Some(arena_ref) = slot.as_ref() {
            let _ = init_process_arena(arena_ref);
        }
    }

    let Some(entry_ep) = find_handle_nth(validated.handles(), HandleKind::Endpoint, 0) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let Some(reply_ep) = find_handle_nth(validated.handles(), HandleKind::Endpoint, 1) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    let poller = SyscallEndpointPoller;
    let rx_buf = RX_BUF.claim_or_abort().into_mut();
    let tx_buf = TX_BUF.claim_or_abort().into_mut();
    let scope_buf = SCOPE_DRAIN_BUF.claim_or_abort().into_mut();
    let heap_start = validated.heap_start().as_usize() as u64;

    let echo_task = pin!(async move {
        // Proactive state-0 work before first `.await` (EXEC-MODEL §4.3).
        // Store the live counter in the hoisted frame body (`frame_bytes[16..24]` as
        // `u64` LE) and mirror it in `FrameHeader.state` (`frame_bytes[0..4]`).
        // On cold start (`state == 0`), initialize `counter = 1`; on cross-ASLR
        // rehydration (`state > 0`), resume from `frame_bytes[16..24]` with ZERO reset!
        let frame_bytes =
            unsafe { core::slice::from_raw_parts_mut(frame_ptr.cast::<u8>(), frame_size) };
        let initial_state = u32::from_le_bytes([
            frame_bytes[0],
            frame_bytes[1],
            frame_bytes[2],
            frame_bytes[3],
        ]);
        let start_counter: u64 = if initial_state == 0 {
            frame_bytes[0..4].copy_from_slice(&1u32.to_le_bytes());
            frame_bytes[16..24].copy_from_slice(&1u64.to_le_bytes());
            1
        } else {
            u64::from_le_bytes([
                frame_bytes[16],
                frame_bytes[17],
                frame_bytes[18],
                frame_bytes[19],
                frame_bytes[20],
                frame_bytes[21],
                frame_bytes[22],
                frame_bytes[23],
            ])
        };
        // Record active ASLR `StartRecord.heap_start` inside the hoisted frame (`[24..32]`).
        frame_bytes[24..32].copy_from_slice(&heap_start.to_le_bytes());

        let _ = syscall_trace(&TraceRecord::new(
            TRACE_ECHO_STATE0_POLL,
            TraceLevel::Info,
            0,
            &[entry_ep.0 as u64, reply_ep.0 as u64, heap_start, start_counter],
        ));

        loop {
            let Ok((tag, len)) = endpoint_recv(&poller, entry_ep, rx_buf).await else {
                let _ = syscall_yield();
                continue;
            };

            match tag {
                ECHO_PING_TAG => {
                    let copy_len = len.min(MAX_ECHO_PAYLOAD);
                    let counter = u64::from_le_bytes([
                        frame_bytes[16],
                        frame_bytes[17],
                        frame_bytes[18],
                        frame_bytes[19],
                        frame_bytes[20],
                        frame_bytes[21],
                        frame_bytes[22],
                        frame_bytes[23],
                    ])
                    .wrapping_add(1);
                    let state_u32 = counter as u32;
                    frame_bytes[0..4].copy_from_slice(&state_u32.to_le_bytes());
                    frame_bytes[16..24].copy_from_slice(&counter.to_le_bytes());

                    tx_buf[0..4].copy_from_slice(&state_u32.to_le_bytes());
                    tx_buf[4..4 + copy_len].copy_from_slice(&rx_buf[..copy_len]);
                    let _ = syscall_send(reply_ep, ECHO_PONG_TAG, &tx_buf[..4 + copy_len], None, 0);
                    let _ = syscall_trace(&TraceRecord::new(
                        TRACE_ECHO_PONG,
                        TraceLevel::Info,
                        0,
                        &[counter, copy_len as u64, heap_start, 0],
                    ));
                }
                ECHO_SCOPE_PROOF_TAG => {
                    if len < 12 {
                        continue;
                    }
                    let trace_slot = CapSlot(u32::from_le_bytes([
                        rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3],
                    ]));
                    let expected_pid = u64::from_le_bytes([
                        rx_buf[4], rx_buf[5], rx_buf[6], rx_buf[7], rx_buf[8], rx_buf[9],
                        rx_buf[10], rx_buf[11],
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

                    // 1. Prove Process-scoped TraceCap is denied TRACE_CONFIGURE.
                    let config_status = match syscall_trace_configure(
                        trace_slot,
                        cap_invoke::TRACE_CONFIGURE_QUERY,
                        None,
                    ) {
                        Ok(_) => SyscallStatus::Ok as u32,
                        Err(st) => st as u32,
                    };

                    // 2. Drain and audit every event's PID field (offset 8..16 in 64B ProbeEvent).
                    let mut drain_status = SyscallStatus::Ok as u32;
                    let mut own_events = 0u32;
                    let mut foreign_leaks = 0u32;
                    let mut total_events = 0u32;
                    for _ in 0..4 {
                        match syscall_trace_drain(trace_slot, scope_buf, SCOPE_DRAIN_EVENTS, None) {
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
                    let _ = syscall_send(reply_ep, ECHO_SCOPE_PROOF_REPLY_TAG, &tx_buf[..20], None, 0);
                }
                ECHO_FAULT_TAG => {
                    let _ = syscall_trace(&TraceRecord::new(
                        TRACE_ECHO_FAULT_TRIGGER,
                        TraceLevel::Warn,
                        0,
                        &[0xDEAD_BEEF, 0, 0, 0],
                    ));
                    // Gate 2: Real hardware Ring-3 `#PF` at unmapped address `0xDEAD_BEEF`.
                    let _ = unsafe { core::ptr::read_volatile(0xDEAD_BEEF as *const u64) };
                    unsafe { asm!("ud2", options(noreturn)) }
                }
                _ => {}
            }
        }
    });

    let mut reactor = Reactor::<2>::new();
    let Ok(task_id) = reactor.spawn(echo_task) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    loop {
        let _ = reactor.run_until_stalled();
        let _ = syscall_yield();
        reactor.wake_task(task_id);
    }
}
