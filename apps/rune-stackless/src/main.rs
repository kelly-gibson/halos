//! Unprivileged Ring-3 **`ProgramAbi::HalosRune(RuneMode::Stackless)`**
//! `#[sentinelproc]` actor (`rune-stackless`).
//!
//! Demonstrates (`M3 Exit Gate #6`):
//! - `.note.halos` `HalosRune(Stackless { root_frame_size: 32, initial_state: 0 })`
//!   (`16 B FrameHeader + 2 hoisted i64 slots = 32 B`)
//! - `StartRecord` parsing (`RDI`) and live `FrameHeader` + hoisted-slot slice
//!   (`RSI`) residing directly inside the constructor-mapped `HEAP`
//! - Loading AOT-compiled BLAKE3-verified `counter.unit` via `halos_rt::read_image_cap`
//! - Repeatedly polling `Vm::new().poll_sentinelproc(&unit, &mut host, frame_slice, 5_000)`
//!   across cooperative `await yield_state()` suspension points, proving flat-state
//!   persistence purely in `FrameHeader` + hoisted body bytes.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;
use core::pin::pin;

use halos_abi::{CapSlot, FrameHeader, HandleKind, ProcessId, StartRecord, TraceLevel, TraceRecord};
use halos_rt::{
    ClaimOnceStatic, Reactor, SyscallEndpointPoller, endpoint_recv, find_handle_nth,
    parse_start_record, read_image_cap, syscall_bound_cap_invoke, syscall_bound_trace,
    syscall_send, syscall_trace, syscall_yield,
};
use halos_rune_host::{BOUND_NATIVE_EXPORTS, BoundNativeHost};
use halos_rune_vm::{SentinelProcStatus, Unit, UnitKind, UnitView, Vm};

halos_rt::halos_note_rune_stackless!(32, 0);
halos_rt::halos_entry_native!(rune_stackless_main);

const _: () = assert!(BOUND_NATIVE_EXPORTS.len() == 4);

const RUNE_SL_RUN_TAG: u32 = 0xC001;
const RUNE_SL_REPLY_TAG: u32 = 0xC002;
const RUNE_STEP_ONCE_TAG: u32 = 0xA002;
const RUNE_RESUME_TO_DONE_TAG: u32 = 0xA003;

const TRACE_RUNE_SL_READY: u32 = 0xA100;
const TRACE_RUNE_SL_DONE: u32 = 0xA101;
const TRACE_RUNE_SL_STEPPED: u32 = 0xA102;
const TRACE_RUNE_SL_RESUMED: u32 = 0xA103;

const ROOT_FRAME_BYTES: usize = 32;
const MAX_UNIT_BYTES: usize = 8_192;

static UNIT_BUF: ClaimOnceStatic<[u8; MAX_UNIT_BYTES]> =
    ClaimOnceStatic::new([0u8; MAX_UNIT_BYTES]);
static RX_BUF: ClaimOnceStatic<[u8; 64]> = ClaimOnceStatic::new([0u8; 64]);
static TX_BUF: ClaimOnceStatic<[u8; 32]> = ClaimOnceStatic::new([0u8; 32]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { asm!("ud2", options(noreturn)) }
}

struct Ring3StacklessHost;

impl BoundNativeHost for Ring3StacklessHost {
    fn propose_restart(&mut self, _target: ProcessId, _reason_hint: u32) {}

    fn propose_teardown(&mut self, _target: ProcessId, _reason_hint: u32) {}

    fn cap_invoke(&mut self, slot: u32, selector: u32, args: &[u64]) -> (u64, u32) {
        syscall_bound_cap_invoke(slot, selector, args)
    }

    fn trace(&mut self, record: &TraceRecord) {
        syscall_bound_trace(record);
    }
}

fn encode_reply(
    dst: &mut [u8],
    status: u32,
    final_state: u32,
    suspend_count: u32,
    frame_size: u32,
    result: i64,
) -> usize {
    dst[0..4].copy_from_slice(&status.to_le_bytes());
    dst[4..8].copy_from_slice(&final_state.to_le_bytes());
    dst[8..12].copy_from_slice(&suspend_count.to_le_bytes());
    dst[12..16].copy_from_slice(&frame_size.to_le_bytes());
    dst[16..24].copy_from_slice(&result.to_le_bytes());
    24
}

fn poll_to_completion(unit: &UnitView<'_>, frame_slice: &mut [u8]) -> (u32, u32, u32, i64) {
    let mut host = Ring3StacklessHost;
    let mut suspend_count: u32 = 0;
    let mut status_code: u32 = 0;
    let mut final_result: i64 = 0;
    let mut completed = false;

    for _ in 0..16 {
        // Fresh `Vm::new()` on every poll proves 100% of continuation state
        // lives exclusively inside the flat `FrameHeader` + hoisted slots.
        let mut vm = Vm::new();
        match vm.poll_sentinelproc(unit, &mut host, frame_slice, 5_000) {
            Ok(SentinelProcStatus::Pending { next_state }) => {
                suspend_count += 1;
                if next_state == 0 || next_state == u32::MAX {
                    status_code = 5;
                    break;
                }
                let _ = syscall_yield();
            }
            Ok(SentinelProcStatus::Completed(val)) => {
                final_result = val;
                completed = true;
                break;
            }
            Err(_) => {
                status_code = 4;
                break;
            }
        }
    }
    if !completed && status_code == 0 {
        status_code = 6;
    }

    let final_state = u32::from_le_bytes([
        frame_slice[0],
        frame_slice[1],
        frame_slice[2],
        frame_slice[3],
    ]);
    (status_code, final_state, suspend_count, final_result)
}

extern "C" fn rune_stackless_main(
    start_record_ptr: *const StartRecord,
    frame_ptr: *mut FrameHeader,
) -> ! {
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

    let frame_size = unsafe { (*frame_ptr).size };
    if (frame_size as usize) < ROOT_FRAME_BYTES {
        unsafe { asm!("ud2", options(noreturn)) }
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
    let unit_buf = UNIT_BUF.claim_or_abort().into_mut();
    let heap_start = validated.heap_start().as_usize() as u64;

    let task = pin!(async move {
        let _ = syscall_trace(&TraceRecord::new(
            TRACE_RUNE_SL_READY,
            TraceLevel::Info,
            0,
            &[
                entry_ep.0 as u64,
                reply_ep.0 as u64,
                heap_start,
                unsafe { (*frame_ptr).state as u64 },
            ],
        ));

        loop {
            let Ok((tag, len)) = endpoint_recv(&poller, entry_ep, rx_buf).await else {
                let _ = syscall_yield();
                continue;
            };
            if !matches!(
                tag,
                RUNE_SL_RUN_TAG | RUNE_STEP_ONCE_TAG | RUNE_RESUME_TO_DONE_TAG
            ) || len < 4
            {
                continue;
            }

            let unit_slot = u32::from_le_bytes([rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3]]);
            let Ok(unit_len) = read_image_cap(CapSlot(unit_slot), unit_buf) else {
                let n = encode_reply(tx_buf, 1, 0, 0, frame_size, 0);
                let _ = syscall_send(reply_ep, RUNE_SL_REPLY_TAG, &tx_buf[..n], None, 0);
                continue;
            };

            let Ok(unit) = Unit::parse(&unit_buf[..unit_len]) else {
                let n = encode_reply(tx_buf, 2, 0, 0, frame_size, 0);
                let _ = syscall_send(reply_ep, RUNE_SL_REPLY_TAG, &tx_buf[..n], None, 0);
                continue;
            };
            if unit.kind() != UnitKind::SentinelProcStackless
                || unit.root_frame_size() > frame_size
                || (frame_size as usize) < ROOT_FRAME_BYTES
            {
                let n = encode_reply(tx_buf, 3, 0, 0, frame_size, 0);
                let _ = syscall_send(reply_ep, RUNE_SL_REPLY_TAG, &tx_buf[..n], None, 0);
                continue;
            }

            // Borrow the live `FrameHeader` + hoisted `i64` body directly in HEAP,
            // sliced strictly to `unit.root_frame_size()`.
            let full_frame =
                unsafe { core::slice::from_raw_parts_mut(frame_ptr.cast::<u8>(), frame_size as usize) };
            let unit_frame_size = unit.root_frame_size();
            let frame_slice = &mut full_frame[..unit_frame_size as usize];

            match tag {
                RUNE_SL_RUN_TAG => {
                    // M3 1-shot request: reset state to 0 and poll to completion.
                    frame_slice[0..4].copy_from_slice(&0u32.to_le_bytes());
                    frame_slice[4..8].copy_from_slice(&unit_frame_size.to_le_bytes());

                    let (status_code, final_state, suspend_count, final_result) =
                        poll_to_completion(&unit, frame_slice);
                    // Restore original constructor frame_size in FrameHeader.size if shrunk.
                    frame_slice[4..8].copy_from_slice(&frame_size.to_le_bytes());

                    let _ = syscall_trace(&TraceRecord::new(
                        TRACE_RUNE_SL_DONE,
                        TraceLevel::Info,
                        0,
                        &[
                            status_code as u64,
                            final_state as u64,
                            suspend_count as u64,
                            final_result as u64,
                        ],
                    ));

                    let n = encode_reply(
                        tx_buf,
                        status_code,
                        final_state,
                        suspend_count,
                        frame_size,
                        final_result,
                    );
                    let _ = syscall_send(reply_ep, RUNE_SL_REPLY_TAG, &tx_buf[..n], None, 0);
                }
                RUNE_STEP_ONCE_TAG => {
                    // M5 step-once: run EXACTLY ONE `poll_sentinelproc` step against the live
                    // flat `FrameHeader` + hoisted `i64` body without resetting `state`.
                    let initial_state = u32::from_le_bytes([
                        frame_slice[0],
                        frame_slice[1],
                        frame_slice[2],
                        frame_slice[3],
                    ]);
                    frame_slice[4..8].copy_from_slice(&unit_frame_size.to_le_bytes());

                    let mut host = Ring3StacklessHost;
                    let mut vm = Vm::new();
                    let (status_code, new_state, suspends, result) =
                        match vm.poll_sentinelproc(&unit, &mut host, frame_slice, 5_000) {
                            Ok(SentinelProcStatus::Pending { next_state }) => {
                                (0u32, next_state, 1u32, 0i64)
                            }
                            Ok(SentinelProcStatus::Completed(val)) => {
                                (0u32, u32::MAX, 0u32, val)
                            }
                            Err(_) => (4u32, initial_state, 0u32, 0i64),
                        };
                    frame_slice[4..8].copy_from_slice(&frame_size.to_le_bytes());

                    let _ = syscall_trace(&TraceRecord::new(
                        TRACE_RUNE_SL_STEPPED,
                        TraceLevel::Info,
                        0,
                        &[
                            status_code as u64,
                            initial_state as u64,
                            new_state as u64,
                            heap_start,
                        ],
                    ));

                    let n = encode_reply(
                        tx_buf,
                        status_code,
                        initial_state,
                        new_state,
                        suspends,
                        result,
                    );
                    let _ = syscall_send(reply_ep, RUNE_SL_REPLY_TAG, &tx_buf[..n], None, 0);
                }
                RUNE_RESUME_TO_DONE_TAG => {
                    // M5 resume-to-done: record rehydrated `initial_state` (WITHOUT resetting!)
                    // and poll `vm.poll_sentinelproc` from that live flat `Frame` to completion.
                    let initial_state = u32::from_le_bytes([
                        frame_slice[0],
                        frame_slice[1],
                        frame_slice[2],
                        frame_slice[3],
                    ]);
                    frame_slice[4..8].copy_from_slice(&unit_frame_size.to_le_bytes());

                    let (status_code, final_state, remaining_suspends, final_result) =
                        poll_to_completion(&unit, frame_slice);
                    frame_slice[4..8].copy_from_slice(&frame_size.to_le_bytes());

                    let _ = syscall_trace(&TraceRecord::new(
                        TRACE_RUNE_SL_RESUMED,
                        TraceLevel::Info,
                        0,
                        &[
                            initial_state as u64,
                            final_state as u64,
                            remaining_suspends as u64,
                            final_result as u64,
                        ],
                    ));

                    let n = encode_reply(
                        tx_buf,
                        status_code,
                        initial_state,
                        final_state,
                        remaining_suspends,
                        final_result,
                    );
                    let _ = syscall_send(reply_ep, RUNE_SL_REPLY_TAG, &tx_buf[..n], None, 0);
                }
                _ => {}
            }
        }
    });

    let mut reactor = Reactor::<2>::new();
    let Ok(task_id) = reactor.spawn(task) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    loop {
        let _ = reactor.run_until_stalled();
        let _ = syscall_yield();
        reactor.wake_task(task_id);
    }
}
