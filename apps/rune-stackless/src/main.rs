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
    Reactor, SingleThreadStatic, SyscallEndpointPoller, endpoint_recv, find_handle_nth,
    parse_start_record, read_image_cap, syscall_bound_cap_invoke, syscall_bound_trace,
    syscall_send, syscall_trace, syscall_yield,
};
use halos_rune_host::{BOUND_NATIVE_EXPORTS, BoundNativeHost};
use halos_rune_vm::{SentinelProcStatus, Unit, UnitKind, Vm};

halos_rt::halos_note_rune_stackless!(32, 0);
halos_rt::halos_entry_native!(rune_stackless_main);

const _: () = assert!(BOUND_NATIVE_EXPORTS.len() == 4);

const RUNE_SL_RUN_TAG: u32 = 0xC001;
const RUNE_SL_REPLY_TAG: u32 = 0xC002;

const TRACE_RUNE_SL_READY: u32 = 0xA100;
const TRACE_RUNE_SL_DONE: u32 = 0xA101;

const ROOT_FRAME_BYTES: usize = 32;
const MAX_UNIT_BYTES: usize = 8_192;

static UNIT_BUF: SingleThreadStatic<[u8; MAX_UNIT_BYTES]> =
    SingleThreadStatic::new([0u8; MAX_UNIT_BYTES]);
static RX_BUF: SingleThreadStatic<[u8; 64]> = SingleThreadStatic::new([0u8; 64]);
static TX_BUF: SingleThreadStatic<[u8; 32]> = SingleThreadStatic::new([0u8; 32]);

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
    let rx_buf = unsafe { RX_BUF.get_mut() };
    let tx_buf = unsafe { TX_BUF.get_mut() };
    let unit_buf = unsafe { UNIT_BUF.get_mut() };

    let task = pin!(async move {
        let _ = syscall_trace(
            TRACE_RUNE_SL_READY,
            TraceLevel::Info,
            &[
                entry_ep.0 as u64,
                reply_ep.0 as u64,
                frame_size as u64,
                unsafe { (*frame_ptr).state as u64 },
            ],
        );

        loop {
            let Ok((tag, len)) = endpoint_recv(&poller, entry_ep, rx_buf).await else {
                let _ = syscall_yield();
                continue;
            };
            if tag != RUNE_SL_RUN_TAG || len < 4 {
                continue;
            }

            let unit_slot = u32::from_le_bytes([rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3]]);
            let Ok(unit_len) = read_image_cap(CapSlot(unit_slot), unit_buf) else {
                let n = encode_reply(tx_buf, 1, 0, 0, frame_size, 0);
                let _ = syscall_send(reply_ep, RUNE_SL_REPLY_TAG, &tx_buf[..n]);
                continue;
            };

            let Ok(unit) = Unit::parse(&unit_buf[..unit_len]) else {
                let n = encode_reply(tx_buf, 2, 0, 0, frame_size, 0);
                let _ = syscall_send(reply_ep, RUNE_SL_REPLY_TAG, &tx_buf[..n]);
                continue;
            };
            if unit.kind() != UnitKind::SentinelProcStackless
                || unit.root_frame_size() > frame_size
                || (frame_size as usize) < ROOT_FRAME_BYTES
            {
                let n = encode_reply(tx_buf, 3, 0, 0, frame_size, 0);
                let _ = syscall_send(reply_ep, RUNE_SL_REPLY_TAG, &tx_buf[..n]);
                continue;
            }

            // Borrow the live `FrameHeader` + hoisted `i64` body directly in HEAP,
            // sliced strictly to `unit.root_frame_size()`.
            let full_frame =
                unsafe { core::slice::from_raw_parts_mut(frame_ptr.cast::<u8>(), frame_size as usize) };
            let unit_frame_size = unit.root_frame_size();
            let frame_slice = &mut full_frame[..unit_frame_size as usize];
            // Reset state to 0 and stamp active frame size before polling.
            frame_slice[0..4].copy_from_slice(&0u32.to_le_bytes());
            frame_slice[4..8].copy_from_slice(&unit_frame_size.to_le_bytes());

            let mut host = Ring3StacklessHost;
            let mut suspend_count: u32 = 0;
            let mut status_code: u32 = 0;
            let mut final_result: i64 = 0;
            let mut completed = false;

            for _ in 0..16 {
                // Fresh `Vm::new()` on every poll proves 100% of continuation state
                // lives exclusively inside the flat `FrameHeader` + hoisted slots.
                let mut vm = Vm::new();
                match vm.poll_sentinelproc(&unit, &mut host, frame_slice, 5_000) {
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
            // Restore original constructor frame_size in FrameHeader.size if shrunk.
            frame_slice[4..8].copy_from_slice(&frame_size.to_le_bytes());

            let _ = syscall_trace(
                TRACE_RUNE_SL_DONE,
                TraceLevel::Info,
                &[
                    status_code as u64,
                    final_state as u64,
                    suspend_count as u64,
                    final_result as u64,
                ],
            );

            let n = encode_reply(
                tx_buf,
                status_code,
                final_state,
                suspend_count,
                frame_size,
                final_result,
            );
            let _ = syscall_send(reply_ep, RUNE_SL_REPLY_TAG, &tx_buf[..n]);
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
