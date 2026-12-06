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

use halos_abi::{FrameHeader, HandleKind, StartRecord, TraceLevel};
use halos_rt::{
    ProcessArena, Reactor, SingleThreadStatic, SyscallEndpointPoller, endpoint_recv,
    find_handle_nth, init_process_arena, parse_start_record, syscall_send, syscall_trace,
    syscall_yield,
};

halos_rt::halos_note_native!(64, 0);
halos_rt::halos_entry_native!(echo_main);

const ECHO_PING_TAG: u32 = 0xE001;
const ECHO_PONG_TAG: u32 = 0xE002;
const ECHO_FAULT_TAG: u32 = 0xE0FF;

const TRACE_ECHO_STATE0_POLL: u32 = 0x3001;
const TRACE_ECHO_PONG: u32 = 0x3002;
const TRACE_ECHO_FAULT_TRIGGER: u32 = 0x30FF;

const MAX_ECHO_PAYLOAD: usize = 2048;

static PROCESS_ARENA_SLOT: SingleThreadStatic<Option<ProcessArena>> =
    SingleThreadStatic::new(None);
static RX_BUF: SingleThreadStatic<[u8; MAX_ECHO_PAYLOAD]> =
    SingleThreadStatic::new([0u8; MAX_ECHO_PAYLOAD]);
static TX_BUF: SingleThreadStatic<[u8; MAX_ECHO_PAYLOAD + 4]> =
    SingleThreadStatic::new([0u8; MAX_ECHO_PAYLOAD + 4]);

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
    unsafe {
        let slot = PROCESS_ARENA_SLOT.get_mut();
        *slot = Some(validated.init_arena_mapped());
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
    let rx_buf = unsafe { RX_BUF.get_mut() };
    let tx_buf = unsafe { TX_BUF.get_mut() };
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

        let _ = syscall_trace(
            TRACE_ECHO_STATE0_POLL,
            TraceLevel::Info,
            &[entry_ep.0 as u64, reply_ep.0 as u64, heap_start, start_counter],
        );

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
                    let _ = syscall_send(reply_ep, ECHO_PONG_TAG, &tx_buf[..4 + copy_len]);
                    let _ = syscall_trace(
                        TRACE_ECHO_PONG,
                        TraceLevel::Info,
                        &[counter, copy_len as u64, heap_start, 0],
                    );
                }
                ECHO_FAULT_TAG => {
                    let _ = syscall_trace(
                        TRACE_ECHO_FAULT_TRIGGER,
                        TraceLevel::Warn,
                        &[0xDEAD_BEEF, 0, 0, 0],
                    );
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
