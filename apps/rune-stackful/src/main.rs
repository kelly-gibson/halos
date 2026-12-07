//! Unprivileged Ring-3 **`ProgramAbi::HalosRune(RuneMode::Stackful)`**
//! Rune worker application (`rune-stackful`).
//!
//! Demonstrates (`M3 Exit Gate #6`):
//! - `.note.halos` `HalosRune(Stackful)` running on a persistent guard-bounded
//!   `ProcessStack` in its own isolated `CR3`
//! - System V `auxv` parsing (`parse_stackful_auxv`) + `ArenaRecycler`
//!   initialization (`init_process_recycler`) over its `HEAP` region
//! - Loading AOT-compiled BLAKE3-verified `worker.unit` via `halos_rt::read_image_cap`
//! - Executing `vm.run_stackful(&unit, &mut host, 5_000)` where `worker.rn`
//!   invokes real kernel `OpSelector::CapInvoke` (`IMAGE_READ_LEN`) on CSpace slot `2`
//!   and emits real `OpSelector::Trace` records via `Ring3StackfulHost`.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

use halos_abi::{
    CapSlot, HandleKind, ProcessId, RecvMode, SyscallStatus, TraceLevel, TraceRecord,
};
use halos_rt::{
    ArenaRecycler, ClaimOnceStatic, find_handle_nth, init_process_recycler, parse_stackful_auxv,
    read_image_cap, syscall_bound_cap_invoke, syscall_bound_trace, syscall_exit, syscall_recv,
    syscall_send, syscall_trace, syscall_yield,
};
use halos_rune_host::{BOUND_NATIVE_EXPORTS, BoundNativeHost};
use halos_rune_vm::{Unit, UnitKind, Vm};

halos_rt::halos_note_stackful!();
halos_rt::halos_entry_stackful!(rune_stackful_main);

const _: () = assert!(BOUND_NATIVE_EXPORTS.len() == 4);

const RUNE_SF_RUN_TAG: u32 = 0xC011;
const RUNE_SF_REPLY_TAG: u32 = 0xC012;

const TRACE_RUNE_SF_READY: u32 = 0xB100;
const TRACE_RUNE_SF_DONE: u32 = 0xB101;

const MAX_UNIT_BYTES: usize = 8_192;

static RECYCLER_SLOT: ClaimOnceStatic<Option<ArenaRecycler>> = ClaimOnceStatic::new(None);
static VM_SLOT: ClaimOnceStatic<Vm> = ClaimOnceStatic::new(Vm::new());
static UNIT_BUF: ClaimOnceStatic<[u8; MAX_UNIT_BYTES]> =
    ClaimOnceStatic::new([0u8; MAX_UNIT_BYTES]);
static RX_BUF: ClaimOnceStatic<[u8; 64]> = ClaimOnceStatic::new([0u8; 64]);
static TX_BUF: ClaimOnceStatic<[u8; 32]> = ClaimOnceStatic::new([0u8; 32]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { asm!("ud2", options(noreturn)) }
}

struct Ring3StackfulHost {
    last_cap_status: u32,
    cap_invokes: u32,
}

impl Ring3StackfulHost {
    const fn new() -> Self {
        Self {
            last_cap_status: u32::MAX,
            cap_invokes: 0,
        }
    }
}

impl BoundNativeHost for Ring3StackfulHost {
    fn propose_restart(&mut self, _target: ProcessId, _reason_hint: u32) {}

    fn propose_teardown(&mut self, _target: ProcessId, _reason_hint: u32) {}

    fn cap_invoke(&mut self, slot: u32, selector: u32, args: &[u64]) -> (u64, u32) {
        self.cap_invokes += 1;
        let (val, status) = syscall_bound_cap_invoke(slot, selector, args);
        self.last_cap_status = status;
        (val, status)
    }

    fn trace(&mut self, record: &TraceRecord) {
        syscall_bound_trace(record);
    }
}

fn encode_reply(
    dst: &mut [u8],
    status: u32,
    cap_invoke_status: u32,
    unit_len: u64,
    result: i64,
) -> usize {
    dst[0..4].copy_from_slice(&status.to_le_bytes());
    dst[4..8].copy_from_slice(&cap_invoke_status.to_le_bytes());
    dst[8..16].copy_from_slice(&unit_len.to_le_bytes());
    dst[16..24].copy_from_slice(&result.to_le_bytes());
    24
}

extern "C" fn rune_stackful_main(initial_sp: *const u64) -> ! {
    let Some(start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    {
        let slot = RECYCLER_SLOT.claim_or_abort().into_mut();
        *slot = Some(ArenaRecycler::new(
            core::ptr::with_exposed_provenance_mut(start_info.heap_start as usize),
            start_info.heap_len as usize,
        ));
        if let Some(recycler_ref) = slot.as_ref() {
            let _ = init_process_recycler(recycler_ref);
        }
    }

    let Some(entry_ep) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let default_reply_ep = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 1);

    let _ = syscall_trace(&TraceRecord::new(
        TRACE_RUNE_SF_READY,
        TraceLevel::Info,
        0,
        &[
            entry_ep.0 as u64,
            default_reply_ep.map_or(0, |s| s.0 as u64),
            start_info.heap_start,
            start_info.heap_len,
        ],
    ));

    let rx_buf = RX_BUF.claim_or_abort().into_mut();
    let tx_buf = TX_BUF.claim_or_abort().into_mut();
    let unit_buf = UNIT_BUF.claim_or_abort().into_mut();
    let vm = VM_SLOT.claim_or_abort().into_mut();

    loop {
        let meta = match syscall_recv(entry_ep, RecvMode::Blocking, rx_buf) {
            Ok(m) => m,
            Err(
                SyscallStatus::NotFound
                | SyscallStatus::StaleEpoch
                | SyscallStatus::InvalidCapability,
            ) => syscall_exit(0),
            Err(_) => {
                let _ = syscall_yield();
                continue;
            }
        };
        let len = meta.len as usize;
        if meta.tag != RUNE_SF_RUN_TAG || len < 4 {
            continue;
        }

        let unit_slot = u32::from_le_bytes([rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3]]);
        let explicit_reply_slot = if len >= 8 {
            u32::from_le_bytes([rx_buf[4], rx_buf[5], rx_buf[6], rx_buf[7]])
        } else {
            0
        };
        let reply_ep = if explicit_reply_slot != 0 {
            CapSlot(explicit_reply_slot)
        } else if let Some(ep) = default_reply_ep {
            ep
        } else {
            continue;
        };

        let Ok(unit_len) = read_image_cap(CapSlot(unit_slot), unit_buf) else {
            let n = encode_reply(tx_buf, 1, u32::MAX, 0, 0);
            let _ = syscall_send(reply_ep, RUNE_SF_REPLY_TAG, &tx_buf[..n], None, 0);
            continue;
        };

        let Ok(unit) = Unit::parse(&unit_buf[..unit_len]) else {
            let n = encode_reply(tx_buf, 2, u32::MAX, unit_len as u64, 0);
            let _ = syscall_send(reply_ep, RUNE_SF_REPLY_TAG, &tx_buf[..n], None, 0);
            continue;
        };
        if unit.kind() != UnitKind::Stackful {
            let n = encode_reply(tx_buf, 3, u32::MAX, unit_len as u64, 0);
            let _ = syscall_send(reply_ep, RUNE_SF_REPLY_TAG, &tx_buf[..n], None, 0);
            continue;
        }

        let mut host = Ring3StackfulHost::new();
        let (status_code, result) = match vm.run_stackful(&unit, &mut host, 5_000) {
            Ok(val) => (0u32, val),
            Err(_) => (4u32, 0i64),
        };

        let _ = syscall_trace(&TraceRecord::new(
            TRACE_RUNE_SF_DONE,
            TraceLevel::Info,
            0,
            &[
                status_code as u64,
                host.last_cap_status as u64,
                unit_len as u64,
                result as u64,
            ],
        ));

        let n = encode_reply(
            tx_buf,
            status_code,
            host.last_cap_status,
            unit_len as u64,
            result,
        );
        let _ = syscall_send(reply_ep, RUNE_SF_REPLY_TAG, &tx_buf[..n], None, 0);
    }
}
