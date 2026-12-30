//! Unprivileged Ring-3 **`(HalosRune, Stackful { stack_pages: 16 })`**
//! Rune worker application (`apps/rune-stackful`).
//!
//! Demonstrates (`M3 Exit Gate #6`, `SENTINELPROC-CONTRACT v0.6.0 §5`):
//! - `.note.halos` v2 (`0x4841_0002` + `0x4841_0003`) emitting `(HalosRune, Stackful { stack_pages: 16 })`
//!   and declarative `CSpaceLayout` matching `worker.rn` (`SLOT_WORKER_IMG = 2`)
//! - System V `auxv` parsing (`parse_stackful_auxv`) + `ArenaRecycler`
//!   initialization (`init_process_recycler`) over its `HEAP` region
//! - Loading AOT-compiled BLAKE3-verified `worker.unit` via `halos_rt::read_image_cap`
//!   into the mandatory `halos_rune_host::StackfulEngine` choke point (which verifies
//!   `UnitKind::Stackful` and cross-checks `worker.unit`'s `cspace_layout` against the
//!   host ELF's `CSpaceLayout`)
//! - Typed `(i64, u32)` `NativeCapInvoke` handling (zero `-1i64` sentinel!) and
//!   post-commit USDT trace flushing.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

use halos_abi::{
    CSpaceLayout, CSpaceSlotSpec, CapSlot, HandleKind, RecvMode, RuntimeSubstrate, SyscallStatus,
    TraceLevel, TraceRecord,
};
use halos_rt::{
    ArenaRecycler, CSpaceSchemaNote, ClaimOnceStatic, EndpointRecvRole, EndpointSendRole,
    ImageReadRole, TYPED_SLOT_HEAP, TypedSlot, find_handle_nth, init_process_recycler,
    parse_stackful_auxv, read_image_cap, syscall_bound_cap_invoke, syscall_bound_trace,
    syscall_exit, syscall_recv, syscall_send, syscall_trace, syscall_yield,
};
use halos_rune_host::{
    HostLoadError, HostUnitError, RuneCapInvokeHost, StackfulEngine, TraceSink,
};

/// Declarative `.note.halos` v2 `CSpaceLayout` (`0x4841_0003`) & typed capability slots:
/// - Slot 0: `HeapGrant` (`ReadWrite`)
/// - Slot 1: `RUNE_SF_CMD_EP` (`EndpointRecv`)
/// - Slot 2: `WORKER_IMG` (`ImageRead`, matches `worker.rn` `slot WORKER_IMG: ImageRead = 2;`)
/// - Slot 3: `RUNE_SF_REPLY_EP` (`EndpointSend`)
const SLOT_CMD_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
const SLOT_WORKER_IMG: TypedSlot<ImageReadRole> = TypedSlot::new(CapSlot(2));
const SLOT_REPLY_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(3));

const HOST_CSPACE_SPECS: [CSpaceSlotSpec; 4] = [
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_CMD_RECV.default_spec(),
    SLOT_WORKER_IMG.default_spec(),
    SLOT_REPLY_SEND.default_spec(),
];

const HOST_CSPACE_LAYOUT: CSpaceLayout = CSpaceSchemaNote::new(HOST_CSPACE_SPECS).to_layout();

halos_rt::halos_note_stackful!(RuntimeSubstrate::HalosRune, 16);
halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_CMD_RECV.default_spec(),
    SLOT_WORKER_IMG.default_spec(),
    SLOT_REPLY_SEND.default_spec(),
]);
halos_rt::halos_entry_stackful!(rune_stackful_main);

const RUNE_SF_RUN_TAG: u32 = 0xC011;
const RUNE_SF_REPLY_TAG: u32 = 0xC012;

const TRACE_RUNE_SF_READY: u32 = 0xB100;
const TRACE_RUNE_SF_DONE: u32 = 0xB101;

const MAX_UNIT_BYTES: usize = 8_192;

static RECYCLER_SLOT: ClaimOnceStatic<Option<ArenaRecycler>> = ClaimOnceStatic::new(None);
static ENGINE_SLOT: ClaimOnceStatic<StackfulEngine<MAX_UNIT_BYTES>> =
    ClaimOnceStatic::new(StackfulEngine::new());
static UNIT_BUF: ClaimOnceStatic<[u8; MAX_UNIT_BYTES]> =
    ClaimOnceStatic::new([0u8; MAX_UNIT_BYTES]);
static RX_BUF: ClaimOnceStatic<[u8; 64]> = ClaimOnceStatic::new([0u8; 64]);
static TX_BUF: ClaimOnceStatic<[u8; 32]> = ClaimOnceStatic::new([0u8; 32]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // SAFETY: Ring-3 panic terminates this isolated Rune stackful worker via `#UD`.
    unsafe { asm!("ud2", options(noreturn)) }
}

struct Ring3StackfulBridge {
    last_cap_status: u32,
    cap_invokes: u32,
}

impl Ring3StackfulBridge {
    const fn new() -> Self {
        Self {
            last_cap_status: u32::MAX,
            cap_invokes: 0,
        }
    }
}

impl RuneCapInvokeHost for Ring3StackfulBridge {
    fn cap_invoke(&mut self, slot: u16, selector: u32, args: &[u64]) -> (i64, u32) {
        self.cap_invokes = self.cap_invokes.saturating_add(1);
        let (val_u64, status) = syscall_bound_cap_invoke(u32::from(slot), selector, args);
        self.last_cap_status = status;
        (val_u64.cast_signed(), status)
    }
}

impl TraceSink for Ring3StackfulBridge {
    #[inline]
    fn emit_trace(&mut self, record: &TraceRecord) {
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

fn handle_run_request(
    rx_bytes: &[u8],
    reply_ep: TypedSlot<EndpointSendRole>,
    engine: &mut StackfulEngine<MAX_UNIT_BYTES>,
    unit_buf: &mut [u8; MAX_UNIT_BYTES],
    tx_buf: &mut [u8; 32],
) {
    let unit_slot = u32::from_le_bytes([rx_bytes[0], rx_bytes[1], rx_bytes[2], rx_bytes[3]]);
    if unit_slot != SLOT_WORKER_IMG.raw() {
        let n = encode_reply(tx_buf, 1, u32::MAX, 0, 0);
        let _sent = syscall_send(reply_ep.slot(), RUNE_SF_REPLY_TAG, &tx_buf[..n], None, 0);
        return;
    }

    let Ok(unit_len) = read_image_cap(SLOT_WORKER_IMG.slot(), unit_buf) else {
        let n = encode_reply(tx_buf, 1, u32::MAX, 0, 0);
        let _sent = syscall_send(reply_ep.slot(), RUNE_SF_REPLY_TAG, &tx_buf[..n], None, 0);
        return;
    };

    if let Err(err) = engine.load_unit(&unit_buf[..unit_len], &HOST_CSPACE_LAYOUT) {
        let code = match err {
            HostLoadError::Unit(HostUnitError::InvalidKind) => 3,
            HostLoadError::CSpaceSchemaMismatch { .. } => 5,
            _ => 2,
        };
        let n = encode_reply(tx_buf, code, u32::MAX, unit_len as u64, 0);
        let _sent = syscall_send(reply_ep.slot(), RUNE_SF_REPLY_TAG, &tx_buf[..n], None, 0);
        return;
    }

    let mut bridge = Ring3StackfulBridge::new();
    let (status_code, result) = match engine.run_main(5_000, &mut bridge) {
        Ok(val) => (0u32, i64::from(val)),
        Err(_) => (4u32, 0i64),
    };

    let _traced = syscall_trace(&TraceRecord::new(
        TRACE_RUNE_SF_DONE,
        TraceLevel::Info,
        0,
        &[
            u64::from(status_code),
            u64::from(bridge.last_cap_status),
            unit_len as u64,
            result.cast_unsigned(),
        ],
    ));

    let n = encode_reply(
        tx_buf,
        status_code,
        bridge.last_cap_status,
        unit_len as u64,
        result,
    );
    let _sent = syscall_send(reply_ep.slot(), RUNE_SF_REPLY_TAG, &tx_buf[..n], None, 0);
}

extern "C" fn rune_stackful_main(initial_sp: *const u64) -> ! {
    // SAFETY: Kernel prepares a valid System V auxv block at `initial_sp` for stackful Ring-3 entry.
    let Some(start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        // SAFETY: Missing startup info is unrecoverable; terminate via `#UD`.
        unsafe { asm!("ud2", options(noreturn)) }
    };

    {
        let slot = RECYCLER_SLOT.claim_or_abort().into_mut();
        let Ok(heap_start_usize) = usize::try_from(start_info.heap_start) else {
            // SAFETY: Non-canonical heap address violates x86_64 startup contract; trap via `#UD`.
            unsafe { asm!("ud2", options(noreturn)) }
        };
        let Ok(heap_len_usize) = usize::try_from(start_info.heap_len) else {
            // SAFETY: Out-of-range heap length violates x86_64 startup contract; trap via `#UD`.
            unsafe { asm!("ud2", options(noreturn)) }
        };
        *slot = Some(ArenaRecycler::new(
            core::ptr::with_exposed_provenance_mut(heap_start_usize),
            heap_len_usize,
        ));
        if let Some(recycler_ref) = slot.as_ref() {
            let _init = init_process_recycler(recycler_ref);
        }
    }

    let Some(entry_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        // SAFETY: Missing required command endpoint handle is unrecoverable; trap via `#UD`.
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let Some(reply_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 1) else {
        // SAFETY: Missing required reply endpoint handle is unrecoverable; trap via `#UD`.
        unsafe { asm!("ud2", options(noreturn)) }
    };
    if entry_raw != SLOT_CMD_RECV.slot() || reply_raw != SLOT_REPLY_SEND.slot() {
        // SAFETY: Startup CSpace handle mismatch violates `.note.halos` schema; trap via `#UD`.
        unsafe { asm!("ud2", options(noreturn)) }
    }
    let entry_ep = SLOT_CMD_RECV;
    let reply_ep = SLOT_REPLY_SEND;

    let _traced = syscall_trace(&TraceRecord::new(
        TRACE_RUNE_SF_READY,
        TraceLevel::Info,
        0,
        &[
            u64::from(entry_ep.raw()),
            u64::from(reply_ep.raw()),
            start_info.heap_start,
            start_info.heap_len,
        ],
    ));

    let rx_buf = RX_BUF.claim_or_abort().into_mut();
    let tx_buf = TX_BUF.claim_or_abort().into_mut();
    let unit_buf = UNIT_BUF.claim_or_abort().into_mut();
    let engine = ENGINE_SLOT.claim_or_abort().into_mut();

    loop {
        let meta = match syscall_recv(entry_ep.slot(), RecvMode::Blocking, rx_buf) {
            Ok(m) => m,
            Err(
                SyscallStatus::NotFound
                | SyscallStatus::StaleEpoch
                | SyscallStatus::InvalidCapability,
            ) => syscall_exit(0),
            Err(_) => {
                let _yielded = syscall_yield();
                continue;
            }
        };
        let len = meta.len as usize;
        if meta.tag != RUNE_SF_RUN_TAG || len < 4 {
            continue;
        }
        handle_run_request(&rx_buf[..len], reply_ep, engine, unit_buf, tx_buf);
    }
}
