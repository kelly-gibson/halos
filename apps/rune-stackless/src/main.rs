//! Unprivileged Ring-3 **`(HalosRune, Stackless)`** `#[sentinelproc]` actor
//! (`apps/rune-stackless`).
//!
//! Demonstrates (`M3 Exit Gate #6`, `M5 Cross-ASLR Rehydration`, `QA-021 §1`):
//! - `.note.halos` v2 (`0x4841_0002` + `0x4841_0003`) emitting `(HalosRune, Stackless)`
//!   via `#[derive(PodContinuation)]` + 3-arg `halos_entry_stackless!` and declarative
//!   `CSpaceLayout` matching `counter.rn` (`SLOT_CMD_RECV = 1`, `SLOT_REPLY_SEND = 2`)
//!   plus mandatory `SLOT_UNIT_IMG = 3` (`ImageRead`)
//! - One-time per-epoch load of BLAKE3-verified `counter.unit` via `IMAGE_READ` into
//!   `PollScopedStatic<StacklessProcEngine<MAX_UNIT_BYTES>>` (ZERO per-message
//!   `IMAGE_READ`!)
//! - Two-layer schema verification: Ring 0 checks `RuneStacklessFrame::SCHEMA_HASH`,
//!   and Ring 3 checks `unit_hdr.schema_hash` across cross-ASLR `Rehydrated` epochs
//! - Genuine `QuiescentAwait` suspension via `await ipc_recv(CMD_RECV_EP)` ->
//!   `OpSelector::PollPark (0x05)` with ZERO `FrameHeader.size` ping-ponging!

#![no_std]
#![no_main]

use core::arch::asm;
use core::mem::size_of_val;
use core::panic::PanicInfo;

use halos_abi::{
    CSpaceLayout, CSpaceSlotSpec, CapSlot, HandleKind, RecvMode, RuntimeSubstrate, SyscallStatus,
    TraceRecord, ct_eq_32,
};
use halos_rt::{
    CSpaceSchemaNote, EndpointRecvRole, EndpointSendRole, ImageReadRole, PodContinuation,
    PollDisposition, PollInput, PollScopedStatic, StartContext, TYPED_SLOT_HEAP, TypedSlot,
    read_image_cap, syscall_bound_cap_invoke, syscall_bound_trace, syscall_recv, syscall_send,
};
use halos_rune_host::{
    HostStagedIpcMsg, RuneCapInvokeHost, StacklessHostBridge, StacklessProcEngine, TraceSink,
};

/// Declarative `.note.halos` v2 `CSpaceLayout` (`0x4841_0003`) & typed capability slots:
/// - Slot 0: `HeapGrant` (`ReadWrite`)
/// - Slot 1: `CMD_RECV_EP` (`EndpointRecv`, matches `counter.rn`)
/// - Slot 2: `REPLY_SEND_EP` (`EndpointSend`, matches `counter.rn`)
/// - Slot 3: `UNIT_IMG` (`ImageRead`, mandatory at `ConstructAddressSpace` for 1-time epoch load)
const SLOT_CMD_RECV: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
const SLOT_REPLY_SEND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
const SLOT_UNIT_IMG: TypedSlot<ImageReadRole> = TypedSlot::new(CapSlot(3));

const HOST_CSPACE_SPECS: [CSpaceSlotSpec; 4] = [
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_CMD_RECV.default_spec(),
    SLOT_REPLY_SEND.default_spec(),
    SLOT_UNIT_IMG.default_spec(),
];

const HOST_CSPACE_LAYOUT: CSpaceLayout = CSpaceSchemaNote::new(HOST_CSPACE_SPECS).to_layout();

/// Flat, zero-padding `PodContinuation` wrapper (`160 B`, 8-byte aligned) carrying
/// the `HRNEUNIT` v2 `schema_hash` + up to 16 hoisted `i64` continuation slots
/// (`ARCH-QA-LOG QA-021 §1c`).
#[repr(C)]
#[derive(Copy, Clone, PodContinuation)]
struct RuneStacklessFrame {
    unit_schema_hash: [u8; 32],
    slots: [i64; 16],
}

halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_CMD_RECV.default_spec(),
    SLOT_REPLY_SEND.default_spec(),
    SLOT_UNIT_IMG.default_spec(),
]);
halos_rt::halos_entry_stackless!(
    RuntimeSubstrate::HalosRune,
    RuneStacklessFrame,
    rune_poll_step
);

const OP_ENDPOINT_SEND: u32 = 0x01;
const RUNE_SL_REPLY_TAG: u32 = 0xC002;
const MAX_UNIT_BYTES: usize = 8_192;
const POLL_FUEL: u32 = 5_000;

static ENGINE_CELL: PollScopedStatic<StacklessProcEngine<MAX_UNIT_BYTES>> =
    PollScopedStatic::new(StacklessProcEngine::new());
static LOAD_SCRATCH: PollScopedStatic<[u8; MAX_UNIT_BYTES]> =
    PollScopedStatic::new([0u8; MAX_UNIT_BYTES]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // SAFETY: Ring-3 panic terminates this isolated stackless Rune actor via `#UD`.
    unsafe { asm!("ud2", options(noreturn)) }
}

struct Ring3StacklessBridge;

impl RuneCapInvokeHost for Ring3StacklessBridge {
    fn cap_invoke(&mut self, slot: u16, selector: u32, args: &[u64]) -> (i64, u32) {
        if u32::from(slot) == SLOT_REPLY_SEND.raw() && selector == OP_ENDPOINT_SEND {
            let count = args.len().min(4);
            let mut payload = [0u8; 32];
            for (i, &w) in args[..count].iter().enumerate() {
                payload[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
            }
            let len = count * 8;
            return match syscall_send(
                SLOT_REPLY_SEND.slot(),
                RUNE_SL_REPLY_TAG,
                &payload[..len],
                None,
                0,
            ) {
                Ok(sent) => (i64::try_from(sent).unwrap_or(i64::MAX), SyscallStatus::Ok as u32),
                Err(status) => (0, status as u32),
            };
        }
        let (val_u64, status) = syscall_bound_cap_invoke(u32::from(slot), selector, args);
        (val_u64.cast_signed(), status)
    }
}

impl TraceSink for Ring3StacklessBridge {
    #[inline]
    fn emit_trace(&mut self, record: &TraceRecord) {
        syscall_bound_trace(record);
    }
}

impl StacklessHostBridge for Ring3StacklessBridge {
    fn try_recv_nonblocking(&mut self, ep_slot: u16) -> Option<HostStagedIpcMsg> {
        let mut rx = [0u8; 64];
        let meta = syscall_recv(CapSlot(u32::from(ep_slot)), RecvMode::NonBlocking, &mut rx).ok()?;
        let len = (meta.len as usize).min(rx.len());
        let mut words = [0u64; 4];
        for (i, w) in words.iter_mut().enumerate() {
            let off = i * 8;
            if off + 8 <= len {
                *w = u64::from_le_bytes([
                    rx[off],
                    rx[off + 1],
                    rx[off + 2],
                    rx[off + 3],
                    rx[off + 4],
                    rx[off + 5],
                    rx[off + 6],
                    rx[off + 7],
                ]);
            }
        }
        Some(HostStagedIpcMsg {
            ep_slot,
            sender_pid: meta.sender_pid.get(),
            msg_tag: u64::from(meta.tag),
            words,
        })
    }
}

fn rune_poll_step(
    ctx: &StartContext,
    state: &mut RuneStacklessFrame,
    input: PollInput,
) -> PollDisposition {
    if ctx.find_handle(HandleKind::Endpoint, 0) != Some(SLOT_CMD_RECV.slot())
        || ctx.find_handle(HandleKind::Endpoint, 1) != Some(SLOT_REPLY_SEND.slot())
        || ctx.find_handle(HandleKind::ImageRead, 0) != Some(SLOT_UNIT_IMG.slot())
    {
        return PollDisposition::Exit(-1);
    }

    let Some(mut engine) = ENGINE_CELL.try_borrow() else {
        return PollDisposition::Exit(-2);
    };

    // Load and verify `counter.unit` ONCE per epoch (ZERO per-message `IMAGE_READ`!).
    if !engine.is_loaded() {
        if matches!(input, PollInput::Ready { .. }) {
            return PollDisposition::Exit(-3);
        }
        let Some(mut scratch) = LOAD_SCRATCH.try_borrow() else {
            return PollDisposition::Exit(-4);
        };
        let Ok(unit_len) = read_image_cap(SLOT_UNIT_IMG.slot(), &mut *scratch) else {
            return PollDisposition::Exit(-5);
        };
        let Ok(hdr) = engine.load_unit(&scratch[..unit_len], &HOST_CSPACE_LAYOUT) else {
            return PollDisposition::Exit(-6);
        };
        if (hdr.frame_bytes as usize) > size_of_val(&state.slots)
            || usize::from(hdr.frame_slots) > state.slots.len()
        {
            return PollDisposition::Exit(-7);
        }
        match input {
            PollInput::Initial => {
                state.unit_schema_hash = hdr.schema_hash;
                state.slots = [0i64; 16];
            }
            PollInput::Rehydrated { .. } => {
                if !ct_eq_32(&state.unit_schema_hash, &hdr.schema_hash) {
                    return PollDisposition::Exit(-8);
                }
            }
            PollInput::Ready { .. } => return PollDisposition::Exit(-3),
        }
    }

    let Some(hdr) = engine.header() else {
        return PollDisposition::Exit(-9);
    };
    let slot_count = usize::from(hdr.frame_slots);
    let byte_len = hdr.frame_bytes as usize;
    if slot_count > state.slots.len() || byte_len > 128 || byte_len != slot_count * 8 {
        return PollDisposition::Exit(-10);
    }

    let mut frame_bytes = [0u8; 128];
    for (i, &val) in state.slots[..slot_count].iter().enumerate() {
        frame_bytes[i * 8..(i + 1) * 8].copy_from_slice(&val.to_le_bytes());
    }

    let mut bridge = Ring3StacklessBridge;
    match engine.poll_step(&mut frame_bytes[..byte_len], input, POLL_FUEL, &mut bridge) {
        Ok(disp) => {
            for (i, slot) in state.slots[..slot_count].iter_mut().enumerate() {
                let off = i * 8;
                *slot = i64::from_le_bytes([
                    frame_bytes[off],
                    frame_bytes[off + 1],
                    frame_bytes[off + 2],
                    frame_bytes[off + 3],
                    frame_bytes[off + 4],
                    frame_bytes[off + 5],
                    frame_bytes[off + 6],
                    frame_bytes[off + 7],
                ]);
            }
            disp
        }
        Err(_) => PollDisposition::Exit(-11),
    }
}
