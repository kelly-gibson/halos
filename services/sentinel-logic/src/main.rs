//! Unprivileged Ring-3 HALOS **Sentinel-Logic** Rune Policy VM service
//! (`SENTINEL-SPEC v0.6.0 §4.2, §4.4`, `SENTINELPROC-CONTRACT v0.6.0 §5`).
//!
//! Runs in its own isolated `CR3` and `DomainId` with **ZERO kernel lifecycle
//! authority**, **ZERO ELF parsing** (no `halos-berth`), **ZERO direct
//! `halos-rune-vm` calls**, and **ZERO external crates**:
//!
//! - Emits `(HalosNative, Stackful { stack_pages: 16 })` + `.note.halos` v2
//!   `CSpaceLayout` (`0x4841_0003`) bound via `TypedSlot<R>`.
//! - Uses `ArenaRecycler` (`init_process_recycler`) over its constructor-mapped
//!   `HEAP` region for bounded recycling allocations (`M3 Exit Gate #5`).
//! - Drives all policy unit loading and transactional `PolicyEvent -> LogicActionReply`
//!   (`TopologyActionBatch`) evaluation exclusively through the mandatory
//!   `halos_rune_host::PolicyEngine` choke point inside a zero-`syscall_yield`
//!   `halos_rt::Reactor` (`OpSelector::EndpointWait`) loop.

#![no_std]
#![no_main]

use core::alloc::Layout;
use core::arch::asm;
use core::panic::PanicInfo;
use core::pin::pin;

#[cfg(feature = "fault-injection")]
use halos_abi::LOGIC_FAULT_TRIGGER_TAG;
use halos_abi::{
    CapSlot, GroupId, HandleKind, LOGIC_ACTION_REPLY_TAG, LOGIC_LOAD_REPLY_TAG,
    LOGIC_LOAD_UNIT_TAG, LOGIC_POLICY_EVENT_TAG, LogicActionReply, LogicLoadReply, LogicLoadReq,
    LogicPolicyReq, LogicVmStatus, SLOT_FLAG_OPTIONAL, SyscallStatus, TopologyActionBatch,
    TraceLevel, TraceRecord, WireCodec,
};
use halos_rt::{
    ArenaRecycler, ClaimOnceStatic, EndpointRecvRole, EndpointSendRole, ImageReadRole, Reactor,
    SyscallEndpointPoller, TYPED_SLOT_HEAP, TypedSlot, endpoint_recv, find_handle_nth,
    init_process_recycler, parse_stackful_auxv, read_image_cap, syscall_bound_trace, syscall_exit,
    syscall_send, syscall_trace,
};
use halos_rune_host::{HostLoadError, HostUnitError, PolicyEngine, TraceSink};

/// Declarative `.note.halos` v2 `CSpaceLayout` (`0x4841_0003`) & typed capability slots:
/// - Slot 0: `HeapGrant` (`ReadWrite`)
/// - Slot 1: `LOGIC_CMD_EP` (`EndpointRecv`)
/// - Slot 2: `LOGIC_REPLY_EP` (`EndpointSend`)
/// - Slot 3: Primary policy `ImageRead` slot (optional, bound via `RebindCapabilities`)
/// - Slot 4: Hot-swap policy `ImageRead` slot (optional, bound via `RebindCapabilities`)
const SLOT_LOGIC_CMD: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
const SLOT_LOGIC_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
const SLOT_POLICY_UNIT_A: TypedSlot<ImageReadRole> = TypedSlot::new(CapSlot(3));
const SLOT_POLICY_UNIT_B: TypedSlot<ImageReadRole> = TypedSlot::new(CapSlot(4));

halos_rt::halos_note_stackful!(16);
halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_LOGIC_CMD.default_spec(),
    SLOT_LOGIC_REPLY.default_spec(),
    SLOT_POLICY_UNIT_A.spec(0, SLOT_FLAG_OPTIONAL),
    SLOT_POLICY_UNIT_B.spec(0, SLOT_FLAG_OPTIONAL),
]);
halos_rt::halos_entry_stackful!(logic_main);

// ── Structured Ring-3 trace IDs ──
const TRACE_LOGIC_READY: u32 = 0x4001;
const TRACE_LOGIC_UNIT_LOADED: u32 = 0x4002;
const TRACE_LOGIC_FUEL_EXHAUSTED: u32 = 0x4003;
#[cfg(feature = "fault-injection")]
const TRACE_LOGIC_FAULT_TRIGGER: u32 = 0x40FF;

const MAX_UNIT_BYTES: usize = 16_384;
const MAX_RX_BYTES: usize = 1_024;
const MAX_TX_BYTES: usize = 4_096;

static RECYCLER_SLOT: ClaimOnceStatic<Option<ArenaRecycler>> = ClaimOnceStatic::new(None);
static POLICY_ENGINE: ClaimOnceStatic<PolicyEngine<MAX_UNIT_BYTES>> =
    ClaimOnceStatic::new(PolicyEngine::new());
static LOAD_SCRATCH: ClaimOnceStatic<[u8; MAX_UNIT_BYTES]> =
    ClaimOnceStatic::new([0u8; MAX_UNIT_BYTES]);
static RX_BUF: ClaimOnceStatic<[u8; MAX_RX_BYTES]> = ClaimOnceStatic::new([0u8; MAX_RX_BYTES]);
static TX_BUF: ClaimOnceStatic<[u8; MAX_TX_BYTES]> = ClaimOnceStatic::new([0u8; MAX_TX_BYTES]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // SAFETY: Ring-3 panic terminates this isolated Sentinel-Logic service via `#UD`.
    unsafe { asm!("ud2", options(noreturn)) }
}

/// Zero-authority post-commit USDT trace sink for [`PolicyEngine`].
struct Ring3TraceSink;

impl TraceSink for Ring3TraceSink {
    #[inline]
    fn emit_trace(&mut self, record: &TraceRecord) {
        syscall_bound_trace(record);
    }
}

fn send_wire<T: WireCodec>(
    ep: TypedSlot<EndpointSendRole>,
    tag: u32,
    msg: &T,
    tx_buf: &mut [u8],
) {
    if let Ok(n) = msg.encode_to_slice(tx_buf) {
        let _sent = syscall_send(ep.slot(), tag, &tx_buf[..n], None, 0);
    }
}

/// Exercise a small bounded alloc/dealloc/realloc cycle on `recycler` to verify
/// live segregated-freelist reuse over the kernel-mapped Ring-3 `HEAP` region.
fn smoke_test_recycler(recycler: &ArenaRecycler) -> u64 {
    let Ok(layout) = Layout::from_size_align(64, 8) else {
        return 0;
    };
    let p1 = recycler.alloc_raw(layout);
    if !p1.is_null() {
        // SAFETY: `p1` was just returned non-null by `recycler.alloc_raw(layout)` with 64 bytes writable.
        unsafe { core::ptr::write_bytes(p1, 0x5A, 64) };
        // SAFETY: `p1` was allocated from `recycler` with identical `layout` and is no longer accessed.
        unsafe { recycler.dealloc_raw(p1, layout) };
        let p2 = recycler.alloc_raw(layout);
        if !p2.is_null() {
            // SAFETY: `p2` was just returned non-null by `recycler.alloc_raw(layout)` with identical `layout`.
            unsafe { recycler.dealloc_raw(p2, layout) };
        }
    }
    recycler.recycled_bytes() as u64
}

fn handle_load_unit(
    rx_bytes: &[u8],
    logic_reply_ep: TypedSlot<EndpointSendRole>,
    engine: &mut PolicyEngine<MAX_UNIT_BYTES>,
    load_scratch: &mut [u8; MAX_UNIT_BYTES],
    tx_buf: &mut [u8; MAX_TX_BYTES],
) {
    let Ok(req) = LogicLoadReq::decode_exact(rx_bytes) else {
        send_wire(
            logic_reply_ep,
            LOGIC_LOAD_REPLY_TAG,
            &LogicLoadReply {
                status: 10,
                unit_len: 0,
                global_slots: 0,
            },
            tx_buf,
        );
        return;
    };

    let reply = match read_image_cap(req.unit_cap_slot, load_scratch) {
        Ok(unit_len) => match engine.load_unit(&load_scratch[..unit_len]) {
            Ok(hdr) => {
                let global_slots = u32::from(hdr.global_slots);
                let _traced = syscall_trace(&TraceRecord::new(
                    TRACE_LOGIC_UNIT_LOADED,
                    TraceLevel::Info,
                    0,
                    &[
                        u64::from(req.unit_cap_slot.0),
                        unit_len as u64,
                        u64::from(global_slots),
                        u64::from(hdr.code_len / 8),
                    ],
                ));
                LogicLoadReply {
                    status: 0,
                    unit_len: u32::try_from(unit_len).unwrap_or(u32::MAX),
                    global_slots,
                }
            }
            Err(HostLoadError::Unit(HostUnitError::InvalidKind)) => LogicLoadReply {
                status: 11,
                unit_len: 0,
                global_slots: 0,
            },
            Err(_) => LogicLoadReply {
                status: 12,
                unit_len: 0,
                global_slots: 0,
            },
        },
        Err(status) => LogicLoadReply {
            status: status as u32,
            unit_len: 0,
            global_slots: 0,
        },
    };
    send_wire(logic_reply_ep, LOGIC_LOAD_REPLY_TAG, &reply, tx_buf);
}

fn handle_policy_event(
    rx_bytes: &[u8],
    logic_reply_ep: TypedSlot<EndpointSendRole>,
    engine: &mut PolicyEngine<MAX_UNIT_BYTES>,
    trace_sink: &mut Ring3TraceSink,
    tx_buf: &mut [u8; MAX_TX_BYTES],
) {
    let Ok(req) = LogicPolicyReq::decode_exact(rx_bytes) else {
        let reply = LogicActionReply {
            vm_status: LogicVmStatus::TrapError,
            fuel_remaining: 0,
            batch: TopologyActionBatch::empty(),
        };
        send_wire(logic_reply_ep, LOGIC_ACTION_REPLY_TAG, &reply, tx_buf);
        return;
    };

    let reply = engine.eval_event(&req.event, req.fuel, trace_sink);
    if reply.vm_status == LogicVmStatus::FuelExhausted {
        let _traced = syscall_trace(&TraceRecord::new(
            TRACE_LOGIC_FUEL_EXHAUSTED,
            TraceLevel::Warn,
            0,
            &[
                req.event.pid.get(),
                req.event.group_id.map_or(0, GroupId::get),
                u64::from(req.fuel),
                0,
            ],
        ));
    }
    send_wire(logic_reply_ep, LOGIC_ACTION_REPLY_TAG, &reply, tx_buf);
}

extern "C" fn logic_main(initial_sp: *const u64) -> ! {
    // SAFETY: Kernel prepares a valid System V auxv initial stack block at `initial_sp`.
    let Some(start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        // SAFETY: Missing startup info is unrecoverable; terminate via `#UD`.
        unsafe { asm!("ud2", options(noreturn)) }
    };

    let recycled_bytes = {
        let slot = RECYCLER_SLOT.claim_or_abort().into_mut();
        let Ok(heap_start_usize) = usize::try_from(start_info.heap_start) else {
            // SAFETY: Non-canonical heap start violates startup contract; terminate via `#UD`.
            unsafe { asm!("ud2", options(noreturn)) }
        };
        let Ok(heap_len_usize) = usize::try_from(start_info.heap_len) else {
            // SAFETY: Out-of-range heap length violates startup contract; terminate via `#UD`.
            unsafe { asm!("ud2", options(noreturn)) }
        };
        *slot = Some(ArenaRecycler::new(
            core::ptr::with_exposed_provenance_mut(heap_start_usize),
            heap_len_usize,
        ));
        if let Some(recycler_ref) = slot.as_ref() {
            let _init = init_process_recycler(recycler_ref);
            smoke_test_recycler(recycler_ref)
        } else {
            0
        }
    };

    let Some(cmd_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        // SAFETY: Missing command endpoint handle violates `.note.halos`; terminate via `#UD`.
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let Some(reply_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 1) else {
        // SAFETY: Missing reply endpoint handle violates `.note.halos`; terminate via `#UD`.
        unsafe { asm!("ud2", options(noreturn)) }
    };
    if cmd_raw != SLOT_LOGIC_CMD.slot() || reply_raw != SLOT_LOGIC_REPLY.slot() {
        // SAFETY: Endpoint slot mismatch violates `.note.halos` contract; terminate via `#UD`.
        unsafe { asm!("ud2", options(noreturn)) }
    }
    let logic_cmd_ep = SLOT_LOGIC_CMD;
    let logic_reply_ep = SLOT_LOGIC_REPLY;

    let _traced = syscall_trace(&TraceRecord::new(
        TRACE_LOGIC_READY,
        TraceLevel::Info,
        0,
        &[
            u64::from(logic_cmd_ep.raw()),
            u64::from(logic_reply_ep.raw()),
            start_info.heap_len,
            recycled_bytes,
        ],
    ));

    let poller = SyscallEndpointPoller;
    let rx_buf = RX_BUF.claim_or_abort().into_mut();
    let tx_buf = TX_BUF.claim_or_abort().into_mut();
    let engine = POLICY_ENGINE.claim_or_abort().into_mut();
    let load_scratch = LOAD_SCRATCH.claim_or_abort().into_mut();

    let logic_task = pin!(async move {
        let mut trace_sink = Ring3TraceSink;

        loop {
            let (tag, len) = match endpoint_recv(&poller, logic_cmd_ep.slot(), rx_buf).await {
                Ok(pair) => pair,
                Err(
                    SyscallStatus::NotFound
                    | SyscallStatus::StaleEpoch
                    | SyscallStatus::InvalidCapability,
                ) => break,
                Err(_) => syscall_exit(1),
            };

            match tag {
                LOGIC_LOAD_UNIT_TAG => {
                    handle_load_unit(&rx_buf[..len], logic_reply_ep, engine, load_scratch, tx_buf);
                }
                LOGIC_POLICY_EVENT_TAG => {
                    handle_policy_event(
                        &rx_buf[..len],
                        logic_reply_ep,
                        engine,
                        &mut trace_sink,
                        tx_buf,
                    );
                }
                #[cfg(feature = "fault-injection")]
                LOGIC_FAULT_TRIGGER_TAG => {
                    halos_abi::mark_fault_injection_active();
                    let loaded_insns = engine.header().map_or(0u64, |h| u64::from(h.code_len / 8));
                    let _traced = syscall_trace(&TraceRecord::new(
                        TRACE_LOGIC_FAULT_TRIGGER,
                        TraceLevel::Warn,
                        0,
                        &[0xDEAD_1061, loaded_insns, 0, 0],
                    ));
                    // SAFETY: Fault-injection Gate 4 intentionally triggers `#UD` to prove crash containment.
                    unsafe { asm!("ud2", options(noreturn)) }
                }
                _ => {}
            }
        }
    });

    let mut reactor = Reactor::<2>::new();
    let Ok(_task_id) = reactor.spawn(logic_task) else {
        // SAFETY: Spawning the primary logic task into a fresh 2-slot reactor cannot fail; trap via `#UD`.
        unsafe { asm!("ud2", options(noreturn)) }
    };

    let _ran = reactor.run();
    syscall_exit(0);
}
