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
        let _ = syscall_send(ep.slot(), tag, &tx_buf[..n], None, 0);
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
        unsafe {
            core::ptr::write_bytes(p1, 0x5A, 64);
            recycler.dealloc_raw(p1, layout);
        }
        let p2 = recycler.alloc_raw(layout);
        if !p2.is_null() {
            unsafe {
                recycler.dealloc_raw(p2, layout);
            }
        }
    }
    recycler.recycled_bytes() as u64
}

extern "C" fn logic_main(initial_sp: *const u64) -> ! {
    let Some(start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    // Initialize the bounded `ArenaRecycler` over the constructor-mapped HEAP
    // using explicit exposed provenance.
    let recycled_bytes = {
        let slot = RECYCLER_SLOT.claim_or_abort().into_mut();
        *slot = Some(ArenaRecycler::new(
            core::ptr::with_exposed_provenance_mut(start_info.heap_start as usize),
            start_info.heap_len as usize,
        ));
        if let Some(recycler_ref) = slot.as_ref() {
            let _ = init_process_recycler(recycler_ref);
            smoke_test_recycler(recycler_ref)
        } else {
            0
        }
    };

    let Some(cmd_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let Some(reply_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 1) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    if cmd_raw != SLOT_LOGIC_CMD.slot() || reply_raw != SLOT_LOGIC_REPLY.slot() {
        unsafe { asm!("ud2", options(noreturn)) }
    }
    let logic_cmd_ep = SLOT_LOGIC_CMD;
    let logic_reply_ep = SLOT_LOGIC_REPLY;

    let _ = syscall_trace(&TraceRecord::new(
        TRACE_LOGIC_READY,
        TraceLevel::Info,
        0,
        &[
            logic_cmd_ep.raw() as u64,
            logic_reply_ep.raw() as u64,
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
                    let Ok(req) = LogicLoadReq::decode_exact(&rx_buf[..len]) else {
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
                        continue;
                    };

                    let reply = match read_image_cap(req.unit_cap_slot, load_scratch) {
                        Ok(unit_len) => match engine.load_unit(&load_scratch[..unit_len]) {
                            Ok(hdr) => {
                                let global_slots = hdr.global_slots as u32;
                                let _ = syscall_trace(&TraceRecord::new(
                                    TRACE_LOGIC_UNIT_LOADED,
                                    TraceLevel::Info,
                                    0,
                                    &[
                                        req.unit_cap_slot.0 as u64,
                                        unit_len as u64,
                                        global_slots as u64,
                                        (hdr.code_len / 8) as u64,
                                    ],
                                ));
                                LogicLoadReply {
                                    status: 0,
                                    unit_len: unit_len as u32,
                                    global_slots,
                                }
                            }
                            Err(HostLoadError::Unit(HostUnitError::InvalidKind)) => {
                                LogicLoadReply {
                                    status: 11,
                                    unit_len: 0,
                                    global_slots: 0,
                                }
                            }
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

                LOGIC_POLICY_EVENT_TAG => {
                    let Ok(req) = LogicPolicyReq::decode_exact(&rx_buf[..len]) else {
                        let reply = LogicActionReply {
                            vm_status: LogicVmStatus::TrapError,
                            fuel_remaining: 0,
                            batch: TopologyActionBatch::empty(),
                        };
                        send_wire(logic_reply_ep, LOGIC_ACTION_REPLY_TAG, &reply, tx_buf);
                        continue;
                    };

                    let reply = engine.eval_event(&req.event, req.fuel, &mut trace_sink);
                    if reply.vm_status == LogicVmStatus::FuelExhausted {
                        let _ = syscall_trace(&TraceRecord::new(
                            TRACE_LOGIC_FUEL_EXHAUSTED,
                            TraceLevel::Warn,
                            0,
                            &[
                                req.event.pid.get(),
                                req.event.group_id.map_or(0, GroupId::get),
                                req.fuel as u64,
                                0,
                            ],
                        ));
                    }
                    send_wire(logic_reply_ep, LOGIC_ACTION_REPLY_TAG, &reply, tx_buf);
                }

                #[cfg(feature = "fault-injection")]
                LOGIC_FAULT_TRIGGER_TAG => {
                    halos_abi::mark_fault_injection_active();
                    let loaded_insns = engine.header().map_or(0u64, |h| (h.code_len / 8) as u64);
                    let _ = syscall_trace(&TraceRecord::new(
                        TRACE_LOGIC_FAULT_TRIGGER,
                        TraceLevel::Warn,
                        0,
                        &[0xDEAD_1061, loaded_insns, 0, 0],
                    ));
                    // Gate 4: Real hardware Ring-3 `#UD` proving Sentinel-Logic crash containment.
                    unsafe { asm!("ud2", options(noreturn)) }
                }

                _ => {}
            }
        }
    });

    let mut reactor = Reactor::<2>::new();
    let Ok(_task_id) = reactor.spawn(logic_task) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    let _ = reactor.run();
    syscall_exit(0);
}
