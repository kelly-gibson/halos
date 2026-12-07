//! Unprivileged Ring-3 HALOS **Sentinel-Logic** Rune Policy VM service
//! (`SENTINEL-SPEC v0.6.0 §4.2, §4.4`).
//!
//! Runs in its own isolated `CR3` and `DomainId` with **ZERO kernel lifecycle
//! authority**, **ZERO ELF parsing** (no `halos-berth`), and **ZERO external
//! crates** (no `rune-modules`).
//!
//! - Uses `ArenaRecycler` (`init_process_recycler`) over its constructor-mapped
//!   `HEAP` region for bounded recycling allocations (`M3 Exit Gate #5`).
//! - Exposes strictly the 4 normative `halos_rune_host::bound_native` functions
//!   (`propose_restart`, `propose_teardown`, `cap_invoke`, `trace`) (`M3 Exit Gate #1`).
//! - Verifies `HRNEUNIT` policy blobs ONCE at load time via `OwnedUnit` and
//!   dispatches `on_event` in O(1) inside a cooperative `halos_rt::Reactor` loop
//!   using canonical `halos_abi::logic` `WireCodec` envelopes.

#![no_std]
#![no_main]

use core::alloc::Layout;
use core::arch::asm;
use core::panic::PanicInfo;
use core::pin::pin;

#[cfg(feature = "fault-injection")]
use halos_abi::LOGIC_FAULT_TRIGGER_TAG;
use halos_abi::{
    Decision, GroupId, HandleKind, LOGIC_DECISION_REPLY_TAG, LOGIC_LOAD_REPLY_TAG,
    LOGIC_LOAD_UNIT_TAG, LOGIC_POLICY_EVENT_TAG, LogicDecisionReply, LogicLoadReply, LogicLoadReq,
    LogicPolicyReq, LogicProposal, LogicProposalKind, LogicVmStatus, MAX_LOGIC_PROPOSALS,
    ProcessId, SyscallStatus, TraceLevel, TraceRecord, WireCodec,
};
use halos_rt::{
    ArenaRecycler, ClaimOnceStatic, Reactor, SyscallEndpointPoller, endpoint_recv, find_handle_nth,
    init_process_recycler, parse_stackful_auxv, read_image_cap, syscall_bound_cap_invoke,
    syscall_bound_trace, syscall_exit, syscall_send, syscall_trace,
};
use halos_rune_host::{BOUND_NATIVE_EXPORTS, BoundNativeHost};
use halos_rune_vm::{OwnedUnit, UnitError, UnitKind, Vm, VmError};

halos_rt::halos_note_stackful!();
halos_rt::halos_entry_stackful!(logic_main);

// Compile-time audit guard locking the bound_native surface to strictly 4 exports.
const _: () = assert!(BOUND_NATIVE_EXPORTS.len() == 4);

// ── Structured Ring-3 trace IDs ──
const TRACE_LOGIC_READY: u32 = 0x4001;
const TRACE_LOGIC_UNIT_LOADED: u32 = 0x4002;
const TRACE_LOGIC_FUEL_EXHAUSTED: u32 = 0x4003;
#[cfg(feature = "fault-injection")]
const TRACE_LOGIC_FAULT_TRIGGER: u32 = 0x40FF;

const MAX_UNIT_BYTES: usize = 16_384;
const MAX_RX_BYTES: usize = 128;
const MAX_TX_BYTES: usize = 256;

static RECYCLER_SLOT: ClaimOnceStatic<Option<ArenaRecycler>> = ClaimOnceStatic::new(None);
static VM_SLOT: ClaimOnceStatic<Vm> = ClaimOnceStatic::new(Vm::new());
static ACTIVE_UNIT: ClaimOnceStatic<OwnedUnit<MAX_UNIT_BYTES>> =
    ClaimOnceStatic::new(OwnedUnit::empty());
static LOAD_SCRATCH: ClaimOnceStatic<[u8; MAX_UNIT_BYTES]> =
    ClaimOnceStatic::new([0u8; MAX_UNIT_BYTES]);
static RX_BUF: ClaimOnceStatic<[u8; MAX_RX_BYTES]> = ClaimOnceStatic::new([0u8; MAX_RX_BYTES]);
static TX_BUF: ClaimOnceStatic<[u8; MAX_TX_BYTES]> = ClaimOnceStatic::new([0u8; MAX_TX_BYTES]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { asm!("ud2", options(noreturn)) }
}

/// Production Ring-3 [`BoundNativeHost`] exposing strictly the 4 normative
/// `halos_rune_host::bound_native` operations (`SENTINEL §4.4`).
struct Ring3LogicHost {
    proposals: [LogicProposal; MAX_LOGIC_PROPOSALS],
    proposal_len: usize,
    proposals_overflowed: bool,
}

const EMPTY_PROPOSAL: LogicProposal = LogicProposal {
    kind: LogicProposalKind::Restart,
    target_pid: match ProcessId::new(1) {
        Some(p) => p,
        None => unreachable!(),
    },
    reason_hint: 0,
};

impl Ring3LogicHost {
    const fn new() -> Self {
        Self {
            proposals: [EMPTY_PROPOSAL; MAX_LOGIC_PROPOSALS],
            proposal_len: 0,
            proposals_overflowed: false,
        }
    }

    fn clear(&mut self) {
        self.proposal_len = 0;
        self.proposals_overflowed = false;
    }

    fn proposals(&self) -> &[LogicProposal] {
        &self.proposals[..self.proposal_len]
    }
}

impl BoundNativeHost for Ring3LogicHost {
    fn propose_restart(&mut self, target: ProcessId, reason_hint: u32) {
        if self.proposal_len < MAX_LOGIC_PROPOSALS {
            self.proposals[self.proposal_len] = LogicProposal {
                kind: LogicProposalKind::Restart,
                target_pid: target,
                reason_hint,
            };
            self.proposal_len += 1;
        } else {
            self.proposals_overflowed = true;
        }
    }

    fn propose_teardown(&mut self, target: ProcessId, reason_hint: u32) {
        if self.proposal_len < MAX_LOGIC_PROPOSALS {
            self.proposals[self.proposal_len] = LogicProposal {
                kind: LogicProposalKind::Teardown,
                target_pid: target,
                reason_hint,
            };
            self.proposal_len += 1;
        } else {
            self.proposals_overflowed = true;
        }
    }

    fn cap_invoke(&mut self, slot: u32, selector: u32, args: &[u64]) -> (u64, u32) {
        syscall_bound_cap_invoke(slot, selector, args)
    }

    fn trace(&mut self, record: &TraceRecord) {
        syscall_bound_trace(record);
    }
}

fn send_wire<T: WireCodec>(ep: halos_abi::CapSlot, tag: u32, msg: &T, tx_buf: &mut [u8]) {
    if let Ok(n) = msg.encode_to_slice(tx_buf) {
        let _ = syscall_send(ep, tag, &tx_buf[..n], None, 0);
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

    let Some(logic_cmd_ep) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let Some(logic_reply_ep) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 1)
    else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    let _ = syscall_trace(&TraceRecord::new(
        TRACE_LOGIC_READY,
        TraceLevel::Info,
        0,
        &[
            logic_cmd_ep.0 as u64,
            logic_reply_ep.0 as u64,
            start_info.heap_len,
            recycled_bytes,
        ],
    ));

    let poller = SyscallEndpointPoller;
    let rx_buf = RX_BUF.claim_or_abort().into_mut();
    let tx_buf = TX_BUF.claim_or_abort().into_mut();
    let active_unit = ACTIVE_UNIT.claim_or_abort().into_mut();
    let load_scratch = LOAD_SCRATCH.claim_or_abort().into_mut();
    let vm = VM_SLOT.claim_or_abort().into_mut();

    let logic_task = pin!(async move {
        let mut host = Ring3LogicHost::new();

        loop {
            let (tag, len) = match endpoint_recv(&poller, logic_cmd_ep, rx_buf).await {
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
                        Ok(unit_len) => match active_unit
                            .load_checked(&load_scratch[..unit_len], Some(UnitKind::Policy))
                        {
                            Ok(view) => {
                                vm.reset_globals();
                                let global_slots = view.global_slots() as u32;
                                let _ = syscall_trace(&TraceRecord::new(
                                    TRACE_LOGIC_UNIT_LOADED,
                                    TraceLevel::Info,
                                    0,
                                    &[
                                        req.unit_cap_slot.0 as u64,
                                        unit_len as u64,
                                        global_slots as u64,
                                        view.insn_count() as u64,
                                    ],
                                ));
                                LogicLoadReply {
                                    status: 0,
                                    unit_len: unit_len as u32,
                                    global_slots,
                                }
                            }
                            Err(UnitError::InvalidKind) => LogicLoadReply {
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

                LOGIC_POLICY_EVENT_TAG => {
                    let Ok(req) = LogicPolicyReq::decode_exact(&rx_buf[..len]) else {
                        let reply = LogicDecisionReply::new(
                            LogicVmStatus::TrapError,
                            Decision::Ignore,
                            0,
                            false,
                            &[],
                        );
                        send_wire(logic_reply_ep, LOGIC_DECISION_REPLY_TAG, &reply, tx_buf);
                        continue;
                    };

                    // O(1) pre-verified `UnitView` borrow — zero per-event BLAKE3 re-hash!
                    let Some(unit_view) = active_unit.view() else {
                        let reply = LogicDecisionReply::new(
                            LogicVmStatus::NoUnit,
                            Decision::Ignore,
                            0,
                            false,
                            &[],
                        );
                        send_wire(logic_reply_ep, LOGIC_DECISION_REPLY_TAG, &reply, tx_buf);
                        continue;
                    };

                    host.clear();
                    let reply = match vm.call_on_event(&unit_view, &mut host, req.event, req.fuel) {
                        Ok(decision) => LogicDecisionReply::new(
                            LogicVmStatus::Ok,
                            decision,
                            vm.last_fuel_remaining(),
                            host.proposals_overflowed,
                            host.proposals(),
                        ),
                        Err(VmError::FuelExhausted) => {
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
                            LogicDecisionReply::new(
                                LogicVmStatus::FuelExhausted,
                                Decision::Ignore,
                                0,
                                false,
                                &[],
                            )
                        }
                        Err(_) => LogicDecisionReply::new(
                            LogicVmStatus::TrapError,
                            Decision::Ignore,
                            0,
                            false,
                            &[],
                        ),
                    };
                    send_wire(logic_reply_ep, LOGIC_DECISION_REPLY_TAG, &reply, tx_buf);
                }

                #[cfg(feature = "fault-injection")]
                LOGIC_FAULT_TRIGGER_TAG => {
                    let _ = syscall_trace(&TraceRecord::new(
                        TRACE_LOGIC_FAULT_TRIGGER,
                        TraceLevel::Warn,
                        0,
                        &[0xDEAD_1061, active_unit.len() as u64, 0, 0],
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
