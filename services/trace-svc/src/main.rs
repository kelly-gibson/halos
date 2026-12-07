//! Unprivileged Ring-3 HALOS **HTrace** Observability Service (`services/trace-svc`).
//!
//! Runs in its own isolated `CR3` and `DomainId` with **ZERO external crates**,
//! **ZERO Ring-0 bytecode execution**, and strictly capability-confined access
//! to Ring-0 per-CPU trace rings (`CSpaceKind::Trace`):
//!
//! - Loads and BLAKE3-verifies AOT-compiled Rune probe scripts (`trace_v1.unit`,
//!   `trace_v2.unit`) via `halos_rune_vm::OwnedUnit` (`Unit::parse`).
//! - Dynamically configures global Ring-0 SDT/USDT providers (`TRACE_CONFIGURE`)
//!   without touching kernel `.text` (strict hardware W^X preserved).
//! - Drains 64-byte `ProbeEvent` batches (`TRACE_DRAIN`), evaluates fuel-bounded
//!   Rune predicates in Ring 3 (`halos_rune_vm::Vm`), aggregates matching samples
//!   into DTrace-style 64-bucket log2 `quantize` histograms (`AggregationTable`),
//!   and emits structured `[HTRACE]` summary telemetry via `OpSelector::Trace`.
//! - Supports live zero-restart hot-swap (`trace_v1.unit` -> `trace_v2.unit`)
//!   and post-revocation fail-closed probing after `RebindCapabilities`.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;
use core::pin::pin;

use halos_abi::syscall::cap_invoke;
use halos_abi::{
    CapSlot, Epoch, GroupId, HandleKind, PolicyEvent, ProcessId, SyscallStatus, TraceLevel,
    TraceRecord,
};
use halos_rt::{
    ClaimOnceStatic, Reactor, SyscallEndpointPoller, endpoint_recv, find_handle_nth,
    parse_stackful_auxv, read_image_cap, syscall_exit, syscall_send, syscall_trace,
    syscall_trace_configure, syscall_trace_drain,
};
use halos_rune_vm::{BoundNativeHost, OwnedUnit, UnitError, UnitKind, Vm};
use halos_trace::{
    AggregationTable, PROBE_EVENT_WIRE_SIZE, ProbeEvent, ProbeProvider, TraceSessionStatus,
};

halos_rt::halos_note_stackful!();
halos_rt::halos_entry_stackful!(trace_svc_main);

// ── Control IPC Tags (Sentinel-Core <-> trace-svc) ──
const TRACE_CMD_LOAD_UNIT: u32 = 0x7A01;
const TRACE_CMD_CONFIGURE: u32 = 0x7A02;
const TRACE_CMD_DRAIN_AND_EVAL: u32 = 0x7A03;
const TRACE_CMD_PROBE_REVOKED: u32 = 0x7A04;

const TRACE_REPLY_LOAD: u32 = 0x7A11;
const TRACE_REPLY_CONFIGURE: u32 = 0x7A12;
const TRACE_REPLY_DRAIN: u32 = 0x7A13;
const TRACE_REPLY_REVOKED: u32 = 0x7A14;

// ── Structured [HTRACE] Trace Event IDs ──
const HTRACE_EVENT_SUMMARY: u32 = 0x8101;
const HTRACE_EVENT_QUANTIZE: u32 = 0x8102;
const HTRACE_EVENT_HOTSWAP: u32 = 0x8103;
const TRACE_SVC_READY: u32 = 0x8001;

// ── Internal Rune Probe Script Sample Emission IDs ──
const HTRACE_SAMPLE_RECORD_V1: u32 = 0x9001;
const HTRACE_SAMPLE_RECORD_V2: u32 = 0x9002;

const MAX_UNIT_BYTES: usize = 16_384;
const DRAIN_BATCH_EVENTS: usize = 64;
const PROBE_EVAL_FUEL: u32 = 5_000;
const DEFAULT_TRACE_SVC_PID: u64 = 12;

static VM_SLOT: ClaimOnceStatic<Vm> = ClaimOnceStatic::new(Vm::new());
static ACTIVE_UNIT: ClaimOnceStatic<OwnedUnit<MAX_UNIT_BYTES>> =
    ClaimOnceStatic::new(OwnedUnit::empty());
static LOAD_SCRATCH: ClaimOnceStatic<[u8; MAX_UNIT_BYTES]> =
    ClaimOnceStatic::new([0u8; MAX_UNIT_BYTES]);
static DRAIN_BUF: ClaimOnceStatic<[u8; DRAIN_BATCH_EVENTS * PROBE_EVENT_WIRE_SIZE]> =
    ClaimOnceStatic::new([0u8; DRAIN_BATCH_EVENTS * PROBE_EVENT_WIRE_SIZE]);
static AGG_TABLE: ClaimOnceStatic<AggregationTable> =
    ClaimOnceStatic::new(AggregationTable::new());
static RX_BUF: ClaimOnceStatic<[u8; 128]> = ClaimOnceStatic::new([0u8; 128]);
static TX_BUF: ClaimOnceStatic<[u8; 128]> = ClaimOnceStatic::new([0u8; 128]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { asm!("ud2", options(noreturn)) }
}

#[derive(Copy, Clone, Default)]
struct ScriptCounters {
    drained_total: u32,
    matched_total: u32,
    missed_total: u64,
    syscall_matches: u32,
    usdt_matches: u32,
    ipc_matches: u32,
    cap_matches: u32,
    lifecycle_matches: u32,
}

impl ScriptCounters {
    fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Zero-authority Ring-3 [`BoundNativeHost`] for HTrace Rune probe predicates.
///
/// Stages at most one `(agg_key, sample_metric, provider_bits)` sample per
/// event evaluation so `trace-svc` commits to `AggregationTable` and counters
/// **atomically** only when `vm.call_on_event` returns `Ok(_)` (guaranteeing
/// `matched_total <= drained_total` and zero partial mutation on VM trap/OOF).
struct TraceRuneHost {
    staged: Option<(u64, u64, u32)>,
}

impl TraceRuneHost {
    #[inline]
    const fn new() -> Self {
        Self { staged: None }
    }
}

impl BoundNativeHost for TraceRuneHost {
    fn propose_restart(&mut self, _target: ProcessId, _reason_hint: u32) {}

    fn propose_teardown(&mut self, _target: ProcessId, _reason_hint: u32) {}

    fn cap_invoke(&mut self, _slot: u32, _selector: u32, _args: &[u64]) -> (u64, u32) {
        (0, SyscallStatus::PermissionDenied as u32)
    }

    fn trace(&mut self, record: &TraceRecord) {
        if (record.event_id == HTRACE_SAMPLE_RECORD_V1
            || record.event_id == HTRACE_SAMPLE_RECORD_V2)
            && self.staged.is_none()
        {
            self.staged = Some((record.args[0], record.args[1], record.args[2] as u32));
        }
    }
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

fn emit_aggregation_telemetry(script_ver: u32, agg: &AggregationTable) -> u32 {
    let mut non_zero_buckets = 0u32;
    for entry in agg.iter() {
        let ver_key = ((script_ver as u64) << 32) | (entry.key & 0xFFFF_FFFF);
        let _ = syscall_trace(&TraceRecord::new(
            HTRACE_EVENT_SUMMARY,
            TraceLevel::Info,
            0,
            &[ver_key, entry.stats.count, entry.stats.min, entry.stats.max],
        ));
        for (bucket_idx, &bucket_count) in entry.stats.buckets.iter().enumerate() {
            if bucket_count > 0 {
                non_zero_buckets = non_zero_buckets.saturating_add(1);
                let _ = syscall_trace(&TraceRecord::new(
                    HTRACE_EVENT_QUANTIZE,
                    TraceLevel::Info,
                    0,
                    &[ver_key, bucket_idx as u64, bucket_count, entry.stats.count],
                ));
            }
        }
    }
    non_zero_buckets
}

fn send_load_reply(reply_ep: CapSlot, tx: &mut [u8], vals: [u32; 4]) {
    write_u32_le(tx, 0, vals[0]);
    write_u32_le(tx, 4, vals[1]);
    write_u32_le(tx, 8, vals[2]);
    write_u32_le(tx, 12, vals[3]);
    let _ = syscall_send(reply_ep, TRACE_REPLY_LOAD, &tx[..16], None, 0);
}

fn send_configure_reply(reply_ep: CapSlot, tx: &mut [u8], status: u32, st: TraceSessionStatus) {
    write_u32_le(tx, 0, status);
    write_u32_le(tx, 4, st.session_provider_mask);
    write_u32_le(tx, 8, st.online_cpus);
    write_u32_le(tx, 12, st.ring_slots_per_cpu as u32);
    write_u64_le(tx, 16, st.total_emitted_session);
    write_u64_le(tx, 24, st.total_missed_session);
    let _ = syscall_send(reply_ep, TRACE_REPLY_CONFIGURE, &tx[..32], None, 0);
}

fn send_drain_reply(
    reply_ep: CapSlot,
    tx: &mut [u8],
    status: u32,
    counters: &ScriptCounters,
    agg_keys: u32,
    non_zero_buckets: u32,
) {
    write_u32_le(tx, 0, status);
    write_u32_le(tx, 4, counters.drained_total);
    write_u32_le(tx, 8, counters.matched_total);
    write_u32_le(tx, 12, agg_keys);
    write_u64_le(tx, 16, counters.missed_total);
    write_u32_le(tx, 24, counters.syscall_matches);
    write_u32_le(tx, 28, counters.usdt_matches);
    write_u32_le(tx, 32, counters.ipc_matches);
    write_u32_le(tx, 36, counters.cap_matches);
    write_u32_le(tx, 40, counters.lifecycle_matches);
    write_u32_le(tx, 44, non_zero_buckets);
    let _ = syscall_send(reply_ep, TRACE_REPLY_DRAIN, &tx[..48], None, 0);
}

extern "C" fn trace_svc_main(initial_sp: *const u64) -> ! {
    let Some(start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let Some(cmd_ep) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let Some(reply_ep) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 1) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    let _ = syscall_trace(&TraceRecord::new(
        TRACE_SVC_READY,
        TraceLevel::Info,
        0,
        &[cmd_ep.0 as u64, reply_ep.0 as u64, start_info.heap_len, 0],
    ));

    let poller = SyscallEndpointPoller;
    let rx_buf = RX_BUF.claim_or_abort().into_mut();
    let tx_buf = TX_BUF.claim_or_abort().into_mut();
    let active_unit = ACTIVE_UNIT.claim_or_abort().into_mut();
    let load_scratch = LOAD_SCRATCH.claim_or_abort().into_mut();
    let drain_buf = DRAIN_BUF.claim_or_abort().into_mut();
    let agg_table = AGG_TABLE.claim_or_abort().into_mut();
    let vm = VM_SLOT.claim_or_abort().into_mut();

    let svc_task = pin!(async move {
        let mut active_script_ver: u32 = 0;
        let mut self_pid: u64 = DEFAULT_TRACE_SVC_PID;
        let mut counters = ScriptCounters::default();

        loop {
            let (tag, len) = match endpoint_recv(&poller, cmd_ep, rx_buf).await {
                Ok(pair) => pair,
                Err(
                    SyscallStatus::NotFound
                    | SyscallStatus::StaleEpoch
                    | SyscallStatus::InvalidCapability,
                ) => break,
                Err(_) => syscall_exit(1),
            };

            match tag {
                TRACE_CMD_LOAD_UNIT => {
                    if len < 8 {
                        send_load_reply(reply_ep, tx_buf, [10, 0, active_script_ver, 0]);
                        continue;
                    }
                    let unit_slot = CapSlot(read_u32_le(rx_buf, 0));
                    let new_ver = read_u32_le(rx_buf, 4);
                    if len >= 16 {
                        let supplied_pid = read_u64_le(rx_buf, 8);
                        if supplied_pid != 0 {
                            self_pid = supplied_pid;
                        }
                    }
                    match read_image_cap(unit_slot, load_scratch) {
                        Ok(unit_len) => match active_unit
                            .load_checked(&load_scratch[..unit_len], Some(UnitKind::Policy))
                        {
                            Ok(_view) => {
                                let prev_ver = active_script_ver;
                                let is_hotswap = prev_ver != 0 && prev_ver != new_ver;
                                active_script_ver = new_ver;
                                vm.reset_globals();
                                agg_table.reset();
                                counters.reset();
                                if is_hotswap {
                                    let _ = syscall_trace(&TraceRecord::new(
                                        HTRACE_EVENT_HOTSWAP,
                                        TraceLevel::Info,
                                        0,
                                        &[prev_ver as u64, new_ver as u64, unit_len as u64, 1],
                                    ));
                                }
                                send_load_reply(
                                    reply_ep,
                                    tx_buf,
                                    [0, unit_len as u32, new_ver, u32::from(is_hotswap)],
                                );
                            }
                            Err(UnitError::InvalidKind) => {
                                send_load_reply(reply_ep, tx_buf, [11, 0, active_script_ver, 0]);
                            }
                            Err(_) => {
                                send_load_reply(reply_ep, tx_buf, [12, 0, active_script_ver, 0]);
                            }
                        },
                        Err(st) => {
                            send_load_reply(reply_ep, tx_buf, [st as u32, 0, active_script_ver, 0]);
                        }
                    }
                }

                TRACE_CMD_CONFIGURE => {
                    if len < 12 {
                        send_configure_reply(reply_ep, tx_buf, 10, TraceSessionStatus::default());
                        continue;
                    }
                    let trace_slot = CapSlot(read_u32_le(rx_buf, 0));
                    let mask_lo = read_u32_le(rx_buf, 4);
                    let is_query = read_u32_le(rx_buf, 8) != 0;
                    let req_mask = if is_query {
                        cap_invoke::TRACE_CONFIGURE_QUERY
                    } else {
                        mask_lo as u64
                    };
                    let mut st_wire = [0u8; cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE];
                    match syscall_trace_configure(trace_slot, req_mask, Some(&mut st_wire)) {
                        Ok(_active) => {
                            let status_obj =
                                TraceSessionStatus::decode_bytes(&st_wire).unwrap_or_default();
                            send_configure_reply(reply_ep, tx_buf, 0, status_obj);
                        }
                        Err(st) => {
                            send_configure_reply(
                                reply_ep,
                                tx_buf,
                                st as u32,
                                TraceSessionStatus::default(),
                            );
                        }
                    }
                }

                TRACE_CMD_DRAIN_AND_EVAL => {
                    if len < 12 {
                        send_drain_reply(reply_ep, tx_buf, 10, &counters, 0, 0);
                        continue;
                    }
                    let trace_slot = CapSlot(read_u32_le(rx_buf, 0));
                    let max_rounds = read_u32_le(rx_buf, 4).clamp(1, 16);
                    let emit_summary = read_u32_le(rx_buf, 8) != 0;

                    let Some(unit_view) = active_unit.view() else {
                        send_drain_reply(reply_ep, tx_buf, 13, &counters, 0, 0);
                        continue;
                    };

                    let mut drain_err: Option<SyscallStatus> = None;
                    for _ in 0..max_rounds {
                        let mut missed = 0u64;
                        match syscall_trace_drain(
                            trace_slot,
                            drain_buf,
                            DRAIN_BATCH_EVENTS,
                            Some(&mut missed),
                        ) {
                            Ok((written, _missed_clamped)) => {
                                counters.missed_total =
                                    counters.missed_total.saturating_add(missed);
                                let n = (written as usize).min(DRAIN_BATCH_EVENTS);
                                if n == 0 {
                                    break;
                                }
                                for i in 0..n {
                                    let off = i * PROBE_EVENT_WIRE_SIZE;
                                    if let Some(evt) = ProbeEvent::decode_bytes(
                                        &drain_buf[off..off + PROBE_EVENT_WIRE_SIZE],
                                    ) {
                                        // Self-observation filter: never profile `trace-svc`'s own
                                        // control/telemetry loop or kernel pid=0 events.
                                        let Some(evt_pid) = ProcessId::new(evt.pid) else {
                                            continue;
                                        };
                                        if evt.pid == self_pid {
                                            continue;
                                        }
                                        counters.drained_total =
                                            counters.drained_total.saturating_add(1);
                                        let pev = PolicyEvent {
                                            kind: evt.provider as u32,
                                            pid: evt_pid,
                                            epoch: Epoch::new(evt.arg0).unwrap_or(Epoch::INITIAL),
                                            group_id: GroupId::new(evt.arg1),
                                            fault_kind: evt.probe_id as u32,
                                            timestamp: evt.arg2,
                                        };
                                        let mut host = TraceRuneHost::new();
                                        if vm
                                            .call_on_event(
                                                &unit_view,
                                                &mut host,
                                                pev,
                                                PROBE_EVAL_FUEL,
                                            )
                                            .is_ok()
                                            && let Some((key, metric, provider_bits)) = host.staged
                                        {
                                            let _ = agg_table.record(key, metric);
                                            counters.matched_total =
                                                counters.matched_total.saturating_add(1);
                                            if provider_bits == ProbeProvider::SYSCALL.bits() {
                                                counters.syscall_matches =
                                                    counters.syscall_matches.saturating_add(1);
                                            } else if provider_bits == ProbeProvider::USDT.bits() {
                                                counters.usdt_matches =
                                                    counters.usdt_matches.saturating_add(1);
                                            } else if provider_bits == ProbeProvider::IPC.bits() {
                                                counters.ipc_matches =
                                                    counters.ipc_matches.saturating_add(1);
                                            } else if provider_bits == ProbeProvider::CAP.bits() {
                                                counters.cap_matches =
                                                    counters.cap_matches.saturating_add(1);
                                            } else if provider_bits
                                                == ProbeProvider::LIFECYCLE.bits()
                                            {
                                                counters.lifecycle_matches =
                                                    counters.lifecycle_matches.saturating_add(1);
                                            }
                                        }
                                    }
                                }
                            }
                            Err(st) => {
                                drain_err = Some(st);
                                break;
                            }
                        }
                    }

                    if let Some(err) = drain_err {
                        send_drain_reply(
                            reply_ep,
                            tx_buf,
                            err as u32,
                            &counters,
                            agg_table.len() as u32,
                            0,
                        );
                        continue;
                    }

                    let non_zero_buckets = if emit_summary {
                        emit_aggregation_telemetry(active_script_ver, agg_table)
                    } else {
                        0
                    };
                    send_drain_reply(
                        reply_ep,
                        tx_buf,
                        0,
                        &counters,
                        agg_table.len() as u32,
                        non_zero_buckets,
                    );
                }

                TRACE_CMD_PROBE_REVOKED => {
                    if len < 4 {
                        write_u32_le(tx_buf, 0, 10);
                        write_u32_le(tx_buf, 4, 10);
                        write_u32_le(tx_buf, 8, 0);
                        write_u32_le(tx_buf, 12, 0);
                        let _ = syscall_send(reply_ep, TRACE_REPLY_REVOKED, &tx_buf[..16], None, 0);
                        continue;
                    }
                    let revoked_slot = CapSlot(read_u32_le(rx_buf, 0));
                    let drain_st = match syscall_trace_drain(revoked_slot, drain_buf, 4, None) {
                        Ok(_) => SyscallStatus::Ok as u32,
                        Err(st) => st as u32,
                    };
                    let config_st = match syscall_trace_configure(
                        revoked_slot,
                        cap_invoke::TRACE_CONFIGURE_QUERY,
                        None,
                    ) {
                        Ok(_) => SyscallStatus::Ok as u32,
                        Err(st) => st as u32,
                    };
                    write_u32_le(tx_buf, 0, drain_st);
                    write_u32_le(tx_buf, 4, config_st);
                    write_u32_le(tx_buf, 8, 0);
                    write_u32_le(tx_buf, 12, 0);
                    let _ = syscall_send(reply_ep, TRACE_REPLY_REVOKED, &tx_buf[..16], None, 0);
                }

                _ => {}
            }
        }
    });

    let mut reactor = Reactor::<2>::new();
    let Ok(_task_id) = reactor.spawn(svc_task) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    let _ = reactor.run();
    syscall_exit(0);
}
