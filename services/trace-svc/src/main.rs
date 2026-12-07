//! Unprivileged Ring-3 HALOS **HTrace** Observability Service (`services/trace-svc`).
//!
//! Runs in its own isolated `CR3` and `DomainId` with **ZERO external crates**,
//! **ZERO Ring-0 bytecode execution**, **ZERO direct `halos-rune-vm` execution calls**,
//! and strictly capability-confined access to Ring-0 per-CPU trace rings:
//!
//! - Emits `(HalosNative, Stackful { stack_pages: 16 })` + `.note.halos` v2
//!   `CSpaceLayout` (`0x4841_0003`) bound via `TypedSlot<R>`.
//! - Drives all `UnitKind::TraceProbe` loading and lossless 64-byte `ProbeEvent`
//!   evaluation exclusively through the mandatory `halos_rune_host::TraceProbeEngine`
//!   choke point over `[ScratchMap<256>; 4]` + `AggregationTableV2` (`QA-021 §2`).
//! - Supports live zero-restart hot-swap (`trace_v1.unit` -> `trace_v2.unit`, clearing
//!   all 4 `ScratchMap`s and `AggregationTableV2`) and post-revocation fail-closed probing.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;
use core::pin::pin;

use halos_abi::syscall::cap_invoke;
use halos_abi::{
    CapSlot, HandleKind, SLOT_FLAG_OPTIONAL, SyscallStatus, TraceClass, TraceLevel, TraceRecord,
};
use halos_rt::{
    ClaimOnceStatic, EndpointRecvRole, EndpointSendRole, ImageReadRole, Reactor,
    SyscallEndpointPoller, TYPED_SLOT_HEAP, TraceSessionRole, TypedSlot, endpoint_recv,
    find_handle_nth, parse_stackful_auxv, read_image_cap, syscall_bound_trace, syscall_exit,
    syscall_send, syscall_trace, syscall_trace_configure, syscall_trace_drain,
};
use halos_rune_host::{
    AggKind, HostLoadError, HostUnitError, TraceProbeEngine, TraceSink,
};
use halos_trace::{
    AggregationTableV2, DEFAULT_SCRATCH_MAP_CAP, NUM_SCRATCH_MAPS, PROBE_EVENT_WIRE_SIZE,
    ProbeEvent, ProbeOutcome, ProbeProvider, ScratchMap, TraceSessionStatus,
};

/// Declarative `.note.halos` v2 `CSpaceLayout` (`0x4841_0003`) & typed capability slots:
/// - Slot 0: `HeapGrant` (`ReadWrite`)
/// - Slot 1: `TRACE_CMD_EP` (`EndpointRecv`)
/// - Slot 2: `TRACE_REPLY_EP` (`EndpointSend`)
/// - Slot 3: `TraceSession` (`TraceClass::READ_RING | TraceClass::CONFIGURE`, optional)
/// - Slot 4: Primary `trace_v1.unit` `ImageRead` slot (optional)
/// - Slot 5: Hot-swap `trace_v2.unit` `ImageRead` slot (optional)
const SLOT_TRACE_CMD: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
const SLOT_TRACE_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
const SLOT_TRACE_SESSION: TypedSlot<TraceSessionRole> = TypedSlot::new(CapSlot(3));
const SLOT_UNIT_V1: TypedSlot<ImageReadRole> = TypedSlot::new(CapSlot(4));
const SLOT_UNIT_V2: TypedSlot<ImageReadRole> = TypedSlot::new(CapSlot(5));

halos_rt::halos_note_stackful!(16);
halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_TRACE_CMD.default_spec(),
    SLOT_TRACE_REPLY.default_spec(),
    SLOT_TRACE_SESSION.spec(TraceClass::ALL.0, SLOT_FLAG_OPTIONAL),
    SLOT_UNIT_V1.spec(0, SLOT_FLAG_OPTIONAL),
    SLOT_UNIT_V2.spec(0, SLOT_FLAG_OPTIONAL),
]);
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

const MAX_UNIT_BYTES: usize = 16_384;
const DRAIN_BATCH_EVENTS: usize = 64;
const PROBE_EVAL_FUEL: u32 = 5_000;
const DEFAULT_TRACE_SVC_PID: u64 = 12;

static PROBE_ENGINE: ClaimOnceStatic<TraceProbeEngine<MAX_UNIT_BYTES>> =
    ClaimOnceStatic::new(TraceProbeEngine::new());
static SCRATCH_MAPS: ClaimOnceStatic<[ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS]> =
    ClaimOnceStatic::new([
        ScratchMap::new(),
        ScratchMap::new(),
        ScratchMap::new(),
        ScratchMap::new(),
    ]);
static AGG_TABLE: ClaimOnceStatic<AggregationTableV2> =
    ClaimOnceStatic::new(AggregationTableV2::new());
static LOAD_SCRATCH: ClaimOnceStatic<[u8; MAX_UNIT_BYTES]> =
    ClaimOnceStatic::new([0u8; MAX_UNIT_BYTES]);
static DRAIN_BUF: ClaimOnceStatic<[u8; DRAIN_BATCH_EVENTS * PROBE_EVENT_WIRE_SIZE]> =
    ClaimOnceStatic::new([0u8; DRAIN_BATCH_EVENTS * PROBE_EVENT_WIRE_SIZE]);
static RX_BUF: ClaimOnceStatic<[u8; 128]> = ClaimOnceStatic::new([0u8; 128]);
static TX_BUF: ClaimOnceStatic<[u8; 128]> = ClaimOnceStatic::new([0u8; 128]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { asm!("ud2", options(noreturn)) }
}

/// Zero-authority post-commit USDT trace sink for [`TraceProbeEngine`].
struct Ring3TraceSink;

impl TraceSink for Ring3TraceSink {
    #[inline]
    fn emit_trace(&mut self, record: &TraceRecord) {
        syscall_bound_trace(record);
    }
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

/// Project `AggregationTableV2` `AggKind::QuantizeLog2` summaries + buckets into
/// `[R3-TRACE]` `0x8101`/`0x8102` records for pre-M6 `halos-trace-replay`
/// compatibility (`ARCH-QA-LOG QA-021 §2`).
fn emit_aggregation_telemetry(script_ver: u32, agg: &AggregationTableV2) -> u32 {
    let mut non_zero_buckets = 0u32;
    for entry in agg.iter() {
        if entry.agg_kind != AggKind::QuantizeLog2 || entry.count == 0 {
            continue;
        }
        let key32 = (((entry.agg_id as u32) & 0xF) << 28)
            | (((entry.key.k0 as u32) & 0x0FFF) << 16)
            | ((entry.key.k1 as u32) & 0xFFFF);
        let ver_key = ((script_ver as u64) << 32) | (key32 as u64);
        let _ = syscall_trace(&TraceRecord::new(
            HTRACE_EVENT_SUMMARY,
            TraceLevel::Info,
            0,
            &[ver_key, entry.count, entry.min, entry.max],
        ));
        for (bucket_idx, &bucket_count) in entry.buckets.iter().enumerate() {
            if bucket_count > 0 {
                non_zero_buckets = non_zero_buckets.saturating_add(1);
                let _ = syscall_trace(&TraceRecord::new(
                    HTRACE_EVENT_QUANTIZE,
                    TraceLevel::Info,
                    0,
                    &[ver_key, bucket_idx as u64, bucket_count, entry.count],
                ));
            }
        }
    }
    non_zero_buckets
}

fn send_load_reply(reply_ep: TypedSlot<EndpointSendRole>, tx: &mut [u8], vals: [u32; 4]) {
    write_u32_le(tx, 0, vals[0]);
    write_u32_le(tx, 4, vals[1]);
    write_u32_le(tx, 8, vals[2]);
    write_u32_le(tx, 12, vals[3]);
    let _ = syscall_send(reply_ep.slot(), TRACE_REPLY_LOAD, &tx[..16], None, 0);
}

fn send_configure_reply(
    reply_ep: TypedSlot<EndpointSendRole>,
    tx: &mut [u8],
    status: u32,
    st: TraceSessionStatus,
) {
    write_u32_le(tx, 0, status);
    write_u32_le(tx, 4, st.session_provider_mask);
    write_u32_le(tx, 8, st.online_cpus);
    write_u32_le(tx, 12, st.ring_slots_per_cpu as u32);
    write_u64_le(tx, 16, st.total_emitted_session);
    write_u64_le(tx, 24, st.total_missed_session);
    let _ = syscall_send(reply_ep.slot(), TRACE_REPLY_CONFIGURE, &tx[..32], None, 0);
}

fn send_drain_reply(
    reply_ep: TypedSlot<EndpointSendRole>,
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
    let _ = syscall_send(reply_ep.slot(), TRACE_REPLY_DRAIN, &tx[..48], None, 0);
}

extern "C" fn trace_svc_main(initial_sp: *const u64) -> ! {
    let Some(start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let Some(cmd_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let Some(reply_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 1) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    if cmd_raw != SLOT_TRACE_CMD.slot() || reply_raw != SLOT_TRACE_REPLY.slot() {
        unsafe { asm!("ud2", options(noreturn)) }
    }
    let cmd_ep = SLOT_TRACE_CMD;
    let reply_ep = SLOT_TRACE_REPLY;

    let _ = syscall_trace(&TraceRecord::new(
        TRACE_SVC_READY,
        TraceLevel::Info,
        0,
        &[cmd_ep.raw() as u64, reply_ep.raw() as u64, start_info.heap_len, 0],
    ));

    let poller = SyscallEndpointPoller;
    let rx_buf = RX_BUF.claim_or_abort().into_mut();
    let tx_buf = TX_BUF.claim_or_abort().into_mut();
    let probe_engine = PROBE_ENGINE.claim_or_abort().into_mut();
    let scratch_maps = SCRATCH_MAPS.claim_or_abort().into_mut();
    let agg_table = AGG_TABLE.claim_or_abort().into_mut();
    let load_scratch = LOAD_SCRATCH.claim_or_abort().into_mut();
    let drain_buf = DRAIN_BUF.claim_or_abort().into_mut();

    let svc_task = pin!(async move {
        let mut active_script_ver: u32 = 0;
        let mut self_pid: u64 = DEFAULT_TRACE_SVC_PID;
        let mut counters = ScriptCounters::default();
        let mut trace_sink = Ring3TraceSink;

        loop {
            let (tag, len) = match endpoint_recv(&poller, cmd_ep.slot(), rx_buf).await {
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
                        Ok(unit_len) => match probe_engine.load_unit(&load_scratch[..unit_len]) {
                            Ok(_hdr) => {
                                let prev_ver = active_script_ver;
                                let is_hotswap = prev_ver != 0 && prev_ver != new_ver;
                                active_script_ver = new_ver;
                                for map in scratch_maps.iter_mut() {
                                    map.reset();
                                }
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
                            Err(HostLoadError::Unit(HostUnitError::InvalidKind)) => {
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

                    if !probe_engine.is_loaded() {
                        send_drain_reply(reply_ep, tx_buf, 13, &counters, 0, 0);
                        continue;
                    }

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
                                        // Self-observation filter: skip kernel pid=0 and trace-svc's own loop.
                                        if evt.pid == 0 || evt.pid == self_pid {
                                            continue;
                                        }
                                        counters.drained_total =
                                            counters.drained_total.saturating_add(1);
                                        if let Ok(ProbeOutcome::RecordRawEvent) = probe_engine
                                            .eval_probe(
                                                &evt,
                                                scratch_maps,
                                                agg_table,
                                                PROBE_EVAL_FUEL,
                                                &mut trace_sink,
                                            )
                                        {
                                            counters.matched_total =
                                                counters.matched_total.saturating_add(1);
                                            let prov = evt.provider as u32;
                                            if prov == ProbeProvider::SYSCALL.bits() {
                                                counters.syscall_matches =
                                                    counters.syscall_matches.saturating_add(1);
                                            } else if prov == ProbeProvider::USDT.bits() {
                                                counters.usdt_matches =
                                                    counters.usdt_matches.saturating_add(1);
                                            } else if prov == ProbeProvider::IPC.bits() {
                                                counters.ipc_matches =
                                                    counters.ipc_matches.saturating_add(1);
                                            } else if prov == ProbeProvider::CAP.bits() {
                                                counters.cap_matches =
                                                    counters.cap_matches.saturating_add(1);
                                            } else if prov == ProbeProvider::LIFECYCLE.bits() {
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
                        let _ = syscall_send(
                            reply_ep.slot(),
                            TRACE_REPLY_REVOKED,
                            &tx_buf[..16],
                            None,
                            0,
                        );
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
                    let _ = syscall_send(
                        reply_ep.slot(),
                        TRACE_REPLY_REVOKED,
                        &tx_buf[..16],
                        None,
                        0,
                    );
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
