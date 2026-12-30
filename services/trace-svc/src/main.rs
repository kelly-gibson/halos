//! Autonomous Unprivileged Ring-3 HALOS **HTrace** Observability Daemon
//! (`services/trace-svc`, `HTRACE-SPEC-v0_6_0.md §6`, `ARCH-QA-LOG QA-031, QA-033 §2`).
//!
//! - Runs strictly in Ring 3 inside its own isolated `CR3` and `DomainId` with
//!   **ZERO** external crates, **ZERO** direct `halos-rune-vm` execution calls,
//!   **ZERO** `syscall_yield` spins, **ZERO** `OpSelector::Trace` re-entry, and
//!   **ZERO** COM1 UART output.
//! - Drains per-CPU kernel trace rings via `TRACE_SESSION_DRAIN (0x21)` woken by
//!   Ring-0 watermark notifications on `SLOT_RING_WAKE` (`CapSlot(2)`) and periodic
//!   `OpSelector::EndpointWait (0x006)` flush intervals.
//! - Evaluates every 64-byte `ProbeEvent` exclusively through the mandatory
//!   `halos_rune_host::TraceProbeEngine` choke point (`UnitKind::TraceProbe = 4`).
//! - Streams BLAKE3-authenticated binary `HTRACE02` frames (`payload_len <= 61,376` B)
//!   over `services/virtio-console` (`ConsoleOp::WriteHtrace`, `"halos.htrace.v2"`).

#![no_std]
#![no_main]

use core::panic::PanicInfo;

use halos_abi::{
    CONSOLE_REQ_HEADER_WIRE_SIZE, CONSOLE_REQ_TAG, CONSOLE_RESP_HEADER_WIRE_SIZE, CONSOLE_RESP_TAG,
    CapSlot, ConsoleOp, ConsoleReqHeader, ConsoleRespHeader, DomainId, Epoch,
    MAX_CONSOLE_WRITE_BYTES, RecvMode, SLOT_FLAG_OPTIONAL, SyscallStatus, TRACE_CTRL_REPLY_TAG,
    TRACE_CTRL_REPLY_WIRE_SIZE, TRACE_CTRL_TAG, TraceClass, TraceCtrlCmd, TraceCtrlReply,
    TraceNotifyBindOp, TraceRecord, TraceScope, WireCodec,
};
use halos_rt::{
    ClaimOnceStatic, EndpointRecvRole, EndpointSendRole, ImageReadRole, StackfulStartInfo,
    TYPED_SLOT_HEAP, TraceSessionRole, TypedSlot, read_image_cap, syscall_endpoint_wait,
    syscall_exit, syscall_recv, syscall_send, syscall_trace_session_configure,
    syscall_trace_session_drain, trap_invalid_poll,
};
use halos_rune_host::{AggKind, TraceProbeEngine, TraceSink};
use halos_trace::{
    AggregationTableV2, DEFAULT_SCRATCH_MAP_CAP, HTRACE02_AGG_BATCH_HEADER_SIZE,
    HTRACE02_HEADER_SIZE, Htrace02AggBatchHeader, Htrace02DropAudit, Htrace02FrameKind,
    Htrace02SessionStart, Htrace02UnitHotSwap, NUM_SCRATCH_MAPS, PROBE_EVENT_WIRE_SIZE, ProbeEvent,
    ProbeOutcome, ProbeProvider, ScratchMap, agg_entry_v2_wire_size, encode_agg_table_frame,
    encode_drop_audit_frame, encode_htrace02_frame, encode_probe_event_batch_frame,
    encode_session_start_frame, encode_topology_symbol_batch_frame, encode_unit_hot_swap_frame,
};

/// Declarative `.note.halos` v2 `CSpaceLayout` (`0x4841_0003`, `QA-033 §2a`):
/// - Slot 0: `HeapGrant` (`ReadWrite`, mandatory)
/// - Slot 1: `TraceSession` (`READ_RING | CONFIGURE`, optional so post-revoke stays valid)
/// - Slot 2: `ring_wake_ep` (`EndpointRecv`, self-owned watermark notification endpoint)
/// - Slot 3: `stream_sink_ep` (`EndpointSend`, `virtio-console` primary `req_ep`)
/// - Slot 4: `ctrl_ep` (`EndpointRecv`, `entry_endpoint`, `CORE_DOMAIN`-bridged `0x7A10`)
/// - Slot 5: `unit_v1` (`ImageRead`, `"trace_syscall_latency.unit"`)
/// - Slot 6: `stream_reply_ep` (`EndpointRecv`, `virtio-console` primary `reply_ep`)
/// - Slot 7: `ctrl_reply_ep` (`EndpointSend`, `CORE_DOMAIN`-bridged `0x7A11`)
/// - Slot 8: `unit_v2` (`ImageRead`, optional hot-swap `"trace_ipc_audit.unit"`)
/// - Slot 9: `unit_trap` (`ImageRead`, optional hot-swap `"trace_trap_rollback.unit"`)
const SLOT_TRACE_SESSION: TypedSlot<TraceSessionRole> = TypedSlot::new(CapSlot(1));
const SLOT_RING_WAKE: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(2));
const SLOT_STREAM_SINK: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(3));
const SLOT_CTRL_EP: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(4));
const SLOT_UNIT_V1: TypedSlot<ImageReadRole> = TypedSlot::new(CapSlot(5));
const SLOT_STREAM_REPLY: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(6));
const SLOT_CTRL_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(7));
const SLOT_UNIT_V2: TypedSlot<ImageReadRole> = TypedSlot::new(CapSlot(8));
const SLOT_UNIT_TRAP: TypedSlot<ImageReadRole> = TypedSlot::new(CapSlot(9));

halos_rt::halos_note_stackful!(16);
halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_TRACE_SESSION.spec(TraceClass::ALL.0, SLOT_FLAG_OPTIONAL),
    SLOT_RING_WAKE.default_spec(),
    SLOT_STREAM_SINK.default_spec(),
    SLOT_CTRL_EP.default_spec(),
    SLOT_UNIT_V1.default_spec(),
    SLOT_STREAM_REPLY.default_spec(),
    SLOT_CTRL_REPLY.default_spec(),
    SLOT_UNIT_V2.spec(0, SLOT_FLAG_OPTIONAL),
    SLOT_UNIT_TRAP.spec(0, SLOT_FLAG_OPTIONAL),
]);
halos_rt::halos_entry_stackful_safe!(trace_svc_main);

const CORE_DOMAIN: DomainId = match DomainId::new(1) {
    Some(d) => d,
    None => unreachable!(),
};

/// Mandatory single-frame payload cap so `64 B Htrace02FrameHeader + payload <= 61,440 B`
/// (`MAX_CONSOLE_WRITE_BYTES`, `QA-033 §2a`).
const MAX_HTRACE_FRAME_PAYLOAD: usize = MAX_CONSOLE_WRITE_BYTES - HTRACE02_HEADER_SIZE;
const CONSOLE_TX_BUF_SIZE: usize = CONSOLE_REQ_HEADER_WIRE_SIZE + MAX_CONSOLE_WRITE_BYTES;

const MAX_UNIT_BYTES: usize = 16_384;
const DRAIN_BATCH_EVENTS: usize = 256;
const RAW_EVENT_BATCH_CAP: usize = 512; // 512 * 64 = 32,768 <= 61,376 B
const PROBE_EVAL_FUEL: u32 = 1_024;
const RING_WAKE_WATERMARK: u32 = 64;
const FLUSH_INTERVAL_NS: u64 = 50_000_000; // 50 ms periodic autonomous flush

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
static RAW_EVENTS: ClaimOnceStatic<[ProbeEvent; RAW_EVENT_BATCH_CAP]> =
    ClaimOnceStatic::new([ProbeEvent {
        timestamp_tsc: 0,
        pid: 0,
        domain: 0,
        probe_id: 0,
        provider: 0,
        cpu_id: 0,
        flags: 0,
        arg0: 0,
        arg1: 0,
        arg2: 0,
        arg3: 0,
    }; RAW_EVENT_BATCH_CAP]);
static CONSOLE_TX_BUF: ClaimOnceStatic<[u8; CONSOLE_TX_BUF_SIZE]> =
    ClaimOnceStatic::new([0u8; CONSOLE_TX_BUF_SIZE]);
static AGG_PAYLOAD_SCRATCH: ClaimOnceStatic<[u8; MAX_HTRACE_FRAME_PAYLOAD]> =
    ClaimOnceStatic::new([0u8; MAX_HTRACE_FRAME_PAYLOAD]);
static CTRL_RX_BUF: ClaimOnceStatic<[u8; 256]> = ClaimOnceStatic::new([0u8; 256]);
static CTRL_TX_BUF: ClaimOnceStatic<[u8; 128]> = ClaimOnceStatic::new([0u8; 128]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    trap_invalid_poll()
}

/// Zero-re-entry [`TraceSink`] for [`TraceProbeEngine`]: `trace-svc` NEVER invokes
/// `OpSelector::Trace` (`HTRACE-SPEC §6.1`, `QA-033 §2a`).
struct NoopTraceSink;

impl TraceSink for NoopTraceSink {
    #[inline]
    fn emit_trace(&mut self, _record: &TraceRecord) {}
}

struct StreamState<'a> {
    session_epoch: Epoch,
    frame_seq: u64,
    frames_flushed: u64,
    console_req_id: u64,
    console_tx: &'a mut [u8; CONSOLE_TX_BUF_SIZE],
    agg_scratch: &'a mut [u8; MAX_HTRACE_FRAME_PAYLOAD],
}

impl StreamState<'_> {
    #[inline]
    fn next_console_req_id(&mut self) -> u64 {
        let id = self.console_req_id;
        self.console_req_id = id.wrapping_add(1).max(1);
        id
    }

    /// Wait until `services/virtio-console` completes multiport discovery of `"halos.htrace.v2"`.
    fn wait_htrace_port_ready(&mut self) {
        let mut req_wire = [0u8; CONSOLE_REQ_HEADER_WIRE_SIZE];
        let mut resp_wire = [0u8; CONSOLE_RESP_HEADER_WIRE_SIZE];
        for _ in 0..200 {
            let req_id = self.next_console_req_id();
            let req = ConsoleReqHeader {
                req_id,
                op: ConsoleOp::QueryPorts,
                port_id: 0,
                flags: 0,
            };
            if req.encode_to_slice(&mut req_wire).is_err() {
                return;
            }
            if syscall_send(SLOT_STREAM_SINK.slot(), CONSOLE_REQ_TAG, &req_wire, None, 0).is_err() {
                let _ = syscall_endpoint_wait(SLOT_RING_WAKE.slot_bit(), 5_000_000);
                continue;
            }
            if let Some(resp) = self.recv_console_reply(req_id, &mut resp_wire) {
                let (is_multiport, htrace_port) = ConsoleRespHeader::unpack_query_aux(resp.aux);
                if resp.status == 0 && is_multiport && htrace_port.is_some() {
                    return;
                }
            }
            let _ = syscall_endpoint_wait(SLOT_RING_WAKE.slot_bit(), 5_000_000);
        }
    }

    fn recv_console_reply(
        &self,
        expected_req_id: u64,
        resp_wire: &mut [u8; CONSOLE_RESP_HEADER_WIRE_SIZE],
    ) -> Option<ConsoleRespHeader> {
        for _ in 0..250 {
            match syscall_recv(SLOT_STREAM_REPLY.slot(), RecvMode::NonBlocking, resp_wire) {
                Ok(meta) => {
                    if meta.tag == CONSOLE_RESP_TAG
                        && (meta.len as usize) >= CONSOLE_RESP_HEADER_WIRE_SIZE
                        && let Ok(resp) = ConsoleRespHeader::decode_exact(resp_wire)
                        && resp.req_id == expected_req_id
                    {
                        return Some(resp);
                    }
                }
                Err(SyscallStatus::WouldBlock) => {
                    let _ = syscall_endpoint_wait(SLOT_STREAM_REPLY.slot_bit(), 10_000_000);
                }
                Err(_) => return None,
            }
        }
        None
    }

    /// Transmit an already-encoded `HTRACE02` frame sitting at
    /// `self.console_tx[CONSOLE_REQ_HEADER_WIRE_SIZE..CONSOLE_REQ_HEADER_WIRE_SIZE + frame_len]`
    /// over `ConsoleOp::WriteHtrace`, awaiting `ConsoleRespHeader` for lossless backpressure.
    fn send_encoded_frame(&mut self, frame_len: usize) -> bool {
        if frame_len == 0 || frame_len > MAX_CONSOLE_WRITE_BYTES {
            return false;
        }
        let mut resp_wire = [0u8; CONSOLE_RESP_HEADER_WIRE_SIZE];
        for _retry in 0..64 {
            let req_id = self.next_console_req_id();
            let req = ConsoleReqHeader {
                req_id,
                op: ConsoleOp::WriteHtrace,
                port_id: 0,
                flags: 0,
            };
            if req
                .encode_to_slice(&mut self.console_tx[..CONSOLE_REQ_HEADER_WIRE_SIZE])
                .is_err()
            {
                return false;
            }
            let total = CONSOLE_REQ_HEADER_WIRE_SIZE + frame_len;
            match syscall_send(
                SLOT_STREAM_SINK.slot(),
                CONSOLE_REQ_TAG,
                &self.console_tx[..total],
                None,
                0,
            ) {
                Ok(_) => {}
                Err(SyscallStatus::WouldBlock) => {
                    let _ = syscall_endpoint_wait(SLOT_STREAM_REPLY.slot_bit(), 2_000_000);
                    continue;
                }
                Err(_) => return false,
            }
            if let Some(resp) = self.recv_console_reply(req_id, &mut resp_wire) {
                if resp.status == 0 && resp.aux as usize == frame_len {
                    self.frame_seq = self.frame_seq.wrapping_add(1);
                    self.frames_flushed = self.frames_flushed.saturating_add(1);
                    return true;
                }
                if resp.status == 5 {
                    // Port discovery still finishing; back off briefly and retry.
                    let _ = syscall_endpoint_wait(SLOT_RING_WAKE.slot_bit(), 5_000_000);
                    continue;
                }
                return false;
            }
            return false;
        }
        false
    }

    fn emit_session_start(&mut self, start: &Htrace02SessionStart) -> bool {
        let frame_dst = &mut self.console_tx[CONSOLE_REQ_HEADER_WIRE_SIZE..];
        let Ok(frame_len) =
            encode_session_start_frame(self.session_epoch, self.frame_seq, start, frame_dst)
        else {
            return false;
        };
        self.send_encoded_frame(frame_len)
    }

    fn emit_probe_event_batch(&mut self, events: &[ProbeEvent]) -> bool {
        if events.is_empty() {
            return true;
        }
        let frame_dst = &mut self.console_tx[CONSOLE_REQ_HEADER_WIRE_SIZE..];
        let Ok(frame_len) =
            encode_probe_event_batch_frame(self.session_epoch, self.frame_seq, events, frame_dst)
        else {
            return false;
        };
        self.send_encoded_frame(frame_len)
    }

    /// Emit `AggSnapshotBatch (0x03)` strictly respecting `payload_len <= 61,376` B
    /// (`MAX_HTRACE_FRAME_PAYLOAD`), splitting cleanly across multiple frames if
    /// `table` holds `> 103` full 592 B histograms (`QA-033 §2a`).
    fn emit_agg_snapshot(
        &mut self,
        batch_hdr: &Htrace02AggBatchHeader,
        table: &AggregationTableV2,
    ) -> bool {
        let mut total_payload = HTRACE02_AGG_BATCH_HEADER_SIZE;
        for entry in table.iter() {
            total_payload += agg_entry_v2_wire_size(entry.agg_kind);
        }

        if total_payload <= MAX_HTRACE_FRAME_PAYLOAD {
            let frame_dst = &mut self.console_tx[CONSOLE_REQ_HEADER_WIRE_SIZE..];
            let Ok(frame_len) = encode_agg_table_frame(
                self.session_epoch,
                self.frame_seq,
                batch_hdr,
                table,
                frame_dst,
            ) else {
                return false;
            };
            return self.send_encoded_frame(frame_len);
        }

        // Chunked path when > 103 full histograms are active in `AggregationTableV2`.
        let mut off = HTRACE02_AGG_BATCH_HEADER_SIZE;
        if batch_hdr
            .encode_bytes(&mut self.agg_scratch[..HTRACE02_AGG_BATCH_HEADER_SIZE])
            .is_err()
        {
            return false;
        }

        let mut emitted_any = false;
        for entry in table.iter() {
            let need = agg_entry_v2_wire_size(entry.agg_kind);
            if off + need > MAX_HTRACE_FRAME_PAYLOAD {
                if !self.flush_agg_scratch_chunk(off) {
                    return false;
                }
                emitted_any = true;
                off = HTRACE02_AGG_BATCH_HEADER_SIZE;
                if batch_hdr
                    .encode_bytes(&mut self.agg_scratch[..HTRACE02_AGG_BATCH_HEADER_SIZE])
                    .is_err()
                {
                    return false;
                }
            }
            let wrote = match entry.agg_kind {
                AggKind::Count | AggKind::ScalarStats => {
                    entry.encode_summary(&mut self.agg_scratch[off..])
                }
                AggKind::QuantizeLog2 | AggKind::LquantizeLinear => {
                    entry.encode_full(&mut self.agg_scratch[off..])
                }
            };
            let Some(n) = wrote else {
                return false;
            };
            off += n;
        }

        if off > HTRACE02_AGG_BATCH_HEADER_SIZE || !emitted_any {
            self.flush_agg_scratch_chunk(off)
        } else {
            true
        }
    }

    fn flush_agg_scratch_chunk(&mut self, payload_len: usize) -> bool {
        let frame_dst = &mut self.console_tx[CONSOLE_REQ_HEADER_WIRE_SIZE..];
        let Ok(frame_len) = encode_htrace02_frame(
            Htrace02FrameKind::AggSnapshotBatch,
            self.session_epoch,
            self.frame_seq,
            &self.agg_scratch[..payload_len],
            frame_dst,
        ) else {
            return false;
        };
        self.send_encoded_frame(frame_len)
    }

    fn emit_drop_audit(&mut self, audit: &Htrace02DropAudit) -> bool {
        let frame_dst = &mut self.console_tx[CONSOLE_REQ_HEADER_WIRE_SIZE..];
        let Ok(frame_len) =
            encode_drop_audit_frame(self.session_epoch, self.frame_seq, audit, frame_dst)
        else {
            return false;
        };
        self.send_encoded_frame(frame_len)
    }

    fn emit_symbol(&mut self, sym: &halos_abi::HtraceSymbolRecord) -> bool {
        let frame_dst = &mut self.console_tx[CONSOLE_REQ_HEADER_WIRE_SIZE..];
        let Ok(frame_len) = encode_topology_symbol_batch_frame(
            self.session_epoch,
            self.frame_seq,
            core::slice::from_ref(sym),
            frame_dst,
        ) else {
            return false;
        };
        self.send_encoded_frame(frame_len)
    }

    fn emit_unit_hot_swap(&mut self, swap: &Htrace02UnitHotSwap) -> bool {
        let frame_dst = &mut self.console_tx[CONSOLE_REQ_HEADER_WIRE_SIZE..];
        let Ok(frame_len) =
            encode_unit_hot_swap_frame(self.session_epoch, self.frame_seq, swap, frame_dst)
        else {
            return false;
        };
        self.send_encoded_frame(frame_len)
    }
}

struct DaemonState {
    session_alive: bool,
    active_provider_mask: u32,
    active_unit_blake3: [u8; 32],
    raw_count: usize,
    ring_overwritten_missed: u64,
    vm_trap_drops: u64,
    window_start_tsc: u64,
    last_seen_tsc: u64,
    dirty_since_snapshot: bool,
}

struct EvalRuntime<'a> {
    probe_engine: &'a mut TraceProbeEngine<MAX_UNIT_BYTES>,
    scratch_maps: &'a mut [ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS],
    agg_table: &'a mut AggregationTableV2,
    drain_buf: &'a mut [u8; DRAIN_BATCH_EVENTS * PROBE_EVENT_WIRE_SIZE],
    raw_events: &'a mut [ProbeEvent; RAW_EVENT_BATCH_CAP],
}

impl DaemonState {
    fn sum_scratch_drops(
        scratch_maps: &[ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS],
    ) -> u64 {
        let mut total = 0u64;
        for m in scratch_maps {
            total = total.saturating_add(m.drops());
        }
        total
    }

    fn flush_raw_events(
        &mut self,
        stream: &mut StreamState<'_>,
        raw_events: &[ProbeEvent; RAW_EVENT_BATCH_CAP],
    ) {
        if self.raw_count > 0 {
            let _ = stream.emit_probe_event_batch(&raw_events[..self.raw_count]);
            self.raw_count = 0;
        }
    }

    /// Strict per-unit-epoch flush order (`QA-033 §2b`):
    /// 1. Flush all pending `ProbeEventBatch (0x02)` frames FIRST,
    /// 2. Emit cumulative `AggSnapshotBatch (0x03)` (chunked if `> 61,376` B),
    /// 3. Emit `DropAudit (0x04)`.
    fn flush_epoch_snapshot(
        &mut self,
        stream: &mut StreamState<'_>,
        raw_events: &[ProbeEvent; RAW_EVENT_BATCH_CAP],
        scratch_maps: &[ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS],
        agg_table: &AggregationTableV2,
    ) {
        self.flush_raw_events(stream, raw_events);
        let end_tsc = self.last_seen_tsc.max(self.window_start_tsc);
        let batch_hdr = Htrace02AggBatchHeader {
            window_start_tsc: self.window_start_tsc,
            window_end_tsc: end_tsc,
            dropped_keys: agg_table.dropped_keys(),
            scratch_drops: Self::sum_scratch_drops(scratch_maps),
        };
        let _ = stream.emit_agg_snapshot(&batch_hdr, agg_table);
        let audit = Htrace02DropAudit {
            ring_overwritten_missed: self.ring_overwritten_missed,
            agg_dropped_keys: agg_table.dropped_keys(),
            vm_trap_drops: self.vm_trap_drops,
        };
        let _ = stream.emit_drop_audit(&audit);
        self.dirty_since_snapshot = false;
    }

    /// Drain per-CPU trace rings until empty (or bounded batch cap) and evaluate every
    /// event transactionally through [`TraceProbeEngine`].
    fn drain_and_eval(
        &mut self,
        max_batches: usize,
        stream: &mut StreamState<'_>,
        rt: &mut EvalRuntime<'_>,
    ) {
        if !self.session_alive {
            return;
        }
        let mut sink = NoopTraceSink;
        for _ in 0..max_batches {
            match syscall_trace_session_drain(SLOT_TRACE_SESSION, rt.drain_buf, DRAIN_BATCH_EVENTS)
            {
                Ok((written, missed_delta)) => {
                    if missed_delta > 0 {
                        self.ring_overwritten_missed =
                            self.ring_overwritten_missed.saturating_add(missed_delta);
                        self.dirty_since_snapshot = true;
                    }
                    if written == 0 {
                        break;
                    }
                    let count = written.min(DRAIN_BATCH_EVENTS);
                    for i in 0..count {
                        let off = i * PROBE_EVENT_WIRE_SIZE;
                        let Some(evt) = ProbeEvent::decode_bytes(
                            &rt.drain_buf[off..off + PROBE_EVENT_WIRE_SIZE],
                        ) else {
                            continue;
                        };
                        self.last_seen_tsc = self.last_seen_tsc.max(evt.timestamp_tsc);
                        let record_raw = match rt.probe_engine.eval_probe(
                            &evt,
                            rt.scratch_maps,
                            rt.agg_table,
                            PROBE_EVAL_FUEL,
                            &mut sink,
                        ) {
                            Ok(ProbeOutcome::RecordRawEvent) => true,
                            Ok(ProbeOutcome::FilterOut) => false,
                            Err(_) => {
                                // Transactional rollback guarantees 0 leaked state; increment
                                // `vm_trap_drops` AND emit raw triggering event for exact
                                // offline replay verification (`QA-033 §2b`).
                                self.vm_trap_drops = self.vm_trap_drops.saturating_add(1);
                                true
                            }
                        };
                        if record_raw {
                            self.dirty_since_snapshot = true;
                            rt.raw_events[self.raw_count] = evt;
                            self.raw_count += 1;
                            if self.raw_count == RAW_EVENT_BATCH_CAP {
                                self.flush_raw_events(stream, rt.raw_events);
                            }
                        }
                    }
                }
                Err(
                    SyscallStatus::InvalidCapability
                    | SyscallStatus::StaleEpoch
                    | SyscallStatus::NotFound,
                ) => {
                    self.session_alive = false;
                    self.active_provider_mask = 0;
                    break;
                }
                Err(_) => break,
            }
        }
    }
}

fn send_ctrl_reply(reply: &TraceCtrlReply, tx: &mut [u8; 128]) {
    if let Ok(len) = reply.encode_to_slice(&mut tx[..TRACE_CTRL_REPLY_WIRE_SIZE]) {
        let _ = syscall_send(
            SLOT_CTRL_REPLY.slot(),
            TRACE_CTRL_REPLY_TAG,
            &tx[..len],
            None,
            0,
        );
    }
}

fn trace_svc_main(_start_info: StackfulStartInfo) -> ! {
    let probe_engine = PROBE_ENGINE.claim_or_abort().into_mut();
    let scratch_maps = SCRATCH_MAPS.claim_or_abort().into_mut();
    let agg_table = AGG_TABLE.claim_or_abort().into_mut();
    let load_scratch = LOAD_SCRATCH.claim_or_abort().into_mut();
    let drain_buf = DRAIN_BUF.claim_or_abort().into_mut();
    let raw_events = RAW_EVENTS.claim_or_abort().into_mut();
    let console_tx = CONSOLE_TX_BUF.claim_or_abort().into_mut();
    let agg_scratch = AGG_PAYLOAD_SCRATCH.claim_or_abort().into_mut();
    let ctrl_rx = CTRL_RX_BUF.claim_or_abort().into_mut();
    let ctrl_tx = CTRL_TX_BUF.claim_or_abort().into_mut();

    // 1. Load & BLAKE3-verify initial `UnitKind::TraceProbe` unit (`CapSlot(5)`).
    let unit_len = read_image_cap(SLOT_UNIT_V1.slot(), load_scratch)
        .unwrap_or_else(|_| trap_invalid_poll());
    let init_hdr = probe_engine
        .load_unit(&load_scratch[..unit_len])
        .unwrap_or_else(|_| trap_invalid_poll());

    // 2. Configure owned Ring-0 `TraceSession` (`CapSlot(1)`) with `ProbeProvider::ALL`
    //    and bind watermark notifications to self-owned `SLOT_RING_WAKE` (`CapSlot(2)`).
    let sess_status = syscall_trace_session_configure(
        SLOT_TRACE_SESSION,
        u64::from(ProbeProvider::ALL.bits()),
        TraceNotifyBindOp::Bind {
            ep_slot: SLOT_RING_WAKE.slot(),
            signal_bit: 0,
            watermark: RING_WAKE_WATERMARK,
        },
    )
    .unwrap_or_else(|_| trap_invalid_poll());

    let session_epoch = Epoch::new(sess_status.session_epoch).unwrap_or(Epoch::INITIAL);

    let mut stream = StreamState {
        session_epoch,
        frame_seq: 0,
        frames_flushed: 0,
        console_req_id: 1,
        console_tx,
        agg_scratch,
    };

    // 3. Wait for `virtio-console` `"halos.htrace.v2"` multiport readiness & emit `SessionStart`.
    stream.wait_htrace_port_ready();
    let session_start = Htrace02SessionStart::from_scope(
        TraceScope::System,
        sess_status.session_provider_mask,
        sess_status.online_cpus.clamp(1, 64) as u16,
        sess_status.ring_slots_per_cpu,
        init_hdr.unit_blake3,
    );
    if !stream.emit_session_start(&session_start) {
        trap_invalid_poll();
    }

    let mut state = DaemonState {
        session_alive: true,
        active_provider_mask: sess_status.session_provider_mask,
        active_unit_blake3: init_hdr.unit_blake3,
        raw_count: 0,
        ring_overwritten_missed: 0,
        vm_trap_drops: 0,
        window_start_tsc: 0,
        last_seen_tsc: 0,
        dirty_since_snapshot: false,
    };

    let mut eval_rt = EvalRuntime {
        probe_engine,
        scratch_maps,
        agg_table,
        drain_buf,
        raw_events,
    };

    let wait_mask = SLOT_RING_WAKE.slot_bit() | SLOT_CTRL_EP.slot_bit();

    loop {
        // 1. Drain any pending trace ring batches first.
        state.drain_and_eval(8, &mut stream, &mut eval_rt);

        // 2. Drain `CORE_DOMAIN`-authenticated `TraceCtrlCmd` requests on `SLOT_CTRL_EP`.
        let mut handled_ctrl = false;
        loop {
            match syscall_recv(SLOT_CTRL_EP.slot(), RecvMode::NonBlocking, ctrl_rx) {
                Ok(meta) => {
                    handled_ctrl = true;
                    let len = meta.len as usize;
                    if meta.sender_domain != CORE_DOMAIN {
                        let reply = TraceCtrlReply {
                            status: SyscallStatus::PermissionDenied as u32,
                            active_provider_mask: state.active_provider_mask,
                            frames_flushed: stream.frames_flushed,
                            active_unit_blake3: state.active_unit_blake3,
                        };
                        send_ctrl_reply(&reply, ctrl_tx);
                        continue;
                    }
                    if meta.tag != TRACE_CTRL_TAG || len > ctrl_rx.len() {
                        let reply = TraceCtrlReply {
                            status: SyscallStatus::InvalidArgument as u32,
                            active_provider_mask: state.active_provider_mask,
                            frames_flushed: stream.frames_flushed,
                            active_unit_blake3: state.active_unit_blake3,
                        };
                        send_ctrl_reply(&reply, ctrl_tx);
                        continue;
                    }
                    let Ok(cmd) = TraceCtrlCmd::decode_exact(&ctrl_rx[..len]) else {
                        let reply = TraceCtrlReply {
                            status: SyscallStatus::InvalidArgument as u32,
                            active_provider_mask: state.active_provider_mask,
                            frames_flushed: stream.frames_flushed,
                            active_unit_blake3: state.active_unit_blake3,
                        };
                        send_ctrl_reply(&reply, ctrl_tx);
                        continue;
                    };

                    let status_code: u32 = match cmd {
                        TraceCtrlCmd::RegisterSymbol(rec) => {
                            if stream.emit_symbol(&rec) {
                                0
                            } else {
                                SyscallStatus::InvalidState as u32
                            }
                        }
                        TraceCtrlCmd::FlushNow => {
                            state.drain_and_eval(64, &mut stream, &mut eval_rt);
                            state.flush_epoch_snapshot(
                                &mut stream,
                                eval_rt.raw_events,
                                eval_rt.scratch_maps,
                                eval_rt.agg_table,
                            );
                            0
                        }
                        TraceCtrlCmd::SetProviderMask { provider_mask } => {
                            match syscall_trace_session_configure(
                                SLOT_TRACE_SESSION,
                                u64::from(provider_mask),
                                TraceNotifyBindOp::Keep,
                            ) {
                                Ok(st) => {
                                    state.active_provider_mask = st.session_provider_mask;
                                    0
                                }
                                Err(st) => {
                                    if matches!(
                                        st,
                                        SyscallStatus::InvalidCapability
                                            | SyscallStatus::StaleEpoch
                                            | SyscallStatus::NotFound
                                    ) {
                                        state.session_alive = false;
                                        state.active_provider_mask = 0;
                                    }
                                    st as u32
                                }
                            }
                        }
                        TraceCtrlCmd::HotSwapUnit { unit_cap_slot } => {
                            match read_image_cap(unit_cap_slot, load_scratch) {
                                Ok(new_len) => {
                                    // Drain & flush the outgoing unit epoch completely BEFORE swap!
                                    state.drain_and_eval(64, &mut stream, &mut eval_rt);
                                    state.flush_epoch_snapshot(
                                        &mut stream,
                                        eval_rt.raw_events,
                                        eval_rt.scratch_maps,
                                        eval_rt.agg_table,
                                    );
                                    match eval_rt.probe_engine.load_unit(&load_scratch[..new_len]) {
                                        Ok(new_hdr) => {
                                            let old_blake3 = state.active_unit_blake3;
                                            state.active_unit_blake3 = new_hdr.unit_blake3;
                                            for m in eval_rt.scratch_maps.iter_mut() {
                                                m.reset();
                                            }
                                            eval_rt.agg_table.reset();
                                            state.vm_trap_drops = 0;
                                            state.window_start_tsc = state.last_seen_tsc;
                                            state.dirty_since_snapshot = false;
                                            let swap = Htrace02UnitHotSwap {
                                                old_unit_blake3: old_blake3,
                                                new_unit_blake3: new_hdr.unit_blake3,
                                                swap_tsc: state.last_seen_tsc,
                                            };
                                            if stream.emit_unit_hot_swap(&swap) {
                                                0
                                            } else {
                                                SyscallStatus::InvalidState as u32
                                            }
                                        }
                                        Err(_) => SyscallStatus::IntegrityError as u32,
                                    }
                                }
                                Err(st) => st as u32,
                            }
                        }
                    };

                    let reply = TraceCtrlReply {
                        status: status_code,
                        active_provider_mask: state.active_provider_mask,
                        frames_flushed: stream.frames_flushed,
                        active_unit_blake3: state.active_unit_blake3,
                    };
                    send_ctrl_reply(&reply, ctrl_tx);
                }
                Err(SyscallStatus::WouldBlock) => break,
                Err(
                    SyscallStatus::NotFound
                    | SyscallStatus::StaleEpoch
                    | SyscallStatus::InvalidCapability,
                ) => syscall_exit(0),
                Err(_) => break,
            }
        }
        if handled_ctrl {
            continue;
        }

        // 3. Park strictly in `OpSelector::EndpointWait (0x006)` with periodic 50 ms flush.
        match syscall_endpoint_wait(wait_mask, FLUSH_INTERVAL_NS) {
            Ok(_) => {}
            Err(SyscallStatus::WouldBlock) => {
                // Periodic autonomous flush window fired.
                state.drain_and_eval(16, &mut stream, &mut eval_rt);
                if state.dirty_since_snapshot {
                    state.flush_epoch_snapshot(
                        &mut stream,
                        eval_rt.raw_events,
                        eval_rt.scratch_maps,
                        eval_rt.agg_table,
                    );
                }
            }
            Err(
                SyscallStatus::NotFound
                | SyscallStatus::StaleEpoch
                | SyscallStatus::InvalidCapability,
            ) => syscall_exit(0),
            Err(_) => {}
        }
    }
}
