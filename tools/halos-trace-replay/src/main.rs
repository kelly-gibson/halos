//! Zero-dependency decoupled offline binary `HTRACE02` stream verifier, dynamic
//! symbol resolver, and bit-for-bit `halos-rune-host::TraceProbeEngine` replay CLI
//! (`HTRACE-SPEC-v0_6_0.md §7`, `ARCH-QA-LOG QA-033 §3b`).
//!
//! Usage:
//! ```text
//! halos-trace-replay --stream <htrace02.bin|-> \
//!                    [--manifest <system.topology|bundle.img>] \
//!                    [--unit <probe.unit>]... \
//!                    [--expect-profile <production|cloud-hypervisor|qual>] \
//!                    [--expect-usdt <u32-hex>]... \
//!                    [--format <text|json>]
//! ```
//!
//! Zero external crates, `#![forbid(unsafe_code)]`, zero hardcoded PIDs, zero
//! UART line parsing.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use halos_abi::{
    BUNDLE_MAGIC, BundleView, HtraceSymbolRecord, ModuleId, SYSTEM_TOPOLOGY_MAGIC,
    SystemBootManifest, TraceRecord,
};
use halos_rune_host::{AggKind, TraceProbeEngine, TraceSink};
use halos_trace::{
    AggEntryV2, AggregationTableV2, DEFAULT_SCRATCH_MAP_CAP, Htrace02AggBatchHeader,
    Htrace02AggEntryIter, Htrace02PayloadRef, Htrace02ProbeEventIter, Htrace02SessionStart,
    Htrace02StreamVerifier, Htrace02SymbolIter, NUM_SCRATCH_MAPS, ProbeProvider, ScratchMap,
    probe_id, quantize_bucket_bounds,
};

const MAX_UNIT_BYTES: usize = 16_384;
const PROBE_EVAL_FUEL: u32 = 1_024;
const SIGNED_TRAILER_V2_SIZE: usize = 136;
const SIGNED_TRAILER_V2_MAGIC: &[u8; 8] = b"HLOSSIG2";

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum ExpectProfile {
    Production,
    CloudHypervisor,
    Qual,
}

#[derive(Clone, Debug)]
struct CliOptions {
    stream_path: PathBuf,
    manifest_path: Option<PathBuf>,
    unit_paths: Vec<PathBuf>,
    expect_profile: Option<ExpectProfile>,
    expect_usdt: Vec<u32>,
    format: OutputFormat,
}

struct NoopTraceSink;

impl TraceSink for NoopTraceSink {
    #[inline]
    fn emit_trace(&mut self, _record: &TraceRecord) {}
}

#[derive(Clone, Debug)]
struct LoadedUnit {
    path: String,
    blake3: [u8; 32],
    bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
struct DecodedSymbol {
    pid: u64,
    epoch: u64,
    domain: u64,
    name: String,
    image_blake3: [u8; 32],
}

#[derive(Clone, Debug, Default)]
struct ReplayReport {
    ok: bool,
    frames_verified: u64,
    session_epoch: Option<u64>,
    session_start: Option<Htrace02SessionStart>,
    probe_events_total: u64,
    agg_snapshot_groups: u64,
    agg_snapshot_frames: u64,
    drop_audit_frames: u64,
    symbol_frames: u64,
    unit_hot_swaps: u64,
    quantize_entries_seen: u64,
    lquantize_entries_seen: u64,
    count_entries_seen: u64,
    scalar_entries_seen: u64,
    max_ring_overwritten_missed: u64,
    total_vm_trap_drops: u64,
    offline_replay_enabled: bool,
    offline_snapshots_matched: u64,
    offline_drop_audits_matched: u64,
    offline_epochs_checked: u64,
    manifest_domains: Option<usize>,
    manifest_services: Option<usize>,
    symbols: Vec<DecodedSymbol>,
    unique_symbol_names: BTreeSet<String>,
    max_epoch_by_name: BTreeMap<String, u64>,
    usdt_events_seen: BTreeSet<u32>,
    core_ready_args: Option<(u64, u64)>,
    merkle_part0: Option<(u64, u64)>,
    merkle_part1: Option<(u64, u64)>,
    merkle_root_hex: Option<String>,
    latest_agg_entries: Vec<AggEntryV2>,
    violations: Vec<String>,
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                assert!(write!(&mut out, "\\u{:04x}", c as u32).is_ok());
            }
            c => out.push(c),
        }
    }
    out
}

fn parse_hex_u32(s: &str) -> Result<u32, String> {
    let trimmed = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u32::from_str_radix(trimmed, 16)
        .map_err(|_| format!("invalid hex u32 value '{s}' for --expect-usdt"))
}

fn parse_cli(args: &[String]) -> Result<CliOptions, String> {
    let mut stream_path: Option<PathBuf> = None;
    let mut manifest_path: Option<PathBuf> = None;
    let mut unit_paths: Vec<PathBuf> = Vec::new();
    let mut expect_profile: Option<ExpectProfile> = None;
    let mut expect_usdt: Vec<u32> = Vec::new();
    let mut format = OutputFormat::Text;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--stream" => {
                i += 1;
                let val = args.get(i).ok_or("missing path after --stream")?;
                stream_path = Some(PathBuf::from(val));
            }
            "--manifest" => {
                i += 1;
                let val = args.get(i).ok_or("missing path after --manifest")?;
                manifest_path = Some(PathBuf::from(val));
            }
            "--unit" => {
                i += 1;
                let val = args.get(i).ok_or("missing path after --unit")?;
                unit_paths.push(PathBuf::from(val));
            }
            "--expect-profile" => {
                i += 1;
                let val = args.get(i).ok_or("missing profile after --expect-profile")?;
                expect_profile = Some(match val.as_str() {
                    "production" => ExpectProfile::Production,
                    "cloud-hypervisor" => ExpectProfile::CloudHypervisor,
                    "qual" => ExpectProfile::Qual,
                    other => {
                        return Err(format!(
                            "unknown --expect-profile '{other}' (expected production|cloud-hypervisor|qual)"
                        ));
                    }
                });
            }
            "--expect-usdt" => {
                i += 1;
                let val = args.get(i).ok_or("missing hex id after --expect-usdt")?;
                expect_usdt.push(parse_hex_u32(val)?);
            }
            "--format" => {
                i += 1;
                let val = args.get(i).ok_or("missing value after --format")?;
                format = match val.as_str() {
                    "text" => OutputFormat::Text,
                    "json" => OutputFormat::Json,
                    other => return Err(format!("unknown --format '{other}' (expected text|json)")),
                };
            }
            "-h" | "--help" => {
                return Err(
                    "Usage: halos-trace-replay --stream <htrace02.bin|-> [--manifest <system.topology|bundle.img>] [--unit <probe.unit>]... [--expect-profile <production|cloud-hypervisor|qual>] [--expect-usdt <u32-hex>]... [--format <text|json>]"
                        .to_owned(),
                );
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }

    let stream_path = stream_path.ok_or("missing required --stream <htrace02.bin|-> argument")?;
    Ok(CliOptions {
        stream_path,
        manifest_path,
        unit_paths,
        expect_profile,
        expect_usdt,
        format,
    })
}

fn load_manifest_bytes(raw: &[u8]) -> Result<Box<SystemBootManifest>, String> {
    const DEF_MODULE: ModuleId = match ModuleId::new(1) {
        Some(m) => m,
        None => unreachable!(),
    };
    let topo_bytes: &[u8] = if raw.starts_with(&SYSTEM_TOPOLOGY_MAGIC) {
        raw
    } else if raw.starts_with(&BUNDLE_MAGIC) {
        let bundle_slice = if raw.len() > SIGNED_TRAILER_V2_SIZE
            && &raw[raw.len() - SIGNED_TRAILER_V2_SIZE..raw.len() - SIGNED_TRAILER_V2_SIZE + 8]
                == SIGNED_TRAILER_V2_MAGIC
        {
            &raw[..raw.len() - SIGNED_TRAILER_V2_SIZE]
        } else {
            raw
        };
        let view = BundleView::parse(bundle_slice)
            .map_err(|e| format!("failed to parse HALOS_BUNDLE v2 manifest container: {e:?}"))?;
        let (_entry, bytes) = view
            .find_system_topology()
            .ok_or("bundle does not contain a SystemTopology ('system.topology') entry")?;
        bytes
    } else {
        return Err(
            "manifest file is neither raw HTOPOMAN system.topology nor HALOS_BUNDLE v2 image"
                .to_owned(),
        );
    };

    let mut manifest = Box::new(SystemBootManifest::empty(DEF_MODULE, DEF_MODULE));
    manifest
        .decode_exact_into(topo_bytes)
        .map_err(|e| format!("failed to decode SystemBootManifest: {e:?}"))?;
    manifest
        .validate()
        .map_err(|e| format!("SystemBootManifest validation failed: {e:?}"))?;
    Ok(manifest)
}

fn load_probe_unit(path: &PathBuf) -> Result<LoadedUnit, String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("failed to read --unit '{}': {e}", path.display()))?;
    if bytes.len() > MAX_UNIT_BYTES {
        return Err(format!(
            "unit '{}' exceeds MAX_UNIT_BYTES ({} > {MAX_UNIT_BYTES})",
            path.display(),
            bytes.len()
        ));
    }
    let mut engine = TraceProbeEngine::<MAX_UNIT_BYTES>::new();
    let hdr = engine
        .load_unit(&bytes)
        .map_err(|e| format!("unit '{}' failed HRNEUNIT v2 TraceProbe verification: {e:?}", path.display()))?;
    Ok(LoadedUnit {
        path: path.display().to_string(),
        blake3: hdr.unit_blake3,
        bytes,
    })
}

fn sum_scratch_drops(maps: &[ScratchMap<DEFAULT_SCRATCH_MAP_CAP>]) -> u64 {
    maps.iter().fold(0u64, |acc, m| acc.saturating_add(m.drops()))
}

struct OfflineReplayContext<'a> {
    units_by_blake3: &'a BTreeMap<[u8; 32], LoadedUnit>,
    engine: TraceProbeEngine<MAX_UNIT_BYTES>,
    scratch: Vec<ScratchMap<DEFAULT_SCRATCH_MAP_CAP>>,
    agg: AggregationTableV2,
    active_unit_blake3: Option<[u8; 32]>,
    active_unit_loaded: bool,
    epoch_vm_trap_drops: u64,
    epoch_peak_vm_trap_drops: u64,
    pending_agg_hdr: Option<Htrace02AggBatchHeader>,
    pending_agg_entries: Vec<AggEntryV2>,
    pending_agg_keys: BTreeSet<(u16, u64, u64)>,
}

impl<'a> OfflineReplayContext<'a> {
    fn new(units_by_blake3: &'a BTreeMap<[u8; 32], LoadedUnit>) -> Self {
        let mut scratch = Vec::with_capacity(NUM_SCRATCH_MAPS);
        for _ in 0..NUM_SCRATCH_MAPS {
            scratch.push(ScratchMap::new());
        }
        Self {
            units_by_blake3,
            engine: TraceProbeEngine::new(),
            scratch,
            agg: AggregationTableV2::new(),
            active_unit_blake3: None,
            active_unit_loaded: false,
            epoch_vm_trap_drops: 0,
            epoch_peak_vm_trap_drops: 0,
            pending_agg_hdr: None,
            pending_agg_entries: Vec::new(),
            pending_agg_keys: BTreeSet::new(),
        }
    }

    fn activate_unit(&mut self, unit_blake3: [u8; 32], report: &mut ReplayReport, label: &str) {
        self.active_unit_blake3 = Some(unit_blake3);
        self.active_unit_loaded = false;
        for m in &mut self.scratch {
            m.reset();
        }
        self.agg.reset();
        self.epoch_vm_trap_drops = 0;
        self.epoch_peak_vm_trap_drops = 0;

        if self.units_by_blake3.is_empty() {
            return;
        }
        match self.units_by_blake3.get(&unit_blake3) {
            Some(loaded) => match self.engine.load_unit(&loaded.bytes) {
                Ok(_) => {
                    self.active_unit_loaded = true;
                    report.offline_epochs_checked += 1;
                }
                Err(e) => {
                    report.violations.push(format!(
                        "{label}: failed to load matched --unit '{}' ({}): {e:?}",
                        loaded.path,
                        hex_encode(&unit_blake3)
                    ));
                }
            },
            None => {
                report.violations.push(format!(
                    "{label}: stream references active_unit_blake3={} not supplied via --unit",
                    hex_encode(&unit_blake3)
                ));
            }
        }
    }

    fn finalize_pending_agg_group(&mut self, report: &mut ReplayReport) {
        let Some(hdr) = self.pending_agg_hdr.take() else {
            return;
        };
        report.agg_snapshot_groups += 1;
        report
            .latest_agg_entries
            .clone_from(&self.pending_agg_entries);

        if self.active_unit_loaded {
            let mut matched = true;
            if self.pending_agg_entries.len() != self.agg.len() {
                report.violations.push(format!(
                    "offline AggSnapshotBatch entry count mismatch: live={} vs offline={}",
                    self.pending_agg_entries.len(),
                    self.agg.len()
                ));
                matched = false;
            }
            if hdr.dropped_keys != self.agg.dropped_keys() {
                report.violations.push(format!(
                    "offline AggSnapshotBatch dropped_keys mismatch: live={} vs offline={}",
                    hdr.dropped_keys,
                    self.agg.dropped_keys()
                ));
                matched = false;
            }
            let off_scratch_drops = sum_scratch_drops(&self.scratch);
            if hdr.scratch_drops != off_scratch_drops {
                report.violations.push(format!(
                    "offline AggSnapshotBatch scratch_drops mismatch: live={} vs offline={}",
                    hdr.scratch_drops, off_scratch_drops
                ));
                matched = false;
            }

            let offline_map: BTreeMap<(u16, u64, u64), AggEntryV2> = self
                .agg
                .iter()
                .map(|e| ((e.agg_id, e.key.k0, e.key.k1), *e))
                .collect();

            for live_entry in &self.pending_agg_entries {
                match offline_map.get(&(live_entry.agg_id, live_entry.key.k0, live_entry.key.k1)) {
                    Some(off_entry) if live_entry == off_entry => {}
                    Some(off_entry) => {
                        report.violations.push(format!(
                            "bit-for-bit AggEntryV2 mismatch for agg_id={} key=({}, {}): live(kind={:?}, count={}, sum={}, min={}, max={}) != offline(kind={:?}, count={}, sum={}, min={}, max={})",
                            live_entry.agg_id,
                            live_entry.key.k0,
                            live_entry.key.k1,
                            live_entry.agg_kind,
                            live_entry.count,
                            live_entry.sum,
                            live_entry.min,
                            live_entry.max,
                            off_entry.agg_kind,
                            off_entry.count,
                            off_entry.sum,
                            off_entry.min,
                            off_entry.max,
                        ));
                        matched = false;
                    }
                    None => {
                        report.violations.push(format!(
                            "live AggEntryV2 agg_id={} key=({}, {}) absent from offline TraceProbeEngine table",
                            live_entry.agg_id, live_entry.key.k0, live_entry.key.k1
                        ));
                        matched = false;
                    }
                }
            }
            if matched {
                report.offline_snapshots_matched += 1;
            }
        }

        self.pending_agg_entries.clear();
        self.pending_agg_keys.clear();
    }
    fn handle_probe_event_batch(
        &mut self,
        raw_events: &[u8],
        sink: &mut NoopTraceSink,
        report: &mut ReplayReport,
    ) {
        self.finalize_pending_agg_group(report);
        for item in Htrace02ProbeEventIter::new(raw_events) {
            let Ok(ev) = item else {
                report
                    .violations
                    .push("malformed ProbeEvent inside verified ProbeEventBatch".to_owned());
                continue;
            };
            report.probe_events_total += 1;

            if u32::from(ev.provider) == ProbeProvider::USDT.bits()
                && ev.probe_id == probe_id::USDT_USER
            {
                let b = ev.arg0.to_le_bytes();
                let event_id = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                report.usdt_events_seen.insert(event_id);
                if event_id == 0x1000 {
                    report.core_ready_args = Some((ev.arg1, ev.arg2));
                } else if event_id == 0x6010 {
                    if ev.arg1 == 0 {
                        report.merkle_part0 = Some((ev.arg2, ev.arg3));
                    } else if ev.arg1 == 1 {
                        report.merkle_part1 = Some((ev.arg2, ev.arg3));
                    }
                }
            }

            if self.active_unit_loaded {
                let Ok(scratch_arr): Result<&mut [ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS], _> =
                    self.scratch.as_mut_slice().try_into()
                else {
                    unreachable!("scratch has NUM_SCRATCH_MAPS elements");
                };
                if self
                    .engine
                    .eval_probe(&ev, scratch_arr, &mut self.agg, PROBE_EVAL_FUEL, sink)
                    .is_err()
                {
                    self.epoch_vm_trap_drops = self.epoch_vm_trap_drops.saturating_add(1);
                }
            }
        }
    }

    fn handle_agg_snapshot_batch(
        &mut self,
        batch_hdr: Htrace02AggBatchHeader,
        entries_wire: &[u8],
        report: &mut ReplayReport,
    ) {
        report.agg_snapshot_frames += 1;
        self.pending_agg_hdr = Some(batch_hdr);
        for item in Htrace02AggEntryIter::new(entries_wire) {
            let Ok(entry) = item else {
                report
                    .violations
                    .push("malformed AggEntryV2 inside verified AggSnapshotBatch".to_owned());
                continue;
            };
            match entry.agg_kind {
                AggKind::Count => report.count_entries_seen += 1,
                AggKind::ScalarStats => report.scalar_entries_seen += 1,
                AggKind::QuantizeLog2 => report.quantize_entries_seen += 1,
                AggKind::LquantizeLinear => report.lquantize_entries_seen += 1,
            }
            let pair = (entry.agg_id, entry.key.k0, entry.key.k1);
            if !self.pending_agg_keys.insert(pair) {
                report.violations.push(format!(
                    "duplicate AggEntryV2 key across chunked AggSnapshotBatch: agg_id={} key=({}, {})",
                    entry.agg_id, entry.key.k0, entry.key.k1
                ));
            }
            self.pending_agg_entries.push(entry);
        }
    }

    fn handle_drop_audit(
        &mut self,
        audit: &halos_trace::Htrace02DropAudit,
        report: &mut ReplayReport,
    ) {
        self.finalize_pending_agg_group(report);
        report.drop_audit_frames += 1;
        report.max_ring_overwritten_missed = report
            .max_ring_overwritten_missed
            .max(audit.ring_overwritten_missed);
        self.epoch_peak_vm_trap_drops = self.epoch_peak_vm_trap_drops.max(audit.vm_trap_drops);
        if self.active_unit_loaded {
            let mut ok_audit = true;
            if audit.vm_trap_drops != self.epoch_vm_trap_drops {
                report.violations.push(format!(
                    "offline DropAudit vm_trap_drops mismatch: live={} vs offline={}",
                    audit.vm_trap_drops, self.epoch_vm_trap_drops
                ));
                ok_audit = false;
            }
            if audit.agg_dropped_keys != self.agg.dropped_keys() {
                report.violations.push(format!(
                    "offline DropAudit agg_dropped_keys mismatch: live={} vs offline={}",
                    audit.agg_dropped_keys,
                    self.agg.dropped_keys()
                ));
                ok_audit = false;
            }
            if ok_audit {
                report.offline_drop_audits_matched += 1;
            }
        }
    }

    fn handle_unit_hot_swap(
        &mut self,
        swap: &halos_trace::Htrace02UnitHotSwap,
        report: &mut ReplayReport,
    ) {
        self.finalize_pending_agg_group(report);
        report.unit_hot_swaps += 1;
        report.total_vm_trap_drops = report
            .total_vm_trap_drops
            .saturating_add(self.epoch_peak_vm_trap_drops);
        if let Some(prev) = self.active_unit_blake3
            && prev != swap.old_unit_blake3
        {
            report.violations.push(format!(
                "UnitHotSwap old_unit_blake3={} != active unit {}",
                hex_encode(&swap.old_unit_blake3),
                hex_encode(&prev)
            ));
        }
        if swap.old_unit_blake3 == swap.new_unit_blake3 {
            report
                .violations
                .push("UnitHotSwap old_unit_blake3 equals new_unit_blake3".to_owned());
        }
        self.activate_unit(swap.new_unit_blake3, report, "UnitHotSwap");
    }
}

fn build_manifest_names_by_domain(
    manifest: Option<&SystemBootManifest>,
) -> BTreeMap<u64, BTreeSet<String>> {
    let mut names: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    let Some(m) = manifest else {
        return names;
    };
    if let Some(root_dom) = m.domains().first()
        && let Some(n) = root_dom.name_str()
    {
        names.entry(root_dom.id.get()).or_default().insert(n.to_owned());
    }
    for svc in m.services() {
        if let Some(n) = svc.name_str() {
            names.entry(svc.domain.get()).or_default().insert(n.to_owned());
        }
    }
    names
}

fn finalize_replay_report(
    report: &mut ReplayReport,
    expect_profile: Option<ExpectProfile>,
    expect_usdt: &[u32],
) {
    if let (Some((w0, w1)), Some((w2, w3))) = (report.merkle_part0, report.merkle_part1) {
        let mut root = [0u8; 32];
        root[0..8].copy_from_slice(&w0.to_le_bytes());
        root[8..16].copy_from_slice(&w1.to_le_bytes());
        root[16..24].copy_from_slice(&w2.to_le_bytes());
        root[24..32].copy_from_slice(&w3.to_le_bytes());
        report.merkle_root_hex = Some(hex_encode(&root));
    }
    for &id in expect_usdt {
        if !report.usdt_events_seen.contains(&id) {
            report
                .violations
                .push(format!("missing expected USDT event_id 0x{id:04x}"));
        }
    }
    if let Some(profile) = expect_profile {
        apply_profile_checks(profile, report);
    }
    report.ok = report.violations.is_empty();
}

fn verify_and_replay_stream(
    stream_bytes: &[u8],
    manifest: Option<&SystemBootManifest>,
    units_by_blake3: &BTreeMap<[u8; 32], LoadedUnit>,
    expect_profile: Option<ExpectProfile>,
    expect_usdt: &[u32],
) -> ReplayReport {
    let mut report = ReplayReport {
        offline_replay_enabled: !units_by_blake3.is_empty(),
        manifest_domains: manifest.map(|m| m.domains().len()),
        manifest_services: manifest.map(|m| m.services().len()),
        ..Default::default()
    };

    if stream_bytes.is_empty() {
        report
            .violations
            .push("HTRACE02 binary stream is empty (0 bytes)".to_owned());
        return report;
    }

    let manifest_names_by_domain = build_manifest_names_by_domain(manifest);
    let mut verifier = Htrace02StreamVerifier::new();
    let mut ctx = OfflineReplayContext::new(units_by_blake3);
    let mut seen_symbols: BTreeSet<(u64, u64)> = BTreeSet::new();
    let mut sink = NoopTraceSink;

    let stream_res = verifier.verify_stream(stream_bytes, |header, payload| {
        report.frames_verified += 1;
        report.session_epoch = Some(header.session_epoch.get());

        match payload {
            Htrace02PayloadRef::SessionStart(start) => {
                ctx.finalize_pending_agg_group(&mut report);
                if header.frame_seq != 0 {
                    report.violations.push(format!(
                        "SessionStart arrived at non-zero frame_seq={}",
                        header.frame_seq
                    ));
                }
                report.session_start = Some(*start);
                ctx.activate_unit(start.active_unit_blake3, &mut report, "SessionStart");
            }
            Htrace02PayloadRef::ProbeEventBatch(raw_events) => {
                ctx.handle_probe_event_batch(raw_events, &mut sink, &mut report);
            }
            Htrace02PayloadRef::AggSnapshotBatch {
                header: batch_hdr,
                entries_wire,
                ..
            } => {
                ctx.handle_agg_snapshot_batch(*batch_hdr, entries_wire, &mut report);
            }
            Htrace02PayloadRef::DropAudit(audit) => {
                ctx.handle_drop_audit(audit, &mut report);
            }
            Htrace02PayloadRef::TopologySymbolBatch(raw_syms) => {
                ctx.finalize_pending_agg_group(&mut report);
                report.symbol_frames += 1;
                for item in Htrace02SymbolIter::new(raw_syms) {
                    let Ok(sym) = item else {
                        report.violations.push(
                            "malformed HtraceSymbolRecord in TopologySymbolBatch".to_owned(),
                        );
                        continue;
                    };
                    record_symbol(
                        &sym,
                        &manifest_names_by_domain,
                        &mut seen_symbols,
                        &mut report,
                    );
                }
            }
            Htrace02PayloadRef::UnitHotSwap(swap) => {
                ctx.handle_unit_hot_swap(swap, &mut report);
            }
        }
    });

    ctx.finalize_pending_agg_group(&mut report);
    report.total_vm_trap_drops = report
        .total_vm_trap_drops
        .saturating_add(ctx.epoch_peak_vm_trap_drops);

    if let Err(err) = stream_res {
        report
            .violations
            .push(format!("HTRACE02 stream verification failed: {err:?}"));
    }
    if !verifier.saw_session_start() {
        report
            .violations
            .push("missing required HTRACE02 SessionStart (0x01) frame".to_owned());
    }

    finalize_replay_report(&mut report, expect_profile, expect_usdt);
    report
}

fn record_symbol(
    sym: &HtraceSymbolRecord,
    manifest_names_by_domain: &BTreeMap<u64, BTreeSet<String>>,
    seen_symbols: &mut BTreeSet<(u64, u64)>,
    report: &mut ReplayReport,
) {
    let Some(name) = sym.name_str() else {
        report
            .violations
            .push("invalid UTF-8 name in TopologySymbolBatch".to_owned());
        return;
    };
    let pid = sym.pid.get();
    let epoch = sym.epoch.get();
    let domain = sym.domain.get();

    if !manifest_names_by_domain.is_empty() {
        let ok = manifest_names_by_domain
            .get(&domain)
            .is_some_and(|names| names.contains(name));
        if !ok {
            report.violations.push(format!(
                "symbol '{name}' (pid={pid}, domain={domain}) not declared in --manifest"
            ));
        }
    }

    if seen_symbols.insert((pid, epoch)) {
        report.symbols.push(DecodedSymbol {
            pid,
            epoch,
            domain,
            name: name.to_owned(),
            image_blake3: sym.image_blake3,
        });
    }
    report.unique_symbol_names.insert(name.to_owned());
    let entry = report
        .max_epoch_by_name
        .entry(name.to_owned())
        .or_insert(0);
    if epoch > *entry {
        *entry = epoch;
    }
}

fn apply_profile_checks(profile: ExpectProfile, report: &mut ReplayReport) {
    if let Some(start) = report.session_start {
        if start.ring_slots_per_cpu < 1024 {
            report.violations.push(format!(
                "SessionStart ring_slots_per_cpu={} < 1024",
                start.ring_slots_per_cpu
            ));
        }
        if start.online_cpus == 0 {
            report
                .violations
                .push("SessionStart online_cpus == 0".to_owned());
        }
    }

    if report.quantize_entries_seen == 0 || report.lquantize_entries_seen == 0 {
        report.violations.push(format!(
            "missing paired syscall 2-D quantize/lquantize histograms (quantize={}, lquantize={})",
            report.quantize_entries_seen, report.lquantize_entries_seen
        ));
    }

    match report.core_ready_args {
        Some((running, total)) if running > 0 && running == total => {}
        Some((running, total)) => {
            report.violations.push(format!(
                "0x1000 system-ready mismatch: running={running} != total={total}"
            ));
        }
        None => {
            report
                .violations
                .push("missing 0x1000 system-ready USDT event in ProbeEventBatch".to_owned());
        }
    }

    match profile {
        ExpectProfile::Production => {
            if report.unique_symbol_names.len() < 12 {
                report.violations.push(format!(
                    "production profile expects >= 12 resolved services/processes in TopologySymbolBatch, got {}",
                    report.unique_symbol_names.len()
                ));
            }
        }
        ExpectProfile::CloudHypervisor => {
            if report.unique_symbol_names.len() < 11 {
                report.violations.push(format!(
                    "cloud-hypervisor profile expects >= 11 resolved services/processes in TopologySymbolBatch, got {}",
                    report.unique_symbol_names.len()
                ));
            }
        }
        ExpectProfile::Qual => {
            if report.unique_symbol_names.len() < 15 {
                report.violations.push(format!(
                    "qual profile expects >= 15 resolved services/processes in TopologySymbolBatch, got {}",
                    report.unique_symbol_names.len()
                ));
            }
            if report.unit_hot_swaps < 2 {
                report.violations.push(format!(
                    "qual profile expects >= 2 UnitHotSwap frames (v1->v2->trap), got {}",
                    report.unit_hot_swaps
                ));
            }
            if report.total_vm_trap_drops == 0 {
                report.violations.push(
                    "qual profile expects DropAudit vm_trap_drops > 0 (transactional rollback proof)"
                        .to_owned(),
                );
            }
            let epoch_advanced = report
                .max_epoch_by_name
                .values()
                .filter(|&&ep| ep >= 2)
                .count();
            if epoch_advanced < 2 {
                report.violations.push(format!(
                    "qual profile expects >= 2 services with epoch >= 2 (CoreRecovery + driver/worker restarts), got {epoch_advanced}"
                ));
            }
            for &req_usdt in &[0x1000u32, 0x1002, 0x6010, 0x6040, 0x6050, 0x6060, 0x60FF] {
                if !report.usdt_events_seen.contains(&req_usdt) {
                    report.violations.push(format!(
                        "qual profile missing required USDT milestone 0x{req_usdt:04x}"
                    ));
                }
            }
            if report.merkle_root_hex.is_none() {
                report.violations.push(
                    "qual profile missing complete 32-byte Merkle root across 0x6010 part 0 & part 1"
                        .to_owned(),
                );
            }
        }
    }

    if report.offline_replay_enabled && report.offline_snapshots_matched == 0 {
        report.violations.push(
            "offline TraceProbeEngine replay enabled (--unit) but 0 AggSnapshotBatch groups were matched"
                .to_owned(),
        );
    }
}

fn render_json(report: &ReplayReport) -> String {
    let opt_u64 = |v: Option<u64>| v.map_or_else(|| "null".to_owned(), |n| n.to_string());
    let opt_str = |v: &Option<String>| match v {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_owned(),
    };

    let syms_json = report
        .symbols
        .iter()
        .map(|s| {
            format!(
                "{{\"pid\": {}, \"epoch\": {}, \"domain\": {}, \"name\": \"{}\", \"image_blake3\": \"{}\"}}",
                s.pid,
                s.epoch,
                s.domain,
                json_escape(&s.name),
                hex_encode(&s.image_blake3)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");

    let usdt_json = report
        .usdt_events_seen
        .iter()
        .map(|id| format!("\"0x{id:04x}\""))
        .collect::<Vec<_>>()
        .join(", ");

    let violations_json = report
        .violations
        .iter()
        .map(|v| format!("\"{}\"", json_escape(v)))
        .collect::<Vec<_>>()
        .join(", ");

    format!(
        "{{\n  \"ok\": {},\n  \"frames_verified\": {},\n  \"session_epoch\": {},\n  \"online_cpus\": {},\n  \"ring_slots_per_cpu\": {},\n  \"provider_mask\": {},\n  \"probe_events_total\": {},\n  \"agg_snapshot_groups\": {},\n  \"agg_snapshot_frames\": {},\n  \"drop_audit_frames\": {},\n  \"unit_hot_swaps\": {},\n  \"quantize_entries_seen\": {},\n  \"lquantize_entries_seen\": {},\n  \"max_ring_overwritten_missed\": {},\n  \"total_vm_trap_drops\": {},\n  \"offline_replay_enabled\": {},\n  \"offline_epochs_checked\": {},\n  \"offline_snapshots_matched\": {},\n  \"offline_drop_audits_matched\": {},\n  \"unique_services_resolved\": {},\n  \"merkle_root_hex\": {},\n  \"usdt_events_seen\": [{usdt_json}],\n  \"symbols\": [{syms_json}],\n  \"violations\": [{violations_json}]\n}}",
        report.ok,
        report.frames_verified,
        opt_u64(report.session_epoch),
        opt_u64(report.session_start.map(|s| u64::from(s.online_cpus))),
        opt_u64(report.session_start.map(|s| s.ring_slots_per_cpu)),
        opt_u64(report.session_start.map(|s| u64::from(s.provider_mask))),
        report.probe_events_total,
        report.agg_snapshot_groups,
        report.agg_snapshot_frames,
        report.drop_audit_frames,
        report.unit_hot_swaps,
        report.quantize_entries_seen,
        report.lquantize_entries_seen,
        report.max_ring_overwritten_missed,
        report.total_vm_trap_drops,
        report.offline_replay_enabled,
        report.offline_epochs_checked,
        report.offline_snapshots_matched,
        report.offline_drop_audits_matched,
        report.unique_symbol_names.len(),
        opt_str(&report.merkle_root_hex),
    )
}

fn append_agg_snapshot_text(
    out: &mut String,
    report: &ReplayReport,
    pid_to_name: &BTreeMap<u64, &str>,
) {
    if report.latest_agg_entries.is_empty() {
        return;
    }
    assert!(writeln!(
        out,
        "latest_agg_snapshot ({} entries, showing top 8):",
        report.latest_agg_entries.len()
    )
    .is_ok());
    for entry in report.latest_agg_entries.iter().take(8) {
        let proc_name = pid_to_name.get(&entry.key.k0).copied().unwrap_or("?");
        assert!(writeln!(
            out,
            "  agg_id={} kind={:?} key=({} [{}], 0x{:x}) count={} min={} max={} mean={}",
            entry.agg_id,
            entry.agg_kind,
            entry.key.k0,
            proc_name,
            entry.key.k1,
            entry.count,
            entry.min,
            entry.max,
            entry.mean(),
        )
        .is_ok());
        if entry.agg_kind == AggKind::QuantizeLog2 {
            let max_b = entry.buckets.iter().copied().max().unwrap_or(1).max(1);
            for (b, &cnt) in entry.buckets.iter().enumerate() {
                if cnt > 0
                    && let Some((lo, hi)) = quantize_bucket_bounds(b)
                {
                    let bars = usize::try_from(((cnt * 24) / max_b).clamp(1, 24)).unwrap_or(24);
                    assert!(writeln!(out, "    [{lo}..{hi}]: {:<6} {}", cnt, "#".repeat(bars)).is_ok());
                }
            }
        }
    }
}

fn render_text(report: &ReplayReport) -> String {
    let mut out = String::new();
    out.push_str("=== HALOS v0.6.0 Binary HTRACE02 Replay & Verification Report ===\n");
    assert!(writeln!(
        &mut out,
        "status={} frames_verified={} session_epoch={:?} probe_events={} agg_groups={} hot_swaps={} vm_trap_drops={} ring_missed_max={}",
        if report.ok { "PASS" } else { "FAIL" },
        report.frames_verified,
        report.session_epoch,
        report.probe_events_total,
        report.agg_snapshot_groups,
        report.unit_hot_swaps,
        report.total_vm_trap_drops,
        report.max_ring_overwritten_missed,
    )
    .is_ok());
    if let Some(start) = report.session_start {
        assert!(writeln!(
            &mut out,
            "session_start: cpus={} ring_slots_per_cpu={} provider_mask=0x{:02x} unit_blake3={}",
            start.online_cpus,
            start.ring_slots_per_cpu,
            start.provider_mask,
            hex_encode(&start.active_unit_blake3),
        )
        .is_ok());
    }
    if report.offline_replay_enabled {
        assert!(writeln!(
            &mut out,
            "offline_trace_probe_replay: epochs={} agg_snapshots_matched={} drop_audits_matched={}",
            report.offline_epochs_checked,
            report.offline_snapshots_matched,
            report.offline_drop_audits_matched,
        )
        .is_ok());
    }
    if let (Some(doms), Some(svcs)) = (report.manifest_domains, report.manifest_services) {
        assert!(writeln!(&mut out, "manifest: domains={doms} services={svcs}").is_ok());
    }
    if let Some(ref root) = report.merkle_root_hex {
        assert!(writeln!(&mut out, "merkle_root_32b: {root}").is_ok());
    }

    let pid_to_name: BTreeMap<u64, &str> = report
        .symbols
        .iter()
        .map(|s| (s.pid, s.name.as_str()))
        .collect();

    assert!(writeln!(
        &mut out,
        "resolved_symbols ({} unique names, {} (pid,epoch) records):",
        report.unique_symbol_names.len(),
        report.symbols.len()
    )
    .is_ok());
    for sym in &report.symbols {
        assert!(writeln!(
            &mut out,
            "  pid={:<3} epoch={:<2} domain={:<3} name={:<20} blake3={}..",
            sym.pid,
            sym.epoch,
            sym.domain,
            sym.name,
            &hex_encode(&sym.image_blake3)[..16],
        )
        .is_ok());
    }

    append_agg_snapshot_text(&mut out, report, &pid_to_name);

    if !report.violations.is_empty() {
        out.push_str("VIOLATIONS:\n");
        for v in &report.violations {
            assert!(writeln!(&mut out, "  - {v}").is_ok());
        }
    }
    out
}

fn read_stream_input(path: &PathBuf) -> Result<Vec<u8>, String> {
    if path.as_os_str() == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(buf)
    } else {
        fs::read(path).map_err(|e| format!("failed to read --stream '{}': {e}", path.display()))
    }
}

fn run() -> Result<ExitCode, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let opts = parse_cli(&args)?;

    let stream_bytes = read_stream_input(&opts.stream_path)?;
    let manifest = match &opts.manifest_path {
        Some(p) => {
            let raw = fs::read(p)
                .map_err(|e| format!("failed to read --manifest '{}': {e}", p.display()))?;
            Some(load_manifest_bytes(&raw)?)
        }
        None => None,
    };

    let mut units_by_blake3: BTreeMap<[u8; 32], LoadedUnit> = BTreeMap::new();
    for upath in &opts.unit_paths {
        let loaded = load_probe_unit(upath)?;
        units_by_blake3.insert(loaded.blake3, loaded);
    }

    let report = verify_and_replay_stream(
        &stream_bytes,
        manifest.as_deref(),
        &units_by_blake3,
        opts.expect_profile,
        &opts.expect_usdt,
    );

    match opts.format {
        OutputFormat::Json => println!("{}", render_json(&report)),
        OutputFormat::Text => print!("{}", render_text(&report)),
    }

    if report.ok {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halos_abi::{DomainId, Epoch, ProcessId, TraceScope};
    use halos_rune_vm::{Opcode, UnitBuilder, UnitKind};
    use halos_trace::{
        AggKey, HTRACE02_MAX_FRAME_LEN, Htrace02DropAudit, Htrace02UnitHotSwap, ProbeEvent,
        encode_agg_table_frame, encode_drop_audit_frame, encode_probe_event_batch_frame,
        encode_session_start_frame, encode_topology_symbol_batch_frame,
        encode_unit_hot_swap_frame,
    };

    /// Build a minimal valid `UnitKind::TraceProbe` unit that:
    /// - On `provider == SYSCALL (1)` & `probe_id == 0x0100`: stores `tsc` in `ScratchMap[0]`, returns `RecordRawEvent (1)`
    /// - On `provider == SYSCALL (1)` & `probe_id == 0x0101`: takes `tsc`, emits `quantize(0)` & `lquantize(1)`, returns `RecordRawEvent (1)`
    /// - On `provider == USDT (64)` & `arg0 == 0x81EE` & `arg1 == 0`: divides by zero (`VmError::DivisionByZero`)
    /// - Otherwise returns `RecordRawEvent (1)`
    fn build_synthetic_probe_unit(trap_on_81ee: bool) -> (Vec<u8>, [u8; 32]) {
        let mut b = UnitBuilder::<64, 128>::new_with_capacity(UnitKind::TraceProbe);
        let c0 = b.add_const(0).unwrap();
        let c1 = b.add_const(1).unwrap();
        let c_entry = b.add_const(0x0100).unwrap();
        let c_exit = b.add_const(0x0101).unwrap();
        let c_usdt = b.add_const(64).unwrap();
        let c_trap_id = b.add_const(0x81EE).unwrap();

        // Check probe_id == 0x0100
        b.emit(Opcode::LoadProbeField(3)).unwrap(); // probe_id
        b.emit(Opcode::PushConst(c_entry)).unwrap();
        b.emit(Opcode::Eq).unwrap();
        let jmp_not_entry = b.emit(Opcode::JumpIfFalse(0)).unwrap();
        // ScratchSet(0, pid, tsc)
        b.emit(Opcode::LoadProbeField(1)).unwrap(); // pid
        b.emit(Opcode::LoadProbeField(0)).unwrap(); // tsc
        b.emit(Opcode::ScratchSet(0)).unwrap();
        b.emit(Opcode::Pop).unwrap();
        b.emit(Opcode::PushConst(c1)).unwrap();
        b.emit(Opcode::Halt).unwrap();

        // Check probe_id == 0x0101
        let pc_chk_exit = b.current_pc();
        b.patch(jmp_not_entry, Opcode::JumpIfFalse(pc_chk_exit)).unwrap();
        b.emit(Opcode::LoadProbeField(3)).unwrap();
        b.emit(Opcode::PushConst(c_exit)).unwrap();
        b.emit(Opcode::Eq).unwrap();
        let jmp_not_exit = b.emit(Opcode::JumpIfFalse(0)).unwrap();
        b.emit(Opcode::LoadProbeField(1)).unwrap(); // pid
        b.emit(Opcode::ScratchGet { map_id: 0, take: true }).unwrap(); // pushes (val, ok)
        let jmp_missing_entry = b.emit(Opcode::JumpIfFalse(0)).unwrap();
        // TOS = t0; compute delta = tsc - t0
        b.emit(Opcode::StoreLocal(0)).unwrap();
        b.emit(Opcode::LoadProbeField(0)).unwrap();
        b.emit(Opcode::LoadLocal(0)).unwrap();
        b.emit(Opcode::Sub).unwrap();
        b.emit(Opcode::StoreLocal(1)).unwrap(); // delta
        // agg_quantize(0, pid, arg0, delta)
        b.emit(Opcode::LoadProbeField(1)).unwrap();
        b.emit(Opcode::LoadProbeField(7)).unwrap();
        b.emit(Opcode::LoadLocal(1)).unwrap();
        b.emit(Opcode::EmitProbeQuantize(0)).unwrap();
        // agg_lquantize(1, pid, arg0, delta, base=0, step=100, steps=10)
        b.emit(Opcode::LoadProbeField(1)).unwrap();
        b.emit(Opcode::LoadProbeField(7)).unwrap();
        b.emit(Opcode::LoadLocal(1)).unwrap();
        b.emit(Opcode::PushConst(c0)).unwrap();
        b.emit(Opcode::EmitProbeLQuantize {
            agg_id: 1,
            steps: 10,
            step: 100,
        })
        .unwrap();
        b.emit(Opcode::PushConst(c1)).unwrap();
        b.emit(Opcode::Halt).unwrap();

        let pc_missing_entry = b.current_pc();
        b.patch(jmp_missing_entry, Opcode::JumpIfFalse(pc_missing_entry))
            .unwrap();
        b.emit(Opcode::Pop).unwrap();
        b.emit(Opcode::PushConst(c0)).unwrap();
        b.emit(Opcode::Halt).unwrap();

        // Check USDT
        let pc_chk_usdt = b.current_pc();
        b.patch(jmp_not_exit, Opcode::JumpIfFalse(pc_chk_usdt)).unwrap();
        if trap_on_81ee {
            b.emit(Opcode::LoadProbeField(4)).unwrap(); // provider
            b.emit(Opcode::PushConst(c_usdt)).unwrap();
            b.emit(Opcode::Eq).unwrap();
            let jmp_not_usdt = b.emit(Opcode::JumpIfFalse(0)).unwrap();
            b.emit(Opcode::LoadProbeField(7)).unwrap(); // arg0 = event_id
            b.emit(Opcode::PushConst(c_trap_id)).unwrap();
            b.emit(Opcode::Eq).unwrap();
            let jmp_not_trap = b.emit(Opcode::JumpIfFalse(0)).unwrap();
            // Stage an agg emission that MUST roll back on div-by-zero!
            b.emit(Opcode::LoadProbeField(1)).unwrap();
            b.emit(Opcode::LoadProbeField(7)).unwrap();
            b.emit(Opcode::PushConst(c1)).unwrap();
            b.emit(Opcode::EmitProbeCount(9)).unwrap();
            b.emit(Opcode::PushConst(c1)).unwrap();
            b.emit(Opcode::LoadProbeField(8)).unwrap(); // arg1 == 0
            b.emit(Opcode::Div).unwrap();
            b.emit(Opcode::Pop).unwrap();
            let pc_after_trap = b.current_pc();
            b.patch(jmp_not_usdt, Opcode::JumpIfFalse(pc_after_trap)).unwrap();
            b.patch(jmp_not_trap, Opcode::JumpIfFalse(pc_after_trap)).unwrap();
        }
        b.emit(Opcode::LoadProbeField(1)).unwrap();
        b.emit(Opcode::LoadProbeField(7)).unwrap();
        b.emit(Opcode::PushConst(c1)).unwrap();
        b.emit(Opcode::EmitProbeCount(2)).unwrap();
        b.emit(Opcode::PushConst(c1)).unwrap();
        b.emit(Opcode::Halt).unwrap();

        let mut buf = [0u8; 4096];
        let len = b.encode(&mut buf).expect("encode synthetic probe unit");
        let bytes = buf[..len].to_vec();
        let mut eng = TraceProbeEngine::<MAX_UNIT_BYTES>::new();
        let hdr = eng.load_unit(&bytes).expect("verify synthetic probe unit");
        (bytes, hdr.unit_blake3)
    }

    fn provider_u16(p: ProbeProvider) -> u16 {
        u16::try_from(p.bits()).unwrap()
    }

    struct StreamFixture {
        epoch: Epoch,
        seq: u64,
        eng: TraceProbeEngine<MAX_UNIT_BYTES>,
        scratch: Vec<ScratchMap<DEFAULT_SCRATCH_MAP_CAP>>,
        agg: AggregationTableV2,
        frame: Vec<u8>,
        out: Vec<u8>,
    }

    impl StreamFixture {
        fn new(u1_bytes: &[u8]) -> Self {
            let mut eng = TraceProbeEngine::<MAX_UNIT_BYTES>::new();
            eng.load_unit(u1_bytes).unwrap();
            Self {
                epoch: Epoch::new(1).unwrap(),
                seq: 0,
                eng,
                scratch: (0..NUM_SCRATCH_MAPS).map(|_| ScratchMap::new()).collect(),
                agg: AggregationTableV2::new(),
                frame: vec![0u8; HTRACE02_MAX_FRAME_LEN],
                out: Vec::new(),
            }
        }

        fn push_frame(&mut self, n: usize) {
            self.out.extend_from_slice(&self.frame[..n]);
            self.seq += 1;
        }

        fn append_epoch2_trap(
            &mut self,
            u1_hash: [u8; 32],
            u2_bytes: &[u8],
            u2_hash: [u8; 32],
        ) {
            let mut sink = NoopTraceSink;
            let swap = Htrace02UnitHotSwap {
                old_unit_blake3: u1_hash,
                new_unit_blake3: u2_hash,
                swap_tsc: 1_600,
            };
            let n = encode_unit_hot_swap_frame(self.epoch, self.seq, &swap, &mut self.frame).unwrap();
            self.push_frame(n);

            self.eng.load_unit(u2_bytes).unwrap();
            for m in &mut self.scratch {
                m.reset();
            }
            self.agg.reset();

            let evs_e2 = [ProbeEvent {
                timestamp_tsc: 1_700,
                pid: 15,
                domain: 15,
                probe_id: probe_id::USDT_USER,
                provider: provider_u16(ProbeProvider::USDT),
                cpu_id: 0,
                flags: 0,
                arg0: 0x81EE,
                arg1: 0,
                arg2: 0,
                arg3: 0,
            }];
            let scratch_arr: &mut [ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS] =
                self.scratch.as_mut_slice().try_into().unwrap();
            let mut trap_drops = 0u64;
            for ev in &evs_e2 {
                if self
                    .eng
                    .eval_probe(ev, scratch_arr, &mut self.agg, PROBE_EVAL_FUEL, &mut sink)
                    .is_err()
                {
                    trap_drops += 1;
                }
            }
            assert_eq!(trap_drops, 1);
            assert_eq!(self.agg.len(), 0, "trapped probe MUST roll back all StepEffects");

            let n = encode_probe_event_batch_frame(self.epoch, self.seq, &evs_e2, &mut self.frame).unwrap();
            self.push_frame(n);
            let hdr2 = Htrace02AggBatchHeader {
                window_start_tsc: 1_600,
                window_end_tsc: 1_700,
                dropped_keys: self.agg.dropped_keys(),
                scratch_drops: sum_scratch_drops(&self.scratch),
            };
            let n = encode_agg_table_frame(self.epoch, self.seq, &hdr2, &self.agg, &mut self.frame).unwrap();
            self.push_frame(n);
            let audit2 = Htrace02DropAudit {
                ring_overwritten_missed: 0,
                agg_dropped_keys: self.agg.dropped_keys(),
                vm_trap_drops: trap_drops,
            };
            let n = encode_drop_audit_frame(self.epoch, self.seq, &audit2, &mut self.frame).unwrap();
            self.push_frame(n);
        }
    }

    fn build_epoch1_events() -> [ProbeEvent; 4] {
        [
            ProbeEvent {
                timestamp_tsc: 1_000,
                pid: 15,
                domain: 15,
                probe_id: 0x0100,
                provider: provider_u16(ProbeProvider::SYSCALL),
                cpu_id: 0,
                flags: 0,
                arg0: 1,
                arg1: 0,
                arg2: 0,
                arg3: 0,
            },
            ProbeEvent {
                timestamp_tsc: 1_350,
                pid: 15,
                domain: 15,
                probe_id: 0x0101,
                provider: provider_u16(ProbeProvider::SYSCALL),
                cpu_id: 0,
                flags: 0,
                arg0: 1,
                arg1: 0,
                arg2: 0,
                arg3: 0,
            },
            ProbeEvent {
                timestamp_tsc: 1_500,
                pid: 15,
                domain: 15,
                probe_id: probe_id::USDT_USER,
                provider: provider_u16(ProbeProvider::USDT),
                cpu_id: 0,
                flags: 0,
                arg0: 0x6010,
                arg1: 0,
                arg2: 0x0102_0304_0506_0708,
                arg3: 0x1112_1314_1516_1718,
            },
            ProbeEvent {
                timestamp_tsc: 1_550,
                pid: 15,
                domain: 15,
                probe_id: probe_id::USDT_USER,
                provider: provider_u16(ProbeProvider::USDT),
                cpu_id: 0,
                flags: 0,
                arg0: 0x6010,
                arg1: 1,
                arg2: 0x2122_2324_2526_2728,
                arg3: 0x3132_3334_3536_3738,
            },
        ]
    }

    fn build_valid_two_epoch_stream(
        u1_bytes: &[u8],
        u1_hash: [u8; 32],
        u2_bytes: &[u8],
        u2_hash: [u8; 32],
    ) -> Vec<u8> {
        let mut fx = StreamFixture::new(u1_bytes);
        let start = Htrace02SessionStart::from_scope(
            TraceScope::System,
            ProbeProvider::ALL.bits(),
            4,
            1024,
            u1_hash,
        );
        let n = encode_session_start_frame(fx.epoch, fx.seq, &start, &mut fx.frame).unwrap();
        fx.push_frame(n);

        let syms = [
            HtraceSymbolRecord::new(
                ProcessId::new(1).unwrap(),
                Epoch::new(1).unwrap(),
                DomainId::new(1).unwrap(),
                "sentinel-core",
                [0x11; 32],
            )
            .unwrap(),
            HtraceSymbolRecord::new(
                ProcessId::new(15).unwrap(),
                Epoch::new(1).unwrap(),
                DomainId::new(15).unwrap(),
                "qual-runner",
                [0x22; 32],
            )
            .unwrap(),
        ];
        let n = encode_topology_symbol_batch_frame(fx.epoch, fx.seq, &syms, &mut fx.frame).unwrap();
        fx.push_frame(n);

        let evs_e1 = build_epoch1_events();
        let mut sink = NoopTraceSink;
        let scratch_arr: &mut [ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS] =
            fx.scratch.as_mut_slice().try_into().unwrap();
        for ev in &evs_e1 {
            fx.eng
                .eval_probe(ev, scratch_arr, &mut fx.agg, PROBE_EVAL_FUEL, &mut sink)
                .unwrap();
        }
        let n = encode_probe_event_batch_frame(fx.epoch, fx.seq, &evs_e1, &mut fx.frame).unwrap();
        fx.push_frame(n);

        let hdr = Htrace02AggBatchHeader {
            window_start_tsc: 0,
            window_end_tsc: 1_550,
            dropped_keys: fx.agg.dropped_keys(),
            scratch_drops: sum_scratch_drops(&fx.scratch),
        };
        let n = encode_agg_table_frame(fx.epoch, fx.seq, &hdr, &fx.agg, &mut fx.frame).unwrap();
        fx.push_frame(n);

        let audit1 = Htrace02DropAudit {
            ring_overwritten_missed: 0,
            agg_dropped_keys: fx.agg.dropped_keys(),
            vm_trap_drops: 0,
        };
        let n = encode_drop_audit_frame(fx.epoch, fx.seq, &audit1, &mut fx.frame).unwrap();
        fx.push_frame(n);

        fx.append_epoch2_trap(u1_hash, u2_bytes, u2_hash);
        fx.out
    }

    #[test]
    fn offline_trace_probe_replay_matches_live_bit_for_bit_including_trap_rollback() {
        let (u1_bytes, u1_hash) = build_synthetic_probe_unit(false);
        let (u2_bytes, u2_hash) = build_synthetic_probe_unit(true);
        let stream = build_valid_two_epoch_stream(&u1_bytes, u1_hash, &u2_bytes, u2_hash);

        let mut units = BTreeMap::new();
        units.insert(
            u1_hash,
            LoadedUnit {
                path: "u1.unit".to_owned(),
                blake3: u1_hash,
                bytes: u1_bytes,
            },
        );
        units.insert(
            u2_hash,
            LoadedUnit {
                path: "u2.unit".to_owned(),
                blake3: u2_hash,
                bytes: u2_bytes,
            },
        );

        let rep = verify_and_replay_stream(&stream, None, &units, None, &[0x6010]);
        assert!(rep.ok, "violations: {:?}", rep.violations);
        assert_eq!(rep.frames_verified, 9);
        assert_eq!(rep.offline_epochs_checked, 2);
        assert_eq!(rep.offline_snapshots_matched, 2);
        assert_eq!(rep.offline_drop_audits_matched, 2);
        assert_eq!(rep.total_vm_trap_drops, 1);
        assert_eq!(rep.unit_hot_swaps, 1);
        assert_eq!(rep.quantize_entries_seen, 1);
        assert_eq!(rep.lquantize_entries_seen, 1);
        assert_eq!(
            rep.merkle_root_hex.as_deref(),
            Some("0807060504030201181716151413121128272625242322213837363534333231")
        );
    }

    #[test]
    fn rejects_bitflip_and_offline_histogram_mismatch_fail_closed() {
        let (u1_bytes, u1_hash) = build_synthetic_probe_unit(false);
        let (u2_bytes, u2_hash) = build_synthetic_probe_unit(true);
        let stream = build_valid_two_epoch_stream(&u1_bytes, u1_hash, &u2_bytes, u2_hash);

        let mut units = BTreeMap::new();
        units.insert(
            u1_hash,
            LoadedUnit {
                path: "u1.unit".to_owned(),
                blake3: u1_hash,
                bytes: u1_bytes.clone(),
            },
        );
        units.insert(
            u2_hash,
            LoadedUnit {
                path: "u2.unit".to_owned(),
                blake3: u2_hash,
                bytes: u2_bytes,
            },
        );

        // 1. Single bit flip anywhere in stream -> BLAKE3 IntegrityMismatch
        let mut flipped = stream.clone();
        flipped[70] ^= 0x01;
        let rep = verify_and_replay_stream(&flipped, None, &units, None, &[]);
        assert!(!rep.ok);
        assert!(
            rep.violations
                .iter()
                .any(|v| v.contains("IntegrityMismatch")),
            "expected IntegrityMismatch, got {:?}",
            rep.violations
        );

        // 2. Valid BLAKE3 stream with forged AggSnapshotBatch (does NOT match ProbeEventBatch)
        //    MUST be caught by offline TraceProbeEngine parity check!
        let mut forged = Vec::new();
        let mut frame = vec![0u8; HTRACE02_MAX_FRAME_LEN];
        let epoch = Epoch::new(1).unwrap();
        let start = Htrace02SessionStart::from_scope(
            TraceScope::System,
            ProbeProvider::ALL.bits(),
            4,
            1024,
            u1_hash,
        );
        let n = encode_session_start_frame(epoch, 0, &start, &mut frame).unwrap();
        forged.extend_from_slice(&frame[..n]);

        let mut fake_agg = AggregationTableV2::new();
        fake_agg.record_quantize(0, AggKey { k0: 15, k1: 1 }, 999);
        let hdr = Htrace02AggBatchHeader {
            window_start_tsc: 0,
            window_end_tsc: 100,
            dropped_keys: 0,
            scratch_drops: 0,
        };
        let n = encode_agg_table_frame(epoch, 1, &hdr, &fake_agg, &mut frame).unwrap();
        forged.extend_from_slice(&frame[..n]);

        let rep2 = verify_and_replay_stream(&forged, None, &units, None, &[]);
        assert!(!rep2.ok);
        assert!(
            rep2.violations
                .iter()
                .any(|v| v.contains("entry count mismatch")),
            "expected offline mismatch violation, got {:?}",
            rep2.violations
        );
    }
}
