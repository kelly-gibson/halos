//! Zero-dependency offline deterministic trace-replay & invariant audit CLI
//! for HALOS v0.6.0 serial telemetry logs and binary HTrace streams.
//!
//! Usage:
//! ```text
//! halos-trace-replay [--log <path> | --binary <path> [--binary-kind <auto|events|summary|full>]] \
//!                    [--expect-milestone <QUAL>] \
//!                    [--expect-merkle <64-hex>] [--expect-signed] \
//!                    [--format <json|text>]
//! ```
//!
//! - **Serial log mode (`--log <path>` or stdin):** Parses `[R3-TRACE]`, `[INIT]`,
//!   `[SHUTDOWN]`, `Security OK`, `SMP OK`, and `BootModuleRegistry OK` (`HLOSSIG2`)
//!   lines, decodes HTrace events (`0x8100..=0x8105`) with dynamic topology-resolved
//!   PID authentication, validates strictly monotonic per-PID epochs, zero leaked
//!   physical frames, `QUAL` completion & `CoreRecovery` invariants, HTrace invariants
//!   (no duplicates, no bucket overflow, exact `bucket_sum == count`, `min <= max`,
//!   valid provider mask & hot-swap), and optional 32-byte BLAKE3 Merkle root.
//! - **Binary replay mode (`--binary <path>`):** Decodes canonical little-endian
//!   `halos_trace` wire streams (`ProbeEvent` 64 B, `AggEntry` summary 40 B,
//!   `AggEntry` full 552 B, or `HTRACE01`-framed mixed records), aggregates raw
//!   probe events into DTrace-style `quantize` histograms, and renders JSON/ASCII.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use halos_trace::{
    AGG_ENTRY_WIRE_SIZE, AGG_SUMMARY_WIRE_SIZE, AggEntry, AggregationTable,
    PROBE_EVENT_WIRE_SIZE, ProbeEvent, ProbeProvider, QUANTIZE_BUCKETS, probe_id,
    quantize_bucket_bounds,
};

const CORE_PID: u64 = 1;

const HTRACE_EVENT_INIT: u64 = 0x8100;
const HTRACE_EVENT_SUMMARY: u64 = 0x8101;
const HTRACE_EVENT_QUANTIZE: u64 = 0x8102;
const HTRACE_EVENT_HOTSWAP: u64 = 0x8103;
const HTRACE_EVENT_SCOPE_PROOF: u64 = 0x8104;
const HTRACE_EVENT_REVOCATION: u64 = 0x8105;

const TRACE_CORE_SYSTEM_READY: u64 = 0x1000;
const TRACE_QUAL_OTP_AND_CORE_RECOVERY_OK: u64 = 0x6040;
const TRACE_QUAL_ACTORS_REHYDRATION_OK: u64 = 0x6050;
const TRACE_M5_VIRTIO_SUITE_OK: u64 = 0x6060;
const TRACE_QUAL_ALL_PASSED: u64 = 0x60FF;

const MAX_PROVIDER_MASK: u64 = ProbeProvider::ALL.bits() as u64;

/// Optional 8-byte magic header for self-describing heterogeneous binary streams.
/// Framed payload format: `b"HTRACE01"` followed by `[tag: u8, record_bytes...]`:
/// - `tag == 1`: 64-byte `ProbeEvent`
/// - `tag == 2`: 40-byte `AggEntry` summary
/// - `tag == 3`: 552-byte `AggEntry` full
const BINARY_FRAME_MAGIC: &[u8; 8] = b"HTRACE01";
const BINARY_TAG_PROBE_EVENT: u8 = 1;
const BINARY_TAG_AGG_SUMMARY: u8 = 2;
const BINARY_TAG_AGG_FULL: u8 = 3;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum OutputFormat {
    Json,
    Text,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum BinaryKind {
    Auto,
    Events,
    Summary,
    Full,
}

#[derive(Clone, Debug)]
struct CliOptions {
    log_path: Option<PathBuf>,
    binary_path: Option<PathBuf>,
    binary_kind: BinaryKind,
    expect_milestone: Option<String>,
    expect_merkle: Option<String>,
    expect_signed: bool,
    format: OutputFormat,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct HTraceSummary {
    script: String,
    key: u64,
    probe: String,
    count: u64,
    min: u64,
    max: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct HTraceHistogram {
    probe: String,
    buckets: BTreeMap<usize, u64>,
}

#[derive(Clone, Debug, Default)]
struct HTraceAudit {
    seen: bool,
    init_seen: bool,
    hotswap_seen: bool,
    scope_proof_seen: bool,
    revocation_seen: bool,
    initial_mask: Option<u64>,
    active_mask: Option<u64>,
    online_cpus: Option<u64>,
    ring_cap: Option<u64>,
    summaries: Vec<HTraceSummary>,
    histograms: BTreeMap<(String, u64), HTraceHistogram>,
    hotswap_from: Option<String>,
    hotswap_to: Option<String>,
    hotswap_unit_len: Option<u64>,
    hotswap_ok: Option<bool>,
    scope_pid: Option<u64>,
    own_events: Option<u64>,
    foreign_leaks: Option<u64>,
    config_denied: Option<bool>,
    revoked_pid: Option<u64>,
    revoked_drain_status: Option<u64>,
    revoked_config_status: Option<u64>,
    final_mask: Option<u64>,
    dynamic_trace_svc_pid: Option<u64>,
    dynamic_orchestrator_pid: Option<u64>,
}

impl HTraceAudit {
    fn render_json(&self) -> String {
        if !self.seen {
            return "null".to_owned();
        }
        let opt_u64 = |v: Option<u64>| v.map_or_else(|| "null".to_owned(), |n| n.to_string());
        let opt_bool = |v: Option<bool>| v.map_or_else(|| "null".to_owned(), |b| b.to_string());

        let summaries_json = self
            .summaries
            .iter()
            .map(|s| {
                format!(
                    "{{\"script\": \"{}\", \"key\": {}, \"probe\": \"{}\", \"count\": {}, \"min\": {}, \"max\": {}}}",
                    json_escape(&s.script),
                    s.key,
                    json_escape(&s.probe),
                    s.count,
                    s.min,
                    s.max
                )
            })
            .collect::<Vec<_>>()
            .join(", ");

        let hists_json = self
            .histograms
            .iter()
            .map(|((script, key), hist)| {
                let buckets_json = hist
                    .buckets
                    .iter()
                    .map(|(b, c)| format!("\"{b}\": {c}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "{{\"script\": \"{}\", \"key\": {}, \"probe\": \"{}\", \"buckets\": {{{buckets_json}}}}}",
                    json_escape(script),
                    key,
                    json_escape(&hist.probe)
                )
            })
            .collect::<Vec<_>>()
            .join(", ");

        format!(
            "{{\n    \"initial_mask\": {},\n    \"active_mask\": {},\n    \"online_cpus\": {},\n    \"ring_cap\": {},\n    \"hotswap_unit_len\": {},\n    \"hotswap_ok\": {},\n    \"scope_pid\": {},\n    \"own_events\": {},\n    \"foreign_leaks\": {},\n    \"config_denied\": {},\n    \"revoked_drain_status\": {},\n    \"revoked_config_status\": {},\n    \"final_mask\": {},\n    \"summaries\": [{summaries_json}],\n    \"histograms\": [{hists_json}]\n  }}",
            opt_u64(self.initial_mask),
            opt_u64(self.active_mask),
            opt_u64(self.online_cpus),
            opt_u64(self.ring_cap),
            opt_u64(self.hotswap_unit_len),
            opt_bool(self.hotswap_ok),
            opt_u64(self.scope_pid),
            opt_u64(self.own_events),
            opt_u64(self.foreign_leaks),
            opt_bool(self.config_denied),
            opt_u64(self.revoked_drain_status),
            opt_u64(self.revoked_config_status),
            opt_u64(self.final_mask),
        )
    }

    fn render_text(&self) -> String {
        if !self.seen {
            return String::new();
        }
        let v1_summaries = self.summaries.iter().filter(|s| s.script == "v1").count();
        let v2_summaries = self.summaries.iter().filter(|s| s.script == "v2").count();
        let mut out = format!(
            "\nhtrace: v1_summaries={v1_summaries} v2_summaries={v2_summaries} hotswap_ok={} own_events={} foreign_leaks={} config_denied={} revoked_drain_status={} revoked_config_status={} final_mask={}",
            self.hotswap_ok
                .map_or_else(|| "unknown".to_owned(), |b| b.to_string()),
            self.own_events
                .map_or_else(|| "unknown".to_owned(), |v| v.to_string()),
            self.foreign_leaks
                .map_or_else(|| "unknown".to_owned(), |v| v.to_string()),
            self.config_denied
                .map_or_else(|| "unknown".to_owned(), |b| b.to_string()),
            self.revoked_drain_status
                .map_or_else(|| "unknown".to_owned(), |v| v.to_string()),
            self.revoked_config_status
                .map_or_else(|| "unknown".to_owned(), |v| v.to_string()),
            self.final_mask
                .map_or_else(|| "unknown".to_owned(), |v| format!("{v:#x}")),
        );

        for ((script, key), hist) in &self.histograms {
            if hist.buckets.values().all(|&c| c == 0) {
                continue;
            }
            let summary_meta = self
                .summaries
                .iter()
                .find(|s| s.script == *script && s.key == *key);
            if let Some(s) = summary_meta {
                out.push_str(&format!(
                    "\nquantize [{script}] {} (key={:#x}, count={}, min={}, max={}):",
                    hist.probe, key, s.count, s.min, s.max
                ));
            } else {
                out.push_str(&format!(
                    "\nquantize [{script}] {} (key={:#x}):",
                    hist.probe, key
                ));
            }
            out.push_str("\n           value  ------------- Distribution ------------- count");
            let max_cnt = hist.buckets.values().copied().max().unwrap_or(1).max(1);
            for (&bucket_idx, &cnt) in &hist.buckets {
                if cnt == 0 {
                    continue;
                }
                let val_lo = quantize_bucket_bounds(bucket_idx).map_or(1u64 << 62, |(lo, _)| lo);
                let bar_len = (((cnt as u128) * 40) / (max_cnt as u128)).clamp(1, 40) as usize;
                let bar = "@".repeat(bar_len);
                let pad = " ".repeat(40 - bar_len);
                out.push_str(&format!("\n{val_lo:>16} |{bar}{pad} {cnt}"));
            }
        }
        out
    }
}

#[derive(Clone, Debug)]
struct AuditReport {
    events: usize,
    pids: Vec<u64>,
    faults: u64,
    core_recoveries: u64,
    leaked_frames: Option<u64>,
    milestone: Option<String>,
    milestone_gates: Option<u64>,
    merkle_root: Option<String>,
    security_line: Option<String>,
    smp_online: Option<(u64, u64)>,
    signed_boot: bool,
    htrace: HTraceAudit,
    violations: Vec<String>,
}

impl AuditReport {
    fn passed(&self) -> bool {
        self.violations.is_empty()
    }

    fn render_json(&self) -> String {
        let status = if self.passed() { "PASS" } else { "FAIL" };
        let pids_str = self
            .pids
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let leaked_str = self
            .leaked_frames
            .map_or_else(|| "null".to_owned(), |v| v.to_string());
        let milestone_str = self
            .milestone
            .as_ref()
            .map_or_else(|| "null".to_owned(), |m| format!("\"{}\"", json_escape(m)));
        let milestone_gates_str = self
            .milestone_gates
            .map_or_else(|| "null".to_owned(), |v| v.to_string());
        let merkle_str = self
            .merkle_root
            .as_ref()
            .map_or_else(|| "null".to_owned(), |m| format!("\"{}\"", json_escape(m)));
        let smp_str = self
            .smp_online
            .map_or_else(|| "null".to_owned(), |(on, tot)| format!("\"{on}/{tot}\""));
        let security_str = self
            .security_line
            .as_ref()
            .map_or_else(|| "null".to_owned(), |s| format!("\"{}\"", json_escape(s)));
        let htrace_str = self.htrace.render_json();
        let violations_str = self
            .violations
            .iter()
            .map(|v| format!("\"{}\"", json_escape(v)))
            .collect::<Vec<_>>()
            .join(", ");

        format!(
            "{{\n  \"status\": \"{status}\",\n  \"events\": {},\n  \"pids\": [{pids_str}],\n  \"faults\": {},\n  \"core_recoveries\": {},\n  \"leaked_frames\": {leaked_str},\n  \"milestone\": {milestone_str},\n  \"milestone_gates\": {milestone_gates_str},\n  \"merkle_root\": {merkle_str},\n  \"smp\": {smp_str},\n  \"security\": {security_str},\n  \"signed_boot\": {},\n  \"htrace\": {htrace_str},\n  \"violations\": [{violations_str}]\n}}",
            self.events, self.faults, self.core_recoveries, self.signed_boot,
        )
    }

    fn render_text(&self) -> String {
        let status = if self.passed() { "PASS" } else { "FAIL" };
        let mut out = format!(
            "status={status} events={} pids={} faults={} core_recoveries={} leaked_frames={} signed_boot={}",
            self.events,
            self.pids.len(),
            self.faults,
            self.core_recoveries,
            self.leaked_frames
                .map_or_else(|| "unknown".to_owned(), |v| v.to_string()),
            self.signed_boot,
        );
        if let Some(m) = &self.milestone {
            out.push_str(&format!(" milestone={m}"));
        }
        if let Some(r) = &self.merkle_root {
            out.push_str(&format!(" merkle_root={r}"));
        }
        out.push_str(&self.htrace.render_text());
        if !self.violations.is_empty() {
            out.push_str("\nviolations:");
            for v in &self.violations {
                out.push_str(&format!("\n  - {v}"));
            }
        }
        out
    }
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
            c => out.push(c),
        }
    }
    out
}

fn usage() -> &'static str {
    "Usage: halos-trace-replay [--log <path> | --binary <path> [--binary-kind <auto|events|summary|full>]] \
     [--expect-milestone <QUAL>] [--expect-merkle <64-hex>] [--expect-signed] \
     [--format <json|text>]"
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliOptions, String> {
    let mut iter = args.into_iter();
    let _prog = iter.next();

    let mut log_path = None;
    let mut binary_path = None;
    let mut binary_kind = BinaryKind::Auto;
    let mut expect_milestone = None;
    let mut expect_merkle = None;
    let mut expect_signed = false;
    let mut format = OutputFormat::Json;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--log" | "-l" => {
                let p = iter
                    .next()
                    .ok_or_else(|| format!("missing path after {arg}\n{}", usage()))?;
                if p != "-" {
                    log_path = Some(PathBuf::from(p));
                }
            }
            "--binary" | "-b" => {
                let p = iter
                    .next()
                    .ok_or_else(|| format!("missing path after {arg}\n{}", usage()))?;
                binary_path = Some(PathBuf::from(p));
            }
            "--binary-kind" => {
                let k = iter
                    .next()
                    .ok_or_else(|| format!("missing kind after {arg}\n{}", usage()))?;
                binary_kind = match k.as_str() {
                    "auto" => BinaryKind::Auto,
                    "events" => BinaryKind::Events,
                    "summary" => BinaryKind::Summary,
                    "full" => BinaryKind::Full,
                    _ => {
                        return Err(format!(
                            "invalid --binary-kind '{k}' (expected auto, events, summary, or full)"
                        ));
                    }
                };
            }
            "--expect-milestone" => {
                let m = iter
                    .next()
                    .ok_or_else(|| format!("missing milestone after {arg}\n{}", usage()))?;
                if m != "QUAL" {
                    return Err(format!(
                        "unsupported --expect-milestone '{m}' (expected QUAL)"
                    ));
                }
                expect_milestone = Some(m);
            }
            "--expect-merkle" => {
                let hex = iter
                    .next()
                    .ok_or_else(|| format!("missing 64-char hex after {arg}\n{}", usage()))?;
                let lower = hex.trim().to_ascii_lowercase();
                if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "invalid --expect-merkle '{hex}' (expected 64 hex characters)"
                    ));
                }
                expect_merkle = Some(lower);
            }
            "--expect-signed" => {
                expect_signed = true;
            }
            "--format" => {
                let f = iter
                    .next()
                    .ok_or_else(|| format!("missing value after --format\n{}", usage()))?;
                format = match f.as_str() {
                    "json" => OutputFormat::Json,
                    "text" => OutputFormat::Text,
                    _ => return Err(format!("invalid --format '{f}' (expected json or text)")),
                };
            }
            "--help" | "-h" => return Err(usage().to_owned()),
            other => return Err(format!("unknown argument '{other}'\n{}", usage())),
        }
    }

    if log_path.is_some() && binary_path.is_some() {
        return Err(format!(
            "--log and --binary are mutually exclusive\n{}",
            usage()
        ));
    }

    Ok(CliOptions {
        log_path,
        binary_path,
        binary_kind,
        expect_milestone,
        expect_merkle,
        expect_signed,
        format,
    })
}

fn parse_u64_auto(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn extract_kv_u64(text: &str, key: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    let mut search_start = 0usize;
    while let Some(rel) = text[search_start..].find(key) {
        let idx = search_start + rel;
        let boundary_ok = idx == 0 || matches!(bytes[idx - 1], b' ' | b'(' | b',');
        if boundary_ok {
            let rest = &text[idx + key.len()..];
            let end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != 'x' && c != 'X')
                .unwrap_or(rest.len());
            return parse_u64_auto(&rest[..end]);
        }
        search_start = idx + 1;
    }
    None
}

fn parse_args_array(line: &str) -> Option<[u64; 4]> {
    let start = line.find("args=[")? + "args=[".len();
    let rest = &line[start..];
    let end = rest.find(']')?;
    let inner = &rest[..end];
    let mut vals = [0u64; 4];
    let mut count = 0usize;
    for part in inner.split(',') {
        if count >= 4 {
            return None;
        }
        vals[count] = parse_u64_auto(part.trim())?;
        count += 1;
    }
    if count == 4 { Some(vals) } else { None }
}

fn merkle_hex_from_words(words: [u64; 4]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for w in words {
        for b in w.to_le_bytes() {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Decode HTrace telemetry events (`0x8100..=0x8105`) directly from
/// Ring-0-emitted `[R3-TRACE]` records, enforcing dynamic topology-resolved
/// sender-PID authentication, singleton uniqueness, checked bucket accumulation,
/// and structural bounds.
fn decode_htrace_r3_event(
    line_no: usize,
    pid: u64,
    event_id: u64,
    args: [u64; 4],
    htrace: &mut HTraceAudit,
    violations: &mut Vec<String>,
) {
    let check_orchestrator = |pid: u64, htrace: &mut HTraceAudit, violations: &mut Vec<String>, ev_name: &str| -> bool {
        if htrace.dynamic_trace_svc_pid == Some(pid) {
            violations.push(format!(
                "line {line_no}: forged HTrace {ev_name} from trace-svc pid={pid} (expected orchestrator)"
            ));
            return false;
        }
        match htrace.dynamic_orchestrator_pid {
            None => {
                htrace.dynamic_orchestrator_pid = Some(pid);
                true
            }
            Some(expected) if expected == pid => true,
            Some(expected) => {
                violations.push(format!(
                    "line {line_no}: forged HTrace {ev_name} from unauthorized pid={pid} (expected orchestrator pid={expected})"
                ));
                false
            }
        }
    };
    let check_trace_svc = |pid: u64, htrace: &mut HTraceAudit, violations: &mut Vec<String>, ev_name: &str| -> bool {
        if pid == CORE_PID || htrace.dynamic_orchestrator_pid == Some(pid) {
            violations.push(format!(
                "line {line_no}: forged HTrace {ev_name} from non-trace-svc pid={pid}"
            ));
            return false;
        }
        match htrace.dynamic_trace_svc_pid {
            None => {
                htrace.dynamic_trace_svc_pid = Some(pid);
                true
            }
            Some(expected) if expected == pid => true,
            Some(expected) => {
                violations.push(format!(
                    "line {line_no}: forged HTrace {ev_name} from unauthorized pid={pid} (expected trace-svc pid={expected})"
                ));
                false
            }
        }
    };

    match event_id {
        HTRACE_EVENT_INIT => {
            if !check_orchestrator(pid, htrace, violations, "init event (0x8100)") {
                return;
            }
            if htrace.init_seen {
                violations.push(format!(
                    "line {line_no}: duplicate HTrace init singleton (0x8100)"
                ));
                return;
            }
            htrace.seen = true;
            htrace.init_seen = true;
            let [initial_mask, active_mask, online_cpus, ring_cap] = args;
            htrace.initial_mask = Some(initial_mask);
            htrace.active_mask = Some(active_mask);
            htrace.online_cpus = Some(online_cpus);
            htrace.ring_cap = Some(ring_cap);
            if initial_mask > MAX_PROVIDER_MASK {
                violations.push(format!(
                    "line {line_no}: invalid HTrace initial_mask={initial_mask:#x} (> {MAX_PROVIDER_MASK:#x})"
                ));
            }
            if active_mask > MAX_PROVIDER_MASK {
                violations.push(format!(
                    "line {line_no}: invalid HTrace active_mask={active_mask:#x} (> {MAX_PROVIDER_MASK:#x})"
                ));
            }
            if online_cpus == 0 {
                violations.push(format!(
                    "line {line_no}: invalid HTrace online_cpus=0 (must be > 0)"
                ));
            }
            if ring_cap == 0 {
                violations.push(format!(
                    "line {line_no}: invalid HTrace ring_cap=0 (must be > 0)"
                ));
            }
        }
        HTRACE_EVENT_SUMMARY => {
            if !check_trace_svc(pid, htrace, violations, "summary event (0x8101)") {
                return;
            }
            htrace.seen = true;
            let ver = args[0] >> 32;
            let key = args[0] & 0xFFFF_FFFF;
            let count = args[1];
            let min = args[2];
            let max = args[3];
            if ver == 0 {
                violations.push(format!(
                    "line {line_no}: invalid HTrace summary script version v0"
                ));
                return;
            }
            let script = format!("v{ver}");
            let probe = probe_id::name(key as u16).to_owned();
            if htrace
                .summaries
                .iter()
                .any(|s| s.script == script && s.key == key)
            {
                violations.push(format!(
                    "line {line_no}: duplicate HTrace summary record for script={script} key={key:#x}"
                ));
                return;
            }
            if count > 0 && min > max {
                violations.push(format!(
                    "line {line_no}: invalid HTrace summary min ({min}) > max ({max}) for script={script} key={key:#x}"
                ));
            } else if count == 0 && (min != 0 || max != 0) {
                violations.push(format!(
                    "line {line_no}: invalid HTrace zero-count summary with non-zero min/max ({min}, {max})"
                ));
            }
            htrace.summaries.push(HTraceSummary {
                script,
                key,
                probe,
                count,
                min,
                max,
            });
        }
        HTRACE_EVENT_QUANTIZE => {
            if !check_trace_svc(pid, htrace, violations, "quantize event (0x8102)") {
                return;
            }
            htrace.seen = true;
            let ver = args[0] >> 32;
            let key = args[0] & 0xFFFF_FFFF;
            let bucket = args[1];
            let bucket_count = args[2];
            if ver == 0 || bucket >= QUANTIZE_BUCKETS as u64 {
                violations.push(format!(
                    "line {line_no}: malformed HTrace quantize record (ver={ver}, bucket={bucket})"
                ));
                return;
            }
            let script = format!("v{ver}");
            let probe = probe_id::name(key as u16).to_owned();
            let entry = htrace
                .histograms
                .entry((script.clone(), key))
                .or_insert_with(|| HTraceHistogram {
                    probe,
                    buckets: BTreeMap::new(),
                });
            let slot = entry.buckets.entry(bucket as usize).or_insert(0);
            match slot.checked_add(bucket_count) {
                Some(sum) => *slot = sum,
                None => violations.push(format!(
                    "line {line_no}: HTrace quantize bucket count overflow for script={script} key={key:#x} bucket={bucket}"
                )),
            }
        }
        HTRACE_EVENT_HOTSWAP => {
            if !check_trace_svc(pid, htrace, violations, "hotswap event (0x8103)") {
                return;
            }
            if htrace.hotswap_seen {
                violations.push(format!(
                    "line {line_no}: duplicate HTrace hotswap singleton (0x8103)"
                ));
                return;
            }
            htrace.seen = true;
            htrace.hotswap_seen = true;
            let [from_ver, to_ver, unit_len, ok_flag] = args;
            htrace.hotswap_from = Some(format!("v{from_ver}"));
            htrace.hotswap_to = Some(format!("v{to_ver}"));
            htrace.hotswap_unit_len = Some(unit_len);
            htrace.hotswap_ok = Some(ok_flag != 0);
            if from_ver != 1 || to_ver != 2 || unit_len == 0 {
                violations.push(format!(
                    "line {line_no}: invalid HTrace hotswap record (from=v{from_ver}, to=v{to_ver}, unit_len={unit_len}; expected from=v1, to=v2, unit_len>0)"
                ));
            }
        }
        HTRACE_EVENT_SCOPE_PROOF => {
            if !check_orchestrator(pid, htrace, violations, "scope_proof event (0x8104)") {
                return;
            }
            if htrace.scope_proof_seen {
                violations.push(format!(
                    "line {line_no}: duplicate HTrace scope_proof singleton (0x8104)"
                ));
                return;
            }
            htrace.seen = true;
            htrace.scope_proof_seen = true;
            let [scope_pid, own, leaks, denied_flag] = args;
            htrace.scope_pid = Some(scope_pid);
            htrace.own_events = Some(own);
            htrace.foreign_leaks = Some(leaks);
            htrace.config_denied = Some(denied_flag != 0);
            if leaks != 0 {
                violations.push(format!(
                    "line {line_no}: HTrace process-scope leak detected (pid={scope_pid}, foreign_leaks={leaks})"
                ));
            }
        }
        HTRACE_EVENT_REVOCATION => {
            if !check_orchestrator(pid, htrace, violations, "revocation event (0x8105)") {
                return;
            }
            if htrace.revocation_seen {
                violations.push(format!(
                    "line {line_no}: duplicate HTrace revocation singleton (0x8105)"
                ));
                return;
            }
            htrace.seen = true;
            htrace.revocation_seen = true;
            let [revoked_pid, drain_st, cfg_st, final_mask] = args;
            htrace.revoked_pid = Some(revoked_pid);
            htrace.revoked_drain_status = Some(drain_st);
            htrace.revoked_config_status = Some(cfg_st);
            htrace.final_mask = Some(final_mask);
            if final_mask > MAX_PROVIDER_MASK {
                violations.push(format!(
                    "line {line_no}: invalid HTrace final_mask={final_mask:#x} (> {MAX_PROVIDER_MASK:#x})"
                ));
            }
        }
        _ => {}
    }
}

/// Validate cross-record summary/histogram structural consistency whenever any
/// HTrace telemetry was observed.
fn validate_htrace_histogram_consistency(htrace: &HTraceAudit, violations: &mut Vec<String>) {
    let mut summary_keys = BTreeSet::new();
    for s in &htrace.summaries {
        summary_keys.insert((s.script.clone(), s.key));
        if s.count > 0 && s.min > s.max {
            violations.push(format!(
                "HTrace summary invariant violated: script={} key={:#x} min={} > max={}",
                s.script, s.key, s.min, s.max
            ));
        }
        if let Some(hist) = htrace.histograms.get(&(s.script.clone(), s.key)) {
            let mut sum = 0u64;
            let mut overflowed = false;
            for &cnt in hist.buckets.values() {
                match sum.checked_add(cnt) {
                    Some(next) => sum = next,
                    None => {
                        overflowed = true;
                        break;
                    }
                }
            }
            if overflowed {
                violations.push(format!(
                    "HTrace histogram bucket sum overflow for script={} key={:#x}",
                    s.script, s.key
                ));
            } else if sum != s.count {
                violations.push(format!(
                    "HTrace bucket sum mismatch for script={} key={:#x}: bucket_sum={sum} != summary.count={}",
                    s.script, s.key, s.count
                ));
            }
        } else if s.count > 0 {
            violations.push(format!(
                "HTrace summary script={} key={:#x} has count={} but zero quantize buckets",
                s.script, s.key, s.count
            ));
        }
    }

    for (script, key) in htrace.histograms.keys() {
        if !summary_keys.contains(&(script.clone(), *key)) {
            violations.push(format!(
                "HTrace orphan quantize histogram for script={script} key={key:#x} without matching summary"
            ));
        }
    }
}

fn validate_m7_htrace_invariants(htrace: &HTraceAudit, violations: &mut Vec<String>) {
    if !htrace.seen {
        violations
            .push("M7 requires HTrace [R3-TRACE] telemetry records (0x8100..=0x8105), but none were observed".to_owned());
        return;
    }
    if htrace.initial_mask != Some(0) {
        violations.push(format!(
            "M7 Gate 1 requires initial_mask=0, observed {:?}",
            htrace.initial_mask
        ));
    }
    match htrace.active_mask {
        Some(m) if m > 0 && m <= MAX_PROVIDER_MASK => {}
        other => {
            violations.push(format!(
                "M7 Gate 1 requires active_mask in 1..={MAX_PROVIDER_MASK:#x}, observed {other:?}"
            ));
        }
    }
    if htrace.online_cpus.unwrap_or(0) == 0 {
        violations.push(format!(
            "M7 Gate 1 requires online_cpus > 0, observed {:?}",
            htrace.online_cpus
        ));
    }
    if htrace.ring_cap.unwrap_or(0) == 0 {
        violations.push(format!(
            "M7 Gate 1 requires ring_cap > 0, observed {:?}",
            htrace.ring_cap
        ));
    }
    let has_v1_summary = htrace
        .summaries
        .iter()
        .any(|s| s.script == "v1" && s.count > 0);
    if !has_v1_summary {
        violations.push("M7 Gate 2 missing non-empty HTrace v1 summary".to_owned());
    }
    let has_v2_summary = htrace
        .summaries
        .iter()
        .any(|s| s.script == "v2" && s.count > 0);
    if !has_v2_summary {
        violations.push("M7 Gate 3 missing non-empty HTrace v2 summary".to_owned());
    }
    let has_v1_quantize = htrace
        .histograms
        .iter()
        .any(|((sc, _), h)| sc == "v1" && h.buckets.values().any(|&c| c > 0));
    if !has_v1_quantize {
        violations
            .push("M7 Gate 2 missing populated HTrace v1 quantize histogram buckets".to_owned());
    }
    let has_v2_quantize = htrace
        .histograms
        .iter()
        .any(|((sc, _), h)| sc == "v2" && h.buckets.values().any(|&c| c > 0));
    if !has_v2_quantize {
        violations
            .push("M7 Gate 3 missing populated HTrace v2 quantize histogram buckets".to_owned());
    }
    if htrace.hotswap_ok != Some(true)
        || htrace.hotswap_from.as_deref() != Some("v1")
        || htrace.hotswap_to.as_deref() != Some("v2")
        || htrace.hotswap_unit_len.unwrap_or(0) == 0
    {
        violations.push(format!(
            "M7 Gate 3 live hot-swap not confirmed (from={:?}, to={:?}, unit_len={:?}, hotswap_ok={:?})",
            htrace.hotswap_from, htrace.hotswap_to, htrace.hotswap_unit_len, htrace.hotswap_ok
        ));
    }
    if htrace.own_events.unwrap_or(0) == 0 {
        violations.push(format!(
            "M7 Gate 3 process-scoped drain observed zero own events (own_events={:?})",
            htrace.own_events
        ));
    }
    if htrace.foreign_leaks != Some(0) {
        violations.push(format!(
            "M7 Gate 3 requires foreign_leaks=0 (observed {:?})",
            htrace.foreign_leaks
        ));
    }
    if htrace.config_denied != Some(true) {
        violations.push(format!(
            "M7 Gate 3 requires config_denied=true for process-scoped cap (observed {:?})",
            htrace.config_denied
        ));
    }
    let valid_revoked = |st: Option<u64>| matches!(st, Some(2 | 3));
    if !valid_revoked(htrace.revoked_drain_status) || !valid_revoked(htrace.revoked_config_status) {
        violations.push(format!(
            "M7 Gate 4 revocation not confirmed (revoked_drain_status={:?}, revoked_config_status={:?}; expected 2=InvalidCapability or 3=StaleEpoch)",
            htrace.revoked_drain_status, htrace.revoked_config_status
        ));
    }
    if htrace.final_mask != Some(0) {
        violations.push(format!(
            "M7 Gate 4 requires final_mask=0 on teardown (observed {:?})",
            htrace.final_mask
        ));
    }
}

fn expected_gates_for(milestone: &str) -> Option<u64> {
    match milestone {
        "QUAL" => Some(5),
        _ => None,
    }
}

fn record_pid_epoch(
    line_no: usize,
    pid: u64,
    epoch: u64,
    pids: &mut BTreeSet<u64>,
    last_epoch: &mut BTreeMap<u64, u64>,
    violations: &mut Vec<String>,
) {
    pids.insert(pid);
    if let Some(&prev) = last_epoch.get(&pid) {
        if epoch < prev {
            violations.push(format!(
                "line {line_no}: epoch regression for pid={pid} ({prev} -> {epoch})"
            ));
        } else {
            last_epoch.insert(pid, epoch);
        }
    } else {
        last_epoch.insert(pid, epoch);
    }
}

fn check_boot_counters(
    boot_faults: u64,
    boot_core_recoveries: u64,
    banner_faults: Option<u64>,
    banner_core_recoveries: Option<u64>,
    violations: &mut Vec<String>,
) {
    if let Some(bf) = banner_faults
        && boot_faults != bf
    {
        violations.push(format!(
            "fault count mismatch: observed {boot_faults} [INIT] fault lines vs banner faults={bf}"
        ));
    }
    if let Some(bc) = banner_core_recoveries
        && boot_core_recoveries != bc
    {
        violations.push(format!(
            "core_recoveries mismatch: observed {boot_core_recoveries} vs banner core_recoveries={bc}"
        ));
    }
}

fn audit_log(log_text: &str, opts: &CliOptions) -> AuditReport {
    let mut events = 0usize;
    let mut pids = BTreeSet::new();
    let mut last_epoch = BTreeMap::new();
    let mut faults = 0u64;
    let mut core_recoveries = 0u64;
    let mut boot_faults = 0u64;
    let mut boot_core_recoveries = 0u64;
    let mut banner_faults: Option<u64> = None;
    let mut banner_core_recoveries: Option<u64> = None;
    let mut leaked_frames: Option<u64> = None;
    let mut milestone: Option<String> = None;
    let mut milestone_gates: Option<u64> = None;
    let mut merkle_root: Option<String> = None;
    let mut security_line: Option<String> = None;
    let mut smp_online: Option<(u64, u64)> = None;
    let mut signed_boot = false;
    let mut htrace = HTraceAudit::default();
    let mut violations = Vec::new();
    let mut qual_core_ready = false;
    let mut qual_actors_ok = false;
    let mut qual_otp_rec_ok = false;
    let mut qual_m5_virtio_ok = false;
    let mut qual_fi_enabled = false;
    let mut shutdown_exit_code: Option<u64> = None;

    for (idx, raw_line) in log_text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches(['\r', '\n']);

        if line.contains("[PANIC]") {
            violations.push(format!("line {line_no}: kernel panic observed: {line}"));
        }

        if line.starts_with("ERROR:") || line.starts_with("[INIT] ERROR:") {
            violations.push(format!("line {line_no}: error reported: {line}"));
            continue;
        }

        // Column-0 PVH cold-reboot banner resets ALL per-boot state cleanly.
        if line.starts_with("HALOS x86_64 booting via Xen PVH direct boot ABI...") {
            check_boot_counters(
                boot_faults,
                boot_core_recoveries,
                banner_faults,
                banner_core_recoveries,
                &mut violations,
            );
            last_epoch.clear();
            boot_faults = 0;
            boot_core_recoveries = 0;
            banner_faults = None;
            banner_core_recoveries = None;
            htrace = HTraceAudit::default();
            milestone = None;
            milestone_gates = None;
            leaked_frames = None;
            merkle_root = None;
            signed_boot = false;
            qual_core_ready = false;
            qual_actors_ok = false;
            qual_otp_rec_ok = false;
            qual_m5_virtio_ok = false;
            qual_fi_enabled = false;
            shutdown_exit_code = None;
            continue;
        }

        if let Some(rest) = line.trim_start().strip_prefix("[R3-TRACE]") {
            let pid = extract_kv_u64(rest, "pid=");
            let ep = extract_kv_u64(rest, "ep=");
            let event_id = extract_kv_u64(rest, "event=");
            let args = parse_args_array(rest);
            if let (Some(pid), Some(ep), Some(event_id), Some(args)) = (pid, ep, event_id, args) {
                events += 1;
                record_pid_epoch(
                    line_no,
                    pid,
                    ep,
                    &mut pids,
                    &mut last_epoch,
                    &mut violations,
                );
                // QUAL TRACE_M4_MERKLE_ROOT (0x6010): 32-byte BLAKE3 Merkle root as 4 LE u64s
                if event_id == 0x6010 {
                    merkle_root = Some(merkle_hex_from_words(args));
                }
                if event_id == TRACE_CORE_SYSTEM_READY && pid == CORE_PID {
                    qual_core_ready = true;
                }
                if event_id == TRACE_QUAL_ACTORS_REHYDRATION_OK {
                    qual_actors_ok = true;
                }
                if event_id == TRACE_QUAL_OTP_AND_CORE_RECOVERY_OK {
                    qual_otp_rec_ok = true;
                }
                if event_id == TRACE_M5_VIRTIO_SUITE_OK {
                    let completed_blk_ios = args[0];
                    let spin_iters = args[1];
                    let drivers_ok_mask = args[2];
                    if completed_blk_ios >= 10_000
                        && spin_iters == 0
                        && drivers_ok_mask == 0xF
                    {
                        qual_m5_virtio_ok = true;
                    } else {
                        violations.push(format!(
                            "line {line_no}: invalid TRACE_M5_VIRTIO_SUITE_OK (0x6060): blk_ios={completed_blk_ios} (need >=10000), spin_iters={spin_iters} (need 0), drivers_mask={drivers_ok_mask:#x} (need 0xf)"
                        ));
                    }
                }
                if event_id == TRACE_QUAL_ALL_PASSED {
                    milestone = Some("QUAL".to_owned());
                    milestone_gates = Some(args[0]);
                    qual_fi_enabled = args[3] != 0;
                }
                if (HTRACE_EVENT_INIT..=HTRACE_EVENT_REVOCATION).contains(&event_id) {
                    decode_htrace_r3_event(
                        line_no,
                        pid,
                        event_id,
                        args,
                        &mut htrace,
                        &mut violations,
                    );
                }
            } else {
                violations.push(format!(
                    "line {line_no}: malformed [R3-TRACE] record: {line}"
                ));
            }
            continue;
        }

        if line.starts_with("Security OK (") {
            security_line = Some(line.to_owned());
            continue;
        }

        if let Some(after) = line.strip_prefix("SMP OK (online=")
            && let Some((on_s, rest)) = after.split_once('/')
            && let Some((tot_s, _)) = rest.split_once(' ')
            && let (Some(on), Some(tot)) = (parse_u64_auto(on_s), parse_u64_auto(tot_s))
        {
            smp_online = Some((on, tot));
            if on == 0 || on > tot {
                violations.push(format!(
                    "line {line_no}: invalid SMP CPU count online={on}/{tot}"
                ));
            }
            continue;
        }

        if line.starts_with("BootModuleRegistry OK (") && line.contains("HLOSSIG2 Ed25519 pubkey=") {
            signed_boot = true;
            continue;
        }

        if line.starts_with("[SHUTDOWN] ") {
            if let Some(ec) = extract_kv_u64(line, "exit_code=") {
                shutdown_exit_code = Some(ec);
                if ec != 0 {
                    violations.push(format!(
                        "line {line_no}: non-zero authorized SystemShutdown exit_code={ec}"
                    ));
                }
            }
            if let Some(lf) = extract_kv_u64(line, "leaked_frames=") {
                leaked_frames = Some(lf);
                if lf != 0 {
                    violations.push(format!(
                        "line {line_no}: leaked physical frames detected on shutdown (leaked_frames={lf})"
                    ));
                }
            }
            if let Some(bf) = extract_kv_u64(line, "faults=") {
                banner_faults = Some(bf);
            }
            if let Some(bc) = extract_kv_u64(line, "core_recoveries=") {
                banner_core_recoveries = Some(bc);
            }
            continue;
        }

        if line.starts_with("[INIT] ") {
            if line.contains("Ring-3 hardware fault isolated:") {
                faults += 1;
                boot_faults += 1;
                if let (Some(pid), Some(ep)) =
                    (extract_kv_u64(line, "pid="), extract_kv_u64(line, "epoch="))
                {
                    record_pid_epoch(
                        line_no,
                        pid,
                        ep,
                        &mut pids,
                        &mut last_epoch,
                        &mut violations,
                    );
                } else {
                    violations.push(format!(
                        "line {line_no}: malformed [INIT] fault line (missing pid= or epoch=): {line}"
                    ));
                }
            } else if line.contains("BLAKE3 Core Recovery OK:") {
                core_recoveries += 1;
                boot_core_recoveries += 1;
                let parsed = extract_kv_u64(line, "pid=").and_then(|pid| {
                    let pos = line.find("epoch ")?;
                    let tail = &line[pos + "epoch ".len()..];
                    let (old_s, after_arrow) = tail.split_once("->")?;
                    let new_tok = after_arrow.split_whitespace().next()?;
                    Some((pid, parse_u64_auto(old_s)?, parse_u64_auto(new_tok)?))
                });
                if let Some((pid, old_ep, new_ep)) = parsed {
                    record_pid_epoch(
                        line_no,
                        pid,
                        old_ep,
                        &mut pids,
                        &mut last_epoch,
                        &mut violations,
                    );
                    if new_ep <= old_ep {
                        violations.push(format!(
                            "line {line_no}: non-monotonic Core recovery epoch {old_ep} -> {new_ep}"
                        ));
                    } else {
                        record_pid_epoch(
                            line_no,
                            pid,
                            new_ep,
                            &mut pids,
                            &mut last_epoch,
                            &mut violations,
                        );
                    }
                } else {
                    violations.push(format!(
                        "line {line_no}: malformed [INIT] BLAKE3 Core Recovery line: {line}"
                    ));
                }
            } else if line.contains("physical frame leak detected") {
                violations.push(format!("line {line_no}: {line}"));
            }
        }
    }

    // Enforce final boot banner fault/recovery counts unconditionally.
    check_boot_counters(
        boot_faults,
        boot_core_recoveries,
        banner_faults,
        banner_core_recoveries,
        &mut violations,
    );

    if htrace.seen {
        validate_htrace_histogram_consistency(&htrace, &mut violations);
    }

    if events == 0 && milestone.is_none() {
        violations.push(
            "empty or unrecognized HALOS log: no trace events or milestone banners observed"
                .to_owned(),
        );
    }

    if let Some(expected_m) = &opts.expect_milestone {
        let expected_gates = expected_gates_for(expected_m);
        match (&milestone, milestone_gates) {
            (Some(actual_m), actual_g) if actual_m == expected_m && actual_g == expected_gates => {
                if leaked_frames != Some(0) {
                    violations.push(format!(
                        "milestone {expected_m} requires leaked_frames=0 (found {leaked_frames:?})"
                    ));
                }
            }
            (Some(actual_m), actual_g) => {
                violations.push(format!(
                    "expected milestone {expected_m} ({expected_gates:?} gates), found {actual_m} ({actual_g:?} gates)"
                ));
            }
            (None, _) => {
                violations.push(format!(
                    "missing completion banner for expected milestone {expected_m}"
                ));
            }
        }
        if expected_m == "QUAL" {
            validate_m7_htrace_invariants(&htrace, &mut violations);
            if !qual_core_ready {
                violations.push(
                    "QUAL requires TRACE_CORE_SYSTEM_READY (0x1000) from pid=1".to_owned(),
                );
            }
            if !qual_actors_ok {
                violations.push(
                    "QUAL requires TRACE_QUAL_ACTORS_REHYDRATION_OK (0x6050)".to_owned(),
                );
            }
            if merkle_root.is_none() {
                violations.push(
                    "QUAL requires persistent VFS TRACE_M4_MERKLE_ROOT (0x6010)".to_owned(),
                );
            }
            if !qual_m5_virtio_ok {
                violations.push(
                    "QUAL requires TRACE_M5_VIRTIO_SUITE_OK (0x6060) with >=10000 blk I/Os, 0 spin_iters, drivers_ok_mask=0xF"
                        .to_owned(),
                );
            }
            if shutdown_exit_code != Some(0) {
                violations.push(format!(
                    "QUAL requires authorized [SHUTDOWN] exit_code=0 (observed {shutdown_exit_code:?})"
                ));
            }
            if qual_fi_enabled && (!qual_otp_rec_ok || core_recoveries == 0) {
                violations.push(format!(
                    "QUAL fault-injection run requires CoreRecovery + OTP confirmation (core_recoveries={core_recoveries}, otp_rec_ok={qual_otp_rec_ok})"
                ));
            }
        }
    }

    if let Some(expected_hex) = &opts.expect_merkle {
        match &merkle_root {
            Some(actual_hex) if actual_hex == expected_hex => {}
            Some(actual_hex) => {
                violations.push(format!(
                    "Merkle root mismatch: expected {expected_hex}, observed {actual_hex}"
                ));
            }
            None => {
                violations.push(format!(
                    "expected Merkle root {expected_hex}, but no 0x6010 trace event was observed"
                ));
            }
        }
    }

    if opts.expect_signed && !signed_boot {
        violations.push(
            "expected HLOSSIG2 Ed25519-signed boot bundle, but log did not report HLOSSIG2 BootModuleRegistry"
                .to_owned(),
        );
    }

    AuditReport {
        events,
        pids: pids.into_iter().collect(),
        faults,
        core_recoveries,
        leaked_frames,
        milestone,
        milestone_gates,
        merkle_root,
        security_line,
        smp_online,
        signed_boot,
        htrace,
        violations,
    }
}

fn probe_event_metric(evt: &ProbeEvent) -> u64 {
    match evt.probe_id {
        probe_id::SYSCALL_EXIT => evt.arg2,
        probe_id::IPC_SEND
        | probe_id::IPC_RECV
        | probe_id::IPC_PARK
        | probe_id::USDT_USER
        | probe_id::IO_DMA_MAP
        | probe_id::IO_DMA_UNMAP
        | probe_id::IO_IRQ_DELIVER => evt.arg1,
        _ => evt.arg0,
    }
}

fn push_agg_entry_into_htrace(
    script: &str,
    entry: &AggEntry,
    include_buckets: bool,
    htrace: &mut HTraceAudit,
) {
    htrace.seen = true;
    let probe = probe_id::name(entry.key as u16).to_owned();
    htrace.summaries.push(HTraceSummary {
        script: script.to_owned(),
        key: entry.key,
        probe: probe.clone(),
        count: entry.stats.count,
        min: entry.stats.min,
        max: entry.stats.max,
    });
    if include_buckets {
        let mut buckets = BTreeMap::new();
        for (idx, &cnt) in entry.stats.buckets.iter().enumerate() {
            if cnt > 0 {
                buckets.insert(idx, cnt);
            }
        }
        htrace
            .histograms
            .insert((script.to_owned(), entry.key), HTraceHistogram { probe, buckets });
    }
}

fn try_decode_probe_events(bytes: &[u8]) -> Option<Vec<ProbeEvent>> {
    let (chunks, rem) = bytes.as_chunks::<PROBE_EVENT_WIRE_SIZE>();
    if chunks.is_empty() || !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        out.push(ProbeEvent::decode_bytes(chunk)?);
    }
    Some(out)
}

fn try_decode_agg_full(bytes: &[u8]) -> Option<Vec<AggEntry>> {
    let (chunks, rem) = bytes.as_chunks::<AGG_ENTRY_WIRE_SIZE>();
    if chunks.is_empty() || !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        out.push(AggEntry::decode_full(chunk)?);
    }
    Some(out)
}

fn try_decode_agg_summary(bytes: &[u8]) -> Option<Vec<AggEntry>> {
    let (chunks, rem) = bytes.as_chunks::<AGG_SUMMARY_WIRE_SIZE>();
    if chunks.is_empty() || !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        out.push(AggEntry::decode_summary(chunk)?);
    }
    Some(out)
}

/// Replay a binary HTrace capture (`ProbeEvent` 64 B, `AggEntry` summary 40 B,
/// `AggEntry` full 552 B, or `HTRACE01`-framed mixed wire stream).
fn audit_binary(bytes: &[u8], kind: BinaryKind) -> AuditReport {
    let mut events = 0usize;
    let mut pids = BTreeSet::new();
    let mut faults = 0u64;
    let mut htrace = HTraceAudit::default();
    let mut violations = Vec::new();

    if bytes.is_empty() {
        violations.push("empty binary HTrace stream".to_owned());
    } else if kind == BinaryKind::Auto && bytes.starts_with(BINARY_FRAME_MAGIC) {
        let mut off = BINARY_FRAME_MAGIC.len();
        let mut agg_from_events = AggregationTable::new();
        let mut saw_any = false;
        while off < bytes.len() {
            let tag = bytes[off];
            off += 1;
            match tag {
                BINARY_TAG_PROBE_EVENT => {
                    if off + PROBE_EVENT_WIRE_SIZE > bytes.len() {
                        violations.push(format!(
                            "truncated ProbeEvent record at byte offset {off}"
                        ));
                        break;
                    }
                    match ProbeEvent::decode_bytes(&bytes[off..off + PROBE_EVENT_WIRE_SIZE]) {
                        Some(evt) => {
                            saw_any = true;
                            events += 1;
                            if evt.pid != 0 {
                                pids.insert(evt.pid);
                            }
                            if evt.probe_id == probe_id::FAULT_RING3
                                || evt.probe_id == probe_id::FAULT_IOMMU_DMA
                            {
                                faults += 1;
                            }
                            let _ = agg_from_events
                                .record(evt.probe_id as u64, probe_event_metric(&evt));
                        }
                        None => {
                            violations.push(format!(
                                "invalid ProbeEvent wire record at byte offset {off}"
                            ));
                            break;
                        }
                    }
                    off += PROBE_EVENT_WIRE_SIZE;
                }
                BINARY_TAG_AGG_SUMMARY => {
                    if off + AGG_SUMMARY_WIRE_SIZE > bytes.len() {
                        violations.push(format!(
                            "truncated AggEntry summary record at byte offset {off}"
                        ));
                        break;
                    }
                    match AggEntry::decode_summary(&bytes[off..off + AGG_SUMMARY_WIRE_SIZE]) {
                        Some(entry) => {
                            saw_any = true;
                            events += 1;
                            push_agg_entry_into_htrace("bin-summary", &entry, false, &mut htrace);
                        }
                        None => {
                            violations.push(format!(
                                "invalid AggEntry summary record at byte offset {off}"
                            ));
                            break;
                        }
                    }
                    off += AGG_SUMMARY_WIRE_SIZE;
                }
                BINARY_TAG_AGG_FULL => {
                    if off + AGG_ENTRY_WIRE_SIZE > bytes.len() {
                        violations.push(format!(
                            "truncated AggEntry full record at byte offset {off}"
                        ));
                        break;
                    }
                    match AggEntry::decode_full(&bytes[off..off + AGG_ENTRY_WIRE_SIZE]) {
                        Some(entry) => {
                            saw_any = true;
                            events += 1;
                            push_agg_entry_into_htrace("bin-full", &entry, true, &mut htrace);
                        }
                        None => {
                            violations.push(format!(
                                "invalid AggEntry full record at byte offset {off}"
                            ));
                            break;
                        }
                    }
                    off += AGG_ENTRY_WIRE_SIZE;
                }
                other => {
                    violations.push(format!(
                        "unknown binary HTrace frame tag {other:#x} at byte offset {}",
                        off - 1
                    ));
                    break;
                }
            }
        }
        for entry in agg_from_events.iter() {
            push_agg_entry_into_htrace("bin-events", entry, true, &mut htrace);
        }
        if !saw_any && violations.is_empty() {
            violations.push("framed binary HTrace stream contained zero records".to_owned());
        }
    } else {
        let mut record_probe_stream = |evts: Vec<ProbeEvent>| {
            let mut agg = AggregationTable::new();
            for evt in evts {
                events += 1;
                if evt.pid != 0 {
                    pids.insert(evt.pid);
                }
                if evt.probe_id == probe_id::FAULT_RING3
                    || evt.probe_id == probe_id::FAULT_IOMMU_DMA
                {
                    faults += 1;
                }
                let _ = agg.record(evt.probe_id as u64, probe_event_metric(&evt));
            }
            for entry in agg.iter() {
                push_agg_entry_into_htrace("bin-events", entry, true, &mut htrace);
            }
        };

        match kind {
            BinaryKind::Events => match try_decode_probe_events(bytes) {
                Some(evts) => record_probe_stream(evts),
                None => violations.push(format!(
                    "failed to decode binary ProbeEvent stream (len={} bytes; must be non-empty multiple of {PROBE_EVENT_WIRE_SIZE} with valid providers)",
                    bytes.len()
                )),
            },
            BinaryKind::Full => match try_decode_agg_full(bytes) {
                Some(entries) => {
                    for entry in &entries {
                        events += 1;
                        push_agg_entry_into_htrace("bin-full", entry, true, &mut htrace);
                    }
                }
                None => violations.push(format!(
                    "failed to decode binary AggEntry full stream (len={} bytes; must be non-empty multiple of {AGG_ENTRY_WIRE_SIZE} passing strict invariants)",
                    bytes.len()
                )),
            },
            BinaryKind::Summary => match try_decode_agg_summary(bytes) {
                Some(entries) => {
                    for entry in &entries {
                        events += 1;
                        push_agg_entry_into_htrace("bin-summary", entry, false, &mut htrace);
                    }
                }
                None => violations.push(format!(
                    "failed to decode binary AggEntry summary stream (len={} bytes; must be non-empty multiple of {AGG_SUMMARY_WIRE_SIZE} passing strict invariants)",
                    bytes.len()
                )),
            },
            BinaryKind::Auto => {
                if let Some(entries) = try_decode_agg_full(bytes) {
                    for entry in &entries {
                        events += 1;
                        push_agg_entry_into_htrace("bin-full", entry, true, &mut htrace);
                    }
                } else if let Some(evts) = try_decode_probe_events(bytes) {
                    record_probe_stream(evts);
                } else if let Some(entries) = try_decode_agg_summary(bytes) {
                    for entry in &entries {
                        events += 1;
                        push_agg_entry_into_htrace("bin-summary", entry, false, &mut htrace);
                    }
                } else {
                    violations.push(format!(
                        "unrecognized or corrupt binary HTrace stream (len={} bytes)",
                        bytes.len()
                    ));
                }
            }
        }
    }

    AuditReport {
        events,
        pids: pids.into_iter().collect(),
        faults,
        core_recoveries: 0,
        leaked_frames: None,
        milestone: None,
        milestone_gates: None,
        merkle_root: None,
        security_line: None,
        smp_online: None,
        signed_boot: false,
        htrace,
        violations,
    }
}

fn run(opts: CliOptions) -> Result<bool, String> {
    let report = if let Some(bin_path) = &opts.binary_path {
        let bytes = fs::read(bin_path)
            .map_err(|e| format!("failed to read binary trace '{}': {e}", bin_path.display()))?;
        audit_binary(&bytes, opts.binary_kind)
    } else {
        let log_text = match &opts.log_path {
            Some(path) => fs::read_to_string(path)
                .map_err(|e| format!("failed to read log '{}': {e}", path.display()))?,
            None => {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed to read stdin: {e}"))?;
                buf
            }
        };
        audit_log(&log_text, &opts)
    };

    match opts.format {
        OutputFormat::Json => println!("{}", report.render_json()),
        OutputFormat::Text => println!("{}", report.render_text()),
    }
    Ok(report.passed())
}

fn main() -> ExitCode {
    match parse_args(env::args()).and_then(run) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(msg) => {
            eprintln!("halos-trace-replay: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use halos_abi::{DomainId, ProcessId};

    use super::*;

    fn default_opts() -> CliOptions {
        CliOptions {
            log_path: None,
            binary_path: None,
            binary_kind: BinaryKind::Auto,
            expect_milestone: None,
            expect_merkle: None,
            expect_signed: false,
            format: OutputFormat::Json,
        }
    }

    const SAMPLE_QUAL_LOG: &str = "\
HALOS x86_64 booting via Xen PVH direct boot ABI...
Security OK (SMEP=true SMAP=true UMIP=true PGE=true PCIDE=false MD_CLEAR=true)
SMP OK (online=4/4 CPUs)
BootModuleRegistry OK (19 BLAKE3-verified v2 entries, HLOSSIG2 Ed25519 pubkey=a1b2c3d4..99aa, svn=1, arch_flags=0x1, qual=true)
  [R3-TRACE] pid=1 ep=1 event=0x1000 args=[0xd, 0xd, 0x1, 0x1]
  [R3-TRACE] pid=14 ep=1 event=0x6050 args=[0x2, 0x3, 0x4, 0x1]
  [R3-TRACE] pid=14 ep=1 event=0x6010 args=[0x0807060504030201, 0x100f0e0d0c0b0a09, 0x1817161514131211, 0x201f1e1d1c1b1a19]
  [R3-TRACE] pid=14 ep=1 event=0x6060 args=[0x2710, 0x0, 0xf, 0x1]
[INIT] Ring-3 hardware fault isolated: pid=1 epoch=1 kind=IllegalInstruction rip=0x401234 cr2=0x0
[INIT] GATE 4 BLAKE3 Core Recovery OK: pid=1 epoch 1 -> 2 (CR3=0x200000, sibling processes untouched)
  [R3-TRACE] pid=14 ep=1 event=0x6040 args=[0x1, 0x2, 0x1, 0x2]
  [R3-TRACE] pid=14 ep=1 event=0x8100 args=[0x0, 0x6b, 0x4, 0x40]
  [R3-TRACE] pid=7 ep=1 event=0x8101 args=[0x100000101, 0x1e, 0x90, 0x1100]
  [R3-TRACE] pid=7 ep=1 event=0x8102 args=[0x100000101, 0x8, 0x6, 0x1e]
  [R3-TRACE] pid=7 ep=1 event=0x8102 args=[0x100000101, 0x9, 0x12, 0x1e]
  [R3-TRACE] pid=7 ep=1 event=0x8102 args=[0x100000101, 0xa, 0x6, 0x1e]
  [R3-TRACE] pid=7 ep=1 event=0x8103 args=[0x1, 0x2, 0x180, 0x1]
  [R3-TRACE] pid=7 ep=1 event=0x8101 args=[0x200000200, 0x8, 0x10, 0x400]
  [R3-TRACE] pid=7 ep=1 event=0x8102 args=[0x200000200, 0x5, 0x6, 0x8]
  [R3-TRACE] pid=7 ep=1 event=0x8102 args=[0x200000200, 0xb, 0x2, 0x8]
  [R3-TRACE] pid=14 ep=1 event=0x8104 args=[0x3, 0xc, 0x0, 0x1]
  [R3-TRACE] pid=14 ep=1 event=0x8105 args=[0x7, 0x2, 0x2, 0x0]
  [R3-TRACE] pid=14 ep=1 event=0x60ff args=[0x5, 0x1, 0x1, 0x1]
[SHUTDOWN] BSP exiting after authorized SystemShutdown (pid=14, exit_code=0, teardown_ok=true, slices=180, preempts=2, faults=1, core_recoveries=1, online_cpus=4, cpu_dispatches=[60,40,40,40], leaked_frames=0)
";

    #[test]
    fn valid_qual_signed_log_passes_all_invariants_and_renders_quantize_and_json() {
        let expected_merkle =
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let mut opts = default_opts();
        opts.expect_milestone = Some("QUAL".to_owned());
        opts.expect_merkle = Some(expected_merkle.to_owned());
        opts.expect_signed = true;
        opts.format = OutputFormat::Text;

        let rep = audit_log(SAMPLE_QUAL_LOG, &opts);
        assert!(rep.passed(), "violations: {:?}", rep.violations);
        assert_eq!(rep.milestone.as_deref(), Some("QUAL"));
        assert_eq!(rep.milestone_gates, Some(5));
        assert_eq!(rep.merkle_root.as_deref(), Some(expected_merkle));
        assert_eq!(rep.faults, 1);
        assert_eq!(rep.core_recoveries, 1);
        assert_eq!(rep.leaked_frames, Some(0));
        assert_eq!(rep.smp_online, Some((4, 4)));
        assert!(rep.signed_boot);
        assert_eq!(rep.htrace.foreign_leaks, Some(0));
        assert_eq!(rep.htrace.hotswap_ok, Some(true));
        assert_eq!(rep.htrace.hotswap_unit_len, Some(0x180));
        assert_eq!(rep.htrace.config_denied, Some(true));
        assert_eq!(rep.htrace.revoked_drain_status, Some(2));
        assert_eq!(rep.htrace.revoked_config_status, Some(2));
        assert_eq!(rep.htrace.final_mask, Some(0));

        let text = rep.render_text();
        assert!(text.contains("quantize [v1] syscall:exit"));
        assert!(text.contains("quantize [v2] ipc:send"));
        assert!(text.contains("------------- Distribution -------------"));
        assert!(text.contains("|@@@@@"));

        let json = rep.render_json();
        assert!(json.contains("\"htrace\": {"));
        assert!(json.contains("\"hotswap_ok\": true"));
        assert!(json.contains("\"foreign_leaks\": 0"));
        assert!(json.contains("\"config_denied\": true"));
    }

    #[test]
    fn rejects_epoch_regression_leaked_frames_wrong_merkle_and_legacy_milestones() {
        // Legacy v0.5.0 milestones (`M2..M7`) must be rejected by CLI parser.
        for legacy in ["M2", "M3", "M4", "M5", "M7"] {
            assert!(
                parse_args(["halos-trace-replay".to_owned(), "--expect-milestone".to_owned(), legacy.to_owned()]).is_err(),
                "legacy milestone {legacy} must be rejected"
            );
        }

        let regressed = format!(
            "{SAMPLE_QUAL_LOG}  [R3-TRACE] pid=1 ep=1 event=0x9999 args=[0x0, 0x0, 0x0, 0x0]\n"
        );
        let rep_reg = audit_log(&regressed, &default_opts());
        assert!(!rep_reg.passed());
        assert!(
            rep_reg
                .violations
                .iter()
                .any(|v| v.contains("epoch regression")),
            "expected epoch regression violation, got {:?}",
            rep_reg.violations
        );

        let leaked = SAMPLE_QUAL_LOG.replace("leaked_frames=0", "leaked_frames=7");
        let rep_leak = audit_log(&leaked, &default_opts());
        assert!(!rep_leak.passed());
        assert_eq!(rep_leak.leaked_frames, Some(7));

        let bad_exit = SAMPLE_QUAL_LOG.replace("exit_code=0", "exit_code=3");
        let mut qual_opts = default_opts();
        qual_opts.expect_milestone = Some("QUAL".to_owned());
        assert!(!audit_log(&bad_exit, &qual_opts).passed());

        let mut wrong_mk = default_opts();
        wrong_mk.expect_merkle = Some("ff".repeat(32));
        assert!(!audit_log(SAMPLE_QUAL_LOG, &wrong_mk).passed());
    }

    #[test]
    fn fail_closed_on_empty_errors_spoofed_banners_and_missing_fault_lines() {
        assert!(!audit_log("", &default_opts()).passed());

        let err_log = format!(
            "{SAMPLE_QUAL_LOG}ERROR: PVH boot module bundle verification failed: UnsignedBundleRejected\n"
        );
        assert!(!audit_log(&err_log, &default_opts()).passed());

        let init_err_log = format!(
            "{SAMPLE_QUAL_LOG}[INIT] ERROR: physical frame leak detected (before=100, after=99, delta=1)\n"
        );
        assert!(!audit_log(&init_err_log, &default_opts()).passed());

        // Indented BootModuleRegistry or legacy v0.5.0 `Ed25519-signed` must NOT satisfy `--expect-signed`.
        let spoofed_signed =
            SAMPLE_QUAL_LOG.replace("BootModuleRegistry OK (", "  BootModuleRegistry OK (");
        let mut signed_opts = default_opts();
        signed_opts.expect_signed = true;
        assert!(!audit_log(&spoofed_signed, &signed_opts).passed());

        let legacy_signed = SAMPLE_QUAL_LOG.replace(
            "HLOSSIG2 Ed25519 pubkey=a1b2c3d4..99aa, svn=1, arch_flags=0x1, qual=true",
            "Ed25519-signed pubkey=d75a9801..511a",
        );
        assert!(!audit_log(&legacy_signed, &signed_opts).passed());

        let missing_fault = SAMPLE_QUAL_LOG.replace(
            "[INIT] Ring-3 hardware fault isolated: pid=1 epoch=1 kind=IllegalInstruction rip=0x401234 cr2=0x0\n",
            "",
        );
        assert!(!audit_log(&missing_fault, &default_opts()).passed());

        assert_eq!(extract_kv_u64("pid=1 step=99 event=0x1", "ep="), None);
        assert_eq!(extract_kv_u64("pid=1 step=99 ep=2 event=0x1", "ep="), Some(2));
    }

    #[test]
    fn two_boot_cold_reboot_resets_all_qual_per_boot_state() {
        // Boot 1 passed full signed QUAL; Boot 2 cold-reboots unsigned and omits
        // TRACE_CORE_SYSTEM_READY, actors_ok, otp_rec_ok, htrace, merkle, and [SHUTDOWN].
        // Boot 2 MUST NOT inherit ANY per-boot QUAL flag from Boot 1!
        let two_boot = format!(
            "{SAMPLE_QUAL_LOG}\
HALOS x86_64 booting via Xen PVH direct boot ABI...\n\
Security OK (SMEP=true SMAP=true UMIP=true PGE=true PCIDE=false MD_CLEAR=true)\n\
SMP OK (online=4/4 CPUs)\n\
  [R3-TRACE] pid=14 ep=1 event=0x60ff args=[0x5, 0x0, 0x0, 0x1]\n"
        );
        let mut opts_qual = default_opts();
        opts_qual.expect_milestone = Some("QUAL".to_owned());
        opts_qual.expect_signed = true;
        let rep = audit_log(&two_boot, &opts_qual);
        assert!(!rep.passed());
        assert!(!rep.htrace.seen, "cold reboot must reset htrace state");
        assert!(!rep.signed_boot, "cold reboot must reset signed_boot state");
        assert!(rep.merkle_root.is_none(), "cold reboot must reset merkle_root");
        assert!(
            rep.violations.iter().any(|v| v.contains("TRACE_CORE_SYSTEM_READY")),
            "cold reboot must reset qual_core_ready: {:?}",
            rep.violations
        );
        assert!(
            rep.violations.iter().any(|v| v.contains("TRACE_QUAL_ACTORS_REHYDRATION_OK")),
            "cold reboot must reset qual_actors_ok: {:?}",
            rep.violations
        );
        assert!(
            rep.violations.iter().any(|v| v.contains("exit_code=0")),
            "cold reboot must reset shutdown_exit_code: {:?}",
            rep.violations
        );
        assert!(
            rep.violations.iter().any(|v| v.contains("CoreRecovery + OTP")),
            "cold reboot must reset qual_otp_rec_ok: {:?}",
            rep.violations
        );
        assert!(
            rep.violations
                .iter()
                .any(|v| v.contains("TRACE_M5_VIRTIO_SUITE_OK")),
            "cold reboot must reset qual_m5_virtio_ok: {:?}",
            rep.violations
        );
    }

    #[test]
    fn qual_htrace_rejects_forged_pid_duplicates_overflow_minmax_and_bucket_mismatch() {
        let mut opts = default_opts();
        opts.expect_milestone = Some("QUAL".to_owned());

        // 1. Forged-PID `0x8104` (scope_proof from pid=3 instead of orchestrator pid=14) MUST fail!
        let forged_scope = SAMPLE_QUAL_LOG.replace(
            "pid=14 ep=1 event=0x8104",
            "pid=3 ep=1 event=0x8104",
        );
        let r_forge1 = audit_log(&forged_scope, &opts);
        assert!(!r_forge1.passed());
        assert!(
            r_forge1
                .violations
                .iter()
                .any(|v| v.contains("forged HTrace scope_proof"))
        );

        // 2. Forged-PID `0x8103` (hotswap from pid=3 instead of trace-svc pid=7) MUST fail!
        let forged_hs = SAMPLE_QUAL_LOG.replace(
            "pid=7 ep=1 event=0x8103",
            "pid=3 ep=1 event=0x8103",
        );
        let r_forge2 = audit_log(&forged_hs, &opts);
        assert!(!r_forge2.passed());
        assert!(
            r_forge2
                .violations
                .iter()
                .any(|v| v.contains("forged HTrace hotswap"))
        );

        // 3. Duplicate singleton `init` (0x8100) MUST fail!
        let dup_init = format!(
            "{SAMPLE_QUAL_LOG}  [R3-TRACE] pid=14 ep=1 event=0x8100 args=[0x0, 0x6b, 0x4, 0x40]\n"
        );
        let r_dup = audit_log(&dup_init, &opts);
        assert!(!r_dup.passed());
        assert!(
            r_dup
                .violations
                .iter()
                .any(|v| v.contains("duplicate HTrace init"))
        );

        // 4. Duplicate singleton `revocation` (0x8105) MUST fail!
        let dup_rev = format!(
            "{SAMPLE_QUAL_LOG}  [R3-TRACE] pid=14 ep=1 event=0x8105 args=[0x7, 0x2, 0x2, 0x0]\n"
        );
        let r_dup_rev = audit_log(&dup_rev, &opts);
        assert!(!r_dup_rev.passed());
        assert!(
            r_dup_rev
                .violations
                .iter()
                .any(|v| v.contains("duplicate HTrace revocation"))
        );

        // 5. Bucket accumulation overflow (`checked_add`) MUST fail without panic!
        let ovf_log = SAMPLE_QUAL_LOG.replace(
            "event=0x8102 args=[0x100000101, 0x8, 0x6, 0x1e]",
            "event=0x8102 args=[0x100000101, 0x8, 0xffffffffffffffff, 0x1e]\n  [R3-TRACE] pid=7 ep=1 event=0x8102 args=[0x100000101, 0x8, 0x2, 0x1e]",
        );
        let r_ovf = audit_log(&ovf_log, &opts);
        assert!(!r_ovf.passed());
        assert!(
            r_ovf
                .violations
                .iter()
                .any(|v| v.contains("overflow"))
        );

        // 6. `min > max` in summary MUST fail!
        let bad_minmax = SAMPLE_QUAL_LOG.replace(
            "event=0x8101 args=[0x100000101, 0x1e, 0x90, 0x1100]",
            "event=0x8101 args=[0x100000101, 0x1e, 0x2000, 0x100]",
        );
        let r_mm = audit_log(&bad_minmax, &opts);
        assert!(!r_mm.passed());
        assert!(r_mm.violations.iter().any(|v| v.contains("min")));

        // 7. `bucket_sum != summary.count` MUST fail!
        let bad_bsum = SAMPLE_QUAL_LOG.replace(
            "event=0x8102 args=[0x200000200, 0xb, 0x2, 0x8]",
            "event=0x8102 args=[0x200000200, 0xb, 0x3, 0x8]",
        );
        let r_bsum = audit_log(&bad_bsum, &opts);
        assert!(!r_bsum.passed());
        assert!(r_bsum.violations.iter().any(|v| v.contains("bucket sum mismatch")));

        // 8. Invalid active_mask > 0xFF (`ProbeProvider::ALL`), online_cpus == 0, ring_cap == 0, bad hotswap!
        let bad_mask = SAMPLE_QUAL_LOG.replace(
            "event=0x8100 args=[0x0, 0x6b, 0x4, 0x40]",
            "event=0x8100 args=[0x0, 0x100, 0x0, 0x0]",
        );
        let r_mask = audit_log(&bad_mask, &opts);
        assert!(!r_mask.passed());
        assert!(r_mask.violations.iter().any(|v| v.contains("active_mask")));
        assert!(r_mask.violations.iter().any(|v| v.contains("online_cpus")));
        assert!(r_mask.violations.iter().any(|v| v.contains("ring_cap")));

        // 9. Missing or invalid TRACE_M5_VIRTIO_SUITE_OK (0x6060) MUST fail under QUAL!
        let missing_m5 = SAMPLE_QUAL_LOG.replace(
            "  [R3-TRACE] pid=14 ep=1 event=0x6060 args=[0x2710, 0x0, 0xf, 0x1]\n",
            "",
        );
        let r_m5_miss = audit_log(&missing_m5, &opts);
        assert!(!r_m5_miss.passed());
        assert!(
            r_m5_miss
                .violations
                .iter()
                .any(|v| v.contains("TRACE_M5_VIRTIO_SUITE_OK"))
        );

        let bad_m5_spin = SAMPLE_QUAL_LOG.replace(
            "event=0x6060 args=[0x2710, 0x0, 0xf, 0x1]",
            "event=0x6060 args=[0x2710, 0x1, 0xf, 0x1]",
        );
        let r_m5_spin = audit_log(&bad_m5_spin, &opts);
        assert!(!r_m5_spin.passed());
        assert!(r_m5_spin.violations.iter().any(|v| v.contains("spin_iters")));

        let bad_m5_low = SAMPLE_QUAL_LOG.replace(
            "event=0x6060 args=[0x2710, 0x0, 0xf, 0x1]",
            "event=0x6060 args=[0x100, 0x0, 0x7, 0x1]",
        );
        let r_m5_low = audit_log(&bad_m5_low, &opts);
        assert!(!r_m5_low.passed());
        assert!(r_m5_low.violations.iter().any(|v| v.contains("blk_ios")));

        let bad_hs = SAMPLE_QUAL_LOG.replace(
            "event=0x8103 args=[0x1, 0x2, 0x180, 0x1]",
            "event=0x8103 args=[0x1, 0x3, 0x0, 0x1]",
        );
        let r_bhs = audit_log(&bad_hs, &opts);
        assert!(!r_bhs.passed());
        assert!(r_bhs.violations.iter().any(|v| v.contains("hotswap")));
    }

    #[test]
    fn binary_replay_supports_probe_events_agg_summary_agg_full_and_rejects_corrupt() {
        // 1. Raw ProbeEvent (64 B) stream
        let mut ev1 = ProbeEvent::new(
            ProbeProvider::SYSCALL,
            probe_id::SYSCALL_EXIT,
            ProcessId::new(3).unwrap(),
            DomainId::new(3).unwrap(),
            [1, 0, 256, 0],
        );
        ev1.timestamp_tsc = 1000;
        let mut ev2 = ProbeEvent::new(
            ProbeProvider::IPC,
            probe_id::IPC_SEND,
            ProcessId::new(3).unwrap(),
            DomainId::new(3).unwrap(),
            [0, 64, 0xE001, 0],
        );
        ev2.timestamp_tsc = 2000;
        let mut raw_events = Vec::new();
        raw_events.extend_from_slice(&ev1.to_bytes());
        raw_events.extend_from_slice(&ev2.to_bytes());

        let rep_ev = audit_binary(&raw_events, BinaryKind::Auto);
        assert!(rep_ev.passed(), "violations: {:?}", rep_ev.violations);
        assert_eq!(rep_ev.events, 2);
        assert_eq!(rep_ev.pids, vec![3]);
        assert_eq!(rep_ev.htrace.summaries.len(), 2);
        assert!(rep_ev.render_text().contains("syscall:exit"));
        assert!(rep_ev.render_text().contains("ipc:send"));

        // 1b. M5 `ProbeProvider::IO` (`io:*`) & `fault:iommu_dma` binary probe replay
        let mut ev_dma_map = ProbeEvent::new(
            ProbeProvider::IO,
            probe_id::IO_DMA_MAP,
            ProcessId::new(10).unwrap(),
            DomainId::new(10).unwrap(),
            [0x1000_0000, 32, 0x1, 0],
        );
        ev_dma_map.timestamp_tsc = 3000;
        let mut ev_dma_unmap = ProbeEvent::new(
            ProbeProvider::IO,
            probe_id::IO_DMA_UNMAP,
            ProcessId::new(10).unwrap(),
            DomainId::new(10).unwrap(),
            [0x1000_0000, 32, 0, 0],
        );
        ev_dma_unmap.timestamp_tsc = 3100;
        let mut ev_irq = ProbeEvent::new(
            ProbeProvider::IO,
            probe_id::IO_IRQ_DELIVER,
            ProcessId::new(10).unwrap(),
            DomainId::new(10).unwrap(),
            [0x0018, 0x50, 76, 0],
        );
        ev_irq.timestamp_tsc = 3200;
        let mut ev_iommu_fault = ProbeEvent::new(
            ProbeProvider::FAULT,
            probe_id::FAULT_IOMMU_DMA,
            ProcessId::new(10).unwrap(),
            DomainId::new(10).unwrap(),
            [0x0018, 0xDEAD_0000, 0x6, 0],
        );
        ev_iommu_fault.timestamp_tsc = 3300;
        let mut io_raw = Vec::new();
        io_raw.extend_from_slice(&ev_dma_map.to_bytes());
        io_raw.extend_from_slice(&ev_dma_unmap.to_bytes());
        io_raw.extend_from_slice(&ev_irq.to_bytes());
        io_raw.extend_from_slice(&ev_iommu_fault.to_bytes());
        let rep_io = audit_binary(&io_raw, BinaryKind::Events);
        assert!(rep_io.passed(), "violations: {:?}", rep_io.violations);
        assert_eq!(rep_io.events, 4);
        assert_eq!(rep_io.faults, 1);
        let io_txt = rep_io.render_text();
        assert!(io_txt.contains("io:dma_map"));
        assert!(io_txt.contains("io:dma_unmap"));
        assert!(io_txt.contains("io:irq_deliver"));
        assert!(io_txt.contains("fault:iommu_dma"));

        // 2. Raw AggEntry full (552 B) & summary (40 B)
        let mut tbl = AggregationTable::new();
        assert!(tbl.record(probe_id::SYSCALL_EXIT as u64, 128));
        assert!(tbl.record(probe_id::SYSCALL_EXIT as u64, 512));
        let entry = AggEntry {
            key: probe_id::SYSCALL_EXIT as u64,
            stats: *tbl.get(probe_id::SYSCALL_EXIT as u64).unwrap(),
        };
        let mut full_buf = [0u8; AGG_ENTRY_WIRE_SIZE];
        entry.encode_full(&mut full_buf).unwrap();
        let rep_full = audit_binary(&full_buf, BinaryKind::Full);
        assert!(rep_full.passed(), "violations: {:?}", rep_full.violations);
        assert_eq!(rep_full.htrace.summaries.len(), 1);
        assert_eq!(rep_full.htrace.summaries[0].count, 2);
        assert!(rep_full.render_text().contains("quantize [bin-full] syscall:exit"));

        let mut sum_buf = [0u8; AGG_SUMMARY_WIRE_SIZE];
        entry.encode_summary(&mut sum_buf).unwrap();
        let rep_sum = audit_binary(&sum_buf, BinaryKind::Summary);
        assert!(rep_sum.passed(), "violations: {:?}", rep_sum.violations);
        assert_eq!(rep_sum.htrace.summaries[0].min, 128);
        assert_eq!(rep_sum.htrace.summaries[0].max, 512);

        // 3. Framed mixed binary stream (`HTRACE01`)
        let mut framed = Vec::new();
        framed.extend_from_slice(BINARY_FRAME_MAGIC);
        framed.push(BINARY_TAG_PROBE_EVENT);
        framed.extend_from_slice(&ev1.to_bytes());
        framed.push(BINARY_TAG_AGG_FULL);
        framed.extend_from_slice(&full_buf);
        let rep_framed = audit_binary(&framed, BinaryKind::Auto);
        assert!(rep_framed.passed(), "violations: {:?}", rep_framed.violations);
        assert_eq!(rep_framed.events, 2);

        // 4. Negative binary cases: empty, truncated, corrupt AggEntry (min > max)
        assert!(!audit_binary(&[], BinaryKind::Auto).passed());
        assert!(!audit_binary(&raw_events[..63], BinaryKind::Events).passed());
        let mut bad_full = full_buf;
        bad_full[24..32].copy_from_slice(&9999u64.to_le_bytes()); // min > max
        assert!(!audit_binary(&bad_full, BinaryKind::Full).passed());
    }
}
