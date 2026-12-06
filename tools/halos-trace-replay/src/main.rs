//! Zero-dependency offline deterministic trace-replay & invariant audit CLI
//! for HALOS v0.5.0 serial telemetry logs.
//!
//! Usage:
//! ```text
//! halos-trace-replay [--log <path>] [--expect-milestone <M2|M3|M4|M5>] \
//!                    [--expect-merkle <64-hex>] [--expect-signed] \
//!                    [--format <json|text>]
//! ```
//!
//! Reads from `--log <path>` (or stdin when omitted / `--log -`), parses
//! `[R3-TRACE]`, `[INIT]`, `Security OK`, `SMP OK`, and `BootModuleRegistry OK`
//! lines, validates strictly monotonic per-PID epochs, zero leaked physical
//! frames, exact milestone gate banners, and optional 32-byte BLAKE3 Merkle
//! root, and exits `0` on PASS or non-zero on any invariant violation.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum OutputFormat {
    Json,
    Text,
}

#[derive(Clone, Debug)]
struct CliOptions {
    log_path: Option<PathBuf>,
    expect_milestone: Option<String>,
    expect_merkle: Option<String>,
    expect_signed: bool,
    format: OutputFormat,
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
        let smp_str = self.smp_online.map_or_else(
            || "null".to_owned(),
            |(on, tot)| format!("\"{on}/{tot}\""),
        );
        let security_str = self
            .security_line
            .as_ref()
            .map_or_else(|| "null".to_owned(), |s| format!("\"{}\"", json_escape(s)));
        let violations_str = self
            .violations
            .iter()
            .map(|v| format!("\"{}\"", json_escape(v)))
            .collect::<Vec<_>>()
            .join(", ");

        format!(
            "{{\n  \"status\": \"{status}\",\n  \"events\": {},\n  \"pids\": [{pids_str}],\n  \"faults\": {},\n  \"core_recoveries\": {},\n  \"leaked_frames\": {leaked_str},\n  \"milestone\": {milestone_str},\n  \"milestone_gates\": {milestone_gates_str},\n  \"merkle_root\": {merkle_str},\n  \"smp\": {smp_str},\n  \"security\": {security_str},\n  \"signed_boot\": {},\n  \"violations\": [{violations_str}]\n}}",
            self.events,
            self.faults,
            self.core_recoveries,
            self.signed_boot,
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
    "Usage: halos-trace-replay [--log <path>] [--expect-milestone <M2|M3|M4|M5>] \
     [--expect-merkle <64-hex>] [--expect-signed] [--format <json|text>]"
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliOptions, String> {
    let mut iter = args.into_iter();
    let _prog = iter.next();

    let mut log_path = None;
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
            "--expect-milestone" => {
                let m = iter
                    .next()
                    .ok_or_else(|| format!("missing milestone after {arg}\n{}", usage()))?;
                if !matches!(m.as_str(), "M2" | "M3" | "M4" | "M5") {
                    return Err(format!(
                        "unsupported --expect-milestone '{m}' (expected M2, M3, M4, or M5)"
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

    Ok(CliOptions {
        log_path,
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

fn expected_gates_for(milestone: &str) -> Option<u64> {
    match milestone {
        "M2" => Some(4),
        "M3" => Some(6),
        "M4" => Some(3),
        "M5" => Some(3),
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
    let mut violations = Vec::new();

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

        // Column-0 cold-reboot banner resets per-boot epoch and fault/recovery counters.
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
                // M4/M5 TRACE_M4_MERKLE_ROOT (0x6010): 32-byte BLAKE3 Merkle root as 4 LE u64s
                if event_id == 0x6010 {
                    merkle_root = Some(merkle_hex_from_words(args));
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

        if line.starts_with("BootModuleRegistry OK (") && line.contains("Ed25519-signed") {
            signed_boot = true;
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
            } else if let Some(tail) = line.strip_prefix("[INIT] === MILESTONE ") {
                let parts: Vec<&str> = tail.split_whitespace().collect();
                let parsed_banner = parts.len() >= 6
                    && parts[1] == "ALL"
                    && parts[3] == "EXIT"
                    && parts[4] == "GATES"
                    && parts[5] == "PASSED"
                    && parse_u64_auto(parts[2]).is_some();
                if parsed_banner {
                    milestone = Some(parts[0].to_owned());
                    milestone_gates = parse_u64_auto(parts[2]);
                } else {
                    violations.push(format!(
                        "line {line_no}: malformed [INIT] milestone completion banner: {line}"
                    ));
                }

                if let Some(lf) = extract_kv_u64(line, "leaked_frames=") {
                    leaked_frames = Some(lf);
                    if lf != 0 {
                        violations.push(format!(
                            "line {line_no}: leaked physical frames detected (leaked_frames={lf})"
                        ));
                    }
                } else {
                    violations.push(format!(
                        "line {line_no}: milestone completion banner missing leaked_frames field"
                    ));
                }

                match extract_kv_u64(line, "faults=") {
                    Some(bf) => banner_faults = Some(bf),
                    None => violations.push(format!(
                        "line {line_no}: milestone completion banner missing faults field"
                    )),
                }

                match extract_kv_u64(line, "core_recoveries=") {
                    Some(bc) => banner_core_recoveries = Some(bc),
                    None => violations.push(format!(
                        "line {line_no}: milestone completion banner missing core_recoveries field"
                    )),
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
        violations.push("expected Ed25519-signed boot bundle, but log did not report Ed25519-signed BootModuleRegistry".to_owned());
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
        violations,
    }
}

fn run(opts: CliOptions) -> Result<bool, String> {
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

    let report = audit_log(&log_text, &opts);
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
    use super::*;

    fn default_opts() -> CliOptions {
        CliOptions {
            log_path: None,
            expect_milestone: None,
            expect_merkle: None,
            expect_signed: false,
            format: OutputFormat::Json,
        }
    }

    const SAMPLE_M2_LOG: &str = "\
HALOS x86_64 booting via Xen PVH direct boot ABI...
Security OK (SMEP=true SMAP=true UMIP=true PGE=true PCIDE=false MD_CLEAR=true)
SMP OK (online=4/4 CPUs)
BootModuleRegistry OK (6 BLAKE3-verified entries, Ed25519-signed pubkey=d75a9801..511a)
[INIT] Ring-3 sentinel-core launched (pid=1, epoch=1, CR3=0x100000, entry=0x400000)
  [R3-TRACE] pid=1 ep=1 event=0x1001 args=[0x1, 0x2, 0x3, 0x4]
  [R3-TRACE] pid=3 ep=1 event=0x2001 args=[0x0, 0x0, 0x0, 0x0]
[INIT] Ring-3 hardware fault isolated: pid=1 epoch=1 kind=IllegalInstruction rip=0x401234 cr2=0x0
[INIT] GATE 4 BLAKE3 Core Recovery OK: pid=1 epoch 1 -> 2 (CR3=0x200000, sibling processes untouched)
  [R3-TRACE] pid=1 ep=2 event=0x10ff args=[0x4, 0x0, 0x0, 0x0]
[INIT] === MILESTONE M2 ALL 4 EXIT GATES PASSED === (slices=42, preempts=1, faults=1, core_recoveries=1, live_procs_reaped=3, leaked_frames=0, syscalls=120)
";

    const SAMPLE_M4_LOG: &str = "\
Security OK (SMEP=true SMAP=true UMIP=true PGE=true PCIDE=false MD_CLEAR=true)
SMP OK (online=4/4 CPUs)
  [R3-TRACE] pid=1 ep=1 event=0x6010 args=[0x0807060504030201, 0x100f0e0d0c0b0a09, 0x1817161514131211, 0x201f1e1d1c1b1a19]
[INIT] Ring-3 hardware fault isolated: pid=4 epoch=1 kind=IllegalInstruction rip=0x402000 cr2=0x0
  [R3-TRACE] pid=4 ep=2 event=0x6020 args=[0x1, 0x2, 0x0, 0x0]
  [R3-TRACE] pid=1 ep=1 event=0x60ff args=[0x3, 0x0, 0x0, 0x0]
[INIT] === MILESTONE M4 ALL 3 EXIT GATES PASSED === (slices=90, preempts=0, faults=1, core_recoveries=0, live_procs_reaped=4, leaked_frames=0, syscalls=310)
";

    #[test]
    fn valid_m2_signed_log_passes_all_invariants() {
        let mut opts = default_opts();
        opts.expect_milestone = Some("M2".to_owned());
        opts.expect_signed = true;

        let rep = audit_log(SAMPLE_M2_LOG, &opts);
        assert!(rep.passed(), "violations: {:?}", rep.violations);
        assert_eq!(rep.events, 3);
        assert_eq!(rep.pids, vec![1, 3]);
        assert_eq!(rep.faults, 1);
        assert_eq!(rep.core_recoveries, 1);
        assert_eq!(rep.leaked_frames, Some(0));
        assert_eq!(rep.smp_online, Some((4, 4)));
        assert!(rep.signed_boot);
    }

    #[test]
    fn valid_m3_m4_m5_logs_and_merkle_check_pass() {
        let expected_merkle =
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let mut opts = default_opts();
        opts.expect_milestone = Some("M4".to_owned());
        opts.expect_merkle = Some(expected_merkle.to_owned());

        let rep = audit_log(SAMPLE_M4_LOG, &opts);
        assert!(rep.passed(), "violations: {:?}", rep.violations);
        assert_eq!(rep.merkle_root.as_deref(), Some(expected_merkle));

        let m3_log = "  [R3-TRACE] pid=1 ep=1 event=0x50ff args=[0x0, 0x0, 0x0, 0x0]\n\
                      [INIT] === MILESTONE M3 ALL 6 EXIT GATES PASSED === (slices=10, preempts=0, faults=0, core_recoveries=0, live_procs_reaped=5, leaked_frames=0, syscalls=50)\n";
        let mut m3_opts = default_opts();
        m3_opts.expect_milestone = Some("M3".to_owned());
        assert!(audit_log(m3_log, &m3_opts).passed());

        let m5_log = "  [R3-TRACE] pid=1 ep=1 event=0x70ff args=[0x0, 0x0, 0x0, 0x0]\n\
                      [INIT] === MILESTONE M5 ALL 3 EXIT GATES PASSED === (slices=20, preempts=0, faults=0, core_recoveries=0, live_procs_reaped=6, leaked_frames=0, syscalls=80)\n";
        let mut m5_opts = default_opts();
        m5_opts.expect_milestone = Some("M5".to_owned());
        assert!(audit_log(m5_log, &m5_opts).passed());
    }

    #[test]
    fn rejects_epoch_regression_leaked_frames_and_wrong_merkle() {
        // 1. Epoch regression: pid=1 jumps from ep=2 backwards to ep=1
        let regressed = format!(
            "{SAMPLE_M2_LOG}  [R3-TRACE] pid=1 ep=1 event=0x9999 args=[0x0, 0x0, 0x0, 0x0]\n"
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

        // 2. Non-zero leaked_frames
        let leaked = SAMPLE_M2_LOG.replace("leaked_frames=0", "leaked_frames=7");
        let rep_leak = audit_log(&leaked, &default_opts());
        assert!(!rep_leak.passed());
        assert_eq!(rep_leak.leaked_frames, Some(7));

        // 3. Wrong milestone expectation
        let mut wrong_ms = default_opts();
        wrong_ms.expect_milestone = Some("M5".to_owned());
        assert!(!audit_log(SAMPLE_M2_LOG, &wrong_ms).passed());

        // 4. Wrong Merkle root expectation
        let mut wrong_mk = default_opts();
        wrong_mk.expect_merkle = Some("ff".repeat(32));
        assert!(!audit_log(SAMPLE_M4_LOG, &wrong_mk).passed());
    }

    #[test]
    fn fail_closed_on_empty_errors_spoofed_banners_and_missing_fault_lines() {
        // 1. Empty log must FAIL closed.
        let rep_empty = audit_log("", &default_opts());
        assert!(!rep_empty.passed());

        // 2. Column-0 ERROR: or [INIT] ERROR: must FAIL closed.
        let err_log = format!(
            "{SAMPLE_M2_LOG}ERROR: PVH boot module bundle verification failed: UnsignedBundleRejected\n"
        );
        assert!(!audit_log(&err_log, &default_opts()).passed());

        let init_err_log = format!(
            "{SAMPLE_M2_LOG}[INIT] ERROR: physical frame leak detected (before=100, after=99, delta=1)\n"
        );
        assert!(!audit_log(&init_err_log, &default_opts()).passed());

        // 3. Spoofed indented Ring-0 banner must NOT be accepted.
        let spoofed_signed = SAMPLE_M2_LOG
            .replace("BootModuleRegistry OK (", "  BootModuleRegistry OK (");
        let mut signed_opts = default_opts();
        signed_opts.expect_signed = true;
        assert!(!audit_log(&spoofed_signed, &signed_opts).passed());

        let spoofed_milestone = concat!(
            "  [R3-TRACE] pid=1 ep=1 event=0x1001 args=[0x1, 0x2, 0x3, 0x4]\n",
            "  [INIT] === MILESTONE M2 ALL 4 EXIT GATES PASSED === (slices=1, preempts=0, faults=0, core_recoveries=0, live_procs_reaped=1, leaked_frames=0, syscalls=1)\n",
        );
        let mut m2_opts = default_opts();
        m2_opts.expect_milestone = Some("M2".to_owned());
        assert!(!audit_log(spoofed_milestone, &m2_opts).passed());

        // 4. Missing fault line when banner claims faults=1 must FAIL closed (no bypass!).
        let missing_fault = "  [R3-TRACE] pid=1 ep=1 event=0x1001 args=[0x1, 0x2, 0x3, 0x4]\n\
[INIT] === MILESTONE M2 ALL 4 EXIT GATES PASSED === (slices=1, preempts=0, faults=1, core_recoveries=0, live_procs_reaped=1, leaked_frames=0, syscalls=1)\n";
        assert!(!audit_log(missing_fault, &default_opts()).passed());

        // 5. Anchored extract_kv_u64 must NOT match "step=" when searching for "ep=".
        assert_eq!(extract_kv_u64("pid=1 step=99 event=0x1", "ep="), None);
        assert_eq!(extract_kv_u64("pid=1 step=99 ep=2 event=0x1", "ep="), Some(2));
    }

    #[test]
    fn two_boot_cold_reboot_m4_log_passes_cleanly() {
        let two_boot_m4 = "\
HALOS x86_64 booting via Xen PVH direct boot ABI...
Security OK (SMEP=true SMAP=true UMIP=true PGE=true PCIDE=false MD_CLEAR=true)
SMP OK (online=4/4 CPUs)
  [R3-TRACE] pid=1 ep=1 event=0x6010 args=[0x0807060504030201, 0x100f0e0d0c0b0a09, 0x1817161514131211, 0x201f1e1d1c1b1a19]
[INIT] Ring-3 hardware fault isolated: pid=4 epoch=1 kind=IllegalInstruction rip=0x402000 cr2=0x0
  [R3-TRACE] pid=4 ep=2 event=0x6020 args=[0x1, 0x2, 0x0, 0x0]
[INIT] === MILESTONE M4 ALL 3 EXIT GATES PASSED === (slices=90, preempts=0, faults=1, core_recoveries=0, live_procs_reaped=4, leaked_frames=0, syscalls=310)
HALOS x86_64 booting via Xen PVH direct boot ABI...
Security OK (SMEP=true SMAP=true UMIP=true PGE=true PCIDE=false MD_CLEAR=true)
SMP OK (online=4/4 CPUs)
  [R3-TRACE] pid=4 ep=1 event=0x6030 args=[0x0, 0x0, 0x0, 0x0]
  [R3-TRACE] pid=1 ep=1 event=0x6010 args=[0x0807060504030201, 0x100f0e0d0c0b0a09, 0x1817161514131211, 0x201f1e1d1c1b1a19]
[INIT] === MILESTONE M4 ALL 3 EXIT GATES PASSED === (slices=40, preempts=0, faults=0, core_recoveries=0, live_procs_reaped=4, leaked_frames=0, syscalls=150)
";
        let mut opts = default_opts();
        opts.expect_milestone = Some("M4".to_owned());
        opts.expect_merkle = Some(
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20".to_owned(),
        );
        let rep = audit_log(two_boot_m4, &opts);
        assert!(rep.passed(), "violations: {:?}", rep.violations);
        assert_eq!(rep.events, 4);
        assert_eq!(rep.faults, 1);
        assert_eq!(rep.core_recoveries, 0);
        assert_eq!(rep.leaked_frames, Some(0));
    }
}
