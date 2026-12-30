#!/usr/bin/env bash
# HALOS v0.6.0 Unified 2-Boot Real Disk Persistence, Mid-Tx Crash Recovery,
# CoreRecovery, & Binary `HTRACE02` Offline Replay Proof (`verify_m4_persistence.sh`):
#
#   Uses the ONE unified multi-service qualification bundle built by
#   `scripts/build_system_bundle.sh --profile qual --release --fault-injection`
#   (signed with 136-byte `HLOSSIG2 --qual` and non-blocklisted ephemeral key):
#
#   Boot 1 (fresh 16 MiB zeroed disk.img, `--features require-signed-boot`):
#     - All 16 services boot concurrently on 4-core VT-d KVM via live `CoreController`
#     - Unprivileged Ring-3 `apps/qual-runner` (`DomainId(15)`) drives Suites 0–5:
#       autonomous `trace-svc` binary `HTRACE02` streaming, native+Rune cross-ASLR
#       rehydration, production 4 KiB CoW Merkle `vfs-svc` (64 B / 4 KiB / 64 KiB,
#       snapshots, `ProveFile`, `Scrub`, `Checkpoint`, cross-domain & post-`Revoke`
#       Ring-0 `0x25` denial, live mid-tx `virtio-blk` `#UD` crash + transparent
#       `epoch + 1` commit), M5 VirtIO 1.2 (10,000 pipelined I/Os on blocks 3584..3684,
#       RNG, Console `WriteHtrace` alt-client rejection, Net SLIRP ARP), OTP +
#       policy hot-swap + `CoreRecovery`, HTrace `v1 -> v2 -> trap` hot-swaps +
#       transactional rollback + process-scoped confinement + revocation, and
#       authorized `CapInvoke::SYSTEM_SHUTDOWN (0x30)` -> `leaked_frames=0`!
#   Boot 2 (COLD QEMU REBOOT against the EXACT SAME 16 MiB disk.img):
#     - Ring-3 `vfs-svc` mounts `SuperblockV2` + replays WAL, recovers the EXACT
#       SAME 32-byte BLAKE3 Merkle root as Boot 1, verifies all multi-block files,
#       snapshots, `ProveFile`, and `Scrub`, writes `FileId(5)` + `Checkpoint`, and
#       runs all remaining suites -> `leaked_frames=0`!
#   Audit:
#     - Asserts ZERO `[R3-TRACE]` bytes on COM1 UART for BOTH boots (`QA-033 §3a`).
#     - Runs decoupled binary `halos-trace-replay` over BOTH `HTRACE02` streams
#       (`--manifest "$BUNDLE"` + all 3 compiled `.unit`s + `--expect-profile qual`)
#       proving BLAKE3 integrity, bit-for-bit offline `TraceProbeEngine` histogram
#       & `vm_trap_drops` parity, and exact Boot 1 == Boot 2 32-byte Merkle root!
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
WORK_DIR="$REPO_ROOT/target/system-bundle-qual"
BUNDLE="${HALOS_QUAL_BUNDLE:-$REPO_ROOT/target/halos-system-bundle-qual.signed.img}"
PUB_FILE="${HALOS_QUAL_PUB_FILE:-$REPO_ROOT/target/halos-system-bundle-qual.pub}"
SIGN_SEED="${HALOS_QUAL_SIGN_SEED:-a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0fedcba9876543210}"
DISK_IMG="${HALOS_M4_DISK:-$REPO_ROOT/target/m4-disk.img}"
SMP_CPUS="${HALOS_QEMU_SMP:-4}"
NO_KVM="${HALOS_NO_KVM:-0}"

if [ "${HALOS_SKIP_BUNDLE_BUILD:-0}" != "1" ]; then
  "$REPO_ROOT/scripts/build_system_bundle.sh" \
    --profile qual \
    --release \
    --fault-injection \
    --sign-seed "$SIGN_SEED" \
    --out-pub "$PUB_FILE" \
    --out "$BUNDLE"
elif [ ! -f "$BUNDLE" ] || [ ! -f "$PUB_FILE" ]; then
  echo "FAIL: HALOS_SKIP_BUNDLE_BUILD=1 but missing $BUNDLE or $PUB_FILE" >&2
  exit 1
fi

BOOT_PUBKEY_HEX="$(tr -d '[:space:]' < "$PUB_FILE")"

# Ensure release halos-trace-replay is built (--locked)
cargo +nightly build \
  --manifest-path "$REPO_ROOT/tools/halos-trace-replay/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  --release \
  --locked >/dev/null
TRACE_REPLAY="$REPO_ROOT/tools/halos-trace-replay/target/${HOST_TRIPLE}/release/halos-trace-replay"

rm -f "$DISK_IMG"
truncate -s 16M "$DISK_IMG"

LOG1="$(mktemp)"
LOG2="$(mktemp)"
HTRACE1="$(mktemp /tmp/halos-qual-boot1.XXXXXX.htrace02)"
HTRACE2="$(mktemp /tmp/halos-qual-boot2.XXXXXX.htrace02)"
JSON1="$(mktemp)"
JSON2="$(mktemp)"
trap 'rm -f "$LOG1" "$LOG2" "$HTRACE1" "$HTRACE2" "$JSON1" "$JSON2"' EXIT

MODE_LABEL="KVM"
if [ "$NO_KVM" = "1" ]; then
  MODE_LABEL="TCG"
fi

echo "=== Unified Qual Boot 1 (${MODE_LABEL}, -smp ${SMP_CPUS}, fresh 16 MiB ${DISK_IMG}, signed HLOSSIG2) ==="
HALOS_BOOT_PUBKEY_HEX="$BOOT_PUBKEY_HEX" \
HALOS_NO_KVM="$NO_KVM" \
HALOS_QEMU_SMP="$SMP_CPUS" \
HALOS_DISK="$DISK_IMG" \
HALOS_HTRACE_OUT="$HTRACE1" \
HALOS_INITRD="$BUNDLE" \
  cargo +nightly kernel-run --release --features require-signed-boot | tee "$LOG1"

echo ""
echo "=== Unified Qual Boot 2 (${MODE_LABEL}, -smp ${SMP_CPUS}, COLD REBOOT on SAME 16 MiB ${DISK_IMG}) ==="
HALOS_BOOT_PUBKEY_HEX="$BOOT_PUBKEY_HEX" \
HALOS_NO_KVM="$NO_KVM" \
HALOS_QEMU_SMP="$SMP_CPUS" \
HALOS_DISK="$DISK_IMG" \
HALOS_HTRACE_OUT="$HTRACE2" \
HALOS_INITRD="$BUNDLE" \
  cargo +nightly kernel-run --release --features require-signed-boot | tee "$LOG2"

echo ""
echo "=== Offline Binary HTRACE02 Replay & Bit-for-Bit TraceProbeEngine Parity (Boot 1 & Boot 2) ==="
UNIT_ARGS=(
  --unit "${WORK_DIR}/trace_syscall_latency.unit"
  --unit "${WORK_DIR}/trace_ipc_audit.unit"
  --unit "${WORK_DIR}/trace_trap_rollback.unit"
)

"$TRACE_REPLAY" \
  --stream "$HTRACE1" \
  --manifest "$BUNDLE" \
  "${UNIT_ARGS[@]}" \
  --expect-profile qual \
  --expect-usdt 0x6011 \
  --expect-usdt 0x6020 \
  --format json > "$JSON1"

"$TRACE_REPLAY" \
  --stream "$HTRACE2" \
  --manifest "$BUNDLE" \
  "${UNIT_ARGS[@]}" \
  --expect-profile qual \
  --expect-usdt 0x6030 \
  --format json > "$JSON2"

echo ""
echo "=== Auditing COM1 Zero-[R3-TRACE], Signed Boot, Zero Frame Leaks, & Boot 1 == Boot 2 32-Byte Merkle Root ==="
python3 - "$LOG1" "$LOG2" "$JSON1" "$JSON2" "$SMP_CPUS" <<'PY'
import json, pathlib, re, sys

log1 = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
log2 = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
rep1 = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
rep2 = json.loads(pathlib.Path(sys.argv[4]).read_text(encoding="utf-8"))
expected_smp = int(sys.argv[5])

def check_com1(text: str, label: str):
    if "[R3-TRACE]" in text:
        sys.exit(f"FAIL ({label}): forbidden [R3-TRACE] bytes leaked onto COM1 UART!")
    if f"SMP OK (online={expected_smp}/{expected_smp} CPUs)" not in text:
        sys.exit(f"FAIL ({label}): expected SMP online={expected_smp}/{expected_smp}")
    if "PCIe VirtIO-Blk OK" not in text:
        sys.exit(f"FAIL ({label}): missing PCIe VirtIO-Blk discovery log")
    if "HLOSSIG2 Ed25519 pubkey=" not in text or "qual=true)" not in text:
        sys.exit(f"FAIL ({label}): missing HLOSSIG2 qual=true BootModuleRegistry banner")
    m_shut = re.search(
        r"\[SHUTDOWN\] BSP exiting after authorized SystemShutdown "
        r"\(pid=(\d+), exit_code=(\d+), teardown_ok=(true|false), slices=(\d+), "
        r"preempts=(\d+), faults=(\d+), core_recoveries=(\d+), online_cpus=(\d+), "
        r"cpu_dispatches=\[(\d+),(\d+),(\d+),(\d+)\], leaked_frames=(\d+)\)",
        text,
    )
    if not m_shut:
        sys.exit(f"FAIL ({label}): missing [SHUTDOWN] summary line")
    exit_code = int(m_shut.group(2))
    teardown_ok = m_shut.group(3) == "true"
    core_recoveries = int(m_shut.group(7))
    online_cpus = int(m_shut.group(8))
    counts = [int(m_shut.group(i)) for i in range(9, 13)]
    leaked_frames = int(m_shut.group(13))
    if exit_code != 0 or not teardown_ok or leaked_frames != 0:
        sys.exit(
            f"FAIL ({label}): bad shutdown stats "
            f"(exit_code={exit_code}, teardown_ok={teardown_ok}, leaked_frames={leaked_frames})"
        )
    if core_recoveries < 1:
        sys.exit(f"FAIL ({label}): expected core_recoveries >= 1, got {core_recoveries}")
    if expected_smp >= 2 and (online_cpus < 2 or sum(counts[1:]) == 0):
        sys.exit(f"FAIL ({label}): 0 AP dispatches in {expected_smp}-core boot (cpu_dispatches={counts})")
    return counts, core_recoveries

c1, r1 = check_com1(log1, "Boot 1")
c2, r2 = check_com1(log2, "Boot 2")

for label, rep in (("Boot 1", rep1), ("Boot 2", rep2)):
    if not rep.get("ok"):
        sys.exit(f"FAIL ({label}): halos-trace-replay reported violations: {rep.get('violations')}")
    if not rep.get("offline_replay_enabled") or rep.get("offline_snapshots_matched", 0) < 3:
        sys.exit(f"FAIL ({label}): expected >=3 bit-for-bit offline TraceProbeEngine snapshot matches, got {rep}")

root1 = rep1.get("merkle_root_hex")
root2 = rep2.get("merkle_root_hex")
if not root1 or len(root1) != 64 or root1 != root2:
    sys.exit(f"FAIL: Boot 1 Merkle root ({root1}) != Boot 2 Merkle root ({root2})")

print(f"  [PASS] 0 [R3-TRACE] bytes on COM1 UART across Boot 1 & Boot 2")
print(f"  [PASS] Boot 1 + Boot 2 SMP={expected_smp}/{expected_smp}, leaked_frames=0, core_recoveries=({r1}, {r2})")
print(f"  [PASS] Boot 1 dispatches={c1}, Boot 2 dispatches={c2}")
print(
    f"  [PASS] Binary HTRACE02 Boot 1: frames={rep1['frames_verified']}, events={rep1['probe_events_total']}, "
    f"offline_snaps={rep1['offline_snapshots_matched']}, hot_swaps={rep1['unit_hot_swaps']}, "
    f"vm_trap_drops={rep1['total_vm_trap_drops']}, symbols={rep1['unique_services_resolved']}"
)
print(
    f"  [PASS] Binary HTRACE02 Boot 2: frames={rep2['frames_verified']}, events={rep2['probe_events_total']}, "
    f"offline_snaps={rep2['offline_snapshots_matched']}, hot_swaps={rep2['unit_hot_swaps']}, "
    f"vm_trap_drops={rep2['total_vm_trap_drops']}, symbols={rep2['unique_services_resolved']}"
)
print(f"  [PASS] Boot 1 == Boot 2 cold-reboot exact 32-byte BLAKE3 Merkle root:")
print(f"         {root1}")
PY

echo ""
"$TRACE_REPLAY" --stream "$HTRACE1" --manifest "$BUNDLE" "${UNIT_ARGS[@]}" --expect-profile qual --format text
