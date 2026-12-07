#!/usr/bin/env bash
# HALOS v0.6.0 Unified 2-Boot Real Disk Persistence, Driver Crash-Isolation,
# CoreRecovery & Qualification Proof (`verify_m4_persistence.sh`):
#
#   Uses the ONE unified multi-service qualification bundle built by
#   `scripts/build_system_bundle.sh --profile qual --release --fault-injection`
#   (signed with 136-byte `HLOSSIG2 --qual` and non-blocklisted ephemeral key):
#
#   Boot 1 (fresh 1 MiB zeroed disk.img, `--features require-signed-boot`):
#     - All 13 services boot concurrently on 4-core SMP via live `CoreController`
#     - Unprivileged Ring-3 `apps/qual-runner` (`DomainId(15)`) drives Suites 0–5:
#       native + Rune stackless/stackful + cross-ASLR rehydration, VFS format +
#       CoW Merkle transactions + torn tail + `virtio-blk` `#UD` crash-isolation
#       & `StaleEpoch` rebind, OTP Group 2/3 supervision + `policy_v2.unit`
#       hot-swap + `CoreRecovery` (`Epoch 1 -> 2` with 0 lost worker faults),
#       HTrace `v1 -> v2` hot-swap + scope confinement + revocation, and
#       authorized `CapInvoke::SYSTEM_SHUTDOWN (0x30)` -> `leaked_frames=0`!
#   Boot 2 (COLD QEMU REBOOT against the EXACT SAME disk.img):
#     - Ring-3 `vfs-svc` replays WAL + sweeps torn tail + discards uncommitted tx,
#       recovers the EXACT SAME 32-byte BLAKE3 Merkle root as Boot 1, passes
#       `scrub()` + `verify_invariants()`, checkpoints WAL (`0x7150`), and runs
#       all remaining suites + `CoreRecovery` -> `leaked_frames=0`!
#   Audit:
#     - Verifies Boot 1 vs Boot 2 exact 32-byte Merkle root equality, SMP AP
#       dispatches > 0, `leaked_frames=0`, `core_recoveries=1`, and offline
#       `halos-trace-replay --expect-milestone QUAL --expect-signed` on BOTH boots.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
BUNDLE="${HALOS_QUAL_BUNDLE:-$REPO_ROOT/target/halos-system-bundle-qual.signed.img}"
PUB_FILE="${HALOS_QUAL_PUB_FILE:-$REPO_ROOT/target/halos-system-bundle-qual.pub}"
# Deterministic non-blocklisted ephemeral seed (never in `halos_sign::BLOCKLISTED_PUBKEYS`)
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
truncate -s 1M "$DISK_IMG"

LOG1="$(mktemp)"
LOG2="$(mktemp)"
trap 'rm -f "$LOG1" "$LOG2"' EXIT

MODE_LABEL="KVM"
if [ "$NO_KVM" = "1" ]; then
  MODE_LABEL="TCG"
fi

echo "=== Unified Qual Boot 1 (${MODE_LABEL}, -smp ${SMP_CPUS}, fresh 1 MiB ${DISK_IMG}, signed HLOSSIG2) ==="
HALOS_BOOT_PUBKEY_HEX="$BOOT_PUBKEY_HEX" \
HALOS_NO_KVM="$NO_KVM" \
HALOS_QEMU_SMP="$SMP_CPUS" \
HALOS_DISK="$DISK_IMG" \
HALOS_INITRD="$BUNDLE" \
  cargo +nightly kernel-run --release --features require-signed-boot | tee "$LOG1"

echo ""
echo "=== Unified Qual Boot 2 (${MODE_LABEL}, -smp ${SMP_CPUS}, COLD REBOOT on SAME ${DISK_IMG}) ==="
HALOS_BOOT_PUBKEY_HEX="$BOOT_PUBKEY_HEX" \
HALOS_NO_KVM="$NO_KVM" \
HALOS_QEMU_SMP="$SMP_CPUS" \
HALOS_DISK="$DISK_IMG" \
HALOS_INITRD="$BUNDLE" \
  cargo +nightly kernel-run --release --features require-signed-boot | tee "$LOG2"

echo ""
echo "=== Auditing Boot 1 vs Boot 2 Persistence, CoreRecovery, Crash Isolation & Zero Frame Leaks ==="
python3 - "$LOG1" "$LOG2" "$SMP_CPUS" <<'PY'
import pathlib, re, sys

log1 = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
log2 = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
expected_smp = int(sys.argv[3])

def extract_merkle(text, label):
    m = re.search(r'event=0x6010 args=\[(0x[0-9a-f]+), (0x[0-9a-f]+), (0x[0-9a-f]+), (0x[0-9a-f]+)\]', text)
    if not m:
        sys.exit(f"FAIL ({label}): missing TRACE_M4_MERKLE_ROOT (0x6010)")
    words = [int(m.group(i), 16) for i in range(1, 5)]
    digest = b"".join(w.to_bytes(8, "little") for w in words).hex()
    return digest, words

def check_common(text, label):
    if f"SMP OK (online={expected_smp}/{expected_smp} CPUs)" not in text:
        sys.exit(f"FAIL ({label}): expected SMP online={expected_smp}/{expected_smp}")
    if "PCIe VirtIO-Blk OK" not in text:
        sys.exit(f"FAIL ({label}): missing PCIe VirtIO-Blk discovery log")
    if "HLOSSIG2 Ed25519 pubkey=" not in text or "qual=true)" not in text:
        sys.exit(f"FAIL ({label}): missing HLOSSIG2 qual=true BootModuleRegistry banner")
    if "event=0x60ff " not in text:
        sys.exit(f"FAIL ({label}): missing qual-runner ALL_PASSED trace (0x60ff)")
    m_v5 = re.search(
        r"event=0x6060 args=\[(0x[0-9a-f]+), (0x[0-9a-f]+), (0x[0-9a-f]+), (0x[0-9a-f]+)\]",
        text,
    )
    if not m_v5:
        sys.exit(f"FAIL ({label}): missing TRACE_M5_VIRTIO_SUITE_OK (0x6060)")
    blk_ios = int(m_v5.group(1), 16)
    spin_iters = int(m_v5.group(2), 16)
    drv_mask = int(m_v5.group(3), 16)
    htrace_port = int(m_v5.group(4), 16)
    if blk_ios < 10_000 or spin_iters != 0 or drv_mask != 0xF:
        sys.exit(
            f"FAIL ({label}): invalid M5 VirtIO suite stats "
            f"(blk_ios={blk_ios}, spin_iters={spin_iters}, drv_mask={drv_mask:#x}, htrace_port={htrace_port})"
        )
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

c1, r1 = check_common(log1, "Boot 1")
c2, r2 = check_common(log2, "Boot 2")

if "event=0x6011 " not in log1:
    sys.exit("FAIL (Boot 1): missing TRACE_M4_BOOT1_FORMATTED (0x6011)")
if "event=0x6020 " not in log1:
    sys.exit("FAIL (Boot 1): missing TRACE_M4_GATE2_BLK_CRASH_RECOVERED (0x6020)")
if "event=0x6030 " not in log2:
    sys.exit("FAIL (Boot 2): missing TRACE_M4_BOOT2_RECOVERED (0x6030)")
if "event=0x7150 " not in log2:
    sys.exit("FAIL (Boot 2): missing TRACE_VFS_CHECKPOINTED (0x7150)")

root1, _ = extract_merkle(log1, "Boot 1")
root2, _ = extract_merkle(log2, "Boot 2")

if root1 != root2:
    sys.exit(f"FAIL: Boot 1 Merkle root ({root1}) != Boot 2 Merkle root ({root2})")

print(f"  [PASS] Boot 1 + Boot 2 SMP={expected_smp}/{expected_smp}, leaked_frames=0, core_recoveries=({r1}, {r2})")
print(f"  [PASS] Boot 1 dispatches={c1}, Boot 2 dispatches={c2}")
print(f"  [PASS] Boot 1 + Boot 2 M5 VirtIO 1.2 suite: 10,000 pipelined 4 KiB I/Os (0 spins), live RNG + multiport Console + Net")
print(f"  [PASS] Boot 1 Ring-3 virtio-blk #UD crash isolated & restarted Epoch 1 -> 2 (StaleEpoch proved)")
print(f"  [PASS] Boot 2 cold-reboot WAL replay + torn-tail sweep exact 32-byte BLAKE3 Merkle root:")
print(f"         {root1}")
PY

echo ""
echo "=== Offline Deterministic Trace-Replay Audit (Boot 1 & Boot 2, --expect-milestone QUAL --expect-signed) ==="
"$TRACE_REPLAY" --log "$LOG1" --expect-milestone QUAL --expect-signed --format text
echo ""
"$TRACE_REPLAY" --log "$LOG2" --expect-milestone QUAL --expect-signed --format text
