#!/usr/bin/env bash
# Automated Milestone M4 2-Boot Real Disk Persistence & Ring-3 Driver Crash-Isolation Proof:
#   Boot 1 (fresh 1 MiB zeroed disk.img):
#     - Ring-3 virtio-blk (Epoch 1) initializes VirtIO 1.2 PCIe via CAP_MMIO + CAP_DMA
#     - Ring-3 vfs-svc formats superblock, runs CoW Merkle transactions + torn tail,
#       flushes WAL + Superblock via VIRTIO_BLK_T_FLUSH
#     - Ring-3 virtio-blk (Epoch 1) crashes (#UD) -> kernel resets device, revokes MMIO/DMA ->
#       Sentinel-Core restarts virtio-blk at Epoch 2 -> vfs-svc proves StaleEpoch on old cap,
#       rebinds, and verifies full disk reload -> leaked_frames=0!
#   Boot 2 (COLD QEMU REBOOT against the EXACT SAME disk.img):
#     - Ring-3 vfs-svc reads Superblock + WAL blocks from real disk.img via virtio-blk,
#       sweeps torn tail + discards uncommitted tx, recovers EXACT SAME 32-byte BLAKE3
#       Merkle root as Boot 1, passes scrub() + verify_invariants(), checkpoints WAL ->
#       leaked_frames=0!
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

BUNDLE="$REPO_ROOT/target/halos-m4-bundle.img"
DISK_IMG="${HALOS_M4_DISK:-$REPO_ROOT/target/m4-disk.img}"
SMP_CPUS="${HALOS_QEMU_SMP:-4}"
NO_KVM="${HALOS_NO_KVM:-0}"

if [ "${HALOS_SKIP_BUNDLE_BUILD:-0}" != "1" ]; then
  "$REPO_ROOT/scripts/build_m4_bundle.sh"
elif [ ! -f "$BUNDLE" ]; then
  echo "FAIL: HALOS_SKIP_BUNDLE_BUILD=1 but missing $BUNDLE" >&2
  exit 1
fi

rm -f "$DISK_IMG"
truncate -s 1M "$DISK_IMG"

LOG1="$(mktemp)"
LOG2="$(mktemp)"
trap 'rm -f "$LOG1" "$LOG2"' EXIT

MODE_LABEL="KVM"
if [ "$NO_KVM" = "1" ]; then
  MODE_LABEL="TCG"
fi

echo "=== M4 Boot 1 (${MODE_LABEL}, -smp ${SMP_CPUS}, fresh 1 MiB ${DISK_IMG}) ==="
HALOS_NO_KVM="$NO_KVM" \
HALOS_QEMU_SMP="$SMP_CPUS" \
HALOS_DISK="$DISK_IMG" \
HALOS_INITRD="$BUNDLE" \
  cargo +nightly kernel-run | tee "$LOG1"

echo ""
echo "=== M4 Boot 2 (${MODE_LABEL}, -smp ${SMP_CPUS}, COLD REBOOT on SAME ${DISK_IMG}) ==="
HALOS_NO_KVM="$NO_KVM" \
HALOS_QEMU_SMP="$SMP_CPUS" \
HALOS_DISK="$DISK_IMG" \
HALOS_INITRD="$BUNDLE" \
  cargo +nightly kernel-run | tee "$LOG2"

echo ""
echo "=== Auditing Boot 1 vs Boot 2 Persistence, Crash Isolation & Zero Frame Leaks ==="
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
    if "MILESTONE M4 ALL 3 EXIT GATES PASSED" not in text:
        sys.exit(f"FAIL ({label}): missing MILESTONE M4 ALL 3 EXIT GATES PASSED")
    if "leaked_frames=0" not in text:
        sys.exit(f"FAIL ({label}): leaked_frames != 0")
    m_disp = re.search(r"cpu_dispatches=\[(\d+),(\d+),(\d+),(\d+)\],\s*online_cpus=(\d+)", text)
    if not m_disp:
        sys.exit(f"FAIL ({label}): missing cpu_dispatches=[...] summary")
    counts = [int(m_disp.group(i)) for i in range(1, 5)]
    if expected_smp >= 2 and sum(counts[1:]) == 0:
        sys.exit(f"FAIL ({label}): 0 AP dispatches in {expected_smp}-core boot (cpu_dispatches={counts})")

check_common(log1, "Boot 1")
check_common(log2, "Boot 2")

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

print(f"  [PASS] Boot 1 + Boot 2 SMP={expected_smp}/{expected_smp}, leaked_frames=0")
print(f"  [PASS] Boot 1 Ring-3 virtio-blk #UD crash isolated & restarted Epoch 1 -> 2 (StaleEpoch proved)")
print(f"  [PASS] Boot 2 cold-reboot WAL replay + torn-tail sweep exact 32-byte BLAKE3 Merkle root:")
print(f"         {root1}")
PY
