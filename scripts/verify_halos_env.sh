#!/usr/bin/env bash
# Portable 11-gate HALOS v0.6.0 local verification harness:
#   1. Host workspace unit + RFC 8032 Ed25519 + adversarial fuzz tests & ALL 4 tools
#      (`halos-runec`, `mkinitrd`, `halos-sign`, `halos-trace-replay`)
#   2. Workspace, ALL 4 tools, root PVH kernel (default + `require-signed-boot`),
#      & ALL 9 Ring-3 service/app binaries Clippy (`-D warnings`)
#   3. Bare-metal `#![no_std]` cross-check (`x86_64-unknown-none`, incl. `halos-kmem`,
#      `halos-sign`, & `halos-trace`) + isolated feature-gate checks
#   4. Miri strict-provenance UB / atomic ordering audit (`halos-kmem`, `halos-rt`,
#      `halos-cap`, `halos-mem`, & `halos-trace`)
#   5. Bare-metal Xen PVH kernel build (default + `require-signed-boot`)
#      + 4-core SMP QEMU KVM/TCG `kernel-test` (23/23 incl. v0.6-M1 exit gates, HTrace,
#      Ring-0 Ed25519 & chaos soak)
#   6. Milestone M3 bundle build (`halos-runec`, 6 Ring-3 ELF64s, `mkinitrd`, Exit Gate #1 audit)
#   7. Live QEMU Milestone M3 initrd boot verification (`target/halos-m3-bundle.img`)
#   8. Live 4-core SMP Milestone M4 2-boot VirtIO-blk + VFS persistence & driver crash-isolation proof
#   9. Formal specs check + Live 4-core SMP Milestone M5 cross-ASLR rehydration & VFS checkpointing
#  10. Milestone M6 TCB & zero-dep supply-chain audit (`audit_tcb.sh`) + bit-for-bit reproducible
#      build, Ed25519 signing, live signed-bundle KVM boot & `halos-trace-replay` audit
#  11. Live 4-core SMP Milestone M7 HTrace Rune-powered `trace-svc`, live hot-swap,
#      process-scoped confinement, revocation, & `halos-trace-replay --expect-milestone M7` audit
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
QEMU_SMP="${HALOS_QEMU_SMP:-4}"
WORKSPACE_MANIFEST="$REPO_ROOT/crates/Cargo.toml"
USER_TARGET="$REPO_ROOT/targets/x86_64-unknown-halos-user.json"

check_ap_dispatches() {
  local log_path="$1"
  local label="$2"
  python3 - "$log_path" "$label" "$QEMU_SMP" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
label = sys.argv[2]
expected_smp = int(sys.argv[3])
m = re.search(r"cpu_dispatches=\[(\d+),(\d+),(\d+),(\d+)\],\s*online_cpus=(\d+)", text)
if not m:
    sys.exit(f"FAIL ({label}): missing cpu_dispatches=[...] summary line")
counts = [int(m.group(i)) for i in range(1, 5)]
online = int(m.group(5))
if expected_smp >= 2:
    if online < 2:
        sys.exit(f"FAIL ({label}): expected online_cpus >= 2, got {online}")
    ap_total = sum(counts[1:])
    if ap_total == 0:
        sys.exit(f"FAIL ({label}): 0 AP dispatches in multi-core boot (cpu_dispatches={counts}, online={online})")
print(f"  [OK] {label}: online_cpus={online}, cpu_dispatches={counts} (AP dispatches={sum(counts[1:])} > 0)")
PY
}

echo "=== [1/11] Workspace, --release Allocator/Cap Panic Gate & All 4 Host Tool Tests ==="
cargo +nightly test \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target "$HOST_TRIPLE" \
  --workspace \
  -- --test-threads=1
cargo +nightly test \
  --release \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target "$HOST_TRIPLE" \
  -p halos-kmem \
  -p halos-cap \
  -p halos-rt \
  -- --test-threads=1
for tool_crate in \
  tools/halos-runec \
  tools/mkinitrd \
  tools/halos-sign \
  tools/halos-trace-replay
do
  cargo +nightly test \
    --manifest-path "$REPO_ROOT/${tool_crate}/Cargo.toml" \
    --target "$HOST_TRIPLE"
done

echo ""
echo "=== [2/11] Workspace, All 4 Tools, Root Kernel & All 9 Ring-3 Binaries Clippy (-D warnings) ==="
cargo +nightly clippy \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target "$HOST_TRIPLE" \
  --workspace \
  --all-targets \
  -- -D warnings
for tool_crate in \
  tools/halos-runec \
  tools/mkinitrd \
  tools/halos-sign \
  tools/halos-trace-replay
do
  cargo +nightly clippy \
    --manifest-path "$REPO_ROOT/${tool_crate}/Cargo.toml" \
    --target "$HOST_TRIPLE" \
    --all-targets \
    -- -D warnings
done
cargo +nightly clippy \
  --target x86_64-halos.json \
  -Z build-std=core,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem \
  -Z panic-abort-tests \
  --all-targets \
  -- -D warnings
cargo +nightly clippy \
  --target x86_64-halos.json \
  --features require-signed-boot \
  -Z build-std=core,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem \
  --bins \
  -- -D warnings
for ring3_crate in \
  services/sentinel-core \
  services/berth \
  services/sentinel-logic \
  services/virtio-blk \
  services/vfs-svc \
  services/trace-svc \
  apps/echo-stackless \
  apps/rune-stackless \
  apps/rune-stackful
do
  cargo +nightly clippy \
    --manifest-path "$REPO_ROOT/${ring3_crate}/Cargo.toml" \
    --target "$USER_TARGET" \
    --target-dir "$REPO_ROOT/target/ring3-clippy" \
    -Z build-std=core,compiler_builtins \
    -Z build-std-features=compiler-builtins-mem \
    --bins \
    -- -D warnings
done

echo ""
echo "=== [3/11] Bare-Metal #![no_std] & Feature-Gate Checks (x86_64-unknown-none) ==="
cargo +nightly check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  --workspace
cargo +nightly check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-abi --no-default-features
cargo +nightly check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-berth
cargo +nightly check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-kmem
cargo +nightly check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-rt --no-default-features
cargo +nightly check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-sign
cargo +nightly check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-trace

echo ""
echo "=== [4/11] Miri Strict-Provenance Audit & Loom Exhaustive Concurrency Proofs ==="
MIRIFLAGS="-Zmiri-strict-provenance" cargo +nightly miri test \
  --manifest-path "$WORKSPACE_MANIFEST" \
  -p halos-kmem \
  -p halos-rt \
  -p halos-cap \
  -p halos-mem \
  -p halos-trace \
  --target "$HOST_TRIPLE" \
  -- --test-threads=1
RUSTFLAGS="--cfg loom" cargo +nightly test \
  --release \
  --manifest-path "$REPO_ROOT/tests/loom-kmem/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  -- --test-threads=1

echo ""
echo "=== [5/11] Bare-Metal Xen PVH Kernel Build (default + require-signed-boot) & ${QEMU_SMP}-Core KVM + 2-Core TCG SMP QEMU Tests ==="
cargo +nightly kernel-build
cargo +nightly kernel-build --features require-signed-boot
HALOS_QEMU_SMP="$QEMU_SMP" cargo +nightly kernel-test
echo ""
echo "--- [5b/11] Deterministic 2-Core Software TCG SMP QEMU Kernel Tests (HALOS_NO_KVM=1 HALOS_QEMU_SMP=2) ---"
HALOS_NO_KVM=1 HALOS_QEMU_SMP=2 HALOS_QEMU_TIMEOUT_S=90 cargo +nightly kernel-test

echo ""
echo "=== [6/11] Milestone M3 Bundle Build & Exit Gate #1 Audit ==="
"$REPO_ROOT/scripts/build_m3_bundle.sh"

echo ""
echo "=== [7/11] Live ${QEMU_SMP}-Core SMP QEMU Milestone M3 Initrd Verification ==="
M3_LOG="$REPO_ROOT/target/m3-kvm.log"
rm -f "$M3_LOG"
HALOS_QEMU_SMP="$QEMU_SMP" \
  HALOS_INITRD="$REPO_ROOT/target/halos-m3-bundle.img" \
  cargo +nightly kernel-run | tee "$M3_LOG"
grep -q "leaked_frames=0" "$M3_LOG" || {
  echo "FAIL: non-zero leaked_frames in M3 KVM log" >&2
  exit 1
}
check_ap_dispatches "$M3_LOG" "Gate 7 (M3)"

echo ""
echo "=== [8/11] Live ${QEMU_SMP}-Core SMP Milestone M4 2-Boot Persistence & Driver Crash-Isolation ==="
HALOS_QEMU_SMP="$QEMU_SMP" "$REPO_ROOT/scripts/verify_m4_persistence.sh"

echo ""
echo "=== [9/11] Formal Specs Check & Live 4-Core SMP Milestone M5 Cross-ASLR Rehydration ==="
for spec_file in \
  specs/README.md \
  specs/tla/Lifecycle.tla \
  specs/tla/Lifecycle.cfg \
  specs/tla/ConstructorAtomicity.tla \
  specs/tla/ConstructorAtomicity.cfg \
  specs/tla/CapFlow.tla \
  specs/tla/CapFlow.cfg \
  specs/tla/CoreRecovery.tla \
  specs/tla/CoreRecovery.cfg \
  specs/alloy/CSpaceIsolation.als \
  specs/alloy/TopologyInvariants.als \
  specs/alloy/RegionOwnership.als
do
  if [ ! -s "$REPO_ROOT/$spec_file" ]; then
    echo "FAIL: missing or empty formal specification: $spec_file" >&2
    exit 1
  fi
done
echo "  [OK] All 4 TLA+ models (+ .cfg) and 3 Alloy 6 models present & non-empty."

if [ -n "${TLA2TOOLS_JAR:-}" ]; then
  if [ ! -f "$TLA2TOOLS_JAR" ]; then
    echo "FAIL: TLA2TOOLS_JAR points to missing file: $TLA2TOOLS_JAR" >&2
    exit 1
  fi
  echo "  [TLC] Running tlc2.TLC model checks via $TLA2TOOLS_JAR..."
  for model in Lifecycle ConstructorAtomicity CapFlow CoreRecovery; do
    java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC \
      -workers auto \
      -config "$REPO_ROOT/specs/tla/${model}.cfg" \
      "$REPO_ROOT/specs/tla/${model}.tla"
  done
fi

if [ -n "${ALLOY_JAR:-}" ]; then
  if [ ! -f "$ALLOY_JAR" ]; then
    echo "FAIL: ALLOY_JAR points to missing file: $ALLOY_JAR" >&2
    exit 1
  fi
  echo "  [ALLOY] Running Alloy 6 checks via $ALLOY_JAR..."
  for model in CSpaceIsolation TopologyInvariants RegionOwnership; do
    java -jar "$ALLOY_JAR" exec -o - "$REPO_ROOT/specs/alloy/${model}.als"
  done
fi

"$REPO_ROOT/scripts/build_m5_bundle.sh"
M5_DISK="$REPO_ROOT/target/m5-disk.img"
M5_LOG="$REPO_ROOT/target/m5-kvm.log"
rm -f "$M5_DISK" "$M5_LOG"
truncate -s 1M "$M5_DISK"
HALOS_QEMU_SMP="$QEMU_SMP" \
  HALOS_DISK="$M5_DISK" \
  HALOS_INITRD="$REPO_ROOT/target/halos-m5-bundle.img" \
  cargo +nightly kernel-run | tee "$M5_LOG"

grep -q "MILESTONE M5 ALL 3 EXIT GATES PASSED" "$M5_LOG" || {
  echo "FAIL: missing MILESTONE M5 ALL 3 EXIT GATES PASSED in M5 KVM log" >&2
  exit 1
}
grep -q "leaked_frames=0" "$M5_LOG" || {
  echo "FAIL: non-zero leaked_frames in M5 KVM log" >&2
  exit 1
}
check_ap_dispatches "$M5_LOG" "Gate 9 (M5)"

echo ""
echo "=== [10/11] Milestone M6 TCB Audit, Reproducible Build, Ed25519 Signed Boot & Trace Replay ==="
"$REPO_ROOT/scripts/audit_tcb.sh"
"$REPO_ROOT/scripts/verify_reproducible_build.sh"

echo ""
echo "=== [11/11] Live ${QEMU_SMP}-Core SMP Milestone M7 HTrace Observability, Hot-Swap, Scope Confinement & Replay ==="
"$REPO_ROOT/scripts/build_m7_bundle.sh"
M7_LOG="$REPO_ROOT/target/m7-kvm.log"
rm -f "$M7_LOG"
HALOS_QEMU_SMP="$QEMU_SMP" \
  HALOS_INITRD="$REPO_ROOT/target/halos-m7-bundle.img" \
  cargo +nightly kernel-run | tee "$M7_LOG"

grep -q "MILESTONE M7 ALL 4 EXIT GATES PASSED" "$M7_LOG" || {
  echo "FAIL: missing MILESTONE M7 ALL 4 EXIT GATES PASSED in M7 KVM log" >&2
  exit 1
}
grep -q "leaked_frames=0" "$M7_LOG" || {
  echo "FAIL: non-zero leaked_frames in M7 KVM log" >&2
  exit 1
}
check_ap_dispatches "$M7_LOG" "Gate 11 (M7)"

echo ""
echo "=== Offline Deterministic M7 Trace-Replay & DTrace Quantize Audit ==="
cargo +nightly run \
  --manifest-path "$REPO_ROOT/tools/halos-trace-replay/Cargo.toml" \
  --release \
  --target "$HOST_TRIPLE" \
  -- \
  --log "$M7_LOG" \
  --expect-milestone M7 \
  --format text

echo ""
echo "ALL 11 HALOS VERIFICATION GATES PASSED."
