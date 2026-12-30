#!/usr/bin/env bash
# Portable 9-gate HALOS v0.6.0 Unified Verification Harness:
#   1. Host workspace unit + RFC 8032 Ed25519 + adversarial fuzz tests, --release
#      allocator/cap panic gate, & ALL 4 host tools (`halos-runec`, `mkinitrd`,
#      `halos-sign`, `halos-trace-replay`)
#   2. Workspace, ALL 4 tools, root PVH kernel (default + `require-signed-boot`),
#      & ALL 10 Ring-3 service/app binaries Clippy (`-D warnings`, default +
#      `--features fault-injection` where supported)
#   3. Bare-metal `#![no_std]` cross-checks (`x86_64-unknown-none`) + negative
#      compile-time `require-signed-boot` trust-anchor proofs (unset pubkey &
#      blocklisted RFC 8032 Test-1 pubkey both rejected via `compile_error!`)
#   4. Miri strict-provenance UB / atomic ordering audit (`halos-kmem`, `halos-rt`,
#      `halos-cap`, `halos-mem`, `halos-trace`) & Loom exhaustive concurrency proofs
#   5. Bare-metal Xen PVH kernel builds (dev + release `require-signed-boot`) +
#      4-core KVM & 2-core TCG SMP QEMU `kernel-test` (38/38)
#   6. Formal specs presence check (4 TLA+ & 3 Alloy 6 models; optional TLC/Alloy)
#   7. Unified PRODUCTION multi-service OS image (`production.toml`, release,
#      non-blocklisted ephemeral key, `fault-injection` OFF, NO `--qual`):
#      4-core SMP KVM live boot (all 8 services Running, idles cleanly in `sti; hlt`,
#      zero faults, zero `SYSTEM_SHUTDOWN` exit) + `./scripts/audit_tcb.sh --release`
#   8. Unified QUALIFICATION multi-service OS image (`qual.toml`, release,
#      signed `HLOSSIG2 --qual`, `fault-injection` ON): 2-boot 4-core SMP KVM
#      VFS persistence, `virtio-blk` crash isolation, native+Rune cross-ASLR
#      rehydration, OTP + policy hot-swap, `CoreRecovery`, HTrace hot-swap +
#      scope confinement + revocation, authorized `CapInvoke 0x30` shutdown with
#      `leaked_frames=0`, & offline `halos-trace-replay --expect-milestone QUAL --expect-signed`
#   9. Bit-for-bit reproducible unified production build (Tiers 1–3: release kernel
#      ELF, all 5 `.unit`s, full `HALOS_BUNDLE` v2 + `HLOSSIG2`) & all 4 negative
#      live PVH signed-boot proofs (`UnsignedBundleRejected`, `PublicKeyMismatch`,
#      `InvalidSignature|DigestMismatch`, `RollbackSvnTooLow`)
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

# Deterministic non-blocklisted ephemeral seed for production boot & kernel-build checks
PROD_SIGN_SEED="${HALOS_PROD_SIGN_SEED:-b2c3d4e5f60718293a4b5c6d7e8f90a1123456789abcdef0fedcba9876543210}"
PROD_PUB_FILE="$REPO_ROOT/target/halos-system-bundle-production.pub"
PROD_BUNDLE="$REPO_ROOT/target/halos-system-bundle-production.signed.img"

# Derive the corresponding non-blocklisted pubkey up-front for Clippy & kernel-build gates
cargo +nightly build \
  --manifest-path "$REPO_ROOT/tools/halos-sign/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  --release \
  --locked >/dev/null
HALOS_SIGN_BIN="$REPO_ROOT/tools/halos-sign/target/${HOST_TRIPLE}/release/halos-sign"
TMP_KEYS="$(mktemp -d)"
trap 'rm -rf "$TMP_KEYS"' EXIT
"$HALOS_SIGN_BIN" keygen \
  --seed-hex "$PROD_SIGN_SEED" \
  --out-sec "${TMP_KEYS}/prod.sec" \
  --out-pub "${TMP_KEYS}/prod.pub" >/dev/null
EPHEMERAL_PUBKEY_HEX="$(tr -d '[:space:]' < "${TMP_KEYS}/prod.pub")"

expect_compile_error() {
  local label="$1"
  shift
  local err_log="${TMP_KEYS}/${label}.log"
  set +e
  "$@" >"$err_log" 2>&1
  local rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    echo "FAIL: negative compile-time gate '${label}' unexpectedly SUCCEEDED!" >&2
    cat "$err_log" >&2
    exit 1
  fi
  echo "  [OK] negative compile-time gate '${label}' rejected fail-closed (rc=${rc})."
}

echo "=== [1/10] Workspace, --release Allocator/Cap Panic Gate & All 4 Host Tool Tests ==="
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
echo "=== [2/10] Workspace, All 4 Tools, Root Kernel & All 13 Ring-3 Binaries Clippy (-D warnings) ==="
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
HALOS_BOOT_PUBKEY_HEX="$EPHEMERAL_PUBKEY_HEX" cargo +nightly clippy \
  --target x86_64-halos.json \
  --features require-signed-boot \
  -Z build-std=core,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem \
  --bins \
  -- -D warnings
for ring3_entry in \
  "services/sentinel-core:fi" \
  "services/berth:fi" \
  "services/sentinel-logic:fi" \
  "services/virtio-blk:fi" \
  "services/virtio-console:no" \
  "services/virtio-rng:no" \
  "services/virtio-net:no" \
  "services/vfs-svc:no" \
  "services/trace-svc:no" \
  "apps/echo-stackless:fi" \
  "apps/rune-stackless:no" \
  "apps/rune-stackful:no" \
  "apps/qual-runner:fi"
do
  ring3_crate="${ring3_entry%%:*}"
  has_fi="${ring3_entry##*:}"
  cargo +nightly clippy \
    --manifest-path "$REPO_ROOT/${ring3_crate}/Cargo.toml" \
    --target "$USER_TARGET" \
    --target-dir "$REPO_ROOT/target/ring3-clippy" \
    -Z build-std=core,compiler_builtins \
    -Z build-std-features=compiler-builtins-mem \
    --bins \
    -- -D warnings
  if [ "$has_fi" = "fi" ]; then
    cargo +nightly clippy \
      --manifest-path "$REPO_ROOT/${ring3_crate}/Cargo.toml" \
      --target "$USER_TARGET" \
      --target-dir "$REPO_ROOT/target/ring3-clippy-fi" \
      --features fault-injection \
      -Z build-std=core,compiler_builtins \
      -Z build-std-features=compiler-builtins-mem \
      --bins \
      -- -D warnings
  fi
done

echo ""
echo "=== [3/10] Bare-Metal #![no_std] & Negative Compile-Time require-signed-boot Proofs ==="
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
cargo +nightly check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-virtio

# Negative compile-time proof 1: unset HALOS_BOOT_PUBKEY_HEX MUST fail under require-signed-boot
expect_compile_error "require-signed-boot-unset-pubkey" \
  env -u HALOS_BOOT_PUBKEY_HEX cargo +nightly check \
    --target x86_64-halos.json \
    --target-dir "${TMP_KEYS}/neg-unset" \
    --features require-signed-boot \
    -Z build-std=core,compiler_builtins \
    -Z build-std-features=compiler-builtins-mem \
    --bins

# Negative compile-time proof 2: RFC 8032 Test-1 blocklisted pubkey MUST fail without opt-in feature
expect_compile_error "require-signed-boot-blocklisted-rfc8032-test1" \
  env HALOS_BOOT_PUBKEY_HEX="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" \
  cargo +nightly check \
    --target x86_64-halos.json \
    --target-dir "${TMP_KEYS}/neg-rfc8032" \
    --features require-signed-boot \
    -Z build-std=core,compiler_builtins \
    -Z build-std-features=compiler-builtins-mem \
    --bins

echo ""
echo "=== [4/10] Miri Strict-Provenance Audit & Loom Exhaustive Concurrency Proofs ==="
MIRIFLAGS="-Zmiri-strict-provenance" cargo +nightly miri test \
  --manifest-path "$WORKSPACE_MANIFEST" \
  -p halos-kmem \
  -p halos-rt \
  -p halos-cap \
  -p halos-mem \
  -p halos-trace \
  -p halos-virtio \
  --target "$HOST_TRIPLE" \
  -- --test-threads=1
RUSTFLAGS="--cfg loom" cargo +nightly test \
  --release \
  --manifest-path "$REPO_ROOT/tests/loom-kmem/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  -- --test-threads=1

echo ""
echo "=== [5/10] Bare-Metal Xen PVH Kernel Build & ${QEMU_SMP}-Core KVM + 2-Core TCG SMP QEMU Kernel Tests ==="
cargo +nightly kernel-build
HALOS_BOOT_PUBKEY_HEX="$EPHEMERAL_PUBKEY_HEX" cargo +nightly kernel-build --release --features require-signed-boot
HALOS_QEMU_SMP="$QEMU_SMP" cargo +nightly kernel-test
echo ""
echo "--- [5b/9] Deterministic 2-Core Software TCG SMP QEMU Kernel Tests (HALOS_NO_KVM=1 HALOS_QEMU_SMP=2) ---"
HALOS_NO_KVM=1 HALOS_QEMU_SMP=2 HALOS_QEMU_TIMEOUT_S=90 cargo +nightly kernel-test
echo ""
echo "--- [5c/9] ${QEMU_SMP}-Core KVM No-IOMMU Fail-Closed & Mediated IoQueue Kernel Tests (HALOS_IOMMU_MODE=none) ---"
HALOS_IOMMU_MODE=none HALOS_QEMU_SMP="$QEMU_SMP" cargo +nightly kernel-test

echo ""
echo "=== [6/10] Formal Specs Check (TLA+ & Alloy 6) ==="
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

echo ""
echo "=== [7/10] Unified PRODUCTION Multi-Service OS Image (${QEMU_SMP}-Core SMP KVM Idle Proof + Binary HTRACE02 Replay + audit_tcb.sh --release) ==="
"$REPO_ROOT/scripts/build_system_bundle.sh" \
  --profile production \
  --release \
  --sign-seed "$PROD_SIGN_SEED" \
  --out-pub "$PROD_PUB_FILE" \
  --out "$PROD_BUNDLE"

PROD_DISK="$REPO_ROOT/target/prod-disk.img"
PROD_LOG="$REPO_ROOT/target/prod-kvm.log"
PROD_HTRACE="$REPO_ROOT/target/prod-kvm.htrace02"
rm -f "$PROD_DISK" "$PROD_LOG" "$PROD_HTRACE"
truncate -s 16M "$PROD_DISK"

set +e
HALOS_BOOT_PUBKEY_HEX="$EPHEMERAL_PUBKEY_HEX" \
HALOS_QEMU_SMP="$QEMU_SMP" \
HALOS_QEMU_TIMEOUT_S=6 \
HALOS_DISK="$PROD_DISK" \
HALOS_HTRACE_OUT="$PROD_HTRACE" \
HALOS_INITRD="$PROD_BUNDLE" \
  cargo +nightly kernel-run --release --features require-signed-boot >"$PROD_LOG" 2>&1
PROD_RC=$?
set -e
cat "$PROD_LOG"

if [ "$PROD_RC" -ne 124 ]; then
  echo "FAIL: production OS image exited prematurely with rc=${PROD_RC} (expected rc=124 idle timeout in sti; hlt)!" >&2
  exit 1
fi
python3 - "$PROD_LOG" "$QEMU_SMP" <<'PY'
import pathlib, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
expected_smp = int(sys.argv[2])
if "[R3-TRACE]" in text:
    sys.exit("FAIL (Production): forbidden [R3-TRACE] bytes leaked onto COM1 UART!")
if f"SMP OK (online={expected_smp}/{expected_smp} CPUs)" not in text:
    sys.exit(f"FAIL (Production): expected SMP online={expected_smp}/{expected_smp}")
if "HLOSSIG2 Ed25519 pubkey=" not in text or "qual=false)" not in text:
    sys.exit("FAIL (Production): missing HLOSSIG2 qual=false BootModuleRegistry banner")
if "Ring-3 hardware fault isolated:" in text or "PANIC" in text:
    sys.exit("FAIL (Production): unexpected hardware fault or kernel panic during production boot")
if "[SHUTDOWN]" in text or "SystemShutdown" in text:
    sys.exit("FAIL (Production): production boot MUST NEVER invoke SystemShutdown")
print(f"  [OK] Production COM1 UART: 0 [R3-TRACE] bytes, SMP={expected_smp}/{expected_smp}, HLOSSIG2 qual=false, 0 faults, idling cleanly in sti; hlt.")
PY

cargo +nightly build \
  --manifest-path "$REPO_ROOT/tools/halos-trace-replay/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  --release \
  --locked >/dev/null
"$REPO_ROOT/tools/halos-trace-replay/target/${HOST_TRIPLE}/release/halos-trace-replay" \
  --stream "$PROD_HTRACE" \
  --manifest "$PROD_BUNDLE" \
  --unit "$REPO_ROOT/target/system-bundle-production/trace_syscall_latency.unit" \
  --expect-profile production \
  --format text

echo ""
echo "--- [7b/10] Hardened Release TCB & Binary Symbol Audit (audit_tcb.sh --release) ---"
"$REPO_ROOT/scripts/audit_tcb.sh" --release

echo ""
echo "=== [8/10] Unified QUALIFICATION Multi-Service OS Image (2-Boot ${QEMU_SMP}-Core SMP KVM Persistence, Mid-Tx Crash, CoreRecovery, Binary HTRACE02 & Offline Replay) ==="
HALOS_QEMU_SMP="$QEMU_SMP" "$REPO_ROOT/scripts/verify_m4_persistence.sh"

echo ""
echo "=== [9/10] 100-Iteration Real External Host SIGKILL VFS Power-Cut Gate (verify_vfs_powercut.sh) ==="
HALOS_SKIP_BUNDLE_BUILD=1 HALOS_QEMU_SMP="$QEMU_SMP" "$REPO_ROOT/scripts/verify_vfs_powercut.sh"

echo ""
echo "=== [10/10] Bit-for-Bit Reproducible Unified Production Build (Tiers 1-3) & All 4 Negative Live PVH Signed-Boot Proofs ==="
"$REPO_ROOT/scripts/verify_reproducible_build.sh"

echo ""
echo "ALL 10 UNIFIED HALOS v0.6.0 VERIFICATION GATES PASSED."
