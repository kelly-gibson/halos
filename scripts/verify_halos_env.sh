#!/usr/bin/env bash
# Portable 12-gate HALOS v0.6.0 Unified Verification Harness:
#   1. Host workspace unit + RFC 8032 Ed25519 + adversarial fuzz tests, --release
#      allocator/cap panic gate, & ALL 4 host tools (`halos-runec`, `mkinitrd`,
#      `halos-sign`, `halos-trace-replay`)
#   2. Workspace, ALL 4 tools, root PVH kernel (default + `require-signed-boot`),
#      `boot/halos-uefi-loader` (`x86_64-unknown-uefi`, default + `require-signed-boot`),
#      & ALL 13 Ring-3 service/app binaries Clippy (`-D warnings`, default +
#      `--features fault-injection` where supported)
#   3. Bare-metal `#![no_std]` cross-checks (`x86_64-unknown-none`) + negative
#      compile-time `require-signed-boot` trust-anchor proofs on BOTH Ring-0 `halos`
#      and `boot/halos-uefi-loader` (unset pubkey & blocklisted RFC 8032 Test-1
#      pubkey rejected via `compile_error!`)
#   4. Miri strict-provenance UB / atomic ordering audit (`halos-kmem`, `halos-rt`,
#      `halos-cap`, `halos-mem`, `halos-trace`) & Loom exhaustive concurrency proofs
#   5. Bare-metal Xen PVH kernel builds (dev + release `require-signed-boot`) +
#      4-core KVM & 2-core TCG SMP QEMU `kernel-test` (38/38)
#   6. Unconditional Fail-Closed Formal Verification & Fuzzing:
#      SHA-256-pinned TLC (`7` TLA+ models, >0 distinct states, 0 errors/deadlocks),
#      Alloy 6 (`3` Alloy models, all `check` UNSAT & all `run` SAT), &
#      out-of-TCB `cargo-fuzz` (`5` ASan targets with seeded corpora, 0 crashes)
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
#   9. 100-Iteration Real External Host SIGKILL VFS Power-Cut Gate (`verify_vfs_powercut.sh`)
#  10. Live 4-Core SMP Q35 + Intel VT-d OVMF UEFI Signed Boot (`boot/halos-uefi-loader`),
#      Binary `HTRACE02` Replay, & 3 Negative Supply-Chain Proofs (Tampered Bundle,
#      Tampered Kernel, Stateful NVRAM `HalosRollbackSvn` `SVN=2 -> SVN=1` Rejection)
#  11. True Dual-Root (`workspace-alpha` vs `workspace-beta`) Bit-for-Bit Reproducible
#      Unified Production Build (Tiers 1–4: kernel ELF + sig, UEFI loader PE32+,
#      12 Ring-3 ELFs, 5 `.unit`s, full `HALOS_BUNDLE` v2 + `HLOSSIG2`, 0 path leaks)
#      & all 4 negative live PVH signed-boot proofs
#  12. Live 4-vCPU Firecracker `v1.19.0` (`--enable-pci` + `ParavirtIoQueue` `IoQueue`
#      `0x05` + `SuperblockV2` BLAKE3 check), Live 4-vCPU Cloud Hypervisor `v55.0`
#      (`iommu=virtio` + `HardwareIommu` `DeviceIo` `0x03` + `SuperblockV2` + offline
#      `HTRACE02` replay), Negative Firecracker `HardwareIommuNeverDowngrades` proof,
#      & Xen PVH DomU config audit (`verify_vmm_gates.sh`)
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
cargo build \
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

echo "=== [1/12] Workspace, --release Allocator/Cap Panic Gate & All 4 Host Tool Tests ==="
cargo test \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target "$HOST_TRIPLE" \
  --workspace \
  -- --test-threads=1
cargo test \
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
  cargo test \
    --manifest-path "$REPO_ROOT/${tool_crate}/Cargo.toml" \
    --target "$HOST_TRIPLE"
done
cargo test \
  --manifest-path "$REPO_ROOT/boot/halos-uefi-loader/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  --lib \
  -Z panic-abort-tests

echo ""
echo "=== [2/12] Workspace, All 4 Tools, Root Kernel, UEFI Loader & All 13 Ring-3 Binaries Clippy (-D warnings) ==="
cargo clippy \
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
  cargo clippy \
    --manifest-path "$REPO_ROOT/${tool_crate}/Cargo.toml" \
    --target "$HOST_TRIPLE" \
    --all-targets \
    -- -D warnings
done
cargo clippy \
  --target x86_64-halos.json \
  -Z build-std=core,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem \
  -Z panic-abort-tests \
  --all-targets \
  -- -D warnings
HALOS_BOOT_PUBKEY_HEX="$EPHEMERAL_PUBKEY_HEX" cargo clippy \
  --target x86_64-halos.json \
  --features require-signed-boot \
  -Z build-std=core,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem \
  --bins \
  -- -D warnings
cargo clippy \
  --manifest-path "$REPO_ROOT/boot/halos-uefi-loader/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  --lib \
  --tests \
  -Z panic-abort-tests \
  -- -D warnings
cargo clippy \
  --manifest-path "$REPO_ROOT/boot/halos-uefi-loader/Cargo.toml" \
  --target x86_64-unknown-uefi \
  --bins \
  -- -D warnings
HALOS_BOOT_PUBKEY_HEX="$EPHEMERAL_PUBKEY_HEX" cargo clippy \
  --manifest-path "$REPO_ROOT/boot/halos-uefi-loader/Cargo.toml" \
  --target x86_64-unknown-uefi \
  --features require-signed-boot \
  --bins \
  -- -D warnings
for ring3_entry in \
  "services/sentinel-core:fi" \
  "services/berth:fi" \
  "services/sentinel-logic:fi" \
  "services/virtio-blk:fi" \
  "services/virtio-console:fi" \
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
  cargo clippy \
    --manifest-path "$REPO_ROOT/${ring3_crate}/Cargo.toml" \
    --target "$USER_TARGET" \
    --target-dir "$REPO_ROOT/target/ring3-clippy" \
    -Z build-std=core,compiler_builtins \
    -Z build-std-features=compiler-builtins-mem \
    --bins \
    -- -D warnings
  if [ "$has_fi" = "fi" ]; then
    cargo clippy \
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
echo "=== [3/12] Bare-Metal #![no_std] & Negative Compile-Time require-signed-boot Proofs ==="
cargo check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  --workspace
cargo check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-abi --no-default-features
cargo check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-berth
cargo check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-kmem
cargo check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-rt --no-default-features
cargo check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-sign
cargo check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-trace
cargo check \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target x86_64-unknown-none \
  -p halos-virtio

# Negative compile-time proof 1: unset HALOS_BOOT_PUBKEY_HEX MUST fail under require-signed-boot
expect_compile_error "require-signed-boot-unset-pubkey" \
  env -u HALOS_BOOT_PUBKEY_HEX cargo check \
    --target x86_64-halos.json \
    --target-dir "${TMP_KEYS}/neg-unset" \
    --features require-signed-boot \
    -Z build-std=core,compiler_builtins \
    -Z build-std-features=compiler-builtins-mem \
    --bins

# Negative compile-time proof 2: RFC 8032 Test-1 blocklisted pubkey MUST fail without opt-in feature
expect_compile_error "require-signed-boot-blocklisted-rfc8032-test1" \
  env HALOS_BOOT_PUBKEY_HEX="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" \
  cargo check \
    --target x86_64-halos.json \
    --target-dir "${TMP_KEYS}/neg-rfc8032" \
    --features require-signed-boot \
    -Z build-std=core,compiler_builtins \
    -Z build-std-features=compiler-builtins-mem \
    --bins

# Negative compile-time proof 3 & 4: `boot/halos-uefi-loader` rejects unset & blocklisted pubkeys
expect_compile_error "uefi-require-signed-boot-unset-pubkey" \
  env -u HALOS_BOOT_PUBKEY_HEX cargo check \
    --manifest-path "$REPO_ROOT/boot/halos-uefi-loader/Cargo.toml" \
    --target x86_64-unknown-uefi \
    --target-dir "${TMP_KEYS}/neg-uefi-unset" \
    --features require-signed-boot \
    --bins

expect_compile_error "uefi-require-signed-boot-blocklisted-rfc8032-test1" \
  env HALOS_BOOT_PUBKEY_HEX="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" \
  cargo check \
    --manifest-path "$REPO_ROOT/boot/halos-uefi-loader/Cargo.toml" \
    --target x86_64-unknown-uefi \
    --target-dir "${TMP_KEYS}/neg-uefi-rfc8032" \
    --features require-signed-boot \
    --bins

echo ""
echo "=== [4/12] Miri Strict-Provenance Audit & Loom Exhaustive Concurrency Proofs ==="
MIRIFLAGS="-Zmiri-strict-provenance" cargo miri test \
  --manifest-path "$WORKSPACE_MANIFEST" \
  -p halos-kmem \
  -p halos-rt \
  -p halos-cap \
  -p halos-mem \
  -p halos-trace \
  -p halos-virtio \
  --target "$HOST_TRIPLE" \
  -- --test-threads=1
RUSTFLAGS="--cfg loom" cargo test \
  --release \
  --manifest-path "$REPO_ROOT/tests/loom-kmem/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  -- --test-threads=1

echo ""
echo "=== [5/12] Bare-Metal Xen PVH Kernel Build & ${QEMU_SMP}-Core KVM + 2-Core TCG SMP QEMU Kernel Tests ==="
cargo kernel-build
HALOS_BOOT_PUBKEY_HEX="$EPHEMERAL_PUBKEY_HEX" cargo kernel-build --release --features require-signed-boot
HALOS_QEMU_SMP="$QEMU_SMP" cargo kernel-test
echo ""
echo "--- [5b/12] Deterministic 2-Core Software TCG SMP QEMU Kernel Tests (HALOS_NO_KVM=1 HALOS_QEMU_SMP=2) ---"
HALOS_NO_KVM=1 HALOS_QEMU_SMP=2 HALOS_QEMU_TIMEOUT_S=90 cargo kernel-test
echo ""
echo "--- [5c/12] ${QEMU_SMP}-Core KVM No-IOMMU Fail-Closed & Mediated IoQueue Kernel Tests (HALOS_IOMMU_MODE=none) ---"
HALOS_IOMMU_MODE=none HALOS_QEMU_SMP="$QEMU_SMP" cargo kernel-test

echo ""
echo "=== [6/12] Unconditional Formal Verification (7 TLA+ TLC + 3 Alloy 6) & 5-Target cargo-fuzz Suite ==="
TLA_MODELS=(
  Lifecycle
  ConstructorAtomicity
  CapFlow
  CoreRecovery
  PollStackIsolation
  TlbShootdown
  IommuDmaSafety
)
ALLOY_MODELS=(
  CSpaceIsolation
  TopologyInvariants
  RegionOwnership
)
FUZZ_TARGETS=(
  fuzz_elf_note_halos
  fuzz_rune_unit
  fuzz_wire_codec
  fuzz_vfs_ondisk
  fuzz_hlossig2
)

for spec_file in \
  specs/README.md \
  scripts/ensure_formal_tools.sh \
  fuzz/Cargo.toml \
  fuzz/Cargo.lock
do
  if [ ! -s "$REPO_ROOT/$spec_file" ]; then
    echo "FAIL: missing or empty formal/fuzz artifact: $spec_file" >&2
    exit 1
  fi
done
for model in "${TLA_MODELS[@]}"; do
  for ext in tla cfg; do
    if [ ! -s "$REPO_ROOT/specs/tla/${model}.${ext}" ]; then
      echo "FAIL: missing or empty TLA+ specification: specs/tla/${model}.${ext}" >&2
      exit 1
    fi
  done
done
for model in "${ALLOY_MODELS[@]}"; do
  if [ ! -s "$REPO_ROOT/specs/alloy/${model}.als" ]; then
    echo "FAIL: missing or empty Alloy 6 specification: specs/alloy/${model}.als" >&2
    exit 1
  fi
done
for target in "${FUZZ_TARGETS[@]}"; do
  if [ ! -s "$REPO_ROOT/fuzz/fuzz_targets/${target}.rs" ]; then
    echo "FAIL: missing or empty fuzz target: fuzz/fuzz_targets/${target}.rs" >&2
    exit 1
  fi
  if [ ! -d "$REPO_ROOT/fuzz/corpus/${target}" ] || [ -z "$(ls -A "$REPO_ROOT/fuzz/corpus/${target}")" ]; then
    echo "FAIL: missing or empty seeded corpus directory: fuzz/corpus/${target}" >&2
    exit 1
  fi
done

# 6a. Provision & verify exact SHA-256 hashes of TLC, Alloy 6, OpenJDK, and cargo-fuzz (fail-closed!)
"$REPO_ROOT/scripts/ensure_formal_tools.sh"
eval "$("$REPO_ROOT/scripts/ensure_formal_tools.sh" --print-env)"

# 6b. Unconditional TLC model checking across ALL 7 TLA+ models (deadlock checking ENABLED)
echo "  [TLC] Running exhaustive model checks across all ${#TLA_MODELS[@]} TLA+ specifications..."
for model in "${TLA_MODELS[@]}"; do
  tlc_log="${TMP_KEYS}/tlc-${model}.log"
  tlc_meta="${TMP_KEYS}/tlc-meta-${model}"
  mkdir -p "$tlc_meta"
  if ! "$JAVA_BIN" -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC \
      -workers auto \
      -cleanup \
      -noGenerateSpecTE \
      -metadir "$tlc_meta" \
      -config "$REPO_ROOT/specs/tla/${model}.cfg" \
      "$REPO_ROOT/specs/tla/${model}.tla" >"$tlc_log" 2>&1; then
    echo "FAIL: TLC failed on specs/tla/${model}.tla:" >&2
    cat "$tlc_log" >&2
    exit 1
  fi
  python3 -B - "$tlc_log" "$model" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
model = sys.argv[2]
if "Model checking completed. No error has been found." not in text:
    print(f"FAIL: TLC {model} did not report clean completion!", file=sys.stderr)
    print(text, file=sys.stderr)
    sys.exit(1)
if re.search(r"(?:^Error:|Deadlock reached|Invariant .* is violated|Temporal properties were violated)", text, re.M):
    print(f"FAIL: TLC {model} reported error/deadlock/violation!", file=sys.stderr)
    print(text, file=sys.stderr)
    sys.exit(1)
m = re.search(r"(\d+)\s+states generated,\s+(\d+)\s+distinct states found,\s+(\d+)\s+states left on queue\.", text)
if not m:
    print(f"FAIL: TLC {model} missing state-count summary line!", file=sys.stderr)
    print(text, file=sys.stderr)
    sys.exit(1)
gen, distinct, left = int(m.group(1)), int(m.group(2)), int(m.group(3))
if distinct <= 0 or left != 0:
    print(f"FAIL: TLC {model} vacuous or incomplete search (distinct={distinct}, left={left})!", file=sys.stderr)
    sys.exit(1)
print(f"  [OK] TLC {model:<22}: {distinct:>9} distinct states ({gen:>10} generated), 0 errors, 0 deadlocks")
PY
  rm -rf "$tlc_meta"
done

# 6c. Unconditional Alloy 6 headless CLI verification across ALL 3 Alloy models
ALLOY_JAVA_FLAGS=()
if "$JAVA_BIN" --enable-native-access=ALL-UNNAMED -version >/dev/null 2>&1; then
  ALLOY_JAVA_FLAGS+=(--enable-native-access=ALL-UNNAMED)
fi
echo "  [ALLOY 6] Running exhaustive SAT verification across all ${#ALLOY_MODELS[@]} Alloy 6 specifications..."
for model in "${ALLOY_MODELS[@]}"; do
  alloy_log="${TMP_KEYS}/alloy-${model}.log"
  alloy_out="${TMP_KEYS}/alloy-out-${model}"
  mkdir -p "$alloy_out"
  if ! "$JAVA_BIN" "${ALLOY_JAVA_FLAGS[@]}" -jar "$ALLOY_JAR" \
      exec -s glucose -n -f -t none -o "$alloy_out" \
      "$REPO_ROOT/specs/alloy/${model}.als" >"$alloy_log" 2>&1; then
    echo "FAIL: Alloy 6 CLI failed on specs/alloy/${model}.als:" >&2
    cat "$alloy_log" >&2
    exit 1
  fi
  python3 -B - "$alloy_log" "$alloy_out/receipt.json" "$REPO_ROOT/specs/alloy/${model}.als" "$model" <<'PY'
import json, pathlib, re, sys
log_text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
receipt_path = pathlib.Path(sys.argv[2])
als_text = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8")
model = sys.argv[4]

if re.search(r"(?:Syntax error|Type error|\[main\] ERROR alloy|^Error$)", log_text, re.M):
    print(f"FAIL: Alloy 6 reported error on {model}:", file=sys.stderr)
    print(log_text, file=sys.stderr)
    sys.exit(1)
if not receipt_path.is_file():
    print(f"FAIL: Alloy 6 did not produce receipt.json for {model}:", file=sys.stderr)
    print(log_text, file=sys.stderr)
    sys.exit(1)

data = json.loads(receipt_path.read_text(encoding="utf-8"))
cmds = data.get("commands", {})
if not cmds:
    print(f"FAIL: Alloy 6 executed 0 commands for {model}!", file=sys.stderr)
    sys.exit(1)

als_no_comments = re.sub(r"//.*", "", als_text)
expected_checks = len(re.findall(r"^\s*check\s+\w+", als_no_comments, re.M))
expected_runs = len(re.findall(r"^\s*run\s+\w+", als_no_comments, re.M))

checks = 0
runs = 0
failures = []
for name, info in cmds.items():
    ctype = info.get("type")
    sols = info.get("solution", [])
    if ctype == "check":
        checks += 1
        if sols:
            failures.append(f"check '{name}' found COUNTEREXAMPLE (SAT)")
    elif ctype == "run":
        runs += 1
        if not sols:
            failures.append(f"run '{name}' is VACUOUS (UNSAT)")
    else:
        failures.append(f"unknown command type '{ctype}' for '{name}'")

if checks != expected_checks or runs != expected_runs or checks == 0 or runs == 0:
    failures.append(
        f"command count mismatch (executed {checks} checks/{runs} runs, expected {expected_checks} checks/{expected_runs} runs)"
    )

if failures:
    print(f"FAIL: Alloy 6 verification failed for {model}: " + "; ".join(failures), file=sys.stderr)
    print(log_text, file=sys.stderr)
    sys.exit(1)

print(f"  [OK] Alloy 6 {model:<20}: {checks} checks UNSAT (0 counterexamples), {runs} runs SAT")
PY
  rm -rf "$alloy_out"
done

# 6d. Unconditional out-of-TCB `cargo-fuzz` build & bounded deterministic execution (all 5 targets)
echo "  [FUZZ] Building and running all ${#FUZZ_TARGETS[@]} out-of-TCB cargo-fuzz ASan targets..."
"$CARGO_FUZZ_BIN" build --fuzz-dir "$REPO_ROOT/fuzz" >/dev/null
FUZZ_RUNS="${HALOS_FUZZ_RUNS:-2000}"
FUZZ_MAX_TIME="${HALOS_FUZZ_MAX_TIME:-10}"
for target in "${FUZZ_TARGETS[@]}"; do
  fuzz_log="${TMP_KEYS}/fuzz-${target}.log"
  fuzz_work="${TMP_KEYS}/fuzz-work-${target}"
  fuzz_art="${TMP_KEYS}/fuzz-art-${target}"
  mkdir -p "$fuzz_work" "$fuzz_art"
  if ! "$CARGO_FUZZ_BIN" run --fuzz-dir "$REPO_ROOT/fuzz" "$target" \
      "$fuzz_work" "$REPO_ROOT/fuzz/corpus/${target}" -- \
      "-runs=${FUZZ_RUNS}" "-max_total_time=${FUZZ_MAX_TIME}" -seed=42 \
      "-artifact_prefix=${fuzz_art}/" >"$fuzz_log" 2>&1; then
    echo "FAIL: cargo-fuzz target '${target}' crashed or failed:" >&2
    tail -n 60 "$fuzz_log" >&2
    exit 1
  fi
  if [ -n "$(ls -A "$fuzz_art")" ]; then
    echo "FAIL: cargo-fuzz target '${target}' emitted crash/leak artifacts in ${fuzz_art}:" >&2
    ls -la "$fuzz_art" >&2
    tail -n 40 "$fuzz_log" >&2
    exit 1
  fi
  python3 -B - "$fuzz_log" "$target" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
target = sys.argv[2]
m = re.search(r"Done\s+(\d+)\s+runs\s+in\s+(\d+)\s+second", text)
if not m:
    print(f"FAIL: cargo-fuzz {target} missing 'Done N runs' completion line!", file=sys.stderr)
    print(text[-2000:], file=sys.stderr)
    sys.exit(1)
runs, secs = int(m.group(1)), int(m.group(2))
if runs <= 0:
    print(f"FAIL: cargo-fuzz {target} executed 0 runs!", file=sys.stderr)
    sys.exit(1)
print(f"  [OK] cargo-fuzz {target:<22}: {runs:>5} runs in {secs:>2}s (0 crashes, 0 ASan/leak errors)")
PY
  rm -rf "$fuzz_work" "$fuzz_art"
done

echo ""
echo "=== [7/12] Unified PRODUCTION Multi-Service OS Image (${QEMU_SMP}-Core SMP KVM Idle Proof + Binary HTRACE02 Replay + audit_tcb.sh --release) ==="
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
  cargo kernel-run --release --features require-signed-boot >"$PROD_LOG" 2>&1
PROD_RC=$?
set -e
cat "$PROD_LOG"

if [ "$PROD_RC" -ne 124 ]; then
  echo "FAIL: production OS image exited prematurely with rc=${PROD_RC} (expected rc=124 idle timeout in sti; hlt)!" >&2
  exit 1
fi
python3 -B - "$PROD_LOG" "$QEMU_SMP" <<'PY'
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

cargo build \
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
echo "--- [7b/12] Hardened Release TCB & Binary Symbol Audit (audit_tcb.sh --release) ---"
"$REPO_ROOT/scripts/audit_tcb.sh" --release

echo ""
echo "=== [8/12] Unified QUALIFICATION Multi-Service OS Image (2-Boot ${QEMU_SMP}-Core SMP KVM Persistence, Mid-Tx Crash, CoreRecovery, Binary HTRACE02 & Offline Replay) ==="
HALOS_QEMU_SMP="$QEMU_SMP" "$REPO_ROOT/scripts/verify_m4_persistence.sh"

echo ""
echo "=== [9/12] 100-Iteration Real External Host SIGKILL VFS Power-Cut Gate (verify_vfs_powercut.sh) ==="
HALOS_SKIP_BUNDLE_BUILD=1 HALOS_QEMU_SMP="$QEMU_SMP" "$REPO_ROOT/scripts/verify_vfs_powercut.sh"

echo ""
echo "=== [10/12] Live ${QEMU_SMP}-Core SMP Q35 + Intel VT-d OVMF UEFI Signed Boot, Binary HTRACE02 Replay, & 3 Negative Supply-Chain Proofs (verify_uefi_boot.sh) ==="
HALOS_QEMU_SMP="$QEMU_SMP" "$REPO_ROOT/scripts/verify_uefi_boot.sh"

echo ""
echo "=== [11/12] True Dual-Root Bit-for-Bit Reproducible Unified Production Build (Tiers 1-4, 0 Path Leaks) & All 4 Negative Live PVH Signed-Boot Proofs ==="
"$REPO_ROOT/scripts/verify_reproducible_build.sh"

echo ""
echo "=== [12/12] Live 4-vCPU Firecracker (IoQueue) & Cloud Hypervisor (virtio-iommu + HTRACE02) KVM Gates, Negative Anti-Downgrade Proof, & Xen PVH Audit ==="
HALOS_VMM_SIGN_SEED="$PROD_SIGN_SEED" "$REPO_ROOT/scripts/verify_vmm_gates.sh"

echo ""
echo "ALL 12 UNIFIED HALOS v0.6.0 VERIFICATION GATES PASSED."
