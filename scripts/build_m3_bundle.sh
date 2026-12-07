#!/usr/bin/env bash
# Build all 4 AOT-compiled BLAKE3-verified `.unit` blobs (`halos-runec`),
# all 6 standalone Ring-3 HALOS ELF64 binaries (`sentinel-core`, `berth`,
# `echo-stackless`, `sentinel-logic`, `rune-stackless`, `rune-stackful`),
# pack the 12-entry BLAKE3-verified `HALOS_BUNDLE` (`target/halos-m3-bundle.img`),
# and run the automated Milestone M3 Exit Gate #1 Audit Surface check.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
USER_TARGET="$REPO_ROOT/targets/x86_64-unknown-halos-user.json"
USER_LINKER="$REPO_ROOT/linker/user.ld"
OUT_DIR="$REPO_ROOT/target/m3"
BUNDLE_OUT="$REPO_ROOT/target/halos-m3-bundle.img"

mkdir -p "$OUT_DIR"

echo "=== Building halos-runec (host AOT Rune compiler) ==="
cargo +nightly build \
  --manifest-path "$REPO_ROOT/tools/halos-runec/Cargo.toml" \
  --release \
  --target "$HOST_TRIPLE"

RUNEC_BIN="$REPO_ROOT/tools/halos-runec/target/${HOST_TRIPLE}/release/halos-runec"

echo "=== AOT-compiling Rune sources into BLAKE3-verified HRNEUNIT blobs ==="
"$RUNEC_BIN" --in "$REPO_ROOT/policy/default_policy.rn"       --out "$OUT_DIR/default_policy.unit"
"$RUNEC_BIN" --in "$REPO_ROOT/policy/policy_v2.rn"            --out "$OUT_DIR/policy_v2.unit"
"$RUNEC_BIN" --in "$REPO_ROOT/apps/rune-stackless/counter.rn" --out "$OUT_DIR/counter.unit"
"$RUNEC_BIN" --in "$REPO_ROOT/apps/rune-stackful/worker.rn"   --out "$OUT_DIR/worker.unit"

build_user_bin() {
  local manifest_path="$1"
  local bin_name="$2"
  local extra_features="${3:-}"
  echo "=== Building Ring-3 ELF64: ${bin_name} ==="
  local feat_args=()
  if [ -n "$extra_features" ]; then
    feat_args=(--features "$extra_features")
  fi
  RUSTFLAGS="-C link-arg=-T${USER_LINKER}" \
    cargo +nightly build \
      --manifest-path "$manifest_path" \
      --release \
      "${feat_args[@]}" \
      --target "$USER_TARGET" \
      --target-dir "$OUT_DIR/cargo-target" \
      -Z build-std=core,compiler_builtins \
      -Z build-std-features=compiler-builtins-mem
  cp "$OUT_DIR/cargo-target/x86_64-unknown-halos-user/release/${bin_name}" \
     "$OUT_DIR/${bin_name}.elf"
}

build_user_bin "$REPO_ROOT/services/sentinel-core/Cargo.toml"  "sentinel-core"  "fault-injection"
build_user_bin "$REPO_ROOT/services/berth/Cargo.toml"          "berth"
build_user_bin "$REPO_ROOT/apps/echo-stackless/Cargo.toml"     "echo-stackless"
build_user_bin "$REPO_ROOT/services/sentinel-logic/Cargo.toml" "sentinel-logic" "fault-injection"
build_user_bin "$REPO_ROOT/apps/rune-stackless/Cargo.toml"     "rune-stackless"
build_user_bin "$REPO_ROOT/apps/rune-stackful/Cargo.toml"      "rune-stackful"

echo "=== Building mkinitrd & packing 12-entry M3 HALOS_BUNDLE ==="
cargo +nightly run \
  --manifest-path "$REPO_ROOT/tools/mkinitrd/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  -- \
  --out "$BUNDLE_OUT" \
  --stamp-halos-osabi \
  --elf "sentinel-core.elf=$OUT_DIR/sentinel-core.elf" \
  --elf "berth.elf=$OUT_DIR/berth.elf" \
  --elf "echo-stackless.elf=$OUT_DIR/echo-stackless.elf" \
  --elf "sentinel-logic.elf=$OUT_DIR/sentinel-logic.elf" \
  --elf "rune-stackless.elf=$OUT_DIR/rune-stackless.elf" \
  --elf "rune-stackful.elf=$OUT_DIR/rune-stackful.elf" \
  --unit "default_policy.unit=$OUT_DIR/default_policy.unit" \
  --unit "policy_v2.unit=$OUT_DIR/policy_v2.unit" \
  --unit "counter.unit=$OUT_DIR/counter.unit" \
  --unit "worker.unit=$OUT_DIR/worker.unit" \
  --manifest-from "sentinel-core.elf" "sentinel-core.manifest" \
  --manifest-from "berth.elf" "berth.manifest"

echo ""
echo "=== Exit Gate #1: Automated Audit Surface Check ==="
python3 - "$REPO_ROOT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])

# 1. Check services/sentinel-logic/Cargo.lock: zero external crates, zero rune-modules, zero halos-berth.
lock_path = root / "services/sentinel-logic/Cargo.lock"
if not lock_path.is_file():
    sys.exit(f"FAIL: missing {lock_path}")
lock_text = lock_path.read_text(encoding="utf-8")

if re.search(r'^\s*source\s*=', lock_text, re.MULTILINE):
    sys.exit("FAIL: external crate `source =` found in services/sentinel-logic/Cargo.lock")

pkgs = re.findall(r'^name\s*=\s*"([^"]+)"', lock_text, re.MULTILINE)
forbidden = {"rune-modules", "halos-berth", "halos-mem", "halos-ipc", "halos-sentinel-core"}
bad = sorted(set(pkgs) & forbidden)
if bad:
    sys.exit(f"FAIL: forbidden packages linked into sentinel-logic: {bad}")

print(f"  [OK] services/sentinel-logic/Cargo.lock: {len(pkgs)} local-only crates ({', '.join(pkgs)}), 0 external crates, 0 rune-modules")

# 2. Check crates/halos-rune-vm/src/bound_native.rs: strictly the 4 normative functions,
#    and confirm crates/halos-rune-host re-exports it verbatim.
bn_path = root / "crates/halos-rune-vm/src/bound_native.rs"
bn_text = bn_path.read_text(encoding="utf-8")
exported_fns = re.findall(r'\bpub\s+(?:const\s+|unsafe\s+)?fn\s+([A-Za-z0-9_]+)', bn_text)
expected = ["propose_restart", "propose_teardown", "cap_invoke", "trace"]
if exported_fns != expected:
    sys.exit(f"FAIL: bound_native exports {exported_fns}, expected strictly {expected}")

host_path = root / "crates/halos-rune-host/src/lib.rs"
host_text = host_path.read_text(encoding="utf-8")
if "bound_native" not in host_text or "halos_rune_vm" not in host_text:
    sys.exit("FAIL: crates/halos-rune-host/src/lib.rs must re-export halos_rune_vm::bound_native")

print(f"  [OK] crates/halos-rune-vm::bound_native (re-exported by halos-rune-host): strictly 4 normative functions ({', '.join(exported_fns)})")
PY

echo ""
echo "=== Built M3 .unit, Ring-3 ELF64, & Bundle Sizes ==="
ls -lh \
  "$OUT_DIR/default_policy.unit" \
  "$OUT_DIR/policy_v2.unit" \
  "$OUT_DIR/counter.unit" \
  "$OUT_DIR/worker.unit" \
  "$OUT_DIR/sentinel-core.elf" \
  "$OUT_DIR/berth.elf" \
  "$OUT_DIR/echo-stackless.elf" \
  "$OUT_DIR/sentinel-logic.elf" \
  "$OUT_DIR/rune-stackless.elf" \
  "$OUT_DIR/rune-stackful.elf" \
  "$BUNDLE_OUT"
