#!/usr/bin/env bash
# Build AOT-compiled BLAKE3-verified HTrace Rune probe units (`trace_v1.unit`,
# `trace_v2.unit`) via `halos-runec`, build all 4 Ring-3 HALOS ELF64 binaries
# for Milestone M7 (`sentinel-core`, `berth`, `echo-stackless`, `trace-svc`),
# pack the 8-entry BLAKE3-verified `HALOS_BUNDLE` (`target/halos-m7-bundle.img`),
# and audit zero external crates across all M7 Ring-3 lockfiles.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
USER_TARGET="$REPO_ROOT/targets/x86_64-unknown-halos-user.json"
USER_LINKER="$REPO_ROOT/linker/user.ld"
OUT_DIR="$REPO_ROOT/target/m7"
BUNDLE_OUT="$REPO_ROOT/target/halos-m7-bundle.img"

mkdir -p "$OUT_DIR"

echo "=== Building halos-runec (host AOT Rune compiler) ==="
cargo +nightly build \
  --manifest-path "$REPO_ROOT/tools/halos-runec/Cargo.toml" \
  --release \
  --target "$HOST_TRIPLE"

RUNEC_BIN="$REPO_ROOT/tools/halos-runec/target/${HOST_TRIPLE}/release/halos-runec"

echo "=== AOT-compiling HTrace Rune probe scripts into BLAKE3-verified HRNEUNIT blobs ==="
"$RUNEC_BIN" --in "$REPO_ROOT/policy/trace_syscall_latency.rn" --out "$OUT_DIR/trace_v1.unit"
"$RUNEC_BIN" --in "$REPO_ROOT/policy/trace_ipc_audit.rn"       --out "$OUT_DIR/trace_v2.unit"

build_user_bin() {
  local manifest_path="$1"
  local bin_name="$2"
  echo "=== Building Ring-3 ELF64: ${bin_name} ==="
  RUSTFLAGS="-C link-arg=-T${USER_LINKER}" \
    cargo +nightly build \
      --manifest-path "$manifest_path" \
      --release \
      --target "$USER_TARGET" \
      --target-dir "$OUT_DIR/cargo-target" \
      -Z build-std=core,compiler_builtins \
      -Z build-std-features=compiler-builtins-mem
  cp "$OUT_DIR/cargo-target/x86_64-unknown-halos-user/release/${bin_name}" \
     "$OUT_DIR/${bin_name}.elf"
}

build_user_bin "$REPO_ROOT/services/sentinel-core/Cargo.toml" "sentinel-core"
build_user_bin "$REPO_ROOT/services/berth/Cargo.toml"         "berth"
build_user_bin "$REPO_ROOT/apps/echo-stackless/Cargo.toml"    "echo-stackless"
build_user_bin "$REPO_ROOT/services/trace-svc/Cargo.toml"     "trace-svc"

echo "=== Building mkinitrd & packing 8-entry M7 HALOS_BUNDLE ==="
cargo +nightly run \
  --manifest-path "$REPO_ROOT/tools/mkinitrd/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  -- \
  --out "$BUNDLE_OUT" \
  --stamp-halos-osabi \
  --elf "sentinel-core.elf=$OUT_DIR/sentinel-core.elf" \
  --elf "berth.elf=$OUT_DIR/berth.elf" \
  --elf "echo-stackless.elf=$OUT_DIR/echo-stackless.elf" \
  --elf "trace-svc.elf=$OUT_DIR/trace-svc.elf" \
  --unit "trace_v1.unit=$OUT_DIR/trace_v1.unit" \
  --unit "trace_v2.unit=$OUT_DIR/trace_v2.unit" \
  --manifest-from "sentinel-core.elf" "sentinel-core.manifest" \
  --manifest-from "berth.elf" "berth.manifest"

echo ""
echo "=== M7 Zero-External-Crate Lockfile Audit ==="
python3 - "$REPO_ROOT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
targets = (
    "services/sentinel-core",
    "services/berth",
    "services/trace-svc",
    "apps/echo-stackless",
)
for svc in targets:
    lock_path = root / svc / "Cargo.lock"
    if not lock_path.is_file():
        sys.exit(f"FAIL: missing {lock_path}")
    text = lock_path.read_text(encoding="utf-8")
    if re.search(r'^\s*source\s*=', text, re.MULTILINE):
        sys.exit(f"FAIL: external crate `source =` found in {lock_path}")
    pkgs = re.findall(r'^name\s*=\s*"([^"]+)"', text, re.MULTILINE)
    print(f"  [OK] {svc}/Cargo.lock: {len(pkgs)} local-only crates ({', '.join(pkgs)}), 0 external crates")
PY

echo ""
echo "=== Built M7 Ring-3 ELF64, .unit, & Bundle Sizes ==="
ls -lh \
  "$OUT_DIR/trace_v1.unit" \
  "$OUT_DIR/trace_v2.unit" \
  "$OUT_DIR/sentinel-core.elf" \
  "$OUT_DIR/berth.elf" \
  "$OUT_DIR/echo-stackless.elf" \
  "$OUT_DIR/trace-svc.elf" \
  "$BUNDLE_OUT"
