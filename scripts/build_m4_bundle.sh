#!/usr/bin/env bash
# Build standalone Ring-3 HALOS ELF64 binaries for Milestone M4 (`sentinel-core`,
# `berth`, `virtio-blk`, `vfs-svc`, `echo-stackless`), pack the BLAKE3-verified
# `HALOS_BUNDLE` (`target/halos-m4-bundle.img`), and audit zero external crates
# across `services/virtio-blk` and `services/vfs-svc`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
USER_TARGET="$REPO_ROOT/targets/x86_64-unknown-halos-user.json"
USER_LINKER="$REPO_ROOT/linker/user.ld"
OUT_DIR="$REPO_ROOT/target/m4"
BUNDLE_OUT="$REPO_ROOT/target/halos-m4-bundle.img"

mkdir -p "$OUT_DIR"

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

build_user_bin "$REPO_ROOT/services/sentinel-core/Cargo.toml" "sentinel-core" "fault-injection"
build_user_bin "$REPO_ROOT/services/berth/Cargo.toml"         "berth"
build_user_bin "$REPO_ROOT/services/virtio-blk/Cargo.toml"    "virtio-blk"    "fault-injection"
build_user_bin "$REPO_ROOT/services/vfs-svc/Cargo.toml"       "vfs-svc"       "fault-injection"
build_user_bin "$REPO_ROOT/apps/echo-stackless/Cargo.toml"    "echo-stackless"

echo "=== Building mkinitrd & packing M4 HALOS_BUNDLE ==="
cargo +nightly run \
  --manifest-path "$REPO_ROOT/tools/mkinitrd/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  -- \
  --out "$BUNDLE_OUT" \
  --stamp-halos-osabi \
  --elf "sentinel-core.elf=$OUT_DIR/sentinel-core.elf" \
  --elf "berth.elf=$OUT_DIR/berth.elf" \
  --elf "virtio-blk.elf=$OUT_DIR/virtio-blk.elf" \
  --elf "vfs-svc.elf=$OUT_DIR/vfs-svc.elf" \
  --elf "echo-stackless.elf=$OUT_DIR/echo-stackless.elf" \
  --manifest-from "sentinel-core.elf" "sentinel-core.manifest" \
  --manifest-from "berth.elf" "berth.manifest"

echo ""
echo "=== M4 Zero-External-Crate Lockfile Audit ==="
python3 - "$REPO_ROOT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])
for svc in ("services/virtio-blk", "services/vfs-svc", "services/sentinel-core", "services/berth"):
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
echo "=== Built M4 Ring-3 ELF64 & Bundle Sizes ==="
ls -lh \
  "$OUT_DIR/sentinel-core.elf" \
  "$OUT_DIR/berth.elf" \
  "$OUT_DIR/virtio-blk.elf" \
  "$OUT_DIR/vfs-svc.elf" \
  "$OUT_DIR/echo-stackless.elf" \
  "$BUNDLE_OUT"
