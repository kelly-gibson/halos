#!/usr/bin/env bash
# Build all three standalone Ring-3 HALOS ELF64 binaries (`sentinel-core`, `berth`,
# `echo-stackless`), synthesize a hostile W^X + PT_INTERP ELF64 for Gate 3, and
# pack a BLAKE3-verified `HALOS_BUNDLE` PVH initrd (`target/halos-bundle.img`).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
USER_TARGET="$REPO_ROOT/targets/x86_64-unknown-halos-user.json"
USER_LINKER="$REPO_ROOT/linker/user.ld"
OUT_DIR="$REPO_ROOT/target/m2"
BUNDLE_OUT="$REPO_ROOT/target/halos-bundle.img"

mkdir -p "$OUT_DIR"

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
build_user_bin "$REPO_ROOT/services/berth/Cargo.toml" "berth"
build_user_bin "$REPO_ROOT/apps/echo-stackless/Cargo.toml" "echo-stackless"

echo "=== Generating hostile Gate-3 ELF64 (PT_INTERP + W+X PT_LOAD) ==="
python3 - "$OUT_DIR/bad-hostile.elf" <<'PY'
import struct, sys

out_path = sys.argv[1]
buf = bytearray(256)
# ELF64 header: EI_MAG, ELFCLASS64, ELFDATA2LSB, EV_CURRENT, ELFOSABI_SYSV
buf[0:4] = b"\x7fELF"
buf[4] = 2
buf[5] = 1
buf[6] = 1
buf[7] = 0
struct.pack_into("<HHIQQQIHHHHHH", buf, 16,
    2,           # ET_EXEC
    62,          # EM_X86_64
    1,           # EV_CURRENT
    0x00400000,  # e_entry
    64,          # e_phoff
    0,           # e_shoff
    0,           # e_flags
    64,          # e_ehsize
    56,          # e_phentsize
    2,           # e_phnum
    0,           # e_shentsize
    0,           # e_shnum
    0,           # e_shstrndx
)
# PHDR 0: PT_INTERP (type=3) - forbidden dynamic linker
struct.pack_into("<IIQQQQQQ", buf, 64,
    3, 4, 176, 0x004000b0, 0x004000b0, 16, 16, 1
)
# PHDR 1: PT_LOAD with W+X (PF_R|PF_W|PF_X = 7) - forbidden W^X violation
struct.pack_into("<IIQQQQQQ", buf, 64 + 56,
    1, 7, 192, 0x00400000, 0x00400000, 32, 32, 4096
)
buf[176:192] = b"/lib/ld-hostile\0"
buf[192:194] = b"\x0f\x0b"

with open(out_path, "wb") as f:
    f.write(buf)
PY

echo "=== Building mkinitrd & packing HALOS_BUNDLE ==="
cargo +nightly run \
  --manifest-path "$REPO_ROOT/tools/mkinitrd/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  -- \
  --out "$BUNDLE_OUT" \
  --stamp-halos-osabi \
  --elf "sentinel-core.elf=$OUT_DIR/sentinel-core.elf" \
  --elf "berth.elf=$OUT_DIR/berth.elf" \
  --elf "echo-stackless.elf=$OUT_DIR/echo-stackless.elf" \
  --raw "bad-hostile.elf=$OUT_DIR/bad-hostile.elf" \
  --manifest-from "sentinel-core.elf" "sentinel-core.manifest" \
  --manifest-from "berth.elf" "berth.manifest"

echo ""
echo "=== Built Ring-3 ELF64 & Bundle Sizes ==="
ls -lh \
  "$OUT_DIR/sentinel-core.elf" \
  "$OUT_DIR/berth.elf" \
  "$OUT_DIR/echo-stackless.elf" \
  "$OUT_DIR/bad-hostile.elf" \
  "$BUNDLE_OUT"
