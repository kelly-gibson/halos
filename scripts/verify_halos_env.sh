#!/usr/bin/env bash
# Portable 7-gate HALOS v0.5.0 local verification harness:
#   1. Host workspace unit + adversarial tests (`crates/Cargo.toml`) & tools (`halos-runec`, `mkinitrd`)
#   2. Workspace, tools, & root PVH kernel Clippy (`-D warnings`)
#   3. Bare-metal `#![no_std]` cross-check (`x86_64-unknown-none`) + isolated feature-gate checks
#   4. Miri UB / provenance / atomic ordering audit (`halos-rt --features kernel-frame-alloc`)
#   5. Bare-metal Xen PVH kernel build + QEMU KVM/TCG `kernel-test`
#   6. Milestone M3 bundle build (`halos-runec`, 6 Ring-3 ELF64s, `mkinitrd`, Exit Gate #1 audit)
#   7. Live QEMU Milestone M3 initrd boot verification (`target/halos-m3-bundle.img`)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
WORKSPACE_MANIFEST="$REPO_ROOT/crates/Cargo.toml"

echo "=== [1/7] Workspace & Host Tool Tests (crates, halos-runec, mkinitrd) ==="
cargo +nightly test \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target "$HOST_TRIPLE" \
  --workspace \
  -- --test-threads=1
cargo +nightly test \
  --manifest-path "$REPO_ROOT/tools/halos-runec/Cargo.toml" \
  --target "$HOST_TRIPLE"
cargo +nightly test \
  --manifest-path "$REPO_ROOT/tools/mkinitrd/Cargo.toml" \
  --target "$HOST_TRIPLE"

echo ""
echo "=== [2/7] Workspace, Tools & Root Kernel Clippy (-D warnings) ==="
cargo +nightly clippy \
  --manifest-path "$WORKSPACE_MANIFEST" \
  --target "$HOST_TRIPLE" \
  --workspace \
  --all-targets \
  -- -D warnings
cargo +nightly clippy \
  --manifest-path "$REPO_ROOT/tools/halos-runec/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  --all-targets \
  -- -D warnings
cargo +nightly clippy \
  --manifest-path "$REPO_ROOT/tools/mkinitrd/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  --all-targets \
  -- -D warnings
cargo +nightly clippy \
  --target x86_64-halos.json \
  -Z build-std=core,compiler_builtins \
  -Z build-std-features=compiler-builtins-mem \
  --all-targets \
  -- -D warnings

echo ""
echo "=== [3/7] Bare-Metal #![no_std] & Feature-Gate Checks (x86_64-unknown-none) ==="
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
  -p halos-rt --no-default-features

echo ""
echo "=== [4/7] Miri Audit (halos-rt --features kernel-frame-alloc) ==="
MIRIFLAGS="-Zmiri-ignore-leaks" cargo +nightly miri test \
  --manifest-path "$WORKSPACE_MANIFEST" \
  -p halos-rt \
  --features kernel-frame-alloc \
  --target "$HOST_TRIPLE"

echo ""
echo "=== [5/7] Bare-Metal Xen PVH Kernel Build & QEMU Tests ==="
cargo +nightly kernel-build
cargo +nightly kernel-test

echo ""
echo "=== [6/7] Milestone M3 Bundle Build & Exit Gate #1 Audit ==="
"$REPO_ROOT/scripts/build_m3_bundle.sh"

echo ""
echo "=== [7/7] Live QEMU Milestone M3 Initrd Verification ==="
HALOS_INITRD="$REPO_ROOT/target/halos-m3-bundle.img" cargo +nightly kernel-run

echo ""
echo "ALL 7 HALOS VERIFICATION GATES PASSED."
