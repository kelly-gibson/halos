#!/usr/bin/env bash
# Portable 8-gate HALOS v0.5.0 local verification harness:
#   1. Host workspace unit + adversarial tests (`crates/Cargo.toml`) & tools (`halos-runec`, `mkinitrd`)
#   2. Workspace, tools, root PVH kernel, & ALL 8 Ring-3 service/app binaries Clippy (`-D warnings`)
#   3. Bare-metal `#![no_std]` cross-check (`x86_64-unknown-none`) + isolated feature-gate checks
#   4. Miri UB / provenance / atomic ordering audit (`halos-rt --features kernel-frame-alloc`)
#   5. Bare-metal Xen PVH kernel build + 4-core SMP QEMU KVM/TCG `kernel-test`
#   6. Milestone M3 bundle build (`halos-runec`, 6 Ring-3 ELF64s, `mkinitrd`, Exit Gate #1 audit)
#   7. Live QEMU Milestone M3 initrd boot verification (`target/halos-m3-bundle.img`)
#   8. Live 4-core SMP Milestone M4 2-boot VirtIO-blk + VFS persistence & driver crash-isolation proof
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
WORKSPACE_MANIFEST="$REPO_ROOT/crates/Cargo.toml"
USER_TARGET="$REPO_ROOT/targets/x86_64-unknown-halos-user.json"

echo "=== [1/8] Workspace & Host Tool Tests (crates, halos-runec, mkinitrd) ==="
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
echo "=== [2/8] Workspace, Tools, Root Kernel & All 8 Ring-3 Binaries Clippy (-D warnings) ==="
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
for ring3_crate in \
  services/sentinel-core \
  services/berth \
  services/sentinel-logic \
  services/virtio-blk \
  services/vfs-svc \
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
echo "=== [3/8] Bare-Metal #![no_std] & Feature-Gate Checks (x86_64-unknown-none) ==="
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
echo "=== [4/8] Miri Audit (halos-rt --features kernel-frame-alloc) ==="
MIRIFLAGS="-Zmiri-ignore-leaks" cargo +nightly miri test \
  --manifest-path "$WORKSPACE_MANIFEST" \
  -p halos-rt \
  --features kernel-frame-alloc \
  --target "$HOST_TRIPLE"

echo ""
echo "=== [5/8] Bare-Metal Xen PVH Kernel Build & 4-Core SMP QEMU Tests ==="
cargo +nightly kernel-build
HALOS_QEMU_SMP=4 cargo +nightly kernel-test

echo ""
echo "=== [6/8] Milestone M3 Bundle Build & Exit Gate #1 Audit ==="
"$REPO_ROOT/scripts/build_m3_bundle.sh"

echo ""
echo "=== [7/8] Live QEMU Milestone M3 Initrd Verification ==="
HALOS_INITRD="$REPO_ROOT/target/halos-m3-bundle.img" cargo +nightly kernel-run

echo ""
echo "=== [8/8] Live 4-Core SMP Milestone M4 2-Boot Persistence & Driver Crash-Isolation ==="
"$REPO_ROOT/scripts/verify_m4_persistence.sh"

echo ""
echo "ALL 8 HALOS VERIFICATION GATES PASSED."
