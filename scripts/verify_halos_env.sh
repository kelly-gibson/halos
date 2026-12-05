#!/usr/bin/env bash
# 4-tier HALOS local dev verification harness:
#   Tier 1: Host `cargo test` (unit + hidden adversarial suites)
#   Tier 2: `cargo clippy -- -D warnings`
#   Tier 3: Bare-metal `#![no_std]` cross-check (`--target x86_64-halos.json -Z build-std=core,compiler_builtins`)
#   Tier 4: `cargo +nightly miri test` (UB / pointer provenance / atomic ordering audit)
set -euo pipefail
export PATH="/home/kellz/.cargo/bin:$PATH"

DEV_DIR="/mnt/9904TB/dev/halos-dev"
TARGET_JSON="$DEV_DIR/x86_64-halos.json"
HOST_TRIPLE="x86_64-unknown-linux-gnu"

echo "=== [KERNEL] Bare-metal HALOS Xen PVH (x86_64-halos.json + QEMU KVM) ==="
(cd "$DEV_DIR" && cargo +nightly kernel-build && cargo +nightly kernel-test)
echo "  KERNEL BUILD + QEMU PVH TESTS: PASS"

echo ""
echo "=== [REFERENCE] crates/halos-rt (user v0.5.0 spike) ==="
(
  cd "$DEV_DIR/crates/halos-rt"
  cargo +nightly test --target "$HOST_TRIPLE" -q
  echo "  halos-rt host test : PASS"
  cargo +nightly clippy --target "$HOST_TRIPLE" --lib -q -- -D warnings
  echo "  halos-rt clippy    : PASS"
  cargo +nightly check -q -Z build-std=core,compiler_builtins -Z build-std-features=compiler-builtins-mem -Z json-target-spec --target "$TARGET_JSON"
  echo "  halos-rt no_std    : PASS"
  MIRIFLAGS="-Zmiri-ignore-leaks" cargo +nightly miri test --target "$HOST_TRIPLE" -q
  echo "  halos-rt miri      : PASS (0 UB, 0 data races)"
)

echo ""
echo "=== [CANDIDATES] S2.2-beta, S2.2-alpha, and Kimi K3.1 Pro ==="
for cdir in "$DEV_DIR"/candidates/*; do
  [ -f "$cdir/Cargo.toml" ] || continue
  cname=$(basename "$cdir")
  echo ""
  echo "--- Candidate: $cname ---"
  (
    cd "$cdir"
    if cargo +nightly test --target "$HOST_TRIPLE" -q -- --test-threads=1; then
      echo "  [T1 host+adv test] PASS"
    else
      echo "  [T1 host+adv test] FAIL"
    fi
    if cargo +nightly clippy --target "$HOST_TRIPLE" --lib -q -- -D warnings 2>/tmp/clippy_"$cname".err; then
      echo "  [T2 clippy -D W]   PASS"
    else
      echo "  [T2 clippy -D W]   WARN ($(grep -c 'error:' /tmp/clippy_"$cname".err || true) diagnostics)"
    fi
    if grep -q 'no_std' src/lib.rs 2>/dev/null; then
      if cargo +nightly check -q -Z build-std=core,compiler_builtins -Z build-std-features=compiler-builtins-mem -Z json-target-spec --target "$TARGET_JSON" 2>/tmp/nostd_"$cname".err; then
        echo "  [T3 x86_64-halos]  PASS (true bare-metal #![no_std])"
      else
        echo "  [T3 x86_64-halos]  FAIL ($(head -n 3 /tmp/nostd_"$cname".err | tr '\n' ' '))"
      fi
    else
      echo "  [T3 x86_64-halos]  N/A (std crate — needs #![no_std] port)"
    fi
  )
done

echo ""
echo "=== [T4 MIRI] Running Miri on pure #![no_std] candidates ==="
for cname in s22_beta_region_vfs s22_alpha_berth_elf64 s22_alpha_process_arena; do
  cdir="$DEV_DIR/candidates/$cname"
  [ -f "$cdir/Cargo.toml" ] || continue
  echo "--- Miri: $cname ---"
  if (cd "$cdir" && MIRIFLAGS="-Zmiri-ignore-leaks -Zmiri-disable-isolation" cargo +nightly miri test --target "$HOST_TRIPLE" --tests -q 2>/tmp/miri_"$cname".err); then
    echo "  [T4 miri --tests]  PASS"
  else
    echo "  [T4 miri --tests]  FAIL ($(tail -n 6 /tmp/miri_"$cname".err | tr '\n' ' '))"
  fi
done
