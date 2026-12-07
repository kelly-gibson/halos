#!/usr/bin/env bash
# HALOS v0.6.0 Bit-for-Bit Reproducible Unified Production Build & Negative
# Live PVH Signed-Boot Proof (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §2–§3`):
#
#   1. Builds two independent clean unified production builds (`repro-a` and
#      `repro-b`, distinct work dirs & cargo target dirs) under
#      `SOURCE_DATE_EPOCH=1700000000`, `LC_ALL=C`, `TZ=UTC`:
#      - Tier 1: Release Ring-0 PVH kernel ELF (`--release --features require-signed-boot`,
#        non-blocklisted ephemeral pubkey, `HALOS_MIN_ROLLBACK_SVN=2`)
#      - Tier 2: All 5 production `HRNEUNIT` v2 `.unit` files
#      - Tier 3: Full unified production `HALOS_BUNDLE` v2 (`unsigned` & `HLOSSIG2` signed)
#   2. Verifies bit-for-bit equality via `cmp -s`, `halos-sign hash` (BLAKE3),
#      and `sha256sum` across all 3 tiers.
#   3. Verifies RFC 8032 Ed25519 `HLOSSIG2` signature & 1-bit tamper rejection
#      in `halos-sign verify-bundle`.
#   4. Executes all 4 negative live PVH signed-boot proofs under
#      `--release --features require-signed-boot` (`HALOS_MIN_ROLLBACK_SVN=2`):
#      - Unsigned `HALOS_BUNDLE` v2 -> fail closed (`UnsignedBundleRejected`)
#      - Untrusted/wrong keypair `HLOSSIG2` -> fail closed (`PublicKeyMismatch`)
#      - 1-bit flipped signed `HLOSSIG2` -> fail closed (`InvalidSignature` / `DigestMismatch`)
#      - `rollback_svn`-downgraded (`svn=1 < min_svn=2`) signed `HLOSSIG2` ->
#        fail closed (`RollbackSvnTooLow`)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
export LC_ALL=C
export TZ=UTC

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
REPRO_A="$REPO_ROOT/target/repro-a"
REPRO_B="$REPO_ROOT/target/repro-b"

# Non-blocklisted deterministic ephemeral seeds (never in `halos_sign::BLOCKLISTED_PUBKEYS`)
TRUSTED_SEED="c3d4e5f60718293a4b5c6d7e8f90a1b2123456789abcdef0fedcba9876543210"
UNTRUSTED_SEED="d4e5f60718293a4b5c6d7e8f90a1b2c3fedcba9876543210123456789abcdef0"
MIN_SVN=2

TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT

echo "=== [Repro 1/4] Building host tools (halos-runec, mkinitrd, halos-sign) [--locked] ==="
for tool in halos-runec mkinitrd halos-sign; do
  cargo +nightly build \
    --manifest-path "$REPO_ROOT/tools/${tool}/Cargo.toml" \
    --target "$HOST_TRIPLE" \
    --release \
    --locked >/dev/null
done

HALOS_SIGN="$REPO_ROOT/tools/halos-sign/target/${HOST_TRIPLE}/release/halos-sign"

build_clean_kernel_and_bundle() {
  local out_dir="$1"
  local ktarget_dir="${out_dir}/kernel-target"
  rm -rf "$out_dir"
  mkdir -p "$out_dir"

  # Tier 2 + Tier 3: Unified production bundle (all 9 ELFs + 5 .units + system.topology + HLOSSIG2)
  "$REPO_ROOT/scripts/build_system_bundle.sh" \
    --profile production \
    --release \
    --sign-seed "$TRUSTED_SEED" \
    --svn "$MIN_SVN" \
    --build-epoch "$SOURCE_DATE_EPOCH" \
    --work-dir "$out_dir" \
    --out-pub "${out_dir}/release.pub" \
    --out "${out_dir}/halos-system-bundle-production.signed.img" >/dev/null

  local pub_hex
  pub_hex="$(tr -d '[:space:]' < "${out_dir}/release.pub")"

  # Tier 1: Reproducible release Ring-0 PVH kernel ELF (`--features require-signed-boot`)
  local k_rflags="-Znext-solver=globally -C link-arg=--build-id=none --remap-path-prefix=${REPO_ROOT}=/halos --remap-path-prefix=${ktarget_dir}=/halos-ktarget --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup -C debuginfo=0 -C strip=debuginfo -C codegen-units=1"
  RUSTFLAGS="$k_rflags" \
  HALOS_BOOT_PUBKEY_HEX="$pub_hex" \
  HALOS_MIN_ROLLBACK_SVN="$MIN_SVN" \
    cargo +nightly build \
      --target x86_64-halos.json \
      --target-dir "$ktarget_dir" \
      --release \
      --features require-signed-boot \
      -Z build-std=core,compiler_builtins \
      -Z build-std-features=compiler-builtins-mem >/dev/null

  cp "${ktarget_dir}/x86_64-halos/release/halos" "${out_dir}/halos-kernel.elf"
}

expect_signed_boot_rejected() {
  local label="$1"
  local initrd_path="$2"
  local expected_regex="$3"
  local kernel_elf="$4"
  local neg_log="${TMP_WORK}/${label}.log"

  set +e
  HALOS_QEMU_SMP=2 \
  HALOS_QEMU_TIMEOUT_S=20 \
  HALOS_INITRD="$initrd_path" \
    "$REPO_ROOT/scripts/qemu_pvh_runner.sh" "$kernel_elf" >"$neg_log" 2>&1
  local rc=$?
  set -e

  if [ "$rc" -eq 0 ]; then
    echo "FAIL: require-signed-boot unexpectedly ACCEPTED ${label}!" >&2
    cat "$neg_log" >&2
    exit 1
  fi
  if ! grep -Eq "$expected_regex" "$neg_log"; then
    echo "FAIL: require-signed-boot rejected ${label} (rc=${rc}) but log lacked /${expected_regex}/:" >&2
    cat "$neg_log" >&2
    exit 1
  fi
  echo "  [OK] require-signed-boot rejected ${label} fail-closed (rc=${rc}, matched /${expected_regex}/)."
}

echo ""
echo "=== [Repro 2/4] Two Independent Clean Unified Production Builds (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}, svn=${MIN_SVN}) ==="
build_clean_kernel_and_bundle "$REPRO_A"
build_clean_kernel_and_bundle "$REPRO_B"

# Tier 1: Kernel ELF reproducibility
KERNEL_A="${REPRO_A}/halos-kernel.elf"
KERNEL_B="${REPRO_B}/halos-kernel.elf"
K_B3_A="$("$HALOS_SIGN" hash "$KERNEL_A" | awk '{print $1}')"
K_B3_B="$("$HALOS_SIGN" hash "$KERNEL_B" | awk '{print $1}')"
K_SHA_A="$(sha256sum "$KERNEL_A" | awk '{print $1}')"
K_SHA_B="$(sha256sum "$KERNEL_B" | awk '{print $1}')"
echo "  [Tier 1] Kernel ELF BLAKE3: $K_B3_A"
echo "  [Tier 1] Kernel ELF SHA256: $K_SHA_A"
cmp -s "$KERNEL_A" "$KERNEL_B" || { echo "FAIL: Tier 1 kernel ELF repro-a != repro-b!" >&2; exit 1; }
[ "$K_B3_A" = "$K_B3_B" ] && [ "$K_SHA_A" = "$K_SHA_B" ] || { echo "FAIL: Tier 1 kernel hash mismatch!" >&2; exit 1; }
echo "  [OK] Tier 1: Bit-for-bit reproducible release Ring-0 PVH kernel ELF confirmed!"

# Tier 2: All 5 production HRNEUNIT v2 .unit files
for unit in \
  default_policy.unit \
  counter.unit \
  stackful_worker.unit \
  trace_syscall_latency.unit \
  trace_ipc_audit.unit
do
  cmp -s "${REPRO_A}/${unit}" "${REPRO_B}/${unit}" || {
    echo "FAIL: Tier 2 unit ${unit} differs between repro-a and repro-b!" >&2
    exit 1
  }
done
echo "  [OK] Tier 2: All 5 production HRNEUNIT v2 .unit files bit-for-bit identical!"

# Tier 3: Unified production HALOS_BUNDLE v2 (unsigned + HLOSSIG2 signed)
UNSIGNED_A="${REPRO_A}/halos-system-bundle-production.unsigned.img"
UNSIGNED_B="${REPRO_B}/halos-system-bundle-production.unsigned.img"
SIGNED_A="${REPRO_A}/halos-system-bundle-production.signed.img"
SIGNED_B="${REPRO_B}/halos-system-bundle-production.signed.img"
PUB_A="${REPRO_A}/release.pub"

U_B3_A="$("$HALOS_SIGN" hash "$UNSIGNED_A" | awk '{print $1}')"
U_B3_B="$("$HALOS_SIGN" hash "$UNSIGNED_B" | awk '{print $1}')"
S_B3_A="$("$HALOS_SIGN" hash "$SIGNED_A" | awk '{print $1}')"
S_B3_B="$("$HALOS_SIGN" hash "$SIGNED_B" | awk '{print $1}')"
S_SHA_A="$(sha256sum "$SIGNED_A" | awk '{print $1}')"
S_SHA_B="$(sha256sum "$SIGNED_B" | awk '{print $1}')"
echo "  [Tier 3] Signed Bundle BLAKE3: $S_B3_A"
echo "  [Tier 3] Signed Bundle SHA256: $S_SHA_A"

cmp -s "$UNSIGNED_A" "$UNSIGNED_B" || { echo "FAIL: Tier 3 unsigned bundle repro-a != repro-b!" >&2; exit 1; }
cmp -s "$SIGNED_A" "$SIGNED_B"     || { echo "FAIL: Tier 3 signed HLOSSIG2 bundle repro-a != repro-b!" >&2; exit 1; }
[ "$U_B3_A" = "$U_B3_B" ] && [ "$S_B3_A" = "$S_B3_B" ] && [ "$S_SHA_A" = "$S_SHA_B" ] || {
  echo "FAIL: Tier 3 bundle hash mismatch!" >&2
  exit 1
}
echo "  [OK] Tier 3: Bit-for-bit reproducible unified HALOS_BUNDLE v2 + HLOSSIG2 confirmed!"

echo ""
echo "=== [Repro 3/4] Generating Negative-Test Signed Artifacts (Tampered, Untrusted Key, SVN Downgrade) ==="
"$HALOS_SIGN" verify-bundle --pubkey "$PUB_A" --min-svn "$MIN_SVN" --in "$SIGNED_A"

# Artifact 1: 1-bit flipped signed bundle (payload bit flip)
TAMPERED_BUNDLE="${TMP_WORK}/halos-system-bundle-production.tampered.img"
cp "$SIGNED_A" "$TAMPERED_BUNDLE"
python3 - "$TAMPERED_BUNDLE" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
data = bytearray(p.read_bytes())
data[len(data) - 1] ^= 0x01
p.write_bytes(data)
PY
if "$HALOS_SIGN" verify-bundle --pubkey "$PUB_A" --min-svn "$MIN_SVN" --in "$TAMPERED_BUNDLE" >/dev/null 2>&1; then
  echo "FAIL: halos-sign accepted a 1-bit flipped bundle!" >&2
  exit 1
fi
echo "  [OK] 1-bit flipped HLOSSIG2 bundle rejected fail-closed by halos-sign."

# Artifact 2: Untrusted keypair signed bundle
UNTRUSTED_SEC="${TMP_WORK}/untrusted.sec"
UNTRUSTED_PUB="${TMP_WORK}/untrusted.pub"
UNTRUSTED_BUNDLE="${TMP_WORK}/halos-system-bundle-production.untrusted.img"
"$HALOS_SIGN" keygen --seed-hex "$UNTRUSTED_SEED" --out-sec "$UNTRUSTED_SEC" --out-pub "$UNTRUSTED_PUB" >/dev/null
"$HALOS_SIGN" sign-bundle \
  --key "$UNTRUSTED_SEC" \
  --svn "$MIN_SVN" \
  --build-epoch "$SOURCE_DATE_EPOCH" \
  --in "$UNSIGNED_A" \
  --out "$UNTRUSTED_BUNDLE" >/dev/null

# Artifact 3: Trusted keypair, valid Ed25519 signature, but downgraded rollback_svn=1 < min_svn=2
TRUSTED_SEC="${TMP_WORK}/trusted.sec"
TRUSTED_PUB_TMP="${TMP_WORK}/trusted.pub"
DOWNGRADED_BUNDLE="${TMP_WORK}/halos-system-bundle-production.svn1.img"
"$HALOS_SIGN" keygen --seed-hex "$TRUSTED_SEED" --out-sec "$TRUSTED_SEC" --out-pub "$TRUSTED_PUB_TMP" >/dev/null
"$HALOS_SIGN" sign-bundle \
  --key "$TRUSTED_SEC" \
  --svn 1 \
  --build-epoch "$SOURCE_DATE_EPOCH" \
  --in "$UNSIGNED_A" \
  --out "$DOWNGRADED_BUNDLE" >/dev/null

echo ""
echo "=== [Repro 4/4] All 4 Negative Live PVH Signed-Boot Proofs (--release --features require-signed-boot, min_svn=${MIN_SVN}) ==="
expect_signed_boot_rejected "unsigned-bundle"        "$UNSIGNED_A"        "UnsignedBundleRejected"            "$KERNEL_A"
expect_signed_boot_rejected "untrusted-key-bundle"   "$UNTRUSTED_BUNDLE"  "PublicKeyMismatch"                 "$KERNEL_A"
expect_signed_boot_rejected "1bit-tampered-bundle"   "$TAMPERED_BUNDLE"   "InvalidSignature|DigestMismatch"   "$KERNEL_A"
expect_signed_boot_rejected "svn-downgraded-bundle"  "$DOWNGRADED_BUNDLE" "RollbackSvnTooLow"                 "$KERNEL_A"

echo ""
echo "REPRODUCIBLE UNIFIED BUILD (TIERS 1-3) & ALL 4 NEGATIVE LIVE PVH SIGNED-BOOT PROOFS VERIFIED."
