#!/usr/bin/env bash
# HALOS v0.6.0 True Dual-Root Bit-for-Bit Reproducible Unified Production Build,
# Zero Path-Leak Proof, & Negative Live PVH Signed-Boot Gate
# (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §2–§3`, `ARCH-QA-LOG QA-036 §3(6)`):
#
#   1. Stages clean repository sources (excluding `.git/` and `target/`) into
#      TWO distinct filesystem root paths at different directory names AND depths:
#      - `$TMP_WORK/alpha/workspace-alpha`
#      - `$TMP_WORK/beta/nested/workspace-beta`
#   2. Independently builds the ENTIRE production release stack inside EACH root
#      (`SOURCE_DATE_EPOCH=1700000000`, `LC_ALL=C`, `TZ=UTC`, `CARGO_INCREMENTAL=0`,
#      full `--remap-path-prefix`) across ALL 4 artifact classes:
#      - Tier 1: Ring-0 kernel ELF (`halos-kernel.elf`) + detached `HLOSSIG2`
#        signature (`halos-kernel.sig`)
#      - Tier 2: Zero-crate UEFI loader PE32+ image (`halos-uefi-loader.efi`,
#        `-C link-arg=/BREPRO -C link-arg=/DEBUG:NONE`)
#      - Tier 3: All 12 production Ring-3 ELFs + all 5 `HRNEUNIT` v2 `.unit` modules
#      - Tier 4: Unified production `HALOS_BUNDLE` v2 (unsigned + `HLOSSIG2` signed)
#   3. Verifies bit-for-bit `cmp -s` + SHA-256 + BLAKE3 equality across EVERY
#      single artifact in Tiers 1–4 between `workspace-alpha` and `workspace-beta`.
#   4. Scans EVERY produced binary in BOTH roots to assert LITERAL 0 raw byte
#      occurrences of `workspace-alpha`, `workspace-beta`, `/home/kellz`, or `$HOME`.
#   5. Executes all 4 negative live PVH signed-boot proofs under
#      `--release --features require-signed-boot` (`HALOS_MIN_ROLLBACK_SVN=2`):
#      - Unsigned `HALOS_BUNDLE` v2 -> fail closed (`UnsignedBundleRejected`)
#      - Untrusted/wrong keypair `HLOSSIG2` -> fail closed (`PublicKeyMismatch`)
#      - 1-bit flipped signed `HLOSSIG2` -> fail closed (`InvalidSignature|DigestMismatch`)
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
export CARGO_INCREMENTAL=0

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"

# Non-blocklisted deterministic ephemeral seeds (never in `halos_sign::BLOCKLISTED_PUBKEYS`)
TRUSTED_SEED="c3d4e5f60718293a4b5c6d7e8f90a1b2123456789abcdef0fedcba9876543210"
UNTRUSTED_SEED="d4e5f60718293a4b5c6d7e8f90a1b2c3fedcba9876543210123456789abcdef0"
MIN_SVN=2

TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT

WS_ALPHA="${TMP_WORK}/alpha/workspace-alpha"
WS_BETA="${TMP_WORK}/beta/nested/workspace-beta"
OUT_ALPHA="${TMP_WORK}/out-alpha"
OUT_BETA="${TMP_WORK}/out-beta"

stage_clean_workspace() {
  local dst="$1"
  mkdir -p "$dst"
  python3 -B - "$REPO_ROOT" "$dst" <<'PY'
import os, pathlib, shutil, sys

src_root = pathlib.Path(sys.argv[1])
dst_root = pathlib.Path(sys.argv[2])

SKIP_TOP = {".git", "target", "candidates", "fuzz", ".idea", ".ai"}

for item in sorted(src_root.iterdir()):
    if item.name in SKIP_TOP:
        continue
    dst = dst_root / item.name
    if item.is_dir():
        shutil.copytree(
            item,
            dst,
            symlinks=True,
            ignore=shutil.ignore_patterns("target", "*.pdb", "*.img", "*.log", "*.htrace02"),
        )
    else:
        shutil.copy2(item, dst, follow_symlinks=False)
PY
}

build_clean_workspace() {
  local ws_dir="$1"
  local out_dir="$2"
  local ktarget_dir="${out_dir}/kernel-target"
  mkdir -p "$out_dir"

  # Tier 2 + Tier 3 + Tier 4 inside isolated `$ws_dir`:
  # Builds host tools, all 5 `.unit`s, all 12 production Ring-3 ELFs, signed `HALOS_BUNDLE` v2,
  # and reproducible PE32+ `halos-uefi-loader.efi`!
  (
    cd "$ws_dir"
    ./scripts/build_system_bundle.sh \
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

    # Tier 1: Reproducible release Ring-0 kernel ELF (`--features require-signed-boot`)
    local k_rflags="-Znext-solver=globally -C link-arg=--build-id=none --remap-path-prefix=${ws_dir}=/halos --remap-path-prefix=${ktarget_dir}=/halos-ktarget --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup --remap-path-prefix=${HOME}=/home/builder -C debuginfo=0 -C strip=debuginfo -C codegen-units=1"
    RUSTFLAGS="$k_rflags" \
    HALOS_BOOT_PUBKEY_HEX="$pub_hex" \
    HALOS_MIN_ROLLBACK_SVN="$MIN_SVN" \
      cargo build \
        --locked \
        --target x86_64-halos.json \
        --target-dir "$ktarget_dir" \
        --release \
        --features require-signed-boot \
        --config 'profile.release.trim-paths="all"' \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem \
        --bin halos >/dev/null

    cp "${ktarget_dir}/x86_64-halos/release/halos" "${out_dir}/halos-kernel.elf"

    local sign_bin="${ws_dir}/tools/halos-sign/target/${HOST_TRIPLE}/release/halos-sign"
    local sec_tmp="${out_dir}/kernel-sign.sec"
    local pub_tmp="${out_dir}/kernel-sign.pub"
    "$sign_bin" keygen --seed-hex "$TRUSTED_SEED" --out-sec "$sec_tmp" --out-pub "$pub_tmp" >/dev/null
    "$sign_bin" sign-kernel \
      --key "$sec_tmp" \
      --svn "$MIN_SVN" \
      --build-epoch "$SOURCE_DATE_EPOCH" \
      --req-iommu \
      --in "${out_dir}/halos-kernel.elf" \
      --out "${out_dir}/halos-kernel.sig" >/dev/null
    rm -f "$sec_tmp" "$pub_tmp"
  )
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

echo "=== [Repro 1/5] Staging Clean Dual-Root Workspaces (Different Names & Depths) ==="
echo "  Root Alpha: ${WS_ALPHA}"
echo "  Root Beta : ${WS_BETA}"
stage_clean_workspace "$WS_ALPHA"
stage_clean_workspace "$WS_BETA"

echo ""
echo "=== [Repro 2/5] Independent Clean Production Builds Inside workspace-alpha & workspace-beta (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}, svn=${MIN_SVN}) ==="
build_clean_workspace "$WS_ALPHA" "$OUT_ALPHA"
build_clean_workspace "$WS_BETA" "$OUT_BETA"

HALOS_SIGN="${WS_ALPHA}/tools/halos-sign/target/${HOST_TRIPLE}/release/halos-sign"

ALL_ARTIFACTS=(
  halos-kernel.elf
  halos-kernel.sig
  halos-uefi-loader.efi
  sentinel-core.elf
  berth.elf
  sentinel-logic.elf
  virtio-blk.elf
  virtio-console.elf
  virtio-rng.elf
  virtio-net.elf
  vfs-svc.elf
  trace-svc.elf
  echo-stackless.elf
  rune-stackless.elf
  rune-stackful.elf
  default_policy.unit
  counter.unit
  stackful_worker.unit
  trace_syscall_latency.unit
  trace_ipc_audit.unit
  halos-system-bundle-production.unsigned.img
  halos-system-bundle-production.signed.img
)

echo ""
echo "=== [Repro 3/5] Bit-for-Bit Equality (cmp -s + SHA-256 + BLAKE3) & Zero Path-Leak Scan Across All ${#ALL_ARTIFACTS[@]} Artifacts ==="
for art in "${ALL_ARTIFACTS[@]}"; do
  fa="${OUT_ALPHA}/${art}"
  fb="${OUT_BETA}/${art}"
  if [ ! -f "$fa" ] || [ ! -f "$fb" ]; then
    echo "FAIL: missing artifact ${art} in alpha or beta output!" >&2
    exit 1
  fi
  cmp -s "$fa" "$fb" || {
    echo "FAIL: dual-root artifact '${art}' DIFFERS between workspace-alpha and workspace-beta!" >&2
    exit 1
  }
  b3_a="$("$HALOS_SIGN" hash "$fa" | awk '{print $1}')"
  b3_b="$("$HALOS_SIGN" hash "$fb" | awk '{print $1}')"
  sha_a="$(sha256sum "$fa" | awk '{print $1}')"
  sha_b="$(sha256sum "$fb" | awk '{print $1}')"
  if [ "$b3_a" != "$b3_b" ] || [ "$sha_a" != "$sha_b" ]; then
    echo "FAIL: dual-root hash mismatch on '${art}'!" >&2
    exit 1
  fi
  case "$art" in
    halos-kernel.elf|halos-kernel.sig|halos-uefi-loader.efi|halos-system-bundle-production.signed.img)
      echo "  [IDENTICAL] ${art}"
      echo "      SHA-256: ${sha_a}"
      echo "      BLAKE3 : ${b3_a}"
      ;;
  esac
done

# Falsifiable path-leak proof across ALL artifacts in BOTH roots
python3 -B - "$OUT_ALPHA" "$OUT_BETA" "$HOME" "${ALL_ARTIFACTS[@]}" <<'PY'
import pathlib, sys

out_a = pathlib.Path(sys.argv[1])
out_b = pathlib.Path(sys.argv[2])
home_str = sys.argv[3]
artifacts = sys.argv[4:]

needles = [b"workspace-alpha", b"workspace-beta", b"/home/kellz"]
if home_str:
    hb = home_str.encode("utf-8")
    if hb not in needles:
        needles.append(hb)

leaks = []
for root_label, root_dir in (("alpha", out_a), ("beta", out_b)):
    for art in artifacts:
        data = (root_dir / art).read_bytes()
        for needle in needles:
            if needle in data:
                leaks.append(f"{root_label}/{art} contains leaked path bytes {needle!r}")

if leaks:
    for item in leaks:
        print(f"FAIL (path-leak): {item}", file=sys.stderr)
    sys.exit(1)

print(
    f"  [OK] Path-leak scan: 0 raw byte occurrences of {[n.decode() for n in needles]} "
    f"across all {len(artifacts)} artifacts in both workspace-alpha and workspace-beta!"
)
PY
echo "  [OK] Tiers 1-4 (kernel ELF + sig, UEFI loader PE32+, 12 Ring-3 ELFs, 5 .units, unsigned + HLOSSIG2 signed bundle) 100% bit-for-bit identical across distinct root paths!"

KERNEL_A="${OUT_ALPHA}/halos-kernel.elf"
UNSIGNED_A="${OUT_ALPHA}/halos-system-bundle-production.unsigned.img"
SIGNED_A="${OUT_ALPHA}/halos-system-bundle-production.signed.img"
PUB_A="${OUT_ALPHA}/release.pub"

echo ""
echo "=== [Repro 4/5] Generating Negative-Test Signed Artifacts (Tampered, Untrusted Key, SVN Downgrade) ==="
"$HALOS_SIGN" verify-bundle --pubkey "$PUB_A" --min-svn "$MIN_SVN" --in "$SIGNED_A"
"$HALOS_SIGN" verify-kernel --pubkey "$PUB_A" --min-svn "$MIN_SVN" --in "$KERNEL_A" --sig "${OUT_ALPHA}/halos-kernel.sig"

# Artifact 1: 1-bit flipped signed bundle
TAMPERED_BUNDLE="${TMP_WORK}/halos-system-bundle-production.tampered.img"
cp "$SIGNED_A" "$TAMPERED_BUNDLE"
python3 -B - "$TAMPERED_BUNDLE" <<'PY'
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
  --req-iommu \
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
  --req-iommu \
  --in "$UNSIGNED_A" \
  --out "$DOWNGRADED_BUNDLE" >/dev/null

echo ""
echo "=== [Repro 5/5] All 4 Negative Live PVH Signed-Boot Proofs (--release --features require-signed-boot, min_svn=${MIN_SVN}) ==="
expect_signed_boot_rejected "unsigned-bundle"        "$UNSIGNED_A"        "UnsignedBundleRejected"            "$KERNEL_A"
expect_signed_boot_rejected "untrusted-key-bundle"   "$UNTRUSTED_BUNDLE"  "PublicKeyMismatch"                 "$KERNEL_A"
expect_signed_boot_rejected "1bit-tampered-bundle"   "$TAMPERED_BUNDLE"   "InvalidSignature|DigestMismatch"   "$KERNEL_A"
expect_signed_boot_rejected "svn-downgraded-bundle"  "$DOWNGRADED_BUNDLE" "RollbackSvnTooLow"                 "$KERNEL_A"

echo ""
echo "TRUE DUAL-ROOT REPRODUCIBLE BUILD (TIERS 1-4, 0 PATH LEAKS) & ALL 4 NEGATIVE LIVE PVH SIGNED-BOOT PROOFS VERIFIED."
