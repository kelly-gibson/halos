#!/usr/bin/env bash
# HALOS v0.5.0 Milestone M6 Reproducible Signed Build & Live Signed-Boot Proof:
#   1. Builds `target/repro-a/halos-bundle.img` and `target/repro-b/halos-bundle.img`
#      from two independent clean builds with `SOURCE_DATE_EPOCH=1700000000`.
#   2. Verifies bit-for-bit equality via `cmp`, `halos-sign hash` (BLAKE3), and `sha256sum`.
#   3. Signs the verified reproducible bundle with RFC 8032 Ed25519 (`halos-sign sign-bundle`),
#      verifies it (`halos-sign verify-bundle`), and verifies 1-bit tamper rejection.
#   4. Boots under `--features require-signed-boot` (pinned pubkey `d75a9801..511a`):
#      - Valid pinned-key signed bundle -> PASS + `halos-trace-replay --expect-milestone M2 --expect-signed`
#      - Unsigned bundle -> FAIL closed (`UnsignedBundleRejected`)
#      - Different/untrusted keypair signed bundle -> FAIL closed (`InvalidSignature(PublicKeyMismatch)`)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
USER_TARGET="$REPO_ROOT/targets/x86_64-unknown-halos-user.json"
USER_LINKER="$REPO_ROOT/linker/user.ld"
REPRO_A="$REPO_ROOT/target/repro-a"
REPRO_B="$REPO_ROOT/target/repro-b"

TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT

echo "=== [Repro 1/4] Building host tools (mkinitrd, halos-sign, halos-trace-replay) ==="
for tool in mkinitrd halos-sign halos-trace-replay; do
  cargo +nightly build \
    --manifest-path "$REPO_ROOT/tools/${tool}/Cargo.toml" \
    --target "$HOST_TRIPLE" \
    --release
done

MKINITRD="$REPO_ROOT/tools/mkinitrd/target/${HOST_TRIPLE}/release/mkinitrd"
HALOS_SIGN="$REPO_ROOT/tools/halos-sign/target/${HOST_TRIPLE}/release/halos-sign"
TRACE_REPLAY="$REPO_ROOT/tools/halos-trace-replay/target/${HOST_TRIPLE}/release/halos-trace-replay"

build_clean_bundle() {
  local out_dir="$1"
  local cargo_dir="${out_dir}/cargo-target"
  rm -rf "$out_dir"
  mkdir -p "$out_dir"

  # Append cargo_dir remap AFTER REPO_ROOT remap so rustc's last-match rule maps both
  # repro-a/cargo-target and repro-b/cargo-target to the identical `/halos-target` prefix.
  local rflags="-C link-arg=-T${USER_LINKER} --remap-path-prefix=${REPO_ROOT}=/halos --remap-path-prefix=${cargo_dir}=/halos-target --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup -C debuginfo=0 -C strip=debuginfo"

  for pair in \
    "services/sentinel-core/Cargo.toml:sentinel-core" \
    "services/berth/Cargo.toml:berth" \
    "apps/echo-stackless/Cargo.toml:echo-stackless"
  do
    local manifest="${pair%%:*}"
    local bin_name="${pair##*:}"
    RUSTFLAGS="$rflags" \
      cargo +nightly build \
        --manifest-path "$REPO_ROOT/${manifest}" \
        --release \
        --target "$USER_TARGET" \
        --target-dir "$cargo_dir" \
        -Z build-std=core,compiler_builtins \
        -Z build-std-features=compiler-builtins-mem >/dev/null
    cp "${cargo_dir}/x86_64-unknown-halos-user/release/${bin_name}" "${out_dir}/${bin_name}.elf"
  done

  # Synthesize deterministic Gate-3 hostile ELF64
  python3 - "${out_dir}/bad-hostile.elf" <<'PY'
import struct, sys
buf = bytearray(256)
buf[0:4] = b"\x7fELF"
buf[4:8] = bytes([2, 1, 1, 0])
struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 2, 62, 1, 0x00400000, 64, 0, 0, 64, 56, 2, 0, 0, 0)
struct.pack_into("<IIQQQQQQ", buf, 64, 3, 4, 176, 0x004000b0, 0x004000b0, 16, 16, 1)
struct.pack_into("<IIQQQQQQ", buf, 64 + 56, 1, 7, 192, 0x00400000, 0x00400000, 32, 32, 4096)
buf[176:192] = b"/lib/ld-hostile\0"
buf[192:194] = b"\x0f\x0b"
with open(sys.argv[1], "wb") as f:
    f.write(buf)
PY

  "$MKINITRD" \
    --out "${out_dir}/halos-bundle.img" \
    --stamp-halos-osabi \
    --elf "sentinel-core.elf=${out_dir}/sentinel-core.elf" \
    --elf "berth.elf=${out_dir}/berth.elf" \
    --elf "echo-stackless.elf=${out_dir}/echo-stackless.elf" \
    --raw "bad-hostile.elf=${out_dir}/bad-hostile.elf" \
    --manifest-from "sentinel-core.elf" "sentinel-core.manifest" \
    --manifest-from "berth.elf" "berth.manifest"
}

expect_signed_boot_rejected() {
  local label="$1"
  local initrd_path="$2"
  local expected_err="$3"
  local neg_log="${TMP_WORK}/${label}.log"

  set +e
  HALOS_INITRD="$initrd_path" cargo +nightly kernel-run --features require-signed-boot >"$neg_log" 2>&1
  local rc=$?
  set -e

  if [ "$rc" -eq 0 ]; then
    echo "FAIL: require-signed-boot unexpectedly ACCEPTED ${label}!" >&2
    cat "$neg_log" >&2
    exit 1
  fi
  if ! grep -q "$expected_err" "$neg_log"; then
    echo "FAIL: require-signed-boot rejected ${label} (rc=${rc}) but log lacked '${expected_err}':" >&2
    cat "$neg_log" >&2
    exit 1
  fi
  echo "  [OK] require-signed-boot rejected ${label} fail-closed (rc=${rc}, ${expected_err})."
}

echo ""
echo "=== [Repro 2/4] Two Clean Builds (SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}) ==="
build_clean_bundle "$REPRO_A"
build_clean_bundle "$REPRO_B"

BUNDLE_A="${REPRO_A}/halos-bundle.img"
BUNDLE_B="${REPRO_B}/halos-bundle.img"

BLAKE3_A="$("$HALOS_SIGN" hash "$BUNDLE_A" | awk '{print $1}')"
BLAKE3_B="$("$HALOS_SIGN" hash "$BUNDLE_B" | awk '{print $1}')"
SHA256_A="$(sha256sum "$BUNDLE_A" | awk '{print $1}')"
SHA256_B="$(sha256sum "$BUNDLE_B" | awk '{print $1}')"

echo "  repro-a BLAKE3: $BLAKE3_A"
echo "  repro-b BLAKE3: $BLAKE3_B"
echo "  repro-a SHA256: $SHA256_A"
echo "  repro-b SHA256: $SHA256_B"

cmp -s "$BUNDLE_A" "$BUNDLE_B" || {
  echo "FAIL: repro-a and repro-b bundles differ byte-for-byte!" >&2
  exit 1
}
[ "$BLAKE3_A" = "$BLAKE3_B" ] || { echo "FAIL: BLAKE3 mismatch!" >&2; exit 1; }
[ "$SHA256_A" = "$SHA256_B" ] || { echo "FAIL: SHA256 mismatch!" >&2; exit 1; }
echo "  [OK] Bit-for-bit reproducible HALOS_BUNDLE confirmed (BLAKE3 + SHA-256 identical)!"

echo ""
echo "=== [Repro 3/4] RFC 8032 Ed25519 Signing, Verification & Tamper-Rejection ==="
SEC_KEY="${TMP_WORK}/release.sec"
PUB_KEY="${REPRO_A}/release.pub"
SIGNED_BUNDLE="${REPRO_A}/halos-bundle.signed.img"
TAMPERED_BUNDLE="${TMP_WORK}/halos-bundle.tampered.img"
UNTRUSTED_SEC="${TMP_WORK}/untrusted.sec"
UNTRUSTED_PUB="${TMP_WORK}/untrusted.pub"
UNTRUSTED_BUNDLE="${TMP_WORK}/halos-bundle.untrusted.img"

# Deterministic qualification release seed (RFC 8032 §7.1 Test-1 -> pubkey d75a9801..511a)
"$HALOS_SIGN" keygen \
  --seed-hex "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60" \
  --out-sec "$SEC_KEY" \
  --out-pub "$PUB_KEY"
"$HALOS_SIGN" sign-bundle --key "$SEC_KEY" --in "$BUNDLE_A" --out "$SIGNED_BUNDLE"
"$HALOS_SIGN" verify-bundle --pubkey "$PUB_KEY" --in "$SIGNED_BUNDLE"

# Prove 1-bit flip in signed bundle fails verification closed
cp "$SIGNED_BUNDLE" "$TAMPERED_BUNDLE"
python3 - "$TAMPERED_BUNDLE" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
data = bytearray(p.read_bytes())
data[len(data) - 1] ^= 0x01
p.write_bytes(data)
PY
if "$HALOS_SIGN" verify-bundle --pubkey "$PUB_KEY" --in "$TAMPERED_BUNDLE" >/dev/null 2>&1; then
  echo "FAIL: halos-sign accepted a tampered bundle!" >&2
  exit 1
fi
echo "  [OK] Tampered signed bundle rejected fail-closed by halos-sign."

# Generate an untrusted keypair (RFC 8032 §7.1 Test-2 seed) for negative pinned-boot test
"$HALOS_SIGN" keygen \
  --seed-hex "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb" \
  --out-sec "$UNTRUSTED_SEC" \
  --out-pub "$UNTRUSTED_PUB"
"$HALOS_SIGN" sign-bundle --key "$UNTRUSTED_SEC" --in "$BUNDLE_A" --out "$UNTRUSTED_BUNDLE"

echo ""
echo "=== [Repro 4/4] Live QEMU Boot Under --features require-signed-boot (+ Negative Tests) ==="
SIGNED_LOG="${REPRO_A}/signed-boot.log"
rm -f "$SIGNED_LOG"
HALOS_INITRD="$SIGNED_BUNDLE" cargo +nightly kernel-run --features require-signed-boot | tee "$SIGNED_LOG"

grep -Eq "BootModuleRegistry OK \(.*Ed25519-signed pubkey=d75a9801\.\.511a\)" "$SIGNED_LOG" || {
  echo "FAIL: missing pinned Ed25519 pubkey banner (d75a9801..511a) in signed boot log!" >&2
  exit 1
}

echo ""
echo "=== Offline Deterministic Trace-Replay Audit (halos-trace-replay) ==="
"$TRACE_REPLAY" \
  --log "$SIGNED_LOG" \
  --expect-milestone M2 \
  --expect-signed

echo ""
echo "=== Negative Live Boot Proofs (--features require-signed-boot fail-closed) ==="
expect_signed_boot_rejected "unsigned-bundle" "$BUNDLE_A" "UnsignedBundleRejected"
expect_signed_boot_rejected "untrusted-key-bundle" "$UNTRUSTED_BUNDLE" "PublicKeyMismatch"

echo ""
echo "REPRODUCIBLE SIGNED BUILD & LIVE PINNED ED25519 BOOT VERIFIED."
