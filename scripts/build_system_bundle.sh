#!/usr/bin/env bash
# Unified HALOS v0.6.0 Multi-Service System Bundle Builder (`BOOT-SUPPLY-CHAIN-SPEC §1 & §3.2`,
# `ENGINEERING-WORKFLOW.md §3.1`, retiring all siloed `scripts/build_m*_bundle.sh` scripts).
#
# Usage:
#   scripts/build_system_bundle.sh \
#     [--profile production|cloud-hypervisor|firecracker|qual] \
#     [--release|--dev] \
#     [--fault-injection] \
#     [--sign-seed <64-hex|file> | --sign-key <sec-path>] \
#     [--out-pub <pub-path>] \
#     [--svn <N>] \
#     [--build-epoch <N>] \
#     [--work-dir <dir>] \
#     [--out <bundle-path>]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

PROFILE="production"
BUILD_MODE="release"
FAULT_INJECTION=0
SIGN_SEED=""
SIGN_KEY=""
OUT_PUB=""
SVN=1
BUILD_EPOCH="${SOURCE_DATE_EPOCH:-0}"
WORK_DIR=""
OUT_PATH=""

while [ $# -gt 0 ]; do
  case "$1" in
    --profile)
      PROFILE="${2:?missing value for --profile}"
      shift 2
      ;;
    --release)
      BUILD_MODE="release"
      shift
      ;;
    --dev)
      BUILD_MODE="dev"
      shift
      ;;
    --fault-injection)
      FAULT_INJECTION=1
      shift
      ;;
    --sign-seed)
      SIGN_SEED="${2:?missing value for --sign-seed}"
      shift 2
      ;;
    --sign-key)
      SIGN_KEY="${2:?missing value for --sign-key}"
      shift 2
      ;;
    --out-pub)
      OUT_PUB="${2:?missing value for --out-pub}"
      shift 2
      ;;
    --svn)
      SVN="${2:?missing value for --svn}"
      shift 2
      ;;
    --build-epoch)
      BUILD_EPOCH="${2:?missing value for --build-epoch}"
      shift 2
      ;;
    --work-dir)
      WORK_DIR="${2:?missing value for --work-dir}"
      shift 2
      ;;
    --out)
      OUT_PATH="${2:?missing value for --out}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,17p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      exit 1
      ;;
  esac
done

case "$PROFILE" in
  production|cloud-hypervisor|firecracker|qual) ;;
  *)
    echo "ERROR: --profile must be 'production', 'cloud-hypervisor', 'firecracker', or 'qual' (got '$PROFILE')" >&2
    exit 1
    ;;
esac
if [ "$PROFILE" != "qual" ] && [ "$FAULT_INJECTION" -eq 1 ]; then
  echo "ERROR: --fault-injection is strictly forbidden with --profile ${PROFILE}!" >&2
  exit 1
fi
if [ -n "$SIGN_SEED" ] && [ -n "$SIGN_KEY" ]; then
  echo "ERROR: --sign-seed and --sign-key are mutually exclusive" >&2
  exit 1
fi

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
USER_TARGET="targets/x86_64-unknown-halos-user.json"
USER_LINKER="../../linker/user.ld"
TOPO_TOML="$REPO_ROOT/deploy/topologies/${PROFILE}.toml"

if [ ! -f "$TOPO_TOML" ]; then
  echo "ERROR: missing topology file $TOPO_TOML" >&2
  exit 1
fi

if [ -z "$WORK_DIR" ]; then
  WORK_DIR="$REPO_ROOT/target/system-bundle-${PROFILE}"
fi
if [ -z "$OUT_PATH" ]; then
  if [ -n "$SIGN_SEED" ] || [ -n "$SIGN_KEY" ]; then
    OUT_PATH="$REPO_ROOT/target/halos-system-bundle-${PROFILE}.signed.img"
  else
    OUT_PATH="$REPO_ROOT/target/halos-system-bundle-${PROFILE}.img"
  fi
fi

mkdir -p "$WORK_DIR" "$(dirname "$OUT_PATH")"
CARGO_TARGET_DIR="${WORK_DIR}/cargo-target"

export LC_ALL=C
export TZ=UTC
export CARGO_INCREMENTAL=0

echo "=== Building host tools (halos-runec, mkinitrd, halos-sign) [--locked] ==="
for tool in halos-runec mkinitrd halos-sign; do
  cargo build \
    --locked \
    --manifest-path "$REPO_ROOT/tools/${tool}/Cargo.toml" \
    --release \
    --target "$HOST_TRIPLE" >/dev/null
done

RUNEC_BIN="$REPO_ROOT/tools/halos-runec/target/${HOST_TRIPLE}/release/halos-runec"
MKINITRD_BIN="$REPO_ROOT/tools/mkinitrd/target/${HOST_TRIPLE}/release/mkinitrd"
SIGN_BIN="$REPO_ROOT/tools/halos-sign/target/${HOST_TRIPLE}/release/halos-sign"

echo "=== AOT-compiling HRNEUNIT v2 bytecode units (profile=${PROFILE}) ==="
"$RUNEC_BIN" --in "$REPO_ROOT/policy/default_policy.rn"       --out "$WORK_DIR/default_policy.unit"
"$RUNEC_BIN" --in "$REPO_ROOT/apps/rune-stackless/counter.rn" --out "$WORK_DIR/counter.unit"
"$RUNEC_BIN" --in "$REPO_ROOT/apps/rune-stackful/worker.rn"   --out "$WORK_DIR/stackful_worker.unit"
if [ "$PROFILE" != "firecracker" ]; then
  "$RUNEC_BIN" --in "$REPO_ROOT/policy/trace_syscall_latency.rn" --out "$WORK_DIR/trace_syscall_latency.unit"
  "$RUNEC_BIN" --in "$REPO_ROOT/policy/trace_ipc_audit.rn"       --out "$WORK_DIR/trace_ipc_audit.unit"
fi
if [ "$PROFILE" = "qual" ]; then
  "$RUNEC_BIN" --in "$REPO_ROOT/policy/policy_v2.rn" --out "$WORK_DIR/policy_v2.unit"
  "$RUNEC_BIN" --in "$REPO_ROOT/policy/trace_trap_rollback.rn" --out "$WORK_DIR/trace_trap_rollback.unit"
fi

# Deterministic, reproducible Rust compiler flags remapping workspace, target, & home paths.
RFLAGS="-C link-arg=-T${USER_LINKER} -C link-arg=--build-id=none --remap-path-prefix=${REPO_ROOT}=/halos --remap-path-prefix=${CARGO_TARGET_DIR}=/halos-target --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup --remap-path-prefix=${HOME}=/home/builder -C debuginfo=0 -C strip=debuginfo -C codegen-units=1"

PROFILE_FLAGS=()
BIN_SUBDIR="debug"
if [ "$BUILD_MODE" = "release" ]; then
  PROFILE_FLAGS=(--release)
  BIN_SUBDIR="release"
fi

build_user_bin() {
  local manifest_path="$1"
  local bin_name="$2"
  local supports_fi="$3"
  local feat_args=()
  if [ "$FAULT_INJECTION" -eq 1 ] && [ "$supports_fi" = "yes" ]; then
    feat_args=(--features fault-injection)
  fi
  echo "  [ELF] ${bin_name} (${BUILD_MODE}, fi=${supports_fi}/${FAULT_INJECTION})"
  RUSTFLAGS="$RFLAGS" \
    cargo build \
      --locked \
      --manifest-path "$manifest_path" \
      "${PROFILE_FLAGS[@]}" \
      "${feat_args[@]}" \
      --target "$USER_TARGET" \
      --target-dir "$CARGO_TARGET_DIR" \
      --config "profile.${BUILD_MODE}.trim-paths=\"all\"" \
      -Z build-std=core,compiler_builtins \
      -Z build-std-features=compiler-builtins-mem >/dev/null
  cp "${CARGO_TARGET_DIR}/x86_64-unknown-halos-user/${BIN_SUBDIR}/${bin_name}" \
     "${WORK_DIR}/${bin_name}.elf"
}

echo "=== Building Ring-3 ELF64 binaries (profile=${PROFILE}, mode=${BUILD_MODE}, fault-injection=${FAULT_INJECTION}) ==="
build_user_bin "services/sentinel-core/Cargo.toml"  "sentinel-core"  "yes"
build_user_bin "services/berth/Cargo.toml"          "berth"          "yes"
build_user_bin "services/sentinel-logic/Cargo.toml" "sentinel-logic" "yes"
build_user_bin "services/virtio-blk/Cargo.toml"     "virtio-blk"     "yes"
build_user_bin "services/virtio-rng/Cargo.toml"     "virtio-rng"     "no"
build_user_bin "services/vfs-svc/Cargo.toml"        "vfs-svc"        "no"
build_user_bin "apps/echo-stackless/Cargo.toml"     "echo-stackless" "yes"
build_user_bin "apps/rune-stackless/Cargo.toml"     "rune-stackless" "no"
build_user_bin "apps/rune-stackful/Cargo.toml"      "rune-stackful"  "no"
if [ "$PROFILE" != "firecracker" ]; then
  build_user_bin "services/virtio-console/Cargo.toml" "virtio-console" "yes"
  build_user_bin "services/trace-svc/Cargo.toml"      "trace-svc"      "no"
fi
if [ "$PROFILE" = "production" ] || [ "$PROFILE" = "qual" ]; then
  build_user_bin "services/virtio-net/Cargo.toml"     "virtio-net"     "no"
fi
if [ "$PROFILE" = "qual" ]; then
  build_user_bin "apps/qual-runner/Cargo.toml"      "qual-runner"    "yes"
fi

UNSIGNED_OUT="$OUT_PATH"
if [ -n "$SIGN_SEED" ] || [ -n "$SIGN_KEY" ]; then
  UNSIGNED_OUT="${WORK_DIR}/halos-system-bundle-${PROFILE}.unsigned.img"
fi

MKINITRD_ARGS=(
  --out "$UNSIGNED_OUT"
  --stamp-halos-osabi
  --topology "$TOPO_TOML"
  --elf "sentinel-core.elf=${WORK_DIR}/sentinel-core.elf"
  --elf "berth.elf=${WORK_DIR}/berth.elf"
  --elf "sentinel-logic.elf=${WORK_DIR}/sentinel-logic.elf"
  --elf "virtio-blk.elf=${WORK_DIR}/virtio-blk.elf"
  --elf "virtio-rng.elf=${WORK_DIR}/virtio-rng.elf"
  --elf "vfs-svc.elf=${WORK_DIR}/vfs-svc.elf"
  --elf "echo-stackless.elf=${WORK_DIR}/echo-stackless.elf"
  --elf "rune-stackless.elf=${WORK_DIR}/rune-stackless.elf"
  --elf "rune-stackful.elf=${WORK_DIR}/rune-stackful.elf"
)
if [ "$PROFILE" != "firecracker" ]; then
  MKINITRD_ARGS+=(
    --elf "virtio-console.elf=${WORK_DIR}/virtio-console.elf"
    --elf "trace-svc.elf=${WORK_DIR}/trace-svc.elf"
  )
fi
if [ "$PROFILE" = "production" ] || [ "$PROFILE" = "qual" ]; then
  MKINITRD_ARGS+=(--elf "virtio-net.elf=${WORK_DIR}/virtio-net.elf")
fi
if [ "$PROFILE" = "qual" ]; then
  MKINITRD_ARGS+=(--elf "qual-runner.elf=${WORK_DIR}/qual-runner.elf")
fi
MKINITRD_ARGS+=(
  --unit "default_policy.unit=${WORK_DIR}/default_policy.unit"
  --unit "counter.unit=${WORK_DIR}/counter.unit"
  --unit "stackful_worker.unit=${WORK_DIR}/stackful_worker.unit"
)
if [ "$PROFILE" != "firecracker" ]; then
  MKINITRD_ARGS+=(
    --unit "trace_syscall_latency.unit=${WORK_DIR}/trace_syscall_latency.unit"
    --unit "trace_ipc_audit.unit=${WORK_DIR}/trace_ipc_audit.unit"
  )
fi
if [ "$PROFILE" = "qual" ]; then
  MKINITRD_ARGS+=(
    --unit "policy_v2.unit=${WORK_DIR}/policy_v2.unit"
    --unit "trace_trap_rollback.unit=${WORK_DIR}/trace_trap_rollback.unit"
  )
fi
MKINITRD_ARGS+=(
  --manifest-from "sentinel-core.elf" "sentinel-core.manifest"
  --manifest-from "berth.elf" "berth.manifest"
)

echo "=== Packing unified HALOS_BUNDLE v2 + system.topology (${PROFILE}) ==="
"$MKINITRD_BIN" "${MKINITRD_ARGS[@]}"

if [ -n "$SIGN_SEED" ] || [ -n "$SIGN_KEY" ]; then
  TMP_KEY_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_KEY_DIR"' EXIT
  SEC_FILE="$SIGN_KEY"
  PUB_FILE="${OUT_PUB:-${TMP_KEY_DIR}/bundle.pub}"

  if [ -n "$SIGN_SEED" ]; then
    SEED_HEX="$SIGN_SEED"
    if [ -f "$SIGN_SEED" ]; then
      SEED_HEX="$(tr -d '[:space:]' < "$SIGN_SEED")"
    fi
    SEC_FILE="${TMP_KEY_DIR}/bundle.sec"
    "$SIGN_BIN" keygen \
      --seed-hex "$SEED_HEX" \
      --out-sec "$SEC_FILE" \
      --out-pub "$PUB_FILE"
  fi

  SIGN_ARGS=(
    sign-bundle
    --key "$SEC_FILE"
    --in "$UNSIGNED_OUT"
    --out "$OUT_PATH"
    --svn "$SVN"
    --build-epoch "$BUILD_EPOCH"
  )
  case "$PROFILE" in
    production|cloud-hypervisor)
      SIGN_ARGS+=(--req-iommu)
      ;;
    firecracker)
      SIGN_ARGS+=(--allow-paravirt-ioqueue)
      ;;
    qual)
      SIGN_ARGS+=(--req-iommu --qual)
      ;;
  esac

  echo "=== Signing HALOS_BUNDLE v2 with 136-byte HLOSSIG2 (profile=${PROFILE}, svn=${SVN}) ==="
  "$SIGN_BIN" "${SIGN_ARGS[@]}"

  if [ -f "$PUB_FILE" ]; then
    "$SIGN_BIN" verify-bundle --pubkey "$PUB_FILE" --in "$OUT_PATH" --min-svn "$SVN"
  fi
fi

# Build reproducible PE32+ `boot/halos-uefi-loader.efi` alongside production/qual bundles (`QA-036 §1 & §3(6)`).
if [ "$PROFILE" = "production" ] || [ "$PROFILE" = "qual" ]; then
  UEFI_TARGET_DIR="${WORK_DIR}/uefi-target"
  UEFI_RFLAGS="-C link-arg=/BREPRO -C link-arg=/DEBUG:NONE --remap-path-prefix=${REPO_ROOT}=/halos --remap-path-prefix=${UEFI_TARGET_DIR}=/halos-uefi-target --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=/rustup --remap-path-prefix=${HOME}=/home/builder -C debuginfo=0 -C strip=debuginfo -C codegen-units=1"
  UEFI_FEAT_ARGS=()
  UEFI_PUB_HEX=""
  if [ -n "${PUB_FILE:-}" ] && [ -f "${PUB_FILE:-}" ]; then
    UEFI_PUB_HEX="$(tr -d '[:space:]' < "$PUB_FILE")"
    UEFI_FEAT_ARGS=(--features require-signed-boot)
  elif [ -n "${HALOS_BOOT_PUBKEY_HEX:-}" ]; then
    UEFI_PUB_HEX="$HALOS_BOOT_PUBKEY_HEX"
    UEFI_FEAT_ARGS=(--features require-signed-boot)
  fi
  echo "=== Building zero-crate UEFI loader PE32+ image (mode=${BUILD_MODE}, signed=${UEFI_PUB_HEX:+yes}) ==="
  if [ -n "$UEFI_PUB_HEX" ]; then
    RUSTFLAGS="$UEFI_RFLAGS" \
    HALOS_BOOT_PUBKEY_HEX="$UEFI_PUB_HEX" \
    HALOS_MIN_ROLLBACK_SVN="${HALOS_UEFI_MIN_ROLLBACK_SVN:-$SVN}" \
      cargo build \
        --locked \
        --manifest-path "boot/halos-uefi-loader/Cargo.toml" \
        "${PROFILE_FLAGS[@]}" \
        "${UEFI_FEAT_ARGS[@]}" \
        --target x86_64-unknown-uefi \
        --target-dir "$UEFI_TARGET_DIR" \
        --config "profile.${BUILD_MODE}.trim-paths=\"all\"" >/dev/null
  else
    RUSTFLAGS="$UEFI_RFLAGS" \
      cargo build \
        --locked \
        --manifest-path "boot/halos-uefi-loader/Cargo.toml" \
        "${PROFILE_FLAGS[@]}" \
        --target x86_64-unknown-uefi \
        --target-dir "$UEFI_TARGET_DIR" \
        --config "profile.${BUILD_MODE}.trim-paths=\"all\"" >/dev/null
  fi
  cp "${UEFI_TARGET_DIR}/x86_64-unknown-uefi/${BIN_SUBDIR}/halos-uefi-loader.efi" \
     "${WORK_DIR}/halos-uefi-loader.efi"
  echo "=== Unified system bundle ready: ${OUT_PATH} ==="
  ls -lh "$OUT_PATH" "${WORK_DIR}/halos-uefi-loader.efi"
else
  echo "=== Unified system bundle ready: ${OUT_PATH} ==="
  ls -lh "$OUT_PATH"
fi
