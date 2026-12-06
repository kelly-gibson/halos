#!/usr/bin/env bash
# Launch HALOS v0.5.0 directly under Firecracker via Xen PVH Direct Boot ABI.
#
# Prerequisites:
#   - `firecracker` binary on PATH (or set FIRECRACKER_BIN)
#   - `/dev/kvm` read/write access
#   - Built PVH kernel ELF (`cargo +nightly kernel-build --release --features require-signed-boot`)
#   - Ed25519-signed `HALOS_BUNDLE` (`halos-sign sign-bundle ...`)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FIRECRACKER_BIN="${FIRECRACKER_BIN:-firecracker}"
KERNEL_PATH="${HALOS_KERNEL:-$REPO_ROOT/target/x86_64-halos/release/halos}"
INITRD_PATH="${HALOS_INITRD:-$REPO_ROOT/target/halos-m5-bundle.signed.img}"
DISK_PATH="${HALOS_DISK:-$REPO_ROOT/target/halos-vfs.img}"
VCPUS="${HALOS_VCPUS:-4}"
MEM_MIB="${HALOS_MEM_MIB:-256}"

if ! command -v "$FIRECRACKER_BIN" >/dev/null 2>&1; then
  echo "ERROR: Firecracker binary '$FIRECRACKER_BIN' not found on PATH." >&2
  echo "Install Firecracker or set FIRECRACKER_BIN=/path/to/firecracker." >&2
  exit 1
fi
if [ ! -f "$KERNEL_PATH" ]; then
  echo "ERROR: missing PVH kernel ELF at '$KERNEL_PATH'" >&2
  echo "Build with: cargo +nightly kernel-build --release --features require-signed-boot" >&2
  exit 1
fi
if [ ! -f "$INITRD_PATH" ]; then
  echo "ERROR: missing signed HALOS_BUNDLE at '$INITRD_PATH'" >&2
  exit 1
fi
if [ ! -f "$DISK_PATH" ]; then
  truncate -s 16M "$DISK_PATH"
fi

TMP_CFG="$(mktemp)"
trap 'rm -f "$TMP_CFG"' EXIT

python3 - "$TMP_CFG" "$KERNEL_PATH" "$INITRD_PATH" "$DISK_PATH" "$VCPUS" "$MEM_MIB" <<'PY'
import json, pathlib, sys

out_path, kernel, initrd, disk, vcpus, mem_mib = sys.argv[1:7]
cfg = {
    "boot-source": {
        "kernel_image_path": kernel,
        "initrd_path": initrd,
        "boot_args": "console=ttyS0",
    },
    "drives": [
        {
            "drive_id": "halos_vfs",
            "path_on_host": disk,
            "is_root_device": False,
            "is_read_only": False,
        }
    ],
    "machine-config": {
        "vcpu_count": int(vcpus),
        "mem_size_mib": int(mem_mib),
        "smt": False,
    },
}
pathlib.Path(out_path).write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
PY

echo "[firecracker] Booting HALOS PVH kernel=${KERNEL_PATH} initrd=${INITRD_PATH} (${VCPUS} vCPUs, ${MEM_MIB} MiB)"
exec "$FIRECRACKER_BIN" --no-api --enable-pci --config-file "$TMP_CFG"
