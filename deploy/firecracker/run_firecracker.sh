#!/usr/bin/env bash
# Launch HALOS v0.6.0 under Firecracker (`>= v1.19.0`, `--enable-pci`) via Xen
# PVH Direct Boot ABI (`ParavirtIoQueue`, `arch_flags = 0x05` = `X86_64 |
# ALLOW_PARAVIRT_IOQUEUE`, `IOMMU-IO-SPEC-v0_6_0.md §4`, `ARCH-QA-LOG QA-037`).
#
# Prerequisites:
#   - `/dev/kvm` read/write access
#   - Firecracker (`>= v1.19.0`, auto-provisioned via `scripts/ensure_vmm_tools.sh`
#     when `FIRECRACKER_BIN` is unset and `firecracker` is not on PATH)
#   - Release PVH kernel (`HALOS_BOOT_PUBKEY_HEX=<hex> cargo kernel-build --release --features require-signed-boot`)
#   - Signed `firecracker` bundle (`./scripts/build_system_bundle.sh --profile firecracker --release ...`)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [ -z "${FIRECRACKER_BIN:-}" ]; then
  if command -v firecracker >/dev/null 2>&1; then
    FIRECRACKER_BIN="$(command -v firecracker)"
  else
    "$REPO_ROOT/scripts/ensure_vmm_tools.sh" >/dev/null
    eval "$("$REPO_ROOT/scripts/ensure_vmm_tools.sh" --print-env)"
  fi
fi

KERNEL_PATH="${HALOS_KERNEL:-$REPO_ROOT/target/x86_64-halos/release/halos}"
INITRD_PATH="${HALOS_INITRD:-$REPO_ROOT/target/halos-system-bundle-firecracker.signed.img}"
DISK_PATH="${HALOS_DISK:-$REPO_ROOT/target/halos-vfs-firecracker.img}"
VCPUS="${HALOS_VCPUS:-4}"
MEM_MIB="${HALOS_MEM_MIB:-512}"
TAP_DEV="${HALOS_TAP_DEV:-}"
GUEST_MAC="${HALOS_GUEST_MAC:-06:00:ac:10:00:02}"

if [ ! -x "$FIRECRACKER_BIN" ]; then
  echo "ERROR: Firecracker binary '$FIRECRACKER_BIN' is not executable." >&2
  echo "Run ./scripts/ensure_vmm_tools.sh or set FIRECRACKER_BIN=/path/to/firecracker." >&2
  exit 1
fi
if [ ! -f "$KERNEL_PATH" ]; then
  echo "ERROR: missing PVH kernel ELF at '$KERNEL_PATH'" >&2
  echo "Build with: HALOS_BOOT_PUBKEY_HEX=<64-hex> cargo kernel-build --release --features require-signed-boot" >&2
  exit 1
fi
if [ ! -f "$INITRD_PATH" ]; then
  echo "ERROR: missing signed Firecracker HALOS_BUNDLE v2 at '$INITRD_PATH'" >&2
  echo "Build with: ./scripts/build_system_bundle.sh --profile firecracker --release --sign-key <sec>" >&2
  exit 1
fi
if [ ! -f "$DISK_PATH" ]; then
  truncate -s 16M "$DISK_PATH"
fi

TMP_CFG="$(mktemp)"
trap 'rm -f "$TMP_CFG"' EXIT

python3 - "$TMP_CFG" "$KERNEL_PATH" "$INITRD_PATH" "$DISK_PATH" "$VCPUS" "$MEM_MIB" "$TAP_DEV" "$GUEST_MAC" <<'PY'
import json, pathlib, sys

out_path, kernel, initrd, disk, vcpus, mem_mib, tap_dev, guest_mac = sys.argv[1:9]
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
    "entropy": {},
    "machine-config": {
        "vcpu_count": int(vcpus),
        "mem_size_mib": int(mem_mib),
        "smt": False,
    },
}
if tap_dev:
    cfg["network-interfaces"] = [
        {
            "iface_id": "eth0",
            "guest_mac": guest_mac,
            "host_dev_name": tap_dev,
        }
    ]
pathlib.Path(out_path).write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
PY

echo "[firecracker] Booting HALOS v0.6.0 PVH kernel=${KERNEL_PATH} initrd=${INITRD_PATH} (${VCPUS} vCPUs, ${MEM_MIB} MiB, --enable-pci, ParavirtIoQueue)"
exec "$FIRECRACKER_BIN" --no-api --enable-pci --config-file "$TMP_CFG"
