#!/usr/bin/env bash
# Launch HALOS v0.5.0 directly under Cloud Hypervisor via Xen PVH Direct Boot ABI.
#
# Prerequisites:
#   - `cloud-hypervisor` binary on PATH (or set CLOUD_HYPERVISOR_BIN)
#   - `/dev/kvm` read/write access
#   - Built PVH kernel ELF (`cargo +nightly kernel-build --release --features require-signed-boot`)
#   - Ed25519-signed `HALOS_BUNDLE` (`halos-sign sign-bundle ...`)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CH_BIN="${CLOUD_HYPERVISOR_BIN:-cloud-hypervisor}"
KERNEL_PATH="${HALOS_KERNEL:-$REPO_ROOT/target/x86_64-halos/release/halos}"
INITRD_PATH="${HALOS_INITRD:-$REPO_ROOT/target/halos-m5-bundle.signed.img}"
DISK_PATH="${HALOS_DISK:-$REPO_ROOT/target/halos-vfs.img}"
VCPUS="${HALOS_VCPUS:-4}"
MEM_MIB="${HALOS_MEM_MIB:-256}"

if ! command -v "$CH_BIN" >/dev/null 2>&1; then
  echo "ERROR: Cloud Hypervisor binary '$CH_BIN' not found on PATH." >&2
  echo "Install cloud-hypervisor or set CLOUD_HYPERVISOR_BIN=/path/to/cloud-hypervisor." >&2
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

echo "[cloud-hypervisor] Booting HALOS PVH kernel=${KERNEL_PATH} initrd=${INITRD_PATH} (${VCPUS} vCPUs, ${MEM_MIB} MiB)"
exec "$CH_BIN" \
  --kernel "$KERNEL_PATH" \
  --initramfs "$INITRD_PATH" \
  --cmdline "console=ttyS0" \
  --cpus "boot=${VCPUS}" \
  --memory "size=${MEM_MIB}M" \
  --disk "path=${DISK_PATH}" \
  --serial tty \
  --console off
