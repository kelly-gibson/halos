#!/usr/bin/env bash
# Launch HALOS v0.6.0 under Cloud Hypervisor (`>= v55.0`) via Xen PVH Direct
# Boot ABI with hardware-isolated PCI `virtio-iommu` (`iommu=virtio`,
# `arch_flags = 0x03` = `X86_64 | REQ_HARDWARE_IOMMU`, Ring-3 `DeviceIo` +
# MSI-X `CAP_IRQ`, binary `HTRACE02` telemetry stream; `IOMMU-IO-SPEC-v0_6_0.md`,
# `ARCH-QA-LOG QA-037`).
#
# Prerequisites:
#   - `/dev/kvm` read/write access
#   - Cloud Hypervisor (`>= v55.0`, auto-provisioned via `scripts/ensure_vmm_tools.sh`
#     when `CLOUD_HYPERVISOR_BIN` is unset and `cloud-hypervisor` is not on PATH)
#   - Release PVH kernel (`HALOS_BOOT_PUBKEY_HEX=<hex> cargo kernel-build --release --features require-signed-boot`)
#   - Signed `cloud-hypervisor` (or `production` when `HALOS_TAP_DEV` is configured)
#     `HALOS_BUNDLE` v2 (`./scripts/build_system_bundle.sh --profile cloud-hypervisor --release ...`)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [ -z "${CLOUD_HYPERVISOR_BIN:-}" ]; then
  if command -v cloud-hypervisor >/dev/null 2>&1; then
    CLOUD_HYPERVISOR_BIN="$(command -v cloud-hypervisor)"
  else
    "$REPO_ROOT/scripts/ensure_vmm_tools.sh" >/dev/null
    eval "$("$REPO_ROOT/scripts/ensure_vmm_tools.sh" --print-env)"
  fi
fi

CH_BIN="$CLOUD_HYPERVISOR_BIN"
KERNEL_PATH="${HALOS_KERNEL:-$REPO_ROOT/target/x86_64-halos/release/halos}"
INITRD_PATH="${HALOS_INITRD:-$REPO_ROOT/target/halos-system-bundle-cloud-hypervisor.signed.img}"
DISK_PATH="${HALOS_DISK:-$REPO_ROOT/target/halos-vfs-ch.img}"
HTRACE_OUT="${HALOS_HTRACE_OUT:-$REPO_ROOT/target/halos-ch.htrace02}"
VCPUS="${HALOS_VCPUS:-4}"
MEM_MIB="${HALOS_MEM_MIB:-512}"
TAP_DEV="${HALOS_TAP_DEV:-}"

if [ ! -x "$CH_BIN" ]; then
  echo "ERROR: Cloud Hypervisor binary '$CH_BIN' is not executable." >&2
  echo "Run ./scripts/ensure_vmm_tools.sh or set CLOUD_HYPERVISOR_BIN=/path/to/cloud-hypervisor." >&2
  exit 1
fi
if [ ! -f "$KERNEL_PATH" ]; then
  echo "ERROR: missing PVH kernel ELF at '$KERNEL_PATH'" >&2
  echo "Build with: HALOS_BOOT_PUBKEY_HEX=<64-hex> cargo kernel-build --release --features require-signed-boot" >&2
  exit 1
fi
if [ ! -f "$INITRD_PATH" ]; then
  echo "ERROR: missing signed Cloud Hypervisor HALOS_BUNDLE v2 at '$INITRD_PATH'" >&2
  echo "Build with: ./scripts/build_system_bundle.sh --profile cloud-hypervisor --release --sign-key <sec>" >&2
  exit 1
fi
if [ ! -f "$DISK_PATH" ]; then
  truncate -s 16M "$DISK_PATH"
fi

CH_ARGS=(
  --kernel "$KERNEL_PATH"
  --initramfs "$INITRD_PATH"
  --cmdline "console=ttyS0"
  --cpus "boot=${VCPUS}"
  --memory "size=${MEM_MIB}M"
  --disk "path=${DISK_PATH},image_type=raw,iommu=virtio"
  --rng "src=/dev/urandom,iommu=virtio"
  --console "file=${HTRACE_OUT},iommu=virtio"
  --serial tty
)
if [ -n "$TAP_DEV" ]; then
  CH_ARGS+=(--net "tap=${TAP_DEV},iommu=virtio")
fi

echo "[cloud-hypervisor] Booting HALOS v0.6.0 PVH kernel=${KERNEL_PATH} initrd=${INITRD_PATH} (${VCPUS} vCPUs, ${MEM_MIB} MiB, iommu=virtio, htrace=${HTRACE_OUT})"
exec "$CH_BIN" "${CH_ARGS[@]}"
