#!/usr/bin/env bash
# Headless QEMU Xen x86/HVM Direct Boot ABI (PVH) runner for HALOS kernel & tests.
#
# Uses QEMU 11.1+ native PVH `-kernel` loader (`XEN_ELFNOTE_PHYS32_ENTRY`),
# KVM (with `kernel-irqchip=split` for Intel VT-d / AMD-Vi Interrupt Remapping)
# or TCG fallback, hardware IOMMU (`HALOS_IOMMU_MODE=vtd|amdvi|virtio|none`,
# default `vtd`; `HALOS_IOMMU=off` aliases `none`), COM1 serial on stdio, and
# `isa-debug-exit` (`0x10` -> exit 33 = PASS).
set -euo pipefail

KERNEL_ELF="${1:?Usage: qemu_pvh_runner.sh <kernel-elf>}"
TIMEOUT_S="${HALOS_QEMU_TIMEOUT_S:-30}"
MEM_MB="${HALOS_QEMU_MEM_MB:-512}"
SMP_CPUS="${HALOS_QEMU_SMP:-4}"

ACCEL="tcg"
CPU="max"
if [ "${HALOS_QEMU_ACCEL:-}" = "tcg" ] || [ "${HALOS_NO_KVM:-0}" = "1" ]; then
  ACCEL="tcg"
  CPU="max"
elif [ "${HALOS_QEMU_ACCEL:-}" = "kvm" ] || { [ -r /dev/kvm ] && [ -w /dev/kvm ]; }; then
  ACCEL="kvm"
  CPU="host"
fi

# Resolve IOMMU mode: `HALOS_IOMMU_MODE` takes precedence, else `HALOS_IOMMU=off` -> `none`, default `vtd`.
if [ -n "${HALOS_IOMMU_MODE:-}" ]; then
  IOMMU_MODE="$HALOS_IOMMU_MODE"
elif [ "${HALOS_IOMMU:-on}" = "off" ]; then
  IOMMU_MODE="none"
else
  IOMMU_MODE="vtd"
fi

MACHINE_OPTS="q35,accel=${ACCEL}"
IOMMU_ARGS=()
VIRTIO_IOMMU_FLAG=""

case "$IOMMU_MODE" in
  vtd)
    if [ "$ACCEL" = "kvm" ]; then
      MACHINE_OPTS="q35,accel=kvm,kernel-irqchip=split"
    fi
    IOMMU_ARGS+=(-device "intel-iommu,intremap=on,caching-mode=on")
    VIRTIO_IOMMU_FLAG=",iommu_platform=on"
    ;;
  amdvi)
    if [ "$ACCEL" = "kvm" ]; then
      MACHINE_OPTS="q35,accel=kvm,kernel-irqchip=split"
    fi
    IOMMU_ARGS+=(-device "amd-iommu,intremap=on")
    VIRTIO_IOMMU_FLAG=",iommu_platform=on"
    ;;
  virtio)
    IOMMU_ARGS+=(-device "virtio-iommu-pci,disable-legacy=on,boot-bypass=off")
    VIRTIO_IOMMU_FLAG=",iommu_platform=on"
    ;;
  none)
    VIRTIO_IOMMU_FLAG=""
    ;;
  *)
    echo "[qemu_pvh_runner] ERROR: unknown HALOS_IOMMU_MODE='$IOMMU_MODE' (expected vtd|amdvi|virtio|none)" >&2
    exit 2
    ;;
esac

EPHEMERAL_DISK=""
cleanup() {
  if [ -n "$EPHEMERAL_DISK" ] && [ -f "$EPHEMERAL_DISK" ]; then
    rm -f "$EPHEMERAL_DISK"
  fi
}
trap cleanup EXIT

EXTRA_ARGS=()
if [ -n "${HALOS_INITRD:-}" ]; then
  EXTRA_ARGS+=(-initrd "$HALOS_INITRD")
fi

DISK_PATH="${HALOS_DISK:-}"
if [ -z "$DISK_PATH" ] && [ "${HALOS_NO_DISK:-0}" != "1" ]; then
  EPHEMERAL_DISK="$(mktemp /tmp/halos-test-disk.XXXXXX.img)"
  truncate -s 16M "$EPHEMERAL_DISK"
  DISK_PATH="$EPHEMERAL_DISK"
fi

if [ -n "$DISK_PATH" ]; then
  EXTRA_ARGS+=(
    -drive "file=${DISK_PATH},if=none,id=d0,format=raw"
    -device "virtio-blk-pci,drive=d0,disable-legacy=on${VIRTIO_IOMMU_FLAG}"
  )
fi

# Attach full M5 VirtIO 1.2 PCIe device suite (multiport Console with `halos.htrace.v2`,
# RNG, and user-mode Net) whenever booting an OS initrd bundle or when explicitly requested
# via `HALOS_VIRTIO_ALL=1` (`QA-029 §4`).
if { [ -n "${HALOS_INITRD:-}" ] || [ "${HALOS_VIRTIO_ALL:-0}" = "1" ]; } && [ "${HALOS_NO_EXTRA_VIRTIO:-0}" != "1" ]; then
  if [ -n "${HALOS_HTRACE_OUT:-}" ]; then
    HTRACE_CHARDEV="file,id=htrace_ch,path=${HALOS_HTRACE_OUT}"
  else
    HTRACE_CHARDEV="null,id=htrace_ch"
  fi
  EXTRA_ARGS+=(
    -chardev "${HTRACE_CHARDEV}"
    -device "virtio-serial-pci,id=vser0,max_ports=4,vectors=8,disable-legacy=on${VIRTIO_IOMMU_FLAG}"
    -device "virtserialport,bus=vser0.0,nr=1,name=halos.htrace.v2,chardev=htrace_ch"
  )
  if [ -n "${HALOS_POWERCUT_SOCK:-}" ]; then
    EXTRA_ARGS+=(
      -chardev "socket,id=pwr_ch,path=${HALOS_POWERCUT_SOCK}"
      -device "virtconsole,bus=vser0.0,chardev=pwr_ch"
    )
  fi
  EXTRA_ARGS+=(
    -device "virtio-rng-pci,disable-legacy=on${VIRTIO_IOMMU_FLAG}"
    -netdev "user,id=n0"
    -device "virtio-net-pci,netdev=n0,disable-legacy=on${VIRTIO_IOMMU_FLAG}"
  )
fi

set +e
timeout "${TIMEOUT_S}" qemu-system-x86_64 \
  -kernel "$KERNEL_ELF" \
  "${EXTRA_ARGS[@]}" \
  -machine "${MACHINE_OPTS}" \
  "${IOMMU_ARGS[@]}" \
  -cpu "${CPU}" \
  -smp "${SMP_CPUS}" \
  -m "${MEM_MB}M" \
  -serial stdio \
  -monitor none \
  -display none \
  -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 < /dev/null
rc=$?
set -e

if [ "$rc" -eq 33 ]; then
  exit 0
elif [ "$rc" -eq 124 ]; then
  echo "[qemu_pvh_runner] ERROR: QEMU timed out after ${TIMEOUT_S}s" >&2
  exit 124
else
  echo "[qemu_pvh_runner] ERROR: QEMU exited with code $rc (expected 33 for QemuExitCode::Success)" >&2
  exit $(( rc == 0 ? 1 : rc ))
fi
