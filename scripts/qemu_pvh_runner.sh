#!/usr/bin/env bash
# Headless QEMU Xen x86/HVM Direct Boot ABI (PVH) runner for HALOS kernel & tests.
#
# Uses QEMU's native PVH `-kernel` loader (`XEN_ELFNOTE_PHYS32_ENTRY`), KVM when available
# (TCG fallback otherwise), COM1 serial on stdio, and `isa-debug-exit` (`0x10` -> exit 33 = PASS).
set -euo pipefail

KERNEL_ELF="${1:?Usage: qemu_pvh_runner.sh <kernel-elf>}"
TIMEOUT_S="${HALOS_QEMU_TIMEOUT_S:-30}"
MEM_MB="${HALOS_QEMU_MEM_MB:-512}"
SMP_CPUS="${HALOS_QEMU_SMP:-1}"

ACCEL="tcg"
CPU="max"
if [ "${HALOS_NO_KVM:-0}" != "1" ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
  ACCEL="kvm"
  CPU="host"
fi

EXTRA_ARGS=()
if [ -n "${HALOS_INITRD:-}" ]; then
  EXTRA_ARGS+=(-initrd "$HALOS_INITRD")
fi
if [ -n "${HALOS_DISK:-}" ]; then
  EXTRA_ARGS+=(
    -drive "file=${HALOS_DISK},if=none,id=d0,format=raw"
    -device "virtio-blk-pci,drive=d0,disable-legacy=on"
  )
fi

set +e
timeout "${TIMEOUT_S}" qemu-system-x86_64 \
  -kernel "$KERNEL_ELF" \
  "${EXTRA_ARGS[@]}" \
  -machine "q35,accel=${ACCEL}" \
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
