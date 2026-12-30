#!/usr/bin/env bash
# Deterministic, fail-closed, SHA-256-pinned microVM VMM provisioner for
# HALOS v0.6.0 (`v0.6-M7` Wave 5, Gate [12/12], `QA-037 §5`).
#
# Caches official static upstream Linux x86_64 binaries outside git
# (`~/.cache/halos-vmm/` by default; zero VMM binaries committed to git, zero
# `sudo` required) and verifies exact SHA-256 digests before every execution:
#   - Firecracker `v1.19.0` (`--enable-pci` PCIe VirtIO 1.2 support)
#   - Cloud Hypervisor `v55.0` (`cloud-hypervisor-static`, PVH + `iommu=virtio`)
#
# Usage:
#   ./scripts/ensure_vmm_tools.sh              # verify/provision & print summary
#   eval "$(./scripts/ensure_vmm_tools.sh --print-env)"
set -euo pipefail

PRINT_ENV=0
while [ $# -gt 0 ]; do
  case "$1" in
    --print-env)
      PRINT_ENV=1
      shift
      ;;
    -h|--help)
      sed -n '2,14p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "FAIL: unknown argument '$1' (expected optional --print-env)" >&2
      exit 1
      ;;
  esac
done

ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ]; then
  echo "FAIL: HALOS microVM VMM provisioner requires Linux x86_64 (found '${ARCH}')" >&2
  exit 1
fi

CACHE_DIR="${HALOS_VMM_CACHE_DIR:-$HOME/.cache/halos-vmm}"

FC_VERSION="v1.19.0"
FC_TARBALL_URL="https://github.com/firecracker-microvm/firecracker/releases/download/${FC_VERSION}/firecracker-${FC_VERSION}-x86_64.tgz"
FC_TARBALL_SHA256="400ed33374acad0ab938d0462bfcc4b86a972ea0ae36c8caaab2cf9dc9df5d4a"
FC_BIN_SHA256="2f356bb4eeb6b2a2d7985825f68d88025a15d61b3018143c641c692de9da7c7a"
FC_BIN="${FIRECRACKER_BIN:-${CACHE_DIR}/firecracker-${FC_VERSION}-x86_64}"

CH_VERSION="v55.0"
CH_URL="https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/${CH_VERSION}/cloud-hypervisor-static"
CH_BIN_SHA256="ce7133bf535ed5a4e2a63ea1f26025445a5b1241f73ddfb81ff2fbcb2e803a59"
CH_BIN="${CLOUD_HYPERVISOR_BIN:-${CACHE_DIR}/cloud-hypervisor-static-${CH_VERSION}}"

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    echo "FAIL: neither sha256sum nor shasum found on PATH" >&2
    exit 1
  fi
}

download_verified() {
  local label="$1"
  local url="$2"
  local expected_sha="$3"
  local dest="$4"

  if ! command -v curl >/dev/null 2>&1; then
    echo "FAIL: ${label} missing at ${dest} and curl is not available to download ${url}" >&2
    exit 1
  fi
  mkdir -p "$(dirname "$dest")"
  local tmp_file
  tmp_file="$(mktemp "$(dirname "$dest")/.download.XXXXXX")"
  if ! curl -fsSL --retry 2 --connect-timeout 20 -o "$tmp_file" "$url"; then
    rm -f "$tmp_file"
    echo "FAIL: failed to download ${label} from ${url}" >&2
    exit 1
  fi
  local dl_sha
  dl_sha="$(compute_sha256 "$tmp_file")"
  if [ "$dl_sha" != "$expected_sha" ]; then
    rm -f "$tmp_file"
    echo "FAIL: SHA-256 mismatch for downloaded ${label}: got ${dl_sha}, expected ${expected_sha}" >&2
    exit 1
  fi
  mv -f "$tmp_file" "$dest"
}

ensure_firecracker() {
  if [ ! -f "$FC_BIN" ]; then
    mkdir -p "$CACHE_DIR"
    local tgz_path="${CACHE_DIR}/firecracker-${FC_VERSION}-x86_64.tgz"
    if [ ! -f "$tgz_path" ] || [ "$(compute_sha256 "$tgz_path")" != "$FC_TARBALL_SHA256" ]; then
      download_verified \
        "Firecracker ${FC_VERSION} release tarball" \
        "$FC_TARBALL_URL" \
        "$FC_TARBALL_SHA256" \
        "$tgz_path"
    fi
    local extract_dir
    extract_dir="$(mktemp -d "${CACHE_DIR}/.extract-fc.XXXXXX")"
    if ! tar -xzf "$tgz_path" -C "$extract_dir" \
        "release-${FC_VERSION}-x86_64/firecracker-${FC_VERSION}-x86_64"; then
      rm -rf "$extract_dir"
      echo "FAIL: failed to extract Firecracker ${FC_VERSION} binary from ${tgz_path}" >&2
      exit 1
    fi
    local extracted="${extract_dir}/release-${FC_VERSION}-x86_64/firecracker-${FC_VERSION}-x86_64"
    local extracted_sha
    extracted_sha="$(compute_sha256 "$extracted")"
    if [ "$extracted_sha" != "$FC_BIN_SHA256" ]; then
      rm -rf "$extract_dir"
      echo "FAIL: SHA-256 mismatch for extracted Firecracker binary: got ${extracted_sha}, expected ${FC_BIN_SHA256}" >&2
      exit 1
    fi
    chmod 0755 "$extracted"
    mkdir -p "$(dirname "$FC_BIN")"
    mv -f "$extracted" "$FC_BIN"
    rm -rf "$extract_dir"
  fi

  local actual_sha
  actual_sha="$(compute_sha256 "$FC_BIN")"
  if [ "$actual_sha" != "$FC_BIN_SHA256" ]; then
    echo "FAIL: SHA-256 mismatch for Firecracker binary (${FC_BIN}): got ${actual_sha}, expected ${FC_BIN_SHA256}" >&2
    exit 1
  fi
  chmod 0755 "$FC_BIN"
}

ensure_cloud_hypervisor() {
  if [ ! -f "$CH_BIN" ]; then
    download_verified \
      "Cloud Hypervisor ${CH_VERSION} static binary" \
      "$CH_URL" \
      "$CH_BIN_SHA256" \
      "$CH_BIN"
  fi

  local actual_sha
  actual_sha="$(compute_sha256 "$CH_BIN")"
  if [ "$actual_sha" != "$CH_BIN_SHA256" ]; then
    echo "FAIL: SHA-256 mismatch for Cloud Hypervisor binary (${CH_BIN}): got ${actual_sha}, expected ${CH_BIN_SHA256}" >&2
    exit 1
  fi
  chmod 0755 "$CH_BIN"
}

ensure_firecracker
ensure_cloud_hypervisor

if [ "$PRINT_ENV" -eq 1 ]; then
  printf 'FIRECRACKER_BIN=%q\n' "$FC_BIN"
  printf 'CLOUD_HYPERVISOR_BIN=%q\n' "$CH_BIN"
  printf 'FIRECRACKER_VERSION=%q\n' "$FC_VERSION"
  printf 'FIRECRACKER_SHA256=%q\n' "$FC_BIN_SHA256"
  printf 'CLOUD_HYPERVISOR_VERSION=%q\n' "$CH_VERSION"
  printf 'CLOUD_HYPERVISOR_SHA256=%q\n' "$CH_BIN_SHA256"
else
  echo "  [OK] MicroVM VMM tools verified (SHA-256 pinned):"
  echo "       Firecracker ${FC_VERSION}:      ${FC_BIN} (sha256=${FC_BIN_SHA256})"
  echo "       Cloud Hypervisor ${CH_VERSION}: ${CH_BIN} (sha256=${CH_BIN_SHA256})"
fi
