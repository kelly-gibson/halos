#!/usr/bin/env bash
# HALOS v0.6.0 Live MicroVM Hypervisor KVM & Xen Config Verification Gate [12/12]
# (`IOMMU-IO-SPEC-v0_6_0.md §3–§4, §6`, `BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md`,
# `ARCH-QA-LOG QA-028, QA-029, QA-037`):
#
#   1. Live 4-vCPU Firecracker `v1.19.0` KVM Boot (`--enable-pci`, `ParavirtIoQueue`,
#      `arch_flags = 0x05`): verifies consolidated single `PT_NOTE`, `HLOSSIG2`
#      verification, 4-core SMP, `KernelCap::IoQueue` PCI VirtIO-Blk + VirtIO-Rng
#      activation, Ring-3 supervision + proactive stackless dispatch, `0` faults/panics,
#      and cryptographic host-side `SuperblockV2` (`HALOSFS2` + CRC-32C + BLAKE3
#      `HALOS-VFS-SB-v2`) verification on the raw backing disk.
#   2. Live 4-vCPU Cloud Hypervisor `v55.0` KVM Boot (`iommu=virtio`, `HardwareIommu`,
#      `arch_flags = 0x03`): verifies live Ring-0 `virtio-iommu` (`units=1`) activation
#      with `0` VMM errors, 4-core SMP, `HLOSSIG2` verification, Ring-3 `DeviceIo` +
#      MSI-X `CAP_IRQ`, cryptographic host-side `SuperblockV2` verification, and
#      offline binary `HTRACE02` stream audit (`halos-trace-replay --expect-profile cloud-hypervisor`).
#   3. Negative Firecracker Anti-Downgrade Policy Proof (`HardwareIommuNeverDowngrades`):
#      boots the `HardwareIommu` `production` bundle (`arch_flags = 0x03`) on real
#      Firecracker (`iommu=None`) and verifies immediate Ring-0 fail-closed
#      `BootModuleError::HardwareIommuRequired` with `0` Ring-3 process launch.
#   4. Mechanical Xen PVH DomU Config & `deploy/` Launcher Audit:
#      validates `deploy/xen/halos-domu.cfg` syntax/keys, `deploy/firecracker/vm_config.json`,
#      shell syntax of VMM launchers, and `0` legacy v0.5.0 tokens across `deploy/**`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
  echo "FAIL: Gate [12/12] requires read/write /dev/kvm for live Firecracker & Cloud Hypervisor KVM boots (zero silent skips)." >&2
  exit 1
fi

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
VMM_VCPUS="${HALOS_VMM_VCPUS:-4}"
VMM_SIGN_SEED="${HALOS_VMM_SIGN_SEED:-${HALOS_PROD_SIGN_SEED:-b2c3d4e5f60718293a4b5c6d7e8f90a1123456789abcdef0fedcba9876543210}}"

# 0. Provision & SHA-256-verify Firecracker v1.19.0 & Cloud Hypervisor v55.0 (fail-closed)
"$REPO_ROOT/scripts/ensure_vmm_tools.sh"
eval "$("$REPO_ROOT/scripts/ensure_vmm_tools.sh" --print-env)"

TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT

FC_BUNDLE="$REPO_ROOT/target/halos-system-bundle-firecracker.signed.img"
CH_BUNDLE="$REPO_ROOT/target/halos-system-bundle-cloud-hypervisor.signed.img"
PROD_BUNDLE="$REPO_ROOT/target/halos-system-bundle-production.signed.img"
PUB_FILE="${TMP_WORK}/vmm.pub"

echo "=== [VMM 0/4] Building Signed Firecracker (0x05), Cloud Hypervisor (0x03), Production (0x03) Bundles & Release PVH Kernel ==="
"$REPO_ROOT/scripts/build_system_bundle.sh" \
  --profile firecracker \
  --release \
  --sign-seed "$VMM_SIGN_SEED" \
  --out-pub "$PUB_FILE" \
  --out "$FC_BUNDLE" >/dev/null

"$REPO_ROOT/scripts/build_system_bundle.sh" \
  --profile cloud-hypervisor \
  --release \
  --sign-seed "$VMM_SIGN_SEED" \
  --out-pub "$PUB_FILE" \
  --out "$CH_BUNDLE" >/dev/null

HALOS_SIGN_BIN="$REPO_ROOT/tools/halos-sign/target/${HOST_TRIPLE}/release/halos-sign"
if [ ! -f "$PROD_BUNDLE" ] \
   || [ "${HALOS_VMM_REBUILD_PROD:-0}" = "1" ] \
   || ! "$HALOS_SIGN_BIN" verify-bundle --pubkey "$PUB_FILE" --in "$PROD_BUNDLE" >/dev/null 2>&1
then
  "$REPO_ROOT/scripts/build_system_bundle.sh" \
    --profile production \
    --release \
    --sign-seed "$VMM_SIGN_SEED" \
    --out-pub "$PUB_FILE" \
    --out "$PROD_BUNDLE" >/dev/null
fi

BOOT_PUBKEY_HEX="$(tr -d '[:space:]' < "$PUB_FILE")"

HALOS_BOOT_PUBKEY_HEX="$BOOT_PUBKEY_HEX" \
  cargo kernel-build --release --features require-signed-boot >/dev/null
KERNEL_ELF="$REPO_ROOT/target/x86_64-halos/release/halos"

cargo build \
  --locked \
  --manifest-path "$REPO_ROOT/tools/halos-trace-replay/Cargo.toml" \
  --target "$HOST_TRIPLE" \
  --release >/dev/null
REPLAY_BIN="$REPO_ROOT/tools/halos-trace-replay/target/${HOST_TRIPLE}/release/halos-trace-replay"

# Verify consolidated single PT_NOTE containing both Xen (0x12) and HALOS (0x48410010/0x48410011) (`QA-037 §1`)
READELF_OUT="$(readelf -l -n "$KERNEL_ELF")"
python3 -B - "$READELF_OUT" <<'PY'
import re, sys
text = sys.argv[1]
pt_notes = re.findall(r"^\s+NOTE\s+0x", text, re.M)
if len(pt_notes) != 1:
    sys.exit(f"FAIL: expected exactly 1 consolidated PT_NOTE phdr for rust-vmm PVH compatibility, found {len(pt_notes)}")
for needle in ("0x00000012", "0x48410010", "0x48410011"):
    if needle not in text:
        sys.exit(f"FAIL: consolidated PT_NOTE missing required ELF note type {needle}")
print("  [OK] Ring-0 ELF consolidated single PT_NOTE verified (Xen 0x12 + HALOS 0x48410010/0x48410011).")
PY

verify_superblock_v2() {
  local disk_path="$1"
  local label="$2"
  python3 -B - "$disk_path" "$label" <<'PY'
import os, struct, sys

disk_path, label = sys.argv[1], sys.argv[2]

# Pure-Python Castagnoli CRC-32C (0x82F63B78) matching `crates/halos-vfs-svc/src/crypto.rs`
def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if (crc & 1) else 0)
    return crc ^ 0xFFFFFFFF

assert crc32c(b"123456789") == 0xE3069283

# Pure-Python BLAKE3 derive_key matching `crates/halos-hash` (`CTX_SB_V2 = "HALOS-VFS-SB-v2"`)
IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
CHUNK_START = 1 << 0
CHUNK_END = 1 << 1
PARENT = 1 << 2
ROOT = 1 << 3
DERIVE_KEY_CONTEXT = 1 << 5
DERIVE_KEY_MATERIAL = 1 << 6

def ror32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

def g(s: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
    s[d] = ror32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = ror32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
    s[d] = ror32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = ror32(s[b] ^ s[c], 7)

def compress(cv: list[int], block_bytes: bytes, counter: int, block_len: int, flags: int) -> list[int]:
    m = list(struct.unpack("<16I", block_bytes.ljust(64, b"\x00")))
    s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        IV[0], IV[1], IV[2], IV[3],
        counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF,
        block_len, flags,
    ]
    for r in range(7):
        g(s, 0, 4, 8, 12, m[0], m[1])
        g(s, 1, 5, 9, 13, m[2], m[3])
        g(s, 2, 6, 10, 14, m[4], m[5])
        g(s, 3, 7, 11, 15, m[6], m[7])
        g(s, 0, 5, 10, 15, m[8], m[9])
        g(s, 1, 6, 11, 12, m[10], m[11])
        g(s, 2, 7, 8, 13, m[12], m[13])
        g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in MSG_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s

def blake3_hash_with_key(key_words: list[int], data: bytes, base_flags: int) -> bytes:
    chunk_cvs = []
    n_chunks = max(1, (len(data) + 1023) // 1024)
    for c_idx in range(n_chunks):
        chunk = data[c_idx * 1024 : (c_idx + 1) * 1024]
        cv = list(key_words)
        n_blocks = max(1, (len(chunk) + 63) // 64)
        for b_idx in range(n_blocks):
            blk = chunk[b_idx * 64 : (b_idx + 1) * 64]
            fl = base_flags
            if b_idx == 0:
                fl |= CHUNK_START
            if b_idx == n_blocks - 1:
                fl |= CHUNK_END
            if n_chunks == 1 and b_idx == n_blocks - 1:
                fl |= ROOT
            out = compress(cv, blk, c_idx, len(blk), fl)
            cv = out[:8]
        chunk_cvs.append(cv)
    # Build Merkle parent tree over chunk CVs (handles any number of chunks)
    stack: list[list[int]] = []
    for idx, cv in enumerate(chunk_cvs):
        if len(chunk_cvs) == 1:
            return struct.pack("<8I", *cv)
        total = idx + 1
        cur = cv
        while (total & 1) == 0:
            left = stack.pop()
            blk = struct.pack("<16I", *(left + cur))
            is_root = (idx == len(chunk_cvs) - 1) and len(stack) == 0
            fl = base_flags | PARENT | (ROOT if is_root else 0)
            cur = compress(key_words, blk, 0, 64, fl)[:8]
            total >>= 1
        stack.append(cur)
    while len(stack) > 1:
        right = stack.pop()
        left = stack.pop()
        blk = struct.pack("<16I", *(left + right))
        fl = base_flags | PARENT | (ROOT if len(stack) == 0 else 0)
        stack.append(compress(key_words, blk, 0, 64, fl)[:8])
    return struct.pack("<8I", *stack[0])

def blake3_derive_key(context: str, material: bytes) -> bytes:
    ctx_hash = blake3_hash_with_key(IV, context.encode("utf-8"), DERIVE_KEY_CONTEXT)
    ctx_words = list(struct.unpack("<8I", ctx_hash))
    return blake3_hash_with_key(ctx_words, material, DERIVE_KEY_MATERIAL)

with open(disk_path, "rb") as f:
    raw = f.read(8192)
if len(raw) < 8192:
    sys.exit(f"FAIL ({label}): backing disk shorter than 8192 bytes")

disk_blocks = os.path.getsize(disk_path) // 4096
valid = []
for slot in (0, 1):
    b = raw[slot * 4096 : (slot + 1) * 4096]
    if b[0:8] != b"HALOSFS2":
        continue
    ver, bsz = struct.unpack_from("<II", b, 0x008)
    total_blocks, wal_start = struct.unpack_from("<QQ", b, 0x020)
    wal_cnt, flags = struct.unpack_from("<II", b, 0x030)
    ext_start, sb_gen, tx_seq, ckpt_lsn = struct.unpack_from("<QQQQ", b, 0x038)
    root_ext_blk = struct.unpack_from("<Q", b, 0x058)[0]
    alloc_root_blk = struct.unpack_from("<Q", b, 0x080)[0]
    alloc_merkle = b[0x088:0x0A8]
    if (ver, bsz, wal_start, wal_cnt, flags, ext_start) != (2, 4096, 2, 64, 0, 66):
        sys.exit(f"FAIL ({label}): SuperblockV2 slot {slot} header mismatch")
    if any(b[0x0A8:0xFDC]):
        sys.exit(f"FAIL ({label}): SuperblockV2 slot {slot} has non-zero reserved bytes")
    if total_blocks < 128 or total_blocks > disk_blocks or sb_gen == 0:
        sys.exit(f"FAIL ({label}): SuperblockV2 slot {slot} invalid total_blocks={total_blocks} sb_gen={sb_gen}")
    if alloc_root_blk < 66 or alloc_root_blk >= total_blocks or alloc_merkle == b"\x00" * 32:
        sys.exit(f"FAIL ({label}): SuperblockV2 slot {slot} invalid alloc_root_blk={alloc_root_blk}")
    stored_crc = struct.unpack_from("<I", b, 0xFDC)[0]
    calc_crc = crc32c(b[0x000:0xFDC])
    if stored_crc != calc_crc:
        sys.exit(f"FAIL ({label}): SuperblockV2 slot {slot} CRC-32C mismatch (stored={stored_crc:#x}, calc={calc_crc:#x})")
    stored_mac = b[0xFE0:0x1000]
    calc_mac = blake3_derive_key("HALOS-VFS-SB-v2", b[0x000:0xFE0])
    if stored_mac != calc_mac:
        sys.exit(f"FAIL ({label}): SuperblockV2 slot {slot} BLAKE3 CTX_SB_V2 MAC mismatch!")
    valid.append((slot, sb_gen, tx_seq, total_blocks, alloc_root_blk, stored_mac.hex()[:16]))

if not valid:
    sys.exit(f"FAIL ({label}): neither Block 0 nor Block 1 contains a valid SuperblockV2 (HALOSFS2) — vfs-svc did not format backing disk!")
for slot, sb_gen, tx_seq, total_blocks, alloc_root_blk, mac16 in valid:
    print(f"  [OK] {label} SuperblockV2 slot={slot} verified (HALOSFS2 v2, sb_gen={sb_gen}, tx_seq={tx_seq}, blocks={total_blocks}, alloc_root={alloc_root_blk}, CRC-32C+BLAKE3={mac16}..)")
PY
}

echo ""
echo "=== [VMM 1/4] Live ${VMM_VCPUS}-vCPU Firecracker v1.19.0 KVM Boot (--enable-pci + ParavirtIoQueue IoQueue 0x05) ==="
FC_DISK="${TMP_WORK}/fc-vfs.img"
FC_CFG="${TMP_WORK}/fc-pos.json"
FC_LOG="${TMP_WORK}/fc-pos.log"
truncate -s 16M "$FC_DISK"
python3 -B - "$FC_CFG" "$KERNEL_ELF" "$FC_BUNDLE" "$FC_DISK" "$VMM_VCPUS" <<'PY'
import json, pathlib, sys
out, kernel, initrd, disk, vcpus = sys.argv[1:6]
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
        "mem_size_mib": 512,
        "smt": False,
    },
}
pathlib.Path(out).write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
PY

set +e
timeout 5 "$FIRECRACKER_BIN" --no-api --enable-pci --config-file "$FC_CFG" < /dev/null > "$FC_LOG" 2>&1
FC_RC=$?
set -e
if [ "$FC_RC" -ne 124 ]; then
  echo "FAIL: Firecracker positive boot exited prematurely (rc=${FC_RC}, expected 124 clean idle timeout)!" >&2
  cat "$FC_LOG" >&2
  exit 1
fi
python3 -B - "$FC_LOG" "$VMM_VCPUS" <<'PY'
import pathlib, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
vcpus = int(sys.argv[2])
required = [
    "Running Firecracker v1.19.0",
    f"SMP OK (online={vcpus}/{vcpus} CPUs)",
    "PCIe/IOMMU OK (pci_funcs=3, ecam=true, iommu=None",
    "PCIe VirtIO-Blk OK",
    "HLOSSIG2 Ed25519 pubkey=",
    "arch_flags=0x5, qual=false)",
    "[INIT] Ring-3 sentinel-core launched",
    "[Block:halos_vfs] notifying queues",
    "[Rng:rng] notifying queues",
    "[SCHED c=",
]
for needle in required:
    if needle not in text:
        print(text, file=sys.stderr)
        sys.exit(f"FAIL (Firecracker positive): missing expected boot marker: {needle!r}")
forbidden = [
    "[R3-TRACE]",
    "Ring-3 hardware fault isolated:",
    "PANIC",
    "ERROR:",
    "Failed to parse available descriptor chain",
    "[SHUTDOWN]",
    "SystemShutdown",
]
for bad in forbidden:
    if bad in text:
        print(text, file=sys.stderr)
        sys.exit(f"FAIL (Firecracker positive): forbidden error/fault token present: {bad!r}")
print(f"  [OK] Firecracker v1.19.0 KVM ({vcpus}/{vcpus} CPUs, --enable-pci, ParavirtIoQueue arch_flags=0x5, IoQueue blk+rng active, 0 faults/panics, idling cleanly).")
PY
verify_superblock_v2 "$FC_DISK" "Firecracker"

echo ""
echo "=== [VMM 2/4] Live ${VMM_VCPUS}-vCPU Cloud Hypervisor v55.0 KVM Boot (iommu=virtio + HardwareIommu DeviceIo 0x03 + HTRACE02) ==="
CH_DISK="${TMP_WORK}/ch-vfs.img"
CH_SERIAL="${TMP_WORK}/ch-serial.log"
CH_VMM_LOG="${TMP_WORK}/ch-vmm.log"
CH_HTRACE="${TMP_WORK}/ch.htrace02"
truncate -s 16M "$CH_DISK"

set +e
timeout 5 "$CLOUD_HYPERVISOR_BIN" \
  --kernel "$KERNEL_ELF" \
  --initramfs "$CH_BUNDLE" \
  --cmdline "console=ttyS0" \
  --cpus "boot=${VMM_VCPUS}" \
  --memory "size=512M" \
  --disk "path=${CH_DISK},image_type=raw,iommu=virtio" \
  --rng "src=/dev/urandom,iommu=virtio" \
  --console "file=${CH_HTRACE},iommu=virtio" \
  --serial "file=${CH_SERIAL}" \
  < /dev/null > "$CH_VMM_LOG" 2>&1
CH_RC=$?
set -e
if [ "$CH_RC" -ne 124 ]; then
  echo "FAIL: Cloud Hypervisor positive boot exited prematurely (rc=${CH_RC}, expected 124 clean idle timeout)!" >&2
  cat "$CH_VMM_LOG" >&2
  cat "$CH_SERIAL" >&2 || true
  exit 1
fi
python3 -B - "$CH_SERIAL" "$CH_VMM_LOG" "$VMM_VCPUS" <<'PY'
import pathlib, sys
serial = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
vmm = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8", errors="replace")
vcpus = int(sys.argv[3])
required = [
    f"SMP OK (online={vcpus}/{vcpus} CPUs)",
    "PCIe/IOMMU OK (pci_funcs=5, ecam=true, iommu=VirtioIommu, units=1",
    "PCIe VirtIO-Blk OK",
    "HLOSSIG2 Ed25519 pubkey=",
    "arch_flags=0x3, qual=false)",
    "[INIT] Ring-3 sentinel-core launched",
    "[SCHED c=",
]
for needle in required:
    if needle not in serial:
        print("--- CH VMM ---\n" + vmm, file=sys.stderr)
        print("--- CH SERIAL ---\n" + serial, file=sys.stderr)
        sys.exit(f"FAIL (Cloud Hypervisor): missing expected boot marker: {needle!r}")
for bad in ("[R3-TRACE]", "Ring-3 hardware fault isolated:", "PANIC", "ERROR:", "[SHUTDOWN]", "SystemShutdown"):
    if bad in serial:
        print(serial, file=sys.stderr)
        sys.exit(f"FAIL (Cloud Hypervisor): forbidden guest token present: {bad!r}")
for bad in ("ERROR:", "BadActivate", "DEVICE_NEEDS_RESET", "KernelMissingPvhHeader"):
    if bad in vmm:
        print(vmm, file=sys.stderr)
        sys.exit(f"FAIL (Cloud Hypervisor): VMM reported error: {bad!r}")
print(f"  [OK] Cloud Hypervisor v55.0 KVM ({vcpus}/{vcpus} CPUs, iommu=VirtioIommu units=1, arch_flags=0x3, DeviceIo+MSIX active, 0 faults/VMM errors).")
PY
verify_superblock_v2 "$CH_DISK" "Cloud Hypervisor"

"$REPLAY_BIN" \
  --stream "$CH_HTRACE" \
  --manifest "$CH_BUNDLE" \
  --unit "$REPO_ROOT/target/system-bundle-cloud-hypervisor/trace_syscall_latency.unit" \
  --expect-profile cloud-hypervisor \
  --format text

echo ""
echo "=== [VMM 3/4] Negative Firecracker Anti-Downgrade Policy Proof (production 0x03 -> HardwareIommuRequired) ==="
FC_NEG_DISK="${TMP_WORK}/fc-neg.img"
FC_NEG_CFG="${TMP_WORK}/fc-neg.json"
FC_NEG_LOG="${TMP_WORK}/fc-neg.log"
truncate -s 16M "$FC_NEG_DISK"
python3 -B - "$FC_NEG_CFG" "$KERNEL_ELF" "$PROD_BUNDLE" "$FC_NEG_DISK" "$VMM_VCPUS" <<'PY'
import json, pathlib, sys
out, kernel, initrd, disk, vcpus = sys.argv[1:6]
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
        "mem_size_mib": 512,
        "smt": False,
    },
}
pathlib.Path(out).write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
PY

set +e
timeout 3 "$FIRECRACKER_BIN" --no-api --enable-pci --config-file "$FC_NEG_CFG" < /dev/null > "$FC_NEG_LOG" 2>&1
set -e
python3 -B - "$FC_NEG_LOG" <<'PY'
import pathlib, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
if "PCIe/IOMMU OK (pci_funcs=3, ecam=true, iommu=None" not in text:
    print(text, file=sys.stderr)
    sys.exit("FAIL (Firecracker negative): missing expected iommu=None PCIe probe banner")
if "HardwareIommuRequired" not in text:
    print(text, file=sys.stderr)
    sys.exit("FAIL (Firecracker negative): production 0x03 bundle was NOT rejected with HardwareIommuRequired!")
if "[INIT] Ring-3 sentinel-core launched" in text:
    print(text, file=sys.stderr)
    sys.exit("FAIL (Firecracker negative): Ring-3 sentinel-core unexpectedly launched without hardware IOMMU!")
print("  [OK] Firecracker Negative (HardwareIommuNeverDowngrades): production arch_flags=0x3 rejected fail-closed with HardwareIommuRequired (0 Ring-3 launch).")
PY

echo ""
echo "=== [VMM 4/4] Mechanical Xen PVH DomU Config, JSON Schema & deploy/ Hygiene Audit ==="
bash -n "$REPO_ROOT/scripts/ensure_vmm_tools.sh"
bash -n "$REPO_ROOT/deploy/firecracker/run_firecracker.sh"
bash -n "$REPO_ROOT/deploy/cloud-hypervisor/run_cloud_hypervisor.sh"

python3 -B - "$REPO_ROOT" <<'PY'
import json, pathlib, re, sys

root = pathlib.Path(sys.argv[1])

# 1. Validate deploy/xen/halos-domu.cfg syntax & required keys
xen_path = root / "deploy/xen/halos-domu.cfg"
kv: dict[str, str] = {}
for lineno, raw in enumerate(xen_path.read_text(encoding="utf-8").splitlines(), 1):
    line = raw.split("#", 1)[0].strip()
    if not line:
        continue
    m = re.match(r'^([a-z_][a-z0-9_]*)\s*=\s*(.+)$', line)
    if not m:
        sys.exit(f"FAIL (Xen cfg): syntax error at {xen_path}:{lineno}: {raw!r}")
    kv[m.group(1)] = m.group(2).strip()

def unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1]
    sys.exit(f"FAIL (Xen cfg): expected quoted string, got {v!r}")

assert unquote(kv["type"]) == "pvh", f"expected type='pvh', got {kv.get('type')}"
assert int(kv["vcpus"]) == 4, f"expected vcpus=4, got {kv.get('vcpus')}"
assert int(kv["memory"]) >= 512, f"expected memory>=512, got {kv.get('memory')}"
assert "v0.6.0" in unquote(kv["kernel"]), f"expected v0.6.0 kernel path, got {kv.get('kernel')}"
assert "halos-system-bundle-production.signed.img" in unquote(kv["ramdisk"]), f"unexpected ramdisk {kv.get('ramdisk')}"
assert unquote(kv["extra"]) == "console=ttyS0"
assert unquote(kv["serial"]) == "pty"
assert unquote(kv["on_poweroff"]) == "destroy"
assert unquote(kv["on_reboot"]) == "restart"
assert unquote(kv["on_crash"]) == "preserve"

# 2. Validate deploy/firecracker/vm_config.json
fc_json = json.loads((root / "deploy/firecracker/vm_config.json").read_text(encoding="utf-8"))
assert fc_json["machine-config"]["vcpu_count"] == 4
assert fc_json["machine-config"]["mem_size_mib"] >= 512
assert isinstance(fc_json.get("entropy"), dict)
assert "halos-system-bundle-firecracker.signed.img" in fc_json["boot-source"]["initrd_path"]

# 3. Zero legacy v0.5.0 tokens anywhere in deploy/**
legacy_tokens = ("halos-m5-bundle", "HLOSSIG1", "v0.5.0", "CapPair", "[R3-TRACE]")
for p in sorted((root / "deploy").rglob("*")):
    if not p.is_file():
        continue
    text = p.read_text(encoding="utf-8", errors="replace")
    for tok in legacy_tokens:
        if tok in text:
            sys.exit(f"FAIL (deploy hygiene): legacy token {tok!r} found in {p.relative_to(root)}")

print("  [OK] Xen PVH DomU cfg, Firecracker vm_config.json, VMM launcher syntax, and deploy/** hygiene verified (0 legacy tokens).")
PY

echo ""
echo "LIVE VMM KVM GATES (FIRECRACKER v1.19.0 + CLOUD HYPERVISOR v55.0 virtio-iommu + NEGATIVE + XEN CFG) PASSED."
