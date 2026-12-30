#!/usr/bin/env bash
# HALOS v0.6.0 Live QEMU + OVMF (`OVMF_CODE.4m.fd` + `OVMF_VARS.4m.fd`)
# 4-Core SMP Q35 + Intel VT-d Signed UEFI Boot & Negative Supply-Chain Gate
# (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §5.2`, `ARCH-QA-LOG QA-036`):
#
#   1. Positive 4-Core SMP Q35 + Intel VT-d OVMF UEFI Signed Boot (`SVN = 2`):
#      - Boots `\EFI\BOOT\BOOTX64.EFI` (`halos-uefi-loader.efi`, compiled with
#        `--release --features require-signed-boot`, `HALOS_MIN_ROLLBACK_SVN=1`)
#        with a writable copy of `OVMF_VARS.4m.fd` (`if=pflash`), Q35 AHCI ESP
#        (`ide-hd`), and all 4 VirtIO 1.2 PCIe devices (`virtio-blk`, `virtio-console`
#        `halos.htrace.v2`, `virtio-rng`, `virtio-net`).
#      - Verifies dual-artifact `HLOSSIG2` check (`\HALOS\KERNEL.ELF` + `\HALOS\KERNEL.SIG`
#        and `\HALOS\BUNDLE.IMG`), monotonic NVRAM `HalosRollbackSvn` ratchet (`0 -> 2`),
#        `ExitBootServices` -> Ring-0 `uefi_rust_entry`, 4-core SMP, ACPI ECAM + Intel VT-d,
#        independent Ring-0 `BootModuleRegistry` `HLOSSIG2` re-verification (`svn=2`, `qual=false`),
#        clean idle in `sti; hlt`, and offline `halos-trace-replay --expect-profile production`.
#   2. Negative Proof 1 — Tampered `\HALOS\BUNDLE.IMG` (1-byte flip):
#      - Rejected fail-closed by `halos-uefi-loader.efi` prior to `ExitBootServices` & Ring-0 entry.
#   3. Negative Proof 2 — Tampered `\HALOS\KERNEL.ELF` (1-byte flip):
#      - Rejected fail-closed by `halos-uefi-loader.efi` prior to `ExitBootServices` & Ring-0 entry.
#   4. Negative Proof 3 — Stateful NVRAM Anti-Rollback Downgrade (`SVN = 1 < stored SVN = 2`):
#      - Reuses the EXACT persisted `OVMF_VARS.4m.fd` from Proof 1 against a validly signed
#        `rollback_svn = 1` kernel + bundle pair from the SAME trusted keypair (which would
#        pass the compile-time `HALOS_MIN_ROLLBACK_SVN=1` floor on fresh NVRAM) and proves
#        `halos-uefi-loader.efi` reads `HalosRollbackSvn=2` from NVRAM and rejects the downgrade!
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

if [ -n "${HALOS_OVMF_CODE:-}" ]; then
  OVMF_CODE="$HALOS_OVMF_CODE"
elif [ -f /usr/share/edk2/x64/OVMF_CODE.4m.fd ]; then
  OVMF_CODE="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
elif [ -f /usr/share/OVMF/OVMF_CODE_4M.fd ]; then
  OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"
else
  OVMF_CODE="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
fi

if [ -n "${HALOS_OVMF_VARS:-}" ]; then
  OVMF_VARS_SRC="$HALOS_OVMF_VARS"
elif [ -f /usr/share/edk2/x64/OVMF_VARS.4m.fd ]; then
  OVMF_VARS_SRC="/usr/share/edk2/x64/OVMF_VARS.4m.fd"
elif [ -f /usr/share/OVMF/OVMF_VARS_4M.fd ]; then
  OVMF_VARS_SRC="/usr/share/OVMF/OVMF_VARS_4M.fd"
else
  OVMF_VARS_SRC="/usr/share/edk2/x64/OVMF_VARS.4m.fd"
fi

if [ ! -f "$OVMF_CODE" ] || [ ! -f "$OVMF_VARS_SRC" ]; then
  echo "FAIL: missing OVMF firmware images ($OVMF_CODE / $OVMF_VARS_SRC)" >&2
  exit 1
fi

HOST_TRIPLE="${HALOS_HOST_TRIPLE:-$(rustc -vV | awk '/host:/ {print $2}')}"
SMP_CPUS="${HALOS_QEMU_SMP:-4}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
UEFI_SIGN_SEED="${HALOS_UEFI_SIGN_SEED:-b2c3d4e5f60718293a4b5c6d7e8f90a1123456789abcdef0fedcba9876543210}"

ACCEL="tcg"
CPU="max"
MACHINE_OPTS="q35,accel=tcg"
if [ "${HALOS_QEMU_ACCEL:-}" = "tcg" ] || [ "${HALOS_NO_KVM:-0}" = "1" ]; then
  ACCEL="tcg"
  CPU="max"
  MACHINE_OPTS="q35,accel=tcg"
elif [ "${HALOS_QEMU_ACCEL:-}" = "kvm" ] || { [ -r /dev/kvm ] && [ -w /dev/kvm ]; }; then
  ACCEL="kvm"
  CPU="host"
  MACHINE_OPTS="q35,accel=kvm,kernel-irqchip=split"
fi

TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT

echo "=== [UEFI 1/5] Building Signed Production Stack (SVN=2 & SVN=1, Compile Min SVN=1) ==="
for tool in halos-sign halos-trace-replay; do
  cargo build \
    --locked \
    --manifest-path "$REPO_ROOT/tools/${tool}/Cargo.toml" \
    --target "$HOST_TRIPLE" \
    --release >/dev/null
done
HALOS_SIGN_BIN="$REPO_ROOT/tools/halos-sign/target/${HOST_TRIPLE}/release/halos-sign"
REPLAY_BIN="$REPO_ROOT/tools/halos-trace-replay/target/${HOST_TRIPLE}/release/halos-trace-replay"

SEC_FILE="${TMP_WORK}/uefi.sec"
PUB_FILE="${TMP_WORK}/uefi.pub"
"$HALOS_SIGN_BIN" keygen \
  --seed-hex "$UEFI_SIGN_SEED" \
  --out-sec "$SEC_FILE" \
  --out-pub "$PUB_FILE" >/dev/null
PUB_HEX="$(tr -d '[:space:]' < "$PUB_FILE")"

# Reuse production unsigned bundle if already built by Gate 7, else build cleanly into TMP_WORK.
WORK_BUNDLE_DIR="${TMP_WORK}/bundle-work"
BUNDLE_SVN2="${TMP_WORK}/bundle-svn2.signed.img"
BUNDLE_SVN1="${TMP_WORK}/bundle-svn1.signed.img"
UEFI_EFI="${TMP_WORK}/halos-uefi-loader.efi"

PROD_UNSIGNED_CACHED="$REPO_ROOT/target/system-bundle-production/halos-system-bundle-production.unsigned.img"
PROD_UNIT_CACHED="$REPO_ROOT/target/system-bundle-production/trace_syscall_latency.unit"
if [ -f "$PROD_UNSIGNED_CACHED" ] && [ -f "$PROD_UNIT_CACHED" ]; then
  UNSIGNED_BUNDLE="$PROD_UNSIGNED_CACHED"
  TRACE_UNIT="$PROD_UNIT_CACHED"
else
  HALOS_UEFI_MIN_ROLLBACK_SVN=1 \
  "$REPO_ROOT/scripts/build_system_bundle.sh" \
    --profile production \
    --release \
    --sign-seed "$UEFI_SIGN_SEED" \
    --svn 2 \
    --build-epoch "$SOURCE_DATE_EPOCH" \
    --work-dir "$WORK_BUNDLE_DIR" \
    --out-pub "$PUB_FILE" \
    --out "$BUNDLE_SVN2" >/dev/null
  UNSIGNED_BUNDLE="${WORK_BUNDLE_DIR}/halos-system-bundle-production.unsigned.img"
  TRACE_UNIT="${WORK_BUNDLE_DIR}/trace_syscall_latency.unit"
fi

"$HALOS_SIGN_BIN" sign-bundle \
  --key "$SEC_FILE" \
  --svn 2 \
  --req-iommu \
  --build-epoch "$SOURCE_DATE_EPOCH" \
  --in "$UNSIGNED_BUNDLE" \
  --out "$BUNDLE_SVN2" >/dev/null

"$HALOS_SIGN_BIN" sign-bundle \
  --key "$SEC_FILE" \
  --svn 1 \
  --req-iommu \
  --build-epoch "$SOURCE_DATE_EPOCH" \
  --in "$UNSIGNED_BUNDLE" \
  --out "$BUNDLE_SVN1" >/dev/null

# Build `halos-uefi-loader.efi` with `HALOS_MIN_ROLLBACK_SVN=1` so the SVN=2 -> SVN=1
# rejection in Proof 4 is proven strictly by persisted NVRAM `HalosRollbackSvn=2`!
UEFI_TARGET_DIR="${TMP_WORK}/uefi-target"
RUSTFLAGS="-C link-arg=/BREPRO -C link-arg=/DEBUG:NONE -C debuginfo=0 -C strip=debuginfo -C codegen-units=1" \
HALOS_BOOT_PUBKEY_HEX="$PUB_HEX" \
HALOS_MIN_ROLLBACK_SVN=1 \
  cargo build \
    --locked \
    --manifest-path "$REPO_ROOT/boot/halos-uefi-loader/Cargo.toml" \
    --release \
    --features require-signed-boot \
    --target x86_64-unknown-uefi \
    --target-dir "$UEFI_TARGET_DIR" >/dev/null
cp "${UEFI_TARGET_DIR}/x86_64-unknown-uefi/release/halos-uefi-loader.efi" "$UEFI_EFI"

# Build Ring-0 kernel ELF with `require-signed-boot`, `HALOS_MIN_ROLLBACK_SVN=1`
KERNEL_TARGET_DIR="${TMP_WORK}/kernel-target"
HALOS_BOOT_PUBKEY_HEX="$PUB_HEX" \
HALOS_MIN_ROLLBACK_SVN=1 \
RUSTFLAGS="-Znext-solver=globally -C link-arg=--build-id=none -C debuginfo=0 -C strip=debuginfo -C codegen-units=1" \
  cargo build \
    --target x86_64-halos.json \
    --target-dir "$KERNEL_TARGET_DIR" \
    --release \
    --features require-signed-boot \
    -Z build-std=core,compiler_builtins \
    -Z build-std-features=compiler-builtins-mem \
    --bin halos >/dev/null
KERNEL_ELF="${KERNEL_TARGET_DIR}/x86_64-halos/release/halos"

KERNEL_SIG_SVN2="${TMP_WORK}/kernel-svn2.sig"
KERNEL_SIG_SVN1="${TMP_WORK}/kernel-svn1.sig"
"$HALOS_SIGN_BIN" sign-kernel \
  --key "$SEC_FILE" \
  --svn 2 \
  --req-iommu \
  --build-epoch "$SOURCE_DATE_EPOCH" \
  --in "$KERNEL_ELF" \
  --out "$KERNEL_SIG_SVN2" >/dev/null
"$HALOS_SIGN_BIN" sign-kernel \
  --key "$SEC_FILE" \
  --svn 1 \
  --req-iommu \
  --build-epoch "$SOURCE_DATE_EPOCH" \
  --in "$KERNEL_ELF" \
  --out "$KERNEL_SIG_SVN1" >/dev/null

# Deterministic pure-Python MBR + FAT32 EFI System Partition image generator (zero root/mtools)
build_esp_image() {
  local out_img="$1"
  local efi_bin="$2"
  local kern_bin="$3"
  local kern_sig="$4"
  local bundle_bin="$5"
  python3 -B - "$out_img" "$efi_bin" "$kern_bin" "$kern_sig" "$bundle_bin" <<'PY'
import pathlib, struct, sys

out_path = pathlib.Path(sys.argv[1])
efi_data = pathlib.Path(sys.argv[2]).read_bytes()
kern_data = pathlib.Path(sys.argv[3]).read_bytes()
ksig_data = pathlib.Path(sys.argv[4]).read_bytes()
bndl_data = pathlib.Path(sys.argv[5]).read_bytes()

SECTOR = 512
PART_START = 2048  # 1 MiB MBR alignment
RESERVED_SECTORS = 32
NUM_FATS = 2
SEC_PER_CLUS = 1  # 512 B clusters so >= 65525 clusters -> strictly valid FAT32!
PART_SECTORS = 81920  # 40 MiB partition (~80,000 clusters)
FAT_SECTORS = ((PART_SECTORS - RESERVED_SECTORS) * 4 + SECTOR - 1) // SECTOR
# Recompute exact FAT size for cluster count:
DATA_SECTORS = PART_SECTORS - RESERVED_SECTORS - NUM_FATS * FAT_SECTORS
CLUSTER_COUNT = DATA_SECTORS // SEC_PER_CLUS
assert CLUSTER_COUNT >= 65525, f"FAT32 requires >= 65525 clusters, got {CLUSTER_COUNT}"

TOTAL_SECTORS = PART_START + PART_SECTORS
img = bytearray(TOTAL_SECTORS * SECTOR)

# 1. Protective/MBR partition table with 1 EFI System Partition (type 0xEF)
mbr_entry = struct.pack(
    "<BBBBBBBBII",
    0x80, 0xFE, 0xFF, 0xFF, 0xEF, 0xFE, 0xFF, 0xFF, PART_START, PART_SECTORS
)
img[446:462] = mbr_entry
img[510:512] = b"\x55\xAA"

# 2. FAT32 Boot Sector (VBR) at PART_START
vbr_off = PART_START * SECTOR
vbr = bytearray(SECTOR)
vbr[0:3] = b"\xEB\x58\x90"
vbr[3:11] = b"HALOSFAT"
struct.pack_into("<H", vbr, 11, SECTOR)
vbr[13] = SEC_PER_CLUS
struct.pack_into("<H", vbr, 14, RESERVED_SECTORS)
vbr[16] = NUM_FATS
struct.pack_into("<H", vbr, 17, 0)
struct.pack_into("<H", vbr, 19, 0)
vbr[21] = 0xF8
struct.pack_into("<H", vbr, 22, 0)
struct.pack_into("<H", vbr, 24, 63)
struct.pack_into("<H", vbr, 26, 255)
struct.pack_into("<I", vbr, 28, PART_START)
struct.pack_into("<I", vbr, 32, PART_SECTORS)
struct.pack_into("<I", vbr, 36, FAT_SECTORS)
struct.pack_into("<H", vbr, 40, 0)
struct.pack_into("<H", vbr, 42, 0)
struct.pack_into("<I", vbr, 44, 2)  # Root cluster = 2
struct.pack_into("<H", vbr, 48, 1)  # FSInfo sector = 1
struct.pack_into("<H", vbr, 50, 6)  # Backup boot sector = 6
vbr[64] = 0x80
vbr[66] = 0x29
struct.pack_into("<I", vbr, 67, 0x48414C06)
vbr[71:82] = b"HALOS_ESP  "
vbr[82:90] = b"FAT32   "
vbr[510:512] = b"\x55\xAA"
img[vbr_off : vbr_off + SECTOR] = vbr
img[vbr_off + 6 * SECTOR : vbr_off + 7 * SECTOR] = vbr

# 3. FSInfo sector at PART_START + 1 (and backup at +7)
fsi = bytearray(SECTOR)
struct.pack_into("<I", fsi, 0, 0x41615252)
struct.pack_into("<I", fsi, 484, 0x61417272)
struct.pack_into("<I", fsi, 488, 0xFFFFFFFF)
struct.pack_into("<I", fsi, 492, 0xFFFFFFFF)
fsi[510:512] = b"\x55\xAA"
img[vbr_off + SECTOR : vbr_off + 2 * SECTOR] = fsi
img[vbr_off + 7 * SECTOR : vbr_off + 8 * SECTOR] = fsi

# 4. In-memory FAT + cluster allocator
fat = [0] * (CLUSTER_COUNT + 2)
fat[0] = 0x0FFFFFF8
fat[1] = 0x0FFFFFFF
next_cluster = 2

def cluster_off(clus: int) -> int:
    data_lba = PART_START + RESERVED_SECTORS + NUM_FATS * FAT_SECTORS
    return (data_lba + (clus - 2) * SEC_PER_CLUS) * SECTOR

def alloc_chain(data: bytes) -> int:
    global next_cluster
    n = max(1, (len(data) + SECTOR * SEC_PER_CLUS - 1) // (SECTOR * SEC_PER_CLUS))
    first = next_cluster
    assert first + n <= CLUSTER_COUNT + 2, "ESP image out of clusters"
    for i in range(n):
        c = first + i
        fat[c] = 0x0FFFFFFF if i == n - 1 else (c + 1)
        chunk = data[i * SECTOR * SEC_PER_CLUS : (i + 1) * SECTOR * SEC_PER_CLUS]
        off = cluster_off(c)
        img[off : off + len(chunk)] = chunk
    next_cluster += n
    return first

def make_dirent(name83: bytes, attr: int, first_clus: int, size: int) -> bytes:
    assert len(name83) == 11
    return struct.pack(
        "<11sBBBHHHHHHHL",
        name83,
        attr,
        0,
        0,
        0,
        0x5821,
        0x5821,
        (first_clus >> 16) & 0xFFFF,
        0,
        0x5821,
        first_clus & 0xFFFF,
        size,
    )

def make_dir_cluster(self_clus: int, parent_clus: int, entries: list[bytes]) -> bytes:
    buf = bytearray(SECTOR * SEC_PER_CLUS)
    all_ents = [
        make_dirent(b".          ", 0x10, self_clus, 0),
        make_dirent(b"..         ", 0x10, parent_clus, 0),
    ] + entries
    for idx, ent in enumerate(all_ents):
        buf[idx * 32 : (idx + 1) * 32] = ent
    return bytes(buf)

# Reserve fixed directory clusters: 2=root, 3=EFI, 4=EFI/BOOT, 5=HALOS
for c in (2, 3, 4, 5):
    fat[c] = 0x0FFFFFFF
next_cluster = 6

bootx64_clus = alloc_chain(efi_data)
kern_clus = alloc_chain(kern_data)
ksig_clus = alloc_chain(ksig_data)
bndl_clus = alloc_chain(bndl_data)

# Root directory (cluster 2)
root_buf = bytearray(SECTOR * SEC_PER_CLUS)
root_ents = [
    make_dirent(b"HALOS_ESP  ", 0x08, 0, 0),
    make_dirent(b"EFI        ", 0x10, 3, 0),
    make_dirent(b"HALOS      ", 0x10, 5, 0),
]
for idx, ent in enumerate(root_ents):
    root_buf[idx * 32 : (idx + 1) * 32] = ent
img[cluster_off(2) : cluster_off(2) + len(root_buf)] = root_buf

# /EFI (cluster 3)
efi_dir = make_dir_cluster(3, 0, [make_dirent(b"BOOT       ", 0x10, 4, 0)])
img[cluster_off(3) : cluster_off(3) + len(efi_dir)] = efi_dir

# /EFI/BOOT (cluster 4)
boot_dir = make_dir_cluster(4, 3, [make_dirent(b"BOOTX64 EFI", 0x20, bootx64_clus, len(efi_data))])
img[cluster_off(4) : cluster_off(4) + len(boot_dir)] = boot_dir

# /HALOS (cluster 5)
halos_dir = make_dir_cluster(
    5,
    0,
    [
        make_dirent(b"KERNEL  ELF", 0x20, kern_clus, len(kern_data)),
        make_dirent(b"KERNEL  SIG", 0x20, ksig_clus, len(ksig_data)),
        make_dirent(b"BUNDLE  IMG", 0x20, bndl_clus, len(bndl_data)),
    ],
)
img[cluster_off(5) : cluster_off(5) + len(halos_dir)] = halos_dir

# Write FAT1 and FAT2
fat_bytes = bytearray(FAT_SECTORS * SECTOR)
for i, val in enumerate(fat):
    struct.pack_into("<I", fat_bytes, i * 4, val)
for copy in range(NUM_FATS):
    fat_off = (PART_START + RESERVED_SECTORS + copy * FAT_SECTORS) * SECTOR
    img[fat_off : fat_off + len(fat_bytes)] = fat_bytes

out_path.write_bytes(img)
PY
}

run_ovmf_qemu() {
  local esp_img="$1"
  local vars_fd="$2"
  local vfs_disk="$3"
  local htrace_out="$4"
  local log_out="$5"
  local timeout_s="$6"

  timeout "${timeout_s}" qemu-system-x86_64 \
    -machine "${MACHINE_OPTS}" \
    -device "intel-iommu,intremap=on,caching-mode=on" \
    -cpu "${CPU}" \
    -smp "${SMP_CPUS}" \
    -m 512M \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
    -drive "if=pflash,format=raw,file=${vars_fd}" \
    -drive "file=${esp_img},if=none,id=esp0,format=raw" \
    -device "ide-hd,drive=esp0,bootindex=1" \
    -drive "file=${vfs_disk},if=none,id=d0,format=raw" \
    -device "virtio-blk-pci,drive=d0,disable-legacy=on,iommu_platform=on" \
    -chardev "file,id=htrace_ch,path=${htrace_out}" \
    -device "virtio-serial-pci,id=vser0,max_ports=4,vectors=8,disable-legacy=on,iommu_platform=on" \
    -device "virtserialport,bus=vser0.0,nr=1,name=halos.htrace.v2,chardev=htrace_ch" \
    -device "virtio-rng-pci,disable-legacy=on,iommu_platform=on" \
    -netdev "user,id=n0" \
    -device "virtio-net-pci,netdev=n0,disable-legacy=on,iommu_platform=on,romfile=" \
    -serial stdio \
    -monitor none \
    -display none \
    -no-reboot < /dev/null >"$log_out" 2>&1
}

echo ""
echo "=== [UEFI 2/5] Positive ${SMP_CPUS}-Core SMP Q35 + Intel VT-d OVMF Signed Boot (SVN=2, NVRAM Ratchet 0 -> 2) ==="
ESP_POS="${TMP_WORK}/esp-pos.img"
VARS_PERSIST="${TMP_WORK}/OVMF_VARS_persist.4m.fd"
VFS_DISK="${TMP_WORK}/uefi-vfs.img"
HTRACE_POS="${TMP_WORK}/uefi-pos.htrace02"
LOG_POS="${TMP_WORK}/uefi-pos.log"

cp "$OVMF_VARS_SRC" "$VARS_PERSIST"
truncate -s 16M "$VFS_DISK"
build_esp_image "$ESP_POS" "$UEFI_EFI" "$KERNEL_ELF" "$KERNEL_SIG_SVN2" "$BUNDLE_SVN2"

set +e
run_ovmf_qemu "$ESP_POS" "$VARS_PERSIST" "$VFS_DISK" "$HTRACE_POS" "$LOG_POS" 8
POS_RC=$?
set -e
cat "$LOG_POS"

if [ "$POS_RC" -ne 124 ]; then
  echo "FAIL (UEFI Positive): expected rc=124 (permanent production idle in sti; hlt), got rc=${POS_RC}" >&2
  exit 1
fi

python3 -B - "$LOG_POS" "$SMP_CPUS" <<'PY'
import pathlib, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
smp = int(sys.argv[2])
required = [
    "[HALOS-UEFI] Verified HLOSSIG2 (kernel_signed=true, bundle_signed=true, svn=2,",
    "[HALOS-UEFI] NVRAM HalosRollbackSvn ratcheted 0 -> 2",
    "HALOS x86_64 booting via 64-bit UEFI handoff ABI...",
    "BootInfo OK (uefi_v=1,",
    f"SMP OK (online={smp}/{smp} CPUs)",
    "ecam=true, iommu=IntelVtd,",
    "HLOSSIG2 Ed25519 pubkey=",
    "svn=2,",
    "qual=false)",
]
for needle in required:
    if needle not in text:
        sys.exit(f"FAIL (UEFI Positive): missing required boot milestone {needle!r}")
for banned in ("[HALOS-UEFI] REJECT:", "[R3-TRACE]", "Ring-3 hardware fault isolated:", "PANIC", "[SHUTDOWN]"):
    if banned in text:
        sys.exit(f"FAIL (UEFI Positive): forbidden diagnostic {banned!r} found in log")
print(f"  [OK] UEFI Positive: 4-core VT-d Q35 OVMF boot, NVRAM 0->2 ratchet, independent Ring-0 HLOSSIG2 (svn=2, qual=false), 0 faults.")
PY

"$REPLAY_BIN" \
  --stream "$HTRACE_POS" \
  --manifest "$BUNDLE_SVN2" \
  --unit "$TRACE_UNIT" \
  --expect-profile production \
  --format text

expect_uefi_rejected() {
  local label="$1"
  local esp_img="$2"
  local vars_fd="$3"
  local expected_regex="$4"
  local neg_log="${TMP_WORK}/${label}.log"
  local neg_disk="${TMP_WORK}/${label}-disk.img"
  local neg_htrace="${TMP_WORK}/${label}.htrace02"
  truncate -s 16M "$neg_disk"

  set +e
  run_ovmf_qemu "$esp_img" "$vars_fd" "$neg_disk" "$neg_htrace" "$neg_log" 20
  local rc=$?
  set -e

  python3 -B - "$neg_log" "$label" "$expected_regex" "$rc" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
label, pat, rc = sys.argv[2], sys.argv[3], int(sys.argv[4])
if "HALOS x86_64 booting via 64-bit UEFI handoff ABI..." in text:
    print(f"FAIL ({label}): Ring-0 kernel unexpectedly executed after supposed rejection!", file=sys.stderr)
    print(text, file=sys.stderr)
    sys.exit(1)
if not re.search(pat, text):
    print(f"FAIL ({label}): missing expected rejection pattern /{pat}/ (rc={rc}):", file=sys.stderr)
    print(text, file=sys.stderr)
    sys.exit(1)
print(f"  [OK] UEFI Negative ({label}): rejected fail-closed pre-ExitBootServices (rc={rc}, matched /{pat}/, 0 Ring-0 entry).")
PY
}

echo ""
echo "=== [UEFI 3/5] Negative Proof 1 — Tampered BUNDLE.IMG Rejected Before ExitBootServices ==="
TAMPERED_BUNDLE="${TMP_WORK}/bundle-tampered.img"
cp "$BUNDLE_SVN2" "$TAMPERED_BUNDLE"
python3 -B - "$TAMPERED_BUNDLE" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[128] ^= 0x01
p.write_bytes(b)
PY
ESP_BAD_BUNDLE="${TMP_WORK}/esp-bad-bundle.img"
VARS_NEG1="${TMP_WORK}/OVMF_VARS_neg1.4m.fd"
cp "$OVMF_VARS_SRC" "$VARS_NEG1"
build_esp_image "$ESP_BAD_BUNDLE" "$UEFI_EFI" "$KERNEL_ELF" "$KERNEL_SIG_SVN2" "$TAMPERED_BUNDLE"
expect_uefi_rejected \
  "tampered-bundle" \
  "$ESP_BAD_BUNDLE" \
  "$VARS_NEG1" \
  "\[HALOS-UEFI\] REJECT: (BundleDigestMismatch|BundleInvalidSignature|BundleSignatureFailed)"

echo ""
echo "=== [UEFI 4/5] Negative Proof 2 — Tampered KERNEL.ELF Rejected Before ExitBootServices ==="
TAMPERED_KERNEL="${TMP_WORK}/kernel-tampered.elf"
cp "$KERNEL_ELF" "$TAMPERED_KERNEL"
python3 -B - "$TAMPERED_KERNEL" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[256] ^= 0x01
p.write_bytes(b)
PY
ESP_BAD_KERNEL="${TMP_WORK}/esp-bad-kernel.img"
VARS_NEG2="${TMP_WORK}/OVMF_VARS_neg2.4m.fd"
cp "$OVMF_VARS_SRC" "$VARS_NEG2"
build_esp_image "$ESP_BAD_KERNEL" "$UEFI_EFI" "$TAMPERED_KERNEL" "$KERNEL_SIG_SVN2" "$BUNDLE_SVN2"
expect_uefi_rejected \
  "tampered-kernel" \
  "$ESP_BAD_KERNEL" \
  "$VARS_NEG2" \
  "\[HALOS-UEFI\] REJECT: (KernelInvalidSignature|KernelSignatureFailed)"

echo ""
echo "=== [UEFI 5/5] Negative Proof 3 — Stateful NVRAM Anti-Rollback Downgrade (SVN=1 < Persisted SVN=2) ==="
ESP_DOWNGRADE="${TMP_WORK}/esp-downgrade-svn1.img"
build_esp_image "$ESP_DOWNGRADE" "$UEFI_EFI" "$KERNEL_ELF" "$KERNEL_SIG_SVN1" "$BUNDLE_SVN1"
# Reuse VARS_PERSIST directly from Proof 1 (`HalosRollbackSvn=2` written into OVMF_VARS pflash)!
expect_uefi_rejected \
  "nvram-rollback-svn1-vs-svn2" \
  "$ESP_DOWNGRADE" \
  "$VARS_PERSIST" \
  "NVRAM HalosRollbackSvn=2[\s\S]*\[HALOS-UEFI\] REJECT: (KernelRollbackSvnTooLow|BundleRollbackSvnTooLow)"

echo ""
echo "LIVE OVMF UEFI SIGNED BOOT (4-CORE VT-D + HTRACE02 REPLAY) & ALL 3 NEGATIVE SUPPLY-CHAIN PROOFS PASSED."
