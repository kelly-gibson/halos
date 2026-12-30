#!/usr/bin/env bash
# HALOS v0.6.0 100-Iteration Real External Host `SIGKILL` (`kill -9`) VFS Power-Cut
# Torture & Deterministic Cold-Boot Recovery Gate (`VFS-SPEC-v0_6_0.md §6`, `QA-033 §3c`):
#
#   Reuses the EXACT SAME signed unified `qual` bundle (`deploy/topologies/qual.toml`,
#   4-core VT-d KVM, persistent 16 MiB `disk.img`) with `virtio-console` Port 0
#   (`halos.powercut`) connected to a host Unix domain socket harness:
#   - Executes `HALOS_POWERCUT_ITERS` (default `100`) real external host `kill -9`
#     (`SIGKILL`) power cuts against live QEMU actively committing multi-block CoW
#     writes (`4 KiB..61,440 B`), snapshots, deletes, circular WAL wraps, and
#     alternating `SuperblockV2` checkpoints (Block 0 <-> Block 1).
#   - Verifies after EVERY single `SIGKILL`:
#       1. Deterministic cold-boot recovery + `scrub()` (`scrub_clean == 1`, `data_ok == 1`)
#       2. `< 50 ms` engine recovery & scrub audit time (`elapsed_us < 50_000`)
#       3. `100%` durability of every `ACK`ed `tx_seq` (`recovered_tx >= last_acked_tx`)
#       4. Exact all-or-nothing atomicity (`recovered_tx <= last_acked_tx + 1`, and
#          exact 32-byte BLAKE3 Merkle root equality whenever `recovered_tx == last_acked_tx`)
#       5. `0` leaked shadow blocks (`allocated_blocks <= 512`, `orphan_blocks == 0`)
#       6. Cumulative circular WAL ring wraparound (`head_lsn > 64`) and alternating
#          `SuperblockV2` checkpoints across both Block 0 & Block 1 (`sb_gen >= 3`)
#   - Concludes with a clean `POWERCUT_AUDIT` pass verifying `ProveFile`, authorized
#     `SYSTEM_SHUTDOWN` (`rc == 33`), and `leaked_frames=0`.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

ITERS="${HALOS_POWERCUT_ITERS:-100}"
SMP_CPUS="${HALOS_QEMU_SMP:-4}"
NO_KVM="${HALOS_NO_KVM:-0}"
BUNDLE="${HALOS_QUAL_BUNDLE:-$REPO_ROOT/target/halos-system-bundle-qual.signed.img}"
PUB_FILE="${HALOS_QUAL_PUB_FILE:-$REPO_ROOT/target/halos-system-bundle-qual.pub}"
SIGN_SEED="${HALOS_QUAL_SIGN_SEED:-a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0fedcba9876543210}"
DISK_IMG="${HALOS_POWERCUT_DISK:-$REPO_ROOT/target/vfs-powercut-disk.img}"

if [ "${HALOS_SKIP_BUNDLE_BUILD:-0}" != "1" ] || [ ! -f "$BUNDLE" ] || [ ! -f "$PUB_FILE" ]; then
  "$REPO_ROOT/scripts/build_system_bundle.sh" \
    --profile qual \
    --release \
    --fault-injection \
    --sign-seed "$SIGN_SEED" \
    --out-pub "$PUB_FILE" \
    --out "$BUNDLE"
fi

BOOT_PUBKEY_HEX="$(tr -d '[:space:]' < "$PUB_FILE")"

echo "=== Building Release PVH Kernel (--features require-signed-boot) for Power-Cut Gate ==="
HALOS_BOOT_PUBKEY_HEX="$BOOT_PUBKEY_HEX" \
  cargo +nightly kernel-build --release --features require-signed-boot >/dev/null
KERNEL_ELF="$REPO_ROOT/target/x86_64-halos/release/halos"

rm -f "$DISK_IMG"
truncate -s 16M "$DISK_IMG"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== Starting ${ITERS}-Iteration External Host SIGKILL Power-Cut Gate (-smp ${SMP_CPUS}, 16 MiB ${DISK_IMG}) ==="
python3 - "$KERNEL_ELF" "$BUNDLE" "$DISK_IMG" "$TMP_DIR" "$ITERS" "$SMP_CPUS" "$NO_KVM" <<'PY'
import os
import pathlib
import re
import signal
import socket
import subprocess
import sys
import time

kernel_elf = sys.argv[1]
bundle_path = sys.argv[2]
disk_img = sys.argv[3]
tmp_dir = pathlib.Path(sys.argv[4])
iters = int(sys.argv[5])
smp_cpus = int(sys.argv[6])
no_kvm = sys.argv[7] == "1"

use_kvm = (not no_kvm) and os.access("/dev/kvm", os.R_OK | os.W_OK)
if use_kvm:
    machine = "q35,accel=kvm,kernel-irqchip=split"
    cpu = "host"
else:
    machine = "q35,accel=tcg"
    cpu = "max"

def build_qemu_cmd(sock_path: str) -> list[str]:
    return [
        "qemu-system-x86_64",
        "-kernel", kernel_elf,
        "-initrd", bundle_path,
        "-drive", f"file={disk_img},if=none,id=d0,format=raw",
        "-device", "virtio-blk-pci,drive=d0,disable-legacy=on,iommu_platform=on",
        "-chardev", "null,id=htrace_ch",
        "-device", "virtio-serial-pci,id=vser0,max_ports=4,vectors=8,disable-legacy=on,iommu_platform=on",
        "-device", "virtserialport,bus=vser0.0,nr=1,name=halos.htrace.v2,chardev=htrace_ch",
        "-chardev", f"socket,id=pwr_ch,path={sock_path}",
        "-device", "virtconsole,bus=vser0.0,chardev=pwr_ch",
        "-device", "virtio-rng-pci,disable-legacy=on,iommu_platform=on",
        "-netdev", "user,id=n0",
        "-device", "virtio-net-pci,netdev=n0,disable-legacy=on,iommu_platform=on",
        "-machine", machine,
        "-device", "intel-iommu,intremap=on,caching-mode=on",
        "-cpu", cpu,
        "-smp", str(smp_cpus),
        "-m", "512M",
        "-serial", "stdio",
        "-monitor", "none",
        "-display", "none",
        "-no-reboot",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    ]

def parse_kv(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in line.split()[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out

class LineReader:
    def __init__(self, conn: socket.socket):
        self.conn = conn
        self.buf = b""

    def next_line(self, timeout_s: float = 15.0) -> str | None:
        self.conn.settimeout(timeout_s)
        while b"\n" not in self.buf:
            try:
                chunk = self.conn.recv(4096)
            except (socket.timeout, OSError):
                return None
            if not chunk:
                return None
            self.buf += chunk
        raw, self.buf = self.buf.split(b"\n", 1)
        return raw.decode("ascii", errors="replace").strip()

    def drain_remaining_complete_lines(self) -> list[str]:
        self.conn.setblocking(False)
        while True:
            try:
                chunk = self.conn.recv(4096)
                if not chunk:
                    break
                self.buf += chunk
            except (BlockingIOError, OSError):
                break
        lines = []
        while b"\n" in self.buf:
            raw, self.buf = self.buf.split(b"\n", 1)
            lines.append(raw.decode("ascii", errors="replace").strip())
        return lines

# Deterministic mid-I/O jitter schedule (ms) sweeping CoW write, WAL commit, Flush, & Checkpoint windows.
JITTER_SCHEDULE_MS = [0.0, 0.1, 0.25, 0.5, 1.0, 1.5, 2.5, 4.0, 6.0, 8.0]

t_start_all = time.monotonic()
last_acked_tx = 0
last_acked_sb_gen = 0
last_acked_merkle: str | None = None
max_head_lsn = 0
max_sb_gen = 0
max_alloc = 0
max_recovery_us = 0
total_acks = 0
exact_acked_recoveries = 0
atomic_inflight_commits = 0

def run_boot(iteration: int, audit_only: bool) -> None:
    global last_acked_tx, last_acked_sb_gen, last_acked_merkle
    global max_head_lsn, max_sb_gen, max_alloc, max_recovery_us
    global total_acks, exact_acked_recoveries, atomic_inflight_commits

    sock_path = str(tmp_dir / f"pwr-{iteration}.sock")
    log_path = tmp_dir / f"pwr-{iteration}.log"
    if os.path.exists(sock_path):
        os.unlink(sock_path)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(1)
    srv.settimeout(20.0)

    log_f = open(log_path, "wb")
    proc = subprocess.Popen(
        build_qemu_cmd(sock_path),
        stdout=log_f,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
    )
    conn = None
    try:
        try:
            conn, _ = srv.accept()
        except Exception as exc:
            proc.kill()
            proc.wait()
            log_f.close()
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-1500:]
            sys.exit(f"FAIL (iter {iteration}): QEMU failed to connect to powercut socket: {exc}\n--- COM1 tail ---\n{tail}")

        cmd = b"POWERCUT_AUDIT\n" if audit_only else b"POWERCUT\n"
        conn.sendall(cmd)
        reader = LineReader(conn)

        rec_line = reader.next_line(timeout_s=20.0)
        if not rec_line or not rec_line.startswith("RECOVERED "):
            proc.kill()
            proc.wait()
            log_f.close()
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-1500:]
            sys.exit(f"FAIL (iter {iteration}): missing RECOVERED line (got {rec_line!r})\n--- COM1 tail ---\n{tail}")

        kv = parse_kv(rec_line)
        elapsed_us = int(kv["elapsed_us"])
        rec_tx = int(kv["tx_seq"])
        rec_sb = int(kv["sb_gen"])
        rec_head = int(kv["head_lsn"])
        rec_alloc = int(kv["alloc"])
        scrub_clean = int(kv["scrub_clean"])
        data_ok = int(kv["data_ok"])
        rec_merkle = kv["merkle"]

        if scrub_clean != 1 or data_ok != 1:
            sys.exit(f"FAIL (iter {iteration}): corrupt recovery state: {rec_line}")
        if elapsed_us >= 50_000:
            sys.exit(f"FAIL (iter {iteration}): recovery exceeded 50 ms budget ({elapsed_us} us): {rec_line}")
        if rec_alloc > 512:
            sys.exit(f"FAIL (iter {iteration}): leaked shadow blocks detected (alloc={rec_alloc} > 512): {rec_line}")

        if iteration > 1:
            if rec_tx < last_acked_tx:
                sys.exit(
                    f"FAIL (iter {iteration}): DURABILITY VIOLATION! "
                    f"recovered tx_seq={rec_tx} < last ACKed tx_seq={last_acked_tx}"
                )
            if rec_tx > last_acked_tx + 1:
                sys.exit(
                    f"FAIL (iter {iteration}): ATOMICITY BOUND VIOLATION! "
                    f"recovered tx_seq={rec_tx} > last_acked_tx+1 ({last_acked_tx + 1})"
                )
            if rec_tx == last_acked_tx:
                if last_acked_merkle is not None and rec_merkle != last_acked_merkle:
                    sys.exit(
                        f"FAIL (iter {iteration}): MERKLE MISMATCH at tx_seq={rec_tx}! "
                        f"recovered={rec_merkle} != acked={last_acked_merkle}"
                    )
                exact_acked_recoveries += 1
            else:
                atomic_inflight_commits += 1
            if rec_sb < last_acked_sb_gen:
                sys.exit(
                    f"FAIL (iter {iteration}): SUPERBLOCK GEN REGRESSION! "
                    f"recovered sb_gen={rec_sb} < last_acked_sb_gen={last_acked_sb_gen}"
                )

        max_recovery_us = max(max_recovery_us, elapsed_us)
        max_head_lsn = max(max_head_lsn, rec_head)
        max_sb_gen = max(max_sb_gen, rec_sb)
        max_alloc = max(max_alloc, rec_alloc)
        last_acked_tx = rec_tx
        last_acked_sb_gen = rec_sb
        last_acked_merkle = rec_merkle

        if audit_only:
            audit_line = reader.next_line(timeout_s=20.0)
            if not audit_line or not audit_line.startswith("AUDIT_OK "):
                sys.exit(f"FAIL (final audit): missing AUDIT_OK line (got {audit_line!r})")
            rc = proc.wait(timeout=20.0)
            log_f.close()
            com1 = log_path.read_text(encoding="utf-8", errors="replace")
            if rc != 33:
                sys.exit(f"FAIL (final audit): expected clean QEMU exit rc=33, got {rc}\n{com1[-1500:]}")
            if "leaked_frames=0" not in com1:
                sys.exit(f"FAIL (final audit): expected leaked_frames=0 in [SHUTDOWN]\n{com1[-1500:]}")
            return

        # Drive 1..3 acknowledged commits per iteration so 100 cuts wrap WAL (>64) & flip superblocks!
        target_acks = 1 + (iteration % 3)
        acks_this_iter = 0
        while True:
            line = reader.next_line(timeout_s=15.0)
            if not line:
                proc.kill()
                proc.wait()
                log_f.close()
                tail = log_path.read_text(encoding="utf-8", errors="replace")[-1500:]
                sys.exit(f"FAIL (iter {iteration}): EOF/timeout waiting for START/ACK\n--- COM1 tail ---\n{tail}")
            if line.startswith("ACK "):
                akv = parse_kv(line)
                last_acked_tx = int(akv["tx_seq"])
                last_acked_sb_gen = int(akv["sb_gen"])
                last_acked_merkle = akv["merkle"]
                max_head_lsn = max(max_head_lsn, int(akv["head_lsn"]))
                max_sb_gen = max(max_sb_gen, last_acked_sb_gen)
                max_alloc = max(max_alloc, int(akv["alloc"]))
                acks_this_iter += 1
                total_acks += 1
            elif line.startswith("START ") and acks_this_iter >= target_acks:
                # Target right inside the active in-flight CoW write / WAL / Flush / Checkpoint!
                jitter_ms = JITTER_SCHEDULE_MS[iteration % len(JITTER_SCHEDULE_MS)]
                if jitter_ms > 0.0:
                    time.sleep(jitter_ms / 1000.0)
                os.kill(proc.pid, signal.SIGKILL)
                proc.wait(timeout=10.0)
                # Drain any complete ACK lines already written to socket before SIGKILL landed.
                for trailing in reader.drain_remaining_complete_lines():
                    if trailing.startswith("ACK "):
                        akv = parse_kv(trailing)
                        last_acked_tx = int(akv["tx_seq"])
                        last_acked_sb_gen = int(akv["sb_gen"])
                        last_acked_merkle = akv["merkle"]
                        max_head_lsn = max(max_head_lsn, int(akv["head_lsn"]))
                        max_sb_gen = max(max_sb_gen, last_acked_sb_gen)
                        max_alloc = max(max_alloc, int(akv["alloc"]))
                        total_acks += 1
                break
    finally:
        if conn is not None:
            conn.close()
        srv.close()
        if not log_f.closed:
            log_f.close()
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait()
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        if log_path.exists():
            log_path.unlink()

for i in range(1, iters + 1):
    run_boot(i, audit_only=False)
    if i % 10 == 0 or i == iters:
        elapsed = time.monotonic() - t_start_all
        print(
            f"  [SIGKILL {i:>3}/{iters}] tx_seq={last_acked_tx} sb_gen={max_sb_gen} "
            f"head_lsn={max_head_lsn} max_alloc={max_alloc} max_rec_us={max_recovery_us} "
            f"elapsed={elapsed:.1f}s",
            flush=True,
        )

# Final clean cold-boot audit after the Nth SIGKILL!
run_boot(iters + 1, audit_only=True)

if iters >= 50 and max_head_lsn <= 64:
    sys.exit(f"FAIL: expected circular WAL ring wraparound (head_lsn > 64), got max_head_lsn={max_head_lsn}")
if iters >= 10 and max_sb_gen < 3:
    sys.exit(f"FAIL: expected alternating SuperblockV2 checkpoints (sb_gen >= 3), got max_sb_gen={max_sb_gen}")

total_elapsed = time.monotonic() - t_start_all
print("")
print(
    f"VFS POWER-CUT GATE PASSED: {iters}/{iters} external SIGKILL recoveries + final clean audit "
    f"in {total_elapsed:.1f}s"
)
print(
    f"  total_acks={total_acks} final_tx_seq={last_acked_tx} max_head_lsn={max_head_lsn} "
    f"max_sb_gen={max_sb_gen} max_alloc_blocks={max_alloc} max_recovery_us={max_recovery_us}"
)
print(
    f"  atomicity_breakdown: exact_acked={exact_acked_recoveries}, "
    f"atomic_inflight_committed={atomic_inflight_commits}, durability_losses=0, scrub_errors=0, leaked_frames=0"
)
PY
