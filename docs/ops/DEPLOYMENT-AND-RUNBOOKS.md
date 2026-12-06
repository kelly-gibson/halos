# HALOS v0.5.0 → v1.0.0 Production Deployment & Operations Runbooks

## 1. Frozen ABI & Binary Contract (`v0.5.0` → `v1.0.0`)

All cross-privilege boundaries are fixed-size, little-endian, zero-allocation contracts defined in `crates/halos-abi` and `crates/halos-sign`:

| Surface | Format / Constant | Stability Guarantee |
|---|---|---|
| **Syscall ABI** | `OpSelector` (`0..=4`, privileged `0x100..=0x10B`), `SyscallStatus` (`0..=11`) | Register layout `(RAX, RDI, RSI, RDX, R10, R8, R9) -> (RAX, RDX)` frozen; Ring-3 non-canonical RIP/RSP rejected before `SYSRETQ`. |
| **Capability Tokens** | 128-bit `CapPair` (`(lo, hi)`) with 24-bit BLAKE3 keyed MAC + `Epoch` | Unforgeable outside Ring 0; revocation is O(1) via generation/epoch check. |
| **Stackless Frame** | `FrameHeader` (`state: u32`, `size: u32`, `poll_entry: usize`) | Producer-agnostic across Rust/C/Rune; relocatable across ASLR bases (`CaptureFrame` / `ConstructWithRehydration`). |
| **Boot Archive** | `HALOS_BUNDLE` (`b"HLOSBNDL"`, v1, 56B header + 84B entries) | Domain-separated whole-bundle BLAKE3 (`"HALOS v0.5.0 boot bundle"`) + per-entry BLAKE3. |
| **Release Signature** | `HLOSSIG1` 104-byte trailer (`magic(8) \| pubkey(32) \| sig(64)`) | RFC 8032 Ed25519 over `BUNDLE_SIG_DOMAIN \|\| bundle_blake3` (`HALOS-v0.5.0-BUNDLE-SIG-v1`); pinned at compile time via `HALOS_BOOT_PUBKEY_HEX`; non-canonical `S >= L` and small-order keys fail closed. |
| **Rune Policy Unit** | `HRNEUNIT` AOT bytecode (`tools/halos-runec`) | Measured by BLAKE3; zero runtime parser/compiler inside Ring 0 or `sentinel-core`. |

---

## 2. Reproducible Signed Release Build

HALOS builds deterministic, bit-for-bit reproducible Ring-3 bundles with zero external crates across `crates/`, `tools/`, `services/`, and `apps/`:

```bash
# 1. Verify bit-for-bit reproducibility, Ed25519 signing, and live KVM boot:
SOURCE_DATE_EPOCH=1700000000 ./scripts/verify_reproducible_build.sh

# 2. Build production kernel enforcing signed bundles fail-closed:
cargo +nightly kernel-build --release --features require-signed-boot

# 3. Sign a release bundle offline with an HSM/air-gapped seed:
halos-sign keygen --seed-hex <64-hex-seed> --out-sec release.sec --out-pub release.pub
halos-sign sign-bundle --key release.sec --in halos-bundle.img --out halos-bundle.signed.img
halos-sign verify-bundle --pubkey release.pub --in halos-bundle.signed.img
halos-sign hash halos-bundle.signed.img
```

Under `--features require-signed-boot`, `src/boot/modules.rs` enforces the compile-time pinned `TRUSTED_BOOT_PUBKEY` (configurable via `HALOS_BOOT_PUBKEY_HEX=<64-hex>`) and rejects any missing initrd, unsigned bundle (`BootModuleError::UnsignedBundleRejected`), wrong signing key (`SignError::PublicKeyMismatch`), or tampered/truncated `HLOSSIG1` trailer (`BootModuleError::InvalidSignature`) via `fail_boot()` before launching `Init`.

---

## 3. Zero-Downtime Signed `policy.rn` Hot-Swap Runbook

Supervision policies execute in unprivileged Ring-3 `sentinel-logic` (never inside Ring 0 or `sentinel-core`). Updating policy requires zero kernel reboot and zero worker downtime:

1. **Compile AOT Policy Unit** on the build host:
   ```bash
   halos-runec --in policy/v2_policy.rn --out v2_policy.unit
   ```
2. **Measure & Sign** the unit/bundle artifact:
   ```bash
   halos-sign hash v2_policy.unit
   halos-sign sign-bundle --key release.sec --in halos-v2-bundle.img --out halos-v2-bundle.signed.img
   halos-sign verify-bundle --pubkey release.pub --in halos-v2-bundle.signed.img
   ```
3. **Stage & Hot-Swap Live**:
   - Deliver the verified `HRNEUNIT` bytes to `sentinel-core` over its policy management endpoint.
   - `sentinel-core` validates `Unit::parse()` + BLAKE3 digest, spawns a replacement `sentinel-logic` instance at `Epoch(n + 1)` with bounded fuel, verifies readiness, atomically swaps routing, and destroys `Epoch(n)` (reclaiming 100% of old physical frames via `ArenaRecycler` + page-table teardown).
   - If the new unit traps, exhausts fuel, or exceeds `CorePolicyBounds`, `sentinel-core` automatically falls back to deterministic fail-safe supervision without affecting sibling workers.

---

## 4. Offline Crash-Replay & Telemetry Audit (`halos-trace-replay`)

Capture COM1 serial output from any QEMU/Firecracker/Cloud Hypervisor/Xen guest and audit deterministically offline:

```bash
# Audit an M2/M3/M4/M5 serial capture (JSON output, exit 0 on PASS, non-zero on violation):
halos-trace-replay \
  --log /var/log/halos/boot.serial.log \
  --expect-milestone M5 \
  --expect-signed

# Verify exact 32-byte BLAKE3 Merkle root persisted across reboots (M4/M5):
halos-trace-replay \
  --log /var/log/halos/boot2.serial.log \
  --expect-milestone M4 \
  --expect-merkle <64-hex-blake3-root>
```

Checked invariants:
- Strictly monotonic per-PID epochs across all `[R3-TRACE]` and `[INIT]` fault/recovery records (any backward jump fails).
- Zero kernel panics (`[PANIC]`) and `leaked_frames=0` on milestone completion.
- Exact fault and BLAKE3 Core recovery count consistency.
- Optional Ed25519 signed-boot verification (`--expect-signed`) and Merkle root pinning (`--expect-merkle`).

---

## 5. TCB & Supply-Chain Audit Gate

Run before every release tag and in CI (Gate 10 of `scripts/verify_halos_env.sh`):

```bash
./scripts/audit_tcb.sh
```

Enforces:
- **0 external crates** across every standalone `Cargo.lock` under `crates/`, `tools/`, `services/`, and `apps/`, plus exact 8-crate Ring-0 allowlist verification on root `Cargo.lock`.
- **0 `halos_berth` references** in non-test Ring-0 kernel `src/` (ELF parsing strictly isolated in Ring-3 `berth`).
- **`#![forbid(unsafe_code)]`** dynamically verified across all pure `crates/*` (excluding `halos-rt`) and all host tools under `tools/*`.
- Zero forbidden clippy lint suppressions across all Rust sources.
- Prints exact component-by-component TCB LOC breakdown.

---

## 6. Tier-1 PVH & Tier-2 Bare-Metal UEFI Deployment Paths

### Tier-1 Production Targets (Xen PVH Direct Boot ABI)

HALOS exposes `XEN_ELFNOTE_PHYS32_ENTRY` directly, requiring zero legacy bootloader:

| Hypervisor | Config / Launcher | Notes |
|---|---|---|
| **Firecracker** | `deploy/firecracker/vm_config.json`, `deploy/firecracker/run_firecracker.sh` | Microsecond cold boot; launch with `--enable-pci` for VirtIO-PCI (`services/virtio-blk`). Kernel seeds `CapSecret` directly from CPU `RDSEED`/`RDRAND` hardware entropy (no VirtIO-rng device required). |
| **Cloud Hypervisor** | `deploy/cloud-hypervisor/run_cloud_hypervisor.sh` | PCIe VirtIO 1.2 + multi-vCPU SMP (`--cpus boot=4`); direct PVH `--kernel` + `--initramfs`. |
| **Xen PVH DomU** | `deploy/xen/halos-domu.cfg` | `xl create deploy/xen/halos-domu.cfg -c`; native `type = "pvh"`. |
| **QEMU / KVM** | `scripts/qemu_pvh_runner.sh` | CI/CD & local qualification (`HALOS_QEMU_SMP=4`, KVM auto-detect, TCG fallback). |

### Tier-2 Deployment Path (Bare-Metal UEFI x86_64)

Kernel bring-up is decoupled from Xen PVH layouts behind the platform-neutral `BootInfo` structure (`src/boot/boot_info.rs`):

1. A thin external UEFI stub (`halos-uefi-loader`, outside the Ring-0 kernel TCB) loads the kernel ELF and Ed25519-signed `HALOS_BUNDLE` from the ESP, verifies `HLOSSIG1` (optional measured boot to TPM 2.0 PCR), calls `ExitBootServices`, constructs the identical higher-half (`KERNEL_VMA_BASE`) + direct-map (`PHYS_MAP_BASE`) page tables, and populates `BootInfo` (RAM map, ACPI RSDP, sealed boot module physical range).
2. Control transfers directly into the shared `BootInfo`-driven kernel bring-up with identical Ring-0 `BootModuleRegistry` verification (`require-signed-boot`), SMP APIC/ACPI bring-up, and Ring-3 supervision stack.
