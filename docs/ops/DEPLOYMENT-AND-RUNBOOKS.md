# HALOS v0.6.0 Production Deployment & Operations Runbooks

All deployment, signing, telemetry, storage, and recovery procedures in this document adhere strictly to **HALOS v0.6.0** and **`HALOS-P10`** zero-dependency engineering discipline (`docs/v0.6.0/`).

---

## 1. Frozen v0.6.0 ABI, Cryptographic & `HALOS-P10` Contract

All cross-privilege boundaries are fixed-size, little-endian, `#![no_std]`, zero-allocation contracts defined in `crates/halos-abi` and `crates/halos-sign`:

| Surface | Format / Constant | Stability & Security Guarantee |
|---|---|---|
| **Syscall ABI v2** | `OpSelector` (`0x00..=0x07` core, `0x08..=0x0F` `CapInvoke`, `0x10..=0x1F` I/O/DMA/IRQ/`IoQueue`, `0x20..=0x25` HTrace, `0x30` `SystemShutdown`, `0x100..=0x10E` `Sentinel-Core`), `SyscallStatus` | Register ABI `(RAX, RDI, RSI, RDX, R10, R8, R9) -> (RAX, RDX)`; non-canonical Ring-3 `RIP`/`RSP` rejected before `SYSRETQ`; `SMAP` + `SMEP` + `UMIP` + `PCIDE` + `MD_CLEAR` enforced. |
| **Process-Local `CSpace`** | `CapSlot(u32)`, `CapHandle`, `DomainHandle`, `CapClass`, monotonic 64-bit `Epoch` | Zero ambient authority; kernel validates slot ownership, monotonic rights attenuation, and 64-bit epoch on every syscall; `O(1)` revocation across entire domains. |
| **Stackless Execution** | `FrameHeader` (`state: u32`, `size: u32`, `poll_entry: usize`) | Producer-agnostic across Rust/Rune; relocatable across ASLR bases (`CaptureFrame` / `ConstructWithRehydration`); isolated `4 KiB`-guarded per-CPU poll stack. |
| **Boot Archive** | `HALOS_BUNDLE` v2 (`b"HLOSBNDL"`, version `2`, `HTOPO001` `SystemTopology` manifest) | Domain-separated whole-bundle BLAKE3 (`"HALOS v0.6.0 boot bundle"`) + per-entry BLAKE3; zero ELF parsing inside Ring 0 (strictly confined to Ring-3 `berth`). |
| **Bundle & Kernel Signatures** | `HLOSSIG2` 136-byte trailer (`magic(8) \| key_id(8) \| rollback_svn(8) \| arch_flags(4) \| reserved(4) \| build_epoch(8) \| pubkey(32) \| sig(64)`) | RFC 8032 Ed25519 over canonical 90-byte domain-separated transcripts: `HALOS-v0.6.0-BUNDLE-SIG-v2` (bundles) and `HALOS-v0.6.0-KERNEL-SIG-v2` (detached `\HALOS\KERNEL.SIG`). Rejects non-canonical `S >= L`, small-order keys, and all 11 blocklisted test/RFC 8032 public keys fail-closed. |
| **AOT Rune Units** | `HRNEUNIT` v2 bytecode (`tools/halos-runec`) | Four typed kinds (`Policy`, `SentinelProcStackless`, `Stackful`, `TraceProbe`); BLAKE3-measured, fuel-bounded, transactional rollback on trap; zero parser/compiler inside Ring 0 or `sentinel-core`. |
| **Binary Telemetry** | `HTRACE02` wire frames (`crates/halos-trace`) | Per-frame BLAKE3 hash chain over `virtio-console` (`halos.htrace.v2`); **zero** Ring-3 trace text emitted to COM1 UART. |
| **Zero-Crate Supply Chain** | `HALOS-P10` (`scripts/audit_tcb.sh --release`) | **Literal 0 external crates** across all 20 shipped `Cargo.lock` files (including Ring-0 root `Cargo.lock` and `boot/halos-uefi-loader/Cargo.lock`), `0` `#[allow]`/`#[expect]`, `0` compiler/Clippy warnings, and static acyclic Ring-0 stack bound proof (`S1..S4 <= 16,384` B via `scripts/check_ring0_stack.py`). |

### Signed Profile `target_arch_flags` Matrix

| Bundle Profile | Topology Manifest | `target_arch_flags` | Hardware Posture |
|---|---|---|---|
| `production` | `deploy/topologies/production.toml` (11 services) | `0x03` (`X86_64 \| REQ_HARDWARE_IOMMU`) | QEMU Q35 VT-d (PVH & UEFI), bare-metal VT-d/AMD-Vi, Xen PVH + PCIe passthrough, Cloud Hypervisor + TAP (`--net tap=...,iommu=virtio`). `allow_shutdown = false`. |
| `cloud-hypervisor` | `deploy/topologies/cloud-hypervisor.toml` (10 services) | `0x03` (`X86_64 \| REQ_HARDWARE_IOMMU`) | Cloud Hypervisor `>= v55.0` with `iommu=virtio` (`virtio-iommu` + `virtio-blk`, `virtio-console`, `virtio-rng`, no privileged host TAP required). `allow_shutdown = false`. |
| `firecracker` | `deploy/topologies/firecracker.toml` (8 services) | `0x05` (`X86_64 \| ALLOW_PARAVIRT_IOQUEUE`) | Firecracker `>= v1.19.0` with `--enable-pci` (no vIOMMU). Binds Ring-0 bounce-isolated `KernelCap::IoQueue` (`0x16..=0x19`) on `virtio-blk` + `virtio-rng`. `allow_shutdown = false`. |
| `qual` | `deploy/topologies/qual.toml` (12 services) | `0x0B` (`X86_64 \| REQ_HARDWARE_IOMMU \| QUAL`) | Qualification/CI only (`--fault-injection`, `apps/qual-runner` authorized `CapInvoke 0x30`). Rejected by production kernels unless `--qual` is explicitly verified. |

> **Anti-Downgrade Invariant (`HardwareIommuNeverDowngrades`):** Ring 0 (`default = ["require-iommu"]`) NEVER silently downgrades a `0x03` (`REQ_HARDWARE_IOMMU`) bundle to `IoQueue` when no hardware IOMMU is present. Booting a `production` or `cloud-hypervisor` bundle on a vIOMMU-less hypervisor (such as Firecracker) fails closed immediately with `BootModuleError::HardwareIommuRequired` prior to launching `sentinel-core`.

---

## 2. Production Key Generation, Air-Gapped Signing & Reproducible Builds

### 2.1 Air-Gapped Release Key Generation

Generate a fresh 32-byte hardware-random Ed25519 signing seed on an offline HSM/air-gapped host (never commit `.sec` files or reuse RFC 8032 / test seeds — both Ring 0 and `halos-uefi-loader` reject blocklisted pubkeys via `compile_error!`):

```bash
# Build host signing CLI (0 external crates, #![forbid(unsafe_code)])
cargo build --locked --manifest-path tools/halos-sign/Cargo.toml --release

# Generate offline Ed25519 keypair from 32-byte HSM/CSPRNG seed
tools/halos-sign/target/release/halos-sign keygen \
  --seed-hex "$(openssl rand -hex 32)" \
  --out-sec /mnt/airgap/halos-release.sec \
  --out-pub /mnt/airgap/halos-release.pub
```

### 2.2 Building & Signing Production Bundles, Kernel ELF & UEFI Loader

```bash
export SOURCE_DATE_EPOCH=1700000000
export LC_ALL=C
export TZ=UTC
export CARGO_INCREMENTAL=0
export HALOS_BOOT_PUBKEY_HEX="$(tr -d '[:space:]' < /mnt/airgap/halos-release.pub)"
export HALOS_MIN_ROLLBACK_SVN=1

# 1. Build unified production HALOS_BUNDLE v2 (and reproducible halos-uefi-loader.efi)
./scripts/build_system_bundle.sh \
  --profile production \
  --release \
  --svn "$HALOS_MIN_ROLLBACK_SVN" \
  --build-epoch "$SOURCE_DATE_EPOCH" \
  --sign-key /mnt/airgap/halos-release.sec \
  --out target/halos-system-bundle-production.signed.img

# 2. Build hardened Ring-0 PVH/UEFI kernel ELF pinned to the release trust anchor
cargo kernel-build --release --features require-signed-boot

# 3. Emit detached KERNEL_SIG_DOMAIN_V2 HLOSSIG2 signature for UEFI ESP (\HALOS\KERNEL.SIG)
tools/halos-sign/target/release/halos-sign sign-kernel \
  --key /mnt/airgap/halos-release.sec \
  --svn "$HALOS_MIN_ROLLBACK_SVN" \
  --build-epoch "$SOURCE_DATE_EPOCH" \
  --req-iommu \
  --in target/x86_64-halos/release/halos \
  --out target/x86_64-halos/release/halos.sig

# 4. Offline cryptographic verification of both signed artifacts
tools/halos-sign/target/release/halos-sign verify-bundle \
  --pubkey /mnt/airgap/halos-release.pub \
  --min-svn "$HALOS_MIN_ROLLBACK_SVN" \
  --in target/halos-system-bundle-production.signed.img

tools/halos-sign/target/release/halos-sign verify-kernel \
  --pubkey /mnt/airgap/halos-release.pub \
  --min-svn "$HALOS_MIN_ROLLBACK_SVN" \
  --in target/x86_64-halos/release/halos \
  --sig target/x86_64-halos/release/halos.sig
```

To build signed hypervisor-specific bundles instead of `production`:
- **Cloud Hypervisor (`0x03`):** `./scripts/build_system_bundle.sh --profile cloud-hypervisor --release --sign-key /mnt/airgap/halos-release.sec`
- **Firecracker (`0x05`):** `./scripts/build_system_bundle.sh --profile firecracker --release --sign-key /mnt/airgap/halos-release.sec`

### 2.3 True Dual-Root Bit-for-Bit Reproducibility Verification

Prove bit-for-bit reproducibility across two distinct build roots (`workspace-alpha` vs `nested/workspace-beta`) across **all 4 tiers** (kernel ELF + detached sig, UEFI loader PE32+, all 12 production Ring-3 ELFs + 5 `.unit`s, and unified `HALOS_BUNDLE` v2 + `HLOSSIG2`) with literal `0` build-path leaks:

```bash
SOURCE_DATE_EPOCH=1700000000 ./scripts/verify_reproducible_build.sh
```

---

## 3. Hypervisor & Bare-Metal Deployment Runbooks

### 3.1 Provisioning SHA-256-Pinned MicroVM Binaries

HALOS never commits VMM binaries to git and requires zero `sudo` to provision verified static Linux `x86_64` releases under `~/.cache/halos-vmm/`:

```bash
./scripts/ensure_vmm_tools.sh
eval "$(./scripts/ensure_vmm_tools.sh --print-env)"
```

Pinned releases verified fail-closed by SHA-256 before execution:
- **Firecracker `v1.19.0`**: `firecracker-v1.19.0-x86_64` (tarball SHA-256 `400ed333...`, binary SHA-256 `2f356bb4...`)
- **Cloud Hypervisor `v55.0`**: `cloud-hypervisor-static-v55.0` (SHA-256 `ce7133bf...`)

### 3.2 QEMU Q35 + Intel VT-d (PVH Direct Boot)

```bash
HALOS_BOOT_PUBKEY_HEX="$HALOS_BOOT_PUBKEY_HEX" \
HALOS_QEMU_SMP=4 \
HALOS_DISK=target/halos-vfs-prod.img \
HALOS_HTRACE_OUT=target/halos-prod.htrace02 \
HALOS_INITRD=target/halos-system-bundle-production.signed.img \
  cargo kernel-run --release --features require-signed-boot
```

- Uses `q35,accel=kvm,kernel-irqchip=split` with `-device intel-iommu,intremap=on,caching-mode=on` and modern VirtIO 1.2 PCIe devices (`disable-legacy=on,iommu_platform=on`).
- Automatically falls back to deterministic software TCG (`HALOS_NO_KVM=1 HALOS_QEMU_SMP=2`) when `/dev/kvm` is absent.
- **Troubleshooting:** If QEMU fails with `intel-iommu requires kernel-irqchip=split`, ensure `-machine q35,accel=kvm,kernel-irqchip=split` is passed. If `BootModuleRegistry` reports `PublicKeyMismatch`, rebuild the kernel with `HALOS_BOOT_PUBKEY_HEX` matching the signing `.pub` file.

### 3.3 Bare-Metal / QEMU Q35 OVMF UEFI (`boot/halos-uefi-loader`)

Tier-2 UEFI deployment uses the zero-crate PE32+ stub `boot/halos-uefi-loader` (`target/system-bundle-production/halos-uefi-loader.efi`) compiled with `--release --features require-signed-boot`.

**Required FAT32 ESP Directory Layout:**
```text
\EFI\BOOT\BOOTX64.EFI    <- halos-uefi-loader.efi (pinned to HALOS_BOOT_PUBKEY_HEX & HALOS_MIN_ROLLBACK_SVN)
\HALOS\KERNEL.ELF        <- target/x86_64-halos/release/halos
\HALOS\KERNEL.SIG        <- 136-byte HLOSSIG2 (KERNEL_SIG_DOMAIN_V2) detached kernel signature
\HALOS\BUNDLE.IMG        <- halos-system-bundle-production.signed.img (HLOSSIG2 BUNDLE_SIG_DOMAIN_V2)
```

**Verified Boot Sequence:**
1. Reads `\HALOS\KERNEL.ELF`, `\HALOS\KERNEL.SIG`, and `\HALOS\BUNDLE.IMG` from the ESP.
2. Reads persistent UEFI NVRAM variable `HalosRollbackSvn` (`EFI_VARIABLE_NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS`) and computes `effective_min_svn = max(HALOS_MIN_ROLLBACK_SVN, nvram_svn)`.
3. Independently verifies Ed25519 `HLOSSIG2` signatures, `rollback_svn >= effective_min_svn`, and `arch_flags` on **both** the kernel ELF and bundle archive.
4. Measures the verified kernel ELF and bundle into TPM 2.0 **TCG2 PCR 4** and **PCR 8** when `EFI_TCG2_PROTOCOL` is present.
5. Ratchets `HalosRollbackSvn` monotonically upward in UEFI NVRAM before calling `ExitBootServices`, installs higher-half + direct-map page tables, and enters Ring-0 `uefi_rust_entry` (which independently re-verifies the `HLOSSIG2` bundle before spawning `sentinel-core`).

**Live OVMF Verification (Positive + Tampered Bundle + Tampered Kernel + NVRAM `SVN=2 -> SVN=1` Rollback Rejection):**
```bash
./scripts/verify_uefi_boot.sh
```

- **Troubleshooting:**
  - `[HALOS-UEFI] REJECT: KernelRollbackSvnTooLow` / `BundleRollbackSvnTooLow`: NVRAM `HalosRollbackSvn` is strictly higher than the staged image's `rollback_svn`. Never downgrade an already-ratcheted platform; re-sign with `--svn >= <nvram_svn>`.
  - `missing OVMF firmware images`: Install `ovmf` (Ubuntu/Debian: `/usr/share/OVMF/OVMF_{CODE,VARS}_4M.fd`; Arch: `/usr/share/edk2/x64/OVMF_{CODE,VARS}.4m.fd`) or override `HALOS_OVMF_CODE` / `HALOS_OVMF_VARS`.

### 3.4 Cloud Hypervisor `>= v55.0` (`iommu=virtio` Hardware-Isolated `virtio-iommu`)

Cloud Hypervisor boots the HALOS PVH ELF directly via its consolidated single `PT_NOTE` (`linker/pvh.ld`, `QA-037 §1`) and attaches a real PCI `virtio-iommu` (`0x1AF4:0x1057`) across all VirtIO PCI devices via per-device `iommu=virtio`:

```bash
# Unprivileged 4-vCPU boot (virtio-iommu + virtio-blk + virtio-console HTRACE02 + virtio-rng)
./deploy/cloud-hypervisor/run_cloud_hypervisor.sh

# Optional: with preconfigured host TAP device and full 11-service production bundle
HALOS_TAP_DEV=tap0 \
HALOS_INITRD=target/halos-system-bundle-production.signed.img \
  ./deploy/cloud-hypervisor/run_cloud_hypervisor.sh
```

- Ring-0 `src/arch/iommu/virtio_iommu.rs` configures both Queue `0` (`requestq`) and Queue `1` (`eventq`), verifies `DRIVER_OK && !DEVICE_NEEDS_RESET`, and isolates every Ring-3 `DeviceIo` driver behind dedicated `IommuDomain` IOVA mappings.
- **Troubleshooting:**
  - `Image type required for disk`: Cloud Hypervisor `v55.0` requires `image_type=raw` on raw disk images (`--disk path=...,image_type=raw,iommu=virtio`).
  - `Number of enabled queues lower than min: 1 vs 2`: Indicates an older kernel ELF missing the `virtio-iommu` `eventq` fix (`QA-037 §2`); rebuild Ring 0.
  - `IoctlError ... Not a tty` on `--net`: Cloud Hypervisor `--net` requires a real host TAP device (`CAP_NET_ADMIN`); omit `HALOS_TAP_DEV` and use `--profile cloud-hypervisor` for unprivileged execution.

### 3.5 Firecracker `>= v1.19.0` (`--enable-pci` + `ParavirtIoQueue`)

Firecracker does not expose a virtual IOMMU (`iommu=None`). HALOS therefore deploys an explicitly signed `ParavirtIoQueue` manifest (`deploy/topologies/firecracker.toml`, `arch_flags = 0x05`) where Ring-3 `virtio-blk` and `virtio-rng` bind `CapSlot(4)` (`KernelCap::IoQueue`, syscalls `0x16..=0x19`) while Ring 0 keeps `default = ["require-iommu"]` active and confines all DMA strictly to kernel-owned `FrameState::IoQueuePool` bounce frames (`QA-028`, `QA-037`):

```bash
# 4-vCPU KVM boot with PCIe VirtIO-Blk + VirtIO-Rng + Ring-0 IoQueue isolation
./deploy/firecracker/run_firecracker.sh

# Or directly via static JSON config:
~/.cache/halos-vmm/firecracker-v1.19.0-x86_64 --no-api --enable-pci --config-file deploy/firecracker/vm_config.json
```

- **Troubleshooting:**
  - `ERROR: PVH boot module bundle verification failed: HardwareIommuRequired`: You attempted to boot a `0x03` (`production` / `cloud-hypervisor`) bundle on Firecracker without a hardware IOMMU. This is the intended fail-closed `HardwareIommuNeverDowngrades` defense; build and sign `--profile firecracker` (`0x05`) explicitly.
  - `Failed to parse available descriptor chain: InvalidDataLength`: Indicates non-4 KiB-aligned `VirtioBlk` buffers split across non-512B physical bounce frames; ensure `crates/halos-virtio/src/blk.rs` page-aligns header and status tables (`4096 B`).

### 3.6 Xen PVH DomU

Deploy `deploy/xen/halos-domu.cfg` on a Xen Dom0 host (`type = "pvh"`, `vcpus = 4`, `memory = 512`):

```bash
sudo install -d -m 0755 /var/lib/halos
sudo install -m 0644 target/x86_64-halos/release/halos /var/lib/halos/halos-v0.6.0.elf
sudo install -m 0644 target/halos-system-bundle-production.signed.img /var/lib/halos/halos-system-bundle-production.signed.img
sudo xl create deploy/xen/halos-domu.cfg -c
```

- For hardware-isolated `DeviceIo` (`0x03`), boot Xen with `iommu=1`, bind target PCIe VirtIO/storage functions to `xen-pciback`, and uncomment `passthrough = "sync_pt"` + `pci = [...]` in `deploy/xen/halos-domu.cfg`.
- For vIOMMU-less PVH DomU configurations, deploy the signed `firecracker` (`ParavirtIoQueue`, `0x05`) bundle instead.

---

## 4. Binary `HTRACE02` Capture & Offline `halos-trace-replay` Auditing

HALOS v0.6.0 eliminates UART trace logging completely (`0` text trace bytes on COM1). `services/trace-svc` emits BLAKE3-chained binary **`HTRACE02`** frames (`SessionStart`, `SymbolTable`, `ProbeEventBatch`, `AggSnapshotBatch`, `DropAudit`, `UnitHotSwap`) over `virtio-console`:
- **QEMU Q35 (PVH & UEFI):** multiport `virtio-serial-pci` Port 1 (`name=halos.htrace.v2`), captured via `HALOS_HTRACE_OUT=/var/log/halos/halos.htrace02`.
- **Cloud Hypervisor:** single-port `--console file=/var/log/halos/halos-ch.htrace02,iommu=virtio` (Port 0).

Audit any captured stream deterministically offline (zero external crates, bit-for-bit `halos-rune-host::TraceProbeEngine` verification):

```bash
# Audit QEMU / UEFI production stream (12 unique resolved symbols)
tools/halos-trace-replay/target/release/halos-trace-replay \
  --stream target/halos-prod.htrace02 \
  --manifest target/halos-system-bundle-production.signed.img \
  --unit target/system-bundle-production/trace_syscall_latency.unit \
  --expect-profile production \
  --format text

# Audit Cloud Hypervisor stream (11 unique resolved symbols, JSON output for SIEM ingestion)
tools/halos-trace-replay/target/release/halos-trace-replay \
  --stream target/halos-ch.htrace02 \
  --manifest target/halos-system-bundle-cloud-hypervisor.signed.img \
  --unit target/system-bundle-cloud-hypervisor/trace_syscall_latency.unit \
  --expect-profile cloud-hypervisor \
  --format json
```

Verified fail-closed invariants:
1. Per-frame BLAKE3 chain integrity (any 1-bit flip -> `IntegrityMismatch`, non-zero exit).
2. Strictly monotonic session epochs and frame sequence numbers.
3. Dynamic symbol resolution against `HtraceSymbolRecord` + `SystemBootManifest` (zero hardcoded PIDs).
4. Paired `quantize` (log2) and `lquantize` (linear) latency histograms matching bit-for-bit offline `TraceProbeEngine` replay of raw `ProbeEventBatch` frames, including VM trap rollback accounting.

---

## 5. 4 KiB CoW Merkle `vfs-svc`, Power-Cut Recovery & `CoreRecovery` Hot-Swap

### 5.1 Storage On-Disk Integrity & Power-Cut Recovery

`services/vfs-svc` implements a 4,096-byte Copy-on-Write Merkle filesystem (`crates/halos-vfs-svc`):
- **Dual Ping-Pong Superblocks (Blocks `0` & `1`):** `SuperblockV2` (`magic = b"HALOSFS2"`, version `2`, Castagnoli CRC-32C at `0xFDC..0xFE0`, domain-separated BLAKE3 `"HALOS-VFS-SB-v2"` MAC at `0xFE0..0x1000`, strictly zeroed reserved region `0x0A8..0xFDC`).
- **Circular WAL (Blocks `2..65`):** 64-block CRC-32C + BLAKE3-authenticated redo log with automatic checkpointing at watermark `48`.
- **CoW Merkle Extents (Blocks `66..total_blocks`):** All catalog, allocator, inode, indirect, and data blocks carry 40-byte self-verifying `ExtentPtr`s (`block_addr + BLAKE3`); `scrub()` audits every reachable block and `ProveFile` emits cryptographic inclusion proofs.

Run the 100-iteration external host `SIGKILL` (`kill -9`) power-cut torture gate:

```bash
./scripts/verify_vfs_powercut.sh
```

Enforces `< 50 ms` cold-boot recovery + `scrub()`, `100%` durability of every ACKed `tx_seq`, exact all-or-nothing atomicity, `0` leaked shadow blocks, WAL wraparound (`head_lsn > 64`), and alternating Block 0 / Block 1 superblock checkpoints (`sb_gen >= 3`).

### 5.2 `CoreRecovery` & Zero-Downtime `HRNEUNIT` v2 Hot-Swap

- **`CoreRecovery` (`TopologyStateRegion`):** `sentinel-core` snapshots authoritative process/domain/endpoint topology into a kernel-owned double-buffered BLAKE3-authenticated `TopologyStateRegion`. If `sentinel-core` ever faults, Ring 0 deterministically reconstructs `sentinel-core` from the sealed boot image at `Epoch(n + 1)` and reattaches the verified `TopologyStateRegion` with zero loss of live sibling workers or memory frames.
- **Zero-Downtime `Policy` & `TraceProbe` Hot-Swap:**
  1. Compile updated policy/probe offline:
     ```bash
     tools/halos-runec/target/release/halos-runec --in policy/v2_policy.rn --out v2_policy.unit
     tools/halos-sign/target/release/halos-sign hash v2_policy.unit
     ```
  2. Deliver the BLAKE3-verified `HRNEUNIT` v2 payload over the management endpoint (`sentinel-core` for `Policy`; `trace-svc` for `TraceProbe`).
  3. `sentinel-core` validates `Unit::parse()`, stages the new epoch (`Epoch(n + 1)`), atomically swaps routing, and reclaims `100%` of the defunct epoch's frames. Any fuel exhaustion, bytecode trap, or `CorePolicyBounds` violation rolls back transactionally to the fail-safe baseline without perturbing sibling services.

---

## 6. Release Engineering: 12-Gate Verification & TCB Audit Reference

Before every release tag (and enforced unconditionally on every push/PR in `.github/workflows/ci.yml` with zero `continue-on-error` or skips), run:

```bash
./scripts/verify_halos_env.sh
./scripts/audit_tcb.sh --release
```

| Gate | Script / Engine | Enforced Guarantee |
|---|---|---|
| **[1/12]** | Workspace + `--release` panic gate + 4 host tools | Unit tests, RFC 8032 Ed25519 vectors, adversarial wire/VFS/Rune fuzz tests, release allocator/cap panic checks. |
| **[2/12]** | Workspace + 4 tools + Ring 0 + UEFI loader + 13 Ring-3 ELFs | `cargo clippy -- -D warnings` (default + `require-signed-boot` + `fault-injection`), zero `#[allow]`/`#[expect]`. |
| **[3/12]** | `#![no_std]` cross-checks + negative compile-time proofs | All core crates check on `x86_64-unknown-none`; unset & blocklisted RFC 8032 pubkeys rejected by `compile_error!` on Ring 0 & UEFI loader. |
| **[4/12]** | Miri (`-Zmiri-strict-provenance`) + Loom (`--cfg loom`) | Strict-provenance UB & atomic ordering proofs across `kmem`, `rt`, `cap`, `mem`, `trace`, `virtio` + exhaustive lock-free concurrency. |
| **[5/12]** | Bare-metal PVH builds + 4-core KVM, 2-core TCG & no-IOMMU `kernel-test` | 38/38 in-kernel hardware, SMP, TLB shootdown, VT-d/no-IOMMU, and `IoQueue` tests under KVM and deterministic TCG. |
| **[6/12]** | `ensure_formal_tools.sh` + TLC + Alloy 6 + `cargo-fuzz` | 7 TLA+ models (`>0` distinct states, `0` errors/deadlocks), 3 Alloy 6 models (all `check` UNSAT, all `run` SAT), 5 ASan `cargo-fuzz` targets (`0` crashes). |
| **[7/12]** | Unified `production` image (4-core KVM) + `audit_tcb.sh --release` | `0` COM1 trace bytes, `0` faults, clean idle in `sti; hlt`, offline `HTRACE02` replay PASS, 0 external crates across all 20 shipped lockfiles, Ring-0 stack proof (`S1..S4 <= 16,384` B via `scripts/check_ring0_stack.py`). |
| **[8/12]** | `verify_m4_persistence.sh` (`qual` 2-boot 4-core KVM) | VFS persistence across reboot, `virtio-blk` crash isolation, cross-ASLR rehydration, OTP + `HRNEUNIT` hot-swap, `CoreRecovery`, `HTRACE02` hot-swap, `leaked_frames=0`. |
| **[9/12]** | `verify_vfs_powercut.sh` | 100 external host `SIGKILL` power cuts with `< 50 ms` deterministic cold-boot recovery, `0` orphan blocks, and alternating `SuperblockV2` checkpoints. |
| **[10/12]** | `verify_uefi_boot.sh` | Live 4-core Q35 VT-d OVMF UEFI signed boot, `HalosRollbackSvn` NVRAM `0 -> 2` ratchet, `HTRACE02` replay, and 3 negative proofs (tampered bundle, tampered kernel, NVRAM `SVN=1 < 2` rejection). |
| **[11/12]** | `verify_reproducible_build.sh` | True dual-root (`workspace-alpha` vs `workspace-beta`) bit-for-bit reproducibility across Tiers 1–4, `0` path leaks, and 4 live PVH negative signed-boot proofs. |
| **[12/12]** | `verify_vmm_gates.sh` (`ensure_vmm_tools.sh`) | Live 4-vCPU Firecracker `v1.19.0` (`--enable-pci` + `ParavirtIoQueue` `0x05` + `SuperblockV2` BLAKE3), live 4-vCPU Cloud Hypervisor `v55.0` (`iommu=virtio` + `0x03` + `SuperblockV2` + `HTRACE02` replay), negative Firecracker `HardwareIommuRequired` proof, and Xen PVH DomU config audit. |
