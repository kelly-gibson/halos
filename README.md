# HALOS — Hardware Abstraction Layer OS (v0.6.0)

*A self-healing, zero-dependency, formally verified microkernel operating system where failure is a first-class concept.*

> This project began by following Philipp Oppermann's blog-os project, then spun off into a structural rewrite leading to HALOS today. Many thanks to Mr. Oppermann and his wonderful resource "Writing an OS in Rust" (https://os.phil-opp.com/).

HALOS is a self-healing, zero-downtime `x86_64` microkernel operating system built from scratch with **zero external crates across all 20 shipped lockfiles** (`HALOS-P10`). Instead of treating crashes as fatal, HALOS detects, isolates, and recovers from faults at runtime without rebooting. The system is built on hardware-isolated processes, typed capability-scoped IPC, hardware IOMMU DMA isolation, 64-bit monotonic epochs, and restartable Ring-3 supervision trees.

At the base sits a **minimal-policy Ring-0 microkernel** (`src/`): scheduling, MMU and region memory management, SMP TLB shootdown, IPC delivery, process-local `CSpace` capability validation, 64-bit epoch enforcement, hardware IOMMU (`Intel VT-d`, `AMD-Vi`, `virtio-iommu`) & Firecracker paravirtual `IoQueue` mediation, and binary `HTRACE02` ring collection. Two deliberate, bounded structural primitives exist in Ring 0: an atomic *constructor primitive* that builds a process address space from a validated manifest, and a *Core-recovery primitive* (`TopologyStateRegion`) that reconstructs the supervisor's trusted core from a sealed image with zero state loss. All ELF parsing, device drivers, storage, tracing, and supervision policy live in unprivileged Ring 3.

---

## Core Principles

- **Separation of mechanism and policy.** Ring 0 is mechanism, `sentinel-logic` (running AOT `HRNEUNIT` v2 bytecode) is policy, and `sentinel-core` validates manifests and enforces invariants. Policy evolves, fails, and hot-swaps live without rebooting.
- **Capability-derived authority (`CSpace`).** Every cross-boundary operation is authorized by a process-local kernel capability slot (`CapSlot`) with monotonic rights attenuation and `O(1)` domain revocation. There is zero ambient authority anywhere.
- **64-bit epoch-based temporal integrity.** Every process, capability, and topology edge carries a monotonically increasing 64-bit `Epoch`, closing resurrection, replay, and TOCTOU races by construction.
- **Zero ELF parsing in Ring 0.** Binary parsing is isolated strictly in Ring-3 `berth`, which holds zero kernel-construction capabilities and produces a fixed-shape manifest independently verified by `sentinel-core` and Ring 0.
- **Hardware-enforced DMA & I/O isolation.** Production deployments require active hardware IOMMU (`Intel VT-d`, `AMD-Vi`, or `virtio-iommu`) with strictly directional per-device IOVA mappings (`DeviceIo` + MSI-X `CAP_IRQ`). vIOMMU-less microVMs (Firecracker `--enable-pci`) require an explicitly signed `ParavirtIoQueue` bundle (`arch_flags = 0x05`) confined to Ring-0 bounce frames (`IoQueuePool`); `HardwareIommu` bundles never silently downgrade.
- **Zero external supply-chain dependencies (`HALOS-P10`).** Literal `0` external crates across root `Cargo.lock`, `crates/Cargo.lock`, `boot/halos-uefi-loader/Cargo.lock`, `tools/*`, `services/*`, and `apps/*`; `#![forbid(unsafe_code)]` across all pure crates, Ring-3 services, and host tools; `0` `#[allow]`/`#[expect]`; static Ring-0 stack bound proof (`S1..S4 <= 16,384` B).

---

## Architecture & Components

- **Ring-0 Kernel (`src/`)** — SMP `x86_64` microkernel booting via Xen PVH Direct Boot ABI (consolidated single `PT_NOTE`) or bare-metal 64-bit UEFI handoff (`boot/halos-uefi-loader`). Enforces `HLOSSIG2` Ed25519 signed boot (`--features require-signed-boot`), `SMEP`/`SMAP`/`UMIP`/`PCIDE`/`MD_CLEAR`, 4 KiB W^X + guard pages, `Intel VT-d`/`AMD-Vi`/`virtio-iommu`, and `KernelCap::IoQueue`.
- **Zero-Crate UEFI Loader (`boot/halos-uefi-loader`)** — PE32+ ESP bootloader verifying dual `HLOSSIG2` signatures (`KERNEL.ELF` + `KERNEL.SIG` and `BUNDLE.IMG`), enforcing monotonic UEFI NVRAM anti-rollback (`HalosRollbackSvn`), and extending TPM 2.0 TCG2 PCR `4` and `8`.
- **Supervision & Parsing (`services/sentinel-core`, `services/sentinel-logic`, `services/berth`)** — Restartable OTP supervision tree with `TopologyStateRegion` `CoreRecovery`, AOT `HRNEUNIT` v2 hot-swappable policy (`tools/halos-runec`), and isolated ELF64 manifest parsing.
- **Ring-3 VirtIO 1.2 Drivers (`services/virtio-{blk,console,rng,net}`)** — `#![forbid(unsafe_code)]`, event-driven (`EndpointWait` + MSI-X `CAP_IRQ`, zero spin loops), transport-agnostic across `DeviceIo` (`HardwareIommu`) and `IoQueue` (`ParavirtIoQueue`).
- **4 KiB CoW Merkle Storage (`services/vfs-svc`, `crates/halos-vfs-svc`)** — Dual ping-pong CRC-32C + BLAKE3-authenticated `SuperblockV2` (`HALOSFS2`), 64-block circular WAL, CoW Merkle B-tree, `scrub()`, and `ProveFile`, verified against 100x real external `SIGKILL` power cuts.
- **Binary Telemetry (`services/trace-svc`, `tools/halos-trace-replay`)** — Lock-free per-CPU `HTRACE02` binary probe rings streamed over `virtio-console` (`halos.htrace.v2`) with zero COM1 UART trace output and bit-for-bit offline `TraceProbeEngine` histogram replay.
- **Formal & Fuzzing Verification (`specs/`, `fuzz/`)** — 7 TLA+ models (TLC), 3 Alloy 6 models, 5 out-of-TCB ASan `cargo-fuzz` targets, Miri strict-provenance proofs, and Loom exhaustive concurrency proofs.

---

## Supported Deployment Targets

| Target | Mode | Launcher / Config | IOMMU / DMA Model |
|---|---|---|---|
| **QEMU Q35 (KVM / TCG)** | Xen PVH Direct Boot | `scripts/qemu_pvh_runner.sh` | Intel VT-d (`DeviceIo`, `arch_flags = 0x03`) |
| **Bare-Metal / QEMU OVMF UEFI** | 64-bit UEFI + NVRAM SVN + TCG2 | `boot/halos-uefi-loader`, `scripts/verify_uefi_boot.sh` | Intel VT-d / AMD-Vi (`DeviceIo`, `0x03`) |
| **Cloud Hypervisor `>= v55.0`** | Xen PVH Direct Boot | `deploy/cloud-hypervisor/run_cloud_hypervisor.sh` | PCI `virtio-iommu` (`DeviceIo`, `0x03`) + `HTRACE02` |
| **Firecracker `>= v1.19.0`** | Xen PVH + `--enable-pci` | `deploy/firecracker/run_firecracker.sh`, `vm_config.json` | Explicit `ParavirtIoQueue` (`IoQueue`, `0x05`) |
| **Xen PVH DomU** | Native Xen `type = "pvh"` | `deploy/xen/halos-domu.cfg` | VT-d/AMD-Vi PCIe passthrough (`0x03`) or `IoQueue` (`0x05`) |

---

## Quick Start & Full 12-Gate Verification

Requires Rust `nightly-2026-12-05` (pinned in `rust-toolchain.toml`), QEMU `x86_64`, OVMF, OpenJDK, `cargo-fuzz`, and `/dev/kvm`:

```bash
# 1. Provision SHA-256-pinned formal tools (TLC, Alloy 6) and VMM binaries (Firecracker, Cloud Hypervisor)
./scripts/ensure_formal_tools.sh
./scripts/ensure_vmm_tools.sh

# 2. Run all 12 unified fail-closed HALOS v0.6.0 verification gates
./scripts/verify_halos_env.sh

# 3. Run the hardened release TCB, zero-crate & static Ring-0 stack bound audit
./scripts/audit_tcb.sh --release
```

For air-gapped key generation, dual-root bit-for-bit reproducible builds, UEFI/VMM deployment, `HTRACE02` offline replay, VFS power-cut recovery, and `HRNEUNIT` v2 hot-swap procedures, see [DEPLOYMENT-AND-RUNBOOKS.md](docs/ops/DEPLOYMENT-AND-RUNBOOKS.md) and the normative v0.6.0 specifications under `docs/v0.6.0/`.
