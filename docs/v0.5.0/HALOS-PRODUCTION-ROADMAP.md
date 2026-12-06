# HALOS Production Architecture Roadmap

## Engineering Path from v0.5.0 Staging (`a38109f`) to Production Deployment

**Document Status:** Normative Engineering Roadmap
**Repository Audited:** `/mnt/9904TB/dev/halos-dev` (`dev/v0.5.0-staging`, base commit `b84c1ce`, including x86_64 hardware `PageMapper` + GDT/TSS/IDT fault-to-`FaultNotification` + Ring-3 `SYSCALL`/`SYSRETQ` bring-up)
**Governing Specs:** `SENTINEL-SPEC-v0_5_0.md`, `HALOS-MEMORY-SPEC-v0_5_0.md`, `EXEC-MODEL-SPEC-v0_5_0.md`, `HALOS-Design-Overview-v0_5_0.md`, `ADR-0001-frame-and-arena-ordering.md`, `ENGINEERING-WORKFLOW.md`
**Audience:** Kernel engineers, systems architects, toolchain/VM engineers, security reviewers, and release engineering.

---

## Executive Summary

HALOS v0.5.0 has crossed an unusually strong architectural threshold: **eight zero-external-dependency, `#![no_std]` production subsystem crates** (~19.5 kLOC of library code, ~7.1 kLOC of host/adversarial tests, 163 tests total, 7 of 8 crates enforcing `#![forbid(unsafe_code)]`) already encode the normative ABI, capability MAC/CSpace/revocation model, ELF64-to-Manifest parser, atomic 8-step address-space constructor, bounded copy-only IPC & process/scheduler tables, Sentinel-Core topology/validator controller, and a capability-scoped CoW Merkle VFS + WAL. These subsystems execute end-to-end inside a headless Xen PVH x86_64 guest under QEMU/KVM.

However, **an honest production audit shows that HALOS today is a verified in-kernel simulation of its user-space architecture, not yet an isolated multi-process operating system**:

- The PVH kernel (`src/main.rs`, `src/boot/mod.rs`) boots in Ring-0 with a **4 GiB 2 MiB-page RWX identity map** (`PML4[0]`), **no `IA32_EFER.NXE`**, **no `CR0.WP`**, **no higher-half virtual layout**, **no Ring-3 execution**, **no APIC timer or preemptive scheduler**, **no SMP**, **no hardware I/O drivers**, **no user-space service binaries**, and **zero Rune VM / `#[sentinelproc]` / `halos-native` toolchain implementation**.
- Seven of the eight production crates are wired only into the kernel's `[dev-dependencies]` (`Cargo.toml`), exercised exclusively by `#[test_case]` tests using `SoftwarePageMapper` and a hardcoded `CapSecret::new([0x5A; 32])`.
- Several subtle but load-bearing architectural hazards exist right now in the code—including **split `CSpace` ownership** between `halos-mem` and `halos-ipc`, a **7.4 KiB pass-by-value `ManifestBuf`** driving a 512 KiB unguarded boot stack, a **`MAX_STAGED_FRAMES = 512` (2 MiB) process ceiling**, a **`MAX_MSG_BYTES = 256` IPC ceiling** that cannot carry a serialized `ManifestBuf` (~6.2 KiB), an **`R_X86_64_RELATIVE` relocation formula bug** (`P + A` instead of `B + A`), and a **missing Core-recovery topology reconciliation primitive**.

This roadmap charts a concrete, dependency-ordered engineering path across **7 phases (M0 → M6)** with explicit crate owners, resolved architectural decisions, objective verification gates, and an immediately actionable **3-sprint execution plan**.

---

## 1. Current State Baseline (Honest Gap Analysis)

### 1.1 Quantitative Codebase Audit (`a38109f`)

| Component / Crate | `src/` LOC | `tests/` LOC | Tests | `#![forbid(unsafe_code)]` | External Crates | Wired in Kernel `[dependencies]`? |
|---|---:|---:|---:|:---:|:---:|:---:|
| Kernel (`src/`) | 1,322 | 0 (inline) | 5 | No (asm/MMIO) | **5** (`x86_64`, `spin`, `lazy_static`, `uart_16550`, `volatile`) | Root binary |
| `crates/halos-abi` | 3,050 | 942 | 25 | **Yes** | **0** | `[dev-dependencies]` only |
| `crates/halos-rt` | 2,060 | 0 (inline) | 34 | No (40 `unsafe` mentions: provenance, `GlobalAlloc`, `RawWaker`) | **0** | **Yes** |
| `crates/halos-cap` | 1,399 | 805 | 20 | **Yes** | **0** | `[dev-dependencies]` only |
| `crates/halos-berth` | 2,035 | 77 | 29 | **Yes** | **0** | `[dev-dependencies]` only |
| `crates/halos-mem` | 2,513 | 1,523 | 13 | **Yes** | **0** | `[dev-dependencies]` only |
| `crates/halos-ipc` | 2,548 | 1,272 | 13 | **Yes** | **0** | `[dev-dependencies]` only |
| `crates/halos-sentinel-core` | 2,245 | 1,401 | 11 | **Yes** | **0** | `[dev-dependencies]` only |
| `crates/halos-vfs-svc` | 3,659 | 1,122 | 13 | **Yes** | **0** | `[dev-dependencies]` only |
| **Total** | **20,831** | **7,142** | **163** | **7/8 crates** | **0 in crates; 5 in root** | **1/8 crates** |

### 1.2 Subsystem-by-Subsystem Maturity Matrix

Legend: **SOLID** = production-grade logic matching v0.5.0 spec | **IN-FLIGHT** = active bring-up | **MODELED** = software-simulated / in-memory / library-only | **STUBBED** = placeholder or `todo!()` | **MISSING** = not yet started.

| Domain | Production-Solid Today | Software-Modeled / In-Flight | Stubbed / Missing for Production |
|---|---|---|---|
| **1. Kernel Core (`src/`)** | PVH `pvh_rust_entry` boots cleanly on QEMU/KVM and TCG; `PVH_START_INFO_PHYS` published `Release`/`Acquire`; panic handler exits QEMU cleanly. | `halos_v050_end_to_end_pvh_lifecycle` runs all 8 crates in Ring-0 test mode. Root `Cargo.toml` violates `HALOS-MEMORY §2` no-external-crates rule. | Production `main` loop (currently halts/exits immediately after boot banner); unified kernel PCB (`KernelState`); IRQ-safe serial driver (current `src/serial.rs` locks `SERIAL1` without disabling IRQs); removal of broken legacy `src/vga_buffer.rs` (`b'/' => new_line()`). |
| **2. Boot & Arch (`src/boot/`, `linker/pvh.ld`)** | Valid `XEN_ELFNOTE_PHYS32_ENTRY` (`type = 18`); 32→64 long-mode transition; validated `HvmStartInfo` + E820 `memmap()` + `modules()` + `rsdp_paddr()` parsers. | **In-flight:** GDT/TSS/IDT fault-to-`FaultNotification` + `SYSCALL`/MSR bring-up. Current boot tables identity-map `0..4 GiB` with 2 MiB RWX pages at `PML4[0]`. | Higher-half kernel (`0xFFFF_FFFF_8000_0000`) + physical direct-map (`0xFFFF_8000_0000_0000`); `IA32_EFER.NXE` (bit 11) and `CR0.WP` (bit 16); 4 KiB W^X kernel section mappings; boot-stack guard page (currently 512 KiB stack directly above `_pvh_pd3`!); `BootInfo` abstraction for UEFI/Multiboot2. |
| **3. Memory & MMU (`halos-mem`, `halos-rt`)** | `FrameAllocator` (sealed tail, `Relaxed` CAS, ADR-0001); provenance-preserving `ProcessArena` + `ArenaGlobal` + `RegionAlloc`; `StartRecord`/`FrameHeader` layout proofs; atomic 8-step `construct_address_space` with frame-exact rollback & W^X zero-survivor verification; O(1) `ProcessMemory::validate_memory_cap`; single-pass bulk teardown. | **In-flight:** Hardware x86_64 `PageMapper`. Currently only `SoftwarePageMapper<F, M>` is committed (`src/main.rs` uses 16 frames). | Production `X86_64PageMapper` (PML4/PDPT/PD/PT over direct-map, kernel-half cloning, `invlpg` + PCID/SMP TLB shootdown); PVH E820 → real physical `FrameAllocator` bitmap initialization (excluding kernel, PVH info, modules, reserved/ACPI); fix `R_X86_64_RELATIVE` (`B + A`, not `P + A`); lift `MAX_STAGED_FRAMES = 512` (2 MiB) cap; hierarchical summary bitmap & batched claims. |
| **4. Scheduler & SMP (`halos-ipc`, `halos-rt`)** | `ProcessTable`, O(1) **Bitmap Queue Scheduler** (64-level `u64` bitmap + per-priority FIFO rings) replacing heuristic BORE; proactive state-0 stackless poll on `activate_process`; bidirectional cross-table invariant auditor (`verify_invariants`); `SchedulerStack` descriptor type. | Single-core cooperative dispatch only; no timer preemption yet. | `halos-rt::frame::core_id()` is **`todo!()`**; LAPIC/x2APIC + IOAPIC + timer preemption; GPR + XSAVE/FXSAVE context-switch save/restore; real per-core `SchedulerStack` allocation with `GUARD` page; ACPI MADT + AP INIT-SIPI-SIPI bring-up; per-core Bitmap Queue run queues & SMP locking. |
| **5. IPC & Syscall (`halos-abi`, `halos-ipc`, `halos-rt`)** | Normative `OpSelector`, `RecvMode`, `SyscallStatus`, `CapPair`, `TraceRecord`; zero-alloc canonical wire codec (`WireCodec`, SENTINEL §5.6.1); domain-scoped copy-only `EndpointTable` + wait queues; overwriting `AuditRing`; `halos-rt::Reactor` + `EndpointRecvFuture` (Miri-verified). | **In-flight:** `SYSCALL`/MSR kernel entry stub. `EndpointPoller` only has `MockEndpointHub` in unit tests; `EndpointTable` only operates on in-memory slices. | User-space `halos-rt` `syscall` inline-asm trampolines + `SyscallEndpointPoller`; kernel `copy_from_user`/`copy_to_user` with `#PF` fixup table; canonical-RIP guard before `SYSRETQ`; large-payload transfer (> `MAX_MSG_BYTES = 256`) for `ManifestBuf` (~6.2 KiB) & VFS 4 KiB blocks; `RegionAttrs::decode` strict unknown-bit rejection; split `halos-abi` `privileged` feature (`manifest` vs `kernel-cmd`). |
| **6. Berth (`halos-berth`)** | Pure `#![forbid(unsafe_code)]`, zero-alloc ELF64 + `.note.halos` + `SHT_RELA` parser; strict `EI_OSABI`, W^X, `PT_INTERP`/`PT_GNU_STACK` rejection, pairwise page overlap, entry-in-RX-file-range checks. | Pure library crate only; invoked via direct Rust function call in Ring-0 test. | Standalone unprivileged Ring-3 `berth` ELF executable; IPC service loop consuming `BerthCommand::ParseImage` over read-scoped `IMAGE_READ` memory mapping and replying with `BerthEvent`. |
| **7. Sentinel-Core (`halos-sentinel-core`)** | `Topology` graph (`Domain`/`Group`/`Node`/`Edge`) with cycle detection, cross-domain isolation, transactional mutations, bidirectional `verify_invariants`; independent `validate_manifest`; mechanical `CoreController` state machine (`Loading..Dead`). | Pure library crate only; invoked directly in Ring-0 test. | Standalone privileged Ring-3 `sentinel-core` ELF executable; IPC bridge to Kernel events, Berth, and Logic; **kernel Core-recovery primitive** (BLAKE3 boot-image measurement, `SentinelFaultEvent` trigger, fixed Core cap re-minting); **kernel `QueryProcessTable` state reconciliation** so a recovered Core rebuilds its `Topology`. |
| **8. Sentinel-Logic (Rune Substrate)** | Spec contracts fixed (`EXEC-MODEL §5`, `SENTINEL §4.2, §4.4`): 4-function `bound_native` surface, synchronous `on_event(ev) -> Decision`, AOT `Unit` compilation, `#[sentinelproc]` flat-state concept. | **None implemented.** | Vendored `no_std + alloc` Runestick VM core over `ArenaGlobal` + bounded scratch/recycler; build-host AOT compiler (`halos-runec`); `#[sentinelproc]` proc-macro AST transform + formal flat-state/`Frame` spec; `bound_native` FFI + `invoke!` CSpace-slot-bounds macro; `policy.rn` OTP supervision trees (`one_for_one`, `one_for_all`, `rest_for_one`, intensity/escalation); live `Unit` hot-swap. |
| **9. User-Space Services & Drivers (`halos-vfs-svc`)** | `halos-vfs-svc`: zero-alloc `#![forbid(unsafe_code)]` domain-scoped CoW extent store, BLAKE3 Merkle tree + inclusion proofs, CRC-32C framed WAL with two-pass torn-tail recovery, `(ProcessId, CapSlot)` `MountGrantTable`, scrub & invariant auditing. | In-memory byte arrays (`DEFAULT_BLOCK_SIZE = 64`, `DEFAULT_MAX_EXTENTS = 64`) in unit/PVH tests; zero block-device persistence. | Capability-scoped MMIO/IRQ/DMA kernel primitives + IOMMU (VT-d/AMD-Vi); user-space VirtIO-blk, VirtIO-net, VirtIO-rng, VirtIO-console drivers; standalone Ring-3 `vfs-svc` process over VirtIO-blk with 4 KiB blocks, WAL checkpointing/compaction, and `VIRTIO_BLK_T_FLUSH` barriers. |
| **10. Toolchain & Build** | Custom `x86_64-halos.json` kernel target; `build-std=core,compiler_builtins`; `scripts/qemu_pvh_runner.sh`; `scripts/verify_halos_env.sh` 4-tier local harness. | Hardcoded `/mnt/9904TB/dev/halos-dev` paths in `.cargo/config.toml` and `verify_halos_env.sh`; unpinned `channel = "nightly"` in `rust-toolchain.toml`. | User-space target spec (`x86_64-unknown-halos-user.json` with SSE/red-zone enabled); `halos-native` rustc coroutine lowering pass + `.note.halos` `PT_NOTE` emitter; `halos-runec` AOT compiler; initrd/PVH module bundler; reproducible builds & artifact signing. |
| **11. Security & Verification** | Pure-Rust BLAKE3 (`halos-hash`); constant-time 24-bit keyed BLAKE3 MAC with `derive_key` domain-separated subkeys; `CSpace` opaque slot indirection; generational `CapDomainTable` BFS revocation; Miri clean on `halos-rt`. | Hardcoded `CapSecret([0x5A; 32])` in tests; 32-bit epoch aliasing & 24-bit MAC documented; no fuzzing, no `loom`, no `proptest`, no TLA+. | Hardware CSPRNG (`RDSEED`/`RDRAND` + VirtIO-RNG + TSC jitter) for `CapSecret`; CPU mitigations (`SMEP`, `SMAP`, `UMIP`, `NXE`, `WP`, KPTI, Spectre v1/v2, MDS `VERW`); `loom` publication proofs (`ADR-0001`); `proptest` + `cargo-fuzz` on Berth/wire/WAL; TLA+ models (`SENTINEL §9`); PIE/ASLR load bias. |
| **12. Deployment & Ops** | Headless QEMU PVH runner with KVM auto-detection and `isa-debug-exit` status mapping. | No `.github/workflows/` CI files exist (only issue templates). | Automated CI/CD (4-tier + QEMU KVM + Miri + fuzzing); Firecracker / Cloud Hypervisor / Xen PVH DomU / bare-metal UEFI target packaging; signed reproducible images; `AuditRing` telemetry export & offline deterministic replay tool; 72-hour chaos/soak qualification harness. |

---

## 2. Critical Architectural Risks & Hard Decisions to Resolve Early

Resolving these **12 structural risks** before or during M1 prevents expensive rewrites across every higher layer.

### R1. Higher-Half Kernel Virtual Layout & Physical Direct-Map (Must Precede Ring-3 `CR3`)
- **Current Hazard:** `linker/pvh.ld` links the kernel at `0x0010_0000` (1 MiB), and `src/boot/mod.rs` identity-maps `0..4 GiB` in `PML4[0]` using `0x83` (`Present | Writable | HugePage` — **writable AND executable**). User processes legally map fixed segments starting at `USER_VA_MIN = 0x1000` (e.g., `0x0040_0000`) and synthesized regions at `DEFAULT_SYNTH_VA_BASE = 0x4000_0000`. Sharing `PML4[0]` causes direct VA collisions, makes Ring-3 isolation impossible, leaves RAM above 4 GiB unaddressable, and breaks kernel W^X.
- **Hidden Hardware Bug in `src/boot/mod.rs`:** `_pvh_start32` sets `IA32_EFER.LME` (bit 8) but **never sets `IA32_EFER.NXE` (bit 11)** and **never sets `CR0.WP` (bit 16)**. The moment `X86_64PageMapper` writes bit 63 (`NX`) into any `ReadOnly` or `ReadWrite` PTE without `EFER.NXE = 1`, the CPU raises a Reserved-Bit `#PF` (`error_code & PF_RSVD`). Without `CR0.WP = 1`, Ring-0 can silently overwrite `ReadOnly` pages.
- **Architectural Decision:** Adopt a canonical split 48-bit x86_64 virtual address layout in M1 before launching any Ring-3 code:

```
0x0000_0000_0000_0000 .. 0x0000_0000_0000_0FFF  Unmapped Null Guard (4 KiB)
0x0000_0000_0000_1000 .. 0x0000_7FFF_FFFF_F000  Per-Process User Space (PML4[0..255], U/S=1)
0x0000_8000_0000_0000 .. 0xFFFF_7FFF_FFFF_FFFF  Non-Canonical Hole (Hardware #GP)
0xFFFF_8000_0000_0000 .. 0xFFFF_BFFF_FFFF_FFFF  Physical Memory Direct-Map (PML4[256..383], 64 TiB, RW+NX, 2 MiB/1 GiB)
0xFFFF_C000_0000_0000 .. 0xFFFF_CFFF_FFFF_FFFF  Kernel MMIO Remap Window (LAPIC/IOAPIC/PCIe/ACPI, RW+NX+UC/PCD)
0xFFFF_D000_0000_0000 .. 0xFFFF_DFFF_FFFF_FFFF  Kernel Per-CPU Stacks, IST Stacks & Running Stacks (RW+NX + GUARD)
0xFFFF_FFFF_8000_0000 .. 0xFFFF_FFFF_FFFF_FFFF  Higher-Half Kernel Image (-2 GiB, PML4[511], 4 KiB strict W^X)
```

- **Why Direct-Map Wins:** `X86_64PageMapper::{read_frame, write_frame, zero_frame}` and page-table walks become O(1) pointer arithmetic (`PHYS_MAP_BASE + frame.byte_addr()`), cleanly supporting arbitrary > 4 GiB physical RAM and eliminating recursive-PML4 cross-address-space hazards during `ConstructAddressSpace`.

### R2. `PageTableRoot` Kernel-Half Sharing, PCID & SMP TLB Shootdown
- **Current Hazard:** `halos-mem::PageMapper` defines `create_root`, `map_page`, `reseal_page`, `unmap_page`, `destroy_root` with zero TLB-coherency semantics. On real x86_64 hardware, freeing a physical frame back to `FrameAllocator` in `destroy_process` while another CPU holds a stale TLB entry for that frame causes **silent cross-process physical memory use-after-free**.
- **Architectural Decision:**
  1. `X86_64PageMapper::create_root()` allocates a zeroed 4 KiB PML4 frame and copies `PML4[256..512]` verbatim from the immutable master kernel PML4 (under KPTI in M5, clones only the minimal trampoline + IDT/GDT/TSS/syscall-entry pages into the user PML4).
  2. Every `PageTableRoot` tracks its own allocated intermediate PT/PD/PDPT frames (via recursive walk on `destroy_root` over `PML4[0..256]`) and frees them back to `FrameAllocator` strictly **after** TLB shootdown completes.
  3. Enable `CR4.PCIDE` (when `CPUID.01H:ECX[17] == 1`) with 12-bit PCIDs (`0` = kernel, `1..4095` = generational per-process PCID slots) and `CR4.PGE` for kernel global pages.
  4. On `destroy_process` / `reseal_page` (for live roots), issue a synchronous cross-core TLB shootdown IPI barrier (via `AtomicUsize` ack counter) **before** calling `FrameAllocator::free_frame`. (During unpublished `ConstructAddressSpace`, the root is unreachable from any CPU so zero IPIs are needed.)

### R3. Boot-Stack / `.bss` Sizing, `ManifestBuf` Stack Pressure & `MAX_STAGED_FRAMES` Ceiling
- **Current Hazard (Directly Observed in Code):**
  - `ManifestBuf` (`crates/halos-abi/src/privileged.rs:221`) embeds `[Segment; 28]` (1,120 B) + `[Relocation; 256]` (6,144 B) ≈ **7.4 KiB**. `ConstructAddressSpace` is **~7.8 KiB**, and `KernelCommand` / `BerthEvent` carry it inline by value.
  - `construct_address_space_with_bounds` (`crates/halos-mem/src/constructor.rs:1081`) copies `let manifest: ManifestBuf = *req.manifest;` onto the kernel stack AND allocates `StagingState` (`[(VirtAddr, PhysFrame); 512]` = **8 KiB**) on the stack -> **> 20 KiB single-frame stack usage** in debug builds.
  - Consequently, `src/boot/mod.rs:158` inflated `_pvh_stack` to **512 KiB** (contradicting its stale 64 KiB doc comment on line 7), placed immediately above `_pvh_pd3` with **no guard page**—a boot-stack overflow silently corrupts the live page tables!
  - Simultaneously, `MAX_STAGED_FRAMES = 512` caps every process's total image + arena + stack at **2 MiB** (`512 × 4 KiB`), which will immediately break when constructing a Rune VM process or a real VFS service.
- **Architectural Decision:**
  1. Refactor internal APIs (`halos-berth`, `halos-sentinel-core`, `halos-mem`) to populate caller-owned `&mut ManifestBuf` / `&mut ConstructAddressSpace` in place (avoiding by-value returns of 8 KiB enums).
  2. Replace the stack-allocated `[(VirtAddr, PhysFrame); 512]` staging array with a **per-CPU kernel scratch staging region** (or linked-page staging list drawn from `FrameAllocator` itself, freed on commit/rollback), removing both the 8 KiB stack spike and the 2 MiB process size ceiling while preserving 100% frame-exact rollback.
  3. Put an unmapped 4 KiB `GUARD` page beneath the boot stack, every per-CPU kernel/syscall stack (sized 32 KiB), every IST stack (16 KiB), and every `SchedulerStack` (64–128 KiB).

### R4. `MAX_MSG_BYTES = 256` IPC Ceiling vs. Real Manifest & VFS Payloads
- **Current Hazard:** `halos-ipc::endpoint::MAX_MSG_BYTES = 256` (`crates/halos-ipc/src/endpoint.rs:25`), whereas wire-encoded `BerthEvent::ImageParsed` is up to ~6.2 KiB, `ConstructAddressSpace` is up to ~6.6 KiB, and `VfsRequest::WriteFile` with 4 KiB blocks is > 4.1 KiB. Real Ring-3 Berth ↔ Core and Client ↔ VFS IPC cannot cross `EndpointTable` today.
- **Architectural Decision:** Preserve strict copy-only semantics (`SENTINEL §5.6` — zero shared mutable memory) via a two-tier IPC model:
  - **Tier A (Fast Inline Control Messages):** Bump inline `IpcMessage` payload to **512 bytes** (or 1 KiB) for control messages (`FaultNotification`, `TopologyRequest`, `ParseImage`, `ActivateProcess`, small RPCs).
  - **Tier B (Capability-Scoped Immutable Transfer Buffers):** For bulk payloads up to 64 KiB (manifests, ELF image chunks, 4 KiB VFS blocks, network packets), introduce a kernel-mediated `TransferRegion` / page-sized copy-only envelope: the sender passes a `(ptr, len)` validated against a `ReadOnly`-attenuated capability or kernel-staged page slice; the kernel copies directly into the receiver's destination buffer (or atomically transfers ownership of sealed physical frames with zero aliasing) during `EndpointSend`/`EndpointRecv`.

### R5. Unified Kernel `ProcessControlBlock` & Single `CSpace` Ownership
- **Current Hazard:** Both `halos-mem::ProcessMemory` (`crates/halos-mem/src/space.rs:231`) and `halos-ipc::ProcessEntry` (`crates/halos-ipc/src/scheduler.rs:96`) own independent `CSpace` instances and separate process tables (`ProcessMemoryTable` vs. `ProcessTable`). In `src/main.rs:282-316`, the test populates both manually—meaning `RebindCapabilities` in `halos-ipc` does not update `halos-mem`'s `CSpace`, and vice versa.
- **Architectural Decision:** Make `CSpace` live in **one** canonical place: the kernel's unified `ProcessControlBlock` (PCB) inside a thin kernel coordinator (`src/kernel/process.rs`), passing `&CSpace` / `&mut CSpace` into `halos-mem` and `halos-ipc` operations. `ConstructAddressSpace`, `RebindCapabilities`, `EndpointSend/Recv`, and `DestroyProcess` then operate on one authoritative `CSpace` atomically.

### R6. Per-CPU Identity (`GS`/`IA32_KERNEL_GS_BASE` + `RDPID`/`IA32_TSC_AUX`) & `halos-rt` Split
- **Current Hazard:** `crates/halos-rt/src/frame.rs:18-20` calls `todo!("kernel bring-up: per-CPU identity (RDPID / IA32_TSC_AUX)")`. Additionally, `halos-rt` bundles kernel-only `FrameAllocator` alongside user-space `ArenaGlobal`, `StartRecord`, and `Reactor`.
- **Architectural Decision:**
  1. Gate `FrameAllocator` behind a Cargo feature (`#[cfg(feature = "kernel-frame-alloc")]`, off by default for user-space builds) or extract `halos-frame-alloc` so user-space binaries never link physical frame-allocator code.
  2. Establish a `#[repr(C, align(64))] PerCpu` struct per logical CPU, pointed to by `IA32_GS_BASE` in Ring-0 and `IA32_KERNEL_GS_BASE` in Ring-3 (swapped atomically via `SWAPGS` at `SYSCALL` and Ring-3 interrupt entry). Store `core_id: usize`, `apic_id: u32`, `kernel_rsp: u64`, `user_rsp_scratch: u64`, `tss_ptr`, `current_pid`, `current_epoch`, and `running_stack: SchedulerStack`.
  3. Program `IA32_TSC_AUX` (MSR `0xC000_0103`) = `core_id` on BSP and every AP. Implement kernel `core_id()` via a single `mov rax, gs:[OFFSET_CORE_ID]` in Ring-0 (faster and universally supported, zero CPUID feature dependency), and expose `RDPID` (with `RDTSCP` fallback) only if user space ever needs advisory CPU hints.

### R7. `R_X86_64_RELATIVE` Relocation Semantics Bug in `halos-mem`
- **Current Hazard:** `crates/halos-mem/src/constructor.rs:660-664` computes:
  ```rust
  let base: u64 = match reloc.kind {
      RelocationKind::Absolute64 => 0,
      RelocationKind::Relative64 => reloc.at_virt_addr, // BUG: P + A, not B + A!
  };
  ```
  In the System V AMD64 ELF ABI, `R_X86_64_RELATIVE` (`type = 8`) is `B + A` (image load bias + addend), **not** `P + A` (`at_virt_addr + addend`, which is `R_X86_64_PC64`). On real rustc-compiled PIE/static-PIE binaries (`ET_DYN`), writing `at_virt_addr + addend` corrupts every vtable and function pointer in `.data.rel.ro`.
- **Architectural Decision:** Fix `RelocationKind::Relative64` in M0 to compute `load_bias + addend` (with `load_bias = 0` for non-PIE `ET_EXEC` and per-process ASLR `load_bias` for `ET_DYN` in M5), and update unit/regression tests in `crates/halos-mem/tests/constructor_and_rollback.rs`.

### R8. Hardware Entropy (`CapSecret`), 24-bit MAC & 32-bit Epoch Aliasing Bounds
- **Current Hazard:** `src/main.rs:162` uses `CapSecret::new([0x5A; 32])`. `halos-cap` encodes a 24-bit keyed BLAKE3 truncation (`MAC_MASK = 0x00FF_FFFF`, 1-in-16.7M blind guess) and compares epochs at 32 bits (`HALOS-MEMORY §6`).
- **Security Analysis & Hard Decision:**
  1. **Entropy:** At early boot (M0/M1), seed a kernel BLAKE3 DRBG from `RDSEED` (falling back to `RDRAND` mixed with `RDTSC` jitter across APIC calibration loops, plus `virtio-rng` in M4). On production builds, **fail closed** (refuse boot) if no hardware entropy source is present; allow deterministic seed only behind an explicit `insecure-deterministic-rng` test feature.
  2. **24-bit MAC Exposure Boundary:** Because unprivileged user code **never** supplies a raw `Capability(u128)`—only an opaque `CapSlot(u32)` index into kernel-held `CSpace`—user space has **zero forgery oracle** against the 24-bit MAC! Enforce this structurally: no unprivileged syscall may accept a raw `Capability(u128)`. On any `InvalidMac` inside a privileged command, immediately log a high-severity audit record and fault the caller.
  3. **Keyed-MAC & Future Widening:** Use **BLAKE3** (`keyed_hash` with `derive_key`-derived per-domain subkeys) as HALOS's canonical internal hash/MAC/KDF primitive—eliminating prefix-MAC/HMAC overhead with a single 7-round scalar ARX compression per check (zero SSE required in Ring 0). If high-churn deployments approach 2³² restarts per PID (e.g., 1,000 restarts/sec for ~49 days), widen internal `CSpaceEntry` storage to hold the full 64-bit `Epoch` alongside the 128-bit ABI token (eliminating 32-bit aliasing inside the kernel with zero ABI break!). Reserve SHA-256 strictly for external M6 compliance boundaries (TPM 2.0 PCRs / release `sha256sum`) if required.

### R9. Kernel TCB External-Crate Compliance & Interrupt-Safe Console
- **Current Hazard:** Root `Cargo.toml` depends on 5 external crates (`x86_64`, `spin`, `lazy_static`, `uart_16550`, `volatile`), conflicting with `HALOS-MEMORY §2` ("No external crates in the trusted base"). `src/serial.rs` acquires `SERIAL1.lock()` without disabling interrupts (guaranteed deadlock if an IRQ or `#PF` handler logs while Ring-0 holds `SERIAL1`). `src/vga_buffer.rs` writes directly to identity-mapped `0xb8000` and has a literal `b'/' => new_line()` bug.
- **Architectural Decision:**
  - Delete `src/vga_buffer.rs` immediately (PVH/cloud/serial-first; framebuffer console belongs in a user-space service if ever needed).
  - Replace `lazy_static`, `spin`, `uart_16550`, and `volatile` with ~120 lines of owned, zero-dep kernel code: `IrqSpinLock<T>` (saves/clears `RFLAGS.IF` before acquiring, restores on drop), a 40-line COM1 16550 PIO driver with lock-free panic-bypass output, and explicit `read_volatile`/`write_volatile` MMIO wrappers.
  - Formally decide via ADR-0002 whether to keep `x86_64` (strictly `default-features = false`, pinned exact version, audited) or replace the ~15 MSR/CR/port/descriptor helpers with ~250 lines of owned `core::arch::asm!`, achieving **100% zero external crates across the entire kernel + all 8 crates**. (Recommendation: replace all 5 in M0/M1—the code footprint is tiny and makes the zero-external-crate TCB claim 100% literal.)

### R10. Rune VM Vendoring, Arena Exhaustion in Long-Running Logic & `#[sentinelproc]` Contract
- **Current Hazard:** `Sentinel-Logic` runs an unbounded event loop (`on_event(ev) -> Decision`) inside a single address space backed by `ArenaGlobal` (`dealloc` is a no-op!). Under a pure monotonic bump arena, every Rune `Value`, `String`, `Vec`, or call-frame allocated per supervision event permanently consumes arena bytes until Logic hits OOM and crashes—creating an inevitable periodic crash loop even under healthy operation!
- **Architectural Decision:**
  1. **Dual-Arena + Scratch Reset or Bounded Recycling Allocator for Rune Processes:** For `HalosRune` processes (starting with `Sentinel-Logic`), back `ArenaGlobal` with a **bounded segregated-slab / bump-plus-freelist allocator confined strictly to the process's `HEAP` region** (explicitly sanctioned as a forward target in `HALOS-MEMORY §12` for long-running churn workloads, still bulk-reclaimed on process death with zero global heap). Keep pure monotonic `ProcessArena` for short-lived/bounded `HalosNative` actors and per-request scratch arenas.
  2. **VM Fuel / Instruction Budgets:** Wire Runestick's `Budget` hook (`Vm::with_budget`) to cap VM instructions per `on_event` invocation so a runaway policy script cannot starve Core event handling.
  3. **Formalize `#[sentinelproc]` Contract (`EXEC-MODEL-SPEC §5.3` Addendum):** Before coding the proc-macro in M3, publish a normative spec defining: (a) legal Rune subset inside `#[sentinelproc]` (no recursion across `await`, no unserializable host references held across suspension points); (b) deterministic field ordering & alignment of the hoisted flat-state struct immediately following `FrameHeader`; (c) fixed-tag canonical serialization (reusing `halos-abi::wire` rules) so `Frame` capture/rehydration is byte-identical across `HalosNative` and `HalosRune(Stackless)`.

### R11. Core-Recovery Boot-Image Measurement & Topology Reconciliation (`SENTINEL §6.3`)
- **Current Hazard:** `SENTINEL §6.3` states that if Sentinel-Core faults, the kernel rebuilds Core from a known-good measured boot image and re-delivers outstanding fault events, with "no kernel state lost, because none of it was held by Sentinel." **Architectural gap:** `Topology` (`Domain`/`Group`/`Node`/`Edge`) lives *inside* Sentinel-Core's user-space memory! When Core crashes and restarts fresh, its in-memory `Topology` is empty—so the very first re-delivered `FaultNotification` for an already-running process will fail with `TopologyError::NodeNotFound`!
- **Architectural Decision:**
  1. **Measured Immutable Core Boot Image:** At boot (before activating any user process), the kernel pins the `sentinel-core.elf` physical pages in read-only kernel memory, computes its **BLAKE3** digest using `halos-hash`, and records `(phys_range, len, blake3_digest)` in write-once boot state. On `SentinelFaultEvent`, the kernel re-verifies the digest before reconstructing Core under `core_epoch.checked_next()` with a freshly minted `CapClass::SENTINEL_CORE` CSpace.
  2. **Two-Layer Topology Recovery:**
     - Add a privileged read-only kernel primitive `OpSelector::QueryProcessTable` (gated by `CAP_OBSERVE`) returning the live `(pid, epoch, domain, ProcessState, entry_endpoint)` snapshot so a freshly recovered Core immediately reconciles live kernel processes.
     - Persist structural edges/groups (`Link`, `Monitor`, `DependsOn`, `Group`) either in a Core-owned append-only journal checkpoint (in `halos-vfs-svc` once M4 lands) or via Logic re-asserting its supervision topology (`LinkProcesses`, `MonitorProcess`, `DefineRestartScope`) upon receiving `CoreFactEvent::SentinelFaulted` during reconnect.

### R12. Deployment Targets: Xen PVH MicroVMs (Tier-1) vs. Bare-Metal UEFI (Tier-2)
- **Current State:** `src/boot/mod.rs` and `linker/pvh.ld` implement Xen x86/HVM PVH direct boot (`XEN_ELFNOTE_PHYS32_ENTRY`).
- **Architectural Decision:**
  - **Tier-1 Production Target (M1–M6):** **Xen PVH Direct Boot** — natively supported with zero bootloader overhead by **Firecracker**, **Cloud Hypervisor**, **Xen PVH DomU**, and **QEMU/KVM** (`-kernel`). This aligns HALOS directly with modern cloud microVM / edge appliance deployments and keeps CI/CD millisecond-fast.
  - **Tier-2 Production Target (M6):** **Bare-Metal UEFI x86_64** via a thin, separate boot loader crate (`boot/halos-uefi-loader`) that exits boot services, establishes the exact same higher-half + direct-map page tables, and jumps to the exact same `kernel_main(boot_info: &'static BootInfo)` entry point. Decouple `src/boot/pvh_info.rs` behind a platform-neutral `BootInfo` struct in M0 so the kernel core never depends on PVH-specific layouts.

---

## 3. Phased Milestone Roadmap (M0 → M6)

```mermaid
flowchart LR
    M0["M0: Baseline Hardening & Alignment"] --> M1["M1: Ring-3 Isolation & Preemption"]
    M1 --> M2["M2: First Live Multi-Process System"]
    M2 --> M3["M3: Sentinel-Logic & Rune Substrate"]
    M2 --> M4["M4: SMP, Hardware I/O & Persistent VFS"]
    M3 --> M5["M5: Frame Rehydration, Formal Proofs & Hardening"]
    M4 --> M5
    M5 --> M6["M6: Production Deployment & Ops"]
```

---

### Milestone M0: Baseline Hardening & Pre-M1 Architectural Alignment
**Goal:** Eliminate repository portability blockers, spec/code drifts, stack-pressure hazards, and test-only shortcuts before landing Ring-3 MMU & context-switch code.

| Deliverable | Crate / Module Owner | Dependencies |
|---|---|---|
| Portable `.cargo/config.toml` (relative linker script via `build.rs` `cargo:rustc-link-arg=-T...`), dated nightly pin in `rust-toolchain.toml`, portable `scripts/verify_halos_env.sh` | Root repo, `build.rs`, `scripts/` | None |
| GitHub Actions CI (`.github/workflows/ci.yml`): Tier-1 host tests (all 8 crates), Tier-2 `clippy -D warnings`, Tier-3 `x86_64-halos.json` `no_std` check, Tier-4 `miri` on all pure crates, QEMU PVH `kernel-test` | `.github/workflows/` | Portable config |
| Enable `IA32_EFER.NXE` (bit 11) + `CR0.WP` (bit 16) in `_pvh_start32`; remove `src/vga_buffer.rs`; replace `src/serial.rs` with zero-dep `IrqSpinLock` + COM1 driver; remove unused external crates from root `Cargo.toml` (ADR-0002) | `src/boot/mod.rs`, `src/serial.rs`, `Cargo.toml` | None |
| Wire all kernel crates (`halos-abi`, `halos-cap`, `halos-mem`, `halos-ipc`, `halos-rt`) into root `[dependencies]` (not `[dev-dependencies]`); split `halos-abi` feature into `manifest` (Berth+Core+Kernel) and `kernel-cmd` (Core+Kernel); tighten `RegionAttrs::decode` to reject unknown bits | `Cargo.toml`, `crates/halos-abi` | None |
| Fix `R_X86_64_RELATIVE` formula (`load_bias + addend`, not `at_virt_addr + addend`); refactor `ManifestBuf` pass-by-reference / out-parameter APIs; eliminate 2 MiB `MAX_STAGED_FRAMES = 512` stack-array cap | `crates/halos-mem`, `crates/halos-berth`, `crates/halos-sentinel-core` | None |
| Unify `CSpace` ownership under kernel `ProcessControlBlock` facade (`src/kernel/pcb.rs`); introduce platform-neutral `BootInfo` abstraction over `PvhBootInfo`; gate `FrameAllocator` behind `halos-rt` `kernel-frame-alloc` feature | `src/boot/`, `src/kernel/`, `crates/halos-rt` | None |
| Hardware entropy bootstrap (`RDSEED`/`RDRAND` + TSC jitter BLAKE3 DRBG) seeding `CapSecret` (replacing `[0x5A; 32]`) | `src/arch/entropy.rs`, `crates/halos-cap` | None |

**M0 Exit Gates & Verification Proofs:**
1. Fresh clone in a clean container at an arbitrary directory path passes `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo kernel-build`, `cargo kernel-test`, and `miri` with zero manual path edits.
2. `git grep '\[0x5A; 32\]'` returns zero hits in non-test kernel paths; `CapSecret` varies across consecutive QEMU boots.
3. Unit test proves `R_X86_64_RELATIVE` writes `load_bias + addend` across page boundaries, and `construct_address_space` succeeds with > 1,024 frames (> 4 MiB arena) using < 8 KiB kernel stack.
4. `halos-berth` compiles with `halos-abi` feature `manifest` only and cannot reference `KernelCommand`.

---

### Milestone M1: Real Ring-3 Isolation & Preemptive Execution
**Goal:** Transition from a Ring-0 identity-mapped test harness to a real higher-half microkernel executing isolated Ring-3 code with hardware W^X, hardware fault delivery to `FaultNotification`, `SYSCALL` dispatch, preemptive APIC timer scheduling, and Core recovery.

*(Note: Directly integrates and completes the in-flight x86_64 hardware `PageMapper` + GDT/TSS/IDT + `SYSCALL`/MSR bring-up.)*

| Deliverable | Crate / Module Owner | Dependencies |
|---|---|---|
| Higher-half linker script (`0xFFFF_FFFF_8000_0000`, `-2 GiB`) + 32→64 trampoline establishing direct-map (`0xFFFF_8000_0000_0000`) + 4 KiB strict W^X kernel mappings + guard-bounded boot stack | `linker/pvh.ld`, `src/boot/mod.rs` | M0 (`NXE`, `WP`) |
| Real PVH E820 → `FrameAllocator` bootstrap (reserving `0..1 MiB`, kernel image, PVH `HvmStartInfo`/`memmap`/`modlist`, ACPI tables, and frame-bitmap pages) | `src/mm/phys.rs`, `crates/halos-rt` | Higher-half direct-map |
| Production `X86_64PageMapper` implementing `halos_mem::PageMapper`: 4-level PML4/PDPT/PD/PT, `P/W/U/NX` translation from `Protection`, kernel-half `PML4[256..512]` cloning, `invlpg`, intermediate PT frame reclamation in `destroy_root` | `src/mm/x86_64_mapper.rs`, `crates/halos-mem` | Physical `FrameAllocator` |
| Full GDT (Kernel CS/DS, User DS3/CS3 ordered for `SYSRETQ`, 16-byte TSS64) + per-CPU TSS (`RSP0`, IST1 `#DF`, IST2 `#NMI`, IST3 `#MC`) + `PerCpu` block on `IA32_GS_BASE` / `IA32_KERNEL_GS_BASE` | `src/arch/gdt.rs`, `src/arch/percpu.rs` | Higher-half kernel |
| Production IDT (`#DE`, `#UD`, `#DF`, `#GP`, `#PF`, `#SS`, `#XM`, LAPIC timer, spurious IRQ): Ring-3 faults halt offending PID immediately and emit exact-once `KernelEvent::Fault(FaultNotification)` with real `RIP`, `CR2`, and `TSC` timestamp; kernel-mode faults during `copy_from_user`/`copy_to_user` hit fixup table, else panic | `src/arch/idt.rs`, `crates/halos-ipc` | GDT/TSS, unified PCB |
| `SYSCALL`/`SYSRETQ` MSR initialization (`EFER.SCE`, `STAR`, `LSTAR`, `FMASK`), `SWAPGS` entry/exit stub, canonical-RIP check before `SYSRETQ` (fallback to `IRETQ` if non-canonical), and `SENTINEL §5.3.1` register dispatcher (`RAX`, `RDI/RSI/RDX/R10/R8/R9` → `RAX/RDX`) | `src/arch/syscall.rs`, `crates/halos-abi` | GDT/TSS, `PerCpu` |
| Ring-3 `IRETQ` cold-start & resume trampoline + per-core guard-bounded `SchedulerStack` (`ExecModel::Stackless`) + persistent `ProcessStack` (`ExecModel::Stackful`) + full GPR & FXSAVE/XSAVE context switch for preempted processes | `src/arch/context.rs`, `src/sched/` | `X86_64PageMapper`, IDT |
| Local APIC timer (one-shot / TSC-deadline calibrated via PIT/CPUID) + time-slice preemption wired into the O(1) **Bitmap Queue Scheduler** (`BitmapRunQueue`, 64 priority levels, `trailing_zeros` dequeue, strict per-level FIFO) | `src/arch/apic.rs`, `crates/halos-ipc` | IDT, context switch |
| Kernel Core-recovery primitive (`SENTINEL §6.3`): BLAKE3 measured immutable Core boot image, `SentinelFaultEvent` handler reconstructing Core under `core_epoch + 1`, `OpSelector::QueryProcessTable` reconciliation primitive | `src/kernel/core_recovery.rs`, `crates/halos-abi` | `X86_64PageMapper`, `halos-cap` |

**M1 Exit Gates & Verification Proofs:**
1. **Hardware W^X Proof (QEMU KVM + TCG):** A Ring-3 test process mapped via `construct_address_space` attempts (a) writing to its `ReadExecute` `.text` page, (b) executing from its `ReadWrite` `HEAP` page, (c) touching its unmapped `GUARD` page, and (d) executing `ud2` (`#UD`). Each triggers a real hardware `#PF` or `#UD`, halts the process with zero subsequent instructions, emits exact-once `FaultNotification` with exact `instruction_pointer`, and leaves kernel state uncorrupted.
2. **Hardware Isolation Proof:** Process A attempts to read Process B's virtual address and kernel higher-half address (`0xFFFF_FFFF_8000_0000`) -> hardware `#PF` (user/supervisor violation); `CR3` switches cleanly between A and B.
3. **Preemption & Bitmap Queue Determinism Proof:** Multiple Ring-3 processes across distinct priority classes and within the same priority class run under LAPIC timer preemption; `BitmapRunQueue` dispatches highest-priority runnable process in strict O(1) (`trailing_zeros`) and rotates equal-priority processes in exact FIFO round-robin order with bounded latency.
4. **Zero-Leak Teardown Proof:** 1,000 consecutive `construct -> activate -> Ring-3 run -> hardware fault -> destroy` cycles return `frame_alloc.free_frame_count()` to the **exact** initial frame count (including all PML4/PDPT/PD/PT intermediate frames!).

---

### Milestone M2: First Live Multi-Process System (`Init → Sentinel-Core → Berth → User Stackless Process`)
**Goal:** Run the complete v0.5.0 three-actor architecture (**Kernel ↔ Sentinel-Core ↔ Berth ↔ User Application**) in separate hardware-isolated Ring-3 address spaces, booted from real PVH modules, with zero in-kernel ELF parsing or supervision logic.

| Deliverable | Crate / Module Owner | Dependencies |
|---|---|---|
| PVH `modlist_paddr` boot-module loader (CPIO/HALOS-bundle archive passed via QEMU `-initrd` / Firecracker initrd) mounting immutable `IMAGE_READ` capabilities for `sentinel-core`, `berth`, and initial apps | `src/boot/modules.rs`, `tools/mkinitrd` | M1 (`BootInfo`, `X86_64PageMapper`) |
| Cross-address-space copy-only IPC: kernel `copy_from_user`/`copy_to_user` + Tier-A (512 B inline) and Tier-B (up to 64 KiB capability-scoped immutable transfer buffer for `ManifestBuf` / `ConstructAddressSpace`) | `src/kernel/ipc_bridge.rs`, `crates/halos-ipc` | M1 (`SYSCALL`, `#PF` fixup) |
| User-space `halos-rt` syscall layer (`syscall_send`, `syscall_recv`, `syscall_cap_invoke`, `syscall_trace`, `syscall_yield`), `SyscallEndpointPoller` implementing `EndpointPoller`, and `_start` / state-0 `StartRecord` + `ArenaGlobal` init glue | `crates/halos-rt/src/syscall.rs`, `crates/halos-rt/src/rt_start.rs` | M1 (`SYSCALL`) |
| User-space target spec (`x86_64-unknown-halos-user.json`: SSE2 enabled, SysV red zone intact, static `ET_EXEC` / `ET_DYN`, linker script emitting `.note.halos` `PT_NOTE`) | `targets/x86_64-unknown-halos-user.json`, `linker/user.ld` | M0 |
| `halos-native` rustc coroutine lowering prototype + `.note.halos` emitter (Rust proc-macro / build-time crate `halos-app-macro` computing `size_of::<RootFuture>()` into `.note.halos` `root_frame_size`, wiring `FrameHeader.poll_entry` to `Future::poll` trampoline) | `crates/halos-app-macro`, `crates/halos-rt` | User-space target |
| Standalone Ring-3 binaries: `services/sentinel-core`, `services/berth`, and `apps/echo-stackless` (stackless `HalosNative` actor) | `services/sentinel-core/`, `services/berth/`, `apps/echo-stackless/` | User `halos-rt`, Tier-B IPC |
| Minimal Kernel `Init` bootstrapper: measures & constructs `sentinel-core` directly from its boot-module ELF (using a minimal boot manifest pre-baked into the signed boot bundle so the kernel **never** embeds an ELF parser!), mints `CAP_SENTINEL_CORE`, activates Core, and hands control to user space | `src/kernel/init.rs` | Core-recovery, PVH modules |

*(Architectural Integrity Note: Pre-baking a fixed-format `ManifestBuf` alongside the signed `sentinel-core` boot image in the initrd preserves `SENTINEL §3` ("no binary parsing outside Berth") literally—even at Ring-0 boot, the kernel parses zero ELF headers!)*

**M2 Exit Gates & Verification Proofs:**
1. **Full Live 3-Actor Ring-3 Walkthrough (QEMU KVM):** Boot HALOS with `-initrd halos-bundle.img` → Kernel constructs & activates `sentinel-core` → Core starts `berth` → Core sends `ParseImage` over real Ring-3 IPC → Berth parses `echo-stackless.elf` (`.note.halos` `HalosNative`) and returns wire-encoded `ImageParsed` → Core validates and invokes `ConstructAddressSpace` syscall → Kernel constructs & activates `echo-stackless` → proactive state-0 poll runs to first `endpoint_recv().await` → IPC ping-pong succeeds across two isolated CR3 address spaces.
2. **Fault & Restart Proof:** Trigger deliberate `#PF` inside `echo-stackless` → Kernel emits exact-once `FaultNotification` to Ring-3 `sentinel-core` → Core tears down epoch `0`, reconstructs under epoch `1`, rebinds CSpace slots, activates → `echo-stackless` resumes serving requests; replay of epoch `0` capability fails with `SyscallStatus::StaleEpoch`.
3. **Berth Compromise Containment Proof:** Feed malformed/hostile ELF64 (W^X segment, overlapping segments, `PT_INTERP`, invalid `.note.halos`) to Ring-3 `berth`; even if Berth crashes or returns a forged manifest, Core + Kernel reject it with zero memory mutation, and Berth is cleanly restarted by Core.
4. **Live Core-Recovery Proof:** Inject a fault into Ring-3 `sentinel-core` itself → Kernel detects `SentinelFaultEvent`, re-verifies the BLAKE3 digest of the immutable Core boot image, reconstructs Core under `core_epoch + 1`, Core calls `QueryProcessTable` to reconcile `echo-stackless` and `berth`, and resumes supervising already-running processes with zero downtime of `echo-stackless`.

---

### Milestone M3: Sentinel-Logic & the Rune Substrate
**Goal:** Bring up the normative v0.5.0 Rune policy & program substrate (`EXEC-MODEL §5`, `SENTINEL §4.2, §4.4`), making supervision policy genuinely authored in `policy.rn`, hardware-isolated in its own address space, hot-swappable at runtime, and unified with `HalosNative` on the stackless `Frame`.

| Deliverable | Crate / Module Owner | Dependencies |
|---|---|---|
| Vendor Runestick Core VM (`Vm`, `Unit`, value model, `rune-alloc` fallible collections) compiling `#![no_std]` + `alloc` (`default-features = false`, `panic = abort`, zero `rune-modules`) | `crates/halos-rune-vm/` | M2 (`halos-rt`, user target) |
| Bounded recycling allocator inside `HEAP` region for long-running Rune VM processes (`ArenaRecycler` implementing `GlobalAlloc`, zero escape outside `HEAP` region, bulk-reclaimed on teardown) + VM instruction-budget (`fuel`) enforcement | `crates/halos-rt/src/recycler.rs`, `crates/halos-rune-vm` | M2 (`ArenaGlobal`) |
| Build-host AOT compiler CLI (`tools/halos-runec`): compiles `.rn` sources + `#[sentinelproc]` macros on the build host into serialized Runestick `Unit` blobs packaged into ELF64 + `.note.halos` (`HALOS_NOTE_ABI_TAG_RUNE_STACKLESS` or `HALOS_NOTE_ABI_TAG_RUNE_STACKFUL`) | `tools/halos-runec/` | `halos-berth` note schema |
| Normative `#[sentinelproc]` proc-macro specification + implementation (`tools/halos-sentinelproc-macro`): AST transform hoisting live-across-await locals into one flat-state struct directly after `FrameHeader`, generating match-arm resume thunk; compile-time rejection of recursion/non-serializable state across suspension points | `docs/v0.5.0/SENTINELPROC-CONTRACT.md`, `tools/halos-sentinelproc-macro/` | `halos-runec` |
| Exhaustive 4-function `bound_native` FFI module (`propose_restart`, `propose_teardown`, `cap_invoke`, `trace`) + compile-time `invoke!` CSpace-slot-bounds macro (`SENTINEL §4.4`) | `crates/halos-rune-host/` | M2 (`halos-rt` syscalls) |
| `services/sentinel-logic` native Rust host harness (async `halos-rt::Reactor` over Core IPC endpoint calling synchronous `fn on_event(ev) -> Decision` in `policy.rn`) + OTP supervision trees (`one_for_one`, `one_for_all`, `rest_for_one`, max-restarts-in-window intensity counters, escalation) | `services/sentinel-logic/`, `policy/default_policy.rn` | `halos-rune-vm`, `halos-rune-host` |
| Live Policy Hot-Swap protocol: Core swaps `sentinel-logic` to a new AOT-compiled `Unit` via standard parse/validate/construct/activate + `RebindCapabilities` without interrupting supervised workloads | `services/sentinel-core`, `services/sentinel-logic` | M2 Core lifecycle |

**M3 Exit Gates & Verification Proofs:**
1. **Audit Surface Gate:** Automated CI check verifies `bound_native` exposes **strictly** the 4 normative functions (`propose_restart`, `propose_teardown`, `cap_invoke`, `trace`) and zero `rune-modules` / host I/O crates exist in the `sentinel-logic` dependency graph.
2. **Compile-Time Slot-Bounds Gate:** `invoke!(slot = 64, ...)` (`>= MAX_CSPACE_SLOTS`) fails to compile at build host time; valid `invoke!` compiles and invokes `cap_invoke` through `halos-abi`.
3. **OTP Supervision & Containment Proof (QEMU KVM):** Under `policy.rn`, crash a worker in a `one_for_all` group → Logic proposes group restart → Core restarts all group members under fresh epochs. Exceed restart intensity threshold → Logic escalates to parent domain teardown.
4. **Logic Crash & Live Hot-Swap Proof:** Inject a fault or OOM/fuel-exhaustion inside `sentinel-logic` → already-running user services remain uninterrupted (Core enters safe degraded relay mode) → Core hot-swaps a new `policy_v2.rn` `Unit` via `RebindCapabilities` → new supervision rule takes effect live with zero kernel reboot and zero worker downtime.
5. **Sustained Event Endurance Proof:** Drive 100,000 `on_event` supervision cycles through `sentinel-logic` under a 4 MiB `ResourceBudget.arena_bytes` ceiling with flat steady-state memory usage (no monotonic arena exhaustion).
6. **Dual-Flavour Rune Proof:** Run both a `HalosRune(Stackful)` app (exercising persistent `ProcessStack` + auxv handoff) and a `HalosRune(Stackless)` `#[sentinelproc]` app in isolated Ring-3 address spaces.

---

### Milestone M4: SMP, Hardware I/O & Persistent Storage
**Goal:** Scale HALOS from single-core in-memory microkernel to a multi-core SMP operating system with capability-scoped user-space device drivers and durable persistent storage.

| Deliverable | Crate / Module Owner | Dependencies |
|---|---|---|
| ACPI RSDP/XSDT/MADT parser (`src/arch/acpi.rs`) enumerating LAPICs, IOAPICs, interrupt overrides, and DMAR (VT-d) tables | `src/arch/acpi.rs` | M1 (`BootInfo`, direct-map) |
| SMP AP bring-up (16-bit SIPI trampoline at low physical page, per-AP GDT/IDT/TSS/`PerCpu`/`IA32_TSC_AUX`/`SYSCALL` MSRs, `ADR-0001` `Release`/`Acquire` publication barrier for `FrameAllocator` & global state) | `src/arch/smp.rs`, `src/boot/ap_trampoline.S` | ACPI MADT, M1 `PerCpu` |
| Wire real `halos-rt::core_id()` (GS-relative in kernel / `RDPID`+`RDTSCP` fallback); per-core `RunQueue`s + `PlacementHint::preferred_core` + work stealing; eliminate global kernel lock in favor of lock-ordered per-PCB / per-endpoint / per-core locks | `crates/halos-rt`, `crates/halos-ipc`, `src/sched/` | AP bring-up |
| Cross-core TLB shootdown IPIs (`IPI_TLB_SHOOTDOWN` vector + per-CPU ack barrier + 12-bit PCID management) invoked before frame reclamation in `destroy_process` | `src/mm/tlb.rs`, `src/mm/x86_64_mapper.rs` | AP bring-up, LAPIC IPI |
| Capability-scoped Hardware I/O Primitives: `CAP_MMIO` (physical MMIO range mapped UC into driver address space), `CAP_IRQ` (MSI-X / IOAPIC vector routed as async kernel notification to driver's IPC endpoint), `CAP_DMA` (pinned physically-contiguous DMA buffer capability + Intel VT-d / AMD-Vi IOMMU per-domain page tables where available) | `crates/halos-cap`, `crates/halos-mem`, `src/arch/iommu.rs`, `src/kernel/io_caps.rs` | M1 `X86_64PageMapper`, ACPI DMAR |
| User-space PCIe enumerator + VirtIO 1.2 drivers: `services/virtio-blk` (block read/write/flush), `services/virtio-net` (RX/TX virtqueues), `services/virtio-rng` (entropy feed), `services/virtio-console` (structured log stream) | `services/virtio-blk/`, `services/virtio-net/`, `services/virtio-rng/` | Hardware I/O caps, M2 IPC |
| Persistent Ring-3 `services/vfs-svc`: wraps `halos-vfs-svc` over `virtio-blk` IPC with **4 KiB blocks**, WAL checkpointing/compaction (preventing unbounded WAL growth), `VIRTIO_BLK_T_FLUSH` durability barriers on `CommitTx`, and cold-boot WAL recovery | `crates/halos-vfs-svc`, `services/vfs-svc/` | `virtio-blk`, Tier-B IPC |

**M4 Exit Gates & Verification Proofs:**
1. **SMP Correctness Proof (QEMU KVM `-smp 4`):** All 4 cores boot, publish `FrameAllocator` across `Release`/`Acquire`, run parallel Ring-3 construct/fault/teardown storms + cross-core IPC ping-pong with zero deadlocks, zero double-allocated frames, and zero stale-TLB reads.
2. **IOMMU / Driver Isolation Proof:** Crash or corrupt `services/virtio-blk` mid-I/O → kernel halts driver, masks its IRQ/DMA mappings, Sentinel-Core restarts `virtio-blk` under `epoch + 1`, in-flight clients recover cleanly, and kernel/other processes suffer zero corruption.
3. **Persistent Crash-Consistency Proof:** Mount a persistent raw disk image in QEMU (`-drive file=disk.img,if=none,id=d0 -device virtio-blk-pci,drive=d0`), run mixed `WriteFile`/`CreateSnapshot`/`DeleteFile` workload in Ring-3 `vfs-svc`, hard-kill QEMU (`SIGKILL`) at randomized points during WAL commit, reboot QEMU, and verify `vfs-svc` recovers exact Merkle root + passes `scrub().is_clean()` + `verify_invariants().is_ok()` across 100 power-cut iterations.

---

### Milestone M5: Stackless Continuation Capture, Rehydration, Migration & Security Hardening
**Goal:** Deliver HALOS's signature fault-tolerance capabilities (position-independent `Frame` capture/rehydration/migration across both stackless producers) alongside formal verification (`SENTINEL §9`, `ADR-0001`) and production CPU/crypto hardening.

| Deliverable | Crate / Module Owner | Dependencies |
|---|---|---|
| Stackless `Frame` Capture & Rehydration (`EXEC-MODEL §7`, `HALOS-MEMORY §12`): kernel `OpSelector::CaptureFrame` (only valid on suspended/parked stackless process where running stack is empty) + `ConstructAddressSpace` rehydration mode copying captured `Frame` bytes into fresh `(pid, epoch + 1)` arena + `RebindCapabilities` slot rebinding (zero pointer fix-up!) | `crates/halos-abi`, `crates/halos-mem`, `crates/halos-ipc`, `services/sentinel-core` | M2 (`HalosNative`), M3 (`HalosRune(Stackless)`) |
| Cross-core Suspended-Frame Migration: migrate suspended `HalosNative` and `HalosRune(Stackless)` frames between CPU run queues without moving any native stack | `src/sched/`, `crates/halos-ipc` | M4 SMP, `Frame` capture |
| Checkpoint-to-VFS Supervision Policy: `policy.rn` periodically snapshots critical stackless actor `Frame`s to `services/vfs-svc` and rehydrates from last verified Merkle checkpoint on crash | `policy/`, `services/vfs-svc` | M3, M4, `Frame` capture |
| `ADR-0001` Mechanical Concurrency Proofs: `#[cfg(loom)]` atomic shims + exhaustive `loom` tests for `FrameAllocator` tail-seal publication (`Release`/`Acquire`) and `ProcessArena` CAS loops; `proptest` suites for `ProcessArena`, `WireCodec`, `halos-mem`, and `halos-vfs-svc` WAL | `crates/halos-rt`, `crates/halos-abi`, `crates/halos-mem`, `crates/halos-vfs-svc` | M0 CI |
| Continuous Coverage-Guided Fuzzing (`cargo-fuzz` / libFuzzer): fuzz targets for `halos-berth::parse_elf64`, `halos-abi::wire::WireCodec`, `halos-vfs-svc::wal::replay_committed`, and kernel syscall argument decoding | `fuzz/` | M0 |
| Formal TLA+ & **Alloy** Specifications (`SENTINEL §9`): TLC temporal/liveness models in `specs/tla/` (`Lifecycle.tla`, `ConstructorAtomicity.tla`, `CapFlow.tla`, `CoreRecovery.tla`) **plus Alloy relational models** in `specs/alloy/` (`CSpaceIsolation.als`, `TopologyInvariants.als`, `RegionOwnership.als`) exhaustively checking structural capability-graph confinement, non-overlapping region ownership, acyclic `DependsOn` topology, and zero-authority Berth isolation across bounded universes | `specs/tla/`, `specs/alloy/` | M2, M3 |
| Hardware CPU & Cryptographic Hardening: `CR4.SMEP`, `CR4.SMAP` (`STAC`/`CLAC` strictly scoped to `copy_from_user`/`copy_to_user`), `CR4.UMIP`; KPTI dual-root PML4 (Meltdown); Spectre v1 `lfence` speculation barriers on `CapSlot`/`RegionId` table lookups; Spectre v2 IBRS/IBPB/retpoline; MDS `VERW` on Ring-3 return; PIE/ASLR per-restart load bias (`HALOS-MEMORY §12`); full 64-bit internal `CSpaceEntry` epoch alongside `halos-hash` BLAKE3 keyed MACs | `src/arch/`, `src/mm/`, `crates/halos-cap`, `crates/halos-mem` | M1, M4 |

**M5 Exit Gates & Verification Proofs:**
1. **Producer-Agnostic Rehydration Proof:** Both a `HalosNative` stateful counter/actor and a `HalosRune(Stackless)` `#[sentinelproc]` actor advance to state `N`, checkpoint their `Frame`, suffer an injected crash, and rehydrate into a brand-new `(pid, epoch + 1)` address space at a **different ASLR base address**—resuming deterministically at state `N` with zero state loss and zero pointer fix-up.
2. **Formal & Fuzzing Gates:**
   - All 4 TLA+ models pass TLC with zero invariant or liveness violations, and all Alloy structural models (`CSpaceIsolation.als`, `TopologyInvariants.als`, `RegionOwnership.als`) produce zero counterexamples up to scope 12.
   - `loom` proves missing `Release`/`Acquire` fails and present `Release`/`Acquire` passes exhaustively.
   - 24-hour `cargo-fuzz` corpus runs across Berth, WireCodec, and WAL yield zero panics, zero OOMs, and zero UB.
3. **Hardening Verification Gate:** QEMU/KVM security self-test confirms `SMEP` faults on Ring-0 jump to Ring-3 page, `SMAP` faults on unbracketed Ring-0 read of Ring-3 page, `UMIP` faults on Ring-3 `SGDT`/`SIDT`, and KPTI hides kernel direct-map in Ring-3 `CR3`.

---

### Milestone M6: Production Deployment & Operations
**Goal:** Package, sign, observe, chaos-qualify, and operate HALOS on real hypervisor and bare-metal production targets.

| Deliverable | Crate / Module Owner | Dependencies |
|---|---|---|
| Tier-1 MicroVM Packaging: tested boot configs, kernel+initrd bundles, and automated smoke suites for **Firecracker**, **Cloud Hypervisor**, **Xen PVH DomU**, and **QEMU/KVM** | `deploy/firecracker/`, `deploy/cloud-hypervisor/`, `deploy/xen/` | M4 (`virtio-*`), M5 |
| Tier-2 Bare-Metal **UEFI x86_64** Bootloader (`boot/halos-uefi-loader`): normalizes UEFI MemoryMap, GOP/serial, ACPI RSDP, and ESP-loaded initrd into HALOS `BootInfo` and jumps into higher-half `kernel_main` | `boot/halos-uefi-loader/` | M0 (`BootInfo`), M1 |
| Reproducible Signed Builds & Measured Boot: deterministic toolchain/cargo build (`SOURCE_DATE_EPOCH`, vendored/zero-dep lockfile), Ed25519 signing of boot bundles & `policy.rn` `Unit` artifacts, boot-time signature verification in `Init` and `Sentinel-Core` before `ConstructAddressSpace` | `tools/halos-sign/`, `services/sentinel-core`, `src/kernel/init.rs` | M2, M3 |
| Deterministic Crash-Replay & Telemetry Pipeline: streaming `AuditRing<TraceRecord>` export over VirtIO-console / VirtIO-net (UDP/structured binary frames), structured crash-dump capture (faulted `Frame` + `FaultNotification` + registers), and offline replay/debugger CLI `tools/halos-trace-replay` | `services/telemetry-svc/`, `tools/halos-trace-replay/` | M4 (`virtio-net`/`console`), M5 |
| Automated Chaos & 72-Hour Soak Qualification CI: continuous fault-injection runner (random Ring-3 `#PF`/`#GP`/`#UD` storms, OOM/arena pressure, `berth` crash loops, `sentinel-logic` OOM/fuel kills, `sentinel-core` fault injection, VirtIO-blk torn writes) | `tests/chaos-soak/` | M4, M5 |
| Operations & Release Engineering: frozen ABI v1.0.0 compatibility policy, rolling zero-downtime `policy.rn` hot-swap runbook, TCB LOC & external-crate audit gate, incident crash-replay runbook | `docs/ops/` | All above |

**M6 Exit Gates & Verification Proofs:**
1. **Reproducibility Gate:** Two independent builds on different Linux hosts produce **bit-for-bit identical** SHA-256 hashes for `halos-kernel.elf` and `halos-bundle.img`; unsigned or tampered modules are rejected before `ConstructAddressSpace`.
2. **Multi-Target Boot Gate:** The identical signed PVH image boots cleanly and passes the full supervision + VFS + network smoke suite on **QEMU/KVM**, **Firecracker**, and **Cloud Hypervisor**; the UEFI wrapper passes on OVMF + physical x86_64 test hardware.
3. **72-Hour Chaos & Soak Gate:** Under continuous randomized fault injection (≥ 10 injected faults/minute across workers, Berth, Logic, Core, and VirtIO-blk), the system achieves:
   - **0** kernel panics or unrecovered deadlocks,
   - **0** leaked physical frames (`free_frame_count` conservation within exact active-process bounds),
   - **0** `verify_invariants()` failures across Kernel, Core, and VFS,
   - **P99 worker restart MTTR < 10 ms** and **P99 Sentinel-Core recovery MTTR < 50 ms**.
4. **TCB Audit Gate:** Kernel + `halos-abi` + `halos-cap` + `halos-mem` + `halos-ipc` + `halos-sentinel-core` maintain zero external runtime crates and documented, line-audited `unsafe` blocks strictly confined to `src/arch/`, `src/mm/`, and `crates/halos-rt/`.

---

### Milestone M7 — Capability-Scoped DTrace Observability (`HTrace`)

**Goal:** Deliver DTrace-class live production observability (static SDT/USDT probes, lock-free per-CPU capture, Rune predicates, and log2 `quantize` histograms) while strictly preserving hardware W^X (zero `.text` patching), zero Ring-0 bytecode execution, capability-scoped confinement, and `leaked_frames == 0`. See normative [HTRACE-SPEC-v0_5_0.md](HTRACE-SPEC-v0_5_0.md).

| Deliverable | Crate / Module Owner | Dependencies |
|---|---|---|
| Wave 1 — Domain-Separated `CSpaceKind::Trace` Capability (`TraceClass`, bijective `TraceScope::{System, Process, Domain}`, 4th BLAKE3 subkey `"HALOS-v0.5.0-CAP-MAC-TRACE"`, 64-bit `full_epoch` & `RebindCapabilities`) | `crates/halos-cap/`, `crates/halos-ipc/` | M5 (64-bit epoch) |
| Wave 1 — HTrace Syscall ABI (`cap_invoke::MINT_TRACE_CAP = 12`, `TRACE_CONFIGURE = 13`, `TRACE_DRAIN = 14`) & Pure Core Crate (`ProbeProvider`, 64 B `ProbeEvent`, lock-free SPMC `PerCpuTraceRing<SLOTS>`, DTrace `AggregationTable` with 64-bucket log2 `quantize`) | `crates/halos-abi/`, `crates/halos-trace/` | M0, M5 |
| Wave 1 — Minimal Ring-0 HTrace Engine (static `.bss` per-CPU rings, `Ordering::Relaxed` disabled fast path, per-consumer non-destructive cursors, static SDT/USDT instrumentation across `SYSCALL`, `IPC`, `SCHED`, `CAP`, `FAULT`, `LIFECYCLE`, `USDT`, and 4-vCPU SMP kernel tests) | `src/kernel/htrace.rs`, `src/kernel/ipc_bridge.rs`, `src/kernel/pcb.rs`, `src/arch/idt.rs`, `src/kernel_tests.rs` | M4 (SMP), M5 (W^X/CR4) |
| Wave 2 — Ring-3 `services/trace-svc` (drains via `TRACE_DRAIN`, evaluates fuel-bounded Rune predicates in Ring 3, computes `AggregationTable` histograms) & Offline `tools/halos-trace-replay` CLI | `services/trace-svc/`, `tools/halos-trace-replay/` | M3 (Rune VM), M7 Wave 1 |

**M7 Exit Gates & Verification Proofs:**
1. **Capability & Scope Confinement Gate:** Cross-kind MAC forgery rejected across all 4 domains (`Memory`, `Authority`, `DeviceIo`, `Trace`); `Process`/`Domain`-scoped caps denied `TRACE_CONFIGURE`; `TRACE_DRAIN` leaks zero cross-PID/cross-domain events; `RebindCapabilities` and 64-bit epochs immediately revoke stale `Trace` caps.
2. **SMP Lock-Free Ring & Miri Gate:** `halos-trace` passes `cargo miri test` under concurrent SPMC wraparound with exact `read + missed == emitted` conservation; 4-vCPU bare-metal SMP QEMU tests verify parallel multi-core emission, independent non-destructive consumers, exact overflow drop accounting, and `leaked_frames == 0`.
3. **Hardware W^X & Zero-Dependency Audit Gate:** Kernel `.text` stays strict RX and `CR4` hardening stays intact (zero runtime `.text` patching); `scripts/audit_tcb.sh` passes with 0 external crates and `#![forbid(unsafe_code)]` on `halos-trace`.
4. **Ring-3 `trace-svc` & Offline Replay Gate (Wave 2):** Ring-3 Rune predicates and `quantize` histograms run end-to-end over live drained probe traffic and replay deterministically in `tools/halos-trace-replay`.

---

## 4. Recommended Immediate Next 3 Sprints

Ordered by **highest architectural leverage** and **lowest rework risk** (each 2 weeks):

### Sprint 1 — Pre-Ring-3 Foundation, Higher-Half Layout & Production `X86_64PageMapper`
*Goal: Lock down the memory/build foundation once so Ring-3, SMP, and user services never require a second MMU rewrite.*

1. **Repo & CI Hygiene (M0):** Eliminate hardcoded `/mnt/9904TB/dev/halos-dev` paths from `.cargo/config.toml` and scripts; pin a dated Rust nightly in `rust-toolchain.toml`; land `.github/workflows/ci.yml` running all 4 tiers + QEMU PVH tests.
2. **Immediate Spec/Bug Fixes (M0):** Fix `R_X86_64_RELATIVE` (`B + A`) in `crates/halos-mem/src/constructor.rs`; split `halos-abi` `privileged` feature (`manifest` vs `kernel-cmd`); fix `RegionAttrs::decode`; refactor `ManifestBuf` pass-by-reference & move `StagingState` off the kernel stack (lifting the 2 MiB ceiling); delete `src/vga_buffer.rs` and replace `src/serial.rs` with an `IrqSpinLock` COM1 driver.
3. **Higher-Half + Direct-Map + `EFER.NXE`/`CR0.WP` (M1):** Move `linker/pvh.ld` to `0xFFFF_FFFF_8000_0000`, map physical RAM at `0xFFFF_8000_0000_0000`, enforce 4 KiB W^X on kernel segments, add a `GUARD` page beneath the boot stack, and initialize a real E820-backed physical `FrameAllocator`.
4. **Land Hardware `X86_64PageMapper` & Unified PCB (M1):** Complete the in-flight `X86_64PageMapper` over the direct-map (cloning `PML4[256..512]`, reclaiming PT frames on `destroy_root`), unify `CSpace` ownership under one kernel PCB, and seed `CapSecret` from `RDSEED`/`RDRAND`.
   - **Sprint 1 Demo:** `halos_v050_end_to_end_pvh_lifecycle` runs in QEMU KVM using the real `X86_64PageMapper` and real E820 `FrameAllocator`, with zero `SoftwarePageMapper` in the kernel boot path and 100% physical frame reclamation.

### Sprint 2 — Real Ring-3 Execution, Hardware Faults, `SYSCALL` & Timer Preemption
*Goal: Execute real unprivileged Ring-3 code in isolated `CR3` address spaces with hardware fault reporting and preemptive scheduling.*

1. **GDT/TSS/IST + `PerCpu` + IDT Fault-to-`FaultNotification` (M1):** Complete the in-flight GDT (Ring-3 selectors + TSS64 + IST1–3), `IA32_GS_BASE`/`IA32_KERNEL_GS_BASE` `PerCpu` block, and IDT handlers routing Ring-3 `#PF`/`#GP`/`#UD` directly to `KernelRuntime::report_fault` (with `#PF` fixup table for kernel user-copies).
2. **`SYSCALL`/`SYSRETQ` & `SENTINEL §5.3.1` Dispatcher (M1):** Wire `STAR`/`LSTAR`/`FMASK`/`EFER.SCE`, `SWAPGS`, canonical-RIP guard, and dispatch for `EndpointSend`, `EndpointRecv`, `CapInvoke`, `Trace`, `Yield`, plus the 6 privileged Core commands (`0x100..0x105`).
3. **Ring-3 Trampoline + `SchedulerStack` + LAPIC Preemption (M1):** Implement `IRETQ` entry, per-core guard-bounded `SchedulerStack` (for stackless processes), GPR + FXSAVE context save/restore, LAPIC timer tick, and O(1) Bitmap Queue Scheduler preemption (`BitmapRunQueue`).
   - **Sprint 2 Demo:** Two isolated Ring-3 test processes run preemptively in separate `CR3`s, invoke `Trace` and `Yield` via `SYSCALL`, and deliberate W^X / guard-page / `#UD` faults deliver exact-once `FaultNotification`s followed by clean zero-leak teardown.

### Sprint 3 — First Live Multi-Process System (`Init → Core → Berth → User App`) & Core Recovery
*Goal: Prove the entire v0.5.0 microkernel thesis live in Ring-3 before adding the Rune VM or SMP complexity.*

1. **PVH Module Loader + User `halos-rt` + Tier-B Bulk IPC (M2):** Parse PVH `modlist_paddr` initrd bundle; add `halos-rt` user-space `syscall` trampolines, `SyscallEndpointPoller`, and `_start` `StartRecord` glue; add Tier-B copy-only transfer for `ManifestBuf` (> 256 B) across address spaces.
2. **User Target + `.note.halos` + Standalone Ring-3 Services (M2):** Create `x86_64-unknown-halos-user.json` and build standalone Ring-3 ELFs for `services/sentinel-core`, `services/berth`, and `apps/echo-stackless` (emitting `.note.halos` `HalosNative`).
3. **Measured Core Boot Image & Live Core Recovery (M1/M2):** Implement kernel BLAKE3 measurement of the immutable Core boot image, `SentinelFaultEvent` reconstruction under `core_epoch + 1`, and `OpSelector::QueryProcessTable` topology reconciliation.
   - **Sprint 3 Demo:** End-to-end live boot in QEMU KVM (`Init → Ring-3 Sentinel-Core → Ring-3 Berth → Ring-3 echo-stackless`), including live IPC, worker fault + automatic restart under `epoch + 1`, and injected Sentinel-Core crash + automatic kernel Core recovery with zero worker downtime.

---

## 5. Summary Risk Register (Quick Reference)

| ID | Risk | Severity | Target Resolution |
|---|---|---|---|
| **R1** | Low-half 4 GiB RWX identity map + missing `EFER.NXE`/`CR0.WP` blocks Ring-3 & W^X | **Blocker** | M0 / Sprint 1 |
| **R2** | Missing `invlpg` / SMP TLB shootdown before `free_frame` causes physical UAF | **Critical** | M1 (local) / M4 (SMP IPI) |
| **R3** | 7.4 KiB `ManifestBuf` by-value stack spikes + unguarded boot stack + 2 MiB `MAX_STAGED_FRAMES` cap | **High** | M0 / Sprint 1 |
| **R4** | `MAX_MSG_BYTES = 256` cannot carry `ManifestBuf` (~6.2 KiB) or 4 KiB VFS blocks | **Blocker (M2)** | M2 / Sprint 3 |
| **R5** | Divergent `CSpace` copies in `halos-mem` and `halos-ipc` | **High** | M0 / Sprint 1 |
| **R6** | `halos-rt::core_id()` is `todo!()` + kernel/user code mixed in `halos-rt` | **High** | M0 (split) / M1-M4 (`PerCpu`) |
| **R7** | `R_X86_64_RELATIVE` computes `P + A` instead of `B + A` | **High (M2)** | M0 / Sprint 1 |
| **R8** | Hardcoded `CapSecret([0x5A; 32])` + 24-bit MAC oracle surface + 32-bit epoch aliasing | **High** | M0 (entropy) / M5 (BLAKE3+64b) |
| **R9** | Root `Cargo.toml` external crates + IRQ-unsafe `SERIAL1` lock + broken `vga_buffer.rs` | **Medium** | M0 / Sprint 1 |
| **R10** | Monotonic bump arena causes OOM crash loop in long-running Rune `Sentinel-Logic` | **High (M3)** | M3 (`ArenaRecycler` + fuel) |
| **R11** | Recovered `Sentinel-Core` wakes with empty `Topology` without kernel reconciliation | **High (M2)** | M1-M2 (`QueryProcessTable`) |
| **R12** | Hardcoded `/mnt/9904TB/dev/halos-dev` paths + unpinned nightly + no CI workflows | **Medium** | M0 / Sprint 1 |

---

*End of HALOS Production Architecture Roadmap.*
