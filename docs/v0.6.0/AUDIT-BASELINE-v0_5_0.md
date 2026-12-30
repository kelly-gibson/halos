# HALOS v0.5.0 → v0.6.0 Principal Architect Audit & Rearchitecture Report

**Target:** `/mnt/9904TB/dev/halos-dev` (`main` @ `2ac3139`, Milestones M0–M7)  
**Audit Methodology:** Three independent, read-only **Gemini 4 Carbon (High)** Principal Architect audits partitioned across the entire repository and normative spec corpus:
- **Partition A:** Core Kernel, Memory, Capabilities, IPC, SMP, TLB & Hardware Trust Boundaries (`TLA+` / `Alloy`)
- **Partition B:** Sentinel Core/Logic, Execution Model, Rune VM, `halos-runec`, Berth, `halos-rt` & Rehydration
- **Partition C:** Hardware I/O, Persistent VFS, HTrace/DTrace, Signed Boot, MicroVM Deployment & Verification Gates

---

## Executive Verdict

HALOS v0.5.0 built an impressive collection of **clean, `#![no_std]`, zero-external-dep pure-Rust library primitives** (`halos-hash`, `halos-sign`, `halos-trace`, `halos-rune-vm`, `halos-berth`, `halos-mem`, `halos-cap`, `halos-vfs-svc`), backed by a disciplined CI harness.

However, auditing the **live Ring-0 + Ring-3 system integration** against the v0.5.0 specs reveals a stark structural truth:

> **The current live OS is a single-core, non-IOMMU-isolated, self-terminating milestone test harness stitched together with runtime mitigations — many of which were forced directly by contradictions and omissions in the v0.5.0 specs themselves.**

### Top 4 Critical Security & Isolation Gaps Found
1. **Compromised-Berth `Absolute64` Text-Relocation W^X Bypass:** Neither Berth, Core, nor the Kernel forbids `RelocationKind::Absolute64` targeting `SegmentPerms::ReadExecute`. Step 2 maps `.text` as `ReadWrite`, Step 3 applies arbitrary 8-byte `Absolute64` writes, and Step 4 seals `ReadExecute` ([constructor.rs:729-796](file:///mnt/9904TB/dev/halos-dev/crates/halos-mem/src/constructor.rs#L729-L796)) — giving a compromised Berth arbitrary code injection into any spawned service.
2. **Zero Hardware DMA Isolation (Ring-3 PCI Driver == Ring-0 TCB):** `acpi.rs` parses `dmar_phys` ([acpi.rs:64](file:///mnt/9904TB/dev/halos-dev/src/arch/acpi.rs#L64)) and nothing ever reads it. `IO_ALLOC_DMA` hands raw host `PhysFrame` addresses to Ring 3 ([io_caps.rs:339-342](file:///mnt/9904TB/dev/halos-dev/src/kernel/io_caps.rs#L339-L342)) while `IO_MAP_MMIO` enables PCI Bus Mastering ([io_caps.rs:259](file:///mnt/9904TB/dev/halos-dev/src/kernel/io_caps.rs#L259)), allowing unrestricted DMA read/write across all physical RAM.
3. **24-Bit Capability MAC Online Brute-Force (~3 Seconds):** Wire `Capability(u128)` uses a 24-bit MAC ([token.rs:41](file:///mnt/9904TB/dev/halos-dev/crates/halos-cap/src/token.rs#L41)). Because `SYSCALL` returns `PermissionDenied` without faulting, a compromised caller holding `PROC_LIFECYCLE` can forge an arbitrary `CONSTRUCT` or `DeviceIo` token in $\sim 2^{24}$ syscalls.
4. **`require-signed-boot` Fail-Open to Public RFC 8032 Test Key:** When `HALOS_BOOT_PUBKEY_HEX` is unset, [modules.rs:29-69](file:///mnt/9904TB/dev/halos-dev/src/boot/modules.rs#L29-L69) silently falls back to RFC 8032 §7.1 Test Vector 1 (`d75a9801...`), whose private seed (`9d61b19d...`) is publicly committed in [verify_reproducible_build.sh:159](file:///mnt/9904TB/dev/halos-dev/scripts/verify_reproducible_build.sh#L159).

---

## 1. Spec vs. Implementation Divergences

Classification: **(a)** Implementation bug/shortcut · **(b)** Pragmatic evolution ahead of v0.5.0 specs · **(c)** Fundamental mismatch between formal model/spec idealization and hardware reality.

### 1.1 Core Kernel, Memory, Capabilities & IPC

| Subsystem | Divergence | Class | Evidence |
| :--- | :--- | :---: | :--- |
| **SMP Scheduling** | Spec assumes concurrent multi-core execution; in reality APs `1..N` only run 4 boot-time self-tests and then sleep in `sti; hlt`. **100% of live Ring-3 execution runs on CPU 0** under global singletons (`ACTIVE_LIVE_SESSION`, `ACTIVE_LIVE_SLICE`, `ARMED_CTX`). | **(a)** | [smp.rs:460-471](file:///mnt/9904TB/dev/halos-dev/src/arch/smp.rs#L460-L471), [init.rs:241-366](file:///mnt/9904TB/dev/halos-dev/src/kernel/init.rs#L241-L366), [syscall.rs:133](file:///mnt/9904TB/dev/halos-dev/src/arch/syscall.rs#L133), [idt.rs:61](file:///mnt/9904TB/dev/halos-dev/src/arch/idt.rs#L61) |
| **Stackless Stacks** | Spec promises `O(scheduler threads)` shared running stacks; kernel allocates **16 KiB per stackless process** (`STACKLESS_POLL_STACK_BASE_VA`) outside `ProcessMemory.regions` & `ResourceBudget`. | **(c)+(a)** | [HALOS-Design-Overview:89-91](file:///mnt/9904TB/dev/halos-dev/docs/v0.5.0/HALOS-Design-Overview-v0_5_0.md#L89-L91), [ipc_bridge.rs:693-758](file:///mnt/9904TB/dev/halos-dev/src/kernel/ipc_bridge.rs#L693-L758) |
| **Scheduler** | Spec claims **BORE** (Burst-Oriented Response Enhancer); kernel implements static 64-priority FIFO (`BitmapRunQueue`). | **(b)** | [SENTINEL-SPEC:47](file:///mnt/9904TB/dev/halos-dev/docs/v0.5.0/SENTINEL-SPEC-v0_5_0.md#L47), [scheduler.rs:331-346](file:///mnt/9904TB/dev/halos-dev/crates/halos-ipc/src/scheduler.rs#L331-L346) |
| **Ring-0 Zero-Dep TCB** | Specs forbid external crates in Ring 0; root `Cargo.toml` still links `x86_64`, `spin`, `lazy_static` (grandfathered by 8-crate allowlist), and Ring 0 + `halos-mem` depend on Ring-3 `halos-rt`. | **(a)** | [Cargo.toml:26-36](file:///mnt/9904TB/dev/halos-dev/Cargo.toml#L26-L36), [audit_tcb.sh:79-88](file:///mnt/9904TB/dev/halos-dev/scripts/audit_tcb.sh#L79-L88) |
| **Syscall & IPC ABI** | Spec defines register-only `CapPair`, 6 `OpSelector`s, 5 `CapClass`es, inline-only IPC; live kernel passes wire buffers with spilled `Capability` arrays, bit-packs `R9`, adds `QueryProcessTable`/`CaptureFrame`, 14 `CapInvoke` sub-ops, `DeviceIo`/`Trace` caps, and Tier-B 64 KiB `BulkTransferPool` (stealing 1 byte from Tier-A: `511 B`). | **(b)** | [SENTINEL-SPEC:364](file:///mnt/9904TB/dev/halos-dev/docs/v0.5.0/SENTINEL-SPEC-v0_5_0.md#L364), [ipc_bridge.rs:57-85, 2125-2308](file:///mnt/9904TB/dev/halos-dev/src/kernel/ipc_bridge.rs#L2125-L2308) |
| **Epoch Width** | M5 bolted 64-bit `CSpaceEntry.full_epoch` onto 32-bit wire tokens, leaving unpatched 32-bit validation in `validate_memory_token` & `validate_domain_cap`, plus `recover_sentinel_core` rejecting `next_epoch.low32() == 0`. | **(b)+(a)** | [space.rs:398-416](file:///mnt/9904TB/dev/halos-dev/crates/halos-mem/src/space.rs#L398-L416), [domain.rs:228-242](file:///mnt/9904TB/dev/halos-dev/crates/halos-cap/src/domain.rs#L228-L242), [core_recovery.rs:253](file:///mnt/9904TB/dev/halos-dev/src/kernel/core_recovery.rs#L253) |
| **Unaccounted PTEs & RAM Caps** | MMIO, DMA, and poll stacks mutate `mem.space.root` directly outside `ProcessMemory.regions` (`KernelCoordinator::destroy_process` alone leaks them); `MAX_PT_FRAMES = 64` caps sparse VAs; `MAX_PHYS_FRAMES = 65_536` discards RAM above 256 MiB. | **(a)** | [io_caps.rs:221-337](file:///mnt/9904TB/dev/halos-dev/src/kernel/io_caps.rs#L221-L337), [paging.rs:48-52](file:///mnt/9904TB/dev/halos-dev/src/arch/paging.rs#L48-L52) |
| **Core Fault FIFO Corruption** | `KernelEvent::SentinelFault` is dead ABI; on Core fault, [init.rs:331-342](file:///mnt/9904TB/dev/halos-dev/src/kernel/init.rs#L331-L342) pushes Core's fault to the queue **tail** and pops the **head**, destroying any pending worker `FaultNotification`. | **(a)** | [event.rs:130-141](file:///mnt/9904TB/dev/halos-dev/crates/halos-abi/src/event.rs#L130-L141), [init.rs:331-342](file:///mnt/9904TB/dev/halos-dev/src/kernel/init.rs#L331-L342) |
| **Formal Models vs. Ring 0** | `CapDomainTable` (proved in `CapFlow.tla` / `CSpaceIsolation.als`) is **100% dead code** in the kernel; `BerthZeroPrivilege` is circularly assumed in TLA+ action guards and unenforced in Ring 0; `CoreRecovery.tla`'s `WorkersUninterrupted` is vacuous (`UNCHANGED workerLive`); `RegionOwnership.als` assumes `ProtNone` & complete `spaceRegions` while Rust lacks `Protection::None`. | **(c)** | [CapFlow.tla:98-160](file:///mnt/9904TB/dev/halos-dev/specs/tla/CapFlow.tla#L98-L160), [CoreRecovery.tla:68-133](file:///mnt/9904TB/dev/halos-dev/specs/tla/CoreRecovery.tla#L68-L133), [RegionOwnership.als:68-79](file:///mnt/9904TB/dev/halos-dev/specs/alloy/RegionOwnership.als#L68-L79) |

### 1.2 Sentinel, Execution Model, Rune VM & Berth

| Subsystem | Divergence | Class | Evidence |
| :--- | :--- | :---: | :--- |
| **`sentinel-core` & `CoreController`** | `halos_sentinel_core::CoreController` is **100% dead code** in Ring 3. `services/sentinel-core` is a 2,809-LOC milestone test runner sniffing bundle filenames (`trace-svc.elf`, `virtio-blk.elf`, etc.). `TOPOLOGY` stays empty in 4 of 5 boot modes and stuck in `LifecycleState::Loading` in M3 (violating `TopologyInvariants.als`). | **(a)** | [core_ctrl.rs:144-676](file:///mnt/9904TB/dev/halos-dev/crates/halos-sentinel-core/src/core_ctrl.rs#L144-L676), [sentinel-core/main.rs:180, 1225, 2792](file:///mnt/9904TB/dev/halos-dev/services/sentinel-core/src/main.rs#L2792) |
| **Mechanism/Policy Leak** | `StartProgram` / `TopologyRequest` are unused in Ring 3; Core directly interprets policy terms `Decision::RestartGroup` and `Decision::Escalate`. | **(a)** | [SENTINEL-SPEC:149](file:///mnt/9904TB/dev/halos-dev/docs/v0.5.0/SENTINEL-SPEC-v0_5_0.md#L149), [logic.rs:49-56](file:///mnt/9904TB/dev/halos-dev/crates/halos-abi/src/logic.rs#L49-L56) |
| **ABI Spoofing (`HalosRune`)** | Every native Rust stackful service (`sentinel-core`, `berth`, `vfs-svc`, `virtio-blk`, `trace-svc`) emits `NOTE_ABI_TAG_RUNE_STACKFUL` because `HalosNative` has no stackful arm and `SystemVAmd64` is rejected by default. | **(c)+(b)** | [note.rs:66-115](file:///mnt/9904TB/dev/halos-dev/crates/halos-rt/src/note.rs#L66-L115), [validator.rs:54](file:///mnt/9904TB/dev/halos-dev/crates/halos-sentinel-core/src/validator.rs#L54) |
| **Stackless Rehydration** | `halos_entry_native!` is `-> !` (never unwinds); `echo-stackless` hand-pokes `frame_bytes[0..32]` instead of rustc coroutine lowering; rehydration re-executes `_start` and resets `ProcessArena` bump; `rune-stackless` only supports `await yield_state()` (not IPC receive) and re-reads `counter.unit` per command. | **(a)+(c)** | [rt_start.rs:92-112](file:///mnt/9904TB/dev/halos-dev/crates/halos-rt/src/rt_start.rs#L92-L112), [echo-stackless/main.rs:78-160](file:///mnt/9904TB/dev/halos-dev/apps/echo-stackless/src/main.rs#L78-L160), [rune-stackless/main.rs:181-339](file:///mnt/9904TB/dev/halos-dev/apps/rune-stackless/src/main.rs#L181-L339) |
| **Rune VM & `halos-rune-host`** | `SENTINEL-SPEC` / `EXEC-MODEL` still describe Runestick + `rune-alloc`, while M3 shipped clean-room `i64` `halos-rune-vm` (making `ArenaRecycler` unused by `Vm`). `halos-rune-host` is bypassed by `trace-svc` and zero Ring-3 crates call `halos_rune_host::invoke!`. | **(b)+(a)** | [SENTINELPROC-CONTRACT:3](file:///mnt/9904TB/dev/halos-dev/docs/v0.5.0/SENTINELPROC-CONTRACT.md#L3), [halos-rune-host/lib.rs:43-71](file:///mnt/9904TB/dev/halos-dev/crates/halos-rune-host/src/lib.rs#L43-L71) |
| **Reactor Busy-Polling & Berth Leases** | `SyscallEndpointPoller::register_waker` is a no-op, forcing all Ring-3 `Reactor` loops to spin on `syscall_yield()`. Berth's `IMAGE_READ` caps are never revoked after `ParseImage`, and `PT_TLS` on stackless images is silently dropped instead of rejected. | **(a)+(c)** | [halos-rt/syscall.rs:452-460](file:///mnt/9904TB/dev/halos-dev/crates/halos-rt/src/syscall.rs#L452-L460), [sentinel-core/main.rs:720](file:///mnt/9904TB/dev/halos-dev/services/sentinel-core/src/main.rs#L720), [halos-berth/lib.rs:157-176](file:///mnt/9904TB/dev/halos-dev/crates/halos-berth/src/lib.rs#L157-L176) |

### 1.3 I/O Drivers, Storage, HTrace, Signed Boot & Verification

| Subsystem | Divergence | Class | Evidence |
| :--- | :--- | :---: | :--- |
| **HTrace Rune ABI & Streaming** | `trace-svc` reuses `UnitKind::Policy` and type-puns `ProbeEvent` into `PolicyEvent` (**dropping `timestamp_tsc`, `domain`, `cpu_id`, `flags`, `arg3`**), smuggles samples via `trace(0x9001\|0x9002)`, returns fake `Decision::Restart`, and never uses `AggEntry::encode_full` (streaming ASCII `[R3-TRACE]` over UART instead). | **(a)** | [trace-svc/main.rs:130-190, 285, 393-400](file:///mnt/9904TB/dev/halos-dev/services/trace-svc/src/main.rs#L393-L400) |
| **IOMMU, `CAP_IRQ` & PCIe** | `dmar_phys` unused; no VT-d/AMD-Vi; `IoClass::IRQ` has zero kernel wiring (`virtio-blk` busy-spins 50M iterations); PCI scan is Ring-0 Bus-0 legacy PIO `0xCF8`/`0xCFC` only; `bar_range_is_safe` rejects 64-bit BARs `> 4 GiB` (breaking Firecracker/Cloud Hypervisor!). | **(a)** | [acpi.rs:64](file:///mnt/9904TB/dev/halos-dev/src/arch/acpi.rs#L64), [pci.rs:24, 185](file:///mnt/9904TB/dev/halos-dev/src/arch/pci.rs#L185), [virtio-blk/main.rs:288, 469](file:///mnt/9904TB/dev/halos-dev/services/virtio-blk/src/main.rs#L469) |
| **Persistent VFS (`vfs-svc`)** | Uses `DomainVolume<64, 64, 16, 4>` (**64-byte fixed files**, 4 KiB max data); disk blocks `9..N` unused; entire FS is a 16 KiB full-history replay WAL that bricks after ~100 overwrites; bypasses `VfsService`/`MountGrantTable`; ships test fixtures & `FaultTrigger` backdoors; `VfsRequest` trusts wire `caller: ProcessId`. | **(a)** | [vfs-svc/main.rs:56-112, 353-453, 844-980](file:///mnt/9904TB/dev/halos-dev/services/vfs-svc/src/main.rs#L56-L112), [vfs-svc/service.rs:29, 660](file:///mnt/9904TB/dev/halos-dev/crates/halos-vfs-svc/src/service.rs#L29) |
| **Reproducibility & MicroVM Ops** | `rust-toolchain.toml` uses floating `nightly`; `verify_reproducible_build.sh` never hashes the `halos` kernel ELF and only packs 3 M2 bins; Firecracker/CH scripts point to non-existent `halos-m5-bundle.signed.img`; `run_init_system` self-terminates via port `0xf4`; CI never runs TLC/Alloy/power-cut `SIGKILL` tests. | **(a)** | [verify_reproducible_build.sh:53-95](file:///mnt/9904TB/dev/halos-dev/scripts/verify_reproducible_build.sh#L53-L95), [init.rs:480-572](file:///mnt/9904TB/dev/halos-dev/src/kernel/init.rs#L480-L572), [ci.yml:45](file:///mnt/9904TB/dev/halos-dev/.github/workflows/ci.yml#L45) |

---

## 2. Mitigations-as-Patches vs. Making Illegal States Unrepresentable

This is the highest-leverage takeaway of the audit: **14 distinct places where defensive checks, manual table syncs, side-channel suppressors, or runtime hacks were bolted onto flawed representations** — and how v0.6.0 eliminates each entire bug class by construction.

### 2.1 Kernel & Capability Foundations (Partition A)

1. **`Capability(u128)` + 24-bit MAC + `CSpaceEntry.full_epoch` inside Kernel-Private `CSpace`**
   - *Current Patch:* Every syscall computes keyed BLAKE3 `compute_mac24` on Ring-0-owned `CSpace` memory, checks both 32-bit wire epoch and sidecar `full_epoch`, rejects `epoch >= 2^32` on wire commands ([ipc_bridge.rs:2164](file:///mnt/9904TB/dev/halos-dev/src/kernel/ipc_bridge.rs#L2164)), and post-hoc re-MACs endpoint caps after construction ([pcb.rs:248-253](file:///mnt/9904TB/dev/halos-dev/src/kernel/pcb.rs#L248-L253)).
   - *Structural Flaw:* Conflating an untrusted wire bearer token with a kernel-owned object capability.
   - *v0.6.0 Redesign:* Delete `Capability(u128)` and `compute_mac24` from syscalls/IPC entirely. Store typed, MAC-free `KernelCap` enums in `CSpace` holding `NonZeroEpoch` and RAII resource handles; delegate exclusively via `CapTransfer { caller_src_slot, dst_slot, attenuate_mask }`. Forgery drops from $2^{-24}$ to **0**, syscall crypto drops to **0**, and 32-bit epoch truncation disappears.

2. **Raw `u64` IDs (`Default = 0`) & 8 Manually-Synchronized Parallel Process Tables**
   - *Current Patch:* Dozens of `== 0` sentinel guards; 8 disjoint fixed arrays with mismatched capacities (`ProcessTable: 64`, `ProcessMemoryTable: 16`, `parked_recvs: 64`, `stackless_poll_stacks: 16`, `IoResourceTracker: 4`, `CONSUMER_CURSORS: 64`, `INIT_PROC_CTXS: 16`, `BulkTransferPool: 16`) manually scrubbed at 5 teardown/fault/recovery sites and audited by 250+ LOC of `verify_invariants()`.
   - *Structural Flaw:* Relational foreign-key scatter over primitive `u64`s instead of single-root arena ownership.
   - *v0.6.0 Redesign:* Private-field `GenHandle<Tag> { slot: u16, epoch: NonZeroU64 }` (zero-cost `Option` niche, sentinel `0` unrepresentable) + a single unified `ProcessTable` of `ProcessSlotState` sum-type variants (`Empty`, `ShellReserved`, `Constructed(LiveProcBody)`, `Running`, `ParkedRecv { body, out_buf, delivered }`, `Faulted`) where transitioning to `Empty`/`Faulted` **automatically `Drop`s** `CSpace`, `PublishedAddressSpace`, `OwnedIpcPayload`, and `TrapContext`.

3. **`LiveKernelSession` God-Object (`transmute` `'static`) + 7 Global `IrqSpinLock` Scratch Buffers**
   - *Current Patch:* Stack-borrowed `LiveKernelSession` (2,683 LOC) `transmute`d into `ACTIVE_LIVE_SESSION` on every slice ([syscall.rs:156-164](file:///mnt/9904TB/dev/halos-dev/src/arch/syscall.rs#L156-L164)); `ConstructAddressSpace` nests **5 global spinlocks simultaneously** across `uaccess` and TLB shootdowns.
   - *Structural Flaw:* Inverting ownership so the kernel is injected like a test harness; global scratch instead of per-CPU scratch.
   - *v0.6.0 Redesign:* `'static` fine-grained kernel tables + `#[repr(C)] PerCpu` (`gs:`-indexed) owning a lock-free `UnsafeCell<SyscallScratchArena>`, `current: Option<RunningProcToken>`, and `local_runq`.

4. **`RebindCapabilities` Wipe + Post-Hoc `IoResourceTracker` / `CONSUMER_CURSORS` Diffing**
   - *Current Patch:* Rebuilds `CSpace::new()` sequentially (shifting slot indices and wiping Slot 0 `HEAP`!), snapshots 64 trace grants on the stack, then diffs pre/post `IoClass` and `Trace` entries ([ipc_bridge.rs:2443-2525](file:///mnt/9904TB/dev/halos-dev/src/kernel/ipc_bridge.rs#L2443-L2525)).
   - *Structural Flaw:* Passive value capabilities detached from the live resources they authorize.
   - *v0.6.0 Redesign:* Atomic per-slot `SlotMutation { slot, op: Replace | Revoke | Keep }` preserving slot stability, with RAII `OwnedDeviceGrant` / `OwnedTraceSession` inside `KernelCap` so revoking the last reference fires `Drop` automatically.

5. **`ArmedExecContext` IDT Longjmp + Dual Scheduler Runners (`ActivePreemptSession` vs `ActiveLiveSlice`)**
   - *Current Patch:* Global `ARMED_CTX` hijacking `InterruptStackFrame` to `IRETQ`-longjmp back into Rust frames ([idt.rs:193-264](file:///mnt/9904TB/dev/halos-dev/src/arch/idt.rs#L193-L264)); two separate Ring-3 dispatchers; bounded `MAX_DISPATCH_SLICES = 4096` loop watching magic trace IDs.
   - *Structural Flaw:* Treating Ring-3 dispatch as a synchronous `setjmp`/`longjmp` function call.
   - *v0.6.0 Redesign:* Symmetric `TrapFrame` pushed onto `PerCpu.kernel_rsp` across `SYSCALL`, exceptions, and timer IRQs; unified `kernel_trap_entry -> !` and `return_to_ring3 -> !` with permanent per-CPU `sti; hlt` idle loop.

6. **Byte-Loop `uaccess` + `USER_IO_MMIO_BASE` Blacklist + Raw `CR3` Switching**
   - *Current Patch:* 1-byte-per-iteration `STAC`/`CLAC` loop ([uaccess.rs:53-60](file:///mnt/9904TB/dev/halos-dev/src/arch/uaccess.rs#L53-L60)), hardcoded `[USER_IO_MMIO_BASE, +64 pages)` VA blacklist ([uaccess.rs:100-109](file:///mnt/9904TB/dev/halos-dev/src/arch/uaccess.rs#L100-L109)), and full-TLB-flushing `CR3` swaps in `complete_woken_recv` ([ipc_bridge.rs:947-960](file:///mnt/9904TB/dev/halos-dev/src/kernel/ipc_bridge.rs#L947-L960)).
   - *Structural Flaw:* Treating 100% pinned RAM `Region` tables like Linux demand-paged virtual memory.
   - *v0.6.0 Redesign:* `ValidatedUserSlice<'space>` resolved exclusively against `RegionBacking::Ram` (structurally excluding `RegionBacking::MmioBar` with zero magic constants) and copied via `PHYS_MAP_BASE` `memcpy` (zero `CR3` swaps, zero `STAC`/`CLAC`, ~64× faster).

7. **Typestate-Blind `PageMapper` Firing All-CPU IPI Storms on Unpublished & Torn-Down Roots**
   - *Current Patch:* `reseal_page` fires one synchronous all-CPU IPI per 4 KiB page on a brand-new `X86PageTableRoot` never loaded in any `CR3` ([constructor.rs:788-796](file:///mnt/9904TB/dev/halos-dev/crates/halos-mem/src/constructor.rs#L788-L796)); `destroy_process` fires `N + 1` all-CPU IPIs.
   - *Structural Flaw:* Collapsing unpublished staging page tables and live TLB-cached roots into one mutable type.
   - *v0.6.0 Redesign:* Linear typestate `StagingRoot` (never loadable in `CR3`, **0 IPIs**) `.publish(pcid) -> PublishedRoot { inner, pcid, active_cpus: AtomicCpuMask }` (teardown sends **1 batched IPI strictly to `active_cpus`**).

### 2.2 Sentinel, Execution Model, Rune VM & Allocators (Partition B)

8. **Writable User `FrameHeader` + `FrameHeader.size` Ping-Ponging + Preemptive `SuspendProcess` Capture**
   - *Current Patch:* `echo-stackless` and `sentinel-core` poke raw offsets `frame_bytes[0..32]`; `rune-stackless` temporarily rewrites `FrameHeader.size` around every VM poll ([rune-stackless/main.rs:226-313](file:///mnt/9904TB/dev/halos-dev/apps/rune-stackless/src/main.rs#L226-L313)); Core captures via `SuspendProcess` (arbitrary RIP/RSP freeze).
   - *Structural Flaw:* Mixing kernel metadata into Ring-3 writable `HEAP` and conflating asynchronous `Suspended` with cooperative await-point quiescence.
   - *v0.6.0 Redesign:* Move `FrameMeta { schema_hash, frame_bytes, resume_state, arena_bump_off }` into kernel `ProcessMemory`; make stackless entry a returning `poll_step -> OpSelector::PollPark(next_state, wait_ep_mask)` entering `ProcessState::QuiescentAwait`; restrict `CaptureFrame` exclusively to `QuiescentAwait`.

9. **Compromised-Berth `Absolute64` Text Relocations + Post-Hoc `WxSealViolation` Scan**
   - *Current Patch:* Map `.text` as `ReadWrite`, apply untrusted Berth `Absolute64` writes, reseal `ReadExecute`, then scan pages for W^X violations ([constructor.rs:729-818](file:///mnt/9904TB/dev/halos-dev/crates/halos-mem/src/constructor.rs#L729-L818)).
   - *Structural Flaw:* Executable pages ever existing as writable in user PTEs + permitting relocations into `ReadExecute`.
   - *v0.6.0 Redesign:* Add `SegmentPerms::ReadOnlyAfterReloc` (`RELRO`); forbid relocations into `ReadExecute`/`ReadOnly` across Berth, Core, and Kernel; populate `.text` frames via `PHYS_MAP_BASE` and install user PTEs directly as `ReadExecute`.

10. **Eager Rune VM Host Side Effects, Dual Decision Channels, Hidden `globals[0]` Init & `-1` Sentinel**
    - *Current Patch:* `Vm` rolls back `globals` on trap/fuel exhaustion, while `Ring3LogicHost` and `TraceRuneHost` build manual staging wrappers, `poll_sentinelproc` mutates `frame_bytes` with zero rollback, `halos-runec` injects a hidden `globals[0]` lazy-init flag *only* in `Policy`, and `invoke!` collapses `(val, status)` into `-1i64`.
    - *Structural Flaw:* Imperative host mutations inside a transactional fuel-metered VM; missing `UnitKind::TraceProbe` and `init_globals` section in `HRNEUNIT`.
    - *v0.6.0 Redesign:* Purely transactional `StepEffects` committed only on `Ok`; single unified `TopologyActionBatch` with group-member slices (killing `ev.pid + 1` arithmetic); `UnitKind::TraceProbe`; `HRNEUNIT` v2 `init_globals`; typed `(i64, u32)` returns for `invoke!`.

11. **Intrusive Freelist Heuristics (`ArenaRecycler`), `debug_assert!`-Only `free_frame`, & `SingleThreadStatic::get_mut`**
    - *Current Patch:* `ArenaRecycler` reads `next` offsets from freed user payload and only catches immediate `free(a); free(a)` (missing `a -> b -> a` cycles, [recycler.rs:229-337](file:///mnt/9904TB/dev/halos-dev/crates/halos-rt/src/recycler.rs#L229-L337)); `FrameAllocator::free_frame` elides bounds checks in release mode ([frame.rs:176-184](file:///mnt/9904TB/dev/halos-dev/crates/halos-rt/src/frame.rs#L176-L184)), risking phantom-tail unsealing; `SingleThreadStatic::get_mut` uses `#[allow(clippy::mut_from_ref)]`.
    - *Structural Flaw:* In-band metadata in user RAM; copyable `PhysFrame(pub u64)`; unchecked static interior mutability.
    - *v0.6.0 Redesign:* Out-of-band `u64` bitmap slab allocator; non-`Copy` `#[must_use]` linear `OwnedPhysFrame` with unconditional release assertions; safe `ClaimOnceStatic<T>::claim() -> Option<&'static mut T>`.

### 2.3 I/O, HTrace, Signed Boot & Boot Topology (Partition C)

12. **Shared Global HTrace Rings + `overwritten_missed = 0` Suppression + Out-of-Band `CONSUMER_CURSORS`**
    - *Current Patch:* Single global `[PerCpuTraceRing<64>; MAX_CPUS]` requires suppressing drop counts for `Process`/`Domain` scopes ([htrace.rs:193-196](file:///mnt/9904TB/dev/halos-dev/src/kernel/htrace.rs#L193-L196)), syncing `CONSUMER_CURSORS` across 5 lifecycle sites, and special-casing `is_trace_meta_op` + `evt.pid == 12` + `arg0 >= 0x8100`.
    - *Structural Flaw:* Multiplexing mutually distrusting domains onto one ambient global ring.
    - *v0.6.0 Redesign:* Capability-owned `TraceSession` objects owning dedicated budget-charged per-CPU rings, per-session provider masks, inline cursors, `exclude_owner_domain` flag, and binary `HTRACE02` IPC/virtio-console export.

13. **Post-Mortem PCI Reset + DMA Quarantine Compensating for Missing IOMMU**
    - *Current Patch:* On crash/teardown, `cleanup_process` disables PCI Bus Master, busy-waits up to 5 ms under `PCI_CFG_LOCK` (IRQs off!), and permanently leaks ("quarantines") DMA frames if reset times out ([io_caps.rs:364-421](file:///mnt/9904TB/dev/halos-dev/src/kernel/io_caps.rs#L364-L421)) — doing zero protection while a compromised driver runs!
    - *Structural Flaw:* Trying to enforce DMA isolation *after* crash without hardware address translation.
    - *v0.6.0 Redesign:* Mandatory `IommuDomain` (Intel VT-d `DMAR` / AMD-Vi `IVRS` / PCIe `MCFG` ECAM) issuing opaque `IoVa` tokens (`IO_ALLOC_DMA` never reveals `PhysAddr`), fail-closed `MINT_DEVICE_IO_CAP` without hardware IOMMU (plus kernel-mediated `CSpaceKind::IoQueue` for vIOMMU-less microVMs like Firecracker), and synchronous SLPT unmap + IOTLB flush on teardown.

14. **Boot-Bundle Filename Sniffing + Hardcoded PID/Slot Conventions + Default Qualification Key**
    - *Current Patch:* `sentinel-core` and `init.rs` sniff ELF names to switch between 5 mutually exclusive test scripts (making it impossible to run `trace-svc` + `vfs-svc` + `sentinel-logic` together!), `sentinel-core` asserts `io_slot.0 == 3`, `halos-trace-replay` hardcodes `CORE_PID = 1` / `TRACE_SVC_PID = 12`, and `require-signed-boot` defaults to RFC 8032 Vector 1.
    - *Structural Flaw:* No declarative boot topology schema (`SystemBootManifest`), no `.note.halos` `CSpaceLayout` schema, and conflating "enforcement enabled" with "embedded test key".
    - *v0.6.0 Redesign:* Signed `BundleKind::SystemTopology` manifest booting all services concurrently in one persistent daemon OS; `apps/qual-runner` for test gates; compile-time `compile_error!` under `require-signed-boot` if `HALOS_BOOT_PUBKEY_HEX` is unset or on the test-key blocklist.

---

## 3. Core Flaws in the v0.5.0 Specs That Require a v0.6.0 Spec Bump

These were **spec-level design flaws**, not merely implementation mistakes — fixing them requires bumping the normative specs to **v0.6.0**:

1. **Self-Contradictory Capability Model (`SENTINEL §5.2` vs. `§5.3–§5.5` & `HALOS-MEMORY §6`):** Forbidding raw capability bits in user space while specifying `Capability(u128)` wire tokens with a 24-bit MAC and 32-bit truncated epoch.
2. **Preemptible Shared Ring-3 `SchedulerStack` (`Design-Overview §6.1`, `EXEC-MODEL §3.3`, `HALOS-MEMORY §4.6`):** Physically incompatible with untrusted Ring-3 `CR3` isolation and timer preemption without either explicit per-process poll stacks or non-preemptible / unwound `PollPark` steps.
3. **Missing `HalosNative(Stackful)` & `Protection::None` (`SENTINEL §5.4`, `HALOS-MEMORY §4.3`):** Forced native system services to spoof `HalosRune(Stackful)` and `GUARD` pages to spoof `ReadOnly`.
4. **Unconstrained Relocations & Mutable-Before-Seal `.text` (`SENTINEL §5.4`, `HALOS-MEMORY §7`):** Allowed `Absolute64` writes into `ReadExecute` segments during construction.
5. **Stateless Core Recovery Myth (`SENTINEL §6.3`):** Ignored that Core's authoritative `Topology` (`Domain`s, `Group`s, `Edge`s, `ResourceBudget`s) is destroyed with Core's Ring-3 address space unless backed by a kernel-preserved `TopologyStateRegion`.
6. **Missing Blocking Multi-Endpoint Wait (`SENTINEL §5.3.1`, `EXEC-MODEL §5.5`):** Guaranteed 100% CPU spin-yield loops in every async `Reactor` service.
7. **IOMMU Treated as Optional (`Roadmap §M4`) & Shared-Ring Global HTrace (`HTRACE-SPEC §4, §6.2`):** Licensed zero-DMA-isolation PCI drivers and baked shared-ring side-channel workarounds directly into the normative spec.
8. **Missing Normative Schemas for Two-Tier IPC, Kernel-Authenticated Sender Credentials, `SystemBootManifest`, and Binary Telemetry (`HTRACE02`).**

---

## 4. Prioritized HALOS v0.6.0 Rearchitecture Roadmap

```mermaid
flowchart TD
    P0A["P0.1 Pure Slot-Cap ABI & No-MAC KernelCap"] --> P0B["P0.2 Unified ProcessSlot & Typestate Lifecycle"]
    P0A --> P0C["P0.3 W^X Direct-Map .text + No Text Relocs"]
    P0B --> P0D["P0.4 True SMP PerCpu & TrapFrame Scheduler"]
    P0B --> P0E["P0.5 StagingRoot -> PublishedRoot + Direct-Map uaccess"]
    P0D --> P0F["P0.6 Signed SystemBootManifest & Event-Driven CoreController"]
    P0E --> P0G["P0.7 Mandatory VT-d/AMD-Vi IOMMU + Zero-PhysAddr DMA + Hard Signed Boot"]
    P0F --> P1A["P1.1 Honest Dual-Flavour ABI & Quiescent PollPark + EndpointWait"]
    P0F --> P1B["P1.2 Transactional HRNEUNIT v2 & Capability-Owned TraceSession"]
    P0G --> P1C["P1.3 4 KiB CoW Merkle VFS + MSI-X CAP_IRQ"]
    P1A --> P2["P2 Zero-External-Crate Ring 0, Real SMP/Power-Cut/TLC/Alloy CI & Firecracker Boot"]
    P1B --> P2
    P1C --> P2
```

### P0 — Foundational (v0.6.0 Spec Freeze & Structural Redesign)
1. **Pure Slot-Capability ABI:** Remove `Capability(u128)` & 24-bit MACs from syscalls/IPC; store typed `KernelCap` enums with `NonZeroEpoch` + RAII handles in `CSpace`; atomic `SlotMutation` + `CapTransfer` + `LeaseUntilReply` for Berth; enforce `DomainPolicy` ceilings in Ring 0.
2. **Eliminate `Absolute64` Text-Relocation W^X Bypass:** Add `SegmentPerms::RelRo`; forbid relocations into `ReadExecute`/`ReadOnly`; populate `.text` via `PHYS_MAP_BASE` and map user PTEs directly `ReadExecute`.
3. **Single-Root `ProcessSlotState` & True SMP `PerCpu` Architecture:** Collapse 8 parallel tables into one `ProcessTable` with `NonZero` generational `GenHandle`s; replace `LiveKernelSession`, `ACTIVE_LIVE_SESSION` (`transmute`), `ARMED_CTX`, and all 7 global scratch locks with `gs:`-indexed `PerCpu`, unified `TrapFrame`, and real AP scheduling across all online cores.
4. **Unified `Region` (`Protection::None` + `RegionBacking`), Typestate Page Tables (`StagingRoot` → `PublishedRoot`), & `PHYS_MAP_BASE` `ValidatedUserSlice`:** Zero-IPI construction, targeted single-batch teardown shootdowns, zero `CR3`-switch IPC copies, and structural MMIO exclusion.
5. **Hardware IOMMU (`DMAR`/`IVRS`/`MCFG`) + Zero-`PhysAddr` DMA + Hardened `require-signed-boot`:** Mandatory `IommuDomain` + `IoVa` tokens (or kernel-validated `IoQueue` for vIOMMU-less Firecracker), lift 4 GiB BAR limit, and `compile_error!` when `HALOS_BOOT_PUBKEY_HEX` is unset or matches a test key (`HLOSSIG2` with `key_id` + anti-rollback `svn`).
6. **Declarative Signed `SystemBootManifest` & True Event-Driven `sentinel-core`:** Delete filename-sniffing milestone scripts from `sentinel-core` and `init.rs`; wire `halos_sentinel_core::CoreController` + persistent `TopologyStateRegion` + dedicated `SupervisorSlot` fault handling (fixing the FIFO head-pop bug); boot all services concurrently; move qualification tests to `apps/qual-runner`.

### P1 — High-Leverage Subsystem Redesigns
7. **Honest Dual-Flavour ABI, Quiescent `PollPark` & Blocking `OpSelector::EndpointWait`:** Orthogonal `(RuntimeSubstrate::{HalosNative, HalosRune}, ExecFlavour::{Stackless, Stackful})`; kernel-owned `FrameMeta` with `schema_hash`; returning `poll_step -> PollPark` + `QuiescentAwait`-only `CaptureFrame`; kernel-parked multi-endpoint readiness bitsets eliminating `Reactor` spin-yields.
8. **Transactional Rune VM (`HRNEUNIT` v2) & Capability-Owned `TraceSession` (`HTRACE-SPEC-v0_6_0`):** Atomic `StepEffects`; unified `TopologyActionBatch`; `UnitKind::TraceProbe` with full 64-byte `ProbeEvent` accessors & paired entry/exit scratch maps; budget-backed per-session rings eliminating shared-ring side channels and `CONSUMER_CURSORS`; binary `HTRACE02` streaming.
9. **Production 4 KiB CoW Merkle VFS (`VFS-SPEC-v0_6_0`) + `CAP_IRQ` MSI-X:** Real persistent 4 KiB extent blocks (`blocks 66..N`) + bounded circular WAL checkpointing + write-ahead ordering + kernel-authenticated `sender_pid` on `EndpointRecv` wired into `VfsService`/`MountGrantTable` + async MSI-X/IOAPIC `CAP_IRQ` replacing `virtio-blk`'s 50M-spin loop.
10. **Out-of-Band Bitmap Slab `ArenaRecycler`, Linear `OwnedPhysFrame`, & Safe `ClaimOnceStatic`:** Eliminate in-band freelist corruption, release-elided `free_frame` bounds checks, and `SingleThreadStatic::get_mut`.

### P2 — TCB Purity & Verification Realism
11. **Literal Zero-External-Crate Ring 0 & Dynamic `FrameMeta`:** Remove `spin`, `lazy_static`, and `x86_64` from root `Cargo.toml`; decouple Ring 0 from `halos-rt` into `halos-kmem`; replace hardcoded 256 MiB / 64-PT-frame caps with boot-sized `FrameMeta` intrusive links.
12. **Real Concurrency, Crash, Formal & MicroVM CI Gates:** Pin dated toolchain; verify bit-for-bit reproducibility of **both** kernel ELF and full multi-service bundle; run QEMU `q35,iommu=on` `-smp 4` multi-core Ring-3 contention, external `kill -9` power-cut VFS loops, unconditional TLC + Alloy 6 checks (with non-vacuous `CoreRecovery.tla` and byzantine `CoreMint` in `CapFlow.tla`), and real Firecracker/Cloud Hypervisor boot smoke tests; gate all crash-trigger opcodes behind `#[cfg(feature = "fault-injection")]`.
