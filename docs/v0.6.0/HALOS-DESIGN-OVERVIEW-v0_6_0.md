# HALOS Design Overview

## Capability-Isolated Multi-Core Architecture, Region-Oriented Memory Lifecycle, and Dual-Flavour Execution Model

**Version:** 0.6.0  
**Status:** Normative Architectural Overview  
**Supersedes:** `HALOS-Design-Overview-v0_5_0.md`  
**Normative Suite (`docs/v0.6.0/`):**
- `HALOS-MEMORY-SPEC-v0_6_0.md` — Physical frame typestates (`halos-kmem`), `StagingRoot` → `PublishedRoot` page tables, `RegionBacking`, `ValidatedUserSlice`, pure slot-capability `CSpace`, `DomainPolicy`, and `CorePollStack` memory mechanics.
- `EXEC-MODEL-SPEC-v0_6_0.md` — Orthogonal `ProgramAbi` (`RuntimeSubstrate` × `ExecFlavour`), Option B `O(cores)` stackless polling (`PollPark` / `QuiescentAwait`), `PodContinuation` rehydration, `EndpointWait`, Two-Tier IPC, and clean-room transactional `halos-rune-vm` (`HRNEUNIT` v2).
- `ADR-0001-frame-and-arena-ordering.md` — `halos-kmem` Ring-0 extraction, linear `OwnedPhysFrame`, dynamic `[FrameMeta; N]` `Release`/`Acquire` ownership transfer, out-of-band bitmap slab `ArenaRecycler`, and `ClaimOnceStatic<T>`.
- `SENTINEL-SPEC-v0_6_0.md` — Sentinel mechanism/policy architecture, slot-capability primitive ABI, declarative `SystemBootManifest`, event-driven `CoreController`, and `TopologyStateRegion` recovery.
- `SENTINELPROC-CONTRACT-v0_6_0.md` — `halos-runec`, clean-room transactional `halos-rune-vm`, `HRNEUNIT` v2 96-byte binary format, and `halos-rune-host` choke point.
- `BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md` — `HALOS_BUNDLE` v2, `SystemBootManifest` binary schema, `HLOSSIG2` signed boot, and bit-for-bit reproducibility gates.
- `IOMMU-IO-SPEC-v0_6_0.md` — Mandatory Intel VT-d / AMD-Vi `IommuDomain`, PCIe ECAM 64-bit BARs, zero-`PhysAddr` `IoVa` DMA, MSI-X `CAP_IRQ`, Firecracker paravirtual `IoQueue`, and fail-closed `require-iommu` enforcement.
- `HTRACE-SPEC-v0_6_0.md` — Capability-owned `TraceSession` rings, `UnitKind::TraceProbe` 64-byte telemetry, and binary `HTRACE02` streaming.
- `VFS-SPEC-v0_6_0.md` — 4 KiB Copy-on-Write Merkle extent filesystem, bounded circular WAL, and kernel-authenticated `MountGrantTable` isolation.

---

## 0. Role of This Document and Summary of the v0.6.0 Rearchitecture

This document defines the top-level system architecture of HALOS v0.6.0 and establishes the cross-subsystem invariants binding the normative specifications listed above. Where subsystem mechanics are detailed in a companion specification, that specification governs the bit-level and API-level contract; no specification in the v0.6.0 corpus may contradict the structural invariants locked here.

HALOS v0.6.0 eliminates the spec-level contradictions and single-core harness shortcuts identified in `AUDIT-BASELINE-v0_5_0.md`, turning every former runtime mitigation into a compile-time or hardware-enforced invariant:

1. **Pure Slot-Capability Model (Zero Wire Tokens, Zero MACs):** `Capability(u128)` bearer tokens, `CapPair` register pairs, `CapSecret`, 24-bit BLAKE3 MACs, and 32-bit truncated epochs are completely purged from Ring 3 and all kernel-internal paths. Capabilities exist solely inside kernel-owned per-process `CSpace` tables as strongly typed, non-`Copy` `KernelCap` enums carrying untruncated 64-bit `NonZeroEpoch` values and RAII resource handles (`OwnedDeviceGrant`, `OwnedIoQueueGrant`, `OwnedTraceSession`). All authority delegation is expressed as explicit slot-to-slot `CapTransfer` and `SlotMutation` operations checked against Ring-0 `DomainPolicy` ceilings (`HALOS-MEMORY-SPEC-v0_6_0.md §6`).
2. **Literal Zero-External-Crate Ring-0 TCB & `halos-kmem` Split:** The Ring-0 kernel binary links **zero external crates** (`spin`, `lazy_static`, and `x86_64` are removed without exception) and never depends on the Ring-3 user runtime `halos-rt`. Physical frame management (`FrameAllocator`, `OwnedPhysFrame`, `FrameMeta`, `OnceInit`, `ClaimOnceStatic`) is isolated in `#![no_std]` zero-dependency `halos-kmem` (`ADR-0001-frame-and-arena-ordering.md §1`).
3. **True Multi-Core SMP `PerCpu` Kernel & Symmetric `TrapFrame`:** Every online hardware thread (BSP and all APs) runs an identical symmetric kernel entry/exit path over `gs:`-indexed `#[repr(C)] PerCpu` state, lock-free per-CPU `SyscallScratchArena`, unified `TrapFrame`, and a permanent `sti; hlt` idle loop. Stack-borrowed kernel sessions (`LiveKernelSession`), `transmute`d globals, `ARMED_CTX` IDT longjmps, and bounded slice counters are eliminated (§3).
4. **Single-Root `ProcessSlotState` Lifecycle:** Eight disjoint v0.5.0 process tables are collapsed into one unified `ProcessTable` of sum-type `ProcessSlotState` records indexed by `NonZero` generational handles (`GenHandle<Tag>`). Transitioning a live process to `Faulted` or `Empty` automatically drops `LiveProcBody`, deterministically reclaiming `CSpace` RAII grants, `PublishedRoot` page tables, and in-flight `OwnedIpcPayload` frames (§4).
5. **Honest Deterministic 64-Priority $O(1)$ Scheduler:** Stale claims of a BORE burst-penalty scheduler are retired. HALOS v0.6.0 specifies its real, auditable scheduling discipline: a deterministic 64-priority $O(1)$ bitmap scheduler (`BitmapRunQueue`) per CPU with explicit priority-ceiling and poll-watchdog bounds (§3.3).
6. **Mandatory Hardware IOMMU + Paravirtual `IoQueue`:** Ring-3 drivers never observe host physical addresses (`PhysFrameId` / `PhysAddr`). Hardware PCIe assignment (`KernelCap::DeviceIo`) requires an active Intel VT-d (`DMAR`) or AMD-Vi (`IVRS`) `IommuDomain` issuing device-scoped `IoVa` addresses; vIOMMU-less microVMs (such as Firecracker) use kernel-mediated `KernelCap::IoQueue` (`IOMMU-IO-SPEC-v0_6_0.md`).
7. **Orthogonal `ProgramAbi` & Option B True $O(\text{cores})$ Stackless Execution:** Binary substrate (`RuntimeSubstrate::{HalosNative, HalosRune, SystemVAmd64}`) is orthogonal to continuation shape (`ExecFlavour::{Stackless, Stackful}`), giving native Rust system daemons a first-class `HalosNative + Stackful` ABI. Stackless processes allocate **zero per-process stack pages**, borrowing a per-CPU `CorePollStack` mapped exclusively at `PML4[255]` (`CORE_POLL_STACK_VA`) during bounded, non-preemptible cooperative poll steps monitored by a LAPIC watchdog (`FaultKind::PollTimeout`) and scrubbed/unmapped on `OpSelector::PollPark` (§6).
8. **Declarative `SystemBootManifest` & Persistent Daemon OS:** Boot-module filename sniffing and self-terminating kernel loops are replaced by a cryptographically signed (`HLOSSIG2`) `SystemBootManifest` driving `halos_sentinel_core::CoreController` and a kernel-preserved `TopologyStateRegion` (`SENTINEL-SPEC-v0_6_0.md`).

---

## 1. System Architecture & Trust Boundaries

```mermaid
flowchart TD
    subgraph Ring3["Ring 3 — Hardware-Isolated Address Spaces (CPL=3, Per-Process PCID)"]
        Core["sentinel-core\n(Native Stackful, CoreController\n+ TopologyStateRegion)"]
        Logic["sentinel-logic\n(Native Harness + halos-rune-vm\nPolicy Unit HRNEUNIT v2)"]
        Berth["berth\n(Zero-Privilege Domain\nStateless ELF/Note Parser)"]
        Svcs["System Daemons\n(virtio-blk, vfs-svc, trace-svc\nNative Stackful + Reactor)"]
        Apps["Application Actors\n(HalosNative | HalosRune\nStackless PodContinuation | Stackful)"]
    end

    subgraph Ring0["Ring 0 — Zero-External-Crate Kernel TCB (CPL=0, halos + halos-kmem + halos-mem + halos-cap + halos-ipc)"]
        Trap["Symmetric TrapFrame Entry/Exit\n(PerCpu gs:0, SyscallScratchArena)"]
        Sched["Deterministic 64-Prio O(1) SMP Scheduler\n+ CorePollStack Watchdog (PML4[255])"]
        ProcTbl["Unified ProcessTable (ProcessSlotState)\n+ DomainTable (DomainPolicy Ceilings)"]
        Mem["Constructor (StagingRoot -> PublishedRoot)\n+ PHYS_MAP_BASE ValidatedUserSlice"]
        IOMMU["VT-d / AMD-Vi IommuDomain\n+ Firecracker IoQueue + HTrace Sessions"]
    end

    Core -- "Slot-Pure Primitive Syscalls\n(SlotMutation / CapTransfer)" --> Trap
    Logic -- "TopologyActionBatch\n(Tier-A / Tier-B IPC)" --> Core
    Core -- "ParseImage + LeaseUntilReply\n(Auto-Revoked ImageRead Slot)" --> Berth
    Svcs -- "CapInvoke (DeviceIo / IoQueue / Trace)\n+ EndpointWait" --> Trap
    Apps -- "PollPark / EndpointSend / EndpointRecv" --> Trap
    Trap --> Sched
    Trap --> ProcTbl
    ProcTbl --> Mem
    ProcTbl --> IOMMU
```

### 1.1 The Four Hardware-Enforced Isolations

HALOS rejects language-runtime isolation between processes in favor of four orthogonal hardware- and kernel-enforced boundaries:

1. **Spatial Memory Isolation (MMU + IOMMU):** Every process executes inside its own `PublishedRoot` 4-level x86_64 page table (`PCID`-tagged) whose user mappings (`PML4[0..255]`) correspond 1:1 to its `ProcessMemory.regions` table (`HALOS-MEMORY-SPEC-v0_6_0.md §4.4`). Every assigned DMA device is confined to a dedicated second-level IOMMU page table (`IommuDomain`) mapping only `RegionBacking::DmaPinned` pages (`IOMMU-IO-SPEC-v0_6_0.md`).
2. **Temporal Isolation (`NonZeroEpoch`):** Every process slot, region, endpoint, and domain carries a monotonically advancing 64-bit `NonZeroEpoch` (`>= 1`). Teardown or restart increments the slot's epoch via `checked_next()`; stale capabilities or delayed references fail validation in $O(1)$ with zero wraparound truncation.
3. **Authority Isolation (Pure `CSpace` + `DomainPolicy`):** Processes hold zero ambient authority and zero raw capability bits. Every syscall names authority by `CapSlot(u32)` index (`0..64`) into the caller's kernel-private `CSpace`. Furthermore, every `Domain` carries an immutable `DomainPolicy` privilege ceiling enforced in Ring 0 (`HALOS-MEMORY-SPEC-v0_6_0.md §6.4`): even a compromised `sentinel-core` cannot delegate `CONSTRUCT`, `PROC_LIFECYCLE`, `DeviceIo`, or `Trace` capabilities into `berth` or an unprivileged worker domain.
4. **Failure & Timing Isolation:** Faults terminate only the faulting process generation, immediately dropping its `LiveProcBody` (halting DMA, revoking leases, and freeing frames) and emitting a `FaultNotification` to `sentinel-core` (`SupervisorCore` faults route directly to `CoreRecovery` without touching the worker `KernelEventQueue`). CPU execution is bounded by per-CPU LAPIC preemption slices (stackful) and strict `MAX_POLL_SLICE_US` poll watchdogs (stackless).

### 1.2 Ring-0 Trusted Computing Base & Crate Partition

The Ring-0 TCB compiles strictly with `#![no_std]`, `panic = "abort"`, and **zero third-party crate dependencies**:

| Crate | Ring | Responsibility | External Crates |
| :--- | :---: | :--- | :---: |
| `halos-abi` | 0 & 3 | Wire-canonical newtypes (`ProcessId`, `NonZeroEpoch`, `CapSlot`), `OpSelector`, `ProgramAbi`, `Manifest`, `RecvMeta`. Zero `Capability(u128)` tokens. | 0 |
| `halos-kmem` | **0** (and host tests) | Lock-free `FrameAllocator`, linear `OwnedPhysFrame`, dynamic `[FrameMeta; N]`, `OnceInit<T>`, `ClaimOnceStatic<T>`, overflow-checked `align_up`. | 0 |
| `halos-hash` / `halos-sign` | 0 & 3 | Pure-Rust `#![forbid(unsafe_code)]` BLAKE3 and Ed25519 (`HLOSSIG2` boot & `HRNEUNIT` v2 verification). | 0 |
| `halos-cap` | **0** | `CSpace`, non-`Copy` `KernelCap`, `DomainTable`, `DomainPolicy`, `CapTransfer` / `SlotMutation`. | 0 |
| `halos-mem` | **0** | `StagingRoot` → `PublishedRoot` typestate mapper, `RegionBacking`, `ValidatedUserSlice`, atomic `ConstructAddressSpace`. | 0 |
| `halos-ipc` | **0** | Unified `ProcessTable` (`ProcessSlotState`), 64-priority `BitmapRunQueue`, Two-Tier IPC (`OwnedIpcPayload`), `EndpointWait`. | 0 |
| `halos-trace` | 0 & 3 | 64-byte `ProbeEvent`, `HTRACE02` framing, fixed-point histograms. | 0 |
| `halos-rt` | **3 ONLY** | User startup shims (`StartRecord` / `auxv`), `ProcessArena`, out-of-band bitmap slab `ArenaRecycler`, `EndpointWait`-backed `Reactor`, syscall wrappers. **Forbidden in Ring 0.** | 0 |
| `halos-rune-vm` / `halos-rune-host` | **3 ONLY** | Clean-room `#![forbid(unsafe_code)]` transactional `i64` stack VM (`HRNEUNIT` v2) and typed `bound_native` surface. Confined to isolated Ring-3 processes; never in Ring 0 or `sentinel-core`. | 0 |

---

## 2. Pure Slot-Capability Model & `DomainTable` Authority

v0.5.0 suffered from a structural contradiction: it stated that user code names capabilities solely by `CapSlot`, yet passed `Capability(u128)` bearer tokens with a 24-bit MAC and 32-bit epoch across syscalls and IPC.

In v0.6.0, **capabilities never cross the Ring-0/Ring-3 boundary as values**:

- **Kernel-Resident `KernelCap`:** Each occupied `CSpace` slot holds a strongly typed `KernelCap` enum (`Memory`, `Endpoint`, `ImageRead`, `Authority`, `DeviceIo`, `IoQueue`, `Trace`, `VfsMount`, `SystemShutdown`) paired with its originating `DomainHandle` and full 64-bit `NonZeroEpoch`. Syscall validation is a Spectre-v1-clamped array index into `caller.cspace.slots[slot]`, an $O(1)$ `DomainTable::is_live(grant_domain)` check, and a 64-bit epoch/rights comparison — **zero BLAKE3 compression blocks on syscalls and $0$ forgery probability**.
- **RAII Hardware & Telemetry Ownership:** `KernelCap::DeviceIo(OwnedDeviceGrant)`, `KernelCap::IoQueue(OwnedIoQueueGrant)`, and `KernelCap::Trace(OwnedTraceSession)` are **linear (`Move`-only, non-`Copy`)** capabilities. Overwriting or revoking their `CapSlot` via `SlotMutation`, or dropping `CSpace` during process teardown/fault, synchronously executes `Drop` on the underlying kernel grant — unmapping IOMMU second-level page tables, flushing IOTLBs, disabling PCI Bus Mastering, or reclaiming per-CPU trace rings without post-hoc table diffing.
- **Move-and-Auto-Revoke Leases (`LeaseUntilReply`):** When `sentinel-core` sends `ParseImage` to `berth`, it delegates the `ImageRead` capability with `CapTransferMode::LeaseUntilReply { reply_ep_slot }`. The kernel installs the capability into an ephemeral slot in `berth`'s `CSpace`, reports the slot index in `RecvMeta.leased_cap_slot`, and **automatically revokes that slot** the instant `berth` transmits its reply on `reply_ep` (or faults). Slot leaks in `berth` are structurally impossible.
- **Authoritative Ring-0 `DomainTable`:** Every process belongs to a `DomainHandle = GenHandle<DomainTag>` registered in the kernel's `DomainTable`. Each `DomainSlot` enforces monotonic child privilege attenuation (`child.policy.is_subset_of(parent.policy)`) and supports bounded iterative BFS `revoke_subtree(root)` (`HALOS-MEMORY-SPEC-v0_6_0.md §6.4`), immediately invalidating every capability minted under any revoked domain and tearing down descendant processes.

---

## 3. True Multi-Core SMP Kernel Architecture & Deterministic Scheduler

### 3.1 `gs:`-Indexed `PerCpu` State & Zero-Lock Syscall Scratch

During SMP bring-up (`CPL=0`), the BSP and every Application Processor (AP) initialize an independent `#[repr(C, align(64))] PerCpu` structure in `IA32_GS_BASE` (`IA32_KERNEL_GS_BASE = 0`), swapped with user `GS.base` via `SWAPGS` on `return_to_ring3` (`swapgs; iretq`), `SYSCALL` entry, and `(saved_cs & 3) == 3` IDT transitions (`ARCH-QA-LOG QA-017`):

```rust
#[repr(C, align(64))]
pub struct PerCpu {
    pub self_ptr: *mut PerCpu,                      // gs:0x00
    pub kernel_rsp: u64,                            // gs:0x08 — top of guarded PerCpu Ring-0 stack
    pub user_rsp_scratch: u64,                      // gs:0x10 — temporary SYSCALL RSP save slot
    pub core_id: CoreId,                            // gs:0x18 — dense index 0..online_cpus
    pub lapic_id: u32,                              // gs:0x1C
    pub active_pcid: Pcid,                          // Currently loaded CR3 PCID on this CPU
    pub current: Option<RunningProcToken>,          // Process slot currently executing on this CPU
    pub poll_stack: CorePollStack,                  // Dedicated Option B stackless running stack (PML4[255])
    pub scratch: UnsafeCell<SyscallScratchArena>,   // Borrowed exclusively while handling local syscall
    pub local_runq: IrqSpinLock<BitmapRunQueue>,    // 64-priority O(1) run queue for this CPU
}
```

Because `SYSCALL` decoding runs with preemption disabled on the local CPU's `kernel_rsp`, `PerCpu::scratch` provides pre-allocated manifest, wire-command, and snapshot staging buffers with **zero global spinlocks**.

### 3.2 Unified `TrapFrame` Entry/Exit & Permanent Idle Loop

All Ring-3 → Ring-0 transitions (`SYSCALL`, architectural exceptions `#PF`/`#GP`/`#UD`/`#DE`, LAPIC timer preemption/watchdog vectors, MSI-X device vectors, and cross-core IPIs) push an identical `#[repr(C)] TrapFrame` at the top of `PerCpu.kernel_rsp` and enter `kernel_trap_entry(cpu: &mut PerCpu, tf: &mut TrapFrame) -> !`.

Exiting to Ring 3 always passes through `return_to_ring3(cpu: &mut PerCpu, tf: &TrapFrame) -> !`, which updates `PublishedRoot.active_cpus` (`AtomicCpuMask`) only when switching address spaces, loads `CR3` with `PCID | NOFLUSH` when valid, restores FPU/SIMD state, executes `SWAPGS`, and returns to `CPL=3`. When a CPU's `local_runq` (and work-stealing probe) is empty, that CPU enters its permanent idle loop (`sti; hlt`) — HALOS boots and runs indefinitely as a persistent operating system rather than halting after a fixed slice count.

### 3.3 Deterministic 64-Priority $O(1)$ Scheduler

HALOS v0.6.0 uses a deterministic **64-priority $O(1)$ FIFO/round-robin scheduler** (`Priority(0..=63)`, `0` highest, `32` default, `63` lowest — matching `SENTINEL-SPEC` and `halos-ipc`):

- Selection is two instructions (`summary_bitmap.trailing_zeros()`), with zero virtual-runtime floating/fixed-point drift and zero burst heuristics. Work-stealing (`BitmapRunQueue::steal()`) likewise steals from the highest-priority non-empty level (`trailing_zeros()`) to prevent cross-core priority inversion.
- **Stackful processes** run preemptively under a per-CPU LAPIC time-slice quantum (default `2 ms`), rotating to the tail of their priority FIFO on slice expiry.
- **Stackless processes** execute bounded cooperative poll steps under a hardware LAPIC one-shot deadline (`MAX_POLL_SLICE_US`, default `500 µs`). While a stackless process is actively polling on CPU $c$, CPU $c$ services brief Ring-0 IRQs/IPIs in place without switching to another Ring-3 process; if the poll step fails to unwind via `OpSelector::PollPark` before `poll_deadline_tsc`, CPU $c$ faults the process with `FaultKind::PollTimeout` (`EXEC-MODEL-SPEC-v0_6_0.md §4.4`).

---

## 4. Single-Root `ProcessTable` & Stateless/Journaled Supervisor Recovery

### 4.1 Generational Single-Root Ownership

Every process's entire kernel footprint lives inside a single `ProcessSlot` in `ProcessTable` (`MAX_PROCESSES = 64`, uniform across memory, IPC, I/O, and tracing):

- `Empty { next_epoch }` → `ShellReserved` (`CreateProcess`) → `Constructed(LiveProcBody)` (`ConstructAddressSpace`) → `Runnable(LiveProcBody)` (`ActivateProcess`) → `Running { body, core, mode }`.
- From `Running`, a **stackless** process transitions via `OpSelector::PollPark` to `QuiescentAwait { body, wait_ep_mask }`; a **stackful** process transitions via `EndpointRecv(Blocking)` to `ParkedRecv` or via `EndpointWait` to `ParkedWaitSet`.
- Transitioning any live state to `Faulted` or `Empty` drops `LiveProcBody` in one place, structurally preventing cross-table capacity mismatches or resource leaks.

### 4.2 Dedicated `SupervisorCore` Recovery & `TopologyStateRegion`

`sentinel-core` occupies a typed `SlotRole::SupervisorCore` slot distinct from worker slots:

1. **Zero Fault-Queue Corruption:** If `sentinel-core` faults, Ring 0 transitions directly into `CoreRecovery` without pushing onto or popping from the worker `KernelEventQueue`. Pending worker `FaultNotification`s remain 100% intact for the reborn `sentinel-core` (`Epoch E + 1`).
2. **Kernel-Preserved `TopologyStateRegion`:** `sentinel-core`'s authoritative supervision graph (`Domain`s, `Group`s, `DependsOn` edges, `ResourceBudget`s, and captured stackless checkpoints) is stored in a double-buffered, BLAKE3-checksummed `TopologyStateRegion` preserved by Ring 0 across `sentinel-core` restarts (`SENTINEL-SPEC-v0_6_0.md §6.3`). Reborn `sentinel-core` (`Epoch E + 1`) verifies the committed bank against `OpSelector::QueryProcessTable`, discards any uncommitted torn transaction, rebinds `sentinel-logic`, and drains preserved `KernelEvent`s without interrupting live workers.

---

## 5. Region-Oriented Memory Lifecycle, Strict W^X, & IOMMU Isolation

The memory subsystem (`HALOS-MEMORY-SPEC-v0_6_0.md`) enforces five structural guarantees:

1. **Boot-Sized `[FrameMeta; N]` & Unbounded Page Tables:** Physical memory discovery dynamically sizes the lock-free allocation bitmap and `[halos_kmem::FrameMeta; N]` array in `PHYS_MAP_BASE`, lifting v0.5.0's 256 MiB RAM ceiling and 64-frame intermediate page-table cap via intrusive `FrameMeta.next_frame` lists and explicit `FrameState` typestates (`Reserved | Free | KernelStatic | PageTable | UserRam | DmaPinned | IpcBulk | TraceRing | IoQueuePool | VmmResetQuarantined`).
2. **Strict Direct-Map W^X & `RELRO`:** Relocations targeting `SegmentPerms::ReadExecute` or `SegmentPerms::ReadOnly` are unconditionally rejected across Berth, Core, and Kernel (`TextRelocationForbidden`). Mutable pointer tables use `SegmentPerms::ReadOnlyAfterReloc` (`RELRO`). All segment population and relocation writes execute through `PHYS_MAP_BASE` on an unpublished `StagingRoot`, installing `.text` PTEs directly as `Protection::ReadExecute` and sealing `RELRO` as `Protection::ReadOnly` prior to publication — **executable frames are never mapped writable in user page tables at any instant**.
3. **Linear Page-Table Typestates (`StagingRoot` → `PublishedRoot`):** Construction mutates `StagingRoot` with **0 TLB shootdown IPIs**. `StagingRoot::publish(pcid)` crosses a `Release` fence into `PublishedRoot { inner, pcid, active_cpus: AtomicCpuMask }`. Teardown sends **at most 1 batched IPI strictly to `active_cpus`**.
4. **Complete `RegionBacking` Accounting & `PHYS_MAP_BASE` `ValidatedUserSlice`:** Every user PTE in `PML4[0..255]` belongs to a `Region` in `ProcessMemory.regions` with `Protection::{None, ReadOnly, ReadWrite, ReadExecute}` and `RegionBacking::{Ram, Guard, MmioBar, DmaPinned, IoQueuePool, TopologyState}`. Cross-space syscall and Two-Tier IPC copies resolve `ValidatedUserSlice<'space>` exclusively over `RegionBacking::Ram` (and local `CorePollStack` during synchronous syscalls), copying page chunks via `PHYS_MAP_BASE` with **zero `CR3` switches, zero `STAC`/`CLAC` byte loops, and structural exclusion of `MmioBar` device registers**.
5. **Hardware IOMMU & `IoQueue` (`IOMMU-IO-SPEC-v0_6_0.md`):** `RegionBacking::DmaPinned` maps zeroed frames into both user VA space and the device's hardware `IommuDomain` SLPT at an opaque `IoVa`, never exposing `PhysFrameId` to Ring 3. On environments without hardware VT-d/AMD-Vi, raw PCIe assignment is denied and I/O proceeds exclusively via kernel-validated `KernelCap::IoQueue`.

---

## 6. Dual-Flavour Execution Model & Option B $O(\text{cores})$ Stackless Polling

### 6.1 Orthogonal `ProgramAbi`

HALOS v0.6.0 decouples runtime substrate from continuation mechanics (`EXEC-MODEL-SPEC-v0_6_0.md §2`):

| `RuntimeSubstrate` | `ExecFlavour::Stackless { frame_bytes, initial_state, schema_hash }` | `ExecFlavour::Stackful { stack_pages }` |
| :--- | :--- | :--- |
| **`HalosNative`** | Native Rust state machine (`#[derive(PodContinuation)]`, `poll_step -> PollDisposition`). Rehydratable across restarts. | First-class native `#![no_std]` Rust service (`sentinel-core`, `berth`, `virtio-blk`, `vfs-svc`, `trace-svc`, `sentinel-logic`). Cold-restarted. |
| **`HalosRune`** | Clean-room `halos-rune-vm` driving an AOT `#[sentinelproc]` `HRNEUNIT` v2 flat-state unit (`await ipc_recv(slot)` / `await yield_state()`). Rehydratable. | Clean-room `halos-rune-vm` running a `UnitKind::Stackful` `HRNEUNIT` v2 program on a persistent `ProcessStack`. Cold-restarted. |
| **`SystemVAmd64`** | *Structurally invalid (rejected).* | Far-forward third-party static System V AMD64 compatibility ELF (gated by policy). |

### 6.2 Option B: Hardware-Sound $O(\text{cores})$ Core-Local Stackless Running Stack

To achieve true $O(\text{cores})$ stack memory scaling on bare-metal x86_64 without cross-domain stack leakage, HALOS v0.6.0 locks **Option B (`CorePollStack`)**:

1. **Zero Per-Process Stack Allocation:** A stackless process allocates **0 stack pages** in `PML4[0..255]`. Instead, each online CPU owns one `CorePollStack` (`16 KiB` = 4 RAM pages + unmapped lower/upper guard pages) pre-wired into a CPU-private `PDPT → PD → PT` subtree for canonical slot **`PML4[255]` (`CORE_POLL_STACK_VA = 0x0000_7F80_0000_1000 .. 0x0000_7F80_0000_5000`)**.
2. **Grafted Only While Actively Polling:** On poll dispatch on CPU $c$, the kernel writes `cpu.poll_stack.pml4e_bits` into `PML4[255]` of the process's PML4, arms the LAPIC poll-budget watchdog (`MAX_POLL_SLICE_US`), scrubs GPR/SIMD registers, and enters the returning `poll_step` entry point.
3. **Unwound Cooperative Park & Dirty-Bit Scrub:** `poll_step` returns `PollDisposition::WaitEndpoints { mask, next_state }` (or `Exit`), completely unwinding its call stack before invoking `OpSelector::PollPark`. On `PollPark` (or any fault / `PollTimeout` / `DestroyProcess`), the kernel clears `PML4[255] = 0`, zeroes every `CorePollStack` page whose hardware `PTE.D` (Dirty) bit is set via `PHYS_MAP_BASE`, clears `PTE.A | PTE.D`, executes local `INVPCID(SINGLE_CONTEXT, pcid)` (flushing both TLB and paging-structure caches with zero cross-CPU IPIs), and parks the process in **`ProcessSlotState::QuiescentAwait`**.
4. **`QuiescentAwait`-Only Continuation Capture:** Kernel-authoritative `exec::FrameMeta { schema_hash, frame_bytes, resume_state, arena_bump_off, .. }` lives in Ring-0 `ProcessMemory`, never in Ring-3 writable `HEAP`. `OpSelector::CaptureFrame` is permitted **exclusively** in `ProcessSlotState::QuiescentAwait` (structurally rejecting `Suspended`, `Running`, and `Faulted`), and rehydration verifies `schema_hash` in constant time.

### 6.3 Clean-Room Transactional `halos-rune-vm` & Declarative Boot

All references to vendored Runestick and `rune-alloc` are retired. Policy (`UnitKind::Policy`), stackless Rune actors (`UnitKind::SentinelProcStackless`), stackful Rune programs (`UnitKind::Stackful`), and HTrace filters (`UnitKind::TraceProbe`) execute on HALOS's clean-room, zero-allocation, `#![forbid(unsafe_code)]` **`halos-rune-vm`** consuming BLAKE3-verified `HRNEUNIT` v2 bytecode (`EXEC-MODEL-SPEC-v0_6_0.md §5`). All VM host effects (`TopologyActionBatch` proposals, trace records, and `frame_bytes` slot writes) are staged in a transactional `StepEffects` buffer committed **only** on trap-free step completion.

At boot, the kernel verifies the `HLOSSIG2` Ed25519 signature over the boot bundle (failing closed at compile time under `require-signed-boot` if `HALOS_BOOT_PUBKEY_HEX` is unset or matches a known test vector) and launches `sentinel-core` with the declarative `SystemBootManifest`, bringing up `berth`, `sentinel-logic`, `trace-svc`, `virtio-blk`, `vfs-svc`, and configured application topologies concurrently as a persistent multi-core operating system.
