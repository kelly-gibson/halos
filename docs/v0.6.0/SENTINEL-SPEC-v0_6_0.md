# SENTINEL-SPEC — Minimal-Policy Microkernel & User-Space Supervision Architecture

**Version:** 0.6.0 (Normative)  
**Status:** Normative Architecture & Syscall/IPC ABI Freeze  
**Supersedes:** `SENTINEL-SPEC-v0_5_0.md`  
**Companion Specifications:**
- `HALOS-MEMORY-SPEC-v0_6_0.md` (Regions, `Protection::None`, `StagingRoot` → `PublishedRoot`, `FrameMeta`, `StartRecord` v2)
- `EXEC-MODEL-SPEC-v0_6_0.md` (Orthogonal `RuntimeSubstrate` × `ExecFlavour`, `O(cores)` `CorePollStack`, `PollPark`, rehydration)
- `SENTINELPROC-CONTRACT-v0_6_0.md` (`halos-runec`, clean-room `halos-rune-vm`, `HRNEUNIT` v2, transactional `StepEffects`)
- `IOMMU-IO-SPEC-v0_6_0.md` (Mandatory VT-d/AMD-Vi `IommuDomain`, `IoVa` DMA grants, Firecracker paravirt `IoQueue`, MSI-X `CAP_IRQ`)
- `BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md` (`HALOS_BUNDLE` v2, `SystemBootManifest`, `HLOSSIG2`, fail-closed `require-signed-boot`)
- `HTRACE-SPEC-v0_6_0.md` (Capability-owned `TraceSession`, `UnitKind::TraceProbe`, binary `HTRACE02` export)
- `VFS-SPEC-v0_6_0.md` (4 KiB CoW Merkle extent store, kernel-authenticated `RecvMeta` `MountGrantTable`)

---

## 0. Summary of Normative v0.5.0 → v0.6.0 Architectural Changes

HALOS v0.6.0 resolves the eight structural contradictions identified in the v0.5.0 Principal Architect Audit (`AUDIT-BASELINE-v0_5_0.md`) by making illegal states unrepresentable across the Ring-0/Ring-3 boundary:

1. **Pure Slot-Capability ABI (Zero `Capability(u128)` Bearer Tokens in Ring 3):** `Capability(u128)`, `CapPair`, 24-bit keyed BLAKE3 MACs (`compute_mac24`), and 32-bit wire epoch truncations are **deleted** from user space, syscalls, and IPC. Ring 0 stores MAC-free, strongly typed `KernelCap` objects carrying full 64-bit `Epoch(NonZeroU64)` and RAII resource handles in each process's kernel-private `CSpace`. All capability installation, delegation, and rebinding execute through explicit, atomic `SlotMutation` and `CapTransfer` descriptors—including kernel-enforced **`CapTransferMode::LeaseUntilReply`** auto-revoking Berth's image capability the instant Berth replies or faults.
2. **Typed `.note.halos` `CSpaceLayout` & Ring-0 `DomainPolicy` Ceilings:** Every binary embeds a declarative `CSpaceLayout` note mapping `TypedSlot<T>` indices to `ExpectedCapKind` discriminants, verified at compile time and construction time (retiring positional magic slot numbers and `find_handle_nth` mislabelling). Ring 0 retires v0.5.0's dead `CapDomainTable` sidecar and actively enforces `DomainTable` `DomainPolicy` ceilings on every `SlotMutation` and `CapTransfer`, making `BerthZeroPrivilege` an unconditional kernel invariant rather than a TLA+ assumption.
3. **Pure Event-Driven `sentinel-core` via `CoreController` & `SystemBootManifest`:** All milestone scripts and boot-module filename sniffing are prohibited in `services/sentinel-core` and `src/kernel/init.rs`. `sentinel-core` is a pure reactive daemon driven exclusively by `halos_sentinel_core::CoreController`, booting all declared services concurrently from a signed `SystemBootManifest` (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md`). Qualification assertions live exclusively in an unprivileged `apps/qual-runner` actor.
4. **Clean Mechanism vs. Policy Boundary (`TopologyActionBatch`):** `Decision::RestartGroup`, `Decision::Escalate`, and the split `Decision` + `LogicProposal` channels are retired. `PolicyEvent` supplies ordered `group_members` from `Topology` (eliminating `ev.pid + 1` arithmetic), and `sentinel-logic` returns a single transactional `TopologyActionBatch` (`RestartProcess`, `TeardownProcess`, `StartProgram`, `RebindSlots`).
5. **Dedicated `SupervisorSlot` & Persistent `TopologyStateRegion`:** Ring 0 separates `SupervisorSlot` from worker slots so a `sentinel-core` fault never touches the worker `KernelEvent` FIFO queue (eliminating the FIFO head-pop bug) and delivers `KernelEvent::SentinelFault` first upon recovery. Core's `Topology` is backed by a kernel-preserved, double-buffered, BLAKE3-checksummed `TopologyStateRegion` mapped across Core epochs; Epoch `E+1` reconciles against `QueryProcessTable` using a typed `ProcessState` wire enum and atomically rebinds `sentinel-logic`.
6. **Honest Orthogonal `ProgramAbi` & `O(cores)` Stackless `PollPark`:** `ProgramAbi` factors cleanly into `(RuntimeSubstrate, ExecFlavour)`, giving native `#![no_std]` Rust stackful daemons a first-class `(HalosNative, Stackful)` identity and forbidding `PT_TLS` on stackless images. Stackless processes allocate **zero** per-process 16 KiB poll stacks; they execute bounded non-preemptible poll bursts on a core-local `CorePollStack` (`O(online_cpus)`), unwind via `OpSelector::PollPark` into `ProcessState::QuiescentAwait` (overrun -> `FaultKind::PollTimeout`), and store `FrameMeta` exclusively inside kernel `ProcessMemory` (`CaptureFrame` restricted strictly to `QuiescentAwait`).
7. **Absolute Prohibition of Text Relocations (`SegmentPerms::RelRo`):** Berth, Core `validate_manifest`, and the Ring-0 Constructor unconditionally reject any relocation targeting `SegmentPerms::ReadExecute` or `SegmentPerms::ReadOnly` (`TextRelocationForbidden`). `.text` frames are populated via `PHYS_MAP_BASE` and mapped into `StagingRoot` directly as `Protection::ReadExecute`.
8. **Consolidation on Clean-Room `halos-rune-vm`, Static Priority Scheduler, Hardware IOMMU, & Zero Crash Backdoors:** All stale references to the BORE scheduler and vendored Runestick/`rune-alloc` are retired in favour of the deterministic 64-priority per-CPU `BitmapRunQueue` and clean-room `halos-rune-vm`. Device capabilities cross-reference `IOMMU-IO-SPEC-v0_6_0.md` (`MintDeviceIo` with mandatory hardware IOMMU vs. `MintIoQueue` for Firecracker). All synthetic fault triggers are gated behind `#[cfg(feature = "fault-injection")]` and forbidden in production builds.

---

## 1. Purpose and Scope

This specification normatively defines the system architecture, trust boundaries, capability model, process supervision state machines, Core recovery protocol, and Ring-0/Ring-3 syscall and IPC Application Binary Interface (ABI) for HALOS v0.6.0.

Where any v0.5.0 document, comment, or ops runbook conflicts with this specification, **this document governs**. All wire formats are little-endian, fixed-bound, pointer-free, `#![no_std]`, and `#![forbid(unsafe_code)]` across `halos-abi`, `halos-cap`, `halos-sentinel-core`, and `halos-berth`.

---

## 2. Architectural Model & Trust Boundaries

### 2.1 The Four Principal Components

```mermaid
flowchart TD
    BM["Signed HALOS_BUNDLE v2\n(SystemBootManifest + ELFs + HRNEUNIT v2)"]
    K["Ring-0 Microkernel\n(SMP PerCpu BitmapRunQueue, MMU, IOMMU, CSpace, IPC, CoreRecovery)"]
    SC["Sentinel-Core (SupervisorSlot, Ring 3)\n(CoreController + Persistent TopologyStateRegion)"]
    SL["Sentinel-Logic (WorkerSlot, Ring 3)\n(halos-rune-host + halos-rune-vm Policy Unit)"]
    B["Berth (WorkerSlot, Ring 3)\n(Zero-Privilege ELF64 & .note.halos Parser)"]
    W["Isolated Ring-3 Daemons & Workloads\n(virtio-blk, vfs-svc, trace-svc, apps/*)"]

    BM -->|"Verified once at boot (HLOSSIG2)"| K
    K <-->|"Synchronous Primitive Syscalls (0x100..0x109)\n& KernelEvent FIFO + Supervisor Recovery"| SC
    SC <-->|"PolicyEvent -> TopologyActionBatch (IPC)"| SL
    SC <-->|"BerthParseReq (LeaseUntilReply) -> BerthEvent (IPC)"| B
    K <-->|"Unprivileged Syscalls (0x00..0x07)\n& IOMMU-Isolated DeviceIo / IoQueue"| W
    SC -.->|"Lifecycle & SlotMutation Control"| W
```

1. **Ring-0 Kernel:** Implements pure hardware and isolation mechanisms: symmetric per-CPU SMP scheduling (`64`-priority `BitmapRunQueue` across all online cores `0..online_cpus`), typestate MMU management (`StagingRoot` → `PublishedRoot`), mandatory hardware IOMMU domains (`VT-d`/`AMD-Vi`/`virtio-iommu`) and paravirtual `IoQueue` validation (`IOMMU-IO-SPEC-v0_6_0.md`), capability enforcement (`CSpace` + `DomainTable`), synchronous/asynchronous two-tier IPC, session-isolated HTrace rings, and **exactly two bounded structural primitives**:
   - **`ConstructAddressSpace`:** Builds an isolated `PublishedRoot` and `CSpace` atomically from a Core-validated `ManifestBuf` and `SlotMutation` list without ever parsing ELF bytes.
   - **`CoreRecovery`:** Reconstructs `SupervisorSlot` (`sentinel-core`) from its sealed boot image + manifest under a fresh 64-bit `Epoch` while preserving all worker processes, pending `KernelEvent`s, and the committed `TopologyStateRegion`.
2. **Sentinel-Core (`services/sentinel-core`):** Runs in Ring 3 inside the dedicated `SupervisorSlot` (`DomainId(1)`). Driven solely by `halos_sentinel_core::CoreController`, Core maintains the authoritative `Topology` inside `TopologyStateRegion`, validates Berth manifests, enforces `CorePolicyBounds`, translates validated `TopologyActionBatch` items into Ring-0 primitive syscalls, and reports immutable `PolicyEvent` facts to `sentinel-logic`. Core contains **zero** ELF parsing, **zero** supervision heuristics, and **zero** milestone scripts.
3. **Sentinel-Logic (`services/sentinel-logic`):** Runs in an unprivileged Ring-3 worker address space (`DomainPolicy::LOGIC_SANDBOX`). Hosts `halos-rune-vm` via `halos-rune-host` executing an ahead-of-time compiled `HRNEUNIT` v2 `UnitKind::Policy` bytecode unit (`SENTINELPROC-CONTRACT-v0_6_0.md`). Evaluates `PolicyEvent`s deterministically under a strict VM fuel budget and returns a `TopologyActionBatch`. Holds **zero** kernel lifecycle, constructor, I/O, or memory-mapping capabilities.
4. **Berth (`services/berth`):** Runs in an unprivileged Ring-3 worker address space governed by `DomainPolicy::BERTH_ZERO_PRIVILEGE`. Receives a per-request, kernel-enforced `LeaseUntilReply` `IMAGE_READ` capability over IPC, parses ELF64 headers and `.note.halos` descriptors, and replies with a fixed-shape `BerthEvent` (`ImageParsed(ManifestBuf)` or `ParseFailed`). Holds **zero** persistent image capabilities and **zero** kernel, memory, I/O, trace, or lifecycle capabilities.

### 2.2 Normative Authority & Prohibition Matrix

| Component | Maximum `DomainPolicy` Ceiling | Permitted Operations | Structurally Forbidden (Enforced by Ring 0) |
| :--- | :--- | :--- | :--- |
| **Ring-0 Kernel** | Root TCB | MMU/IOMMU PTEs, SMP scheduling, IPC copy via `PHYS_MAP_BASE`, `CSpace` & `DomainTable` checks, `ConstructAddressSpace`, `CoreRecovery` | ELF/bytecode parsing, supervision strategy, external Rust crates |
| **Sentinel-Core** | `SENTINEL_CORE` (`PROC_LIFECYCLE \| IPC_ROUTE \| OBSERVE \| SANDBOX \| CONSTRUCT`) + `IMAGE_READ` + `ENDPOINT_*` | `0x100..=0x109` primitives, `CREATE_ENDPOINT`, `CLOSE_ENDPOINT`, `POP_KERNEL_EVENT`, `FIND_BOOT_MODULE`, `TopologyStateRegion` commits | ELF parsing, raw PTE manipulation, `SystemShutdown` (in daemon mode), policy heuristics |
| **Sentinel-Logic** | `ENDPOINT_SEND \| ENDPOINT_RECV \| IMAGE_READ` | Receive `LogicPolicyReq`, load `HRNEUNIT` v2 via `IMAGE_READ`, return `TopologyActionBatch`, emit USDT `Trace` | Any `0x100..=0x109` syscall, `DeviceIo`, `IoQueue`, `TraceSession`, `SystemShutdown` |
| **Berth** | `BERTH_ZERO_PRIVILEGE` (`ENDPOINT_SEND \| ENDPOINT_RECV \| IMAGE_READ`) | Read leased `IMAGE_READ` slice during `ParseImage`, return `BerthEvent` (auto-revoking lease on send) | Retain `IMAGE_READ` past reply, any `0x100..=0x109` syscall, `DeviceIo`, `IoQueue`, `TraceSession`, `SANDBOX`, `CONSTRUCT` |
| **Ring-3 Drivers** | `ENDPOINT_* \| IMAGE_READ` + scoped `DeviceIo` *or* `IoQueue` | `IO_MAP_MMIO`, `IO_ALLOC_DMA` (`IoVa` only), `IO_BIND_IRQ`, or `IO_QUEUE_SUBMIT` (`IOMMU-IO-SPEC-v0_6_0.md`) | Learning host `PhysAddr`, Bus-Master DMA without active `IommuDomain`, cross-domain capabilities |
| **Workloads** | `ENDPOINT_*` (+ optional `IMAGE_READ` for Rune units) | `EndpointSend`, `EndpointRecv`, `PollPark` / `EndpointWait`, `Trace`, `ProcessExit` | Ambient syscalls, cross-domain IPC without explicitCore-minted `Endpoint` slot |

---

## 3. Pure Slot-Capability Architecture & Ring-0 `DomainPolicy`

### 3.1 Elimination of `Capability(u128)` Wire Tokens

> [!IMPORTANT]
> **Normative Invariant (`CAP-NO-WIRE-TOKEN`):** User space NEVER sees, stores, marshals, or passes capability bits or cryptographic MACs. `Capability(u128)` and `CapPair` do not exist in `halos-abi`. Every capability reference crossing Ring 3 ↔ Ring 0 or Core ↔ Berth/Logic names a `CapSlot(u32)` index (`0..MAX_CSPACE_SLOTS`, `MAX_CSPACE_SLOTS = 64`) into a kernel-owned `CSpace`.

Inside Ring 0, each occupied `ProcessSlot` owns a `[Option<KernelCap>; MAX_CSPACE_SLOTS]` array. Each `KernelCap` variant holds:
- Full 64-bit `Epoch(NonZeroU64)` (32-bit epoch truncation is impossible; capability forgery probability is **0** with **0** per-syscall BLAKE3 MAC hashing).
- Strongly typed RAII kernel handles (`OwnedMemoryGrant`, `OwnedEndpointGrant`, `OwnedImageGrant`, `OwnedSupervisorGrant`, `OwnedDeviceGrant`, `OwnedIoQueueGrant`, `OwnedTraceSession`, `OwnedVfsMount`, `OwnedShutdownGrant`) whose `Drop` implementation automatically decrements reference counts, reclaims `TraceSession` rings/cursors, invalidates VFS mount handles, or unmaps SLPT DMA entries + flushes IOTLBs when the last reference is revoked or the process terminates.

### 3.2 Shared Non-Zero Identity Newtypes (`halos-abi::types`)

Sentinel `0` is unrepresentable in live Rust handle types; wire decoders reject `0` with `WireError::ZeroSentinelForbidden`:

```rust
use core::num::{NonZeroU32, NonZeroU64};

pub const FRAME_SIZE: usize = 4096;
pub const MAX_REGIONS: usize = 32;
pub const MAX_CSPACE_SLOTS: usize = 64;

/// Slot 0 is universally reserved for the process's synthesized `HEAP` (`MemoryGrant`).
/// Immutable across `RebindCapabilities`.
pub const CAP_SLOT_HEAP: CapSlot = CapSlot(0);

#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct Epoch(pub NonZeroU64);

impl Epoch {
    pub const INITIAL: Self = Self(NonZeroU64::MIN); // 1

    #[inline]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.get().checked_add(1) {
            Some(v) => NonZeroU64::new(v).map(Self),
            None => None,
        }
    }
}

#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct ProcessId(pub NonZeroU64);

#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct DomainId(pub NonZeroU64);

#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct GroupId(pub NonZeroU64);

#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct EndpointId(pub NonZeroU64);

#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct ModuleId(pub NonZeroU32);

#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct CapSlot(pub u32);
```

### 3.3 Capability Rights Bitflags & `DomainPolicy` Ceilings

```rust
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct CapClass(pub u8);

impl CapClass {
    pub const NONE: Self          = Self(0);
    pub const PROC_LIFECYCLE: Self = Self(1 << 0);
    pub const IPC_ROUTE: Self      = Self(1 << 1);
    pub const OBSERVE: Self        = Self(1 << 2);
    pub const SANDBOX: Self        = Self(1 << 3);
    pub const CONSTRUCT: Self      = Self(1 << 4);
    pub const ENDPOINT_SEND: Self  = Self(1 << 5);
    pub const ENDPOINT_RECV: Self  = Self(1 << 6);
    pub const IMAGE_READ: Self     = Self(1 << 7);

    pub const SENTINEL_CORE: Self = Self(
        Self::PROC_LIFECYCLE.0
            | Self::IPC_ROUTE.0
            | Self::OBSERVE.0
            | Self::SANDBOX.0
            | Self::CONSTRUCT.0,
    );
    pub const ALL: Self = Self(0xFF);
}

#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub enum TraceScopeCeiling {
    None = 0,
    OwnDomain = 1,
    System = 2,
}

/// Immutable per-domain privilege ceiling enforced in Ring 0 (`DomainTable`;
/// v0.5.0's dead `CapDomainTable` sidecar is retired per `HALOS-MEMORY-SPEC-v0_6_0.md §5.4`)
/// on every `SlotMutation` and IPC `CapTransfer`.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct DomainPolicy {
    pub allowed_cap_classes: CapClass,
    pub allowed_io_classes: IoClass,        // NONE | MMIO | DMA | IRQ (IOMMU-IO-SPEC-v0_6_0)
    pub allow_io_queue: bool,               // Paravirt VirtIO IoQueue ceiling
    pub allowed_trace_classes: TraceClass,  // NONE | READ_RING | CONFIGURE
    pub max_trace_scope: TraceScopeCeiling,
    pub allow_vfs_mount: bool,              // Permits `ExpectedCapKind::VfsMount` (`VFS-SPEC-v0_6_0`)
    pub allow_shutdown: bool,               // True ONLY for `qual` domain in qual builds
    pub _pad: u8,                           // Explicit zeroed alignment byte
    pub max_processes: u16,
    pub max_memory_frames: u32,
}

impl DomainPolicy {
    /// Structural Ring-0 enforcement of `BerthZeroPrivilege`: Berth can NEVER
    /// receive lifecycle, constructor, sandbox, observe, route, I/O, trace, VFS, or shutdown caps.
    pub const BERTH_ZERO_PRIVILEGE: Self = Self {
        allowed_cap_classes: CapClass(
            CapClass::ENDPOINT_SEND.0 | CapClass::ENDPOINT_RECV.0 | CapClass::IMAGE_READ.0,
        ),
        allowed_io_classes: IoClass::NONE,
        allow_io_queue: false,
        allowed_trace_classes: TraceClass::NONE,
        max_trace_scope: TraceScopeCeiling::None,
        allow_vfs_mount: false,
        allow_shutdown: false,
        _pad: 0,
        max_processes: 1,
        max_memory_frames: 512,
    };

    pub const BERTH_CEILING: Self = Self::BERTH_ZERO_PRIVILEGE;
}
```

**Ring-0 `DomainPolicy` Invariants:**
1. Child domains derived via `OpSelector::ManageDomain` MUST monotonically attenuate their parent's `DomainPolicy` (`child.is_subset_of(parent)`), or Ring 0 rejects the derivation with `SyscallStatus::PermissionDenied`.
2. Every `SlotOp::Replace` and every `EndpointSend` carrying `Some(CapTransfer)` checks the target process's active `DomainSlot` in `DomainTable`: if the granted capability kind, rights bitmask, or trace scope exceeds `target_domain.policy`, Ring 0 aborts the entire syscall atomically with `SyscallStatus::PermissionDenied`.

### 3.4 `.note.halos` `CSpaceLayout` & Compile/Construction-Time `TypedSlot<T>`

To eliminate hardcoded positional slot assumptions (`io_slot.0 == 3`) and `StartHandle` kind spoofing, every HALOS v0.6.0 ELF binary embeds **two** `.note.halos` (`PT_NOTE`) records with owner `b"HALOS\0"`:
1. **`HALOS_NOTE_TYPE_ABI_V2` (`0x4841_0002`):** Declares `(RuntimeSubstrate, ExecFlavour, size_param, initial_state, schema_hash)` (`EXEC-MODEL-SPEC-v0_6_0.md §2.2`, §5.3).
2. **`HALOS_NOTE_TYPE_CSPACE_SCHEMA` (`0x4841_0003`):** Declares the exact `CSpaceLayout` expected by the binary:

```rust
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ExpectedCapKind {
    Empty            = 0,
    HeapGrant        = 1, // Mandatory at CapSlot(0)
    EndpointSend     = 2,
    EndpointRecv     = 3,
    EndpointSendRecv = 4,
    ImageRead        = 5,
    SupervisorCore   = 6, // rights_mask = required CapClass bits
    DeviceIo         = 7, // rights_mask = required IoClass bits (IOMMU-IO-SPEC-v0_6_0)
    IoQueue          = 8, // Firecracker/paravirt validated VirtIO queue
    TraceSession     = 9, // rights_mask = required TraceClass bits (`HTRACE-SPEC-v0_6_0`)
    SystemShutdown   = 10,
    VfsMount         = 11, // rights_mask = required MountRights (`VFS-SPEC-v0_6_0`)
}

/// 4-byte slot contract entry inside `.note.halos` (`HALOS_NOTE_TYPE_CSPACE_SCHEMA`),
/// `ManifestBuf.cspace_layout`, and `HRNEUNIT` v2.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct CSpaceSlotSpec {
    pub slot: u8,
    pub expected_kind: ExpectedCapKind,
    pub rights_mask: u8,
    /// Bit 0 (`SLOT_FLAG_OPTIONAL = 0x01`): slot may start empty (e.g., Berth's lease slot).
    /// Bit 1 (`SLOT_FLAG_LEASE_TARGET = 0x02`): slot accepts `CapTransferMode::LeaseUntilReply`.
    pub flags: u8,
}

/// Zero-cost Rust compile-time typed slot wrapper in `halos-rt` / `halos-abi`.
#[repr(transparent)]
pub struct TypedSlot<R: CapRole> {
    slot: CapSlot,
    _role: core::marker::PhantomData<fn() -> R>,
}
```

**Construction, Rebind, & IPC Transfer Verification Rule (`Option<CSpaceLayout>` in `halos-cap::CSpace`, `ARCH-QA-LOG QA-018`):**
- `HALOS_NOTE_TYPE_CSPACE_SCHEMA` (`0x4841_0003`) carries `K` packed 4-byte `CSpaceSlotSpec` records (`n_descsz == 4 * K`, `1 <= K <= 64`, sorted strictly ascending by `slot`, `(flags & !0x03) == 0`). Every `HalosNative` and `HalosRune` binary MUST carry both `0x4841_0002` and `0x4841_0003` (`cspace_slot_count == 0` is permitted solely for `SystemVAmd64`).
- Slot 0 MUST be declared as `CSpaceSlotSpec { slot: 0, expected_kind: ExpectedCapKind::HeapGrant, rights_mask: Protection::ReadWrite as u8, flags: 0 }`; `EndpointSend`/`EndpointRecv`/`EndpointSendRecv`, `ImageRead`, `IoQueue`, and `SystemShutdown` carry `rights_mask == 0` (exact endpoint `EpRights` match; `ImageRead` matches `lease_reply_ep.is_some() == ((flags & SLOT_FLAG_LEASE_TARGET) != 0)`, where `SLOT_FLAG_LEASE_TARGET` requires `SLOT_FLAG_OPTIONAL` and `slot != 0`); `SupervisorCore` (`CapClass`), `DeviceIo` (`IoClass`), `TraceSession` (`TraceClass`), and `VfsMount` (`MountRights`) carry non-empty required rights satisfied via `req.is_subset_of(cap_rights)`.
- Validated `Option<CSpaceLayout>` lives directly inside `halos_cap::CSpace` (bound atomically during `ConstructAddressSpace`), verifying that every non-optional `CSpaceSlotSpec` is occupied and every installed capability matches its declared `CSpaceSlotSpec` (`SyscallStatus::SchemaMismatch`).
- Once bound, `RebindCapabilities` rejects `CapSlot(0)` (`SyscallStatus::PermissionDenied`), permits `SlotOp::Revoke` on `slot in 1..64`, and checks `SlotOp::Replace` against `CSpaceLayout` (`SyscallStatus::SchemaMismatch`), while IPC `CapTransfer` enforces `CSpaceLayout` compatibility (including `SLOT_FLAG_LEASE_TARGET` on `LeaseUntilReply`) as a non-retryable security check prior to `SlotOccupied` (`QA-007`, `QA-018`).

### 3.5 Atomic `SlotMutation` & `CapTransferMode::LeaseUntilReply`

```rust
pub const MAX_SLOT_MUTATIONS: usize = 32;

#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum EpRights {
    Send     = 1,
    Recv     = 2,
    SendRecv = 3,
}

/// Sentinel-free typed rights attenuation (`ARCH-QA-LOG QA-006`, 2 bytes `[tag, val]` on wire).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum RightsAttenuation {
    #[default]
    Keep,
    Memory(Protection),
    Endpoint(EpRights),
    Authority(CapClass),
    DeviceIo(IoClass),
    Trace(TraceClass),
    VfsMount(MountRights),
    ImageRead,
}

/// Explicit kernel capability specification used inside `SlotOp::Replace`.
/// All capability minting and installation in HALOS v0.6.0 occurs exclusively through
/// `SlotOp::Replace(CapGrantSpec)` in `CreateProcess`, `ConstructAddressSpace`, and
/// `RebindCapabilities` (imperative `MINT_*` `CapInvoke` sub-selectors are retired).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CapGrantSpec {
    /// Copy or move (with optional monotonic rights attenuation) a capability held in caller's `CSpace`.
    /// Linear capabilities (`DeviceIo`, `IoQueue`, `Trace`, `SystemShutdown`) MUST set `move_from_caller = true`.
    DelegateFromCaller {
        caller_slot: CapSlot,
        move_from_caller: bool,
        attenuate_rights: RightsAttenuation,
    },
    /// Mint an IPC endpoint capability (`CapClass::IPC_ROUTE` required).
    MintEndpoint {
        endpoint: EndpointId,
        rights: EpRights,
    },
    /// Mint an immutable `BootModuleRegistry` read capability (`CapClass::CONSTRUCT` or `IPC_ROUTE`).
    MintImageRead {
        module_id: ModuleId,
    },
    /// Mint a hardware IOMMU-isolated PCIe device capability (`IOMMU-IO-SPEC-v0_6_0.md`).
    /// Fails closed (`PermissionDenied`) if `rights.contains(IoClass::DMA)` and no active
    /// hardware VT-d/AMD-Vi/virtio-iommu translates `bdf`.
    MintDeviceIo {
        bdf: PciBdf,
        iommu_domain: DomainId,
        rights: IoClass,
    },
    /// Mint a kernel-validated paravirtual VirtIO queue capability (`IOMMU-IO-SPEC-v0_6_0.md`)
    /// for vIOMMU-less microVMs (Firecracker `--enable-pci`).
    MintIoQueue {
        bdf: PciBdf,
        queue_index: u16,
        max_descriptors: u16,
    },
    /// Mint an isolated, budget-charged `TraceSession` capability (`HTRACE-SPEC-v0_6_0.md`).
    MintTraceSession {
        scope: TraceScope,
        rights: TraceClass,
        ring_pages_per_cpu: u16,
        exclude_owner_domain: bool,
    },
    /// Mint a domain-scoped persistent VFS volume mount capability (`VFS-SPEC-v0_6_0.md`).
    MintVfsMount {
        volume_id: VolumeId,
        volume_epoch: Epoch,
        rights: MountRights,
    },
    /// Mint supervisory authority scoped to `target_domain` (`CapClass::SANDBOX` required).
    MintSupervisor {
        target_domain: DomainId,
        rights: CapClass,
    },
    /// Mint controlled hypervisor shutdown authority (`DomainPolicy.allow_shutdown` MUST be `true`).
    MintShutdown,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SlotOp {
    Keep,
    Revoke,
    Replace(CapGrantSpec),
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SlotMutation {
    pub target_slot: CapSlot,
    pub op: SlotOp,
}
```

#### Kernel-Enforced `LeaseUntilReply` Transfer to Berth

```rust
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CapTransferMode {
    /// Duplicate (with optional attenuation) into `dst_slot`.
    Copy { dst_slot: CapSlot },
    /// Move out of `src_slot` (clearing caller's `src_slot`) into `dst_slot`.
    Move { dst_slot: CapSlot },
    /// Install a temporary, non-delegable capability into `dst_lease_slot` of the
    /// receiving process, bound to the EndpointId in caller's `reply_ep_slot`.
    LeaseUntilReply {
        reply_ep_slot: CapSlot,
        dst_lease_slot: CapSlot,
    },
}

/// Fixed canonical LE wire byte size of `CapTransfer` across all three
/// `CapTransferMode` arms (`0..4`: `src_slot`, `4..8`: `mode_tag`,
/// `8..12`: `dst_slot`/`reply_ep_slot`, `12..16`: `0u32` pad or `dst_lease_slot`,
/// `16..18`: 2-byte `RightsAttenuation`). Non-zero pad bytes on `Copy`/`Move`
/// are rejected fail-closed by `CapTransfer::decode`.
pub const CAP_TRANSFER_WIRE_SIZE: usize = 18;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CapTransfer {
    pub src_slot: CapSlot,
    pub mode: CapTransferMode,
    pub attenuate_rights: RightsAttenuation,
}
```

**Normative `LeaseUntilReply` Lifecycle Rules:**
1. When Sentinel-Core sends `BerthParseReq` to Berth via `OpSelector::EndpointSend`, Core passes `CapTransfer { src_slot: core_img_slot, mode: CapTransferMode::LeaseUntilReply { reply_ep_slot: CORE_BERTH_REPLY_SLOT, dst_lease_slot: BERTH_IMG_LEASE_SLOT }, attenuate_rights: RightsAttenuation::ImageRead }` (`RightsAttenuation::Keep` is also accepted).
2. When Berth calls `OpSelector::EndpointRecv` on its request endpoint, Ring 0 verifies that `BERTH_IMG_LEASE_SLOT` is flagged `SLOT_FLAG_LEASE_TARGET` and currently empty (`SyscallStatus::AlreadyExists` otherwise), installs `KernelCap::ImageRead { module_id, leased_reply_ep: Some(reply_ep_id) }`, and writes `leased_cap_slot = BERTH_IMG_LEASE_SLOT.0` (`RecvFlags::LEASE_ATTACHED`) into Berth's `RecvMeta`.
3. While leased, any attempt by Berth to re-delegate `BERTH_IMG_LEASE_SLOT` via `CapTransfer` fails closed with `SyscallStatus::PermissionDenied`.
4. **Automatic Kernel Revocation:** The instant Berth executes `OpSelector::EndpointSend` targeting `reply_ep_id` (delivering `BerthEvent::ImageParsed` or `BerthEvent::ParseFailed`)—**or** if Berth faults/exits before replying—Ring 0 **atomically clears `BERTH_IMG_LEASE_SLOT`** before `EndpointSend` returns! Zero capability slots ever leak in Berth.

---

## 4. Sentinel-Core, `CoreController`, & Clean Mechanism/Policy Split

### 4.1 Event-Driven `sentinel-core` Daemon Invariant

1. `services/sentinel-core` MUST instantiate `halos_sentinel_core::CoreController` backed directly by `TopologyStateRegion` (§4.3).
2. Zero boot-module filename sniffing (`"trace-svc.elf"`, `"virtio-blk.elf"`, `"berth.manifest"`, etc.), zero `FIND_BOOT_MODULE` lookups, zero `ServiceBootSpec.name` string comparisons, and zero milestone test scripts may exist in `services/sentinel-core` or `src/kernel/init.rs`. Role identification in `sentinel-core` is 100% structural from `SystemBootManifest` (`boot_wave == 0` + `bootstrap_manifest_module` for `berth`, `BootGrantKind::ImageRead == supervision_policy_unit` for `sentinel-logic`, and `DomainId(1)` bridged endpoints for optional control channels; `ARCH-QA-LOG QA-025`).
3. At startup (`core_epoch == Epoch::INITIAL`), `sentinel-core` reads the single `BundleKind::SystemTopology` (`SystemBootManifest`) module via `IMAGE_READ`, initializes all declared domains, endpoints, groups, and edges in `CoreController`, constructs `berth` (`boot_wave == 0`) from `manifest.bootstrap_manifest_module`, and drives all declared services concurrently through the explicit `LifecycleState` machine (`Loading -> Parsing -> Validated -> Constructed -> Active -> Running`). Across any `RestartProcess` targeting a service `S` referenced by `EdgeKind::DependsOn` (`from = D, to = S`), `sentinel-core` autonomously closes and recreates `S`'s domain-owned endpoints at `new_ep_epoch` (causing `D`'s prior endpoint slots to fail closed with `SyscallStatus::StaleEpoch`) and atomically rebinds `D`'s matching `SLOT_FLAG_OPTIONAL` endpoint slots (`ManifestBuf.cspace_layout`) via `OpSelector::RebindCapabilities` (`ARCH-QA-LOG QA-025`).
4. Thereafter, `sentinel-core` runs an infinite blocking `EndpointWait` + `POP_KERNEL_EVENT` reactor loop (including its `SupervisorCore` `CapClass::OBSERVE` slot bit in `wait_ep_mask` for race-free `KernelEvent` wakeups; `ARCH-QA-LOG QA-022`) servicing:
   - `KernelEvent`s (`Fault`, `ProcessExited`, `SentinelFault`),
   - `BerthEvent` replies (`ImageParsed`, `ParseFailed`),
   - `LogicActionReply` batches (`TopologyActionBatch`), and
   - Dynamic policy hot-swap requests (`LogicHotSwapReq`).

### 4.2 Core ↔ Logic Wire Protocol (`PolicyEvent` & `TopologyActionBatch`)

Supervision strategy vocabulary (`RestartGroup`, `Escalate`, `one-for-all`, `rest-for-one`) is **deleted** from `halos-abi` and `sentinel-core`. Core reports structural facts—including the ordered member list of the subject's `Group`—and Logic returns an atomic batch of concrete mechanism actions:

```rust
pub const LOGIC_LOAD_UNIT_TAG: u32      = 0xD001;
pub const LOGIC_LOAD_REPLY_TAG: u32     = 0xD002;
pub const LOGIC_POLICY_EVENT_TAG: u32   = 0xD003;
pub const LOGIC_ACTION_REPLY_TAG: u32   = 0xD004;

/// Gated strictly behind `#[cfg(feature = "fault-injection")]`; forbidden in release builds.
#[cfg(feature = "fault-injection")]
pub const LOGIC_FAULT_TRIGGER_TAG: u32  = 0xD0FF;

pub const MAX_GROUP_MEMBERS: usize      = 32;
pub const MAX_TOPOLOGY_ACTIONS: usize   = 16;
pub const MAX_REBIND_MUTATIONS: usize   = 8;

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum PolicyEventKind {
    Fault         = 1,
    Exit          = 2,
    Start         = 3,
    Tick          = 4,
    ParseFailed   = 5,
    CoreRecovered = 6,
}

/// Fact-only event record delivered by Sentinel-Core to Sentinel-Logic (`on_event(ev)`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PolicyEvent {
    pub kind: PolicyEventKind,
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain_id: DomainId,
    pub group_id: Option<GroupId>,
    /// `FaultKind as u32` on `Fault`/`CoreRecovered`; `exit_code as u32` on `Exit`;
    /// `ParseError as u32` on `ParseFailed`; `0` otherwise.
    pub reason_code: u32,
    pub timestamp_tsc: u64,
    /// Exact ordered members of `group_id` as registered in Core's `Topology`.
    /// Enables `one_for_all` and `rest_for_one` in Rune without `pid + 1` arithmetic.
    pub group_member_count: u32,
    pub group_members: [Option<ProcessId>; MAX_GROUP_MEMBERS],
}

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum RestartMode {
    /// Provision fresh address space from state 0 / entry point.
    Cold = 0,
    /// Rehydrate from last captured `QuiescentAwait` frame if available; else `Cold`.
    RehydrateIfAvailable = 1,
}

/// Single mechanism-level action proposed by Sentinel-Logic.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum TopologyAction {
    RestartProcess {
        target: ProcessId,
        mode: RestartMode,
        reason_hint: u32,
    },
    TeardownProcess {
        target: ProcessId,
        reason_hint: u32,
    },
    StartProgram {
        module_id: ModuleId,
        domain_id: DomainId,
        group_id: Option<GroupId>,
        budget: ResourceBudget,
        placement: PlacementHint,
    },
    RebindSlots {
        target: ProcessId,
        mutation_count: u32,
        mutations: [SlotMutation; MAX_REBIND_MUTATIONS],
    },
}

/// Unified, atomic output of `sentinel-logic` replacing `Decision` + `LogicProposal`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct TopologyActionBatch {
    pub action_count: u32,
    pub actions: [Option<TopologyAction>; MAX_TOPOLOGY_ACTIONS],
}

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum LogicVmStatus {
    Ok              = 0,
    FuelExhausted   = 1,
    NoUnit          = 2,
    EffectsOverflow = 3,
    TrapError       = 4,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct LogicActionReply {
    pub vm_status: LogicVmStatus,
    pub fuel_remaining: u32,
    pub batch: TopologyActionBatch,
}
```

**Core Validation & Fail-Safe Rules:**
1. If `reply.vm_status != LogicVmStatus::Ok`, `sentinel-core` discards `reply.batch` in full (zero actions applied) and applies deterministic fail-safe mechanism fallback (for a crashed worker: bounded cold-restart if `consecutive_logic_failures <= 3`, otherwise leave halted in `Crashed` to prevent fault storms; for Logic itself: reconstruct `sentinel-logic` under `Epoch(n + 1)`).
2. When `vm_status == LogicVmStatus::Ok`, `CoreController` validates **every** `TopologyAction` in `batch.actions[..action_count]` against `Topology` invariants on its staging copy before committing `TopologyStateRegion` and issuing Ring-0 commands. Any invalid target PID, domain boundary violation, or illegal lifecycle transition rejects the entire batch without partial mutation.

### 4.3 Dedicated `SupervisorSlot` & Persistent `TopologyStateRegion`

#### 4.3.1 Ring-0 `SupervisorSlot` Separation (Eliminating FIFO Event Corruption)

1. Ring 0 stores `sentinel-core` in a dedicated `SupervisorSlot` (`SUPERVISOR_PID = ProcessId(1)`), structurally separate from `WorkerSlot`s (`2..=MAX_PROCESSES`).
2. **Worker Event Queue Isolation:** When `SupervisorSlot` faults (`#PF`, `#UD`, `#GP`, capability fault), Ring 0 **MUST NOT** enqueue a `FaultNotification` onto the worker `KernelEvent` FIFO ring and **MUST NOT** pop from the worker `KernelEvent` ring. Every pending worker `FaultNotification` and `ProcessExit` queued before or during Core recovery remains untouched in strict FIFO order.
3. **Recovery Latch & `SentinelFaultEvent` Delivery:** Ring 0 increments `core_epoch` via `Epoch::checked_next()` (full 64-bit `NonZeroU64`), populates the read-only `KernelRecoveryHeader` page, tears down Core's faulted `PublishedRoot`, constructs Core `Epoch(E + 1)` from the sealed `sentinel-core.manifest` + `sentinel-core.elf`, maps `TopologyStateRegion` at fixed VA `TOPOLOGY_REGION_VA` (`0x0000_7000_0000_0000`), and latches `pending_sentinel_fault = Some(SentinelFaultEvent { fault, faulted_core_epoch: E, new_core_epoch: E + 1, recovery_seq })`.
4. The first `CapInvoke(POP_KERNEL_EVENT)` issued by Core `Epoch(E + 1)` consumes `pending_sentinel_fault` and returns `KernelEvent::SentinelFault(...)` **before** popping any queued worker events.

#### 4.3.2 Double-Buffered, BLAKE3-Checksummed `TopologyStateRegion`

`TopologyStateRegion` occupies `132 KiB` (`33` physical 4 KiB frames allocated once at boot and retained by Ring 0 across all Core epochs):
- **Page `0` (`TOPOLOGY_REGION_VA`, mapped `Protection::ReadOnly` in Core):** `KernelRecoveryHeader` written solely by Ring 0:
  ```rust
  pub const TOPOLOGY_HDR_MAGIC: [u8; 8] = *b"HTOPOv06";
  pub const TOPOLOGY_HASH_DOMAIN: &str = "HALOS-v0.6.0-TOPOLOGY-STATE-v1";

  #[repr(C)]
  #[derive(Copy, Clone, Eq, PartialEq, Debug)]
  pub struct KernelRecoveryHeader {
      pub magic: [u8; 8],         // *b"HTOPOv06"
      pub active_bank: u32,       // 0 (Bank A) or 1 (Bank B); 0xFFFF_FFFF before first commit
      pub recovery_count: u32,    // Number of Core recoveries since cold boot
      pub committed_seq: u64,     // Monotonic commit sequence validated by Ring 0
      pub current_core_epoch: u64,// Live SupervisorSlot Epoch
      pub last_fault_kind: u32,   // FaultKind of prior Core epoch (if recovery_count > 0)
      pub _reserved: u32,
  }
  ```
- **Pages `1..=16` (`+0x1000`, `64 KiB`, `ReadWrite` in Core):** `TopologyBank` A (`bank_id = 0`).
- **Pages `17..=32` (`+0x11000`, `64 KiB`, `ReadWrite` in Core):** `TopologyBank` B (`bank_id = 1`).

Each 64 KiB `TopologyBank` begins with a 72-byte `TopologyBankHeader` (`TOPOLOGY_BANK_HEADER_SIZE = 72`, `ARCH-QA-LOG QA-022`):
```rust
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct TopologyBankHeader {
    pub magic: [u8; 8],           // *b"HTOPOv06"
    pub version: u32,             // 1
    pub bank_id: u32,             // 0 or 1
    pub commit_seq: u64,          // Must equal committed_seq + 1
    pub authoring_core_epoch: u64,
    pub payload_bytes: u32,       // Byte length of serialized Topology snapshot (<= 65_464)
    pub _reserved: u32,           // Must equal 0 (authenticated inside bank_blake3)
    /// Keyed/domain-separated BLAKE3(`TOPOLOGY_HASH_DOMAIN`, header[0..40] || payload[0..payload_bytes]).
    pub bank_blake3: [u8; 32],
}
```

**Transactional Commit & Epoch `E + 1` Reconciliation Protocol:**
1. Core mutates only the inactive bank (`1 - active_bank`), writes `TopologyBankHeader` + `bank_blake3`, and invokes `OpSelector::CommitTopologyRegion(inactive_bank, next_seq)`. Ring 0 verifies `bank_blake3` over `PHYS_MAP_BASE` in constant time and atomically updates `KernelRecoveryHeader.{active_bank, committed_seq}`.
2. On recovery (`recovery_count > 0`), Core `Epoch(E + 1)`:
   - Reads `KernelRecoveryHeader.active_bank`, verifies `TopologyBankHeader.bank_blake3` (discarding any half-written uncommitted bytes in `1 - active_bank`), and hydrates `CoreController.topology`.
   - Calls `OpSelector::QueryProcessTable` to obtain typed `ProcessSnapshotRecord`s (`ProcessState` wire enum, §5.2—never raw magic `!= 7` comparisons).
   - Reconciles each `Topology` node against the live kernel `ProcessTable`:
     - Node in `Validated`/`Restarting` whose `(pid, epoch)` is already `Constructed` in kernel -> advances to `Constructed` and issues `ActivateProcess`.
     - Node in `Constructed`/`Active` whose `(pid, epoch)` is `Runnable`/`Running`/`QuiescentAwait`/`ParkedOnEndpoint` -> marks `Running`.
     - Node whose `(pid, epoch)` is `Faulted` or `Exited` -> reconciled when its preserved `KernelEvent` is popped in the normal event loop.
   - Reinstalls Core `Epoch(E + 1)`'s own CSpace endpoint slots (`5..=63`) while keeping all child/bridged endpoints (`berth`, `sentinel-logic`, control, and worker endpoints) continuously open, atomically rebinds `sentinel-logic`'s Core IPC slots in-place via `OpSelector::RebindCapabilities` (`SlotMutation::Replace(MintEndpoint { .. })`, `ARCH-QA-LOG QA-025`), commits `TopologyStateRegion` (`0x109`), and delivers `PolicyEvent { kind: PolicyEventKind::CoreRecovered, .. }`. Workers and `sentinel-logic` continue executing across all APs with **zero interruption** and **zero dropped IPCs**.

---

## 5. Complete Normative Syscall, Manifest, & Execution ABI

### 5.1 Register Invocation Convention (`x86_64` `SYSCALL`)

| Role | Register | Notes |
| :--- | :---: | :--- |
| Operation Selector | `RAX` | `OpSelector` (`0x00..=0x07` unprivileged; `0x100..=0x109` supervisor) |
| Argument 0 | `RDI` | Primary `CapSlot` (`u32`, high 32 bits must be `0`) or scalar arg |
| Argument 1..5 | `RSI`, `RDX`, `R10`, `R8`, `R9` | `R10` replaces `RCX` (clobbered by `SYSCALL`); `R11` clobbered (`RFLAGS`) |
| Return Value | `RAX` | Operation-specific `u64` result (`0` on error) |
| Return Status | `RDX` | `SyscallStatus` (`0 = Ok`, `1..=13` structured error) |

Ring 0 validates user buffer pointers exclusively via `ValidatedUserSlice<'space>` resolved against `RegionBacking::Ram` in the caller's `PublishedRoot` (`HALOS-MEMORY-SPEC-v0_6_0.md`), structurally excluding `RegionBacking::MmioBar` and `Protection::None` guard pages and copying over `PHYS_MAP_BASE` with zero `STAC`/`CLAC` byte loops and zero cross-`CR3` switches.

### 5.2 Complete v0.6.0 `OpSelector`, `CapInvoke`, `SyscallStatus`, & `ProcessState` Tables

#### Table 5.2a — `OpSelector` (`#[repr(u64)]`)

| `RAX` | Variant | Required Cap (`RDI`) | Register Arguments (`RSI`, `RDX`, `R10`, `R8`, `R9`) | Return `RAX` |
| :---: | :--- | :--- | :--- | :--- |
| `0x000` | `EndpointSend` | `EndpointSend[Recv]` | `RSI=msg_ptr, RDX=msg_len, R10=msg_tag, R8=cap_xfer_ptr_or_0, R9=flags` | `bytes_sent` |
| `0x001` | `EndpointRecv` | `Endpoint[Send]Recv` | `RSI=buf_ptr, RDX=buf_cap, R10=RecvMode(0\|1), R8=recv_meta_out_ptr, R9=0` | `actual_len` |
| `0x002` | `CapInvoke` | Scoped `CapSlot` | `RSI=sub_op, RDX=arg0, R10=arg1, R8=arg2, R9=arg3` | Sub-op return |
| `0x003` | `Trace` | *(Ambient USDT)* | `RDI=trace_rec_ptr, RSI=trace_rec_len (48)` (`RDX..R9 = 0`) | `0` |
| `0x004` | `Yield` | *(Stackful only, `RDI=0`)* | All `0` (stackful cooperative time-slice yield) | `0` |
| `0x005` | `PollPark` | *(Stackless only)* | `RDI=next_state(u32), RSI=wait_ep_mask(u64), RDX=arena_bump_off(u32)` | Resumed `ready_ep_mask` |
| `0x006` | `EndpointWait` | *(Stackful only, or `timeout_ns == 0`; `SupervisorCore` may include `OBSERVE` slot bit)* | `RDI=wait_ep_mask(u64), RSI=timeout_ns(u64)` (`u64::MAX` = infinite) | `ready_ep_mask(u64)` |
| `0x007` | `ProcessExit` | *(None)* | `RDI=exit_code(i32 as u64)` (does not return on `Ok`; alias `Exit`) | `!` |
| `0x100` | `CreateProcess` | `PROC_LIFECYCLE` | `RSI=cmd_ptr, RDX=cmd_len` (`CreateProcessCmd`) | `pid.0` |
| `0x101` | `ConstructAddressSpace` | `CONSTRUCT` | `RSI=cmd_ptr, RDX=cmd_len` (`ConstructAddressSpaceCmd`) | `regions_mapped` |
| `0x102` | `ActivateProcess` | `PROC_LIFECYCLE` | `RSI=pid.0, RDX=epoch.0, R10=entry_ep.0` | `0` |
| `0x103` | `SuspendProcess` | `PROC_LIFECYCLE` | `RSI=pid.0, RDX=epoch.0` (admin stop; NOT valid for `CaptureFrame`) | `0` |
| `0x104` | `DestroyProcess` | `PROC_LIFECYCLE` | `RSI=pid.0, RDX=epoch.0` (atomic `Drop` of `CSpace`, `PublishedRoot`, `IoVa`) | `frames_reclaimed` |
| `0x105` | `RebindCapabilities` | `PROC_LIFECYCLE \| IPC_ROUTE` | `RSI=cmd_ptr, RDX=cmd_len` (`RebindCapabilitiesCmd`; Slot 0 immutable) | `slots_mutated` |
| `0x106` | `QueryProcessTable` | `OBSERVE` | `RSI=dst_ptr, RDX=dst_cap_bytes` (`ProcessSnapshotRecord` × `N`) | `records_written` |
| `0x107` | `CaptureFrame` | `OBSERVE \| PROC_LIFECYCLE` | `RSI=pid.0, RDX=epoch.0, R10=out_ptr, R8=out_cap` (**`QuiescentAwait` only**) | `captured_wire_len` |
| `0x108` | `ManageDomain` | `SANDBOX` | `RSI=cmd_ptr, RDX=cmd_len` (`ManageDomainCmd`: Register / Derive / Revoke) | `domain_epoch.0` |
| `0x109` | `CommitTopologyRegion` | `PROC_LIFECYCLE` (`SlotRole::SupervisorCore` only; `QA-024`) | `RSI=bank_id(0\|1), RDX=commit_seq(u64)` (`R10..R9 = 0`) | `commit_seq` |

#### Table 5.2b — `OpSelector::CapInvoke` Sub-Selectors (`RSI` Register)

*(Note: All capability minting and installation (`MintDeviceIo`, `MintIoQueue`, `MintTraceSession`, `MintVfsMount`, `MintEndpoint`, `MintImageRead`, `MintSupervisor`, `MintShutdown`) is 100% subsumed by atomic `SlotOp::Replace(CapGrantSpec)` inside `CreateProcess`, `ConstructAddressSpace`, and `RebindCapabilities`.)*

| `RSI` | Constant | Required `ExpectedCapKind` & Rights | Arguments (`RDX`, `R10`, `R8`, `R9`) | Return `RAX` |
| :---: | :--- | :--- | :--- | :--- |
| `0x01` | `IMAGE_READ_LEN` | `ImageRead` (`IMAGE_READ`) | All `0` | `module_byte_len` |
| `0x02` | `IMAGE_READ_SLICE` | `ImageRead` (`IMAGE_READ`) | `RDX=offset, R10=dst_ptr, R8=len` | `bytes_copied` |
| `0x03` | `POP_KERNEL_EVENT` | `SupervisorCore` (`OBSERVE`) | `RDX=dst_ptr, R10=dst_cap` (`WouldBlock` if empty) | `bytes_written` |
| `0x04` | `CREATE_ENDPOINT` | `SupervisorCore` (`IPC_ROUTE`) | `RDX=ep_id, R10=owner_dom, R8=peer_dom_or_0, R9=bulk_quota` | `ep_id` |
| `0x05` | `CLOSE_ENDPOINT` | `SupervisorCore` (`IPC_ROUTE`) | `RDX=ep_id` | `0` |
| `0x06` | `FIND_BOOT_MODULE` | `SupervisorCore` (`OBSERVE`) | `RDX=name_ptr, R10=name_len` | `module_id` (`u32`) |
| `0x07` | `FIND_PCI_DEVICE` | `SupervisorCore` (`OBSERVE`) | `RDX=vendor_id, R10=device_id, R8=ordinal, R9=class_mask` (`ARCH-QA-LOG QA-008`) | `bdf.to_u32()` |
| `0x10` | `IO_MAP_MMIO` | `DeviceIo` (`IoClass::MMIO`) | `RDX=bar_idx, R10=out_info_ptr, R8=out_info_cap` (`IOMMU-IO-SPEC §6.2`) | `mmio_base_va` |
| `0x11` | `IO_ALLOC_DMA` | `DeviceIo` (`IoClass::DMA`) | `RDX=num_pages, R10=dma_perm, R8=out_grant_ptr, R9=out_grant_cap` (**zero `PhysAddr`**) | `iova.0` |
| `0x12` | `IO_FREE_DMA` | `DeviceIo` (`IoClass::DMA`) | `RDX=region_id` (unmaps SLPT + synchronous IOTLB flush + `PublishedRoot` shootdown) | `pages_freed` |
| `0x13` | `IO_BIND_IRQ` | `DeviceIo(IRQ)` or `IoQueue` | `RDX=irq_src_idx, R10=notify_ep_slot, R8=signal_bit` | `idt_vector` |
| `0x14` | `IO_ACK_IRQ` | `DeviceIo(IRQ)` or `IoQueue` | `RDX=irq_src_idx` | `0` |
| `0x15` | `IO_RESET_DEVICE` | `DeviceIo` (`IoClass::MMIO`) | `RDX=0` | `0` |
| `0x16` | `IO_QUEUE_SETUP` | `IoQueue` | `RDX=setup_req_ptr, R10=setup_req_len, R8=out_info_ptr, R9=out_info_cap` | `pool_user_va` |
| `0x17` | `IO_QUEUE_SUBMIT` | `IoQueue` | `RDX=queue_idx, R10=chains_ptr, R8=chain_count, R9=flags` | `submitted_chains` |
| `0x18` | `IO_QUEUE_COMPLETE` | `IoQueue` | `RDX=queue_idx, R10=out_cqe_ptr, R8=max_cqes` | `drained_count` |
| `0x19` | `IO_READ_DEVICE_CFG` | `DeviceIo(MMIO)` or `IoQueue` | `RDX=cfg_offset, R10=dst_ptr, R8=byte_len` | `byte_len` |
| `0x20` | `TRACE_SESSION_CONFIGURE` | `TraceSession` (`CONFIGURE`) | `RDX=provider_mask, R10=out_status_ptr_or_0, R8=out_cap, R9=notify_bind_packed` (`HTRACE-SPEC §4.2`) | `session_provider_mask` |
| `0x21` | `TRACE_SESSION_DRAIN` | `TraceSession` (`READ_RING`) | `RDX=dst_ptr, R10=dst_cap, R8=max_events, R9=out_missed_ptr` (`HTRACE-SPEC §4.3`) | `(missed_u32 << 32) \| count_u32` |
| `0x25` | `VFS_VERIFY_CLIENT_MOUNT` | `EndpointRecv` (VFS `client_ep`, `allow_vfs_mount`) | `RDX=sender_pid, R10=sender_epoch, R8=packed_slot_and_rights, R9=volume_id.0` (`VFS-SPEC §5.1`, `QA-031`) | `volume_epoch.0` |
| `0x30` | `SYSTEM_SHUTDOWN` | `SystemShutdown` (`allow_shutdown && ARCH_FLAG_QUALIFICATION_IMAGE`; `QA-024`) | `RDX=shutdown_code` (`R10..R9 = 0`; forbidden in production daemon domains) | `!` |

#### Table 5.2c — `SyscallStatus` (`#[repr(u64)]`, Returned in `RDX`)

| Code | Variant | Normative Meaning |
| :---: | :--- | :--- |
| `0` | `Ok` | Operation succeeded; `RAX` holds return value. |
| `1` | `InvalidSelector` | Unknown `OpSelector` or `CapInvoke` sub-selector. |
| `2` | `InvalidCapability` | `CapSlot >= 64`, slot empty, or capability kind mismatch for operation. |
| `3` | `StaleEpoch` | Target `(pid, epoch)` or domain generation does not match live kernel generation. |
| `4` | `WouldBlock` | Non-blocking `EndpointRecv` / `POP_KERNEL_EVENT` / `EndpointWait(0)` found no ready item. |
| `5` | `InvalidArgument` | Malformed wire payload, out-of-bounds user slice, non-zero reserved bits, or `0` ID sentinel. |
| `6` | `PermissionDenied` | Rights attenuation failure, `DomainPolicy` ceiling violation, `TextRelocationForbidden`, Slot 0 mutation, or missing IOMMU for `IoClass::DMA`. |
| `7` | `OutOfMemory` | Process `ResourceBudget`, domain `max_memory_frames`, or system physical frames exhausted. |
| `8` | `NotFound` | Target `ProcessId`, `DomainId`, `EndpointId`, or `ModuleId` does not exist. |
| `9` | `AlreadyExists` | Target slot, `ProcessId`, `DomainId`, `EndpointId`, or lease slot already occupied. |
| `10` | `CapacityExceeded` | Bounded table (`ProcessTable`, `MAX_REGIONS`, `BulkTransferPool`, `MAX_CSPACE_SLOTS`) full. |
| `11` | `InvalidState` | Illegal lifecycle state (e.g., `CaptureFrame` when `state != QuiescentAwait`; `PollPark` from stackful process). |
| `12` | `SchemaMismatch` | `CSpaceLayout` mismatch on `ConstructAddressSpace`/`RebindCapabilities`, or `FrameMeta.schema_hash` mismatch on rehydration. |
| `13` | `IntegrityError` | `TopologyStateRegion` BLAKE3 mismatch or `ManifestBuf` structural verification failure. |

#### Table 5.2d — `ProcessState` (`#[repr(u32)]`) & `ProcessSnapshotRecord` (`40` Bytes LE)

```rust
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ProcessState {
    ShellReserved    = 0,
    Constructed      = 1,
    Runnable         = 2,
    Running          = 3,
    /// Cooperative stackless park via `OpSelector::PollPark`. Sole valid state for `CaptureFrame`.
    QuiescentAwait   = 4,
    /// Stackful process blocked in `EndpointRecv(Blocking)` or `EndpointWait`.
    ParkedOnEndpoint = 5,
    /// Administrative stop via `SuspendProcess`; NOT valid for `CaptureFrame`.
    Suspended        = 6,
    Faulted          = 7,
    Exited           = 8,
}

/// 40-byte little-endian record emitted by `OpSelector::QueryProcessTable` (active slots only).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ProcessSnapshotRecord {
    pub pid: ProcessId,            // 0..8
    pub epoch: Epoch,              // 8..16
    pub domain: DomainId,          // 16..24
    pub state: ProcessState,       // 24..28 (typed WireCodec discriminant 0..=8)
    pub priority: u32,             // 28..32 (0..64)
    pub entry_endpoint: u64,       // 32..40 (`EndpointId.0` or `0`)
}
```

#### Table 5.2e — Kernel-Authenticated `RecvMeta` (`40` Bytes LE, `EXEC-MODEL-SPEC-v0_6_0.md §3.3`)

Written to `out_meta_ptr` (`R8`) on every successful `OpSelector::EndpointRecv`, grounding service authorization (such as `VfsService`'s `MountGrantTable`) in unforgeable Ring-0 sender identity:

```rust
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct RecvFlags(pub u32);

impl RecvFlags {
    pub const TIER_A_INLINE:  Self = Self(1 << 0);
    pub const TIER_B_BULK:    Self = Self(1 << 1);
    pub const LEASE_ATTACHED: Self = Self(1 << 2);
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct RecvMeta {
    pub sender_pid: ProcessId,     // 0..8   (64-bit NonZeroU64 ProcessId stamped by Ring 0)
    pub sender_domain: DomainId,   // 8..16  (64-bit NonZeroU64 DomainId stamped by Ring 0)
    pub sender_epoch: Epoch,       // 16..24 (64-bit NonZeroU64 Epoch stamped by Ring 0)
    pub tag: u32,                  // 24..28 (out-of-band message tag from sender R10)
    pub len: u32,                  // 28..32 (exact payload byte length 0..=65536)
    pub flags: RecvFlags,          // 32..36 (RecvFlags(u32): TIER_A_INLINE | TIER_B_BULK | LEASE_ATTACHED)
    pub leased_cap_slot: u32,      // 36..40 (`0..64` if CapTransfer/Lease installed, else `u32::MAX`)
}
const _: () = assert!(core::mem::size_of::<RecvMeta>() == 40);
```

**Two-Tier IPC Sizing (`Tier-A` Inline vs. `Tier-B` Bulk):**
- `Tier-A` inline mailbox payload: exact **`512` bytes** (`0..=512`), out-of-band delivery-mode tag in kernel `OwnedIpcPayload` (zero payload bytes stolen).
- `Tier-B` bulk frame transfer: `513..=65_536` bytes (`64 KiB`), backed by per-endpoint quota-bounded pages in `BulkTransferPool` and reclaimed automatically via `OwnedIpcPayload:: drop` on `CLOSE_ENDPOINT` or process teardown.

---

### 5.3 Orthogonal `ProgramAbi` & `O(cores)` Stackless Execution (`PollPark`)

#### 5.3.1 Honest Dual-Flavour `ProgramAbi`

```rust
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum RuntimeSubstrate {
    HalosNative  = 0,
    HalosRune    = 1,
    SystemVAmd64 = 2, // Dormant compatibility substrate (`allow_systemv_amd64 == false` by default)
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ExecFlavour {
    Stackless {
        /// Exact byte size of pure user continuation payload (`> 0`, 8-byte aligned, `<= MAX_FRAME_BYTES = 4096`).
        /// Kernel `FrameMeta` is stored out-of-band in Ring-0 `ProcessMemory`, NOT in user RAM.
        frame_bytes: u32,
        initial_state: u32,
        /// Domain-separated BLAKE3 digest of the continuation type/slot layout (`PodContinuation` or `HRNEUNIT` v2).
        schema_hash: [u8; 32],
    },
    Stackful {
        /// Persistent guard-bounded per-process stack size in 4 KiB pages (`> 0`).
        stack_pages: u32,
    },
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ProgramAbi {
    pub substrate: RuntimeSubstrate,
    pub flavour: ExecFlavour,
}
```

All native `#![no_std]` Rust system daemons (`sentinel-core`, `berth`, `sentinel-logic`, `virtio-blk`, `vfs-svc`, `trace-svc`) emit `ProgramAbi { substrate: RuntimeSubstrate::HalosNative, flavour: ExecFlavour::Stackful { stack_pages } }`. Native Rust coroutine/state-machine actors emit `(HalosNative, Stackless { .. })`; `#[sentinelproc]` actors emit `(HalosRune, Stackless { .. })`; stackful Rune actors emit `(HalosRune, Stackful { stack_pages })`.

#### 5.3.2 Option B `O(cores)` Stackless Execution, `FrameMeta`, & `PollTimeout`

1. **Zero Per-Process Poll Stacks:** `ConstructAddressSpace` for an `ExecFlavour::Stackless` process maps loadable segments plus **one** synthesized `HEAP` region (`StartRecord` v2 + continuation `Frame` buffer + arena). It allocates **0** stack pages per process.
2. **Core-Local `CorePollStack` (`O(online_cpus)`, `HALOS-MEMORY-SPEC-v0_6_0.md §4.7`):** Each online CPU owns one 16 KiB transient user poll stack (`CORE_POLL_STACK_VA = 0x0000_7F80_0000_1000` at `PML4[255]`, `4 × 4 KiB` RAM pages + unmapped lower/upper `Protection::None` guard pages) grafted into `PML4[255]` only while that process executes a bounded poll step on that CPU, and unmapped + hardware-`PTE.D` scrubbed + `INVPCID`-flushed on `PollPark` or fault.
3. **Bounded Non-Preemptible Poll Step & `FaultKind::PollTimeout`:**
   - Each stackless activation or endpoint wakeup invokes `poll_entry` under a strict deadline budget (`ResourceBudget.poll_quota_tsc` / `MAX_POLL_SLICE_US`, armed via the per-CPU LAPIC TSC-deadline timer).
   - `poll_step` MUST return cleanly through the `halos-rt` stub into `OpSelector::PollPark(next_state, wait_ep_mask, arena_bump_off)` (or `OpSelector::ProcessExit`) before the poll deadline expires.
   - If the LAPIC poll deadline fires before `PollPark`, Ring 0 aborts the poll, unmaps and scrubs `CorePollStack`, transitions the process to `ProcessState::Faulted`, and emits `FaultNotification { fault: FaultKind::PollTimeout, .. }` to Sentinel-Core.
4. **Kernel-Authoritative `FrameMeta` & `QuiescentAwait`-Only `CaptureFrame` (`EXEC-MODEL-SPEC-v0_6_0.md §4.3–§4.5`):**
   - Ring 0 maintains `exec::FrameMeta { schema_hash: [u8; 32], frame_bytes: u32, resume_state: u32, arena_bump_off: u32, poll_entry: VirtAddr, frame_va: VirtAddr }` inside `ProcessMemory`.
   - `OpSelector::CaptureFrame` succeeds **if and only if** `proc.state == ProcessState::QuiescentAwait` (structurally rejecting `Suspended`, `Running`, `Runnable`, and `Faulted`), writing a canonical `CapturedFrame` (`magic = b"HFRM"`, `version = 2`, `prior_epoch`, `resume_state`, `frame_bytes`, `schema_hash`, `payload[..frame_bytes]`).
   - Within an epoch, `arena_bump_off` persists across `PollPark` wakeups; across a new-epoch rehydration (`ConstructAddressSpace`), Ring 0 verifies `ct_eq_32(&rehydrate.schema_hash, &abi_schema_hash)` and `rehydrate.frame_bytes == abi.frame_bytes`, copies the flat `PodContinuation` payload into `frame_va`, sets `arena_bump_off = 0`, and stamps `StartRecord.rehydrated_from_epoch = prior_epoch` (`FrameRef` is retired).

```rust
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ResourceBudget {
    pub arena_bytes: u64,
    pub stack_bytes: u64,     // Must be 0 for Stackless; page-aligned > 0 for Stackful
    pub max_regions: u32,     // <= MAX_REGIONS (32)
    pub poll_quota_tsc: u32,  // Max TSC cycles per stackless poll burst (0 -> default 2_000_000)
}
```

---

### 5.4 Berth Manifest ABI & `Absolute64` Text-Relocation Prohibition

```rust
pub const MAX_SEGMENTS: usize = 28;
pub const MAX_RELOCATIONS: usize = 256;

/// Structural W^X segment permissions on a manifest.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum SegmentPerms {
    ReadOnly    = 0,
    ReadWrite   = 1,
    ReadExecute = 2,
    /// Relocated via `PHYS_MAP_BASE` during construction, then mapped into
    /// `StagingRoot` directly as `Protection::ReadOnly` (GNU_RELRO / `.data.rel.ro`;
    /// aliased as `SegmentPerms::ReadOnlyAfterReloc` in `HALOS-MEMORY-SPEC-v0_6_0.md §6.1`).
    RelRo       = 3,
}

impl SegmentPerms {
    pub const ReadOnlyAfterReloc: Self = Self::RelRo;
}

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ParseError {
    InvalidElf              = 0,
    UnsupportedAbi          = 1,
    MalformedSegments       = 2,
    ResourceExhaustion      = 3,
    UnsupportedDynamicLink  = 4, // PT_INTERP rejected
    ExecutableStackRejected = 5, // PT_GNU_STACK + PF_X rejected
    /// Relocation targeted `SegmentPerms::ReadExecute` or `SegmentPerms::ReadOnly`.
    TextRelocationForbidden = 6,
    /// `PT_TLS` present on an `ExecFlavour::Stackless` image.
    TlsForbiddenInStackless = 7,
    /// Missing or malformed `.note.halos` (`ABI` or `CSPACE`) descriptor.
    InvalidHalosNote        = 8,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ManifestBuf {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub abi: ProgramAbi,
    pub entry_point: u64,
    pub load_bias: u64,
    pub segment_count: u32,
    pub segments: [Segment; MAX_SEGMENTS],
    pub relocation_count: u32,
    pub relocations: [Relocation; MAX_RELOCATIONS],
    pub cspace_slot_count: u32,
    pub cspace_layout: [CSpaceSlotSpec; MAX_CSPACE_SLOTS],
    pub stack: StackRequest,
    pub tls: Option<TlsTemplate>,
}
```

> [!CAUTION]
> **Normative Security Invariant (`NO-TEXT-RELOC-EVER`):** Any `Relocation` (`RelocationKind::Absolute64` or `Relative64`) whose 8-byte target `[at_virt_addr, at_virt_addr + 8)` does not lie wholly within a single segment of permission `SegmentPerms::ReadWrite` or `SegmentPerms::RelRo` MUST be rejected fail-closed at **all three boundaries**:
> 1. **Berth** -> `ParseError::TextRelocationForbidden`
> 2. **Sentinel-Core `validate_manifest`** -> `ValidationError::TextRelocationForbidden`
> 3. **Ring-0 `ConstructAddressSpace`** -> `SyscallStatus::PermissionDenied`
>
> Furthermore, Ring 0 MUST populate `SegmentPerms::ReadExecute` frames exclusively through `PHYS_MAP_BASE` and map user PTEs into `StagingRoot` **directly as `Protection::ReadExecute`**. Executable physical frames are NEVER mapped writable in any user page table at any instant during construction, resealing, or execution.

### 5.5 Privileged Supervisor Command Payloads (`0x100`, `0x101`, `0x105`, `0x108`)

All variable-field supervisor commands pass a canonical `WireCodec` buffer `(cmd_ptr, cmd_len)` with zero bit-packed `R9`/`R10` hacks:

```rust
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CreateProcessCmd {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain: DomainId,
    pub priority: u8, // 0..64 static FIFO priority in per-CPU BitmapRunQueue
    pub initial_mutation_count: u32,
    pub initial_mutations: [SlotMutation; MAX_SLOT_MUTATIONS],
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ConstructAddressSpaceCmd {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub source_image_slot: CapSlot, // Caller's `CapClass::IMAGE_READ` slot (replaces raw `elf_mod_id` in R10!)
    pub synth_va_base: u64,         // Explicit page-aligned VA base for synthesized regions (replaces R9 bit-packing!)
    pub manifest: ManifestBuf,
    pub budget: ResourceBudget,
    pub mutation_count: u32,
    pub install_mutations: [SlotMutation; MAX_SLOT_MUTATIONS],
    pub rehydrate_frame: Option<RehydrationSliceRef>, // Validated user slice of `CapturedContinuation`
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RebindCapabilitiesCmd {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub mutation_count: u32,
    /// Executed as one atomic transaction; untouched slots are preserved (`Keep`),
    /// and any mutation with `target_slot == CapSlot(0)` (`HEAP`) fails closed!
    pub mutations: [SlotMutation; MAX_SLOT_MUTATIONS],
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ManageDomainOp {
    /// Register a top-level domain under system `SANDBOX` authority.
    Register {
        domain: DomainId,
        policy: DomainPolicy,
    },
    /// Derive a child domain with monotonic privilege attenuation (`policy.is_subset_of(parent)`).
    Derive {
        domain: DomainId,
        parent: DomainId,
        parent_epoch: Epoch,
        policy: DomainPolicy,
    },
    /// Iteratively revoke `domain` and its entire descendant subtree (`DomainTable::revoke_subtree`).
    Revoke {
        domain: DomainId,
        expected_epoch: Epoch,
    },
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ManageDomainCmd {
    pub op: ManageDomainOp,
}
```

### 5.6 Kernel Fault & Lifecycle Events (`KernelEvent`)

```rust
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum FaultKind {
    PageFault           = 0,
    IllegalInstruction  = 1,
    CapabilityViolation = 2,
    EndpointFault       = 3,
    /// Stackless `poll_step` exceeded `ResourceBudget.poll_quota_tsc` without calling `PollPark`.
    PollTimeout         = 4,
    ArithmeticTrap      = 5,
    GeneralProtection   = 6,
    /// Hardware IOMMU (`VT-d`/`AMD-Vi`/`virtio-iommu`) blocked an illegal DMA/MSI transaction (`IOMMU-IO-SPEC-v0_6_0.md`).
    DmaViolation        = 7,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SentinelFaultEvent {
    pub fault: FaultKind,
    pub faulted_core_epoch: Epoch,
    pub new_core_epoch: Epoch,
    pub recovery_seq: u32,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum KernelEvent {
    Fault(FaultNotification),
    ProcessExited(ProcessExit),
    SentinelFault(SentinelFaultEvent),
}
```

---

## 6. Prohibition of Production Crash Backdoors

All synthetic fault-injection message tags, flags, and RPC opcodes used during resilience qualification—specifically (`ARCH-QA-LOG QA-022`):
- `BERTH_FLAG_TRIGGER_CRASH` (`FLAG_TRIGGER_CRASH`) in `BerthParseReq.flags`,
- `LOGIC_FAULT_TRIGGER_TAG` (`0xD0FF`) in `halos-abi::logic`,
- `ECHO_FAULT_TAG` (`0xE0FF`) and `CORE_FAULT_TRIGGER_TAG` (`0xC0FF`) in `halos-abi::event`, and
- `VfsClientCmd::TriggerBlkFault` / `BlkOp::FaultTrigger` in `vfs-svc` and `virtio-blk`—

**MUST** be compiled conditionally behind `#[cfg(feature = "fault-injection")]`. Enabling `fault-injection` in default `Cargo.toml` features or release builds is forbidden and audited fail-closed by `scripts/audit_tcb.sh --release` (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §5`).

---

## 7. Formal Verification Obligations (`TLA+` & `Alloy 6`)

1. **`specs/tla/CapFlow.tla` & `specs/alloy/CSpaceIsolation.als`:** Model `SlotMutation`, `CapTransferMode::LeaseUntilReply`, and active Ring-0 `DomainPolicy` enforcement against a Byzantine `CoreMint` actor attempting to install `CONSTRUCT`, `PROC_LIFECYCLE`, `DeviceIo`, or persistent `IMAGE_READ` into `Berth` (`BerthZeroPrivilege` proved as a theorem of Ring-0 `DomainPolicy` checks, not an action guard assumption).
2. **`specs/tla/CoreRecovery.tla`:** Model concurrent worker execution and worker `FaultNotification` arrivals while `SupervisorSlot` faults and recovers across `Epoch(E) -> Epoch(E + 1)`, proving non-vacuous `WorkersUninterrupted`, zero dropped worker `KernelEvent`s, and exact `TopologyStateRegion` active-bank restoration.
3. **`specs/alloy/TopologyInvariants.als`:** Prove bidirectional bijection between committed `TopologyStateRegion` live nodes and Ring-0 `ProcessTable` worker slots across normal transitions and `CoreRecovery` reconciliation.
4. **`specs/alloy/RegionOwnership.als`:** Prove W^X + `Protection::None` guard isolation + `TextRelocationForbidden` (`ReadExecute` frames never writable in `StagingRoot` or `PublishedRoot`).
