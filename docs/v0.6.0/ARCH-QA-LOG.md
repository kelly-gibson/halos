# HALOS v0.6.0 Principal Architect Q&A & Ruling Log (`ARCH-QA-LOG`)

**Status:** Normative Living Architecture Precedent Log (Append-Only)  
**Governed By:** `docs/v0.6.0/ENGINEERING-WORKFLOW.md §2.1`  
**Companion Specifications:** All 10 v0.6.0 normative specs in `docs/v0.6.0/` and `docs/v0.6.0/HALOS-v0_6_0-REARCHITECTURE-PLAN.md`

---

## Purpose & Operating Rules

1. **Binding Precedent:** Every ruling issued by a **Standing Carbon Principal Architect Q&A Desk** (`gemini-4-carbon`, `high`) during milestone execution (`v0.6-M1` through `v0.6-M7`) is recorded here verbatim as permanent architectural precedent.
2. **Append-Only Discipline:** Existing `QA-xxx` entries are immutable once landed unless explicitly superseded by a later `QA-yyy` entry (which must annotate the older entry with `Superseded by QA-yyy` and update the affected normative spec in `docs/v0.6.0/` in the same commit).
3. **Cold-Context Audit Input:** Stage 2b Cold-Context Carbon Milestone Auditors read this log alongside the 10 normative specs and the Audit Traceability Matrix to verify that implementation waves honored all architectural rulings without runtime workarounds or spec drift.

### Entry Template

```markdown
## QA-XXX — <Short Declarative Title>
- **Date:** YYYY-MM-DD
- **Milestone / Wave:** `v0.6-Mx / Wave y`
- **Question / Dilemma:** <Concise description of the ambiguity, edge case, or temptation to add a workaround>
- **Binding Carbon Ruling:** <Exact type-level / hardware / ABI resolution>
- **Affected Specs & Code:** `<Spec file §section>`, `<crate/module paths>`
```

---

## QA-000 — Baseline v0.6.0 Architectural Freeze, Workflow Mandate, & Cross-Spec ABI Reconciliation

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M0 (Spec Freeze & Cross-Spec Reconciliation)`
- **Question / Dilemma:** Establish the foundational architectural decisions resolving the v0.5.0 Principal Architect Carbon Audits (Partitions A, B, and C), lock the upgraded v0.6.0 engineering workflow, and eliminate all cross-document ABI, selector, struct-layout, and enum-discriminant drift across the 10 newly authored v0.6.0 specifications prior to `v0.6-M1` code execution.
- **Binding Carbon Ruling:**
  1. **Four Locked Architectural & Workflow Pillars:**
     - **Option B True $O(\text{cores})$ Stackless Execution (`CorePollStack`):** Stackless processes allocate **0 per-process stack pages**. Each online CPU owns one `16 KiB` `CorePollStack` (`4 × 4 KiB` RAM pages + lower/upper unmapped guard pages) grafted into `PML4[255]` (`CORE_POLL_STACK_VA = 0x0000_7F80_0000_1000`) exclusively during non-preemptible bounded `poll_step` execution under a LAPIC TSC-deadline watchdog (`FaultKind::PollTimeout = 4`). On `OpSelector::PollPark` (or any fault/teardown), Ring 0 clears `PML4[255] = 0`, zeroes dirty stack pages via hardware `PTE.D` over `PHYS_MAP_BASE`, clears `PTE.A | PTE.D`, and runs local `INVPCID(SINGLE_CONTEXT, pcid)` (`0` cross-CPU IPIs, `0` cross-domain stack leakage).
     - **Pure Slot-Capability ABI (Zero Wire Tokens, Zero MACs):** `Capability(u128)`, `CapPair`, `CapSecret`, 24-bit BLAKE3 MACs, and 32-bit truncated epochs are deleted from Ring 3 and Ring 0. Kernel `CSpace` stores MAC-free `KernelCap` variants with 64-bit `NonZeroEpoch` and RAII handles (`OwnedDeviceGrant`, `OwnedIoQueueGrant`, `OwnedTraceSession`, `OwnedVfsMount`, `OwnedShutdownGrant`). Live Ring-0 `DomainTable` retires v0.5.0's dead `CapDomainTable` sidecar and enforces `DomainPolicy` ceilings (`BerthZeroPrivilege` enforced in Ring 0) plus `CapTransferMode::LeaseUntilReply` auto-revocation.
     - **Mandatory Hardware IOMMU (`require-iommu`) + Firecracker `IoQueue` + Hardened `HLOSSIG2`:** Ring 3 never receives host `PhysAddr` / `PhysFrameId`. Direct PCIe Bus-Master DMA (`KernelCap::DeviceIo`) requires active Intel VT-d (`DMAR`), AMD-Vi (`IVRS`), or `virtio-iommu` `IommuDomain` SLPT translation (`IoVa`); vIOMMU-less microVMs (Firecracker `--enable-pci`) use kernel-mediated `KernelCap::IoQueue` over `RegionBacking::IoQueuePool`. `DEFAULT_QUAL_BOOT_PUBKEY_HEX` is deleted (`build.rs` emits `compile_error!` under `require-signed-boot` if `HALOS_BOOT_PUBKEY_HEX` is unset or on the RFC 8032/test blocklist) and `HLOSSIG2` signs `key_id`, `rollback_svn`, `target_arch_flags`, and `build_epoch`.
     - **Upgraded v0.6.0 Engineering Workflow:** Every milestone spawns a standing Carbon Principal Architect Q&A Desk (`architectThreadId`) for live mid-wave Neon consultation logged here, enforces anti-shortcut wave reviews rejecting dead/unwired code and runtime mitigations, and mandates a **brand-new cold-context `gemini-4-carbon` (`high`) Milestone Auditor** verifying 100% live-system closure against the Audit A/B/C Traceability Matrix.
  2. **Ten Cross-Spec Reconciliations Locked Across All 10 Specs (`ZERO` Residual Drift):**
     - **Unprivileged `OpSelector` (`0x00..=0x07`):** Locked everywhere to `0x00 = EndpointSend`, `0x01 = EndpointRecv`, `0x02 = CapInvoke`, `0x03 = Trace`, `0x04 = Yield`, **`0x05 = PollPark`**, **`0x06 = EndpointWait`**, **`0x07 = ProcessExit`** (supervisor `0x100..=0x109`).
     - **Unified Hex `CapInvoke` Sub-Selectors (`RSI`) & Retirement of Imperative `MINT_*`:** All capability minting/installation (`MintEndpoint`, `MintImageRead`, `MintDeviceIo`, `MintIoQueue`, `MintTraceSession`, `MintVfsMount`, `MintSupervisor`, `MintShutdown`) is 100% subsumed by atomic `SlotOp::Replace(CapGrantSpec)` in `CreateProcess`, `ConstructAddressSpace`, and `RebindCapabilities`. `CapInvoke` `RSI` uses a single collision-free hex namespace: `0x01..=0x06` Core/Boot/IPC (`IMAGE_READ_LEN`, `IMAGE_READ_SLICE`, `POP_KERNEL_EVENT`, `CREATE_ENDPOINT`, `CLOSE_ENDPOINT`, `FIND_BOOT_MODULE`), `0x10..=0x19` Hardware I/O & `IoQueue` (`IO_MAP_MMIO`, `IO_ALLOC_DMA`, `IO_FREE_DMA` taking `region_id`, `IO_BIND_IRQ`, `IO_ACK_IRQ`, `IO_RESET_DEVICE`, `IO_QUEUE_SETUP`, `IO_QUEUE_SUBMIT` taking `queue_idx`, `IO_QUEUE_COMPLETE` taking `queue_idx`, `IO_READ_DEVICE_CFG`), `0x20..=0x21` HTrace (`TRACE_SESSION_CONFIGURE`, `TRACE_SESSION_DRAIN`), `0x25` VFS (`VFS_VERIFY_CLIENT_MOUNT`), and `0x30` (`SYSTEM_SHUTDOWN`).
     - **Canonical 40-Byte `RecvMeta`:** Unified across `SENTINEL-SPEC`, `EXEC-MODEL-SPEC`, `VFS-SPEC`, and `HTRACE-SPEC` onto `#[repr(C)] pub struct RecvMeta { sender_pid: ProcessId, sender_domain: DomainId, sender_epoch: Epoch, tag: u32, len: u32, flags: RecvFlags, leased_cap_slot: u32 }` (`40` bytes LE exact; `RecvMetadata` alias retired).
     - **`.note.halos` v2 Note Type IDs & `ProgramAbi`:** Locked to `HALOS_NOTE_TYPE_ABI_V2 = 0x4841_0002` and `HALOS_NOTE_TYPE_CSPACE_SCHEMA = 0x4841_0003` (so legacy v0.5.0 `0x4841_0001` binaries fail closed), with `ExecFlavour::Stackful { stack_pages: u32 }` unified across all specs.
     - **`ExpectedCapKind` (`0..=11`), `HandleKind` (`0..=8`), `FrameState` (`0..=9`), & `RegionBacking`:** Added `ExpectedCapKind::VfsMount = 11`, `CapGrantSpec::MintVfsMount`, and `BootGrantKind::VfsMount`; unified `RegionBacking::{Ram, Guard, MmioBar, DmaPinned, IoQueuePool, TopologyState}` and `FrameState::{Reserved, Free, KernelStatic, PageTable, UserRam, DmaPinned, IpcBulk, TraceRing, IoQueuePool, VmmResetQuarantined}` so `TopologyStateRegion` PTEs unmap on Core fault without freeing its 33 physical frames.
     - **`HRNEUNIT` v2 (`UNIT_HEADER_SIZE = 96`) & `TraceProbe` Opcodes (`0x70..=0x77`):** Unified `SENTINELPROC-CONTRACT`, `EXEC-MODEL-SPEC`, `HTRACE-SPEC`, and `BOOT-SUPPLY-CHAIN-SPEC` on the 96-byte header, `0x70..=0x77` (`LoadProbeField` `0..=10` through `EmitProbeScalar`), 4-table `[ScratchMap<256>; 4]`, 128-bit 2-D `AggKey { k0, k1 }`, `ProbeOutcome::{FilterOut = 0, RecordRawEvent = 1}`, and `AggEntryV2` (`80 B` summary / `592 B` full).
     - **`DomainTable` + `#[repr(C)] DomainPolicy`:** Retired all remaining `CapDomainTable` and `PerCpuPollStack` references across `SENTINEL-SPEC`, `BOOT-SUPPLY-CHAIN-SPEC`, `VFS-SPEC`, and `HALOS-MEMORY-SPEC`, unifying on `DomainTable`, `#[repr(C)] DomainPolicy` (`BERTH_ZERO_PRIVILEGE`), and `CorePollStack`.
     - **Exact Wire Enum Discriminants:** Locked `ProcessState` (`0..=8`, with `ProcessSlotState::Exited` projecting cleanly to `ProcessState::Exited = 8`), `SyscallStatus` (`0..=13`), and `FaultKind` (`0..=7`, adding `FaultKind::DmaViolation = 7` for hardware IOMMU traps).
     - **Wire/Disk Struct Alignment & Capacity Fixes:** Fixed `VFS-SPEC §2.3` `CatalogRootBlock` capacity (`MAX_VFS_VOLUMES = 28` × `136 B` `DomainDescriptor` + `64 B` header + `224 B` reserved = `4096 B` exact, preventing `32 × 136 + 64 = 4416 B` block overflow) and `IOMMU-IO-SPEC §6.3` `IoQueueSetupReq` field ordering (`notify_ep_slot: u32` moved to 4-byte-aligned offset `0x0C` so `#[repr(C)]` size is exact `32 B` with zero implicit padding).
- **Affected Specs & Code:** `docs/v0.6.0/*-v0_6_0.md`, `docs/v0.6.0/ADR-0001-frame-and-arena-ordering.md`, `docs/v0.6.0/ENGINEERING-WORKFLOW.md`, `docs/v0.6.0/HALOS-v0_6_0-REARCHITECTURE-PLAN.md`

---

## QA-001 — `halos-kmem` `FrameState` (`0..=9`) & 16-Byte `FrameMeta` Layout Authority

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M1 / Wave 1`
- **Question / Dilemma:** Confirm whether `HALOS-MEMORY-SPEC-v0_6_0.md §4.2`, `ADR-0001 §2`, and `QA-000` govern `FrameState` (`0..=9` with `KernelStatic = 2` backing `TopologyStateRegion`, `FRAME_LIST_END: u64 = u64::MAX`, and 16-byte `#[repr(C, align(16))] FrameMeta`) over Wave-1 brief shorthand (`TopologyState` / `u32::MAX`).
- **Binding Carbon Ruling:**
  1. `HALOS-MEMORY-SPEC-v0_6_0.md §4.2`, `ADR-0001 §2`, and `QA-000` **govern verbatim**:
     - `#[repr(u8)] pub enum FrameState { Reserved = 0, Free = 1, KernelStatic = 2, PageTable = 3, UserRam = 4, DmaPinned = 5, IpcBulk = 6, TraceRing = 7, IoQueuePool = 8, VmmResetQuarantined = 9 }`. (`TopologyStateRegion`'s 33 boot-allocated frames permanently carry `FrameState::KernelStatic = 2`, whereas `RegionBacking::TopologyState` is the virtual `Region` classification so `SupervisorCore` teardown unmaps PTEs without freeing those frames.)
     - `pub const FRAME_LIST_END: u64 = u64::MAX;` (preventing 32-bit physical frame index truncation above `16 TiB`).
     - `#[repr(C, align(16))] pub struct FrameMeta { pub next_frame: AtomicU64, pub owner_tag: AtomicU32, pub state: AtomicU8, pub flags: AtomicU8, pub _pad: [u8; 2] }`, enforced with a compile-time `assert!(size_of::<FrameMeta>() == 16 && align_of::<FrameMeta>() == 16)`.
  2. `halos-kmem` has **zero** crate dependencies, confines `unsafe` strictly to the audited `OnceInit<T>` and `ClaimOnceStatic<T>` `UnsafeCell` primitives under `#![deny(unsafe_op_in_unsafe_fn)]` (`ENGINEERING-WORKFLOW.md §1.3`), and exposes intrusive list reclamation solely via `FrameAllocator::free_frame_chain` inside `halos-kmem` (never exposing a public `OwnedPhysFrame::from_raw`).
- **Affected Specs & Code:** `HALOS-MEMORY-SPEC-v0_6_0.md §4.2`, `ADR-0001-frame-and-arena-ordering.md §1–§3`, `crates/halos-kmem`

---

## QA-002 — `RegionId(pub u16)` Dense Slot Index vs. `VolumeId(pub NonZeroU64)` & Fixed-Width Wire Fields

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M1 / Wave 1`
- **Question / Dilemma:** `HALOS-MEMORY-SPEC §2` and `VFS-SPEC §5.1` define `pub struct RegionId(pub u16)` (`0..MAX_REGIONS`), while `IOMMU-IO-SPEC §6.3` has `region_id: u64` / `pool_region_id: u32` in fixed-size wire structs and `VolumeId(pub NonZeroU64)`. Confirm `halos-abi::RegionId`.
- **Binding Carbon Ruling:**
  1. `halos-abi::RegionId` MUST be `#[repr(transparent)] pub struct RegionId(pub u16)` (`0..MAX_REGIONS`, where **`0` is valid** for dense `ProcessMemory.regions[0]`, symmetric with `CapSlot(pub u32)` for `CSpace` slot `0`). Temporal safety on regions is enforced by `Region.epoch: NonZeroEpoch` and `KernelCap::Memory { owner_pid, region, epoch, rights }`. Provide `RegionId::index(self) -> usize` and `RegionId::is_valid(self) -> bool` (`(self.0 as usize) < MAX_REGIONS`).
  2. `halos-abi::VolumeId` is a distinct global persistent VFS volume identity `#[repr(transparent)] pub struct VolumeId(pub NonZeroU64)` (`VFS-SPEC-v0_6_0.md §5.1`).
  3. Fixed-layout C/register surfaces in `IOMMU-IO-SPEC-v0_6_0.md §6.2–§6.3` (`PciBarMapInfo.region_id: u64`, `DmaGrantInfo.region_id: u64`, `IoQueueSetupInfo.pool_region_id: u32`, and `IO_FREE_DMA` `RDX`) zero-extend `region_id.0 as u64` (or `as u32`) on kernel output and fallibly narrow via `u16::try_from(raw)` + `RegionId::is_valid()` on kernel input (returning `SyscallStatus::InvalidArgument` otherwise).
- **Affected Specs & Code:** `HALOS-MEMORY-SPEC-v0_6_0.md §2`, `IOMMU-IO-SPEC-v0_6_0.md §6.2–§6.3`, `VFS-SPEC-v0_6_0.md §5.1`, `crates/halos-abi/src/types.rs`

---

## QA-003 — `GenHandle<Tag>` Ring-0 Crate Placement & Unforgeable `TableMinter<Tag>` Construction

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M1 / Wave 1`
- **Question / Dilemma:** `GenHandle<Tag> { slot: u16, epoch: NonZeroEpoch, _tag: PhantomData<fn() -> Tag> }` has private fields (`HALOS-MEMORY-SPEC §2`). Because `DomainTable` lives in `halos-cap` while `ProcessTable`, `EndpointTable`, `BootModuleRegistry`, `TraceSessionTable`, and `VfsMountRegistry` live in downstream Ring-0 crates (`halos-ipc`, `halos-mem`, `src/`), where does `GenHandle<Tag>` live and how is construction restricted to owning tables?
- **Binding Carbon Ruling:**
  1. **Ring-3 Isolation by Crate Topology:** `Epoch(pub NonZeroU64)` and `pub type NonZeroEpoch = Epoch;` live in `halos-abi::types`. `GenHandle<Tag>` and all 6 kernel tag types (`ProcessTag`, `DomainTag`, `EndpointTag`, `BootImageTag`, `TraceSessionTag`, `VfsMountTag` + `ProcessHandle`, `DomainHandle`, `EndpointHandle`, `BootImageHandle`, `TraceSessionHandle`, `VfsMountHandle`) live in **`halos-cap::handle`** (re-exported by `halos-cap`), which is **never** imported by any Ring-3 crate (`services/*`, `apps/*`, `halos-rt`, `halos-berth`, `halos-sentinel-core`).
  2. **Niche & Immutability Guarantee:** `GenHandle<Tag>` keeps `slot: u16` and `epoch: NonZeroEpoch` private (`const _: () = assert!(core::mem::size_of::<Option<DomainHandle>>() == 16);`), exposing read-only `slot(self) -> u16`, `slot_index(self) -> usize`, and `epoch(self) -> NonZeroEpoch`.
  3. **Per-Table Minting Authority (`TableMinter<Tag>`):**
     - `DomainHandle` (`GenHandle<DomainTag>`) is minted **exclusively via `pub(crate)`** inside `halos-cap::domain::DomainTable` — even downstream Ring-0 crates cannot forge a `DomainHandle`.
     - For the 5 downstream Ring-0 tables (`ProcessTag`, `EndpointTag`, `BootImageTag`, `TraceSessionTag`, `VfsMountTag`), `halos-cap::handle` provides a sealed `Ring0TableTag` trait (NOT implemented for `DomainTag`) and a move-only (non-`Copy`, non-`Clone`) `pub struct TableMinter<Tag: Ring0TableTag>(PhantomData<Tag>)` constructed via `TableMinter::new()` and stored as a **private field** inside the owning kernel table struct (`self.minter.mint(slot, epoch)`). Syscall/IPC callers holding `&ProcessTable` or `CSpace` cannot forge handles.
- **Affected Specs & Code:** `HALOS-MEMORY-SPEC-v0_6_0.md §2`, `crates/halos-abi/src/types.rs`, `crates/halos-cap/src/handle.rs`, `crates/halos-cap/src/domain.rs`

---

## QA-004 — Armed Linear RAII Grants & `CapReclaimer` Teardown Contract in `#![forbid(unsafe_code)]` `halos-cap`

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M1 / Wave 1`
- **Question / Dilemma:** `halos-cap` is `#![forbid(unsafe_code)]` and sits below Ring-0 IOMMU, `IoQueue`, HTrace, and VFS subsystems. How should `OwnedDeviceGrant`, `OwnedIoQueueGrant`, `OwnedTraceSession`, `OwnedVfsMount`, and `OwnedShutdownGrant` be structured in `KernelCap` so linear move-only semantics and deterministic Ring-0 hardware/ring teardown are guaranteed without dependency cycles or `unsafe` global callbacks?
- **Binding Carbon Ruling:**
  1. **Non-`Copy`, Non-`Clone` `CSpaceSlotEntry` & `KernelCap`:** Neither `CSpaceSlotEntry` nor `KernelCap` implements `Copy` or `Clone`. `CapTransferMode::Copy` and `CapGrantSpec::DelegateFromCaller { move_from_caller: false, .. }` are mediated solely by `CSpace`, permitting monotonic-attenuation duplication **only** for `Memory`, `Endpoint`, unleased `ImageRead` (`lease_reply_ep.is_none()`), `Authority`, and `VfsMount`, and rejecting `DeviceIo`, `IoQueue`, `Trace`, and `SystemShutdown` with `CapError::LinearCapCannotCopy` (`HALOS-MEMORY-SPEC §5.3`, `SENTINEL-SPEC §3.5`).
  2. **Concrete Private-Field Grant Structs with Armed `Drop` Guard (`armed: bool`):** Define the 5 grant structs in `halos-cap` carrying their exact typed coordinates plus a private `armed: bool` initialized to `true` on mint:
     - `OwnedDeviceGrant { bdf: PciBdf, iommu_domain: DomainId, armed: bool }` (paired with `rights: IoClass` on `KernelCap::DeviceIo`)
     - `OwnedIoQueueGrant { bdf: PciBdf, queue_index: u16, max_descriptors: u16, armed: bool }`
     - `OwnedTraceSession { handle: TraceSessionHandle, scope: TraceScope, owner_domain: DomainId, ring_pages_per_cpu: u16, exclude_owner_domain: bool, armed: bool }` (paired with `rights: TraceClass` on `KernelCap::Trace`)
     - `OwnedVfsMount { handle: VfsMountHandle, volume_id: VolumeId, volume_epoch: Epoch, rights: MountRights, armed: bool }`
     - `OwnedShutdownGrant { armed: bool }`
     Each implements `Drop` with an **unconditional release-mode `assert!(!self.armed, "linear kernel grant dropped without CapReclaimer teardown")`**, making silent resource leaks impossible in both debug and `--release` builds.
  3. **Zero-Cost `CapReclaimer` Trait:** `halos-cap` defines `pub trait CapReclaimer` with typed reclamation hooks (`reclaim_device_io`, `reclaim_io_queue`, `reclaim_trace_session`, `reclaim_vfs_mount`, `reclaim_shutdown`, plus `clone_vfs_mount` for ref-counted `VfsMount` copy delegation). `CSpace::apply_slot_mutations`, `revoke_slot`, `revoke_leases_for_endpoint`, and `drain_all` take `reclaimer: &mut impl CapReclaimer`, disarming `armed = false` and invoking the corresponding hook on every displaced/revoked grant (and cleanly unwinding any staged grants if an atomic `SlotMutation` batch fails validation).
  4. **Canonical Rights Types in `halos-abi`:** Use the unified `SENTINEL-SPEC §3.3–§3.5` / `QA-000` types across `halos-abi` and `halos-cap`: `CapClass`, `EpRights`, `IoClass`, `PciBdf`, `TraceClass`, `TraceScopeCeiling`, `TraceScope`, `VolumeId`, `MountRights`, and `ManageDomainCmd` (`SENTINEL-SPEC §5.5`).
- **Affected Specs & Code:** `HALOS-MEMORY-SPEC-v0_6_0.md §5.2–§5.3`, `SENTINEL-SPEC-v0_6_0.md §3.3–§3.5, §5.5`, `crates/halos-abi`, `crates/halos-cap`

---

## QA-005 — Clean `v0.6-M1` vs. `v0.6-M3` Boundary for `ProgramAbi`, `ManifestBuf`, & `.note.halos`

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M1 / Wave 1`
- **Question / Dilemma:** `SENTINEL-SPEC §5.4` shows final v0.6.0 `ManifestBuf` with orthogonal `ProgramAbi { substrate, flavour }`, `load_bias: u64`, and `cspace_layout: [CSpaceSlotSpec; MAX_CSPACE_SLOTS]`, whereas `HALOS-v0_6_0-REARCHITECTURE-PLAN.md` schedules `.note.halos` v2 (`0x4841_0002` + `0x4841_0003`), orthogonal `ProgramAbi`, `PodContinuation` (`schema_hash`), and `CorePollStack` for `v0.6-M3`. Which pieces land in `v0.6-M1` vs. `v0.6-M3`?
- **Binding Carbon Ruling:**
  1. **Keep Orthogonal `ProgramAbi` & `.note.halos` v2 (`0x4841_0002` + `0x4841_0003` / `CSpaceLayout`) Strictly in `v0.6-M3`:** Per `HALOS-v0_6_0-REARCHITECTURE-PLAN.md §3 (v0.6-M3)` and Traceability `B-1.2` / `B-2.1` / `B-2.3`, retain v0.5.0's 3-arm `ProgramAbi` and `.note.halos` `0x4841_0001` (`HalosAbiNote`) during `v0.6-M1` and `v0.6-M2`. Introducing `ExecFlavour::Stackless { schema_hash }` or `ManifestBuf.cspace_layout` in `M1` before `PodContinuation`, `HRNEUNIT` v2, and `.note.halos` `0x4841_0003` exist across `services/*` and `apps/*` would force dummy `[0u8; 32]` schema hashes or bypassed `CSpaceLayout` validators (violating Stage 2a Anti-Shortcut Rule #1).
  2. **Land 100% of `v0.6-M1`'s Manifest, W^X, `StartRecord` v2, & Slot-Pure Command Upgrades Now (`Wave 1` + `Wave 2`):**
     - **`Protection` (`0..=3`):** `None = 0, ReadOnly = 1, ReadWrite = 2, ReadExecute = 3` (delete `From<Protection> for SegmentPerms` and `From<SegmentPerms> for Protection`).
     - **`SegmentPerms` (`0..=3`):** `ReadOnly = 0, ReadWrite = 1, ReadExecute = 2, RelRo = 3` (`pub const ReadOnlyAfterReloc: Self = Self::RelRo`).
     - **Fail-Closed Parse/Validate/Construct Errors:** `ParseError::TextRelocationForbidden = 6` and `ParseError::TlsForbiddenInStackless = 7` (enforced across Berth, Core `validate_manifest`, and Ring-0 `ConstructAddressSpace`; reject `PT_TLS` whenever `manifest.abi.is_stackless()`).
     - **`ManifestBuf.load_bias: u64` & `USER_SPACE_VA_LIMIT`:** Add `pub load_bias: u64` directly on `ManifestBuf` now so `load_bias` and `ConstructAddressSpaceCmd.synth_va_base: u64` travel cleanly in `ConstructAddressSpaceCmd` (retiring `R9`/`R10` bit-packing completely in `M1`), and enforce `USER_SPACE_VA_LIMIT = 0x0000_7F80_0000_0000` (`PML4[0..255]`).
     - **`StartRecord` v2 (`160` B):** `START_RECORD_VERSION = 2`, `rehydrated_from_epoch: u64`, and 9-variant `HandleKind` (`0..=8`: `RegionGrant=0, Endpoint=1, ImageRead=2, Authority=3, DeviceIo=4, IoQueue=5, TraceSession=6, VfsMount=7, SystemShutdown=8`).
     - **`LeaseUntilReply` in `M1`:** Enforce caller unleased `ImageRead` + `Endpoint` reply slot, receiver `DomainPolicy` (`IMAGE_READ` ceiling), `dst_lease_slot != CapSlot(0)` and currently empty (`AlreadyExists`), non-redelegability (`PermissionDenied`), and atomic auto-revocation on first send to `reply_ep` or receiver fault/exit/teardown (`SLOT_FLAG_LEASE_TARGET` schema flag layers onto this in `v0.6-M3` when `0x4841_0003` lands).
- **Affected Specs & Code:** `HALOS-v0_6_0-REARCHITECTURE-PLAN.md §3 (v0.6-M1, v0.6-M3)`, `SENTINEL-SPEC-v0_6_0.md §3.4–§3.5, §5.4–§5.5`, `HALOS-MEMORY-SPEC-v0_6_0.md §4.4, §6.1–§6.3`, `crates/halos-abi`, `crates/halos-rt`, `crates/halos-cap`

---

## QA-006 — Typed `RightsAttenuation` Replaces Raw `attenuate_rights: u8` Sentinel in `CapTransfer` & `DelegateFromCaller`

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M1 / Wave 1`
- **Question / Dilemma:** `MountRights::ReadOnly = 0` collides with `0` if `attenuate_rights: u8` uses `0` as "keep current rights". Should `halos-abi` define a `u8` sentinel `ATTENUATE_KEEP_ALL = 0xFF`, or encode rights attenuation structurally?
- **Binding Carbon Ruling:**
  1. **Reject `ATTENUATE_KEEP_ALL: u8 = 0xFF`:** `CapClass::ALL` is `0xFF` (`SENTINEL-SPEC-v0_6_0.md §3.3`)! Treating `0xFF` as "keep current rights" creates an immediate semantic collision where a caller holding `Authority { rights: CapClass::OBSERVE }` (`0x04`) and requesting `CapClass::ALL` (`0xFF`) would silently bypass `CapError::RightsEscalation` as a no-op keep, AND violates `ENGINEERING-WORKFLOW.md §1.2` & `§2.1.3` (no magic integer sentinels on untyped `u8` fields).
  2. **Encode `attenuate_rights` as 2-Byte Typed `RightsAttenuation` in `halos-abi`:** Replace raw `u8` on `CapTransfer.attenuate_rights` and `CapGrantSpec::DelegateFromCaller.attenuate_rights` with:
     ```rust
     #[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
     pub enum RightsAttenuation {
         #[default]
         Keep,
         Memory(Protection),     // 1..=3 (`Protection::None` rejected)
         Endpoint(EpRights),     // 1..=3 (`Send | Recv | SendRecv`)
         Authority(CapClass),    // Non-empty `CapClass` bitmask
         DeviceIo(IoClass),      // Non-empty valid `IoClass` (`0x01..=0x07`)
         Trace(TraceClass),      // Non-empty valid `TraceClass` (`0x01..=0x03`)
         VfsMount(MountRights),  // `ReadOnly = 0 | ReadWrite = 1 | SnapshotAdmin = 2`
         ImageRead,              // Explicit confirmation for `KernelCap::ImageRead`
     }
     ```
  3. **Canonical 2-Byte `WireCodec` & Ring-0 Validation Matrix:**
     - `WireCodec` encodes `RightsAttenuation` in 2 bytes `[tag: u8, payload: u8]` (`0 = Keep(0)`, `1 = Memory`, `2 = Endpoint`, `3 = Authority`, `4 = DeviceIo`, `5 = Trace`, `6 = VfsMount`, `7 = ImageRead(0)`), rejecting unknown tags, non-zero payload on `Keep`/`ImageRead`, `Protection::None`, undefined upper bitmask bits, or zero bitmasks (`CapClass::NONE`, `IoClass::NONE`, `TraceClass::NONE`) fail-closed (`WireError` / `CapError::InvalidRights` -> `SyscallStatus::InvalidArgument` or `PermissionDenied`).
     - `RightsAttenuation::Keep` preserves exact source rights for **any** `KernelCap` variant (including non-attenuable `IoQueue` and `SystemShutdown`).
     - Any non-`Keep` variant whose enum arm does not match `src_slot`'s `KernelCap` kind (including passing any non-`Keep` arm for `IoQueue` or `SystemShutdown`) fails closed with `CapError::InvalidCapability` (`SyscallStatus::InvalidCapability`), preventing cross-kind integer punning.
     - `KernelCap::ImageRead` (including `CapTransferMode::LeaseUntilReply`) accepts both `RightsAttenuation::Keep` and `RightsAttenuation::ImageRead`.
     - When the variant arm matches `src_slot`'s `KernelCap` kind, Ring 0 enforces strict monotonic subset inclusion (`req.is_subset_of(cur)`), returning `CapError::RightsEscalation` -> `SyscallStatus::PermissionDenied` on any widening (including `Authority(CapClass::ALL)` against a restricted `Authority` slot, or `ReadWrite <-> ReadExecute`).
- **Affected Specs & Code:** `HALOS-MEMORY-SPEC-v0_6_0.md §5.3`, `SENTINEL-SPEC-v0_6_0.md §3.5`, `VFS-SPEC-v0_6_0.md §5.1`, `crates/halos-abi`, `crates/halos-cap`

---

## QA-007 — Queued IPC `InFlightCapTransfer`, Upfront & Recv Ceiling Checks, HoL-DoS Prevention, & `RecvMeta` Flags

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M1 / Wave 2a`
- **Question / Dilemma:** When `EndpointSend` carries `Some(CapTransfer)` and no receiver is parked (`SendOutcome::Enqueued`), how should `halos-cap` and `halos-ipc` stage in-flight transfers without exposing `pub(crate)` internals or leaking linear grants on endpoint/domain teardown, how should `EndpointRecv` handle `SlotOccupied` vs. `DomainCeilingExceeded` / `DomainRevoked`, and what are the exact `RecvMeta` rules for `leased_cap_slot` vs. `RecvFlags::LEASE_ATTACHED`?
- **Binding Carbon Ruling:**
  1. **Linear `InFlightCapTransfer` in `halos_cap::cspace`:**
     - Keep `KernelCap` attenuation helpers strictly `pub(crate)` inside `halos-cap`. Expose a non-`Copy`, non-`Clone` `pub struct InFlightCapTransfer` in `halos_cap::cspace` holding private `{ dst_slot: CapSlot, is_lease: bool, entry: CSpaceSlotEntry }`.
     - Provide:
       - `InFlightCapTransfer::stage(src: &mut CSpace, domains: &DomainTable, expected_dst_domain: Option<DomainHandle>, xfer: CapTransfer, reclaimer: &mut impl CapReclaimer) -> Result<Self, CapError>`
       - `InFlightCapTransfer::install_into(self, dst: &mut CSpace, domains: &DomainTable, dst_domain: DomainHandle, reclaimer: &mut impl CapReclaimer) -> Result<(CapSlot, bool), InstallTransferError>`
       - `InFlightCapTransfer::disarm_and_reclaim(self, reclaimer: &mut impl CapReclaimer)`
     - `Endpoint` and `IpcMessage` drop `Copy`/`Clone` so `Endpoint`'s bounded mailbox holds `Option<InFlightCapTransfer>` directly. `EndpointTable::close_endpoint` and `drain_domain_endpoints` take `reclaimer: &mut impl CapReclaimer` and call `disarm_and_reclaim` on all queued transfers (`leaked_grants == 0`).
  2. **Two-Phase Ceiling Enforcement & Head-of-Line DoS Prevention (`EndpointSend` + `EndpointRecv`):**
     - **On `EndpointSend` (Rendezvous `DeliveredToWaiter`):** Inspect the selected waiter *in place* and run `transfer_cap(src, dst, domains, waiter_domain, xfer, reclaimer)` **before** popping the waiter from the wait queue, so any `Err` (`DomainCeilingExceeded`, `SlotOccupied`, `RightsEscalation`, etc.) aborts `EndpointSend` with zero mutation to `src`, `dst`, or the wait queue.
     - **On `EndpointSend` (Queued `Enqueued`):** Verify `!ep.is_mailbox_full()` **before** staging from `src`, and resolve `expected_dst_domain` from the endpoint's domain topology (`ep.domain` when `sender.domain != ep.domain` or `ep.peer_domain.is_none()`, and `peer_domain` when `sender.domain == ep.domain` on a cross-domain bridged endpoint). Pass `Some(expected_dst_domain)` to `InFlightCapTransfer::stage` so a Byzantine sender attempting to queue `CONSTRUCT` or `DeviceIo` toward `BERTH_ZERO_PRIVILEGE` fails **synchronously on `EndpointSend`** with `SyscallStatus::PermissionDenied` (`SENTINEL-SPEC-v0_6_0.md §3.3` Invariant 2).
     - **On `EndpointRecv` (Popping Queued `InFlightCapTransfer` — Security Checks BEFORE `SlotOccupied`):** Inside `install_into`, check non-retryable security and liveness invariants **first** (`domains.is_live(dst_domain)`, `domains.is_live(entry.grant_domain)`, `domains.check_install_allowed(dst_domain, &entry.cap)`, `dst_slot != CAP_SLOT_HEAP`, `dst_slot.is_valid()`):
       - **Non-retryable failure (`InstallTransferError::Rejected(CapError)` — e.g. `DomainRevoked`, `DomainCeilingExceeded`):** `install_into` immediately calls `entry.cap.disarm_and_reclaim(reclaimer)` and `EndpointRecv` **pops and discards** the poisoned/stale message before returning the error (`StaleEpoch` / `PermissionDenied`), making Head-of-Line mailbox DoS impossible.
       - **Transient receiver slot contention (`InstallTransferError::SlotOccupied(InFlightCapTransfer)` -> `SyscallStatus::AlreadyExists`):** Checked *only after* the capability passes all domain/security checks. `install_into` returns `SlotOccupied(self)` intact and `EndpointRecv` **leaves the message + `InFlightCapTransfer` at the head of the mailbox** (symmetric with `dst_cap < msg.len` `CapacityExceeded`), allowing the receiver to clear `dst_slot` and retry without losing linear grants.
  3. **Canonical `RecvMeta` Semantics (`SENTINEL-SPEC` Table 5.2e, `EXEC-MODEL-SPEC §3.3`, `VFS-SPEC §5.1`):**
     - `RecvMeta.leased_cap_slot`: set to `installed_slot.0` (`0..64`) whenever **any** `CapTransfer` (`Copy`, `Move`, or `LeaseUntilReply`) was installed on that `EndpointRecv`; set to `RECV_NO_LEASED_SLOT` (`u32::MAX`) when `cap_xfer` was `None`.
     - `RecvFlags::LEASE_ATTACHED` (`1 << 2`): set **if and only if** the installed transfer used `CapTransferMode::LeaseUntilReply` (allowing receivers to distinguish an ephemeral kernel-auto-revoking lease from a persistent `Copy`/`Move` grant in $O(1)$).
- **Affected Specs & Code:** `SENTINEL-SPEC-v0_6_0.md §3.3, §3.5, Table 5.2e`, `EXEC-MODEL-SPEC-v0_6_0.md §3.3`, `crates/halos-cap/src/cspace.rs`, `crates/halos-ipc/src/endpoint.rs`

---

## QA-008 — `cap_invoke::FIND_PCI_DEVICE (0x07)` & `ProcessMemory.regions`-Backed `IO_MAP_MMIO` / `IO_ALLOC_DMA` (`Zero` `USER_IO_*_BASE` Constants)

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M1 / Wave 2b`
- **Question / Dilemma:** Before `v0.6-M4`/`v0.6-M5` land `SystemBootManifest` and hardware VT-d/AMD-Vi `IommuDomain` SLPTs: (a) how does `sentinel-core` obtain the real hardware `PciBdf` for `CapGrantSpec::MintDeviceIo` without a magic `PciBdf(0)` wildcard, and (b) how should `IO_MAP_MMIO` / `IO_ALLOC_DMA` allocate virtual ranges and emit `PciBarMapInfo` (48 B) / `DmaGrantInfo` (32 B)?
- **Binding Carbon Ruling:**
  1. **Zero `PciBdf(0)` Wildcard — Add Permanent `cap_invoke::FIND_PCI_DEVICE = 0x07` (`SupervisorCore` + `CapClass::OBSERVE`):**
     - `0000:00:00.0` is the PCIe Host Bridge, never `virtio-blk`; using `PciBdf(0)` as a wildcard is forbidden.
     - Define `pub const FIND_PCI_DEVICE: u64 = 0x07;` in `halos-abi::syscall::cap_invoke` (`SENTINEL-SPEC` Table 5.2b, matching `BOOT-SUPPLY-CHAIN-SPEC §1.2` `PciMatchRule` permanently for `M4`/`M5` as well):
       - `RDX = vendor_id: u16` (`0x1AF4`), `R10 = device_id: u16` (`0x1042` modern / `0x1001` transitional; `0` = match by `class_code_mask`), `R8 = instance_ordinal: u8` (`0` = first match in deterministic BDF order), `R9 = class_code_mask: u32` (`0` = ignore class mask).
       - Returns `RAX = bdf.to_u32() as u64`, `RDX = SyscallStatus::Ok` (or `SyscallStatus::NotFound` if absent; rejects non-zero upper bits on scalar args with `InvalidArgument`).
     - `CapGrantSpec::MintDeviceIo { bdf, iommu_domain, rights }` validates `bdf` strictly against the discovered PCI function's real `PciBdf` (`NotFound` on mismatch).
  2. **Delete `USER_IO_MMIO_BASE`, `USER_IO_DMA_BASE`, & `VIRTIO_BLK_DEVICE_ID` Now — Wire Directly into `ProcessMemory.regions`:**
     - Do **not** relocate hardcoded `USER_IO_MMIO_BASE` / `USER_IO_DMA_BASE` constants! Wave 2a already implemented `AddressSpace::reserve_non_overlapping`, `ProcessMemory::attach_region`, `Region::new_mmio_bar`, `Region::new_dma_pinned`, and `reclaim_process_memory`.
     - `IO_MAP_MMIO (0x10)`: validates `bar_idx == dev.bar_index as u64`, reserves `page_count * FRAME_SIZE` dynamically via `mem.space.reserve_non_overlapping(...)` (automatically `< USER_SPACE_VA_LIMIT = 0x0000_7F80_0000_0000`, keeping `PML4[255]` 100% empty), maps BAR pages UC+NX, attaches `Region::new_mmio_bar(..., bdf, dev.bar_index)` via `mem.attach_region(...) -> region_id`, writes 48-byte `PciBarMapInfo { mmio_base_va, bar_size, region_id: region_id.0 as u64, ... }`, and returns `RAX = mmio_base_va`.
     - `IO_ALLOC_DMA (0x11)`: validates `num_pages == 1` (`CapacityExceeded` / `InvalidArgument` if `0` or `> 1` prior to `v0.6-M5` scatter-gather IOMMU SLPT, since non-contiguous frames cannot form a contiguous identity `IoVa` without an IOMMU) and `DmaPerm` (`1..=3`), allocates a zeroed `OwnedPhysFrame` (`FrameState::DmaPinned`), reserves VA via `mem.space.reserve_non_overlapping`, maps RW+NX, attaches `Region::new_dma_pinned(..., bdf, IoVa(phys_addr), perm, chain)` (`IoVa(phys_addr)` identity-mapped solely in pre-M5 no-IOMMU mode), writes 32-byte `DmaGrantInfo { region_id: region_id.0 as u64, user_va, iova: IoVa(phys_addr), byte_len: 4096, perm: perm as u8, reserved: [0; 3] }`, and returns `RAX = iova.0`.
     - `uaccess.rs` (until `v0.6-M2` replaces `uaccess` with `ValidatedUserSlice` over `PHYS_MAP_BASE`): delete the `USER_IO_MMIO_BASE` blacklist import and reject `RegionBacking::MmioBar` / `RegionBacking::Guard` ranges directly via `ProcessMemory.regions`.
     - Teardown (`CapReclaimer::reclaim_device_io`): synchronously halts Bus Master + resets device (`pci::reset_virtio_blk_device(false)`), transitions `DmaPinned` chains in `mem.regions_iter_mut()` to `FrameState::UserRam` (or `FrameState::VmmResetQuarantined` if reset fails), and lets `ProcessMemoryTable::destroy_process` unmap and free all chains with `leaked_frames == 0`.
- **Affected Specs & Code:** `SENTINEL-SPEC-v0_6_0.md` Table 5.2b, `BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §1.2`, `IOMMU-IO-SPEC-v0_6_0.md §6.2–§6.3`, `crates/halos-abi/src/syscall.rs`, `src/kernel/io_caps.rs`, `src/arch/uaccess.rs`, `services/sentinel-core`, `services/virtio-blk`

---

## QA-009 — Canonical 40-Byte `TraceSessionStatus` Replaces Legacy 24-Byte `TraceStatus`

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M1 / Wave 2b`
- **Question / Dilemma:** `TRACE_SESSION_CONFIGURE (0x20)` specifies a 40-byte `TraceSessionStatus` (`HTRACE-SPEC-v0_6_0.md §4.2`), whereas `halos-trace` currently defines 24-byte `TraceStatus`. Should we add `TraceSessionStatus` alongside `TraceStatus` or replace `TraceStatus` cleanly?
- **Binding Carbon Ruling:**
  1. **Delete `TraceStatus` (`24` B) and Replace Everywhere with 40-Byte `TraceSessionStatus` (`ENGINEERING-WORKFLOW.md §1.4`):** Do not retain dead 24-byte `TraceStatus` scaffolding. Replace it across `crates/halos-trace`, `src/kernel/htrace.rs`, `services/trace-svc`, and unit tests with canonical 40-byte little-endian `TraceSessionStatus` (`TRACE_SESSION_STATUS_WIRE_SIZE = 40`, `HTRACE-SPEC-v0_6_0.md §4.2`):
     - `session_provider_mask: u32` (`0x00..0x04`)
     - `online_cpus: u32` (`0x04..0x08`)
     - `session_epoch: u64` (`0x08..0x10`, from the `OwnedTraceSession` handle's `NonZeroEpoch`)
     - `ring_slots_per_cpu: u64` (`0x10..0x18`)
     - `total_emitted_session: u64` (`0x18..0x20`)
     - `total_missed_session: u64` (`0x20..0x28`)
  2. Write `TraceSessionStatus` out to user memory **before** mutating the active provider mask (`HTRACE-SPEC-v0_6_0.md §4.2`), so a bad user buffer pointer fails with `SyscallStatus::InvalidArgument` with zero side effects.
- **Affected Specs & Code:** `HTRACE-SPEC-v0_6_0.md §4.2`, `crates/halos-trace/src/event.rs`, `src/kernel/htrace.rs`, `services/trace-svc`

---

## QA-010 — Zero `too_many_arguments` Suppressions & Hardened `audit_tcb.sh` M1 Gates

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M1 / Wave 2b`
- **Question / Dilemma:** Wave 2a introduced 7 `#[allow(clippy::too_many_arguments)]` attributes forbidden by `scripts/audit_tcb.sh`, and `halos-kmem` mentions `mut_from_ref` in a doc comment explaining `ClaimOnceStatic`. Confirm parameter-struct refactoring and exact `audit_tcb.sh` M1 gate checks.
- **Binding Carbon Ruling:**
  1. **Zero `too_many_arguments` Exemptions:** Refactor all 7 Wave-2a sites (`halos-mem/src/constructor.rs`, `halos-ipc/src/endpoint.rs`, `halos-ipc/src/scheduler.rs`, `halos-ipc/tests/ipc_and_scheduler.rs`) into cohesive typed request/context structs so `scripts/audit_tcb.sh` passes with **0** `too_many_arguments` attributes across the entire repository.
  2. **Exact `audit_tcb.sh` M1 Hardening (`ENGINEERING-WORKFLOW.md §3.1`):**
     - Exempt **only** `halos-kmem` and `halos-rt` from `#![forbid(unsafe_code)]`, while asserting `#![deny(unsafe_op_in_unsafe_fn)]` in both `crates/halos-kmem/src/lib.rs` and `crates/halos-rt/src/lib.rs`.
     - Match `mut_from_ref` at the attribute level (`#!\?\[allow\([^]]*mut_from_ref`) so doc-comment explanations do not false-positive, AND separately ban any identifier occurrence of `\bSingleThreadStatic\b` across `src/ crates/ tools/ services/ apps/`.
     - Assert `cargo tree -p halos -p halos-mem -p halos-cap -p halos-ipc --edges normal` contains **zero** `halos-rt`, assert live non-test `DomainTable` usage in `src/`, and ban `debug_assert!` inside `crates/halos-kmem/src/` and `crates/halos-rt/src/recycler.rs`.
- **Affected Specs & Code:** `ENGINEERING-WORKFLOW.md §3.1`, `scripts/audit_tcb.sh`, `crates/halos-mem`, `crates/halos-ipc`, `crates/halos-kmem`, `crates/halos-rt`

---

## QA-011 — Typestate `PageMapper` (`StagingRoot` → `PublishedRoot`), Linear `publish_root`, & Single-Barrier Bulk Teardown Ordering

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M2 / Wave 1`
- **Question / Dilemma:** (a) During `reclaim_process_memory`, should `mapper.destroy_published_root` execute *before* freeing `RegionBacking::Ram` / unpinned `DmaPinned` / `IoQueuePool` `OwnedFrameChain`s without per-page `unmap_published_page` loops? (b) Should `PageMapper::publish_root` be fallible and convert `StagedAddressSpace<M::StagingRoot>` inside `commit`?
- **Binding Carbon Ruling:**
  1. **Two Distinct Non-`Copy` Associated Types on `PageMapper` (`StagingRoot` & `PublishedRoot`):**
     - Replace `type Root` with `type StagingRoot;` and `type PublishedRoot;`, plus `#[derive(Copy, Clone, Eq, PartialEq, Debug)] pub enum CacheMode { WriteBack, StrongUncacheable }`.
     - **Staging ops (`0` `INVLPG`, `0` IPIs):** `create_staging_root`, `map_staging_page`, and `destroy_staging_root` (reclaiming `pt_head` + `pml4_frame` with `0` TLB traffic on constructor rollback).
     - **Fallible Linear Publication (`publish_root`):** `fn publish_root(&mut self, staging: Self::StagingRoot) -> Result<Self::PublishedRoot, (MemError, Self::StagingRoot)>` executes a `Release` fence (`core::sync::atomic::fence(Ordering::Release)`) and allocates `(Pcid, pcid_gen)`. Returning `(MemError, Self::StagingRoot)` on `Err` preserves linear ownership of `StagingRoot` so `StagedAddressSpace<M::StagingRoot>::commit` rolls back 100% of staged `Region` chains, PT frames, and `DomainTable` frame charges without leaks when converting into `ProcessMemory<M::PublishedRoot>`.
     - **Published runtime ops:** `map_published_page` (`NOT PRESENT -> PRESENT`, `0` IPIs), `unmap_published_range(&mut self, root: &mut Self::PublishedRoot, range: PageRange) -> Result<u32, MemError>` (for runtime `IO_FREE_DMA` / `reclaim_device_io`, firing `<= 1` targeted shootdown batch to `ever_loaded_cpus \ {local_cpu}`), and `lookup_published`.
  2. **Single-Barrier Bulk Teardown Ordering (`reclaim_published_memory` / `reclaim_process_memory`):**
     - Do **NOT** loop per-page `unmap_published_page` during full process teardown (`Audit A-2.7`).
     - Call `mapper.destroy_published_root(mem.space.into_root())` **FIRST**: execute an unconditional release-mode `assert!` that `active_cpus` is empty, fire **at most 1 batched targeted shootdown IPI** strictly to `ever_loaded_cpus \ {local_cpu}` (plus local `INVPCID` / `CR3` reload if `local_cpu` is in `ever_loaded_cpus`; **0 flushes and 0 IPIs** when `ever_loaded_cpus == 0`), wait synchronously for remote ACKs, and reclaim `pt_head` + `pml4_frame` (`FrameState::PageTable`).
     - **Strictly AFTER `destroy_published_root` completes** (guaranteeing zero stale TLB or paging-structure cache entries exist on any CPU), walk `mem.regions` once to return `RegionBacking::Ram` (and already-unpinned `DmaPinned` / `IoQueuePool`) `OwnedFrameChain`s to `FrameAllocator::free_frame_chain` (skipping `Guard`, `MmioBar`, and `TopologyState`; permanently isolating `VmmResetQuarantined`), and call `domains.credit_frames(domain, charged)`.
     - Replace `SoftwarePageMapper::leaked_mappings_on_destroy` with typestate shootdown/residency counters (`staging_shootdowns() == 0`, `published_shootdowns()`, and release `assert!` on `active_cpus == 0`).
- **Affected Specs & Code:** `HALOS-MEMORY-SPEC-v0_6_0.md §4.3, §7`, `crates/halos-mem/src/mapper.rs`, `crates/halos-mem/src/space.rs`, `crates/halos-mem/src/constructor.rs`

---

## QA-012 — Zero-Sentinel `StacklessPollStackSpec` on `ConstructRequest` for Clean `v0.6-M2` ↔ `v0.6-M3` Boundary

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M2 / Wave 1`
- **Question / Dilemma:** Folding the pre-M3 stackless poll stack (`Guard` + `4 × Ram` pages `< USER_SPACE_VA_LIMIT`) into `ProcessMemory.regions` eliminates the 16-slot `stackless_poll_stacks` sidecar in `v0.6-M2`, whereas `ProgramAbi::synthesized_region_count(stackless, false) == 1` (`HEAP` only) is enforced across `halos-abi`, `halos-berth`, `halos-sentinel-core`, and `v0.6-M3+` (`CorePollStack`). Should we mutate `synthesized_region_count` in `halos-abi` or pass a typed specification on `ConstructRequest`?
- **Binding Carbon Ruling:**
  1. **Keep `ProgramAbi::synthesized_region_count(stackless, false) == 1` Unchanged:** Do **not** churn `halos-abi`, `halos-berth`, or `halos-sentinel-core` to `3` in `M2` and back to `1` in `M3`. `1` (`HEAP`) is the permanent v0.6.0 manifest ABI invariant.
  2. **Add Typed, Sentinel-Free `StacklessPollStackSpec` on `ConstructRequest` (`halos-mem`):**
     ```rust
     #[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
     pub enum StacklessPollStackSpec {
         #[default]
         OptionBCoreLocal, // Canonical v0.6-M3+ (0 per-process stack regions/frames; PML4[255] CorePollStack)
         PreM3PerProcess { pages: core::num::NonZeroU8 }, // Transitional v0.6-M2 in-region poll stack
     }
     ```
     - When `manifest.abi.is_stackless()` and `req.stackless_poll_stack == StacklessPollStackSpec::PreM3PerProcess { pages }`:
       - Enforce `segments.len() + synthesized + 2 <= region_limit` (`MemError::RegionLimitExceeded` if exceeded) and charge `pages.get() as u32` `UserRam` frames + intermediate PT frames to `DomainTable`.
       - Synthesize inside `[synth_va_base, synth_va_limit)` (`<= USER_SPACE_VA_LIMIT`, keeping `PML4[255] == 0`) a 1-page unmapped `GUARD` (`Region::new_guard` -> `Protection::None`, `RegionAttrs::GUARD`, `RegionBacking::Guard`) and immediately above it `pages.get() as usize * FRAME_SIZE` zeroed `STACK` pages (`Region::new_ram` -> `Protection::ReadWrite`, `RegionAttrs::STACK`, `RegionBacking::Ram`).
       - Record `poll_stack: Option<ProcessStack>` on `ProcessMemory<R>` and expose `ProcessMemory::poll_stack_top(&self) -> Option<VirtAddr>` (`Some(VirtAddr(ps.base))` for `PreM3PerProcess`, `None` for `OptionBCoreLocal` / stackful).
     - Wave 2 passes `PreM3PerProcess { pages: NonZeroU8::new(4).unwrap() }` in Ring 0 and deletes `STACKLESS_POLL_*_VA` and the 16-slot `stackless_poll_stacks` sidecar completely; `v0.6-M3` deletes `PreM3PerProcess` in one clean cutover when `CorePollStack` lands.
- **Affected Specs & Code:** `HALOS-MEMORY-SPEC-v0_6_0.md §4.7, §6.2`, `ARCH-QA-LOG QA-005`, `crates/halos-mem/src/constructor.rs`, `crates/halos-mem/src/space.rs`

---

## QA-013 — `#![forbid(unsafe_code)]` `PhysSliceChunk` `ValidatedUserSlice`, Armed `OwnedIpcPayload::TierBBulk`, Single-Root `ProcessSlotState`, & `ParkedRecv` `CapacityExceeded`

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M2 / Wave 1`
- **Question / Dilemma:** Confirm: (a) `halos-ipc` depending on `halos-kmem` + `halos-mem` so `OwnedIpcPayload::TierBBulk` holds armed linear `OwnedPhysFrame`s and `ProcessTable` holds `ParkedRecv` descriptors directly; (b) how `ValidatedUserSlice` / `ValidatedUserSliceMut` stay `#![forbid(unsafe_code)]`- and Miri-clean without `'static` `transmute`s; (c) single-region vs. `len == 0` slice rules; and (d) `ParkedRecv` behavior when `dst_payload.len() < msg_len`.
- **Binding Carbon Ruling:**
  1. **Linear Ring-0 Crate DAG (`halos-ipc` -> `halos-kmem` + `halos-mem`):**
     - `crates/halos-ipc` depends on `halos-abi`, `halos-kmem`, `halos-cap`, and `halos-mem` (`0` external crates, `0` `halos-rt`, `#![forbid(unsafe_code)]` preserved in both `halos-mem` and `halos-ipc`).
  2. **`PhysSliceChunk`-Backed `ValidatedUserSlice<'space>`, Multi-Output Disjointness, & Zero-`transmute` `ParkedUserSliceMut`:**
     - Store `PhysSliceChunk { pub frame: PhysFrameId, pub offset: u16, pub len: u16 }` (`chunks: [PhysSliceChunk; MAX_VALIDATED_SLICE_PAGES]`, `MAX_VALIDATED_SLICE_PAGES = 20`) inside `ValidatedUserSlice<'space>` and `ValidatedUserSliceMut<'space>`, and add `PageMapper::copy_frame_to_frame` (`SoftwarePageMapper`: safe slice copy for host/Miri; `X86PageMapper`: direct `PHYS_MAP_BASE` `ptr::copy_nonoverlapping` with `0` `CR3` switches and `0` `STAC`/`CLAC`).
     - Both `validate_slice<'space>(&'space self, ...)` and `validate_slice_mut<'space>(&'space self, ...)` borrow `&'space ProcessMemory<M::PublishedRoot>` so multi-output syscalls (`EndpointRecv` `(dst_payload, dst_meta)`, `TRACE_SESSION_DRAIN` `(dst_buf, out_missed)`) validate two output slices simultaneously, checking `!a.overlaps(&b)` (`InvalidArgument` on overlap when both `len > 0`).
     - Provide `ValidatedUserSliceMut::into_parked(self) -> ParkedUserSliceMut` (carrying `(owner_pid, owner_epoch, va, total_len, chunk_count, chunks)` with **zero `'static` lifetime `transmute`**) for storage inside `ProcessSlotState::ParkedRecv` while `body` remains pinned in its `ProcessTable` slot.
  3. **Single-Region & `len == 0` Validation Contract:**
     - Always verify `end = va.checked_add(len as u64)` (`< USER_SPACE_VA_LIMIT` and `end <= USER_SPACE_VA_LIMIT`).
     - **`len > 0` (`1..=65_536`):** `[va, end)` MUST lie **wholly within a single `Region`** in `ProcessMemory.regions` with `backing == RegionBacking::Ram` and `prot.permits_read()` (or `prot.permits_write()` for `Mut`), rejecting cross-region straddles, unmapped holes, `Guard`, `MmioBar`, `DmaPinned`, `IoQueuePool`, and `TopologyState` (`InvalidArgument`), and resolving each 4 KiB page via `mapper.lookup_published`.
     - **`len == 0`:** Succeeds cleanly with `chunk_count = 0` without requiring a mapped `Ram` region (supporting Rust `&[]`/`&mut []` `NonNull::dangling() == 0x1` and `0x0`), **provided** `va < USER_SPACE_VA_LIMIT as u64` and `va` does not lie inside any `RegionBacking::MmioBar` or `RegionBacking::Guard` region in `mem.regions` (`InvalidArgument` otherwise).
  4. **Armed `OwnedIpcPayload` (`512 B` Tier-A + `64 KiB` Tier-B) & `ParkedRecv` `CapacityExceeded` Rule:**
     - `OwnedIpcPayload::TierAInline { len: u16, bytes: [u8; 512] }` (`0..=512` B, `RecvFlags::TIER_A_INLINE`, zero stolen bytes) and `OwnedIpcPayload::TierBBulk { len: u32, page_count: u8, frames: [Option<OwnedPhysFrame>; 16], armed: bool }` (`513..=65_536` B, `FrameState::IpcBulk`, `RecvFlags::TIER_B_BULK`) with an **unconditional release-mode `assert!(!self.armed)` in `Drop`** (`QA-004`), disarmed solely via `OwnedIpcPayload::reclaim(self, frame_alloc)` across `EndpointRecv`, HoL poisoned-message discard (`QA-007`), `close_endpoint`, `teardown_domain_endpoints`, `revoke_domain_subtree`, and `drain_all` (enforcing per-endpoint `bulk_frame_quota`).
     - **Direct Rendezvous (`waiter.dst_payload.len() >= msg_len`):** Validate & execute `transfer_cap` upfront (`QA-007`), copy directly sender -> receiver via `copy_user_to_user(mapper, ...)` (`0` `OwnedPhysFrame` allocations, `0` `CR3` switches), stamp `RecvMeta` into `waiter.dst_meta`, and wake receiver with `WakeReason::RecvDelivered { bytes_len: msg_len as u32 }`.
     - **Undersized `ParkedRecv` Buffer (`waiter.dst_payload.len() < msg_len`):** Do **not** fail the sender or truncate! Verify `!ep.is_mailbox_full()`, enqueue the intact message + staged `Option<InFlightCapTransfer>` onto `ep`'s mailbox, stamp `RecvMeta` (`len = msg_len as u32`, `leased_cap_slot = RECV_NO_LEASED_SLOT`, `LEASE_ATTACHED` cleared) into `waiter.dst_meta`, and wake the receiver with `WakeReason::RecvCapacityExceeded { required_len: msg_len as u32 }` -> `(RAX = 0, RDX = SyscallStatus::CapacityExceeded)` so the receiver retries with an enlarged buffer (`EXEC-MODEL-SPEC §3.3`).
  5. **Sum-Type `ProcessSlotState<Mem = (), Ctx = ()>` in `halos-ipc` (`Audit A-2.3`):**
     - Upgrade `ProcessTable` in `halos-ipc` to $O(1)$ `pid.slot_index()`-indexed `[ProcessSlotState<Mem, Ctx>; MAX_PROCESSES]` (`Empty { next_epoch }`, `ShellReserved`, `Constructed(LiveProcBody)`, `Runnable(LiveProcBody)`, `Running`, `QuiescentAwait`, `ParkedRecv`, `ParkedWaitSet`, `Suspended`, `Faulted`, `Exited`) with default `<Mem = (), Ctx = ()>` + `MemReclaimer<Mem>`, enabling Wave 2 to instantiate `KernelRuntime<ProcessMemory<X86PublishedRoot>, SavedProcessCtx>` and delete `ProcessMemoryTable`, `parked_recvs`, `stackless_poll_stacks`, `INIT_PROC_CTXS`, and `BulkTransferPool` with zero parallel tables.
- **Affected Specs & Code:** `HALOS-MEMORY-SPEC-v0_6_0.md §4.5, §7`, `EXEC-MODEL-SPEC-v0_6_0.md §1, §3.3–§3.4`, `crates/halos-mem`, `crates/halos-ipc`

---

## QA-014 — `EndpointWait (0x06)` `PeerClosed` Readiness, Typed `WaitTimeout`, & `WokenWaiters` Return Contract

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M2 / Wave 1`
- **Question / Dilemma:** Confirm `PeerClosed` readiness semantics vs. capability validation errors in `EndpointWait (0x06)`, clock-agnostic timeout representation in `halos-ipc`, and `WokenWaiters` return values for Wave 2 SMP wakeup routing.
- **Binding Carbon Ruling:**
  1. **Upfront Validation & `PeerClosed` Immediate Readiness:**
     - Reject `ep_slot_mask == 0` with `InvalidArgument`.
     - Reject blocking waits (`WaitTimeout::Finite { .. } | WaitTimeout::Infinite`) **upfront** (before checking readiness) if the caller is stackless (`InvalidStateTransition` -> `SyscallStatus::InvalidState`).
     - Validate **every** set bit $s \in \{0..63\}$ in `ep_slot_mask` upfront:
       - Empty slot / non-`KernelCap::Endpoint` / missing `EpRights::Recv` -> `InvalidCapability`.
       - `!domains.is_live(entry.grant_domain)` -> `StaleEpoch`.
       - Closed or recycled endpoint in `EndpointTable` (`!slot.open || slot.handle != ep_handle`) -> **counts as READY (`ready_mask |= 1u64 << s`)** (`PeerClosed` readiness per `EXEC-MODEL-SPEC §3.2`, so the caller wakes immediately and observes `NotFound` on `EndpointRecv` rather than hanging).
       - Live endpoint -> enforce cross-domain access check (`PermissionDenied` on violation); if `!slot.is_mailbox_empty()`, set `ready_mask |= 1u64 << s`.
  2. **Typed `WaitTimeout` (`Zero` Redundant `timeout_ns` + `Option<u64>` Pair):**
     - Define `pub enum WaitTimeout { NonBlockingProbe, Finite { deadline_tsc: u64 }, Infinite }` in `halos-ipc` (Ring 0 maps `0 => NonBlockingProbe`, `u64::MAX => Infinite`, and `0 < ns < u64::MAX => Finite { deadline_tsc: now_tsc.saturating_add(ns_to_tsc(ns).max(1)) }`).
     - If `ready_mask != 0`, return `WaitOutcome::Ready(ready_mask)` -> `(RAX = ready_mask, RDX = SyscallStatus::Ok)`.
     - If `ready_mask == 0`: `NonBlockingProbe` returns `WaitOutcome::WouldBlock` -> `(RAX = 0, RDX = SyscallStatus::WouldBlock)`; `Finite`/`Infinite` atomically transitions the stackful caller in the same critical section to `ProcessSlotState::ParkedWaitSet { body, wait_ep_mask: ep_slot_mask, deadline_tsc }` and returns `WaitOutcome::Parked`.
  3. **Bounded `WokenWaiters` Across All Wakeup & Expiry Sites:**
     - Return a zero-allocation `WokenWaiters` (`[Option<WokenProcess>; MAX_PROCESSES]`, carrying `(pid, epoch, priority, WakeReason)`) from `send_message`, `close_endpoint`, `teardown_domain_endpoints`, `revoke_domain_subtree`, `rebind_capabilities` (if a watched slot in `ParkedRecv`/`ParkedWaitSet` is mutated), and `tick_deadlines(now_tsc: u64)` (which wakes expired `ParkedWaitSet` processes with `WakeReason::EndpointWaitTimedOut` -> `(RAX = 0, RDX = SyscallStatus::WouldBlock)`), giving Wave 2 Ring 0 exact per-process return registers and target `(pid, priority)` tokens for `PerCpu.local_runq` enqueue + `IPI_WORK_WAKE_VECTOR (0x41)`.
  4. **`halos-rt::Reactor` Entry Point:** Ensure `Reactor` exposes `run` / `run_with` alongside `wait_for_ready` / `wait_for_ready_with` (`EXEC-MODEL-SPEC §3.2`) with zero `syscall_yield()` busy-spin loops.
- **Affected Specs & Code:** `EXEC-MODEL-SPEC-v0_6_0.md §3.2`, `SENTINEL-SPEC-v0_6_0.md` Table 5.2a/5.2c, `crates/halos-ipc`, `crates/halos-rt/src/reactor.rs`

---

## QA-015 — `PCID_IN_USE` Live-Bitmap + First-Entry `NOFLUSH` Protocol, Full `ProcessMemoryTable` Deletion, & `SavedProcessCtx` Layout

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M2 / Wave 2a`
- **Question / Dilemma:** (1) Prevent 12-bit PCID wraparound collisions against long-lived `sentinel-core` (`pcid=1`) and specify the exact `CR4.PCIDE` / `!INVPCID` TCG fallback matrix; (2) decide whether `ProcessMemoryTable` should be deleted from `crates/halos-mem` in Wave 2a alongside Ring-0 `src/`; (3) confirm `#[repr(C, align(16))] SavedProcessCtx` layout in `LiveProcBody`.
- **Binding Carbon Ruling:**
  1. **Live-Bitmap PCID Allocation (`PCID_IN_USE`), First-Entry `NOFLUSH=0` Rule, & `!INVPCID` Fallback Matrix:**
     - **Live-Root Collision Freedom:** Maintain `PCID_IN_USE: [AtomicU64; 64]` (`512` B in `.bss`; bit `0` permanently reserved `1` for kernel `master_pml4` `PCID = 0`, bits `1..=4095` dynamically claimed for live `X86PublishedRoot`s via rotating cursor + `pcid_gen: u64` counter, returning `MemError` via fallible `publish_root` if all 4,095 user PCIDs are simultaneously occupied). Release `root.pcid` in `PCID_IN_USE` (`Ordering::Release`) inside `destroy_published_root` **strictly AFTER** its synchronous `ever_loaded_cpus` shootdown barrier completes.
     - **Critical Fix to Scalar `PER_CPU_PCID_GEN != root.pcid_gen` Thrashing & Intel SDM §4.10.4.1:** Do **NOT** use a per-CPU scalar `PER_CPU_PCID_GEN[core] != root.pcid_gen` check! Under Intel SDM Vol. 3A §4.10.4.1, `MOV CR3` with `CR4.PCIDE = 1` and `bit 63 = 0` flushes **only** the target `CR3[11:0]` PCID (not all 4,095 PCIDs), AND `!=` would ping-pong flush `sentinel-core` (`gen=1`) vs. post-wrap workers (`gen=2`) on every context switch. Instead, use `root.ever_loaded_cpus` directly in `enter_published_root`:
       1. Set bit `core` in `root.active_cpus` (`SeqCst`) and `let prev_ever = root.ever_loaded_cpus.fetch_or(1 << core, Ordering::SeqCst);` **before** writing `CR3`.
       2. Let `first_entry_on_core = (prev_ever & (1 << core)) == 0;`.
       3. When `pcide_enabled()`: write `CR3 = pml4_phys | (pcid as u64) | if first_entry_on_core { 0 } else { 1u64 << 63 }`. (Flushes `pcid` locally on first observation by `core` as defense-in-depth, and uses zero-flush `NOFLUSH = 1` on **100%** of subsequent context switches regardless of global wrap count! When returning to `master_pml4` `PCID = 0` under `pcide_enabled()`, `master_pml4 | (1u64 << 63)` may also be used; when `!pcide_enabled()`, **never** set bit 63 (`#GP(0)`) — write `CR3 = pml4_phys` with `bits 11:0 == 0`.)
     - **`CR4.PCIDE` Enablement & `!INVPCID` Shootdown Fallback Matrix:**
       - Add `pub invpcid: bool` (`CPUID.(EAX=7,ECX=0):EBX[10]`) to `SecurityFeatures` intersected across BSP & all APs. Enable `CR4.PCIDE` iff `probed.pcide && (probed.invpcid || probed.pge)` (asserting `(Cr3::read_raw() & 0xFFF) == 0` before setting `CR4_PCIDE` on BSP & APs per SDM §4.4.2).
       - On targeted shootdown (`ever_loaded_cpus \ {local_cpu}` + local flush if `local_cpu` in `ever_loaded_cpus`):
         - `pcide && invpcid`: execute `INVPCID(SINGLE_CONTEXT, pcid)` (or `INVPCID(INDIVIDUAL_ADDR, pcid, va)` for single-page runtime unmaps).
         - `pcide && !invpcid` (`pge` guaranteed `true` by enablement gate): toggle `CR4.PGE` (`cr4 & !CR4_PGE` -> `cr4 | CR4_PGE`), flushing all TLB/PCID contexts on that core (`TCG -smp 2` safe!).
         - `!pcide`: reload `CR3` (or `invlpg` for single-page runtime unmap when active).
  2. **Delete `ProcessMemoryTable` Completely Across BOTH `src/` AND `crates/halos-mem` (Option B):**
     - Per `ENGINEERING-WORKFLOW.md §1.4` & Stage 2a Anti-Shortcut Rule #1 (zero dead/unreferenced library types) and `Audit A-2.3` (single-root `ProcessSlotState`), **delete `ProcessMemoryTable` from `crates/halos-mem` right now in Wave 2a** and migrate `crates/halos-mem` tests onto `stage_address_space` / `StagedAddressSpace` -> `ProcessMemory<SoftwarePublishedRoot>` + `reclaim_published_memory` (multi-process epoch monotonicity is already owned and tested in `halos-ipc::ProcessTable`).
  3. **Approved `SavedProcessCtx` Layout (`#[repr(C, align(16))]`):**
     - `#[repr(C, align(16))] pub struct SavedProcessCtx { pub regs: SavedRegs, pub fpu: FxSaveArea }` (`size_of::<SavedRegs>() == 160`, `offset_of!(SavedProcessCtx, fpu) == 160` with 0 implicit padding, `size_of::<SavedProcessCtx>() == 672`) is **approved**. Initialize it directly inside `construct_process_with_rehydration` (`SavedRegs::new_user(...)` + `FxSaveArea::new_clean()`) and store inline in `LiveProcBody.ctx`, deleting `INIT_PROC_CTXS` completely in Wave 2a while giving Wave 2b a 1:1 `TrapFrame` / `FXSAVE64` handoff.
- **Affected Specs & Code:** `HALOS-MEMORY-SPEC-v0_6_0.md §4.3`, `EXEC-MODEL-SPEC-v0_6_0.md §1`, `crates/halos-mem`, `src/arch/security.rs`, `src/arch/paging.rs`, `src/arch/tlb.rs`, `src/arch/context.rs`, `src/kernel/pcb.rs`

---

## QA-016 — Zero-Move Factored `ProcessSlotState::Live { body, phase: LivePhase }` Refactor for Bounded Ring-0 Stack Safety

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M2 / Wave 2a`
- **Question / Dilemma:** Bare-metal `cargo +nightly kernel-test` (`x86_m1_lapic_timer_preemption_and_bitmap_sched`) hit a guarded-stack `#DF` inside `KernelRuntime<ProcessMemory<X86PublishedRoot>, SavedProcessCtx>::yield_running` because the 7 separate `LiveProcBody`-carrying variants of `ProcessSlotState` force Rust to move the ~10 KiB `LiveProcBody` through the kernel stack on every hot-path scheduler/IPC state transition (~30 KiB stack frame in `opt-level = 0` and a 10 KiB `memcpy` per syscall/preemption in `--release`). Should we factor `ProcessSlotState` into `ProcessSlotState::Live { body: LiveProcBody<Mem, Ctx>, phase: LivePhase }`?
- **Binding Carbon Ruling:**
  1. **`ProcessSlotState::Live { body, phase: LivePhase }` Approved & Normative:**
     - Refactor `ProcessSlotState<Mem, Ctx>` in `crates/halos-ipc/src/scheduler.rs` so all 7 constructed/live execution states share a single `Live` variant paired with an inner `LivePhase` sum type:
       ```rust
       pub enum LivePhase {
           Constructed,
           Runnable,
           Running { core: u32, mode: RunningMode },
           QuiescentAwait { wait_ep_mask: u64 },
           ParkedRecv { recv: ParkedRecvDesc },
           ParkedWaitSet { wait_ep_mask: u64, deadline_tsc: Option<u64> },
           Suspended { was_quiescent: bool },
       }

       pub enum ProcessSlotState<Mem = (), Ctx = ()> {
           Empty { next_epoch: Epoch },
           ShellReserved { ... },
           Live {
               body: LiveProcBody<Mem, Ctx>,
               phase: LivePhase,
           },
           Faulted { ... },
           Exited { ... },
       }
       ```
     - **Isomorphic Invariants + Zero-Move Hot Path:** `ProcessSlotState::Live { body, phase }` is mathematically isomorphic ($B \times (P_1 + \dots + P_7) \cong B \times P_1 + \dots + B \times P_7$) to the 7-variant expansion: `Empty`, `ShellReserved`, `Faulted`, and `Exited` still structurally cannot hold `LiveProcBody`, phase-specific payloads (`core`/`mode`, `wait_ep_mask`, `recv`, `deadline_tsc`, `was_quiescent`) still exist exclusively in their corresponding `LivePhase` arm, `#![forbid(unsafe_code)]` is preserved 100%, and **every** hot-path transition (`Constructed -> Runnable <-> Running <-> QuiescentAwait / ParkedRecv / ParkedWaitSet / Suspended`) becomes an in-place `*phase = ...` write with **0 bytes of `LiveProcBody` moved or copied**.
  2. **Cold-Path Construction / Teardown Stack Hygiene:**
     - On cold transitions (`ShellReserved -> Live` and `Live -> Faulted / Exited / Empty`), initialize/reclaim `ProcessSlot` via focused `#[inline(never)]` helpers where appropriate so unoptimized (`opt-level = 0`) builds never fuse staging, commit, and reclamation temporaries onto a single 16 KiB / 32 KiB guarded Ring-0 stack frame.
- **Affected Specs & Code:** `EXEC-MODEL-SPEC-v0_6_0.md §1`, `crates/halos-ipc/src/scheduler.rs`, `src/kernel/pcb.rs`

---

## QA-017 — Strict `KERNEL_STATE -> PerCpu.local_runq` Lock Order, `pending_teardown` Cross-Core Eviction, Deferred Shootdown Quota Credit, & `IA32_GS_BASE` / Unified `IRETQ`

- **Date:** 2026-12-06
- **Milestone / Wave:** `v0.6-M2 / Wave 2b`
- **Question / Dilemma:** (1) Coordinate `PerCpu[c].local_runq` vs. `KernelRuntime.run_queue` and prevent ABA/re-enqueue races during cross-core work-stealing; (2) handle cross-core `DestroyProcess` / `RevokeDomain` when the target is actively `Running` on a remote CPU, plus `DomainTable::credit_frames` ordering and bounded stack usage on deferred shootdown; (3) confirm Ring-0 `IA32_GS_BASE = &PerCpu[c]` (`IA32_KERNEL_GS_BASE = 0`), CPL-aware `SWAPGS`, and unified `IRETQ` exit; and (4) confirm migrating `src/kernel_tests.rs` directly onto the real `KERNEL_STATE` + `PerCpu` + `TrapFrame` scheduler.
- **Binding Carbon Ruling:**
  1. **Single-Source-of-Truth `PerCpu[c].local_runq` Under Strict `KERNEL_STATE -> local_runq` Leaf Lock Ordering:**
     - **Critical Race Elimination — Do NOT Pop `local_runq` Before Locking `KERNEL_STATE`:** Popping `slot` outside `KERNEL_STATE` opens a `SuspendProcess -> ActivateProcess` race where another core re-enqueues `slot` onto `PerCpu[k].local_runq` before the first core acquires `KERNEL_STATE` (allowing double-residency across `Running` and `local_runq`). Instead, enforce the strict two-level lock hierarchy **`KERNEL_STATE` (outer) → `PerCpu[c].local_runq` (leaf)** (holding at most one `local_runq` at a time, and NEVER locking `KERNEL_STATE` while holding `local_runq`):
       - **Dispatch (`schedule_next` on CPU `c`):** Under `KERNEL_STATE`, lock leaf `PerCpu[c].local_runq` -> `pop_next()` -> unlock; if `None`, scan online peers `v != c` calling `PerCpu[v].local_runq.try_lock()` -> `pop_next()` -> unlock; immediately invoke `dispatch_slot_on_core(slot, epoch, c, deadline_tsc)` while still holding `KERNEL_STATE` (`0` ABA window, `1:1` bijection at every instant!).
       - **Enqueue / Remove / Reprioritize:** Store `(slot, epoch: Epoch, priority)` in `RunNode` / `RunEntry` of `BitmapRunQueue` AND record `enqueued_core: u8` on `LivePhase::Runnable` (or `LiveProcBody`). In `KernelRuntime::new_per_cpu()` (`external_runq = true`, keeping `self.run_queue` permanently empty while preserving default `KernelRuntime::new()` for standalone `halos-ipc` host tests), enqueue/wakeup operations push `(slot, epoch, priority)` onto the chosen leaf `PerCpu[target_core].local_runq` (setting `wake_cpu_mask |= 1 << target_core` so `0x41` IPI fires after releasing `KERNEL_STATE`), `SuspendProcess`/`DestroyProcess`/`set_priority` remove/update `PerCpu[enqueued_core].local_runq` in $O(1)$, and `verify_invariants_with_runq` audits the exact bijection across $\bigsqcup_{c} \text{PerCpu}[c].\text{local\_runq}$.
  2. **Livelock-Free Cross-Core `pending_teardown` Eviction & Post-Shootdown `DomainTable::credit_frames`:**
     - **Remote `Running { core: B }` Eviction (`DestroyProcess` / `ManageDomain(Revoke)`):** Add `pending_teardown: bool` on `LiveProcBody`. If target `(pid, epoch)` is `Running { core: B, .. }` (`B != local_cpu`), set `body.pending_teardown = true`, set `PerCpu[B].resched_pending = true`, send `IPI_WORK_WAKE_VECTOR (0x41)` to CPU `B` (whose CPL=3 `0x41` trap handler MUST enter the preemption path when `resched_pending` is set, switching `CR3` to `master_pml4`, clearing `active_cpus`, and transitioning `body.pending_teardown == true` into `LivePhase::Suspended` — **never** `Runnable`, preventing re-dispatch livelock!), drop `KERNEL_STATE`, spin polling `tlb::service_pending_if_needed()` until CPU `B` clears `active_cpus`, and re-acquire `KERNEL_STATE` (re-validating `(pid, epoch)`).
     - **Mandated `DomainTable::credit_frames` Ordering (Credit Strictly AFTER Physical Frame Free):** Extract `ProcessMemory<X86PublishedRoot>` (`domain`, `charged_frames`) out of `ProcessSlot` under `KERNEL_STATE`, drop `KERNEL_STATE` (ensuring `IrqSpinLock::lock()` spin loops call `tlb::service_pending_if_needed()`), run `reclaim_published_root_and_frames` (`destroy_published_root` shootdown barrier + `free_frame_chain`), and **then** briefly re-acquire `KERNEL_STATE` to call `domains.credit_frames(domain, charged)`. Crediting strictly *after* freeing physical frames prevents a domain from momentarily exceeding `DomainPolicy.max_memory_frames` while guaranteeing quota + physical frames are both available before the syscall returns.
     - **Bounded Stack for `revoke_domain_subtree`:** Mark the domain subtree `active = false` + bump domain epochs and close domain endpoints upfront under `KERNEL_STATE` (immediately blocking any further cap use), then tear down constituent processes **one `ProcessMemory<X86PublishedRoot>` per drop/re-acquire loop iteration** (`< 2 KiB` stack, zero `[Option<ProcessMemory>; 64]` stack array).
  3. **Approved `IA32_GS_BASE = &PerCpu[c]` Polarity & Sanitized Unified `IRETQ` Exit:**
     - `gdt::init()` / `gdt::init_ap()` sets `IA32_GS_BASE = &PER_CPU[c]` (`gs:0x00 = self_ptr`) and `IA32_KERNEL_GS_BASE = 0` so Ring-0 code always has `GS.base == &PER_CPU[c]`.
     - `SYSCALL` (`SFMask` clears `IF|DF|TF|AC`) unconditionally executes `swapgs`; all IDT stubs (including `#DF` IST1, timer `0x20`, shootdown `0x40`, wake `0x41`) check `(saved_cs & 3) == 3` before `swapgs` on entry AND CPL=0-returning exit; `return_to_ring3` runs with `IF = 0`, calls `SavedRegs::sanitize_for_ring3()` (enforcing canonical `(rip >> 47) == 0 && (rsp >> 47) == 0`, `USER_CS_RAW`, `USER_SS_RAW`, clean `RFLAGS` so Ring-0 `#GP` on `iretq` is impossible, plus zeroing scratch caller-saved GPRs on synchronous syscall return), executes `swapgs` (+ `VERW` if `MD_CLEAR`), and executes **`iretq`** for all Ring-3 returns (completely eliminating `SYSRETQ` CVE-2012-0217).
  4. **Production-Path `src/kernel_tests.rs` Cutover Approved:**
     - Delete `LiveKernelSession`, `SyscallSessionOps`, `ACTIVE_LIVE_SESSION`, `ARMED_CTX`, `ActivePreemptSession`, `ActiveLiveSlice`, and all 7 global `SYSCALL_*_SCRATCH` spinlocks completely, driving `src/kernel_tests.rs` Ring-3 tests directly through `'static` `KERNEL_STATE` + `PerCpu` + unified `TrapFrame` (with a `#[cfg(test)]` state-reset helper verifying `leaked_frames == 0` between tests) and enforcing their absence in `scripts/audit_tcb.sh`.
- **Affected Specs & Code:** `HALOS-DESIGN-OVERVIEW-v0_6_0.md §3.1–§3.3`, `HALOS-MEMORY-SPEC-v0_6_0.md §7`, `crates/halos-ipc/src/scheduler.rs`, `src/arch/*`, `src/kernel/*`, `src/kernel_tests.rs`, `scripts/audit_tcb.sh`
