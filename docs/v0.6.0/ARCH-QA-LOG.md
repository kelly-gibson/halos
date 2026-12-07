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
