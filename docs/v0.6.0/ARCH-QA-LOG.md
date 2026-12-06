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
