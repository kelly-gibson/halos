# HALOS v0.6.0 Standard Engineering Workflow

**Version:** 0.6.0 (Normative)  
**Status:** Mandatory for all feature, architecture, kernel, runtime, service, and formal-model work on `dev/v0.6.0-staging` and `main`.  
**Supersedes:** `docs/v0.5.0/ENGINEERING-WORKFLOW.md`  
**Companion Documents:**
- `docs/v0.6.0/HALOS-v0_6_0-REARCHITECTURE-PLAN.md` (Master Milestone Plan `v0.6-M1..M7` & 100% Audit Traceability Matrix)
- `docs/v0.6.0/ARCH-QA-LOG.md` (Permanent Principal Architect Ruling Log)
- `docs/v0.6.0/CODING-STANDARDS-P10.md` (`HALOS-P10` NASA/JPL *Power of Ten* Rust & Microkernel Coding Standards)
- All Normative v0.6.0 Specifications in `docs/v0.6.0/`

---

## 1. Guiding Ethos

Every line of code and formal specification in HALOS v0.6.0 is judged against four non-negotiable engineering laws:

1. **Mechanism vs. Policy Purity:** *"Policy is never trusted. Mechanism is never clever. What the system is allowed to say is exactly, and only, what the ABI permits."* (`SENTINEL-SPEC-v0_6_0.md`)
2. **Make Illegal States Unrepresentable:** Structural type safety (`NonZeroEpoch`, `GenHandle<Tag>`, MAC-free linear `KernelCap` RAII grants, `StagingRoot` → `PublishedRoot` typestates, single-root `ProcessSlotState`, `ValidatedUserSlice<'space>`) ALWAYS replaces procedural defensive checks, sentinel values, runtime blacklists, and manual multi-table synchronization.
3. **Literal Zero-External-Crate TCB & End-to-End Live Wiring:** Zero external crates anywhere in Ring 0 (`halos`, `halos-kmem`, `halos-mem`, `halos-cap`, `halos-ipc`, `halos-abi`, `halos-hash`, `halos-sign`, `halos-trace`) without allowlists or exceptions, `#![forbid(unsafe_code)]` outside minimal audited arch/allocator seams, and **zero dead library code** — a component does not count as implemented until it powers the live multi-core OS.
4. **Radical Simplicity & Deletion Discipline:** Superseded v0.5.0 scaffolding, compatibility shims, test-script harnesses, and dead types are **deleted in the exact wave that replaces them**, never left behind as dormant technical debt.

---

## 2. Multi-Agent Topology & Standing Carbon Principal Architect Q&A Desk

```mermaid
flowchart TD
    Coord["Coordinator Thread\n(Milestone Orchestrator & Gatekeeper)"]
    Desk["Standing Carbon Principal Architect Q&A Desk\n(gemini-4-carbon, high — 1 per Milestone)\narchitectThreadId"]
    Exec["Neon Executor Wave Agents\n(gemini-4-neon, high)"]
    WaveRev["Stage 2a Wave Reviewer\n(Independent Fresh Agent)"]
    ColdCarbon["Stage 2b Cold-Context Milestone Auditor\n(BRAND-NEW gemini-4-carbon, high\nNEVER reuses architectThreadId!)"]
    QALog["docs/v0.6.0/ARCH-QA-LOG.md\n(Permanent Precedent Log)"]

    Coord -->|"Spawns at Milestone Start\n(Specs + Traceability Matrix)"| Desk
    Coord -->|"Passes architectThreadId\nin Wave Brief"| Exec
    Exec <-->|"Live Mid-Wave Consultation\nt3_thread_send / wait / read\n(or Coordinator-brokered)"| Desk
    Desk -->|"Appends Binding Rulings"| QALog
    Exec -->|"Completed Wave Diff"| WaveRev
    WaveRev -->|"Anti-Shortcut Gate\n[MUST-FIX] / [SIMPLIFY]"| Exec
    Coord -->|"Spawns Fresh Cold Agent\nat Milestone Exit"| ColdCarbon
    QALog -.->|"Read-Only Context"| ColdCarbon
    ColdCarbon -->|"100% Audit A/B/C\nLive-Wiring Verification"| Coord
```

### 2.1 Standing Carbon Principal Architect Q&A Desk (Live Neon ↔ Carbon Consultation)

In v0.5.0, executor agents encountering spec ambiguities or subtle hardware/borrow-checker friction sometimes invented ad-hoc local workarounds (`R9` bit-packing, `FrameHeader.size` ping-ponging, `USER_IO_MMIO_BASE` blacklists, or `PolicyEvent` type-punning) rather than escalating an architectural question. HALOS v0.6.0 eliminates isolated guesswork through a **Standing Carbon Principal Architect Q&A Desk**:

1. **Milestone Desk Initialization:**
   - At the start of each milestone (`v0.6-M1` through `v0.6-M7`), the Coordinator spawns **one standing Principal Architect thread** running **`gemini-4-carbon` (`thought_level: "high"`)** primed with:
     - The relevant normative specs in `docs/v0.6.0/`,
     - The milestone's scope and rows from `docs/v0.6.0/HALOS-v0_6_0-REARCHITECTURE-PLAN.md`, and
     - Existing precedents in `docs/v0.6.0/ARCH-QA-LOG.md`.
   - The Coordinator records its `architectThreadId` and passes `architectThreadId` explicitly inside the task prompt of **every** Neon Executor (`gemini-4-neon`, `thought_level: "high"`) wave in that milestone.

2. **Active Mid-Wave Consultation Protocol:**
   - Neon Executors are **actively encouraged — and required whenever any trigger below fires —** to consult the Carbon Q&A Desk mid-wave *before* writing workaround code:
     - **Direct T3 MCP Path (Preferred):** Call `t3_thread_send(threadId = architectThreadId, message = "...")`, wait via `t3_thread_wait(threadId = architectThreadId)`, and read the ruling via `t3_thread_read(threadId = architectThreadId)`.
     - **Coordinator-Brokered Fallback:** If a child execution environment lacks direct `t3_thread_*` MCP tool access, the Executor pauses before committing to a workaround and returns a structured `[ARCH-QA-REQUEST]` block to the Coordinator; the Coordinator immediately forwards the question to `architectThreadId`, logs the ruling, and resumes/re-dispatches the wave with the binding answer.

3. **Mandatory Escalation Triggers — The "No-Patch" Rule (When Executors MUST Ask Carbon):**
   - Executors are **strictly forbidden** from inventing ad-hoc workarounds, sentinel values, runtime blacklists, type-punning adapters, bypassed stubs, or silent spec deviations when encountering friction. If ANY trigger below fires, the Executor MUST pause and consult `architectThreadId` before proceeding:
     - Any ambiguity or unstated edge case across the 10 normative v0.6.0 specifications;
     - Any cross-crate ownership, lock-ordering, or `UnsafeCell` / atomic memory-ordering subtlety (`ADR-0001-frame-and-arena-ordering.md`);
     - Any temptation to introduce a sentinel integer (`0`, `-1`, `u32::MAX`), runtime blacklist, `transmute`, `#[allow(clippy::mut_from_ref)]`, post-hoc repair loop, or temporary compatibility shim instead of encoding the invariant in Rust types;
     - Any proposed deviation, no matter how small, from frozen wire layouts, `OpSelector` / `CapInvoke` hex constants, or state-machine transitions.

4. **Mandatory Precedent Recording (`docs/v0.6.0/ARCH-QA-LOG.md`):**
   - Every Q&A ruling is immediately appended to `docs/v0.6.0/ARCH-QA-LOG.md` with a sequential `QA-ID` (`QA-001`, `QA-002`, ...), Milestone/Wave, Question, Carbon Ruling, and Affected Specs/Code Paths. If a ruling clarifies a normative spec detail, the corresponding spec in `docs/v0.6.0/` is updated in lockstep so spec and code never drift.

---

## 3. Four-Stage Delivery Loop & Anti-Shortcut Gates

Every wave and milestone passes through four strict stages:

### Stage 1 — Neon Executor Implementation (`gemini-4-neon`, `high`)
- Implements the scoped wave strictly against the normative `docs/v0.6.0/` specs and `ARCH-QA-LOG.md` rulings (consulting `architectThreadId` whenever needed).
- Deletes replaced v0.5.0 code/tests cleanly in the same diff rather than leaving parallel legacy paths.
- Writes unit, property, adversarial negative-security, and live Ring-0/Ring-3 integration tests, verifying green compilation and test execution across host and `x86_64-unknown-none` targets before handing back.

### Stage 2a — Mandatory Anti-Shortcut & Structural-Integrity Wave Review Gate
Every wave is audited by a **fresh, zero-author-bias reviewer subagent** (`gemini-4-neon` `high` for standard waves; `gemini-4-carbon` `high` for core kernel, MMU/IOMMU, capability, and cryptographic waves).

In addition to soundness, memory ordering, stack bounds, and radical simplicity, every wave reviewer MUST execute the **Anti-Shortcut Checklist** and **reject (`[MUST-FIX]`)** any diff exhibiting ANY of the following failure modes:

1. **Dead, Unused, Mocked, or Bypassed Components:**
   - Types, state machines, or validators implemented in `crates/*` that are unreferenced, mocked, or bypassed in live Ring-0 `src/` or Ring-3 `services/*` / `apps/*` (e.g., `CoreController` unused in `sentinel-core`, `dmar_phys` parsed and unread, `VfsService` / `MountGrantTable` bypassed in `vfs-svc`, `halos-rune-host` bypassed, `AggEntryV2` unused in `trace-svc`, APs `1..N` parked in `hlt` instead of scheduling Ring-3 tasks, or passive test-RPC puppets masquerading as autonomous daemons).
2. **Runtime Mitigations Patching Over Flawed Types:**
   - Sentinel `0` / `-1` guards on raw integers instead of `NonZero` / `GenHandle<Tag>` / typed `Result`s;
   - Hardcoded virtual-address blacklists (`USER_IO_MMIO_BASE`), manual multi-table scrub/diff loops across teardown/rebind sites, side-channel masking (`overwritten_missed = 0`), `transmute`d lifetime erasure (`LiveKernelSession`), or IRQ-masked busy-wait spin loops compensating for missing RAII handles or hardware barriers.
3. **Test-Harness Contamination Inside Production TCB or Services:**
   - Hardcoded PIDs (`1..12`), positional `CapSlot` assertions (`io_slot.0 == 3`), magic completion trace IDs, `MAX_DISPATCH_SLICES`, port `0xf4` kernel self-termination, boot-module filename sniffing (`"trace-svc.elf"`, `"virtio-blk.elf"`), hardcoded M4 disk fixtures / `TORN_TAIL_GARBAGE`, or milestone test scripts inside Ring-0 `src/` or production `services/*` (all qualification orchestration belongs exclusively in unprivileged `apps/qual-runner`).
4. **Silent Data Loss, Type-Punning, Release-Elided Checks, & Backdoors:**
   - Silently dropped fields or type-punning across schemas (e.g., `ProbeEvent` punned into `PolicyEvent`);
   - `debug_assert!`-only bounds, state, or security checks that compile out under `--release` (`FrameAllocator::free_frame`, `ArenaRecycler::dealloc_raw`);
   - Fallback/default signing keys (`DEFAULT_QUAL_BOOT_PUBKEY_HEX`) or unguarded crash-injection backdoors (`FLAG_TRIGGER_CRASH`, `LOGIC_FAULT_TRIGGER_TAG`, `ECHO_FAULT_TAG`, `TriggerBlkFault`, `FaultTrigger`) present when `#[cfg(feature = "fault-injection")]` is disabled.

Review output is a prioritized checklist (`[MUST-FIX]`, `[SIMPLIFY]`, `[NIT]`) with exact `[file.rs:line](/abs/path/file.rs:line)` citations.

### Stage 2b — Mandatory Cold-Context Milestone Carbon Audit (Holistic 4-Part Gate)
At the conclusion of every milestone (`v0.6-M1` through `v0.6-M7`), before the milestone can close:

> [!IMPORTANT]
> **Cold-Context Independence Rule (`NEVER-REUSE-QA-DESK`):** Stage 2b Milestone Audits MUST ALWAYS launch a **brand-new, cold-context `gemini-4-carbon` (`thought_level: "high"`)** agent with zero shared conversation history. **Reusing the milestone's standing Q&A Desk thread (`architectThreadId`) as the Milestone Auditor is strictly forbidden.**

The Cold-Context Carbon Milestone Auditor MUST explicitly audit and issue a PASS / `CHANGES_REQUESTED` verdict across **all four mandatory dimensions** (a failure in any single dimension blocks merge):
1. **100% Row-by-Row Audit Traceability Gate:** Walk **every in-scope row** of Principal Architect Carbon Audits **A, B, and C** in the **Exhaustive Traceability Matrix** of `docs/v0.6.0/HALOS-v0_6_0-REARCHITECTURE-PLAN.md` and emit an explicit `VERIFIED-LIVE` or `[MUST-FIX]` verdict per Audit ID — proving with file/line and live boot/test evidence that the defect is **structurally eliminated in live running Ring-0 / Ring-3 code**, not merely covered by an isolated library unit test.
2. **End-to-End Live Call-Graph Reachability Check:** Verify every newly introduced architectural component (`DomainTable`, `PerCpu` AP dispatch, `StagingRoot`/`PublishedRoot`, `CorePollStack`, `CoreController`, `IommuDomain`, `VfsService`, `MountGrantTable`, `TraceSession`, `TraceProbeEngine`) is wired into live `src/` or `services/*` entry points — zero dead or bypassed libraries.
3. **Illegal-State Unrepresentability Check:** Hunt specifically for any newly introduced sentinel guards, parallel tables requiring manual sync, magic slot/PID constants, or defensive runtime mitigations patching over a leaky representation.
4. **Externally Falsifiable Hardware-Reality Check (No Self-Grading Homework):** Verify the milestone's acceptance proofs genuinely exercise the claimed hardware/security property from *outside* the tested mechanism (e.g., `per_cpu_dispatch_count[1..4] > 0` across real APs, real VT-d rogue-DMA hardware fault in QEMU `q35,iommu=on`, load-time `Absolute64` `.text` rejection, external host `SIGKILL` mid-VFS-write recovery) rather than self-reported pass banners inside `sentinel-core`.

### 3.1 Mechanical Anti-Stand-In & Unified-Image CI Enforcement (`scripts/audit_tcb.sh`)
Human and LLM reviews are backed by **hard, mechanical CI failures** in `scripts/audit_tcb.sh` (tightened progressively as each milestone `v0.6-M1..M7` lands, and never relaxed):
- **Live-Reachability Assertions:** Fail CI if shipped architectural abstractions (`DomainTable` from `M1`, `PerCpu` AP scheduler from `M2`, `CorePollStack` & `halos-rune-host` engines from `M3`, `CoreController` from `M4`, `IommuDomain` from `M5`, `VfsService`/`MountGrantTable`/`TraceSession` from `M6`) are absent from non-test Ring-0 `src/` or live Ring-3 `services/*` call graphs.
- **Zero Forbidden Stand-In Patterns:** Fail CI if non-test `src/` or production `services/*` contain:
  - Boot-module filename sniffing (`M4+`), hardcoded test fixtures (`TORN_TAIL_GARBAGE`, `M6+`), or un-gated fault-injection triggers outside `#[cfg(feature = "fault-injection")]` (`M4+`);
  - `#[allow(clippy::mut_from_ref)]` (`M1+`), `transmute` session singletons (`M2+`), or `debug_assert!`-only security/bounds guards on frame/slab allocators (`M1+`).
- **One Unified Multi-Service OS Bundle (`M4+`):** Once `SystemBootManifest` lands in `v0.6-M4`, retire siloed per-milestone `scripts/build_m*_bundle.sh` scripts. Every subsequent milestone boots **one unified production/qualification multi-service image** running all shipped services concurrently (`apps/qual-runner` strictly isolated for qualification assertions).
- **Zero Silent Skips (`M7`):** Formal verification (`TLC`, `Alloy 6`), `loom`, `cargo-fuzz`, VT-d IOMMU, and external `SIGKILL` power-cut gates MUST fail closed if required tools are missing — never silently skipped via optional environment checks.

### Stage 3 — Executor Refactor & Simplification Pass
- A Neon Executor resolves **100%** of `[MUST-FIX]` and `[SIMPLIFY]` items from Stage 2a / Stage 2b, trims unnecessary LOC/boilerplate, updates `ARCH-QA-LOG.md` if new rulings occurred, and re-runs all verification gates cleanly.
- If Stage 2b raised architectural `[MUST-FIX]` items, a fresh verification pass confirms complete closure before Stage 4.

### Stage 4 — Coordinator Independent Verification & GPG-Signed Commit
The Coordinator NEVER trusts subagent test claims blindly. Before committing each wave/milestone on `dev/v0.6.0-staging`, the Coordinator independently runs and verifies:

1. **TCB & Release Hygiene Gate:**
   - `./scripts/audit_tcb.sh --release` (literal `0` external crates across workspace; Ring 0 imports zero `halos-rt` / `halos-berth` / `halos-rune-vm`; mandatory `halos-rune-host` choke point; zero `fault-injection` or `insecure-ci-test-signing-key` symbols in release artifacts).
2. **Formatting, Strict Clippy, & Bare-Metal Build Gate:**
   - `cargo fmt --all --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo clippy --target x86_64-unknown-none -p halos -- -D warnings`
3. **Host Unit, Miri Strict-Provenance, & Loom Concurrency Gate:**
   - `cargo test --workspace`
   - `MIRIFLAGS="-Zmiri-strict-provenance" cargo +nightly-2026-12-05 miri test` across `halos-kmem`, `halos-rt`, `halos-cap`, `halos-mem`, `halos-ipc`, `halos-trace`, `halos-rune-vm`, `halos-vfs-svc`
   - `RUSTFLAGS="--cfg loom" cargo test -p halos-kmem --release` (atomic handoff & publication proofs)
4. **Live Multi-Core KVM & TCG System Qualification Gates:**
   - **4-Core SMP KVM (`HALOS_QEMU_SMP=4`):** Proves true concurrent Ring-3 execution across BSP + APs `1..3` (and `-machine q35,iommu=on -device intel-iommu,intremap=on` from `v0.6-M5` onward).
   - **2-Core TCG (`HALOS_QEMU_SMP=2`):** Proves deterministic software-emulated SMP & `INVPCID`/CR3 fallback behavior without KVM timing assumptions.
5. **Formal Model, Crash-Power-Cut, Reproducibility, & MicroVM Gates (Progressive per Milestone):**
   - **Formal Models (`TLC` + `Alloy 6`):** Unconditional execution of `specs/tla/*.tla` and `specs/alloy/*.als` as each subsystem lands (`M1..M7`).
   - **External `SIGKILL` VFS Power-Cut Gate (`M6..M7`):** `100+` randomized host `kill -9` crashes mid-extent/WAL/checkpoint against `disk.img`.
   - **Dual-Root Bit-for-Bit Reproducibility & MicroVM Smoke (`M4..M7`):** `verify_reproducible_build.sh` hashing both `halos` kernel ELF and full `halos-system-bundle.signed.img`, plus real Firecracker (`--enable-pci` + `IoQueue`) and Cloud Hypervisor (`--iommu on` + `DeviceIo`) boot verification.
6. **GPG-Signed Git Commit (`git commit -S`):**
   - Commits on `dev/v0.6.0-staging` MUST be **GPG-signed (`git commit -S`)** with structured commit messages citing the milestone/wave, closed Audit Traceability IDs (`Audit: A-x.y, B-x.y, C-x.y`), and any `ARCH-QA-LOG.md` rulings (`QA: QA-xxx`).

---

## 4. Mandatory Cross-Milestone Holistic Fidelity Checkpoints

To prevent subtle compromises from compounding across milestones (as happened across v0.5.0 M2–M7), the Coordinator MUST execute a **Holistic Fidelity Checkpoint** (zooming out across the entire repository, not just a single milestone diff) at two mandatory inflection points:

1. **Checkpoint 1 — Post `v0.6-M2` (Core Kernel, Pure Slot Caps & True 4-Core SMP Freeze):**
   - Before launching `v0.6-M3` (`CorePollStack` & `HRNEUNIT` v2) or `v0.6-M5` (IOMMU), verify across the whole kernel that: zero `Capability(u128)` / 24-bit MAC paths survive, `ProcessSlotState` is the single root of truth, all 4 vCPUs actively execute Ring-3 tasks concurrently, `StagingRoot` fires 0 IPIs, and `ValidatedUserSlice` copies exclusively through `PHYS_MAP_BASE`.
2. **Checkpoint 2 — Post `v0.6-M4` (Unified Reactive `SystemBootManifest` & `CoreController` Cutover):**
   - Before launching `v0.6-M5`/`M6` (IOMMU, CoW VFS, Capability-Owned HTrace), verify across the whole OS that: `sentinel-core` is purely `CoreController`-driven with zero filename sniffing or milestone scripts, `TopologyStateRegion` survives live `CoreRecovery` with 0 lost worker faults, `require-signed-boot` fails compilation without a non-test key, and all services boot concurrently in one unified image with qualification isolated in `apps/qual-runner`.
