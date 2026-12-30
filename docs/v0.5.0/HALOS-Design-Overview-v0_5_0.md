# HALOS Design Overview

## The Region-Oriented Memory Lifecycle and the Stackless-Primary Execution Model

**Version:** 0.5.0
**Status:** Research-Grade Draft (conceptual overview; the specifications are normative)
**Supersedes:** HALOS Memory Lifecycle System — Design Overview (Pre-ABI Specification, unversioned)
**Depends on:** SENTINEL-SPEC v0.5.0 (architecture, ABI, the three-arm `ProgramAbi`), HALOS-MEMORY-SPEC v0.5.0 (the memory structures), EXEC-MODEL-SPEC v0.5.0 (the execution model — the normative authority on suspension, resume, recovery, and the Rune substrate).
**Audience:** Readers seeking the conceptual model behind the HALOS memory lifecycle and execution design before reading the normative specifications.

⸻

## 0. Status and Relationship to the Specifications

This is a conceptual overview, not a normative document. Where it and the specifications differ, the specifications govern. Earlier in this corpus, an interim header declared that the revised specifications superseded this overview wherever the two contradicted — a contradiction that arose when the memory specification temporarily made the stackful System V model primary while this overview described a stackless-first design. The v0.5.0 alignment **re-inverts the priority to stackless-primary** (HALOS-MEMORY §0), which removes the contradiction at its source, so the interim header is retired and ordinary version precedence governs again.

This version updates the overview in two ways. It realigns the execution section (§6) to the v0.5.0 model — stackless-primary, now with two producers, alongside a retained stackful model — and it introduces the **Rune substrate** in which Sentinel-Logic and an optional user-space arm are composed. The execution *mechanics* it gestures at are owned by EXEC-MODEL-SPEC v0.5.0; this overview gives the intuition and points there for the detail.

⸻

## 1. Summary

The HALOS memory lifecycle system is a region-oriented, capability-scoped memory model designed to provide deterministic process execution, failure isolation, and low-cost validation of memory-safety invariants. Unlike traditional heap-centric systems, HALOS treats memory not as a shared allocation pool but as a structured, lifecycle-bound resource graph whose ownership, validity, and accessibility are governed by explicit capabilities and epoch semantics.

Memory is provisioned through page-backed regions, organised into process-local arenas, and consumed via structured allocations such as the per-process execution frame. The system prioritises deterministic teardown, restartability, and verifiable ownership over fine-grained reclamation or maximal memory utilisation.

The core principle is that memory is not freed — it expires with its owning lifecycle domain.

A process is, by default, a stackless state machine whose surviving state is a single position-independent frame in its arena. Supervision policy, and an optional user-space program arm, are composed in the Rune language over a vendored virtual machine that lives inside a hardware-isolated, replaceable process — never inside the kernel's trusted base. Both of these are properties of the v0.5.0 alignment and are developed in §6.

⸻

## 2. Lifecycle System Guarantees

The HALOS memory lifecycle system provides the following guarantees.

**Deterministic allocation domains.** All memory is allocated within a bounded region associated with a specific process or capability domain. Allocation does not escape this domain.

**Bulk reclamation.** Memory is reclaimed atomically at lifecycle boundaries (process termination, restart). No fine-grained deallocation is required for correctness.

**Temporal validity via epochs.** All memory is implicitly associated with an epoch. Memory validity is bounded by the epoch in which it was created.

**Isolation by construction.** Regions are mapped explicitly and are not implicitly shared. Access outside owned regions is structurally impossible under correct execution.

**Deterministic failure behaviour.** On failure, all memory associated with the failing process is invalidated and reclaimed without requiring traversal or cleanup of individual allocations.

⸻

## 3. Mental Model

The HALOS memory system is best understood as a layered transformation. Physical frames provide raw capacity; virtual pages provide addressable structure; regions define ownership and access boundaries; arenas define allocation strategy within a region; and structured allocations — chiefly the per-process execution frame — define execution semantics.

Memory is therefore not a flat heap but a directed graph of ownership: nodes represent regions and allocations, edges represent containment and capability relationships, and roots correspond to lifecycle domains such as processes. In this model, memory correctness is enforced structurally rather than procedurally.

⸻

## 4. Epoch Mechanism

Epochs provide temporal isolation and enable safe reuse of memory without fine-grained tracking.

An epoch is a monotonically increasing identifier associated with a lifecycle domain. All allocations within a domain are implicitly tagged with the current epoch. Epochs distinguish valid memory from stale memory, enable safe reuse of regions after teardown, and provide a low-cost mechanism for detecting use-after-free across lifecycle boundaries.

When a process is restarted, a new epoch is assigned, all prior memory is considered invalid, and capabilities referencing prior epochs fail validation. Epochs are not used for fine-grained garbage collection or, in early versions, for cross-thread memory reclamation; they are strictly lifecycle-level constructs. The specification fixes the epoch comparison at a defined width and documents the aliasing bound that choice implies (HALOS-MEMORY §6).

⸻

## 5. Security Model and Trust Boundaries

The HALOS memory model enforces security through explicit capability ownership and structural isolation.

A capability encodes region identity, access rights (read, write, execute), and an associated epoch, and is required for all memory-access operations. User code names a capability by an opaque slot index into a kernel-held capability space rather than by holding its bits, so the kernel can rebind grants under a new epoch on restart without any user-memory fix-up. Validation is performed via region-identity checks, epoch comparison, and access-rights enforcement, and is designed to be constant-time and composable.

The kernel is the root of trust. Sentinel operates as a privileged orchestrator but does not bypass capability validation. Processes are fully isolated and cannot forge capabilities. A point specific to the v0.5.0 alignment: where a language runtime is present — the Rune virtual machine that composes Sentinel-Logic, and the optional user-space Rune arm — that runtime is confined to a single hardware-isolated process and is **never a trust boundary** between processes. It joins only its own process's trusted base, and the kernel's isolation between processes is unchanged by its presence (SENTINEL §8).

Invalid memory access results in an immediate fault, process termination or restart, and no propagation of corruption beyond the owning domain.

⸻

## 6. Execution: A Stackless-Primary Model with a Retained Stackful Path

The most significant divergence from traditional architectures is the representation of process execution memory. An early revision of this corpus modelled execution as heap-backed stack segments — a per-process chain of fixed-size segments that doubled as the call history. That model is retired: it forced the hardware stack pointer to be decoupled from the logical call chain, required a segment-boundary protocol with its attendant hot-split hazard, and stood in direct tension with the System V AMD64 ABI, whose red zone assumes a contiguous stack. The model below removes all three problems.

The v0.5.0 alignment makes the **stackless model the primary path** and keeps a **conventional contiguous stackful model** available for the programs and arms that need it. The execution-model mechanics — the precise suspension and resume protocol, the entry triple, cold-start, and recovery — are owned by EXEC-MODEL-SPEC v0.5.0; this section gives the intuition.

### 6.1 The Stackless Model (Primary)

By default, a process is compiled to a state machine, and the state that must survive a suspension lives in a single bounded heap object — the **frame** — allocated from the process arena. Each frame has a size fixed at compile time, equal to the maximum live set across the process's suspension points; it is allocated from the process arena and reclaimed in bulk with it; it encodes a state-machine discriminant (the resume point) and the live variables for that point; and it references any boxed sub-state through structured, position-independent references rather than raw pointers.

While a process is actually running on a core, it executes on a conventional, contiguous **running stack** that belongs to the scheduler thread, not to the process. The running stack has System V AMD64 layout with an intact red zone, and it is reused across every process that thread runs. At each suspension point — canonically a message receive — the process writes its live state into its frame and returns; the running stack unwinds to its base and is clean for the next process.

This yields four properties. The running stack is an ordinary contiguous stack, so the hardware stack pointer is never decoupled from a logical call chain, and ABI-conformant precompiled code runs natively — arbitrary call depth, native call and return, red zone intact; the only constraint is that a process may suspend at its own await points, not in the middle of a synchronous (including foreign) call tree, which coincides with the actor model's receive semantics and is therefore not a practical limitation. A suspended process is one small frame, not a reserved stack, so memory scales as O(scheduler threads) running stacks plus O(processes) frames, and a system of many mostly-idle processes costs one small frame each. A guard page beneath each running stack turns running-stack overflow into a hardware page fault reported to Sentinel, never silent corruption. And the frame's layout is emitted ahead of time, so the one piece of irreducible complexity in the model lives in a build-time pass rather than in the trusted runtime.

**Two producers of the same frame.** What changed in v0.5.0 is that the stackless frame now has two producers, and the system is indifferent to which one emitted a given frame, because the runtime interprets only the frame's header and treats its body as opaque. For a native image (`HalosNative`), the frame layout comes from rustc's coroutine lowering, and the frame's resume entry points at native state-machine code. For a Rune image compiled by the `#[sentinelproc]` macro (`HalosRune(Stackless)`), the frame layout comes from that macro's compile-time transform, and the resume entry points at a virtual-machine resume thunk. The two converge on one frame shape, one scheduler hand-off, and one recovery path. This is the principle of separating mechanism and policy applied to the execution model: the kernel supplies the raw mechanisms — memory isolation, strict bounds through the arena, instruction budgets — while *how a continuation is laid out and serialised* is policy fixed by a compiler pass before the program ever runs.

### 6.2 Deterministic Restart via Frame Serialisation

The frame is also the unit of continuation. Because everything that survives a suspension already lives in the frame, capturing a continuation is serialising one fixed-layout object — not walking a stack. The frame is a fixed-layout record whose shape the producer emits; it can be inspected and serialised directly, with no stack maps and no traversal. At a suspension point the running stack holds nothing live, so there is no hidden native-stack content to capture.

A continuation is the frame plus the set of capabilities the process holds: the state-machine discriminant is the resume cursor, the live-variable set is the memory context, and held capabilities must be re-minted under the new epoch on rehydration. Registers are not part of a suspended continuation, because the resume point is the discriminant rather than an instruction pointer into a preserved stack.

On restart, a new arena and epoch are created, and either a fresh start-state frame is constructed or a previously captured frame is rehydrated into the new arena; held capabilities are re-minted under the new epoch (by slot rebinding, with no user-memory fix-up); and invalid or stale memory is structurally excluded by epoch mismatch. Because the frame is position-independent — built on structured references rather than raw pointers — rehydration is a copy plus a capability rebind, with no relocation of a stack and no pointer fix-up. This enables deterministic replay, fault recovery, and migration of execution contexts: a suspended frame holds no machine-stack state, so it can move between scheduler threads or be serialised and rebuilt elsewhere.

A distinction worth stating: only *suspended* frames are migratable and serialisable. A process *preempted* mid-execution — stopped before reaching a suspension point — has a live running stack and a full register set in flight, owned by the scheduler, and resumes locally. The serialisable-continuation guarantee applies to the suspended state, where there is nothing on the running stack to capture. Frame capture, serialisation, and rehydration, and cross-thread migration, are forward targets defined for the stackless model — now for both of its producers (HALOS-MEMORY §12).

### 6.3 The Retained Stackful Model

The stackless model is primary, but it is not the only model. A program that needs a conventional, persistent call stack — one that survives suspension with live locals and return addresses — runs under the **stackful model**: it owns a single contiguous, descending, guard-bounded stack with an intact red zone, sized at construction and reclaimed in bulk at teardown. This is the running stack's virtue granted per process, with no segment chain and no boundary protocol. A stackful continuation includes a live stack of absolute addresses, so it is not serialisable and is cold-restarted rather than rehydrated; any state that must survive a restart is held by supervision policy, not by the address space.

Two arms are stackful. A plain Rune program run directly on the virtual machine (`HalosRune(Stackful)`) exercises this path in the near term — its live state is ordinary interpreter data that is not captured. Statically linked System V AMD64 ELF (`SystemVAmd64`) is the far-forward arm, the foreign-function-interop foundation when its in-house toolchain lands; its parse-and-construct path is retained but dormant. Both use the same per-process-stack machinery, so the stackful path is tested in the near term even though System V ELF itself is deferred (HALOS-MEMORY §4.6).

### 6.4 The Rune Substrate

Sentinel-Logic — the supervision policy layer — is composed in the Rune language over a vendored virtual machine, rather than compiled into the supervisor's trusted core. The virtual machine and its host harness run inside Logic's own hardware-isolated, replaceable address space; the supervisor's core remains native, privileged, and the sole validating path to the kernel. Policy is therefore a swappable compiled unit that can fail and be hot-swapped without rebuilding the trusted base, which makes the long-standing "replaceable, inspectable, hot-swappable" goal for policy concrete rather than aspirational. The same substrate is available as an optional user-space program arm, one virtual machine per hardware-isolated process.

This is an acknowledged trade. Composing policy in a scripting-language virtual machine enlarges the policy layer's trusted base and runs against the project's preference for elegant, dependency-light, hand-rolled solutions over vendored runtimes. The mitigation is structural: the virtual machine joins only the trusted base of the process it sits in — the replaceable policy layer, or one isolated user-space process — never the kernel's, and the kernel's isolation between processes is what keeps a runtime defect contained. The compensating fit is that the chosen runtime allocates fallibly, surfacing memory pressure as an observable error or a clean crash rather than an abort, which matches the let-it-crash model the whole system is built around. The normative treatment of the substrate — the runtime cut, the single bound native surface that is policy's entire privileged reach, ahead-of-time compilation, and the synchronous handler over an asynchronous harness — is owned by EXEC-MODEL §5 and SENTINEL §4.2/§4.4.

⸻

## 7. Mechanism-Based Validation of Capabilities and Epochs

The HALOS memory model emphasises validation through mechanism rather than policy.

Memory references are not raw pointers. They are structured entities that encode region identity, offset within the region, and epoch. Validation reduces to checking region membership, comparing epochs, and verifying access rights; no traversal or lookup is required. There is no global allocator state that must be consulted for validation — all necessary information is local to the capability and the region. Epoch mismatch immediately invalidates a capability, preventing use of stale memory without requiring explicit deallocation tracking.

This structural validation is what allows the system to be both fast and safe at the boundary: a capability check is a handful of field comparisons against the owning region, and a generation bump at restart invalidates every prior token at once.

⸻

## 8. Constructor Primitive (Sentinel → Kernel ABI)

A fundamental operation in the HALOS system is the construction of a process address space. The constructor is a kernel-resident primitive that accepts a validated manifest and a capability bundle and constructs a process address space atomically. It is not a separate actor but a kernel function invoked through the Sentinel → Kernel ABI, as a typed, validated capability call.

The constructor allocates and maps regions, initialises the process arena, establishes the model-specific execution state, sets up the initial resume context, and binds capabilities to the process. For a stackless process — the primary path — it initialises the process's start-state frame and writes a fixed-layout startup record at the base of the arena, the route by which a process with no stack image receives its heap bounds and initial handles. For a stackful process it instead provisions the contiguous guard-bounded stack and writes the conventional initial process image to the stack top. The construction detail is owned by HALOS-MEMORY §7.

Construction is atomic: either the entire address space is valid and ready, or no state is committed, and partial construction is not observable. All inputs are validated before construction, capabilities are checked for correctness and epoch alignment, and no implicit privileges are granted. The constructor is the entry point for process creation, process restart, and frame rehydration; it formalises the transition from specification (a manifest) to execution (a live address space).

⸻

## Closing Note

The HALOS memory lifecycle system replaces traditional heap-centric memory management with a structured, capability-driven model that aligns memory ownership with execution semantics. By combining region-based allocation, epoch tracking, and a stackless-primary execution model whose surviving state is a single position-independent frame — produced interchangeably by a native toolchain pass or a compile-time Rune transform, and supervised by policy that is itself a swappable, hardware-isolated unit — the system enables deterministic behaviour, low-cost validation, and robust failure handling suitable for long-running, fault-tolerant systems. Where a contiguous call stack is needed, a conventional guard-bounded stackful model stands beside the primary path; where a richer policy or program substrate is wanted, the Rune virtual machine provides one without ever becoming a trust boundary between processes.
