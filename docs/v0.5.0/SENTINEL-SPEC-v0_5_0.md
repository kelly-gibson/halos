# SENTINEL

## A Unified Specification for a Minimal-Policy Microkernel with User-Space Supervision

**Version:** 0.5.0 (Consolidated)
**Status:** Research-Grade Draft
**Supersedes:** SENTINEL-SPEC v0.4.0 (a change-set onto v0.3.0); this document is a single consolidated text and the change-set need not be read alongside it.
**Depends on:** HALOS-MEMORY-SPEC v0.5.0 (the memory-side constructor, regions, arena, the `Frame`/`ProcessStack` types), EXEC-MODEL-SPEC v0.5.0 (the execution model the manifest's `ProgramAbi` selects — the single authority on suspension, resume, recovery, and the Rune substrate), RFD-03 (the Rune-in-Logic analysis this revision commits).
**Audience:** Operating systems researchers, kernel engineers, systems students, and reviewers evaluating the architectural soundness of the design.

⸻

## 0. What Changed in v0.5.0

v0.4.0 made statically linked System V AMD64 ELF the near-term primary execution model and demoted the HALOS-native stackless format to a forward target. v0.5.0 **reverses that priority** and commits the architecture to RFD-03 Q1. This is the governing decision of the revision, and it is a deliberate, acknowledged trade that prioritises development velocity toward a minimal proof-of-concept over breadth of binary compatibility:

1. **`SystemVAmd64` is demoted to a far-forward target.** It is retained in the manifest's `ProgramAbi` surface and remains a valid *parse and construct* path, but HALOS does not yet build its toolchain, so it is dormant. The foreign-function-interop story it anchored is deferred, not deleted.
2. **The HALOS-native and Rune execution arms are promoted to near-term primary.** A process now starts, by default, as a *stackless* state machine whose surviving state is a single position-independent `Frame` in its arena. The persistent-process-stack machinery the System V path used is **not** dormant — it is exercised in the near term by the stackful Rune flavour (below).
3. **Sentinel-Logic is composed in Rune.** Logic gains a thin native-Rust host harness around a vendored, ahead-of-time-compiled Runestick VM running `policy.rn`; Sentinel-Core is unchanged native `#![no_std]` Rust. A Rune program is also available as a third user-space ABI arm.

The split itself, the trust boundaries, the capability model, the constructor primitive's atomicity, and the kernel's minimal-policy framing are all unchanged. What changed is which execution model is primary, that policy is now authored in a named language rather than compiled into Core, and that the manifest learned to describe three execution arms instead of two.

**On the execution model and this document.** The *ABI shapes* the execution model consumes live here — the manifest and its `ProgramAbi` discriminant are defined in §5.4. The *model itself* — what each arm's suspension and resume semantics are, how a continuation is recovered, where the Rune VM sits, and what the stackless `Frame` does at runtime — is owned by EXEC-MODEL-SPEC v0.5.0, and this document points to it rather than restating it. The *memory structures* the model uses (`Frame`, `ProcessStack`, the arena, the regions) are owned by HALOS-MEMORY-SPEC v0.5.0.

**On version precedence.** Earlier drafts in this corpus carried a temporary header declaring that the revised specifications superseded the Design Overview wherever the two contradicted. That contradiction is resolved by the realigned Design Overview v0.5.0, so the header is retired: ordinary version precedence governs again, and the corpus no longer self-contradicts.

⸻

## 1. Purpose and Scope

This document specifies the architecture and Application Binary Interface (ABI) of a self-healing, zero-downtime operating system organised around three components: a minimal **kernel**, a user-space supervisory service called **Sentinel**, and a user-space program parser called **Berth**. The specification covers architectural intent, trust boundaries, message-level contracts, fault-handling flow, and the Rust type surface that expresses the ABI.

The specification is normative with respect to ABI shape, trust boundaries, and invariants. It is intentionally non-prescriptive about transport encoding, scheduling implementation, and supervision policy. The user-space placement of Sentinel is canonical; where prior drafts disagreed on whether Sentinel resides inside or outside the kernel, this document supersedes wording to the contrary.

The architectural decision of this corpus — recorded since v0.3 — is that address-space *construction* lives in the kernel while binary *parsing* lives in Berth, joined by a validated manifest. In v0.2 of the corpus, Berth both parsed ELF binaries and constructed address spaces, which concentrated kernel-touching authority behind the most dangerous parser in the system. Those two responsibilities are split. Berth parses a program image and emits a **validated manifest** — a fixed-shape, trivially-checkable description of what an address space must contain — and holds no persistent kernel authority. Sentinel-Core validates the manifest and invokes a small **kernel-resident constructor primitive** that builds the address space atomically. The kernel therefore admits one bounded, honestly-acknowledged policy fragment — *how to build an address space from a validated manifest, and how to reconstruct Sentinel-Core from a known-good image* — in exchange for a smaller and more defensible trust model. The system is consequently described as a minimal-policy microkernel rather than a policy-free nanokernel; the earlier framing was aspirational and required either a more complex multi-actor model or a recursive bootstrap that re-introduced the same authority in a less honest place.

The goals of the system are a self-healing execution model, crash containment by construction, kernel-mediated supervision semantics, and the ability to restart system services — including the supervisor itself — without rebuilding or rebooting. These goals are pursued not by adding defensive logic but by keeping policy out of the trusted base wherever it does not have to be there, and by making the few exceptions explicit.

⸻

## 2. Architectural Model

### 2.1 The Three Actors

The system has three principal actors, separated by address space and by authority.

The **kernel** is a minimal microkernel whose responsibilities are almost entirely mechanical: CPU scheduling (via the BORE scheduler), MMU and memory management, interrupt handling, capability validation, message delivery between endpoints, and epoch enforcement. The kernel is semantically unaware of processes-as-supervised-entities, supervision trees, restart strategies, or fault semantics. It exposes a small set of prevalidated primitives, and it holds no supervision policy and no parsing logic of any kind. The kernel admits exactly two bounded structural responsibilities beyond pure mechanism, each acknowledged explicitly rather than hidden: a **constructor primitive** that builds an address space from a validated manifest and a capability bundle in a single atomic operation, and a **Core-recovery primitive** that reconstructs Sentinel-Core from a known-good boot image if Core itself faults. Neither makes a supervision decision; both are mechanism expressed as a kernel-resident function because there is no honest place to put them outside the kernel.

**Sentinel** is a user-space supervisory service running in its own isolated address space. It holds privileged capabilities granted by the kernel but is itself an ordinary process that the kernel can restart. Sentinel owns the authoritative process topology, validates lifecycle transitions, validates the manifests Berth produces, and invokes kernel primitives — including the constructor primitive — that enact already-approved transitions. Internally, Sentinel is organised as two layers — a mechanical **Core** layer and a policy-bearing **Logic** layer — described in detail in Section 4. Sentinel-Core does not itself contain MMU-manipulation code; it validates a manifest and hands it to the kernel's constructor primitive, which performs the mapping.

**Berth** is a user-space program parser. It parses program images and emits a **manifest**: a fixed-shape, trivially-validatable description of the segments, permissions, entry point, relocations, and — through an execution-model discriminant — the kind of address space that must be constructed. Berth holds no persistent kernel-touching capabilities. It cannot map memory, cannot create threads, cannot mint capabilities, and cannot speak to the kernel's constructor primitive. It does not decide *whether* a program should run, restart, or terminate, and it does not decide *how* an address space is physically built; it only translates an opaque binary format into a manifest that Sentinel-Core can check. Because the manifest format is fixed and owned by this system, a compromise of Berth's parser yields a malformed manifest — which Core rejects — rather than direct authority over memory. ELF thereby loses any privileged status: any parser that emits a valid manifest (for the HALOS-native format, for a Rune image, for a compatibility ELF dialect, for WebAssembly modules) can stand in for Berth without the kernel or Core learning what a binary format is.

In this revision the manifest carries a three-arm **execution-model discriminant** (`ProgramAbi`, §5.4). Berth recognises which arm an image targets from a `.note.halos` program note emitted by the toolchain — never from compiler IR or from the segment contents — and emits the matching discriminant. The two near-term-primary arms are *stackless*: the constructor realises them as a state-machine process whose surviving state is a root `Frame` in the arena, with no per-process stack (HALOS-MEMORY §7; EXEC-MODEL §4). The stackful arms — the near-term `HalosRune` stackful flavour and the far-forward `SystemVAmd64` — are realised with a contiguous, guard-bounded per-process stack. Two ELF features are explicitly **not hosted** and are rejected at parse time: dynamic linking (`PT_INTERP`, pending a user-space dynamic loader) and an executable stack (`PT_GNU_STACK` with the execute bit, which W^X forbids).

### 2.2 Trust Boundaries and Authority

The trust model is layered and explicit. The kernel is fully trusted and holds only mechanism plus the two bounded structural primitives named above. Sentinel is privileged through capabilities but holds no execution authority of its own beyond those capabilities. Berth is unprivileged with respect to scheduling, supervision, and memory: it parses binaries and emits manifests and holds no kernel-touching capability at all. Application processes are fully unprivileged and possess only the capabilities passed to them at construction.

The following table summarises the authority of each component and what each is forbidden from doing:

|Component|Authority                                                                                                                              |Forbidden                                                                                                |
|---------|---------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------|
|Kernel   |Execution, MMU, scheduling, IPC delivery, epoch enforcement, atomic address-space construction from a validated manifest, Core recovery|Supervision policy, ELF/binary parsing, restart strategy                                                 |
|Sentinel |Supervision decisions, manifest validation, lifecycle commands and constructor invocation via capability-scoped ABI                    |ELF/binary parsing, raw unscoped memory mapping                                                          |
|Berth    |ELF/image parsing, manifest emission                                                                                                   |Memory mapping, thread creation, capability minting, kernel access, scheduling, restart authority, policy|
|Processes|Whatever capabilities they were granted at construction                                                                                |Ambient authority of any kind                                                                            |

All inter-component communication occurs through typed messages over kernel-managed endpoints. There is no shared memory by default, no ambient authority, and no implicit control flow. This single constraint eliminates whole classes of vulnerability — memory corruption between components, reentrancy hazards, and confused-deputy paths — by construction rather than by patching.

A note on Logic's internal substrate, made precise in §4.2 and §8: composing Logic in Rune places a vendored VM inside Logic's trusted computing base, and running a user-space Rune program places a VM inside *that process's* TCB. Neither widens the authority of the component it sits in. The VM is never a trust boundary *between* components; the boundaries above remain exactly as drawn, enforced by the kernel.

### 2.3 Why Sentinel Is in User Space

Placing Sentinel in user space yields three properties that are not negotiable for this design.

The kernel's trusted computing base remains small, because supervision code — which is comparatively large and policy-laden, and which now includes a scripting-language VM — is not part of it. Sentinel itself becomes restartable; if Sentinel-Logic crashes, Sentinel-Core relays kernel events and can reconstruct it, and if Sentinel-Core crashes, the kernel's Core-recovery primitive reconstructs it from a known-good boot image. And a compromise of Sentinel does not imply kernel compromise, because Sentinel's authority is bounded by the capabilities the kernel issued to it.

The division of labour is precise: the kernel enforces the *primitives* (isolation, capability checks, epoch validity, message delivery) and performs the two atomic structural operations (manifest-driven construction and Core recovery) on which supervision is built. The supervision trees themselves are constructed, owned, and reasoned about in Sentinel's user-space address space. The kernel knows how to *build* an address space and how to *rebuild* Core; it does not know *why* any particular process exists or *whether* it should be restarted.

⸻

## 3. Design Principles

The design is governed by six principles, each of which appears in the ABI as a structural constraint rather than a convention.

The first principle is **separation of mechanism and policy**. The kernel implements mechanisms; Sentinel-Logic implements policy; Sentinel-Core mediates between them and enforces invariants. Policy is expected to evolve, fail, and be replaced, and in this revision it is authored as Rune source compiled to a swappable unit rather than linked into Core — which makes the "replaceable, inspectable, hot-swappable" promise for policy concrete rather than aspirational. Mechanism must remain correct under all circumstances. The same principle reappears inside the execution model: the kernel supplies the raw isolation and bounding mechanisms, while how a stackless program lays out and serialises its continuation is policy fixed at compile time (EXEC-MODEL §3, §5.3).

The second principle is **minimal, explicit policy in kernel space**. Restart strategies, escalation rules, health heuristics, and timing decisions all live in user space; the kernel reports facts and never interprets them. The kernel contains exactly two structural primitives that touch the shape of the system — manifest-driven address-space construction and Core recovery — and these are mechanism, not supervision policy: they perform a fixed operation on validated input and make no decision about whether or why to perform it. The design states these exceptions plainly rather than smuggling the same authority into a user-space actor that would then have to be trusted just as completely.

The third principle is **no binary parsing outside Berth, and no construction inside it**. Neither the kernel nor Sentinel ever touches binary image data; only Berth parses, and it parses into a manifest rather than into memory. This confines the attack surface for binary parsing — historically one of the most fertile sources of OS vulnerabilities — to a single replaceable user-space service that holds no kernel authority, so that a parser exploit produces a rejectable manifest rather than a constructed address space. The manifest is execution-model-agnostic at the ABI level: it describes a HALOS-native stackless image, either Rune flavour, or a System V stackful image through one fixed-shape record, so that the parser's authority is identical regardless of which arm an image targets, and a future toolchain or compatibility parser changes nothing about Berth's (non-)privileges.

The fourth principle is **capability-derived authority**. Every action that crosses an address-space boundary is authorised by an opaque, unforgeable capability token. There is no ambient authority anywhere in the system. Sentinel cannot mint capabilities; only the kernel can.

The fifth principle is **explicit, typed interactions across every boundary**. All interactions are typed, fixed-shape, versioned, and copy-only. The system does not present a Linux-style ambient syscall surface. It distinguishes three mechanisms by their semantics rather than collapsing them into one word: the *primitive ABI* (synchronous, capability-authorised invocation of a small, statically enumerable set of kernel operations, including the constructor primitive, over a fixed register convention — §5.3, §5.3.1); the *message ABI* (asynchronous, mailboxed, kernel-mediated IPC, used for Sentinel-to-Berth and Logic-to-Core); and the *event ABI* (asynchronous notification the kernel delivers to a Sentinel-registered endpoint, used for faults and exits). The three differ in mechanism but share one discipline: every interaction is typed, capability-authorised, epoch-validated, and auditable.

The sixth principle is **epoch-based temporal integrity**. Every process, capability, and topology edge carries a monotonically increasing epoch. Stale or replayed epochs are rejected by the kernel. This mechanically prevents resurrection attacks, replay attacks, and time-of-check/time-of-use races without any defensive logic in handlers.

⸻

## 4. Sentinel: Core and Logic

Sentinel is internally divided into two layers that run in separate address spaces and communicate by IPC. The division is the same separation-of-concerns principle applied recursively: Sentinel-Core is the mechanism of supervision, and Sentinel-Logic is its policy.

### 4.1 Sentinel-Core

Sentinel-Core receives kernel events and exposes a stable ABI to Sentinel-Logic. It owns the authoritative process topology and is the only user-space component permitted to invoke privileged kernel primitives. It performs no supervision policy decisions of its own and cannot initiate supervision actions; it forwards validated commands, validates the manifests Berth emits, invokes the kernel's constructor primitive once a manifest passes validation, and enforces invariants. Core's responsibilities are deliberately reduced to the irreducible minimum: hold the topology graph, validate manifests, and serve as the validating chokepoint between Logic and the kernel. Core itself contains no ELF logic and no MMU page-table logic; construction is delegated to the kernel primitive, and parsing is delegated to Berth. **Core remains native `#![no_std]` Rust in this revision** — the Rune substrate is confined to Logic (§4.2), and Core's surface and fact-events are untouched by it.

The central concept in Sentinel-Core is **process topology as a first-class data structure**. The Core stores structure, identity, and connectivity explicitly and durably, rather than inferring them from runtime behaviour, stack traces, call graphs, or language-runtime state. The Core can answer questions like "what is connected to this process," "what belongs to this failure domain," and "what must be acted on together" — without knowing *why* the answer is what it is.

Everything in the Core reduces to four concepts. A **Node** is one isolated execution entity. An **Edge** is a typed relationship between nodes. A **Group** is an explicit set of nodes. A **Domain** is a failure or restart scope — a blast-radius boundary. Everything else (supervisor, worker, escalation, restart strategy) is interpretation that belongs to the Logic layer.

A Node has a unique, opaque NodeID that is stable across restarts so that logical identity survives even when the underlying address space is torn down and rebuilt. The Core owns metadata associated with each node — address space handle, IPC endpoints, capability table, stack or frame regions, and lifecycle state. The Core deliberately does not store mailbox contents, runtime state, or any language-level metadata; those belong to processes themselves or to the Logic layer.

The node lifecycle is an explicit state machine, owned and advanced solely by Core, that reconciles the program-start walkthrough (§6.1) with the node-level states Core records:

```rust
/// The lifecycle state of a topology node. Core is the sole writer.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum LifecycleState {
    /// Node inserted into the topology; image not yet parsed.
    Loading,
    /// ParseImage outstanding at Berth.
    Parsing,
    /// Manifest returned and validated by Core; not yet constructed.
    Validated,
    /// ConstructAddressSpace committed; not yet activated.
    Constructed,
    /// ActivateProcess issued; admitted to the scheduler.
    Active,
    /// Executing, or schedulably suspended at an await point.
    Running,
    /// Fault reported; the process is stopped and its address space preserved.
    Crashed,
    /// Teardown plus reconstruction under a fresh epoch is in flight.
    Restarting,
    /// Destroyed; all regions reclaimed.
    Dead,
}
```

The normal forward path is `Loading → Parsing → Validated → Constructed → Active → Running`. A fault drives `Running → Crashed`; a Logic restart decision drives `Crashed → Restarting`, which re-enters construction under a fresh epoch (`Restarting → Constructed → Active → Running`). A teardown decision drives any state to `Dead`. Every transition is the consequence of an explicit, typed, capability-bearing interaction, never of inferred runtime behaviour.

An Edge has a `from` node, a `to` node, and a `kind` drawn from a small fixed enum: `Link`, `Monitor`, `DependsOn`, `MemberOf`, `Observes`. The Core stores and reports these but does not interpret the difference between, say, a `Link` and a `Monitor`. That distinction is meaningful only to Logic. Edges may be directional or bidirectional depending on kind.

A Group is an explicit, stable collection of NodeIDs. Groups exist so that the Core can apply actions atomically across a set — snapshot collectively, restart collectively, tear down collectively. The Core does not know *why* any particular group exists; the same structural primitive serves supervisor children, worker pools, and replication sets equally well.

A Domain contains nodes and groups and defines containment boundaries for failure and recovery. A domain is neither a supervisor nor a restart strategy; it is a scope. These four concepts compose hierarchically: a Domain contains Groups; Groups contain Nodes; Edges cross node-node, node-group, and (optionally) group-group, subject to structural-validity checks. The Core enforces structural invariants (no dangling NodeIDs, no edges to non-existent nodes, valid containment), isolation invariants (nodes in different domains cannot share capabilities unless explicitly allowed, IPC endpoints are domain-scoped), and transactional invariants (topology updates are atomic, partial updates are impossible, failures roll back cleanly).

The Core exposes pure topology operations and execution primitives — `create_node`, `destroy_node`, `create_edge`, `remove_edge`, `create_group`, `add_to_group`, `remove_from_group`, `create_domain`, `move_group`, `kill`, `restart`, `restart_group`, `snapshot`, `snapshot_group`. Note what is *not* in this surface: there is no `supervise`, no `escalate`, no `one-for-all`. Those words belong to Logic. The Core emits events as facts, not interpretations — `ProcessExited { node, reason }`, `GroupRestarted { group }`, `DomainFault { domain, node }`. Logic consumes these and decides what they mean.

### 4.2 Sentinel-Logic

Sentinel-Logic is the policy layer. It runs in its own address space, communicates with Sentinel-Core via IPC, and implements supervision semantics modelled on Erlang/OTP. It is expressive, replaceable, inspectable, restartable, and hot-swappable; the system should be able to swap one Logic implementation for another without modifying Core.

Logic is responsible for supervision trees and their strategies (one-for-one, one-for-all, rest-for-one), for escalation rules and restart intensity, for actor and process semantics (mailboxes, message ordering, link and monitor propagation, failure propagation), for runtime policy (what state survives a restart, what gets snapshotted, when to escalate, how to recover), and for the execution model that decides what action to take next (event loops, logical schedulers, reduction counting if desired, backpressure handling).

**In this revision, Logic is composed in Rune.** It is organised as a thin native-Rust host harness around a vendored Runestick VM, plus a `policy.rn` source unit compiled ahead of time. The harness owns the VM lifecycle, the cooperative single-threaded executor (supplied by `halos-rt`), the bound native module that is policy's only privileged reach (§4.4), and the bridge to Core; `policy.rn` exposes a synchronous `fn on_event(ev) -> Decision` handler, so that policy authors do not write asynchronous control flow. The harness turns Core's fact-events into Rune values, calls `on_event`, and turns the returned `Decision` back into a typed Logic-to-Core request. The execution-model detail — how the VM is hosted, the runtime cut, the `#[sentinelproc]` macro, ahead-of-time compilation, and the synchronous-handler-over-async-harness shape — is owned by EXEC-MODEL §5 and not restated here.

Logic holds no direct authority. Every change it proposes is validated by Core, which alone holds the capabilities required to enact it. If Logic is wrong, slow, or compromised, the system's invariants still hold because Logic cannot bypass Core. This boundary is what makes hosting a VM in Logic acceptable: the vendored VM joins **Logic's TCB only**, never Core's or the kernel's, and the worst a VM defect can do is what the worst policy bug can already do — propose a change Core then rejects (§8). Composing Logic in Rune is an acknowledged trade for development velocity toward a minimal proof-of-concept: it enlarges Logic's trusted base with a scripting-language VM and runs against the project's no-external-crates preference. The mitigation is structural and unchanged — the VM lands only inside Logic's own replaceable, hardware-isolated address space, and Core remains the native, privileged chokepoint.

### 4.3 The Erlang Comparison, Made Precise

The Logic layer's semantics are intentionally derived from Erlang/OTP: lightweight isolated processes, message passing, linking and monitoring, supervision trees, the "let it crash" philosophy, fault containment over fault prevention, and zero-downtime restarts. The substantive difference is where this model lives. Erlang does this inside a language virtual machine, with isolation supplied by the runtime. This system does it at the OS level, with isolation supplied by the kernel rather than by a runtime — even when, as for Logic and the Rune user-space arm, a VM is present inside a process.

That shift has consequences. The kernel can provide four independent kinds of isolation — memory (MMU/MPU), capability (handles and rights), failure (a crash cannot cascade), and timing (scheduler guarantees) — that a language VM can provide only some of. The Rune VM here is deliberately *not* the isolation boundary: one VM runs per hardware-isolated address space (EXEC-MODEL §3), so a VM defect is contained by the same MMU and capability boundaries that contain any process, rather than being trusted to keep tenants apart the way the BEAM trusts its scheduler. In return, the system gives up the BEAM's transparent process distribution and its ability to introspect a running process at the language level. The trade is appropriate for embedded and systems workloads where hardware-enforced isolation matters more than runtime introspection.

### 4.4 The Bound Native Surface (Normative)

When Logic — or a user-space Rune process — is composed in Rune, the only native functions the Rune layer can reach are enumerated here, and this list is **exhaustive and normative**. Nothing else crosses from Rune into native authority.

```rust
/// The complete privileged reach of any Rune layer. Authored as native Rust in
/// the host harness; bound into the VM as the only foreign functions it can call.
/// This surface is the entire boundary between Rune code and native authority.
mod bound_native {
    /// Propose that Core restart a target. Maps to TopologyRequest::ProposeRestart.
    fn propose_restart(target: ProcessId, reason_hint: u32);
    /// Propose that Core tear a target down. Maps to TopologyRequest::ProposeTeardown.
    fn propose_teardown(target: ProcessId, reason_hint: u32);
    /// Invoke a capability held in a CSpace slot. The slot index is an opaque
    /// handle; the kernel validates it at invocation (§5.3.1). Rune never holds
    /// a bearer token, only an index.
    fn cap_invoke(slot: u32, selector: u32, args: &[u64]) -> (u64, u32);
    /// Structured, auditable logging. No authority; emits a trace record.
    fn trace(record: &TraceRecord);
}
```

The `propose_restart` and `propose_teardown` functions are the Core message bridge: they are the only way Rune policy enacts a supervision decision, and each is validated by Core exactly as if a native Logic had sent the corresponding `TopologyRequest` (§5.5). `cap_invoke` is CSpace-slot-index invocation through `halos-abi`; it never exposes a capability's bits to Rune, so a Rune program cannot forge, widen, or copy authority — it can only name a slot the kernel then validates. `trace` carries no authority at all.

A companion `invoke!` macro wraps `cap_invoke` with a **compile-time CSpace-slot-bounds check**: a slot index outside the process's declared CSpace is a compile error rather than a runtime fault. The macro adds a *static pre-check only*; it introduces no new authority path, because authority remains an opaque slot index validated by the kernel at invocation. This turns a class of capability-misuse bug into a build failure while leaving the runtime authority model untouched. Because the audit surface is exactly these four functions, the complete privileged reach of any Rune program fits on one screen and can be reviewed in full.

⸻

## 5. The ABI

The ABI defines what each component is *allowed to say* — not how transport is implemented, not what policy is applied, and not what scheduling happens beneath. All examples assume `#![no_std]` Rust and are intended to be serialisable for IPC, tracing, and replay.

### 5.1 Shared Types

The ABI is built on a small set of opaque, copy-cheap shared types. These are used across all actors.

```rust
/// Monotonically increasing generation identifier.
/// Used to reject stale or replayed authority.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Debug)]
pub struct Epoch(pub u64);

/// Kernel-assigned process identifier.
/// Stable for the lifetime of a process; not reused while live.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ProcessId(pub u64);

/// Capability token. Opaque to user space; the kernel alone
/// can mint, validate, and revoke.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct Capability(pub u128);

/// IPC endpoint identifier.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct EndpointId(pub u64);
```

The `#[repr(transparent)]` attribute is deliberate: it guarantees that each newtype has identical memory layout to its underlying integer, so the ABI is stable across compilations and suitable for direct serialisation (§5.6.1). The 128-bit capability width provides ample room for kernel-encoded scope and generation information without requiring an out-of-band lookup on every validation.

### 5.2 Capability Classes

Capabilities are the system's only authority mechanism. The kernel issues capabilities; nothing else can mint them. Sentinel may hold capabilities of the following classes:

|Capability        |Grants                                                  |
|------------------|--------------------------------------------------------|
|CAP_PROC_LIFECYCLE|Start, stop, restart a process                          |
|CAP_IPC_ROUTE     |Establish an IPC path between endpoints                 |
|CAP_OBSERVE       |Receive lifecycle events                                |
|CAP_SANDBOX       |Create an isolated execution domain                     |
|CAP_CONSTRUCT     |Invoke the constructor primitive on a validated manifest|

Berth holds no capability that touches the kernel; the only capability it receives is a read-scoped reference to a single program image, passed per request and revoked when the manifest is returned. Application processes receive only the capabilities passed to them at construction. No actor can elevate its own capabilities, and only Sentinel-Core holds the capability that authorises invocation of the constructor primitive. User code names the capabilities it holds by **CSpace slot index**, not by bearer token: it holds an index into a kernel-held capability space, and the kernel rebinds the underlying grants under a new epoch on restart without any user-memory fix-up (this is the model the Rune `cap_invoke` of §4.4 and the rehydration path of EXEC-MODEL §7 both rely on).

### 5.3 Sentinel ↔ Kernel: The Primitive ABI

The Sentinel-to-Kernel surface is the system's most security-critical boundary. It is the *primitive ABI*: a small, statically enumerable set of synchronous, capability-authorised kernel operations, plus the asynchronous *event ABI* by which the kernel notifies Sentinel of faults and exits. These primitives are not IPC messages in the sense that Sentinel-to-Berth traffic is — there is no mailbox, no scheduling of the kernel, and no asynchrony. Each primitive either takes effect at a single unambiguous instant or is rejected without side effect. The type surface below describes the argument bundles; the underlying mechanism is a synchronous invocation over the register convention of §5.3.1.

The lifecycle of a process is split across two primitives by design — a *shell-first* discipline that separates identity from address space. `CreateProcess` reserves the `(pid, epoch)` slot and installs the process's identity capabilities (`initial_caps`) without allocating any memory, loading any image, or beginning execution. `ConstructAddressSpace` then fills that reserved slot: it takes a manifest Sentinel-Core has already validated together with the region and endpoint capabilities to install (`install_caps`), and builds the address space atomically — either the whole address space exists with exactly the specified mappings and capabilities, or nothing is created and an error is returned. There is no partially-constructed state a fault could observe, and there is no window in which a `(pid, epoch)` is live but unconstructed-yet-addressable.

### Kernel Commands (Sentinel → Kernel)

```rust
#[derive(Debug)]
pub enum KernelCommand {
    CreateProcess(CreateProcess),
    ConstructAddressSpace(ConstructAddressSpace),
    ActivateProcess(ActivateProcess),
    SuspendProcess(SuspendProcess),
    DestroyProcess(DestroyProcess),
    RebindCapabilities(RebindCapabilities),
}

/// Declare intent to create a process shell. Reserves the (pid, epoch) slot and
/// installs identity capabilities. No memory is allocated, no execution begins,
/// no image is loaded. The address space is filled by a later
/// ConstructAddressSpace against this same (pid, epoch).
#[derive(Debug)]
pub struct CreateProcess {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub initial_caps: &'static [Capability],
}

/// Build an address space atomically from a Sentinel-validated manifest.
/// This is the kernel-resident constructor primitive. The kernel does not
/// parse ELF or any other binary format; it consumes only the fixed-shape
/// manifest and the capability bundle to install. Authorised by CAP_CONSTRUCT.
///
/// The manifest's `abi` field selects the execution model the constructor
/// builds (HALOS-MEMORY §7; EXEC-MODEL §2):
///   - ProgramAbi::HalosNative          -> a stackless process: an arena holding
///     a root Frame initialised to its start state. No process stack. Near-term
///     primary; the Frame layout is produced by rustc coroutine lowering.
///   - ProgramAbi::HalosRune(Stackless) -> a stackless process, identical at the
///     memory layer to HalosNative; the Frame layout is produced by the
///     #[sentinelproc] macro and poll_entry drives the Runestick VM. Near-term
///     primary.
///   - ProgramAbi::HalosRune(Stackful)  -> a stackful process: a contiguous,
///     guard-bounded process stack on which a plain Rune program runs on the VM.
///     Near-term primary.
///   - ProgramAbi::SystemVAmd64         -> a stackful process: segments at their
///     fixed VAs, plus a contiguous guard-bounded stack, an optional TLS region,
///     and an arena/brk heap, with the System V initial process image written to
///     the stack top. Far-forward target; parse/construct path retained but
///     dormant.
///
/// On success the address space exists with exactly the specified mappings
/// and capabilities; on any failure nothing is created.
#[derive(Debug)]
pub struct ConstructAddressSpace {
    pub pid: ProcessId,
    pub epoch: Epoch,
    /// Manifest previously validated by Sentinel-Core. See §5.4.
    pub manifest: &'static Manifest,
    /// Capability bundle to install in the new address space.
    pub install_caps: &'static [Capability],
    /// IPC endpoints to wire into the new address space.
    pub ipc_endpoints: &'static [EndpointId],
}

/// Transition a constructed process into a schedulable state.
/// The address space must have been constructed before this is sent. For a
/// stackless arm, activation also enqueues one proactive state-0 poll so the
/// process runs its main body to its first await (EXEC-MODEL §4.3); the
/// entry_endpoint is where that first receive parks, NOT the trigger for first
/// execution.
#[derive(Debug)]
pub struct ActivateProcess {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub entry_endpoint: EndpointId,
}

#[derive(Debug)]
pub struct SuspendProcess {
    pub pid: ProcessId,
    pub epoch: Epoch,
}

#[derive(Debug)]
pub struct DestroyProcess {
    pub pid: ProcessId,
    pub epoch: Epoch,
}

/// Replace the capability set of an existing process.
/// Used during restart and reconfiguration. Because user code names capabilities
/// by CSpace slot index, a rebind under a new epoch requires no user-memory
/// fix-up.
#[derive(Debug)]
pub struct RebindCapabilities {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub new_caps: &'static [Capability],
}
```

For each primitive, the kernel validates that the PID exists (and, for `CreateProcess`, that the `(pid, epoch)` slot is free), the epoch matches the current generation for that PID, and the invoking capability scope authorises the action. For `ConstructAddressSpace` specifically, the kernel additionally checks that the manifest is internally well-formed at the structural level the kernel can cheaply verify — segment counts within bounds, `mem_size >= file_size` per segment, no overlapping fixed mappings, permissions drawn from the legal set, no executable stack, entry point inside an executable segment, and an `abi` the kernel is prepared to host — but it does not re-derive the manifest from any binary, because it never sees a binary. Semantic validation of the manifest against policy is Sentinel-Core's responsibility and has already occurred. Any failure is rejected without side effect.

### 5.3.1 The Invocation Convention (Normative)

The primitive ABI and the user-space `cap_invoke` of §4.4 share one register convention, fixed here so that `halos-abi`'s syscall trampolines and the kernel's entry stubs agree. It mirrors the System V AMD64 syscall discipline rather than the C *call* convention, because the underlying mechanism is the `syscall` instruction.

| Role | Register(s) |
|---|---|
| Operation selector | `RAX` |
| Integer / pointer arguments (in order) | `RDI`, `RSI`, `RDX`, `R10`, `R8`, `R9` |
| Return value | `RAX` |
| Return status | `RDX` |

Two points are load-bearing and normative:

- **`R10` substitutes for `RCX`.** The `syscall` instruction clobbers `RCX` (it saves the return address there) and `R11` (the saved `RFLAGS`) in hardware. The fourth integer argument is therefore passed in `R10`, exactly as the Linux/System V kernel entry does, so that no argument is destroyed by the instruction itself.
- **A `Capability` (`u128`) is marshalled as a register pair**, low 64 bits first, then high 64 bits, consuming two argument slots in order. A capability is never spilled to memory to cross the boundary.

The receive primitive is a **single selector with a blocking/non-blocking flag**, not two distinct operations; `halos-rt` presents it as a blocking `endpoint_recv` for stackful programs and a `Future`-returning `endpoint_recv` for stackless programs, selected by that flag (EXEC-MODEL §5.5). Operation-selector numbering is fixed by `halos-abi` and is part of the frozen ABI surface; it is omitted here only because it is a flat enumeration, not a design decision.

### 5.4 Sentinel ↔ Berth: The Manifest ABI

Berth is the only component permitted to parse image data, and it never constructs anything. Sentinel-Core asks Berth to parse an image; Berth responds with either a manifest or a structured failure. Core then validates the manifest and invokes `ConstructAddressSpace` itself. Berth holds no kernel capability and cannot map memory, so the worst a compromised Berth can return is a manifest, which Core and then the kernel each independently check.

The **manifest** is the linchpin of the split. It is deliberately designed to be trivially validatable: fixed-size records, no internal pointers, no recursive structures, no name resolution, no field whose interpretation requires parsing another field. It is closer to a relocation table than to a parsed ELF. Core's validation of a manifest should be obviously correct on inspection, in the way ELF parsing is obviously not.

The manifest carries a three-arm **execution-model discriminant** (`ProgramAbi`). The two stackless arms carry a root-frame descriptor (`root_frame_size`, `initial_state`); the stackful arms draw their per-process stack from the manifest's `stack` field and any TLS from `tls`. Each segment splits its **file size and memory size** so that ELF BSS zero-fill is expressible across every arm.

```rust
/// A fixed-shape description of an address space to be constructed.
/// Emitted by Berth, validated by Sentinel-Core, consumed by the kernel
/// constructor primitive. Contains no pointers and no nested variable-length
/// structure beyond bounded, fixed-record slices.
#[derive(Debug)]
pub struct Manifest {
    pub pid: ProcessId,
    pub epoch: Epoch,
    /// Execution model this image targets. Determines whether the constructor
    /// provisions a per-process stack (the stackful arms) or a root Frame (the
    /// stackless arms), and which producer's Frame layout poll_entry drives.
    pub abi: ProgramAbi,
    /// Entry point virtual address. For the stackless arms this is the state-0
    /// poll routine (copied verbatim into FrameHeader.poll_entry); for the
    /// stackful arms it is the ELF/VM entry. Must fall within an executable
    /// segment.
    pub entry_point: u64,
    /// Segments to map. Bounded in count by a system constant.
    pub segments: &'static [Segment],
    /// Relocations to apply. Bounded in count by a system constant.
    pub relocations: &'static [Relocation],
    /// Stack sizing for the stackful arms. Ignored for the stackless arms.
    pub stack: StackRequest,
    /// Thread-local-storage init template, if the image declares one (ELF
    /// PT_TLS). None for images without TLS. Relevant to the stackful arms.
    pub tls: Option<TlsTemplate>,
}

/// Selects the execution model and carries model-specific construction data.
/// Three arms; HalosRune is the single third arm, distinguished internally by a
/// RuneMode sub-discriminant. The richer arm collapses onto the memory
/// subsystem's two-way ExecModel (HALOS-MEMORY §4.8): the two Stackless cases
/// map to ExecModel::Stackless, the two Stackful cases to ExecModel::Stackful.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ProgramAbi {
    /// HALOS-native state machine — near-term primary. Stackless: the constructor
    /// allocates a root Frame of `root_frame_size` in the arena and resumes it at
    /// `initial_state`. No process stack. The Frame layout is produced by rustc
    /// coroutine lowering; poll_entry is native code.
    HalosNative { root_frame_size: u32, initial_state: u32 },
    /// Rune image — near-term primary. The single third arm. See RuneMode.
    HalosRune(RuneMode),
    /// System V AMD64 ELF — far-forward target. Stackful: segments at fixed VAs,
    /// a contiguous guard-bounded process stack, optional TLS, an arena/brk heap,
    /// and the System V initial process image written to the stack top. The
    /// parse/construct path is retained but dormant; the toolchain is not built
    /// in-house yet.
    SystemVAmd64,
}

/// How a Rune image is hosted. The two flavours differ in whether the
/// continuation is a serialisable Frame or the VM's process stack.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RuneMode {
    /// A Rune program transformed at compile time by the #[sentinelproc] macro
    /// into an explicit flat-state machine. Stackless: surviving state is one
    /// position-independent Frame, identical at the memory layer to HalosNative;
    /// poll_entry is a Runestick resume thunk. Rehydratable. Near-term primary.
    Stackless { root_frame_size: u32, initial_state: u32 },
    /// A plain Rune program run on the Runestick VM atop a persistent per-process
    /// stack. Live state is ordinary interpreter data; it is not captured and is
    /// cold-restarted. Near-term primary; exercises the persistent-stack path.
    Stackful,
}

#[derive(Copy, Clone, Debug)]
pub struct Segment {
    pub virt_addr: u64,
    /// Bytes copied verbatim from the source image starting at `source_offset`.
    pub file_size: u64,
    /// Total bytes mapped at `virt_addr`. The range [file_size, mem_size) is
    /// zero-filled (ELF BSS). Validity condition: mem_size >= file_size.
    pub mem_size: u64,
    /// Offset into the source image; the kernel copies, never executes,
    /// source bytes during construction.
    pub source_offset: u64,
    pub perms: SegmentPerms,
}

/// Permissions are drawn from a fixed legal set. W^X is enforced structurally:
/// no segment may be both writable and executable. There is no permission
/// value for an executable stack; an ELF requesting one is rejected (see
/// ParseError::ExecutableStackRejected).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SegmentPerms {
    ReadOnly,
    ReadWrite,
    ReadExecute,
}

/// Stack sizing for a stackful image.
#[derive(Copy, Clone, Debug)]
pub struct StackRequest {
    /// Requested usable stack size in bytes (from PT_GNU_STACK, or a system
    /// default when the program note is absent). Page-rounded by the
    /// constructor, which adds a GUARD page below. Ignored for the stackless arms.
    pub size: u64,
}

/// Thread-local-storage initialisation template (ELF PT_TLS).
#[derive(Copy, Clone, Debug)]
pub struct TlsTemplate {
    pub source_offset: u64, // init image offset in the source
    pub file_size: u64,     // bytes copied; remainder to mem_size is zero-filled
    pub mem_size: u64,
    pub align: u64,
}

#[derive(Copy, Clone, Debug)]
pub struct Relocation {
    pub at_virt_addr: u64,
    pub kind: RelocationKind,
    pub addend: i64,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum RelocationKind {
    Absolute64,
    Relative64,
}

#[derive(Debug)]
pub enum BerthCommand {
    ParseImage(ParseImage),
}

#[derive(Debug)]
pub struct ParseImage {
    pub pid: ProcessId,
    pub epoch: Epoch,
    /// Read-scoped reference to the image. Bounds Berth's access to exactly this
    /// image and nothing else, and is revoked automatically once the manifest is
    /// returned (at ParseImage completion).
    pub elf_image: Capability,
}

#[derive(Debug)]
pub enum BerthEvent {
    ImageParsed(ImageParsed),
    ParseFailed(ParseFailed),
}

#[derive(Debug)]
pub struct ImageParsed {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub manifest: &'static Manifest,
}

#[derive(Debug)]
pub struct ParseFailed {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub reason: ParseError,
}

#[derive(Debug)]
pub enum ParseError {
    InvalidElf,
    UnsupportedAbi,
    MalformedSegments,
    ResourceExhaustion,
    /// PT_INTERP present: dynamic linking is not hosted. Lifts when the
    /// user-space dynamic loader lands (forward target).
    UnsupportedDynamicLink,
    /// PT_GNU_STACK requests an executable stack, which W^X forbids.
    ExecutableStackRejected,
}
```

**How Berth recognises an arm.** Berth identifies which `ProgramAbi` an image targets from a `.note.halos` note section (`PT_NOTE` / `SHT_NOTE`) emitted by the toolchain — never from compiler IR and never from inspecting the segment bytes. The note is uniform across the rustc-coroutine producer (`HalosNative`) and the Rune-macro producer (`HalosRune(Stackless)`), so one note schema serves both stackless arms; Berth emits the matching discriminant and copies the root-frame descriptor through. This keeps Berth a pure parser with no knowledge of the execution model's internals and preserves the swap-the-parser property: a different parser emitting the same manifest changes nothing about Berth's (non-)privileges.

**`e_ident` acceptance and `EI_OSABI` policy.** For ELF inputs (the stackful System V arm and any ELF-wrapped HALOS image), Berth's accept predicate requires `ELFCLASS64`, `ELFDATA2LSB`, `EM_X86_64`, and an object type of `ET_EXEC` or `ET_DYN`; it applies an `EI_OSABI` policy that admits the HALOS OS-ABI value and the System V default and rejects others. Anything failing the predicate is `ParseError::InvalidElf` or `UnsupportedAbi`. Dynamic linking (`PT_INTERP`) and executable stacks (`PT_GNU_STACK` + execute) remain rejected as above.

Berth never maps memory, never creates a thread, and never activates execution. An `ImageParsed` event hands Core a manifest and nothing more. Construction occurs only when Core, having validated the manifest, invokes `ConstructAddressSpace`; execution occurs only when Core subsequently issues `ActivateProcess`. The path from "parsed" to "constructed" to "running" passes through two independent Core validations and two distinct kernel primitives, none of which Berth can reach.

Core's manifest validation additionally checks: `mem_size >= file_size` for every segment; that no segment's permissions are executable-and-writable; that, for the stackful arms, `stack.size` is within the system's stack bound and the image did not request an executable stack; that the two stackless arms carry a `root_frame_size` within the arena bound; and that `abi` is one Core is prepared to host. In this revision Core hosts `HalosNative` and both `HalosRune` flavours, and treats `SystemVAmd64` as constructible-but-dormant — accepted by the type surface and the constructor, but not emitted by the current toolchain.

### 5.5 Logic ↔ Core ABI

Sentinel-Logic cannot enact changes, only propose them. The Logic-to-Core ABI is therefore expressed as **requests**, which Core may validate and convert into kernel commands, or reject. It also carries the inbound `StartProgram` request by which a client asks the system to run a program.

```rust
/// A client (shell, service manager) asks Sentinel to start a program. Arrives
/// at Logic, which decides admissibility under policy and forwards to Core.
#[derive(Debug)]
pub struct StartProgram {
    /// Read-scoped reference to the program image Berth will parse.
    pub image: Capability,
    /// Policy-chosen resource envelope. Carried on the request; consumed by the
    /// constructor to size the synthesized arena (HALOS-MEMORY §7).
    pub budget: ResourceBudget,
    /// Advisory placement; the scheduler may ignore it.
    pub placement: PlacementHint,
}

/// The resource envelope a process is admitted under. This is policy (Logic
/// chooses it), not mechanism; the constructor consumes it to size synthesized
/// regions and the kernel enforces the resulting bounds.
#[derive(Copy, Clone, Debug)]
pub struct ResourceBudget {
    /// Sizes the constructor-synthesized HEAP/arena region. For a stackless
    /// process this backs the root Frame and all boxed sub-state; for a stackful
    /// process it is additionally the brk/heap.
    pub arena_bytes: u64,
    /// Process-stack size for the stackful arms; ignored for the stackless arms
    /// (which borrow a per-scheduler running stack instead).
    pub stack_bytes: u64,
    /// Upper bound on synthesized + mapped regions. Must be <= MAX_REGIONS.
    pub max_regions: u32,
}

#[derive(Copy, Clone, Debug)]
pub struct PlacementHint {
    /// Preferred scheduler core, advisory only. None leaves placement to the
    /// scheduler.
    pub preferred_core: Option<u32>,
}

#[derive(Debug)]
pub enum TopologyRequest {
    LinkProcesses(LinkProcesses),
    MonitorProcess(MonitorProcess),
    DefineRestartScope(DefineRestartScope),
    ProposeRestart(ProposeRestart),
    ProposeTeardown(ProposeTeardown),
}

#[derive(Debug)]
pub struct LinkProcesses {
    pub a: ProcessId,
    pub b: ProcessId,
}

#[derive(Debug)]
pub struct MonitorProcess {
    pub observer: ProcessId,
    pub target: ProcessId,
}

#[derive(Debug)]
pub struct DefineRestartScope {
    pub members: &'static [ProcessId],
    pub scope_id: u64,
}

#[derive(Debug)]
pub struct ProposeRestart {
    pub target: ProcessId,
    pub reason_hint: u32, // Opaque to Core; meaningful to Logic.
}

#[derive(Debug)]
pub struct ProposeTeardown {
    pub target: ProcessId,
    pub reason_hint: u32, // Opaque to Core; meaningful to Logic.
}
```

Core validates each request against the current topology and invariants, then either issues the corresponding kernel commands itself or refuses with a structured rejection. This is the key chokepoint that prevents a buggy or compromised Logic implementation — native or Rune-composed — from violating system invariants. The Rune bound-native functions `propose_restart` and `propose_teardown` (§4.4) marshal directly onto `ProposeRestart` and `ProposeTeardown`; a Rune policy reaches Core through exactly this surface and no other.

### 5.6 Message Transport Discipline

All ABI interactions are typed, fixed-shape, versioned, and copy-only. The three mechanisms of §3 (primitive, message, event) share this discipline. There is no shared memory between actors at the ABI layer. (Sentinel-Logic's internal lightweight processes may use zero-copy shared rings within Logic's own address space, but those are not part of this ABI.) Message-ABI traffic is addressed by capability handle, not by PID — possession of the capability (named by CSpace slot) is the authorisation, and the PID inside a message is the *subject* of the action rather than its authorisation. The Rust types in this section are descriptive of message shape; the `&'static` slices express copy-only, no-aliasing intent rather than a literal wire representation, and the canonical fixed-record encoding of §5.6.1 is assumed beneath them for actual transport, tracing, and replay.

### 5.6.1 Canonical Wire Encoding (Normative)

The ABI types serialise by a single canonical fixed-record encoding, so that a wire form and an in-memory form are structurally identical and the manifest in particular encodes without pointer chasing:

- Every newtype is `#[repr(transparent)]` over its integer and is encoded **little-endian**. Composite structs are encoded field-by-field in declaration order with no padding on the wire.
- A `&'static [T]` slice is encoded as a **bounded fixed-capacity array plus an in-band count**: the count (a `u32`) followed by exactly `count` encoded `T` records, with the capacity bounded by the relevant system constant (segment count, relocation count, capability-bundle size). There are no pointers on the wire, and the decoder reads a count and then a known number of fixed-size records — never a length-prefixed pointer chase.
- An `enum` is encoded as a `u32` discriminant followed by the encoded payload of the selected variant. `ProgramAbi` and `RuneMode` follow this rule, so the three-arm discriminant and the Rune sub-discriminant are each one `u32` on the wire.
- An `Option<T>` is encoded as a `u8` present/absent tag followed by the encoded `T` when present.

This encoding is what makes the manifest "closer to a relocation table than to a parsed ELF": Core's validator and the kernel's structural re-check both read it as a flat record, and the same bytes that travel the message ABI are the bytes the constructor consumes. The `manifest`-family types are gated behind a `privileged` build feature in `halos-abi` so that an ordinary application build cannot link the constructor-facing surface.

⸻

## 6. Lifecycle and Fault Handling

### 6.1 Program Start: A Walkthrough

A typical program start illustrates how the three components compose. A shell or service manager sends a `StartProgram` request to Sentinel, carrying a read-scoped image capability, a `ResourceBudget`, and a placement hint. Sentinel-Logic decides that the request is acceptable under current policy and forwards it to Sentinel-Core. Core reserves a fresh PID and epoch via `CreateProcess` — installing the process's identity capabilities, allocating no memory — and inserts a new node into the topology graph in the `Loading` state. Core sends `ParseImage` to Berth, passing the read-scoped capability for the image. Berth reads the `.note.halos` note, parses the image, and returns `ImageParsed` with a manifest carrying the matching `ProgramAbi` — by default one of the stackless arms (`HalosNative` or `HalosRune(Stackless)`), with its root-frame descriptor, the segments (each with its file and memory size), the entry point, and, for a stackful image, the stack requirement and any TLS template; it maps no memory and holds no kernel authority. Core validates the manifest against its structural and policy checks — segment bounds, `mem_size >= file_size`, W^X, root-frame or stack size within bound, entry point within an executable segment, resource caps — and, if it passes, invokes the kernel's `ConstructAddressSpace` primitive against the reserved `(pid, epoch)` with the manifest and the region/endpoint capabilities to install. The kernel performs its own cheap structural re-check and builds the address space atomically.

For a stackless process the constructor maps the segments at their fixed VAs (zero-filling BSS), synthesizes a `HEAP`/arena region sized from the `ResourceBudget`, allocates the root `Frame` and initialises it to its start state (`state = initial_state`, `poll_entry` derived from `entry_point`), and writes a `StartRecord` at the base of the arena carrying the heap bounds and the initial handle table — the handoff route a process with no stack image needs (HALOS-MEMORY §7; EXEC-MODEL §4.3). No process stack is created; running stacks belong to scheduler threads. For a stackful process the constructor instead provisions the contiguous guard-bounded stack, any TLS region, and the arena/brk heap, and writes the System V initial process image (plus halos-private auxv entries) to the stack top.

Core then issues `ActivateProcess` to the kernel, which admits the process to the scheduler. For a stackless arm, activation also **enqueues one proactive state-0 poll**, so the process runs its main body to its first await; `entry_endpoint` is where that first receive then parks, not the trigger for the first execution (EXEC-MODEL §4.2–§4.3). At no point does the new process request permission to execute, and at no point does any binary parser hold the authority to create memory. Parsing, construction, and activation are three separate steps guarded by three independent checks (Core's manifest validation, the kernel's structural re-check, and Core's pre-activation invariant check). There is no race between construction and activation, because the only path from "constructed" to "running" passes through an explicit Core-issued primitive invocation.

### 6.2 Fault Handling

When a fault occurs, the kernel detects it (page fault, illegal instruction, capability violation, endpoint fault) and stops the offending process before any further instruction executes. The kernel emits a `FaultNotification` to Sentinel-Core. Core marks the topology node `Crashed`, validates that the fault is consistent with the current epoch, and emits a derived event to Sentinel-Logic. Logic consults its policy — supervision tree, restart strategy, intensity counters — and decides whether to restart the process, restart a wider group, escalate to the parent, or give up. Logic returns a decision to Core as a `TopologyRequest` (typically `ProposeRestart` or `ProposeTeardown`). Core validates the request and, if a restart is warranted, re-drives the lifecycle through `Restarting`: it may reuse the existing manifest or request a fresh parse from Berth, validates the manifest, invokes `ConstructAddressSpace` for the new generation under a fresh epoch, rebinds capabilities and endpoints, and finally activates.

Restart semantics depend on the arm, and the execution model owns the detail (EXEC-MODEL §7). For a **stackful** process (`HalosRune(Stackful)`, or a promoted `SystemVAmd64`) this is a **cold restart** — a fresh stack is provisioned and execution resumes at the entry point, because a stackful process's previous live stack holds absolute addresses and is not rehydrated; any state that must survive the restart is held by Logic policy, not by the address space. For a **stackless** process (`HalosNative`, `HalosRune(Stackless)`) restart may rebuild at the start state with a fresh `Frame` or, once `Frame` capture and rehydration ship (a forward target, HALOS-MEMORY §12), **rehydrate** a previously captured `Frame` into the new arena — a copy plus a capability rebind rather than a stack walk, because the `Frame` is fixed-layout and position-independent. The topology is updated atomically.

Three properties of this flow are worth emphasising. First, the kernel never decides anything; it reports a fact and stops the offending process. Second, Sentinel never touches memory and never parses a binary; Core validates manifests and invokes primitives, Berth parses, and the kernel constructs. Third, the entire decision path is auditable — every transition is an explicit, typed, capability-bearing interaction, and the topology change is atomic.

### 6.3 Sentinel Itself Fails

If Sentinel-Logic faults, Sentinel-Core continues to relay kernel events but takes no autonomous supervision action; the system enters a degraded but safe mode in which already-running processes continue but new policy decisions are deferred. Logic can then be reconstructed by Core through the ordinary parse/validate/construct/activate lifecycle and reconnected via capability rebind. Because Logic is composed in Rune and compiled ahead of time, reconstructing or hot-swapping it ships a new compiled `Unit`, not source: a new `policy.rn` build is a new `Unit`, swapped under Core supervision through this same path, with no compiler or macro expander present on-device (EXEC-MODEL §5.4). The reconnect uses CSpace-slot rebinding, so no capability bits move through user memory.

If Sentinel-Core itself faults, the recursion that troubled earlier drafts is resolved honestly. Core cannot reconstruct itself, so the kernel's **Core-recovery primitive** does it. On a `SentinelFaultEvent`, the kernel constructs a fresh Core from a known-good boot image (held and measured at boot), installs Core's fixed capability set under a new Core epoch, and re-delivers any outstanding fault events to the new Core. Sentinel-Logic reconnects via capability rebind. The primitive makes no supervision decision — it performs one fixed operation, "rebuild Core from this image with these capabilities" — and it is acknowledged as a kernel-resident policy fragment rather than concealed behind an unspecified "recovery path." Kernel state — process table, address spaces, capabilities, epochs — remains valid throughout, because none of it was ever held by Sentinel.

### Kernel Events (Kernel → Sentinel)

```rust
#[derive(Debug)]
pub enum KernelEvent {
    Fault(FaultNotification),
    ProcessExited(ProcessExit),
    SentinelFault(SentinelFaultEvent),
}

#[derive(Debug)]
pub struct FaultNotification {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub fault: FaultKind,
    pub instruction_pointer: u64,
    pub timestamp: u64,
}

#[derive(Debug)]
pub enum FaultKind {
    PageFault,
    IllegalInstruction,
    CapabilityViolation,
    EndpointFault,
}

#[derive(Debug)]
pub struct ProcessExit {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub exit_code: i32,
}

/// Emitted if Sentinel-Core itself faults. The kernel does not interpret this;
/// it invokes the Core-recovery primitive, which reconstructs Core from the
/// known-good boot image with a fresh capability set, then re-delivers any
/// outstanding fault events to the new Core. Logic reconnects via capability
/// rebind. No kernel state is lost, because none of it was held by Sentinel.
#[derive(Debug)]
pub struct SentinelFaultEvent {
    pub fault: FaultKind,
    pub core_epoch: Epoch,
}
```

The kernel guarantees, for each `FaultNotification`, that the event is delivered exactly once, the offending process is no longer runnable, and no further instructions from that process execute before Sentinel responds. The kernel classifies every fault precisely; there is no catch-all "unknown" fault, because a fault the kernel cannot classify is a kernel bug rather than a reportable process event. The kernel reports facts and never interprets them: there is no `RecoverableFault` versus `FatalFault` distinction at this layer, because that distinction is policy. A running-stack or process-stack overflow into a `GUARD` region surfaces here as `FaultKind::PageFault` (HALOS-MEMORY §8; EXEC-MODEL §4.4).

⸻

## 7. Invariants and Their Enforcement

Four classes of invariant must hold at all times. The system's correctness rests on each being enforced mechanically rather than by convention.

**Structural invariants** state that no NodeID is dangling, no edge refers to a non-existent node, every group contains valid nodes, and every domain contains valid groups and nodes. These are enforced by Sentinel-Core, which is the sole writer of topology state.

**Isolation invariants** state that nodes in different domains cannot share capabilities unless explicitly allowed, and that IPC endpoints are domain-scoped. These are enforced by the kernel at capability-validation time, with Sentinel-Core ensuring that capability grants are correctly authored. A Rune VM in Logic or in a user-space process does not weaken these: it is isolated by the same MMU and capability boundaries as any process and is never itself a boundary.

**Transactional invariants** state that topology updates are atomic — either every part of an update lands or none does — and that failed updates roll back cleanly. These are enforced by Sentinel-Core's update discipline: each topology mutation is staged, validated, then committed as a single step, with the kernel commands it implies issued in an order that admits clean rollback.

**Temporal invariants** are enforced by the kernel through epochs. Every message carries the epoch of its subject; messages whose epoch does not match the current generation are rejected. A delayed message authored against a now-defunct generation of a process can never affect its successor, even though both share a PID.

⸻

## 8. Security Properties

The architecture delivers four security properties as consequences of its structure, not as features bolted on afterward.

The **attack surface is minimal** because the ABI is fixed, the interaction types are few, and the only component that parses arbitrary input — Berth — holds no kernel authority whatsoever, so a parser exploit yields a manifest that two independent validators (Core, then the kernel) reject rather than a constructed address space. The **confused-deputy class of attack is structurally absent** because every action requires a capability scoped to its target; no actor can be tricked into acting beyond its scope, and the one actor that touches dangerous input cannot be a deputy for memory at all. **Policy abuse is bounded** because supervision policy lives in user space and cannot escalate; the worst Sentinel-Logic can do is propose changes that Core then rejects. And the system is **auditable** because every state transition is an explicit, typed, capability-bearing interaction that can be logged, replayed, and model-checked.

This is also exactly why composing Logic in Rune is acceptable. The vendored Runestick VM joins **Logic's TCB only**, and a user-space Rune process's VM joins **only its own process's TCB**; neither enters Core's TCB or the kernel's. The blast radius of a wrong, slow, or compromised Logic was already bounded — the worst it can do is propose a change Core rejects — and a VM defect in Logic is contained by that same boundary, because authority does not live where the VM lives. The Rune layer's *entire* privileged reach is the four bound-native functions of §4.4, an audit surface that fits on one screen, with `cap_invoke` exposing only opaque CSpace slot indices the kernel validates rather than capability bits. TCB inflation is therefore confined to Sentinel-Logic and to individual Rune processes, each itself untrusted, replaceable, and kernel-isolated. This is the principal acknowledged cost of the v0.5.0 alignment, weighed openly against its gains: a real, named, inspectable, hot-swappable policy substrate, and a stronger structural fit for the rehydratable-continuation goal than the alternatives.

A useful comparison clarifies the design. Linux relies on syscalls and ambient authority and concentrates trust in a large kernel. seL4 uses capabilities and kernel-enforced policy, with a smaller trusted base. This design uses capabilities with *user-space-enforced supervision policy and kernel-enforced invariants*, pushing supervision trust outward while keeping in the kernel only two bounded structural primitives — manifest-driven construction and Core recovery — that have no honest home elsewhere. Where seL4 enforces spatial invariants (who can talk to whom), this design adds **temporal invariants** (when and in what generation), via epochs. Where Erlang/BEAM provides supervision trees inside a language runtime and trusts that runtime to isolate tenants, this design externalises the trees above a kernel that knows how to build and rebuild address spaces, and confines any language runtime to a single hardware-isolated process where it is never a trust boundary.

⸻

## 9. Verification Targets

The ABI is intended to be amenable to formal analysis. Several specific targets are within reach.

A TLA+ model of the process lifecycle, covering `Loading → Parsing → Validated → Constructed → Active → Running → {Crashed → Restarting} → Dead`, should establish that every reachable state has a valid epoch and that no two live processes share a `(PID, epoch)` pair. A capability-flow proof should establish that no capability ever flows to an actor outside the scope it was minted with, that no actor can extend the scope of a capability it holds, and that Berth never holds a capability that touches the kernel. A constructor-atomicity proof should establish that `ConstructAddressSpace` is all-or-nothing: no reachable state contains a partially-built address space, and a manifest that fails either validator results in no memory mutation.

A manifest-soundness proof should establish that any manifest accepted by Core's validator and the kernel's structural re-check describes a W^X-respecting, non-overlapping address space with an entry point inside an executable segment, with `mem_size >= file_size` for every segment; that a stackful-arm manifest (`HalosRune(Stackful)` or `SystemVAmd64`) yields a `ReadWrite`, guard-bounded process stack and no executable stack mapping; that a stackless-arm manifest (`HalosNative` or `HalosRune(Stackless)`) yields a root `Frame` of the declared size and no process stack; and that a manifest carrying a `ProgramAbi` Core is not prepared to host is rejected without memory mutation. A restart-liveness proof, for a given Logic policy, should establish that under bounded fault rates the system returns to a steady state in bounded time, including the case where the faulting component is Sentinel-Core and recovery runs through the kernel primitive. A crash-containment proof should establish that the failure domain of any single process is bounded by its containing Domain, and that no capability outside that Domain can be affected by the crash.

These are not promises of the current draft; they are the verification targets the ABI was shaped to admit.

⸻

## 10. Non-Goals

Several things are explicitly outside the scope of this design. POSIX compatibility is not a goal; the ABI is not a syscall surface and is not intended to be one. Backward compatibility across ABI versions is not promised; versioning fields exist to detect incompatibility, not to span it. Performance optimisation is not the primary axis of evaluation; correctness, minimality, and auditability are. A rich syscall interface is explicitly rejected — if a request is not expressible as a typed, capability-bearing message, it does not belong in the system.

Specific to this revision: promoting `SystemVAmd64` out of far-forward status (its toolchain is consumed, not built, and is deferred); dynamic linking (`PT_INTERP`) and executable stacks; on-device Rune compilation (the front-end stays on the build host); multiple threads per process; and any reliance on a `std`-only concurrency framework inside a process (the model is a single cooperative reactor per address space, EXEC-MODEL §5.2).

⸻

## 11. Summary

The system separates concerns and refuses to let them mix. The kernel is mechanism plus two bounded, explicitly-acknowledged structural primitives — it builds an address space from a validated manifest and rebuilds Core from a known-good image, and does nothing else policy-shaped. Berth is a parser without authority: it turns program images into execution-model-tagged manifests and touches no memory. Sentinel is a supervisor without execution privilege of its own: it validates manifests and proposals and invokes primitives, but holds the topology rather than the mechanism, with Core in native Rust as the privileged chokepoint and Logic composed in a vendored, hardware-isolated Rune substrate that can fail and be hot-swapped without touching the trusted base. Each component holds exactly the capabilities it needs and no more. Every action that crosses a boundary is typed, capability-authorised, and validated against an epoch.

The dual-then-triple execution model lives entirely in the manifest and the memory subsystem, not in the kernel's policy surface: the kernel's description is unchanged, because whether a process is a stackless state machine or a stackful image is something the constructor reads from a validated manifest, not something the kernel reasons about.

The result is a system in which failure is expected, survivable, and mechanically contained — in which the supervisor itself is supervisable, in which policy can evolve without rebuilding the trusted base, and in which the entire chain of authority for any action can be read off the message log.

Policy is never trusted. Mechanism is never clever. What the system is allowed to say is exactly, and only, what the ABI permits.

⸻

*End of Specification.*
