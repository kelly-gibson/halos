# EXEC-MODEL-SPEC

## The HALOS Execution Model: Program ABIs, the Stackless Frame, and the Rune-Composed Substrate

**Version:** 0.5.0 (Foundational Draft)
**Status:** Research-Grade Draft — drafted alongside the v0.5.0 corpus alignment; to be refined after it.
**Depends on:** SENTINEL-SPEC v0.5.0 (architecture, shared ABI types, manifest, constructor primitive, invocation convention), HALOS-MEMORY-SPEC v0.5.0 (regions, arena, `Frame`/`ProcessStack` types, the constructor's memory mechanics), RFD-03 (the Rune-in-Logic analysis this document commits), HALOS-Toolchain-Build-Target-Plan (the native-image note schema).
**Audience:** Engineers building the toolchain, the runtime crate, the scheduler hand-off, and the Logic substrate; reviewers evaluating the execution model against the architecture.

⸻

## 0. Status and Scope

This document is the **single authority on the HALOS execution model**. The architecture spec
(SENTINEL) and the memory spec (HALOS-MEMORY) carry the *ABI shapes* and the *memory structures*
that the execution model uses — the manifest and its `ProgramAbi` discriminant live in SENTINEL
§5.4, and the `Frame`, `ProcessStack`, `ResumeContext`, and `ExecModel` types live in
HALOS-MEMORY §4 — but the *model* itself, meaning which execution arms exist, what each one's
semantics are, how a program suspends and resumes, how a continuation is recovered, and where the
Rune substrate sits, is owned here. Those documents **point to this one** for execution-model
detail rather than duplicating it.

This is a foundational draft. It fixes the load-bearing decisions of the v0.5.0 alignment and is
deliberately written to be extended: the `#[sentinelproc]` macro contract (§5.3), the scheduler
hand-off (§4.4), and the rehydration mechanics (§7) each name the further specification work they
gate without yet exhausting it.

The v0.5.0 alignment is a deliberate, acknowledged trade. It prioritises development velocity
toward a minimal proof-of-concept by promoting the two execution arms whose runtimes can exist in
the near term — `HalosNative` and `HalosRune` — over the System V ELF arm, whose toolchain HALOS
does not yet build. It is a prototyping exploration and may be revised once a stable halos-native
toolchain lands. The trade and its costs are stated plainly throughout (§5, §8), in keeping with
the corpus discipline of acknowledging exceptions rather than smuggling them.

⸻

## 1. Purpose

A HALOS process is a unit of isolated execution that the kernel constructs from a validated
manifest, the scheduler runs, and Sentinel supervises. The execution model answers four questions
about that process, and this document answers each once, for every arm:

1. **What format is the program, and what does the constructor build for it?** (§2)
2. **What isolates one process from another?** (§3)
3. **How does the process suspend, resume, and start?** (§4, §5, §6)
4. **What survives a crash, and how is it recovered?** (§7)

Everything below sits beneath the constructor primitive (SENTINEL §5.3, HALOS-MEMORY §7): the
execution model describes what a *constructed and activated* address space does, not how it is
built — that is the memory subsystem's concern.

⸻

## 2. The Program ABI Set

HALOS recognises three program ABIs, carried as the `ProgramAbi` discriminant on the manifest
(SENTINEL §5.4). Two are near-term primary; one is a far-forward target. The discriminant is the
only thing the constructor needs in order to know what kind of address space to build — Berth, the
kernel, and Core never learn what a binary *format* is (the swap-the-parser property of SENTINEL
§2.1 holds across all three arms).

| `ProgramAbi` | Status | `ExecModel` | Continuation | Recovery |
|---|---|---|---|---|
| `HalosNative { root_frame_size, initial_state }` | **near-term primary** | `Stackless` | position-independent `Frame` in the arena | rehydrate |
| `HalosRune(RuneMode::Stackless { root_frame_size, initial_state })` | **near-term primary** | `Stackless` | position-independent flat-state `Frame` in the arena | rehydrate |
| `HalosRune(RuneMode::Stackful)` | near-term primary | `Stackful` | the VM's process stack | cold-restart |
| `SystemVAmd64` | **far-forward target** | `Stackful` | the process stack (absolute addresses) | cold-restart |

The richer `ProgramAbi` arm collapses onto the memory subsystem's two-way `ExecModel` discriminant
(HALOS-MEMORY §4.8), which records whether the suspended continuation lives on a per-process stack
(`Stackful`) or in a position-independent arena object (`Stackless`). The mixed state is
unrepresentable, in the same spirit as the W^X `Protection` enum.

### 2.1 Why Rune is one arm with two flavours

`HalosRune` is a single `ProgramAbi` arm — the *third* arm, alongside `HalosNative` and
`SystemVAmd64` — whose headline capability is a rehydratable continuation. It carries a sub-
discriminant, `RuneMode`, because a Rune program can be hosted in two ways:

- **`RuneMode::Stackful`** is a plain Rune program run on the vendored Runestick VM. Its live
  state is ordinary interpreter data spread across VM call frames; it is not captured, and it is
  cold-restarted. This is the simpler flavour, for programs that do not need a serialisable
  continuation.
- **`RuneMode::Stackless`** is a Rune program transformed at compile time by the `#[sentinelproc]`
  macro (§5.3) into an explicit flat-state machine whose entire surviving state at each suspension
  point is a single position-independent object in the arena. This is the headline flavour: it is
  rehydratable, and it is tailored for Sentinel-Logic's OTP-style serialisation.

### 2.2 The unification worth keeping

`HalosNative` and `HalosRune(RuneMode::Stackless)` are, at the level of the memory subsystem and
the scheduler, **the same execution model.** Both are `ExecModel::Stackless`; both park their
surviving state in a position-independent `Frame` (HALOS-MEMORY §4.6) in the arena; both borrow a
per-scheduler running stack while executing; both are rehydratable. They differ in exactly two
places:

- **What produces the `Frame` layout.** `HalosNative` reuses rustc's coroutine lowering (the
  toolchain extracts the computed maximum live set and emits it as a `PT_NOTE`, per Toolchain E0/E3).
  `HalosRune(Stackless)` reuses the `#[sentinelproc]` AST transform (§5.3), which hoists the
  surviving locals into one flat-state object.
- **What `FrameHeader.poll_entry` points at.** For `HalosNative` it is native code — the compiled
  state-machine poll routine. For `HalosRune(Stackless)` it is a Runestick resume thunk that drives
  the VM to the recorded flat state.

Because the kernel treats the `Frame` body as opaque bytes and interprets only its header
(HALOS-MEMORY §4.6), this unification costs nothing in the trusted base: one `Frame` abstraction,
one scheduler hand-off, one rehydration path, serving both arms. This is the central structural
economy of the v0.5.0 model and the reason adding a Rune arm did not multiply the runtime's
surface.

⸻

## 3. Isolation Model

Isolation between processes is supplied by the **kernel between hardware-isolated address spaces**,
never by a language runtime. This is the decision the architecture made in SENTINEL §4.3 when it
rejected the BEAM's language-level isolation in favour of four independent kernel-provided
isolations — memory (MMU), capability (handles and rights), failure (a crash cannot cascade), and
timing (scheduler guarantees) — and the v0.5.0 alignment preserves it across every arm.

**One VM per hardware-isolated address space.** A `HalosRune` process is one Runestick VM in its
own MMU-isolated address space, with its own capability set, its own arena, and its own scheduler
participation. The VM is present for *ergonomics and a serialisable continuation within* each
process; it is never the boundary *between* processes. This resolves the isolation-boundary
question that RFD-03 §6.2 left as an explicit gate (decision C-3) in favour of hardware isolation.
The cost — a VM instance per process rather than many programs sharing one VM — is accepted, and
is the price of keeping all four kernel isolations intact for Rune programs exactly as for native
ones.

The mechanism/policy split is visible at the isolation layer too. The kernel provides the **raw
physical mechanisms** of isolation and bounding: MMU-enforced address-space separation, strict
memory limits through the arena's bounded region (HALOS-MEMORY §4.5) and the per-process
`ResourceBudget` (SENTINEL §5.5) that sizes it, and instruction-budget CPU bounding through the
scheduler. What a program *does* with that bounded, isolated substrate — including, for the
stackless arms, how its surviving state is laid out and serialised — is policy, expressed at
compile time (§5.3). The kernel never interprets a program's internal structure; it isolates and
bounds it.

⸻

## 4. The Stackless Model (Near-Term Primary)

A stackless process compiles to a state machine whose live-across-suspension state lives in a
single bounded, fixed-layout `Frame` in the arena (HALOS-MEMORY §4.6). While it runs on a core it
borrows the **running stack** of the scheduler thread — a conventional contiguous System V stack,
reused across every process that thread runs. The stackless advantage — a serialisable, migratable
continuation — survives precisely because at a suspension point there is nothing live on the
borrowed running stack to capture; the entire surviving state is the position-independent `Frame`.

### 4.1 Suspension and resume

The canonical suspension point is a **message receive**. At that point the process writes its live
set into its `Frame`, advances `FrameHeader.state` to the resume cursor, and returns; the running
stack unwinds to its base, clean for the next process. To resume, the scheduler selects the
process, assigns the thread's running stack, reads `poll_entry` and `state` from the `Frame`
header, and calls the poll routine with the `Frame` reference. The process restores its live set
from the `Frame`, runs conventionally — arbitrary call depth, native calls, intact red zone — and
at its next suspension point writes back and returns again.

The only constraint is that a process may suspend at its own await points, not in the middle of a
synchronous (including foreign) call tree. This coincides with the actor model's receive semantics
and is not a practical limitation.

### 4.2 The entry triple: `entry_point`, `poll_entry`, `entry_endpoint`

These three are easy to conflate; the model fixes them once.

- **`entry_point`** is a manifest virtual address (SENTINEL §5.4). For a stackless arm it is the
  **state-0 poll routine**; the constructor copies it verbatim into `FrameHeader.poll_entry` when
  it initialises the root `Frame`.
- **`poll_entry`** is the `FrameHeader` field naming the state machine's resume routine — native
  code for `HalosNative`, a Runestick resume thunk for `HalosRune(Stackless)`.
- **`entry_endpoint`** is the `EndpointId` carried by `ActivateProcess` (SENTINEL §5.3). It is the
  endpoint the process's **first receive parks on** — *not* the trigger for the process's first
  execution.

### 4.3 Cold-start and the startup handoff

**Activation always enqueues the initial execution.** On `ActivateProcess`, the scheduler enqueues
**one proactive poll** of the state-0 `Frame`: the process runs its main body until the first
await. A program has work to do before its first receive (initialisation, registering, computing),
so the first poll is not gated on an incoming message. `entry_endpoint` is where the first
`endpoint_recv` then parks; the difference is observable to every program's startup, so it is
fixed here rather than left to the scheduler.

A stackless process has **no stack image**, so the System V auxv-on-stack handoff used by the
stackful arms (§6) does not apply. The same startup content must reach it by another route. The
content is shared across all arms: the process's `HEAP` region bounds (`start`, `len`) and its
initial capability/endpoint handle set, both of which the constructor already holds (HALOS-MEMORY
§7).

For the stackless arms the constructor writes a **`StartRecord`** at a known offset at the base of
the arena (the `HEAP` region), holding the heap bounds and the initial handle table. The `halos-rt`
entry glue reads it once at state-0 and never again. This form was chosen over a start-descriptor
argument to `poll_entry` so that the poll-entry signature stays byte-identical to the `FrameHeader`
contract (Toolchain E2.2), and over a side channel so that nothing is invented: every stackless
process has an arena, so every stackless process has a `StartRecord`. The exact `StartRecord`
layout is specified in HALOS-MEMORY §7 (the `HalosNative`/stackless arm); it is uniform across
`HalosNative` and `HalosRune(Stackless)`.

### 4.4 What the scheduler owns (pointer)

Register save and restore for a preempted process, running-stack provisioning at thread bring-up
(size = the deepest synchronous call tree including foreign code, a `STACK`-attributed region with
a `GUARD` page below `limit`, overflow surfaced as `FaultKind::PageFault` to Core), and the poll
driver and wake-up wiring belong to a **scheduler subsystem specification that does not yet exist**.
The program-start path silently depends on running-stack provisioning, so this document records the
dependency; the work is tracked, not specified here. Running stacks are **not** created during
construction (HALOS-MEMORY §7) — they are per-scheduler-thread and provisioned once.

⸻

## 5. The Rune-Composed Substrate

The Logic policy layer and the `HalosRune` user-space arm are both hosted on a vendored Runestick
VM. This section fixes how that VM is hosted and how a Rune program becomes a stackless, rehydratable
process. It commits RFD-03 Q1 (Logic in Rune) and the bounded form of Q2 (Rune as a third user-space
ABI arm) that the v0.5.0 alignment selected.

### 5.1 The runtime cut and the vendored band

Runestick is partitioned into four bands (RFD-03 §5.1); HALOS takes the VM core, takes the
front-end but runs it on the build host (§5.4), writes the host integration, and discards the
batteries-included modules:

| Band | Disposition |
|---|---|
| Core VM (`Vm`, `Unit`, value model, `rune-alloc` fallible collections) | **Vendor.** Compile `core` + `alloc`, `default-features = false`, allocator from `halos-rt`, `panic = abort`. |
| Compiler front-end (`prepare`, sources, diagnostics, macro expansion) | **Build-host only** (AOT, §5.4); not in any on-device TCB. |
| Host integration (executor, bound native module, Core bridge) | **Write.** Native Rust in Logic's harness / the user-space runtime. |
| `rune-modules` (file I/O, net, time-from-OS, http, process) | **Discard.** Replace selectively with `halos-abi`-backed natives; most are simply absent. |

Vendoring the VM is the single most consequential decision of the alignment, and it is bought at a
stated price: a dynamic-language VM is a large external codebase, and it runs against the project's
no-external-crates preference and its recruiter-legible-minimalism goal. That cost is accepted for
Logic and the Rune arm only; a from-scratch minimal native VM remains the documented fallback if
the dependency cost is later judged unacceptable (RFD-03 C-2). The fallible-allocation posture of
the vendored band is the compensating fit: allocation pressure surfaces as a Rune-level error the
policy can observe or that tears the VM down cleanly, with `panic = abort` as the crash-clean
backstop — graceful where possible, crash-clean where not, which is the let-it-crash model exactly.

### 5.2 The executor, supplied by `halos-rt`

Runestick is strictly single-threaded; its concurrency is async over one VM. That is a strength
here, not a step back: Logic is fundamentally an event loop over Core's event ABI, and an async VM
with cooperative suspension at `await` points *is* that event loop. The executor is **supplied by
the `halos-rt` vendored crate** — a minimal `no_std` cooperative reactor over the process arena
whose readiness sources are the kernel endpoints. The same reactor drives the poll loop for
stackless processes (§4). There is no multi-threaded work-stealing scheduler inside a process.

Concurrency between processes is kernel IPC (SENTINEL §3), not a shared-memory framework. No
crossbeam framework is introduced: `crossbeam-channel` and `crossbeam-deque` are `std`-only and do
not compile on `x86_64-unknown-halos`, and reaching for them between actors would bypass the
capability-mediated, epoch-checked boundary the trust model rests on. If profiling later proves a
specific intra-address-space lock-free need in the native harness, `crossbeam-queue`'s algorithm
(`no_std` + `alloc`) may be vendored as a single audited structure with its own ADR, never as a
framework.

### 5.3 The `#[sentinelproc]` macro: compiling Rune into a stackless state machine

This is the mechanism that turns a Rune program into a `HalosRune(RuneMode::Stackless)` process —
the realisation of "use macros to manipulate the AST at compile time to bake in stackless,
serialisable execution." Rune macros are authored as **native Rust** and run **at compile time**
over a `TokenStream` (RFD-03 §5.3); the macros that implement this transform are HALOS's own Rust
code, with full access to the compiler's infrastructure before the bytecode assembler ever runs.

The transform, as an attribute macro applied to a policy or program coroutine:

1. The developer writes `#[sentinelproc]` over an otherwise ordinary Rune `async`/generator
   function — standard authorship, no special control flow.
2. The compiler hands the function's entire token stream to the HALOS macro.
3. Instead of letting the Rune compiler generate stack-based call frames, local-variable offsets,
   and yield instructions, the macro dissects the function and rewrites the AST. The generated
   shape is an explicit flat-state enum — `state.init`, `state.waiting_for_msg`, `state.processing`,
   and so on — one variant per suspension region.
4. Every local that must survive a context switch is **hoisted out of the call-frame logic and
   packed into a single explicit state object** defined by the macro. The logic between yield points
   is extracted into isolated match arms that operate on that state object. The Runestick call-frame
   overhead is bypassed entirely for state persistence — the figure is flattening a pop-up book into
   a single page.
5. Execution flow becomes explicitly chunked by the compiler. Sentinel-Logic can extract a single
   flat state object, serialise it, pause it, or migrate it seamlessly.

The output is a Rune `Unit` whose surviving state at each suspension point is **one flat object** —
which is exactly the position-independent `Frame` of HALOS-MEMORY §4.6, with `FrameHeader.poll_entry`
pointing at the Runestick resume thunk and `FrameHeader.state` carrying the flat-state discriminant.
The macro runs **ahead of time on the build host** (§5.4), so neither the macro expander nor the
front-end joins any on-device TCB.

**This is the principle of separating mechanism and policy, applied to the execution model.** The
kernel provides the raw physical mechanisms — MMU isolation, strict memory limits through the arena
allocator, and instruction budgets for CPU bounding. The macro system provides the policy:
enforcing state-persistence and serialisation formats **at compile time**. The runtime never decides
how a continuation is laid out; the compiler did, before the program ever ran.

The macro contract — the precise flat-state enum shape, the state-object layout rules, the
serialisation format, and the mapping onto `FrameHeader`/`Frame` — is the principal piece of work
this foundational draft gates and does not yet exhaust. It is aligned with, and shares a `Frame`
model with, the rustc-coroutine note schema of Toolchain E0, so that one rehydration path serves
both stackless arms.

### 5.4 Ahead-of-time compilation

`policy.rn` and every `#[sentinelproc]` program are compiled to a Runestick `Unit` **on the build
host**; the on-device image embeds only the VM band. The front-end (including macro expansion) is
therefore not in any on-device TCB or image. Hot-swap ships a new `Unit`, not source: a new policy
or program is a new `Unit`, swapped under Core supervision via the existing "Logic faults / reconnect
via capability rebind" path (SENTINEL §6.3). On-device compilation — embedding the front-end so a
new `Unit` can be built live — is a documented later option, revisitable once the VM band is proven
and measured; it is not adopted now, because adopting it would pull the compiler and macro machinery
into Logic's TCB and image.

### 5.5 The synchronous handler over an async harness

`policy.rn` exposes a **synchronous** handler — `fn on_event(ev) -> Decision`. The async machinery
(awaiting Core endpoint readiness, cooperative suspension, the reactor loop) lives in the native
harness, not in policy authorship. The harness turns Core's fault-derived and `BerthEvent`-derived
events into Rune values, calls `on_event`, and turns the returned `Decision` back into a typed
`TopologyRequest` over the message ABI. This bounds executor complexity and keeps suspension-point
reasoning out of policy code. Over the single shared `endpoint_recv` trampoline (SENTINEL §5.3.1),
`halos-rt` exposes both a blocking `endpoint_recv` (for stackful programs) and a `Future`-based
`endpoint_recv` (for stackless programs), selected by the blocking/non-blocking flag. Whether policy
may later use `await` freely is deferred; the synchronous shape is the committed near-term surface.

### 5.6 The bound native surface is the complete privileged reach

The only native functions the Rune layer can reach are the Core message bridge (`propose_restart`,
`propose_teardown`), `cap_invoke` (CSpace slot-index invocation via `halos-abi`), and `trace`
(structured, auditable logging), plus the `invoke!` macro that wraps `cap_invoke` with a compile-time
CSpace-slot-bounds check. This FFI surface is the **entire** privileged reach of any Rune program,
it is enumerable on one screen, and it is **normative**: nothing else crosses from Rune into native
authority. The macro's static slot-bounds check turns a class of capability-misuse bug into a compile
error rather than a runtime fault, and it adds a *static* pre-check, never a new authority path —
authority remains an opaque slot index validated by the kernel at invocation.

⸻

## 6. The Stackful Model (Far-Forward Target)

A stackful process owns a conventional, contiguous, descending stack with an intact red zone, sized
at construction from the manifest's `StackRequest` and reclaimed in bulk at teardown
(HALOS-MEMORY §4.6). Unlike the per-scheduler running stack, this stack belongs to the process and
persists across suspension: a process blocked in IPC or preempted mid-execution keeps its live stack
and a saved register file. It is therefore not freely relocatable — the live stack holds absolute
return addresses, saved frame pointers, and pointers to stack locals — and a stackful continuation
is cold-restarted, never rehydrated.

Two arms are stackful. `SystemVAmd64` is statically linked System V AMD64 ELF: the **far-forward
target** of the v0.5.0 alignment, consumed from existing third-party toolchains rather than built
in-house, and the foreign-function-interop foundation when it is promoted. `HalosRune(RuneMode::
Stackful)` is a plain Rune program whose Runestick VM runs on a per-process stack; the Rune-level
state is interpreter data that is not captured. Both run ABI-conformant precompiled code natively at
arbitrary call depth.

The stackful startup handoff is the **System V initial process image** plus custom auxv entries in
a **halos-private `AT_` range** (chosen to avoid System V / illumos auxv collisions): the constructor
writes the heap `start`/`len` and the initial handles as auxv pairs into the image it already builds,
and the entry shim is a plain auxv walk (HALOS-MEMORY §7). This composes with the full-auxv forward
target and invents no side channel. Because `SystemVAmd64` is a far-forward target, the ELF segment-
parse and full-image construction are themselves forward work; the stackful Rune flavour exercises
the persistent-process-stack path in the near term.

⸻

## 7. Recovery Semantics

Recovery is per-arm, and it follows directly from where the continuation lives.

**Cold-restart (stackful arms — `SystemVAmd64`, `HalosRune(RuneMode::Stackful)`).** Restart is fresh
construction under a new epoch: a new stack is provisioned and execution resumes at the entry point.
The previous live stack is **not** rehydrated, because a stackful continuation holds absolute
addresses a fresh address space cannot reproduce. Any state that must survive a restart is the
responsibility of Sentinel-Logic policy (snapshots, supervisor-held state), not of the address space.

**Rehydrate (stackless arms — `HalosNative`, `HalosRune(RuneMode::Stackless)`).** Restart may rebuild
at the start state with a fresh `Frame`, or rehydrate a previously captured `Frame` into the new
arena. Rehydration is a copy plus a capability rebind — no stack walk, no pointer fix-up — because the
`Frame` is fixed-layout and position-independent (HALOS-MEMORY §4.6). A continuation is the `Frame`
plus the set of capabilities the process holds: the `state` discriminant is the resume cursor, the
flat live-variable set is the memory context, and held capabilities must be re-minted under the new
epoch on rehydration. Registers are not part of a suspended continuation, because the resume point is
the discriminant, not an instruction pointer into a preserved stack.

Only **suspended** frames are migratable and serialisable. A process preempted mid-execution — stopped
before reaching a suspension point — has a live running stack and a full register set in flight,
owned by the scheduler, and resumes locally. The serializable-continuation guarantee applies to the
suspended state, where there is nothing on the running stack to capture. `Frame` capture,
serialisation, and rehydration, and cross-thread process migration, are forward targets
(HALOS-MEMORY §12) defined for the stackless arms only; this document fixes their semantics, and the
memory subsystem and a future scheduler spec fix their mechanics.

⸻

## 8. TCB and Trust

The vendored Runestick VM joins **Logic's TCB only**, and — when the Rune user-space arm is used —
each user-space VM joins **only its own process's TCB**. It never enters Sentinel-Core's TCB or the
kernel's. This is the decisive structural fact and the reason hosting a dynamic-language VM is
acceptable. SENTINEL §4.2/§8 already bound the blast radius of a wrong, slow, or compromised Logic:
the worst Logic can do is propose changes Core then rejects. A VM defect in Logic is contained by the
same boundary that contains a policy bug — Core validates every request, holds every privileged
capability, and is the sole path to the kernel. A Rune VM cannot widen authority because authority
does not live where the VM lives.

TCB inflation is therefore restricted to Sentinel-Logic (itself an untrusted, replaceable module) and
to individual Rune user-space processes (each isolated by the kernel from every other). This is an
acknowledged trade for development velocity toward a minimal proof-of-concept, treated as a prototyping
exploration, and it may be revised pending completion of a stable halos-native toolchain. It is the
principal cost of the v0.5.0 alignment, weighed openly against the gains: a real, named, inspectable,
hot-swappable substrate that makes the spec's long-standing "replaceable, inspectable, hot-swappable"
promise for Logic real instead of aspirational, and a stronger structural fit for the rehydratable-
continuation goal than the alternatives.

⸻

## 9. Non-Goals and Forward Targets

**Out of scope for v0.5.0:**

- Promoting `SystemVAmd64` out of far-forward status. It is consumed, not built; the stackful Rune
  flavour exercises the persistent-stack path in the near term.
- A POSIX or hosted runtime, libc, or `std` port for HALOS. The runtime cut (§5.1) discards
  `rune-modules`; no `std` is implied or planned.
- On-device Rune compilation (§5.4); AOT only near-term.
- A crossbeam concurrency framework (§5.2).
- Multiple threads per process; the model is one execution context per process.

**Forward targets, shaped to drop in without disturbing the v0.5.0 surface:**

- The full `#[sentinelproc]` macro contract (§5.3): flat-state enum shape, state-object layout,
  serialisation format, and the `Frame`/note unification with the rustc-coroutine path.
- The scheduler subsystem specification (§4.4): register save/restore, running-stack provisioning,
  the stackless poll driver and wake-up wiring.
- `Frame` capture, serialisation, and rehydration, and cross-thread migration, for both stackless
  arms (§7; HALOS-MEMORY §12).
- Promotion of `SystemVAmd64` from far-forward to a first-class peer once the foreign-interop need
  is concrete, including PIE/load-bias addressing and ASLR (HALOS-MEMORY §12), a user-space dynamic
  loader for `PT_INTERP`, and full `argv`/`envp`/`auxv` population.
- On-device compilation and a richer async surface for policy authors (§5.4, §5.5), once the VM band
  is proven and measured.

⸻

*End of Specification.*
