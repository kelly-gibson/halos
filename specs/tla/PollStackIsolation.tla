------------------------ MODULE PollStackIsolation ------------------------
(*
 * HALOS v0.6.0 Option B Per-CPU PML4[255] CorePollStack Isolation, Cross-Core
 * Migration, xAPIC PollTimeout Watchdog, Mandatory PTE.D \/ Kernel-Dirty
 * Zero-Scrub, and QuiescentAwait-Only CaptureFrame (0x107) Model
 * (`EXEC-MODEL-SPEC-v0_6_0.md §1, §4.1-§4.5`, `HALOS-MEMORY-SPEC-v0_6_0.md §4.7-§4.8`,
 *  `src/arch/percpu.rs`, `src/arch/paging.rs`).
 *
 * Verifies:
 *   - `ZeroCrossProcessStackLeak`: No stackless process ever observes residual
 *     stack bytes written by another process/domain on the shared per-CPU
 *     `CorePollStack` physical frames (across both cooperative `PollPark` and
 *     asynchronous xAPIC `PollTimeout` preemption, and across core migration).
 *   - `Pml4Slot255Exclusive`: Each CPU maps `PML4[255]` for at most one live
 *     `StacklessPolling` process, and no process is mapped on two CPUs at once.
 *   - `ScrubOnExitInvariant`: Whenever `PML4[255]` is unmapped on core `c`,
 *     the physical `CorePollStack` frames are guaranteed zero-scrubbed and
 *     both `PTE.D` and `poll_stack_kernel_dirty` are cleared.
 *   - `CaptureFrameQuiescentOnly`: `OpSelector::CaptureFrame (0x107)` (`56 B`
 *     `CapturedFrameHeader` v2) succeeds strictly in `QuiescentAwait` (never
 *     in `Running` or `Suspended`) with `PML4[255]` unmapped on all CPUs.
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    Cpus,           \* e.g. {1, 2}
    Procs,          \* e.g. {"ProcA", "ProcB"} (distinct security domains)
    MaxEpoch        \* Bounded epoch horizon for capture/rehydrate, e.g. 2

ProcStates == {
    "Runnable",
    "StacklessPolling",
    "QuiescentAwait",
    "Suspended",
    "Faulted"
}

StackContents == {"Clean"} \cup Procs

VARIABLES
    procState,          \* [Procs -> ProcStates]
    procEpoch,          \* [Procs -> 1..MaxEpoch]
    procOnCpu,          \* [Procs -> Cpus \cup {0}] (0 = not currently executing)
    resumeState,        \* [Procs -> 0..2] (kernel FrameMeta.resume_state)

    \* Option B per-CPU PML4[255] CorePollStack physical state
    pml4_255,           \* [Cpus -> Procs \cup {"NONE"}]
    stackContent,       \* [Cpus -> StackContents] (whose bytes reside in CorePollStack RAM)
    pteDirty,           \* [Cpus -> BOOLEAN] (hardware PTE.D bit set by Ring-3 stack writes)
    kernelDirty,        \* [Cpus -> BOOLEAN] (PerCpu.poll_stack_kernel_dirty set by Ring-0 uaccess)

    \* Audit & CaptureFrame (0x107) tracking
    leakedRead,         \* BOOLEAN (TRUE iff a process ever read another process's stack residue)
    capturedValid,      \* [Procs -> BOOLEAN] (56 B CapturedFrameHeader v2 recorded)
    capturedAtState,    \* [Procs -> ProcStates \cup {"NONE"}] (state observed at CaptureFrame acceptance)
    rejectedCaptures    \* 0..2 (bounded count proving non-QuiescentAwait attempts are explored)

vars == <<
    procState, procEpoch, procOnCpu, resumeState,
    pml4_255, stackContent, pteDirty, kernelDirty,
    leakedRead, capturedValid, capturedAtState, rejectedCaptures
>>

-----------------------------------------------------------------------------
(* Type invariant *)

TypeOK ==
    /\ procState \in [Procs -> ProcStates]
    /\ procEpoch \in [Procs -> 1..MaxEpoch]
    /\ procOnCpu \in [Procs -> Cpus \cup {0}]
    /\ resumeState \in [Procs -> 0..2]
    /\ pml4_255 \in [Cpus -> Procs \cup {"NONE"}]
    /\ stackContent \in [Cpus -> StackContents]
    /\ pteDirty \in [Cpus -> BOOLEAN]
    /\ kernelDirty \in [Cpus -> BOOLEAN]
    /\ leakedRead \in BOOLEAN
    /\ capturedValid \in [Procs -> BOOLEAN]
    /\ capturedAtState \in [Procs -> ProcStates \cup {"NONE"}]
    /\ rejectedCaptures \in 0..2

-----------------------------------------------------------------------------
(* Initial state: clean per-CPU CorePollStacks, all processes Runnable *)

Init ==
    /\ procState = [p \in Procs |-> "Runnable"]
    /\ procEpoch = [p \in Procs |-> 1]
    /\ procOnCpu = [p \in Procs |-> 0]
    /\ resumeState = [p \in Procs |-> 0]
    /\ pml4_255 = [c \in Cpus |-> "NONE"]
    /\ stackContent = [c \in Cpus |-> "Clean"]
    /\ pteDirty = [c \in Cpus |-> FALSE]
    /\ kernelDirty = [c \in Cpus |-> FALSE]
    /\ leakedRead = FALSE
    /\ capturedValid = [p \in Procs |-> FALSE]
    /\ capturedAtState = [p \in Procs |-> "NONE"]
    /\ rejectedCaptures = 0

-----------------------------------------------------------------------------
(* Helper: mandatory PML4[255] unmap + (PTE.D \/ kernelDirty) zero-scrub + local INVPCID *)

ExitAndScrub(c, p, nextProcState, nextResume) ==
    /\ procState' = [procState EXCEPT ![p] = nextProcState]
    /\ procOnCpu' = [procOnCpu EXCEPT ![p] = 0]
    /\ resumeState' = [resumeState EXCEPT ![p] = nextResume]
    /\ pml4_255' = [pml4_255 EXCEPT ![c] = "NONE"]
    /\ IF pteDirty[c] \/ kernelDirty[c] THEN
           /\ stackContent' = [stackContent EXCEPT ![c] = "Clean"]
           /\ pteDirty' = [pteDirty EXCEPT ![c] = FALSE]
           /\ kernelDirty' = [kernelDirty EXCEPT ![c] = FALSE]
       ELSE
           /\ UNCHANGED <<stackContent, pteDirty, kernelDirty>>

-----------------------------------------------------------------------------
(* Transitions *)

(* Dispatch any Runnable stackless process onto ANY idle CPU (models core migration!) *)
DispatchPollOnCpu(p, c) ==
    /\ procState[p] = "Runnable"
    /\ procOnCpu[p] = 0
    /\ pml4_255[c] = "NONE"
    /\ procState' = [procState EXCEPT ![p] = "StacklessPolling"]
    /\ procOnCpu' = [procOnCpu EXCEPT ![p] = c]
    /\ pml4_255' = [pml4_255 EXCEPT ![c] = p]
    /\ UNCHANGED <<
          procEpoch, resumeState, stackContent, pteDirty, kernelDirty,
          leakedRead, capturedValid, capturedAtState, rejectedCaptures
       >>

(* Ring-3 poll_step writes secret locals to CorePollStack -> hardware sets PTE.D *)
UserWritesPollStack(p) ==
    /\ procState[p] = "StacklessPolling"
    /\ LET c == procOnCpu[p]
       IN /\ c \in Cpus
          /\ stackContent' = [stackContent EXCEPT ![c] = p]
          /\ pteDirty' = [pteDirty EXCEPT ![c] = TRUE]
    /\ UNCHANGED <<
          procState, procEpoch, procOnCpu, resumeState, pml4_255, kernelDirty,
          leakedRead, capturedValid, capturedAtState, rejectedCaptures
       >>

(* Ring-0 syscall (e.g. RecvMeta / validate_caller_write) writes into CorePollStack via
 * PHYS_MAP_BASE -> sets PerCpu.poll_stack_kernel_dirty even without user PTE.D! *)
KernelWritesPollStack(p) ==
    /\ procState[p] = "StacklessPolling"
    /\ LET c == procOnCpu[p]
       IN /\ c \in Cpus
          /\ stackContent' = [stackContent EXCEPT ![c] = p]
          /\ kernelDirty' = [kernelDirty EXCEPT ![c] = TRUE]
    /\ UNCHANGED <<
          procState, procEpoch, procOnCpu, resumeState, pml4_255, pteDirty,
          leakedRead, capturedValid, capturedAtState, rejectedCaptures
       >>

(* Adversarial Ring-3 read of uninitialized CorePollStack bytes checks for cross-domain residue *)
UserReadsPollStack(p) ==
    /\ procState[p] = "StacklessPolling"
    /\ LET c == procOnCpu[p]
       IN /\ c \in Cpus
          /\ IF stackContent[c] \notin {"Clean", p} THEN
                 leakedRead' = TRUE
             ELSE
                 UNCHANGED leakedRead
    /\ UNCHANGED <<
          procState, procEpoch, procOnCpu, resumeState,
          pml4_255, stackContent, pteDirty, kernelDirty,
          capturedValid, capturedAtState, rejectedCaptures
       >>

(* Cooperative OpSelector::PollPark (0x05): atomically transitions to QuiescentAwait + scrubs *)
PollPark(p, nextSt) ==
    /\ procState[p] = "StacklessPolling"
    /\ nextSt \in 1..2
    /\ LET c == procOnCpu[p]
       IN /\ c \in Cpus
          /\ ExitAndScrub(c, p, "QuiescentAwait", nextSt)
    /\ UNCHANGED <<procEpoch, leakedRead, capturedValid, capturedAtState, rejectedCaptures>>

(* Calibrated xAPIC PollTimeout watchdog preemption: faults runaway poll_step + scrubs *)
WatchdogPollTimeout(p) ==
    /\ procState[p] = "StacklessPolling"
    /\ LET c == procOnCpu[p]
       IN /\ c \in Cpus
          /\ ExitAndScrub(c, p, "Faulted", resumeState[p])
    /\ UNCHANGED <<procEpoch, leakedRead, capturedValid, capturedAtState, rejectedCaptures>>

(* Endpoint readiness wakes QuiescentAwait -> Runnable (free to migrate to ANY core!) *)
WakeQuiescent(p) ==
    /\ procState[p] = "QuiescentAwait"
    /\ procState' = [procState EXCEPT ![p] = "Runnable"]
    /\ UNCHANGED <<
          procEpoch, procOnCpu, resumeState,
          pml4_255, stackContent, pteDirty, kernelDirty,
          leakedRead, capturedValid, capturedAtState, rejectedCaptures
       >>

(* Administrative SuspendProcess on non-polling state (never valid for CaptureFrame!) *)
SuspendProc(p) ==
    /\ procState[p] \in {"Runnable", "QuiescentAwait"}
    /\ procState' = [procState EXCEPT ![p] = "Suspended"]
    /\ UNCHANGED <<
          procEpoch, procOnCpu, resumeState,
          pml4_255, stackContent, pteDirty, kernelDirty,
          leakedRead, capturedValid, capturedAtState, rejectedCaptures
       >>

ResumeSuspended(p) ==
    /\ procState[p] = "Suspended"
    /\ procState' = [procState EXCEPT ![p] = "Runnable"]
    /\ UNCHANGED <<
          procEpoch, procOnCpu, resumeState,
          pml4_255, stackContent, pteDirty, kernelDirty,
          leakedRead, capturedValid, capturedAtState, rejectedCaptures
       >>

(*
 * OpSelector::CaptureFrame (0x107) attempt across ANY process state:
 * Ring 0 accepts ONLY in QuiescentAwait (writing 56 B CapturedFrameHeader v2)
 * and rejects Suspended / StacklessPolling / Runnable / Faulted fail-closed!
 *)
AttemptCaptureFrame(p) ==
    IF procState[p] = "QuiescentAwait" THEN
        /\ ~capturedValid[p]
        /\ capturedValid' = [capturedValid EXCEPT ![p] = TRUE]
        /\ capturedAtState' = [capturedAtState EXCEPT ![p] = procState[p]]
        /\ UNCHANGED <<
              procState, procEpoch, procOnCpu, resumeState,
              pml4_255, stackContent, pteDirty, kernelDirty,
              leakedRead, rejectedCaptures
           >>
    ELSE
        /\ rejectedCaptures < 2
        /\ rejectedCaptures' = rejectedCaptures + 1
        /\ UNCHANGED <<
              procState, procEpoch, procOnCpu, resumeState,
              pml4_255, stackContent, pteDirty, kernelDirty,
              leakedRead, capturedValid, capturedAtState
           >>

(* Rehydrate captured process or cold-restart faulted process into Epoch + 1 *)
RestartOrRehydrate(p) ==
    /\ procEpoch[p] < MaxEpoch
    /\ (procState[p] = "Faulted" \/ (procState[p] = "QuiescentAwait" /\ capturedValid[p]))
    /\ procState' = [procState EXCEPT ![p] = "Runnable"]
    /\ procEpoch' = [procEpoch EXCEPT ![p] = procEpoch[p] + 1]
    /\ resumeState' = [resumeState EXCEPT ![p] = IF capturedValid[p] THEN resumeState[p] ELSE 0]
    /\ capturedValid' = [capturedValid EXCEPT ![p] = FALSE]
    /\ capturedAtState' = [capturedAtState EXCEPT ![p] = "NONE"]
    /\ UNCHANGED <<
          procOnCpu, pml4_255, stackContent, pteDirty, kernelDirty,
          leakedRead, rejectedCaptures
       >>

(* Explicit terminal horizon stuttering *)
TerminalStutter ==
    /\ \A p \in Procs : procState[p] = "Faulted" /\ procEpoch[p] = MaxEpoch
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Procs, c \in Cpus : DispatchPollOnCpu(p, c)
    \/ \E p \in Procs :
          \/ UserWritesPollStack(p)
          \/ KernelWritesPollStack(p)
          \/ UserReadsPollStack(p)
          \/ \E st \in 1..2 : PollPark(p, st)
          \/ WatchdogPollTimeout(p)
          \/ WakeQuiescent(p)
          \/ SuspendProc(p)
          \/ ResumeSuspended(p)
          \/ AttemptCaptureFrame(p)
          \/ RestartOrRehydrate(p)
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* HALOS v0.6.0 Option B CorePollStack Safety Invariants *)

(* 1. Zero cross-process/cross-domain stack-residue read is ever possible *)
ZeroCrossProcessStackLeak ==
    /\ ~leakedRead
    /\ \A c \in Cpus :
          (pml4_255[c] # "NONE") => (stackContent[c] \in {"Clean", pml4_255[c]})

(* 2. PML4[255] bijection: each running stackless process owns exactly 1 CorePollStack *)
Pml4Slot255Exclusive ==
    /\ \A c \in Cpus, p \in Procs :
          (pml4_255[c] = p) <=> (procState[p] = "StacklessPolling" /\ procOnCpu[p] = c)
    /\ \A c1, c2 \in Cpus :
          (c1 # c2 /\ pml4_255[c1] # "NONE") => (pml4_255[c1] # pml4_255[c2])

(* 3. Mandatory PTE.D \/ poll_stack_kernel_dirty zero-scrub invariant on every exit *)
ScrubOnExitInvariant ==
    \A c \in Cpus :
        (pml4_255[c] = "NONE") =>
            (stackContent[c] = "Clean" /\ ~pteDirty[c] /\ ~kernelDirty[c])

(* 4. CaptureFrame (0x107) only records snapshots from QuiescentAwait with PML4[255] unmapped *)
CaptureFrameQuiescentOnly ==
    /\ \A p \in Procs :
          capturedValid[p] => (capturedAtState[p] = "QuiescentAwait")
    /\ \A p \in Procs :
          (procState[p] = "QuiescentAwait") =>
              (procOnCpu[p] = 0 /\ \A c \in Cpus : pml4_255[c] # p)

=============================================================================
