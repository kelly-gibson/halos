----------------------- MODULE ConstructorAtomicity -----------------------
(*
 * HALOS v0.5.0 Atomic 8-Step Constructor & Stackless Rehydration Model
 * (HALOS-MEMORY-SPEC v0.5.0 §7, SENTINEL-SPEC v0.5.0 §5.3-§5.4).
 *
 * Models the real two-phase W^X construction protocol in crates/halos-mem:
 *   - Step 2: Pages are initially mapped `RW` (writable, non-executable) during
 *             image copying and static relocation application.
 *   - Step 4: `ResealSegment` transitions non-RW segments (`RW -> RX` or
 *             `RW -> RO`) BEFORE Step 6/8, never passing through `RWX`.
 *   - Step 6: Stackless continuation frame rehydration preserves `FrameHeader.state`
 *             while rebasing `FrameHeader.poll_entry`.
 *   - Step 8: Atomic commit publishes the fully resealed address space, or rolls
 *             back 100% of staged frames with zero leaks.
 *
 * Verifies:
 *   - FrameConservation: freeFrames + committedFrames + stagedFrames = TotalFrames
 *   - WXZeroSurvivor: no staged or committed page is ever `RWX`, and every
 *     committed page matches its manifest target permission (`RO`/`RW`/`RX`)
 *   - AtomicCommitOrRollback: committed state changes strictly in Step 8 (commit),
 *     and any failure before Step 8 leaves zero leaked frames and zero partial mappings
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    TotalFrames,        \* Total physical frame pool size, e.g. 8
    MaxPagesPerProc     \* Max pages staged for one address space, e.g. 3

PageIndices == 1..MaxPagesPerProc
TargetPerms == {"RO", "RW", "RX"}
PagePerms   == {"NONE", "RO", "RW", "RX", "RWX"}

Phases == {
    "Idle",
    "Validated",
    "StagingPages",
    "Resealing",
    "WritingRehydratedFrame",
    "Committed",
    "RollingBack"
}

VARIABLES
    phase,              \* Current constructor phase
    freeFrames,         \* Available frames in FrameAllocator
    stagedFrames,       \* Frames claimed by current unpublished AddressSpace
    committedFrames,    \* Frames owned by committed live ProcessMemory
    targetPerm,         \* [PageIndices -> TargetPerms]: manifest final W^X rights
    stagedPerm,         \* [PageIndices -> PagePerms]: live staging PTE rights (Step 2 RW -> Step 4 reseal)
    committedPerm,      \* [PageIndices -> PagePerms]: live committed PTE rights
    targetPages,        \* Number of pages required by current ConstructRequest
    rehydrateMode,      \* TRUE iff initial_frame = Some(captured)
    capturedState,      \* Captured FrameHeader.state (0 = cold, >0 = rehydrated)
    committedState      \* Live FrameHeader.state in committed ProcessMemory

vars == <<
    phase, freeFrames, stagedFrames, committedFrames,
    targetPerm, stagedPerm, committedPerm, targetPages,
    rehydrateMode, capturedState, committedState
>>

NonePerms == [p \in PageIndices |-> "NONE"]

-----------------------------------------------------------------------------
(* Type invariant *)

TypeOK ==
    /\ phase \in Phases
    /\ freeFrames \in 0..TotalFrames
    /\ stagedFrames \in 0..TotalFrames
    /\ committedFrames \in 0..TotalFrames
    /\ targetPerm \in [PageIndices -> TargetPerms]
    /\ stagedPerm \in [PageIndices -> PagePerms]
    /\ committedPerm \in [PageIndices -> PagePerms]
    /\ targetPages \in 0..MaxPagesPerProc
    /\ rehydrateMode \in BOOLEAN
    /\ capturedState \in 0..3
    /\ committedState \in 0..3

-----------------------------------------------------------------------------
(* Initial state: all frames free, no committed process *)

Init ==
    /\ phase = "Idle"
    /\ freeFrames = TotalFrames
    /\ stagedFrames = 0
    /\ committedFrames = 0
    /\ targetPerm = [p \in PageIndices |-> "RW"]
    /\ stagedPerm = NonePerms
    /\ committedPerm = NonePerms
    /\ targetPages = 0
    /\ rehydrateMode = FALSE
    /\ capturedState = 0
    /\ committedState = 0

-----------------------------------------------------------------------------
(* 8-step atomic constructor state machine *)

BeginConstruct(pages, perms, isRehydrate, capState) ==
    /\ phase = "Idle"
    /\ committedFrames = 0
    /\ pages \in 1..MaxPagesPerProc
    /\ perms \in [PageIndices -> TargetPerms]
    /\ isRehydrate \in BOOLEAN
    /\ capState \in (IF isRehydrate THEN 1..3 ELSE {0})
    /\ phase' = "Validated"
    /\ targetPages' = pages
    /\ targetPerm' = perms
    /\ stagedPerm' = NonePerms
    /\ rehydrateMode' = isRehydrate
    /\ capturedState' = capState
    /\ UNCHANGED <<freeFrames, stagedFrames, committedFrames, committedPerm, committedState>>

(* Step 2-3: Claim & zero next frame and map temporarily as RW for image copy & relocations *)
StageOnePageRW ==
    /\ phase \in {"Validated", "StagingPages"}
    /\ stagedFrames < targetPages
    /\ freeFrames > 0
    /\ LET nextPage == stagedFrames + 1
       IN /\ freeFrames' = freeFrames - 1
          /\ stagedFrames' = nextPage
          /\ stagedPerm' = [stagedPerm EXCEPT ![nextPage] = "RW"]
          /\ phase' = IF nextPage = targetPages THEN "Resealing" ELSE "StagingPages"
    /\ UNCHANGED <<committedFrames, targetPerm, committedPerm, targetPages, rehydrateMode, capturedState, committedState>>

(* Step 4: Reseal one staged RW page to its manifest final RO or RX permission (clearing W) *)
ResealSegment(p) ==
    /\ phase = "Resealing"
    /\ p \in 1..targetPages
    /\ stagedPerm[p] = "RW"
    /\ targetPerm[p] \in {"RO", "RX"}
    /\ stagedPerm' = [stagedPerm EXCEPT ![p] = targetPerm[p]]
    /\ UNCHANGED <<
          phase, freeFrames, stagedFrames, committedFrames,
          targetPerm, committedPerm, targetPages,
          rehydrateMode, capturedState, committedState
       >>

(* OOM, relocation, or reseal failure during staging/resealing triggers atomic rollback *)
TriggerStagingFailure ==
    /\ phase \in {"Validated", "StagingPages", "Resealing"}
    /\ phase' = "RollingBack"
    /\ UNCHANGED <<
          freeFrames, stagedFrames, committedFrames,
          targetPerm, stagedPerm, committedPerm, targetPages,
          rehydrateMode, capturedState, committedState
       >>

(* Step 6: Proceed to rehydration frame copy ONLY once EVERY staged page matches targetPerm *)
ApplyRehydrationFrame ==
    /\ phase = "Resealing"
    /\ stagedFrames = targetPages
    /\ \A p \in 1..targetPages : stagedPerm[p] = targetPerm[p]
    /\ phase' = "WritingRehydratedFrame"
    /\ UNCHANGED <<
          freeFrames, stagedFrames, committedFrames,
          targetPerm, stagedPerm, committedPerm, targetPages,
          rehydrateMode, capturedState, committedState
       >>

(* Step 8: Atomic commit into ProcessMemoryTable *)
CommitAddressSpace ==
    /\ phase = "WritingRehydratedFrame"
    /\ stagedFrames = targetPages
    /\ \A p \in 1..targetPages : stagedPerm[p] = targetPerm[p]
    /\ committedFrames' = stagedFrames
    /\ stagedFrames' = 0
    /\ committedPerm' = stagedPerm
    /\ stagedPerm' = NonePerms
    /\ committedState' = IF rehydrateMode THEN capturedState ELSE 0
    /\ phase' = "Committed"
    /\ UNCHANGED <<freeFrames, targetPerm, targetPages, rehydrateMode, capturedState>>

(* Step 8 abort_commit: failure at commit transitions to full rollback *)
AbortCommit ==
    /\ phase = "WritingRehydratedFrame"
    /\ phase' = "RollingBack"
    /\ UNCHANGED <<
          freeFrames, stagedFrames, committedFrames,
          targetPerm, stagedPerm, committedPerm, targetPages,
          rehydrateMode, capturedState, committedState
       >>

(* Rollback reclaims 100% of staged frames one-by-one back to FrameAllocator *)
RollbackStep ==
    /\ phase = "RollingBack"
    /\ stagedFrames > 0
    /\ stagedPerm' = [stagedPerm EXCEPT ![stagedFrames] = "NONE"]
    /\ stagedFrames' = stagedFrames - 1
    /\ freeFrames' = freeFrames + 1
    /\ UNCHANGED <<
          phase, committedFrames, targetPerm, committedPerm,
          targetPages, rehydrateMode, capturedState, committedState
       >>

FinishRollback ==
    /\ phase = "RollingBack"
    /\ stagedFrames = 0
    /\ phase' = "Idle"
    /\ stagedPerm' = NonePerms
    /\ targetPages' = 0
    /\ UNCHANGED <<freeFrames, stagedFrames, committedFrames, targetPerm, committedPerm, rehydrateMode, capturedState, committedState>>

(* DestroyProcess reclaims 100% of committed frames cleanly *)
DestroyCommitted ==
    /\ phase = "Committed"
    /\ freeFrames' = freeFrames + committedFrames
    /\ committedFrames' = 0
    /\ committedPerm' = NonePerms
    /\ committedState' = 0
    /\ targetPages' = 0
    /\ phase' = "Idle"
    /\ UNCHANGED <<stagedFrames, targetPerm, stagedPerm, rehydrateMode, capturedState>>

Next ==
    \/ \E pages \in 1..MaxPagesPerProc, perms \in [PageIndices -> TargetPerms],
          isReh \in BOOLEAN, st \in 0..3 :
          BeginConstruct(pages, perms, isReh, st)
    \/ StageOnePageRW
    \/ \E p \in PageIndices : ResealSegment(p)
    \/ TriggerStagingFailure
    \/ ApplyRehydrationFrame
    \/ CommitAddressSpace
    \/ AbortCommit
    \/ RollbackStep
    \/ FinishRollback
    \/ DestroyCommitted

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants *)

(* Exact physical frame conservation at EVERY single transition step *)
FrameConservation ==
    freeFrames + stagedFrames + committedFrames = TotalFrames

(* Non-tautological W^X zero-survivor verification: no staged or committed page
 * ever holds RWX, and every committed page has been resealed to its exact final
 * W^X targetPerm (RO, RW, or RX) with zero writable-and-executable survivors *)
WXZeroSurvivor ==
    /\ \A p \in PageIndices : stagedPerm[p] # "RWX"
    /\ \A p \in PageIndices : committedPerm[p] # "RWX"
    /\ (phase = "Committed") =>
          /\ \A p \in 1..targetPages :
                /\ committedPerm[p] = targetPerm[p]
                /\ committedPerm[p] \in {"RO", "RW", "RX"}
          /\ \A p \in PageIndices :
                (p > targetPages) => (committedPerm[p] = "NONE")

(* Atomicity: outside Committed, zero committed frames exist; in Idle, zero staged frames exist *)
AtomicCommitOrRollback ==
    /\ (phase # "Committed") => (committedFrames = 0 /\ committedPerm = NonePerms)
    /\ (phase = "Idle") => (stagedFrames = 0 /\ committedFrames = 0 /\ stagedPerm = NonePerms)
    /\ (phase = "Committed" /\ rehydrateMode) => (committedState = capturedState /\ committedState > 0)

=============================================================================
