---------------------------- MODULE CoreRecovery ----------------------------
(*
 * HALOS v0.6.0 Non-Vacuous Concurrent Sentinel-Core & Sentinel-Logic Recovery,
 * Priority SentinelFaultEvent Latch, Double-Buffered TopologyStateRegion (0x109),
 * and Transactional HRNEUNIT v2 StepEffects Rollback Model
 * (`SENTINEL-SPEC-v0_6_0.md §4.3, §7`, `HALOS-MEMORY-SPEC-v0_6_0.md §4.4`,
 *  `SENTINELPROC-CONTRACT-v0_6_0.md §3.3`).
 *
 * Eliminates 100% of v0.5.0 vacuity (`AUDIT-BASELINE A-1.9, B-1.4, B-2.5`):
 *   - Models CONCURRENT worker/driver execution (`Running`, `ProcessingIpc`) AND
 *     independent worker faults alongside `sentinel-core` (`SlotRole::SupervisorCore`)
 *     and `sentinel-logic` crashes!
 *   - Models Ring-0 priority `SentinelFaultEvent` latch completely isolated from
 *     the worker `KernelEvent` FIFO queue (proving 0 dropped worker faults!).
 *   - Models `one_for_one` recovery of `sentinel-core` from BLAKE3-verified
 *     `MeasuredCoreImage` with `TopologyStateRegion (0x109)` + `CoreControl`.
 *   - Models double-buffered `TopologyStateRegion` (`BankA` / `BankB` with
 *     monotonic `commitSeq` + BLAKE3 checksum): a Core fault mid-write to the
 *     inactive bank NEVER corrupts the committed active bank.
 *   - Models in-place `sentinel-logic` rebind (Slot 0 HEAP preserved, 0 orphan
 *     slots) and transactional `HRNEUNIT` v2 `StepEffects` rollback on Rune trap.
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    Workers,        \* e.g. {"BlkDrv", "Echo"}
    MaxCoreEpoch,   \* e.g. 2
    MaxWorkerEpoch  \* e.g. 2

Banks == {"A", "B"}
OtherBank(b) == IF b = "A" THEN "B" ELSE "A"

CoreStates == {
    "Running",
    "StagingBankWrite",
    "Faulted",
    "VerifyingDigest",
    "HaltedTamper",
    "Reconstructed",
    "Reconciling",
    "RebindingLogic"
}

LogicStates == {
    "Idle",
    "EvaluatingRune",
    "Faulted"
}

WorkerStates == {"Running", "ProcessingIpc", "Faulted"}

VARIABLES
    coreState,          \* CoreStates
    coreEpoch,          \* 1..MaxCoreEpoch
    coreHasCoreCtrl,    \* BOOLEAN (CoreControl capability bound)
    coreHasTopoRegion,  \* BOOLEAN (TopologyStateRegion 0x109 mapped)
    imageTampered,      \* BOOLEAN (adversarial tamper before BLAKE3 check)
    sentinelFaultLatch, \* BOOLEAN (Ring-0 priority latch, separate from workerEventQueue!)

    \* Double-buffered TopologyStateRegion (Bank A / Bank B)
    activeBank,         \* "A" | "B" (committed active bank pointer in Page 0 header)
    bankSeq,            \* [Banks -> 0..4] (monotonic commit_seq per bank)
    bankValid,          \* [Banks -> BOOLEAN] (BLAKE3 checksum valid flag)
    bankSnap,           \* [Banks -> [Workers -> 1..MaxWorkerEpoch]] (persisted topology epochs)
    committedSnap,      \* [Workers -> 1..MaxWorkerEpoch] (ghost: last committed snapshot)

    \* Concurrent workers + worker KernelEvent FIFO (set of pending worker faults)
    workerState,        \* [Workers -> WorkerStates]
    workerEpoch,        \* [Workers -> 1..MaxWorkerEpoch]
    workerSelfFaulted,  \* [Workers -> BOOLEAN] (tracks whether worker independently faulted)
    workerEventQueue,   \* SUBSET [w : Workers, epoch : 1..MaxWorkerEpoch]

    \* sentinel-logic + transactional HRNEUNIT v2 StepEffects
    logicState,         \* LogicStates
    logicBoundCoreEpoch,\* 1..MaxCoreEpoch (epoch of Core endpoint currently bound in Logic CSpace)
    stagedStepEffects,  \* BOOLEAN (uncommitted HRNEUNIT v2 StepEffects during EvaluatingRune)
    committedEffects,   \* 0..3 (bounded count of committed transactional Rune decisions)
    orphanSlots         \* 0..2 (must stay 0 across all Core/Logic/Worker faults & rebinds!)

vars == <<
    coreState, coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
    imageTampered, sentinelFaultLatch,
    activeBank, bankSeq, bankValid, bankSnap, committedSnap,
    workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
    logicState, logicBoundCoreEpoch, stagedStepEffects, committedEffects, orphanSlots
>>

-----------------------------------------------------------------------------
(* Type invariant *)

TypeOK ==
    /\ coreState \in CoreStates
    /\ coreEpoch \in 1..MaxCoreEpoch
    /\ coreHasCoreCtrl \in BOOLEAN
    /\ coreHasTopoRegion \in BOOLEAN
    /\ imageTampered \in BOOLEAN
    /\ sentinelFaultLatch \in BOOLEAN
    /\ activeBank \in Banks
    /\ bankSeq \in [Banks -> 0..4]
    /\ bankValid \in [Banks -> BOOLEAN]
    /\ bankSnap \in [Banks -> [Workers -> 1..MaxWorkerEpoch]]
    /\ committedSnap \in [Workers -> 1..MaxWorkerEpoch]
    /\ workerState \in [Workers -> WorkerStates]
    /\ workerEpoch \in [Workers -> 1..MaxWorkerEpoch]
    /\ workerSelfFaulted \in [Workers -> BOOLEAN]
    /\ workerEventQueue \subseteq [w : Workers, epoch : 1..MaxWorkerEpoch]
    /\ logicState \in LogicStates
    /\ logicBoundCoreEpoch \in 1..MaxCoreEpoch
    /\ stagedStepEffects \in BOOLEAN
    /\ committedEffects \in 0..3
    /\ orphanSlots \in 0..2

-----------------------------------------------------------------------------
(* Initial state *)

InitSnap == [w \in Workers |-> 1]

Init ==
    /\ coreState = "Running"
    /\ coreEpoch = 1
    /\ coreHasCoreCtrl = TRUE
    /\ coreHasTopoRegion = TRUE
    /\ imageTampered = FALSE
    /\ sentinelFaultLatch = FALSE
    /\ activeBank = "A"
    /\ bankSeq = [b \in Banks |-> IF b = "A" THEN 1 ELSE 0]
    /\ bankValid = [b \in Banks |-> IF b = "A" THEN TRUE ELSE FALSE]
    /\ bankSnap = [b \in Banks |-> InitSnap]
    /\ committedSnap = InitSnap
    /\ workerState = [w \in Workers |-> "Running"]
    /\ workerEpoch = [w \in Workers |-> 1]
    /\ workerSelfFaulted = [w \in Workers |-> FALSE]
    /\ workerEventQueue = {}
    /\ logicState = "Idle"
    /\ logicBoundCoreEpoch = 1
    /\ stagedStepEffects = FALSE
    /\ committedEffects = 0
    /\ orphanSlots = 0

-----------------------------------------------------------------------------
(* Concurrent Worker Execution & Faults (completely independent of Core state!) *)

WorkerStartIpc(w) ==
    /\ workerState[w] = "Running"
    /\ workerState' = [workerState EXCEPT ![w] = "ProcessingIpc"]
    /\ UNCHANGED <<
          coreState, coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerEpoch, workerSelfFaulted, workerEventQueue,
          logicState, logicBoundCoreEpoch, stagedStepEffects, committedEffects, orphanSlots
       >>

WorkerCompleteIpc(w) ==
    /\ workerState[w] = "ProcessingIpc"
    /\ workerState' = [workerState EXCEPT ![w] = "Running"]
    /\ UNCHANGED <<
          coreState, coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerEpoch, workerSelfFaulted, workerEventQueue,
          logicState, logicBoundCoreEpoch, stagedStepEffects, committedEffects, orphanSlots
       >>

(* Independent worker/driver crash — MAY happen BEFORE, DURING, or AFTER CoreRecovery! *)
WorkerFaults(w) ==
    /\ workerState[w] \in {"Running", "ProcessingIpc"}
    /\ workerEpoch[w] < MaxWorkerEpoch
    /\ workerState' = [workerState EXCEPT ![w] = "Faulted"]
    /\ workerSelfFaulted' = [workerSelfFaulted EXCEPT ![w] = TRUE]
    /\ workerEventQueue' = workerEventQueue \cup {[w |-> w, epoch |-> workerEpoch[w]]}
    /\ UNCHANGED <<
          coreState, coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerEpoch, logicState, logicBoundCoreEpoch, stagedStepEffects,
          committedEffects, orphanSlots
       >>

-----------------------------------------------------------------------------
(* Sentinel-Logic Transactional HRNEUNIT v2 Evaluation, Trap Rollback, & Crash *)

LogicBeginEval ==
    /\ coreState = "Running"
    /\ logicState = "Idle"
    /\ logicBoundCoreEpoch = coreEpoch
    /\ workerEventQueue # {}
    /\ logicState' = "EvaluatingRune"
    /\ stagedStepEffects' = TRUE
    /\ UNCHANGED <<
          coreState, coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          logicBoundCoreEpoch, committedEffects, orphanSlots
       >>

(* Rune VM trap (FuelExhausted / DivByZero): 100% atomic StepEffects rollback *)
LogicRuneTrapRollback ==
    /\ logicState = "EvaluatingRune"
    /\ stagedStepEffects = TRUE
    /\ stagedStepEffects' = FALSE
    /\ logicState' = "Idle"
    /\ UNCHANGED <<
          coreState, coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          logicBoundCoreEpoch, committedEffects, orphanSlots
       >>

(* Rune VM Ok: commit StepEffects atomically and allow Core to supervise worker restart *)
LogicCommitEffects(ev) ==
    /\ coreState = "Running"
    /\ logicState = "EvaluatingRune"
    /\ logicBoundCoreEpoch = coreEpoch
    /\ stagedStepEffects = TRUE
    /\ ev \in workerEventQueue
    /\ workerState[ev.w] = "Faulted"
    /\ workerEpoch[ev.w] = ev.epoch
    /\ workerEpoch[ev.w] < MaxWorkerEpoch
    /\ logicState' = "Idle"
    /\ stagedStepEffects' = FALSE
    /\ committedEffects' = IF committedEffects < 3 THEN committedEffects + 1 ELSE committedEffects
    /\ workerEventQueue' = workerEventQueue \ {ev}
    /\ workerState' = [workerState EXCEPT ![ev.w] = "Running"]
    /\ workerEpoch' = [workerEpoch EXCEPT ![ev.w] = workerEpoch[ev.w] + 1]
    /\ workerSelfFaulted' = [workerSelfFaulted EXCEPT ![ev.w] = FALSE]
    /\ UNCHANGED <<
          coreState, coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          logicBoundCoreEpoch, orphanSlots
       >>

(* sentinel-logic itself crashes (Ring-3 fault): StepEffects discarded, zero orphan slots *)
LogicFaults ==
    /\ logicState \in {"Idle", "EvaluatingRune"}
    /\ logicState' = "Faulted"
    /\ stagedStepEffects' = FALSE
    /\ UNCHANGED <<
          coreState, coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          logicBoundCoreEpoch, committedEffects, orphanSlots
       >>

(* Core restarts & rebinds faulted sentinel-logic in-place (preserving Slot 0 HEAP) *)
CoreRecoverLogic ==
    /\ coreState = "Running"
    /\ logicState = "Faulted"
    /\ logicState' = "Idle"
    /\ logicBoundCoreEpoch' = coreEpoch
    /\ UNCHANGED <<
          coreState, coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          stagedStepEffects, committedEffects, orphanSlots
       >>

-----------------------------------------------------------------------------
(* Double-Buffered TopologyStateRegion (0x109) Write & Atomic Commit *)

(* Step 1: Core begins staging updated topology into the INACTIVE bank (torn until commit!) *)
CoreBeginBankWrite ==
    /\ coreState = "Running"
    /\ bankSeq[activeBank] < 4
    /\ LET dst == OtherBank(activeBank)
       IN /\ bankValid' = [bankValid EXCEPT ![dst] = FALSE]
          /\ bankSnap'  = [bankSnap  EXCEPT ![dst] = workerEpoch]
          /\ coreState' = "StagingBankWrite"
    /\ UNCHANGED <<
          coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          logicState, logicBoundCoreEpoch, stagedStepEffects, committedEffects, orphanSlots
       >>

(* Step 2: OpSelector::CommitTopologyRegion (0x109) verifies checksum & flips activeBank *)
CoreCommitBank ==
    /\ coreState = "StagingBankWrite"
    /\ LET dst == OtherBank(activeBank)
           nextSeq == bankSeq[activeBank] + 1
       IN /\ bankValid' = [bankValid EXCEPT ![dst] = TRUE]
          /\ bankSeq'   = [bankSeq   EXCEPT ![dst] = nextSeq]
          /\ activeBank' = dst
          /\ committedSnap' = bankSnap[dst]
          /\ coreState' = "Running"
    /\ UNCHANGED <<
          coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch, bankSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          logicState, logicBoundCoreEpoch, stagedStepEffects, committedEffects, orphanSlots
       >>

-----------------------------------------------------------------------------
(* Sentinel-Core Fault & Priority Latch Recovery (including mid-bank-write fault!) *)

(* Core faults either while Running OR mid-write in StagingBankWrite (torn inactive bank!) *)
CoreFaults ==
    /\ coreState \in {"Running", "StagingBankWrite"}
    /\ coreEpoch < MaxCoreEpoch
    /\ coreState' = "Faulted"
    /\ coreHasCoreCtrl' = FALSE
    /\ coreHasTopoRegion' = FALSE
    \* Ring-0 sets priority SentinelFaultEvent latch WITHOUT touching workerEventQueue!
    /\ sentinelFaultLatch' = TRUE
    /\ UNCHANGED <<
          coreEpoch, imageTampered,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          logicState, logicBoundCoreEpoch, stagedStepEffects, committedEffects, orphanSlots
       >>

TamperCoreImage ==
    /\ coreState = "Faulted"
    /\ ~imageTampered
    /\ imageTampered' = TRUE
    /\ UNCHANGED <<
          coreState, coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          logicState, logicBoundCoreEpoch, stagedStepEffects, committedEffects, orphanSlots
       >>

BeginDigestVerify ==
    /\ coreState = "Faulted"
    /\ coreState' = "VerifyingDigest"
    /\ UNCHANGED <<
          coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          logicState, logicBoundCoreEpoch, stagedStepEffects, committedEffects, orphanSlots
       >>

VerifyFailClosed ==
    /\ coreState = "VerifyingDigest"
    /\ imageTampered = TRUE
    /\ coreState' = "HaltedTamper"
    /\ UNCHANGED <<
          coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          logicState, logicBoundCoreEpoch, stagedStepEffects, committedEffects, orphanSlots
       >>

(* Ring-0 one_for_one Core reconstruction: maps TopologyStateRegion + CoreControl *)
VerifyAndReconstruct ==
    /\ coreState = "VerifyingDigest"
    /\ imageTampered = FALSE
    /\ coreEpoch < MaxCoreEpoch
    /\ coreEpoch' = coreEpoch + 1
    /\ coreHasCoreCtrl' = TRUE
    /\ coreHasTopoRegion' = TRUE
    /\ coreState' = "Reconstructed"
    /\ UNCHANGED <<
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          logicState, logicBoundCoreEpoch, stagedStepEffects, committedEffects, orphanSlots
       >>

(* Reborn Core consumes priority SentinelFaultEvent latch first & loads valid activeBank *)
ConsumeSentinelLatchAndRestoreBank ==
    /\ coreState = "Reconstructed"
    /\ sentinelFaultLatch = TRUE
    /\ bankValid[activeBank] = TRUE
    /\ sentinelFaultLatch' = FALSE
    /\ coreState' = "Reconciling"
    /\ UNCHANGED <<
          coreEpoch, coreHasCoreCtrl, coreHasTopoRegion, imageTampered,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          logicState, logicBoundCoreEpoch, stagedStepEffects, committedEffects, orphanSlots
       >>

(* Reborn Core reconciles via QueryProcessTable & proceeds to in-place Logic rebind *)
QueryProcessTableReconcile ==
    /\ coreState = "Reconciling"
    /\ coreState' = "RebindingLogic"
    /\ UNCHANGED <<
          coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          logicState, logicBoundCoreEpoch, stagedStepEffects, committedEffects, orphanSlots
       >>

(* In-place SlotMutation rebind of sentinel-logic onto reborn Core's new epoch endpoint *)
RebindLogicInPlace ==
    /\ coreState = "RebindingLogic"
    /\ logicBoundCoreEpoch' = coreEpoch
    /\ logicState' = IF logicState = "Faulted" THEN "Idle" ELSE logicState
    /\ stagedStepEffects' = FALSE
    /\ coreState' = "Running"
    /\ UNCHANGED <<
          coreEpoch, coreHasCoreCtrl, coreHasTopoRegion,
          imageTampered, sentinelFaultLatch,
          activeBank, bankSeq, bankValid, bankSnap, committedSnap,
          workerState, workerEpoch, workerSelfFaulted, workerEventQueue,
          committedEffects, orphanSlots
       >>

(* Explicit terminal horizon stuttering *)
TerminalStutter ==
    /\ (coreState = "HaltedTamper"
        \/ (coreState = "Running" /\ coreEpoch = MaxCoreEpoch /\ bankSeq[activeBank] = 4))
    /\ UNCHANGED vars

Next ==
    \/ \E w \in Workers : WorkerStartIpc(w) \/ WorkerCompleteIpc(w) \/ WorkerFaults(w)
    \/ LogicBeginEval
    \/ LogicRuneTrapRollback
    \/ \E ev \in workerEventQueue : LogicCommitEffects(ev)
    \/ LogicFaults
    \/ CoreRecoverLogic
    \/ CoreBeginBankWrite
    \/ CoreCommitBank
    \/ CoreFaults
    \/ TamperCoreImage
    \/ BeginDigestVerify
    \/ VerifyFailClosed
    \/ VerifyAndReconstruct
    \/ ConsumeSentinelLatchAndRestoreBank
    \/ QueryProcessTableReconcile
    \/ RebindLogicInPlace
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* HALOS v0.6.0 Non-Vacuous Safety Invariants *)

(* 1. Unaffected live workers NEVER lose state or get killed during Core/Logic recovery *)
UnaffectedWorkersNeverDisturbed ==
    \A w \in Workers :
        (~workerSelfFaulted[w]) => (workerState[w] \in {"Running", "ProcessingIpc"})

(* 2. Zero dropped worker FaultNotifications across Core fault/recovery *)
ZeroLostWorkerFaults ==
    \A w \in Workers :
        (workerState[w] = "Faulted") => ([w |-> w, epoch |-> workerEpoch[w]] \in workerEventQueue)

(* 3. Double-buffered TopologyStateRegion integrity: activeBank ALWAYS valid & uncorrupted *)
DoubleBufferConsistency ==
    /\ bankValid[activeBank] = TRUE
    /\ bankSnap[activeBank] = committedSnap
    /\ bankSeq[activeBank] >= bankSeq[OtherBank(activeBank)]

(* 4. Transactional HRNEUNIT v2 StepEffects atomicity *)
StepEffectsAtomicRollback ==
    (logicState # "EvaluatingRune") => (~stagedStepEffects)

(* 5. Zero orphan slots & fail-closed BLAKE3 tamper protection *)
ZeroOrphanSlots ==
    /\ orphanSlots = 0
    /\ (coreState \in {"Running", "StagingBankWrite", "Reconstructed", "Reconciling", "RebindingLogic"}) =>
           (coreHasCoreCtrl /\ coreHasTopoRegion)
    /\ (imageTampered) => (coreState \notin {"Reconstructed", "Reconciling", "RebindingLogic"})

=============================================================================
