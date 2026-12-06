---------------------------- MODULE CoreRecovery ----------------------------
(*
 * HALOS v0.5.0 BLAKE3-Measured Sentinel-Core Fault Isolation & Live
 * Topology Reconciliation Model (SENTINEL-SPEC v0.5.0 §6.3, M2 Gate 4).
 *
 * Models:
 *   - Immutable boot-measured BLAKE3 digest over Sentinel-Core image + manifest
 *   - Ring-3 Core fault isolation without disturbing running sibling workers
 *   - Fail-closed BLAKE3 digest verification prior to Core reconstruction
 *   - Reconstruction at coreEpoch + 1 with fresh CR3 and CSpace
 *   - QueryProcessTable topology reconciliation restoring Core's authoritative view
 *   - WorkersUninterrupted safety invariant: live sibling workers stay live
 *     and keep their exact epochs across Core fault, verification, and recovery
 *   - Explicit terminal horizon stuttering so TLC completes with zero deadlocks
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    Workers,        \* Sibling worker PIDs, e.g. {"Berth", "Echo"}
    MaxCoreEpoch    \* Bounded Core epoch horizon, e.g. 3

CoreStates == {
    "Running",
    "Faulted",
    "VerifyingDigest",
    "HaltedTamper",
    "Reconstructed",
    "Reconciled"
}

VARIABLES
    coreState,          \* Current state of Sentinel-Core
    coreEpoch,          \* Monotonic Sentinel-Core epoch (1..MaxCoreEpoch)
    imageTampered,      \* Adversarial bit-flip flag on boot image
    workerLive,         \* [Workers -> BOOLEAN]
    workerEpoch,        \* [Workers -> 1..2]
    reconciledView      \* Core's reconciled view of live workers from QueryProcessTable

vars == <<coreState, coreEpoch, imageTampered, workerLive, workerEpoch, reconciledView>>

-----------------------------------------------------------------------------
(* Type invariant *)

TypeOK ==
    /\ coreState \in CoreStates
    /\ coreEpoch \in 1..MaxCoreEpoch
    /\ imageTampered \in BOOLEAN
    /\ workerLive \in [Workers -> BOOLEAN]
    /\ workerEpoch \in [Workers -> 1..2]
    /\ reconciledView \subseteq Workers

-----------------------------------------------------------------------------
(* Initial state: Core Epoch(1) Running with all sibling workers live *)

Init ==
    /\ coreState = "Running"
    /\ coreEpoch = 1
    /\ imageTampered = FALSE
    /\ workerLive = [w \in Workers |-> TRUE]
    /\ workerEpoch = [w \in Workers |-> 1]
    /\ reconciledView = Workers

-----------------------------------------------------------------------------
(* State transitions matching src/kernel/core_recovery.rs & src/kernel/init.rs *)

(* Ring-3 hardware fault inside Sentinel-Core (#PF / #UD / #GP) *)
CoreFaults ==
    /\ coreState \in {"Running", "Reconciled"}
    /\ coreEpoch < MaxCoreEpoch
    /\ coreState' = "Faulted"
    /\ reconciledView' = {}
    /\ UNCHANGED <<coreEpoch, imageTampered, workerLive, workerEpoch>>

(* Kernel Init invokes recover_sentinel_core: begins BLAKE3 verification *)
BeginDigestVerify ==
    /\ coreState = "Faulted"
    /\ coreState' = "VerifyingDigest"
    /\ UNCHANGED <<coreEpoch, imageTampered, workerLive, workerEpoch, reconciledView>>

(* Adversarial memory/flash tamper before BLAKE3 digest verification *)
TamperCoreImage ==
    /\ coreState = "Faulted"
    /\ ~imageTampered
    /\ imageTampered' = TRUE
    /\ UNCHANGED <<coreState, coreEpoch, workerLive, workerEpoch, reconciledView>>

(* BLAKE3 mismatch: fail closed immediately — NEVER reconstruct tampered Core *)
VerifyFailClosed ==
    /\ coreState = "VerifyingDigest"
    /\ imageTampered = TRUE
    /\ coreState' = "HaltedTamper"
    /\ UNCHANGED <<coreEpoch, imageTampered, workerLive, workerEpoch, reconciledView>>

(* BLAKE3 matches MeasuredCoreImage: reconstruct Core at coreEpoch + 1 *)
VerifyAndReconstruct ==
    /\ coreState = "VerifyingDigest"
    /\ imageTampered = FALSE
    /\ coreEpoch < MaxCoreEpoch
    /\ coreEpoch' = coreEpoch + 1
    /\ coreState' = "Reconstructed"
    /\ UNCHANGED <<imageTampered, workerLive, workerEpoch, reconciledView>>

(* Reconstructed Core executes OpSelector::QueryProcessTable and reconciles live workers *)
QueryAndReconcile ==
    /\ coreState = "Reconstructed"
    /\ reconciledView' = {w \in Workers : workerLive[w]}
    /\ coreState' = "Reconciled"
    /\ UNCHANGED <<coreEpoch, imageTampered, workerLive, workerEpoch>>

(* Explicit terminal horizon stuttering so TLC finishes cleanly with zero deadlocks *)
TerminalStutter ==
    /\ (coreState = "HaltedTamper" \/ (coreState \in {"Running", "Reconciled"} /\ coreEpoch = MaxCoreEpoch))
    /\ UNCHANGED vars

Next ==
    \/ CoreFaults
    \/ BeginDigestVerify
    \/ TamperCoreImage
    \/ VerifyFailClosed
    \/ VerifyAndReconstruct
    \/ QueryAndReconcile
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants *)

(* Sibling workers are NEVER killed or epoch-bumped by Core fault or Core recovery *)
WorkersUninterrupted ==
    /\ \A w \in Workers : workerLive[w] = TRUE
    /\ \A w \in Workers : workerEpoch[w] = 1

(* Fail-closed BLAKE3 guarantee: Core never enters Reconstructed/Reconciled if tampered *)
FailClosedOnTamper ==
    imageTampered => (coreState \notin {"Reconstructed", "Reconciled"})

(* Post-reconciliation completeness: reconciledView equals the live worker set *)
ReconciledMatchesKernel ==
    (coreState = "Reconciled") => (reconciledView = {w \in Workers : workerLive[w]})

=============================================================================
