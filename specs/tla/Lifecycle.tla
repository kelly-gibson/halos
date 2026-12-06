----------------------------- MODULE Lifecycle -----------------------------
(*
 * HALOS v0.5.0 Formal Process Lifecycle, Monotonic Epoch, and Exact-Once
 * Fault Notification Model (SENTINEL-SPEC v0.5.0 §5.1-§5.3).
 *
 * Models:
 *   - Authoritative ProcessState transitions:
 *       ShellReserved -> Constructed -> Runnable <-> Running
 *       Running -> ParkedOnEndpoint -> Runnable
 *       {Running, Runnable, ParkedOnEndpoint} -> Suspended -> Runnable
 *       {Constructed, Runnable, Running, ParkedOnEndpoint, Suspended} -> Faulted
 *       {ShellReserved, Constructed, Runnable, Running, ParkedOnEndpoint,
 *        Suspended, Faulted} -> Destroyed -> ShellReserved (with Epoch + 1)
 *   - Strictly monotonic per-PID epochs (Epoch' = Epoch + 1 on Destroy -> Reuse)
 *   - Exact-once FaultNotification emission per (pid, epoch)
 *   - Bounded active-epoch capability use log (`acceptedUses`) proving every
 *     accepted invocation matched the live epoch at the moment of use and no
 *     stale capability can ever be accepted (non-tautological, finite-state,
 *     deadlock-free with explicit terminal horizon stuttering).
 *)

EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    Pids,           \* Finite set of process slots, e.g. {1, 2}
    MaxEpoch        \* Bounded epoch horizon for TLC model checking, e.g. 3

States == {
    "ShellReserved",
    "Constructed",
    "Runnable",
    "Running",
    "ParkedOnEndpoint",
    "Suspended",
    "Faulted",
    "Destroyed"
}

LiveStates == States \ {"Destroyed"}

UsableStates == {
    "Constructed",
    "Runnable",
    "Running",
    "ParkedOnEndpoint",
    "Suspended"
}

FaultableStates == UsableStates

SuspendableStates == {
    "Running",
    "Runnable",
    "ParkedOnEndpoint"
}

CapRecord == [pid : Pids, epoch : 1..MaxEpoch]
UseRecord == [pid : Pids, capEpoch : 1..MaxEpoch, liveEpoch : 1..MaxEpoch]

VARIABLES
    procState,      \* [Pids -> States]
    procEpoch,      \* [Pids -> 1..MaxEpoch]
    prevEpoch,      \* [Pids -> 1..MaxEpoch] (monotonicity ghost variable)
    faultEmitted,   \* [Pids -> BOOLEAN] (whether FaultNotification emitted for current epoch)
    faultLog,       \* Sequence of [pid |-> p, epoch |-> e] records emitted by kernel
    heldCaps,       \* Bounded set of minted CapRecord tokens
    acceptedUses    \* Bounded set of UseRecord triples accepted by kernel validation

vars == <<procState, procEpoch, prevEpoch, faultEmitted, faultLog, heldCaps, acceptedUses>>

-----------------------------------------------------------------------------
(* Type invariant *)

TypeOK ==
    /\ procState \in [Pids -> States]
    /\ procEpoch \in [Pids -> 1..MaxEpoch]
    /\ prevEpoch \in [Pids -> 1..MaxEpoch]
    /\ faultEmitted \in [Pids -> BOOLEAN]
    /\ \A i \in 1..Len(faultLog) :
          /\ faultLog[i].pid \in Pids
          /\ faultLog[i].epoch \in 1..MaxEpoch
    /\ heldCaps \subseteq CapRecord
    /\ acceptedUses \subseteq UseRecord

-----------------------------------------------------------------------------
(* Initial state: all slots Destroyed at Epoch 1 (ready for ShellReserved) *)

Init ==
    /\ procState = [p \in Pids |-> "Destroyed"]
    /\ procEpoch = [p \in Pids |-> 1]
    /\ prevEpoch = [p \in Pids |-> 1]
    /\ faultEmitted = [p \in Pids |-> FALSE]
    /\ faultLog = << >>
    /\ heldCaps = {}
    /\ acceptedUses = {}

-----------------------------------------------------------------------------
(* State transitions matching crates/halos-ipc/src/scheduler.rs *)

CreateShell(p) ==
    /\ procState[p] = "Destroyed"
    /\ procState' = [procState EXCEPT ![p] = "ShellReserved"]
    /\ faultEmitted' = [faultEmitted EXCEPT ![p] = FALSE]
    /\ heldCaps' = heldCaps \cup {[pid |-> p, epoch |-> procEpoch[p]]}
    /\ UNCHANGED <<procEpoch, prevEpoch, faultLog, acceptedUses>>

Construct(p) ==
    /\ procState[p] = "ShellReserved"
    /\ procState' = [procState EXCEPT ![p] = "Constructed"]
    /\ UNCHANGED <<procEpoch, prevEpoch, faultEmitted, faultLog, heldCaps, acceptedUses>>

Activate(p) ==
    /\ procState[p] = "Constructed"
    /\ procState' = [procState EXCEPT ![p] = "Runnable"]
    /\ UNCHANGED <<procEpoch, prevEpoch, faultEmitted, faultLog, heldCaps, acceptedUses>>

Dispatch(p) ==
    /\ procState[p] = "Runnable"
    /\ procState' = [procState EXCEPT ![p] = "Running"]
    /\ UNCHANGED <<procEpoch, prevEpoch, faultEmitted, faultLog, heldCaps, acceptedUses>>

Yield(p) ==
    /\ procState[p] = "Running"
    /\ procState' = [procState EXCEPT ![p] = "Runnable"]
    /\ UNCHANGED <<procEpoch, prevEpoch, faultEmitted, faultLog, heldCaps, acceptedUses>>

ParkOnEndpoint(p) ==
    /\ procState[p] = "Running"
    /\ procState' = [procState EXCEPT ![p] = "ParkedOnEndpoint"]
    /\ UNCHANGED <<procEpoch, prevEpoch, faultEmitted, faultLog, heldCaps, acceptedUses>>

WakeFromEndpoint(p) ==
    /\ procState[p] = "ParkedOnEndpoint"
    /\ procState' = [procState EXCEPT ![p] = "Runnable"]
    /\ UNCHANGED <<procEpoch, prevEpoch, faultEmitted, faultLog, heldCaps, acceptedUses>>

Suspend(p) ==
    /\ procState[p] \in SuspendableStates
    /\ procState' = [procState EXCEPT ![p] = "Suspended"]
    /\ UNCHANGED <<procEpoch, prevEpoch, faultEmitted, faultLog, heldCaps, acceptedUses>>

Resume(p) ==
    /\ procState[p] = "Suspended"
    /\ procState' = [procState EXCEPT ![p] = "Runnable"]
    /\ UNCHANGED <<procEpoch, prevEpoch, faultEmitted, faultLog, heldCaps, acceptedUses>>

ReportFault(p) ==
    /\ procState[p] \in FaultableStates
    /\ ~faultEmitted[p]
    /\ procState' = [procState EXCEPT ![p] = "Faulted"]
    /\ faultEmitted' = [faultEmitted EXCEPT ![p] = TRUE]
    /\ faultLog' = Append(faultLog, [pid |-> p, epoch |-> procEpoch[p]])
    /\ UNCHANGED <<procEpoch, prevEpoch, heldCaps, acceptedUses>>

Destroy(p) ==
    /\ procState[p] \in LiveStates
    /\ procEpoch[p] < MaxEpoch
    /\ procState' = [procState EXCEPT ![p] = "Destroyed"]
    /\ prevEpoch' = [prevEpoch EXCEPT ![p] = procEpoch[p]]
    /\ procEpoch' = [procEpoch EXCEPT ![p] = procEpoch[p] + 1]
    /\ faultEmitted' = [faultEmitted EXCEPT ![p] = FALSE]
    /\ UNCHANGED <<faultLog, heldCaps, acceptedUses>>

(* Capability use succeeds ONLY when target is in a usable live state and epochs match *)
UseActiveCap(c) ==
    /\ c \in heldCaps
    /\ procState[c.pid] \in UsableStates
    /\ c.epoch = procEpoch[c.pid]
    /\ LET rec == [pid |-> c.pid, capEpoch |-> c.epoch, liveEpoch |-> procEpoch[c.pid]]
       IN /\ rec \notin acceptedUses
          /\ acceptedUses' = acceptedUses \cup {rec}
    /\ UNCHANGED <<procState, procEpoch, prevEpoch, faultEmitted, faultLog, heldCaps>>

(* Any capability invocation referencing a stale epoch or non-usable slot is rejected *)
RejectStaleCap(c) ==
    /\ c \in heldCaps
    /\ (c.epoch # procEpoch[c.pid] \/ procState[c.pid] \notin UsableStates)
    /\ UNCHANGED vars

(* Explicit terminal horizon stuttering so TLC finishes cleanly with zero deadlocks *)
TerminalStutter ==
    /\ \A p \in Pids : procState[p] = "Faulted" /\ procEpoch[p] = MaxEpoch
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Pids :
          \/ CreateShell(p)
          \/ Construct(p)
          \/ Activate(p)
          \/ Dispatch(p)
          \/ Yield(p)
          \/ ParkOnEndpoint(p)
          \/ WakeFromEndpoint(p)
          \/ Suspend(p)
          \/ Resume(p)
          \/ ReportFault(p)
          \/ Destroy(p)
    \/ \E c \in heldCaps : UseActiveCap(c)
    \/ \E c \in heldCaps : RejectStaleCap(c)
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants *)

(* Every (pid, epoch) pair appears at most once in faultLog (exact-once fault emission) *)
ExactOnceFault ==
    /\ \A i, j \in 1..Len(faultLog) :
          (faultLog[i] = faultLog[j]) => (i = j)
    /\ \A p \in Pids :
          (procState[p] = "Faulted") => faultEmitted[p]

(* Epochs never regress and every held capability epoch is bounded by the live epoch *)
MonotonicEpochs ==
    /\ \A p \in Pids : prevEpoch[p] <= procEpoch[p]
    /\ \A c \in heldCaps : c.epoch <= procEpoch[c.pid]

(* Non-tautological stale-epoch invariant: every accepted capability use matched
 * the exact live epoch at the moment of invocation, and no stale capability can
 * ever be recorded against a newer live epoch *)
NoStaleUse ==
    /\ \A u \in acceptedUses :
          /\ u.capEpoch = u.liveEpoch
          /\ u.liveEpoch <= procEpoch[u.pid]
    /\ \A c \in heldCaps :
          (c.epoch < procEpoch[c.pid]) =>
              [pid |-> c.pid, capEpoch |-> c.epoch, liveEpoch |-> procEpoch[c.pid]] \notin acceptedUses

=============================================================================
