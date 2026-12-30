----------------------------- MODULE Lifecycle -----------------------------
(*
 * HALOS v0.6.0 Formal Unified ProcessSlotState Lifecycle, 64-bit NonZeroEpoch,
 * Split-Struct Representation Invariants, Exact-Once Fault Notification, and
 * Wait-Free Endpoint/IRQ/Trace Wake Cleanup Model
 * (`EXEC-MODEL-SPEC-v0_6_0.md §1`, `HALOS-MEMORY-SPEC-v0_6_0.md §2, §7`,
 *  `SENTINEL-SPEC-v0_6_0.md §3.1-§3.2, §5.1-§5.3`).
 *
 * Models 1:1 with `crates/halos-ipc/src/scheduler.rs`:
 *   - Unified single-root `ProcessSlotState { lifecycle, epoch, cspace, boundLayout, body }`:
 *       Empty -> ShellReserved -> Constructed -> Runnable <-> Running
 *       Running -> QuiescentAwait -> Runnable
 *       Running -> {ParkedRecv, ParkedWaitSet} -> Runnable
 *       {Runnable, Running, QuiescentAwait, ParkedRecv, ParkedWaitSet} -> Suspended -> Runnable
 *       Live -> Faulted | Exited
 *       {ShellReserved, Live, Faulted, Exited} -> Destroy -> Empty (with NonZeroEpoch + 1)
 *   - Split-struct ownership invariants:
 *       Empty | Faulted | Exited => cspace = {} /\ boundLayout = "None" /\ body = "None"
 *       ShellReserved            => body = "None" /\ boundLayout = "None"
 *       Live                     => body = "LiveBody" /\ boundLayout = "Bound" /\ "HEAP" \in cspace
 *   - Wait-free teardown cleanup: faulting, exiting, or destroying a process
 *     atomically removes it from `epWaiters`, `irqRoutes`, and `traceWatchers`
 *     and wakes any sibling process parked on an endpoint owned by the torn-down
 *     process (`PeerClosed` -> `Runnable`).
 *   - Non-tautological `(Pid, NonZeroEpoch)` ABA prevention (`acceptedUses` log).
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    Pids,           \* Finite set of process slots, e.g. {1, 2}
    MaxEpoch        \* Bounded NonZeroEpoch horizon for TLC, e.g. 2

LiveSubStates == {
    "Constructed",
    "Runnable",
    "Running",
    "QuiescentAwait",
    "ParkedRecv",
    "ParkedWaitSet",
    "Suspended"
}

TerminalSubStates == {"Empty", "Faulted", "Exited"}

LifecycleStates == TerminalSubStates \cup {"ShellReserved"} \cup LiveSubStates

SuspendableStates == {
    "Runnable",
    "Running",
    "QuiescentAwait",
    "ParkedRecv",
    "ParkedWaitSet"
}

ParkedStates == {"ParkedRecv", "ParkedWaitSet"}

CapTags == {"HEAP", "EP", "IRQ", "TRACE"}

CapHandle == [pid : Pids, epoch : 1..MaxEpoch]
UseRecord == [pid : Pids, capEpoch : 1..MaxEpoch, liveEpoch : 1..MaxEpoch]

VARIABLES
    slot,           \* [Pids -> [lifecycle, epoch, cspace, boundLayout, body]]
    prevEpoch,      \* [Pids -> 1..MaxEpoch] (monotonicity ghost variable)
    faultEmitted,   \* [Pids -> BOOLEAN] (exact-once latch per (pid, epoch))
    faultEvents,    \* SUBSET CapHandle (set of emitted FaultNotification records)
    epOwner,        \* [Pids -> Pids \cup {0}] (peer PID whose endpoint `p` is parked on, 0 = none)
    irqRoutes,      \* SUBSET Pids (processes with live CAP_IRQ hardware bindings)
    traceWatchers,  \* SUBSET Pids (processes with live TraceSession drain/wake bindings)
    heldCaps,       \* SUBSET CapHandle (minted GenHandle<ProcessTag> tokens)
    acceptedUses    \* SUBSET UseRecord (non-tautological kernel validation log)

vars == <<
    slot, prevEpoch, faultEmitted, faultEvents,
    epOwner, irqRoutes, traceWatchers, heldCaps, acceptedUses
>>

SlotRecord == [
    lifecycle   : LifecycleStates,
    epoch       : 1..MaxEpoch,
    cspace      : SUBSET CapTags,
    boundLayout : {"None", "Bound"},
    body        : {"None", "LiveBody"}
]

-----------------------------------------------------------------------------
(* Type invariant *)

TypeOK ==
    /\ slot \in [Pids -> SlotRecord]
    /\ prevEpoch \in [Pids -> 1..MaxEpoch]
    /\ faultEmitted \in [Pids -> BOOLEAN]
    /\ faultEvents \subseteq CapHandle
    /\ epOwner \in [Pids -> Pids \cup {0}]
    /\ irqRoutes \subseteq Pids
    /\ traceWatchers \subseteq Pids
    /\ heldCaps \subseteq CapHandle
    /\ acceptedUses \subseteq UseRecord

-----------------------------------------------------------------------------
(* Initial state: all slots Empty at NonZeroEpoch 1 *)

Init ==
    /\ slot = [p \in Pids |-> [
           lifecycle   |-> "Empty",
           epoch       |-> 1,
           cspace      |-> {},
           boundLayout |-> "None",
           body        |-> "None"
       ]]
    /\ prevEpoch = [p \in Pids |-> 1]
    /\ faultEmitted = [p \in Pids |-> FALSE]
    /\ faultEvents = {}
    /\ epOwner = [p \in Pids |-> 0]
    /\ irqRoutes = {}
    /\ traceWatchers = {}
    /\ heldCaps = {}
    /\ acceptedUses = {}

-----------------------------------------------------------------------------
(* Helper: wait-free wake of sibling waiters parked on `p`'s closed endpoint *)

WokenPeers(p) ==
    {q \in Pids : q # p /\ epOwner[q] = p /\ slot[q].lifecycle \in ParkedStates}

ApplyTeardown(p, newLifecycle, newEpoch) ==
    /\ slot' = [q \in Pids |->
           IF q = p THEN [
               lifecycle   |-> newLifecycle,
               epoch       |-> newEpoch,
               cspace      |-> {},
               boundLayout |-> "None",
               body        |-> "None"
           ]
           ELSE IF q \in WokenPeers(p) THEN [
               slot[q] EXCEPT !.lifecycle = "Runnable"
           ]
           ELSE slot[q]
       ]
    /\ epOwner' = [q \in Pids |->
           IF q = p \/ q \in WokenPeers(p) THEN 0 ELSE epOwner[q]
       ]
    /\ irqRoutes' = irqRoutes \ {p}
    /\ traceWatchers' = traceWatchers \ {p}

-----------------------------------------------------------------------------
(* Unified ProcessSlotState transitions *)

CreateShell(p) ==
    /\ slot[p].lifecycle = "Empty"
    /\ slot' = [slot EXCEPT ![p].lifecycle = "ShellReserved"]
    /\ faultEmitted' = [faultEmitted EXCEPT ![p] = FALSE]
    /\ heldCaps' = heldCaps \cup {[pid |-> p, epoch |-> slot[p].epoch]}
    /\ UNCHANGED <<prevEpoch, faultEvents, epOwner, irqRoutes, traceWatchers, acceptedUses>>

(* Atomic ConstructAddressSpace binds CSpaceLayout, CapSlot(0) HEAP, and LiveProcBody *)
Construct(p, extraCaps) ==
    /\ slot[p].lifecycle = "ShellReserved"
    /\ extraCaps \subseteq {"EP", "IRQ", "TRACE"}
    /\ slot' = [slot EXCEPT
           ![p].lifecycle   = "Constructed",
           ![p].cspace      = {"HEAP"} \cup extraCaps,
           ![p].boundLayout = "Bound",
           ![p].body        = "LiveBody"
       ]
    /\ UNCHANGED <<prevEpoch, faultEmitted, faultEvents, epOwner, irqRoutes, traceWatchers, heldCaps, acceptedUses>>

Activate(p) ==
    /\ slot[p].lifecycle = "Constructed"
    /\ slot' = [slot EXCEPT ![p].lifecycle = "Runnable"]
    /\ UNCHANGED <<prevEpoch, faultEmitted, faultEvents, epOwner, irqRoutes, traceWatchers, heldCaps, acceptedUses>>

Dispatch(p) ==
    /\ slot[p].lifecycle = "Runnable"
    /\ slot' = [slot EXCEPT ![p].lifecycle = "Running"]
    /\ UNCHANGED <<prevEpoch, faultEmitted, faultEvents, epOwner, irqRoutes, traceWatchers, heldCaps, acceptedUses>>

Yield(p) ==
    /\ slot[p].lifecycle = "Running"
    /\ slot' = [slot EXCEPT ![p].lifecycle = "Runnable"]
    /\ UNCHANGED <<prevEpoch, faultEmitted, faultEvents, epOwner, irqRoutes, traceWatchers, heldCaps, acceptedUses>>

(* Stackless actor cooperatively parks via OpSelector::PollPark (0x05) *)
PollPark(p) ==
    /\ slot[p].lifecycle = "Running"
    /\ slot' = [slot EXCEPT ![p].lifecycle = "QuiescentAwait"]
    /\ UNCHANGED <<prevEpoch, faultEmitted, faultEvents, epOwner, irqRoutes, traceWatchers, heldCaps, acceptedUses>>

WakeQuiescent(p) ==
    /\ slot[p].lifecycle = "QuiescentAwait"
    /\ slot' = [slot EXCEPT ![p].lifecycle = "Runnable"]
    /\ UNCHANGED <<prevEpoch, faultEmitted, faultEvents, epOwner, irqRoutes, traceWatchers, heldCaps, acceptedUses>>

(* Process binds a hardware CAP_IRQ route or TraceSession watcher if authorized in CSpace *)
BindIrqRoute(p) ==
    /\ slot[p].lifecycle = "Running"
    /\ "IRQ" \in slot[p].cspace
    /\ p \notin irqRoutes
    /\ irqRoutes' = irqRoutes \cup {p}
    /\ UNCHANGED <<slot, prevEpoch, faultEmitted, faultEvents, epOwner, traceWatchers, heldCaps, acceptedUses>>

BindTraceWatcher(p) ==
    /\ slot[p].lifecycle = "Running"
    /\ "TRACE" \in slot[p].cspace
    /\ p \notin traceWatchers
    /\ traceWatchers' = traceWatchers \cup {p}
    /\ UNCHANGED <<slot, prevEpoch, faultEmitted, faultEvents, epOwner, irqRoutes, heldCaps, acceptedUses>>

(* Blocking EndpointRecv or multi-endpoint EndpointWait (0x06) targeting a live peer *)
ParkOnEndpoint(p, owner, parkKind) ==
    /\ slot[p].lifecycle = "Running"
    /\ "EP" \in slot[p].cspace
    /\ parkKind \in ParkedStates
    /\ owner \in Pids
    /\ owner # p
    /\ slot[owner].lifecycle \in LiveSubStates
    /\ slot' = [slot EXCEPT ![p].lifecycle = parkKind]
    /\ epOwner' = [epOwner EXCEPT ![p] = owner]
    /\ UNCHANGED <<prevEpoch, faultEmitted, faultEvents, irqRoutes, traceWatchers, heldCaps, acceptedUses>>

WakeFromEndpoint(p) ==
    /\ slot[p].lifecycle \in ParkedStates
    /\ slot' = [slot EXCEPT ![p].lifecycle = "Runnable"]
    /\ epOwner' = [epOwner EXCEPT ![p] = 0]
    /\ UNCHANGED <<prevEpoch, faultEmitted, faultEvents, irqRoutes, traceWatchers, heldCaps, acceptedUses>>

Suspend(p) ==
    /\ slot[p].lifecycle \in SuspendableStates
    /\ slot' = [slot EXCEPT ![p].lifecycle = "Suspended"]
    /\ epOwner' = [epOwner EXCEPT ![p] = 0]
    /\ UNCHANGED <<prevEpoch, faultEmitted, faultEvents, irqRoutes, traceWatchers, heldCaps, acceptedUses>>

Resume(p) ==
    /\ slot[p].lifecycle = "Suspended"
    /\ slot' = [slot EXCEPT ![p].lifecycle = "Runnable"]
    /\ UNCHANGED <<prevEpoch, faultEmitted, faultEvents, epOwner, irqRoutes, traceWatchers, heldCaps, acceptedUses>>

(* Hardware fault / PollTimeout / DmaViolation: drops LiveProcBody + CSpace & wakes peers *)
ReportFault(p) ==
    /\ slot[p].lifecycle \in LiveSubStates
    /\ ~faultEmitted[p]
    /\ LET ev == [pid |-> p, epoch |-> slot[p].epoch]
       IN /\ ev \notin faultEvents
          /\ faultEvents' = faultEvents \cup {ev}
    /\ faultEmitted' = [faultEmitted EXCEPT ![p] = TRUE]
    /\ ApplyTeardown(p, "Faulted", slot[p].epoch)
    /\ UNCHANGED <<prevEpoch, heldCaps, acceptedUses>>

(* Voluntary OpSelector::ProcessExit: deterministic LiveProcBody + CSpace drop, no fault *)
ExitProcess(p) ==
    /\ slot[p].lifecycle = "Running"
    /\ ApplyTeardown(p, "Exited", slot[p].epoch)
    /\ UNCHANGED <<prevEpoch, faultEmitted, faultEvents, heldCaps, acceptedUses>>

(* DestroyProcess advances NonZeroEpoch -> Empty, permanently invalidating old GenHandles *)
DestroyProcess(p) ==
    /\ slot[p].lifecycle # "Empty"
    /\ slot[p].epoch < MaxEpoch
    /\ prevEpoch' = [prevEpoch EXCEPT ![p] = slot[p].epoch]
    /\ faultEmitted' = [faultEmitted EXCEPT ![p] = FALSE]
    /\ ApplyTeardown(p, "Empty", slot[p].epoch + 1)
    /\ UNCHANGED <<faultEvents, heldCaps, acceptedUses>>

(* GenHandle<ProcessTag> validation succeeds iff target is Live and 64-bit NonZeroEpoch matches *)
UseActiveCap(c) ==
    /\ c \in heldCaps
    /\ slot[c.pid].lifecycle \in LiveSubStates
    /\ c.epoch = slot[c.pid].epoch
    /\ LET rec == [pid |-> c.pid, capEpoch |-> c.epoch, liveEpoch |-> slot[c.pid].epoch]
       IN /\ rec \notin acceptedUses
          /\ acceptedUses' = acceptedUses \cup {rec}
    /\ UNCHANGED <<slot, prevEpoch, faultEmitted, faultEvents, epOwner, irqRoutes, traceWatchers, heldCaps>>

RejectStaleCap(c) ==
    /\ c \in heldCaps
    /\ (c.epoch # slot[c.pid].epoch \/ slot[c.pid].lifecycle \notin LiveSubStates)
    /\ UNCHANGED vars

(* Explicit terminal horizon stuttering so TLC finishes cleanly with zero deadlocks *)
TerminalStutter ==
    /\ \A p \in Pids : slot[p].lifecycle \in {"Faulted", "Exited"} /\ slot[p].epoch = MaxEpoch
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Pids :
          \/ CreateShell(p)
          \/ \E ec \in {{"EP"}, {"EP", "IRQ"}, {"EP", "TRACE"}, {"EP", "IRQ", "TRACE"}} : Construct(p, ec)
          \/ Activate(p)
          \/ Dispatch(p)
          \/ Yield(p)
          \/ PollPark(p)
          \/ WakeQuiescent(p)
          \/ BindIrqRoute(p)
          \/ BindTraceWatcher(p)
          \/ \E o \in Pids, pk \in ParkedStates : ParkOnEndpoint(p, o, pk)
          \/ WakeFromEndpoint(p)
          \/ Suspend(p)
          \/ Resume(p)
          \/ ReportFault(p)
          \/ ExitProcess(p)
          \/ DestroyProcess(p)
    \/ \E c \in heldCaps : UseActiveCap(c)
    \/ \E c \in heldCaps : RejectStaleCap(c)
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* HALOS v0.6.0 Safety Invariants *)

(* 1. Split-struct single-root ProcessSlotState representation invariants *)
SplitStructInvariant ==
    \A p \in Pids :
        /\ (slot[p].lifecycle \in TerminalSubStates) =>
               (slot[p].cspace = {} /\ slot[p].boundLayout = "None" /\ slot[p].body = "None")
        /\ (slot[p].lifecycle = "ShellReserved") =>
               (slot[p].cspace = {} /\ slot[p].boundLayout = "None" /\ slot[p].body = "None")
        /\ (slot[p].lifecycle \in LiveSubStates) =>
               (slot[p].body = "LiveBody" /\ slot[p].boundLayout = "Bound" /\ "HEAP" \in slot[p].cspace)

(* 2. Wait-free teardown cleanup: zero dangling endpoint waiters, IRQ routes, or trace watchers *)
WaitFreeTeardownCleanup ==
    /\ \A p \in Pids :
          /\ (epOwner[p] # 0) =>
                 (slot[p].lifecycle \in ParkedStates /\ slot[epOwner[p]].lifecycle \in LiveSubStates)
          /\ (slot[p].lifecycle \in ParkedStates) => (epOwner[p] # 0)
    /\ \A p \in irqRoutes :
          slot[p].lifecycle \in LiveSubStates /\ "IRQ" \in slot[p].cspace
    /\ \A p \in traceWatchers :
          slot[p].lifecycle \in LiveSubStates /\ "TRACE" \in slot[p].cspace

(* 3. Exact-once fault notification per (pid, epoch) *)
ExactOnceFault ==
    \A p \in Pids :
        /\ (slot[p].lifecycle = "Faulted") =>
               (faultEmitted[p] /\ [pid |-> p, epoch |-> slot[p].epoch] \in faultEvents)
        /\ (slot[p].lifecycle = "Exited") =>
               (~faultEmitted[p] /\ [pid |-> p, epoch |-> slot[p].epoch] \notin faultEvents)

(* 4. Monotonic NonZeroEpoch invariant *)
MonotonicEpochs ==
    /\ \A p \in Pids : prevEpoch[p] <= slot[p].epoch
    /\ \A c \in heldCaps : c.epoch <= slot[c.pid].epoch

(* 5. Non-tautological stale-(Pid, Epoch) ABA prevention *)
NoStaleUse ==
    /\ \A u \in acceptedUses :
          /\ u.capEpoch = u.liveEpoch
          /\ u.liveEpoch <= slot[u.pid].epoch
    /\ \A c \in heldCaps :
          (c.epoch < slot[c.pid].epoch) =>
              [pid |-> c.pid, capEpoch |-> c.epoch, liveEpoch |-> slot[c.pid].epoch] \notin acceptedUses

=============================================================================
