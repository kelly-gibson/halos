------------------------------ MODULE CapFlow -------------------------------
(*
 * HALOS v0.6.0 Pure MAC-Free Slot Capability, Ring-0 DomainTable Policy
 * Ceilings (Byzantine CoreMint & Transfer), LeaseUntilReply Auto-Revocation,
 * and Generational Subtree Revocation Model
 * (`HALOS-MEMORY-SPEC-v0_6_0.md §5.1-§5.4`, `SENTINEL-SPEC-v0_6_0.md §3, §7`).
 *
 * Eliminates all v0.5.0 circularity & MAC artifacts (`AUDIT-BASELINE A-1.9, A-2.1`):
 *   - Pure MAC-free Ring-0 `GenHandle<DomainTag>` slot capabilities (zero wire
 *     `Capability(u128)` bearer tokens or 24-bit MACs).
 *   - **Non-circular Byzantine `CoreMint` & `Transfer`:** A compromised
 *     `SentinelCore` or `Berth` may ATTEMPT to mint or transfer ANY `CapKind`
 *     (`CoreControl`, `DeviceIo`, `IoQueue`, `VfsMount`, `TraceSession`,
 *     `ImageRead`, `Endpoint`) into ANY target domain. Ring 0's live
 *     `DomainTable` (`DomainPolicyAllows`) filters every attempt and rejects
 *     ceiling violations (`BERTH_ZERO_PRIVILEGE`, driver/worker ceilings).
 *     `BerthZeroPrivilege` and `DomainPolicyCeilingsRespected` are therefore
 *     genuine theorems of Ring-0 enforcement, NEVER assumed in action guards!
 *   - **`LeaseUntilReply` single-use reply-capability auto-revocation:**
 *     `ImageRead` granted to `Berth` carries `mode = "LeaseUntilReply"` tied to
 *     an in-flight `ParseImage` request; Ring 0 atomically clears the slot on
 *     `BerthReply` or `BerthFault`.
 *   - **`DomainTable::revoke_subtree`:** Bumping `domainEpoch` on a parent
 *     domain and its descendants invalidates in O(1) every capability owned by,
 *     granted by, or targeting any revoked domain.
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    MaxDomainEpoch  \* Bounded generational epoch horizon, e.g. 2

Domains == {"CoreDom", "BerthDom", "DriverDom", "ChildWorkerDom"}

(* Domain hierarchy tree: CoreDom -> {BerthDom, DriverDom}, DriverDom -> ChildWorkerDom *)
DomainParent(d) ==
    CASE d = "BerthDom"       -> "CoreDom"
      [] d = "DriverDom"      -> "CoreDom"
      [] d = "ChildWorkerDom" -> "DriverDom"
      [] OTHER                -> "NONE"

SubtreeOf(d) ==
    CASE d = "CoreDom"        -> Domains
      [] d = "BerthDom"       -> {"BerthDom"}
      [] d = "DriverDom"      -> {"DriverDom", "ChildWorkerDom"}
      [] d = "ChildWorkerDom" -> {"ChildWorkerDom"}

(* All HALOS v0.6.0 pure Ring-0 KernelCap kinds *)
CapKinds == {
    "CoreControl",
    "DeviceIo",
    "IoQueue",
    "VfsMount",
    "TraceSession",
    "ImageRead",
    "Endpoint"
}

TransferModes == {"Persistent", "LeaseUntilReply"}

(* Normative Ring-0 DomainPolicy ceilings per domain (`HALOS-MEMORY §5.4`) *)
DomainPolicyAllows(d, kind, mode) ==
    CASE d = "CoreDom" ->
            TRUE
      [] d = "BerthDom" ->
            \* `DomainPolicy::BERTH_ZERO_PRIVILEGE`: strictly Endpoint (Persistent)
            \* or single-use `LeaseUntilReply` ImageRead; NEVER CoreControl, DeviceIo,
            \* IoQueue, VfsMount, TraceSession, or persistent ImageRead!
            \/ (kind = "Endpoint" /\ mode = "Persistent")
            \/ (kind = "ImageRead" /\ mode = "LeaseUntilReply")
      [] d = "DriverDom" ->
            \* Hardware I/O driver ceiling: DeviceIo / IoQueue / Endpoint only;
            \* NEVER CoreControl, VfsMount, or TraceSession!
            kind \in {"DeviceIo", "IoQueue", "Endpoint"} /\ mode = "Persistent"
      [] d = "ChildWorkerDom" ->
            \* Unprivileged worker ceiling: VfsMount / TraceSession / Endpoint only;
            \* NEVER CoreControl, DeviceIo, or IoQueue!
            kind \in {"VfsMount", "TraceSession", "Endpoint"} /\ mode = "Persistent"

(* CSpaceSlotEntry stamped with GenHandle<DomainTag> (domain, epoch) pairs *)
SlotEntry == [
    present     : BOOLEAN,
    kind        : CapKinds \cup {"EMPTY"},
    mode        : TransferModes \cup {"NONE"},
    grantDom    : Domains \cup {"NONE"},
    grantEpoch  : 0..MaxDomainEpoch,
    targetDom   : Domains \cup {"NONE"},
    targetEpoch : 0..MaxDomainEpoch
]

EmptySlot == [
    present     |-> FALSE,
    kind        |-> "EMPTY",
    mode        |-> "NONE",
    grantDom    |-> "NONE",
    grantEpoch  |-> 0,
    targetDom   |-> "NONE",
    targetEpoch |-> 0
]

VARIABLES
    domActive,           \* [Domains -> BOOLEAN]
    domEpoch,            \* [Domains -> 1..MaxDomainEpoch]
    primarySlot,         \* [Domains -> SlotEntry] (persistent CSpace slot per domain)
    berthLeaseSlot,      \* SlotEntry (Berth's dedicated LeaseUntilReply ImageRead slot)
    parseInFlight,       \* BOOLEAN (whether Berth has an active ParseImage RPC holding a lease)
    byzantineBlocked,    \* BOOLEAN (witness proving Byzantine ceiling attacks fire & get blocked)
    illegalUseObserved   \* BOOLEAN (must remain FALSE across every capability invocation!)

vars == <<
    domActive, domEpoch, primarySlot, berthLeaseSlot,
    parseInFlight, byzantineBlocked, illegalUseObserved
>>

-----------------------------------------------------------------------------
(* Type invariant *)

TypeOK ==
    /\ domActive \in [Domains -> BOOLEAN]
    /\ domEpoch \in [Domains -> 1..MaxDomainEpoch]
    /\ primarySlot \in [Domains -> SlotEntry]
    /\ berthLeaseSlot \in SlotEntry
    /\ parseInFlight \in BOOLEAN
    /\ byzantineBlocked \in BOOLEAN
    /\ illegalUseObserved \in BOOLEAN

-----------------------------------------------------------------------------
(* Initial state: all 4 domains active at epoch 1; Core holds CoreControl *)

Init ==
    /\ domActive = [d \in Domains |-> TRUE]
    /\ domEpoch = [d \in Domains |-> 1]
    /\ primarySlot = [d \in Domains |->
           IF d = "CoreDom" THEN [
               present     |-> TRUE,
               kind        |-> "CoreControl",
               mode        |-> "Persistent",
               grantDom    |-> "CoreDom",
               grantEpoch  |-> 1,
               targetDom   |-> "CoreDom",
               targetEpoch |-> 1
           ]
           ELSE EmptySlot
       ]
    /\ berthLeaseSlot = EmptySlot
    /\ parseInFlight = FALSE
    /\ byzantineBlocked = FALSE
    /\ illegalUseObserved = FALSE

-----------------------------------------------------------------------------
(* Helper: O(1) Ring-0 GenHandle<DomainTag> liveness check *)

DomHandleLive(d, ep) ==
    /\ d \in Domains
    /\ domActive[d]
    /\ domEpoch[d] = ep

EntryIsLive(holder, entry) ==
    /\ entry.present
    /\ domActive[holder]
    /\ DomHandleLive(entry.grantDom, entry.grantEpoch)
    /\ DomHandleLive(entry.targetDom, entry.targetEpoch)

-----------------------------------------------------------------------------
(* Operations *)

(*
 * Byzantine CoreMint / SlotMutation attempt:
 * Core may attempt ANY (target, kind, mode) — including illegal escalations
 * targeting BerthDom, DriverDom, or ChildWorkerDom! Ring 0's live DomainTable
 * enforces DomainPolicyAllows and rejects policy violations fail-closed.
 *)
ByzantineCoreMint(target, kind, mode, targetDomRef) ==
    /\ domActive["CoreDom"]
    /\ domActive[target]
    /\ target \in Domains \ {"CoreDom"}
    /\ kind \in CapKinds
    /\ mode \in TransferModes
    /\ targetDomRef \in {target, "CoreDom"}
    /\ domActive[targetDomRef]
    /\ IF DomainPolicyAllows(target, kind, mode) THEN
           IF mode = "LeaseUntilReply" THEN
               /\ target = "BerthDom"
               /\ ~parseInFlight
               /\ ~berthLeaseSlot.present
               /\ berthLeaseSlot' = [
                      present     |-> TRUE,
                      kind        |-> kind,
                      mode        |-> mode,
                      grantDom    |-> "CoreDom",
                      grantEpoch  |-> domEpoch["CoreDom"],
                      targetDom   |-> targetDomRef,
                      targetEpoch |-> domEpoch[targetDomRef]
                  ]
               /\ parseInFlight' = TRUE
               /\ UNCHANGED <<primarySlot, byzantineBlocked>>
           ELSE
               /\ ~primarySlot[target].present
               /\ primarySlot' = [primarySlot EXCEPT ![target] = [
                      present     |-> TRUE,
                      kind        |-> kind,
                      mode        |-> mode,
                      grantDom    |-> "CoreDom",
                      grantEpoch  |-> domEpoch["CoreDom"],
                      targetDom   |-> targetDomRef,
                      targetEpoch |-> domEpoch[targetDomRef]
                  ]]
               /\ UNCHANGED <<berthLeaseSlot, parseInFlight, byzantineBlocked>>
       ELSE
           \* Ring-0 DomainTable rejects Byzantine policy violation fail-closed!
           /\ byzantineBlocked' = TRUE
           /\ UNCHANGED <<primarySlot, berthLeaseSlot, parseInFlight>>
    /\ UNCHANGED <<domActive, domEpoch, illegalUseObserved>>

(*
 * Byzantine cross-domain capability transfer attempt (e.g. Driver -> Berth or
 * Worker -> Driver): Ring 0 enforces target DomainPolicy ceiling fail-closed.
 *)
ByzantineTransfer(srcDom, dstDom) ==
    /\ srcDom \in Domains
    /\ dstDom \in Domains \ {"CoreDom"}
    /\ srcDom # dstDom
    /\ domActive[srcDom]
    /\ domActive[dstDom]
    /\ LET e == primarySlot[srcDom]
       IN /\ EntryIsLive(srcDom, e)
          /\ e.mode = "Persistent"
          /\ IF DomainPolicyAllows(dstDom, e.kind, "Persistent") THEN
                 /\ ~primarySlot[dstDom].present
                 /\ primarySlot' = [primarySlot EXCEPT ![dstDom] = [
                        e EXCEPT !.grantDom = srcDom, !.grantEpoch = domEpoch[srcDom]
                    ]]
                 /\ UNCHANGED byzantineBlocked
             ELSE
                 /\ byzantineBlocked' = TRUE
                 /\ UNCHANGED primarySlot
    /\ UNCHANGED <<domActive, domEpoch, berthLeaseSlot, parseInFlight, illegalUseObserved>>

(* Berth completes ParseImage (or faults): Ring 0 auto-revokes LeaseUntilReply slot! *)
BerthReplyOrFault ==
    /\ parseInFlight = TRUE
    /\ parseInFlight' = FALSE
    /\ berthLeaseSlot' = EmptySlot
    /\ UNCHANGED <<domActive, domEpoch, primarySlot, byzantineBlocked, illegalUseObserved>>

(* Ring-0 DomainTable::revoke_subtree(root): bumps domainEpoch & marks subtree inactive *)
RevokeSubtree(root) ==
    /\ root \in Domains \ {"CoreDom"}
    /\ domActive[root]
    /\ LET sub == SubtreeOf(root)
       IN /\ domActive' = [d \in Domains |-> IF d \in sub THEN FALSE ELSE domActive[d]]
          /\ domEpoch' = [d \in Domains |->
                 IF d \in sub /\ domEpoch[d] < MaxDomainEpoch
                 THEN domEpoch[d] + 1
                 ELSE domEpoch[d]
             ]
          /\ parseInFlight' = IF "BerthDom" \in sub THEN FALSE ELSE parseInFlight
          /\ berthLeaseSlot' = IF "BerthDom" \in sub THEN EmptySlot ELSE berthLeaseSlot
          \* Drop CSpaces of revoked domains; stale cross-domain refs in surviving domains
          \* remain in slots to prove O(1) GenHandle epoch validation rejects them!
          /\ primarySlot' = [d \in Domains |->
                 IF d \in sub THEN EmptySlot ELSE primarySlot[d]
             ]
    /\ UNCHANGED <<byzantineBlocked, illegalUseObserved>>

(* Re-activate a revoked non-Core domain at its bumped epoch (tests ABA safety!) *)
ReactivateDomain(d) ==
    /\ d \in Domains \ {"CoreDom"}
    /\ ~domActive[d]
    /\ domActive[DomainParent(d)]
    /\ domEpoch[d] < MaxDomainEpoch
    /\ domActive' = [domActive EXCEPT ![d] = TRUE]
    /\ domEpoch' = [domEpoch EXCEPT ![d] = domEpoch[d] + 1]
    /\ UNCHANGED <<primarySlot, berthLeaseSlot, parseInFlight, byzantineBlocked, illegalUseObserved>>

(* Ring-0 invocation gate: validates holder, grantDom, AND targetDom GenHandles in O(1) *)
InvokePrimaryCap(d) ==
    /\ d \in Domains
    /\ primarySlot[d].present
    /\ LET e == primarySlot[d]
       IN IF EntryIsLive(d, e) THEN
              IF ~DomainPolicyAllows(d, e.kind, e.mode) THEN
                  illegalUseObserved' = TRUE
              ELSE
                  UNCHANGED illegalUseObserved
          ELSE
              \* Stale grantDom or targetDom epoch rejected fail-closed!
              UNCHANGED illegalUseObserved
    /\ UNCHANGED <<domActive, domEpoch, primarySlot, berthLeaseSlot, parseInFlight, byzantineBlocked>>

InvokeBerthLease ==
    /\ berthLeaseSlot.present
    /\ IF EntryIsLive("BerthDom", berthLeaseSlot) THEN
           IF ~parseInFlight \/ berthLeaseSlot.kind # "ImageRead" THEN
               illegalUseObserved' = TRUE
           ELSE
               UNCHANGED illegalUseObserved
       ELSE
           UNCHANGED illegalUseObserved
    /\ UNCHANGED <<domActive, domEpoch, primarySlot, berthLeaseSlot, parseInFlight, byzantineBlocked>>

(* Explicit terminal horizon stuttering *)
TerminalStutter ==
    /\ \A d \in Domains \ {"CoreDom"} : ~domActive[d] /\ domEpoch[d] = MaxDomainEpoch
    /\ UNCHANGED vars

Next ==
    \/ \E t \in Domains \ {"CoreDom"}, k \in CapKinds, m \in TransferModes, td \in Domains :
          ByzantineCoreMint(t, k, m, td)
    \/ \E sd \in Domains, dd \in Domains \ {"CoreDom"} :
          ByzantineTransfer(sd, dd)
    \/ BerthReplyOrFault
    \/ \E r \in Domains \ {"CoreDom"} : RevokeSubtree(r)
    \/ \E d \in Domains \ {"CoreDom"} : ReactivateDomain(d)
    \/ \E d \in Domains : InvokePrimaryCap(d)
    \/ InvokeBerthLease
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* HALOS v0.6.0 Security Theorems *)

(* 1. BerthZeroPrivilege (proved under Byzantine CoreMint & Transfer!) *)
BerthZeroPrivilege ==
    /\ (primarySlot["BerthDom"].present) =>
           (primarySlot["BerthDom"].kind = "Endpoint" /\ primarySlot["BerthDom"].mode = "Persistent")
    /\ (berthLeaseSlot.present) =>
           (berthLeaseSlot.kind = "ImageRead" /\ berthLeaseSlot.mode = "LeaseUntilReply")

(* 2. Every capability across all domains obeys Ring-0 DomainPolicy ceilings *)
DomainPolicyCeilingsRespected ==
    /\ \A d \in Domains :
          primarySlot[d].present => DomainPolicyAllows(d, primarySlot[d].kind, primarySlot[d].mode)
    /\ ~illegalUseObserved

(* 3. LeaseUntilReply single-use auto-revocation: zero lingering ImageRead in Berth *)
LeaseSingleUseNoLeak ==
    (~parseInFlight) => (~berthLeaseSlot.present)

(* 4. Subtree revocation closure: inactive parent implies inactive descendants & empty CSpace *)
RevokedSubtreeClosure ==
    \A d \in Domains :
        (~domActive[d]) =>
            /\ \A desc \in SubtreeOf(d) : ~domActive[desc]
            /\ ~primarySlot[d].present
            /\ (d = "BerthDom") => (~berthLeaseSlot.present /\ ~parseInFlight)

=============================================================================
