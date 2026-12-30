// HALOS v0.6.0 Formal Alloy 6 Model: Pure MAC-Free Slot Capabilities,
// `.note.halos` v2 CSpaceLayout (Mandatory vs Optional TypedSlots),
// Ring-0 DomainPolicy Ceilings (BERTH_ZERO_PRIVILEGE under Byzantine CoreMint),
// LeaseUntilReply Auto-Revocation, and DomainTable Subtree Revocation Closure
// (`HALOS-MEMORY-SPEC-v0_6_0.md §5.1-§5.4`, `SENTINEL-SPEC-v0_6_0.md §3, §7`).
//
// Uses explicit state-predicate invariants `Inv[s]` and first-order relational
// transitions `Step[s, sNext]` (Alloy 6 syntax) with both exhaustive `check`
// assertions (all UNSAT / 0 counterexamples) and non-vacuous `run` witnesses
// (all SAT).

module CSpaceIsolation

// --- Domain Hierarchy & Ring-0 DomainPolicy Ceilings ---

abstract sig CapKind {}
one sig
    HeapGrantKind,
    EndpointKind,
    ImageReadKind,
    CoreControlKind,
    DeviceIoKind,
    IoQueueKind,
    VfsMountKind,
    TraceSessionKind
    extends CapKind {}

abstract sig TransferMode {}
one sig PersistentMode, LeaseUntilReplyMode extends TransferMode {}

sig Domain {
    domParent: lone Domain,
    allowedPersistent: set CapKind,
    allowedLease: set CapKind,
    bridgedTo: set Domain
}

one sig CoreDomain, BerthDomain extends Domain {}

// --- `.note.halos` v2 TypedSlot & CSpaceLayout Schema ---

sig SlotIndex {}
one sig Slot0Heap extends SlotIndex {}

sig TypedSlot {
    slotIdx: one SlotIndex,
    expectedKind: one CapKind,
    optional: one Bool
}

abstract sig Bool {}
one sig True, False extends Bool {}

sig CSpaceLayout {
    specs: set TypedSlot
}

// --- Processes & KernelCap Slot Entries ---

sig Process {
    domain: one Domain,
    layout: one CSpaceLayout
}

one sig SentinelCore, Berth extends Process {}

sig CapEntry {
    kind: one CapKind,
    mode: one TransferMode,
    grantDomain: one Domain,
    targetDomain: one Domain
}

// Explicit kernel CSpace + DomainTable + Berth lease snapshot state.
sig State {
    activeDomains: set Domain,
    cspace: Process -> SlotIndex -> lone CapEntry,
    parseInFlight: one Bool
}

// --- Minimal Structural Typing (non-security axioms) ---

fact StructuralTyping {
    // Domain hierarchy is acyclic; CoreDomain is the unique root.
    no d: Domain | d in d.^domParent
    no CoreDomain.domParent
    all d: Domain - CoreDomain | CoreDomain in d.^domParent
    no iden & bridgedTo

    // Every domain allows its mandatory Slot 0 HeapGrantKind.
    all d: Domain | HeapGrantKind in d.allowedPersistent

    // SentinelCore and Berth reside in their canonical domains.
    SentinelCore.domain = CoreDomain
    Berth.domain = BerthDomain

    // Ring-0 DomainPolicy::BERTH_ZERO_PRIVILEGE ceiling definition (`HALOS-MEMORY §5.4`).
    BerthDomain.allowedPersistent = HeapGrantKind + EndpointKind
    BerthDomain.allowedLease = ImageReadKind

    // Non-Core domains can never hold CoreControlKind.
    all d: Domain - CoreDomain {
        CoreControlKind not in d.allowedPersistent
        CoreControlKind not in d.allowedLease
    }

    // Well-formed `.note.halos` v2 CSpaceLayout: unique slot indices, mandatory Slot 0 HeapGrant.
    all l: CSpaceLayout {
        all disj t1, t2: l.specs | t1.slotIdx != t2.slotIdx
        one t: l.specs | t.slotIdx = Slot0Heap and t.expectedKind = HeapGrantKind and t.optional = False
    }
}

// --- Helper Predicates ---

pred domainPolicyAllows[d: Domain, k: CapKind, m: TransferMode] {
    (m = PersistentMode => k in d.allowedPersistent)
    and (m = LeaseUntilReplyMode => k in d.allowedLease)
}

pred slotMatchesLayout[p: Process, idx: SlotIndex, e: CapEntry] {
    some t: p.layout.specs | t.slotIdx = idx and t.expectedKind = e.kind
}

pred capEntryLive[s: State, p: Process, e: CapEntry] {
    p.domain in s.activeDomains
    e.grantDomain in s.activeDomains
    e.targetDomain in s.activeDomains
}

// --- Explicit HALOS v0.6.0 Security Invariant (NOT assumed as global facts!) ---

pred Inv[s: State] {
    // 1. Active domain tree closure: active child requires active parent.
    all d: s.activeDomains | some d.domParent => d.domParent in s.activeDomains

    // 2. Inactive domains hold empty CSpaces.
    all p: Process | p.domain not in s.activeDomains => no p.(s.cspace)

    // 3. Every installed capability entry obeys Ring-0 DomainPolicy & `.note.halos` v2 CSpaceLayout.
    all p: Process, idx: SlotIndex, e: CapEntry | (idx -> e) in p.(s.cspace) => {
        domainPolicyAllows[p.domain, e.kind, e.mode]
        slotMatchesLayout[p, idx, e]
        // Non-Core holders cannot hold capabilities targeting unbridged foreign domains
        // except Berth's single-use ImageRead lease from Core.
        (p != SentinelCore and e.kind != ImageReadKind) =>
            (e.targetDomain = p.domain or e.targetDomain in p.domain.bridgedTo)
    }

    // 4. Mandatory Slot 0 HeapGrant invariant for every process in an active domain.
    all p: Process | p.domain in s.activeDomains => {
        some e: CapEntry | (Slot0Heap -> e) in p.(s.cspace) and e.kind = HeapGrantKind
    }

    // 5. Single-use LeaseUntilReply invariant: when no ParseImage is in-flight, Berth holds 0 leases.
    (s.parseInFlight = False) => {
        no idx: SlotIndex, e: CapEntry |
            (idx -> e) in Berth.(s.cspace) and (e.mode = LeaseUntilReplyMode or e.kind = ImageReadKind)
    }
}

// --- Initial State & Relational Transitions ---

pred Init[s: State] {
    s.activeDomains = Domain
    s.parseInFlight = False
    // Every process starts with its mandatory Slot 0 HeapGrant entry.
    all p: Process {
        one e: CapEntry {
            p.(s.cspace) = Slot0Heap -> e
            e.kind = HeapGrantKind
            e.mode = PersistentMode
            e.grantDomain = CoreDomain
            e.targetDomain = p.domain
        }
    }
}

// Byzantine CoreMint / SlotMutation: Core may attempt ANY (target, idx, e).
// Ring-0 DomainTable + CSpaceLayout validation accepts ONLY compliant mutations
// and rejects violations without modifying CSpace!
pred ByzantineCoreMint[s, sNext: State, target: Process, idx: SlotIndex, e: CapEntry] {
    CoreDomain in s.activeDomains
    target.domain in s.activeDomains
    idx != Slot0Heap
    e.grantDomain = CoreDomain
    e.targetDomain in s.activeDomains

    (domainPolicyAllows[target.domain, e.kind, e.mode]
     and slotMatchesLayout[target, idx, e]
     and (target != SentinelCore and e.kind != ImageReadKind =>
            (e.targetDomain = target.domain or e.targetDomain in target.domain.bridgedTo))
     and (e.mode = LeaseUntilReplyMode => (target = Berth and s.parseInFlight = False)))
    => {
        sNext.activeDomains = s.activeDomains
        sNext.cspace = (s.cspace - (target -> idx -> CapEntry)) + (target -> idx -> e)
        sNext.parseInFlight = (e.mode = LeaseUntilReplyMode implies True else s.parseInFlight)
    } else {
        // Rejected fail-closed by Ring-0 DomainPolicy / CSpaceLayout!
        sNext.activeDomains = s.activeDomains
        sNext.cspace = s.cspace
        sNext.parseInFlight = s.parseInFlight
    }
}

// Berth completes ParseImage or faults: Ring 0 auto-revokes all LeaseUntilReply slots!
pred BerthReplyOrFault[s, sNext: State] {
    s.parseInFlight = True
    sNext.activeDomains = s.activeDomains
    sNext.parseInFlight = False
    sNext.cspace = s.cspace - { p: Process, idx: SlotIndex, e: CapEntry |
        p = Berth and idx != Slot0Heap and (idx -> e) in Berth.(s.cspace) and
        (e.mode = LeaseUntilReplyMode or e.kind = ImageReadKind)
    }
}

// Ring-0 DomainTable::revoke_subtree(root): deactivates root and all descendants,
// clearing their CSpaces (and clearing Berth's lease if BerthDomain is in subtree).
pred RevokeSubtree[s, sNext: State, root: Domain] {
    root in s.activeDomains
    root != CoreDomain
    let sub = root.*(~domParent) {
        sNext.activeDomains = s.activeDomains - sub
        sNext.cspace = s.cspace - { p: Process, idx: SlotIndex, e: CapEntry |
            p.domain in sub and (idx -> e) in p.(s.cspace)
        }
        sNext.parseInFlight = (BerthDomain in sub implies False else s.parseInFlight)
    }
}

pred Step[s, sNext: State] {
    (some t: Process, idx: SlotIndex, e: CapEntry | ByzantineCoreMint[s, sNext, t, idx, e])
    or BerthReplyOrFault[s, sNext]
    or (some root: Domain | RevokeSubtree[s, sNext, root])
}

// --- Non-Vacuity Witnesses (ALL MUST BE SAT!) ---

run WitnessLeaseAndRevoke {
    some s0, s1, s2, s3: State, idx: SlotIndex, eLease: CapEntry, dRev: Domain |
        Init[s0]
        and ByzantineCoreMint[s0, s1, Berth, idx, eLease]
        and s1.parseInFlight = True
        and (idx -> eLease) in Berth.(s1.cspace)
        and BerthReplyOrFault[s1, s2]
        and s2.parseInFlight = False
        and RevokeSubtree[s2, s3, dRev]
        and dRev not in s3.activeDomains
} for 5

run WitnessByzantineCoreMintBlocked {
    some s0, s1: State, idx: SlotIndex, eEvil: CapEntry |
        Init[s0]
        and eEvil.kind = DeviceIoKind
        and ByzantineCoreMint[s0, s1, Berth, idx, eEvil]
        and s1.cspace = s0.cspace
} for 5

// --- Exhaustive Soundness Assertions (ALL MUST BE UNSAT / 0 Counterexamples!) ---

assert InitEstablishesInv {
    all s: State | Init[s] implies Inv[s]
}

assert PreservesByzantineCoreMint {
    all s, sNext: State, t: Process, idx: SlotIndex, e: CapEntry |
        (Inv[s] and ByzantineCoreMint[s, sNext, t, idx, e]) implies Inv[sNext]
}

assert PreservesBerthReplyOrFault {
    all s, sNext: State |
        (Inv[s] and BerthReplyOrFault[s, sNext]) implies Inv[sNext]
}

assert PreservesRevokeSubtree {
    all s, sNext: State, root: Domain |
        (Inv[s] and RevokeSubtree[s, sNext, root]) implies Inv[sNext]
}

assert BerthZeroPrivilege {
    all s: State | Inv[s] implies
        all idx: SlotIndex, e: CapEntry | (idx -> e) in Berth.(s.cspace) =>
            (e.kind not in (CoreControlKind + DeviceIoKind + IoQueueKind + VfsMountKind + TraceSessionKind)
             and (e.kind = ImageReadKind => e.mode = LeaseUntilReplyMode))
}

assert RevokedSubtreeHasNoLiveCaps {
    all s, sNext: State, root: Domain |
        (Inv[s] and RevokeSubtree[s, sNext, root]) implies
            all p: Process, idx: SlotIndex, e: CapEntry |
                ((idx -> e) in p.(sNext.cspace) and
                 (p.domain in root.*(~domParent) or e.grantDomain in root.*(~domParent) or e.targetDomain in root.*(~domParent)))
                implies not capEntryLive[sNext, p, e]
}

check InitEstablishesInv for 7 but 1 State
check PreservesByzantineCoreMint for 6 but 2 State
check PreservesBerthReplyOrFault for 6 but 2 State
check PreservesRevokeSubtree for 6 but 2 State
check BerthZeroPrivilege for 7 but 1 State
check RevokedSubtreeHasNoLiveCaps for 6 but 2 State
