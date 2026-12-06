// HALOS v0.5.0 Formal Alloy 6 Model: Capability Space Isolation, Domain
// Separation, Zero-Authority Berth, and Revocation Subtree Closure
// (SENTINEL-SPEC v0.5.0 §2.2, §5.2; HALOS-MEMORY-SPEC v0.5.0 §6).
//
// Uses explicit state-predicate invariants `Inv[s]` and relational transition
// predicates `Step[s, s']` to verify inductive preservation and non-vacuity.

module CSpaceIsolation

// Disjoint security domains (each process belongs to exactly one Domain).
sig Domain {
    bridgedTo: set Domain
}

// Three mutually disjoint, domain-separated capability token classes.
abstract sig CapKind {}
one sig MemoryKind, AuthorityKind, DeviceIoKind extends CapKind {}

// Kernel-privileged rights vs unprivileged data/IPC rights.
abstract sig Right {}
one sig
    RRead, RWrite, RExec,
    RImageRead, REndpointSend, REndpointRecv,
    RConstruct, RProcLifecycle, RSandbox,
    RMmio, RDma
    extends Right {}

fun kernelAuthorityRights: set Right {
    RConstruct + RProcLifecycle + RSandbox
}

fun memoryRights: set Right {
    RRead + RWrite + RExec
}

fun deviceIoRights: set Right {
    RMmio + RDma
}

// Unprivileged & privileged processes with isolated CSpaces.
sig Process {
    domain: one Domain
}

one sig SentinelCore extends Process {}
one sig Berth extends Process {}

// Opaque kernel-minted capability token descriptors.
sig Capability {
    kind: one CapKind,
    targetDomain: one Domain,
    rights: set Right,
    parent: lone Capability
}

// Explicit kernel CSpace + revocation snapshot state.
sig State {
    cspace: Process -> set Capability,
    revoked: set Capability
}

// --- Minimal Domain-of-Discourse Typing (non-security structural facts) ---

fact StructuralTyping {
    // Sentinel-Core and Berth always reside in strictly disjoint security domains.
    SentinelCore.domain != Berth.domain
    // Explicit cross-domain bridges are irreflexive.
    no iden & bridgedTo
    // Capability derivation graph is acyclic.
    no c: Capability | c in c.^parent
}

// --- Helper Predicates ---

pred capTypedValid[c: Capability] {
    some c.rights
    c.kind = MemoryKind    => (c.rights in memoryRights and not ((RWrite + RExec) in c.rights))
    c.kind = DeviceIoKind  => (c.rights in deviceIoRights)
    c.kind = AuthorityKind => no (c.rights & (memoryRights + deviceIoRights))
}

pred capAllowedForHolder[p: Process, c: Capability] {
    (p != SentinelCore) => {
        no (c.rights & kernelAuthorityRights)
        c.kind in (MemoryKind + DeviceIoKind) => c.targetDomain = p.domain
        c.kind = AuthorityKind =>
            (c.targetDomain = p.domain or c.targetDomain in p.domain.bridgedTo)
    }
    (p = Berth) => {
        c.kind != DeviceIoKind
        no (c.rights & (kernelAuthorityRights + deviceIoRights))
    }
}

// --- Explicit Security State Invariant (NOT assumed as global facts!) ---

pred Inv[s: State] {
    // 1. Disjoint CSpace ownership: no capability slot token is shared across two processes.
    all disj p1, p2: Process | no (p1.(s.cspace) & p2.(s.cspace))

    // 2. Every held capability satisfies domain-separated kind/W^X typing and holder confinement.
    all p: Process, c: p.(s.cspace) {
        capTypedValid[c]
        capAllowedForHolder[p, c]
    }

    // 3. Derivation lineage closure & strict attenuation from non-Core parents.
    all c: Process.(s.cspace) | some c.parent => {
        c.parent in Process.(s.cspace)
        (c.parent not in SentinelCore.(s.cspace)) => {
            c.kind = c.parent.kind
            c.rights in c.parent.rights
            c.targetDomain = c.parent.targetDomain
        }
    }

    // 4. Generational BFS revocation subtree closure: no live capability has a revoked ancestor.
    all c: Process.(s.cspace) | (some a: c.^parent | a in s.revoked) => c in s.revoked
}

// --- Initial State & Relational Transitions ---

pred Init[s: State] {
    some root: Capability {
        no root.parent
        root.kind = AuthorityKind
        root.targetDomain = SentinelCore.domain
        RConstruct in root.rights
        capTypedValid[root]
        s.cspace = SentinelCore -> root
    }
    no s.revoked
}

// Core mints a fresh capability for `target` under its active CONSTRUCT root.
pred CoreMint[s, s': State, target: Process, root, c: Capability] {
    root in SentinelCore.(s.cspace)
    root not in s.revoked
    RConstruct in root.rights
    c not in Process.(s.cspace)
    c not in s.revoked
    c.parent = root
    capTypedValid[c]
    capAllowedForHolder[target, c]
    s'.cspace = s.cspace + (target -> c)
    s'.revoked = s.revoked
}

// Strictly attenuated derivation from an active capability `srcCap` to `newCap`.
pred Delegate[s, s': State, srcProc, dstProc: Process, srcCap, newCap: Capability] {
    srcCap in srcProc.(s.cspace)
    srcCap not in s.revoked
    newCap not in Process.(s.cspace)
    newCap not in s.revoked
    newCap.parent = srcCap
    newCap.kind = srcCap.kind
    newCap.targetDomain = srcCap.targetDomain
    some newCap.rights
    newCap.rights in srcCap.rights
    capTypedValid[newCap]
    capAllowedForHolder[dstProc, newCap]
    s'.cspace = s.cspace + (dstProc -> newCap)
    s'.revoked = s.revoked
}

// Generational BFS subtree revocation starting at `root`.
pred RevokeSubtree[s, s': State, root: Capability] {
    root in Process.(s.cspace)
    s'.cspace = s.cspace
    s'.revoked = s.revoked + (root.*(~parent))
}

pred Step[s, s': State] {
    (some target: Process, root, c: Capability | CoreMint[s, s', target, root, c])
    or (some sp, dp: Process, sc, nc: Capability | Delegate[s, s', sp, dp, sc, nc])
    or (some root: Capability | RevokeSubtree[s, s', root])
}

// --- Non-Vacuity Witness & Inductive Preservation Checks ---

run Witness {
    some s0, s1, s2: State |
        Init[s0]
        and Step[s0, s1]
        and Step[s1, s2]
        and some Berth.(s1.cspace)
        and some s2.revoked
} for 5

assert InitEstablishesInv {
    all s: State | Init[s] implies Inv[s]
}

assert InductivePreservation {
    all s, s': State | Inv[s] and Step[s, s'] implies Inv[s']
}

assert BerthHasNoKernelAuthority {
    all s: State | Inv[s] implies
        all c: Berth.(s.cspace) |
            c.kind != DeviceIoKind and no (c.rights & (kernelAuthorityRights + deviceIoRights))
}

check InitEstablishesInv for 12
check InductivePreservation for 12
check BerthHasNoKernelAuthority for 12
