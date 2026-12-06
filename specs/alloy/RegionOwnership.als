// HALOS v0.5.0 Formal Alloy 6 Model: Virtual Region Non-Overlap, Exclusive
// Physical Frame Ownership, Structural W^X, and Unmapped GUARD Invariants
// (HALOS-MEMORY-SPEC v0.5.0 §4.1-§4.8, §7-§8; crates/halos-mem).
//
// Uses explicit state predicates `Inv[s]` and first-order relational transitions
// `Step[s, s']` (`CreateSpace`, `MapRegion`, `DestroyProcess`) to prove
// inductive preservation of disjoint physical ownership, W^X, and unmapped guards.

module RegionOwnership

sig VirtPage {}
sig PhysFrame {}

// Structural W^X protection enum (RWX is structurally unrepresentable).
abstract sig Protection {}
one sig ProtNone, ProtRO, ProtRW, ProtRX extends Protection {}

// Region kinds synthesized or loaded by the kernel constructor.
abstract sig RegionAttr {}
one sig AttrCode, AttrRodata, AttrData, AttrHeap, AttrStack, AttrTls, AttrGuard extends RegionAttr {}

sig Region {
    attr: one RegionAttr,
    prot: one Protection,
    pages: set VirtPage
}

sig AddressSpace {}

// Explicit kernel memory-subsystem snapshot state.
sig State {
    liveSpaces: set AddressSpace,
    spaceRegions: AddressSpace -> set Region,
    ptMap: AddressSpace -> VirtPage -> lone PhysFrame
}

// --- Minimal Structural Typing ---

fact RegionsNonEmpty {
    all r: Region | some r.pages
}

// --- Helper Predicates ---

pred regionWxValid[r: Region] {
    r.attr = AttrGuard  => r.prot = ProtNone
    r.attr = AttrCode   => r.prot = ProtRX
    r.attr = AttrRodata => r.prot = ProtRO
    r.attr in (AttrData + AttrHeap + AttrStack + AttrTls) => r.prot = ProtRW
}

// --- Explicit Memory Safety Invariant ---

pred Inv[s: State] {
    // 1. Dead/destroyed address spaces hold zero regions and zero page-table mappings.
    all sp: AddressSpace - s.liveSpaces {
        no sp.(s.spaceRegions)
        no sp.(s.ptMap)
    }

    // 2. Every active Region descriptor belongs to at most one live AddressSpace.
    all disj sp1, sp2: s.liveSpaces | no (sp1.(s.spaceRegions) & sp2.(s.spaceRegions))

    // 3. Pairwise disjoint virtual pages across regions inside each AddressSpace.
    all sp: s.liveSpaces, disj r1, r2: sp.(s.spaceRegions) | no (r1.pages & r2.pages)

    // 4. Structural W^X & exact GUARD unmapped invariant.
    all sp: s.liveSpaces, r: sp.(s.spaceRegions) {
        regionWxValid[r]
        r.attr = AttrGuard  => no (r.pages & (sp.(s.ptMap)).PhysFrame)
        r.attr != AttrGuard => r.pages in (sp.(s.ptMap)).PhysFrame
    }
    all sp: s.liveSpaces | (sp.(s.ptMap)).PhysFrame in (sp.(s.spaceRegions)).pages

    // 5. Exclusive physical frame ownership (zero cross-process aliasing & zero double-mapping).
    all f: PhysFrame, sp1, sp2: AddressSpace, v1, v2: VirtPage |
        ((sp1 -> v1 -> f) in s.ptMap and (sp2 -> v2 -> f) in s.ptMap) =>
            (sp1 = sp2 and v1 = v2)
}

// --- Initial State & First-Order Relational Transitions ---

pred Init[s: State] {
    no s.liveSpaces
    no s.spaceRegions
    no s.ptMap
}

pred CreateSpace[s, s': State, sp: AddressSpace] {
    sp not in s.liveSpaces
    s'.liveSpaces = s.liveSpaces + sp
    s'.spaceRegions = s.spaceRegions
    s'.ptMap = s.ptMap
}

pred MapRegion[s, s': State, sp: AddressSpace, r: Region] {
    sp in s.liveSpaces
    r not in AddressSpace.(s.spaceRegions)
    no (r.pages & (sp.(s.spaceRegions)).pages)
    regionWxValid[r]
    s'.liveSpaces = s.liveSpaces
    s'.spaceRegions = s.spaceRegions + (sp -> r)
    all other: AddressSpace - sp | other.(s'.ptMap) = other.(s.ptMap)
    all v: (sp.(s.ptMap)).PhysFrame | v.(sp.(s'.ptMap)) = v.(sp.(s.ptMap))
    (r.attr = AttrGuard) => {
        sp.(s'.ptMap) = sp.(s.ptMap)
    } else {
        (sp.(s'.ptMap)).PhysFrame = (sp.(s.ptMap)).PhysFrame + r.pages
        all v: r.pages | one v.(sp.(s'.ptMap))
        all disj v1, v2: r.pages | v1.(sp.(s'.ptMap)) != v2.(sp.(s'.ptMap))
        no ((r.pages).(sp.(s'.ptMap)) & VirtPage.(AddressSpace.(s.ptMap)))
    }
}

pred DestroyProcess[s, s': State, sp: AddressSpace] {
    sp in s.liveSpaces
    s'.liveSpaces = s.liveSpaces - sp
    s'.spaceRegions = s.spaceRegions - (sp -> Region)
    all other: AddressSpace - sp | other.(s'.ptMap) = other.(s.ptMap)
    no sp.(s'.ptMap)
}

pred Step[s, s': State] {
    (some sp: AddressSpace | CreateSpace[s, s', sp])
    or (some sp: AddressSpace, r: Region | MapRegion[s, s', sp, r])
    or (some sp: AddressSpace | DestroyProcess[s, s', sp])
}

// --- Non-Vacuity Witness & Inductive Preservation Checks ---

run Witness {
    some s0, s1, s2, s3: State, sp: AddressSpace, rCode, rGuard: Region |
        Init[s0]
        and CreateSpace[s0, s1, sp]
        and MapRegion[s1, s2, sp, rCode]
        and MapRegion[s2, s3, sp, rGuard]
        and rCode.attr = AttrCode
        and rGuard.attr = AttrGuard
} for 5

assert InitEstablishesInv {
    all s: State | Init[s] implies Inv[s]
}

assert InductivePreservation {
    all s, s': State | Inv[s] and Step[s, s'] implies Inv[s']
}

check InitEstablishesInv for 12
check InductivePreservation for 12
