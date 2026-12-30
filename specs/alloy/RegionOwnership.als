// HALOS v0.6.0 Formal Alloy 6 Model: Disjoint Physical Frame Ownership Across
// All FrameStates, 6-Variant RegionBacking, Strict W^X + Protection::None Guard
// + TextRelocationForbidden, MSI-X Table/PBA BAR Exclusion, and Per-CPU
// CorePollStack PML4[255] Isolation
// (`HALOS-MEMORY-SPEC-v0_6_0.md §4.2-§4.8, §8`, `IOMMU-IO-SPEC-v0_6_0.md §2, §6.1`).

module RegionOwnership

sig VirtPage {}
sig PhysFrame {}

// Each CPU owns a distinct permanent KernelStatic Option B CorePollStack frame.
sig Cpu {
    pollFrame: one PhysFrame
}

// Disjoint MMIO hardware BAR physical pages (distinct from RAM PhysFrames):
// MSI-X Table & PBA pages are strictly excluded from Ring-3 MmioBar mappings!
sig MmioBarPage {}
sig MsixBarPage in MmioBarPage {}

// All HALOS v0.6.0 physical frame lifecycle states (`halos_kmem::FrameState`).
abstract sig FrameState {}
one sig
    FsFree,
    FsKernel,
    FsPageTable,
    FsUserRam,
    FsDmaPinned,
    FsIoQueuePool,
    FsTopologyState,
    FsTraceRing
    extends FrameState {}

// Explicit permission bits proving strict W^X (`no r | PermWrite + PermExec in r.perms`).
abstract sig PermBit {}
one sig PermRead, PermWrite, PermExec extends PermBit {}

// Complete 6-variant HALOS v0.6.0 `RegionBacking`.
abstract sig RegionBacking {}
one sig
    BackRam,
    BackGuard,
    BackMmioBar,
    BackDmaPinned,
    BackIoQueuePool,
    BackTopologyState
    extends RegionBacking {}

// Region attribute classification.
abstract sig RegionAttr {}
one sig AttrCode, AttrRodata, AttrRelRo, AttrData, AttrGuard, AttrMmio, AttrDma, AttrIoQueue, AttrTopo extends RegionAttr {}

sig Region {
    attr: one RegionAttr,
    backing: one RegionBacking,
    perms: set PermBit,          // empty set == `Protection::None` (Guard)
    pages: set VirtPage,
    hasRelocation: one Bool
}

abstract sig Bool {}
one sig True, False extends Bool {}

sig AddressSpace {}
one sig SupervisorCoreSpace extends AddressSpace {}

// Option B per-CPU CorePollStack virtual slot (`PML4[255]`) strictly disjoint from
// persistent per-process `PML4[0..255]` virtual pages!
one sig CorePollStackVa extends VirtPage {}

// Explicit kernel memory + frame-state + per-CPU CorePollStack snapshot state.
sig State {
    liveSpaces: set AddressSpace,
    frameState: PhysFrame -> one FrameState,
    spaceRegions: AddressSpace -> set Region,
    ptRamMap: AddressSpace -> VirtPage -> lone PhysFrame,
    ptMmioMap: AddressSpace -> VirtPage -> lone MmioBarPage,
    cpuPollingSpace: Cpu -> lone AddressSpace
}

// --- Minimal Structural Typing ---

fact StructuralTyping {
    all r: Region | some r.pages
    // Persistent regions live strictly in PML4[0..255] (never overlapping PML4[255] CorePollStackVa).
    all r: Region | CorePollStackVa not in r.pages
    // Each CPU owns a distinct permanent CorePollStack physical frame.
    all f: PhysFrame | lone pollFrame.f
}

// --- Helper Predicates ---

pred regionWellTyped[r: Region] {
    // Structural W^X: writable and executable NEVER coexist.
    not ((PermWrite + PermExec) in r.perms)

    // NO-TEXT-RELOC-EVER: relocations permitted strictly on Data or RelRo (sealed RO before PTE).
    r.hasRelocation = True => r.attr in (AttrData + AttrRelRo)

    // Exact RegionAttr <-> RegionBacking <-> Protection correspondence:
    (r.attr = AttrGuard)   => (r.backing = BackGuard and no r.perms)
    (r.attr = AttrCode)    => (r.backing = BackRam and r.perms = (PermRead + PermExec))
    (r.attr = AttrRodata)  => (r.backing = BackRam and r.perms = PermRead)
    (r.attr = AttrRelRo)   => (r.backing = BackRam and r.perms = PermRead)
    (r.attr = AttrData)    => (r.backing = BackRam and r.perms = (PermRead + PermWrite))
    (r.attr = AttrMmio)    => (r.backing = BackMmioBar and r.perms = (PermRead + PermWrite))
    (r.attr = AttrDma)     => (r.backing = BackDmaPinned and r.perms = (PermRead + PermWrite))
    (r.attr = AttrIoQueue) => (r.backing = BackIoQueuePool and r.perms = (PermRead + PermWrite))
    (r.attr = AttrTopo)    => (r.backing = BackTopologyState and r.perms in (PermRead + PermWrite) and PermRead in r.perms)
}

fun expectedFrameStateFor[b: RegionBacking]: lone FrameState {
    b = BackRam           => FsUserRam
    else b = BackDmaPinned   => FsDmaPinned
    else b = BackIoQueuePool => FsIoQueuePool
    else b = BackTopologyState => FsTopologyState
    else none
}

// --- Explicit HALOS v0.6.0 Memory Safety Invariant ---

pred Inv[s: State] {
    // 1. Dead/destroyed spaces hold zero regions, zero mappings, and never poll on any CPU.
    (s.spaceRegions).Region in s.liveSpaces
    (s.ptRamMap).PhysFrame.VirtPage in s.liveSpaces
    (s.ptMmioMap).MmioBarPage.VirtPage in s.liveSpaces
    Cpu.(s.cpuPollingSpace) in s.liveSpaces

    // 2. Exclusive Region ownership & non-overlapping virtual pages inside each AddressSpace.
    all r: Region | lone (s.spaceRegions).r
    all sp: s.liveSpaces, v: VirtPage | lone (sp.(s.spaceRegions) & pages.v)

    // 3. Every active Region satisfies W^X, NO-TEXT-RELOC-EVER, and exact backing/PTE rules.
    all sp: s.liveSpaces, r: sp.(s.spaceRegions) {
        regionWellTyped[r]
        // TopologyStateRegion is mapped exclusively inside SupervisorCoreSpace.
        r.backing = BackTopologyState => sp = SupervisorCoreSpace
        // Guard (`Protection::None`) has ZERO RAM or MMIO PTEs.
        r.backing = BackGuard => {
            no (r.pages & (sp.(s.ptRamMap)).PhysFrame)
            no (r.pages & (sp.(s.ptMmioMap)).MmioBarPage)
        }
        // MmioBar maps strictly non-MSI-X BAR pages (never RAM, never MSI-X Table/PBA!).
        r.backing = BackMmioBar => {
            no (r.pages & (sp.(s.ptRamMap)).PhysFrame)
            r.pages in (sp.(s.ptMmioMap)).MmioBarPage
            no ((r.pages).(sp.(s.ptMmioMap)) & MsixBarPage)
        }
        // RAM/DmaPinned/IoQueuePool/TopologyState map strictly RAM frames of matching FrameState.
        r.backing in (BackRam + BackDmaPinned + BackIoQueuePool + BackTopologyState) => {
            no (r.pages & (sp.(s.ptMmioMap)).MmioBarPage)
            r.pages in (sp.(s.ptRamMap)).PhysFrame
            all f: (r.pages).(sp.(s.ptRamMap)) | s.frameState[f] = expectedFrameStateFor[r.backing]
        }
    }

    // 4. Complete PTE accounting: no orphan RAM or MMIO PTEs exist outside `spaceRegions`.
    all sp: s.liveSpaces {
        (sp.(s.ptRamMap)).PhysFrame in (sp.(s.spaceRegions)).pages
        (sp.(s.ptMmioMap)).MmioBarPage in (sp.(s.spaceRegions)).pages
    }

    // 5. Exclusive physical frame ownership across all RAM/DMA/IoQueue/Topology mappings & CPUs:
    //    at most one (AddressSpace, VirtPage) maps any PhysFrame, and no user PTE ever aliases
    //    a Kernel, PageTable, TraceRing, Free, or per-CPU CorePollStack frame!
    all f: PhysFrame | lone (s.ptRamMap).f
    all c: Cpu | s.frameState[c.pollFrame] = FsKernel
    no (Cpu.pollFrame & VirtPage.(AddressSpace.(s.ptRamMap)))

    // 6. Per-CPU CorePollStack PML4[255] exclusivity: each process polls on at most 1 CPU.
    all sp: AddressSpace | lone (s.cpuPollingSpace).sp
}

// --- Initial State & First-Order Relational Transitions ---

pred Init[s: State] {
    no s.liveSpaces
    no s.spaceRegions
    no s.ptRamMap
    no s.ptMmioMap
    no s.cpuPollingSpace
    all c: Cpu | s.frameState[c.pollFrame] = FsKernel
    all f: PhysFrame - Cpu.pollFrame |
        s.frameState[f] in (FsFree + FsKernel + FsPageTable + FsTraceRing)
}

pred CreateSpace[s, sNext: State, sp: AddressSpace] {
    sp not in s.liveSpaces
    sNext.liveSpaces = s.liveSpaces + sp
    sNext.frameState = s.frameState
    sNext.spaceRegions = s.spaceRegions
    sNext.ptRamMap = s.ptRamMap
    sNext.ptMmioMap = s.ptMmioMap
    sNext.cpuPollingSpace = s.cpuPollingSpace
}

// Map a Guard (`Protection::None`) or MmioBar (excluding MSI-X Table/PBA!) region.
pred MapNonRamRegion[s, sNext: State, sp: AddressSpace, r: Region] {
    sp in s.liveSpaces
    r not in AddressSpace.(s.spaceRegions)
    no (r.pages & (sp.(s.spaceRegions)).pages)
    regionWellTyped[r]
    r.backing in (BackGuard + BackMmioBar)
    sNext.liveSpaces = s.liveSpaces
    sNext.frameState = s.frameState
    sNext.spaceRegions = s.spaceRegions + (sp -> r)
    sNext.ptRamMap = s.ptRamMap
    sNext.cpuPollingSpace = s.cpuPollingSpace
    (r.backing = BackGuard) => {
        sNext.ptMmioMap = s.ptMmioMap
    } else {
        s.ptMmioMap in sNext.ptMmioMap
        let added = sNext.ptMmioMap - s.ptMmioMap {
            added.MmioBarPage = sp -> r.pages
            all v: r.pages | one v.(sp.added)
            no (r.pages.(sp.added) & MsixBarPage)
        }
    }
}

// Map a RAM / DmaPinned / IoQueuePool / TopologyState region claiming disjoint Free frames.
pred MapRamBackedRegion[s, sNext: State, sp: AddressSpace, r: Region] {
    sp in s.liveSpaces
    r not in AddressSpace.(s.spaceRegions)
    no (r.pages & (sp.(s.spaceRegions)).pages)
    regionWellTyped[r]
    r.backing in (BackRam + BackDmaPinned + BackIoQueuePool + BackTopologyState)
    r.backing = BackTopologyState => sp = SupervisorCoreSpace
    sNext.liveSpaces = s.liveSpaces
    sNext.spaceRegions = s.spaceRegions + (sp -> r)
    sNext.ptMmioMap = s.ptMmioMap
    sNext.cpuPollingSpace = s.cpuPollingSpace
    // Functional & injective allocation strictly from FsFree frames (no difference relation).
    sNext.ptRamMap - (sp -> r.pages -> PhysFrame) = s.ptRamMap
    all v: r.pages | one v.(sp.(sNext.ptRamMap))
    all f: (r.pages).(sp.(sNext.ptRamMap)) {
        lone (sp.(sNext.ptRamMap)).f
        s.frameState[f] = FsFree
    }
    sNext.frameState = s.frameState ++ ((r.pages).(sp.(sNext.ptRamMap)) -> expectedFrameStateFor[r.backing])
}

// Enter / exit Option B per-CPU CorePollStack at PML4[255].
pred EnterCorePollStack[s, sNext: State, c: Cpu, sp: AddressSpace] {
    sp in s.liveSpaces
    no s.cpuPollingSpace[c]
    no (s.cpuPollingSpace).sp
    sNext.liveSpaces = s.liveSpaces
    sNext.frameState = s.frameState
    sNext.spaceRegions = s.spaceRegions
    sNext.ptRamMap = s.ptRamMap
    sNext.ptMmioMap = s.ptMmioMap
    sNext.cpuPollingSpace = s.cpuPollingSpace + (c -> sp)
}

pred ExitCorePollStack[s, sNext: State, c: Cpu] {
    some s.cpuPollingSpace[c]
    sNext.liveSpaces = s.liveSpaces
    sNext.frameState = s.frameState
    sNext.spaceRegions = s.spaceRegions
    sNext.ptRamMap = s.ptRamMap
    sNext.ptMmioMap = s.ptMmioMap
    sNext.cpuPollingSpace = s.cpuPollingSpace - (c -> AddressSpace)
}

// Destroy AddressSpace: unmaps all regions and returns Ram/DmaPinned/IoQueuePool frames to FsFree
// while preserving KernelStatic TopologyState frames (never freed to FrameAllocator!).
pred DestroySpace[s, sNext: State, sp: AddressSpace] {
    sp in s.liveSpaces
    no (s.cpuPollingSpace).sp
    sNext.liveSpaces = s.liveSpaces - sp
    sNext.spaceRegions = s.spaceRegions - (sp -> Region)
    sNext.ptRamMap = s.ptRamMap - (sp -> VirtPage -> PhysFrame)
    sNext.ptMmioMap = s.ptMmioMap - (sp -> VirtPage -> MmioBarPage)
    sNext.cpuPollingSpace = s.cpuPollingSpace
    let freed = { f: VirtPage.(sp.(s.ptRamMap)) | s.frameState[f] in (FsUserRam + FsDmaPinned + FsIoQueuePool) } {
        sNext.frameState = s.frameState ++ (freed -> FsFree)
    }
}

pred Step[s, sNext: State] {
    (some sp: AddressSpace | CreateSpace[s, sNext, sp])
    or (some sp: AddressSpace, r: Region | MapNonRamRegion[s, sNext, sp, r])
    or (some sp: AddressSpace, r: Region | MapRamBackedRegion[s, sNext, sp, r])
    or (some c: Cpu, sp: AddressSpace | EnterCorePollStack[s, sNext, c, sp])
    or (some c: Cpu | ExitCorePollStack[s, sNext, c])
    or (some sp: AddressSpace | DestroySpace[s, sNext, sp])
}

// --- Non-Vacuity Witnesses (ALL MUST BE SAT!) ---

run WitnessFullMappingsAndPollStack {
    some s0, s1, s2, s3, s4, s5: State, sp: AddressSpace, rCode, rGuard, rMmio: Region, c: Cpu |
        Init[s0]
        and CreateSpace[s0, s1, sp]
        and MapRamBackedRegion[s1, s2, sp, rCode]
        and rCode.attr = AttrCode
        and MapNonRamRegion[s2, s3, sp, rGuard]
        and rGuard.attr = AttrGuard
        and MapNonRamRegion[s3, s4, sp, rMmio]
        and rMmio.attr = AttrMmio
        and EnterCorePollStack[s4, s5, c, sp]
        and some MsixBarPage
} for 6

run WitnessDmaAndTraceDisjoint {
    some s0, s1, s2: State, sp: AddressSpace, rDma: Region, fTrace: PhysFrame |
        Init[s0]
        and s0.frameState[fTrace] = FsTraceRing
        and CreateSpace[s0, s1, sp]
        and MapRamBackedRegion[s1, s2, sp, rDma]
        and rDma.attr = AttrDma
        and fTrace not in VirtPage.(sp.(s2.ptRamMap))
} for 5

// --- Exhaustive Soundness Assertions (ALL MUST BE UNSAT / 0 Counterexamples!) ---

assert InitEstablishesInv {
    all s: State | Init[s] implies Inv[s]
}

assert PreservesCreateSpace {
    all s, sNext: State, sp: AddressSpace |
        (Inv[s] and CreateSpace[s, sNext, sp]) implies Inv[sNext]
}

assert PreservesMapNonRamRegion {
    all s, sNext: State, sp: AddressSpace, r: Region |
        (Inv[s] and MapNonRamRegion[s, sNext, sp, r]) implies Inv[sNext]
}

assert PreservesMapRamBackedRegion {
    all s, sNext: State, sp: AddressSpace, r: Region |
        (Inv[s] and MapRamBackedRegion[s, sNext, sp, r]) implies Inv[sNext]
}

assert PreservesCorePollStack {
    all s, sNext: State, c: Cpu |
        (Inv[s] and ((some sp: AddressSpace | EnterCorePollStack[s, sNext, c, sp]) or ExitCorePollStack[s, sNext, c]))
            implies Inv[sNext]
}

assert PreservesDestroySpace {
    all s, sNext: State, sp: AddressSpace |
        (Inv[s] and DestroySpace[s, sNext, sp]) implies Inv[sNext]
}

assert StrictWXNoWritableExecutable {
    all s: State | Inv[s] implies
        no r: AddressSpace.(s.spaceRegions) | (PermWrite + PermExec) in r.perms
}

assert MsixExcludedFromRing3Mmio {
    all s: State | Inv[s] implies
        no (VirtPage.(AddressSpace.(s.ptMmioMap)) & MsixBarPage)
}

assert CorePollStackIsolatedFromUserSpaces {
    all s: State | Inv[s] implies
        no (Cpu.pollFrame & VirtPage.(AddressSpace.(s.ptRamMap)))
}

check InitEstablishesInv for 6 but 1 State
check PreservesCreateSpace for 5 but 2 State
check PreservesMapNonRamRegion for 5 but 2 State
check PreservesMapRamBackedRegion for 5 but 2 State
check PreservesCorePollStack for 5 but 2 State
check PreservesDestroySpace for 5 but 2 State
check StrictWXNoWritableExecutable for 6 but 1 State
check MsixExcludedFromRing3Mmio for 6 but 1 State
check CorePollStackIsolatedFromUserSpaces for 6 but 1 State
