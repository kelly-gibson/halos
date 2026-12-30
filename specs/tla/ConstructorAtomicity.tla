----------------------- MODULE ConstructorAtomicity -----------------------
(*
 * HALOS v0.6.0 Zero-Writable-Instant W^X, Two-Phase X86StagingRoot ->
 * X86PublishedRoot, 6-Variant RegionBacking, TextRelocationForbidden, and
 * Two-Phase StagedCSpaceOps Atomic Constructor Model
 * (`HALOS-MEMORY-SPEC-v0_6_0.md §4.3-§4.4, §5.2-§5.3, §6-§7`,
 *  `SENTINEL-SPEC-v0_6_0.md §5.4` `NO-TEXT-RELOC-EVER`).
 *
 * Models 1:1 with `crates/halos-mem/src/constructor.rs`:
 *   - Two-phase `X86StagingRoot` (never loaded in any CPU CR3, 0 remote TLB
 *     visibility, strictly 0 shootdown IPIs during staging AND rollback) ->
 *     `X86PublishedRoot` atomic commit vs `LinearStaging::rollback` (100% frame
 *     conservation, 0 leaked frames).
 *   - Zero-writable-instant W^X: Ring 0 populates every frame (file bytes, BSS
 *     zeroes, and permitted `RW`/`RelRo` relocations) through `PHYS_MAP_BASE`
 *     BEFORE installing its user PTE ONCE with final protection (`RX` `.text`,
 *     `RO` `.rodata` / finalized `RelRo`, `RW` `NX` data/heap/stack, or `NONE`
 *     `Protection::None` `Guard`). No `.text` page is EVER mapped writable!
 *   - Explicit adversarial relocation input (`RelocTargets`): relocations into
 *     `RX` or `RO` are rejected fail-closed (`TextRelocationForbidden`) and
 *     roll back 100% of staged frames & staged CSpace ops.
 *   - All 6 `RegionBacking` variants (`Ram`, `Guard`, `MmioBar`, `DmaPinned`,
 *     `IoQueuePool`, `TopologyState`), tracking dynamic vs non-reclaimed frames.
 *   - Two-phase `StagedCSpaceOps` (`<= MaxMutations`, modeling Ring 0's `<= 32`
 *     `SlotMutation` staging) committing atomically with `X86PublishedRoot`.
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    TotalFrames,        \* Dynamic physical frame pool size, e.g. 6
    MaxRegions,         \* Max regions staged per address space, e.g. 3
    MaxMutations        \* Bounded StagedCSpaceOps mutation batch, e.g. 2

RegionIdx == 1..MaxRegions

RegionBackings == {
    "Ram",
    "Guard",
    "MmioBar",
    "DmaPinned",
    "IoQueuePool",
    "TopologyState"
}

(* Manifest segment/region semantic class prior to user PTE installation *)
SegKinds == {"TextRX", "RoData", "RelRo", "DataRW", "GuardNone", "TopoStatic"}

(* Final hardware user PTE protection (RWX is structurally unrepresentable!) *)
UserPtePerms == {"UNMAPPED", "NONE", "RO", "RW", "RX"}

Phases == {
    "Idle",
    "Validating",
    "DirectMapLoad",
    "StagingCSpace",
    "Published",
    "RollingBack"
}

VARIABLES
    phase,                  \* Current constructor phase
    rootState,              \* "None" | "X86StagingRoot" | "X86PublishedRoot"
    freeFrames,             \* Available dynamic frames in FrameAllocator
    stagedFrames,           \* Dynamic frames owned by unpublished X86StagingRoot
    publishedFrames,        \* Dynamic frames owned by X86PublishedRoot
    stagingIpis,            \* Shootdown IPIs fired while rootState = X86StagingRoot (must stay 0!)
    teardownIpis,           \* Shootdown IPIs fired on X86PublishedRoot teardown (<= 1 per destroy)
    targetRegions,          \* Number of regions in current ConstructRequest (0..MaxRegions)
    stagedCount,            \* Number of regions populated + mapped in X86StagingRoot so far
    reqSegKind,             \* [RegionIdx -> SegKinds]
    reqRelocIdx,            \* 0 (no reloc) or r \in 1..MaxRegions targeted by ELF relocation
    stagedBacking,          \* [RegionIdx -> RegionBackings \cup {"NONE"}]
    stagedUserPte,          \* [RegionIdx -> UserPtePerms] (user PTE installed in X86StagingRoot)
    publishedBacking,       \* [RegionIdx -> RegionBackings \cup {"NONE"}]
    publishedUserPte,       \* [RegionIdx -> UserPtePerms]
    relocAppliedTo,         \* SUBSET RegionIdx (regions that received an 8-byte relocation write)
    stagedCSpaceOps,        \* 0..MaxMutations (two-phase StagedCSpaceOps count)
    publishedCSpaceSlots,   \* 0..(MaxMutations + 1) (Slot 0 HEAP + committed SlotMutations)
    postCommitIoAttached    \* BOOLEAN (whether post-commit MmioBar/DmaPinned/IoQueuePool attached)

vars == <<
    phase, rootState, freeFrames, stagedFrames, publishedFrames,
    stagingIpis, teardownIpis, targetRegions, stagedCount,
    reqSegKind, reqRelocIdx, stagedBacking, stagedUserPte,
    publishedBacking, publishedUserPte, relocAppliedTo,
    stagedCSpaceOps, publishedCSpaceSlots, postCommitIoAttached
>>

EmptyBacking == [r \in RegionIdx |-> "NONE"]
EmptyPte     == [r \in RegionIdx |-> "UNMAPPED"]

ExpectedBacking(k) ==
    CASE k = "GuardNone"  -> "Guard"
      [] k = "TopoStatic" -> "TopologyState"
      [] OTHER            -> "Ram"

ExpectedFinalPte(k) ==
    CASE k = "TextRX"     -> "RX"
      [] k = "RoData"     -> "RO"
      [] k = "RelRo"      -> "RO"
      [] k = "DataRW"     -> "RW"
      [] k = "GuardNone"  -> "NONE"
      [] k = "TopoStatic" -> "RW"

PermitsRelocation(k) == k \in {"DataRW", "RelRo"}
ConsumesDynamicFrame(k) == k \in {"TextRX", "RoData", "RelRo", "DataRW"}

-----------------------------------------------------------------------------
(* Type invariant *)

TypeOK ==
    /\ phase \in Phases
    /\ rootState \in {"None", "X86StagingRoot", "X86PublishedRoot"}
    /\ freeFrames \in 0..TotalFrames
    /\ stagedFrames \in 0..TotalFrames
    /\ publishedFrames \in 0..TotalFrames
    /\ stagingIpis \in 0..2
    /\ teardownIpis \in 0..1
    /\ targetRegions \in 0..MaxRegions
    /\ stagedCount \in 0..MaxRegions
    /\ reqSegKind \in [RegionIdx -> SegKinds]
    /\ reqRelocIdx \in 0..MaxRegions
    /\ stagedBacking \in [RegionIdx -> RegionBackings \cup {"NONE"}]
    /\ stagedUserPte \in [RegionIdx -> UserPtePerms]
    /\ publishedBacking \in [RegionIdx -> RegionBackings \cup {"NONE"}]
    /\ publishedUserPte \in [RegionIdx -> UserPtePerms]
    /\ relocAppliedTo \subseteq RegionIdx
    /\ stagedCSpaceOps \in 0..MaxMutations
    /\ publishedCSpaceSlots \in 0..(MaxMutations + 1)
    /\ postCommitIoAttached \in BOOLEAN

-----------------------------------------------------------------------------
(* Initial state *)

Init ==
    /\ phase = "Idle"
    /\ rootState = "None"
    /\ freeFrames = TotalFrames
    /\ stagedFrames = 0
    /\ publishedFrames = 0
    /\ stagingIpis = 0
    /\ teardownIpis = 0
    /\ targetRegions = 0
    /\ stagedCount = 0
    /\ reqSegKind = [r \in RegionIdx |-> "DataRW"]
    /\ reqRelocIdx = 0
    /\ stagedBacking = EmptyBacking
    /\ stagedUserPte = EmptyPte
    /\ publishedBacking = EmptyBacking
    /\ publishedUserPte = EmptyPte
    /\ relocAppliedTo = {}
    /\ stagedCSpaceOps = 0
    /\ publishedCSpaceSlots = 0
    /\ postCommitIoAttached = FALSE

-----------------------------------------------------------------------------
(* Two-phase constructor transitions *)

(* Begin construction with arbitrary region layout and optional (possibly hostile!) relocation *)
BeginConstruct(nRegs, kinds, relocIdx) ==
    /\ phase = "Idle"
    /\ rootState = "None"
    /\ nRegs \in 1..MaxRegions
    /\ kinds \in [RegionIdx -> SegKinds]
    /\ relocIdx \in 0..nRegs
    /\ phase' = "Validating"
    /\ rootState' = "X86StagingRoot"
    /\ targetRegions' = nRegs
    /\ stagedCount' = 0
    /\ reqSegKind' = kinds
    /\ reqRelocIdx' = relocIdx
    /\ stagedBacking' = EmptyBacking
    /\ stagedUserPte' = EmptyPte
    /\ relocAppliedTo' = {}
    /\ stagedCSpaceOps' = 0
    /\ teardownIpis' = 0
    /\ UNCHANGED <<
          freeFrames, stagedFrames, publishedFrames, stagingIpis,
          publishedBacking, publishedUserPte, publishedCSpaceSlots,
          postCommitIoAttached
       >>

(* NO-TEXT-RELOC-EVER gate: reject relocations targeting RX, RO, Guard, or TopologyState *)
ValidateRelocationReject ==
    /\ phase = "Validating"
    /\ reqRelocIdx # 0
    /\ ~PermitsRelocation(reqSegKind[reqRelocIdx])
    /\ phase' = "RollingBack"
    /\ UNCHANGED <<
          rootState, freeFrames, stagedFrames, publishedFrames,
          stagingIpis, teardownIpis, targetRegions, stagedCount,
          reqSegKind, reqRelocIdx, stagedBacking, stagedUserPte,
          publishedBacking, publishedUserPte, relocAppliedTo,
          stagedCSpaceOps, publishedCSpaceSlots, postCommitIoAttached
       >>

ValidateAccept ==
    /\ phase = "Validating"
    /\ (IF reqRelocIdx = 0 THEN TRUE ELSE PermitsRelocation(reqSegKind[reqRelocIdx]))
    /\ phase' = "DirectMapLoad"
    /\ UNCHANGED <<
          rootState, freeFrames, stagedFrames, publishedFrames,
          stagingIpis, teardownIpis, targetRegions, stagedCount,
          reqSegKind, reqRelocIdx, stagedBacking, stagedUserPte,
          publishedBacking, publishedUserPte, relocAppliedTo,
          stagedCSpaceOps, publishedCSpaceSlots, postCommitIoAttached
       >>

(*
 * Populate next region via Ring-0 PHYS_MAP_BASE direct-map (file bytes + permitted
 * DataRW/RelRo relocation), then install user PTE ONCE in X86StagingRoot with its
 * exact final protection (RX for .text, RO for .rodata/RelRo, RW for data, NONE for Guard).
 * Zero writable instant for RX/RO; zero TLB shootdown IPIs!
 *)
DirectMapLoadAndInstallPte ==
    /\ phase = "DirectMapLoad"
    /\ stagedCount < targetRegions
    /\ LET r == stagedCount + 1
           k == reqSegKind[r]
           needFrame == ConsumesDynamicFrame(k)
       IN /\ (needFrame => freeFrames > 0)
          /\ freeFrames' = IF needFrame THEN freeFrames - 1 ELSE freeFrames
          /\ stagedFrames' = IF needFrame THEN stagedFrames + 1 ELSE stagedFrames
          /\ stagedBacking' = [stagedBacking EXCEPT ![r] = ExpectedBacking(k)]
          /\ stagedUserPte' = [stagedUserPte EXCEPT ![r] = ExpectedFinalPte(k)]
          /\ relocAppliedTo' = IF r = reqRelocIdx THEN relocAppliedTo \cup {r} ELSE relocAppliedTo
          /\ stagedCount' = r
          /\ phase' = IF r = targetRegions THEN "StagingCSpace" ELSE "DirectMapLoad"
    /\ UNCHANGED <<
          rootState, publishedFrames, stagingIpis, teardownIpis,
          targetRegions, reqSegKind, reqRelocIdx,
          publishedBacking, publishedUserPte, stagedCSpaceOps,
          publishedCSpaceSlots, postCommitIoAttached
       >>

(* OOM or staging error triggers LinearStaging::rollback with 0 shootdown IPIs *)
TriggerStagingFailure ==
    /\ phase \in {"DirectMapLoad", "StagingCSpace"}
    /\ phase' = "RollingBack"
    /\ UNCHANGED <<
          rootState, freeFrames, stagedFrames, publishedFrames,
          stagingIpis, teardownIpis, targetRegions, stagedCount,
          reqSegKind, reqRelocIdx, stagedBacking, stagedUserPte,
          publishedBacking, publishedUserPte, relocAppliedTo,
          stagedCSpaceOps, publishedCSpaceSlots, postCommitIoAttached
       >>

(* Two-phase StagedCSpaceOps: stage one validated SlotMutation (<= MaxMutations) *)
StageOneCSpaceOp ==
    /\ phase = "StagingCSpace"
    /\ stagedCSpaceOps < MaxMutations
    /\ stagedCSpaceOps' = stagedCSpaceOps + 1
    /\ UNCHANGED <<
          phase, rootState, freeFrames, stagedFrames, publishedFrames,
          stagingIpis, teardownIpis, targetRegions, stagedCount,
          reqSegKind, reqRelocIdx, stagedBacking, stagedUserPte,
          publishedBacking, publishedUserPte, relocAppliedTo,
          publishedCSpaceSlots, postCommitIoAttached
       >>

(* Atomic commit: X86StagingRoot -> X86PublishedRoot + StagedCSpaceOps committed together *)
PublishAddressSpace ==
    /\ phase = "StagingCSpace"
    /\ stagedCount = targetRegions
    /\ phase' = "Published"
    /\ rootState' = "X86PublishedRoot"
    /\ publishedFrames' = stagedFrames
    /\ stagedFrames' = 0
    /\ publishedBacking' = stagedBacking
    /\ publishedUserPte' = stagedUserPte
    /\ stagedBacking' = EmptyBacking
    /\ stagedUserPte' = EmptyPte
    /\ publishedCSpaceSlots' = stagedCSpaceOps + 1   \* CapSlot(0) HEAP + committed mutations
    /\ stagedCSpaceOps' = 0
    /\ UNCHANGED <<
          freeFrames, stagingIpis, teardownIpis, targetRegions, stagedCount,
          reqSegKind, reqRelocIdx, relocAppliedTo, postCommitIoAttached
       >>

(* Post-commit runtime attachment of MmioBar / DmaPinned / IoQueuePool regions *)
AttachRuntimeIoRegion(ioKind) ==
    /\ phase = "Published"
    /\ ~postCommitIoAttached
    /\ targetRegions < MaxRegions
    /\ ioKind \in {"MmioBar", "DmaPinned", "IoQueuePool"}
    /\ LET r == targetRegions + 1
           needFrame == ioKind \in {"DmaPinned", "IoQueuePool"}
       IN /\ (needFrame => freeFrames > 0)
          /\ freeFrames' = IF needFrame THEN freeFrames - 1 ELSE freeFrames
          /\ publishedFrames' = IF needFrame THEN publishedFrames + 1 ELSE publishedFrames
          /\ publishedBacking' = [publishedBacking EXCEPT ![r] = ioKind]
          /\ publishedUserPte' = [publishedUserPte EXCEPT ![r] = "RW"]
          /\ targetRegions' = r
          /\ postCommitIoAttached' = TRUE
    /\ UNCHANGED <<
          phase, rootState, stagedFrames, stagingIpis, teardownIpis,
          stagedCount, reqSegKind, reqRelocIdx, stagedBacking, stagedUserPte,
          relocAppliedTo, stagedCSpaceOps, publishedCSpaceSlots
       >>

(* LinearStaging::rollback frees staged frames & clears StagedCSpaceOps with 0 IPIs *)
RollbackFrameStep ==
    /\ phase = "RollingBack"
    /\ stagedFrames > 0
    /\ stagedFrames' = stagedFrames - 1
    /\ freeFrames' = freeFrames + 1
    /\ UNCHANGED <<
          phase, rootState, publishedFrames, stagingIpis, teardownIpis,
          targetRegions, stagedCount, reqSegKind, reqRelocIdx,
          stagedBacking, stagedUserPte, publishedBacking, publishedUserPte,
          relocAppliedTo, stagedCSpaceOps, publishedCSpaceSlots,
          postCommitIoAttached
       >>

FinishRollback ==
    /\ phase = "RollingBack"
    /\ stagedFrames = 0
    /\ phase' = "Idle"
    /\ rootState' = "None"
    /\ targetRegions' = 0
    /\ stagedCount' = 0
    /\ stagedBacking' = EmptyBacking
    /\ stagedUserPte' = EmptyPte
    /\ relocAppliedTo' = {}
    /\ stagedCSpaceOps' = 0
    /\ UNCHANGED <<
          freeFrames, stagedFrames, publishedFrames, stagingIpis, teardownIpis,
          reqSegKind, reqRelocIdx, publishedBacking, publishedUserPte,
          publishedCSpaceSlots, postCommitIoAttached
       >>

(* DestroyPublished reclaims 100% of dynamic frames with <= 1 targeted shootdown IPI *)
DestroyPublished ==
    /\ phase = "Published"
    /\ freeFrames' = freeFrames + publishedFrames
    /\ publishedFrames' = 0
    /\ teardownIpis' = 1
    /\ phase' = "Idle"
    /\ rootState' = "None"
    /\ targetRegions' = 0
    /\ stagedCount' = 0
    /\ publishedBacking' = EmptyBacking
    /\ publishedUserPte' = EmptyPte
    /\ relocAppliedTo' = {}
    /\ publishedCSpaceSlots' = 0
    /\ postCommitIoAttached' = FALSE
    /\ UNCHANGED <<
          stagedFrames, stagingIpis, reqSegKind, reqRelocIdx,
          stagedBacking, stagedUserPte, stagedCSpaceOps
       >>

Next ==
    \/ \E n \in 1..MaxRegions, k \in [RegionIdx -> SegKinds], rel \in 0..MaxRegions :
          BeginConstruct(n, k, rel)
    \/ ValidateRelocationReject
    \/ ValidateAccept
    \/ DirectMapLoadAndInstallPte
    \/ TriggerStagingFailure
    \/ StageOneCSpaceOp
    \/ PublishAddressSpace
    \/ \E io \in {"MmioBar", "DmaPinned", "IoQueuePool"} : AttachRuntimeIoRegion(io)
    \/ RollbackFrameStep
    \/ FinishRollback
    \/ DestroyPublished

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* HALOS v0.6.0 Safety Invariants *)

(* 1. Exact dynamic physical frame conservation at EVERY state *)
FrameConservation ==
    freeFrames + stagedFrames + publishedFrames = TotalFrames

(* 2. Zero-writable-instant W^X + Guard Protection::None at EVERY reachable state *)
ZeroWritableInstantWX ==
    /\ \A r \in RegionIdx :
          /\ stagedUserPte[r] \in {"UNMAPPED", "NONE", "RO", "RW", "RX"}
          /\ publishedUserPte[r] \in {"UNMAPPED", "NONE", "RO", "RW", "RX"}
          \* Executable regions are NEVER mapped writable even during staging!
          /\ (r <= stagedCount /\ reqSegKind[r] = "TextRX" /\ rootState = "X86StagingRoot") =>
                 stagedUserPte[r] = "RX"
          /\ (r <= stagedCount /\ reqSegKind[r] \in {"RoData", "RelRo"} /\ rootState = "X86StagingRoot") =>
                 stagedUserPte[r] = "RO"
          /\ (stagedBacking[r] = "Guard") => (stagedUserPte[r] = "NONE")
          /\ (publishedBacking[r] = "Guard") => (publishedUserPte[r] = "NONE")

(* 3. NO-TEXT-RELOC-EVER: zero relocations ever applied to RX, RO, Guard, or TopologyState *)
TextRelocationForbidden ==
    \A r \in relocAppliedTo : PermitsRelocation(reqSegKind[r])

(* 4. Two-phase X86StagingRoot isolation: strictly 0 IPIs during staging/rollback *)
StagingZeroIpis ==
    /\ stagingIpis = 0
    /\ teardownIpis <= 1
    /\ (rootState # "X86PublishedRoot") =>
           (publishedFrames = 0 /\ publishedUserPte = EmptyPte /\ publishedCSpaceSlots = 0)
    /\ (phase = "Idle") =>
           (rootState = "None" /\ stagedFrames = 0 /\ publishedFrames = 0 /\ stagedCSpaceOps = 0)

(* 5. Complete 6-variant RegionBacking integrity on published spaces *)
PublishedBackingIntegrity ==
    (phase = "Published") =>
        /\ \A r \in 1..targetRegions :
               /\ publishedBacking[r] \in RegionBackings
               /\ (publishedBacking[r] = "Guard") <=> (publishedUserPte[r] = "NONE")
        /\ publishedCSpaceSlots >= 1

=============================================================================
