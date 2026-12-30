--------------------------- MODULE TlbShootdown ----------------------------
(*
 * HALOS v0.6.0 Multi-CPU (>= 3 CPUs) X86StagingRoot vs X86PublishedRoot,
 * Per-AS ever_loaded_cpus / PCID_IN_USE Tracking, Targeted INVPCID Shootdown
 * Barrier (<= 1 Batch IPI), and DeferredIoReclaim Physical Frame Freeing Model
 * (`HALOS-MEMORY-SPEC-v0_6_0.md §4.3, §7`, `src/arch/tlb.rs`, `src/arch/paging.rs`).
 *
 * Verifies:
 *   - `StagingNeverInTlbZeroIpis`: `X86StagingRoot` is never loadable in any
 *     CPU CR3/TLB and rolls back with strictly 0 shootdown IPIs.
 *   - `ZeroStaleTlbAccess`: No CPU can ever read or write a freed or
 *     reallocated physical frame via a stale PCID-cached TLB entry.
 *   - `AtMostOneTeardownIpiBatch`: Reclaiming a published address space fires
 *     strictly 0 IPIs if `ever_loaded_cpus \ {initiator} = {}` and at most
 *     1 targeted `INVPCID` IPI batch strictly to `ever_loaded_cpus \ {initiator}`.
 *   - `DeferredReclaimWaitsForAllAcks`: Physical frames transition from
 *     `DeferredReclaim` to `Free` / `Reallocated` strictly AFTER every CPU in
 *     `ever_loaded_cpus` acknowledges TLB invalidation outside `KERNEL_STATE`.
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    Cpus,           \* >= 3 CPUs, e.g. {1, 2, 3}
    MaxGenerations  \* Bounded publish/reallocate cycles, e.g. 2

AsPhases == {
    "None",
    "Staging",
    "Published",
    "TearingDown",
    "Reclaimed"
}

FrameStates == {
    "Free",
    "StagingFrame",
    "PublishedFrame",
    "DeferredReclaim",
    "ReallocatedVictim"
}

VARIABLES
    gen,                \* 1..MaxGenerations
    asPhase,            \* AsPhases
    frameState,         \* FrameStates
    pcidInUse,          \* BOOLEAN (PCID slot active in PCID_IN_USE bitmap)
    everLoadedCpus,     \* SUBSET Cpus (per-AS `ever_loaded_cpus` atomic bitmask)
    activeCr3,          \* [Cpus -> {"Idle", "TargetAS", "OtherAS"}]
    tlbCached,          \* [Cpus -> BOOLEAN] (whether CPU's PCID-tagged TLB holds PTE -> frame)
    initiatorCpu,       \* Cpus \cup {0} (CPU executing DeferredIoReclaim outside KERNEL_STATE)
    pendingIpiMask,     \* SUBSET Cpus (target CPUs awaiting 0x40 INVPCID shootdown ack)
    stagingIpiCount,    \* 0..2 (must stay 0!)
    teardownIpiBatches, \* 0..2 (must stay <= 1 per published AS generation!)
    staleTlbUaf         \* BOOLEAN (TRUE iff any CPU accesses a Free/ReallocatedVictim frame via stale TLB)

vars == <<
    gen, asPhase, frameState, pcidInUse, everLoadedCpus,
    activeCr3, tlbCached, initiatorCpu, pendingIpiMask,
    stagingIpiCount, teardownIpiBatches, staleTlbUaf
>>

-----------------------------------------------------------------------------
(* Type invariant *)

TypeOK ==
    /\ gen \in 1..MaxGenerations
    /\ asPhase \in AsPhases
    /\ frameState \in FrameStates
    /\ pcidInUse \in BOOLEAN
    /\ everLoadedCpus \subseteq Cpus
    /\ activeCr3 \in [Cpus -> {"Idle", "TargetAS", "OtherAS"}]
    /\ tlbCached \in [Cpus -> BOOLEAN]
    /\ initiatorCpu \in Cpus \cup {0}
    /\ pendingIpiMask \subseteq Cpus
    /\ stagingIpiCount \in 0..2
    /\ teardownIpiBatches \in 0..2
    /\ staleTlbUaf \in BOOLEAN

-----------------------------------------------------------------------------
(* Initial state *)

Init ==
    /\ gen = 1
    /\ asPhase = "None"
    /\ frameState = "Free"
    /\ pcidInUse = FALSE
    /\ everLoadedCpus = {}
    /\ activeCr3 = [c \in Cpus |-> "Idle"]
    /\ tlbCached = [c \in Cpus |-> FALSE]
    /\ initiatorCpu = 0
    /\ pendingIpiMask = {}
    /\ stagingIpiCount = 0
    /\ teardownIpiBatches = 0
    /\ staleTlbUaf = FALSE

-----------------------------------------------------------------------------
(* Transitions *)

(* Phase 1: Stage unpublished X86StagingRoot (never loadable in any CPU CR3!) *)
BeginStaging ==
    /\ asPhase = "None"
    /\ frameState = "Free"
    /\ asPhase' = "Staging"
    /\ frameState' = "StagingFrame"
    /\ everLoadedCpus' = {}
    /\ teardownIpiBatches' = 0
    /\ UNCHANGED <<gen, pcidInUse, activeCr3, tlbCached, initiatorCpu, pendingIpiMask, stagingIpiCount, staleTlbUaf>>

(* Rollback X86StagingRoot directly: frees frame with ZERO TLB shootdown IPIs *)
RollbackStaging ==
    /\ asPhase = "Staging"
    /\ frameState = "StagingFrame"
    /\ asPhase' = "None"
    /\ frameState' = "Free"
    /\ UNCHANGED <<gen, pcidInUse, everLoadedCpus, activeCr3, tlbCached, initiatorCpu, pendingIpiMask, stagingIpiCount, teardownIpiBatches, staleTlbUaf>>

(* Phase 2: Atomic publish X86StagingRoot -> X86PublishedRoot allocating a PCID *)
PublishRoot ==
    /\ asPhase = "Staging"
    /\ frameState = "StagingFrame"
    /\ asPhase' = "Published"
    /\ frameState' = "PublishedFrame"
    /\ pcidInUse' = TRUE
    /\ UNCHANGED <<gen, everLoadedCpus, activeCr3, tlbCached, initiatorCpu, pendingIpiMask, stagingIpiCount, teardownIpiBatches, staleTlbUaf>>

(* Any CPU loads PublishedRoot CR3 -> atomically sets its bit in everLoadedCpus & populates TLB *)
CpuLoadPublishedCr3(c) ==
    /\ asPhase = "Published"
    /\ activeCr3[c] # "TargetAS"
    /\ activeCr3' = [activeCr3 EXCEPT ![c] = "TargetAS"]
    /\ everLoadedCpus' = everLoadedCpus \cup {c}
    /\ tlbCached' = [tlbCached EXCEPT ![c] = TRUE]
    /\ UNCHANGED <<gen, asPhase, frameState, pcidInUse, initiatorCpu, pendingIpiMask, stagingIpiCount, teardownIpiBatches, staleTlbUaf>>

(* CPU switches away from TargetAS -> CR3 changes, BUT PCID-tagged TLB entry PERSISTS! *)
CpuSwitchAwayKeepPcid(c) ==
    /\ activeCr3[c] = "TargetAS"
    /\ activeCr3' = [activeCr3 EXCEPT ![c] = "OtherAS"]
    /\ UNCHANGED <<gen, asPhase, frameState, pcidInUse, everLoadedCpus, tlbCached, initiatorCpu, pendingIpiMask, stagingIpiCount, teardownIpiBatches, staleTlbUaf>>

(*
 * Begin teardown on initiator CPU `c`:
 *   - Requires no CPU currently executing TargetAS (all switched off CR3 under KERNEL_STATE).
 *   - Unmaps PTE, parks frame in `DeferredReclaim` (NOT Free yet!).
 *   - Flushes local PCID immediately if `c \in everLoadedCpus`.
 *   - Sends <= 1 targeted batch IPI strictly to `remoteMask = everLoadedCpus \ {c}`.
 *)
BeginTeardownShootdown(c) ==
    /\ asPhase = "Published"
    /\ \A k \in Cpus : activeCr3[k] # "TargetAS"
    /\ LET remoteMask == everLoadedCpus \ {c}
       IN /\ asPhase' = "TearingDown"
          /\ frameState' = "DeferredReclaim"
          /\ initiatorCpu' = c
          /\ tlbCached' = [tlbCached EXCEPT ![c] = FALSE]
          /\ pendingIpiMask' = remoteMask
          /\ teardownIpiBatches' = IF remoteMask # {} THEN teardownIpiBatches + 1 ELSE teardownIpiBatches
    /\ UNCHANGED <<gen, pcidInUse, everLoadedCpus, activeCr3, stagingIpiCount, staleTlbUaf>>

(* Remote CPU `c \in pendingIpiMask` executes 0x40 INVPCID handler & clears its pending bit *)
RemoteAckShootdownIpi(c) ==
    /\ asPhase = "TearingDown"
    /\ c \in pendingIpiMask
    /\ tlbCached' = [tlbCached EXCEPT ![c] = FALSE]
    /\ pendingIpiMask' = pendingIpiMask \ {c}
    /\ UNCHANGED <<gen, asPhase, frameState, pcidInUse, everLoadedCpus, activeCr3, initiatorCpu, stagingIpiCount, teardownIpiBatches, staleTlbUaf>>

(*
 * DeferredIoReclaim outside KERNEL_STATE:
 * Strictly AFTER `pendingIpiMask = {}`, releases PCID_IN_USE and frees the physical frame!
 *)
CompleteDeferredReclaim ==
    /\ asPhase = "TearingDown"
    /\ frameState = "DeferredReclaim"
    /\ pendingIpiMask = {}
    /\ asPhase' = "Reclaimed"
    /\ frameState' = "Free"
    /\ pcidInUse' = FALSE
    /\ everLoadedCpus' = {}
    /\ initiatorCpu' = 0
    /\ UNCHANGED <<gen, activeCr3, tlbCached, pendingIpiMask, stagingIpiCount, teardownIpiBatches, staleTlbUaf>>

(* Another process allocates the freed frame and writes confidential data *)
ReallocateFrameToVictim ==
    /\ asPhase = "Reclaimed"
    /\ frameState = "Free"
    /\ frameState' = "ReallocatedVictim"
    /\ UNCHANGED <<gen, asPhase, pcidInUse, everLoadedCpus, activeCr3, tlbCached, initiatorCpu, pendingIpiMask, stagingIpiCount, teardownIpiBatches, staleTlbUaf>>

(* Reset for next generation to test repeated PCID & frame reuse *)
FinishVictimAndAdvanceGen ==
    /\ asPhase = "Reclaimed"
    /\ frameState = "ReallocatedVictim"
    /\ gen < MaxGenerations
    /\ gen' = gen + 1
    /\ asPhase' = "None"
    /\ frameState' = "Free"
    /\ teardownIpiBatches' = 0
    /\ UNCHANGED <<pcidInUse, everLoadedCpus, activeCr3, tlbCached, initiatorCpu, pendingIpiMask, stagingIpiCount, staleTlbUaf>>

(* Adversarial check: any CPU holding a cached TLB entry attempts memory read/write *)
ProbeTlbAccess(c) ==
    /\ tlbCached[c] = TRUE
    /\ IF frameState \in {"Free", "ReallocatedVictim"} THEN
           staleTlbUaf' = TRUE
       ELSE
           UNCHANGED staleTlbUaf
    /\ UNCHANGED <<gen, asPhase, frameState, pcidInUse, everLoadedCpus, activeCr3, tlbCached, initiatorCpu, pendingIpiMask, stagingIpiCount, teardownIpiBatches>>

(* Explicit terminal horizon stuttering *)
TerminalStutter ==
    /\ gen = MaxGenerations
    /\ asPhase = "Reclaimed"
    /\ frameState = "ReallocatedVictim"
    /\ UNCHANGED vars

Next ==
    \/ BeginStaging
    \/ RollbackStaging
    \/ PublishRoot
    \/ \E c \in Cpus : CpuLoadPublishedCr3(c)
    \/ \E c \in Cpus : CpuSwitchAwayKeepPcid(c)
    \/ \E c \in Cpus : BeginTeardownShootdown(c)
    \/ \E c \in Cpus : RemoteAckShootdownIpi(c)
    \/ CompleteDeferredReclaim
    \/ ReallocateFrameToVictim
    \/ FinishVictimAndAdvanceGen
    \/ \E c \in Cpus : ProbeTlbAccess(c)
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* HALOS v0.6.0 TLB Shootdown Safety Invariants *)

(* 1. Zero stale-TLB read/write to any freed or reallocated physical frame *)
ZeroStaleTlbAccess ==
    /\ ~staleTlbUaf
    /\ (frameState \in {"Free", "ReallocatedVictim"}) => (\A c \in Cpus : ~tlbCached[c])

(* 2. X86StagingRoot is never visible to any CPU TLB and fires strictly 0 IPIs *)
StagingNeverInTlbZeroIpis ==
    /\ stagingIpiCount = 0
    /\ (asPhase = "Staging") =>
           (everLoadedCpus = {} /\ ~pcidInUse /\ \A c \in Cpus : ~tlbCached[c] /\ activeCr3[c] # "TargetAS")

(* 3. Targeted shootdown fires <= 1 batch IPI strictly to ever_loaded_cpus *)
AtMostOneTeardownIpiBatch ==
    /\ teardownIpiBatches <= 1
    /\ pendingIpiMask \subseteq everLoadedCpus
    /\ \A c \in Cpus : tlbCached[c] => (c \in everLoadedCpus)

(* 4. DeferredReclaim releases PCID & frame strictly after all target CPUs ack *)
DeferredReclaimWaitsForAllAcks ==
    /\ (asPhase = "Reclaimed") => (pendingIpiMask = {} /\ ~pcidInUse /\ \A c \in Cpus : ~tlbCached[c])

=============================================================================
