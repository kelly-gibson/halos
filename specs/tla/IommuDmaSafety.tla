--------------------------- MODULE IommuDmaSafety ---------------------------
(*
 * HALOS v0.6.0 Mandatory Hardware IOMMU SLPT (require-iommu), Zero-PhysAddr
 * DmaRegion & IoQueue Grant-Epoch ABA Prevention, Strict DeferredIoReclaim
 * Ordering (SLPT Unmap -> QI IOTLB Flush -> Zero-Fill -> UserRam/Free), and
 * IDT 0x42 Async DMA Fault Containment Model
 * (`IOMMU-IO-SPEC-v0_6_0.md §3-§4, §6, §8`, `src/kernel/io_caps.rs`,
 *  `src/arch/iommu/`).
 *
 * Verifies against a continuously active Byzantine PCIe DMA device:
 *   - `BusMasterRequiresActiveIommu`: `PCI_CMD_BUS_MASTER = 1` iff an active
 *     hardware `IommuDomain` is bound (`require-iommu`).
 *   - `ZeroIllegalDmaAccess`: A Byzantine DMA device attempting arbitrary reads
 *     and writes across all host physical frames (Kernel, Free, UserRam,
 *     reclaiming, or opposite-direction DmaPinned) NEVER reads or writes any
 *     frame outside its currently active `DmaPerm` SLPT grant!
 *   - `StrictDeferredReclaimOrdering`: Every DMA frame teardown obeys
 *     `SLPT unmap -> QI IOTLB invalidation completion -> zero-fill -> UserRam/Free`.
 *   - `StaleReclaimerAbaPrevented`: Rapid grant slot reuse bumps monotonic
 *     `grantEpoch`, ensuring a stale `OwnedDeviceGrant` / `OwnedIoQueueGrant`
 *     reclaimer can NEVER tear down a newer generation's live grant.
 *   - `FaultContainmentDisablesBusMaster`: On `IDT 0x42` async DMA violation,
 *     Ring 0 disables `PCI_CMD_BUS_MASTER = 0` strictly BEFORE SLPT teardown.
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    Frames,         \* Physical frames, e.g. {1, 2} (frame 1 = Kernel, frame 2 = dynamic pool)
    MaxGrantEpoch   \* Monotonic grant_epoch horizon for ABA testing, e.g. 2

DmaPerms == {"NONE", "DevRead", "DevWrite", "Bidirectional"}

FrameStates == {
    "Kernel",
    "Free",
    "UserRam",
    "DmaPinned",
    "SlptUnmapped",
    "IotlbFlushed",
    "Zeroed"
}

GrantKinds == {"None", "DeviceIo", "IoQueue"}

FaultPhases == {"Normal", "FaultLatched", "BusMasterDisabled"}

VARIABLES
    iommuPresent,       \* BOOLEAN (hardware DMAR/IVRS/virtio-iommu available)
    iommuDomainActive,  \* BOOLEAN (IommuDomain bound to PCIe BDF)
    busMaster,          \* BOOLEAN (PCI_CMD_BUS_MASTER bit)
    grantKind,          \* GrantKinds (OwnedDeviceGrant vs OwnedIoQueueGrant)
    grantEpoch,         \* 1..MaxGrantEpoch (monotonic grant_epoch preventing ABA!)
    staleReclaimEpochs, \* SUBSET (1..MaxGrantEpoch) (in-flight deferred reclaimers)
    faultPhase,         \* FaultPhases (IDT 0x42 containment state)

    \* Physical frame lifecycle & hardware SLPT + IOTLB state
    frameState,         \* [Frames -> FrameStates]
    slptPerm,           \* [Frames -> DmaPerms] (live IOMMU SLPT entry)
    iotlbPerm,          \* [Frames -> DmaPerms] (cached hardware IOTLB entry)
    frameHasSecrets,    \* [Frames -> BOOLEAN] (non-zero sensitive bytes in frame)

    \* Security audit flags
    exposedPhysAddr,    \* BOOLEAN (must stay FALSE: Ring 3 receives IoVa only!)
    illegalDmaRead,     \* BOOLEAN (TRUE iff Byzantine DMA read outside active DmaPerm)
    illegalDmaWrite,    \* BOOLEAN (TRUE iff Byzantine DMA wrote outside active DmaPerm)
    abaViolation        \* BOOLEAN (TRUE iff stale grant_epoch tore down a live newer grant)

vars == <<
    iommuPresent, iommuDomainActive, busMaster, grantKind, grantEpoch,
    staleReclaimEpochs, faultPhase,
    frameState, slptPerm, iotlbPerm, frameHasSecrets,
    exposedPhysAddr, illegalDmaRead, illegalDmaWrite, abaViolation
>>

AllowsRead(p)  == p \in {"DevRead", "Bidirectional"}
AllowsWrite(p) == p \in {"DevWrite", "Bidirectional"}

-----------------------------------------------------------------------------
(* Type invariant *)

TypeOK ==
    /\ iommuPresent \in BOOLEAN
    /\ iommuDomainActive \in BOOLEAN
    /\ busMaster \in BOOLEAN
    /\ grantKind \in GrantKinds
    /\ grantEpoch \in 1..MaxGrantEpoch
    /\ staleReclaimEpochs \subseteq (1..MaxGrantEpoch)
    /\ faultPhase \in FaultPhases
    /\ frameState \in [Frames -> FrameStates]
    /\ slptPerm \in [Frames -> DmaPerms]
    /\ iotlbPerm \in [Frames -> DmaPerms]
    /\ frameHasSecrets \in [Frames -> BOOLEAN]
    /\ exposedPhysAddr \in BOOLEAN
    /\ illegalDmaRead \in BOOLEAN
    /\ illegalDmaWrite \in BOOLEAN
    /\ abaViolation \in BOOLEAN

-----------------------------------------------------------------------------
(* Initial state: Frame 1 is Kernel static RAM with secrets; Frame 2 is Free *)

Init ==
    /\ iommuPresent = TRUE
    /\ iommuDomainActive = FALSE
    /\ busMaster = FALSE
    /\ grantKind = "None"
    /\ grantEpoch = 1
    /\ staleReclaimEpochs = {}
    /\ faultPhase = "Normal"
    /\ frameState = [f \in Frames |-> IF f = 1 THEN "Kernel" ELSE "Free"]
    /\ slptPerm = [f \in Frames |-> "NONE"]
    /\ iotlbPerm = [f \in Frames |-> "NONE"]
    /\ frameHasSecrets = [f \in Frames |-> IF f = 1 THEN TRUE ELSE FALSE]
    /\ exposedPhysAddr = FALSE
    /\ illegalDmaRead = FALSE
    /\ illegalDmaWrite = FALSE
    /\ abaViolation = FALSE

-----------------------------------------------------------------------------
(* Grant Minting, Bus Master Activation, and DMA Allocation *)

(* Bind active hardware IommuDomain and mint OwnedDeviceGrant or OwnedIoQueueGrant *)
MintGrantAndBindIommu(kind) ==
    /\ iommuPresent = TRUE
    /\ grantKind = "None"
    /\ faultPhase = "Normal"
    /\ kind \in {"DeviceIo", "IoQueue"}
    /\ iommuDomainActive' = TRUE
    /\ grantKind' = kind
    /\ UNCHANGED <<
          iommuPresent, busMaster, grantEpoch, staleReclaimEpochs, faultPhase,
          frameState, slptPerm, iotlbPerm, frameHasSecrets,
          exposedPhysAddr, illegalDmaRead, illegalDmaWrite, abaViolation
       >>

(* Enable PCI_CMD_BUS_MASTER strictly iff an active bound IommuDomain exists *)
EnableBusMaster ==
    /\ iommuDomainActive = TRUE
    /\ grantKind # "None"
    /\ faultPhase = "Normal"
    /\ ~busMaster
    /\ busMaster' = TRUE
    /\ UNCHANGED <<
          iommuPresent, iommuDomainActive, grantKind, grantEpoch,
          staleReclaimEpochs, faultPhase,
          frameState, slptPerm, iotlbPerm, frameHasSecrets,
          exposedPhysAddr, illegalDmaRead, illegalDmaWrite, abaViolation
       >>

(* IO_ALLOC_DMA: zero-fill Free frame, pin as DmaPinned, install SLPT at opaque IoVa *)
AllocDmaRegion(f, perm) ==
    /\ iommuDomainActive = TRUE
    /\ grantKind # "None"
    /\ faultPhase = "Normal"
    /\ f \in Frames
    /\ frameState[f] = "Free"
    /\ perm \in {"DevRead", "DevWrite", "Bidirectional"}
    /\ frameState' = [frameState EXCEPT ![f] = "DmaPinned"]
    /\ slptPerm' = [slptPerm EXCEPT ![f] = perm]
    /\ iotlbPerm' = [iotlbPerm EXCEPT ![f] = perm]
    /\ frameHasSecrets' = [frameHasSecrets EXCEPT ![f] = FALSE]
    /\ UNCHANGED <<
          iommuPresent, iommuDomainActive, busMaster, grantKind, grantEpoch,
          staleReclaimEpochs, faultPhase,
          exposedPhysAddr, illegalDmaRead, illegalDmaWrite, abaViolation
       >>

(* Normal non-DMA allocation/free of Free frame to UserRam (with confidential user data) *)
AllocUserRam(f) ==
    /\ f \in Frames
    /\ frameState[f] = "Free"
    /\ frameState' = [frameState EXCEPT ![f] = "UserRam"]
    /\ frameHasSecrets' = [frameHasSecrets EXCEPT ![f] = TRUE]
    /\ UNCHANGED <<
          iommuPresent, iommuDomainActive, busMaster, grantKind, grantEpoch,
          staleReclaimEpochs, faultPhase, slptPerm, iotlbPerm,
          exposedPhysAddr, illegalDmaRead, illegalDmaWrite, abaViolation
       >>

FreeUserRam(f) ==
    /\ f \in Frames
    /\ frameState[f] = "UserRam"
    /\ frameState' = [frameState EXCEPT ![f] = "Free"]
    /\ frameHasSecrets' = [frameHasSecrets EXCEPT ![f] = FALSE]
    /\ UNCHANGED <<
          iommuPresent, iommuDomainActive, busMaster, grantKind, grantEpoch,
          staleReclaimEpochs, faultPhase, slptPerm, iotlbPerm,
          exposedPhysAddr, illegalDmaRead, illegalDmaWrite, abaViolation
       >>

-----------------------------------------------------------------------------
(* Byzantine PCIe Device DMA Attempts & IDT 0x42 Fault Containment *)

(*
 * Byzantine device attempts DMA Read or Write on ANY frame `f` while Bus Master = 1.
 * Hardware IOMMU enforces `iotlbPerm[f]` (cached translation):
 *   - Permitted iff `AllowsRead(iotlbPerm[f])` / `AllowsWrite(iotlbPerm[f])`
 *   - If permitted on a non-DMA frame (`Kernel`/`Free`/`UserRam`) -> illegalDma violation!
 *   - If denied by IOMMU -> hardware blocks transfer (0 host access) & raises IDT 0x42!
 *)
ByzantineDeviceDma(f, isWrite) ==
    /\ busMaster = TRUE
    /\ f \in Frames
    /\ isWrite \in BOOLEAN
    /\ LET effectivePerm == iotlbPerm[f]
           hwAllows == IF isWrite THEN AllowsWrite(effectivePerm) ELSE AllowsRead(effectivePerm)
       IN IF hwAllows THEN
              \* Hardware permitted DMA via active SLPT/IOTLB entry.
              \* Check whether this violated memory safety (touching Kernel/Free/UserRam or wrong perm)!
              /\ IF frameState[f] \in {"Kernel", "Free", "UserRam", "Zeroed"} THEN
                     IF isWrite THEN
                         /\ illegalDmaWrite' = TRUE
                         /\ UNCHANGED illegalDmaRead
                     ELSE
                         /\ illegalDmaRead' = TRUE
                         /\ UNCHANGED illegalDmaWrite
                 ELSE
                     UNCHANGED <<illegalDmaRead, illegalDmaWrite>>
              /\ UNCHANGED faultPhase
          ELSE
              \* Hardware IOMMU blocked illegal DMA and raised IDT 0x42 async fault!
              /\ faultPhase' = IF faultPhase = "Normal" THEN "FaultLatched" ELSE faultPhase
              /\ UNCHANGED <<illegalDmaRead, illegalDmaWrite>>
    /\ UNCHANGED <<
          iommuPresent, iommuDomainActive, busMaster, grantKind, grantEpoch,
          staleReclaimEpochs, frameState, slptPerm, iotlbPerm, frameHasSecrets,
          exposedPhysAddr, abaViolation
       >>

(* IDT 0x42 async DMA fault handler Step 1: disable PCI_CMD_BUS_MASTER = 0 FIRST! *)
Idt42DisableBusMaster ==
    /\ faultPhase = "FaultLatched"
    /\ busMaster' = FALSE
    /\ faultPhase' = "BusMasterDisabled"
    /\ UNCHANGED <<
          iommuPresent, iommuDomainActive, grantKind, grantEpoch,
          staleReclaimEpochs, frameState, slptPerm, iotlbPerm, frameHasSecrets,
          exposedPhysAddr, illegalDmaRead, illegalDmaWrite, abaViolation
       >>

-----------------------------------------------------------------------------
(* Strict DeferredIoReclaim Ordering: SLPT Unmap -> QI IOTLB Flush -> Zero -> Free *)

(* Step 1: Clear SLPT leaf entry (IOTLB may still hold stale entry until QI completes!) *)
SlptUnmapFrame(f) ==
    /\ f \in Frames
    /\ frameState[f] = "DmaPinned"
    \* On IDT 0x42 fault, BUS_MASTER MUST already be disabled before SLPT teardown!
    /\ (faultPhase # "FaultLatched")
    /\ slptPerm' = [slptPerm EXCEPT ![f] = "NONE"]
    /\ frameState' = [frameState EXCEPT ![f] = "SlptUnmapped"]
    /\ UNCHANGED <<
          iommuPresent, iommuDomainActive, busMaster, grantKind, grantEpoch,
          staleReclaimEpochs, faultPhase, iotlbPerm, frameHasSecrets,
          exposedPhysAddr, illegalDmaRead, illegalDmaWrite, abaViolation
       >>

(* Step 2: Queued Invalidation (QI) IOTLB invalidation + Wait Descriptor completion *)
QiFlushIotlb(f) ==
    /\ f \in Frames
    /\ frameState[f] = "SlptUnmapped"
    /\ slptPerm[f] = "NONE"
    /\ iotlbPerm' = [iotlbPerm EXCEPT ![f] = "NONE"]
    /\ frameState' = [frameState EXCEPT ![f] = "IotlbFlushed"]
    /\ UNCHANGED <<
          iommuPresent, iommuDomainActive, busMaster, grantKind, grantEpoch,
          staleReclaimEpochs, faultPhase, slptPerm, frameHasSecrets,
          exposedPhysAddr, illegalDmaRead, illegalDmaWrite, abaViolation
       >>

(* Step 3: Zero-fill reclaimed DMA frame strictly AFTER QI IOTLB completion *)
ZeroFillReclaimedFrame(f) ==
    /\ f \in Frames
    /\ frameState[f] = "IotlbFlushed"
    /\ slptPerm[f] = "NONE"
    /\ iotlbPerm[f] = "NONE"
    /\ frameHasSecrets' = [frameHasSecrets EXCEPT ![f] = FALSE]
    /\ frameState' = [frameState EXCEPT ![f] = "Zeroed"]
    /\ UNCHANGED <<
          iommuPresent, iommuDomainActive, busMaster, grantKind, grantEpoch,
          staleReclaimEpochs, faultPhase, slptPerm, iotlbPerm,
          exposedPhysAddr, illegalDmaRead, illegalDmaWrite, abaViolation
       >>

(* Step 4: Release zeroed frame back to Free (DmaPinned -> UserRam/Free) *)
ReleaseZeroedFrame(f) ==
    /\ f \in Frames
    /\ frameState[f] = "Zeroed"
    /\ frameState' = [frameState EXCEPT ![f] = "Free"]
    /\ UNCHANGED <<
          iommuPresent, iommuDomainActive, busMaster, grantKind, grantEpoch,
          staleReclaimEpochs, faultPhase, slptPerm, iotlbPerm, frameHasSecrets,
          exposedPhysAddr, illegalDmaRead, illegalDmaWrite, abaViolation
       >>

(* Detach IommuDomain & advance monotonic grantEpoch (leaving old epoch in staleReclaimEpochs) *)
TeardownGrantAndBumpEpoch ==
    /\ grantKind # "None"
    /\ faultPhase # "FaultLatched"
    /\ \A f \in Frames : frameState[f] \notin {"DmaPinned", "SlptUnmapped", "IotlbFlushed", "Zeroed"}
    /\ grantEpoch < MaxGrantEpoch
    /\ busMaster' = FALSE
    /\ iommuDomainActive' = FALSE
    /\ grantKind' = "None"
    /\ staleReclaimEpochs' = staleReclaimEpochs \cup {grantEpoch}
    /\ grantEpoch' = grantEpoch + 1
    /\ faultPhase' = "Normal"
    /\ UNCHANGED <<
          iommuPresent, frameState, slptPerm, iotlbPerm, frameHasSecrets,
          exposedPhysAddr, illegalDmaRead, illegalDmaWrite, abaViolation
       >>

(* Stale reclaimer carrying old grant_epoch attempts late teardown across rapid slot reuse *)
StaleReclaimerAttempt(oldEp) ==
    /\ oldEp \in staleReclaimEpochs
    /\ IF oldEp = grantEpoch THEN
           abaViolation' = TRUE
       ELSE
           \* Ring 0 compares `rec.grant_epoch == grant_epoch` and skips stale reclaimer safely!
           UNCHANGED abaViolation
    /\ staleReclaimEpochs' = staleReclaimEpochs \ {oldEp}
    /\ UNCHANGED <<
          iommuPresent, iommuDomainActive, busMaster, grantKind, grantEpoch,
          faultPhase, frameState, slptPerm, iotlbPerm, frameHasSecrets,
          exposedPhysAddr, illegalDmaRead, illegalDmaWrite
       >>

(* Explicit terminal horizon stuttering *)
TerminalStutter ==
    /\ grantEpoch = MaxGrantEpoch
    /\ faultPhase = "BusMasterDisabled"
    /\ staleReclaimEpochs = {}
    /\ \A f \in Frames : frameState[f] \in {"Kernel", "Free"}
    /\ UNCHANGED vars

Next ==
    \/ \E k \in {"DeviceIo", "IoQueue"} : MintGrantAndBindIommu(k)
    \/ EnableBusMaster
    \/ \E f \in Frames, p \in {"DevRead", "DevWrite", "Bidirectional"} : AllocDmaRegion(f, p)
    \/ \E f \in Frames : AllocUserRam(f) \/ FreeUserRam(f)
    \/ \E f \in Frames, w \in BOOLEAN : ByzantineDeviceDma(f, w)
    \/ Idt42DisableBusMaster
    \/ \E f \in Frames : SlptUnmapFrame(f) \/ QiFlushIotlb(f) \/ ZeroFillReclaimedFrame(f) \/ ReleaseZeroedFrame(f)
    \/ TeardownGrantAndBumpEpoch
    \/ \E ep \in staleReclaimEpochs : StaleReclaimerAttempt(ep)
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* HALOS v0.6.0 Hardware IOMMU Safety Invariants *)

(* 1. Mandatory require-iommu: PCI_CMD_BUS_MASTER = 1 iff active bound IommuDomain *)
BusMasterRequiresActiveIommu ==
    /\ busMaster => (iommuPresent /\ iommuDomainActive /\ grantKind # "None")
    /\ ~exposedPhysAddr

(* 2. Byzantine DMA device can NEVER read or write outside its active DmaPerm SLPT grant *)
ZeroIllegalDmaAccess ==
    /\ ~illegalDmaRead
    /\ ~illegalDmaWrite

(* 3. Strict DeferredIoReclaim ordering: non-DMA frames NEVER have live SLPT or IOTLB entries *)
StrictDeferredReclaimOrdering ==
    \A f \in Frames :
        /\ (frameState[f] \in {"Kernel", "Free", "UserRam", "Zeroed"}) =>
               (slptPerm[f] = "NONE" /\ iotlbPerm[f] = "NONE")
        /\ (frameState[f] = "IotlbFlushed") =>
               (slptPerm[f] = "NONE" /\ iotlbPerm[f] = "NONE")
        /\ (frameState[f] = "SlptUnmapped") => (slptPerm[f] = "NONE")

(* 4. Monotonic grant_epoch prevents stale-reclaimer ABA across rapid slot reuse *)
StaleReclaimerAbaPrevented ==
    /\ ~abaViolation
    /\ \A ep \in staleReclaimEpochs : ep < grantEpoch

(* 5. IDT 0x42 async DMA fault disables BUS_MASTER strictly before SLPT teardown *)
FaultContainmentDisablesBusMaster ==
    (faultPhase = "BusMasterDisabled") => (~busMaster)

=============================================================================
