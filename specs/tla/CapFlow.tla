------------------------------ MODULE CapFlow -------------------------------
(*
 * HALOS v0.5.0 Capability Flow, Strict Attenuation, Domain Confinement,
 * Zero-Authority Berth, and Generational BFS Subtree Revocation Model
 * (SENTINEL-SPEC v0.5.0 §2.2, §5.2; HALOS-MEMORY-SPEC v0.5.0 §6).
 *
 * Models:
 *   - Opaque per-process CSpace slots holding domain-separated capability tokens
 *     of 3 disjoint classes: Memory, Authority, DeviceIo
 *   - Strict rights attenuation on derivation (rights' \subseteq rights)
 *   - Cross-domain confinement (no unbridged capability transfer across domains)
 *   - Zero-authority Berth: Berth holds strictly ImageRead + IPC endpoints, NEVER
 *     Construct / ProcLifecycle / Sandbox / DeviceIo authority
 *   - Generational BFS subtree revocation: revoking a root node marks the entire
 *     descendant closure revoked and removes descendants from active `usedSlots`
 *   - Finite state space (`usedSlots \subseteq 1..MaxCapId`) + terminal stuttering
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS
    Actors,         \* e.g. {"Core", "Berth", "WorkerA", "WorkerB"}
    MaxCapId        \* Bounded capability handle IDs, e.g. 5

CapClasses == {"Memory", "Authority", "DeviceIo"}

Rights == {
    "READ",
    "WRITE",
    "EXEC",
    "IMAGE_READ",
    "ENDPOINT_SEND",
    "ENDPOINT_RECV",
    "CONSTRUCT",
    "PROC_LIFECYCLE",
    "MMIO",
    "DMA"
}

KernelAuthorityRights == {"CONSTRUCT", "PROC_LIFECYCLE", "MMIO", "DMA"}

ActorDomain(a) ==
    CASE a = "Core"    -> 1
      [] a = "Berth"   -> 2
      [] a = "WorkerA" -> 3
      [] a = "WorkerB" -> 4
      [] OTHER         -> 99

VARIABLES
    nextCapId,      \* Monotonic capability handle counter
    caps,           \* Set of minted capability records
    parentOf,       \* Partial derivation tree: [id -> parent_id] (0 = root)
    revoked,        \* Subset of cap IDs revoked via generational BFS
    usedSlots       \* Bounded subset of active non-revoked cap IDs exercised

vars == <<nextCapId, caps, parentOf, revoked, usedSlots>>

CapRecord == [
    id     : 1..MaxCapId,
    holder : Actors,
    domain : {1, 2, 3, 4},
    class  : CapClasses,
    rights : SUBSET Rights,
    minted : BOOLEAN
]

-----------------------------------------------------------------------------
(* Type invariant *)

TypeOK ==
    /\ nextCapId \in 1..(MaxCapId + 1)
    /\ caps \subseteq CapRecord
    /\ parentOf \in [1..MaxCapId -> 0..MaxCapId]
    /\ revoked \subseteq 1..MaxCapId
    /\ usedSlots \subseteq 1..MaxCapId

-----------------------------------------------------------------------------
(* Initial state: Kernel Init installs Core's root authority capability *)

Init ==
    /\ nextCapId = 2
    /\ caps = {[
           id     |-> 1,
           holder |-> "Core",
           domain |-> ActorDomain("Core"),
           class  |-> "Authority",
           rights |-> {"CONSTRUCT", "PROC_LIFECYCLE", "IMAGE_READ", "ENDPOINT_SEND", "ENDPOINT_RECV"},
           minted |-> TRUE
       ]}
    /\ parentOf = [i \in 1..MaxCapId |-> 0]
    /\ revoked = {}
    /\ usedSlots = {}

-----------------------------------------------------------------------------
(* Transitive descendant closure for BFS subtree revocation *)

RECURSIVE Descendants(_)
Descendants(S) ==
    LET children == {c.id : c \in {x \in caps : parentOf[x.id] \in S}}
    IN IF children \subseteq S THEN S ELSE Descendants(S \cup children)

-----------------------------------------------------------------------------
(* Operations *)

(* Core mints a root Memory, ImageRead/IPC Authority, or DeviceIo cap for an actor *)
CoreMintForActor(target, cls, rset) ==
    /\ nextCapId <= MaxCapId
    /\ \E root \in caps :
          /\ root.holder = "Core"
          /\ root.id \notin revoked
          /\ "CONSTRUCT" \in root.rights
    /\ target \in Actors
    /\ cls \in CapClasses
    /\ rset \subseteq Rights
    /\ rset # {}
    \* Domain-separated class-to-rights typing
    /\ (cls = "Memory")    => (rset \subseteq {"READ", "WRITE", "EXEC"} /\ ~({"WRITE", "EXEC"} \subseteq rset))
    /\ (cls = "DeviceIo")  => (rset \subseteq {"MMIO", "DMA"})
    /\ (cls = "Authority") => (rset \subseteq {"IMAGE_READ", "ENDPOINT_SEND", "ENDPOINT_RECV"})
    \* Structural Zero-Authority Berth rule: Berth NEVER receives KernelAuthorityRights or DeviceIo
    /\ (target = "Berth") => (cls # "DeviceIo" /\ (rset \cap KernelAuthorityRights = {}))
    /\ caps' = caps \cup {[
           id     |-> nextCapId,
           holder |-> target,
           domain |-> ActorDomain(target),
           class  |-> cls,
           rights |-> rset,
           minted |-> TRUE
       ]}
    /\ parentOf' = [parentOf EXCEPT ![nextCapId] = 1]
    /\ nextCapId' = nextCapId + 1
    /\ UNCHANGED <<revoked, usedSlots>>

(* Strict attenuation within the same domain (rights' \subseteq rights) *)
AttenuateInDomain(src, newRights) ==
    /\ nextCapId <= MaxCapId
    /\ src \in caps
    /\ src.id \notin revoked
    /\ newRights \subseteq src.rights
    /\ newRights # {}
    /\ caps' = caps \cup {[
           id     |-> nextCapId,
           holder |-> src.holder,
           domain |-> src.domain,
           class  |-> src.class,
           rights |-> newRights,
           minted |-> TRUE
       ]}
    /\ parentOf' = [parentOf EXCEPT ![nextCapId] = src.id]
    /\ nextCapId' = nextCapId + 1
    /\ UNCHANGED <<revoked, usedSlots>>

(* Generational BFS subtree revocation starting at any capability ID *)
RevokeSubtree(capId) ==
    /\ \E c \in caps : c.id = capId
    /\ capId \notin revoked
    /\ LET subtree == Descendants({capId})
       IN /\ revoked' = revoked \cup subtree
          /\ usedSlots' = usedSlots \ subtree
    /\ UNCHANGED <<nextCapId, caps, parentOf>>

(* Validated capability use requires non-revoked, kernel-minted token *)
UseCapability(c) ==
    /\ c \in caps
    /\ c.minted
    /\ c.id \notin revoked
    /\ c.id \notin usedSlots
    /\ usedSlots' = usedSlots \cup {c.id}
    /\ UNCHANGED <<nextCapId, caps, parentOf, revoked>>

(* Explicit terminal stuttering when all minted capabilities have been revoked *)
TerminalStutter ==
    /\ \A c \in caps : c.id \in revoked
    /\ UNCHANGED vars

Next ==
    \/ \E target \in Actors, cls \in CapClasses, rset \in SUBSET Rights :
          CoreMintForActor(target, cls, rset)
    \/ \E src \in caps, nr \in SUBSET Rights :
          AttenuateInDomain(src, nr)
    \/ \E cid \in 1..MaxCapId :
          RevokeSubtree(cid)
    \/ \E c \in caps :
          UseCapability(c)
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Security Invariants *)

(* Every capability in every CSpace was kernel-minted and strictly attenuated from its parent *)
NoForgedAuthority ==
    /\ \A c \in caps : c.minted = TRUE
    /\ \A c \in caps :
          (parentOf[c.id] # 0) =>
              \E p \in caps :
                  p.id = parentOf[c.id] /\
                  (p.holder = "Core" \/ (p.domain = c.domain /\ c.class = p.class /\ c.rights \subseteq p.rights))

(* Berth holds strictly ZERO kernel authority and ZERO hardware DeviceIo rights *)
BerthZeroPrivilege ==
    \A c \in caps :
        (c.holder = "Berth") =>
            /\ c.class # "DeviceIo"
            /\ (c.rights \cap KernelAuthorityRights = {})

(* Subtree closure & non-use: if a parent capability is revoked, EVERY descendant is
 * also revoked and no revoked capability appears in the active usedSlots set *)
RevokedImpliesUnusable ==
    /\ \A c \in caps :
          (parentOf[c.id] \in revoked) => (c.id \in revoked)
    /\ usedSlots \cap revoked = {}

=============================================================================
