// HALOS v0.6.0 Formal Alloy 6 Model: SystemBootManifest (`HTOPOMAN`),
// Unique Boot Wave 0 (`bootstrap_manifest_module` / `SupervisorCore`),
// Acyclic `DependsOn` Wave & Restart-Notification Edges (`vfs-svc -> virtio-blk`,
// `trace-svc -> virtio-console`), Hardware vs Paravirt I/O Profile Exclusivity,
// Endpoint Capacity Bounds (`<= 64`), and Core <-> Kernel ProcessTable Bijection
// Across Normal Transitions & CoreRecovery
// (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §1.2`, `SENTINEL-SPEC-v0_6_0.md §4, §7`,
//  `IOMMU-IO-SPEC-v0_6_0.md §3-§4`).

module TopologyInvariants

open util/ordering[Wave] as W

// Boot wave total order (`W/first` == wave 0 for `bootstrap_manifest_module` / SupervisorCore).
sig Wave {}

// Hardware vs Paravirt I/O platform security profiles.
abstract sig IoProfile {}
one sig HardwareIommu, ParavirtIoQueue extends IoProfile {}

// Service security domains & explicit IPC bridges.
sig Domain {
    explicitBridge: set Domain
}

sig Group {
    domain: one Domain
}

sig Endpoint {}

// Declared services inside `SystemBootManifest` (`HTOPOMAN`).
sig Node {
    domain: one Domain,
    group: lone Group,
    bootWave: one Wave,
    requiresIoProfile: lone IoProfile
}

// Canonical system services in the unified v0.6.0 topology.
one sig SupervisorCore, VirtioBlk, VfsSvc, VirtioConsole, TraceSvc extends Node {}

sig Edge {
    src: one Node,
    dst: one Node,
    endpoint: one Endpoint
}

// Explicit topology + kernel ProcessTable + platform I/O profile state.
sig State {
    platformProfile: one IoProfile,
    nodes: set Node,
    groups: set Group,
    edges: set Edge,
    endpoints: set Endpoint,
    dependsOn: Node -> set Node,
    restartNotify: Node -> set Node,
    kernelLive: set Node
}

// --- Minimal Structural Typing ---

fact StructuralTyping {
    no iden & explicitBridge
    // Unique boot_wave = 0 (`W/first`) belongs exclusively to SupervisorCore (`bootstrap_manifest_module`).
    SupervisorCore.bootWave = W/first
    all n: Node - SupervisorCore | n.bootWave != W/first
    // Canonical dependency pairs are distinct services.
    disj[SupervisorCore, VirtioBlk, VfsSvc, VirtioConsole, TraceSvc]
    // Bound total endpoints structurally (models MAX_BOOT_ENDPOINTS = 64 in finite 8-bit Int scope).
    #Endpoint <= 64
}

// --- Explicit HALOS v0.6.0 Topology Safety Invariant ---

pred Inv[s: State] {
    // 1. Unique wave-0 root: SupervisorCore is the sole wave-0 node in live topology.
    all n: s.nodes | (n.bootWave = W/first) <=> (n = SupervisorCore)

    // 2. `dependsOn` stays within live nodes, is strictly acyclic (DAG), and respects wave order.
    s.dependsOn in s.nodes -> s.nodes
    no n: s.nodes | n in n.^(s.dependsOn)
    all a, b: s.nodes | (a -> b) in s.dependsOn => W/lt[b.bootWave, a.bootWave]

    // 3. Restart-notification edges are a subset of live `dependsOn` edges (hence strictly acyclic!).
    s.restartNotify in s.dependsOn

    // 4. Every grouped node resides in its group's exact domain and registered group set.
    all n: s.nodes | some n.group => (n.group in s.groups and n.domain = n.group.domain)

    // 5. Every IPC edge connects distinct live nodes within a domain or explicit bridge,
    //    referencing a live registered endpoint (within MAX_BOOT_ENDPOINTS <= 64).
    all e: s.edges {
        e.src in s.nodes
        e.dst in s.nodes
        e.src != e.dst
        e.endpoint in s.endpoints
        e.src.domain = e.dst.domain or e.dst.domain in e.src.domain.explicitBridge
    }
    #s.endpoints <= 64

    // 6. Hardware vs Paravirt I/O profile exclusivity: HardwareIommu NEVER runs ParavirtIoQueue
    //    drivers, and ParavirtIoQueue NEVER runs HardwareIommu-exclusive drivers!
    all n: s.nodes | some n.requiresIoProfile => n.requiresIoProfile = s.platformProfile

    // 7. Exact bidirectional bijection between committed TopologyStateRegion and Ring-0 ProcessTable.
    s.nodes = s.kernelLive
}

// --- Initial State & Relational Transitions ---

pred Init[s: State] {
    s.nodes = SupervisorCore
    s.kernelLive = SupervisorCore
    s.groups = SupervisorCore.group
    no s.edges
    no s.endpoints
    no s.dependsOn
    no s.restartNotify
    some SupervisorCore.group => SupervisorCore.domain = SupervisorCore.group.domain
    some SupervisorCore.requiresIoProfile => SupervisorCore.requiresIoProfile = s.platformProfile
}

pred AddNode[s, sNext: State, n: Node] {
    n not in s.nodes
    n != SupervisorCore
    some n.group => n.domain = n.group.domain
    some n.requiresIoProfile => n.requiresIoProfile = s.platformProfile
    sNext.platformProfile = s.platformProfile
    sNext.nodes = s.nodes + n
    sNext.kernelLive = s.kernelLive + n
    sNext.groups = s.groups + n.group
    sNext.edges = s.edges
    sNext.endpoints = s.endpoints
    sNext.dependsOn = s.dependsOn
    sNext.restartNotify = s.restartNotify
}

pred AddEdge[s, sNext: State, e: Edge] {
    e not in s.edges
    e.src in s.nodes
    e.dst in s.nodes
    e.src != e.dst
    e.src.domain = e.dst.domain or e.dst.domain in e.src.domain.explicitBridge
    #(s.endpoints + e.endpoint) <= 64
    sNext.platformProfile = s.platformProfile
    sNext.nodes = s.nodes
    sNext.kernelLive = s.kernelLive
    sNext.groups = s.groups
    sNext.edges = s.edges + e
    sNext.endpoints = s.endpoints + e.endpoint
    sNext.dependsOn = s.dependsOn
    sNext.restartNotify = s.restartNotify
}

// Add a wave-ordered `DependsOn` edge (optionally also registering restart notification).
pred AddDependency[s, sNext: State, consumer, provider: Node, notify: Bool] {
    consumer in s.nodes
    provider in s.nodes
    consumer != provider
    W/lt[provider.bootWave, consumer.bootWave]
    sNext.platformProfile = s.platformProfile
    sNext.nodes = s.nodes
    sNext.kernelLive = s.kernelLive
    sNext.groups = s.groups
    sNext.edges = s.edges
    sNext.endpoints = s.endpoints
    sNext.dependsOn = s.dependsOn + (consumer -> provider)
    sNext.restartNotify = (notify = True implies s.restartNotify + (consumer -> provider) else s.restartNotify)
}

abstract sig Bool {}
one sig True, False extends Bool {}

// Destroy a non-Core worker node atomically in both Topology and Ring-0 ProcessTable.
pred DestroyWorker[s, sNext: State, n: Node] {
    n in s.nodes
    n != SupervisorCore
    sNext.platformProfile = s.platformProfile
    sNext.nodes = s.nodes - n
    sNext.kernelLive = s.kernelLive - n
    sNext.groups = s.groups
    sNext.edges = s.edges - { e: s.edges | e.src = n or e.dst = n }
    sNext.endpoints = s.endpoints
    sNext.dependsOn = s.dependsOn - (n -> Node) - (Node -> n)
    sNext.restartNotify = s.restartNotify - (n -> Node) - (Node -> n)
}

// CoreRecovery reconciliation: preserves platformProfile (HardwareIommu never downgrades!)
// and reconciles TopologyStateRegion identically with Ring-0 ProcessTable.
pred CoreRecoveryReconcile[s, sNext: State] {
    SupervisorCore in s.nodes
    sNext.platformProfile = s.platformProfile
    sNext.nodes = s.kernelLive
    sNext.kernelLive = s.kernelLive
    sNext.groups = s.groups
    sNext.edges = s.edges
    sNext.endpoints = s.endpoints
    sNext.dependsOn = s.dependsOn
    sNext.restartNotify = s.restartNotify
}

pred Step[s, sNext: State] {
    (some n: Node | AddNode[s, sNext, n])
    or (some e: Edge | AddEdge[s, sNext, e])
    or (some a, b: Node, nf: Bool | AddDependency[s, sNext, a, b, nf])
    or (some n: Node | DestroyWorker[s, sNext, n])
    or CoreRecoveryReconcile[s, sNext]
}

// --- Non-Vacuity Witnesses (ALL MUST BE SAT!) ---

run WitnessCanonicalDependencies {
    some s0, s1, s2, s3, s4, s5, s6: State |
        Init[s0]
        and s0.platformProfile = HardwareIommu
        and VirtioBlk.requiresIoProfile = HardwareIommu
        and AddNode[s0, s1, VirtioBlk]
        and AddNode[s1, s2, VfsSvc]
        and AddDependency[s2, s3, VfsSvc, VirtioBlk, True]
        and AddNode[s3, s4, VirtioConsole]
        and AddNode[s4, s5, TraceSvc]
        and AddDependency[s5, s6, TraceSvc, VirtioConsole, True]
        and (VfsSvc -> VirtioBlk) in s6.restartNotify
        and (TraceSvc -> VirtioConsole) in s6.restartNotify
} for 7 but 8 Int

run WitnessCoreRecoveryPreservesProfile {
    some s0, s1, s2: State |
        Init[s0]
        and s0.platformProfile = HardwareIommu
        and AddNode[s0, s1, VirtioBlk]
        and CoreRecoveryReconcile[s1, s2]
        and s2.platformProfile = HardwareIommu
        and s2.nodes = s2.kernelLive
} for 6 but 8 Int

// --- Exhaustive Soundness Assertions (ALL MUST BE UNSAT / 0 Counterexamples!) ---

assert InitEstablishesInv {
    all s: State | Init[s] implies Inv[s]
}

assert InductivePreservation {
    all s, sNext: State | (Inv[s] and Step[s, sNext]) implies Inv[sNext]
}

assert HardwareIommuNeverDowngrades {
    all s, sNext: State |
        (Inv[s] and s.platformProfile = HardwareIommu and Step[s, sNext]) implies
            (sNext.platformProfile = HardwareIommu
             and no n: sNext.nodes | n.requiresIoProfile = ParavirtIoQueue)
}

assert RestartNotifyStrictlyAcyclic {
    all s: State | Inv[s] implies no n: s.nodes | n in n.^(s.restartNotify)
}

check InitEstablishesInv for 8 but 1 State, 8 Int
check InductivePreservation for 8 but 2 State, 8 Int
check HardwareIommuNeverDowngrades for 8 but 2 State, 8 Int
check RestartNotifyStrictlyAcyclic for 8 but 1 State, 8 Int
