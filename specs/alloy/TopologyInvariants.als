// HALOS v0.5.0 Formal Alloy 6 Model: Sentinel-Core Authoritative Topology
// Invariants (SENTINEL-SPEC v0.5.0 §4.1, §6.2; crates/halos-sentinel-core).
//
// Uses explicit state predicates `Inv[s]` and relational transition predicates
// `Step[s, s']` (`AddNode`, `AddEdge`, `AddDependency`, `DestroyProcess`) to
// prove inductive preservation of DAG acyclicity, domain/bridge confinement,
// group domain containment, and Core <-> Kernel bidirectional consistency.

module TopologyInvariants

sig Domain {
    explicitBridge: set Domain
}

sig Group {
    domain: one Domain
}

sig Node {
    domain: one Domain,
    group: lone Group
}

sig Edge {
    src: one Node,
    dst: one Node
}

// Explicit topology + kernel process-table snapshot state.
sig State {
    nodes: set Node,
    groups: set Group,
    edges: set Edge,
    dependsOn: Node -> set Node,
    kernelLive: set Node
}

// --- Minimal Structural Typing ---

fact ExplicitBridgesIrreflexive {
    no iden & explicitBridge
}

// --- Explicit Topology Safety Invariant ---

pred Inv[s: State] {
    // 1. `dependsOn` stays within live nodes and is strictly a DAG (zero cycles).
    s.dependsOn in s.nodes -> s.nodes
    no n: s.nodes | n in n.^(s.dependsOn)

    // 2. Every grouped node resides in its group's exact domain and registered group set.
    all n: s.nodes | some n.group => (n.group in s.groups and n.domain = n.group.domain)

    // 3. Every IPC edge connects distinct live nodes within a domain or across an explicit bridge.
    all e: s.edges {
        e.src in s.nodes
        e.dst in s.nodes
        e.src != e.dst
        e.src.domain = e.dst.domain or e.dst.domain in e.src.domain.explicitBridge
    }

    // 4. Bidirectional consistency between Core's topology and the kernel process table.
    s.nodes = s.kernelLive
}

// --- Initial State & Relational Transitions ---

pred Init[s: State] {
    no s.nodes
    no s.groups
    no s.edges
    no s.dependsOn
    no s.kernelLive
}

pred AddNode[s, s': State, n: Node] {
    n not in s.nodes
    some n.group => n.domain = n.group.domain
    s'.nodes = s.nodes + n
    s'.kernelLive = s.kernelLive + n
    s'.groups = s.groups + n.group
    s'.edges = s.edges
    s'.dependsOn = s.dependsOn
}

pred AddEdge[s, s': State, e: Edge] {
    e not in s.edges
    e.src in s.nodes
    e.dst in s.nodes
    e.src != e.dst
    e.src.domain = e.dst.domain or e.dst.domain in e.src.domain.explicitBridge
    s'.nodes = s.nodes
    s'.kernelLive = s.kernelLive
    s'.groups = s.groups
    s'.edges = s.edges + e
    s'.dependsOn = s.dependsOn
}

pred AddDependency[s, s': State, a, b: Node] {
    a in s.nodes
    b in s.nodes
    a != b
    a not in b.^(s.dependsOn)
    s'.nodes = s.nodes
    s'.kernelLive = s.kernelLive
    s'.groups = s.groups
    s'.edges = s.edges
    s'.dependsOn = s.dependsOn + (a -> b)
}

pred DestroyProcess[s, s': State, n: Node] {
    n in s.nodes
    s'.nodes = s.nodes - n
    s'.kernelLive = s.kernelLive - n
    s'.groups = s.groups
    s'.edges = s.edges - { e: s.edges | e.src = n or e.dst = n }
    s'.dependsOn = s.dependsOn - (n -> Node) - (Node -> n)
}

pred Step[s, s': State] {
    (some n: Node | AddNode[s, s', n])
    or (some e: Edge | AddEdge[s, s', e])
    or (some a, b: Node | AddDependency[s, s', a, b])
    or (some n: Node | DestroyProcess[s, s', n])
}

// --- Non-Vacuity Witness & Inductive Preservation Checks ---

run Witness {
    some s0, s1, s2, s3: State, n1, n2: Node, e: Edge |
        Init[s0]
        and AddNode[s0, s1, n1]
        and AddNode[s1, s2, n2]
        and AddEdge[s2, s3, e]
        and some s3.edges
} for 5

assert InitEstablishesInv {
    all s: State | Init[s] implies Inv[s]
}

assert InductivePreservation {
    all s, s': State | Inv[s] and Step[s, s'] implies Inv[s']
}

check InitEstablishesInv for 12
check InductivePreservation for 12
