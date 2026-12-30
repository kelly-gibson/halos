//! Authoritative Process Topology Graph (SENTINEL-SPEC v0.6.0 §4.1 & §7).
//!
//! Fixed-capacity, zero-allocation, `#![no_std]` graph storing the four core
//! Sentinel-Core concepts: [`Domain`], [`Group`], [`Node`], and [`Edge`].
//!
//! Enforces:
//! - Strict [`LifecycleState`] transitions with monotonic epoch bumps on restart.
//! - Structural invariants (no dangling `ProcessId`/`GroupId`/`DomainId`).
//! - Bounded-depth iterative cycle detection on [`EdgeKind::DependsOn`].
//! - Cross-domain isolation invariants (domain containment + explicit bridge opt-in).
//! - Transactional atomicity on multi-step operations (validate all preconditions
//!   before mutating any slot).
//! - Bidirectional structural invariant auditing via [`Topology::verify_invariants`].

use halos_abi::{
    DefineRestartScopeBuf, DomainId, EdgeKind, EndpointId, Epoch, GroupId, LifecycleState,
    ProcessId, ResourceBudget,
};

/// Maximum number of process nodes in the topology graph.
pub const MAX_NODES: usize = 64;

/// Maximum number of directed/typed edges in the topology graph.
pub const MAX_EDGES: usize = 128;

/// Maximum number of process groups in the topology graph.
pub const MAX_GROUPS: usize = 32;

/// Maximum number of failure domains in the topology graph.
pub const MAX_DOMAINS: usize = 16;

/// Maximum number of member processes in a single group.
pub const MAX_GROUP_MEMBERS: usize = 32;

/// Failure and isolation boundary containing groups and nodes (SENTINEL §4.1).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct Domain {
    pub id: DomainId,
    /// When `false`, no edge may cross between a node in this domain and a node
    /// in another domain. Both endpoint domains must permit bridging for a
    /// cross-domain edge to be admitted (SENTINEL §7).
    pub allow_cross_domain_bridge: bool,
}

/// Explicit, stable collection of nodes within a single [`Domain`] (SENTINEL §4.1).
#[derive(Copy, Clone, Debug)]
pub struct Group {
    pub id: GroupId,
    pub domain: DomainId,
    pub members: [Option<ProcessId>; MAX_GROUP_MEMBERS],
    pub member_count: u32,
}

impl Group {
    /// Active member slice (`members[..member_count]`).
    #[inline]
    pub fn members(&self) -> &[Option<ProcessId>] {
        let n = (self.member_count as usize).min(MAX_GROUP_MEMBERS);
        &self.members[..n]
    }

    /// Iterate over active [`ProcessId`] members in group order.
    #[inline]
    pub fn member_pids(&self) -> impl Iterator<Item = ProcessId> + '_ {
        self.members().iter().copied().flatten()
    }

    #[inline]
    fn contains(&self, pid: ProcessId) -> bool {
        self.members().contains(&Some(pid))
    }
}

impl PartialEq for Group {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.domain == other.domain
            && self.member_count == other.member_count
            && self.members() == other.members()
    }
}

impl Eq for Group {}

/// Isolated execution entity tracked by Sentinel-Core (SENTINEL §4.1).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct Node {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain: DomainId,
    pub group: Option<GroupId>,
    pub state: LifecycleState,
    pub budget: ResourceBudget,
    pub entry_endpoint: Option<EndpointId>,
    pub priority: u8,
}

/// Typed relationship between two process nodes (SENTINEL §4.1).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct Edge {
    pub from: ProcessId,
    pub to: ProcessId,
    pub kind: EdgeKind,
}

/// Structured rejection from a topology operation.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum TopologyError {
    DomainCapacityExceeded,
    GroupCapacityExceeded,
    NodeCapacityExceeded,
    EdgeCapacityExceeded,
    GroupMemberCapacityExceeded(GroupId),
    DuplicateDomain(DomainId),
    DuplicateGroup(GroupId),
    DuplicateNode(ProcessId),
    DuplicateEdge(Edge),
    DomainNotFound(DomainId),
    GroupNotFound(GroupId),
    NodeNotFound(ProcessId),
    EdgeNotFound(Edge),
    NodeIsDead(ProcessId),
    NodeAlreadyInGroup {
        pid: ProcessId,
        current_group: GroupId,
    },
    NodeNotInGroup {
        pid: ProcessId,
        group: GroupId,
    },
    SelfEdgeNotAllowed(ProcessId),
    /// Adding this `DependsOn` edge would introduce a dependency cycle.
    DependencyCycle,
    /// Cross-domain grouping or unbridged cross-domain edge violates SENTINEL §7.
    CrossDomainIsolationViolation,
    /// Requested lifecycle transition is forbidden by the strict state machine.
    InvalidTransition {
        from: LifecycleState,
        to: LifecycleState,
    },
    /// Monotonic `Epoch::checked_next()` overflowed `u64::MAX`.
    EpochOverflow,
    /// `DefineRestartScopeBuf.count` exceeded `MAX_SCOPE_MEMBERS`.
    InvalidScopeCount,
    /// `DefineRestartScopeBuf.scope_id` was zero (`GroupId` is non-zero).
    InvalidScopeId,
    /// `DefineRestartScopeBuf.members[..count]` contained a `None` gap.
    InvalidScopeMember,
    /// Restart scope contained zero members.
    EmptyRestartScope,
    /// Restart scope listed the same `ProcessId` more than once.
    DuplicateScopeMember(ProcessId),
}

/// Structural, isolation, or acyclicity defect detected by [`Topology::verify_invariants`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum InvariantViolation {
    DomainCountDrift,
    GroupCountDrift,
    NodeCountDrift,
    EdgeCountDrift,
    DuplicateDomain(DomainId),
    DuplicateGroup(GroupId),
    DuplicateNode(ProcessId),
    DuplicateEdge(Edge),
    DanglingGroupDomain { group: GroupId, domain: DomainId },
    DanglingNodeDomain { pid: ProcessId, domain: DomainId },
    DanglingNodeGroup { pid: ProcessId, group: GroupId },
    DanglingGroupMember { group: GroupId, pid: ProcessId },
    DanglingEdgeEndpoint(Edge),
    GroupMemberCountOverflow(GroupId),
    DuplicateGroupMember { group: GroupId, pid: ProcessId },
    GroupNodeBacklinkMismatch { group: GroupId, pid: ProcessId },
    NodeGroupForwardLinkMissing { pid: ProcessId, group: GroupId },
    GroupDomainMismatch { group: GroupId, pid: ProcessId },
    GroupMembershipCountDrift,
    SelfEdgePresent(Edge),
    CrossDomainIsolationBreach(Edge),
    DependencyCycleDetected(ProcessId),
}

/// Strict [`LifecycleState`] transition table (SENTINEL §4.1).
///
/// Permitted transitions:
/// - `Loading -> Parsing -> Validated -> Constructed -> Active -> Running`
/// - `Running | Active -> Crashed -> Restarting -> Constructed`
/// - Any non-`Dead` state -> `Dead`
#[inline]
pub const fn is_valid_transition(from: LifecycleState, to: LifecycleState) -> bool {
    use LifecycleState::{
        Active, Constructed, Crashed, Dead, Loading, Parsing, Restarting, Running, Validated,
    };
    match (from, to) {
        (Loading, Parsing)
        | (Parsing, Validated)
        | (Validated | Restarting, Constructed)
        | (Constructed, Active)
        | (Active, Running)
        | (Running | Active, Crashed)
        | (Crashed, Restarting) => true,
        (state, Dead) if !matches!(state, Dead) => true,
        _ => false,
    }
}

/// Authoritative, fixed-capacity, zero-allocation Sentinel-Core process topology graph.
#[derive(Clone, Debug)]
pub struct Topology {
    domains: [Option<Domain>; MAX_DOMAINS],
    domain_count: usize,
    groups: [Option<Group>; MAX_GROUPS],
    group_count: usize,
    nodes: [Option<Node>; MAX_NODES],
    node_count: usize,
    edges: [Option<Edge>; MAX_EDGES],
    edge_count: usize,
}

impl Default for Topology {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Topology {
    /// Construct an empty topology graph.
    #[inline]
    pub const fn new() -> Self {
        Self {
            domains: [None; MAX_DOMAINS],
            domain_count: 0,
            groups: [None; MAX_GROUPS],
            group_count: 0,
            nodes: [None; MAX_NODES],
            node_count: 0,
            edges: [None; MAX_EDGES],
            edge_count: 0,
        }
    }

    #[inline]
    pub const fn domain_count(&self) -> usize {
        self.domain_count
    }

    #[inline]
    pub const fn group_count(&self) -> usize {
        self.group_count
    }

    #[inline]
    pub const fn node_count(&self) -> usize {
        self.node_count
    }

    #[inline]
    pub const fn edge_count(&self) -> usize {
        self.edge_count
    }

    // ── Internal slot lookups ──

    #[inline]
    fn domain_slot(&self, id: DomainId) -> Option<usize> {
        self.domains
            .iter()
            .position(|slot| matches!(slot, Some(d) if d.id == id))
    }

    #[inline]
    fn group_slot(&self, id: GroupId) -> Option<usize> {
        self.groups
            .iter()
            .position(|slot| matches!(slot, Some(g) if g.id == id))
    }

    #[inline]
    fn node_slot(&self, pid: ProcessId) -> Option<usize> {
        self.nodes
            .iter()
            .position(|slot| matches!(slot, Some(n) if n.pid == pid))
    }

    #[inline]
    fn edge_slot(&self, edge: Edge) -> Option<usize> {
        self.edges
            .iter()
            .position(|slot| matches!(slot, Some(e) if *e == edge))
    }

    #[inline]
    fn domains_permit_cross_edge(&self, a: DomainId, b: DomainId) -> Result<bool, TopologyError> {
        if a == b {
            return Ok(true);
        }
        let dom_a = self.get_domain(a).ok_or(TopologyError::DomainNotFound(a))?;
        let dom_b = self.get_domain(b).ok_or(TopologyError::DomainNotFound(b))?;
        Ok(dom_a.allow_cross_domain_bridge && dom_b.allow_cross_domain_bridge)
    }

    // ── Read-only queries ──

    /// Look up a domain by [`DomainId`].
    #[inline]
    pub fn get_domain(&self, id: DomainId) -> Option<&Domain> {
        self.domain_slot(id).and_then(|idx| self.domains[idx].as_ref())
    }

    /// Look up a group by [`GroupId`].
    #[inline]
    pub fn get_group(&self, id: GroupId) -> Option<&Group> {
        self.group_slot(id).and_then(|idx| self.groups[idx].as_ref())
    }

    /// Look up a process node by [`ProcessId`].
    #[inline]
    pub fn get_node(&self, pid: ProcessId) -> Option<&Node> {
        self.node_slot(pid).and_then(|idx| self.nodes[idx].as_ref())
    }

    /// Iterate over all live process nodes registered in the topology graph.
    #[inline]
    pub fn nodes(&self) -> impl Iterator<Item = &Node> + '_ {
        self.nodes.iter().flatten()
    }

    /// Iterate over all edges incident to `pid` (`edge.from == pid || edge.to == pid`).
    pub fn edges_for(&self, pid: ProcessId) -> impl Iterator<Item = Edge> + '_ {
        self.edges
            .iter()
            .flatten()
            .copied()
            .filter(move |e| e.from == pid || e.to == pid)
    }

    /// Iterate over all outgoing edges from `pid`.
    pub fn outgoing_edges(&self, pid: ProcessId) -> impl Iterator<Item = Edge> + '_ {
        self.edges
            .iter()
            .flatten()
            .copied()
            .filter(move |e| e.from == pid)
    }

    /// Iterate over all incoming edges pointing to `pid`.
    pub fn incoming_edges(&self, pid: ProcessId) -> impl Iterator<Item = Edge> + '_ {
        self.edges
            .iter()
            .flatten()
            .copied()
            .filter(move |e| e.to == pid)
    }

    /// Return the member slice for `gid`.
    pub fn group_members(&self, gid: GroupId) -> Result<&[Option<ProcessId>], TopologyError> {
        let group = self
            .get_group(gid)
            .ok_or(TopologyError::GroupNotFound(gid))?;
        Ok(group.members())
    }

    /// Iterate over all process IDs belonging to domain `did`.
    pub fn domain_members(
        &self,
        did: DomainId,
    ) -> Result<impl Iterator<Item = ProcessId> + '_, TopologyError> {
        if self.domain_slot(did).is_none() {
            return Err(TopologyError::DomainNotFound(did));
        }
        Ok(self
            .nodes
            .iter()
            .flatten()
            .filter(move |n| n.domain == did)
            .map(|n| n.pid))
    }

    /// Zero-alloc iterative BFS collecting all nodes that transitively depend on `root`
    /// (following incoming [`EdgeKind::DependsOn`] edges, starting with `root`).
    ///
    /// Returns the number of PIDs written to `out`.
    pub fn collect_dependent_closure(
        &self,
        root: ProcessId,
        out: &mut [Option<ProcessId>; MAX_NODES],
    ) -> Result<usize, TopologyError> {
        let root_slot = self
            .node_slot(root)
            .ok_or(TopologyError::NodeNotFound(root))?;

        let mut visited = [false; MAX_NODES];
        let mut queue = [0usize; MAX_NODES];
        let mut head = 0usize;
        let mut tail = 1usize;
        let mut written = 0usize;

        visited[root_slot] = true;
        queue[0] = root_slot;

        while head < tail {
            let cur_slot = queue[head];
            head += 1;
            let Some(cur_node) = self.nodes[cur_slot] else {
                continue;
            };
            out[written] = Some(cur_node.pid);
            written += 1;

            for edge in self.edges.iter().flatten() {
                if edge.kind == EdgeKind::DependsOn
                    && edge.to == cur_node.pid
                    && let Some(dep_slot) = self.node_slot(edge.from)
                    && !visited[dep_slot]
                    && tail < MAX_NODES
                {
                    visited[dep_slot] = true;
                    queue[tail] = dep_slot;
                    tail += 1;
                }
            }
        }

        Ok(written)
    }

    // ── Pure topology mutations (SENTINEL §4.1) ──

    /// Create a new failure/isolation domain.
    pub fn create_domain(
        &mut self,
        id: DomainId,
        allow_cross_domain_bridge: bool,
    ) -> Result<(), TopologyError> {
        if self.domain_slot(id).is_some() {
            return Err(TopologyError::DuplicateDomain(id));
        }
        let free = self
            .domains
            .iter()
            .position(Option::is_none)
            .ok_or(TopologyError::DomainCapacityExceeded)?;
        self.domains[free] = Some(Domain {
            id,
            allow_cross_domain_bridge,
        });
        self.domain_count += 1;
        Ok(())
    }

    /// Update a domain's cross-domain bridge flag transactionally.
    ///
    /// Disabling bridging is rejected if any existing cross-domain edge touches a node
    /// in this domain.
    pub fn set_domain_bridge(
        &mut self,
        id: DomainId,
        allow_cross_domain_bridge: bool,
    ) -> Result<(), TopologyError> {
        let idx = self
            .domain_slot(id)
            .ok_or(TopologyError::DomainNotFound(id))?;
        if !allow_cross_domain_bridge {
            for edge in self.edges.iter().flatten() {
                let from_dom = self
                    .get_node(edge.from)
                    .ok_or(TopologyError::NodeNotFound(edge.from))?
                    .domain;
                let to_dom = self
                    .get_node(edge.to)
                    .ok_or(TopologyError::NodeNotFound(edge.to))?
                    .domain;
                if from_dom != to_dom && (from_dom == id || to_dom == id) {
                    return Err(TopologyError::CrossDomainIsolationViolation);
                }
            }
        }
        if let Some(dom) = self.domains[idx].as_mut() {
            dom.allow_cross_domain_bridge = allow_cross_domain_bridge;
        }
        Ok(())
    }

    /// Create an empty process group within `domain`.
    pub fn create_group(&mut self, id: GroupId, domain: DomainId) -> Result<(), TopologyError> {
        if self.domain_slot(domain).is_none() {
            return Err(TopologyError::DomainNotFound(domain));
        }
        if self.group_slot(id).is_some() {
            return Err(TopologyError::DuplicateGroup(id));
        }
        let free = self
            .groups
            .iter()
            .position(Option::is_none)
            .ok_or(TopologyError::GroupCapacityExceeded)?;
        self.groups[free] = Some(Group {
            id,
            domain,
            members: [None; MAX_GROUP_MEMBERS],
            member_count: 0,
        });
        self.group_count += 1;
        Ok(())
    }

    /// Insert a new process node into `domain` in [`LifecycleState::Loading`].
    pub fn create_node(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        domain: DomainId,
        budget: ResourceBudget,
        entry_endpoint: Option<EndpointId>,
    ) -> Result<(), TopologyError> {
        self.create_node_with_priority(pid, epoch, domain, budget, entry_endpoint, 0)
    }

    /// Insert a new process node with an explicit scheduler priority (`0..64`).
    pub fn create_node_with_priority(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        domain: DomainId,
        budget: ResourceBudget,
        entry_endpoint: Option<EndpointId>,
        priority: u8,
    ) -> Result<(), TopologyError> {
        if self.domain_slot(domain).is_none() {
            return Err(TopologyError::DomainNotFound(domain));
        }
        if self.node_slot(pid).is_some() {
            return Err(TopologyError::DuplicateNode(pid));
        }
        let free = self
            .nodes
            .iter()
            .position(Option::is_none)
            .ok_or(TopologyError::NodeCapacityExceeded)?;
        self.nodes[free] = Some(Node {
            pid,
            epoch,
            domain,
            group: None,
            state: LifecycleState::Loading,
            budget,
            entry_endpoint,
            priority,
        });
        self.node_count += 1;
        Ok(())
    }

    /// Atomically remove a node from the topology graph, detaching it from any group
    /// and removing all incident edges so no dangling references remain.
    pub fn destroy_node(&mut self, pid: ProcessId) -> Result<Node, TopologyError> {
        let node_idx = self
            .node_slot(pid)
            .ok_or(TopologyError::NodeNotFound(pid))?;
        let node = self.nodes[node_idx].ok_or(TopologyError::NodeNotFound(pid))?;

        // Detach from containing group if present.
        if let Some(gid) = node.group
            && let Some(group_idx) = self.group_slot(gid)
            && let Some(group) = self.groups[group_idx].as_mut()
        {
            remove_pid_from_group_buf(group, pid);
        }

        // Remove all incident edges.
        for slot in &mut self.edges {
            if let Some(edge) = *slot
                && (edge.from == pid || edge.to == pid)
            {
                *slot = None;
                self.edge_count -= 1;
            }
        }

        // Remove node slot.
        self.nodes[node_idx] = None;
        self.node_count -= 1;
        Ok(node)
    }

    /// Add `pid` to `gid`, enforcing same-domain containment and single-group membership.
    pub fn add_to_group(&mut self, pid: ProcessId, gid: GroupId) -> Result<(), TopologyError> {
        let node_idx = self
            .node_slot(pid)
            .ok_or(TopologyError::NodeNotFound(pid))?;
        let group_idx = self
            .group_slot(gid)
            .ok_or(TopologyError::GroupNotFound(gid))?;

        let node = self.nodes[node_idx].ok_or(TopologyError::NodeNotFound(pid))?;
        let group = self.groups[group_idx].ok_or(TopologyError::GroupNotFound(gid))?;

        if node.state == LifecycleState::Dead {
            return Err(TopologyError::NodeIsDead(pid));
        }
        if let Some(current_group) = node.group {
            return Err(TopologyError::NodeAlreadyInGroup { pid, current_group });
        }
        if node.domain != group.domain {
            return Err(TopologyError::CrossDomainIsolationViolation);
        }
        if (group.member_count as usize) >= MAX_GROUP_MEMBERS {
            return Err(TopologyError::GroupMemberCapacityExceeded(gid));
        }

        // Commit both sides together.
        if let Some(g) = self.groups[group_idx].as_mut() {
            let pos = g.member_count as usize;
            g.members[pos] = Some(pid);
            g.member_count += 1;
        }
        if let Some(n) = self.nodes[node_idx].as_mut() {
            n.group = Some(gid);
        }
        Ok(())
    }

    /// Remove `pid` from `gid`.
    pub fn remove_from_group(&mut self, pid: ProcessId, gid: GroupId) -> Result<(), TopologyError> {
        let node_idx = self
            .node_slot(pid)
            .ok_or(TopologyError::NodeNotFound(pid))?;
        let group_idx = self
            .group_slot(gid)
            .ok_or(TopologyError::GroupNotFound(gid))?;

        let node = self.nodes[node_idx].ok_or(TopologyError::NodeNotFound(pid))?;
        let group = self.groups[group_idx].ok_or(TopologyError::GroupNotFound(gid))?;

        if node.group != Some(gid) || !group.contains(pid) {
            return Err(TopologyError::NodeNotInGroup { pid, group: gid });
        }

        if let Some(g) = self.groups[group_idx].as_mut() {
            remove_pid_from_group_buf(g, pid);
        }
        if let Some(n) = self.nodes[node_idx].as_mut() {
            n.group = None;
        }
        Ok(())
    }

    /// Transactionally move `gid` and all of its member nodes into `target_domain`.
    ///
    /// Validates every member and every edge incident to any member against post-move
    /// cross-domain isolation before mutating any state.
    pub fn move_group(
        &mut self,
        gid: GroupId,
        target_domain: DomainId,
    ) -> Result<(), TopologyError> {
        let group_idx = self
            .group_slot(gid)
            .ok_or(TopologyError::GroupNotFound(gid))?;
        if self.domain_slot(target_domain).is_none() {
            return Err(TopologyError::DomainNotFound(target_domain));
        }

        let group = self.groups[group_idx].ok_or(TopologyError::GroupNotFound(gid))?;
        if group.domain == target_domain {
            return Ok(());
        }

        // Validate every member exists and cache their slot indices.
        let member_count = group.member_count as usize;
        let mut member_slots = [0usize; MAX_GROUP_MEMBERS];
        for (i, pid) in group.member_pids().enumerate() {
            member_slots[i] = self
                .node_slot(pid)
                .ok_or(TopologyError::NodeNotFound(pid))?;
        }

        // Pre-validate every active edge under post-move domains.
        for edge in self.edges.iter().flatten() {
            let from_node = self
                .get_node(edge.from)
                .ok_or(TopologyError::NodeNotFound(edge.from))?;
            let to_node = self
                .get_node(edge.to)
                .ok_or(TopologyError::NodeNotFound(edge.to))?;

            let from_post_dom = if from_node.group == Some(gid) {
                target_domain
            } else {
                from_node.domain
            };
            let to_post_dom = if to_node.group == Some(gid) {
                target_domain
            } else {
                to_node.domain
            };

            if !self.domains_permit_cross_edge(from_post_dom, to_post_dom)? {
                return Err(TopologyError::CrossDomainIsolationViolation);
            }
        }

        // Commit atomically.
        if let Some(g) = self.groups[group_idx].as_mut() {
            g.domain = target_domain;
        }
        for &slot in &member_slots[..member_count] {
            if let Some(n) = self.nodes[slot].as_mut() {
                n.domain = target_domain;
            }
        }
        Ok(())
    }

    /// Create a typed edge between `from` and `to`.
    ///
    /// Enforces liveness, uniqueness, cross-domain isolation, and bounded-depth
    /// iterative cycle detection on [`EdgeKind::DependsOn`].
    pub fn create_edge(
        &mut self,
        from: ProcessId,
        to: ProcessId,
        kind: EdgeKind,
    ) -> Result<(), TopologyError> {
        let edge = Edge { from, to, kind };
        self.validate_new_edge(edge)?;
        let free = self
            .edges
            .iter()
            .position(Option::is_none)
            .ok_or(TopologyError::EdgeCapacityExceeded)?;
        self.edges[free] = Some(edge);
        self.edge_count += 1;
        Ok(())
    }

    /// Remove an existing typed edge between `from` and `to`.
    pub fn remove_edge(
        &mut self,
        from: ProcessId,
        to: ProcessId,
        kind: EdgeKind,
    ) -> Result<(), TopologyError> {
        let edge = Edge { from, to, kind };
        let idx = self
            .edge_slot(edge)
            .ok_or(TopologyError::EdgeNotFound(edge))?;
        self.edges[idx] = None;
        self.edge_count -= 1;
        Ok(())
    }

    /// Advance a node's [`LifecycleState`] according to the strict transition table.
    ///
    /// Transitioning `Crashed -> Restarting` atomically bumps the node's [`Epoch`] via
    /// [`Epoch::checked_next`]. Returns the node's resulting [`Epoch`].
    pub fn transition_state(
        &mut self,
        pid: ProcessId,
        next: LifecycleState,
    ) -> Result<Epoch, TopologyError> {
        let idx = self
            .node_slot(pid)
            .ok_or(TopologyError::NodeNotFound(pid))?;
        let node = self.nodes[idx].ok_or(TopologyError::NodeNotFound(pid))?;

        if !is_valid_transition(node.state, next) {
            return Err(TopologyError::InvalidTransition {
                from: node.state,
                to: next,
            });
        }

        let new_epoch = if next == LifecycleState::Restarting {
            node.epoch
                .checked_next()
                .ok_or(TopologyError::EpochOverflow)?
        } else {
            node.epoch
        };

        if let Some(n) = self.nodes[idx].as_mut() {
            n.state = next;
            n.epoch = new_epoch;
        }
        Ok(new_epoch)
    }

    /// Internal rollback helper restoring a node's exact prior `(state, epoch)`
    /// during transactional action-batch unwind (avoids cloning `Topology` on
    /// Ring-3's 16 KiB stack).
    #[inline]
    pub(crate) fn restore_node_state_and_epoch(
        &mut self,
        pid: ProcessId,
        state: LifecycleState,
        epoch: Epoch,
    ) {
        if let Some(idx) = self.node_slot(pid)
            && let Some(n) = self.nodes[idx].as_mut()
        {
            n.state = state;
            n.epoch = epoch;
        }
    }

    /// Clear every domain, group, node, and edge slot in place with zero stack
    /// copy (`SENTINEL-SPEC §4.3.2` recovery hydration).
    pub(crate) fn clear_in_place(&mut self) {
        self.domains.fill(None);
        self.domain_count = 0;
        self.groups.fill(None);
        self.group_count = 0;
        self.nodes.fill(None);
        self.node_count = 0;
        self.edges.fill(None);
        self.edge_count = 0;
    }

    #[inline]
    pub(crate) fn domain_slots(&self) -> &[Option<Domain>; MAX_DOMAINS] {
        &self.domains
    }

    #[inline]
    pub(crate) fn group_slots(&self) -> &[Option<Group>; MAX_GROUPS] {
        &self.groups
    }

    #[inline]
    pub(crate) fn node_slots(&self) -> &[Option<Node>; MAX_NODES] {
        &self.nodes
    }

    #[inline]
    pub(crate) fn edge_slots(&self) -> &[Option<Edge>; MAX_EDGES] {
        &self.edges
    }

    #[inline]
    pub(crate) fn push_raw_domain(&mut self, domain: Domain) -> Result<(), TopologyError> {
        let idx = self.domain_count;
        if idx >= MAX_DOMAINS {
            return Err(TopologyError::DomainCapacityExceeded);
        }
        self.domains[idx] = Some(domain);
        self.domain_count += 1;
        Ok(())
    }

    #[inline]
    pub(crate) fn push_raw_group(&mut self, group: &Group) -> Result<(), TopologyError> {
        let idx = self.group_count;
        if idx >= MAX_GROUPS {
            return Err(TopologyError::GroupCapacityExceeded);
        }
        self.groups[idx] = Some(*group);
        self.group_count += 1;
        Ok(())
    }

    #[inline]
    pub(crate) fn push_raw_node(&mut self, node: Node) -> Result<(), TopologyError> {
        let idx = self.node_count;
        if idx >= MAX_NODES {
            return Err(TopologyError::NodeCapacityExceeded);
        }
        self.nodes[idx] = Some(node);
        self.node_count += 1;
        Ok(())
    }

    #[inline]
    pub(crate) fn push_raw_edge(&mut self, edge: Edge) -> Result<(), TopologyError> {
        let idx = self.edge_count;
        if idx >= MAX_EDGES {
            return Err(TopologyError::EdgeCapacityExceeded);
        }
        self.edges[idx] = Some(edge);
        self.edge_count += 1;
        Ok(())
    }

    // ── Transactional multi-step operations (SENTINEL §7) ──

    /// Transactionally install symmetric [`EdgeKind::Link`] edges `(a -> b)` and `(b -> a)`.
    ///
    /// Validates both edges and 2 free edge slots before mutating any state.
    pub fn link_processes(&mut self, a: ProcessId, b: ProcessId) -> Result<(), TopologyError> {
        let ab = Edge {
            from: a,
            to: b,
            kind: EdgeKind::Link,
        };
        let ba = Edge {
            from: b,
            to: a,
            kind: EdgeKind::Link,
        };
        self.validate_new_edge(ab)?;
        self.validate_new_edge(ba)?;

        // Reserve two distinct free slots before committing.
        let mut first_slot = None;
        let mut second_slot = None;
        for (i, slot) in self.edges.iter().enumerate() {
            if slot.is_none() {
                if first_slot.is_none() {
                    first_slot = Some(i);
                } else {
                    second_slot = Some(i);
                    break;
                }
            }
        }
        let (Some(s1), Some(s2)) = (first_slot, second_slot) else {
            return Err(TopologyError::EdgeCapacityExceeded);
        };

        self.edges[s1] = Some(ab);
        self.edges[s2] = Some(ba);
        self.edge_count += 2;
        Ok(())
    }

    /// Transactionally create a restart-scope group from a [`DefineRestartScopeBuf`].
    ///
    /// Validates every member (existence, non-`Dead`, ungrouped, same domain, no duplicates)
    /// and group table capacity before mutating any slot. A failure on any single member
    /// leaves the entire topology untouched.
    pub fn define_restart_scope(
        &mut self,
        scope: &DefineRestartScopeBuf,
    ) -> Result<GroupId, TopologyError> {
        let members = scope
            .try_members()
            .ok_or(TopologyError::InvalidScopeCount)?;
        if members.is_empty() {
            return Err(TopologyError::EmptyRestartScope);
        }

        let gid = GroupId::new(scope.scope_id).ok_or(TopologyError::InvalidScopeId)?;
        if self.group_slot(gid).is_some() {
            return Err(TopologyError::DuplicateGroup(gid));
        }
        let free_group_slot = self
            .groups
            .iter()
            .position(Option::is_none)
            .ok_or(TopologyError::GroupCapacityExceeded)?;

        // Validate every member before mutating anything.
        let mut member_node_slots = [0usize; MAX_GROUP_MEMBERS];
        let mut expected_domain: Option<DomainId> = None;

        for (i, &opt_pid) in members.iter().enumerate() {
            let pid = opt_pid.ok_or(TopologyError::InvalidScopeMember)?;
            // Reject duplicates within the request.
            if members[..i].contains(&Some(pid)) {
                return Err(TopologyError::DuplicateScopeMember(pid));
            }
            let node_idx = self
                .node_slot(pid)
                .ok_or(TopologyError::NodeNotFound(pid))?;
            let node = self.nodes[node_idx].ok_or(TopologyError::NodeNotFound(pid))?;
            if node.state == LifecycleState::Dead {
                return Err(TopologyError::NodeIsDead(pid));
            }
            if let Some(current_group) = node.group {
                return Err(TopologyError::NodeAlreadyInGroup { pid, current_group });
            }
            match expected_domain {
                None => expected_domain = Some(node.domain),
                Some(dom) if dom != node.domain => {
                    return Err(TopologyError::CrossDomainIsolationViolation);
                }
                Some(_) => {}
            }
            member_node_slots[i] = node_idx;
        }

        let domain = expected_domain.ok_or(TopologyError::EmptyRestartScope)?;

        // Commit atomically.
        let mut group_members = [None; MAX_GROUP_MEMBERS];
        group_members[..members.len()].copy_from_slice(members);
        self.groups[free_group_slot] = Some(Group {
            id: gid,
            domain,
            members: group_members,
            member_count: u32::try_from(members.len())
                .map_err(|_| TopologyError::InvalidScopeCount)?,
        });
        self.group_count += 1;

        for &slot in &member_node_slots[..members.len()] {
            if let Some(n) = self.nodes[slot].as_mut() {
                n.group = Some(gid);
            }
        }
        Ok(gid)
    }

    /// Transactionally transition every member of `gid` to [`LifecycleState::Dead`],
    /// writing each `(ProcessId, Epoch)` pair to `out` for kernel `DestroyProcess` dispatch.
    ///
    /// If any member cannot legally transition to `Dead` (e.g., already `Dead`), zero
    /// members are mutated.
    pub fn propose_teardown_group(
        &mut self,
        gid: GroupId,
        out: &mut [Option<(ProcessId, Epoch)>; MAX_GROUP_MEMBERS],
    ) -> Result<usize, TopologyError> {
        let group = *self
            .get_group(gid)
            .ok_or(TopologyError::GroupNotFound(gid))?;
        let count = group.member_count as usize;

        let mut member_slots = [0usize; MAX_GROUP_MEMBERS];
        let mut staged = [None; MAX_GROUP_MEMBERS];

        for (i, &opt_pid) in group.members().iter().enumerate() {
            let pid = opt_pid.ok_or(TopologyError::InvalidScopeMember)?;
            let slot = self
                .node_slot(pid)
                .ok_or(TopologyError::NodeNotFound(pid))?;
            let node = self.nodes[slot].ok_or(TopologyError::NodeNotFound(pid))?;
            if !is_valid_transition(node.state, LifecycleState::Dead) {
                return Err(TopologyError::InvalidTransition {
                    from: node.state,
                    to: LifecycleState::Dead,
                });
            }
            member_slots[i] = slot;
            staged[i] = Some((node.pid, node.epoch));
        }

        // Commit all transitions atomically.
        for i in 0..count {
            if let Some(n) = self.nodes[member_slots[i]].as_mut() {
                n.state = LifecycleState::Dead;
            }
            out[i] = staged[i];
        }
        Ok(count)
    }

    // ── Edge validation & bounded-depth iterative cycle detection ──

    fn validate_new_edge(&self, edge: Edge) -> Result<(), TopologyError> {
        if edge.from == edge.to {
            return if edge.kind == EdgeKind::DependsOn {
                Err(TopologyError::DependencyCycle)
            } else {
                Err(TopologyError::SelfEdgeNotAllowed(edge.from))
            };
        }

        let from_node = self
            .get_node(edge.from)
            .ok_or(TopologyError::NodeNotFound(edge.from))?;
        let to_node = self
            .get_node(edge.to)
            .ok_or(TopologyError::NodeNotFound(edge.to))?;

        if from_node.state == LifecycleState::Dead {
            return Err(TopologyError::NodeIsDead(edge.from));
        }
        if to_node.state == LifecycleState::Dead {
            return Err(TopologyError::NodeIsDead(edge.to));
        }
        if self.edge_slot(edge).is_some() {
            return Err(TopologyError::DuplicateEdge(edge));
        }
        if !self.domains_permit_cross_edge(from_node.domain, to_node.domain)? {
            return Err(TopologyError::CrossDomainIsolationViolation);
        }

        if edge.kind == EdgeKind::DependsOn && self.depends_on_reaches(edge.to, edge.from) {
            return Err(TopologyError::DependencyCycle);
        }

        Ok(())
    }

    /// Bounded-depth zero-alloc iterative BFS checking whether `target` is reachable
    /// from `start` along existing [`EdgeKind::DependsOn`] edges.
    ///
    /// Bounded strictly by `MAX_NODES` iterations: each node slot is enqueued at most once.
    fn depends_on_reaches(&self, start: ProcessId, target: ProcessId) -> bool {
        let Some(start_slot) = self.node_slot(start) else {
            return false;
        };
        let mut visited = [false; MAX_NODES];
        let mut queue = [0usize; MAX_NODES];
        let mut tail = 1usize;

        visited[start_slot] = true;
        queue[0] = start_slot;

        for head in 0..MAX_NODES {
            if head >= tail {
                break;
            }
            let cur_slot = queue[head];
            let Some(cur_node) = self.nodes[cur_slot] else {
                continue;
            };
            for edge in self.edges.iter().flatten() {
                if edge.kind != EdgeKind::DependsOn || edge.from != cur_node.pid {
                    continue;
                }
                if edge.to == target {
                    return true;
                }
                if let Some(next_slot) = self.node_slot(edge.to)
                    && !visited[next_slot]
                    && tail < MAX_NODES
                {
                    visited[next_slot] = true;
                    queue[tail] = next_slot;
                    tail += 1;
                }
            }
        }
        false
    }

    // ── Bidirectional structural & isolation invariant auditor (SENTINEL §7) ──

    /// Audit every cross-reference between domains, groups, nodes, and edges in both
    /// directions, plus count conservation, cross-domain isolation, and `DependsOn`
    /// acyclicity.
    fn verify_domains_and_groups(&self) -> Result<usize, InvariantViolation> {
        let mut active_domains = 0usize;
        for (i, slot) in self.domains.iter().enumerate() {
            let Some(dom) = slot else {
                continue;
            };
            active_domains += 1;
            for other in self.domains[..i].iter().flatten() {
                if other.id == dom.id {
                    return Err(InvariantViolation::DuplicateDomain(dom.id));
                }
            }
        }
        if active_domains != self.domain_count {
            return Err(InvariantViolation::DomainCountDrift);
        }

        let mut active_groups = 0usize;
        let mut total_group_members = 0usize;
        for (i, slot) in self.groups.iter().enumerate() {
            let Some(group) = slot else {
                continue;
            };
            active_groups += 1;
            for other in self.groups[..i].iter().flatten() {
                if other.id == group.id {
                    return Err(InvariantViolation::DuplicateGroup(group.id));
                }
            }
            if self.domain_slot(group.domain).is_none() {
                return Err(InvariantViolation::DanglingGroupDomain {
                    group: group.id,
                    domain: group.domain,
                });
            }
            if (group.member_count as usize) > MAX_GROUP_MEMBERS {
                return Err(InvariantViolation::GroupMemberCountOverflow(group.id));
            }
            let members = group.members();
            total_group_members += members.len();
            for (m_idx, &opt_pid) in members.iter().enumerate() {
                let Some(pid) = opt_pid else {
                    return Err(InvariantViolation::GroupMemberCountOverflow(group.id));
                };
                if members[..m_idx].contains(&Some(pid)) {
                    return Err(InvariantViolation::DuplicateGroupMember {
                        group: group.id,
                        pid,
                    });
                }
                let node = self
                    .get_node(pid)
                    .ok_or(InvariantViolation::DanglingGroupMember {
                        group: group.id,
                        pid,
                    })?;
                if node.group != Some(group.id) {
                    return Err(InvariantViolation::GroupNodeBacklinkMismatch {
                        group: group.id,
                        pid,
                    });
                }
                if node.domain != group.domain {
                    return Err(InvariantViolation::GroupDomainMismatch {
                        group: group.id,
                        pid,
                    });
                }
            }
        }
        if active_groups != self.group_count {
            return Err(InvariantViolation::GroupCountDrift);
        }
        Ok(total_group_members)
    }

    fn verify_nodes_and_edges(&self, total_group_members: usize) -> Result<(), InvariantViolation> {
        let mut active_nodes = 0usize;
        let mut grouped_nodes = 0usize;
        for (i, slot) in self.nodes.iter().enumerate() {
            let Some(node) = slot else {
                continue;
            };
            active_nodes += 1;
            for other in self.nodes[..i].iter().flatten() {
                if other.pid == node.pid {
                    return Err(InvariantViolation::DuplicateNode(node.pid));
                }
            }
            if self.domain_slot(node.domain).is_none() {
                return Err(InvariantViolation::DanglingNodeDomain {
                    pid: node.pid,
                    domain: node.domain,
                });
            }
            if let Some(gid) = node.group {
                grouped_nodes += 1;
                let group = self
                    .get_group(gid)
                    .ok_or(InvariantViolation::DanglingNodeGroup {
                        pid: node.pid,
                        group: gid,
                    })?;
                if group.domain != node.domain {
                    return Err(InvariantViolation::GroupDomainMismatch {
                        group: gid,
                        pid: node.pid,
                    });
                }
                if !group.contains(node.pid) {
                    return Err(InvariantViolation::NodeGroupForwardLinkMissing {
                        pid: node.pid,
                        group: gid,
                    });
                }
            }
        }
        if active_nodes != self.node_count {
            return Err(InvariantViolation::NodeCountDrift);
        }
        if grouped_nodes != total_group_members {
            return Err(InvariantViolation::GroupMembershipCountDrift);
        }

        let mut active_edges = 0usize;
        for (i, slot) in self.edges.iter().enumerate() {
            let Some(edge) = *slot else {
                continue;
            };
            active_edges += 1;
            if edge.from == edge.to {
                return Err(InvariantViolation::SelfEdgePresent(edge));
            }
            for &other in self.edges[..i].iter().flatten() {
                if other == edge {
                    return Err(InvariantViolation::DuplicateEdge(edge));
                }
            }
            let from_node = self
                .get_node(edge.from)
                .ok_or(InvariantViolation::DanglingEdgeEndpoint(edge))?;
            let to_node = self
                .get_node(edge.to)
                .ok_or(InvariantViolation::DanglingEdgeEndpoint(edge))?;

            if from_node.domain != to_node.domain {
                let from_dom = self
                    .get_domain(from_node.domain)
                    .ok_or(InvariantViolation::DanglingNodeDomain {
                        pid: from_node.pid,
                        domain: from_node.domain,
                    })?;
                let to_dom = self
                    .get_domain(to_node.domain)
                    .ok_or(InvariantViolation::DanglingNodeDomain {
                        pid: to_node.pid,
                        domain: to_node.domain,
                    })?;
                if !from_dom.allow_cross_domain_bridge || !to_dom.allow_cross_domain_bridge {
                    return Err(InvariantViolation::CrossDomainIsolationBreach(edge));
                }
            }
        }
        if active_edges != self.edge_count {
            return Err(InvariantViolation::EdgeCountDrift);
        }
        Ok(())
    }

    pub fn verify_invariants(&self) -> Result<(), InvariantViolation> {
        let total_group_members = self.verify_domains_and_groups()?;
        self.verify_nodes_and_edges(total_group_members)?;
        for node in self.nodes.iter().flatten() {
            if self.depends_on_reaches(node.pid, node.pid) {
                return Err(InvariantViolation::DependencyCycleDetected(node.pid));
            }
        }
        Ok(())
    }
}

fn remove_pid_from_group_buf(group: &mut Group, pid: ProcessId) {
    let count = (group.member_count as usize).min(MAX_GROUP_MEMBERS);
    if let Some(pos) = group.members[..count].iter().position(|&p| p == Some(pid)) {
        let last = count - 1;
        group.members[pos] = group.members[last];
        group.members[last] = None;
        group.member_count = u32::try_from(last).unwrap_or(0);
    }
}
