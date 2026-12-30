//! Persistent `TopologyStateRegion` Bank Serialization, Recovery Hydration, &
//! Live `QueryProcessTable` Reconciliation (`SENTINEL-SPEC-v0_6_0.md §4.3.2`,
//! `ARCH-QA-LOG QA-022`).
//!
//! All serialization and hydration routines stream directly into/out of caller-
//! supplied `TopologyBank` buffers with `< 1 KiB` stack footprint — zero
//! `Topology` (`~16.9 KiB`) or `64 KiB` bank stack copies, preserving Ring-3
//! `sentinel-core`'s strict 16 KiB stack ceiling.

use halos_abi::privileged::{ActivateProcess, RebindCapabilitiesCmd};
use halos_abi::{
    CAP_SLOT_HEAP, CapGrantSpec, CapSlot, DomainId, EdgeKind, EndpointId, EpRights, Epoch,
    FaultKind, GroupId, KernelRecoveryHeader, LifecycleState, MAX_CSPACE_SLOTS, PolicyEvent,
    PolicyEventKind, ProcessId, ProcessSnapshotRecord, ProcessState, ResourceBudget, SlotMutation,
    SlotOp, TOPOLOGY_ACTIVE_BANK_NONE, TOPOLOGY_BANK_BYTES, TOPOLOGY_BANK_HEADER_SIZE,
    TOPOLOGY_BANK_MAX_PAYLOAD, TOPOLOGY_BANK_VERSION, TOPOLOGY_HDR_MAGIC,
    TOPOLOGY_STATE_HASH_DOMAIN, TopologyBankHeader, TopologyBankId, WireCodec, ct_eq_32,
};
use halos_hash::Hasher;

use crate::core_ctrl::{CoreController, CoreError};
use crate::topology::{
    Domain, Edge, Group, InvariantViolation, MAX_DOMAINS, MAX_EDGES, MAX_GROUP_MEMBERS,
    MAX_GROUPS, MAX_NODES, Node, Topology,
};
use crate::validator::CorePolicyBounds;

/// Canonical wire format version of the serialized `CoreController` payload
/// stored after the 72-byte [`TopologyBankHeader`].
pub const TOPOLOGY_SNAPSHOT_PAYLOAD_VERSION: u32 = 1;

/// Stack-lean report filled in place by [`CoreController::reconcile_live_snapshots`]
/// during `sentinel-core` `Epoch(E + 1)` crash recovery (`SENTINEL-SPEC §4.3.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ReconcileReport {
    /// Nodes that were `Validated`/`Restarting`/`Constructed`/`Active` in the
    /// persisted bank and are already `ProcessState::Constructed` in Ring 0,
    /// requiring `OpSelector::ActivateProcess` to finish startup.
    pub activations: [Option<ActivateProcess>; MAX_NODES],
    pub activation_count: usize,
    /// Count of persisted non-dead nodes confirmed live in Ring 0
    /// (`Runnable`, `Running`, `QuiescentAwait`, `ParkedOnEndpoint`, or `Suspended`).
    pub running_confirmed: usize,
    /// Nodes whose live kernel snapshot is `Faulted` or `Exited`; Core leaves
    /// their topology state intact so the preserved worker `KernelEvent` FIFO
    /// drives normal supervision handling (`SENTINEL-SPEC §4.3.1–§4.3.2`).
    pub pending_kernel_event_pids: [Option<ProcessId>; MAX_NODES],
    pub pending_kernel_event_count: usize,
    /// Nodes expected live (`Constructed | Active | Running`) that had no entry
    /// in the live `QueryProcessTable` snapshot.
    pub missing_pids: [Option<ProcessId>; MAX_NODES],
    pub missing_count: usize,
    /// Nodes whose `(pid)` matched a live kernel snapshot with a different
    /// [`Epoch`] (`(pid, topology_epoch, kernel_epoch)`).
    pub epoch_mismatches: [Option<(ProcessId, Epoch, Epoch)>; MAX_NODES],
    pub epoch_mismatch_count: usize,
}

impl ReconcileReport {
    /// Construct an empty reconciliation report suitable for static/BSS storage.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            activations: [None; MAX_NODES],
            activation_count: 0,
            running_confirmed: 0,
            pending_kernel_event_pids: [None; MAX_NODES],
            pending_kernel_event_count: 0,
            missing_pids: [None; MAX_NODES],
            missing_count: 0,
            epoch_mismatches: [None; MAX_NODES],
            epoch_mismatch_count: 0,
        }
    }

    /// Clear all recorded reconciliation entries in place.
    #[inline]
    pub fn clear(&mut self) {
        self.activations.fill(None);
        self.activation_count = 0;
        self.running_confirmed = 0;
        self.pending_kernel_event_pids.fill(None);
        self.pending_kernel_event_count = 0;
        self.missing_pids.fill(None);
        self.missing_count = 0;
        self.epoch_mismatches.fill(None);
        self.epoch_mismatch_count = 0;
    }

    #[inline]
    pub fn activations(&self) -> &[Option<ActivateProcess>] {
        &self.activations[..self.activation_count.min(MAX_NODES)]
    }

    #[inline]
    pub fn pending_kernel_event_pids(&self) -> &[Option<ProcessId>] {
        &self.pending_kernel_event_pids[..self.pending_kernel_event_count.min(MAX_NODES)]
    }

    #[inline]
    pub fn missing_pids(&self) -> &[Option<ProcessId>] {
        &self.missing_pids[..self.missing_count.min(MAX_NODES)]
    }

    #[inline]
    pub fn epoch_mismatches(&self) -> &[Option<(ProcessId, Epoch, Epoch)>] {
        &self.epoch_mismatches[..self.epoch_mismatch_count.min(MAX_NODES)]
    }

    #[inline]
    fn push_activation(&mut self, cmd: ActivateProcess) {
        if self.activation_count < MAX_NODES {
            self.activations[self.activation_count] = Some(cmd);
            self.activation_count += 1;
        }
    }

    #[inline]
    fn push_pending_event(&mut self, pid: ProcessId) {
        if self.pending_kernel_event_count < MAX_NODES {
            self.pending_kernel_event_pids[self.pending_kernel_event_count] = Some(pid);
            self.pending_kernel_event_count += 1;
        }
    }

    #[inline]
    fn push_missing(&mut self, pid: ProcessId) {
        if self.missing_count < MAX_NODES {
            self.missing_pids[self.missing_count] = Some(pid);
            self.missing_count += 1;
        }
    }

    #[inline]
    fn push_epoch_mismatch(&mut self, pid: ProcessId, topo_epoch: Epoch, kernel_epoch: Epoch) {
        if self.epoch_mismatch_count < MAX_NODES {
            self.epoch_mismatches[self.epoch_mismatch_count] = Some((pid, topo_epoch, kernel_epoch));
            self.epoch_mismatch_count += 1;
        }
    }
}

impl Default for ReconcileReport {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

/// Logical endpoints and slots used to rebind `sentinel-logic` to Core's new
/// epoch after a `SupervisorCore` recovery (`SENTINEL-SPEC §4.3.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct LogicRebindEndpoints {
    pub logic_pid: ProcessId,
    pub logic_epoch: Epoch,
    pub req_ep_slot: CapSlot,
    pub req_ep_id: EndpointId,
    pub reply_ep_slot: CapSlot,
    pub reply_ep_id: EndpointId,
}

impl CoreController {
    /// Select the inactive [`TopologyBankId`] and next monotonic `commit_seq`
    /// from Ring 0's read-only Page-0 [`KernelRecoveryHeader`].
    ///
    /// - Before the first commit (`active_bank == TOPOLOGY_ACTIVE_BANK_NONE`),
    ///   selects `BankA` and `committed_seq + 1` (`1`).
    /// - After any commit, selects `active.other()` and `committed_seq + 1`.
    pub fn next_inactive_bank(
        header: &KernelRecoveryHeader,
    ) -> Result<(TopologyBankId, u64), CoreError> {
        if header.magic != TOPOLOGY_HDR_MAGIC || header.reserved != 0 {
            return Err(CoreError::InvalidRecoveryHeader);
        }
        let next_seq = header
            .committed_seq
            .checked_add(1)
            .ok_or(CoreError::InvalidRecoveryHeader)?;
        if header.active_bank == TOPOLOGY_ACTIVE_BANK_NONE {
            if header.committed_seq != 0 {
                return Err(CoreError::InvalidRecoveryHeader);
            }
            return Ok((TopologyBankId::BankA, next_seq));
        }
        let active = TopologyBankId::from_u32(header.active_bank)
            .ok_or(CoreError::InvalidRecoveryHeader)?;
        Ok((active.other(), next_seq))
    }

    /// Extract the committed `(active_bank, committed_seq)` from Ring 0's
    /// read-only Page-0 [`KernelRecoveryHeader`] when recovering (`recovery_count > 0`).
    pub fn committed_recovery_bank(
        header: &KernelRecoveryHeader,
    ) -> Result<(TopologyBankId, u64), CoreError> {
        if header.magic != TOPOLOGY_HDR_MAGIC || header.reserved != 0 {
            return Err(CoreError::InvalidRecoveryHeader);
        }
        if header.active_bank == TOPOLOGY_ACTIVE_BANK_NONE || header.committed_seq == 0 {
            return Err(CoreError::InvalidRecoveryHeader);
        }
        let active = TopologyBankId::from_u32(header.active_bank)
            .ok_or(CoreError::InvalidRecoveryHeader)?;
        Ok((active, header.committed_seq))
    }

    /// Serialize `self` (`next_pid`, `policy_bounds`, and authoritative `Topology`)
    /// directly into the inactive 64 KiB `TopologyBank` slice, computing the
    /// keyed BLAKE3 digest over `header[0..40] || payload[0..payload_bytes]`
    /// (`SENTINEL-SPEC §4.3.2`, `QA-022 §2`).
    ///
    /// Uses `< 512 B` of stack and writes zero uncommitted bytes outside
    /// `out_bank[..total_bytes]`. Returns total bytes written (`72 + payload_bytes`).
    #[inline(never)]
    pub fn serialize_to_bank(
        &self,
        bank_id: TopologyBankId,
        commit_seq: u64,
        authoring_core_epoch: Epoch,
        out_bank: &mut [u8; TOPOLOGY_BANK_BYTES],
    ) -> Result<usize, CoreError> {
        if commit_seq == 0 {
            return Err(CoreError::InvalidTopologyBank);
        }
        let payload_buf = &mut out_bank[TOPOLOGY_BANK_HEADER_SIZE..];
        let mut cur = BufWriter::new(payload_buf);

        // Snapshot payload preamble (40 bytes).
        cur.put_u32(TOPOLOGY_SNAPSHOT_PAYLOAD_VERSION)?;
        cur.put_u32(0)?;
        cur.put_u64(self.next_pid())?;
        let bounds = self.policy_bounds();
        cur.put_u64(bounds.max_arena_bytes)?;
        cur.put_u64(bounds.max_stack_bytes)?;
        cur.put_u8(u8::from(bounds.allow_systemv_amd64))?;
        cur.put_zeros(7)?;

        // Section counts (16 bytes).
        let topo = self.topology();
        cur.put_u32(u32::try_from(topo.domain_count()).map_err(|_| CoreError::InvalidTopologyBank)?)?;
        cur.put_u32(u32::try_from(topo.group_count()).map_err(|_| CoreError::InvalidTopologyBank)?)?;
        cur.put_u32(u32::try_from(topo.node_count()).map_err(|_| CoreError::InvalidTopologyBank)?)?;
        cur.put_u32(u32::try_from(topo.edge_count()).map_err(|_| CoreError::InvalidTopologyBank)?)?;

        // Active domains (16 bytes each).
        for dom in topo.domain_slots().iter().flatten() {
            cur.put_u64(dom.id.get())?;
            cur.put_u8(u8::from(dom.allow_cross_domain_bridge))?;
            cur.put_zeros(7)?;
        }

        // Active groups (24 + 8 * member_count bytes each).
        for grp in topo.group_slots().iter().flatten() {
            let members = grp.members();
            cur.put_u64(grp.id.get())?;
            cur.put_u64(grp.domain.get())?;
            cur.put_u32(u32::try_from(members.len()).map_err(|_| CoreError::InvalidTopologyBank)?)?;
            cur.put_u32(0)?;
            for &opt_pid in members {
                let pid = opt_pid.ok_or(CoreError::InvalidTopologyBank)?;
                cur.put_u64(pid.get())?;
            }
        }

        // Active nodes (72 bytes each).
        for node in topo.node_slots().iter().flatten() {
            cur.put_u64(node.pid.get())?;
            cur.put_u64(node.epoch.get())?;
            cur.put_u64(node.domain.get())?;
            cur.put_u64(node.group.map_or(0, GroupId::get))?;
            cur.put_u32(node.state as u32)?;
            cur.put_u8(node.priority)?;
            cur.put_zeros(3)?;
            cur.put_u64(node.entry_endpoint.map_or(0, EndpointId::get))?;
            cur.put_u64(node.budget.arena_bytes)?;
            cur.put_u64(node.budget.stack_bytes)?;
            cur.put_u32(node.budget.max_regions)?;
            cur.put_u32(node.budget.poll_quota_tsc)?;
        }

        // Active edges (24 bytes each).
        for edge in topo.edge_slots().iter().flatten() {
            cur.put_u64(edge.from.get())?;
            cur.put_u64(edge.to.get())?;
            cur.put_u32(edge.kind as u32)?;
            cur.put_u32(0)?;
        }

        let payload_bytes = cur.written();
        if payload_bytes > TOPOLOGY_BANK_MAX_PAYLOAD {
            return Err(CoreError::InvalidTopologyBank);
        }

        let mut header = TopologyBankHeader {
            magic: TOPOLOGY_HDR_MAGIC,
            version: TOPOLOGY_BANK_VERSION,
            bank_id: bank_id as u32,
            commit_seq,
            authoring_core_epoch: authoring_core_epoch.get(),
            payload_bytes: u32::try_from(payload_bytes)
                .map_err(|_| CoreError::InvalidTopologyBank)?,
            reserved: 0,
            bank_blake3: [0u8; 32],
        };
        let prefix = header.authenticated_prefix_bytes();
        let mut hasher = Hasher::new_derive_key(TOPOLOGY_STATE_HASH_DOMAIN);
        hasher.update(&prefix);
        hasher.update(&out_bank[TOPOLOGY_BANK_HEADER_SIZE..TOPOLOGY_BANK_HEADER_SIZE + payload_bytes]);
        header.bank_blake3 = hasher.finalize();

        header
            .encode_to_slice(&mut out_bank[..TOPOLOGY_BANK_HEADER_SIZE])
            .map_err(|_| CoreError::InvalidTopologyBank)?;

        Ok(TOPOLOGY_BANK_HEADER_SIZE + payload_bytes)
    }

    /// Cryptographically verify and hydrate `self` in place from a committed
    /// 64 KiB `TopologyBank` slice (`SENTINEL-SPEC §4.3.2`, `QA-022 §2`).
    ///
    /// Performs constant-time BLAKE3 verification (`ct_eq_32`) and a full
    /// read-only structural pre-pass BEFORE clearing `self`, guaranteeing zero
    /// mutation on tamper/corruption and `< 1 KiB` stack usage (zero `Topology`
    /// clone). Runs [`Topology::verify_invariants`] after hydration.
    #[inline(never)]
    pub fn hydrate_from_bank(
        &mut self,
        bank_bytes: &[u8],
        expected_bank: TopologyBankId,
        expected_seq: u64,
    ) -> Result<TopologyBankHeader, CoreError> {
        if expected_seq == 0 || bank_bytes.len() < TOPOLOGY_BANK_HEADER_SIZE {
            return Err(CoreError::InvalidTopologyBank);
        }
        let header = TopologyBankHeader::decode_exact(&bank_bytes[..TOPOLOGY_BANK_HEADER_SIZE])
            .map_err(|_| CoreError::InvalidTopologyBank)?;
        if header.magic != TOPOLOGY_HDR_MAGIC
            || header.version != TOPOLOGY_BANK_VERSION
            || header.bank_id != expected_bank as u32
            || header.commit_seq != expected_seq
            || header.reserved != 0
        {
            return Err(CoreError::InvalidTopologyBank);
        }
        let payload_len = header.payload_bytes as usize;
        if payload_len > TOPOLOGY_BANK_MAX_PAYLOAD
            || bank_bytes.len() < TOPOLOGY_BANK_HEADER_SIZE + payload_len
        {
            return Err(CoreError::InvalidTopologyBank);
        }
        let payload = &bank_bytes[TOPOLOGY_BANK_HEADER_SIZE..TOPOLOGY_BANK_HEADER_SIZE + payload_len];

        // 1. Constant-time keyed BLAKE3 check over header[0..40] || payload[0..payload_len].
        let prefix = header.authenticated_prefix_bytes();
        let mut hasher = Hasher::new_derive_key(TOPOLOGY_STATE_HASH_DOMAIN);
        hasher.update(&prefix);
        hasher.update(payload);
        let computed = hasher.finalize();
        if !ct_eq_32(&computed, &header.bank_blake3) {
            return Err(CoreError::TopologyBankIntegrityMismatch);
        }

        // 2. Read-only structural pre-pass before mutating `self`.
        validate_payload_pass(payload)?;

        // 3. Populate `self` in place (zero stack clone).
        self.populate_hydrated_payload(payload)?;
        Ok(header)
    }

    fn populate_hydrated_payload(&mut self, payload: &[u8]) -> Result<(), CoreError> {
        let mut r = BufReader::new(payload);
        let _fmt_ver = r.get_u32()?;
        let _rsv = r.get_u32()?;
        let next_pid = r.get_u64()?;
        let max_arena_bytes = r.get_u64()?;
        let max_stack_bytes = r.get_u64()?;
        let allow_sysv = r.get_bool()?;
        r.expect_zeros(7)?;

        let domain_count = r.get_u32()? as usize;
        let group_count = r.get_u32()? as usize;
        let node_count = r.get_u32()? as usize;
        let edge_count = r.get_u32()? as usize;

        self.topology_mut().clear_in_place();
        self.set_next_pid(next_pid);
        self.set_policy_bounds(CorePolicyBounds {
            max_arena_bytes,
            max_stack_bytes,
            allow_systemv_amd64: allow_sysv,
        });

        for _ in 0..domain_count {
            let id = DomainId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
            let allow_cross_domain_bridge = r.get_bool()?;
            r.expect_zeros(7)?;
            self.topology_mut().push_raw_domain(Domain {
                id,
                allow_cross_domain_bridge,
            })?;
        }

        for _ in 0..group_count {
            let id = GroupId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
            let domain = DomainId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
            let member_count = r.get_u32()?;
            if r.get_u32()? != 0 {
                return Err(CoreError::InvalidTopologyBank);
            }
            let mut members = [None; MAX_GROUP_MEMBERS];
            for slot in members.iter_mut().take(member_count as usize) {
                *slot = Some(ProcessId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?);
            }
            self.topology_mut().push_raw_group(&Group {
                id,
                domain,
                members,
                member_count,
            })?;
        }

        for _ in 0..node_count {
            let pid = ProcessId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
            let epoch = Epoch::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
            let domain = DomainId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
            let group_raw = r.get_u64()?;
            let group = if group_raw == 0 { None } else { Some(GroupId::new(group_raw).ok_or(CoreError::InvalidTopologyBank)?) };
            let state = LifecycleState::from_u32(r.get_u32()?).ok_or(CoreError::InvalidTopologyBank)?;
            let priority = r.get_u8()?;
            r.expect_zeros(3)?;
            let ep_raw = r.get_u64()?;
            let entry_endpoint = if ep_raw == 0 { None } else { Some(EndpointId::new(ep_raw).ok_or(CoreError::InvalidTopologyBank)?) };
            let budget = ResourceBudget {
                arena_bytes: r.get_u64()?,
                stack_bytes: r.get_u64()?,
                max_regions: r.get_u32()?,
                poll_quota_tsc: r.get_u32()?,
            };
            self.topology_mut().push_raw_node(Node { pid, epoch, domain, group, state, budget, entry_endpoint, priority })?;
        }

        for _ in 0..edge_count {
            let from = ProcessId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
            let to = ProcessId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
            let kind = EdgeKind::from_u32(r.get_u32()?).ok_or(CoreError::InvalidTopologyBank)?;
            if r.get_u32()? != 0 {
                return Err(CoreError::InvalidTopologyBank);
            }
            self.topology_mut().push_raw_edge(Edge { from, to, kind })?;
        }

        if r.remaining() != 0 {
            self.topology_mut().clear_in_place();
            return Err(CoreError::InvalidTopologyBank);
        }

        if let Err(v) = self.verify_invariants() {
            self.topology_mut().clear_in_place();
            return Err(CoreError::TopologyInvariantViolation(v));
        }

        Ok(())
    }

    /// Reconcile the hydrated [`Topology`] against live typed
    /// [`ProcessSnapshotRecord`]s returned by `OpSelector::QueryProcessTable`
    /// (`SENTINEL-SPEC §4.3.2` & Table 5.2d).
    ///
    /// Matches exclusively on typed [`ProcessState`] variants (`0..=8`) — never
    /// raw integer comparisons — and writes actions into `out` in place:
    /// - `Loading | Parsing | Validated | Restarting | Constructed | Active` +
    ///   `ProcessState::Constructed`: advances step-by-step to `Active` and emits
    ///   [`ActivateProcess`] in `out.activations`.
    /// - `Loading | Parsing | Validated | Restarting | Constructed | Active | Running`
    ///   with live execution state (`Runnable | Running | QuiescentAwait | ParkedOnEndpoint`):
    ///   advances step-by-step to `Running` and increments `out.running_confirmed`.
    /// - `ProcessState::Suspended`: advances pre-`Active` nodes step-by-step to
    ///   `Active`, preserves `Active`/`Running`, and increments `running_confirmed`.
    /// - `ProcessState::Faulted | Exited`: leaves topology node intact so the
    ///   preserved worker `KernelEvent` FIFO handles it cleanly, recording the PID
    ///   in `out.pending_kernel_event_pids`.
    /// - Any non-`Dead`, non-`Crashed` node absent from `snapshots`, OR a
    ///   `Constructed | Active | Running` node regressed to `ProcessState::ShellReserved`:
    ///   records the PID in `out.missing_pids`.
    #[inline(never)]
    pub fn reconcile_live_snapshots(
        &mut self,
        snapshots: &[ProcessSnapshotRecord],
        out: &mut ReconcileReport,
    ) -> Result<(), CoreError> {
        out.clear();

        // Collect active non-dead PIDs in a tiny stack array (`64 * 8 = 512 B`)
        // so we can mutate `self.topology` cleanly while iterating.
        let mut pids = [None::<ProcessId>; MAX_NODES];
        let mut count = 0usize;
        for node in self.topology().node_slots().iter().flatten() {
            if node.state != LifecycleState::Dead {
                pids[count] = Some(node.pid);
                count += 1;
            }
        }

        for &opt_pid in &pids[..count] {
            let Some(pid) = opt_pid else {
                continue;
            };
            let Some(node) = self.topology().get_node(pid).copied() else {
                continue;
            };
            let Some(snap) = snapshots.iter().find(|s| s.pid == pid) else {
                if node.state != LifecycleState::Crashed {
                    out.push_missing(pid);
                }
                continue;
            };

            if snap.epoch != node.epoch {
                out.push_epoch_mismatch(pid, node.epoch, snap.epoch);
                continue;
            }

            match snap.state {
                ProcessState::ShellReserved => {
                    if matches!(
                        node.state,
                        LifecycleState::Constructed
                            | LifecycleState::Active
                            | LifecycleState::Running
                    ) {
                        out.push_missing(pid);
                    }
                }
                ProcessState::Constructed => {
                    if advance_to_active(self.topology_mut(), pid, node.state)? {
                        out.push_activation(ActivateProcess {
                            pid,
                            epoch: node.epoch,
                            entry_endpoint: node.entry_endpoint,
                        });
                    }
                }
                ProcessState::Runnable
                | ProcessState::Running
                | ProcessState::QuiescentAwait
                | ProcessState::ParkedOnEndpoint => {
                    if node.state == LifecycleState::Running {
                        out.running_confirmed += 1;
                    } else if advance_to_active(self.topology_mut(), pid, node.state)? {
                        self.topology_mut()
                            .transition_state(pid, LifecycleState::Running)?;
                        out.running_confirmed += 1;
                    }
                }
                ProcessState::Suspended => {
                    if node.state == LifecycleState::Running
                        || advance_to_active(self.topology_mut(), pid, node.state)?
                    {
                        out.running_confirmed += 1;
                    }
                }
                ProcessState::Faulted | ProcessState::Exited => {
                    out.push_pending_event(pid);
                }
            }
        }

        Ok(())
    }

    /// Build the [`PolicyEventKind::CoreRecovered`] fact event delivered to
    /// `sentinel-logic` immediately after Core `Epoch(E + 1)` finishes
    /// reconciling its hydrated topology (`SENTINEL-SPEC §4.3.2`).
    #[inline]
    pub const fn build_core_recovered_event(
        core_pid: ProcessId,
        new_core_epoch: Epoch,
        root_domain: DomainId,
        fault: FaultKind,
        timestamp_tsc: u64,
    ) -> PolicyEvent {
        PolicyEvent::new(
            PolicyEventKind::CoreRecovered,
            core_pid,
            new_core_epoch,
            root_domain,
            None,
            fault as u32,
            timestamp_tsc,
        )
    }

    /// Build the atomic [`RebindCapabilitiesCmd`] rebinding `sentinel-logic`'s
    /// Core request/reply IPC capability slots to Core `Epoch(E + 1)`'s fresh
    /// endpoints without interrupting worker execution (`SENTINEL-SPEC §4.3.2`).
    pub fn build_logic_rebind_cmd(
        spec: LogicRebindEndpoints,
    ) -> Result<RebindCapabilitiesCmd, CoreError> {
        if spec.req_ep_slot == CAP_SLOT_HEAP || spec.reply_ep_slot == CAP_SLOT_HEAP {
            return Err(CoreError::ImmutableHeapSlot);
        }
        let max_slots = u32::try_from(MAX_CSPACE_SLOTS).unwrap_or(u32::MAX);
        if spec.req_ep_slot == spec.reply_ep_slot
            || spec.req_ep_slot.0 >= max_slots
            || spec.reply_ep_slot.0 >= max_slots
        {
            return Err(CoreError::InvalidActionBatch);
        }
        let mut cmd = RebindCapabilitiesCmd::new(spec.logic_pid, spec.logic_epoch);
        cmd.push_mutation(SlotMutation {
            target_slot: spec.req_ep_slot,
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: spec.req_ep_id,
                rights: EpRights::Recv,
            }),
        })
        .map_err(|_| CoreError::InvalidActionBatch)?;
        cmd.push_mutation(SlotMutation {
            target_slot: spec.reply_ep_slot,
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: spec.reply_ep_id,
                rights: EpRights::Send,
            }),
        })
        .map_err(|_| CoreError::InvalidActionBatch)?;
        Ok(cmd)
    }
}

// ── Zero-alloc LE stream helpers & structural pre-pass ──

fn advance_to_active(
    topo: &mut Topology,
    pid: ProcessId,
    from: LifecycleState,
) -> Result<bool, CoreError> {
    match from {
        LifecycleState::Loading => {
            topo.transition_state(pid, LifecycleState::Parsing)?;
            topo.transition_state(pid, LifecycleState::Validated)?;
            topo.transition_state(pid, LifecycleState::Constructed)?;
            topo.transition_state(pid, LifecycleState::Active)?;
            Ok(true)
        }
        LifecycleState::Parsing => {
            topo.transition_state(pid, LifecycleState::Validated)?;
            topo.transition_state(pid, LifecycleState::Constructed)?;
            topo.transition_state(pid, LifecycleState::Active)?;
            Ok(true)
        }
        LifecycleState::Validated | LifecycleState::Restarting => {
            topo.transition_state(pid, LifecycleState::Constructed)?;
            topo.transition_state(pid, LifecycleState::Active)?;
            Ok(true)
        }
        LifecycleState::Constructed => {
            topo.transition_state(pid, LifecycleState::Active)?;
            Ok(true)
        }
        LifecycleState::Active => Ok(true),
        _ => Ok(false),
    }
}

struct ValidatedTables {
    dom_ids: [u64; MAX_DOMAINS],
    dom_bridge: [bool; MAX_DOMAINS],
    domain_count: usize,
    grp_ids: [u64; MAX_GROUPS],
    grp_dom_idx: [u8; MAX_GROUPS],
    group_count: usize,
    groups_start_pos: usize,
    node_pids: [u64; MAX_NODES],
    node_dom_idx: [u8; MAX_NODES],
    node_grp_idx: [u8; MAX_NODES],
    node_count: usize,
}

fn validate_domains_and_groups(
    r: &mut BufReader<'_>,
    domain_count: usize,
    group_count: usize,
    tables: &mut ValidatedTables,
) -> Result<(), CoreError> {
    for d_idx in 0..domain_count {
        let dom_id = DomainId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
        let bridge = r.get_bool()?;
        r.expect_zeros(7)?;
        if tables.dom_ids[..d_idx].contains(&dom_id.get()) {
            return Err(CoreError::TopologyInvariantViolation(
                InvariantViolation::DuplicateDomain(dom_id),
            ));
        }
        tables.dom_ids[d_idx] = dom_id.get();
        tables.dom_bridge[d_idx] = bridge;
    }

    tables.groups_start_pos = r.pos;
    for g_idx in 0..group_count {
        let gid = GroupId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
        let dom_id = DomainId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
        let member_count = r.get_u32()? as usize;
        if member_count > MAX_GROUP_MEMBERS || r.get_u32()? != 0 {
            return Err(CoreError::InvalidTopologyBank);
        }
        if tables.grp_ids[..g_idx].contains(&gid.get()) {
            return Err(CoreError::TopologyInvariantViolation(
                InvariantViolation::DuplicateGroup(gid),
            ));
        }
        let Some(d_pos) = tables.dom_ids[..domain_count]
            .iter()
            .position(|&d| d == dom_id.get())
        else {
            return Err(CoreError::TopologyInvariantViolation(
                InvariantViolation::DanglingGroupDomain {
                    group: gid,
                    domain: dom_id,
                },
            ));
        };
        tables.grp_ids[g_idx] = gid.get();
        tables.grp_dom_idx[g_idx] =
            u8::try_from(d_pos).map_err(|_| CoreError::InvalidTopologyBank)?;

        let mut seen_members = [0u64; MAX_GROUP_MEMBERS];
        for m_idx in 0..member_count {
            let pid = ProcessId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
            if seen_members[..m_idx].contains(&pid.get()) {
                return Err(CoreError::TopologyInvariantViolation(
                    InvariantViolation::DuplicateGroupMember { group: gid, pid },
                ));
            }
            seen_members[m_idx] = pid.get();
        }
    }
    Ok(())
}

fn validate_nodes_and_group_links(
    r: &mut BufReader<'_>,
    payload: &[u8],
    next_pid: u64,
    tables: &mut ValidatedTables,
) -> Result<(), CoreError> {
    for n_idx in 0..tables.node_count {
        let pid = ProcessId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
        let _epoch = Epoch::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
        let dom_id = DomainId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
        let group_raw = r.get_u64()?;
        if LifecycleState::from_u32(r.get_u32()?).is_none() {
            return Err(CoreError::InvalidTopologyBank);
        }
        let priority = r.get_u8()?;
        r.expect_zeros(3)?;
        let _entry_ep_raw = r.get_u64()?;
        let _arena_bytes = r.get_u64()?;
        let _stack_bytes = r.get_u64()?;
        let _max_regions = r.get_u32()?;
        let _poll_quota_tsc = r.get_u32()?;

        if pid.get() >= next_pid || priority >= 64 {
            return Err(CoreError::InvalidTopologyBank);
        }
        if tables.node_pids[..n_idx].contains(&pid.get()) {
            return Err(CoreError::TopologyInvariantViolation(
                InvariantViolation::DuplicateNode(pid),
            ));
        }
        let Some(d_pos) = tables.dom_ids[..tables.domain_count].iter().position(|&d| d == dom_id.get()) else {
            return Err(CoreError::TopologyInvariantViolation(InvariantViolation::DanglingNodeDomain { pid, domain: dom_id }));
        };
        let g_pos = if group_raw == 0 {
            u8::MAX
        } else {
            let gid = GroupId::new(group_raw).ok_or(CoreError::InvalidTopologyBank)?;
            let Some(gp) = tables.grp_ids[..tables.group_count].iter().position(|&g| g == gid.get()) else {
                return Err(CoreError::TopologyInvariantViolation(InvariantViolation::DanglingNodeGroup { pid, group: gid }));
            };
            if tables.grp_dom_idx[gp] as usize != d_pos {
                return Err(CoreError::TopologyInvariantViolation(InvariantViolation::GroupDomainMismatch { group: gid, pid }));
            }
            u8::try_from(gp).map_err(|_| CoreError::InvalidTopologyBank)?
        };

        tables.node_pids[n_idx] = pid.get();
        tables.node_dom_idx[n_idx] =
            u8::try_from(d_pos).map_err(|_| CoreError::InvalidTopologyBank)?;
        tables.node_grp_idx[n_idx] = g_pos;
    }

    let mut node_in_group_seen = [false; MAX_NODES];
    let mut gr = BufReader::new(&payload[tables.groups_start_pos..]);
    for (g_idx, &g_dom_idx) in tables.grp_dom_idx.iter().enumerate().take(tables.group_count) {
        let gid = GroupId::new(gr.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
        let _dom_raw = gr.get_u64()?;
        let member_count = gr.get_u32()? as usize;
        let _rsv = gr.get_u32()?;
        for _ in 0..member_count {
            let pid = ProcessId::new(gr.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
            let Some(n_pos) = tables.node_pids[..tables.node_count]
                .iter()
                .position(|&p| p == pid.get())
            else {
                return Err(CoreError::TopologyInvariantViolation(
                    InvariantViolation::DanglingGroupMember { group: gid, pid },
                ));
            };
            if tables.node_grp_idx[n_pos] as usize != g_idx {
                return Err(CoreError::TopologyInvariantViolation(
                    InvariantViolation::GroupNodeBacklinkMismatch { group: gid, pid },
                ));
            }
            if tables.node_dom_idx[n_pos] != g_dom_idx {
                return Err(CoreError::TopologyInvariantViolation(
                    InvariantViolation::GroupDomainMismatch { group: gid, pid },
                ));
            }
            node_in_group_seen[n_pos] = true;
        }
    }
    for n_idx in 0..tables.node_count {
        let gp = tables.node_grp_idx[n_idx];
        if gp != u8::MAX && !node_in_group_seen[n_idx] {
            let pid =
                ProcessId::new(tables.node_pids[n_idx]).ok_or(CoreError::InvalidTopologyBank)?;
            let gid =
                GroupId::new(tables.grp_ids[gp as usize]).ok_or(CoreError::InvalidTopologyBank)?;
            return Err(CoreError::TopologyInvariantViolation(
                InvariantViolation::NodeGroupForwardLinkMissing { pid, group: gid },
            ));
        }
    }
    Ok(())
}

fn check_depends_on_acyclicity(
    edge_count: usize,
    edge_from_idx: &[u8; MAX_EDGES],
    edge_to_idx: &[u8; MAX_EDGES],
    edge_kind_raw: &[u8; MAX_EDGES],
    tables: &ValidatedTables,
) -> Result<(), CoreError> {
    let mut indegree = [0u8; MAX_NODES];
    let depends_on = EdgeKind::DependsOn as u8;
    for e_idx in 0..edge_count {
        if edge_kind_raw[e_idx] == depends_on {
            indegree[edge_to_idx[e_idx] as usize] += 1;
        }
    }
    let mut queue = [0u8; MAX_NODES];
    let mut head = 0usize;
    let mut tail = 0usize;
    for (n_idx, &deg) in indegree.iter().enumerate().take(tables.node_count) {
        if deg == 0 {
            queue[tail] = u8::try_from(n_idx).map_err(|_| CoreError::InvalidTopologyBank)?;
            tail += 1;
        }
    }
    let mut visited = 0usize;
    while head < tail {
        let cur = queue[head];
        head += 1;
        visited += 1;
        for e_idx in 0..edge_count {
            if edge_kind_raw[e_idx] == depends_on && edge_from_idx[e_idx] == cur {
                let next = edge_to_idx[e_idx] as usize;
                indegree[next] -= 1;
                if indegree[next] == 0 {
                    queue[tail] = u8::try_from(next).map_err(|_| CoreError::InvalidTopologyBank)?;
                    tail += 1;
                }
            }
        }
    }
    if visited != tables.node_count {
        let cyc_idx = indegree.iter().take(tables.node_count).position(|&d| d > 0).unwrap_or(0);
        let cyc_pid = ProcessId::new(tables.node_pids[cyc_idx]).ok_or(CoreError::InvalidTopologyBank)?;
        return Err(CoreError::TopologyInvariantViolation(
            InvariantViolation::DependencyCycleDetected(cyc_pid),
        ));
    }
    Ok(())
}

fn validate_edges_and_acyclicity(
    r: &mut BufReader<'_>,
    edge_count: usize,
    tables: &ValidatedTables,
) -> Result<(), CoreError> {
    let mut edge_from_idx = [0u8; MAX_EDGES];
    let mut edge_to_idx = [0u8; MAX_EDGES];
    let mut edge_kind_raw = [0u8; MAX_EDGES];
    for e_idx in 0..edge_count {
        let from = ProcessId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
        let to = ProcessId::new(r.get_u64()?).ok_or(CoreError::InvalidTopologyBank)?;
        let kind = EdgeKind::from_u32(r.get_u32()?).ok_or(CoreError::InvalidTopologyBank)?;
        if r.get_u32()? != 0 {
            return Err(CoreError::InvalidTopologyBank);
        }
        let edge = Edge { from, to, kind };
        if from == to {
            return Err(CoreError::TopologyInvariantViolation(InvariantViolation::SelfEdgePresent(edge)));
        }
        let Some(f_pos) = tables.node_pids[..tables.node_count].iter().position(|&p| p == from.get()) else {
            return Err(CoreError::TopologyInvariantViolation(InvariantViolation::DanglingEdgeEndpoint(edge)));
        };
        let Some(t_pos) = tables.node_pids[..tables.node_count].iter().position(|&p| p == to.get()) else {
            return Err(CoreError::TopologyInvariantViolation(InvariantViolation::DanglingEdgeEndpoint(edge)));
        };
        let f_u8 = u8::try_from(f_pos).map_err(|_| CoreError::InvalidTopologyBank)?;
        let t_u8 = u8::try_from(t_pos).map_err(|_| CoreError::InvalidTopologyBank)?;
        let k_u8 = kind as u8;
        for prev in 0..e_idx {
            if edge_from_idx[prev] == f_u8 && edge_to_idx[prev] == t_u8 && edge_kind_raw[prev] == k_u8 {
                return Err(CoreError::TopologyInvariantViolation(InvariantViolation::DuplicateEdge(edge)));
            }
        }
        let f_dom = tables.node_dom_idx[f_pos] as usize;
        let t_dom = tables.node_dom_idx[t_pos] as usize;
        if f_dom != t_dom && (!tables.dom_bridge[f_dom] || !tables.dom_bridge[t_dom]) {
            return Err(CoreError::TopologyInvariantViolation(InvariantViolation::CrossDomainIsolationBreach(edge)));
        }
        edge_from_idx[e_idx] = f_u8;
        edge_to_idx[e_idx] = t_u8;
        edge_kind_raw[e_idx] = k_u8;
    }

    if r.remaining() != 0 {
        return Err(CoreError::InvalidTopologyBank);
    }

    check_depends_on_acyclicity(edge_count, &edge_from_idx, &edge_to_idx, &edge_kind_raw, tables)
}

/// Full read-only structural, domain/group/node/edge invariant, priority,
/// `next_pid`, cross-domain isolation, and `DependsOn` acyclicity pre-pass.
fn validate_payload_pass(payload: &[u8]) -> Result<(), CoreError> {
    let mut r = BufReader::new(payload);
    let fmt_ver = r.get_u32()?;
    if fmt_ver != TOPOLOGY_SNAPSHOT_PAYLOAD_VERSION || r.get_u32()? != 0 {
        return Err(CoreError::InvalidTopologyBank);
    }
    let next_pid = r.get_u64()?;
    if next_pid == 0 {
        return Err(CoreError::InvalidTopologyBank);
    }
    let _max_arena = r.get_u64()?;
    let _max_stack = r.get_u64()?;
    let _allow_sysv = r.get_bool()?;
    r.expect_zeros(7)?;

    let domain_count = r.get_u32()? as usize;
    let group_count = r.get_u32()? as usize;
    let node_count = r.get_u32()? as usize;
    let edge_count = r.get_u32()? as usize;
    if domain_count > MAX_DOMAINS
        || group_count > MAX_GROUPS
        || node_count > MAX_NODES
        || edge_count > MAX_EDGES
    {
        return Err(CoreError::InvalidTopologyBank);
    }

    let mut tables = ValidatedTables {
        dom_ids: [0u64; MAX_DOMAINS],
        dom_bridge: [false; MAX_DOMAINS],
        domain_count,
        grp_ids: [0u64; MAX_GROUPS],
        grp_dom_idx: [0u8; MAX_GROUPS],
        group_count,
        groups_start_pos: 0,
        node_pids: [0u64; MAX_NODES],
        node_dom_idx: [0u8; MAX_NODES],
        node_grp_idx: [u8::MAX; MAX_NODES],
        node_count,
    };
    validate_domains_and_groups(&mut r, domain_count, group_count, &mut tables)?;
    validate_nodes_and_group_links(&mut r, payload, next_pid, &mut tables)?;
    validate_edges_and_acyclicity(&mut r, edge_count, &tables)
}

struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> BufWriter<'a> {
    #[inline]
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn written(&self) -> usize {
        self.pos
    }

    #[inline]
    fn put_bytes(&mut self, src: &[u8]) -> Result<(), CoreError> {
        let end = self
            .pos
            .checked_add(src.len())
            .ok_or(CoreError::InvalidTopologyBank)?;
        if end > self.buf.len() {
            return Err(CoreError::InvalidTopologyBank);
        }
        self.buf[self.pos..end].copy_from_slice(src);
        self.pos = end;
        Ok(())
    }

    #[inline]
    fn put_zeros(&mut self, n: usize) -> Result<(), CoreError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(CoreError::InvalidTopologyBank)?;
        if end > self.buf.len() {
            return Err(CoreError::InvalidTopologyBank);
        }
        self.buf[self.pos..end].fill(0);
        self.pos = end;
        Ok(())
    }

    #[inline]
    fn put_u8(&mut self, v: u8) -> Result<(), CoreError> {
        self.put_bytes(&[v])
    }

    #[inline]
    fn put_u32(&mut self, v: u32) -> Result<(), CoreError> {
        self.put_bytes(&v.to_le_bytes())
    }

    #[inline]
    fn put_u64(&mut self, v: u64) -> Result<(), CoreError> {
        self.put_bytes(&v.to_le_bytes())
    }
}

struct BufReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BufReader<'a> {
    #[inline]
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline]
    fn take(&mut self, n: usize) -> Result<&'a [u8], CoreError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(CoreError::InvalidTopologyBank)?;
        if end > self.buf.len() {
            return Err(CoreError::InvalidTopologyBank);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    #[inline]
    fn get_u8(&mut self) -> Result<u8, CoreError> {
        Ok(self.take(1)?[0])
    }

    #[inline]
    fn get_bool(&mut self) -> Result<bool, CoreError> {
        match self.get_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(CoreError::InvalidTopologyBank),
        }
    }

    #[inline]
    fn expect_zeros(&mut self, n: usize) -> Result<(), CoreError> {
        if self.take(n)?.iter().any(|&b| b != 0) {
            return Err(CoreError::InvalidTopologyBank);
        }
        Ok(())
    }

    #[inline]
    fn get_u32(&mut self) -> Result<u32, CoreError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    fn get_u64(&mut self) -> Result<u64, CoreError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}
