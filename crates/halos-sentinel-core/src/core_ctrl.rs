//! Sentinel-Core Chokepoint Controller (`SENTINEL-SPEC-v0_6_0.md §3, §5.4–§5.5`).
//!
//! Mediates every interaction between Sentinel-Logic, Berth, and the kernel
//! using pure slot-capability [`SlotMutation`] descriptors (zero `Capability(u128)`):
//! - Reserves `(pid, epoch)` process shells and tracks node lifecycles in [`Topology`].
//! - Validates Berth-produced [`ImageParsed`] manifests via [`validate_manifest`] before
//!   emitting [`KernelCommand::ConstructAddressSpace`].
//! - Enforces 64-bit `NonZero` epoch temporal integrity on all Berth and kernel events.
//! - Validates Logic [`TopologyRequest`] proposals without mutating topology on rejection.
//! - Emits **facts only** ([`CoreFactEvent`]) and concrete [`KernelCommand`]s — zero
//!   supervision policy lives here.

use halos_abi::privileged::{
    ActivateProcess, BerthCommand, ConstructAddressSpaceCmd, CreateProcessCmd, DestroyProcess,
    ImageParsed, KernelCommand, ManifestBuf, ParseError, ParseFailed, ParseImage,
    RebindCapabilitiesCmd,
};
use halos_abi::{
    CAP_SLOT_HEAP, CapSlot, DomainId, EdgeKind, EndpointId, Epoch, FaultKind, GroupId, KernelEvent,
    LifecycleState, LinkProcesses, LogicActionReply, LogicVmStatus, MAX_CSPACE_SLOTS,
    MAX_GROUP_MEMBERS, MAX_REBIND_MUTATIONS, MAX_SLOT_MUTATIONS, MAX_TOPOLOGY_ACTIONS, ModuleId,
    MonitorProcess, PlacementHint, PolicyEvent, PolicyEventKind, ProcessId, ResourceBudget,
    RestartMode, SlotMutation, SlotOp, TopologyAction, TopologyRequest,
};

use crate::topology::{InvariantViolation, Topology, TopologyError};
use crate::validator::{CorePolicyBounds, ValidationError, validate_manifest};

/// Structured error returned by [`CoreController`] without mutating topology state.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CoreError {
    Topology(TopologyError),
    Validation(ValidationError),
    /// Event or command carried an epoch that does not match the node's current generation.
    StaleEpoch {
        pid: ProcessId,
        expected: Epoch,
        got: Epoch,
    },
    /// `ImageParsed` envelope `(pid, epoch)` disagreed with inner `manifest.(pid, epoch)`.
    ManifestIdentityMismatch {
        expected_pid: ProcessId,
        expected_epoch: Epoch,
        got_pid: ProcessId,
        got_epoch: Epoch,
    },
    TooManyMutations {
        count: usize,
        max: usize,
    },
    PidSpaceExhausted,
    /// Sentinel-Logic reported non-`Ok` VM status; entire batch discarded (`SENTINEL-SPEC §4.2`).
    LogicVmFailed(LogicVmStatus),
    /// `TopologyAction::RebindSlots` attempted to mutate immutable `CapSlot(0)` (`HEAP`).
    ImmutableHeapSlot,
    /// Malformed [`halos_abi::TopologyActionBatch`] count or missing inline action entry.
    InvalidActionBatch,
    /// `TopologyStateRegion` bank header, format, or length failed validation.
    InvalidTopologyBank,
    /// `TopologyStateRegion` BLAKE3 integrity check failed (`SENTINEL-SPEC §4.3.2`).
    TopologyBankIntegrityMismatch,
    /// Hydrated topology failed bidirectional structural invariant auditing.
    TopologyInvariantViolation(InvariantViolation),
    /// Recovery header contained no committed active bank or corrupted metadata.
    InvalidRecoveryHeader,
}

impl From<TopologyError> for CoreError {
    #[inline]
    fn from(err: TopologyError) -> Self {
        Self::Topology(err)
    }
}

impl From<ValidationError> for CoreError {
    #[inline]
    fn from(err: ValidationError) -> Self {
        Self::Validation(err)
    }
}

/// Fact-only event emitted by Sentinel-Core to Sentinel-Logic (`SENTINEL-SPEC §4.1–§4.3`).
///
/// Core never interprets faults or assigns recovery policy; it reports immutable facts.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CoreFactEvent {
    ProcessRunning {
        pid: ProcessId,
        epoch: Epoch,
        domain: DomainId,
    },
    ProcessFaulted {
        pid: ProcessId,
        epoch: Epoch,
        domain: DomainId,
        group: Option<GroupId>,
        fault: FaultKind,
        instruction_pointer: u64,
        timestamp: u64,
    },
    ProcessExited {
        pid: ProcessId,
        epoch: Epoch,
        domain: DomainId,
        group: Option<GroupId>,
        exit_code: i32,
    },
    ParseFailed {
        pid: ProcessId,
        epoch: Epoch,
        domain: DomainId,
        reason: ParseError,
    },
    SentinelFaulted {
        fault: FaultKind,
        faulted_core_epoch: Epoch,
        new_core_epoch: Epoch,
        recovery_seq: u32,
    },
    ProcessesLinked {
        a: ProcessId,
        b: ProcessId,
    },
    MonitorEstablished {
        observer: ProcessId,
        target: ProcessId,
    },
    RestartScopeDefined {
        group: GroupId,
        domain: DomainId,
        member_count: u32,
    },
}

/// Concrete outcome produced by [`CoreController::handle_topology_request`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CoreAction {
    /// Pure topology update committed; no kernel lifecycle command required.
    TopologyUpdated(CoreFactEvent),
}

/// Stack-lean committed action produced by [`CoreController::validate_and_apply_action_batch`].
///
/// Carries only the exact fields needed to construct the Ring-0 syscall commands
/// (`DestroyProcess`, `CreateProcessCmd`, `RebindCapabilitiesCmd`) without
/// embedding `MAX_TOPOLOGY_ACTIONS` copies of 5 KiB `ConstructAddressSpaceCmd`
/// variants on the stack.
#[allow(clippy::large_enum_variant)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum AppliedAction {
    RestartProcess {
        pid: ProcessId,
        old_epoch: Epoch,
        new_epoch: Epoch,
        domain: DomainId,
        priority: u8,
        mode: RestartMode,
        reason_hint: u32,
    },
    TeardownProcess {
        pid: ProcessId,
        epoch: Epoch,
        reason_hint: u32,
    },
    StartProgram {
        pid: ProcessId,
        epoch: Epoch,
        module_id: ModuleId,
        domain_id: DomainId,
        group_id: Option<GroupId>,
        budget: ResourceBudget,
        placement: PlacementHint,
    },
    RebindSlots {
        pid: ProcessId,
        epoch: Epoch,
        mutation_count: u32,
        mutations: [SlotMutation; MAX_REBIND_MUTATIONS],
    },
}

impl AppliedAction {
    /// Build the [`DestroyProcess`] kernel command for `RestartProcess` or `TeardownProcess`.
    pub const fn destroy_cmd(&self) -> Option<DestroyProcess> {
        match *self {
            Self::RestartProcess { pid, old_epoch, .. } => Some(DestroyProcess {
                pid,
                epoch: old_epoch,
            }),
            Self::TeardownProcess { pid, epoch, .. } => Some(DestroyProcess { pid, epoch }),
            _ => None,
        }
    }

    /// Build the [`CreateProcessCmd`] kernel command for `RestartProcess` or `StartProgram`.
    pub const fn create_cmd(&self) -> Option<CreateProcessCmd> {
        match *self {
            Self::RestartProcess {
                pid,
                new_epoch,
                domain,
                priority,
                ..
            } => Some(CreateProcessCmd::new(pid, new_epoch, domain, priority)),
            Self::StartProgram {
                pid,
                epoch,
                domain_id,
                ..
            } => Some(CreateProcessCmd::new(pid, epoch, domain_id, 0)),
            _ => None,
        }
    }

    /// Build the [`RebindCapabilitiesCmd`] kernel command for `RebindSlots`.
    pub fn rebind_cmd(&self) -> Option<RebindCapabilitiesCmd> {
        match *self {
            Self::RebindSlots {
                pid,
                epoch,
                mutation_count,
                mutations,
            } => {
                let mut cmd = RebindCapabilitiesCmd::new(pid, epoch);
                let n = (mutation_count as usize).min(MAX_REBIND_MUTATIONS);
                for &m in &mutations[..n] {
                    let _ = cmd.push_mutation(m);
                }
                Some(cmd)
            }
            _ => None,
        }
    }
}

/// Atomic committed batch of [`AppliedAction`]s produced by
/// [`CoreController::validate_and_apply_action_batch`].
#[derive(Copy, Clone, Debug)]
pub struct AppliedActionBatch {
    pub count: usize,
    pub actions: [Option<AppliedAction>; MAX_TOPOLOGY_ACTIONS],
}

impl AppliedActionBatch {
    #[inline]
    pub const fn empty() -> Self {
        Self {
            count: 0,
            actions: [None; MAX_TOPOLOGY_ACTIONS],
        }
    }

    #[inline]
    pub fn actions(&self) -> &[Option<AppliedAction>] {
        let n = self.count.min(MAX_TOPOLOGY_ACTIONS);
        &self.actions[..n]
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    pub fn clear(&mut self) {
        self.actions.fill(None);
        self.count = 0;
    }
}

/// Bounded undo entry for stack-lean transactional rollback of
/// [`CoreController::validate_and_apply_action_batch`] (zero `Topology` clone;
/// `< 512 B` total undo log on Ring-3's 16 KiB stack).
#[derive(Copy, Clone, Debug)]
enum BatchUndoEntry {
    Noop,
    RestoreNode {
        pid: ProcessId,
        prev_state: LifecycleState,
        prev_epoch: Epoch,
    },
    RemoveCreatedNode {
        pid: ProcessId,
    },
}

const _: () = {
    assert!(
        core::mem::size_of::<[BatchUndoEntry; MAX_TOPOLOGY_ACTIONS]>() <= 512,
        "action-batch undo log must stay <= 512 B on Ring-3 stack"
    );
};

impl PartialEq for AppliedActionBatch {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.actions() == other.actions()
    }
}

impl Eq for AppliedActionBatch {}

/// Sentinel-Core privileged chokepoint controller.
#[derive(Clone, Debug)]
pub struct CoreController {
    topology: Topology,
    policy_bounds: CorePolicyBounds,
    next_pid: u64,
}

impl Default for CoreController {
    #[inline]
    fn default() -> Self {
        Self::with_default_policy()
    }
}

impl CoreController {
    /// Create a controller with explicit [`CorePolicyBounds`].
    #[inline]
    pub const fn new(policy_bounds: CorePolicyBounds) -> Self {
        Self {
            topology: Topology::new(),
            policy_bounds,
            next_pid: 1,
        }
    }

    /// Create a controller with the normative HALOS v0.6.0 [`CorePolicyBounds`].
    #[inline]
    pub const fn with_default_policy() -> Self {
        Self::new(CorePolicyBounds::v0_6_default())
    }

    /// Create a controller for live Ring-3 `SupervisorCore` (`ProcessId(1)` is
    /// reserved by Ring 0's `SupervisorSlot`, so worker PIDs begin at `2`).
    #[inline]
    pub const fn new_for_supervisor(policy_bounds: CorePolicyBounds) -> Self {
        Self {
            topology: Topology::new(),
            policy_bounds,
            next_pid: 2,
        }
    }

    /// Create a live `SupervisorCore` controller with normative v0.6.0 [`CorePolicyBounds`].
    #[inline]
    pub const fn with_default_supervisor_policy() -> Self {
        Self::new_for_supervisor(CorePolicyBounds::v0_6_default())
    }

    /// Immutable reference to the authoritative process topology graph.
    #[inline]
    pub const fn topology(&self) -> &Topology {
        &self.topology
    }

    /// Mutable reference to the authoritative process topology graph for pure
    /// domain/group/edge management.
    #[inline]
    pub fn topology_mut(&mut self) -> &mut Topology {
        &mut self.topology
    }

    /// Active [`CorePolicyBounds`] enforced during manifest validation.
    #[inline]
    pub const fn policy_bounds(&self) -> &CorePolicyBounds {
        &self.policy_bounds
    }

    /// Next monotonic `ProcessId` that will be allocated on the next `begin_start_program`.
    #[inline]
    pub const fn next_pid(&self) -> u64 {
        self.next_pid
    }

    #[inline]
    pub(crate) fn set_policy_bounds(&mut self, bounds: CorePolicyBounds) {
        self.policy_bounds = bounds;
    }

    #[inline]
    pub(crate) fn set_next_pid(&mut self, next_pid: u64) {
        self.next_pid = next_pid;
    }

    /// Run the bidirectional structural & isolation invariant auditor on the topology.
    #[inline]
    pub fn verify_invariants(&self) -> Result<(), InvariantViolation> {
        self.topology.verify_invariants()
    }

    /// Step 1 of program start: reserve a fresh `(ProcessId, Epoch)` shell,
    /// insert the node into `domain` in [`LifecycleState::Loading`], and emit
    /// [`KernelCommand::CreateProcess`] carrying atomic [`SlotMutation`]s.
    pub fn begin_start_program(
        &mut self,
        domain: DomainId,
        budget: ResourceBudget,
        entry_endpoint: Option<EndpointId>,
        priority: u8,
        initial_mutations: &[SlotMutation],
    ) -> Result<(ProcessId, Epoch, KernelCommand), CoreError> {
        if initial_mutations.len() > MAX_SLOT_MUTATIONS {
            return Err(CoreError::TooManyMutations {
                count: initial_mutations.len(),
                max: MAX_SLOT_MUTATIONS,
            });
        }
        let next_after = self
            .next_pid
            .checked_add(1)
            .ok_or(CoreError::PidSpaceExhausted)?;
        let pid = ProcessId::new(self.next_pid).ok_or(CoreError::PidSpaceExhausted)?;
        let epoch = Epoch::INITIAL;

        // Validate and insert node first; fails cleanly if domain missing or table full.
        self.topology.create_node_with_priority(
            pid,
            epoch,
            domain,
            budget,
            entry_endpoint,
            priority,
        )?;
        self.next_pid = next_after;

        let mut cmd = CreateProcessCmd::new(pid, epoch, domain, priority);
        for &m in initial_mutations {
            cmd.push_mutation(m).map_err(|_| CoreError::TooManyMutations {
                count: initial_mutations.len(),
                max: MAX_SLOT_MUTATIONS,
            })?;
        }

        Ok((pid, epoch, KernelCommand::CreateProcess(cmd)))
    }

    /// Step 2 of program start: advance `Loading -> Parsing` and emit
    /// [`BerthCommand::ParseImage`] referencing Berth's leased [`CapSlot`].
    pub fn dispatch_parse_image(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        img_cap_slot: CapSlot,
    ) -> Result<BerthCommand, CoreError> {
        let node = self
            .topology
            .get_node(pid)
            .ok_or(TopologyError::NodeNotFound(pid))?;
        if node.epoch != epoch {
            return Err(CoreError::StaleEpoch {
                pid,
                expected: node.epoch,
                got: epoch,
            });
        }
        self.topology
            .transition_state(pid, LifecycleState::Parsing)?;
        Ok(BerthCommand::ParseImage(ParseImage {
            pid,
            epoch,
            img_cap_slot,
        }))
    }

    /// Shared pre-validation for `on_berth_image_parsed*` and `begin_reconstruct*`.
    fn validate_construct_proposal(
        &self,
        pid: ProcessId,
        epoch: Epoch,
        manifest: &ManifestBuf,
        install_mutations: &[SlotMutation],
        states: (LifecycleState, LifecycleState),
    ) -> Result<ResourceBudget, CoreError> {
        if install_mutations.len() > MAX_SLOT_MUTATIONS {
            return Err(CoreError::TooManyMutations {
                count: install_mutations.len(),
                max: MAX_SLOT_MUTATIONS,
            });
        }
        if manifest.pid != pid || manifest.epoch != epoch {
            return Err(CoreError::ManifestIdentityMismatch {
                expected_pid: pid,
                expected_epoch: epoch,
                got_pid: manifest.pid,
                got_epoch: manifest.epoch,
            });
        }

        let node = *self
            .topology
            .get_node(pid)
            .ok_or(TopologyError::NodeNotFound(pid))?;
        if node.epoch != epoch {
            return Err(CoreError::StaleEpoch {
                pid,
                expected: node.epoch,
                got: epoch,
            });
        }
        if node.state != states.0 {
            return Err(CoreError::Topology(TopologyError::InvalidTransition {
                from: node.state,
                to: states.1,
            }));
        }

        validate_manifest(manifest, &node.budget, &self.policy_bounds)?;
        Ok(node.budget)
    }

    /// Step 3 of program start (zero-copy, stack-lean in-place variant): verify
    /// `(pid, epoch)` matches the live node in `Parsing`, independently run
    /// [`validate_manifest`] directly on `manifest: &ManifestBuf` (avoiding a
    /// 7.4 KiB `ImageParsed` stack clone), populate `out` in place, and
    /// transition `Parsing -> Validated`.
    ///
    /// On error, neither `self.topology` nor `out` is mutated.
    pub fn on_berth_manifest_parsed_into(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        manifest: &ManifestBuf,
        source_image_slot: CapSlot,
        install_mutations: &[SlotMutation],
        out: &mut ConstructAddressSpaceCmd,
    ) -> Result<(), CoreError> {
        let budget = self.validate_construct_proposal(
            pid,
            epoch,
            manifest,
            install_mutations,
            (LifecycleState::Parsing, LifecycleState::Validated),
        )?;
        self.topology
            .transition_state(pid, LifecycleState::Validated)?;
        populate_construct_cmd(manifest, budget, source_image_slot, install_mutations, out);
        Ok(())
    }

    /// Step 3 of program start (stack-lean in-place variant): verify `(pid, epoch)`
    /// matches the live node in `Parsing`, independently run [`validate_manifest`],
    /// populate `out` in place, and transition `Parsing -> Validated`.
    ///
    /// On error, neither `self.topology` nor `out` is mutated.
    pub fn on_berth_image_parsed_into(
        &mut self,
        parsed: &ImageParsed,
        source_image_slot: CapSlot,
        install_mutations: &[SlotMutation],
        out: &mut ConstructAddressSpaceCmd,
    ) -> Result<(), CoreError> {
        self.on_berth_manifest_parsed_into(
            parsed.pid,
            parsed.epoch,
            &parsed.manifest,
            source_image_slot,
            install_mutations,
            out,
        )
    }

    /// Step 3 of program start: verify `(pid, epoch)` matches the live node in
    /// `Parsing`, independently run [`validate_manifest`], transition
    /// `Parsing -> Validated`, and emit [`KernelCommand::ConstructAddressSpace`].
    pub fn on_berth_image_parsed(
        &mut self,
        parsed: &ImageParsed,
        source_image_slot: CapSlot,
        install_mutations: &[SlotMutation],
    ) -> Result<KernelCommand, CoreError> {
        let budget = self.validate_construct_proposal(
            parsed.pid,
            parsed.epoch,
            &parsed.manifest,
            install_mutations,
            (LifecycleState::Parsing, LifecycleState::Validated),
        )?;
        self.topology
            .transition_state(parsed.pid, LifecycleState::Validated)?;
        Ok(KernelCommand::ConstructAddressSpace(build_construct_cmd(
            &parsed.manifest,
            budget,
            source_image_slot,
            install_mutations,
        )))
    }

    /// Handle a Berth [`ParseFailed`] event for a node in `Parsing`: validate epoch,
    /// mark the node `Dead`, and emit `DestroyProcess` to reclaim the reserved shell
    /// alongside a fact-only [`CoreFactEvent::ParseFailed`].
    pub fn on_berth_parse_failed(
        &mut self,
        failed: &ParseFailed,
    ) -> Result<(KernelCommand, CoreFactEvent), CoreError> {
        let node = *self
            .topology
            .get_node(failed.pid)
            .ok_or(TopologyError::NodeNotFound(failed.pid))?;
        if node.epoch != failed.epoch {
            return Err(CoreError::StaleEpoch {
                pid: failed.pid,
                expected: node.epoch,
                got: failed.epoch,
            });
        }
        if node.state != LifecycleState::Parsing {
            return Err(CoreError::Topology(TopologyError::InvalidTransition {
                from: node.state,
                to: LifecycleState::Dead,
            }));
        }

        self.topology
            .transition_state(failed.pid, LifecycleState::Dead)?;

        let destroy = KernelCommand::DestroyProcess(DestroyProcess {
            pid: failed.pid,
            epoch: failed.epoch,
        });
        let fact = CoreFactEvent::ParseFailed {
            pid: failed.pid,
            epoch: failed.epoch,
            domain: node.domain,
            reason: failed.reason,
        };
        Ok((destroy, fact))
    }

    /// Validate a manifest for a node currently in [`LifecycleState::Restarting`] under
    /// its fresh epoch and populate `out` in place without mutating `out` on error.
    pub fn begin_reconstruct_into(
        &self,
        pid: ProcessId,
        epoch: Epoch,
        manifest: &ManifestBuf,
        source_image_slot: CapSlot,
        install_mutations: &[SlotMutation],
        out: &mut ConstructAddressSpaceCmd,
    ) -> Result<(), CoreError> {
        let budget = self.validate_construct_proposal(
            pid,
            epoch,
            manifest,
            install_mutations,
            (LifecycleState::Restarting, LifecycleState::Constructed),
        )?;
        populate_construct_cmd(manifest, budget, source_image_slot, install_mutations, out);
        Ok(())
    }

    /// Validate a manifest for a node currently in [`LifecycleState::Restarting`] under
    /// its fresh epoch and emit [`KernelCommand::ConstructAddressSpace`].
    pub fn begin_reconstruct(
        &self,
        pid: ProcessId,
        epoch: Epoch,
        manifest: &ManifestBuf,
        source_image_slot: CapSlot,
        install_mutations: &[SlotMutation],
    ) -> Result<KernelCommand, CoreError> {
        let budget = self.validate_construct_proposal(
            pid,
            epoch,
            manifest,
            install_mutations,
            (LifecycleState::Restarting, LifecycleState::Constructed),
        )?;
        Ok(KernelCommand::ConstructAddressSpace(build_construct_cmd(
            manifest,
            budget,
            source_image_slot,
            install_mutations,
        )))
    }

    /// Step 4 of program start / restart: record kernel commit of
    /// `ConstructAddressSpace`, transition `Validated | Restarting -> Constructed -> Active`,
    /// and emit [`KernelCommand::ActivateProcess`].
    pub fn on_construct_committed(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<KernelCommand, CoreError> {
        let node = *self
            .topology
            .get_node(pid)
            .ok_or(TopologyError::NodeNotFound(pid))?;
        if node.epoch != epoch {
            return Err(CoreError::StaleEpoch {
                pid,
                expected: node.epoch,
                got: epoch,
            });
        }
        if !matches!(
            node.state,
            LifecycleState::Validated | LifecycleState::Restarting
        ) {
            return Err(CoreError::Topology(TopologyError::InvalidTransition {
                from: node.state,
                to: LifecycleState::Constructed,
            }));
        }

        self.topology
            .transition_state(pid, LifecycleState::Constructed)?;
        self.topology
            .transition_state(pid, LifecycleState::Active)?;

        Ok(KernelCommand::ActivateProcess(ActivateProcess {
            pid,
            epoch,
            entry_endpoint: node.entry_endpoint,
        }))
    }

    /// Record scheduler admission of an `Active` process (`Active -> Running`) and emit
    /// [`CoreFactEvent::ProcessRunning`].
    pub fn on_process_running(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<CoreFactEvent, CoreError> {
        let node = *self
            .topology
            .get_node(pid)
            .ok_or(TopologyError::NodeNotFound(pid))?;
        if node.epoch != epoch {
            return Err(CoreError::StaleEpoch {
                pid,
                expected: node.epoch,
                got: epoch,
            });
        }
        self.topology
            .transition_state(pid, LifecycleState::Running)?;
        Ok(CoreFactEvent::ProcessRunning {
            pid,
            epoch,
            domain: node.domain,
        })
    }

    /// Handle an asynchronous [`KernelEvent`].
    ///
    /// Enforces epoch-based temporal integrity: stale-epoch `Fault` or `ProcessExited`
    /// notifications are rejected without mutating topology state.
    pub fn on_kernel_event(&mut self, event: &KernelEvent) -> Result<CoreFactEvent, CoreError> {
        match *event {
            KernelEvent::Fault(fault) => {
                let node = *self
                    .topology
                    .get_node(fault.pid)
                    .ok_or(TopologyError::NodeNotFound(fault.pid))?;
                if node.epoch != fault.epoch {
                    return Err(CoreError::StaleEpoch {
                        pid: fault.pid,
                        expected: node.epoch,
                        got: fault.epoch,
                    });
                }
                self.topology
                    .transition_state(fault.pid, LifecycleState::Crashed)?;
                Ok(CoreFactEvent::ProcessFaulted {
                    pid: fault.pid,
                    epoch: fault.epoch,
                    domain: node.domain,
                    group: node.group,
                    fault: fault.fault,
                    instruction_pointer: fault.instruction_pointer,
                    timestamp: fault.timestamp,
                })
            }
            KernelEvent::ProcessExited(exit) => {
                let node = *self
                    .topology
                    .get_node(exit.pid)
                    .ok_or(TopologyError::NodeNotFound(exit.pid))?;
                if node.epoch != exit.epoch {
                    return Err(CoreError::StaleEpoch {
                        pid: exit.pid,
                        expected: node.epoch,
                        got: exit.epoch,
                    });
                }
                self.topology
                    .transition_state(exit.pid, LifecycleState::Dead)?;
                Ok(CoreFactEvent::ProcessExited {
                    pid: exit.pid,
                    epoch: exit.epoch,
                    domain: node.domain,
                    group: node.group,
                    exit_code: exit.exit_code,
                })
            }
            KernelEvent::SentinelFault(sf) => Ok(CoreFactEvent::SentinelFaulted {
                fault: sf.fault,
                faulted_core_epoch: sf.faulted_core_epoch,
                new_core_epoch: sf.new_core_epoch,
                recovery_seq: sf.recovery_seq,
            }),
        }
    }

    /// Build a fact-only v0.6.0 [`PolicyEvent`] for `pid`, populating ordered
    /// `group_members` directly from [`Topology`] so `sentinel-logic` can
    /// implement `one_for_all` / `rest_for_one` with zero `pid + 1` arithmetic
    /// (`SENTINEL-SPEC §4.2`, `ARCH-QA-LOG QA-019 §3`).
    pub fn build_policy_event(
        &self,
        kind: PolicyEventKind,
        pid: ProcessId,
        reason_code: u32,
        timestamp_tsc: u64,
    ) -> Result<PolicyEvent, CoreError> {
        let node = *self
            .topology
            .get_node(pid)
            .ok_or(TopologyError::NodeNotFound(pid))?;
        let mut ev = PolicyEvent::new(
            kind,
            node.pid,
            node.epoch,
            node.domain,
            node.group,
            reason_code,
            timestamp_tsc,
        );
        if let Some(gid) = node.group
            && let Some(group) = self.topology.get_group(gid)
        {
            let mut members = [node.pid; MAX_GROUP_MEMBERS];
            let mut count = 0usize;
            for maybe_pid in group.members() {
                if let Some(member_pid) = *maybe_pid
                    && count < MAX_GROUP_MEMBERS
                {
                    members[count] = member_pid;
                    count += 1;
                }
            }
            ev = ev
                .with_group_members(&members[..count])
                .map_err(|_| CoreError::InvalidActionBatch)?;
        }
        Ok(ev)
    }

    /// Atomically validate and apply a Sentinel-Logic [`LogicActionReply`] in place
    /// using a bounded `<= 512 B` undo log and writing committed actions directly
    /// into `out` (`SENTINEL-SPEC §4.2`, `QA-019 §3`).
    ///
    /// - Keeps stack usage `< 2 KiB` total (eliminating the `~16.9 KiB` `Topology`
    ///   clone and `~5 KiB` by-value `AppliedActionBatch` return for Ring-3's
    ///   16 KiB stack).
    /// - If `reply.vm_status != LogicVmStatus::Ok`, discards `reply.batch` in full,
    ///   clears `out`, and returns `Err(CoreError::LogicVmFailed(reply.vm_status))`.
    /// - If ANY action in `reply.batch` violates topology, lifecycle, or
    ///   `RebindSlots` invariants, rolls back all prior actions in reverse order
    ///   with zero net mutation to `self.topology` or `self.next_pid`, and clears `out`.
    #[inline(never)]
    pub fn validate_and_apply_action_batch(
        &mut self,
        reply: &LogicActionReply,
        out: &mut AppliedActionBatch,
    ) -> Result<(), CoreError> {
        out.clear();
        if reply.vm_status != LogicVmStatus::Ok {
            return Err(CoreError::LogicVmFailed(reply.vm_status));
        }
        let action_count = reply.batch.action_count as usize;
        if action_count > MAX_TOPOLOGY_ACTIONS {
            return Err(CoreError::InvalidActionBatch);
        }

        let saved_next_pid = self.next_pid;
        let mut undo = [BatchUndoEntry::Noop; MAX_TOPOLOGY_ACTIONS];
        let mut undo_len = 0usize;
        let mut lifecycle_targets = [None::<ProcessId>; MAX_TOPOLOGY_ACTIONS];
        let mut lifecycle_target_count = 0usize;

        let apply_res: Result<(), CoreError> = (|| {
            for idx in 0..action_count {
                let action = reply.batch.actions[idx].ok_or(CoreError::InvalidActionBatch)?;
                let applied_action = match action {
                    TopologyAction::RestartProcess {
                        target,
                        mode,
                        reason_hint,
                    } => {
                        if lifecycle_targets[..lifecycle_target_count].contains(&Some(target)) {
                            return Err(CoreError::InvalidActionBatch);
                        }
                        lifecycle_targets[lifecycle_target_count] = Some(target);
                        lifecycle_target_count += 1;
                        let node = *self
                            .topology
                            .get_node(target)
                            .ok_or(TopologyError::NodeNotFound(target))?;
                        let old_epoch = node.epoch;
                        let prev_state = node.state;
                        // Record undo BEFORE mutating so even a failure on the
                        // second transition (`Crashed -> Restarting`) restores
                        // the exact prior `(state, epoch)`.
                        undo[undo_len] = BatchUndoEntry::RestoreNode {
                            pid: target,
                            prev_state,
                            prev_epoch: old_epoch,
                        };
                        undo_len += 1;
                        // For `one_for_all` / `rest_for_one` sibling restarts, a live `Running` or
                        // `Active` peer transitions cleanly `Running|Active -> Crashed -> Restarting`
                        // before its `DestroyProcess(old_epoch)` + `CreateProcess(new_epoch)` commands.
                        if matches!(prev_state, LifecycleState::Running | LifecycleState::Active) {
                            self.topology
                                .transition_state(target, LifecycleState::Crashed)?;
                        }
                        let new_epoch = self
                            .topology
                            .transition_state(target, LifecycleState::Restarting)?;
                        AppliedAction::RestartProcess {
                            pid: target,
                            old_epoch,
                            new_epoch,
                            domain: node.domain,
                            priority: node.priority,
                            mode,
                            reason_hint,
                        }
                    }
                    TopologyAction::TeardownProcess {
                        target,
                        reason_hint,
                    } => {
                        if lifecycle_targets[..lifecycle_target_count].contains(&Some(target)) {
                            return Err(CoreError::InvalidActionBatch);
                        }
                        lifecycle_targets[lifecycle_target_count] = Some(target);
                        lifecycle_target_count += 1;
                        let node = *self
                            .topology
                            .get_node(target)
                            .ok_or(TopologyError::NodeNotFound(target))?;
                        let epoch = node.epoch;
                        let prev_state = node.state;
                        self.topology
                            .transition_state(target, LifecycleState::Dead)?;
                        undo[undo_len] = BatchUndoEntry::RestoreNode {
                            pid: target,
                            prev_state,
                            prev_epoch: epoch,
                        };
                        undo_len += 1;
                        AppliedAction::TeardownProcess {
                            pid: target,
                            epoch,
                            reason_hint,
                        }
                    }
                    TopologyAction::StartProgram {
                        module_id,
                        domain_id,
                        group_id,
                        budget,
                        placement,
                    } => {
                        let next_after = self
                            .next_pid
                            .checked_add(1)
                            .ok_or(CoreError::PidSpaceExhausted)?;
                        let pid =
                            ProcessId::new(self.next_pid).ok_or(CoreError::PidSpaceExhausted)?;
                        let epoch = Epoch::INITIAL;
                        self.topology
                            .create_node_with_priority(pid, epoch, domain_id, budget, None, 0)?;
                        // Record undo immediately after node creation so a
                        // failing `add_to_group` removes the created node cleanly.
                        undo[undo_len] = BatchUndoEntry::RemoveCreatedNode { pid };
                        undo_len += 1;
                        if let Some(gid) = group_id {
                            self.topology.add_to_group(pid, gid)?;
                        }
                        self.next_pid = next_after;
                        AppliedAction::StartProgram {
                            pid,
                            epoch,
                            module_id,
                            domain_id,
                            group_id,
                            budget,
                            placement,
                        }
                    }
                    TopologyAction::RebindSlots {
                        target,
                        mutation_count,
                        mutations,
                    } => {
                        let node = *self
                            .topology
                            .get_node(target)
                            .ok_or(TopologyError::NodeNotFound(target))?;
                        if !matches!(
                            node.state,
                            LifecycleState::Constructed
                                | LifecycleState::Active
                                | LifecycleState::Running
                        ) {
                            return Err(CoreError::Topology(TopologyError::InvalidTransition {
                                from: node.state,
                                to: node.state,
                            }));
                        }
                        let mcount = mutation_count as usize;
                        if mcount == 0 {
                            return Err(CoreError::InvalidActionBatch);
                        }
                        if mcount > MAX_REBIND_MUTATIONS {
                            return Err(CoreError::TooManyMutations {
                                count: mcount,
                                max: MAX_REBIND_MUTATIONS,
                            });
                        }
                        let mut seen_slots = 0u64;
                        for &m in &mutations[..mcount] {
                            if m.target_slot == CAP_SLOT_HEAP {
                                return Err(CoreError::ImmutableHeapSlot);
                            }
                            if m.target_slot.0 >= MAX_CSPACE_SLOTS as u32 {
                                return Err(CoreError::InvalidActionBatch);
                            }
                            if matches!(m.op, SlotOp::Keep) {
                                return Err(CoreError::InvalidActionBatch);
                            }
                            let bit = 1u64 << m.target_slot.0;
                            if (seen_slots & bit) != 0 {
                                return Err(CoreError::InvalidActionBatch);
                            }
                            seen_slots |= bit;
                        }
                        AppliedAction::RebindSlots {
                            pid: target,
                            epoch: node.epoch,
                            mutation_count,
                            mutations,
                        }
                    }
                };
                out.actions[idx] = Some(applied_action);
                out.count += 1;
            }
            Ok(())
        })();

        if let Err(err) = apply_res {
            for entry in undo[..undo_len].iter().rev() {
                match *entry {
                    BatchUndoEntry::Noop => {}
                    BatchUndoEntry::RestoreNode {
                        pid,
                        prev_state,
                        prev_epoch,
                    } => {
                        self.topology
                            .restore_node_state_and_epoch(pid, prev_state, prev_epoch);
                    }
                    BatchUndoEntry::RemoveCreatedNode { pid } => {
                        let _ = self.topology.destroy_node(pid);
                    }
                }
            }
            self.next_pid = saved_next_pid;
            out.clear();
            return Err(err);
        }

        Ok(())
    }

    /// Validate and execute a structural [`TopologyRequest`] (`LinkProcesses`,
    /// `MonitorProcess`, `DefineRestartScope`).
    ///
    /// On any invariant rejection, returns `Err(CoreError)` with zero
    /// topology mutation.
    pub fn handle_topology_request(
        &mut self,
        req: &TopologyRequest,
    ) -> Result<CoreAction, CoreError> {
        match req {
            TopologyRequest::LinkProcesses(LinkProcesses { a, b }) => {
                self.topology.link_processes(*a, *b)?;
                Ok(CoreAction::TopologyUpdated(CoreFactEvent::ProcessesLinked {
                    a: *a,
                    b: *b,
                }))
            }
            TopologyRequest::MonitorProcess(MonitorProcess { observer, target }) => {
                self.topology
                    .create_edge(*observer, *target, EdgeKind::Monitor)?;
                Ok(CoreAction::TopologyUpdated(
                    CoreFactEvent::MonitorEstablished {
                        observer: *observer,
                        target: *target,
                    },
                ))
            }
            TopologyRequest::DefineRestartScope(scope) => {
                let gid = self.topology.define_restart_scope(scope)?;
                let group = *self
                    .topology
                    .get_group(gid)
                    .ok_or(TopologyError::GroupNotFound(gid))?;
                Ok(CoreAction::TopologyUpdated(
                    CoreFactEvent::RestartScopeDefined {
                        group: gid,
                        domain: group.domain,
                        member_count: group.member_count,
                    },
                ))
            }
        }
    }
}

fn populate_construct_cmd(
    manifest: &ManifestBuf,
    budget: ResourceBudget,
    source_image_slot: CapSlot,
    install_mutations: &[SlotMutation],
    out: &mut ConstructAddressSpaceCmd,
) {
    out.pid = manifest.pid;
    out.epoch = manifest.epoch;
    out.source_image_slot = source_image_slot;
    out.synth_va_base = 0;
    out.manifest = *manifest;
    out.budget = budget;
    out.install_mutations[..install_mutations.len()].copy_from_slice(install_mutations);
    out.install_mutations[install_mutations.len()..].fill(SlotMutation::EMPTY);
    out.mutation_count = install_mutations.len() as u32;
    out.rehydrate_frame = None;
}

fn build_construct_cmd(
    manifest: &ManifestBuf,
    budget: ResourceBudget,
    source_image_slot: CapSlot,
    install_mutations: &[SlotMutation],
) -> ConstructAddressSpaceCmd {
    let mut cmd = ConstructAddressSpaceCmd::new(
        manifest.pid,
        manifest.epoch,
        source_image_slot,
        *manifest,
        budget,
    );
    cmd.install_mutations[..install_mutations.len()].copy_from_slice(install_mutations);
    cmd.mutation_count = install_mutations.len() as u32;
    cmd
}
