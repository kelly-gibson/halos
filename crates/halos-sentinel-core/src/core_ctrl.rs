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
};
use halos_abi::{
    CapSlot, DomainId, EdgeKind, EndpointId, Epoch, FaultKind, GroupId, KernelEvent,
    LifecycleState, LinkProcesses, MAX_SLOT_MUTATIONS, MonitorProcess, ProcessId, ProposeRestart,
    ProposeTeardown, ResourceBudget, SlotMutation, TopologyRequest,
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
#[allow(clippy::large_enum_variant)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CoreAction {
    /// Pure topology update committed; no kernel lifecycle command required.
    TopologyUpdated(CoreFactEvent),
    /// Approved restart: tear down the crashed generation and reserve the fresh-epoch shell.
    RestartProcess {
        pid: ProcessId,
        old_epoch: Epoch,
        new_epoch: Epoch,
        destroy_old: KernelCommand,
        create_new: KernelCommand,
    },
    /// Approved teardown: destroy the process and reclaim all regions in bulk.
    TeardownProcess {
        pid: ProcessId,
        epoch: Epoch,
        destroy: KernelCommand,
    },
}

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
        let budget = self.validate_construct_proposal(
            parsed.pid,
            parsed.epoch,
            &parsed.manifest,
            install_mutations,
            (LifecycleState::Parsing, LifecycleState::Validated),
        )?;
        self.topology
            .transition_state(parsed.pid, LifecycleState::Validated)?;
        populate_construct_cmd(
            &parsed.manifest,
            budget,
            source_image_slot,
            install_mutations,
            out,
        );
        Ok(())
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

    /// Validate and execute a Sentinel-Logic [`TopologyRequest`] proposal.
    ///
    /// On any invariant or lifecycle rejection, returns `Err(CoreError)` with zero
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
            TopologyRequest::ProposeRestart(ProposeRestart {
                target,
                reason_hint: _,
            }) => {
                let node = *self
                    .topology
                    .get_node(*target)
                    .ok_or(TopologyError::NodeNotFound(*target))?;
                let old_epoch = node.epoch;
                let new_epoch = self
                    .topology
                    .transition_state(*target, LifecycleState::Restarting)?;
                Ok(CoreAction::RestartProcess {
                    pid: *target,
                    old_epoch,
                    new_epoch,
                    destroy_old: KernelCommand::DestroyProcess(DestroyProcess {
                        pid: *target,
                        epoch: old_epoch,
                    }),
                    create_new: KernelCommand::CreateProcess(CreateProcessCmd::new(
                        *target,
                        new_epoch,
                        node.domain,
                        node.priority,
                    )),
                })
            }
            TopologyRequest::ProposeTeardown(ProposeTeardown {
                target,
                reason_hint: _,
            }) => {
                let node = *self
                    .topology
                    .get_node(*target)
                    .ok_or(TopologyError::NodeNotFound(*target))?;
                let epoch = node.epoch;
                self.topology
                    .transition_state(*target, LifecycleState::Dead)?;
                Ok(CoreAction::TeardownProcess {
                    pid: *target,
                    epoch,
                    destroy: KernelCommand::DestroyProcess(DestroyProcess {
                        pid: *target,
                        epoch,
                    }),
                })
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
