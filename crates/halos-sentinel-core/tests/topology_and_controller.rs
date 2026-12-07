//! `#![no_std]` + `#![forbid(unsafe_code)]` tests for stale-epoch temporal
//! rejection, transactional rollback, `DependsOn` cycle detection, cross-domain
//! isolation, strict lifecycle transitions, and pure slot-cap controller edge cases.

#![no_std]
#![forbid(unsafe_code)]

use halos_abi::privileged::{
    ConstructAddressSpaceCmd, DestroyProcess, ImageParsed, KernelCommand, ManifestBuf, ParseError,
    ParseFailed, ProgramAbi, Segment, SegmentPerms,
};
use halos_abi::{
    CapGrantSpec, CapSlot, DefineRestartScopeBuf, DomainId, EdgeKind, EndpointId, EpRights, Epoch,
    FaultKind, FaultNotification, GroupId, KernelEvent, LifecycleState, LinkProcesses,
    LogicActionReply, LogicVmStatus, MAX_CSPACE_SLOTS, MAX_REBIND_MUTATIONS, MAX_REGIONS,
    ModuleId, MonitorProcess, PlacementHint, PolicyEventKind, ProcessExit, ProcessId,
    ResourceBudget, RestartMode, SentinelFaultEvent, SlotMutation, SlotOp, TopologyAction,
    TopologyActionBatch, TopologyRequest,
};
use halos_sentinel_core::{
    AppliedActionBatch, CoreAction, CoreController, CoreError, CoreFactEvent, Edge, MAX_EDGES,
    MAX_GROUP_MEMBERS, MAX_NODES, Topology, TopologyError, is_valid_transition,
};

fn pid(v: u64) -> ProcessId {
    ProcessId::new(v).unwrap()
}

fn dom(v: u64) -> DomainId {
    DomainId::new(v).unwrap()
}

fn grp(v: u64) -> GroupId {
    GroupId::new(v).unwrap()
}

fn ep(v: u64) -> EndpointId {
    EndpointId::new(v).unwrap()
}

fn epoch(v: u64) -> Epoch {
    Epoch::new(v).unwrap()
}

fn default_budget() -> ResourceBudget {
    ResourceBudget {
        arena_bytes: 64 * 1024,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
        poll_quota_tsc: 0,
    }
}

fn minimal_manifest(p: ProcessId, e: Epoch) -> ManifestBuf {
    let mut m = ManifestBuf::new(
        p,
        e,
        ProgramAbi::halos_native_stackless(128, 0, [0x5A; 32]),
        0x0040_1000,
    );
    m.set_cspace_layout(&halos_abi::CSpaceLayout::heap_only());
    m.push_segment(Segment {
        virt_addr: 0x0040_1000,
        file_size: 0x1000,
        mem_size: 0x1000,
        source_offset: 0,
        perms: SegmentPerms::ReadExecute,
    })
    .unwrap();
    m
}

fn spawn_running_process(ctrl: &mut CoreController, domain: DomainId) -> (ProcessId, Epoch) {
    let (p, e, _) = ctrl
        .begin_start_program(domain, default_budget(), Some(ep(1)), 0, &[])
        .unwrap();
    ctrl.dispatch_parse_image(p, e, CapSlot(1)).unwrap();
    let parsed = ImageParsed {
        pid: p,
        epoch: e,
        manifest: minimal_manifest(p, e),
    };
    ctrl.on_berth_image_parsed(&parsed, CapSlot(1), &[])
        .unwrap();
    ctrl.on_construct_committed(p, e).unwrap();
    ctrl.on_process_running(p, e).unwrap();
    (p, e)
}

#[test]
fn stale_epoch_fault_and_image_parsed_are_rejected_without_mutation() {
    let mut ctrl = CoreController::with_default_policy();
    let d = dom(1);
    ctrl.topology_mut().create_domain(d, false).unwrap();

    let (pid_a, epoch_a, _) = ctrl
        .begin_start_program(d, default_budget(), Some(ep(1)), 0, &[])
        .unwrap();
    ctrl.dispatch_parse_image(pid_a, epoch_a, CapSlot(7))
        .unwrap();

    let stale_epoch = epoch(99);
    let stale_parsed = ImageParsed {
        pid: pid_a,
        epoch: stale_epoch,
        manifest: minimal_manifest(pid_a, stale_epoch),
    };
    assert_eq!(
        ctrl.on_berth_image_parsed(&stale_parsed, CapSlot(7), &[]),
        Err(CoreError::StaleEpoch {
            pid: pid_a,
            expected: epoch_a,
            got: stale_epoch,
        })
    );
    assert_eq!(
        ctrl.topology().get_node(pid_a).unwrap().state,
        LifecycleState::Parsing
    );

    let mismatched = ImageParsed {
        pid: pid_a,
        epoch: epoch_a,
        manifest: minimal_manifest(pid_a, epoch(5)),
    };
    assert_eq!(
        ctrl.on_berth_image_parsed(&mismatched, CapSlot(7), &[]),
        Err(CoreError::ManifestIdentityMismatch {
            expected_pid: pid_a,
            expected_epoch: epoch_a,
            got_pid: pid_a,
            got_epoch: epoch(5),
        })
    );
    assert_eq!(
        ctrl.topology().get_node(pid_a).unwrap().state,
        LifecycleState::Parsing
    );

    // Test stale FaultNotification after restart bumps epoch 1 -> 2
    let (pid_b, epoch0) = spawn_running_process(&mut ctrl, d);
    ctrl.on_kernel_event(&KernelEvent::Fault(FaultNotification {
        pid: pid_b,
        epoch: epoch0,
        fault: FaultKind::IllegalInstruction,
        instruction_pointer: 0x0040_1004,
        timestamp: 100,
    }))
    .unwrap();
    let mut rbatch = TopologyActionBatch::empty();
    rbatch
        .push(TopologyAction::RestartProcess {
            target: pid_b,
            mode: RestartMode::Cold,
            reason_hint: 1,
        })
        .unwrap();
    let mut applied = AppliedActionBatch::empty();
    ctrl.validate_and_apply_action_batch(
        &LogicActionReply {
            vm_status: LogicVmStatus::Ok,
            fuel_remaining: 1000,
            batch: rbatch,
        },
        &mut applied,
    )
    .unwrap();
    let epoch1 = epoch0.checked_next().unwrap();
    ctrl.on_construct_committed(pid_b, epoch1).unwrap();
    ctrl.on_process_running(pid_b, epoch1).unwrap();

    assert_eq!(
        ctrl.on_kernel_event(&KernelEvent::Fault(FaultNotification {
            pid: pid_b,
            epoch: epoch0,
            fault: FaultKind::CapabilityViolation,
            instruction_pointer: 0x0040_1008,
            timestamp: 200,
        })),
        Err(CoreError::StaleEpoch {
            pid: pid_b,
            expected: epoch1,
            got: epoch0,
        })
    );
    assert_eq!(
        ctrl.on_kernel_event(&KernelEvent::ProcessExited(ProcessExit {
            pid: pid_b,
            epoch: epoch0,
            exit_code: 0,
        })),
        Err(CoreError::StaleEpoch {
            pid: pid_b,
            expected: epoch1,
            got: epoch0,
        })
    );
    assert_eq!(
        ctrl.topology().get_node(pid_b).unwrap().state,
        LifecycleState::Running
    );
    assert_eq!(ctrl.verify_invariants(), Ok(()));
}

#[test]
fn transactional_define_restart_scope_rolls_back_on_any_bad_member() {
    let mut ctrl = CoreController::with_default_policy();
    let dom1 = dom(1);
    let dom2 = dom(2);
    ctrl.topology_mut().create_domain(dom1, false).unwrap();
    ctrl.topology_mut().create_domain(dom2, false).unwrap();

    let (p1, _) = spawn_running_process(&mut ctrl, dom1);
    let (p2, _) = spawn_running_process(&mut ctrl, dom1);
    let (p_other_dom, _) = spawn_running_process(&mut ctrl, dom2);

    // Case 1: 2 valid members + 1 nonexistent member -> zero state mutated
    let mut bad_missing = DefineRestartScopeBuf::new(100);
    bad_missing.push_member(p1).unwrap();
    bad_missing.push_member(p2).unwrap();
    bad_missing.push_member(pid(999)).unwrap();
    assert_eq!(
        ctrl.handle_topology_request(&TopologyRequest::DefineRestartScope(bad_missing)),
        Err(CoreError::Topology(TopologyError::NodeNotFound(pid(999))))
    );
    assert_eq!(ctrl.topology().group_count(), 0);
    assert_eq!(ctrl.topology().get_node(p1).unwrap().group, None);
    assert_eq!(ctrl.topology().get_node(p2).unwrap().group, None);
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // Case 2: cross-domain rejection
    let mut bad_cross_dom = DefineRestartScopeBuf::new(101);
    bad_cross_dom.push_member(p1).unwrap();
    bad_cross_dom.push_member(p2).unwrap();
    bad_cross_dom.push_member(p_other_dom).unwrap();
    assert_eq!(
        ctrl.handle_topology_request(&TopologyRequest::DefineRestartScope(bad_cross_dom)),
        Err(CoreError::Topology(
            TopologyError::CrossDomainIsolationViolation
        ))
    );
    assert_eq!(ctrl.topology().group_count(), 0);
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // Case 3: Duplicate member inside scope
    let mut bad_dup = DefineRestartScopeBuf::new(102);
    bad_dup.push_member(p1).unwrap();
    bad_dup.push_member(p2).unwrap();
    bad_dup.push_member(p1).unwrap();
    assert_eq!(
        ctrl.handle_topology_request(&TopologyRequest::DefineRestartScope(bad_dup)),
        Err(CoreError::Topology(TopologyError::DuplicateScopeMember(p1)))
    );
    assert_eq!(ctrl.topology().group_count(), 0);
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // Case 4: Zero scope_id rejected cleanly
    let mut zero_scope = DefineRestartScopeBuf::new(0);
    zero_scope.push_member(p1).unwrap();
    assert_eq!(
        ctrl.handle_topology_request(&TopologyRequest::DefineRestartScope(zero_scope)),
        Err(CoreError::Topology(TopologyError::InvalidScopeId))
    );

    // Case 5: Valid scope succeeds
    let mut good_scope = DefineRestartScopeBuf::new(200);
    good_scope.push_member(p1).unwrap();
    good_scope.push_member(p2).unwrap();
    assert_eq!(
        ctrl.handle_topology_request(&TopologyRequest::DefineRestartScope(good_scope)),
        Ok(CoreAction::TopologyUpdated(
            CoreFactEvent::RestartScopeDefined {
                group: grp(200),
                domain: dom1,
                member_count: 2,
            }
        ))
    );
    assert_eq!(ctrl.topology().group_count(), 1);
    assert_eq!(
        ctrl.topology().group_members(grp(200)),
        Ok(&[Some(p1), Some(p2)][..])
    );
    assert_eq!(ctrl.topology().get_node(p1).unwrap().group, Some(grp(200)));
    assert_eq!(ctrl.topology().get_node(p2).unwrap().group, Some(grp(200)));
    assert_eq!(ctrl.verify_invariants(), Ok(()));
}

#[test]
fn depends_on_cycle_detection_self_2_hop_8_hop_and_diamond_dag() {
    let mut topo = Topology::new();
    let d = dom(1);
    topo.create_domain(d, false).unwrap();

    for i in 1..=8 {
        topo.create_node(pid(i), Epoch::INITIAL, d, default_budget(), Some(ep(i)))
            .unwrap();
    }

    assert_eq!(
        topo.create_edge(pid(1), pid(1), EdgeKind::DependsOn),
        Err(TopologyError::DependencyCycle)
    );

    topo.create_edge(pid(1), pid(2), EdgeKind::DependsOn)
        .unwrap();
    assert_eq!(
        topo.create_edge(pid(2), pid(1), EdgeKind::DependsOn),
        Err(TopologyError::DependencyCycle)
    );

    for i in 2..8 {
        topo.create_edge(pid(i), pid(i + 1), EdgeKind::DependsOn)
            .unwrap();
    }
    assert_eq!(
        topo.create_edge(pid(8), pid(1), EdgeKind::DependsOn),
        Err(TopologyError::DependencyCycle)
    );
    assert_eq!(
        topo.create_edge(pid(8), pid(4), EdgeKind::DependsOn),
        Err(TopologyError::DependencyCycle)
    );
    assert_eq!(topo.verify_invariants(), Ok(()));

    let mut closure = [None; MAX_NODES];
    let count = topo
        .collect_dependent_closure(pid(8), &mut closure)
        .unwrap();
    assert_eq!(count, 8);

    topo.create_edge(pid(1), pid(3), EdgeKind::DependsOn)
        .unwrap();
    for i in 10..=13 {
        topo.create_node(pid(i), Epoch::INITIAL, d, default_budget(), Some(ep(i)))
            .unwrap();
    }
    topo.create_edge(pid(10), pid(11), EdgeKind::DependsOn)
        .unwrap();
    topo.create_edge(pid(10), pid(12), EdgeKind::DependsOn)
        .unwrap();
    topo.create_edge(pid(11), pid(13), EdgeKind::DependsOn)
        .unwrap();
    topo.create_edge(pid(12), pid(13), EdgeKind::DependsOn)
        .unwrap();
    assert_eq!(
        topo.create_edge(pid(13), pid(10), EdgeKind::DependsOn),
        Err(TopologyError::DependencyCycle)
    );
    assert_eq!(topo.verify_invariants(), Ok(()));
}

#[test]
fn cross_domain_isolation_and_transactional_move_group() {
    let mut topo = Topology::new();
    let dom_a = dom(1);
    let dom_b = dom(2);
    let dom_c = dom(3);

    topo.create_domain(dom_a, false).unwrap();
    topo.create_domain(dom_b, false).unwrap();
    topo.create_domain(dom_c, true).unwrap();

    topo.create_group(grp(1), dom_a).unwrap();
    topo.create_node(pid(1), Epoch::INITIAL, dom_a, default_budget(), Some(ep(1)))
        .unwrap();
    topo.create_node(pid(2), Epoch::INITIAL, dom_a, default_budget(), Some(ep(2)))
        .unwrap();
    topo.create_node(pid(3), Epoch::INITIAL, dom_b, default_budget(), Some(ep(3)))
        .unwrap();
    topo.create_node(pid(4), Epoch::INITIAL, dom_c, default_budget(), Some(ep(4)))
        .unwrap();

    assert_eq!(
        topo.add_to_group(pid(3), grp(1)),
        Err(TopologyError::CrossDomainIsolationViolation)
    );
    assert_eq!(
        topo.create_edge(pid(1), pid(3), EdgeKind::Monitor),
        Err(TopologyError::CrossDomainIsolationViolation)
    );
    assert_eq!(
        topo.create_edge(pid(1), pid(4), EdgeKind::Monitor),
        Err(TopologyError::CrossDomainIsolationViolation)
    );

    topo.set_domain_bridge(dom_b, true).unwrap();
    topo.create_edge(pid(3), pid(4), EdgeKind::Observes)
        .unwrap();

    assert_eq!(
        topo.set_domain_bridge(dom_b, false),
        Err(TopologyError::CrossDomainIsolationViolation)
    );
    assert!(topo.get_domain(dom_b).unwrap().allow_cross_domain_bridge);

    topo.add_to_group(pid(1), grp(1)).unwrap();
    topo.create_edge(pid(1), pid(2), EdgeKind::Monitor).unwrap();

    assert_eq!(
        topo.move_group(grp(1), dom_c),
        Err(TopologyError::CrossDomainIsolationViolation)
    );
    assert_eq!(topo.get_group(grp(1)).unwrap().domain, dom_a);
    assert_eq!(topo.get_node(pid(1)).unwrap().domain, dom_a);

    topo.add_to_group(pid(2), grp(1)).unwrap();
    topo.move_group(grp(1), dom_c).unwrap();
    assert_eq!(topo.get_group(grp(1)).unwrap().domain, dom_c);
    assert_eq!(topo.get_node(pid(1)).unwrap().domain, dom_c);
    assert_eq!(topo.get_node(pid(2)).unwrap().domain, dom_c);
    assert_eq!(topo.verify_invariants(), Ok(()));
}

#[test]
fn strict_lifecycle_transitions_and_epoch_overflow() {
    use LifecycleState::*;

    let illegal = [
        (Loading, Validated),
        (Loading, Constructed),
        (Loading, Running),
        (Parsing, Constructed),
        (Validated, Active),
        (Constructed, Running),
        (Running, Active),
        (Running, Restarting),
        (Crashed, Running),
        (Crashed, Constructed),
        (Restarting, Active),
        (Restarting, Running),
        (Dead, Loading),
        (Dead, Restarting),
        (Dead, Dead),
    ];
    for (from, to) in illegal {
        assert!(
            !is_valid_transition(from, to),
            "{from:?} -> {to:?} must be rejected"
        );
    }

    let mut topo = Topology::new();
    let d = dom(1);
    topo.create_domain(d, false).unwrap();
    topo.create_node(
        pid(1),
        epoch(u64::MAX),
        d,
        default_budget(),
        Some(ep(1)),
    )
    .unwrap();
    topo.transition_state(pid(1), Parsing).unwrap();
    topo.transition_state(pid(1), Validated).unwrap();
    topo.transition_state(pid(1), Constructed).unwrap();
    topo.transition_state(pid(1), Active).unwrap();
    topo.transition_state(pid(1), Crashed).unwrap();
    assert_eq!(
        topo.transition_state(pid(1), Restarting),
        Err(TopologyError::EpochOverflow)
    );
    assert_eq!(topo.get_node(pid(1)).unwrap().state, Crashed);
    assert_eq!(topo.get_node(pid(1)).unwrap().epoch, epoch(u64::MAX));
    assert_eq!(topo.verify_invariants(), Ok(()));
}

#[test]
fn transactional_teardown_group_link_capacity_and_destroy_node_cleanup() {
    let mut topo = Topology::new();
    let d = dom(1);
    topo.create_domain(d, false).unwrap();
    topo.create_group(grp(1), d).unwrap();

    for i in 1..=3 {
        topo.create_node(pid(i), Epoch::INITIAL, d, default_budget(), Some(ep(i)))
            .unwrap();
        topo.add_to_group(pid(i), grp(1)).unwrap();
    }

    topo.transition_state(pid(3), LifecycleState::Dead).unwrap();
    let mut out = [None; MAX_GROUP_MEMBERS];
    assert_eq!(
        topo.propose_teardown_group(grp(1), &mut out),
        Err(TopologyError::InvalidTransition {
            from: LifecycleState::Dead,
            to: LifecycleState::Dead,
        })
    );
    assert_eq!(
        topo.get_node(pid(1)).unwrap().state,
        LifecycleState::Loading
    );
    assert_eq!(
        topo.get_node(pid(2)).unwrap().state,
        LifecycleState::Loading
    );

    topo.destroy_node(pid(3)).unwrap();
    assert_eq!(
        topo.group_members(grp(1)),
        Ok(&[Some(pid(1)), Some(pid(2))][..])
    );
    let torn_down = topo.propose_teardown_group(grp(1), &mut out).unwrap();
    assert_eq!(torn_down, 2);
    assert_eq!(topo.get_node(pid(1)).unwrap().state, LifecycleState::Dead);
    assert_eq!(topo.get_node(pid(2)).unwrap().state, LifecycleState::Dead);
    assert_eq!(topo.verify_invariants(), Ok(()));

    let mut cap_topo = Topology::new();
    cap_topo.create_domain(d, false).unwrap();
    for i in 1..=16 {
        cap_topo
            .create_node(pid(i), Epoch::INITIAL, d, default_budget(), Some(ep(i)))
            .unwrap();
    }
    let mut added = 0usize;
    'outer: for i in 1..=16u64 {
        for j in 1..=16u64 {
            if i == j {
                continue;
            }
            if added == MAX_EDGES - 1 {
                break 'outer;
            }
            cap_topo
                .create_edge(pid(i), pid(j), EdgeKind::Monitor)
                .unwrap();
            added += 1;
        }
    }
    assert_eq!(cap_topo.edge_count(), MAX_EDGES - 1);
    assert_eq!(
        cap_topo.link_processes(pid(1), pid(2)),
        Err(TopologyError::EdgeCapacityExceeded)
    );
    assert_eq!(cap_topo.edge_count(), MAX_EDGES - 1);

    let removed = cap_topo.destroy_node(pid(1)).unwrap();
    assert_eq!(removed.pid, pid(1));
    assert_eq!(cap_topo.edges_for(pid(1)).count(), 0);
    assert_eq!(cap_topo.verify_invariants(), Ok(()));
}

#[test]
fn controller_handles_link_monitor_parse_failed_and_sentinel_fault() {
    let mut ctrl = CoreController::with_default_policy();
    let d = dom(1);
    ctrl.topology_mut().create_domain(d, false).unwrap();

    let (p1, _) = spawn_running_process(&mut ctrl, d);
    let (p2, _) = spawn_running_process(&mut ctrl, d);

    assert_eq!(
        ctrl.handle_topology_request(&TopologyRequest::LinkProcesses(LinkProcesses {
            a: p1,
            b: p2,
        })),
        Ok(CoreAction::TopologyUpdated(CoreFactEvent::ProcessesLinked {
            a: p1,
            b: p2,
        }))
    );
    assert_eq!(
        ctrl.handle_topology_request(&TopologyRequest::MonitorProcess(MonitorProcess {
            observer: p1,
            target: p2,
        })),
        Ok(CoreAction::TopologyUpdated(
            CoreFactEvent::MonitorEstablished {
                observer: p1,
                target: p2,
            }
        ))
    );
    assert!(ctrl.topology().edges_for(p1).any(|e| e
        == Edge {
            from: p1,
            to: p2,
            kind: EdgeKind::Link,
        }));
    assert!(ctrl.topology().edges_for(p1).any(|e| e
        == Edge {
            from: p2,
            to: p1,
            kind: EdgeKind::Link,
        }));
    assert!(ctrl.topology().edges_for(p1).any(|e| e
        == Edge {
            from: p1,
            to: p2,
            kind: EdgeKind::Monitor,
        }));

    let (p3, e3, _) = ctrl
        .begin_start_program(d, default_budget(), Some(ep(3)), 0, &[])
        .unwrap();
    ctrl.dispatch_parse_image(p3, e3, CapSlot(42)).unwrap();
    let (destroy_cmd, parse_fact) = ctrl
        .on_berth_parse_failed(&ParseFailed {
            pid: p3,
            epoch: e3,
            reason: ParseError::ExecutableStackRejected,
        })
        .unwrap();
    assert_eq!(
        destroy_cmd,
        KernelCommand::DestroyProcess(DestroyProcess { pid: p3, epoch: e3 })
    );
    assert_eq!(
        parse_fact,
        CoreFactEvent::ParseFailed {
            pid: p3,
            epoch: e3,
            domain: d,
            reason: ParseError::ExecutableStackRejected,
        }
    );
    assert_eq!(
        ctrl.topology().get_node(p3).unwrap().state,
        LifecycleState::Dead
    );

    let sf_fact = ctrl
        .on_kernel_event(&KernelEvent::SentinelFault(SentinelFaultEvent {
            fault: FaultKind::EndpointFault,
            faulted_core_epoch: epoch(3),
            new_core_epoch: epoch(4),
            recovery_seq: 1,
        }))
        .unwrap();
    assert_eq!(
        sf_fact,
        CoreFactEvent::SentinelFaulted {
            fault: FaultKind::EndpointFault,
            faulted_core_epoch: epoch(3),
            new_core_epoch: epoch(4),
            recovery_seq: 1,
        }
    );

    assert_eq!(ctrl.verify_invariants(), Ok(()));
}

#[test]
fn on_berth_image_parsed_into_populates_in_place_and_preserves_out_on_error() {
    let mut ctrl = CoreController::with_default_policy();
    let d = dom(1);
    ctrl.topology_mut().create_domain(d, false).unwrap();

    let (p, e, _) = ctrl
        .begin_start_program(d, default_budget(), Some(ep(9)), 2, &[])
        .unwrap();
    ctrl.dispatch_parse_image(p, e, CapSlot(5)).unwrap();

    let sentinel_out = ConstructAddressSpaceCmd::new(
        pid(999),
        epoch(99),
        CapSlot(0),
        minimal_manifest(pid(999), epoch(99)),
        ResourceBudget::default(),
    );
    let mut slot = sentinel_out;

    // Stale epoch must fail without mutating `slot` or topology.
    let stale = ImageParsed {
        pid: p,
        epoch: epoch(77),
        manifest: minimal_manifest(p, epoch(77)),
    };
    assert!(
        ctrl.on_berth_image_parsed_into(&stale, CapSlot(5), &[], &mut slot)
            .is_err()
    );
    assert_eq!(slot, sentinel_out);
    assert_eq!(
        ctrl.topology().get_node(p).unwrap().state,
        LifecycleState::Parsing
    );

    let mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: ep(9),
            rights: EpRights::Recv,
        }),
    }];
    let parsed = ImageParsed {
        pid: p,
        epoch: e,
        manifest: minimal_manifest(p, e),
    };
    ctrl.on_berth_image_parsed_into(&parsed, CapSlot(5), &mutations, &mut slot)
        .expect("in-place validation succeeds");
    assert_eq!(slot.pid, p);
    assert_eq!(slot.epoch, e);
    assert_eq!(slot.source_image_slot, CapSlot(5));
    assert_eq!(slot.manifest, parsed.manifest);
    assert_eq!(slot.budget, default_budget());
    assert_eq!(slot.install_mutations(), &mutations);
    assert_eq!(
        ctrl.topology().get_node(p).unwrap().state,
        LifecycleState::Validated
    );
    assert_eq!(ctrl.verify_invariants(), Ok(()));
}

#[test]
fn core_controller_policy_event_group_members_and_atomic_batch_rollback() {
    let mut ctrl = CoreController::with_default_policy();
    let d = dom(1);
    ctrl.topology_mut().create_domain(d, false).unwrap();

    let (p1, _e1) = spawn_running_process(&mut ctrl, d);
    let (p2, e2) = spawn_running_process(&mut ctrl, d);
    let (p3, _e3) = spawn_running_process(&mut ctrl, d);

    let mut scope = DefineRestartScopeBuf::new(77);
    scope.push_member(p1).unwrap();
    scope.push_member(p2).unwrap();
    scope.push_member(p3).unwrap();
    ctrl.handle_topology_request(&TopologyRequest::DefineRestartScope(scope))
        .unwrap();

    // Fault p2 and verify build_policy_event carries exact ordered group_members [p1, p2, p3].
    ctrl.on_kernel_event(&KernelEvent::Fault(FaultNotification {
        pid: p2,
        epoch: e2,
        fault: FaultKind::PageFault,
        instruction_pointer: 0x40_1000,
        timestamp: 55_000,
    }))
    .unwrap();
    let pev = ctrl
        .build_policy_event(PolicyEventKind::Fault, p2, FaultKind::PageFault as u32, 55_000)
        .unwrap();
    assert_eq!(pev.group_member_count, 3);
    assert_eq!(pev.group_members(), &[Some(p1), Some(p2), Some(p3)]);

    // 1. Non-Ok LogicVmStatus rejects entire batch without mutating topology.
    let mut batch = TopologyActionBatch::empty();
    batch
        .push(TopologyAction::RestartProcess {
            target: p2,
            mode: RestartMode::RehydrateIfAvailable,
            reason_hint: 0x3002,
        })
        .unwrap();
    let snap = ctrl.topology().clone();
    let mut applied = AppliedActionBatch::empty();
    assert_eq!(
        ctrl.validate_and_apply_action_batch(
            &LogicActionReply {
                vm_status: LogicVmStatus::FuelExhausted,
                fuel_remaining: 0,
                batch,
            },
            &mut applied,
        ),
        Err(CoreError::LogicVmFailed(LogicVmStatus::FuelExhausted))
    );
    assert!(applied.is_empty());
    assert_eq!(ctrl.topology().get_node(p2).unwrap().state, LifecycleState::Crashed);

    // 2. Partial batch failure (action 1 valid, action 2 touches immutable CapSlot(0)) rolls back ALL!
    let mut bad_batch = batch;
    let mut muts = [SlotMutation::EMPTY; MAX_REBIND_MUTATIONS];
    muts[0] = SlotMutation {
        target_slot: CapSlot(0),
        op: SlotOp::Revoke,
    };
    bad_batch
        .push(TopologyAction::RebindSlots {
            target: p3,
            mutation_count: 1,
            mutations: muts,
        })
        .unwrap();
    assert_eq!(
        ctrl.validate_and_apply_action_batch(
            &LogicActionReply {
                vm_status: LogicVmStatus::Ok,
                fuel_remaining: 500,
                batch: bad_batch,
            },
            &mut applied,
        ),
        Err(CoreError::ImmutableHeapSlot)
    );
    assert!(applied.is_empty());
    assert_eq!(
        ctrl.topology().get_node(p2).unwrap().state,
        snap.get_node(p2).unwrap().state
    );
    assert_eq!(
        ctrl.topology().get_node(p2).unwrap().epoch,
        snap.get_node(p2).unwrap().epoch
    );

    // 3. Valid rest_for_one batch (restart p2 + restart p3) commits atomically!
    let mut good_batch = TopologyActionBatch::empty();
    good_batch
        .push(TopologyAction::RestartProcess {
            target: p2,
            mode: RestartMode::RehydrateIfAvailable,
            reason_hint: 0x3002,
        })
        .unwrap();
    good_batch
        .push(TopologyAction::RestartProcess {
            target: p3,
            mode: RestartMode::RehydrateIfAvailable,
            reason_hint: 0x3002,
        })
        .unwrap();
    ctrl.validate_and_apply_action_batch(
        &LogicActionReply {
            vm_status: LogicVmStatus::Ok,
            fuel_remaining: 400,
            batch: good_batch,
        },
        &mut applied,
    )
    .unwrap();
    assert_eq!(applied.len(), 2);
    assert_eq!(ctrl.topology().get_node(p1).unwrap().state, LifecycleState::Running);
    assert_eq!(ctrl.topology().get_node(p2).unwrap().state, LifecycleState::Restarting);
    assert_eq!(ctrl.topology().get_node(p3).unwrap().state, LifecycleState::Restarting);
    assert_eq!(ctrl.verify_invariants(), Ok(()));
}

#[test]
fn rebind_slots_malformed_validation_rolls_back_preceding_start_restart_teardown() {
    let mut ctrl = CoreController::with_default_policy();
    let d = dom(1);
    ctrl.topology_mut().create_domain(d, false).unwrap();

    let (p1, _e1) = spawn_running_process(&mut ctrl, d);
    let (p2, e2) = spawn_running_process(&mut ctrl, d);
    let (p3, _e3) = spawn_running_process(&mut ctrl, d);

    let mut scope = DefineRestartScopeBuf::new(88);
    scope.push_member(p1).unwrap();
    scope.push_member(p2).unwrap();
    scope.push_member(p3).unwrap();
    ctrl.handle_topology_request(&TopologyRequest::DefineRestartScope(scope))
        .unwrap();

    // Crash p2 so we can precede each malformed RebindSlots with RestartProcess(p2),
    // TeardownProcess(p1), AND StartProgram(d, Some(grp(88))) to test full undo-log rollback!
    ctrl.on_kernel_event(&KernelEvent::Fault(FaultNotification {
        pid: p2,
        epoch: e2,
        fault: FaultKind::IllegalInstruction,
        instruction_pointer: 0x40_1000,
        timestamp: 1000,
    }))
    .unwrap();

    let base_prefix = || {
        let mut b = TopologyActionBatch::empty();
        b.push(TopologyAction::RestartProcess {
            target: p2,
            mode: RestartMode::Cold,
            reason_hint: 1,
        })
        .unwrap();
        b.push(TopologyAction::TeardownProcess {
            target: p1,
            reason_hint: 2,
        })
        .unwrap();
        b.push(TopologyAction::StartProgram {
            module_id: ModuleId::new(42).unwrap(),
            domain_id: d,
            group_id: Some(grp(88)),
            budget: default_budget(),
            placement: PlacementHint::default(),
        })
        .unwrap();
        b
    };

    let assert_unchanged = |ctrl: &CoreController, out: &AppliedActionBatch| {
        assert!(out.is_empty());
        assert_eq!(ctrl.topology().node_count(), 3);
        assert_eq!(ctrl.topology().get_node(p1).unwrap().state, LifecycleState::Running);
        assert_eq!(ctrl.topology().get_node(p2).unwrap().state, LifecycleState::Crashed);
        assert_eq!(ctrl.topology().get_node(p2).unwrap().epoch, e2);
        assert_eq!(ctrl.topology().get_node(p3).unwrap().state, LifecycleState::Running);
        assert_eq!(
            ctrl.topology().group_members(grp(88)),
            Ok(&[Some(p1), Some(p2), Some(p3)][..])
        );
        assert_eq!(ctrl.verify_invariants(), Ok(()));
    };

    let mut out = AppliedActionBatch::empty();

    // Case 1: mcount == 0 -> InvalidActionBatch + full rollback
    let mut b0 = base_prefix();
    b0.push(TopologyAction::RebindSlots {
        target: p3,
        mutation_count: 0,
        mutations: [SlotMutation::EMPTY; MAX_REBIND_MUTATIONS],
    })
    .unwrap();
    assert_eq!(
        ctrl.validate_and_apply_action_batch(
            &LogicActionReply {
                vm_status: LogicVmStatus::Ok,
                fuel_remaining: 100,
                batch: b0,
            },
            &mut out,
        ),
        Err(CoreError::InvalidActionBatch)
    );
    assert_unchanged(&ctrl, &out);

    // Case 2: mcount > MAX_REBIND_MUTATIONS -> TooManyMutations + full rollback
    let mut b1 = base_prefix();
    b1.push(TopologyAction::RebindSlots {
        target: p3,
        mutation_count: (MAX_REBIND_MUTATIONS as u32) + 1,
        mutations: [SlotMutation::EMPTY; MAX_REBIND_MUTATIONS],
    })
    .unwrap();
    assert_eq!(
        ctrl.validate_and_apply_action_batch(
            &LogicActionReply {
                vm_status: LogicVmStatus::Ok,
                fuel_remaining: 100,
                batch: b1,
            },
            &mut out,
        ),
        Err(CoreError::TooManyMutations {
            count: MAX_REBIND_MUTATIONS + 1,
            max: MAX_REBIND_MUTATIONS,
        })
    );
    assert_unchanged(&ctrl, &out);

    // Case 3: target_slot >= MAX_CSPACE_SLOTS -> InvalidActionBatch + full rollback
    let mut b2 = base_prefix();
    let mut oob_muts = [SlotMutation::EMPTY; MAX_REBIND_MUTATIONS];
    oob_muts[0] = SlotMutation {
        target_slot: CapSlot(MAX_CSPACE_SLOTS as u32),
        op: SlotOp::Revoke,
    };
    b2.push(TopologyAction::RebindSlots {
        target: p3,
        mutation_count: 1,
        mutations: oob_muts,
    })
    .unwrap();
    assert_eq!(
        ctrl.validate_and_apply_action_batch(
            &LogicActionReply {
                vm_status: LogicVmStatus::Ok,
                fuel_remaining: 100,
                batch: b2,
            },
            &mut out,
        ),
        Err(CoreError::InvalidActionBatch)
    );
    assert_unchanged(&ctrl, &out);

    // Case 4: duplicate target_slot -> InvalidActionBatch + full rollback
    let mut b3 = base_prefix();
    let mut dup_muts = [SlotMutation::EMPTY; MAX_REBIND_MUTATIONS];
    dup_muts[0] = SlotMutation {
        target_slot: CapSlot(3),
        op: SlotOp::Revoke,
    };
    dup_muts[1] = SlotMutation {
        target_slot: CapSlot(3),
        op: SlotOp::Revoke,
    };
    b3.push(TopologyAction::RebindSlots {
        target: p3,
        mutation_count: 2,
        mutations: dup_muts,
    })
    .unwrap();
    assert_eq!(
        ctrl.validate_and_apply_action_batch(
            &LogicActionReply {
                vm_status: LogicVmStatus::Ok,
                fuel_remaining: 100,
                batch: b3,
            },
            &mut out,
        ),
        Err(CoreError::InvalidActionBatch)
    );
    assert_unchanged(&ctrl, &out);

    // Case 5: SlotOp::Keep (placeholder no-op from SlotMutation::EMPTY) inside mutations[..mcount] -> InvalidActionBatch + full rollback
    let mut b4 = base_prefix();
    let mut empty_op_muts = [SlotMutation::EMPTY; MAX_REBIND_MUTATIONS];
    empty_op_muts[0] = SlotMutation {
        target_slot: CapSlot(2),
        op: SlotOp::Revoke,
    };
    empty_op_muts[1] = SlotMutation {
        target_slot: CapSlot(4),
        op: SlotOp::Keep,
    };
    b4.push(TopologyAction::RebindSlots {
        target: p3,
        mutation_count: 2,
        mutations: empty_op_muts,
    })
    .unwrap();
    assert_eq!(
        ctrl.validate_and_apply_action_batch(
            &LogicActionReply {
                vm_status: LogicVmStatus::Ok,
                fuel_remaining: 100,
                batch: b4,
            },
            &mut out,
        ),
        Err(CoreError::InvalidActionBatch)
    );
    assert_unchanged(&ctrl, &out);

    // Case 6: Valid RebindSlots after the same prefix commits atomically (and next_pid was preserved across rollbacks!)
    let mut b_ok = base_prefix();
    let mut valid_muts = [SlotMutation::EMPTY; MAX_REBIND_MUTATIONS];
    valid_muts[0] = SlotMutation {
        target_slot: CapSlot(2),
        op: SlotOp::Revoke,
    };
    valid_muts[1] = SlotMutation {
        target_slot: CapSlot(5),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: ep(9),
            rights: EpRights::Send,
        }),
    };
    b_ok.push(TopologyAction::RebindSlots {
        target: p3,
        mutation_count: 2,
        mutations: valid_muts,
    })
    .unwrap();
    ctrl.validate_and_apply_action_batch(
        &LogicActionReply {
            vm_status: LogicVmStatus::Ok,
            fuel_remaining: 100,
            batch: b_ok,
        },
        &mut out,
    )
    .unwrap();
    assert_eq!(out.len(), 4);
    // StartProgram got PID 4 (proving next_pid rolled back cleanly on all 5 prior errors!).
    assert_eq!(ctrl.topology().node_count(), 4);
    assert!(ctrl.topology().get_node(pid(4)).is_some());
    assert_eq!(ctrl.topology().get_node(p1).unwrap().state, LifecycleState::Dead);
    assert_eq!(ctrl.topology().get_node(p2).unwrap().state, LifecycleState::Restarting);
    assert_eq!(ctrl.verify_invariants(), Ok(()));
}

#[test]
fn conflicting_lifecycle_actions_and_unconstructed_rebind_roll_back_atomically() {
    let mut ctrl = CoreController::with_default_policy();
    let d1 = dom(1);
    ctrl.topology_mut().create_domain(d1, false).unwrap();
    let (p1, _e1) = spawn_running_process(&mut ctrl, d1);
    let (p2, _e2) = spawn_running_process(&mut ctrl, d1);
    let p3 = pid(99);
    ctrl.topology_mut()
        .create_node_with_priority(p3, Epoch::INITIAL, d1, default_budget(), None, 0)
        .unwrap();
    // p3 remains in `Loading` (unconstructed).

    let mut out = AppliedActionBatch::empty();
    let mut valid_muts = [SlotMutation::EMPTY; MAX_REBIND_MUTATIONS];
    valid_muts[0] = SlotMutation {
        target_slot: CapSlot(2),
        op: SlotOp::Revoke,
    };

    // Case 1: [RestartProcess(p1), TeardownProcess(p1)] conflicts on p1 -> atomic rollback!
    let mut b_conflict = TopologyActionBatch::empty();
    b_conflict
        .push(TopologyAction::RestartProcess {
            target: p1,
            mode: RestartMode::Cold,
            reason_hint: 0x10,
        })
        .unwrap();
    b_conflict
        .push(TopologyAction::TeardownProcess {
            target: p1,
            reason_hint: 0x20,
        })
        .unwrap();
    assert_eq!(
        ctrl.validate_and_apply_action_batch(
            &LogicActionReply {
                vm_status: LogicVmStatus::Ok,
                fuel_remaining: 100,
                batch: b_conflict,
            },
            &mut out,
        ),
        Err(CoreError::InvalidActionBatch)
    );
    assert_eq!(out.len(), 0);
    assert_eq!(ctrl.topology().get_node(p1).unwrap().state, LifecycleState::Running);
    assert_eq!(ctrl.topology().get_node(p1).unwrap().epoch, Epoch::INITIAL);

    // Case 2: [RestartProcess(p2), RebindSlots(p2)] rejects RebindSlots on Restarting node!
    let mut b_rebind_restarting = TopologyActionBatch::empty();
    b_rebind_restarting
        .push(TopologyAction::RestartProcess {
            target: p2,
            mode: RestartMode::Cold,
            reason_hint: 0x30,
        })
        .unwrap();
    b_rebind_restarting
        .push(TopologyAction::RebindSlots {
            target: p2,
            mutation_count: 1,
            mutations: valid_muts,
        })
        .unwrap();
    assert!(matches!(
        ctrl.validate_and_apply_action_batch(
            &LogicActionReply {
                vm_status: LogicVmStatus::Ok,
                fuel_remaining: 100,
                batch: b_rebind_restarting,
            },
            &mut out,
        ),
        Err(CoreError::Topology(TopologyError::InvalidTransition {
            from: LifecycleState::Restarting,
            to: LifecycleState::Restarting,
        }))
    ));
    assert_eq!(out.len(), 0);
    assert_eq!(ctrl.topology().get_node(p2).unwrap().state, LifecycleState::Running);
    assert_eq!(ctrl.topology().get_node(p2).unwrap().epoch, Epoch::INITIAL);

    // Case 3: RebindSlots on Loading (unconstructed) node p3 is rejected cleanly!
    let mut b_rebind_loading = TopologyActionBatch::empty();
    b_rebind_loading
        .push(TopologyAction::RebindSlots {
            target: p3,
            mutation_count: 1,
            mutations: valid_muts,
        })
        .unwrap();
    assert!(matches!(
        ctrl.validate_and_apply_action_batch(
            &LogicActionReply {
                vm_status: LogicVmStatus::Ok,
                fuel_remaining: 100,
                batch: b_rebind_loading,
            },
            &mut out,
        ),
        Err(CoreError::Topology(TopologyError::InvalidTransition {
            from: LifecycleState::Loading,
            to: LifecycleState::Loading,
        }))
    ));
    assert_eq!(out.len(), 0);
    assert_eq!(ctrl.verify_invariants(), Ok(()));
}
