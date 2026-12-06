//! `#![no_std]` + `#![forbid(unsafe_code)]` tests for stale-epoch temporal
//! rejection, transactional rollback, `DependsOn` cycle detection, cross-domain
//! isolation, strict lifecycle transitions, and controller edge cases.

#![no_std]
#![forbid(unsafe_code)]

use halos_abi::privileged::{
    ConstructAddressSpace, DestroyProcess, ImageParsed, KernelCommand, ManifestBuf, ParseError,
    ParseFailed, ProgramAbi, Segment, SegmentPerms,
};
use halos_abi::{
    Capability, DefineRestartScopeBuf, DomainId, EdgeKind, EndpointId, Epoch, FaultKind,
    FaultNotification, GroupId, KernelEvent, LifecycleState, LinkProcesses, MAX_REGIONS,
    MonitorProcess, ProcessExit, ProcessId, ProposeRestart, ResourceBudget, SentinelFaultEvent,
    TopologyRequest,
};
use halos_sentinel_core::{
    CoreAction, CoreController, CoreError, CoreFactEvent, Edge, MAX_EDGES, MAX_GROUP_MEMBERS,
    MAX_NODES, Topology, TopologyError, is_valid_transition,
};

fn default_budget() -> ResourceBudget {
    ResourceBudget {
        arena_bytes: 64 * 1024,
        stack_bytes: 64 * 1024,
        max_regions: MAX_REGIONS as u32,
    }
}

fn minimal_manifest(pid: ProcessId, epoch: Epoch) -> ManifestBuf {
    let mut m = ManifestBuf::new(
        pid,
        epoch,
        ProgramAbi::HalosNative {
            root_frame_size: 128,
            initial_state: 0,
        },
        0x0040_1000,
    );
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
    let (pid, epoch, _) = ctrl
        .begin_start_program(domain, default_budget(), EndpointId(1), &[])
        .unwrap();
    ctrl.dispatch_parse_image(pid, epoch, Capability(1))
        .unwrap();
    let parsed = ImageParsed {
        pid,
        epoch,
        manifest: minimal_manifest(pid, epoch),
    };
    ctrl.on_berth_image_parsed(&parsed, &[], &[]).unwrap();
    ctrl.on_construct_committed(pid, epoch).unwrap();
    ctrl.on_process_running(pid, epoch).unwrap();
    (pid, epoch)
}

#[test]
fn stale_epoch_fault_and_image_parsed_are_rejected_without_mutation() {
    let mut ctrl = CoreController::with_default_policy();
    let dom = DomainId(1);
    ctrl.topology_mut().create_domain(dom, false).unwrap();

    // Test stale ImageParsed while node is in Parsing at Epoch(0)
    let (pid_a, epoch_a, _) = ctrl
        .begin_start_program(dom, default_budget(), EndpointId(1), &[])
        .unwrap();
    ctrl.dispatch_parse_image(pid_a, epoch_a, Capability(7))
        .unwrap();

    let stale_epoch = Epoch(99);
    let stale_parsed = ImageParsed {
        pid: pid_a,
        epoch: stale_epoch,
        manifest: minimal_manifest(pid_a, stale_epoch),
    };
    assert_eq!(
        ctrl.on_berth_image_parsed(&stale_parsed, &[], &[]),
        Err(CoreError::StaleEpoch {
            pid: pid_a,
            expected: epoch_a,
            got: stale_epoch,
        })
    );
    // Node must remain in Parsing!
    assert_eq!(
        ctrl.topology().get_node(pid_a).unwrap().state,
        LifecycleState::Parsing
    );

    // Also reject envelope vs manifest identity mismatch
    let mismatched = ImageParsed {
        pid: pid_a,
        epoch: epoch_a,
        manifest: minimal_manifest(pid_a, Epoch(5)),
    };
    assert_eq!(
        ctrl.on_berth_image_parsed(&mismatched, &[], &[]),
        Err(CoreError::ManifestIdentityMismatch {
            expected_pid: pid_a,
            expected_epoch: epoch_a,
            got_pid: pid_a,
            got_epoch: Epoch(5),
        })
    );
    assert_eq!(
        ctrl.topology().get_node(pid_a).unwrap().state,
        LifecycleState::Parsing
    );

    // Test stale FaultNotification after a restart bumps epoch from 0 -> 1
    let (pid_b, epoch0) = spawn_running_process(&mut ctrl, dom);
    ctrl.on_kernel_event(&KernelEvent::Fault(FaultNotification {
        pid: pid_b,
        epoch: epoch0,
        fault: FaultKind::IllegalInstruction,
        instruction_pointer: 0x0040_1004,
        timestamp: 100,
    }))
    .unwrap();
    ctrl.handle_topology_request(&TopologyRequest::ProposeRestart(ProposeRestart {
        target: pid_b,
        reason_hint: 1,
    }))
    .unwrap();
    let epoch1 = epoch0.checked_next().unwrap();
    ctrl.on_construct_committed(pid_b, epoch1).unwrap();
    ctrl.on_process_running(pid_b, epoch1).unwrap();

    // Delayed fault from old epoch0 arrives against live epoch1 -> rejected!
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
    // Delayed ProcessExited from old epoch0 -> rejected!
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
    let dom1 = DomainId(1);
    let dom2 = DomainId(2);
    ctrl.topology_mut().create_domain(dom1, false).unwrap();
    ctrl.topology_mut().create_domain(dom2, false).unwrap();

    let (p1, _) = spawn_running_process(&mut ctrl, dom1);
    let (p2, _) = spawn_running_process(&mut ctrl, dom1);
    let (p_other_dom, _) = spawn_running_process(&mut ctrl, dom2);

    // Case 1: 2 valid members + 1 nonexistent member -> zero state mutated
    let mut bad_missing = DefineRestartScopeBuf::new(100);
    bad_missing.push_member(p1).unwrap();
    bad_missing.push_member(p2).unwrap();
    bad_missing.push_member(ProcessId(999)).unwrap();
    assert_eq!(
        ctrl.handle_topology_request(&TopologyRequest::DefineRestartScope(bad_missing)),
        Err(CoreError::Topology(TopologyError::NodeNotFound(ProcessId(
            999
        ))))
    );
    assert_eq!(ctrl.topology().group_count(), 0);
    assert_eq!(ctrl.topology().get_node(p1).unwrap().group, None);
    assert_eq!(ctrl.topology().get_node(p2).unwrap().group, None);
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // Case 2: 2 valid members in dom1 + 1 member in dom2 -> cross-domain rejection, zero state mutated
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
    assert_eq!(ctrl.topology().get_node(p1).unwrap().group, None);
    assert_eq!(ctrl.topology().get_node(p2).unwrap().group, None);
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // Case 3: Duplicate member inside scope -> rejected, zero state mutated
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

    // Case 4: Valid scope succeeds and sets group backlinks on all members
    let mut good_scope = DefineRestartScopeBuf::new(200);
    good_scope.push_member(p1).unwrap();
    good_scope.push_member(p2).unwrap();
    assert_eq!(
        ctrl.handle_topology_request(&TopologyRequest::DefineRestartScope(good_scope)),
        Ok(CoreAction::TopologyUpdated(
            CoreFactEvent::RestartScopeDefined {
                group: GroupId(200),
                domain: dom1,
                member_count: 2,
            }
        ))
    );
    assert_eq!(ctrl.topology().group_count(), 1);
    assert_eq!(ctrl.topology().group_members(GroupId(200)), Ok(&[p1, p2][..]));
    assert_eq!(ctrl.topology().get_node(p1).unwrap().group, Some(GroupId(200)));
    assert_eq!(ctrl.topology().get_node(p2).unwrap().group, Some(GroupId(200)));
    assert_eq!(ctrl.verify_invariants(), Ok(()));
}

#[test]
fn depends_on_cycle_detection_self_2_hop_8_hop_and_diamond_dag() {
    let mut topo = Topology::new();
    let dom = DomainId(1);
    topo.create_domain(dom, false).unwrap();

    for i in 1..=8 {
        topo.create_node(
            ProcessId(i),
            Epoch::INITIAL,
            dom,
            default_budget(),
            EndpointId(i),
        )
        .unwrap();
    }

    // 1. Self-loop rejected as DependencyCycle
    assert_eq!(
        topo.create_edge(ProcessId(1), ProcessId(1), EdgeKind::DependsOn),
        Err(TopologyError::DependencyCycle)
    );

    // 2. 2-hop cycle: 1 -> 2, reject 2 -> 1
    topo.create_edge(ProcessId(1), ProcessId(2), EdgeKind::DependsOn)
        .unwrap();
    assert_eq!(
        topo.create_edge(ProcessId(2), ProcessId(1), EdgeKind::DependsOn),
        Err(TopologyError::DependencyCycle)
    );

    // 3. 8-hop chain: 1 -> 2 -> 3 -> 4 -> 5 -> 6 -> 7 -> 8, reject 8 -> 1 and 8 -> 4
    for i in 2..8 {
        topo.create_edge(ProcessId(i), ProcessId(i + 1), EdgeKind::DependsOn)
            .unwrap();
    }
    assert_eq!(
        topo.create_edge(ProcessId(8), ProcessId(1), EdgeKind::DependsOn),
        Err(TopologyError::DependencyCycle)
    );
    assert_eq!(
        topo.create_edge(ProcessId(8), ProcessId(4), EdgeKind::DependsOn),
        Err(TopologyError::DependencyCycle)
    );
    assert_eq!(topo.verify_invariants(), Ok(()));

    // 4. Dependent closure BFS from ProcessId(8) must collect all 8 nodes
    let mut closure = [ProcessId(0); MAX_NODES];
    let count = topo
        .collect_dependent_closure(ProcessId(8), &mut closure)
        .unwrap();
    assert_eq!(count, 8);

    // 5. Diamond DAG allowed: 1 -> 3 (shortcut), plus fresh diamond 10->{11,12}->13, reject 13->10
    topo.create_edge(ProcessId(1), ProcessId(3), EdgeKind::DependsOn)
        .unwrap();
    for i in 10..=13 {
        topo.create_node(
            ProcessId(i),
            Epoch::INITIAL,
            dom,
            default_budget(),
            EndpointId(i),
        )
        .unwrap();
    }
    topo.create_edge(ProcessId(10), ProcessId(11), EdgeKind::DependsOn)
        .unwrap();
    topo.create_edge(ProcessId(10), ProcessId(12), EdgeKind::DependsOn)
        .unwrap();
    topo.create_edge(ProcessId(11), ProcessId(13), EdgeKind::DependsOn)
        .unwrap();
    topo.create_edge(ProcessId(12), ProcessId(13), EdgeKind::DependsOn)
        .unwrap();
    assert_eq!(
        topo.create_edge(ProcessId(13), ProcessId(10), EdgeKind::DependsOn),
        Err(TopologyError::DependencyCycle)
    );
    assert_eq!(topo.verify_invariants(), Ok(()));
}

#[test]
fn cross_domain_isolation_and_transactional_move_group() {
    let mut topo = Topology::new();
    let dom_a = DomainId(1);
    let dom_b = DomainId(2);
    let dom_c = DomainId(3);

    topo.create_domain(dom_a, false).unwrap();
    topo.create_domain(dom_b, false).unwrap();
    topo.create_domain(dom_c, true).unwrap();

    topo.create_group(GroupId(1), dom_a).unwrap();
    topo.create_node(
        ProcessId(1),
        Epoch::INITIAL,
        dom_a,
        default_budget(),
        EndpointId(1),
    )
    .unwrap();
    topo.create_node(
        ProcessId(2),
        Epoch::INITIAL,
        dom_a,
        default_budget(),
        EndpointId(2),
    )
    .unwrap();
    topo.create_node(
        ProcessId(3),
        Epoch::INITIAL,
        dom_b,
        default_budget(),
        EndpointId(3),
    )
    .unwrap();
    topo.create_node(
        ProcessId(4),
        Epoch::INITIAL,
        dom_c,
        default_budget(),
        EndpointId(4),
    )
    .unwrap();

    // Node in dom_b cannot join group in dom_a
    assert_eq!(
        topo.add_to_group(ProcessId(3), GroupId(1)),
        Err(TopologyError::CrossDomainIsolationViolation)
    );

    // Cross-domain edge between unbridged dom_a and dom_b rejected
    assert_eq!(
        topo.create_edge(ProcessId(1), ProcessId(3), EdgeKind::Monitor),
        Err(TopologyError::CrossDomainIsolationViolation)
    );

    // Cross-domain edge when ONLY ONE side allows bridge (dom_c=true, dom_a=false) rejected
    assert_eq!(
        topo.create_edge(ProcessId(1), ProcessId(4), EdgeKind::Monitor),
        Err(TopologyError::CrossDomainIsolationViolation)
    );

    // Enable bridge on dom_b and dom_c -> cross-domain edge allowed
    topo.set_domain_bridge(dom_b, true).unwrap();
    topo.create_edge(ProcessId(3), ProcessId(4), EdgeKind::Observes)
        .unwrap();

    // Cannot disable bridge while cross-domain edge exists
    assert_eq!(
        topo.set_domain_bridge(dom_b, false),
        Err(TopologyError::CrossDomainIsolationViolation)
    );
    assert!(topo.get_domain(dom_b).unwrap().allow_cross_domain_bridge);

    // Add ProcessId(1) to GroupId(1), create intra-domain edge 1 -> 2 in dom_a
    topo.add_to_group(ProcessId(1), GroupId(1)).unwrap();
    topo.create_edge(ProcessId(1), ProcessId(2), EdgeKind::Monitor)
        .unwrap();

    // Moving GroupId(1) (containing ProcessId(1)) to dom_c would turn 1 -> 2 into a
    // cross-domain edge (dom_c -> dom_a) while dom_a forbids bridging -> MUST roll back!
    assert_eq!(
        topo.move_group(GroupId(1), dom_c),
        Err(TopologyError::CrossDomainIsolationViolation)
    );
    assert_eq!(topo.get_group(GroupId(1)).unwrap().domain, dom_a);
    assert_eq!(topo.get_node(ProcessId(1)).unwrap().domain, dom_a);

    // If ProcessId(2) is also in GroupId(1), moving the whole group to dom_c keeps edge 1->2 intra-domain!
    topo.add_to_group(ProcessId(2), GroupId(1)).unwrap();
    topo.move_group(GroupId(1), dom_c).unwrap();
    assert_eq!(topo.get_group(GroupId(1)).unwrap().domain, dom_c);
    assert_eq!(topo.get_node(ProcessId(1)).unwrap().domain, dom_c);
    assert_eq!(topo.get_node(ProcessId(2)).unwrap().domain, dom_c);
    assert_eq!(topo.verify_invariants(), Ok(()));
}

#[test]
fn strict_lifecycle_transitions_and_epoch_overflow() {
    use LifecycleState::*;

    // Exhaustively check key illegal transitions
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
        assert!(!is_valid_transition(from, to), "{from:?} -> {to:?} must be rejected");
    }

    // Epoch overflow on Crashed -> Restarting leaves node Crashed
    let mut topo = Topology::new();
    let dom = DomainId(1);
    topo.create_domain(dom, false).unwrap();
    topo.create_node(
        ProcessId(1),
        Epoch(u64::MAX),
        dom,
        default_budget(),
        EndpointId(1),
    )
    .unwrap();
    topo.transition_state(ProcessId(1), Parsing).unwrap();
    topo.transition_state(ProcessId(1), Validated).unwrap();
    topo.transition_state(ProcessId(1), Constructed).unwrap();
    topo.transition_state(ProcessId(1), Active).unwrap();
    topo.transition_state(ProcessId(1), Crashed).unwrap();
    assert_eq!(
        topo.transition_state(ProcessId(1), Restarting),
        Err(TopologyError::EpochOverflow)
    );
    assert_eq!(topo.get_node(ProcessId(1)).unwrap().state, Crashed);
    assert_eq!(topo.get_node(ProcessId(1)).unwrap().epoch, Epoch(u64::MAX));
    assert_eq!(topo.verify_invariants(), Ok(()));
}

#[test]
fn transactional_teardown_group_link_capacity_and_destroy_node_cleanup() {
    let mut topo = Topology::new();
    let dom = DomainId(1);
    topo.create_domain(dom, false).unwrap();
    topo.create_group(GroupId(1), dom).unwrap();

    for i in 1..=3 {
        topo.create_node(
            ProcessId(i),
            Epoch::INITIAL,
            dom,
            default_budget(),
            EndpointId(i),
        )
        .unwrap();
        topo.add_to_group(ProcessId(i), GroupId(1)).unwrap();
    }

    // Mark node 3 Dead; propose_teardown_group must roll back and leave nodes 1 & 2 Loading!
    topo.transition_state(ProcessId(3), LifecycleState::Dead)
        .unwrap();
    let mut out = [(ProcessId(0), Epoch::INITIAL); MAX_GROUP_MEMBERS];
    assert_eq!(
        topo.propose_teardown_group(GroupId(1), &mut out),
        Err(TopologyError::InvalidTransition {
            from: LifecycleState::Dead,
            to: LifecycleState::Dead,
        })
    );
    assert_eq!(
        topo.get_node(ProcessId(1)).unwrap().state,
        LifecycleState::Loading
    );
    assert_eq!(
        topo.get_node(ProcessId(2)).unwrap().state,
        LifecycleState::Loading
    );

    // Destroy node 3 (detaches from group), then teardown group succeeds atomically
    topo.destroy_node(ProcessId(3)).unwrap();
    assert_eq!(topo.group_members(GroupId(1)), Ok(&[ProcessId(1), ProcessId(2)][..]));
    let torn_down = topo.propose_teardown_group(GroupId(1), &mut out).unwrap();
    assert_eq!(torn_down, 2);
    assert_eq!(topo.get_node(ProcessId(1)).unwrap().state, LifecycleState::Dead);
    assert_eq!(topo.get_node(ProcessId(2)).unwrap().state, LifecycleState::Dead);
    assert_eq!(topo.verify_invariants(), Ok(()));

    // LinkProcesses transactional capacity test: leave only 1 free edge slot
    let mut cap_topo = Topology::new();
    cap_topo.create_domain(dom, false).unwrap();
    for i in 1..=16 {
        cap_topo
            .create_node(
                ProcessId(i),
                Epoch::INITIAL,
                dom,
                default_budget(),
                EndpointId(i),
            )
            .unwrap();
    }
    // Fill MAX_EDGES - 1 edges using Monitor edges between distinct pairs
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
                .create_edge(ProcessId(i), ProcessId(j), EdgeKind::Monitor)
                .unwrap();
            added += 1;
        }
    }
    assert_eq!(cap_topo.edge_count(), MAX_EDGES - 1);
    assert_eq!(
        cap_topo.link_processes(ProcessId(1), ProcessId(2)),
        Err(TopologyError::EdgeCapacityExceeded)
    );
    // Zero partial link edge inserted!
    assert_eq!(cap_topo.edge_count(), MAX_EDGES - 1);

    // destroy_node removes all incident edges cleanly
    let removed = cap_topo.destroy_node(ProcessId(1)).unwrap();
    assert_eq!(removed.pid, ProcessId(1));
    assert_eq!(cap_topo.edges_for(ProcessId(1)).count(), 0);
    assert_eq!(cap_topo.verify_invariants(), Ok(()));
}

#[test]
fn controller_handles_link_monitor_parse_failed_and_sentinel_fault() {
    let mut ctrl = CoreController::with_default_policy();
    let dom = DomainId(1);
    ctrl.topology_mut().create_domain(dom, false).unwrap();

    let (p1, _) = spawn_running_process(&mut ctrl, dom);
    let (p2, _) = spawn_running_process(&mut ctrl, dom);

    // Link & Monitor via TopologyRequest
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

    // Berth ParseFailed -> DestroyProcess + CoreFactEvent::ParseFailed + Dead
    let (p3, e3, _) = ctrl
        .begin_start_program(dom, default_budget(), EndpointId(3), &[])
        .unwrap();
    ctrl.dispatch_parse_image(p3, e3, Capability(42)).unwrap();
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
            domain: dom,
            reason: ParseError::ExecutableStackRejected,
        }
    );
    assert_eq!(
        ctrl.topology().get_node(p3).unwrap().state,
        LifecycleState::Dead
    );

    // KernelEvent::SentinelFault -> CoreFactEvent::SentinelFaulted
    let sf_fact = ctrl
        .on_kernel_event(&KernelEvent::SentinelFault(SentinelFaultEvent {
            fault: FaultKind::EndpointFault,
            core_epoch: Epoch(3),
        }))
        .unwrap();
    assert_eq!(
        sf_fact,
        CoreFactEvent::SentinelFaulted {
            fault: FaultKind::EndpointFault,
            core_epoch: Epoch(3),
        }
    );

    assert_eq!(ctrl.verify_invariants(), Ok(()));
}

#[test]
fn on_berth_image_parsed_into_populates_in_place_and_preserves_out_on_error() {
    let mut ctrl = CoreController::with_default_policy();
    let dom = DomainId(1);
    ctrl.topology_mut().create_domain(dom, false).unwrap();

    let (pid, epoch, _) = ctrl
        .begin_start_program(dom, default_budget(), EndpointId(9), &[])
        .unwrap();
    ctrl.dispatch_parse_image(pid, epoch, Capability(5)).unwrap();

    let sentinel_out = ConstructAddressSpace::new(
        ProcessId(999),
        Epoch(99),
        minimal_manifest(ProcessId(999), Epoch(99)),
        ResourceBudget::default(),
    );
    let mut slot = sentinel_out;

    // Stale epoch must fail without mutating `slot` or topology.
    let stale = ImageParsed {
        pid,
        epoch: Epoch(77),
        manifest: minimal_manifest(pid, Epoch(77)),
    };
    assert!(ctrl.on_berth_image_parsed_into(&stale, &[], &[], &mut slot).is_err());
    assert_eq!(slot, sentinel_out);
    assert_eq!(ctrl.topology().get_node(pid).unwrap().state, LifecycleState::Parsing);

    // Valid manifest populates `slot` in-place with exact caps, endpoints, budget, and manifest.
    let parsed = ImageParsed {
        pid,
        epoch,
        manifest: minimal_manifest(pid, epoch),
    };
    ctrl.on_berth_image_parsed_into(&parsed, &[Capability(0xAA)], &[EndpointId(9)], &mut slot)
        .expect("in-place validation succeeds");
    assert_eq!(slot.pid, pid);
    assert_eq!(slot.epoch, epoch);
    assert_eq!(slot.manifest, parsed.manifest);
    assert_eq!(slot.budget, default_budget());
    assert_eq!(slot.install_caps(), &[Capability(0xAA)]);
    assert_eq!(slot.ipc_endpoints(), &[EndpointId(9)]);
    assert_eq!(ctrl.topology().get_node(pid).unwrap().state, LifecycleState::Validated);
    assert_eq!(ctrl.verify_invariants(), Ok(()));
}
