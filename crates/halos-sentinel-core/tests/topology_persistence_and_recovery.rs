//! Integration tests for `CoreController` `TopologyStateRegion` bank
//! serialization/hydration and live `QueryProcessTable` reconciliation
//! (`SENTINEL-SPEC-v0_6_0.md §4.3.2`, `ARCH-QA-LOG QA-022`).

use halos_abi::privileged::ActivateProcess;
use halos_abi::{
    CAP_SLOT_HEAP, CapGrantSpec, CapSlot, DomainId, EdgeKind, EndpointId, EpRights, Epoch,
    FaultKind, GroupId, KernelRecoveryHeader, LifecycleState, PolicyEventKind, ProcessId,
    ProcessSnapshotRecord, ProcessState, ResourceBudget, SlotOp, TOPOLOGY_ACTIVE_BANK_NONE,
    TOPOLOGY_BANK_BYTES, TOPOLOGY_BANK_HEADER_SIZE, TOPOLOGY_HDR_MAGIC, TOPOLOGY_STATE_HASH_DOMAIN,
    TopologyBankId,
};
use halos_hash::Hasher;
use halos_sentinel_core::{
    CoreController, CoreError, CorePolicyBounds, InvariantViolation, LogicRebindEndpoints,
    ReconcileReport,
};

fn dom(id: u64) -> DomainId {
    DomainId::new(id).unwrap()
}

fn grp(id: u64) -> GroupId {
    GroupId::new(id).unwrap()
}

fn ep(id: u64) -> EndpointId {
    EndpointId::new(id).unwrap()
}

fn pid(id: u64) -> ProcessId {
    ProcessId::new(id).unwrap()
}

fn epoch(e: u64) -> Epoch {
    Epoch::new(e).unwrap()
}

fn budget(arena: u64) -> ResourceBudget {
    ResourceBudget {
        arena_bytes: arena,
        stack_bytes: 65_536,
        max_regions: 12,
        poll_quota_tsc: 1_000_000,
    }
}

#[test]
fn serialize_and_hydrate_topology_bank_roundtrip_and_tamper_rejection() {
    let custom_bounds = CorePolicyBounds {
        max_arena_bytes: 32 * 1024 * 1024,
        max_stack_bytes: 256 * 1024,
        allow_systemv_amd64: false,
    };
    let mut ctrl = CoreController::new(custom_bounds);
    ctrl.topology_mut().create_domain(dom(1), true).unwrap();
    ctrl.topology_mut().create_domain(dom(2), true).unwrap();
    ctrl.topology_mut().create_group(grp(1), dom(2)).unwrap();

    // Create 3 nodes via begin_start_program and advance them to varied states.
    let (p1, e1, _) = ctrl
        .begin_start_program(dom(1), budget(262_144), Some(ep(10)), 1, &[])
        .unwrap();
    let (p2, e2, _) = ctrl
        .begin_start_program(dom(2), budget(131_072), Some(ep(20)), 4, &[])
        .unwrap();
    let (p3, e3, _) = ctrl
        .begin_start_program(dom(2), budget(65_536), None, 8, &[])
        .unwrap();
    assert_eq!((p1, p2, p3), (pid(1), pid(2), pid(3)));
    assert_eq!((e1, e2, e3), (Epoch::INITIAL, Epoch::INITIAL, Epoch::INITIAL));

    ctrl.topology_mut().add_to_group(p2, grp(1)).unwrap();
    ctrl.topology_mut().add_to_group(p3, grp(1)).unwrap();
    ctrl.topology_mut()
        .create_edge(p2, p1, EdgeKind::DependsOn)
        .unwrap();
    ctrl.topology_mut().link_processes(p2, p3).unwrap();

    // Advance p1 to Running, p2 to Validated, p3 to Crashed -> Restarting (Epoch 2).
    for st in [
        LifecycleState::Parsing,
        LifecycleState::Validated,
        LifecycleState::Constructed,
        LifecycleState::Active,
        LifecycleState::Running,
    ] {
        ctrl.topology_mut().transition_state(p1, st).unwrap();
    }
    for st in [LifecycleState::Parsing, LifecycleState::Validated] {
        ctrl.topology_mut().transition_state(p2, st).unwrap();
    }
    for st in [
        LifecycleState::Parsing,
        LifecycleState::Validated,
        LifecycleState::Constructed,
        LifecycleState::Active,
        LifecycleState::Running,
        LifecycleState::Crashed,
        LifecycleState::Restarting,
    ] {
        ctrl.topology_mut().transition_state(p3, st).unwrap();
    }
    assert_eq!(ctrl.topology().get_node(p3).unwrap().epoch, epoch(2));

    // Check bank selection before first commit (BankA, seq 1) and after (BankB, seq 2).
    let initial_hdr = KernelRecoveryHeader {
        magic: TOPOLOGY_HDR_MAGIC,
        active_bank: TOPOLOGY_ACTIVE_BANK_NONE,
        recovery_count: 0,
        committed_seq: 0,
        current_core_epoch: 1,
        last_fault_kind: 0,
        _reserved: 0,
    };
    assert_eq!(
        CoreController::next_inactive_bank(&initial_hdr).unwrap(),
        (TopologyBankId::BankA, 1)
    );
    assert_eq!(
        CoreController::committed_recovery_bank(&initial_hdr),
        Err(CoreError::InvalidRecoveryHeader)
    );

    let mut bank_a = Box::new([0u8; TOPOLOGY_BANK_BYTES]);
    let written = ctrl
        .serialize_to_bank(TopologyBankId::BankA, 1, epoch(1), &mut bank_a)
        .expect("serialize BankA");
    assert!(written > TOPOLOGY_BANK_HEADER_SIZE);

    let after_a = KernelRecoveryHeader {
        active_bank: TopologyBankId::BankA as u32,
        committed_seq: 1,
        recovery_count: 1,
        current_core_epoch: 2,
        last_fault_kind: FaultKind::GeneralProtection as u32,
        ..initial_hdr
    };
    assert_eq!(
        CoreController::next_inactive_bank(&after_a).unwrap(),
        (TopologyBankId::BankB, 2)
    );
    assert_eq!(
        CoreController::committed_recovery_bank(&after_a).unwrap(),
        (TopologyBankId::BankA, 1)
    );

    // Hydrate into a fresh CoreController on Epoch 2.
    let mut recovered = CoreController::with_default_policy();
    let hdr = recovered
        .hydrate_from_bank(&bank_a[..], TopologyBankId::BankA, 1)
        .expect("hydrate BankA");
    assert_eq!(hdr.bank_id, TopologyBankId::BankA as u32);
    assert_eq!(hdr.commit_seq, 1);
    assert_eq!(hdr.authoring_core_epoch, 1);
    assert_eq!(recovered.next_pid(), ctrl.next_pid());
    assert_eq!(recovered.policy_bounds(), &custom_bounds);
    assert_eq!(recovered.topology().domain_count(), 2);
    assert_eq!(recovered.topology().group_count(), 1);
    assert_eq!(recovered.topology().node_count(), 3);
    assert_eq!(recovered.topology().edge_count(), 3);
    assert_eq!(
        recovered.topology().get_node(p1),
        ctrl.topology().get_node(p1)
    );
    assert_eq!(
        recovered.topology().get_node(p2),
        ctrl.topology().get_node(p2)
    );
    assert_eq!(
        recovered.topology().get_node(p3),
        ctrl.topology().get_node(p3)
    );
    assert_eq!(
        recovered.topology().group_members(grp(1)).unwrap(),
        &[Some(p2), Some(p3)]
    );
    recovered.verify_invariants().expect("invariants valid");

    // Wrong expected bank or seq fails without mutating `recovered`.
    assert_eq!(
        recovered.hydrate_from_bank(&bank_a[..], TopologyBankId::BankB, 1),
        Err(CoreError::InvalidTopologyBank)
    );
    assert_eq!(
        recovered.hydrate_from_bank(&bank_a[..], TopologyBankId::BankA, 2),
        Err(CoreError::InvalidTopologyBank)
    );

    // 1-bit flip in authenticated header prefix [0..40] (e.g. authoring_core_epoch 1 -> 3).
    let mut bad_hdr = bank_a.clone();
    bad_hdr[24] ^= 0x02;
    assert_eq!(
        recovered.hydrate_from_bank(&bad_hdr[..], TopologyBankId::BankA, 1),
        Err(CoreError::TopologyBankIntegrityMismatch)
    );
    assert_eq!(recovered.topology().node_count(), 3);

    // 1-bit flip in payload body fails constant-time BLAKE3 check without mutating `recovered`.
    let mut bad_payload = bank_a.clone();
    bad_payload[TOPOLOGY_BANK_HEADER_SIZE + 8] ^= 0x80;
    assert_eq!(
        recovered.hydrate_from_bank(&bad_payload[..], TopologyBankId::BankA, 1),
        Err(CoreError::TopologyBankIntegrityMismatch)
    );
    assert_eq!(recovered.topology().node_count(), 3);
}

#[test]
fn reconcile_live_snapshots_covers_all_process_states_and_recovery_helpers() {
    let mut ctrl = CoreController::with_default_policy();
    ctrl.topology_mut().create_domain(dom(1), true).unwrap();

    // Create 9 nodes exercising every ProcessState + missing + epoch mismatch.
    for i in 1..=9u64 {
        let (p, _, _) = ctrl
            .begin_start_program(dom(1), budget(65_536), Some(ep(100 + i)), 1, &[])
            .unwrap();
        assert_eq!(p, pid(i));
    }

    // Set exact pre-recovery LifecycleStates:
    // p1: Validated   (kernel Constructed -> Active + ActivateProcess)
    // p2: Restarting  (Epoch 2, kernel Constructed -> Active + ActivateProcess)
    // p3: Constructed (kernel Runnable -> Running)
    // p4: Active      (kernel QuiescentAwait -> Running)
    // p5: Running     (kernel ParkedOnEndpoint -> Running)
    // p6: Running     (kernel Faulted -> kept Running; pending_kernel_event_pids)
    // p7: Running     (kernel Exited  -> kept Running; pending_kernel_event_pids)
    // p8: Running     (missing from kernel snapshot -> missing_pids)
    // p9: Running     (kernel epoch mismatch -> epoch_mismatches)
    let advance = |c: &mut CoreController, p: ProcessId, target: &[LifecycleState]| {
        for &st in target {
            c.topology_mut().transition_state(p, st).unwrap();
        }
    };
    advance(&mut ctrl, pid(1), &[LifecycleState::Parsing, LifecycleState::Validated]);
    advance(
        &mut ctrl,
        pid(2),
        &[
            LifecycleState::Parsing,
            LifecycleState::Validated,
            LifecycleState::Constructed,
            LifecycleState::Active,
            LifecycleState::Running,
            LifecycleState::Crashed,
            LifecycleState::Restarting,
        ],
    );
    advance(
        &mut ctrl,
        pid(3),
        &[
            LifecycleState::Parsing,
            LifecycleState::Validated,
            LifecycleState::Constructed,
        ],
    );
    advance(
        &mut ctrl,
        pid(4),
        &[
            LifecycleState::Parsing,
            LifecycleState::Validated,
            LifecycleState::Constructed,
            LifecycleState::Active,
        ],
    );
    for p in [pid(5), pid(6), pid(7), pid(8), pid(9)] {
        advance(
            &mut ctrl,
            p,
            &[
                LifecycleState::Parsing,
                LifecycleState::Validated,
                LifecycleState::Constructed,
                LifecycleState::Active,
                LifecycleState::Running,
            ],
        );
    }

    let snap = |p: u64, e: u64, state: ProcessState| ProcessSnapshotRecord {
        pid: pid(p),
        epoch: epoch(e),
        domain: dom(1),
        state,
        priority: 1,
        entry_endpoint: 100 + p,
    };

    let snapshots = [
        snap(1, 1, ProcessState::Constructed),
        snap(2, 2, ProcessState::Constructed),
        snap(3, 1, ProcessState::Runnable),
        snap(4, 1, ProcessState::QuiescentAwait),
        snap(5, 1, ProcessState::ParkedOnEndpoint),
        snap(6, 1, ProcessState::Faulted),
        snap(7, 1, ProcessState::Exited),
        // pid(8) omitted -> missing
        snap(9, 7, ProcessState::Running), // epoch mismatch (topo=1, kernel=7)
    ];

    let mut report = ReconcileReport::empty();
    ctrl.reconcile_live_snapshots(&snapshots, &mut report)
        .expect("reconcile");

    assert_eq!(report.activation_count, 2);
    assert_eq!(
        report.activations(),
        &[
            Some(ActivateProcess {
                pid: pid(1),
                epoch: epoch(1),
                entry_endpoint: Some(ep(101)),
            }),
            Some(ActivateProcess {
                pid: pid(2),
                epoch: epoch(2),
                entry_endpoint: Some(ep(102)),
            }),
        ]
    );
    assert_eq!(ctrl.topology().get_node(pid(1)).unwrap().state, LifecycleState::Active);
    assert_eq!(ctrl.topology().get_node(pid(2)).unwrap().state, LifecycleState::Active);

    assert_eq!(report.running_confirmed, 3);
    assert_eq!(ctrl.topology().get_node(pid(3)).unwrap().state, LifecycleState::Running);
    assert_eq!(ctrl.topology().get_node(pid(4)).unwrap().state, LifecycleState::Running);
    assert_eq!(ctrl.topology().get_node(pid(5)).unwrap().state, LifecycleState::Running);

    assert_eq!(
        report.pending_kernel_event_pids(),
        &[Some(pid(6)), Some(pid(7))]
    );
    assert_eq!(ctrl.topology().get_node(pid(6)).unwrap().state, LifecycleState::Running);
    assert_eq!(ctrl.topology().get_node(pid(7)).unwrap().state, LifecycleState::Running);

    assert_eq!(report.missing_pids(), &[Some(pid(8))]);
    assert_eq!(
        report.epoch_mismatches(),
        &[Some((pid(9), epoch(1), epoch(7)))]
    );

    // CoreRecovered event + atomic Logic rebind command helpers.
    let ev = CoreController::build_core_recovered_event(
        pid(1),
        epoch(2),
        dom(1),
        FaultKind::PageFault,
        99_000,
    );
    assert_eq!(ev.kind, PolicyEventKind::CoreRecovered);
    assert_eq!(ev.epoch, epoch(2));
    assert_eq!(ev.reason_code, FaultKind::PageFault as u32);

    let rebind = CoreController::build_logic_rebind_cmd(LogicRebindEndpoints {
        logic_pid: pid(4),
        logic_epoch: epoch(1),
        req_ep_slot: CapSlot(1),
        req_ep_id: ep(501),
        reply_ep_slot: CapSlot(2),
        reply_ep_id: ep(502),
    })
    .expect("logic rebind");
    assert_eq!(rebind.mutation_count, 2);
    assert_eq!(
        rebind.mutations[0].op,
        SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: ep(501),
            rights: EpRights::Recv,
        })
    );
    assert_eq!(
        rebind.mutations[1].op,
        SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: ep(502),
            rights: EpRights::Send,
        })
    );

    // Rejects immutable slot 0 (`HEAP`) and duplicate slots.
    assert_eq!(
        CoreController::build_logic_rebind_cmd(LogicRebindEndpoints {
            logic_pid: pid(4),
            logic_epoch: epoch(1),
            req_ep_slot: CAP_SLOT_HEAP,
            req_ep_id: ep(501),
            reply_ep_slot: CapSlot(2),
            reply_ep_id: ep(502),
        }),
        Err(CoreError::ImmutableHeapSlot)
    );
    assert_eq!(
        CoreController::build_logic_rebind_cmd(LogicRebindEndpoints {
            logic_pid: pid(4),
            logic_epoch: epoch(1),
            req_ep_slot: CapSlot(2),
            req_ep_id: ep(501),
            reply_ep_slot: CapSlot(2),
            reply_ep_id: ep(502),
        }),
        Err(CoreError::InvalidActionBatch)
    );
}

fn resign_bank_blake3(bank: &mut [u8; TOPOLOGY_BANK_BYTES]) {
    let payload_bytes = u32::from_le_bytes([bank[32], bank[33], bank[34], bank[35]]) as usize;
    let mut h = Hasher::new_derive_key(TOPOLOGY_STATE_HASH_DOMAIN);
    h.update(&bank[0..40]);
    h.update(&bank[TOPOLOGY_BANK_HEADER_SIZE..TOPOLOGY_BANK_HEADER_SIZE + payload_bytes]);
    let digest = h.finalize();
    bank[40..72].copy_from_slice(&digest);
}

#[test]
fn hydrate_from_bank_is_atomic_on_invariant_violation_and_rejects_bad_next_pid_or_priority() {
    // Source controller with 1 domain, 2 nodes, 2 edges (`p1 -> p2` DependsOn, `p2 -> p1` Link).
    let mut src = CoreController::with_default_policy();
    src.topology_mut().create_domain(dom(1), true).unwrap();
    let (p1, _, _) = src
        .begin_start_program(dom(1), budget(65_536), Some(ep(10)), 1, &[])
        .unwrap();
    let (p2, _, _) = src
        .begin_start_program(dom(1), budget(65_536), Some(ep(11)), 2, &[])
        .unwrap();
    src.topology_mut()
        .create_edge(p1, p2, EdgeKind::DependsOn)
        .unwrap();
    src.topology_mut()
        .create_edge(p2, p1, EdgeKind::Link)
        .unwrap();

    let mut valid_bank = Box::new([0u8; TOPOLOGY_BANK_BYTES]);
    src.serialize_to_bank(TopologyBankId::BankA, 1, epoch(1), &mut valid_bank)
        .expect("serialize valid bank");

    // Pre-existing populated `target` controller that MUST remain 100% untouched on every error!
    let target_bounds = CorePolicyBounds {
        max_arena_bytes: 16 * 1024 * 1024,
        max_stack_bytes: 128 * 1024,
        allow_systemv_amd64: true,
    };
    let mut target = CoreController::new(target_bounds);
    target.topology_mut().create_domain(dom(9), false).unwrap();
    let (orig_pid, _, _) = target
        .begin_start_program(dom(9), budget(131_072), Some(ep(99)), 7, &[])
        .unwrap();
    let orig_next_pid = target.next_pid();
    let orig_node = *target.topology().get_node(orig_pid).unwrap();

    let assert_target_untouched = |t: &CoreController| {
        assert_eq!(t.next_pid(), orig_next_pid);
        assert_eq!(t.policy_bounds(), &target_bounds);
        assert_eq!(t.topology().domain_count(), 1);
        assert_eq!(t.topology().node_count(), 1);
        assert_eq!(t.topology().edge_count(), 0);
        assert_eq!(t.topology().get_node(orig_pid), Some(&orig_node));
        assert!(t.verify_invariants().is_ok());
    };

    // Layout offsets in payload (`TOPOLOGY_BANK_HEADER_SIZE = 72`):
    // - Preamble: 40 B (`[0..40]`), `next_pid` at `[8..16]`
    // - Counts:   16 B (`[40..56]`)
    // - 1 Domain: 16 B (`[56..72]`)
    // - 0 Groups:  0 B
    // - 2 Nodes: 144 B (`[72..216]`), 72 B each:
    //     node[0]: pid [0..8], epoch [8..16], domain [16..24], group [24..32],
    //              state [32..36], priority [36]
    // - 2 Edges:  48 B (`[216..264]`), 24 B each:
    //     edge[0]: from [0..8], to [8..16], kind [16..20], rsv [20..24]
    //     edge[1]: starts at payload + 240, kind at payload + 256

    // (a1) Corrupted bank with `DependsOn` cycle (`edge[1].kind: Link -> DependsOn`).
    let mut cycle_bank = valid_bank.clone();
    let edge1_kind_off = TOPOLOGY_BANK_HEADER_SIZE + 240 + 16;
    cycle_bank[edge1_kind_off..edge1_kind_off + 4]
        .copy_from_slice(&(EdgeKind::DependsOn as u32).to_le_bytes());
    resign_bank_blake3(&mut cycle_bank);
    assert!(matches!(
        target.hydrate_from_bank(&cycle_bank[..], TopologyBankId::BankA, 1),
        Err(CoreError::TopologyInvariantViolation(
            InvariantViolation::DependencyCycleDetected(_)
        ))
    ));
    assert_target_untouched(&target);

    // (a2) Corrupted bank with dangling node domain (`node[0].domain = 999`).
    let mut dangling_bank = valid_bank.clone();
    let node0_dom_off = TOPOLOGY_BANK_HEADER_SIZE + 72 + 16;
    dangling_bank[node0_dom_off..node0_dom_off + 8].copy_from_slice(&999u64.to_le_bytes());
    resign_bank_blake3(&mut dangling_bank);
    assert_eq!(
        target.hydrate_from_bank(&dangling_bank[..], TopologyBankId::BankA, 1),
        Err(CoreError::TopologyInvariantViolation(
            InvariantViolation::DanglingNodeDomain {
                pid: p1,
                domain: dom(999),
            }
        ))
    );
    assert_target_untouched(&target);

    // (b1) `next_pid <= max(node.pid)` (set `next_pid = 2` while node `p2 = 2` exists).
    let mut bad_next_pid = valid_bank.clone();
    let next_pid_off = TOPOLOGY_BANK_HEADER_SIZE + 8;
    bad_next_pid[next_pid_off..next_pid_off + 8].copy_from_slice(&2u64.to_le_bytes());
    resign_bank_blake3(&mut bad_next_pid);
    assert_eq!(
        target.hydrate_from_bank(&bad_next_pid[..], TopologyBankId::BankA, 1),
        Err(CoreError::InvalidTopologyBank)
    );
    assert_target_untouched(&target);

    // (b2) `node.priority >= 64` (set `node[0].priority = 64`).
    let mut bad_prio = valid_bank.clone();
    let node0_prio_off = TOPOLOGY_BANK_HEADER_SIZE + 72 + 36;
    bad_prio[node0_prio_off] = 64;
    resign_bank_blake3(&mut bad_prio);
    assert_eq!(
        target.hydrate_from_bank(&bad_prio[..], TopologyBankId::BankA, 1),
        Err(CoreError::InvalidTopologyBank)
    );
    assert_target_untouched(&target);
}

#[test]
fn reconcile_live_snapshots_advances_loading_parsing_and_flags_missing_or_shell_regressed() {
    let mut ctrl = CoreController::with_default_policy();
    ctrl.topology_mut().create_domain(dom(1), true).unwrap();

    for i in 1..=14u64 {
        let (p, _, _) = ctrl
            .begin_start_program(dom(1), budget(65_536), Some(ep(200 + i)), 1, &[])
            .unwrap();
        assert_eq!(p, pid(i));
    }

    let advance = |c: &mut CoreController, p: ProcessId, steps: &[LifecycleState]| {
        for &st in steps {
            c.topology_mut().transition_state(p, st).unwrap();
        }
    };

    // p1: Loading,     snap Constructed  -> Active + ActivateProcess
    // p2: Parsing,     snap Constructed  -> Active + ActivateProcess
    // p3: Loading,     snap Running      -> Running + running_confirmed
    // p4: Parsing,     snap Runnable     -> Running + running_confirmed
    // p5: Loading,     snap Suspended    -> Active + running_confirmed
    // p6: Parsing,     snap Suspended    -> Active + running_confirmed
    // p7: Loading,     absent            -> missing_pids
    // p8: Parsing,     absent            -> missing_pids
    // p9: Validated,   absent            -> missing_pids
    // p10: Crashed,    absent            -> NOT in missing_pids
    // p11: Constructed, snap ShellReserved -> missing_pids (regressed)
    // p12: Active,     snap ShellReserved -> missing_pids (regressed)
    // p13: Running,    snap ShellReserved -> missing_pids (regressed)
    // p14: Loading,    snap ShellReserved -> NOT in missing_pids (normal shell)
    for p in [pid(2), pid(4), pid(6), pid(8)] {
        advance(&mut ctrl, p, &[LifecycleState::Parsing]);
    }
    advance(
        &mut ctrl,
        pid(9),
        &[LifecycleState::Parsing, LifecycleState::Validated],
    );
    advance(
        &mut ctrl,
        pid(10),
        &[
            LifecycleState::Parsing,
            LifecycleState::Validated,
            LifecycleState::Constructed,
            LifecycleState::Active,
            LifecycleState::Running,
            LifecycleState::Crashed,
        ],
    );
    advance(
        &mut ctrl,
        pid(11),
        &[
            LifecycleState::Parsing,
            LifecycleState::Validated,
            LifecycleState::Constructed,
        ],
    );
    advance(
        &mut ctrl,
        pid(12),
        &[
            LifecycleState::Parsing,
            LifecycleState::Validated,
            LifecycleState::Constructed,
            LifecycleState::Active,
        ],
    );
    advance(
        &mut ctrl,
        pid(13),
        &[
            LifecycleState::Parsing,
            LifecycleState::Validated,
            LifecycleState::Constructed,
            LifecycleState::Active,
            LifecycleState::Running,
        ],
    );

    let snap = |p: u64, state: ProcessState| ProcessSnapshotRecord {
        pid: pid(p),
        epoch: Epoch::INITIAL,
        domain: dom(1),
        state,
        priority: 1,
        entry_endpoint: 200 + p,
    };

    let snapshots = [
        snap(1, ProcessState::Constructed),
        snap(2, ProcessState::Constructed),
        snap(3, ProcessState::Running),
        snap(4, ProcessState::Runnable),
        snap(5, ProcessState::Suspended),
        snap(6, ProcessState::Suspended),
        // 7, 8, 9, 10 omitted
        snap(11, ProcessState::ShellReserved),
        snap(12, ProcessState::ShellReserved),
        snap(13, ProcessState::ShellReserved),
        snap(14, ProcessState::ShellReserved),
    ];

    let mut report = ReconcileReport::empty();
    ctrl.reconcile_live_snapshots(&snapshots, &mut report)
        .expect("reconcile pre-commit and regressed nodes");

    assert_eq!(report.activation_count, 2);
    assert_eq!(
        report.activations(),
        &[
            Some(ActivateProcess {
                pid: pid(1),
                epoch: Epoch::INITIAL,
                entry_endpoint: Some(ep(201)),
            }),
            Some(ActivateProcess {
                pid: pid(2),
                epoch: Epoch::INITIAL,
                entry_endpoint: Some(ep(202)),
            }),
        ]
    );
    assert_eq!(ctrl.topology().get_node(pid(1)).unwrap().state, LifecycleState::Active);
    assert_eq!(ctrl.topology().get_node(pid(2)).unwrap().state, LifecycleState::Active);
    assert_eq!(ctrl.topology().get_node(pid(3)).unwrap().state, LifecycleState::Running);
    assert_eq!(ctrl.topology().get_node(pid(4)).unwrap().state, LifecycleState::Running);
    assert_eq!(ctrl.topology().get_node(pid(5)).unwrap().state, LifecycleState::Active);
    assert_eq!(ctrl.topology().get_node(pid(6)).unwrap().state, LifecycleState::Active);
    assert_eq!(report.running_confirmed, 4);

    assert_eq!(
        report.missing_pids(),
        &[
            Some(pid(7)),
            Some(pid(8)),
            Some(pid(9)),
            Some(pid(11)),
            Some(pid(12)),
            Some(pid(13)),
        ]
    );
    assert_eq!(ctrl.topology().get_node(pid(14)).unwrap().state, LifecycleState::Loading);
}
