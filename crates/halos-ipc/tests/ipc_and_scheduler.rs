//! Functional, security, proactive state-0 poll, capability enforcement,
//! endpoint teardown, and exact-once fault isolation tests for `halos-ipc`.

#![no_std]
#![forbid(unsafe_code)]

use halos_abi::{
    CapSlot, Capability, DomainId, EndpointId, Epoch, ExecModel, FaultKind, FaultNotification,
    FrameRef, KernelEvent, MAX_CSPACE_SLOTS, ProcessId, Protection, RecvMode, RegionId,
    ResumeContext,
};
use halos_cap::{CSpace, CSpaceEntry, CapClass, CapError, CapSecret};
use halos_ipc::{
    BitmapRunQueue, ENDPOINT_QUEUE_CAP, EndpointTable, IpcError, KernelRuntime, MAX_PROCESSES,
    NUM_PRIORITIES, Priority, ProcessSnapshot, ProcessState, RecvOutcome, SendOutcome,
};

const SECRET: CapSecret = CapSecret::new([
    0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x0F, 0xED, 0xCB, 0xA9, 0x87, 0x65, 0x43, 0x21,
    0x19, 0x28, 0x37, 0x46, 0x55, 0x64, 0x73, 0x82, 0x91, 0xA0, 0xBF, 0xCE, 0xDD, 0xEC, 0xFB, 0x0A,
]);

fn spawn_stackless(
    rt: &mut KernelRuntime,
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainId,
    entry_ep: EndpointId,
    caps: &[Capability],
) {
    spawn_stackless_prio(rt, pid, epoch, domain, entry_ep, caps, Priority::DEFAULT);
}

fn spawn_stackless_prio(
    rt: &mut KernelRuntime,
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainId,
    entry_ep: EndpointId,
    caps: &[Capability],
    priority: Priority,
) {
    rt.create_process_shell(pid, epoch, domain, caps).unwrap();
    let frame = FrameRef {
        region: RegionId(100 + pid.0),
        offset: 64,
    };
    rt.commit_constructed(
        pid,
        epoch,
        ExecModel::Stackless { frame },
        ResumeContext::Stackless { frame },
        &[],
        &[entry_ep],
    )
    .unwrap();
    rt.activate_process_with_priority(pid, epoch, entry_ep, priority)
        .unwrap();
}

fn spawn_stackful(
    rt: &mut KernelRuntime,
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainId,
    entry_ep: EndpointId,
    caps: &[Capability],
) {
    rt.create_process_shell(pid, epoch, domain, caps).unwrap();
    let stack = RegionId(200 + pid.0);
    rt.commit_constructed(
        pid,
        epoch,
        ExecModel::Stackful { stack },
        ResumeContext::Stackful {
            stack,
            entry_ip: 0x4000_1000,
            entry_sp: 0x7FFF_F000,
        },
        &[],
        &[entry_ep],
    )
    .unwrap();
    rt.activate_process(pid, epoch, entry_ep).unwrap();
}

#[test]
fn stackless_activate_enqueues_proactive_state0_poll_before_any_message() {
    let mut rt = KernelRuntime::new(SECRET);
    let domain = DomainId(1);
    let ep = EndpointId(10);
    rt.create_endpoint(ep, domain, Epoch(1)).unwrap();

    let recv_cap = rt
        .authority()
        .mint_authority(ep.0, Epoch(1), CapClass::ENDPOINT_RECV);
    let send_cap = rt
        .authority()
        .mint_authority(ep.0, Epoch(1), CapClass::ENDPOINT_SEND);

    // Endpoint has ZERO messages before activation.
    assert!(rt.endpoints().get(ep).unwrap().is_mailbox_empty());

    // Create, construct, and activate stackless receiver.
    spawn_stackless(&mut rt, ProcessId(1), Epoch(1), domain, ep, &[recv_cap]);
    assert_eq!(
        rt.processes().get(ProcessId(1)).unwrap().state,
        ProcessState::Runnable
    );
    assert_eq!(
        rt.processes().get(ProcessId(1)).unwrap().entry_endpoint,
        Some(ep)
    );
    assert!(
        rt.processes()
            .get(ProcessId(1))
            .unwrap()
            .proactive_state0_pending
    );
    assert_eq!(rt.verify_invariants(), Ok(()));

    // Proactive state-0 poll dispatches IMMEDIATELY with zero messages on ep!
    let (pid, epoch, resume, is_proactive_state0) = rt.dispatch_next().unwrap();
    assert_eq!(pid, ProcessId(1));
    assert_eq!(epoch, Epoch(1));
    assert!(matches!(resume, ResumeContext::Stackless { .. }));
    assert!(is_proactive_state0, "first stackless poll MUST be state-0");
    assert!(
        !rt.processes()
            .get(ProcessId(1))
            .unwrap()
            .proactive_state0_pending
    );

    // Non-blocking poll on empty entry_endpoint returns WouldBlock and keeps Running.
    assert_eq!(
        rt.park_on_recv(ProcessId(1), Epoch(1), CapSlot(0), RecvMode::NonBlocking),
        Ok(RecvOutcome::WouldBlock)
    );
    assert_eq!(
        rt.processes().get(ProcessId(1)).unwrap().state,
        ProcessState::Running
    );

    // Blocking recv on empty entry_endpoint parks the process on `ep`.
    assert_eq!(
        rt.park_on_recv(ProcessId(1), Epoch(1), CapSlot(0), RecvMode::Blocking),
        Ok(RecvOutcome::Parked)
    );
    assert_eq!(
        rt.processes().get(ProcessId(1)).unwrap().state,
        ProcessState::ParkedOnEndpoint(ep)
    );
    assert_eq!(rt.endpoints().get(ep).unwrap().waiter_count(), 1);
    assert_eq!(rt.verify_invariants(), Ok(()));

    // Spawn a sender process and dispatch it.
    spawn_stackful(&mut rt, ProcessId(2), Epoch(1), domain, ep, &[send_cap]);
    let (spid, sepoch, sresume, s_proactive) = rt.dispatch_next().unwrap();
    assert_eq!((spid, sepoch), (ProcessId(2), Epoch(1)));
    assert!(matches!(sresume, ResumeContext::Stackful { .. }));
    assert!(!s_proactive, "stackful arms do NOT get proactive state-0");

    // Capability-validated send wakes the parked stackless receiver directly!
    let outcome = rt
        .send_message(ProcessId(2), Epoch(1), CapSlot(0), 0xCAFE, b"hello-halos")
        .unwrap();
    match outcome {
        SendOutcome::DeliveredToWaiter {
            woken_pid,
            woken_epoch,
            msg,
        } => {
            assert_eq!(woken_pid, ProcessId(1));
            assert_eq!(woken_epoch, Epoch(1));
            assert_eq!(msg.sender_pid, ProcessId(2));
            assert_eq!(msg.sender_epoch, Epoch(1));
            assert_eq!(msg.tag, 0xCAFE);
            assert_eq!(msg.payload(), b"hello-halos");
        }
        other => panic!("expected DeliveredToWaiter, got {other:?}"),
    }
    assert_eq!(
        rt.processes().get(ProcessId(1)).unwrap().state,
        ProcessState::Runnable
    );
    assert_eq!(rt.endpoints().get(ep).unwrap().waiter_count(), 0);
    assert_eq!(rt.verify_invariants(), Ok(()));

    // Next dispatch resumes ProcessId(1) with is_proactive_state0 == false and
    // its delivered copy-only message intact.
    let (rpid, repoch, _, r_proactive) = rt.dispatch_next().unwrap();
    assert_eq!((rpid, repoch), (ProcessId(1), Epoch(1)));
    assert!(!r_proactive);
    let msg = rt
        .take_delivered_message(ProcessId(1), Epoch(1))
        .unwrap()
        .expect("delivered message must be present");
    assert_eq!(msg.tag, 0xCAFE);
    assert_eq!(msg.payload(), b"hello-halos");
    assert_eq!(
        rt.take_delivered_message(ProcessId(1), Epoch(1)).unwrap(),
        None
    );
    assert_eq!(rt.verify_invariants(), Ok(()));
}

#[test]
fn bitmap_priority_selection_and_fifo_waiter_wakeup() {
    let mut rt = KernelRuntime::new(SECRET);
    let domain = DomainId(1);
    let ep = EndpointId(5);
    rt.create_endpoint(ep, domain, Epoch(1)).unwrap();

    let recv_cap = rt
        .authority()
        .mint_authority(ep.0, Epoch(1), CapClass::ENDPOINT_RECV);
    let send_cap = rt
        .authority()
        .mint_authority(ep.0, Epoch(1), CapClass::ENDPOINT_SEND);

    // Enqueue 4 runnable processes with explicit priorities:
    // PID 1 (prio 20), PID 2 (prio 50), PID 3 (prio 5), PID 4 (prio 20).
    let prio_for = |id: u64| match id {
        3 => Priority::new(5).unwrap(),
        1 | 4 => Priority::new(20).unwrap(),
        2 => Priority::new(50).unwrap(),
        _ => Priority::DEFAULT,
    };
    for id in 1..=4u64 {
        spawn_stackless_prio(
            &mut rt,
            ProcessId(id),
            Epoch(1),
            domain,
            ep,
            &[recv_cap],
            prio_for(id),
        );
    }

    // Strict O(1) bitmap selection: PID 3 (5), then FIFO within prio 20 -> PID 1, PID 4, then PID 2 (50).
    let order = [
        rt.dispatch_next().unwrap().0,
        rt.dispatch_next().unwrap().0,
        rt.dispatch_next().unwrap().0,
        rt.dispatch_next().unwrap().0,
    ];
    assert_eq!(
        order,
        [ProcessId(3), ProcessId(1), ProcessId(4), ProcessId(2)]
    );

    // Park them on `ep` in order: 2, 4, 1, 3.
    for id in [2u64, 4, 1, 3] {
        assert_eq!(
            rt.park_on_recv(ProcessId(id), Epoch(1), CapSlot(0), RecvMode::Blocking),
            Ok(RecvOutcome::Parked)
        );
    }

    // Spawn sender PID 10.
    spawn_stackful(&mut rt, ProcessId(10), Epoch(1), domain, ep, &[send_cap]);
    assert_eq!(rt.dispatch_next().unwrap().0, ProcessId(10));

    // Waiter wakeups use deterministic (Priority, enqueue_seq):
    // PID 3 (prio 5) wakes first; PID 4 & PID 1 tie at prio 20, and PID 4
    // parked BEFORE PID 1 so FIFO enqueue_seq wakes PID 4 before PID 1;
    // PID 2 (prio 50) wakes last!
    let mut woken = [ProcessId(0); 4];
    for slot in &mut woken {
        match rt
            .send_message(ProcessId(10), Epoch(1), CapSlot(0), 1, b"wake")
            .unwrap()
        {
            SendOutcome::DeliveredToWaiter { woken_pid, .. } => *slot = woken_pid,
            other => panic!("expected wakeup, got {other:?}"),
        }
    }
    assert_eq!(
        woken,
        [ProcessId(3), ProcessId(4), ProcessId(1), ProcessId(2)]
    );

    // Promote a parked waiter in-place via set_priority and verify wakeup order updates!
    for id in [2u64, 1] {
        // Dispatch and re-park PID 1 (prio 20) and PID 2 (prio 50)
        assert!(rt.dispatch_next().is_some());
        let _ = id;
    }
    // Drain remaining runnable (4 and 3)
    while rt.dispatch_next().is_some() {}
    rt.park_on_recv(ProcessId(1), Epoch(1), CapSlot(0), RecvMode::Blocking)
        .unwrap();
    rt.park_on_recv(ProcessId(2), Epoch(1), CapSlot(0), RecvMode::Blocking)
        .unwrap();
    // Promote PID 2 from 50 -> HIGHEST (0) while parked!
    rt.set_priority(ProcessId(2), Epoch(1), Priority::HIGHEST)
        .unwrap();
    assert_eq!(rt.verify_invariants(), Ok(()));
    match rt
        .send_message(ProcessId(10), Epoch(1), CapSlot(0), 2, b"promo")
        .unwrap()
    {
        SendOutcome::DeliveredToWaiter { woken_pid, .. } => assert_eq!(woken_pid, ProcessId(2)),
        other => panic!("expected PID 2 wakeup, got {other:?}"),
    }
    assert_eq!(rt.verify_invariants(), Ok(()));
}

#[test]
fn bitmap_run_queue_all_64_priorities_round_robin_reprioritize_and_o1_removal() {
    // 1. Standalone BitmapRunQueue: all 64 priority levels + O(1) unlink (head, middle, tail).
    let mut rq = BitmapRunQueue::new();
    let mut level_to_slot = [0usize; NUM_PRIORITIES];
    for step in 0..NUM_PRIORITIES {
        // Insert in scrambled order: (step * 17 + 5) % 64 covers every 0..64 bijectively.
        let level = ((step * 17 + 5) % NUM_PRIORITIES) as u8;
        let prio = Priority::new(level).unwrap();
        rq.enqueue(step, prio).unwrap();
        level_to_slot[level as usize] = step;
    }
    assert_eq!(rq.len(), NUM_PRIORITIES);
    assert_eq!(rq.bitmap(), u64::MAX);
    assert_eq!(rq.highest_priority(), Some(Priority::HIGHEST));
    assert_eq!(rq.verify_invariants(), Ok(()));

    // Duplicate slot and out-of-range slot are rejected cleanly.
    assert_eq!(
        rq.enqueue(0, Priority::HIGHEST),
        Err(IpcError::ProcessAlreadyExists)
    );
    assert_eq!(
        rq.enqueue(MAX_PROCESSES, Priority::HIGHEST),
        Err(IpcError::RunQueueFull)
    );

    // Dequeue pops strictly in ascending numeric priority order 0..=63.
    for expected in 0..NUM_PRIORITIES as u8 {
        assert_eq!(rq.highest_priority(), Priority::new(expected));
        let entry = rq.dequeue().unwrap();
        assert_eq!(entry.priority.as_u8(), expected);
        assert_eq!(entry.slot, level_to_slot[expected as usize]);
    }
    assert!(rq.is_empty());
    assert_eq!(rq.bitmap(), 0);
    assert_eq!(rq.dequeue(), None);
    assert_eq!(rq.verify_invariants(), Ok(()));

    // 2. KernelRuntime: strict FIFO round-robin on yield_running within one priority level.
    let mut rt = KernelRuntime::new(SECRET);
    let dom = DomainId(1);
    let ep = EndpointId(1);
    rt.create_endpoint(ep, dom, Epoch(1)).unwrap();
    let p10 = Priority::new(10).unwrap();

    for id in 1..=3u64 {
        spawn_stackless_prio(&mut rt, ProcessId(id), Epoch(1), dom, ep, &[], p10);
    }
    assert_eq!(rt.run_queue().bitmap(), 1u64 << 10);

    // Two full round-robin rotations: 1 -> 2 -> 3 -> 1 -> 2 -> 3.
    for expected in [1u64, 2, 3, 1, 2, 3] {
        let (pid, epoch, _, _) = rt.dispatch_next().unwrap();
        assert_eq!(pid, ProcessId(expected));
        rt.yield_running(pid, epoch).unwrap();
        assert_eq!(rt.verify_invariants(), Ok(()));
    }

    // 3. O(1) set_priority promotion & demotion while Runnable.
    // Current queue at prio 10 is [1, 2, 3].
    // Promote PID 3 -> prio 2 (moves to front of global dispatch).
    rt.set_priority(ProcessId(3), Epoch(1), Priority::new(2).unwrap())
        .unwrap();
    // Demote PID 1 -> prio 40.
    rt.set_priority(ProcessId(1), Epoch(1), Priority::new(40).unwrap())
        .unwrap();
    assert_eq!(rt.run_queue().bitmap(), (1u64 << 2) | (1u64 << 10) | (1u64 << 40));
    assert_eq!(rt.verify_invariants(), Ok(()));

    assert_eq!(rt.dispatch_next().unwrap().0, ProcessId(3));
    assert_eq!(rt.dispatch_next().unwrap().0, ProcessId(2));
    assert_eq!(rt.dispatch_next().unwrap().0, ProcessId(1));
    assert_eq!(rt.run_queue().bitmap(), 0);

    // 4. O(1) removal on suspend_process (head), report_fault (middle), destroy_process (tail)
    //    within a 5-element shared priority queue [10, 11, 12, 13, 14].
    let p25 = Priority::new(25).unwrap();
    for id in 10..=14u64 {
        spawn_stackless_prio(&mut rt, ProcessId(id), Epoch(1), dom, ep, &[], p25);
    }
    assert_eq!(rt.run_queue().len(), 5);

    // Remove head (10) via suspend_process.
    rt.suspend_process(ProcessId(10), Epoch(1)).unwrap();
    assert_eq!(rt.verify_invariants(), Ok(()));

    // Remove middle (12) via report_fault.
    rt.report_fault(ProcessId(12), Epoch(1), FaultKind::PageFault, 0x1000, 1)
        .unwrap();
    // Faulted process rejects set_priority.
    assert_eq!(
        rt.set_priority(ProcessId(12), Epoch(1), Priority::HIGHEST),
        Err(IpcError::InvalidStateTransition)
    );
    assert_eq!(rt.verify_invariants(), Ok(()));

    // Remove tail (14) via destroy_process.
    rt.destroy_process(ProcessId(14), Epoch(1)).unwrap();
    assert_eq!(rt.verify_invariants(), Ok(()));

    // Remaining FIFO order must be [11, 13], then bitmap bit 25 clears!
    assert_eq!(rt.dispatch_next().unwrap().0, ProcessId(11));
    assert_eq!(rt.dispatch_next().unwrap().0, ProcessId(13));
    assert_eq!(rt.run_queue().bitmap(), 0);
    assert_eq!(rt.dispatch_next(), None);

    // Resume suspended PID 10 -> re-enqueued at its preserved priority 25.
    rt.resume_suspended(ProcessId(10), Epoch(1)).unwrap();
    assert_eq!(rt.run_queue().highest_priority(), Some(p25));
    assert_eq!(rt.dispatch_next().unwrap().0, ProcessId(10));
    assert_eq!(rt.verify_invariants(), Ok(()));
}

#[test]
fn process_snapshot_and_cspace_rebind_seams() {
    let mut rt = KernelRuntime::new(SECRET);
    let dom = DomainId(3);
    let ep = EndpointId(9);
    rt.create_endpoint(ep, dom, Epoch(1)).unwrap();

    let send_cap = rt
        .authority()
        .mint_authority(ep.0, Epoch(1), CapClass::ENDPOINT_SEND);
    let recv_cap = rt
        .authority()
        .mint_authority(ep.0, Epoch(1), CapClass::ENDPOINT_RECV);
    let forged = Capability(send_cap.0 ^ (1u128 << 100));

    let p4 = Priority::new(4).unwrap();
    let p60 = Priority::new(60).unwrap();
    spawn_stackless_prio(&mut rt, ProcessId(1), Epoch(1), dom, ep, &[send_cap], p4);
    spawn_stackless_prio(&mut rt, ProcessId(2), Epoch(1), dom, ep, &[recv_cap], p60);
    spawn_stackless(&mut rt, ProcessId(3), Epoch(1), dom, ep, &[]);
    rt.destroy_process(ProcessId(3), Epoch(1)).unwrap();

    // Snapshot excludes Destroyed PID 3 and captures live metadata.
    let mut snaps = [ProcessSnapshot {
        pid: ProcessId(0),
        epoch: Epoch::INITIAL,
        domain: DomainId(0),
        state: ProcessState::Destroyed,
        priority: Priority::DEFAULT,
        entry_endpoint: None,
    }; 8];
    let n = rt.snapshot_processes(&mut snaps);
    assert_eq!(n, 2);
    assert_eq!(snaps[0].pid, ProcessId(1));
    assert_eq!(snaps[0].priority, p4);
    assert_eq!(snaps[0].state, ProcessState::Runnable);
    assert_eq!(snaps[0].entry_endpoint, Some(ep));
    assert_eq!(snaps[1].pid, ProcessId(2));
    assert_eq!(snaps[1].priority, p60);

    // Bounded output slice truncates cleanly without panic.
    let mut small = [snaps[0]; 1];
    assert_eq!(rt.snapshot_processes(&mut small), 1);

    // cspace / cspace_mut share the single authoritative CSpace.
    assert_eq!(rt.cspace(ProcessId(1), Epoch(1)).unwrap().len(), 1);
    assert_eq!(
        rt.cspace(ProcessId(1), Epoch(99)).err(),
        Some(IpcError::StaleEpoch)
    );
    rt.cspace_mut(ProcessId(1), Epoch(1))
        .unwrap()
        .insert_at(CapSlot(7), CSpaceEntry::authority(recv_cap))
        .unwrap();
    assert_eq!(rt.cspace(ProcessId(1), Epoch(1)).unwrap().len(), 2);

    // rebind_process_cspace rejects forged caps atomically without clobbering existing CSpace.
    let mut bad_cspace = CSpace::new();
    bad_cspace
        .insert_at(CapSlot(5), CSpaceEntry::authority(forged))
        .unwrap();
    assert_eq!(
        rt.rebind_process_cspace(ProcessId(1), Epoch(1), &bad_cspace),
        Err(IpcError::Cap(CapError::InvalidMac))
    );
    assert_eq!(rt.cspace(ProcessId(1), Epoch(1)).unwrap().len(), 2);

    // Valid rebind_process_cspace preserves explicit slot index 12.
    let mut good_cspace = CSpace::new();
    good_cspace
        .insert_at(CapSlot(12), CSpaceEntry::authority(send_cap))
        .unwrap();
    assert_eq!(
        rt.rebind_process_cspace(ProcessId(1), Epoch(1), &good_cspace),
        Ok(1)
    );
    assert!(
        rt.cspace(ProcessId(1), Epoch(1))
            .unwrap()
            .get(CapSlot(12))
            .is_ok()
    );
    assert_eq!(rt.verify_invariants(), Ok(()));
}

#[test]
fn capability_enforcement_wrong_slot_forged_stale_rights_and_cross_domain() {
    let mut rt = KernelRuntime::new(SECRET);
    let dom1 = DomainId(1);
    let dom2 = DomainId(2);
    let ep1 = EndpointId(1);
    rt.create_endpoint(ep1, dom1, Epoch(1)).unwrap();

    let send_only = rt
        .authority()
        .mint_authority(ep1.0, Epoch(1), CapClass::ENDPOINT_SEND);
    let recv_only = rt
        .authority()
        .mint_authority(ep1.0, Epoch(1), CapClass::ENDPOINT_RECV);
    let mem_cap = rt
        .authority()
        .mint_memory(RegionId(ep1.0), Epoch(1), Protection::ReadWrite);
    let forged = Capability(send_only.0 ^ (1u128 << 110));

    // Forged capability is rejected atomically at process creation and rebind!
    assert_eq!(
        rt.create_process_shell(ProcessId(99), Epoch(1), dom1, &[forged]),
        Err(IpcError::Cap(CapError::InvalidMac))
    );
    assert!(rt.processes().get(ProcessId(99)).is_none());

    // Direct EndpointTable test with a manually-injected forged cap in CSpace.
    {
        let mut table = EndpointTable::new();
        table.create_endpoint(ep1, dom1, Epoch(1)).unwrap();
        let mut forged_cspace = CSpace::new();
        forged_cspace.insert(CSpaceEntry::authority(forged)).unwrap();
        let caller = halos_ipc::IpcCaller {
            cspace: &forged_cspace,
            domain: dom1,
            pid: ProcessId(1),
            epoch: Epoch(1),
            priority: Priority::DEFAULT,
        };
        assert_eq!(
            table.send(rt.authority(), caller, CapSlot(0), 1, b"x"),
            Err(IpcError::Cap(CapError::InvalidMac))
        );
        assert_eq!(
            table.recv(rt.authority(), caller, CapSlot(0), RecvMode::NonBlocking),
            Err(IpcError::Cap(CapError::InvalidMac))
        );
    }

    // Install: slot 0 = send_only, slot 1 = recv_only, slot 2 = mem_cap.
    spawn_stackless(
        &mut rt,
        ProcessId(1),
        Epoch(1),
        dom1,
        ep1,
        &[send_only, recv_only, mem_cap],
    );
    rt.dispatch_next().unwrap();

    // Wrong slot: out-of-range, empty, and memory-cap kind mismatch.
    assert_eq!(
        rt.send_message(
            ProcessId(1),
            Epoch(1),
            CapSlot(MAX_CSPACE_SLOTS as u32),
            1,
            b"a",
        ),
        Err(IpcError::Cap(CapError::InvalidSlot))
    );
    assert_eq!(
        rt.send_message(ProcessId(1), Epoch(1), CapSlot(5), 1, b"a"),
        Err(IpcError::Cap(CapError::SlotEmpty))
    );
    assert_eq!(
        rt.send_message(ProcessId(1), Epoch(1), CapSlot(2), 1, b"a"),
        Err(IpcError::Cap(CapError::KindMismatch))
    );

    // Missing ENDPOINT_SEND on recv_only slot, and missing ENDPOINT_RECV on send_only slot.
    assert_eq!(
        rt.send_message(ProcessId(1), Epoch(1), CapSlot(1), 1, b"a"),
        Err(IpcError::Cap(CapError::InsufficientRights))
    );
    assert_eq!(
        rt.park_on_recv(ProcessId(1), Epoch(1), CapSlot(0), RecvMode::NonBlocking),
        Err(IpcError::Cap(CapError::InsufficientRights))
    );

    // Cross-domain rejection: process in dom2 holding validly-MAC'd ep1 send/recv caps.
    spawn_stackless(
        &mut rt,
        ProcessId(2),
        Epoch(1),
        dom2,
        ep1,
        &[send_only, recv_only],
    );
    rt.dispatch_next().unwrap();
    assert_eq!(
        rt.send_message(ProcessId(2), Epoch(1), CapSlot(0), 1, b"x"),
        Err(IpcError::CrossDomainDenied)
    );
    assert_eq!(
        rt.park_on_recv(ProcessId(2), Epoch(1), CapSlot(1), RecvMode::NonBlocking),
        Err(IpcError::CrossDomainDenied)
    );

    // Stale endpoint epoch + in-place rebind_capabilities!
    rt.close_endpoint(ep1).unwrap();
    // Reopening with same/lower epoch fails StaleEpoch.
    assert_eq!(
        rt.create_endpoint(ep1, dom1, Epoch(1)),
        Err(IpcError::StaleEpoch)
    );
    rt.create_endpoint(ep1, dom1, Epoch(2)).unwrap();

    // Process 1's slot 0 still holds Epoch(1) cap -> rejected as StaleEpoch!
    assert_eq!(
        rt.send_message(ProcessId(1), Epoch(1), CapSlot(0), 1, b"old"),
        Err(IpcError::Cap(CapError::StaleEpoch))
    );

    // Rebinding with a forged cap fails atomically without mutating CSpace.
    assert_eq!(
        rt.rebind_capabilities(ProcessId(1), Epoch(1), &[forged]),
        Err(IpcError::Cap(CapError::InvalidMac))
    );
    // Rebinding with stale process epoch fails StaleEpoch.
    let send_ep2 = rt
        .authority()
        .mint_authority(ep1.0, Epoch(2), CapClass::ENDPOINT_SEND);
    let recv_ep2 = rt
        .authority()
        .mint_authority(ep1.0, Epoch(2), CapClass::ENDPOINT_RECV);
    assert_eq!(
        rt.rebind_capabilities(ProcessId(1), Epoch(99), &[send_ep2, recv_ep2]),
        Err(IpcError::StaleEpoch)
    );

    // Valid in-place rebind updates slot 0 and slot 1 under current process epoch!
    assert_eq!(
        rt.rebind_capabilities(ProcessId(1), Epoch(1), &[send_ep2, recv_ep2]),
        Ok(2)
    );
    // Same slot 0 now works under Epoch(2) with zero user-memory fix-up!
    assert_eq!(
        rt.send_message(ProcessId(1), Epoch(1), CapSlot(0), 7, b"fresh"),
        Ok(SendOutcome::Enqueued { queued_len: 1 })
    );
    match rt
        .park_on_recv(ProcessId(1), Epoch(1), CapSlot(1), RecvMode::NonBlocking)
        .unwrap()
    {
        RecvOutcome::Message(m) => {
            assert_eq!(m.tag, 7);
            assert_eq!(m.payload(), b"fresh");
        }
        other => panic!("expected Message, got {other:?}"),
    }

    // Destroy process 1 -> stale epoch reuse is rejected; strictly newer epoch succeeds.
    rt.destroy_process(ProcessId(1), Epoch(1)).unwrap();
    assert_eq!(
        rt.send_message(ProcessId(1), Epoch(1), CapSlot(0), 1, b"dead"),
        Err(IpcError::ProcessNotFound)
    );
    assert_eq!(
        rt.create_process_shell(ProcessId(1), Epoch(1), dom1, &[send_ep2]),
        Err(IpcError::StaleEpoch)
    );
    spawn_stackless(&mut rt, ProcessId(1), Epoch(2), dom1, ep1, &[send_ep2]);
    // Trying to dispatch/operate with old Epoch(1) fails StaleEpoch.
    assert_eq!(
        rt.suspend_process(ProcessId(1), Epoch(1)),
        Err(IpcError::StaleEpoch)
    );
    assert_eq!(rt.verify_invariants(), Ok(()));
}

#[test]
fn mailbox_ring_capacity_and_domain_teardown_evicts_all_waiters() {
    let mut rt = KernelRuntime::new(SECRET);
    let dom = DomainId(7);
    let ep_a = EndpointId(1);
    let ep_b = EndpointId(2);
    rt.create_endpoint(ep_a, dom, Epoch(1)).unwrap();
    rt.create_endpoint(ep_b, dom, Epoch(1)).unwrap();

    let send_a = rt
        .authority()
        .mint_authority(ep_a.0, Epoch(1), CapClass::ENDPOINT_SEND);
    let recv_a = rt
        .authority()
        .mint_authority(ep_a.0, Epoch(1), CapClass::ENDPOINT_RECV);
    let recv_b = rt
        .authority()
        .mint_authority(ep_b.0, Epoch(1), CapClass::ENDPOINT_RECV);

    // Fill ep_a mailbox to ENDPOINT_QUEUE_CAP (8).
    spawn_stackful(&mut rt, ProcessId(1), Epoch(1), dom, ep_a, &[send_a, recv_a]);
    rt.dispatch_next().unwrap();
    for i in 0..ENDPOINT_QUEUE_CAP {
        assert_eq!(
            rt.send_message(ProcessId(1), Epoch(1), CapSlot(0), i as u32, &[i as u8]),
            Ok(SendOutcome::Enqueued { queued_len: i + 1 })
        );
    }
    assert_eq!(
        rt.send_message(ProcessId(1), Epoch(1), CapSlot(0), 99, b"full"),
        Err(IpcError::MailboxFull)
    );
    // Drain oldest 8 FIFO.
    for i in 0..ENDPOINT_QUEUE_CAP {
        match rt
            .park_on_recv(ProcessId(1), Epoch(1), CapSlot(1), RecvMode::NonBlocking)
            .unwrap()
        {
            RecvOutcome::Message(m) => {
                assert_eq!(m.tag, i as u32);
                assert_eq!(m.payload(), &[i as u8]);
            }
            other => panic!("expected message {i}, got {other:?}"),
        }
    }

    // Park 2 waiters on ep_a and 2 waiters on ep_b.
    for (pid, cap, ep) in [
        (ProcessId(10), recv_a, ep_a),
        (ProcessId(11), recv_a, ep_a),
        (ProcessId(12), recv_b, ep_b),
        (ProcessId(13), recv_b, ep_b),
    ] {
        spawn_stackless(&mut rt, pid, Epoch(1), dom, ep, &[cap]);
        assert_eq!(rt.dispatch_next().unwrap().0, pid);
        assert_eq!(
            rt.park_on_recv(pid, Epoch(1), CapSlot(0), RecvMode::Blocking),
            Ok(RecvOutcome::Parked)
        );
    }
    assert_eq!(rt.endpoints().active_waiter_count(), 4);
    assert_eq!(rt.verify_invariants(), Ok(()));

    // Teardown all endpoints in dom -> evicts all 4 waiters back to Runnable!
    let evicted = rt.teardown_domain_endpoints(dom);
    assert_eq!(evicted.len(), 4);
    assert_eq!(rt.endpoints().active_waiter_count(), 0);
    assert_eq!(rt.endpoints().open_count(), 0);
    assert_eq!(rt.run_queue().len(), 4);
    for id in 10..=13u64 {
        assert_eq!(
            rt.processes().get(ProcessId(id)).unwrap().state,
            ProcessState::Runnable
        );
    }
    assert_eq!(rt.verify_invariants(), Ok(()));
}

#[test]
fn fault_isolation_purges_queues_preserves_metadata_and_emits_exact_once_event() {
    let mut rt = KernelRuntime::new(SECRET);
    let dom = DomainId(1);
    let ep = EndpointId(42);
    rt.create_endpoint(ep, dom, Epoch(1)).unwrap();

    let recv_cap = rt
        .authority()
        .mint_authority(ep.0, Epoch(1), CapClass::ENDPOINT_RECV);

    // 1. Fault a PARKED process -> immediately evicted from endpoint wait queue!
    spawn_stackless(&mut rt, ProcessId(1), Epoch(1), dom, ep, &[recv_cap]);
    rt.dispatch_next().unwrap();
    rt.park_on_recv(ProcessId(1), Epoch(1), CapSlot(0), RecvMode::Blocking)
        .unwrap();
    assert_eq!(rt.endpoints().active_waiter_count(), 1);

    let f1 = rt
        .report_fault(
            ProcessId(1),
            Epoch(1),
            FaultKind::CapabilityViolation,
            0xDEAD_0001,
            1000,
        )
        .unwrap();
    assert_eq!(
        f1,
        FaultNotification {
            pid: ProcessId(1),
            epoch: Epoch(1),
            fault: FaultKind::CapabilityViolation,
            instruction_pointer: 0xDEAD_0001,
            timestamp: 1000,
        }
    );
    assert_eq!(rt.endpoints().active_waiter_count(), 0);
    assert_eq!(rt.endpoints().get(ep).unwrap().waiter_count(), 0);
    let p1 = rt.processes().get(ProcessId(1)).unwrap();
    assert_eq!(p1.state, ProcessState::Faulted);
    assert!(p1.exec.is_some(), "address-space metadata preserved");
    assert!(p1.resume.is_some(), "resume metadata preserved");
    assert_eq!(p1.cspace.len(), 1, "CSpace preserved for inspection");

    // Duplicate fault on already-Faulted process is rejected & emits NO second event!
    assert_eq!(
        rt.report_fault(
            ProcessId(1),
            Epoch(1),
            FaultKind::PageFault,
            0xDEAD_0002,
            1001,
        ),
        Err(IpcError::AlreadyFaulted)
    );
    assert_eq!(rt.pending_event_count(), 1);
    assert_eq!(rt.pop_kernel_event(), Some(KernelEvent::Fault(f1)));
    assert_eq!(rt.pop_kernel_event(), None);
    assert_eq!(rt.verify_invariants(), Ok(()));

    // 2. Fault a RUNNABLE process -> immediately purged from RunQueue so it can
    //    never be dispatched!
    spawn_stackless(&mut rt, ProcessId(2), Epoch(1), dom, ep, &[recv_cap]);
    assert_eq!(rt.run_queue().len(), 1);

    let f2 = rt
        .report_fault(
            ProcessId(2),
            Epoch(1),
            FaultKind::PageFault,
            0xDEAD_0003,
            2000,
        )
        .unwrap();
    assert_eq!(rt.run_queue().len(), 0);
    assert_eq!(rt.dispatch_next(), None);
    assert_eq!(rt.pop_kernel_event(), Some(KernelEvent::Fault(f2)));
    assert_eq!(rt.pop_kernel_event(), None);

    // Faulted process cannot execute syscalls.
    assert_eq!(
        rt.park_on_recv(ProcessId(2), Epoch(1), CapSlot(0), RecvMode::NonBlocking),
        Err(IpcError::InvalidStateTransition)
    );
    assert_eq!(rt.verify_invariants(), Ok(()));

    // Destroy faulted process -> clears CSpace and allows fresh epoch reuse.
    rt.destroy_process(ProcessId(1), Epoch(1)).unwrap();
    rt.destroy_process(ProcessId(2), Epoch(1)).unwrap();
    assert_eq!(rt.processes().live_count(), 0);
    assert_eq!(rt.verify_invariants(), Ok(()));
}

#[test]
fn exec_model_mismatch_and_invalid_transitions_rejected() {
    let mut rt = KernelRuntime::new(SECRET);
    let dom = DomainId(1);
    let ep = EndpointId(1);
    rt.create_endpoint(ep, dom, Epoch(1)).unwrap();
    rt.create_process_shell(ProcessId(1), Epoch(1), dom, &[])
        .unwrap();

    // Cannot activate before construction.
    assert_eq!(
        rt.activate_process(ProcessId(1), Epoch(1), ep),
        Err(IpcError::InvalidStateTransition)
    );

    // Mixed Stackless ExecModel + Stackful ResumeContext is forbidden.
    let frame = FrameRef {
        region: RegionId(1),
        offset: 0,
    };
    assert_eq!(
        rt.commit_constructed(
            ProcessId(1),
            Epoch(1),
            ExecModel::Stackless { frame },
            ResumeContext::Stackful {
                stack: RegionId(2),
                entry_ip: 0x1000,
                entry_sp: 0x2000,
            },
            &[],
            &[],
        ),
        Err(IpcError::ExecModelMismatch)
    );
    assert_eq!(
        rt.processes().get(ProcessId(1)).unwrap().state,
        ProcessState::ShellReserved
    );
    assert_eq!(rt.verify_invariants(), Ok(()));
}

#[test]
fn report_fault_isolates_when_event_queue_full_and_activate_preserves_priority() {
    let mut rt = KernelRuntime::new(SECRET);
    let new_secret = CapSecret::new([0x77u8; 32]);
    // Reseeding succeeds while completely idle.
    assert_eq!(rt.reseed_secret(new_secret.clone()), Ok(()));

    let dom = DomainId(1);
    let ep = EndpointId(1);
    rt.create_endpoint(ep, dom, Epoch(1)).unwrap();
    // Reseeding is rejected once an endpoint is open.
    assert_eq!(
        rt.reseed_secret(SECRET),
        Err(IpcError::InvalidStateTransition)
    );

    // Pre-activation set_priority must NOT be clobbered by activate_process!
    let pid = ProcessId(1);
    rt.create_process_shell(pid, Epoch(1), dom, &[]).unwrap();
    let high = Priority::new(5).unwrap();
    rt.set_priority(pid, Epoch(1), high).unwrap();
    {
        let (auth, cs) = rt.authority_and_cspace_mut(pid, Epoch(1)).unwrap();
        let cap = auth.mint_authority(ep.0, Epoch(1), CapClass::ENDPOINT_RECV);
        cs.insert(CSpaceEntry::authority(cap)).unwrap();
    }
    let frame = FrameRef {
        region: RegionId(1),
        offset: 0,
    };
    rt.commit_constructed(
        pid,
        Epoch(1),
        ExecModel::Stackless { frame },
        ResumeContext::Stackless { frame },
        &[],
        &[ep],
    )
    .unwrap();
    rt.activate_process(pid, Epoch(1), ep).unwrap();
    assert_eq!(rt.processes().get(pid).unwrap().priority, high);
    assert_eq!(rt.run_queue().highest_priority(), Some(high));
    assert_eq!(rt.verify_invariants(), Ok(()));

    // Fill the 128-entry KernelEventQueue completely by faulting & destroying 128 epochs.
    rt.destroy_process(pid, Epoch(1)).unwrap();
    for g in 2..=(halos_ipc::KERNEL_EVENT_QUEUE_CAP as u64 + 1) {
        let ep_gen = Epoch(g);
        spawn_stackless(&mut rt, pid, ep_gen, dom, ep, &[]);
        rt.report_fault(pid, ep_gen, FaultKind::PageFault, 0x1000, g)
            .unwrap();
        rt.destroy_process(pid, ep_gen).unwrap();
    }
    assert_eq!(rt.pending_event_count(), halos_ipc::KERNEL_EVENT_QUEUE_CAP);

    // Next fault sees a full event queue, yet MUST still isolate & halt the process immediately!
    let overflow_epoch = Epoch(halos_ipc::KERNEL_EVENT_QUEUE_CAP as u64 + 2);
    spawn_stackless(&mut rt, pid, overflow_epoch, dom, ep, &[]);
    assert_eq!(
        rt.report_fault(pid, overflow_epoch, FaultKind::PageFault, 0xDEAD, 999),
        Err(IpcError::EventQueueFull)
    );
    let p = rt.processes().get(pid).unwrap();
    assert_eq!(p.state, ProcessState::Faulted);
    assert!(p.last_fault().is_some());
    assert!(rt.run_queue().is_empty());
    assert_eq!(rt.dispatch_next(), None);
    assert_eq!(rt.verify_invariants(), Ok(()));
}
