//! Exhaustive unit tests for wait-free `Endpoint.irq_pending_bits`,
//! `KernelRuntime::signal_endpoint_irq`, two-pass validation-before-drain
//! `EndpointWait` / `PollPark`, `PollPark` `deferred_suspend` preservation,
//! `ParkedRecv` isolation, and stale/closed/out-of-range rejection
//! (`IOMMU-IO-SPEC-v0_6_0.md §5`, `ARCH-QA-LOG QA-027 §2`).

#![forbid(unsafe_code)]

use halos_abi::{
    CapGrantSpec, CapSlot, DomainId, DomainPolicy, EndpointId, EpRights, Epoch, IoClass,
    MountRights, PciBdf, ProcessId, RegionId, SlotMutation, SlotOp, TraceClass, TraceScope,
    VirtAddr, VolumeId,
};
use halos_cap::{
    CSpaceSlotEntry, CapError, CapReclaimer, KernelCap, OwnedVfsMount, TraceSessionHandle,
    VfsMountHandle,
};
use halos_ipc::{
    CommitConstructedSpec, CreateProcessShellSpec, EndpointWaitOutcome, IpcError, KernelRuntime,
    PollParkOutcome, PollParkRequest, Priority, ProcessState, RecvOutcome, SlotRole, WaitTimeout,
    WakeReason,
};
use halos_mem::ExecState;
use halos_mem::exec::FrameMeta;

struct NoopReclaimer;

impl CapReclaimer for NoopReclaimer {
    fn reclaim_device_io(
        &mut self,
        _bdf: PciBdf,
        _iommu_domain: DomainId,
        _grant_epoch: Epoch,
        _rights: IoClass,
    ) {
    }
    fn reclaim_io_queue(
        &mut self,
        _bdf: PciBdf,
        _queue_index: u16,
        _max_descriptors: u16,
        _grant_epoch: Epoch,
    ) {
    }
    fn reclaim_trace_session(
        &mut self,
        _handle: TraceSessionHandle,
        _scope: TraceScope,
        _owner_domain: DomainId,
        _ring_pages_per_cpu: u16,
        _exclude_owner_domain: bool,
        _rights: TraceClass,
    ) {
    }
    fn reclaim_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: VolumeId,
        _volume_epoch: Epoch,
        _rights: MountRights,
    ) {
    }
    fn reclaim_shutdown(&mut self) {}
    fn clone_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: VolumeId,
        _volume_epoch: Epoch,
        _new_rights: MountRights,
    ) -> Result<OwnedVfsMount, CapError> {
        Err(CapError::InvalidGrantSpec)
    }
}

fn pid(v: u64) -> ProcessId {
    ProcessId::new(v).unwrap()
}

fn ep_id(v: u64) -> EndpointId {
    EndpointId::new(v).unwrap()
}

fn dom(v: u64) -> DomainId {
    DomainId::new(v).unwrap()
}

fn stackful_exec() -> ExecState {
    ExecState::Stackful {
        stack_region: RegionId(1),
        guard_region: RegionId(2),
        entry_ip: VirtAddr(0x0040_0000),
        initial_sp: VirtAddr(0x0050_0000),
    }
}

fn stackless_exec() -> ExecState {
    ExecState::Stackless(FrameMeta {
        schema_hash: [0x5A; 32],
        frame_bytes: 64,
        resume_state: 0,
        arena_bump_off: 0,
        poll_entry: VirtAddr(0x0040_1000),
        frame_va: VirtAddr(0x0060_0000),
    })
}

fn spawn_driver(
    rt: &mut KernelRuntime,
    p: ProcessId,
    domain: halos_cap::DomainHandle,
    exec: ExecState,
    entry_ep: EndpointId,
    slots: &[(CapSlot, halos_cap::EndpointHandle, EpRights)],
    reclaimer: &mut NoopReclaimer,
) {
    rt.create_process_shell_with_role(
        CreateProcessShellSpec {
            pid: p,
            epoch: Epoch::INITIAL,
            domain,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &[],
        },
        SlotRole::Worker,
        |_spec, _doms| Err(CapError::InvalidGrantSpec),
        reclaimer,
    )
    .expect("create shell");

    let mut muts = [SlotMutation::EMPTY; 4];
    for (i, (slot, _h, rights)) in slots.iter().enumerate() {
        muts[i] = SlotMutation {
            target_slot: *slot,
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: entry_ep,
                rights: *rights,
            }),
        };
    }
    let mut call_idx = 0usize;
    rt.commit_constructed(
        CommitConstructedSpec {
            pid: p,
            epoch: Epoch::INITIAL,
            exec,
            heap_region: None,
            arena_capacity: 4096,
            is_rehydrated: false,
            cspace_layout: None,
            caller: None,
            mutations: &muts[..slots.len()],
            mem: (),
            ctx: (),
        },
        |_spec, _rec| {
            let (_s, handle, rights) = slots[call_idx];
            call_idx += 1;
            Ok(CSpaceSlotEntry::new(
                domain,
                KernelCap::Endpoint { ep: handle, rights },
            ))
        },
        reclaimer,
    )
    .expect("commit constructed");
    rt.activate_process(p, Epoch::INITIAL, entry_ep)
        .expect("activate");
}

#[test]
fn irq_before_endpoint_wait_returns_ready_immediately_and_drains_without_double_wake() {
    let mut rt: KernelRuntime = KernelRuntime::new();
    let mut reclaimer = NoopReclaimer;

    let root_dom = rt
        .domains_mut()
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let irq_ep = rt
        .create_endpoint(ep_id(10), root_dom, Epoch::INITIAL)
        .unwrap();
    let client_ep = rt
        .create_endpoint(ep_id(11), root_dom, Epoch::INITIAL)
        .unwrap();

    spawn_driver(
        &mut rt,
        pid(2),
        root_dom,
        stackful_exec(),
        ep_id(11),
        &[
            (CapSlot(1), client_ep, EpRights::Recv),
            (CapSlot(2), irq_ep, EpRights::Recv),
        ],
        &mut reclaimer,
    );
    let (dispatched_pid, _, _, _) = rt.dispatch_next().expect("dispatch driver");
    assert_eq!(dispatched_pid, pid(2));

    // Hardware IRQ fires while driver is Running (before EndpointWait).
    let woken = rt.signal_endpoint_irq(irq_ep, 0).expect("signal irq bit 0");
    assert!(woken.is_empty());
    let woken2 = rt.signal_endpoint_irq(irq_ep, 63).expect("signal irq bit 63");
    assert!(woken2.is_empty());
    assert_eq!(
        rt.endpoints().get_by_handle(irq_ep).unwrap().irq_pending_bits(),
        (1u64 << 0) | (1u64 << 63)
    );

    // EndpointWait sees irq_ep immediately ready (bit 2), zero park, and atomically drains bits.
    let mask = (1u64 << 1) | (1u64 << 2);
    let out = rt
        .endpoint_wait(pid(2), Epoch::INITIAL, mask, WaitTimeout::Infinite)
        .expect("endpoint_wait");
    assert_eq!(out, EndpointWaitOutcome::Ready(1u64 << 2));
    assert_eq!(
        rt.endpoints().get_by_handle(irq_ep).unwrap().irq_pending_bits(),
        0
    );

    // Next NonBlockingProbe sees WouldBlock (zero spurious double-wake!).
    let out2 = rt
        .endpoint_wait(pid(2), Epoch::INITIAL, mask, WaitTimeout::NonBlockingProbe)
        .expect("probe after drain");
    assert_eq!(out2, EndpointWaitOutcome::WouldBlock);
    assert!(rt.verify_invariants().is_ok());
}

#[test]
fn irq_while_parked_in_waitset_wakes_caller_and_consumes_bits() {
    let mut rt: KernelRuntime = KernelRuntime::new();
    let mut reclaimer = NoopReclaimer;

    let root_dom = rt
        .domains_mut()
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let irq_ep = rt
        .create_endpoint(ep_id(20), root_dom, Epoch::INITIAL)
        .unwrap();

    spawn_driver(
        &mut rt,
        pid(3),
        root_dom,
        stackful_exec(),
        ep_id(20),
        &[(CapSlot(2), irq_ep, EpRights::SendRecv)],
        &mut reclaimer,
    );
    let _ = rt.dispatch_next().unwrap();

    // Driver parks in ParkedWaitSet on slot 2.
    let out = rt
        .endpoint_wait(pid(3), Epoch::INITIAL, 1u64 << 2, WaitTimeout::Infinite)
        .unwrap();
    assert_eq!(out, EndpointWaitOutcome::Parked);
    assert_eq!(
        rt.processes().get(pid(3)).unwrap().summary_state(),
        ProcessState::ParkedWaitSet
    );

    // Hardware IRQ wakes the parked driver and drains irq_pending_bits into the wakeup.
    let woken = rt.signal_endpoint_irq(irq_ep, 7).expect("signal irq");
    assert_eq!(woken.len(), 1);
    let wp = woken.iter().next().unwrap();
    assert_eq!(wp.pid, pid(3));
    assert_eq!(wp.epoch, Epoch::INITIAL);
    assert_eq!(
        wp.reason,
        WakeReason::EndpointWaitReady {
            ready_mask: 1u64 << 2,
        }
    );
    assert_eq!(
        rt.endpoints().get_by_handle(irq_ep).unwrap().irq_pending_bits(),
        0
    );
    assert_eq!(
        rt.processes().get(pid(3)).unwrap().summary_state(),
        ProcessState::Runnable
    );
    assert!(rt.verify_invariants().is_ok());
}

#[test]
fn irq_integration_with_stackless_poll_park_and_deferred_suspend_barrier() {
    let mut rt: KernelRuntime = KernelRuntime::new();
    let mut reclaimer = NoopReclaimer;

    let root_dom = rt
        .domains_mut()
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let irq_ep = rt
        .create_endpoint(ep_id(30), root_dom, Epoch::INITIAL)
        .unwrap();

    spawn_driver(
        &mut rt,
        pid(4),
        root_dom,
        stackless_exec(),
        ep_id(30),
        &[(CapSlot(2), irq_ep, EpRights::Recv)],
        &mut reclaimer,
    );

    // 1. Signal BEFORE PollPark -> ReadyImmediate, drains irq_pending_bits.
    let _ = rt.dispatch_next().unwrap();
    let w0 = rt.signal_endpoint_irq(irq_ep, 3).unwrap();
    assert!(w0.is_empty());
    let park1 = rt
        .poll_park_atomic(
            pid(4),
            Epoch::INITIAL,
            PollParkRequest {
                next_state: 1,
                wait_ep_mask: 1u64 << 2,
                arena_bump_off: 64,
            },
        )
        .unwrap();
    assert_eq!(
        park1,
        PollParkOutcome::ReadyImmediate {
            ready_mask: 1u64 << 2,
        }
    );
    assert_eq!(
        rt.endpoints().get_by_handle(irq_ep).unwrap().irq_pending_bits(),
        0
    );

    // 2. Park in QuiescentAwait, then signal IRQ -> wakes caller and drains bits.
    let _ = rt.dispatch_next().unwrap();
    let park2 = rt
        .poll_park_atomic(
            pid(4),
            Epoch::INITIAL,
            PollParkRequest {
                next_state: 2,
                wait_ep_mask: 1u64 << 2,
                arena_bump_off: 64,
            },
        )
        .unwrap();
    assert_eq!(park2, PollParkOutcome::Parked);
    assert_eq!(
        rt.processes().get(pid(4)).unwrap().summary_state(),
        ProcessState::QuiescentAwait
    );

    let w1 = rt.signal_endpoint_irq(irq_ep, 12).unwrap();
    assert_eq!(w1.len(), 1);
    assert_eq!(
        w1.iter().next().unwrap().reason,
        WakeReason::QuiescentReady {
            ready_mask: 1u64 << 2,
        }
    );
    assert_eq!(
        rt.endpoints().get_by_handle(irq_ep).unwrap().irq_pending_bits(),
        0
    );

    // 3. Deferred-suspend barrier (`QA-027 §2`): SuspendProcess while StacklessPolling
    //    must NOT drop a latched IRQ bit when PollPark transitions to Suspended!
    let _ = rt.dispatch_next().unwrap();
    rt.suspend_process(pid(4), Epoch::INITIAL).unwrap();
    let w2 = rt.signal_endpoint_irq(irq_ep, 19).unwrap();
    assert!(w2.is_empty());
    let park3 = rt
        .poll_park_atomic(
            pid(4),
            Epoch::INITIAL,
            PollParkRequest {
                next_state: 3,
                wait_ep_mask: 1u64 << 2,
                arena_bump_off: 64,
            },
        )
        .unwrap();
    assert_eq!(park3, PollParkOutcome::Suspended);
    // Latched bit 19 MUST still be intact!
    assert_eq!(
        rt.endpoints().get_by_handle(irq_ep).unwrap().irq_pending_bits(),
        1u64 << 19
    );

    // Resume and PollPark -> latched IRQ bit 19 is delivered immediately.
    rt.resume_suspended(pid(4), Epoch::INITIAL).unwrap();
    let _ = rt.dispatch_next().unwrap();
    let park4 = rt
        .poll_park_atomic(
            pid(4),
            Epoch::INITIAL,
            PollParkRequest {
                next_state: 4,
                wait_ep_mask: 1u64 << 2,
                arena_bump_off: 64,
            },
        )
        .unwrap();
    assert_eq!(
        park4,
        PollParkOutcome::ReadyImmediate {
            ready_mask: 1u64 << 2,
        }
    );
    assert_eq!(
        rt.endpoints().get_by_handle(irq_ep).unwrap().irq_pending_bits(),
        0
    );
    assert!(rt.verify_invariants().is_ok());
}

#[test]
fn two_pass_validation_preserves_irq_bits_and_parked_recv_is_never_woken() {
    let mut rt: KernelRuntime = KernelRuntime::new();
    let mut reclaimer = NoopReclaimer;

    let root_dom = rt
        .domains_mut()
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let irq_ep = rt
        .create_endpoint(ep_id(40), root_dom, Epoch::INITIAL)
        .unwrap();
    let send_only_ep = rt
        .create_endpoint(ep_id(41), root_dom, Epoch::INITIAL)
        .unwrap();

    spawn_driver(
        &mut rt,
        pid(5),
        root_dom,
        stackful_exec(),
        ep_id(40),
        &[
            (CapSlot(2), irq_ep, EpRights::Recv),
            (CapSlot(3), send_only_ep, EpRights::Send),
        ],
        &mut reclaimer,
    );
    let _ = rt.dispatch_next().unwrap();

    // Latch bit 5 on irq_ep, then call EndpointWait with valid slot 2 + invalid Send-only slot 3.
    let _ = rt.signal_endpoint_irq(irq_ep, 5).unwrap();
    let err = rt
        .endpoint_wait(
            pid(5),
            Epoch::INITIAL,
            (1u64 << 2) | (1u64 << 3),
            WaitTimeout::Infinite,
        )
        .unwrap_err();
    assert_eq!(err, IpcError::Cap(CapError::InvalidRights));
    // Two-pass guarantee: slot 2's irq_pending_bits MUST NOT have been drained!
    assert_eq!(
        rt.endpoints().get_by_handle(irq_ep).unwrap().irq_pending_bits(),
        1u64 << 5
    );

    // Inspect & drain helpers work identically by handle and by (pid, epoch, slot).
    assert_eq!(
        rt.drain_endpoint_irq_bits(pid(5), Epoch::INITIAL, CapSlot(2))
            .unwrap(),
        1u64 << 5
    );
    assert_eq!(rt.drain_endpoint_irq_bits_by_handle(irq_ep).unwrap(), 0);

    // ParkedRecv isolation: signal_endpoint_irq MUST NEVER wake a ParkedRecv waiter.
    let recv_out = rt
        .park_on_recv(
            pid(5),
            Epoch::INITIAL,
            CapSlot(2),
            halos_abi::RecvMode::Blocking,
            &mut reclaimer,
        )
        .unwrap();
    assert!(matches!(recv_out, RecvOutcome::Parked));
    assert_eq!(
        rt.processes().get(pid(5)).unwrap().summary_state(),
        ProcessState::ParkedOnEndpoint(ep_id(40))
    );

    let w_recv = rt.signal_endpoint_irq(irq_ep, 9).unwrap();
    assert!(w_recv.is_empty());
    assert_eq!(
        rt.processes().get(pid(5)).unwrap().summary_state(),
        ProcessState::ParkedOnEndpoint(ep_id(40))
    );
    assert_eq!(
        rt.endpoints().get_by_handle(irq_ep).unwrap().irq_pending_bits(),
        1u64 << 9
    );
    assert!(rt.verify_invariants().is_ok());
}

#[test]
fn rejects_invalid_signal_bit_and_closed_or_stale_endpoints() {
    let mut rt: KernelRuntime = KernelRuntime::new();
    let mut reclaimer = NoopReclaimer;

    let root_dom = rt
        .domains_mut()
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let ep_h1 = rt
        .create_endpoint(ep_id(50), root_dom, Epoch::INITIAL)
        .unwrap();

    // Out-of-range signal_bit >= 64 rejected fail-closed.
    assert_eq!(
        rt.signal_endpoint_irq(ep_h1, 64),
        Err(IpcError::InvalidArgument)
    );
    assert_eq!(
        rt.signal_endpoint_irq(ep_h1, 255),
        Err(IpcError::InvalidArgument)
    );

    // Direct Endpoint::clear_irq_bit test.
    let ep = rt.endpoints().get_by_handle(ep_h1).unwrap();
    assert_eq!(ep.signal_irq_bit(1).unwrap(), 0);
    assert_eq!(ep.signal_irq_bit(4).unwrap(), 1u64 << 1);
    assert!(ep.has_pending_irq());
    assert_eq!(ep.clear_irq_bit(1), (1u64 << 1) | (1u64 << 4));
    assert_eq!(ep.irq_pending_bits(), 1u64 << 4);
    assert_eq!(ep.clear_irq_bit(64), 1u64 << 4);

    // Close endpoint -> clears irq_pending_bits & rejects subsequent signal/drain.
    let _ = rt
        .close_endpoint_with(ep_id(50), &mut reclaimer, None)
        .unwrap();
    assert_eq!(
        rt.signal_endpoint_irq(ep_h1, 0),
        Err(IpcError::EndpointClosed)
    );
    assert_eq!(
        rt.drain_endpoint_irq_bits_by_handle(ep_h1),
        Err(IpcError::EndpointClosed)
    );

    // Recreate endpoint at epoch 2 -> old ep_h1 fails closed with StaleEpoch!
    let ep_h2 = rt
        .create_endpoint(ep_id(50), root_dom, Epoch::new(2).unwrap())
        .unwrap();
    assert_ne!(ep_h1, ep_h2);
    assert_eq!(rt.signal_endpoint_irq(ep_h1, 0), Err(IpcError::StaleEpoch));
    assert_eq!(
        rt.drain_endpoint_irq_bits_by_handle(ep_h1),
        Err(IpcError::StaleEpoch)
    );
    assert!(rt.signal_endpoint_irq(ep_h2, 2).is_ok());
    assert_eq!(
        rt.drain_endpoint_irq_bits_by_handle(ep_h2).unwrap(),
        1u64 << 2
    );
    assert!(rt.verify_invariants().is_ok());
}

#[test]
fn endpoint_wait_pending_teardown_checked_before_irq_drain_preserves_bits() {
    let mut rt: KernelRuntime = KernelRuntime::new();
    let mut reclaimer = NoopReclaimer;

    let root_dom = rt
        .domains_mut()
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let irq_ep = rt
        .create_endpoint(ep_id(60), root_dom, Epoch::INITIAL)
        .unwrap();

    spawn_driver(
        &mut rt,
        pid(6),
        root_dom,
        stackful_exec(),
        ep_id(60),
        &[(CapSlot(2), irq_ep, EpRights::Recv)],
        &mut reclaimer,
    );
    let _ = rt.dispatch_next().unwrap();

    // Mark process pending teardown AND latch an IRQ bit on its watched endpoint.
    rt.mark_pending_teardown(pid(6), Epoch::INITIAL).unwrap();
    let _ = rt.signal_endpoint_irq(irq_ep, 11).unwrap();
    assert_eq!(
        rt.endpoints().get_by_handle(irq_ep).unwrap().irq_pending_bits(),
        1u64 << 11
    );

    // NonBlockingProbe MUST return WouldBlock without draining irq_pending_bits.
    let probe = rt
        .endpoint_wait(
            pid(6),
            Epoch::INITIAL,
            1u64 << 2,
            WaitTimeout::NonBlockingProbe,
        )
        .unwrap();
    assert_eq!(probe, EndpointWaitOutcome::WouldBlock);
    assert_eq!(
        rt.endpoints().get_by_handle(irq_ep).unwrap().irq_pending_bits(),
        1u64 << 11
    );
    assert_eq!(
        rt.processes().get(pid(6)).unwrap().summary_state(),
        ProcessState::Running
    );

    // Blocking wait MUST transition to Suspended and return Parked without draining irq_pending_bits.
    let blocking = rt
        .endpoint_wait(pid(6), Epoch::INITIAL, 1u64 << 2, WaitTimeout::Infinite)
        .unwrap();
    assert_eq!(blocking, EndpointWaitOutcome::Parked);
    assert_eq!(
        rt.processes().get(pid(6)).unwrap().summary_state(),
        ProcessState::Suspended
    );
    assert_eq!(
        rt.endpoints().get_by_handle(irq_ep).unwrap().irq_pending_bits(),
        1u64 << 11
    );
    assert!(rt.verify_invariants().is_ok());
}
