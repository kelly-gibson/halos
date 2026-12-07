//! Integration tests for `SlotRole::SupervisorCore` fault isolation,
//! `SentinelFaultEvent` priority latch across 64-bit `Epoch` wraparound
//! (`u32::MAX -> 2^32 -> 2^32 + 1`), and capability-scoped `Authority(OBSERVE)`
//! `EndpointWait (0x06)` wakeup (`SENTINEL-SPEC-v0_6_0.md §4.1, §4.3.1`,
//! `ARCH-QA-LOG QA-022 §3`).

#![forbid(unsafe_code)]

use halos_abi::{
    CapClass, CapGrantSpec, CapSlot, DomainId, DomainPolicy, EndpointId, EpRights, Epoch,
    FaultKind, IoClass, KernelEvent, MountRights, PciBdf, ProcessId, RegionId, SlotMutation,
    SlotOp, TraceClass, TraceScope, VirtAddr, VolumeId,
};
use halos_cap::{
    AuthorityScope, CSpaceSlotEntry, CapError, CapReclaimer, KernelCap, OwnedVfsMount,
    TraceSessionHandle, VfsMountHandle,
};
use halos_ipc::{
    CommitConstructedSpec, CreateProcessShellSpec, EndpointWaitOutcome, FaultReport, IpcError,
    KernelRuntime, Priority, ProcessState, SlotRole, WaitTimeout, WakeReason,
};
use halos_mem::ExecState;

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

struct SpawnSpec<'a> {
    pid: ProcessId,
    epoch: Epoch,
    domain: halos_cap::DomainHandle,
    role: SlotRole,
    entry_ep: EndpointId,
    mutations: &'a [SlotMutation],
}

fn spawn_proc(rt: &mut KernelRuntime, spec: SpawnSpec<'_>, reclaimer: &mut NoopReclaimer) {
    let SpawnSpec {
        pid: p,
        epoch,
        domain,
        role,
        entry_ep,
        mutations,
    } = spec;
    rt.create_process_shell_with_role(
        CreateProcessShellSpec {
            pid: p,
            epoch,
            domain,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &[],
        },
        role,
        |_spec, _doms| Err(CapError::InvalidGrantSpec),
        reclaimer,
    )
    .expect("create shell");

    let ep_handle_for = |endpoint: EndpointId| {
        rt.endpoints()
            .get(endpoint)
            .map(|e| e.handle)
            .ok_or(CapError::InvalidGrantSpec)
    };
    let mut resolved_eps = [None; 4];
    for (i, m) in mutations.iter().enumerate().take(4) {
        if let SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint, .. }) = m.op {
            resolved_eps[i] = Some((endpoint, ep_handle_for(endpoint).unwrap()));
        }
    }

    rt.commit_constructed(
        CommitConstructedSpec {
            pid: p,
            epoch,
            exec: stackful_exec(),
            heap_region: None,
            arena_capacity: 4096,
            is_rehydrated: false,
            cspace_layout: None,
            caller: None,
            mutations,
            mem: (),
            ctx: (),
        },
        |spec, _reclaimer| match *spec {
            CapGrantSpec::MintSupervisor { rights, .. } => Ok(CSpaceSlotEntry::new(
                domain,
                KernelCap::Authority {
                    scope: AuthorityScope::Domain(domain),
                    rights,
                },
            )),
            CapGrantSpec::MintEndpoint { endpoint, rights } => {
                let h = resolved_eps
                    .iter()
                    .flatten()
                    .find(|(e, _)| *e == endpoint)
                    .map(|(_, h)| *h)
                    .ok_or(CapError::InvalidGrantSpec)?;
                Ok(CSpaceSlotEntry::new(
                    domain,
                    KernelCap::Endpoint { ep: h, rights },
                ))
            }
            _ => Err(CapError::InvalidGrantSpec),
        },
        reclaimer,
    )
    .expect("commit constructed");
    rt.activate_process(p, epoch, entry_ep).expect("activate");
}

#[test]
fn supervisor_core_fault_preserves_worker_fifo_across_64bit_epoch_wraparound() {
    let mut rt: KernelRuntime = KernelRuntime::new();
    let mut reclaimer = NoopReclaimer;

    let root_dom = rt
        .domains_mut()
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let worker_dom = rt
        .domains_mut()
        .create_child(
            root_dom,
            dom(2),
            DomainPolicy {
                max_processes: 4,
                ..DomainPolicy::LOGIC_SANDBOX
            },
        )
        .unwrap();

    // Start SupervisorCore right at u32::MAX so recovery crosses 2^32 and 2^32 + 1!
    let core_pid = pid(1);
    let epoch_u32_max = Epoch::new(u32::MAX as u64).unwrap();
    let core_muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
            target_domain: dom(1),
            rights: CapClass::SENTINEL_CORE,
        }),
    }];
    spawn_proc(
        &mut rt,
        SpawnSpec {
            pid: core_pid,
            epoch: epoch_u32_max,
            domain: root_dom,
            role: SlotRole::SupervisorCore,
            entry_ep: ep_id(1),
            mutations: &core_muts,
        },
        &mut reclaimer,
    );

    // Spawn two workers (PID 2 and PID 3).
    spawn_proc(
        &mut rt,
        SpawnSpec {
            pid: pid(2),
            epoch: Epoch::INITIAL,
            domain: worker_dom,
            role: SlotRole::Worker,
            entry_ep: ep_id(2),
            mutations: &[],
        },
        &mut reclaimer,
    );
    spawn_proc(
        &mut rt,
        SpawnSpec {
            pid: pid(3),
            epoch: Epoch::INITIAL,
            domain: worker_dom,
            role: SlotRole::Worker,
            entry_ep: ep_id(3),
            mutations: &[],
        },
        &mut reclaimer,
    );

    // Queue 2 worker KernelEvents BEFORE Core faults (Fault on PID 2, ProcessExited on PID 3).
    let (w2_fault, woken1) = rt
        .report_fault(
            FaultReport {
                pid: pid(2),
                epoch: Epoch::INITIAL,
                fault_kind: FaultKind::PageFault,
                ip: 0xDEAD_BEEF,
                timestamp: 100,
            },
            &mut reclaimer,
        )
        .unwrap();
    assert!(woken1.is_empty());

    let (w3_exit, woken2) = rt
        .exit_process(pid(3), Epoch::INITIAL, 42, &mut reclaimer)
        .unwrap();
    assert!(woken2.is_empty());

    assert_eq!(rt.worker_event_count(), 2);
    assert_eq!(rt.pending_event_count(), 2);

    // Now SupervisorCore faults at Epoch(u32::MAX)!
    // Must NOT touch the worker FIFO queue!
    let (_core_notif, woken_core) = rt
        .report_fault(
            FaultReport {
                pid: core_pid,
                epoch: epoch_u32_max,
                fault_kind: FaultKind::GeneralProtection,
                ip: 0x40_1234,
                timestamp: 200,
            },
            &mut reclaimer,
        )
        .unwrap();
    assert!(woken_core.is_empty());
    assert_eq!(
        rt.worker_event_count(),
        2,
        "SupervisorCore fault must NOT push onto or pop from worker KernelEvent FIFO"
    );

    // Ring-0 CoreRecovery destroys faulted Core slot -> Epoch(2^32) and latches SentinelFaultEvent.
    let epoch_2_32 = rt
        .destroy_process(core_pid, epoch_u32_max, &mut reclaimer)
        .unwrap();
    assert_eq!(epoch_2_32.get(), (u32::MAX as u64) + 1);

    spawn_proc(
        &mut rt,
        SpawnSpec {
            pid: core_pid,
            epoch: epoch_2_32,
            domain: root_dom,
            role: SlotRole::SupervisorCore,
            entry_ep: ep_id(1),
            mutations: &core_muts,
        },
        &mut reclaimer,
    );
    let (latched1, woken_l1) =
        rt.latch_sentinel_fault(FaultKind::GeneralProtection, epoch_u32_max, epoch_2_32);
    assert!(woken_l1.is_empty());
    assert_eq!(latched1.recovery_seq, 1);
    assert_eq!(latched1.faulted_core_epoch, epoch_u32_max);
    assert_eq!(latched1.new_core_epoch, epoch_2_32);

    // Even if Core faults a SECOND time across 2^32 -> 2^32 + 1 before draining,
    // both queued worker events remain strictly intact in FIFO order!
    let (_, _) = rt
        .report_fault(
            FaultReport {
                pid: core_pid,
                epoch: epoch_2_32,
                fault_kind: FaultKind::IllegalInstruction,
                ip: 0x40_5678,
                timestamp: 300,
            },
            &mut reclaimer,
        )
        .unwrap();
    let epoch_2_32_plus_1 = rt
        .destroy_process(core_pid, epoch_2_32, &mut reclaimer)
        .unwrap();
    assert_eq!(epoch_2_32_plus_1.get(), (u32::MAX as u64) + 2);

    let (latched2, _) =
        rt.latch_sentinel_fault(FaultKind::IllegalInstruction, epoch_2_32, epoch_2_32_plus_1);
    assert_eq!(latched2.recovery_seq, 2);
    assert_eq!(rt.worker_event_count(), 2);
    assert_eq!(rt.pending_event_count(), 3);

    // First POP_KERNEL_EVENT returns SentinelFault FIRST (consuming latch),
    // followed by the exact 2 preserved worker events in strict FIFO order!
    assert_eq!(
        rt.peek_kernel_event(),
        Some(&KernelEvent::SentinelFault(latched2))
    );
    assert_eq!(
        rt.pop_kernel_event(),
        Some(KernelEvent::SentinelFault(latched2))
    );
    assert_eq!(rt.pending_sentinel_fault(), None);
    assert_eq!(rt.pop_kernel_event(), Some(KernelEvent::Fault(w2_fault)));
    assert_eq!(
        rt.pop_kernel_event(),
        Some(KernelEvent::ProcessExited(w3_exit))
    );
    assert_eq!(rt.pop_kernel_event(), None);
    assert!(!rt.has_pending_kernel_event());

    rt.verify_invariants().expect("invariants hold");
    rt.drain_all_for_teardown(&mut reclaimer);
}

#[test]
fn supervisor_core_observe_slot_endpoint_wait_wakeup_and_worker_rejection() {
    let mut rt: KernelRuntime = KernelRuntime::new();
    let mut reclaimer = NoopReclaimer;

    let root_dom = rt
        .domains_mut()
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let worker_dom = rt
        .domains_mut()
        .create_child(root_dom, dom(2), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    rt.create_endpoint(ep_id(10), root_dom, Epoch::INITIAL)
        .unwrap();
    rt.create_endpoint(ep_id(11), worker_dom, Epoch::INITIAL)
        .unwrap();

    let core_pid = pid(1);
    let core_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: dom(1),
                rights: CapClass::SENTINEL_CORE,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: ep_id(10),
                rights: EpRights::Recv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: dom(1),
                rights: CapClass::PROC_LIFECYCLE, // deliberately lacks OBSERVE!
            }),
        },
    ];
    spawn_proc(
        &mut rt,
        SpawnSpec {
            pid: core_pid,
            epoch: Epoch::INITIAL,
            domain: root_dom,
            role: SlotRole::SupervisorCore,
            entry_ep: ep_id(10),
            mutations: &core_muts,
        },
        &mut reclaimer,
    );

    // Worker holding Authority(OBSERVE) + EndpointRecv (tests role restriction!).
    let worker_pid = pid(2);
    let worker_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: dom(2),
                rights: CapClass::OBSERVE,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: ep_id(11),
                rights: EpRights::Recv,
            }),
        },
    ];
    spawn_proc(
        &mut rt,
        SpawnSpec {
            pid: worker_pid,
            epoch: Epoch::INITIAL,
            domain: worker_dom,
            role: SlotRole::Worker,
            entry_ep: ep_id(11),
            mutations: &worker_muts,
        },
        &mut reclaimer,
    );

    // Dispatch SupervisorCore on CPU 0.
    let (d1_pid, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(d1_pid, core_pid);

    // 1. Watching non-OBSERVE Authority slot (slot 3) fails with InvalidRights!
    assert_eq!(
        rt.endpoint_wait(core_pid, Epoch::INITIAL, 1u64 << 3, WaitTimeout::Infinite),
        Err(IpcError::Cap(CapError::InvalidRights))
    );

    // 2. Watching OBSERVE slot (slot 1) + EndpointRecv (slot 2) parks cleanly when idle.
    let wait_mask = (1u64 << 1) | (1u64 << 2);
    assert_eq!(
        rt.endpoint_wait(core_pid, Epoch::INITIAL, wait_mask, WaitTimeout::Infinite),
        Ok(EndpointWaitOutcome::Parked)
    );
    assert_eq!(
        rt.processes().get(core_pid).unwrap().summary_state(),
        ProcessState::ParkedWaitSet
    );

    // 3. Dispatch worker on CPU 0; worker attempting to watch its own Authority(OBSERVE) slot fails!
    let (d2_pid, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(d2_pid, worker_pid);
    assert_eq!(
        rt.endpoint_wait(
            worker_pid,
            Epoch::INITIAL,
            1u64 << 1,
            WaitTimeout::NonBlockingProbe
        ),
        Err(IpcError::Cap(CapError::KindMismatch))
    );

    // 4. Worker faults -> atomically wakes parked SupervisorCore with ready_mask == (1u64 << 1)!
    let (_notif, woken) = rt
        .report_fault(
            FaultReport {
                pid: worker_pid,
                epoch: Epoch::INITIAL,
                fault_kind: FaultKind::PageFault,
                ip: 0x40_0000,
                timestamp: 555,
            },
            &mut reclaimer,
        )
        .unwrap();
    assert_eq!(woken.len(), 1);
    let w0 = woken.get(0).unwrap();
    assert_eq!(w0.pid, core_pid);
    assert_eq!(w0.epoch, Epoch::INITIAL);
    assert_eq!(
        w0.reason,
        WakeReason::EndpointWaitReady {
            ready_mask: 1u64 << 1
        }
    );
    assert_eq!(
        rt.processes().get(core_pid).unwrap().summary_state(),
        ProcessState::Runnable
    );

    // 5. Lost-wakeup prevention: dispatch SupervisorCore while worker fault is STILL pending
    //    in `self.events`; calling `endpoint_wait` returns `Ready(1u64 << 1)` immediately!
    let (d3_pid, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(d3_pid, core_pid);
    assert_eq!(
        rt.endpoint_wait(core_pid, Epoch::INITIAL, wait_mask, WaitTimeout::Infinite),
        Ok(EndpointWaitOutcome::Ready(1u64 << 1))
    );

    // Drain the event; now non-blocking probe returns WouldBlock.
    assert!(matches!(rt.pop_kernel_event(), Some(KernelEvent::Fault(_))));
    assert_eq!(
        rt.endpoint_wait(
            core_pid,
            Epoch::INITIAL,
            wait_mask,
            WaitTimeout::NonBlockingProbe
        ),
        Ok(EndpointWaitOutcome::WouldBlock)
    );

    rt.verify_invariants().expect("invariants hold");
    rt.drain_all_for_teardown(&mut reclaimer);
}

#[test]
fn authority_scope_liveness_rejects_revoked_domain_and_destroyed_process_and_wakes_waiter() {
    let mut rt: KernelRuntime = KernelRuntime::new();
    let mut reclaimer = NoopReclaimer;

    let root_dom = rt
        .domains_mut()
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let child_dom = rt
        .domains_mut()
        .create_child(root_dom, dom(2), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let target_dom = rt
        .domains_mut()
        .create_child(root_dom, dom(3), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    // Spawn a target worker so we have a live `ProcessHandle` to scope `AuthorityScope::Process`.
    let target_pid = pid(2);
    spawn_proc(
        &mut rt,
        SpawnSpec {
            pid: target_pid,
            epoch: Epoch::INITIAL,
            domain: target_dom,
            role: SlotRole::Worker,
            entry_ep: ep_id(20),
            mutations: &[],
        },
        &mut reclaimer,
    );
    let target_ph = rt.processes().get(target_pid).unwrap().handle().unwrap();

    // Spawn SupervisorCore holding:
    // - slot 1: AuthorityScope::Domain(child_dom)  (grant_domain = root_dom!)
    // - slot 2: AuthorityScope::Process(target_ph) (grant_domain = root_dom!)
    // - slot 3: AuthorityScope::System             (grant_domain = root_dom!)
    let core_pid = pid(1);
    rt.create_process_shell_with_role(
        CreateProcessShellSpec {
            pid: core_pid,
            epoch: Epoch::INITIAL,
            domain: root_dom,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &[],
        },
        SlotRole::SupervisorCore,
        |_spec, _doms| Err(CapError::InvalidGrantSpec),
        &mut reclaimer,
    )
    .expect("create core shell");

    let core_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: dom(2),
                rights: CapClass::OBSERVE,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: dom(3),
                rights: CapClass::OBSERVE,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: dom(1),
                rights: CapClass::OBSERVE,
            }),
        },
    ];
    rt.commit_constructed(
        CommitConstructedSpec {
            pid: core_pid,
            epoch: Epoch::INITIAL,
            exec: stackful_exec(),
            heap_region: None,
            arena_capacity: 4096,
            is_rehydrated: false,
            cspace_layout: None,
            caller: None,
            mutations: &core_muts,
            mem: (),
            ctx: (),
        },
        |spec, _reclaimer| match *spec {
            CapGrantSpec::MintSupervisor {
                target_domain,
                rights,
            } => {
                let scope = if target_domain == dom(2) {
                    AuthorityScope::Domain(child_dom)
                } else if target_domain == dom(3) {
                    AuthorityScope::Process(target_ph)
                } else {
                    AuthorityScope::System
                };
                Ok(CSpaceSlotEntry::new(
                    root_dom,
                    KernelCap::Authority { scope, rights },
                ))
            }
            _ => Err(CapError::InvalidGrantSpec),
        },
        &mut reclaimer,
    )
    .expect("commit core");
    rt.activate_process(core_pid, Epoch::INITIAL, ep_id(10))
        .expect("activate core");

    // Dispatch core (target_pid was activated first, so dispatch until core runs).
    let (p_a, _, _, _) = rt.dispatch_next().unwrap();
    if p_a != core_pid {
        // Yield target_pid back to runqueue and dispatch core.
        rt.yield_running(p_a, Epoch::INITIAL).unwrap();
        let (p_b, _, _, _) = rt.dispatch_next().unwrap();
        assert_eq!(p_b, core_pid);
    }

    // 1. Park Core watching `AuthorityScope::Domain(child_dom)` (slot 1).
    assert_eq!(
        rt.endpoint_wait(core_pid, Epoch::INITIAL, 1u64 << 1, WaitTimeout::Infinite),
        Ok(EndpointWaitOutcome::Parked)
    );

    // Revoking `child_dom` MUST wake parked Core even though `grant_domain == root_dom` is live!
    let mut revoked_out = [None; 64];
    let (revoked_n, woken) = rt
        .revoke_domain_subtree(child_dom, &mut revoked_out, &mut reclaimer)
        .expect("revoke child_dom");
    assert_eq!(revoked_n, 1);
    assert_eq!(woken.len(), 1);
    let w0 = woken.get(0).unwrap();
    assert_eq!(w0.pid, core_pid);
    assert_eq!(
        w0.reason,
        WakeReason::EndpointWaitReady {
            ready_mask: 1u64 << 1
        }
    );

    // Re-dispatch Core: calling `endpoint_wait` on slot 1 now fails with StaleEpoch!
    let mut dispatched_core = false;
    for _ in 0..4 {
        let (p, _, _, _) = rt.dispatch_next().unwrap();
        if p == core_pid {
            dispatched_core = true;
            break;
        }
        rt.yield_running(p, Epoch::INITIAL).unwrap();
    }
    assert!(dispatched_core);
    assert_eq!(
        rt.endpoint_wait(
            core_pid,
            Epoch::INITIAL,
            1u64 << 1,
            WaitTimeout::NonBlockingProbe
        ),
        Err(IpcError::StaleEpoch)
    );

    // 2. Park Core watching `AuthorityScope::Process(target_ph)` (slot 2), then destroy `target_pid`.
    assert_eq!(
        rt.endpoint_wait(core_pid, Epoch::INITIAL, 1u64 << 2, WaitTimeout::Infinite),
        Ok(EndpointWaitOutcome::Parked)
    );
    let _next_ep = rt
        .destroy_process(target_pid, Epoch::INITIAL, &mut reclaimer)
        .expect("destroy target process");

    // Latching a SentinelFault event MUST NOT wake Core on its dead `Process(target_ph)` slot!
    let (_latched, woken_dead) = rt.latch_sentinel_fault(
        FaultKind::PageFault,
        Epoch::INITIAL,
        Epoch::new(2).unwrap(),
    );
    assert!(
        woken_dead.is_empty(),
        "dead AuthorityScope::Process slot must not be woken by wake_supervisor_for_kernel_event"
    );
    assert_eq!(
        rt.processes().get(core_pid).unwrap().summary_state(),
        ProcessState::ParkedWaitSet
    );

    // Wake Core via finite deadline or recreate/verify direct endpoint_wait rejection on dead ProcessHandle:
    // Use `tick_deadlines`? Slot 2 was Infinite; let's test direct StaleEpoch by spawning a second
    // check via `suspend` -> `resume`, or simpler: park with Finite deadline so we can wake cleanly!
    // Re-verify by draining and running direct `endpoint_wait` on dead `Process(target_ph)`.
    rt.suspend_process(core_pid, Epoch::INITIAL).unwrap();
    rt.resume_suspended(core_pid, Epoch::INITIAL).unwrap();
    let (p_core, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_core, core_pid);
    assert_eq!(
        rt.endpoint_wait(
            core_pid,
            Epoch::INITIAL,
            1u64 << 2,
            WaitTimeout::NonBlockingProbe
        ),
        Err(IpcError::StaleEpoch)
    );

    // 3. `AuthorityScope::System` (slot 3) remains live and immediately observes the pending SentinelFault!
    assert_eq!(
        rt.endpoint_wait(
            core_pid,
            Epoch::INITIAL,
            1u64 << 3,
            WaitTimeout::NonBlockingProbe
        ),
        Ok(EndpointWaitOutcome::Ready(1u64 << 3))
    );

    rt.verify_invariants().expect("invariants hold");
    rt.drain_all_for_teardown(&mut reclaimer);
}

#[test]
fn process_exit_rejects_supervisor_core_and_survives_saturated_event_queue() {
    use halos_abi::ProcessExit;
    use halos_ipc::KERNEL_EVENT_QUEUE_CAP;

    let mut rt: KernelRuntime = KernelRuntime::new();
    let mut reclaimer = NoopReclaimer;

    let root_dom = rt
        .domains_mut()
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let worker_dom = rt
        .domains_mut()
        .create_child(
            root_dom,
            dom(2),
            DomainPolicy {
                max_processes: 8,
                ..DomainPolicy::LOGIC_SANDBOX
            },
        )
        .unwrap();

    rt.create_endpoint(ep_id(10), root_dom, Epoch::INITIAL)
        .unwrap();
    rt.create_endpoint(ep_id(11), worker_dom, Epoch::INITIAL)
        .unwrap();

    let core_pid = pid(1);
    let core_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: dom(1),
                rights: CapClass::SENTINEL_CORE,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: ep_id(10),
                rights: EpRights::Recv,
            }),
        },
    ];
    spawn_proc(
        &mut rt,
        SpawnSpec {
            pid: core_pid,
            epoch: Epoch::INITIAL,
            domain: root_dom,
            role: SlotRole::SupervisorCore,
            entry_ep: ep_id(10),
            mutations: &core_muts,
        },
        &mut reclaimer,
    );

    let worker1_pid = pid(2);
    let worker2_pid = pid(3);
    let worker3_pid = pid(4);
    for (wpid, wep) in [(worker1_pid, ep_id(11)), (worker2_pid, ep_id(11)), (worker3_pid, ep_id(11))] {
        spawn_proc(
            &mut rt,
            SpawnSpec {
                pid: wpid,
                epoch: Epoch::INITIAL,
                domain: worker_dom,
                role: SlotRole::Worker,
                entry_ep: wep,
                mutations: &[],
            },
            &mut reclaimer,
        );
    }

    // 1. `SupervisorCore` attempting `exit_process` MUST fail closed with `InsufficientRights`
    //    (maps to `SyscallStatus::PermissionDenied`) without mutating its live slot!
    let (d_core, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(d_core, core_pid);
    assert_eq!(
        rt.exit_process(core_pid, Epoch::INITIAL, 0, &mut reclaimer),
        Err(IpcError::Cap(CapError::InsufficientRights))
    );
    assert_eq!(
        rt.processes().get(core_pid).unwrap().summary_state(),
        ProcessState::Running
    );

    // 2. Park `SupervisorCore` watching `OBSERVE` (slot 1), then exit `worker1` -> wakes Core!
    assert_eq!(
        rt.endpoint_wait(core_pid, Epoch::INITIAL, 1u64 << 1, WaitTimeout::Infinite),
        Ok(EndpointWaitOutcome::Parked)
    );
    let (ev1, woken1) = rt
        .exit_process(worker1_pid, Epoch::INITIAL, 7, &mut reclaimer)
        .expect("worker1 exit must succeed");
    assert_eq!(ev1.exit_code, 7);
    assert_eq!(woken1.len(), 1);
    assert_eq!(woken1.get(0).unwrap().pid, core_pid);
    assert_eq!(
        rt.processes().get(worker1_pid).unwrap().summary_state(),
        ProcessState::Exited
    );

    // 3. Saturate the worker event FIFO to exact `KERNEL_EVENT_QUEUE_CAP = 128`!
    while rt.worker_event_count() < KERNEL_EVENT_QUEUE_CAP {
        let _ = rt
            .push_kernel_event(KernelEvent::ProcessExited(ProcessExit {
                pid: worker1_pid,
                epoch: Epoch::INITIAL,
                exit_code: 0,
            }))
            .expect("fill event queue up to 128");
    }
    assert_eq!(rt.worker_event_count(), KERNEL_EVENT_QUEUE_CAP);

    // 4. Both `exit_process` and `report_fault` on saturated queue MUST succeed cleanly
    //    (never returning `Err(EventQueueFull)` after tearing down `LiveProcBody`)!
    let (ev2, _woken2) = rt
        .exit_process(worker2_pid, Epoch::INITIAL, 99, &mut reclaimer)
        .expect("worker2 exit must succeed even when worker event FIFO is saturated");
    assert_eq!(ev2.exit_code, 99);
    assert_eq!(
        rt.processes().get(worker2_pid).unwrap().summary_state(),
        ProcessState::Exited
    );
    assert_eq!(rt.worker_event_count(), KERNEL_EVENT_QUEUE_CAP);

    let (nf3, _woken3) = rt
        .report_fault(
            FaultReport {
                pid: worker3_pid,
                epoch: Epoch::INITIAL,
                fault_kind: FaultKind::IllegalInstruction,
                ip: 0x40_1000,
                timestamp: 999,
            },
            &mut reclaimer,
        )
        .expect("worker3 fault must succeed even when worker event FIFO is saturated");
    assert_eq!(nf3.pid, worker3_pid);
    assert_eq!(
        rt.processes().get(worker3_pid).unwrap().summary_state(),
        ProcessState::Faulted
    );
    assert_eq!(rt.worker_event_count(), KERNEL_EVENT_QUEUE_CAP);

    rt.verify_invariants().expect("invariants hold");
    rt.drain_all_for_teardown(&mut reclaimer);
}
