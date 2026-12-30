//! Host-side zero-allocation counting-allocator harness + 6,000-operation
//! deterministic LCG fuzz test for `halos-ipc` v0.6.0.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use halos_abi::{
    CapGrantSpec, CapSlot, DomainId, DomainPolicy, EndpointId, EpRights, Epoch, FaultKind, IoClass,
    MountRights, PciBdf, ProcessId, ProcessSnapshotRecord, RecvMode, RegionId, SlotMutation,
    SlotOp, TraceClass, TraceScope, VirtAddr, VolumeId,
};
use halos_mem::ExecState;
use halos_mem::exec::FrameMeta;
use halos_cap::{
    CSpaceSlotEntry, CapError, CapReclaimer, DomainHandle, KernelCap, OwnedVfsMount,
    TraceSessionHandle, VfsMountHandle,
};
use halos_ipc::{
    CommitConstructedSpec, CreateProcessShellSpec, FaultReport, KernelRuntime, NUM_PRIORITIES,
    Priority, SendRequest, WaitTimeout,
};

static TEST_LOCK: Mutex<()> = Mutex::new(());
static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

struct CountingAlloc;

// SAFETY: CountingAlloc forwards all allocations directly to Rust's System allocator.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        }
        // SAFETY: layout is guaranteed non-zero by the GlobalAlloc contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: ptr and layout came from System::alloc in CountingAlloc::alloc.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

fn with_zero_alloc_guard<F, R>(f: F) -> (R, usize)
where
    F: FnOnce() -> R,
{
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    TRACKING.store(true, Ordering::SeqCst);
    let out = f();
    TRACKING.store(false, Ordering::SeqCst);
    let count = ALLOC_COUNT.load(Ordering::SeqCst);
    (out, count)
}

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
        handle: VfsMountHandle,
        volume_id: VolumeId,
        volume_epoch: Epoch,
        new_rights: MountRights,
    ) -> Result<OwnedVfsMount, CapError> {
        Ok(OwnedVfsMount::new(handle, volume_id, volume_epoch, new_rights))
    }
}

fn spawn_hot_path_proc(
    rt: &mut KernelRuntime<(), ()>,
    pid: ProcessId,
    dom: DomainHandle,
    ep_pair: (EndpointId, halos_cap::EndpointHandle, EpRights),
    exec: ExecState,
    reclaimer: &mut NoopReclaimer,
) {
    let (ep, ep_handle, rights) = ep_pair;
    let muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: ep,
            rights,
        }),
    }];
    let res = rt.create_process_shell(
        CreateProcessShellSpec {
            pid,
            epoch: Epoch::INITIAL,
            domain: dom,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &muts,
        },
        |_, _| Ok(CSpaceSlotEntry::new(dom, KernelCap::Endpoint { ep: ep_handle, rights })),
        reclaimer,
    );
    assert!(res.is_ok(), "create shell: {res:?}");
    let res = rt.commit_constructed(
        CommitConstructedSpec {
            pid,
            epoch: Epoch::INITIAL,
            exec,
            heap_region: Some(RegionId(0)),
            arena_capacity: 4096,
            is_rehydrated: false,
            cspace_layout: None,
            caller: None,
            mutations: &[],
            mem: (),
            ctx: (),
        },
        |_, _| Err(CapError::InvalidGrantSpec),
        reclaimer,
    );
    assert!(res.is_ok(), "commit constructed: {res:?}");
}

fn run_hot_path_sequence(
    rt: &mut KernelRuntime<(), ()>,
    reclaimer: &mut NoopReclaimer,
) {
    let Some(dom_id) = DomainId::new(1) else { panic!("dom 1"); };
    let Ok(dom) = rt.create_root_domain(dom_id, DomainPolicy::SENTINEL_CORE_ROOT) else {
        panic!("create_root_domain");
    };
    let Some(ep) = EndpointId::new(1) else { panic!("ep 1"); };
    let Ok(ep_handle) = rt.create_endpoint(ep, dom, Epoch::INITIAL) else {
        panic!("create_endpoint");
    };

    let (Some(p1), Some(p2)) = (ProcessId::new(1), ProcessId::new(2)) else {
        panic!("pids");
    };
    spawn_hot_path_proc(
        rt,
        p1,
        dom,
        (ep, ep_handle, EpRights::Recv),
        ExecState::Stackful {
            stack_region: RegionId(1),
            guard_region: RegionId(0),
            entry_ip: VirtAddr(0x3000),
            initial_sp: VirtAddr(0x7000),
        },
        reclaimer,
    );
    let (Some(pr10), Some(pr5)) = (Priority::new(10), Priority::new(5)) else {
        panic!("prios");
    };
    assert!(rt.activate_process_with_priority(p1, Epoch::INITIAL, ep, pr10).is_ok());
    assert!(rt.set_priority(p1, Epoch::INITIAL, pr5).is_ok());
    let Some((d1, e1, _, proactive)) = rt.dispatch_next() else {
        panic!("dispatch 1");
    };
    assert_eq!((d1, e1, proactive), (p1, Epoch::INITIAL, false));
    assert!(rt.yield_running(p1, Epoch::INITIAL).is_ok());
    let Some((d1b, e1b, _, proactive_b)) = rt.dispatch_next() else {
        panic!("dispatch 1b");
    };
    assert_eq!((d1b, e1b, proactive_b), (p1, Epoch::INITIAL, false));
    assert!(rt
        .endpoint_wait(p1, Epoch::INITIAL, 1u64 << 1, WaitTimeout::NonBlockingProbe)
        .is_ok());
    assert!(rt
        .park_on_recv(p1, Epoch::INITIAL, CapSlot(1), RecvMode::Blocking, reclaimer)
        .is_ok());

    spawn_hot_path_proc(
        rt,
        p2,
        dom,
        (ep, ep_handle, EpRights::Send),
        ExecState::Stackful {
            stack_region: RegionId(2),
            guard_region: RegionId(1),
            entry_ip: VirtAddr(0x4000),
            initial_sp: VirtAddr(0x8000),
        },
        reclaimer,
    );
    assert!(rt.activate_process(p2, Epoch::INITIAL, ep).is_ok());
    assert!(rt.dispatch_next().is_some());
    run_hot_path_ipc_and_teardown(rt, p1, p2, dom, (ep, ep_handle), reclaimer);
}

fn run_hot_path_ipc_and_teardown(
    rt: &mut KernelRuntime<(), ()>,
    p1: ProcessId,
    p2: ProcessId,
    dom: DomainHandle,
    ep_pair: (EndpointId, halos_cap::EndpointHandle),
    reclaimer: &mut NoopReclaimer,
) {
    let (ep, ep_handle) = ep_pair;
    assert!(rt
        .send_message(
            p2,
            Epoch::INITIAL,
            SendRequest {
                slot: CapSlot(1),
                tag: 7,
                payload: b"zero-alloc",
                cap_transfer: None,
            },
            reclaimer,
        )
        .is_ok());
    assert!(rt
        .rebind_capabilities(
            p2,
            Epoch::INITIAL,
            None,
            &[SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: ep,
                    rights: EpRights::SendRecv,
                }),
            }],
            |_, _| {
                Ok(CSpaceSlotEntry::new(
                    dom,
                    KernelCap::Endpoint {
                        ep: ep_handle,
                        rights: EpRights::SendRecv,
                    },
                ))
            },
            reclaimer,
        )
        .is_ok());

    let mut recs: [Option<ProcessSnapshotRecord>; 4] = [None; 4];
    assert_eq!(rt.snapshot_abi_records(&mut recs), 2);

    assert!(rt
        .report_fault(
            FaultReport {
                pid: p1,
                epoch: Epoch::INITIAL,
                fault_kind: FaultKind::PageFault,
                ip: 0x1234,
                timestamp: 42,
            },
            reclaimer,
        )
        .is_ok());
    let _ev = rt.pop_kernel_event();
    assert!(rt.destroy_process(p1, Epoch::INITIAL, reclaimer).is_ok());
    assert!(rt.destroy_process(p2, Epoch::INITIAL, reclaimer).is_ok());
    assert!(rt.close_endpoint(ep, reclaimer).is_ok());
    assert!(rt.verify_invariants().is_ok());
}

#[test]
fn hot_path_operations_zero_allocations() {
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> =
        std::sync::Mutex::new(KernelRuntime::EMPTY);
    let _serial = TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = NoopReclaimer;

    let ((), allocs) = with_zero_alloc_guard(|| {
        run_hot_path_sequence(&mut rt, &mut reclaimer);
    });

    assert_eq!(allocs, 0, "hot path allocated {allocs} times!");
}

const FUZZ_NUM_PIDS: usize = 32;
const FUZZ_NUM_EPS: usize = 8;
const FUZZ_NUM_DOMAINS: usize = 3;

struct FuzzState {
    dom_handles: [Option<DomainHandle>; FUZZ_NUM_DOMAINS],
    pid_epoch: [u64; FUZZ_NUM_PIDS],
    ep_epoch: [u64; FUZZ_NUM_EPS],
    ep_dom_idx: [usize; FUZZ_NUM_EPS],
}

fn fuzz_step_create_or_commit(
    rt: &mut KernelRuntime<(), ()>,
    st: &mut FuzzState,
    op: u64,
    rng: u64,
    target: (usize, ProcessId, EndpointId, DomainHandle),
    reclaimer: &mut NoopReclaimer,
) {
    let (pid_idx, pid, ep, cur_ep_dom) = target;
    if op == 0 {
        let next_ep = st.pid_epoch[pid_idx] + 1;
        let ep_handle = rt.resolve_endpoint_handle(ep);
        let muts = [
            SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: ep,
                    rights: EpRights::Send,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: ep,
                    rights: EpRights::Recv,
                }),
            },
        ];
        if let Some(eh) = ep_handle
            && let Some(new_epoch) = Epoch::new(next_ep)
            && rt
                .create_process_shell(
                    CreateProcessShellSpec {
                        pid,
                        epoch: new_epoch,
                        domain: cur_ep_dom,
                        priority: Priority::DEFAULT,
                        caller: None,
                        initial_mutations: &muts,
                    },
                    |spec, _| match spec {
                        CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                            cur_ep_dom,
                            KernelCap::Endpoint {
                                ep: eh,
                                rights: *rights,
                            },
                        )),
                        _ => Err(CapError::InvalidGrantSpec),
                    },
                    reclaimer,
                )
                .is_ok()
        {
            st.pid_epoch[pid_idx] = next_ep;
        }
        return;
    }
    if let Some(cur_epoch) = Epoch::new(st.pid_epoch[pid_idx]) {
        let exec = if (rng & 1) == 0 {
            ExecState::Stackless(FrameMeta {
                schema_hash: [0x42; 32],
                frame_bytes: 128,
                resume_state: 0,
                arena_bump_off: 0,
                poll_entry: VirtAddr(0x0040_1000),
                frame_va: VirtAddr(0x4000_00A0),
            })
        } else {
            let stack_id = u16::try_from(2 + (pid.get() % 20)).unwrap_or(2);
            ExecState::Stackful {
                stack_region: RegionId(stack_id),
                guard_region: RegionId(1),
                entry_ip: VirtAddr(0x4000),
                initial_sp: VirtAddr(0x8000),
            }
        };
        let _res = rt.commit_constructed(
            CommitConstructedSpec {
                pid,
                epoch: cur_epoch,
                exec,
                heap_region: Some(RegionId(0)),
                arena_capacity: 4096,
                is_rehydrated: false,
                cspace_layout: None,
                caller: None,
                mutations: &[],
                mem: (),
                ctx: (),
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            reclaimer,
        );
    }
}

fn fuzz_step_ipc_and_lifecycle(
    rt: &mut KernelRuntime<(), ()>,
    st: &mut FuzzState,
    op: u64,
    step: u64,
    rng: u64,
    ids: (usize, ProcessId, usize, EndpointId, Priority, DomainHandle),
    reclaimer: &mut NoopReclaimer,
) {
    let (pid_idx, pid, _ep_idx, ep, prio, _cur_ep_dom) = ids;
    let cur_epoch = Epoch::new(st.pid_epoch[pid_idx]);
    match op {
        2 => {
            if let Some(ce) = cur_epoch {
                let _res = rt.activate_process_with_priority(pid, ce, ep, prio);
            }
        }
        3 => {
            let _res = rt.dispatch_next();
        }
        4 => {
            if let Some(ce) = cur_epoch {
                let _res = rt.yield_running(pid, ce);
            }
        }
        5 => {
            if let Some(ce) = cur_epoch {
                let mode = if (rng & 2) == 0 {
                    RecvMode::Blocking
                } else {
                    RecvMode::NonBlocking
                };
                let _res = rt.park_on_recv(pid, ce, CapSlot(2), mode, reclaimer);
            }
        }
        6 => {
            if let Some(ce) = cur_epoch {
                let tag = u32::try_from(step).unwrap_or(u32::MAX);
                let _res = rt.send_message(
                    pid,
                    ce,
                    SendRequest {
                        slot: CapSlot(1),
                        tag,
                        payload: b"fuzz",
                        cap_transfer: None,
                    },
                    reclaimer,
                );
            }
        }
        7 => {
            if let Some(ce) = cur_epoch {
                let _res = rt.set_priority(pid, ce, prio);
            }
        }
        8 => {
            if let Some(ce) = cur_epoch {
                let _res = rt.suspend_process(pid, ce);
            }
        }
        9 => {
            if let Some(ce) = cur_epoch {
                let _res = rt.resume_suspended(pid, ce);
            }
        }
        10..=15 => fuzz_step_fault_and_wait(rt, st, op, step, rng, ids, reclaimer),
        _ => {}
    }
}

fn fuzz_step_fault_and_wait(
    rt: &mut KernelRuntime<(), ()>,
    st: &mut FuzzState,
    op: u64,
    step: u64,
    rng: u64,
    ids: (usize, ProcessId, usize, EndpointId, Priority, DomainHandle),
    reclaimer: &mut NoopReclaimer,
) {
    let (pid_idx, pid, ep_idx, ep, _prio, cur_ep_dom) = ids;
    let cur_epoch = Epoch::new(st.pid_epoch[pid_idx]);
    match op {
        10 => {
            if let Some(ce) = cur_epoch
                && rt
                    .report_fault(
                        FaultReport {
                            pid,
                            epoch: ce,
                            fault_kind: FaultKind::PageFault,
                            ip: 0x1000 + step,
                            timestamp: step,
                        },
                        reclaimer,
                    )
                    .is_ok()
            {
                let _ev = rt.pop_kernel_event();
            }
        }
        11 => {
            if let Some(ce) = cur_epoch {
                let _res = rt.destroy_process(pid, ce, reclaimer);
            }
        }
        12 => {
            if rt.close_endpoint(ep, reclaimer).is_ok() {
                st.ep_epoch[ep_idx] += 1;
                if let Some(ne) = Epoch::new(st.ep_epoch[ep_idx]) {
                    let _res = rt.create_endpoint(ep, cur_ep_dom, ne);
                }
            }
        }
        13 => {
            if let Some(ce) = cur_epoch {
                let timeout = match rng & 3 {
                    0 => WaitTimeout::NonBlockingProbe,
                    1 => WaitTimeout::Finite {
                        deadline_tsc: step + 16,
                    },
                    _ => WaitTimeout::Infinite,
                };
                let _res = rt.endpoint_wait(pid, ce, 1u64 << 2, timeout);
            }
        }
        14 => {
            let _res = rt.tick_deadlines(step);
        }
        _ => {
            if let Some(ce) = cur_epoch {
                if (rng & 4) == 0 {
                    let _res = rt.poll_park_mask(pid, ce, 1u64 << 1);
                } else {
                    let _res = rt.resume_quiescent(pid, ce);
                }
            }
        }
    }
}

#[test]
fn zero_alloc_6000_op_deterministic_lcg_fuzz_and_invariants() {
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> =
        std::sync::Mutex::new(KernelRuntime::EMPTY);
    let _serial = TEST_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = NoopReclaimer;

    let mut st = FuzzState {
        dom_handles: [None; FUZZ_NUM_DOMAINS],
        pid_epoch: [0u64; FUZZ_NUM_PIDS],
        ep_epoch: [1u64; FUZZ_NUM_EPS],
        ep_dom_idx: [0usize; FUZZ_NUM_EPS],
    };
    for (i, slot) in st.dom_handles.iter_mut().enumerate() {
        let h = rt
            .create_root_domain(
                DomainId::new(i as u64 + 1).unwrap(),
                DomainPolicy::SENTINEL_CORE_ROOT,
            )
            .unwrap();
        *slot = Some(h);
    }
    for (ep_idx, dom_slot) in st.ep_dom_idx.iter_mut().enumerate() {
        let d = ep_idx % FUZZ_NUM_DOMAINS;
        *dom_slot = d;
        rt.create_endpoint(
            EndpointId::new(ep_idx as u64 + 1).unwrap(),
            st.dom_handles[d].unwrap(),
            Epoch::INITIAL,
        )
        .unwrap();
    }

    let ((), allocs) = with_zero_alloc_guard(|| {
        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        for step in 0..6_000u64 {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);

            let pid_idx = usize::try_from((rng >> 48) % (FUZZ_NUM_PIDS as u64)).unwrap();
            let pid = ProcessId::new(pid_idx as u64 + 1).unwrap();
            let ep_idx = usize::try_from((rng >> 40) % (FUZZ_NUM_EPS as u64)).unwrap();
            let ep = EndpointId::new(ep_idx as u64 + 1).unwrap();
            let prio_val = u8::try_from((rng >> 24) % (NUM_PRIORITIES as u64)).unwrap();
            let prio = Priority::new(prio_val).unwrap();
            let op = (rng >> 32) % 16;
            let cur_ep_dom = st.dom_handles[st.ep_dom_idx[ep_idx]].unwrap();

            if op <= 1 {
                fuzz_step_create_or_commit(
                    &mut rt,
                    &mut st,
                    op,
                    rng,
                    (pid_idx, pid, ep, cur_ep_dom),
                    &mut reclaimer,
                );
            } else {
                fuzz_step_ipc_and_lifecycle(
                    &mut rt,
                    &mut st,
                    op,
                    step,
                    rng,
                    (pid_idx, pid, ep_idx, ep, prio, cur_ep_dom),
                    &mut reclaimer,
                );
            }

            if step.is_multiple_of(32) {
                rt.verify_invariants()
                    .expect("invariants must hold across 6000-op fuzz");
            }
        }

        rt.verify_invariants().unwrap();
        rt.drain_all_for_teardown(&mut reclaimer);
        rt.verify_invariants().unwrap();
    });

    assert_eq!(allocs, 0, "6000-op fuzz allocated {allocs} times!");
}
