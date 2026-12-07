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

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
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

#[test]
fn hot_path_operations_zero_allocations() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> =
        std::sync::Mutex::new(KernelRuntime::new());
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = NoopReclaimer;

    let (_, allocs) = with_zero_alloc_guard(|| {
        let dom = rt
            .create_root_domain(DomainId::new(1).unwrap(), DomainPolicy::SENTINEL_CORE_ROOT)
            .unwrap();
        let ep = EndpointId::new(1).unwrap();
        let ep_handle = rt.create_endpoint(ep, dom, Epoch::INITIAL).unwrap();

        let p1 = ProcessId::new(1).unwrap();
        let p2 = ProcessId::new(2).unwrap();
        let recv_muts = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: ep,
                rights: EpRights::Recv,
            }),
        }];
        rt.create_process_shell(
            CreateProcessShellSpec {
                pid: p1,
                epoch: Epoch::INITIAL,
                domain: dom,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &recv_muts,
            },
            |_, _| {
                Ok(CSpaceSlotEntry::new(
                    dom,
                    KernelCap::Endpoint {
                        ep: ep_handle,
                        rights: EpRights::Recv,
                    },
                ))
            },
            &mut reclaimer,
        )
        .unwrap();
        rt.commit_constructed(
            CommitConstructedSpec {
                pid: p1,
                epoch: Epoch::INITIAL,
                exec: ExecState::Stackful {
                    stack_region: RegionId(1),
                    guard_region: RegionId(0),
                    entry_ip: VirtAddr(0x3000),
                    initial_sp: VirtAddr(0x7000),
                },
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
            &mut reclaimer,
        )
        .unwrap();
        rt.activate_process_with_priority(p1, Epoch::INITIAL, ep, Priority::new(10).unwrap())
            .unwrap();
        rt.set_priority(p1, Epoch::INITIAL, Priority::new(5).unwrap())
            .unwrap();
        let (d1, e1, _, proactive) = rt.dispatch_next().unwrap();
        assert_eq!((d1, e1, proactive), (p1, Epoch::INITIAL, false));
        rt.yield_running(p1, Epoch::INITIAL).unwrap();
        let (d1b, e1b, _, proactive_b) = rt.dispatch_next().unwrap();
        assert_eq!((d1b, e1b, proactive_b), (p1, Epoch::INITIAL, false));
        let _ = rt
            .endpoint_wait(p1, Epoch::INITIAL, 1u64 << 1, WaitTimeout::NonBlockingProbe)
            .unwrap();
        rt.park_on_recv(p1, Epoch::INITIAL, CapSlot(1), RecvMode::Blocking, &mut reclaimer)
            .unwrap();

        let send_muts = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: ep,
                rights: EpRights::Send,
            }),
        }];
        rt.create_process_shell(
            CreateProcessShellSpec {
                pid: p2,
                epoch: Epoch::INITIAL,
                domain: dom,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &send_muts,
            },
            |_, _| {
                Ok(CSpaceSlotEntry::new(
                    dom,
                    KernelCap::Endpoint {
                        ep: ep_handle,
                        rights: EpRights::Send,
                    },
                ))
            },
            &mut reclaimer,
        )
        .unwrap();
        rt.commit_constructed(
            CommitConstructedSpec {
                pid: p2,
                epoch: Epoch::INITIAL,
                exec: ExecState::Stackful {
                    stack_region: RegionId(2),
                    guard_region: RegionId(1),
                    entry_ip: VirtAddr(0x4000),
                    initial_sp: VirtAddr(0x8000),
                },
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
            &mut reclaimer,
        )
        .unwrap();
        rt.activate_process(p2, Epoch::INITIAL, ep).unwrap();
        rt.dispatch_next().unwrap();

        let _ = rt.send_message(
            p2,
            Epoch::INITIAL,
            SendRequest {
                slot: CapSlot(1),
                tag: 7,
                payload: b"zero-alloc",
                cap_transfer: None,
            },
            &mut reclaimer,
        )
        .unwrap();
        let _ = rt.rebind_capabilities(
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
            &mut reclaimer,
        )
        .unwrap();

        let mut recs: [Option<ProcessSnapshotRecord>; 4] = [None; 4];
        assert_eq!(rt.snapshot_abi_records(&mut recs), 2);

        let _ = rt.report_fault(
            FaultReport {
                pid: p1,
                epoch: Epoch::INITIAL,
                fault_kind: FaultKind::PageFault,
                ip: 0x1234,
                timestamp: 42,
            },
            &mut reclaimer,
        )
        .unwrap();
        let _ = rt.pop_kernel_event();
        rt.destroy_process(p1, Epoch::INITIAL, &mut reclaimer)
            .unwrap();
        rt.destroy_process(p2, Epoch::INITIAL, &mut reclaimer)
            .unwrap();
        let _ = rt.close_endpoint(ep, &mut reclaimer).unwrap();
        rt.verify_invariants().unwrap();
    });

    assert_eq!(allocs, 0, "hot path allocated {allocs} times!");
}

#[test]
fn zero_alloc_6000_op_deterministic_lcg_fuzz_and_invariants() {
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> =
        std::sync::Mutex::new(KernelRuntime::new());
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = NoopReclaimer;

    const NUM_PIDS: usize = 32;
    const NUM_EPS: usize = 8;
    const NUM_DOMAINS: usize = 3;

    let mut dom_handles: [Option<DomainHandle>; NUM_DOMAINS] = [None; NUM_DOMAINS];
    for (i, slot) in dom_handles.iter_mut().enumerate() {
        let h = rt
            .create_root_domain(
                DomainId::new(i as u64 + 1).unwrap(),
                DomainPolicy::SENTINEL_CORE_ROOT,
            )
            .unwrap();
        *slot = Some(h);
    }

    let mut pid_epoch = [0u64; NUM_PIDS];
    let mut ep_epoch = [1u64; NUM_EPS];
    let mut ep_dom_idx = [0usize; NUM_EPS];

    for (ep_idx, dom_slot) in ep_dom_idx.iter_mut().enumerate() {
        let d = ep_idx % NUM_DOMAINS;
        *dom_slot = d;
        rt.create_endpoint(
            EndpointId::new(ep_idx as u64 + 1).unwrap(),
            dom_handles[d].unwrap(),
            Epoch::INITIAL,
        )
        .unwrap();
    }

    let (_, allocs) = with_zero_alloc_guard(|| {
        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;

        for step in 0..6_000u64 {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);

            let pid_idx = ((rng >> 48) as usize) % NUM_PIDS;
            let pid = ProcessId::new(pid_idx as u64 + 1).unwrap();
            let ep_idx = ((rng >> 40) as usize) % NUM_EPS;
            let ep = EndpointId::new(ep_idx as u64 + 1).unwrap();
            let prio = Priority::new(((rng >> 24) as usize % NUM_PRIORITIES) as u8).unwrap();
            let op = (rng >> 32) % 16;

            let cur_ep_dom = dom_handles[ep_dom_idx[ep_idx]].unwrap();

            match op {
                0 => {
                    let next_ep = pid_epoch[pid_idx] + 1;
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
                        && rt
                            .create_process_shell(
                                CreateProcessShellSpec {
                                    pid,
                                    epoch: Epoch::new(next_ep).unwrap(),
                                    domain: cur_ep_dom,
                                    priority: Priority::DEFAULT,
                                    caller: None,
                                    initial_mutations: &muts,
                                },
                                |spec, _| match spec {
                                    CapGrantSpec::MintEndpoint { rights, .. } => {
                                        Ok(CSpaceSlotEntry::new(
                                            cur_ep_dom,
                                            KernelCap::Endpoint {
                                                ep: eh,
                                                rights: *rights,
                                            },
                                        ))
                                    }
                                    _ => Err(CapError::InvalidGrantSpec),
                                },
                                &mut reclaimer,
                            )
                            .is_ok()
                    {
                        pid_epoch[pid_idx] = next_ep;
                    }
                }
                1 => {
                    if let Some(cur_epoch) = Epoch::new(pid_epoch[pid_idx]) {
                        if (rng & 1) == 0 {
                            let exec = ExecState::Stackless(FrameMeta {
                                schema_hash: [0x42; 32],
                                frame_bytes: 128,
                                resume_state: 0,
                                arena_bump_off: 0,
                                poll_entry: VirtAddr(0x401000),
                                frame_va: VirtAddr(0x4000_00A0),
                            });
                            let _ = rt.commit_constructed(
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
                                &mut reclaimer,
                            );
                        } else {
                            let stack = RegionId((2 + (pid.get() % 20)) as u16);
                            let _ = rt.commit_constructed(
                                CommitConstructedSpec {
                                    pid,
                                    epoch: cur_epoch,
                                    exec: ExecState::Stackful {
                                        stack_region: stack,
                                        guard_region: RegionId(1),
                                        entry_ip: VirtAddr(0x4000),
                                        initial_sp: VirtAddr(0x8000),
                                    },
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
                                &mut reclaimer,
                            );
                        }
                    }
                }
                2 => {
                    if let Some(cur_epoch) = Epoch::new(pid_epoch[pid_idx]) {
                        let _ = rt.activate_process_with_priority(pid, cur_epoch, ep, prio);
                    }
                }
                3 => {
                    let _ = rt.dispatch_next();
                }
                4 => {
                    if let Some(cur_epoch) = Epoch::new(pid_epoch[pid_idx]) {
                        let _ = rt.yield_running(pid, cur_epoch);
                    }
                }
                5 => {
                    if let Some(cur_epoch) = Epoch::new(pid_epoch[pid_idx]) {
                        let mode = if (rng & 2) == 0 {
                            RecvMode::Blocking
                        } else {
                            RecvMode::NonBlocking
                        };
                        let _ = rt.park_on_recv(pid, cur_epoch, CapSlot(2), mode, &mut reclaimer);
                    }
                }
                6 => {
                    if let Some(cur_epoch) = Epoch::new(pid_epoch[pid_idx]) {
                        let _ = rt.send_message(
                            pid,
                            cur_epoch,
                            SendRequest {
                                slot: CapSlot(1),
                                tag: step as u32,
                                payload: b"fuzz",
                                cap_transfer: None,
                            },
                            &mut reclaimer,
                        );
                    }
                }
                7 => {
                    if let Some(cur_epoch) = Epoch::new(pid_epoch[pid_idx]) {
                        let _ = rt.set_priority(pid, cur_epoch, prio);
                    }
                }
                8 => {
                    if let Some(cur_epoch) = Epoch::new(pid_epoch[pid_idx]) {
                        let _ = rt.suspend_process(pid, cur_epoch);
                    }
                }
                9 => {
                    if let Some(cur_epoch) = Epoch::new(pid_epoch[pid_idx]) {
                        let _ = rt.resume_suspended(pid, cur_epoch);
                    }
                }
                10 => {
                    if let Some(cur_epoch) = Epoch::new(pid_epoch[pid_idx])
                        && rt
                            .report_fault(
                                FaultReport {
                                    pid,
                                    epoch: cur_epoch,
                                    fault_kind: FaultKind::PageFault,
                                    ip: 0x1000 + step,
                                    timestamp: step,
                                },
                                &mut reclaimer,
                            )
                            .is_ok()
                    {
                        let _ = rt.pop_kernel_event();
                    }
                }
                11 => {
                    if let Some(cur_epoch) = Epoch::new(pid_epoch[pid_idx]) {
                        let _ = rt.destroy_process(pid, cur_epoch, &mut reclaimer);
                    }
                }
                12 => {
                    if rt.close_endpoint(ep, &mut reclaimer).is_ok() {
                        ep_epoch[ep_idx] += 1;
                        let _ = rt.create_endpoint(
                            ep,
                            cur_ep_dom,
                            Epoch::new(ep_epoch[ep_idx]).unwrap(),
                        );
                    }
                }
                13 => {
                    if let Some(cur_epoch) = Epoch::new(pid_epoch[pid_idx]) {
                        let timeout = match rng & 3 {
                            0 => WaitTimeout::NonBlockingProbe,
                            1 => WaitTimeout::Finite {
                                deadline_tsc: step + 16,
                            },
                            _ => WaitTimeout::Infinite,
                        };
                        let _ = rt.endpoint_wait(pid, cur_epoch, 1u64 << 2, timeout);
                    }
                }
                14 => {
                    let _ = rt.tick_deadlines(step);
                }
                _ => {
                    if let Some(cur_epoch) = Epoch::new(pid_epoch[pid_idx]) {
                        if (rng & 4) == 0 {
                            let _ = rt.poll_park_mask(pid, cur_epoch, 1u64 << 1);
                        } else {
                            let _ = rt.resume_quiescent(pid, cur_epoch);
                        }
                    }
                }
            }

            if (step & 31) == 0 {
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
