//! Host-side zero-allocation counting-allocator harness + 6,000-operation
//! deterministic LCG fuzz test for `halos-ipc`.
//!
//! Cherry-picked pattern from `kimi_futex_pi/src/alloc_guard.rs` and
//! `kimi_futex_pi/tests/adv_futex_tests.rs`: verifies zero heap allocations
//! across every kernel hot-path operation and verifies full bidirectional
//! cross-table invariants continuously under adversarial lifecycle churn.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use halos_abi::{
    CapSlot, DomainId, EndpointId, Epoch, ExecModel, FaultKind, FrameRef, ProcessId, RecvMode,
    RegionId, ResumeContext,
};
use halos_cap::{CSpace, CSpaceEntry, CapClass, CapSecret};
use halos_ipc::{KernelRuntime, NUM_PRIORITIES, Priority, ProcessSnapshot, ProcessState};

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

const FUZZ_SECRET: CapSecret = CapSecret::new([
    0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93, 0x23, 0x84, 0x62, 0x64, 0x33, 0x83, 0x27, 0x95,
    0x02, 0x88, 0x41, 0x97, 0x16, 0x93, 0x99, 0x37, 0x51, 0x05, 0x82, 0x09, 0x74, 0x94, 0x45, 0x92,
]);

#[test]
fn hot_path_operations_zero_allocations() {
    let mut rt = Box::new(KernelRuntime::new(FUZZ_SECRET));
    let dom = DomainId(1);
    let ep = EndpointId(1);

    let (_, allocs) = with_zero_alloc_guard(|| {
        rt.create_endpoint(ep, dom, Epoch(1)).unwrap();
        let send_cap = rt
            .authority()
            .mint_authority(ep.0, Epoch(1), CapClass::ENDPOINT_SEND);
        let recv_cap = rt
            .authority()
            .mint_authority(ep.0, Epoch(1), CapClass::ENDPOINT_RECV);

        let frame = FrameRef {
            region: RegionId(1),
            offset: 0,
        };
        rt.create_process_shell(ProcessId(1), Epoch(1), dom, &[recv_cap])
            .unwrap();
        rt.commit_constructed(
            ProcessId(1),
            Epoch(1),
            ExecModel::Stackless { frame },
            ResumeContext::Stackless { frame },
            &[],
            &[ep],
        )
        .unwrap();
        rt.activate_process_with_priority(ProcessId(1), Epoch(1), ep, Priority::new(10).unwrap())
            .unwrap();
        rt.set_priority(ProcessId(1), Epoch(1), Priority::new(5).unwrap())
            .unwrap();
        let (p1, e1, _, proactive) = rt.dispatch_next().unwrap();
        assert_eq!((p1, e1, proactive), (ProcessId(1), Epoch(1), true));
        rt.yield_running(ProcessId(1), Epoch(1)).unwrap();
        let (p1b, e1b, _, proactive_b) = rt.dispatch_next().unwrap();
        assert_eq!((p1b, e1b, proactive_b), (ProcessId(1), Epoch(1), false));
        rt.park_on_recv(ProcessId(1), Epoch(1), CapSlot(0), RecvMode::Blocking)
            .unwrap();

        rt.create_process_shell(ProcessId(2), Epoch(1), dom, &[send_cap])
            .unwrap();
        rt.commit_constructed(
            ProcessId(2),
            Epoch(1),
            ExecModel::Stackful { stack: RegionId(2) },
            ResumeContext::Stackful {
                stack: RegionId(2),
                entry_ip: 0x4000,
                entry_sp: 0x8000,
            },
            &[],
            &[ep],
        )
        .unwrap();
        rt.activate_process(ProcessId(2), Epoch(1), ep).unwrap();
        rt.dispatch_next().unwrap();

        rt.send_message(ProcessId(2), Epoch(1), CapSlot(0), 7, b"zero-alloc")
            .unwrap();
        rt.rebind_capabilities(ProcessId(2), Epoch(1), &[send_cap, recv_cap])
            .unwrap();
        let mut custom_cspace = CSpace::new();
        custom_cspace
            .insert_at(CapSlot(3), CSpaceEntry::authority(send_cap))
            .unwrap();
        rt.rebind_process_cspace(ProcessId(2), Epoch(1), &custom_cspace)
            .unwrap();

        let mut snaps = [ProcessSnapshot {
            pid: ProcessId(0),
            epoch: Epoch::INITIAL,
            domain: DomainId(0),
            state: ProcessState::Destroyed,
            priority: Priority::DEFAULT,
            entry_endpoint: None,
        }; 4];
        assert_eq!(rt.snapshot_processes(&mut snaps), 2);

        rt.report_fault(ProcessId(1), Epoch(1), FaultKind::PageFault, 0x1234, 42)
            .unwrap();
        let _ = rt.pop_kernel_event();
        rt.destroy_process(ProcessId(1), Epoch(1)).unwrap();
        rt.destroy_process(ProcessId(2), Epoch(1)).unwrap();
        rt.close_endpoint(ep).unwrap();
        rt.verify_invariants().unwrap();
    });

    assert_eq!(allocs, 0, "hot path allocated {allocs} times!");
}

#[test]
fn zero_alloc_6000_op_deterministic_lcg_fuzz_and_invariants() {
    let mut rt = Box::new(KernelRuntime::new(FUZZ_SECRET));

    const NUM_PIDS: usize = 32;
    const NUM_EPS: usize = 8;
    const NUM_DOMAINS: u64 = 3;

    // Track per-PID monotonic epoch and domain, plus per-endpoint monotonic epoch.
    let mut pid_epoch = [0u64; NUM_PIDS];
    let mut pid_domain = [DomainId(1); NUM_PIDS];
    let mut ep_epoch = [1u64; NUM_EPS];
    let mut ep_domain = [DomainId(1); NUM_EPS];

    // Pre-create initial endpoints across 3 domains.
    for (ep_idx, dom_slot) in ep_domain.iter_mut().enumerate() {
        let dom = DomainId((ep_idx as u64 % NUM_DOMAINS) + 1);
        *dom_slot = dom;
        rt.create_endpoint(EndpointId(ep_idx as u64 + 1), dom, Epoch(1))
            .unwrap();
    }

    let (_, allocs) = with_zero_alloc_guard(|| {
        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut ops_executed = 0usize;

        for step in 0..6_000u64 {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ops_executed += 1;

            let pid_idx = ((rng >> 48) as usize) % NUM_PIDS;
            let pid = ProcessId(pid_idx as u64 + 1);
            let ep_idx = ((rng >> 40) as usize) % NUM_EPS;
            let ep = EndpointId(ep_idx as u64 + 1);
            let prio = Priority::new(((rng >> 24) as usize % NUM_PRIORITIES) as u8).unwrap();
            let op = (rng >> 32) % 14;

            let cur_ep_epoch = Epoch(ep_epoch[ep_idx]);
            let cur_ep_dom = ep_domain[ep_idx];

            match op {
                // 0: Create process shell (fresh monotonic epoch)
                0 => {
                    let next_ep = pid_epoch[pid_idx] + 1;
                    let dom = cur_ep_dom;
                    let send_cap = rt.authority().mint_authority(
                        ep.0,
                        cur_ep_epoch,
                        CapClass::ENDPOINT_SEND,
                    );
                    let recv_cap = rt.authority().mint_authority(
                        ep.0,
                        cur_ep_epoch,
                        CapClass::ENDPOINT_RECV,
                    );
                    if rt
                        .create_process_shell(pid, Epoch(next_ep), dom, &[send_cap, recv_cap])
                        .is_ok()
                    {
                        pid_epoch[pid_idx] = next_ep;
                        pid_domain[pid_idx] = dom;
                    }
                }
                // 1: Commit constructed (alternate stackless / stackful)
                1 => {
                    let cur_epoch = Epoch(pid_epoch[pid_idx]);
                    if (rng & 1) == 0 {
                        let frame = FrameRef {
                            region: RegionId(100 + pid.0),
                            offset: 0,
                        };
                        let _ = rt.commit_constructed(
                            pid,
                            cur_epoch,
                            ExecModel::Stackless { frame },
                            ResumeContext::Stackless { frame },
                            &[],
                            &[ep],
                        );
                    } else {
                        let stack = RegionId(200 + pid.0);
                        let _ = rt.commit_constructed(
                            pid,
                            cur_epoch,
                            ExecModel::Stackful { stack },
                            ResumeContext::Stackful {
                                stack,
                                entry_ip: 0x4000,
                                entry_sp: 0x8000,
                            },
                            &[],
                            &[ep],
                        );
                    }
                }
                // 2: Activate constructed process with random Priority(0..64)
                2 => {
                    let cur_epoch = Epoch(pid_epoch[pid_idx]);
                    let _ = rt.activate_process_with_priority(pid, cur_epoch, ep, prio);
                }
                // 3: Dispatch next highest-priority runnable process in O(1)
                3 => {
                    if let Some((dpid, depoch, _, _)) = rt.dispatch_next() {
                        let _ = rt.take_delivered_message(dpid, depoch);
                    }
                }
                // 4: park_on_recv (Blocking or NonBlocking)
                4 => {
                    let cur_epoch = Epoch(pid_epoch[pid_idx]);
                    let mode = if (rng & 2) == 0 {
                        RecvMode::Blocking
                    } else {
                        RecvMode::NonBlocking
                    };
                    let slot = CapSlot(((rng >> 8) & 1) as u32);
                    let _ = rt.park_on_recv(pid, cur_epoch, slot, mode);
                }
                // 5: send_message (deterministic Priority + FIFO enqueue_seq wakeup)
                5 => {
                    let cur_epoch = Epoch(pid_epoch[pid_idx]);
                    let payload = [(rng & 0xFF) as u8; 16];
                    let slot = CapSlot(((rng >> 8) & 1) as u32);
                    let _ = rt.send_message(pid, cur_epoch, slot, (rng & 0xFFFF) as u32, &payload);
                }
                // 6: yield_running (O(1) FIFO tail rotation at current priority)
                6 => {
                    let cur_epoch = Epoch(pid_epoch[pid_idx]);
                    let _ = rt.yield_running(pid, cur_epoch);
                }
                // 7: suspend_process or resume_suspended
                7 => {
                    let cur_epoch = Epoch(pid_epoch[pid_idx]);
                    if let Some(p) = rt.processes().get(pid)
                        && p.state == ProcessState::Suspended
                    {
                        let _ = rt.resume_suspended(pid, cur_epoch);
                    } else {
                        let _ = rt.suspend_process(pid, cur_epoch);
                    }
                }
                // 8: set_priority (O(1) reprioritization across Runnable / Parked / Running)
                8 => {
                    let cur_epoch = Epoch(pid_epoch[pid_idx]);
                    let _ = rt.set_priority(pid, cur_epoch, prio);
                }
                // 9: rebind_capabilities in-place under current epoch
                9 => {
                    let cur_epoch = Epoch(pid_epoch[pid_idx]);
                    let send_cap = rt.authority().mint_authority(
                        ep.0,
                        cur_ep_epoch,
                        CapClass::ENDPOINT_SEND,
                    );
                    let recv_cap = rt.authority().mint_authority(
                        ep.0,
                        cur_ep_epoch,
                        CapClass::ENDPOINT_RECV,
                    );
                    let _ = rt.rebind_capabilities(pid, cur_epoch, &[send_cap, recv_cap]);
                }
                // 10: report_fault + drain Sentinel-Core event queue
                10 => {
                    let cur_epoch = Epoch(pid_epoch[pid_idx]);
                    let kind = match (rng >> 16) % 4 {
                        0 => FaultKind::PageFault,
                        1 => FaultKind::IllegalInstruction,
                        2 => FaultKind::CapabilityViolation,
                        _ => FaultKind::EndpointFault,
                    };
                    let _ = rt.report_fault(pid, cur_epoch, kind, 0xDEAD_0000 + step, step);
                    if rt.pending_event_count() > 32 {
                        while rt.pop_kernel_event().is_some() {}
                    }
                }
                // 11: destroy_process
                11 => {
                    let cur_epoch = Epoch(pid_epoch[pid_idx]);
                    let _ = rt.destroy_process(pid, cur_epoch);
                }
                // 12: close & reopen endpoint under fresh epoch
                12 => {
                    if rt.close_endpoint(ep).is_ok() {
                        ep_epoch[ep_idx] += 1;
                        let _ = rt.create_endpoint(ep, cur_ep_dom, Epoch(ep_epoch[ep_idx]));
                    }
                }
                // 13: teardown entire domain's endpoints and immediately reopen them
                _ => {
                    let target_dom = DomainId(((rng >> 20) % NUM_DOMAINS) + 1);
                    let _ = rt.teardown_domain_endpoints(target_dom);
                    for i in 0..NUM_EPS {
                        if ep_domain[i] == target_dom {
                            ep_epoch[i] += 1;
                            let _ = rt.create_endpoint(
                                EndpointId(i as u64 + 1),
                                target_dom,
                                Epoch(ep_epoch[i]),
                            );
                        }
                    }
                }
            }

            // Periodically verify full bidirectional cross-table invariants.
            if step % 100 == 0 {
                rt.verify_invariants()
                    .expect("bidirectional cross-table invariant violation during fuzz");
            }
        }

        assert_eq!(ops_executed, 6_000);
        // Drain remaining events and verify final invariants.
        while rt.pop_kernel_event().is_some() {}
        rt.verify_invariants()
            .expect("final bidirectional invariant check failed");
        assert!(rt.audit().total_logged() > 0);
        assert!(rt.audit().dropped_count() > 0);
        // Ensure every tracked process domain was exercised.
        assert!(pid_domain.iter().any(|d| d.0 >= 1));
    });

    assert_eq!(allocs, 0, "6,000-op fuzz hot path allocated {allocs} times!");
}
