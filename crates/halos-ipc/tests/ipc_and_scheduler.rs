//! Comprehensive v0.6.0 security, `LeaseUntilReply`, `QA-007` queued
//! `InFlightCapTransfer`, `DomainTable::revoke_subtree`, `RebindCapabilities`,
//! 64-bit epoch wraparound immunity, and O(1) scheduler tests for `halos-ipc`.

use halos_abi::{
    CAP_SLOT_HEAP, CapClass, CapGrantSpec, CapSlot, CapTransfer, CapTransferMode, DomainId,
    DomainPolicy, EndpointId, EpRights, Epoch, FaultKind, IoClass, KernelEvent, ModuleId,
    MountRights, PciBdf, ProcessId, ProcessSnapshotRecord, RECV_NO_LEASED_SLOT, RecvFlags, RecvMode,
    RegionId, RightsAttenuation, SlotMutation, SlotOp, SyscallStatus, TraceClass, TraceScope,
    VirtAddr, VolumeId,
};
use halos_mem::ExecState;
use halos_mem::exec::FrameMeta;
use halos_cap::{
    AuthorityScope, BootImageTag, CSpaceSlotEntry, CapError, CapReclaimer, KernelCap,
    MAX_DOMAINS, OwnedDeviceGrant, OwnedVfsMount, TableMinter, TraceSessionHandle, VfsMountHandle,
};
use halos_ipc::{
    CommitConstructedSpec, CreateProcessShellSpec, ENDPOINT_QUEUE_CAP, FaultReport, IpcError,
    KernelRuntime, Priority, ProcessState, RecvOutcome, SendOutcome, SendRequest,
};

#[derive(Default, Debug)]
struct CountingReclaimer {
    reclaimed_devices: usize,
    reclaimed_io_queues: usize,
    reclaimed_traces: usize,
    reclaimed_mounts: usize,
    reclaimed_shutdowns: usize,
}

impl CapReclaimer for CountingReclaimer {
    fn reclaim_device_io(
        &mut self,
        _bdf: PciBdf,
        _iommu_domain: DomainId,
        _grant_epoch: Epoch,
        _rights: IoClass,
    ) {
        self.reclaimed_devices += 1;
    }
    fn reclaim_io_queue(
        &mut self,
        _bdf: PciBdf,
        _queue_index: u16,
        _max_descriptors: u16,
        _grant_epoch: Epoch,
    ) {
        self.reclaimed_io_queues += 1;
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
        self.reclaimed_traces += 1;
    }
    fn reclaim_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: VolumeId,
        _volume_epoch: Epoch,
        _rights: MountRights,
    ) {
        self.reclaimed_mounts += 1;
    }
    fn reclaim_shutdown(&mut self) {
        self.reclaimed_shutdowns += 1;
    }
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

fn pid(n: u64) -> ProcessId {
    ProcessId::new(n).unwrap()
}
fn dom_id(n: u64) -> DomainId {
    DomainId::new(n).unwrap()
}
fn ep_id(n: u64) -> EndpointId {
    EndpointId::new(n).unwrap()
}
fn ep(n: u64) -> Epoch {
    Epoch::new(n).unwrap()
}

fn spawn_stackful(
    rt: &mut KernelRuntime,
    proc_id: (ProcessId, Epoch),
    domain: halos_cap::DomainHandle,
    sched: (EndpointId, Priority),
    mutations: &[SlotMutation],
    resolve: impl FnMut(&CapGrantSpec, &mut CountingReclaimer) -> Result<CSpaceSlotEntry, CapError>,
    reclaimer: &mut CountingReclaimer,
) {
    let (p, epoch) = proc_id;
    let (entry_ep, prio) = sched;
    rt.create_process_shell(
        CreateProcessShellSpec {
            pid: p,
            epoch,
            domain,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: mutations,
        },
        resolve,
        reclaimer,
    )
    .unwrap();
    rt.commit_constructed(
        CommitConstructedSpec {
            pid: p,
            epoch,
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
        reclaimer,
    )
    .unwrap();
    rt.activate_process_with_priority(p, epoch, entry_ep, prio)
        .unwrap();
}

#[test]
fn lease_until_reply_direct_and_queued_auto_revoke_on_reply_and_fault() {
    let mut rt = KernelRuntime::new();
    let mut reclaimer = CountingReclaimer::default();
    let img_minter: TableMinter<BootImageTag> = TableMinter::new();

    let core_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let berth_dom = rt
        .create_child_domain(core_dom, dom_id(2), DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();

    let req_ep = ep_id(10);
    let reply_ep = ep_id(11);
    let req_handle = rt
        .create_bridged_endpoint(req_ep, core_dom, berth_dom, ep(1))
        .unwrap();
    let reply_handle = rt
        .create_bridged_endpoint(reply_ep, berth_dom, core_dom, ep(1))
        .unwrap();

    let boot_img = img_minter.mint(0, ep(1));
    let mod_id = ModuleId::new(42).unwrap();

    // Core holds: slot 1 = req_ep(Send), slot 2 = reply_ep(Recv), slot 3 = ImageRead(mod 42).
    let core_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: req_ep,
                rights: EpRights::Send,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: reply_ep,
                rights: EpRights::Recv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id: mod_id }),
        },
    ];
    spawn_stackful(
        &mut rt,
        (pid(1), ep(1)),
        core_dom,
        (reply_ep, Priority::new(1).unwrap()),
        &core_muts,
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { endpoint, rights } => {
                let h = if *endpoint == req_ep {
                    req_handle
                } else {
                    reply_handle
                };
                Ok(CSpaceSlotEntry::new(
                    core_dom,
                    KernelCap::Endpoint {
                        ep: h,
                        rights: *rights,
                    },
                ))
            }
            CapGrantSpec::MintImageRead { module_id } => Ok(CSpaceSlotEntry::new(
                core_dom,
                KernelCap::ImageRead {
                    image: boot_img,
                    module_id: *module_id,
                    lease_reply_ep: None,
                },
            )),
            _ => Err(CapError::InvalidGrantSpec),
        },
        &mut reclaimer,
    );

    // Berth holds: slot 1 = req_ep(Recv), slot 2 = reply_ep(Send), slot 4 = empty lease slot.
    let berth_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: req_ep,
                rights: EpRights::Recv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: reply_ep,
                rights: EpRights::Send,
            }),
        },
    ];
    spawn_stackful(
        &mut rt,
        (pid(2), ep(1)),
        berth_dom,
        (req_ep, Priority::new(2).unwrap()),
        &berth_muts,
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { endpoint, rights } => {
                let h = if *endpoint == req_ep {
                    req_handle
                } else {
                    reply_handle
                };
                Ok(CSpaceSlotEntry::new(
                    core_dom,
                    KernelCap::Endpoint {
                        ep: h,
                        rights: *rights,
                    },
                ))
            }
            _ => Err(CapError::InvalidGrantSpec),
        },
        &mut reclaimer,
    );

    // ── Phase A: Queued LeaseUntilReply (Core sends before Berth parks) ──
    let (p_core, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_core, pid(1));

    let lease_xfer = CapTransfer {
        src_slot: CapSlot(3),
        mode: CapTransferMode::LeaseUntilReply {
            reply_ep_slot: CapSlot(2),
            dst_lease_slot: CapSlot(4),
        },
        attenuate_rights: RightsAttenuation::ImageRead,
    };
    let (send_res, _) = rt
        .send_message(
            pid(1),
            ep(1),
            SendRequest {
                slot: CapSlot(1),
                tag: 0xB001,
                payload: b"parse-req-1",
                cap_transfer: Some(lease_xfer),
            },
            &mut reclaimer,
        )
        .unwrap();
    assert_eq!(send_res, SendOutcome::Enqueued { queued_len: 1 });
    rt.yield_running(pid(1), ep(1)).unwrap();

    // Dispatch Berth (priority 2): Core yielded at prio 1, so park Core on reply_ep first.
    let (p_core2, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_core2, pid(1));
    assert_eq!(
        rt.park_on_recv(pid(1), ep(1), CapSlot(2), RecvMode::Blocking, &mut reclaimer)
            .unwrap(),
        RecvOutcome::Parked
    );

    let (p_berth, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_berth, pid(2));
    let RecvOutcome::Message(req_msg) = rt
        .park_on_recv(
            pid(2),
            ep(1),
            CapSlot(1),
            RecvMode::NonBlocking,
            &mut reclaimer,
        )
        .unwrap()
    else {
        panic!("Berth must receive queued BerthParseReq");
    };
    assert_eq!(req_msg.sender_pid(), pid(1));
    assert_eq!(req_msg.sender_domain(), dom_id(1));
    assert_eq!(req_msg.leased_cap_slot(), Some(CapSlot(4)));
    assert!(req_msg.is_lease_attached());
    assert!(req_msg.meta.flags.contains(RecvFlags::TIER_A_INLINE));

    // Verify Berth's slot 4 holds the leased ImageRead bound to reply_handle.
    let (img, mid, bound_ep) = rt
        .cspace(pid(2), ep(1))
        .unwrap()
        .validate_image_read(rt.domains(), CapSlot(4))
        .unwrap();
    assert_eq!((img, mid, bound_ep), (boot_img, mod_id, Some(reply_handle)));

    // Berth MUST NOT be able to re-delegate its leased slot (Copy or Move -> PermissionDenied).
    let redelegate = CapTransfer {
        src_slot: CapSlot(4),
        mode: CapTransferMode::Copy {
            dst_slot: CapSlot(5),
        },
        attenuate_rights: RightsAttenuation::Keep,
    };
    assert_eq!(
        rt.send_message(
            pid(2),
            ep(1),
            SendRequest {
                slot: CapSlot(2),
                tag: 0xBAD1,
                payload: b"steal",
                cap_transfer: Some(redelegate),
            },
            &mut reclaimer,
        )
        .unwrap_err(),
        IpcError::Cap(CapError::LeaseCannotDelegate)
    );
    // Lease must still be intact after failed re-delegation attempt, and Core still parked!
    assert!(rt
        .cspace(pid(2), ep(1))
        .unwrap()
        .validate_image_read(rt.domains(), CapSlot(4))
        .is_ok());

    // Berth sends legitimate reply on reply_ep -> lease in slot 4 auto-revoked immediately!
    let (reply_out, _) = rt
        .send_message(
            pid(2),
            ep(1),
            SendRequest {
                slot: CapSlot(2),
                tag: 0xB002,
                payload: b"manifest-ok",
                cap_transfer: None,
            },
            &mut reclaimer,
        )
        .unwrap();
    assert!(matches!(
        reply_out,
        SendOutcome::DeliveredToWaiter {
            woken_pid,
            ..
        } if woken_pid == pid(1)
    ));
    assert_eq!(
        rt.cspace(pid(2), ep(1)).unwrap().get_raw(CapSlot(4)),
        Err(CapError::SlotEmpty),
        "LeaseUntilReply slot MUST be auto-revoked on reply EndpointSend"
    );

    // ── Phase B: Direct Rendezvous LeaseUntilReply + Auto-Revoke on Fault ──
    assert_eq!(
        rt.park_on_recv(pid(2), ep(1), CapSlot(1), RecvMode::Blocking, &mut reclaimer)
            .unwrap(),
        RecvOutcome::Parked
    );
    let (p_core3, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_core3, pid(1));
    let _ = rt.take_delivered_message(pid(1), ep(1)).unwrap().unwrap();

    let (rendezvous_out, _) = rt
        .send_message(
            pid(1),
            ep(1),
            SendRequest {
                slot: CapSlot(1),
                tag: 0xB003,
                payload: b"parse-req-2",
                cap_transfer: Some(lease_xfer),
            },
            &mut reclaimer,
        )
        .unwrap();
    match rendezvous_out {
        SendOutcome::DeliveredToWaiter { woken_pid, .. } => {
            assert_eq!(woken_pid, pid(2));
            let delivered = rt
                .processes()
                .get(pid(2))
                .unwrap()
                .delivered_message()
                .expect("woken receiver holds delivered message");
            assert_eq!(delivered.leased_cap_slot(), Some(CapSlot(4)));
            assert!(delivered.is_lease_attached());
        }
        other => panic!("expected DeliveredToWaiter, got {other:?}"),
    }
    assert!(rt
        .cspace(pid(2), ep(1))
        .unwrap()
        .validate_image_read(rt.domains(), CapSlot(4))
        .is_ok());

    // Berth faults before replying -> LiveProcBody + CSpace dropped immediately, lease gone!
    let _ = rt.report_fault(
        FaultReport {
            pid: pid(2),
            epoch: ep(1),
            fault_kind: FaultKind::PageFault,
            ip: 0xDEAD_BEEF,
            timestamp: 999,
        },
        &mut reclaimer,
    )
    .unwrap();
    assert_eq!(
        rt.processes().get(pid(2)).unwrap().summary_state(),
        ProcessState::Faulted
    );
    assert_eq!(
        rt.cspace(pid(2), ep(1)).unwrap_err(),
        IpcError::InvalidStateTransition
    );
    assert!(matches!(
        rt.pop_kernel_event(),
        Some(KernelEvent::Fault(f)) if f.pid == pid(2) && f.fault == FaultKind::PageFault
    ));
    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}


#[test]
fn byzantine_berth_ceiling_enforced_both_rendezvous_and_queued_with_zero_leaks() {
    let mut rt = KernelRuntime::new();
    let mut reclaimer = CountingReclaimer::default();

    let core_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let berth_dom = rt
        .create_child_domain(core_dom, dom_id(2), DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();

    let bridge_ep = ep_id(20);
    let bridge_handle = rt
        .create_bridged_endpoint(bridge_ep, core_dom, berth_dom, ep(1))
        .unwrap();

    let bdf = PciBdf::new(0, 0, 4, 0).unwrap();

    // Core holds: slot 1 = bridge_ep(Send), slot 2 = Authority(CONSTRUCT), slot 3 = DeviceIo(linear!).
    let core_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: bridge_ep,
                rights: EpRights::Send,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: dom_id(1),
                rights: CapClass::CONSTRUCT,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo {
                bdf,
                iommu_domain: dom_id(1),
                rights: IoClass::MMIO,
            }),
        },
    ];
    spawn_stackful(
        &mut rt,
        (pid(1), ep(1)),
        core_dom,
        (bridge_ep, Priority::new(1).unwrap()),
        &core_muts,
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                core_dom,
                KernelCap::Endpoint {
                    ep: bridge_handle,
                    rights: *rights,
                },
            )),
            CapGrantSpec::MintSupervisor { rights, .. } => Ok(CSpaceSlotEntry::new(
                core_dom,
                KernelCap::Authority {
                    scope: AuthorityScope::System,
                    rights: *rights,
                },
            )),
            CapGrantSpec::MintDeviceIo {
                bdf,
                iommu_domain,
                rights,
            } => Ok(CSpaceSlotEntry::new(
                core_dom,
                KernelCap::DeviceIo {
                    grant: OwnedDeviceGrant::mint(*bdf, *iommu_domain, Epoch::INITIAL),
                    rights: *rights,
                },
            )),
            _ => Err(CapError::InvalidGrantSpec),
        },
        &mut reclaimer,
    );

    // Berth holds: slot 1 = bridge_ep(Recv).
    let berth_muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: bridge_ep,
            rights: EpRights::Recv,
        }),
    }];
    spawn_stackful(
        &mut rt,
        (pid(2), ep(1)),
        berth_dom,
        (bridge_ep, Priority::new(2).unwrap()),
        &berth_muts,
        |_, _| {
            Ok(CSpaceSlotEntry::new(
                core_dom,
                KernelCap::Endpoint {
                    ep: bridge_handle,
                    rights: EpRights::Recv,
                },
            ))
        },
        &mut reclaimer,
    );

    // 1. Queued path (`QA-007` rule 2): Byzantine Core tries to queue CONSTRUCT and DeviceIo toward Berth.
    rt.dispatch_next().unwrap(); // Core running
    let copy_construct = CapTransfer {
        src_slot: CapSlot(2),
        mode: CapTransferMode::Copy {
            dst_slot: CapSlot(5),
        },
        attenuate_rights: RightsAttenuation::Keep,
    };
    let err = rt
        .send_message(
            pid(1),
            ep(1),
            SendRequest {
                slot: CapSlot(1),
                tag: 1,
                payload: b"byz-construct",
                cap_transfer: Some(copy_construct),
            },
            &mut reclaimer,
        )
        .unwrap_err();
    assert_eq!(err, IpcError::Cap(CapError::DomainCeilingExceeded));
    assert_eq!(err.to_syscall_status(), SyscallStatus::PermissionDenied);

    let move_device = CapTransfer {
        src_slot: CapSlot(3),
        mode: CapTransferMode::Move {
            dst_slot: CapSlot(6),
        },
        attenuate_rights: RightsAttenuation::Keep,
    };
    let err2 = rt
        .send_message(
            pid(1),
            ep(1),
            SendRequest {
                slot: CapSlot(1),
                tag: 2,
                payload: b"byz-device",
                cap_transfer: Some(move_device),
            },
            &mut reclaimer,
        )
        .unwrap_err();
    assert_eq!(err2, IpcError::Cap(CapError::DomainCeilingExceeded));
    // Core's linear DeviceIo grant MUST remain intact in slot 3 (rollback-atomic)!
    assert!(rt.cspace(pid(1), ep(1)).unwrap().get_raw(CapSlot(3)).is_ok());
    assert_eq!(reclaimer.reclaimed_devices, 0);

    // 2. Direct rendezvous path: park Berth, then Byzantine Core tries Move(DeviceIo) directly.
    rt.yield_running(pid(1), ep(1)).unwrap();
    rt.set_priority(pid(1), ep(1), Priority::new(10).unwrap())
        .unwrap();
    let (p_berth, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_berth, pid(2));
    assert_eq!(
        rt.park_on_recv(pid(2), ep(1), CapSlot(1), RecvMode::Blocking, &mut reclaimer)
            .unwrap(),
        RecvOutcome::Parked
    );
    let (p_core, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_core, pid(1));

    let err3 = rt
        .send_message(
            pid(1),
            ep(1),
            SendRequest {
                slot: CapSlot(1),
                tag: 3,
                payload: b"byz-rendezvous",
                cap_transfer: Some(move_device),
            },
            &mut reclaimer,
        )
        .unwrap_err();
    assert_eq!(err3, IpcError::Cap(CapError::DomainCeilingExceeded));
    // Berth MUST still be parked; Core's slot 3 MUST still be intact!
    assert_eq!(
        rt.processes().get(pid(2)).unwrap().summary_state(),
        ProcessState::ParkedOnEndpoint(bridge_ep)
    );
    assert!(rt.cspace(pid(1), ep(1)).unwrap().get_raw(CapSlot(3)).is_ok());
    assert_eq!(rt.verify_invariants(), Ok(()));

    rt.drain_all_for_teardown(&mut reclaimer);
    assert_eq!(reclaimer.reclaimed_devices, 1);
}

#[test]
fn queued_cap_transfer_slot_occupied_retries_and_revoked_grant_avoids_hol_dos() {
    let mut rt = KernelRuntime::new();
    let mut reclaimer = CountingReclaimer::default();

    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let sub_dom = rt
        .create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    let chan_ep = ep_id(30);
    let chan_handle = rt.create_endpoint(chan_ep, root_dom, ep(1)).unwrap();
    let bdf_a = PciBdf::new(0, 0, 5, 0).unwrap();
    let bdf_b = PciBdf::new(0, 0, 6, 0).unwrap();

    // Sender (pid 1, root_dom): slot 1 = chan_ep(Send), slot 2 = DeviceIo(granted by sub_dom), slot 3 = DeviceIo(granted by root_dom).
    let sender_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: chan_ep,
                rights: EpRights::Send,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo {
                bdf: bdf_a,
                iommu_domain: dom_id(2),
                rights: IoClass::MMIO,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo {
                bdf: bdf_b,
                iommu_domain: dom_id(1),
                rights: IoClass::MMIO,
            }),
        },
    ];
    spawn_stackful(
        &mut rt,
        (pid(1), ep(1)),
        root_dom,
        (chan_ep, Priority::new(1).unwrap()),
        &sender_muts,
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                root_dom,
                KernelCap::Endpoint {
                    ep: chan_handle,
                    rights: *rights,
                },
            )),
            CapGrantSpec::MintDeviceIo {
                bdf,
                iommu_domain,
                rights,
            } => {
                let grant_dom = if *iommu_domain == dom_id(2) {
                    sub_dom
                } else {
                    root_dom
                };
                Ok(CSpaceSlotEntry::new(
                    grant_dom,
                    KernelCap::DeviceIo {
                        grant: OwnedDeviceGrant::mint(*bdf, *iommu_domain, Epoch::INITIAL),
                        rights: *rights,
                    },
                ))
            }
            _ => Err(CapError::InvalidGrantSpec),
        },
        &mut reclaimer,
    );

    // Receiver (pid 2, root_dom): slot 1 = chan_ep(Recv), slot 5 = pre-occupied dummy endpoint cap.
    let recv_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: chan_ep,
                rights: EpRights::Recv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(5),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: chan_ep,
                rights: EpRights::Send,
            }),
        },
    ];
    spawn_stackful(
        &mut rt,
        (pid(2), ep(1)),
        root_dom,
        (chan_ep, Priority::new(2).unwrap()),
        &recv_muts,
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                root_dom,
                KernelCap::Endpoint {
                    ep: chan_handle,
                    rights: *rights,
                },
            )),
            _ => Err(CapError::InvalidGrantSpec),
        },
        &mut reclaimer,
    );

    // Sender queues msg 1 (Move DeviceIo from sub_dom -> dst slot 5) and msg 2 (Move DeviceIo from root_dom -> dst slot 5).
    rt.dispatch_next().unwrap(); // pid 1 running
    let _ = rt.send_message(
        pid(1),
        ep(1),
        SendRequest {
            slot: CapSlot(1),
            tag: 101,
            payload: b"msg-sub-dom",
            cap_transfer: Some(CapTransfer {
                src_slot: CapSlot(2),
                mode: CapTransferMode::Move {
                    dst_slot: CapSlot(5),
                },
                attenuate_rights: RightsAttenuation::Keep,
            }),
        },
        &mut reclaimer,
    )
    .unwrap();
    let _ = rt.send_message(
        pid(1),
        ep(1),
        SendRequest {
            slot: CapSlot(1),
            tag: 102,
            payload: b"msg-root-dom",
            cap_transfer: Some(CapTransfer {
                src_slot: CapSlot(3),
                mode: CapTransferMode::Move {
                    dst_slot: CapSlot(5),
                },
                attenuate_rights: RightsAttenuation::Keep,
            }),
        },
        &mut reclaimer,
    )
    .unwrap();
    rt.yield_running(pid(1), ep(1)).unwrap();

    // Revoke sub_dom while msg 1 is in flight!
    let mut revoked = [None; MAX_DOMAINS];
    assert_eq!(
        rt.revoke_domain_subtree(sub_dom, &mut revoked, &mut reclaimer)
            .unwrap()
            .0,
        1
    );

    // Dispatch receiver (pid 2): first recv encounters msg 1 whose grant_domain (sub_dom) is revoked!
    // Even though slot 5 is occupied, QA-007 checks security/liveness BEFORE SlotOccupied,
    // immediately reclaims bdf_a, and discards msg 1 so msg 2 is NOT HoL-blocked!
    rt.set_priority(pid(1), ep(1), Priority::new(10).unwrap())
        .unwrap();
    let (p_recv, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_recv, pid(2));
    assert_eq!(
        rt.park_on_recv(
            pid(2),
            ep(1),
            CapSlot(1),
            RecvMode::NonBlocking,
            &mut reclaimer,
        ),
        Err(IpcError::Cap(CapError::DomainRevoked))
    );
    assert_eq!(
        reclaimer.reclaimed_devices, 1,
        "stale queued DeviceIo MUST be reclaimed on discard"
    );

    // Next recv reaches msg 2 (healthy root_dom grant), which fails with transient SlotOccupied
    // and leaves msg 2 + bdf_b intact in the mailbox!
    assert_eq!(
        rt.park_on_recv(
            pid(2),
            ep(1),
            CapSlot(1),
            RecvMode::NonBlocking,
            &mut reclaimer,
        ),
        Err(IpcError::Cap(CapError::SlotOccupied))
    );
    assert_eq!(reclaimer.reclaimed_devices, 1);

    // Receiver clears slot 5 via RebindCapabilities (leaving CapSlot(0) HEAP untouched!) and retries recv.
    let _ = rt.rebind_capabilities(
        pid(2),
        ep(1),
        None,
        &[SlotMutation {
            target_slot: CapSlot(5),
            op: SlotOp::Revoke,
        }],
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut reclaimer,
    )
    .unwrap();
    let RecvOutcome::Message(m2) = rt
        .park_on_recv(
            pid(2),
            ep(1),
            CapSlot(1),
            RecvMode::NonBlocking,
            &mut reclaimer,
        )
        .unwrap()
    else {
        panic!("retry must receive msg 2 with bdf_b installed");
    };
    assert_eq!(m2.tag(), 102);
    assert_eq!(m2.leased_cap_slot(), Some(CapSlot(5)));
    assert!(!m2.is_lease_attached());
    let (dev, rights) = rt
        .cspace(pid(2), ep(1))
        .unwrap()
        .validate_device_io(rt.domains(), CapSlot(5), IoClass::MMIO)
        .unwrap();
    assert_eq!(dev.bdf(), bdf_b);
    assert_eq!(rights, IoClass::MMIO);

    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
    assert_eq!(reclaimer.reclaimed_devices, 2);
}

#[test]
fn close_endpoint_reclaims_queued_linear_grants_without_drop_panic() {
    let mut rt = KernelRuntime::new();
    let mut reclaimer = CountingReclaimer::default();

    let dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let e = ep_id(40);
    let eh = rt.create_endpoint(e, dom, ep(1)).unwrap();
    let bdf = PciBdf::new(0, 0, 7, 0).unwrap();

    let muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e,
                rights: EpRights::Send,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo {
                bdf,
                iommu_domain: dom_id(1),
                rights: IoClass::MMIO,
            }),
        },
    ];
    spawn_stackful(
        &mut rt,
        (pid(1), ep(1)),
        dom,
        (e, Priority::DEFAULT),
        &muts,
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                dom,
                KernelCap::Endpoint {
                    ep: eh,
                    rights: *rights,
                },
            )),
            CapGrantSpec::MintDeviceIo {
                bdf,
                iommu_domain,
                rights,
            } => Ok(CSpaceSlotEntry::new(
                dom,
                KernelCap::DeviceIo {
                    grant: OwnedDeviceGrant::mint(*bdf, *iommu_domain, Epoch::INITIAL),
                    rights: *rights,
                },
            )),
            _ => Err(CapError::InvalidGrantSpec),
        },
        &mut reclaimer,
    );

    rt.dispatch_next().unwrap();
    let _ = rt.send_message(
        pid(1),
        ep(1),
        SendRequest {
            slot: CapSlot(1),
            tag: 77,
            payload: b"queued-device",
            cap_transfer: Some(CapTransfer {
                src_slot: CapSlot(2),
                mode: CapTransferMode::Move {
                    dst_slot: CapSlot(3),
                },
                attenuate_rights: RightsAttenuation::Keep,
            }),
        },
        &mut reclaimer,
    )
    .unwrap();

    // Closing the endpoint MUST disarm and reclaim the queued OwnedDeviceGrant!
    let _ = rt.close_endpoint(e, &mut reclaimer).unwrap();
    assert_eq!(reclaimer.reclaimed_devices, 1);
    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}


#[test]
fn rebind_capabilities_protects_slot0_heap_and_64bit_epoch_wraparound() {
    // Seed DomainTable epoch right at the u32 wraparound boundary (`2^32 - 1`).
    let boundary = Epoch::new((1u64 << 32) - 1).unwrap();
    let wrap = Epoch::new(1u64 << 32).unwrap();
    let post_wrap = Epoch::new((1u64 << 32) + 1).unwrap();

    let mut rt = KernelRuntime::with_initial_domain_epoch(boundary);
    let mut reclaimer = CountingReclaimer::default();

    let dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    assert_eq!(dom.epoch(), wrap);

    // Create endpoint at `boundary`, close it, recreate at `post_wrap` (`low32` == 1, same as Epoch(1)!).
    let e = ep_id(50);
    let h_old = rt.create_endpoint(e, dom, ep(1)).unwrap();
    let _ = rt.close_endpoint(e, &mut reclaimer).unwrap();
    let h_new = rt.create_endpoint(e, dom, post_wrap).unwrap();
    assert_ne!(h_old, h_new);
    assert_eq!(h_old.epoch().get() as u32, h_new.epoch().get() as u32);

    // Install stale h_old into slot 2 and fresh h_new into slot 3; CapSlot(0) is HEAP!
    let muts = [
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e,
                rights: EpRights::SendRecv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e,
                rights: EpRights::SendRecv,
            }),
        },
    ];
    let mut first = true;
    spawn_stackful(
        &mut rt,
        (pid(1), post_wrap),
        dom,
        (e, Priority::DEFAULT),
        &muts,
        |_, _| {
            let handle = if first {
                first = false;
                h_old
            } else {
                h_new
            };
            Ok(CSpaceSlotEntry::new(
                dom,
                KernelCap::Endpoint {
                    ep: handle,
                    rights: EpRights::SendRecv,
                },
            ))
        },
        &mut reclaimer,
    );

    // Attempting to revoke CapSlot(0) HEAP MUST fail with HeapSlotImmutable!
    assert_eq!(
        rt.rebind_capabilities(
            pid(1),
            post_wrap,
            None,
            &[SlotMutation {
                target_slot: CAP_SLOT_HEAP,
                op: SlotOp::Revoke,
            }],
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut reclaimer,
        ),
        Err(IpcError::Cap(CapError::HeapSlotImmutable))
    );
    // CapSlot(0) HEAP must remain valid under full 64-bit `post_wrap` epoch.
    assert!(rt
        .cspace(pid(1), post_wrap)
        .unwrap()
        .validate_memory(
            rt.domains(),
            CAP_SLOT_HEAP,
            pid(1),
            RegionId(0),
            post_wrap,
            halos_abi::Protection::ReadWrite,
        )
        .is_ok());

    // Dispatch pid 1: sending via slot 2 (h_old, epoch 1) MUST fail with StaleEpoch even
    // though `(h_old.epoch().get() as u32) == (h_new.epoch().get() as u32)`!
    rt.dispatch_next().unwrap();
    assert_eq!(
        rt.send_message(
            pid(1),
            post_wrap,
            SendRequest {
                slot: CapSlot(2),
                tag: 1,
                payload: b"stale-wrap",
                cap_transfer: None,
            },
            &mut reclaimer,
        )
        .unwrap_err(),
        IpcError::StaleEpoch
    );
    // Sending via slot 3 (h_new, epoch 2^32 + 1) succeeds!
    assert_eq!(
        rt.send_message(
            pid(1),
            post_wrap,
            SendRequest {
                slot: CapSlot(3),
                tag: 1,
                payload: b"fresh-wrap",
                cap_transfer: None,
            },
            &mut reclaimer,
        )
        .unwrap()
        .0,
        SendOutcome::Enqueued { queued_len: 1 }
    );

    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}


#[test]
fn stackless_proactive_poll_poll_park_quiescent_and_priority_fifo_scheduler() {
    let mut rt = KernelRuntime::new();
    let mut reclaimer = CountingReclaimer::default();
    let dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let e = ep_id(60);
    let eh = rt.create_endpoint(e, dom, ep(1)).unwrap();

    let sl_exec = ExecState::Stackless(FrameMeta {
        schema_hash: [0x42; 32],
        frame_bytes: 128,
        resume_state: 0,
        arena_bump_off: 0,
        poll_entry: VirtAddr(0x401000),
        frame_va: VirtAddr(0x4000_00A0),
    });
    let sl_muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: e,
            rights: EpRights::Recv,
        }),
    }];
    rt.create_process_shell(
        CreateProcessShellSpec {
            pid: pid(1),
            epoch: ep(1),
            domain: dom,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &sl_muts,
        },
        |_, _| {
            Ok(CSpaceSlotEntry::new(
                dom,
                KernelCap::Endpoint {
                    ep: eh,
                    rights: EpRights::Recv,
                },
            ))
        },
        &mut reclaimer,
    )
    .unwrap();
    rt.commit_constructed(
        CommitConstructedSpec {
            pid: pid(1),
            epoch: ep(1),
            exec: sl_exec,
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
    rt.activate_process_with_priority(pid(1), ep(1), e, Priority::new(5).unwrap())
        .unwrap();

    // Two stackful processes at priority 10 (FIFO order: pid 2 then pid 3).
    spawn_stackful(
        &mut rt,
        (pid(2), ep(1)),
        dom,
        (e, Priority::new(10).unwrap()),
        &[],
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut reclaimer,
    );
    spawn_stackful(
        &mut rt,
        (pid(3), ep(1)),
        dom,
        (e, Priority::new(10).unwrap()),
        &[],
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut reclaimer,
    );

    // 1. Stackless pid 1 dispatches first (prio 5) with proactive_state0 = true.
    let (p1, e1, _, proactive) = rt.dispatch_next().unwrap();
    assert_eq!((p1, e1, proactive), (pid(1), ep(1), true));
    // Stackless PollPark transitions Running -> QuiescentAwait.
    assert_eq!(
        rt.poll_park_mask(pid(1), ep(1), 1u64 << 1),
        Ok(halos_ipc::PollParkOutcome::Parked)
    );
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().summary_state(),
        ProcessState::QuiescentAwait
    );

    // 2. Stackful pid 2 dispatches next (prio 10, FIFO #1) with proactive = false;
    //    PollPark MUST be rejected on stackful with InvalidStateTransition!
    let (p2, _, _, proactive2) = rt.dispatch_next().unwrap();
    assert_eq!((p2, proactive2), (pid(2), false));
    assert_eq!(
        rt.poll_park_mask(pid(2), ep(1), 1u64 << 1),
        Err(IpcError::InvalidStateTransition)
    );
    let _ = rt.exit_process(pid(2), ep(1), 0, &mut reclaimer).unwrap();
    assert!(matches!(
        rt.pop_kernel_event(),
        Some(KernelEvent::ProcessExited(ex)) if ex.pid == pid(2) && ex.exit_code == 0
    ));

    // 3. Snapshot canonical 40-byte ProcessSnapshotRecords.
    let mut records: [Option<ProcessSnapshotRecord>; 4] = [None; 4];
    assert_eq!(rt.snapshot_abi_records(&mut records), 3);

    // 4. Resume QuiescentAwait -> Runnable -> proactive_state0 is now false!
    rt.resume_quiescent(pid(1), ep(1)).unwrap();
    let (p1b, _, _, proactive1b) = rt.dispatch_next().unwrap();
    assert_eq!((p1b, proactive1b), (pid(1), false));
    assert_eq!(rt.verify_invariants(), Ok(()));

    // 5. Mailbox full check without losing messages.
    let eh = rt.resolve_endpoint_handle(e).unwrap();
    let _ = rt.rebind_capabilities(
        pid(1),
        ep(1),
        None,
        &[SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e,
                rights: EpRights::SendRecv,
            }),
        }],
        |_, _| {
            Ok(CSpaceSlotEntry::new(
                dom,
                KernelCap::Endpoint {
                    ep: eh,
                    rights: EpRights::SendRecv,
                },
            ))
        },
        &mut reclaimer,
    )
    .unwrap();
    for i in 0..ENDPOINT_QUEUE_CAP {
        assert_eq!(
            rt.send_message(
                pid(1),
                ep(1),
                SendRequest {
                    slot: CapSlot(1),
                    tag: i as u32,
                    payload: b"x",
                    cap_transfer: None,
                },
                &mut reclaimer,
            )
            .unwrap()
            .0,
            SendOutcome::Enqueued { queued_len: i + 1 }
        );
    }
    assert_eq!(
        rt.send_message(
            pid(1),
            ep(1),
            SendRequest {
                slot: CapSlot(1),
                tag: 99,
                payload: b"full",
                cap_transfer: None,
            },
            &mut reclaimer,
        )
        .unwrap_err(),
        IpcError::MailboxFull
    );
    let RecvOutcome::Message(first_msg) = rt
        .park_on_recv(pid(1), ep(1), CapSlot(1), RecvMode::NonBlocking, &mut reclaimer)
        .unwrap()
    else {
        panic!("expected message");
    };
    assert_eq!(first_msg.tag(), 0);
    assert_eq!(first_msg.meta.leased_cap_slot, RECV_NO_LEASED_SLOT);
    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}

#[test]
fn domain_subtree_revocation_cascades_and_invalidates_delegated_caps_in_surviving_domains() {
    let mut rt = KernelRuntime::new();
    let mut reclaimer = CountingReclaimer::default();

    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mid_dom = rt
        .create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let leaf_dom = rt
        .create_child_domain(mid_dom, dom_id(3), DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();

    let root_ep = ep_id(70);
    let mid_ep = ep_id(71);
    let root_ep_h = rt.create_endpoint(root_ep, root_dom, ep(1)).unwrap();
    let mid_ep_h = rt
        .create_bridged_endpoint(mid_ep, mid_dom, root_dom, ep(1))
        .unwrap();

    // Surviving root process holds:
    // - slot 1: root_ep (minted by root_dom)
    // - slot 2: mid_ep (Recv, bridged from mid_dom -> root_dom)
    // - slot 3: root_ep (Send, DELEGATED/granted by mid_dom!)
    let root_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: root_ep,
                rights: EpRights::SendRecv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: mid_ep,
                rights: EpRights::Recv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: root_ep,
                rights: EpRights::Send,
            }),
        },
    ];
    let mut slot3_next = 0u8;
    spawn_stackful(
        &mut rt,
        (pid(1), ep(1)),
        root_dom,
        (root_ep, Priority::new(1).unwrap()),
        &root_muts,
        |spec, _| {
            slot3_next += 1;
            match (slot3_next, spec) {
                (1, CapGrantSpec::MintEndpoint { rights, .. }) => Ok(CSpaceSlotEntry::new(
                    root_dom,
                    KernelCap::Endpoint {
                        ep: root_ep_h,
                        rights: *rights,
                    },
                )),
                (2, CapGrantSpec::MintEndpoint { rights, .. }) => Ok(CSpaceSlotEntry::new(
                    mid_dom,
                    KernelCap::Endpoint {
                        ep: mid_ep_h,
                        rights: *rights,
                    },
                )),
                (3, CapGrantSpec::MintEndpoint { rights, .. }) => Ok(CSpaceSlotEntry::new(
                    mid_dom,
                    KernelCap::Endpoint {
                        ep: root_ep_h,
                        rights: *rights,
                    },
                )),
                _ => Err(CapError::InvalidGrantSpec),
            }
        },
        &mut reclaimer,
    );

    // Spawn a process in mid_dom and a process in leaf_dom.
    spawn_stackful(
        &mut rt,
        (pid(2), ep(1)),
        mid_dom,
        (mid_ep, Priority::new(2).unwrap()),
        &[],
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut reclaimer,
    );
    spawn_stackful(
        &mut rt,
        (pid(3), ep(1)),
        leaf_dom,
        (mid_ep, Priority::new(3).unwrap()),
        &[],
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut reclaimer,
    );

    // Park surviving root process (pid 1) on bridged mid_ep!
    let (p1, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p1, pid(1));
    assert_eq!(
        rt.park_on_recv(pid(1), ep(1), CapSlot(2), RecvMode::Blocking, &mut reclaimer)
            .unwrap(),
        RecvOutcome::Parked
    );

    // Revoke mid_dom subtree (revokes mid_dom + leaf_dom, leaves root_dom alive).
    let mut revoked = [None; MAX_DOMAINS];
    let (count, _) = rt
        .revoke_domain_subtree(mid_dom, &mut revoked, &mut reclaimer)
        .unwrap();
    assert_eq!(count, 2);
    assert!(rt.domains().is_live(root_dom));
    assert!(!rt.domains().is_live(mid_dom));
    assert!(!rt.domains().is_live(leaf_dom));

    // Doomed processes pid 2 and pid 3 MUST be destroyed; surviving pid 1 MUST be woken to Runnable!
    assert!(rt.processes().get(pid(2)).is_none());
    assert!(rt.processes().get(pid(3)).is_none());
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().summary_state(),
        ProcessState::Runnable
    );

    // Dispatch surviving pid 1: using slot 3 (delegated by mid_dom targeting live root_ep!)
    // MUST immediately fail in O(1) with DomainRevoked!
    let (p1b, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p1b, pid(1));
    assert_eq!(
        rt.send_message(
            pid(1),
            ep(1),
            SendRequest {
                slot: CapSlot(3),
                tag: 1,
                payload: b"revoked-delegation",
                cap_transfer: None,
            },
            &mut reclaimer,
        )
        .unwrap_err(),
        IpcError::Cap(CapError::DomainRevoked)
    );
    // Meanwhile slot 1 (minted by surviving root_dom) continues working!
    assert_eq!(
        rt.send_message(
            pid(1),
            ep(1),
            SendRequest {
                slot: CapSlot(1),
                tag: 2,
                payload: b"root-ok",
                cap_transfer: None,
            },
            &mut reclaimer,
        )
        .unwrap()
        .0,
        SendOutcome::Enqueued { queued_len: 1 }
    );

    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}
