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
    devices: usize,
    io_queues: usize,
    traces: usize,
    mounts: usize,
    shutdowns: usize,
}

impl CapReclaimer for CountingReclaimer {
    fn reclaim_device_io(
        &mut self,
        _bdf: PciBdf,
        _iommu_domain: DomainId,
        _grant_epoch: Epoch,
        _rights: IoClass,
    ) {
        self.devices += 1;
    }
    fn reclaim_io_queue(
        &mut self,
        _bdf: PciBdf,
        _queue_index: u16,
        _max_descriptors: u16,
        _grant_epoch: Epoch,
    ) {
        self.io_queues += 1;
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
        self.traces += 1;
    }
    fn reclaim_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: VolumeId,
        _volume_epoch: Epoch,
        _rights: MountRights,
    ) {
        self.mounts += 1;
    }
    fn reclaim_shutdown(&mut self) {
        self.shutdowns += 1;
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
    let Some(p) = ProcessId::new(n) else {
        panic!("non-zero pid");
    };
    p
}
fn dom_id(n: u64) -> DomainId {
    let Some(d) = DomainId::new(n) else {
        panic!("non-zero domain id");
    };
    d
}
fn ep_id(n: u64) -> EndpointId {
    let Some(e) = EndpointId::new(n) else {
        panic!("non-zero endpoint id");
    };
    e
}
fn ep(n: u64) -> Epoch {
    let Some(e) = Epoch::new(n) else {
        panic!("non-zero epoch");
    };
    e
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
    let res = rt.create_process_shell(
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
    );
    assert!(res.is_ok(), "create_process_shell: {res:?}");
    let res = rt.commit_constructed(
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
    );
    assert!(res.is_ok(), "commit_constructed: {res:?}");
    let res = rt.activate_process_with_priority(p, epoch, entry_ep, prio);
    assert!(res.is_ok(), "activate_process_with_priority: {res:?}");
}

fn mint_ep_mut(slot: u32, endpoint: EndpointId, rights: EpRights) -> SlotMutation {
    SlotMutation {
        target_slot: CapSlot(slot),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint, rights }),
    }
}

fn setup_core_and_berth_for_lease(
    rt: &mut KernelRuntime,
    reclaimer: &mut CountingReclaimer,
) -> (halos_cap::BootImageHandle, ModuleId, halos_cap::EndpointHandle) {
    let img_minter: TableMinter<BootImageTag> = TableMinter::new();
    let Ok(core_dom) = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT) else {
        panic!("root domain");
    };
    let Ok(berth_dom) =
        rt.create_child_domain(core_dom, dom_id(2), DomainPolicy::BERTH_ZERO_PRIVILEGE)
    else {
        panic!("berth domain");
    };
    let (req_ep, reply_ep) = (ep_id(10), ep_id(11));
    let Ok(req_handle) = rt.create_bridged_endpoint(req_ep, core_dom, berth_dom, ep(1)) else {
        panic!("req_ep");
    };
    let Ok(reply_handle) = rt.create_bridged_endpoint(reply_ep, berth_dom, core_dom, ep(1)) else {
        panic!("reply_ep");
    };
    let boot_img = img_minter.mint(0, ep(1));
    let Some(mod_id) = ModuleId::new(42) else { panic!("mod_id"); };
    let core_muts = [
        mint_ep_mut(1, req_ep, EpRights::Send),
        mint_ep_mut(2, reply_ep, EpRights::Recv),
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id: mod_id }),
        },
    ];
    let (Some(p1), Some(p2)) = (Priority::new(1), Priority::new(2)) else {
        panic!("prios");
    };
    spawn_stackful(
        rt,
        (pid(1), ep(1)),
        core_dom,
        (reply_ep, p1),
        &core_muts,
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { endpoint, rights } => {
                let h = if *endpoint == req_ep { req_handle } else { reply_handle };
                Ok(CSpaceSlotEntry::new(core_dom, KernelCap::Endpoint { ep: h, rights: *rights }))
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
        reclaimer,
    );
    let berth_muts = [
        mint_ep_mut(1, req_ep, EpRights::Recv),
        mint_ep_mut(2, reply_ep, EpRights::Send),
    ];
    spawn_stackful(
        rt,
        (pid(2), ep(1)),
        berth_dom,
        (req_ep, p2),
        &berth_muts,
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { endpoint, rights } => {
                let h = if *endpoint == req_ep { req_handle } else { reply_handle };
                Ok(CSpaceSlotEntry::new(core_dom, KernelCap::Endpoint { ep: h, rights: *rights }))
            }
            _ => Err(CapError::InvalidGrantSpec),
        },
        reclaimer,
    );
    (boot_img, mod_id, reply_handle)
}

fn verify_lease_phase_b_rendezvous_and_fault(
    rt: &mut KernelRuntime,
    lease_xfer: CapTransfer,
    reclaimer: &mut CountingReclaimer,
) {
    assert_eq!(
        rt.park_on_recv(pid(2), ep(1), CapSlot(1), RecvMode::Blocking, reclaimer),
        Ok(RecvOutcome::Parked)
    );
    let Some((p_core3, _, _, _)) = rt.dispatch_next() else {
        panic!("dispatch core");
    };
    assert_eq!(p_core3, pid(1));
    assert!(rt.take_delivered_message(pid(1), ep(1)).is_ok());

    let Ok((rendezvous_out, _)) = rt.send_message(
        pid(1),
        ep(1),
        SendRequest {
            slot: CapSlot(1),
            tag: 0xB003,
            payload: b"parse-req-2",
            cap_transfer: Some(lease_xfer),
        },
        reclaimer,
    ) else {
        panic!("rendezvous send");
    };
    match rendezvous_out {
        SendOutcome::DeliveredToWaiter { woken_pid, .. } => {
            assert_eq!(woken_pid, pid(2));
            let Some(delivered) = rt
                .processes()
                .get(pid(2))
                .and_then(halos_ipc::ProcessSlotState::delivered_message)
            else {
                panic!("woken receiver holds delivered message");
            };
            assert_eq!(delivered.leased_cap_slot(), Some(CapSlot(4)));
            assert!(delivered.is_lease_attached());
        }
        SendOutcome::Enqueued { queued_len } => {
            panic!("expected DeliveredToWaiter, got Enqueued({queued_len})")
        }
    }
    assert!(rt
        .cspace(pid(2), ep(1))
        .and_then(|c| c.validate_image_read(rt.domains(), CapSlot(4)).map_err(IpcError::Cap))
        .is_ok());

    let fault_res = rt.report_fault(
        FaultReport {
            pid: pid(2),
            epoch: ep(1),
            fault_kind: FaultKind::PageFault,
            ip: 0xDEAD_BEEF,
            timestamp: 999,
        },
        reclaimer,
    );
    assert!(fault_res.is_ok());
    assert_eq!(
        rt.processes()
            .get(pid(2))
            .map(halos_ipc::ProcessSlotState::summary_state),
        Some(ProcessState::Faulted)
    );
    assert!(matches!(
        rt.cspace(pid(2), ep(1)),
        Err(IpcError::InvalidStateTransition)
    ));
    assert!(matches!(
        rt.pop_kernel_event(),
        Some(KernelEvent::Fault(f)) if f.pid == pid(2) && f.fault == FaultKind::PageFault
    ));
}

#[test]
fn lease_until_reply_direct_and_queued_auto_revoke_on_reply_and_fault() {
    let mut rt = KernelRuntime::EMPTY;
    let mut reclaimer = CountingReclaimer::default();
    let (boot_img, mod_id, reply_handle) = setup_core_and_berth_for_lease(&mut rt, &mut reclaimer);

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
        .park_on_recv(pid(2), ep(1), CapSlot(1), RecvMode::NonBlocking, &mut reclaimer)
        .unwrap()
    else {
        panic!("Berth must receive queued BerthParseReq");
    };
    assert_eq!(req_msg.sender_pid(), pid(1));
    assert_eq!(req_msg.sender_domain(), dom_id(1));
    assert_eq!(req_msg.leased_cap_slot(), Some(CapSlot(4)));
    assert!(req_msg.is_lease_attached());
    assert!(req_msg.meta.flags.contains(RecvFlags::TIER_A_INLINE));

    let (img, mid, bound_ep) = rt
        .cspace(pid(2), ep(1))
        .unwrap()
        .validate_image_read(rt.domains(), CapSlot(4))
        .unwrap();
    assert_eq!((img, mid, bound_ep), (boot_img, mod_id, Some(reply_handle)));

    let redelegate = CapTransfer {
        src_slot: CapSlot(4),
        mode: CapTransferMode::Copy { dst_slot: CapSlot(5) },
        attenuate_rights: RightsAttenuation::Keep,
    };
    let bad_req = SendRequest {
        slot: CapSlot(2),
        tag: 0xBAD1,
        payload: b"steal",
        cap_transfer: Some(redelegate),
    };
    assert_eq!(
        rt.send_message(pid(2), ep(1), bad_req, &mut reclaimer).unwrap_err(),
        IpcError::Cap(CapError::LeaseCannotDelegate)
    );
    assert!(rt.cspace(pid(2), ep(1)).unwrap().validate_image_read(rt.domains(), CapSlot(4)).is_ok());

    let reply_req = SendRequest {
        slot: CapSlot(2),
        tag: 0xB002,
        payload: b"manifest-ok",
        cap_transfer: None,
    };
    let (reply_out, _) = rt.send_message(pid(2), ep(1), reply_req, &mut reclaimer).unwrap();
    assert!(matches!(reply_out, SendOutcome::DeliveredToWaiter { woken_pid, .. } if woken_pid == pid(1)));
    assert_eq!(rt.cspace(pid(2), ep(1)).unwrap().get_raw(CapSlot(4)), Err(CapError::SlotEmpty));

    verify_lease_phase_b_rendezvous_and_fault(&mut rt, lease_xfer, &mut reclaimer);
    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}

fn setup_byzantine_berth_runtime(
    rt: &mut KernelRuntime,
    reclaimer: &mut CountingReclaimer,
) -> EndpointId {
    let Ok(core_dom) = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT) else {
        panic!("root domain");
    };
    let Ok(berth_dom) =
        rt.create_child_domain(core_dom, dom_id(2), DomainPolicy::BERTH_ZERO_PRIVILEGE)
    else {
        panic!("berth domain");
    };
    let bridge_ep = ep_id(20);
    let Ok(bridge_handle) = rt.create_bridged_endpoint(bridge_ep, core_dom, berth_dom, ep(1))
    else {
        panic!("bridge_ep");
    };
    let Some(bdf) = PciBdf::new(0, 0, 4, 0) else {
        panic!("bdf");
    };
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
    let Some(p1) = Priority::new(1) else { panic!("p1"); };
    spawn_stackful(
        rt,
        (pid(1), ep(1)),
        core_dom,
        (bridge_ep, p1),
        &core_muts,
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                core_dom,
                KernelCap::Endpoint { ep: bridge_handle, rights: *rights },
            )),
            CapGrantSpec::MintSupervisor { rights, .. } => Ok(CSpaceSlotEntry::new(
                core_dom,
                KernelCap::Authority { scope: AuthorityScope::System, rights: *rights },
            )),
            CapGrantSpec::MintDeviceIo { bdf, iommu_domain, rights } => Ok(CSpaceSlotEntry::new(
                core_dom,
                KernelCap::DeviceIo {
                    grant: OwnedDeviceGrant::mint(*bdf, *iommu_domain, Epoch::INITIAL),
                    rights: *rights,
                },
            )),
            _ => Err(CapError::InvalidGrantSpec),
        },
        reclaimer,
    );
    let berth_muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: bridge_ep,
            rights: EpRights::Recv,
        }),
    }];
    let Some(p2) = Priority::new(2) else { panic!("p2"); };
    spawn_stackful(
        rt,
        (pid(2), ep(1)),
        berth_dom,
        (bridge_ep, p2),
        &berth_muts,
        |_, _| Ok(CSpaceSlotEntry::new(
            core_dom,
            KernelCap::Endpoint { ep: bridge_handle, rights: EpRights::Recv },
        )),
        reclaimer,
    );
    bridge_ep
}

#[test]
fn byzantine_berth_ceiling_enforced_both_rendezvous_and_queued_with_zero_leaks() {
    let mut rt = KernelRuntime::EMPTY;
    let mut reclaimer = CountingReclaimer::default();
    let bridge_ep = setup_byzantine_berth_runtime(&mut rt, &mut reclaimer);

    rt.dispatch_next().unwrap();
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
    assert!(rt.cspace(pid(1), ep(1)).unwrap().get_raw(CapSlot(3)).is_ok());
    assert_eq!(reclaimer.devices, 0);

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
    assert_eq!(
        rt.processes().get(pid(2)).unwrap().summary_state(),
        ProcessState::ParkedOnEndpoint(bridge_ep)
    );
    assert!(rt.cspace(pid(1), ep(1)).unwrap().get_raw(CapSlot(3)).is_ok());
    assert_eq!(rt.verify_invariants(), Ok(()));

    rt.drain_all_for_teardown(&mut reclaimer);
    assert_eq!(reclaimer.devices, 1);
}

fn setup_queued_cap_transfer_runtime(
    rt: &mut KernelRuntime,
    reclaimer: &mut CountingReclaimer,
) -> (halos_cap::DomainHandle, PciBdf) {
    let Ok(root_dom) = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT) else {
        panic!("root_dom");
    };
    let Ok(sub_dom) = rt.create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT)
    else {
        panic!("sub_dom");
    };
    let chan_ep = ep_id(30);
    let Ok(chan_handle) = rt.create_endpoint(chan_ep, root_dom, ep(1)) else {
        panic!("chan_ep");
    };
    let (Some(bdf_a), Some(bdf_b)) = (PciBdf::new(0, 0, 5, 0), PciBdf::new(0, 0, 6, 0)) else {
        panic!("bdf");
    };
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
    let Some(p1) = Priority::new(1) else { panic!("p1"); };
    spawn_stackful(
        rt,
        (pid(1), ep(1)),
        root_dom,
        (chan_ep, p1),
        &sender_muts,
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                root_dom,
                KernelCap::Endpoint { ep: chan_handle, rights: *rights },
            )),
            CapGrantSpec::MintDeviceIo { bdf, iommu_domain, rights } => {
                let grant_dom = if *iommu_domain == dom_id(2) { sub_dom } else { root_dom };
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
        reclaimer,
    );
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
    let Some(p2) = Priority::new(2) else { panic!("p2"); };
    spawn_stackful(
        rt,
        (pid(2), ep(1)),
        root_dom,
        (chan_ep, p2),
        &recv_muts,
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                root_dom,
                KernelCap::Endpoint { ep: chan_handle, rights: *rights },
            )),
            _ => Err(CapError::InvalidGrantSpec),
        },
        reclaimer,
    );
    (sub_dom, bdf_b)
}

#[test]
fn queued_cap_transfer_slot_occupied_retries_and_revoked_grant_avoids_hol_dos() {
    let mut rt = KernelRuntime::EMPTY;
    let mut reclaimer = CountingReclaimer::default();
    let (sub_dom, bdf_b) = setup_queued_cap_transfer_runtime(&mut rt, &mut reclaimer);

    rt.dispatch_next().unwrap();
    let _s1 = rt
        .send_message(
            pid(1),
            ep(1),
            SendRequest {
                slot: CapSlot(1),
                tag: 101,
                payload: b"msg-sub-dom",
                cap_transfer: Some(CapTransfer {
                    src_slot: CapSlot(2),
                    mode: CapTransferMode::Move { dst_slot: CapSlot(5) },
                    attenuate_rights: RightsAttenuation::Keep,
                }),
            },
            &mut reclaimer,
        )
        .unwrap();
    let _s2 = rt
        .send_message(
            pid(1),
            ep(1),
            SendRequest {
                slot: CapSlot(1),
                tag: 102,
                payload: b"msg-root-dom",
                cap_transfer: Some(CapTransfer {
                    src_slot: CapSlot(3),
                    mode: CapTransferMode::Move { dst_slot: CapSlot(5) },
                    attenuate_rights: RightsAttenuation::Keep,
                }),
            },
            &mut reclaimer,
        )
        .unwrap();
    rt.yield_running(pid(1), ep(1)).unwrap();

    let mut revoked = [None; MAX_DOMAINS];
    assert_eq!(
        rt.revoke_domain_subtree(sub_dom, &mut revoked, &mut reclaimer)
            .unwrap()
            .0,
        1
    );

    rt.set_priority(pid(1), ep(1), Priority::new(10).unwrap())
        .unwrap();
    let (p_recv, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_recv, pid(2));
    assert_eq!(
        rt.park_on_recv(pid(2), ep(1), CapSlot(1), RecvMode::NonBlocking, &mut reclaimer),
        Err(IpcError::Cap(CapError::DomainRevoked))
    );
    assert_eq!(reclaimer.devices, 1);

    assert_eq!(
        rt.park_on_recv(pid(2), ep(1), CapSlot(1), RecvMode::NonBlocking, &mut reclaimer),
        Err(IpcError::Cap(CapError::SlotOccupied))
    );
    assert_eq!(reclaimer.devices, 1);

    let _rebound = rt
        .rebind_capabilities(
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
        .park_on_recv(pid(2), ep(1), CapSlot(1), RecvMode::NonBlocking, &mut reclaimer)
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
    assert_eq!(reclaimer.devices, 2);
}

#[test]
fn close_endpoint_reclaims_queued_linear_grants_without_drop_panic() {
    let mut rt = KernelRuntime::EMPTY;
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
    let _sent = rt
        .send_message(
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

    let _closed = rt.close_endpoint(e, &mut reclaimer).unwrap();
    assert_eq!(reclaimer.devices, 1);
    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}

#[test]
fn rebind_capabilities_protects_slot0_heap_and_64bit_epoch_wraparound() {
    let boundary = Epoch::new((1u64 << 32) - 1).unwrap();
    let wrap = Epoch::new(1u64 << 32).unwrap();
    let post_wrap = Epoch::new((1u64 << 32) + 1).unwrap();

    let mut rt = KernelRuntime::EMPTY;
    rt.set_initial_domain_epoch(boundary);
    let mut reclaimer = CountingReclaimer::default();

    let dom = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    assert_eq!(dom.epoch(), wrap);

    let e = ep_id(50);
    let h_old = rt.create_endpoint(e, dom, ep(1)).unwrap();
    let _closed = rt.close_endpoint(e, &mut reclaimer).unwrap();
    let h_new = rt.create_endpoint(e, dom, post_wrap).unwrap();
    assert_ne!(h_old, h_new);
    assert_eq!(h_old.epoch().get() & 0xFFFF_FFFF, h_new.epoch().get() & 0xFFFF_FFFF);

    let muts = [
        mint_ep_mut(2, e, EpRights::SendRecv),
        mint_ep_mut(3, e, EpRights::SendRecv),
    ];
    let mut first = true;
    spawn_stackful(
        &mut rt,
        (pid(1), post_wrap),
        dom,
        (e, Priority::DEFAULT),
        &muts,
        |_, _| {
            let handle = if first { first = false; h_old } else { h_new };
            Ok(CSpaceSlotEntry::new(dom, KernelCap::Endpoint { ep: handle, rights: EpRights::SendRecv }))
        },
        &mut reclaimer,
    );

    let revoke_heap = [SlotMutation { target_slot: CAP_SLOT_HEAP, op: SlotOp::Revoke }];
    assert_eq!(
        rt.rebind_capabilities(pid(1), post_wrap, None, &revoke_heap, |_, _| Err(CapError::InvalidGrantSpec), &mut reclaimer),
        Err(IpcError::Cap(CapError::HeapSlotImmutable))
    );
    assert!(rt
        .cspace(pid(1), post_wrap)
        .unwrap()
        .validate_memory(rt.domains(), CAP_SLOT_HEAP, pid(1), RegionId(0), post_wrap, halos_abi::Protection::ReadWrite)
        .is_ok());

    rt.dispatch_next().unwrap();
    let stale_req = SendRequest { slot: CapSlot(2), tag: 1, payload: b"stale-wrap", cap_transfer: None };
    assert_eq!(rt.send_message(pid(1), post_wrap, stale_req, &mut reclaimer).unwrap_err(), IpcError::StaleEpoch);
    let fresh_req = SendRequest { slot: CapSlot(3), tag: 1, payload: b"fresh-wrap", cap_transfer: None };
    assert_eq!(rt.send_message(pid(1), post_wrap, fresh_req, &mut reclaimer).unwrap().0, SendOutcome::Enqueued { queued_len: 1 });
    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}

fn spawn_stackless_scheduler_fixture(
    rt: &mut KernelRuntime,
    reclaimer: &mut CountingReclaimer,
) -> (halos_cap::DomainHandle, EndpointId) {
    let Ok(dom) = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT) else {
        panic!("root dom");
    };
    let e = ep_id(60);
    let Ok(eh) = rt.create_endpoint(e, dom, ep(1)) else {
        panic!("ep");
    };
    let sl_exec = ExecState::Stackless(FrameMeta {
        schema_hash: [0x42; 32],
        frame_bytes: 128,
        resume_state: 0,
        arena_bump_off: 0,
        poll_entry: VirtAddr(0x0040_1000),
        frame_va: VirtAddr(0x4000_00A0),
    });
    let sl_muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: e,
            rights: EpRights::Recv,
        }),
    }];
    assert!(rt
        .create_process_shell(
            CreateProcessShellSpec {
                pid: pid(1),
                epoch: ep(1),
                domain: dom,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &sl_muts,
            },
            |_, _| Ok(CSpaceSlotEntry::new(
                dom,
                KernelCap::Endpoint { ep: eh, rights: EpRights::Recv },
            )),
            reclaimer,
        )
        .is_ok());
    assert!(rt
        .commit_constructed(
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
            reclaimer,
        )
        .is_ok());
    let Some(p5) = Priority::new(5) else { panic!("p5"); };
    assert!(rt.activate_process_with_priority(pid(1), ep(1), e, p5).is_ok());
    let Some(p10) = Priority::new(10) else { panic!("p10"); };
    for p in [pid(2), pid(3)] {
        spawn_stackful(
            rt,
            (p, ep(1)),
            dom,
            (e, p10),
            &[],
            |_, _| Err(CapError::InvalidGrantSpec),
            reclaimer,
        );
    }
    (dom, e)
}

#[test]
fn stackless_proactive_poll_poll_park_quiescent_and_priority_fifo_scheduler() {
    let mut rt = KernelRuntime::EMPTY;
    let mut reclaimer = CountingReclaimer::default();
    let (dom, e) = spawn_stackless_scheduler_fixture(&mut rt, &mut reclaimer);

    let (p1, e1, _, proactive) = rt.dispatch_next().unwrap();
    assert_eq!((p1, e1, proactive), (pid(1), ep(1), true));
    assert_eq!(
        rt.poll_park_mask(pid(1), ep(1), 1u64 << 1),
        Ok(halos_ipc::PollParkOutcome::Parked)
    );
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().summary_state(),
        ProcessState::QuiescentAwait
    );

    let (p2, _, _, proactive2) = rt.dispatch_next().unwrap();
    assert_eq!((p2, proactive2), (pid(2), false));
    assert_eq!(
        rt.poll_park_mask(pid(2), ep(1), 1u64 << 1),
        Err(IpcError::InvalidStateTransition)
    );
    let _ex = rt.exit_process(pid(2), ep(1), 0, &mut reclaimer).unwrap();
    assert!(matches!(
        rt.pop_kernel_event(),
        Some(KernelEvent::ProcessExited(ex)) if ex.pid == pid(2) && ex.exit_code == 0
    ));

    let mut records: [Option<ProcessSnapshotRecord>; 4] = [None; 4];
    assert_eq!(rt.snapshot_abi_records(&mut records), 3);

    rt.resume_quiescent(pid(1), ep(1)).unwrap();
    let (p1b, _, _, proactive1b) = rt.dispatch_next().unwrap();
    assert_eq!((p1b, proactive1b), (pid(1), false));
    assert_eq!(rt.verify_invariants(), Ok(()));

    let eh = rt.resolve_endpoint_handle(e).unwrap();
    let _rebound = rt
        .rebind_capabilities(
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
            |_, _| Ok(CSpaceSlotEntry::new(
                dom,
                KernelCap::Endpoint { ep: eh, rights: EpRights::SendRecv },
            )),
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
                    tag: u32::try_from(i).unwrap(),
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

fn setup_domain_subtree_fixture(
    rt: &mut KernelRuntime,
    reclaimer: &mut CountingReclaimer,
) -> (
    halos_cap::DomainHandle,
    halos_cap::DomainHandle,
    halos_cap::DomainHandle,
) {
    let Ok(root_dom) = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT) else {
        panic!("root_dom");
    };
    let Ok(mid_dom) = rt.create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT)
    else {
        panic!("mid_dom");
    };
    let Ok(leaf_dom) =
        rt.create_child_domain(mid_dom, dom_id(3), DomainPolicy::BERTH_ZERO_PRIVILEGE)
    else {
        panic!("leaf_dom");
    };
    let (root_ep, mid_ep) = (ep_id(70), ep_id(71));
    let Ok(root_ep_h) = rt.create_endpoint(root_ep, root_dom, ep(1)) else {
        panic!("root_ep");
    };
    let Ok(mid_ep_h) = rt.create_bridged_endpoint(mid_ep, mid_dom, root_dom, ep(1)) else {
        panic!("mid_ep");
    };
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
    let Some(p1) = Priority::new(1) else { panic!("p1"); };
    spawn_stackful(
        rt,
        (pid(1), ep(1)),
        root_dom,
        (root_ep, p1),
        &root_muts,
        |spec, _| {
            slot3_next += 1;
            match (slot3_next, spec) {
                (1, CapGrantSpec::MintEndpoint { rights, .. }) => Ok(CSpaceSlotEntry::new(
                    root_dom,
                    KernelCap::Endpoint { ep: root_ep_h, rights: *rights },
                )),
                (2, CapGrantSpec::MintEndpoint { rights, .. }) => Ok(CSpaceSlotEntry::new(
                    mid_dom,
                    KernelCap::Endpoint { ep: mid_ep_h, rights: *rights },
                )),
                (3, CapGrantSpec::MintEndpoint { rights, .. }) => Ok(CSpaceSlotEntry::new(
                    mid_dom,
                    KernelCap::Endpoint { ep: root_ep_h, rights: *rights },
                )),
                _ => Err(CapError::InvalidGrantSpec),
            }
        },
        reclaimer,
    );
    let (Some(p2), Some(p3)) = (Priority::new(2), Priority::new(3)) else {
        panic!("prios");
    };
    spawn_stackful(
        rt,
        (pid(2), ep(1)),
        mid_dom,
        (mid_ep, p2),
        &[],
        |_, _| Err(CapError::InvalidGrantSpec),
        reclaimer,
    );
    spawn_stackful(
        rt,
        (pid(3), ep(1)),
        leaf_dom,
        (mid_ep, p3),
        &[],
        |_, _| Err(CapError::InvalidGrantSpec),
        reclaimer,
    );
    (root_dom, mid_dom, leaf_dom)
}

#[test]
fn domain_subtree_revocation_cascades_and_invalidates_delegated_caps_in_surviving_domains() {
    let mut rt = KernelRuntime::EMPTY;
    let mut reclaimer = CountingReclaimer::default();
    let (root_dom, mid_dom, leaf_dom) = setup_domain_subtree_fixture(&mut rt, &mut reclaimer);

    let (p1, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p1, pid(1));
    assert_eq!(
        rt.park_on_recv(pid(1), ep(1), CapSlot(2), RecvMode::Blocking, &mut reclaimer)
            .unwrap(),
        RecvOutcome::Parked
    );

    let mut revoked = [None; MAX_DOMAINS];
    let (count, _) = rt
        .revoke_domain_subtree(mid_dom, &mut revoked, &mut reclaimer)
        .unwrap();
    assert_eq!(count, 2);
    assert!(rt.domains().is_live(root_dom));
    assert!(!rt.domains().is_live(mid_dom));
    assert!(!rt.domains().is_live(leaf_dom));

    assert!(rt.processes().get(pid(2)).is_none());
    assert!(rt.processes().get(pid(3)).is_none());
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().summary_state(),
        ProcessState::Runnable
    );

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
