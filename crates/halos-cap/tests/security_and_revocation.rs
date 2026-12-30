//! Comprehensive HALOS v0.6.0 security, domain-ceiling, transactional rebind,
//! `LeaseUntilReply`, armed linear RAII grant, 64-bit epoch, and delegation
//! subtree revocation verification suite for `halos-cap`.

#![no_std]
#![forbid(unsafe_code)]

use halos_abi::{
    CAP_SLOT_HEAP, CapClass, CapGrantSpec, CapSlot, CapTransfer, CapTransferMode, DomainId,
    DomainPolicy, EpRights, Epoch, IoClass, ModuleId, MountRights, PciBdf, ProcessId, Protection,
    RegionId, RightsAttenuation, SlotMutation, SlotOp, SyscallStatus, TraceClass, TraceScope,
    TraceScopeCeiling, VolumeId,
};
use halos_cap::{
    AuthorityScope, BootImageTag, CSpace, CSpaceSlotEntry, CapError, CapReclaimer, DomainHandle,
    DomainTable, EndpointTag, KernelCap, MAX_DOMAINS, OwnedDeviceGrant, OwnedIoQueueGrant,
    OwnedShutdownGrant, OwnedTraceSession, OwnedVfsMount, TableMinter, TraceSessionHandle,
    TraceSessionTag, VfsMountHandle, VfsMountTag, transfer_cap,
};

#[derive(Default, Debug, Eq, PartialEq)]
struct AuditReclaimer {
    device_io: usize,
    io_queue: usize,
    trace: usize,
    vfs_mount: usize,
    shutdown: usize,
    vfs_clones: usize,
}

impl CapReclaimer for AuditReclaimer {
    fn reclaim_device_io(
        &mut self,
        _bdf: PciBdf,
        _iommu_domain: DomainId,
        _grant_epoch: Epoch,
        _rights: IoClass,
    ) {
        self.device_io += 1;
    }

    fn reclaim_io_queue(
        &mut self,
        _bdf: PciBdf,
        _queue_index: u16,
        _max_descriptors: u16,
        _grant_epoch: Epoch,
    ) {
        self.io_queue += 1;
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
        self.trace += 1;
    }

    fn reclaim_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: VolumeId,
        _volume_epoch: Epoch,
        _rights: MountRights,
    ) {
        self.vfs_mount += 1;
    }

    fn reclaim_shutdown(&mut self) {
        self.shutdown += 1;
    }

    fn clone_vfs_mount(
        &mut self,
        handle: VfsMountHandle,
        volume_id: VolumeId,
        volume_epoch: Epoch,
        new_rights: MountRights,
    ) -> Result<OwnedVfsMount, CapError> {
        self.vfs_clones += 1;
        Ok(OwnedVfsMount::new(handle, volume_id, volume_epoch, new_rights))
    }
}

fn dom_id(n: u64) -> DomainId {
    DomainId::new(n).unwrap()
}

fn pid(n: u64) -> ProcessId {
    ProcessId::new(n).unwrap()
}

fn ep(n: u64) -> Epoch {
    Epoch::new(n).unwrap()
}

fn mod_id(n: u32) -> ModuleId {
    ModuleId::new(n).unwrap()
}

fn vol_id(n: u64) -> VolumeId {
    VolumeId::new(n).unwrap()
}

fn bdf(dev: u8) -> PciBdf {
    PciBdf::new(0, 0, dev, 0).unwrap()
}

// ── 1. Byzantine `BERTH_ZERO_PRIVILEGE` Two-Point Domain Ceiling ────────────

#[test]
fn byzantine_sentinel_cannot_install_forbidden_caps_into_berth_domain() {
    let mut domains = DomainTable::new();
    let root = domains
        .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let berth = domains
        .create_child(root, dom_id(2), DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();

    let ep_minter = TableMinter::<EndpointTag>::new();
    let img_minter = TableMinter::<BootImageTag>::new();
    let trace_minter = TableMinter::<TraceSessionTag>::new();
    let vfs_minter = TableMinter::<VfsMountTag>::new();

    let mut berth_cs = CSpace::new();
    let mut rec = AuditReclaimer::default();

    // Allowed into BERTH_ZERO_PRIVILEGE: Memory (slot 0), Endpoint (SendRecv), ImageRead.
    berth_cs
        .install_self_heap(&domains, berth, root, pid(2), RegionId(0), ep(1))
        .unwrap();
    berth_cs
        .install_at(
            &domains,
            berth,
            CapSlot(1),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Endpoint {
                    ep: ep_minter.mint(1, ep(1)),
                    rights: EpRights::SendRecv,
                },
            ),
            &mut rec,
        )
        .unwrap();
    berth_cs
        .install_at(
            &domains,
            berth,
            CapSlot(2),
            CSpaceSlotEntry::new(
                root,
                KernelCap::ImageRead {
                    image: img_minter.mint(1, ep(1)),
                    module_id: mod_id(1),
                    lease_reply_ep: None,
                },
            ),
            &mut rec,
        )
        .unwrap();

    // Every privileged capability class MUST be blocked by DomainPolicy::BERTH_ZERO_PRIVILEGE
    // even when minted by root `sentinel-core` — and armed linear grants MUST be disarmed!
    let forbidden_caps = [
        KernelCap::Authority {
            scope: AuthorityScope::System,
            rights: CapClass::CONSTRUCT,
        },
        KernelCap::Authority {
            scope: AuthorityScope::System,
            rights: CapClass::PROC_LIFECYCLE,
        },
        KernelCap::Authority {
            scope: AuthorityScope::System,
            rights: CapClass::IPC_ROUTE,
        },
        KernelCap::Authority {
            scope: AuthorityScope::System,
            rights: CapClass::OBSERVE,
        },
        KernelCap::Authority {
            scope: AuthorityScope::System,
            rights: CapClass::SANDBOX,
        },
        KernelCap::DeviceIo {
            grant: OwnedDeviceGrant::mint(bdf(3), dom_id(2), Epoch::INITIAL),
            rights: IoClass::MMIO,
        },
        KernelCap::IoQueue {
            grant: OwnedIoQueueGrant::mint(bdf(4), 0, 128, Epoch::INITIAL),
        },
        KernelCap::Trace {
            session: OwnedTraceSession::new_domain(
                trace_minter.mint(0, ep(1)),
                dom_id(2),
                dom_id(2),
                16,
                false,
            ),
            rights: TraceClass::READ_RING,
        },
        KernelCap::VfsMount {
            mount: OwnedVfsMount::new(
                vfs_minter.mint(0, ep(1)),
                vol_id(1),
                ep(1),
                MountRights::ReadOnly,
            ),
        },
        KernelCap::SystemShutdown {
            grant: OwnedShutdownGrant::new(),
        },
    ];

    for cap in forbidden_caps {
        let err = berth_cs
            .install_at(
                &domains,
                berth,
                CapSlot(10),
                CSpaceSlotEntry::new(root, cap),
                &mut rec,
            )
            .unwrap_err();
        assert_eq!(err, CapError::DomainCeilingExceeded);
        assert_eq!(err.to_syscall_status(), SyscallStatus::PermissionDenied);
    }

    // All 5 rejected linear grants were cleanly reclaimed (zero leaks, zero panics).
    assert_eq!(rec.device_io, 1);
    assert_eq!(rec.io_queue, 1);
    assert_eq!(rec.trace, 1);
    assert_eq!(rec.vfs_mount, 1);
    assert_eq!(rec.shutdown, 1);

    // [MUST-FIX #3]: Empty-mask / non-supervisory / invalid-rights capabilities MUST be rejected
    // into BERTH_ZERO_PRIVILEGE (and even into SENTINEL_CORE_ROOT!) with InvalidRights,
    // cleanly disarming any armed linear grant.
    let malformed_caps = [
        KernelCap::DeviceIo {
            grant: OwnedDeviceGrant::mint(bdf(6), dom_id(2), Epoch::INITIAL),
            rights: IoClass::NONE,
        },
        KernelCap::DeviceIo {
            grant: OwnedDeviceGrant::mint(bdf(7), dom_id(2), Epoch::INITIAL),
            rights: IoClass(0x80),
        },
        KernelCap::Authority {
            scope: AuthorityScope::System,
            rights: CapClass::NONE,
        },
        KernelCap::Authority {
            scope: AuthorityScope::System,
            rights: CapClass::IMAGE_READ,
        },
        KernelCap::Authority {
            scope: AuthorityScope::System,
            rights: CapClass::NONE.union(CapClass::IMAGE_READ),
        },
        KernelCap::Trace {
            session: OwnedTraceSession::new_domain(
                trace_minter.mint(9, ep(1)),
                dom_id(2),
                dom_id(2),
                16,
                false,
            ),
            rights: TraceClass::NONE,
        },
        KernelCap::Memory {
            owner_pid: pid(2),
            region: RegionId(0),
            epoch: ep(1),
            rights: Protection::None,
        },
        KernelCap::Memory {
            owner_pid: pid(2),
            region: RegionId(halos_abi::MAX_REGIONS as u16),
            epoch: ep(1),
            rights: Protection::ReadOnly,
        },
    ];
    for cap in malformed_caps {
        assert_eq!(
            berth_cs.install_at(
                &domains,
                berth,
                CapSlot(12),
                CSpaceSlotEntry::new(root, cap),
                &mut rec,
            ),
            Err(CapError::InvalidRights)
        );
    }
    assert_eq!(rec.device_io, 3);
    assert_eq!(rec.trace, 2);

    // Malformed DomainPolicy (_pad != 0, invalid IoClass/TraceClass bits) rejected in create_root/create_child!
    assert_eq!(
        domains.create_root(
            dom_id(99),
            DomainPolicy {
                _pad: 1,
                ..DomainPolicy::NONE
            },
        ),
        Err(CapError::InvalidRights)
    );
    assert_eq!(
        domains.create_child(
            root,
            dom_id(99),
            DomainPolicy {
                allowed_io_classes: IoClass(0x08),
                ..DomainPolicy::NONE
            },
        ),
        Err(CapError::InvalidRights)
    );
    assert_eq!(
        domains.create_child(
            root,
            dom_id(99),
            DomainPolicy {
                allowed_trace_classes: TraceClass(0x04),
                ..DomainPolicy::NONE
            },
        ),
        Err(CapError::InvalidRights)
    );

    // Transfer path (Copy & Move) also enforces target ceiling without mutating source!
    let mut sentinel_cs = CSpace::new();
    sentinel_cs
        .install_at(
            &domains,
            root,
            CapSlot(1),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Authority {
                    scope: AuthorityScope::System,
                    rights: CapClass::SENTINEL_CORE,
                },
            ),
            &mut rec,
        )
        .unwrap();
    sentinel_cs
        .install_at(
            &domains,
            root,
            CapSlot(2),
            CSpaceSlotEntry::new(
                root,
                KernelCap::DeviceIo {
                    grant: OwnedDeviceGrant::mint(bdf(5), dom_id(1), Epoch::INITIAL),
                    rights: IoClass::ALL,
                },
            ),
            &mut rec,
        )
        .unwrap();

    // Copy CONSTRUCT into Berth -> DomainCeilingExceeded
    assert_eq!(
        transfer_cap(
            &mut sentinel_cs,
            &mut berth_cs,
            &domains,
            berth,
            CapTransfer {
                src_slot: CapSlot(1),
                mode: CapTransferMode::Copy {
                    dst_slot: CapSlot(10),
                },
                attenuate_rights: RightsAttenuation::Authority(CapClass::CONSTRUCT),
            },
            &mut rec,
        ),
        Err(CapError::DomainCeilingExceeded)
    );

    // Move DeviceIo with attenuation (MMIO) into Berth -> DomainCeilingExceeded,
    // AND sentinel_cs slot 2 retains its FULL IoClass::ALL rights untouched!
    assert_eq!(
        transfer_cap(
            &mut sentinel_cs,
            &mut berth_cs,
            &domains,
            berth,
            CapTransfer {
                src_slot: CapSlot(2),
                mode: CapTransferMode::Move {
                    dst_slot: CapSlot(11),
                },
                attenuate_rights: RightsAttenuation::DeviceIo(IoClass::MMIO),
            },
            &mut rec,
        ),
        Err(CapError::DomainCeilingExceeded)
    );
    let (_, rights_after) = sentinel_cs
        .validate_device_io(&domains, CapSlot(2), IoClass::ALL)
        .expect("failed Move must leave source rights completely untouched");
    assert_eq!(rights_after, IoClass::ALL);

    sentinel_cs.drain_all(&mut rec);
    berth_cs.drain_all(&mut rec);
    assert_eq!(rec.device_io, 4);
}

// ── 2. Atomic `RebindCapabilities` (`apply_slot_mutations`) ────────────────

#[test]
fn rebind_capabilities_preserves_keep_slots_protects_heap_and_rolls_back_atomically() {
    let mut domains = DomainTable::new();
    let root = domains
        .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    let ep_minter = TableMinter::<EndpointTag>::new();
    let vfs_minter = TableMinter::<VfsMountTag>::new();
    let mut cs = CSpace::new();
    let mut rec = AuditReclaimer::default();

    let ep_keep = ep_minter.mint(1, ep(1));
    let ep_new = ep_minter.mint(2, ep(1));

    cs.install_self_heap(&domains, root, root, pid(7), RegionId(0), ep(1))
        .unwrap();
    cs.install_at(
        &domains,
        root,
        CapSlot(1),
        CSpaceSlotEntry::new(
            root,
            KernelCap::Endpoint {
                ep: ep_keep,
                rights: EpRights::SendRecv,
            },
        ),
        &mut rec,
    )
    .unwrap();
    cs.install_at(
        &domains,
        root,
        CapSlot(2),
        CSpaceSlotEntry::new(
            root,
            KernelCap::DeviceIo {
                grant: OwnedDeviceGrant::mint(bdf(1), dom_id(1), Epoch::INITIAL),
                rights: IoClass::MMIO,
            },
        ),
        &mut rec,
    )
    .unwrap();
    cs.install_at(
        &domains,
        root,
        CapSlot(3),
        CSpaceSlotEntry::new(
            root,
            KernelCap::SystemShutdown {
                grant: OwnedShutdownGrant::new(),
            },
        ),
        &mut rec,
    )
    .unwrap();

    // 1. Batch attempting to Revoke CapSlot(0) HEAP AFTER staging a linear grant on slot 4:
    //    must fail with HeapSlotImmutable (PermissionDenied), reclaim the staged grant,
    //    and leave CSpace 100% unchanged!
    let bad_batch = [
        SlotMutation {
            target_slot: CapSlot(4),
            op: SlotOp::Replace(CapGrantSpec::MintShutdown),
        },
        SlotMutation {
            target_slot: CAP_SLOT_HEAP,
            op: SlotOp::Revoke,
        },
    ];
    let err = cs
        .apply_slot_mutations(
            &domains,
            root,
            &bad_batch,
            None,
            |_spec, _r| {
                Ok(CSpaceSlotEntry::new(
                    root,
                    KernelCap::SystemShutdown {
                        grant: OwnedShutdownGrant::new(),
                    },
                ))
            },
            &mut rec,
        )
        .unwrap_err();
    assert_eq!(err, CapError::HeapSlotImmutable);
    assert_eq!(err.to_syscall_status(), SyscallStatus::PermissionDenied);
    assert_eq!(rec.shutdown, 1, "staged linear grant must be reclaimed on rollback");
    assert_eq!(cs.len(), 4);
    assert_eq!(cs.get_raw(CapSlot(4)), Err(CapError::SlotEmpty));

    // 2. Replace CapSlot(0) HEAP is unconditionally rejected.
    let bad_replace_heap = [SlotMutation {
        target_slot: CAP_SLOT_HEAP,
        op: SlotOp::Replace(CapGrantSpec::MintShutdown),
    }];
    assert_eq!(
        cs.apply_slot_mutations(
            &domains,
            root,
            &bad_replace_heap,
            None,
            |_spec, _r| unreachable!("must reject before resolving"),
            &mut rec,
        ),
        Err(CapError::HeapSlotImmutable)
    );

    // 3. Duplicate slot in one batch rejected atomically.
    let dup_batch = [
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Revoke,
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Keep,
        },
    ];
    assert_eq!(
        cs.apply_slot_mutations(
            &domains,
            root,
            &dup_batch,
            None,
            |_spec, _r| unreachable!(),
            &mut rec,
        ),
        Err(CapError::DuplicateMutationSlot)
    );

    // 4. Valid atomic commit:
    //    - Slot 0 (HEAP) untouched (explicit Keep)
    //    - Slot 1 (ep_keep) untouched (omitted)
    //    - Slot 2 (DeviceIo) replaced with VfsMount -> old DeviceIo reclaimed!
    //    - Slot 3 (Shutdown) revoked -> old Shutdown reclaimed!
    //    - Slot 4 (empty) installed with ep_new
    let good_batch = [
        SlotMutation {
            target_slot: CAP_SLOT_HEAP,
            op: SlotOp::Keep,
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintVfsMount {
                volume_id: vol_id(9),
                volume_epoch: ep(1),
                rights: MountRights::ReadWrite,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Revoke,
        },
        SlotMutation {
            target_slot: CapSlot(4),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: halos_abi::EndpointId::new(2).unwrap(),
                rights: EpRights::Send,
            }),
        },
    ];
    let mutated = cs
        .apply_slot_mutations(
            &domains,
            root,
            &good_batch,
            None,
            |spec, _r| match spec {
                CapGrantSpec::MintVfsMount {
                    volume_id,
                    volume_epoch,
                    rights,
                } => Ok(CSpaceSlotEntry::new(
                    root,
                    KernelCap::VfsMount {
                        mount: OwnedVfsMount::new(
                            vfs_minter.mint(0, ep(1)),
                            *volume_id,
                            *volume_epoch,
                            *rights,
                        ),
                    },
                )),
                CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                    root,
                    KernelCap::Endpoint {
                        ep: ep_new,
                        rights: *rights,
                    },
                )),
                _ => unreachable!(),
            },
            &mut rec,
        )
        .unwrap();

    assert_eq!(mutated, 3);
    assert_eq!(rec.device_io, 1, "overwritten DeviceIo reclaimed on commit");
    assert_eq!(rec.shutdown, 2, "revoked Shutdown reclaimed on commit");
    assert_eq!(cs.len(), 4);

    // Verify untouched slots remain at exact indices!
    assert!(
        cs.validate_memory(&domains, CAP_SLOT_HEAP, pid(7), RegionId(0), ep(1), Protection::ReadWrite)
            .is_ok()
    );
    assert_eq!(
        cs.validate_endpoint(&domains, CapSlot(1), EpRights::SendRecv),
        Ok((ep_keep, EpRights::SendRecv))
    );
    assert!(
        cs.validate_vfs_mount(&domains, CapSlot(2), vol_id(9), MountRights::ReadWrite)
            .is_ok()
    );
    assert_eq!(cs.get_live(&domains, CapSlot(3)), Err(CapError::SlotEmpty));
    assert_eq!(
        cs.validate_endpoint(&domains, CapSlot(4), EpRights::Send),
        Ok((ep_new, EpRights::Send))
    );

    cs.drain_all(&mut rec);
    assert_eq!(rec.vfs_mount, 1);
}

#[test]
fn heap_slot_immutable_everywhere_and_delegate_from_caller_is_rollback_atomic() {
    let mut domains = DomainTable::new();
    let root = domains
        .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let child = domains
        .create_child(root, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    let mut caller = CSpace::new();
    let mut target = CSpace::new();
    let mut rec = AuditReclaimer::default();

    // 1. CSpace::install_at MUST reject CapSlot(0) HEAP and disarm any linear grant!
    assert_eq!(
        caller.install_at(
            &domains,
            root,
            CAP_SLOT_HEAP,
            CSpaceSlotEntry::new(
                root,
                KernelCap::SystemShutdown {
                    grant: OwnedShutdownGrant::new(),
                },
            ),
            &mut rec,
        ),
        Err(CapError::HeapSlotImmutable)
    );
    assert_eq!(rec.shutdown, 1, "rejected install_at(0) must disarm grant");

    caller
        .install_self_heap(&domains, root, root, pid(1), RegionId(0), ep(1))
        .unwrap();
    target
        .install_self_heap(&domains, child, root, pid(2), RegionId(0), ep(1))
        .unwrap();

    // 2. CapTransferMode::Move from CapSlot(0) HEAP MUST fail with HeapSlotImmutable!
    assert_eq!(
        transfer_cap(
            &mut caller,
            &mut target,
            &domains,
            child,
            CapTransfer {
                src_slot: CAP_SLOT_HEAP,
                mode: CapTransferMode::Move {
                    dst_slot: CapSlot(5),
                },
                attenuate_rights: RightsAttenuation::Keep,
            },
            &mut rec,
        ),
        Err(CapError::HeapSlotImmutable)
    );
    assert!(
        caller
            .validate_memory(&domains, CAP_SLOT_HEAP, pid(1), RegionId(0), ep(1), Protection::ReadWrite)
            .is_ok()
    );

    // 3. Install an armed linear DeviceIo grant in caller slot 1.
    caller
        .install_at(
            &domains,
            root,
            CapSlot(1),
            CSpaceSlotEntry::new(
                root,
                KernelCap::DeviceIo {
                    grant: OwnedDeviceGrant::mint(bdf(9), dom_id(1), Epoch::INITIAL),
                    rights: IoClass::ALL,
                },
            ),
            &mut rec,
        )
        .unwrap();

    // 4. Mutation #1 is DelegateFromCaller { move_from_caller: true } on the armed linear
    //    DeviceIo grant, and Mutation #2 fails validation (targets immutable CAP_SLOT_HEAP)!
    //    Caller MUST retain its intact armed grant with full IoClass::ALL AND CapReclaimer
    //    MUST NOT be invoked!
    let failing_batch = [
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::DelegateFromCaller {
                caller_slot: CapSlot(1),
                move_from_caller: true,
                attenuate_rights: RightsAttenuation::DeviceIo(IoClass::MMIO),
            }),
        },
        SlotMutation {
            target_slot: CAP_SLOT_HEAP,
            op: SlotOp::Revoke,
        },
    ];
    let rec_before = rec.device_io;
    assert_eq!(
        target.apply_slot_mutations(
            &domains,
            child,
            &failing_batch,
            Some(&mut caller),
            |_spec, _r| unreachable!("DelegateFromCaller handled directly in halos-cap"),
            &mut rec,
        ),
        Err(CapError::HeapSlotImmutable)
    );
    assert_eq!(
        rec.device_io, rec_before,
        "CapReclaimer must NEVER be invoked for moved caller grant on rollback"
    );
    let (grant, rights) = caller
        .validate_device_io(&domains, CapSlot(1), IoClass::ALL)
        .expect("caller must still hold intact armed DeviceIo grant");
    assert_eq!(grant.bdf(), bdf(9));
    assert_eq!(rights, IoClass::ALL);
    assert_eq!(target.get_raw(CapSlot(3)), Err(CapError::SlotEmpty));

    // 5. Duplicate move_from_caller on the same caller_slot fails with DuplicateMutationSlot!
    let dup_move_batch = [
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::DelegateFromCaller {
                caller_slot: CapSlot(1),
                move_from_caller: true,
                attenuate_rights: RightsAttenuation::Keep,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(4),
            op: SlotOp::Replace(CapGrantSpec::DelegateFromCaller {
                caller_slot: CapSlot(1),
                move_from_caller: true,
                attenuate_rights: RightsAttenuation::Keep,
            }),
        },
    ];
    assert_eq!(
        target.apply_slot_mutations(
            &domains,
            child,
            &dup_move_batch,
            Some(&mut caller),
            |_spec, _r| unreachable!(),
            &mut rec,
        ),
        Err(CapError::DuplicateMutationSlot)
    );
    assert_eq!(rec.device_io, rec_before);

    // 6. Move from caller CapSlot(0) HEAP fails with HeapSlotImmutable!
    let move_heap_batch = [SlotMutation {
        target_slot: CapSlot(6),
        op: SlotOp::Replace(CapGrantSpec::DelegateFromCaller {
            caller_slot: CAP_SLOT_HEAP,
            move_from_caller: true,
            attenuate_rights: RightsAttenuation::Keep,
        }),
    }];
    assert_eq!(
        target.apply_slot_mutations(
            &domains,
            child,
            &move_heap_batch,
            Some(&mut caller),
            |_spec, _r| unreachable!(),
            &mut rec,
        ),
        Err(CapError::HeapSlotImmutable)
    );

    // 7. Valid DelegateFromCaller { move_from_caller: true } commits atomically in Phase 2!
    let good_move_batch = [SlotMutation {
        target_slot: CapSlot(3),
        op: SlotOp::Replace(CapGrantSpec::DelegateFromCaller {
            caller_slot: CapSlot(1),
            move_from_caller: true,
            attenuate_rights: RightsAttenuation::DeviceIo(IoClass::MMIO),
        }),
    }];
    assert_eq!(
        target.apply_slot_mutations(
            &domains,
            child,
            &good_move_batch,
            Some(&mut caller),
            |_spec, _r| unreachable!(),
            &mut rec,
        ),
        Ok(1)
    );
    assert_eq!(caller.get_raw(CapSlot(1)), Err(CapError::SlotEmpty));
    let (moved_grant, moved_rights) = target
        .validate_device_io(&domains, CapSlot(3), IoClass::MMIO)
        .unwrap();
    assert_eq!(moved_grant.bdf(), bdf(9));
    assert_eq!(moved_rights, IoClass::MMIO);
    assert_eq!(
        target.validate_device_io(&domains, CapSlot(3), IoClass::DMA),
        Err(CapError::InsufficientRights)
    );

    caller.drain_all(&mut rec);
    target.drain_all(&mut rec);
    assert_eq!(rec.device_io, 1);
}

// ── 3. `CapTransferMode::LeaseUntilReply` Contract ─────────────────────────

#[test]
fn lease_until_reply_enforces_empty_slot_no_redelegation_and_atomic_revocation() {
    let mut domains = DomainTable::new();
    let root = domains
        .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let berth = domains
        .create_child(root, dom_id(2), DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();
    let other = domains
        .create_child(root, dom_id(3), DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();

    let ep_minter = TableMinter::<EndpointTag>::new();
    let img_minter = TableMinter::<BootImageTag>::new();
    let mut rec = AuditReclaimer::default();

    let reply_ep_a = ep_minter.mint(1, ep(1));
    let reply_ep_b = ep_minter.mint(2, ep(1));
    let img_handle = img_minter.mint(0, ep(1));

    let mut sentinel_cs = CSpace::new();
    let mut berth_cs = CSpace::new();
    let mut other_cs = CSpace::new();

    // Sentinel holds ImageRead in slot 1 and reply endpoints in slots 2 & 3.
    sentinel_cs
        .install_at(
            &domains,
            root,
            CapSlot(1),
            CSpaceSlotEntry::new(
                root,
                KernelCap::ImageRead {
                    image: img_handle,
                    module_id: mod_id(7),
                    lease_reply_ep: None,
                },
            ),
            &mut rec,
        )
        .unwrap();
    sentinel_cs
        .install_at(
            &domains,
            root,
            CapSlot(2),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Endpoint {
                    ep: reply_ep_a,
                    rights: EpRights::Recv,
                },
            ),
            &mut rec,
        )
        .unwrap();
    sentinel_cs
        .install_at(
            &domains,
            root,
            CapSlot(3),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Endpoint {
                    ep: reply_ep_b,
                    rights: EpRights::Recv,
                },
            ),
            &mut rec,
        )
        .unwrap();

    // Berth has HEAP in slot 0 and reply_ep_a in slot 1.
    berth_cs
        .install_self_heap(&domains, berth, root, pid(2), RegionId(0), ep(1))
        .unwrap();
    berth_cs
        .install_at(
            &domains,
            berth,
            CapSlot(1),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Endpoint {
                    ep: reply_ep_a,
                    rights: EpRights::Send,
                },
            ),
            &mut rec,
        )
        .unwrap();

    // 1. Rejects CapSlot(0) HEAP.
    assert_eq!(
        transfer_cap(
            &mut sentinel_cs,
            &mut berth_cs,
            &domains,
            berth,
            CapTransfer {
                src_slot: CapSlot(1),
                mode: CapTransferMode::LeaseUntilReply {
                    reply_ep_slot: CapSlot(2),
                    dst_lease_slot: CAP_SLOT_HEAP,
                },
                attenuate_rights: RightsAttenuation::Keep,
            },
            &mut rec,
        ),
        Err(CapError::HeapSlotImmutable)
    );

    // 2. Rejects non-empty dst_lease_slot with SlotOccupied -> AlreadyExists!
    let occ_err = transfer_cap(
        &mut sentinel_cs,
        &mut berth_cs,
        &domains,
        berth,
        CapTransfer {
            src_slot: CapSlot(1),
            mode: CapTransferMode::LeaseUntilReply {
                reply_ep_slot: CapSlot(2),
                dst_lease_slot: CapSlot(1),
            },
            attenuate_rights: RightsAttenuation::Keep,
        },
        &mut rec,
    )
    .unwrap_err();
    assert_eq!(occ_err, CapError::SlotOccupied);
    assert_eq!(occ_err.to_syscall_status(), SyscallStatus::AlreadyExists);

    // 3. Valid lease into empty slot 4 succeeds.
    assert_eq!(
        transfer_cap(
            &mut sentinel_cs,
            &mut berth_cs,
            &domains,
            berth,
            CapTransfer {
                src_slot: CapSlot(1),
                mode: CapTransferMode::LeaseUntilReply {
                    reply_ep_slot: CapSlot(2),
                    dst_lease_slot: CapSlot(4),
                },
                attenuate_rights: RightsAttenuation::Keep,
            },
            &mut rec,
        ),
        Ok(CapSlot(4))
    );
    assert_eq!(
        berth_cs.validate_image_read(&domains, CapSlot(4)),
        Ok((img_handle, mod_id(7), Some(reply_ep_a)))
    );

    // 4. Re-delegation of leased slot MUST fail with LeaseCannotDelegate (PermissionDenied)
    //    across Copy, Move, and nested LeaseUntilReply!
    for mode in [
        CapTransferMode::Copy {
            dst_slot: CapSlot(2),
        },
        CapTransferMode::Move {
            dst_slot: CapSlot(2),
        },
        CapTransferMode::LeaseUntilReply {
            reply_ep_slot: CapSlot(1),
            dst_lease_slot: CapSlot(2),
        },
    ] {
        let err = transfer_cap(
            &mut berth_cs,
            &mut other_cs,
            &domains,
            other,
            CapTransfer {
                src_slot: CapSlot(4),
                mode,
                attenuate_rights: RightsAttenuation::Keep,
            },
            &mut rec,
        )
        .unwrap_err();
        assert_eq!(err, CapError::LeaseCannotDelegate);
        assert_eq!(err.to_syscall_status(), SyscallStatus::PermissionDenied);
    }

    // 5. Install a second lease on reply_ep_b in slot 5, then revoke reply_ep_a:
    //    slot 4 MUST vanish atomically while slot 5 stays intact until reply_ep_b or teardown!
    transfer_cap(
        &mut sentinel_cs,
        &mut berth_cs,
        &domains,
        berth,
        CapTransfer {
            src_slot: CapSlot(1),
            mode: CapTransferMode::LeaseUntilReply {
                reply_ep_slot: CapSlot(3),
                dst_lease_slot: CapSlot(5),
            },
            attenuate_rights: RightsAttenuation::Keep,
        },
        &mut rec,
    )
    .unwrap();

    assert_eq!(berth_cs.revoke_leases_for_endpoint(reply_ep_a, &mut rec), 1);
    assert_eq!(berth_cs.get_live(&domains, CapSlot(4)), Err(CapError::SlotEmpty));
    assert_eq!(
        berth_cs.validate_image_read(&domains, CapSlot(5)),
        Ok((img_handle, mod_id(7), Some(reply_ep_b)))
    );

    // Fault/exit/teardown clears remaining leases atomically.
    assert_eq!(berth_cs.drain_all(&mut rec), 3);
    assert!(berth_cs.is_empty());
}

// ── 4. Linear `Copy` Rejection, `Move` Attenuation, and `VfsMount` Clone ───

#[test]
fn linear_caps_forbid_copy_allow_move_and_vfs_mount_clones_attenuated() {
    let mut domains = DomainTable::new();
    let root = domains
        .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let peer = domains
        .create_child(root, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    let trace_minter = TableMinter::<TraceSessionTag>::new();
    let vfs_minter = TableMinter::<VfsMountTag>::new();
    let mut rec = AuditReclaimer::default();

    let mut src = CSpace::new();
    let mut dst = CSpace::new();

    src.install_at(
        &domains,
        root,
        CapSlot(1),
        CSpaceSlotEntry::new(
            root,
            KernelCap::DeviceIo {
                grant: OwnedDeviceGrant::mint(bdf(2), dom_id(1), Epoch::INITIAL),
                rights: IoClass::ALL,
            },
        ),
        &mut rec,
    )
    .unwrap();
    src.install_at(
        &domains,
        root,
        CapSlot(2),
        CSpaceSlotEntry::new(
            root,
            KernelCap::IoQueue {
                grant: OwnedIoQueueGrant::mint(bdf(2), 0, 64, Epoch::INITIAL),
            },
        ),
        &mut rec,
    )
    .unwrap();
    src.install_at(
        &domains,
        root,
        CapSlot(3),
        CSpaceSlotEntry::new(
            root,
            KernelCap::Trace {
                session: OwnedTraceSession::new_system(
                    trace_minter.mint(0, ep(1)),
                    dom_id(1),
                    16,
                    false,
                ),
                rights: TraceClass::ALL,
            },
        ),
        &mut rec,
    )
    .unwrap();
    src.install_at(
        &domains,
        root,
        CapSlot(4),
        CSpaceSlotEntry::new(
            root,
            KernelCap::SystemShutdown {
                grant: OwnedShutdownGrant::new(),
            },
        ),
        &mut rec,
    )
    .unwrap();
    src.install_at(
        &domains,
        root,
        CapSlot(5),
        CSpaceSlotEntry::new(
            root,
            KernelCap::VfsMount {
                mount: OwnedVfsMount::new(
                    vfs_minter.mint(0, ep(1)),
                    vol_id(42),
                    ep(1),
                    MountRights::ReadWrite,
                ),
            },
        ),
        &mut rec,
    )
    .unwrap();

    // All 4 strictly linear kinds MUST fail Copy with LinearCapCannotCopy.
    for slot in [CapSlot(1), CapSlot(2), CapSlot(3), CapSlot(4)] {
        assert_eq!(
            transfer_cap(
                &mut src,
                &mut dst,
                &domains,
                peer,
                CapTransfer {
                    src_slot: slot,
                    mode: CapTransferMode::Copy {
                        dst_slot: CapSlot(10),
                    },
                    attenuate_rights: RightsAttenuation::Keep,
                },
                &mut rec,
            ),
            Err(CapError::LinearCapCannotCopy)
        );
    }

    // Move DeviceIo with monotonic attenuation (ALL -> MMIO) succeeds & empties source slot.
    assert_eq!(
        transfer_cap(
            &mut src,
            &mut dst,
            &domains,
            peer,
            CapTransfer {
                src_slot: CapSlot(1),
                mode: CapTransferMode::Move {
                    dst_slot: CapSlot(1),
                },
                attenuate_rights: RightsAttenuation::DeviceIo(IoClass::MMIO),
            },
            &mut rec,
        ),
        Ok(CapSlot(1))
    );
    assert_eq!(src.get_live(&domains, CapSlot(1)), Err(CapError::SlotEmpty));
    assert_eq!(
        dst.validate_device_io(&domains, CapSlot(1), IoClass::DMA),
        Err(CapError::InsufficientRights)
    );
    assert!(dst.validate_device_io(&domains, CapSlot(1), IoClass::MMIO).is_ok());

    // VfsMount supports ref-counted attenuated Copy (ReadWrite -> ReadOnly),
    // and rejects rights escalation.
    assert_eq!(
        transfer_cap(
            &mut src,
            &mut dst,
            &domains,
            peer,
            CapTransfer {
                src_slot: CapSlot(5),
                mode: CapTransferMode::Copy {
                    dst_slot: CapSlot(5),
                },
                attenuate_rights: RightsAttenuation::VfsMount(MountRights::ReadOnly),
            },
            &mut rec,
        ),
        Ok(CapSlot(5))
    );
    assert_eq!(rec.vfs_clones, 1);
    assert_eq!(
        dst.validate_vfs_mount(&domains, CapSlot(5), vol_id(42), MountRights::ReadWrite),
        Err(CapError::InsufficientRights)
    );
    assert!(
        dst.validate_vfs_mount(&domains, CapSlot(5), vol_id(42), MountRights::ReadOnly)
            .is_ok()
    );
    // Escalating ReadOnly -> ReadWrite fails.
    assert_eq!(
        transfer_cap(
            &mut dst,
            &mut src,
            &domains,
            root,
            CapTransfer {
                src_slot: CapSlot(5),
                mode: CapTransferMode::Copy {
                    dst_slot: CapSlot(20),
                },
                attenuate_rights: RightsAttenuation::VfsMount(MountRights::ReadWrite),
            },
            &mut rec,
        ),
        Err(CapError::RightsEscalation)
    );

    // QA-006: Authority(CapClass::SENTINEL_CORE) against a restricted Authority(OBSERVE)
    // MUST fail with RightsEscalation, Authority(CapClass::ALL) (0xFF) MUST fail with
    // InvalidRights (never silently treated as a 0xFF keep sentinel!), AND cross-kind
    // RightsAttenuation arms MUST fail closed with KindMismatch (InvalidCapability)!
    src.install_at(
        &domains,
        root,
        CapSlot(6),
        CSpaceSlotEntry::new(
            root,
            KernelCap::Authority {
                scope: AuthorityScope::System,
                rights: CapClass::OBSERVE,
            },
        ),
        &mut rec,
    )
    .unwrap();
    assert_eq!(
        transfer_cap(
            &mut src,
            &mut dst,
            &domains,
            peer,
            CapTransfer {
                src_slot: CapSlot(6),
                mode: CapTransferMode::Copy {
                    dst_slot: CapSlot(21),
                },
                attenuate_rights: RightsAttenuation::Authority(CapClass::SENTINEL_CORE),
            },
            &mut rec,
        ),
        Err(CapError::RightsEscalation)
    );
    assert_eq!(
        transfer_cap(
            &mut src,
            &mut dst,
            &domains,
            peer,
            CapTransfer {
                src_slot: CapSlot(6),
                mode: CapTransferMode::Copy {
                    dst_slot: CapSlot(21),
                },
                attenuate_rights: RightsAttenuation::Authority(CapClass::ALL),
            },
            &mut rec,
        ),
        Err(CapError::InvalidRights)
    );
    let cross_kind = transfer_cap(
        &mut src,
        &mut dst,
        &domains,
        peer,
        CapTransfer {
            src_slot: CapSlot(6),
            mode: CapTransferMode::Copy {
                dst_slot: CapSlot(22),
            },
            attenuate_rights: RightsAttenuation::VfsMount(MountRights::ReadOnly),
        },
        &mut rec,
    )
    .unwrap_err();
    assert_eq!(cross_kind, CapError::KindMismatch);
    assert_eq!(cross_kind.to_syscall_status(), SyscallStatus::InvalidCapability);

    // Non-Keep attenuation on IoQueue / SystemShutdown fails closed with KindMismatch!
    assert_eq!(
        transfer_cap(
            &mut src,
            &mut dst,
            &domains,
            peer,
            CapTransfer {
                src_slot: CapSlot(4),
                mode: CapTransferMode::Move {
                    dst_slot: CapSlot(23),
                },
                attenuate_rights: RightsAttenuation::ImageRead,
            },
            &mut rec,
        ),
        Err(CapError::KindMismatch)
    );

    src.drain_all(&mut rec);
    dst.drain_all(&mut rec);
    assert_eq!(rec.device_io, 1);
    assert_eq!(rec.io_queue, 1);
    assert_eq!(rec.trace, 1);
    assert_eq!(rec.shutdown, 1);
    assert_eq!(rec.vfs_mount, 2);
}

// ── 5. 18-Hop Subtree Revocation + Delegated Cap Invalidation in Survivors ─

#[test]
fn eighteen_hop_revocation_invalidates_delegated_caps_in_surviving_domains_in_o1() {
    let mut domains = DomainTable::new();
    let root = domains
        .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    // Surviving sibling branch (100 -> 101).
    let sib_policy = DomainPolicy {
        allowed_cap_classes: CapClass::OBSERVE.union(CapClass::ENDPOINT_SEND),
        ..DomainPolicy::NONE
    };
    let sib = domains.create_child(root, dom_id(100), sib_policy).unwrap();
    let sib_child = domains
        .create_child(
            sib,
            dom_id(101),
            DomainPolicy {
                allowed_cap_classes: CapClass::OBSERVE,
                ..DomainPolicy::NONE
            },
        )
        .unwrap();

    // 18-hop deep chain: dom_id(2) -> dom_id(3) -> ... -> dom_id(20) (19 nodes).
    let mut chain = [root; 19];
    chain[0] = domains
        .create_child(
            root,
            dom_id(2),
            DomainPolicy {
                allowed_cap_classes: CapClass::OBSERVE.union(CapClass::ENDPOINT_RECV),
                ..DomainPolicy::NONE
            },
        )
        .unwrap();
    for hop in 1..19 {
        let policy = if hop < 10 {
            DomainPolicy {
                allowed_cap_classes: CapClass::OBSERVE.union(CapClass::ENDPOINT_RECV),
                ..DomainPolicy::NONE
            }
        } else {
            DomainPolicy {
                allowed_cap_classes: CapClass::OBSERVE,
                ..DomainPolicy::NONE
            }
        };
        chain[hop] = domains
            .create_child(chain[hop - 1], dom_id(2 + hop as u64), policy)
            .unwrap();
    }

    // Attempt policy escalation from attenuated leaf (only has OBSERVE).
    assert_eq!(
        domains.create_child(
            chain[18],
            dom_id(21),
            DomainPolicy {
                allowed_cap_classes: CapClass::ENDPOINT_RECV,
                ..DomainPolicy::NONE
            },
        ),
        Err(CapError::RightsEscalation)
    );

    // Leaf domain (chain[18]) delegates a capability into SURVIVING sibling `sib_child`!
    let mut leaf_cs = CSpace::new();
    let mut sib_cs = CSpace::new();
    let mut rec = AuditReclaimer::default();
    leaf_cs
        .install_at(
            &domains,
            chain[18],
            CapSlot(1),
            CSpaceSlotEntry::new(
                chain[18],
                KernelCap::Authority {
                    scope: AuthorityScope::Domain(chain[18]),
                    rights: CapClass::OBSERVE,
                },
            ),
            &mut rec,
        )
        .unwrap();
    transfer_cap(
        &mut leaf_cs,
        &mut sib_cs,
        &domains,
        sib_child,
        CapTransfer {
            src_slot: CapSlot(1),
            mode: CapTransferMode::Copy {
                dst_slot: CapSlot(1),
            },
            attenuate_rights: RightsAttenuation::Keep,
        },
        &mut rec,
    )
    .unwrap();

    // Valid before revocation.
    assert!(
        sib_cs
            .validate_authority(&domains, CapSlot(1), CapClass::OBSERVE)
            .is_ok()
    );
    assert_eq!(domains.len(), 22);

    // Revoke subtree rooted at chain[0] (dom_id(2)) in one bounded iterative BFS pass.
    let mut revoked: [Option<DomainHandle>; MAX_DOMAINS] = [None; MAX_DOMAINS];
    let count = domains.revoke_subtree(chain[0], &mut revoked).unwrap();
    assert_eq!(count, 19);
    assert_eq!(domains.len(), 3);

    // Every domain in the 18-hop chain is dead.
    for (idx, &h) in chain.iter().enumerate() {
        assert_eq!(revoked[idx], Some(h));
        assert!(!domains.is_live(h));
    }

    // CRITICAL (`RevokedImpliesUnusable`): Even though `sib_child` SURVIVED,
    // the delegated capability in `sib_cs[1]` originated from `chain[18]`
    // (`grant_domain`), so using it fails instantaneously in O(1) with DomainRevoked!
    assert!(domains.is_live(root));
    assert!(domains.is_live(sib));
    assert!(domains.is_live(sib_child));
    let err = sib_cs
        .validate_authority(&domains, CapSlot(1), CapClass::OBSERVE)
        .unwrap_err();
    assert_eq!(err, CapError::DomainRevoked);
    assert_eq!(err.to_syscall_status(), SyscallStatus::InvalidCapability);
}

// ── 6. `TraceScope::OwnDomain` Confinement & Generational Slot Recycling ───

#[test]
fn trace_own_domain_ceiling_blocks_cross_domain_process_and_system_scope() {
    let mut domains = DomainTable::new();
    let root = domains
        .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let own_trace_policy = DomainPolicy {
        allowed_trace_classes: TraceClass::ALL,
        max_trace_scope: TraceScopeCeiling::OwnDomain,
        ..DomainPolicy::NONE
    };
    let dom_a = domains.create_child(root, dom_id(10), own_trace_policy).unwrap();
    let _dom_b = domains.create_child(root, dom_id(20), own_trace_policy).unwrap();

    let trace_minter = TableMinter::<TraceSessionTag>::new();
    let mut cs_root = CSpace::new();
    let mut cs_a = CSpace::new();
    let mut rec = AuditReclaimer::default();

    // Own domain (10) succeeds.
    cs_a.install_at(
        &domains,
        dom_a,
        CapSlot(1),
        CSpaceSlotEntry::new(
            root,
            KernelCap::Trace {
                session: OwnedTraceSession::new_domain(
                    trace_minter.mint(0, ep(1)),
                    dom_id(10),
                    dom_id(10),
                    16,
                    false,
                ),
                rights: TraceClass::READ_RING,
            },
        ),
        &mut rec,
    )
    .unwrap();

    // Another domain (20) rejected!
    assert_eq!(
        cs_a.install_at(
            &domains,
            dom_a,
            CapSlot(2),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Trace {
                    session: OwnedTraceSession::new_domain(
                        trace_minter.mint(1, ep(1)),
                        dom_id(20),
                        dom_id(10),
                        16,
                        false,
                    ),
                    rights: TraceClass::READ_RING,
                },
            ),
            &mut rec,
        ),
        Err(CapError::DomainCeilingExceeded)
    );

    // System scope rejected!
    assert_eq!(
        cs_a.install_at(
            &domains,
            dom_a,
            CapSlot(3),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Trace {
                    session: OwnedTraceSession::new_system(
                        trace_minter.mint(2, ep(1)),
                        dom_id(10),
                        16,
                        false,
                    ),
                    rights: TraceClass::READ_RING,
                },
            ),
            &mut rec,
        ),
        Err(CapError::DomainCeilingExceeded)
    );

    // [MUST-FIX #4]: TraceScope::Process(own_pid) targeting dom_a (10) succeeds!
    cs_a.install_at(
        &domains,
        dom_a,
        CapSlot(4),
        CSpaceSlotEntry::new(
            root,
            KernelCap::Trace {
                session: OwnedTraceSession::new_process(
                    trace_minter.mint(3, ep(1)),
                    pid(100),
                    dom_id(10),
                    dom_id(10),
                    16,
                    false,
                ),
                rights: TraceClass::READ_RING,
            },
        ),
        &mut rec,
    )
    .unwrap();

    // [MUST-FIX #4]: TraceScope::Process(foreign_pid) targeting dom_b (20) CANNOT be installed in dom_a!
    assert_eq!(
        cs_a.install_at(
            &domains,
            dom_a,
            CapSlot(5),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Trace {
                    session: OwnedTraceSession::new_process(
                        trace_minter.mint(4, ep(1)),
                        pid(200),
                        dom_id(20),
                        dom_id(10),
                        16,
                        false,
                    ),
                    rights: TraceClass::READ_RING,
                },
            ),
            &mut rec,
        ),
        Err(CapError::DomainCeilingExceeded)
    );

    // [MUST-FIX #4]: TraceScope::Process(foreign_pid) targeting dom_b (20) CANNOT be received via Move!
    cs_root
        .install_at(
            &domains,
            root,
            CapSlot(1),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Trace {
                    session: OwnedTraceSession::new_process(
                        trace_minter.mint(5, ep(1)),
                        pid(201),
                        dom_id(20),
                        dom_id(1),
                        16,
                        false,
                    ),
                    rights: TraceClass::ALL,
                },
            ),
            &mut rec,
        )
        .unwrap();
    cs_root
        .install_at(
            &domains,
            root,
            CapSlot(2),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Trace {
                    session: OwnedTraceSession::new_process(
                        trace_minter.mint(6, ep(1)),
                        pid(101),
                        dom_id(10),
                        dom_id(1),
                        16,
                        false,
                    ),
                    rights: TraceClass::ALL,
                },
            ),
            &mut rec,
        )
        .unwrap();

    // Move foreign-domain Process trace into dom_a -> DomainCeilingExceeded (source stays intact!)
    assert_eq!(
        transfer_cap(
            &mut cs_root,
            &mut cs_a,
            &domains,
            dom_a,
            CapTransfer {
                src_slot: CapSlot(1),
                mode: CapTransferMode::Move {
                    dst_slot: CapSlot(6),
                },
                attenuate_rights: RightsAttenuation::Trace(TraceClass::READ_RING),
            },
            &mut rec,
        ),
        Err(CapError::DomainCeilingExceeded)
    );
    assert!(
        cs_root
            .validate_trace(&domains, CapSlot(1), TraceClass::ALL)
            .is_ok()
    );

    // Move own-domain Process trace into dom_a -> succeeds!
    assert_eq!(
        transfer_cap(
            &mut cs_root,
            &mut cs_a,
            &domains,
            dom_a,
            CapTransfer {
                src_slot: CapSlot(2),
                mode: CapTransferMode::Move {
                    dst_slot: CapSlot(6),
                },
                attenuate_rights: RightsAttenuation::Trace(TraceClass::READ_RING),
            },
            &mut rec,
        ),
        Ok(CapSlot(6))
    );
    let (moved_sess, moved_rights) = cs_a
        .validate_trace(&domains, CapSlot(6), TraceClass::READ_RING)
        .unwrap();
    assert_eq!(moved_sess.scope(), TraceScope::Process(pid(101)));
    assert_eq!(moved_sess.scope_domain(), Some(dom_id(10)));
    assert_eq!(moved_rights, TraceClass::READ_RING);

    cs_root.drain_all(&mut rec);
    cs_a.drain_all(&mut rec);
    assert_eq!(rec.trace, 7);
}

#[test]
fn generational_slot_recycling_and_checked_epoch_exhaustion() {
    let mut domains = DomainTable::new();
    let mut revoked = [None; MAX_DOMAINS];
    let mut prev_root: Option<DomainHandle> = None;

    for _gen in 0..5 {
        let root = domains
            .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
            .unwrap();
        if let Some(old) = prev_root {
            assert!(!domains.is_live(old), "stale handle from recycled slot must stay dead");
            assert!(root.epoch() > old.epoch());
        }
        for i in 1..MAX_DOMAINS {
            domains
                .create_child(root, dom_id(1 + i as u64), DomainPolicy::BERTH_ZERO_PRIVILEGE)
                .unwrap();
        }
        assert_eq!(domains.len(), MAX_DOMAINS);
        assert_eq!(
            domains.create_child(root, dom_id(999), DomainPolicy::NONE),
            Err(CapError::DomainTableFull)
        );
        let n = domains.revoke_subtree(root, &mut revoked).unwrap();
        assert_eq!(n, MAX_DOMAINS);
        assert!(domains.is_empty());
        prev_root = Some(root);
    }

    // [N-2]: Reusing `revoked` (currently full of 64 Some(...) handles) for a 1-node
    // revocation MUST zero the unused tail `revoked[1..] = None`!
    let solo = domains
        .create_root(dom_id(77), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    assert_eq!(domains.revoke_subtree(solo, &mut revoked), Ok(1));
    assert_eq!(revoked[0], Some(solo));
    assert!(revoked[1..].iter().all(Option::is_none));

    // Epoch exhaustion near u64::MAX must never wrap or partially revoke.
    let mut near_max = DomainTable::with_initial_epoch(ep(u64::MAX - 2));
    let r1 = near_max
        .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let c1 = near_max
        .create_child(r1, dom_id(2), DomainPolicy::NONE)
        .unwrap();
    assert_eq!(c1.epoch(), ep(u64::MAX));
    assert_eq!(
        near_max.create_child(r1, dom_id(3), DomainPolicy::NONE),
        Err(CapError::EpochExhausted)
    );
    assert_eq!(
        near_max.revoke_subtree(r1, &mut revoked),
        Err(CapError::EpochExhausted)
    );
    assert!(near_max.is_live(r1));
    assert!(near_max.is_live(c1));
}

// ── 7. Full 64-Bit Epoch Boundary (`2^32 - 1 -> 2^32 -> 2^32 + 1`) ─────────

#[test]
fn full_64bit_epoch_across_u32_wrap_boundary_never_aliases() {
    let e_before = ep((1u64 << 32) - 1);
    let e_exact = ep(1u64 << 32);
    let e_after = ep((1u64 << 32) + 1);
    let e_one = ep(1);

    // DomainTable spanning 2^32 - 1 -> 2^32 -> 2^32 + 1
    let mut domains = DomainTable::with_initial_epoch(ep((1u64 << 32) - 2));
    let d1 = domains
        .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let d2 = domains
        .create_child(d1, dom_id(2), DomainPolicy::NONE)
        .unwrap();
    let d3 = domains
        .create_child(d1, dom_id(3), DomainPolicy::NONE)
        .unwrap();
    assert_eq!(d1.epoch(), e_before);
    assert_eq!(d2.epoch(), e_exact);
    assert_eq!(d3.epoch(), e_after);

    // Memory capability minted at Epoch(1) MUST NOT validate against Epoch(2^32 + 1)
    // (eliminating v0.5.0's 32-bit epoch aliasing window completely).
    let mut cs = CSpace::new();
    cs.install_self_heap(&domains, d1, d1, pid(1), RegionId(0), e_one)
        .unwrap();
    assert!(
        cs.validate_memory(&domains, CAP_SLOT_HEAP, pid(1), RegionId(0), e_one, Protection::ReadWrite)
            .is_ok()
    );
    assert_eq!(
        cs.validate_memory(
            &domains,
            CAP_SLOT_HEAP,
            pid(1),
            RegionId(0),
            e_after,
            Protection::ReadOnly,
        ),
        Err(CapError::StaleEpoch)
    );
}

#[test]
fn root_core_domain_epoch_matches_fresh_domain_table_create_root() {
    let mut domains = DomainTable::new();
    let root = domains
        .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .expect("create root CORE_DOMAIN");
    assert_eq!(root.epoch(), halos_abi::ROOT_CORE_DOMAIN_EPOCH);
}

// ── 8. Unconditional Release-Mode Armed Linear RAII Drop Assertions ────────

#[test]
#[should_panic(expected = "OwnedDeviceGrant")]
fn armed_device_grant_drop_without_reclaimer_panics_even_in_release() {
    let _leaked = OwnedDeviceGrant::mint(bdf(3), dom_id(1), Epoch::INITIAL);
}

#[test]
#[should_panic(expected = "OwnedIoQueueGrant")]
fn armed_io_queue_grant_drop_without_reclaimer_panics_even_in_release() {
    let _leaked = OwnedIoQueueGrant::mint(bdf(4), 0, 128, Epoch::INITIAL);
}

#[test]
#[should_panic(expected = "OwnedTraceSession")]
fn armed_trace_session_drop_without_reclaimer_panics_even_in_release() {
    let minter = TableMinter::<TraceSessionTag>::new();
    let _leaked = OwnedTraceSession::new_system(
        minter.mint(0, ep(1)),
        dom_id(1),
        16,
        false,
    );
}

#[test]
#[should_panic(expected = "OwnedVfsMount")]
fn armed_vfs_mount_drop_without_reclaimer_panics_even_in_release() {
    let minter = TableMinter::<VfsMountTag>::new();
    let _leaked = OwnedVfsMount::new(
        minter.mint(0, ep(1)),
        vol_id(1),
        ep(1),
        MountRights::ReadOnly,
    );
}

#[test]
#[should_panic(expected = "OwnedShutdownGrant")]
fn armed_shutdown_grant_drop_without_reclaimer_panics_even_in_release() {
    let _leaked = OwnedShutdownGrant::new();
}


// ── 9. v0.6-M3 `CSpaceLayout` Binding, Rebind, Lease-Target & HoL-Safe IPC ──

#[test]
fn cspace_layout_bind_rebind_lease_target_and_hol_safe_ipc_enforcement() {
    use halos_abi::cap::{
        CSpaceLayout, CSpaceSlotSpec, ExpectedCapKind, SLOT_FLAG_LEASE_TARGET, SLOT_FLAG_OPTIONAL,
    };
    use halos_abi::{CapTransfer, CapTransferMode, SyscallStatus};
    use halos_cap::{InFlightCapTransfer, InstallTransferError};

    assert_eq!(
        CapError::SchemaMismatch.to_syscall_status(),
        SyscallStatus::SchemaMismatch
    );

    let mut domains = DomainTable::new();
    let root = domains
        .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let berth_dom = domains
        .create_child(root, dom_id(2), DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();

    let ep_minter = TableMinter::<EndpointTag>::new();
    let img_minter = TableMinter::<BootImageTag>::new();
    let ep_req = ep_minter.mint(1, ep(1));
    let ep_rep = ep_minter.mint(2, ep(1));
    let img_h = img_minter.mint(0, ep(1));

    let mut rec = AuditReclaimer::default();
    let mut dst = CSpace::new();
    let mut src = CSpace::new();

    // Populate sender with ImageRead + reply endpoint + EndpointSend.
    src.install_at(
        &domains,
        root,
        CapSlot(1),
        CSpaceSlotEntry::new(
            root,
            KernelCap::ImageRead {
                image: img_h,
                module_id: mod_id(1),
                lease_reply_ep: None,
            },
        ),
        &mut rec,
    )
    .unwrap();
    src.install_at(
        &domains,
        root,
        CapSlot(2),
        CSpaceSlotEntry::new(
            root,
            KernelCap::Endpoint {
                ep: ep_rep,
                rights: EpRights::Send,
            },
        ),
        &mut rec,
    )
    .unwrap();
    src.install_at(
        &domains,
        root,
        CapSlot(3),
        CSpaceSlotEntry::new(
            root,
            KernelCap::Endpoint {
                ep: ep_req,
                rights: EpRights::SendRecv,
            },
        ),
        &mut rec,
    )
    .unwrap();

    // Target CSpace layout:
    //   slot 0: SELF_HEAP (mandatory)
    //   slot 1: EndpointRecv (mandatory)
    //   slot 2: ImageRead (optional + LEASE_TARGET)
    //   slot 3: ImageRead (optional, non-lease)
    let layout = CSpaceLayout::from_validated_slice(&[
        CSpaceSlotSpec::SELF_HEAP,
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
        CSpaceSlotSpec::new(
            2,
            ExpectedCapKind::ImageRead,
            0,
            SLOT_FLAG_OPTIONAL | SLOT_FLAG_LEASE_TARGET,
        ),
        CSpaceSlotSpec::new(3, ExpectedCapKind::ImageRead, 0, SLOT_FLAG_OPTIONAL),
    ])
    .expect("valid layout");

    // 1. Binding before slot 0 / slot 1 are populated fails atomically with SchemaMismatch.
    assert_eq!(dst.bind_and_verify_layout(layout), Err(CapError::SchemaMismatch));
    assert!(dst.layout().is_none());

    dst.install_self_heap(&domains, berth_dom, root, pid(5), RegionId(0), ep(1))
        .unwrap();
    // Wrong endpoint direction (Send instead of Recv) on slot 1 -> SchemaMismatch.
    dst.install_at(
        &domains,
        berth_dom,
        CapSlot(1),
        CSpaceSlotEntry::new(
            root,
            KernelCap::Endpoint {
                ep: ep_req,
                rights: EpRights::Send,
            },
        ),
        &mut rec,
    )
    .unwrap();
    assert_eq!(dst.bind_and_verify_layout(layout), Err(CapError::SchemaMismatch));
    assert!(dst.layout().is_none());

    // Replace slot 1 with exact EndpointRecv -> bind succeeds!
    dst.revoke_slot(CapSlot(1), &mut rec).unwrap();
    dst.install_at(
        &domains,
        berth_dom,
        CapSlot(1),
        CSpaceSlotEntry::new(
            root,
            KernelCap::Endpoint {
                ep: ep_req,
                rights: EpRights::Recv,
            },
        ),
        &mut rec,
    )
    .unwrap();
    dst.bind_and_verify_layout(layout).expect("layout bind succeeds");
    assert_eq!(dst.layout(), Some(&layout));

    // 2. LeaseUntilReply into slot 2 (LEASE_TARGET) succeeds; into slot 3 (non-lease) fails SchemaMismatch!
    assert_eq!(
        transfer_cap(
            &mut src,
            &mut dst,
            &domains,
            berth_dom,
            CapTransfer {
                src_slot: CapSlot(1),
                mode: CapTransferMode::LeaseUntilReply {
                    reply_ep_slot: CapSlot(2),
                    dst_lease_slot: CapSlot(3),
                },
                attenuate_rights: RightsAttenuation::Keep,
            },
            &mut rec,
        ),
        Err(CapError::SchemaMismatch)
    );
    // Copy (unleased) ImageRead into slot 2 (LEASE_TARGET) fails SchemaMismatch!
    assert_eq!(
        transfer_cap(
            &mut src,
            &mut dst,
            &domains,
            berth_dom,
            CapTransfer {
                src_slot: CapSlot(1),
                mode: CapTransferMode::Copy { dst_slot: CapSlot(2) },
                attenuate_rights: RightsAttenuation::Keep,
            },
            &mut rec,
        ),
        Err(CapError::SchemaMismatch)
    );
    // LeaseUntilReply into slot 2 succeeds!
    assert_eq!(
        transfer_cap(
            &mut src,
            &mut dst,
            &domains,
            berth_dom,
            CapTransfer {
                src_slot: CapSlot(1),
                mode: CapTransferMode::LeaseUntilReply {
                    reply_ep_slot: CapSlot(2),
                    dst_lease_slot: CapSlot(2),
                },
                attenuate_rights: RightsAttenuation::Keep,
            },
            &mut rec,
        ),
        Ok(CapSlot(2))
    );

    // 3. HoL-safe IPC: staged transfer targeting OCCUPIED slot 1 with wrong kind (EndpointSend
    //    instead of EndpointRecv) MUST return Rejected(SchemaMismatch) BEFORE SlotOccupied!
    let staged_bad = InFlightCapTransfer::stage(
        &mut src,
        &domains,
        Some(berth_dom),
        CapTransfer {
            src_slot: CapSlot(2),
            mode: CapTransferMode::Copy { dst_slot: CapSlot(1) },
            attenuate_rights: RightsAttenuation::Keep,
        },
        &mut rec,
    )
    .expect("stage valid");
    assert_eq!(
        staged_bad.install_into(&mut dst, &domains, berth_dom, &mut rec),
        Err(InstallTransferError::Rejected(CapError::SchemaMismatch))
    );

    // 4. RebindCapabilities (`apply_slot_mutations`):
    //    - Replace slot 1 with EndpointSend -> SchemaMismatch
    //    - Replace undeclared slot 5 -> SchemaMismatch
    //    - Revoke slot 1 -> succeeds (administrative revoke permitted on 1..64)
    let bad_rebind = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::DelegateFromCaller {
            caller_slot: CapSlot(2),
            move_from_caller: false,
            attenuate_rights: RightsAttenuation::Keep,
        }),
    }];
    assert_eq!(
        dst.apply_slot_mutations(
            &domains,
            berth_dom,
            &bad_rebind,
            Some(&mut src),
            |_s, _r| unreachable!(),
            &mut rec,
        ),
        Err(CapError::SchemaMismatch)
    );
    let revoke_slot1 = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Revoke,
    }];
    assert_eq!(
        dst.apply_slot_mutations(
            &domains,
            berth_dom,
            &revoke_slot1,
            None,
            |_s, _r| unreachable!(),
            &mut rec,
        ),
        Ok(1)
    );

    src.drain_all(&mut rec);
    dst.drain_all(&mut rec);
}

#[test]
fn v06_m6_trace_ring_pages_validation_and_64bit_vfs_mount_lifecycle() {
    let mut domains = DomainTable::new();
    let root = domains
        .create_root(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let trace_minter = TableMinter::<TraceSessionTag>::new();
    let vfs_minter = TableMinter::<VfsMountTag>::new();
    let mut cs_a = CSpace::new();
    let mut cs_b = CSpace::new();
    let mut rec = AuditReclaimer::default();

    // 1. Invalid ring_pages_per_cpu (0, 2, 8, 24, 128) rejected fail-closed & disarmed cleanly!
    for bad_pages in [0u16, 2, 8, 24, 128] {
        let err = cs_a
            .install_at(
                &domains,
                root,
                CapSlot(1),
                CSpaceSlotEntry::new(
                    root,
                    KernelCap::Trace {
                        session: OwnedTraceSession::new_system(
                            trace_minter.mint(0, ep(1)),
                            dom_id(1),
                            bad_pages,
                            true,
                        ),
                        rights: TraceClass::ALL,
                    },
                ),
                &mut rec,
            )
            .unwrap_err();
        assert_eq!(err, CapError::InvalidRights);
    }
    assert_eq!(rec.trace, 5);

    // Valid concrete ring_pages_per_cpu: 16, 32, 64 succeed and are strictly move-only (linear).
    for (slot_idx, pages) in [(1u32, 16u16), (2, 32), (3, 64)] {
        cs_a.install_at(
            &domains,
            root,
            CapSlot(slot_idx),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Trace {
                    session: OwnedTraceSession::new_system(
                        trace_minter.mint(slot_idx as u16, ep(slot_idx as u64)),
                        dom_id(1),
                        pages,
                        true,
                    ),
                    rights: TraceClass::ALL,
                },
            ),
            &mut rec,
        )
        .unwrap();
    }
    // Copy fails (linear), Move with attenuation (READ_RING) succeeds!
    assert_eq!(
        transfer_cap(
            &mut cs_a,
            &mut cs_b,
            &domains,
            root,
            CapTransfer {
                src_slot: CapSlot(1),
                mode: CapTransferMode::Copy {
                    dst_slot: CapSlot(1),
                },
                attenuate_rights: RightsAttenuation::Keep,
            },
            &mut rec,
        ),
        Err(CapError::LinearCapCannotCopy)
    );
    transfer_cap(
        &mut cs_a,
        &mut cs_b,
        &domains,
        root,
        CapTransfer {
            src_slot: CapSlot(1),
            mode: CapTransferMode::Move {
                dst_slot: CapSlot(1),
            },
            attenuate_rights: RightsAttenuation::Trace(TraceClass::READ_RING),
        },
        &mut rec,
    )
    .unwrap();
    let (sess, r) = cs_b
        .validate_trace(&domains, CapSlot(1), TraceClass::READ_RING)
        .unwrap();
    assert_eq!(sess.ring_pages_per_cpu(), 16);
    assert!(sess.exclude_owner_domain());
    assert_eq!(r, TraceClass::READ_RING);
    assert_eq!(
        cs_b.validate_trace(&domains, CapSlot(1), TraceClass::CONFIGURE),
        Err(CapError::InsufficientRights)
    );

    // 2. Full 64-bit VolumeId (> 2^32) VfsMount mint, attenuated Copy, validate, and revoke.
    let big_vol = vol_id((1u64 << 40) + 0xBEEF);
    let other_vol = vol_id(0xBEEF); // collides if lower 32 bits truncated!
    cs_a.install_at(
        &domains,
        root,
        CapSlot(10),
        CSpaceSlotEntry::new(
            root,
            KernelCap::VfsMount {
                mount: OwnedVfsMount::new(
                    vfs_minter.mint(4, ep(9)),
                    big_vol,
                    ep(42),
                    MountRights::SnapshotAdmin,
                ),
            },
        ),
        &mut rec,
    )
    .unwrap();
    assert_eq!(
        cs_a.validate_vfs_mount(&domains, CapSlot(10), other_vol, MountRights::ReadOnly),
        Err(CapError::TargetMismatch)
    );
    let m = cs_a
        .validate_vfs_mount(&domains, CapSlot(10), big_vol, MountRights::SnapshotAdmin)
        .unwrap();
    assert_eq!(m.volume_id(), big_vol);
    assert_eq!(m.volume_epoch(), ep(42));

    // Attenuated Copy to ReadWrite into cs_b slot 10; escalation back to SnapshotAdmin fails.
    transfer_cap(
        &mut cs_a,
        &mut cs_b,
        &domains,
        root,
        CapTransfer {
            src_slot: CapSlot(10),
            mode: CapTransferMode::Copy {
                dst_slot: CapSlot(10),
            },
            attenuate_rights: RightsAttenuation::VfsMount(MountRights::ReadWrite),
        },
        &mut rec,
    )
    .unwrap();
    assert_eq!(rec.vfs_clones, 1);
    assert_eq!(
        cs_b.validate_vfs_mount(&domains, CapSlot(10), big_vol, MountRights::SnapshotAdmin),
        Err(CapError::InsufficientRights)
    );
    assert!(
        cs_b.validate_vfs_mount(&domains, CapSlot(10), big_vol, MountRights::ReadWrite)
            .is_ok()
    );

    cs_a.drain_all(&mut rec);
    cs_b.drain_all(&mut rec);
    assert_eq!(rec.trace, 5 + 3);
    assert_eq!(rec.vfs_mount, 2);
}
