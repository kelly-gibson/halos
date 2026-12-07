//! `#![no_std]` + `#![forbid(unsafe_code)]` hygiene, layout, `GenHandle` niche,
//! and basic lifecycle tests for HALOS v0.6.0 `halos-cap`.

#![no_std]
#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};

use halos_abi::{
    CAP_SLOT_HEAP, CapClass, CapSlot, DomainId, DomainPolicy, EpRights, Epoch, IoClass,
    MAX_CSPACE_SLOTS, MountRights, PciBdf, ProcessId, Protection, RegionId, SyscallStatus,
    TraceClass, TraceScope, VolumeId,
};
use halos_cap::{
    AuthorityScope, BootImageHandle, BootImageTag, CSpace, CSpaceSlotEntry, CapError, CapReclaimer,
    DomainHandle, DomainTable, EndpointHandle, EndpointTag, GenHandle, KernelCap, MAX_DOMAINS,
    OwnedVfsMount, ProcessHandle, ProcessTag, TableMinter, TraceSessionHandle, TraceSessionTag,
    VfsMountHandle, VfsMountTag,
};

#[derive(Default)]
struct CountingReclaimer {
    device_io: usize,
    io_queue: usize,
    trace: usize,
    vfs_mount: usize,
    shutdown: usize,
    vfs_clones: usize,
}

impl CapReclaimer for CountingReclaimer {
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

#[test]
fn no_std_types_niche_layout_and_constants_match_spec() {
    const {
        assert!(size_of::<DomainHandle>() == 16);
        assert!(size_of::<Option<DomainHandle>>() == 16);
        assert!(size_of::<EndpointHandle>() == 16);
        assert!(size_of::<Option<EndpointHandle>>() == 16);
        assert!(size_of::<ProcessHandle>() == 16);
        assert!(size_of::<BootImageHandle>() == 16);
        assert!(size_of::<TraceSessionHandle>() == 16);
        assert!(size_of::<VfsMountHandle>() == 16);
        assert!(size_of::<GenHandle<EndpointTag>>() == 16);
        assert!(align_of::<DomainHandle>() == 8);
        assert!(CSpace::capacity() == MAX_CSPACE_SLOTS);
        assert!(MAX_CSPACE_SLOTS == 64);
        assert!(DomainTable::capacity() == MAX_DOMAINS);
        assert!(MAX_DOMAINS == 64);
    }
}

#[test]
fn table_minter_constructs_all_five_downstream_handles() {
    let ep_minter = TableMinter::<EndpointTag>::new();
    let proc_minter = TableMinter::<ProcessTag>::new();
    let img_minter = TableMinter::<BootImageTag>::new();
    let trace_minter = TableMinter::<TraceSessionTag>::new();
    let vfs_minter = TableMinter::<VfsMountTag>::new();

    let e1 = Epoch::new(1).unwrap();
    let e2 = Epoch::new(2).unwrap();

    let ep = ep_minter.mint(3, e1);
    let proc_h = proc_minter.mint(4, e2);
    let img = img_minter.mint(5, e1);
    let trace = trace_minter.mint(6, e2);
    let vfs = vfs_minter.mint(7, e1);

    assert_eq!(ep.slot(), 3);
    assert_eq!(ep.epoch(), e1);
    assert_eq!(proc_h.slot_index(), 4);
    assert_eq!(proc_h.epoch(), e2);
    assert_eq!(img.slot(), 5);
    assert_eq!(trace.slot(), 6);
    assert_eq!(vfs.slot(), 7);
}

#[test]
fn cspace_basic_slot_lifecycle_and_bounds() {
    let mut domains = DomainTable::new();
    let root = domains
        .create_root(DomainId::new(1).unwrap(), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mut cspace = CSpace::new();
    let mut rec = CountingReclaimer::default();
    let ep_minter = TableMinter::<EndpointTag>::new();

    assert!(cspace.is_empty());
    assert_eq!(cspace.len(), 0);

    let pid = ProcessId::new(10).unwrap();
    let ep1 = Epoch::new(1).unwrap();

    cspace
        .install_self_heap(&domains, root, root, pid, RegionId(0), ep1)
        .unwrap();
    assert_eq!(cspace.len(), 1);

    let ep_h = ep_minter.mint(1, ep1);
    cspace
        .install_at(
            &domains,
            root,
            CapSlot(1),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Endpoint {
                    ep: ep_h,
                    rights: EpRights::SendRecv,
                },
            ),
            &mut rec,
        )
        .unwrap();
    cspace
        .install_at(
            &domains,
            root,
            CapSlot(5),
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

    // Collision and out-of-range checks
    assert_eq!(
        cspace.install_at(
            &domains,
            root,
            CapSlot(5),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Authority {
                    scope: AuthorityScope::System,
                    rights: CapClass::OBSERVE,
                },
            ),
            &mut rec,
        ),
        Err(CapError::SlotOccupied)
    );
    assert_eq!(
        cspace.install_at(
            &domains,
            root,
            CapSlot(MAX_CSPACE_SLOTS as u32),
            CSpaceSlotEntry::new(
                root,
                KernelCap::Authority {
                    scope: AuthorityScope::System,
                    rights: CapClass::OBSERVE,
                },
            ),
            &mut rec,
        ),
        Err(CapError::InvalidSlot)
    );
    assert_eq!(cspace.get_live(&domains, CapSlot(2)), Err(CapError::SlotEmpty));
    assert_eq!(
        cspace.get_live(&domains, CapSlot(MAX_CSPACE_SLOTS as u32)),
        Err(CapError::InvalidSlot)
    );

    // Typed validations and kind mismatches
    let grant = cspace
        .validate_memory(&domains, CAP_SLOT_HEAP, pid, RegionId(0), ep1, Protection::ReadWrite)
        .unwrap();
    assert_eq!(grant.region, RegionId(0));
    assert_eq!(grant.rights, Protection::ReadWrite);
    assert_eq!(
        cspace.validate_endpoint(&domains, CAP_SLOT_HEAP, EpRights::Send),
        Err(CapError::KindMismatch)
    );
    assert_eq!(
        cspace.validate_endpoint(&domains, CapSlot(1), EpRights::Recv),
        Ok((ep_h, EpRights::SendRecv))
    );
    assert_eq!(
        cspace.validate_authority(&domains, CapSlot(5), CapClass::OBSERVE),
        Ok((AuthorityScope::System, CapClass::OBSERVE))
    );

    // CapSlot(0) HEAP is unconditionally immutable across install_at and revoke_slot
    assert_eq!(
        cspace.revoke_slot(CAP_SLOT_HEAP, &mut rec),
        Err(CapError::HeapSlotImmutable)
    );
    assert_eq!(cspace.revoke_slot(CapSlot(5), &mut rec), Ok(()));
    assert_eq!(cspace.len(), 2);

    assert_eq!(cspace.drain_all(&mut rec), 2);
    assert!(cspace.is_empty());
}

#[test]
fn error_to_syscall_status_mapping_is_total() {
    let cases = [
        (CapError::InvalidSlot, SyscallStatus::InvalidCapability),
        (CapError::SlotEmpty, SyscallStatus::InvalidCapability),
        (CapError::SlotOccupied, SyscallStatus::AlreadyExists),
        (CapError::CSpaceFull, SyscallStatus::CapacityExceeded),
        (CapError::HeapSlotImmutable, SyscallStatus::PermissionDenied),
        (CapError::DuplicateMutationSlot, SyscallStatus::InvalidArgument),
        (CapError::KindMismatch, SyscallStatus::InvalidCapability),
        (CapError::TargetMismatch, SyscallStatus::InvalidCapability),
        (CapError::StaleEpoch, SyscallStatus::StaleEpoch),
        (CapError::InsufficientRights, SyscallStatus::PermissionDenied),
        (CapError::RightsEscalation, SyscallStatus::PermissionDenied),
        (CapError::DomainCeilingExceeded, SyscallStatus::PermissionDenied),
        (CapError::LinearCapCannotCopy, SyscallStatus::PermissionDenied),
        (CapError::LeaseCannotDelegate, SyscallStatus::PermissionDenied),
        (CapError::InvalidRights, SyscallStatus::InvalidCapability),
        (CapError::DomainTableFull, SyscallStatus::CapacityExceeded),
        (CapError::DomainAlreadyExists, SyscallStatus::AlreadyExists),
        (CapError::DomainNotFound, SyscallStatus::NotFound),
        (CapError::DomainRevoked, SyscallStatus::InvalidCapability),
        (CapError::EpochExhausted, SyscallStatus::CapacityExceeded),
        (CapError::QueueOverflow, SyscallStatus::CapacityExceeded),
        (CapError::InvalidGrantSpec, SyscallStatus::InvalidArgument),
    ];

    for (err, expected) in cases {
        assert_eq!(err.to_syscall_status(), expected);
    }
}
