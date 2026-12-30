//! `#![no_std]` hygiene, ABI layout, and core invariant tests for `halos-abi` v0.6.0.

#![no_std]
#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};

use halos_abi::{
    AT_HALOS_HANDLE_BASE, AT_HALOS_HANDLE_COUNT, AT_HALOS_HEAP_LEN, AT_HALOS_HEAP_START, AT_NULL,
    AT_PAGESZ, CAP_SLOT_HEAP, CapClass, CapSlot, CapacityError, DMA_GRANT_INFO_WIRE_SIZE,
    DefineRestartScopeBuf, DmaGrantInfo, DmaPerm, DomainId, DomainPolicy, EndpointId, EpRights,
    Epoch, ExpectedCapKind, FRAME_SIZE, FaultKind, GroupId, HALOS_ELF_OSABI, HALOS_NOTE_NAME,
    HALOS_NOTE_TYPE_ABI_V2, HALOS_NOTE_TYPE_CSPACE_SCHEMA, HandleKind,
    IO_QUEUE_BUF_SEG_WIRE_SIZE, IO_QUEUE_CHAIN_HEADER_WIRE_SIZE, IO_QUEUE_CQE_WIRE_SIZE,
    IO_QUEUE_SETUP_INFO_WIRE_SIZE, IO_QUEUE_SETUP_REQ_WIRE_SIZE, IoClass, IoQueueBufSeg,
    IoQueueChainHeader, IoQueueCqe, IoQueueSetupInfo, IoQueueSetupReq, IoVa, MAX_CSPACE_SLOTS,
    MAX_REGIONS, MAX_SCOPE_MEMBERS, MAX_START_HANDLES, ModuleId, MountRights, NonZeroDomainId,
    NonZeroEpoch, NonZeroPid, OpSelector, PCI_BAR_MAP_INFO_WIRE_SIZE, PROCESS_SNAPSHOT_WIRE_SIZE,
    PageRange, PciBarMapInfo, PciBdf, ProcessId, ProcessSnapshotRecord, ProcessState, Protection,
    RECV_META_WIRE_SIZE, RecvFlags, RecvMeta, RecvMode, RegionAttrs, RegionBacking, RegionId,
    SLOT_SELF_HEAP, START_RECORD_MAGIC, START_RECORD_VERSION, StartHandle, StartRecord,
    SyscallStatus, TraceClass, TraceLevel, TraceRecord, TraceScope, TraceScopeCeiling,
    USER_SPACE_VA_LIMIT, VirtAddr, VolumeId, cap_invoke,
};

#[test]
fn transparent_nonzero_newtypes_and_niche_layouts() {
    assert_eq!(size_of::<Epoch>(), size_of::<u64>());
    assert_eq!(align_of::<Epoch>(), align_of::<u64>());
    assert_eq!(size_of::<Option<Epoch>>(), size_of::<u64>());
    assert_eq!(size_of::<Option<NonZeroEpoch>>(), size_of::<u64>());
    assert_eq!(size_of::<Option<ProcessId>>(), size_of::<u64>());
    assert_eq!(size_of::<Option<NonZeroPid>>(), size_of::<u64>());
    assert_eq!(size_of::<Option<DomainId>>(), size_of::<u64>());
    assert_eq!(size_of::<Option<NonZeroDomainId>>(), size_of::<u64>());
    assert_eq!(size_of::<Option<GroupId>>(), size_of::<u64>());
    assert_eq!(size_of::<Option<EndpointId>>(), size_of::<u64>());
    assert_eq!(size_of::<Option<VolumeId>>(), size_of::<u64>());
    assert_eq!(size_of::<Option<ModuleId>>(), size_of::<u32>());

    // Zero is unrepresentable in all NonZero ID types.
    assert_eq!(Epoch::new(0), None);
    assert_eq!(ProcessId::new(0), None);
    assert_eq!(DomainId::new(0), None);
    assert_eq!(GroupId::new(0), None);
    assert_eq!(EndpointId::new(0), None);
    assert_eq!(VolumeId::new(0), None);
    assert_eq!(ModuleId::new(0), None);

    // Dense index types: 0 is valid!
    let max_reg_u16 = u16::try_from(MAX_REGIONS).unwrap();
    assert_eq!(size_of::<RegionId>(), size_of::<u16>());
    assert!(RegionId(0).is_valid());
    assert!(RegionId(max_reg_u16 - 1).is_valid());
    assert!(!RegionId(max_reg_u16).is_valid());
    assert_eq!(RegionId(5).index(), 5);

    let max_slot_u32 = u32::try_from(MAX_CSPACE_SLOTS).unwrap();
    assert_eq!(size_of::<CapSlot>(), size_of::<u32>());
    assert_eq!(CAP_SLOT_HEAP, CapSlot(0));
    assert_eq!(SLOT_SELF_HEAP, CapSlot(0));
    assert!(CapSlot(0).is_valid());
    assert!(CapSlot(max_slot_u32 - 1).is_valid());
    assert!(!CapSlot(max_slot_u32).is_valid());
}

#[test]
fn repr_c_handoff_and_wire_struct_sizes_match_specs() {
    assert_eq!(size_of::<HandleKind>(), 4);
    assert_eq!(size_of::<StartHandle>(), 8);
    assert_eq!(size_of::<StartRecord>(), 288);
    assert_eq!(size_of::<RecvFlags>(), 4);
    assert_eq!(size_of::<RecvMeta>(), RECV_META_WIRE_SIZE);
    assert_eq!(RECV_META_WIRE_SIZE, 40);
    assert_eq!(size_of::<ProcessState>(), 4);
    assert_eq!(size_of::<ProcessSnapshotRecord>(), PROCESS_SNAPSHOT_WIRE_SIZE);
    assert_eq!(PROCESS_SNAPSHOT_WIRE_SIZE, 40);
    assert_eq!(size_of::<DomainPolicy>(), 16);
    assert_eq!(size_of::<PciBdf>(), 4);
    assert_eq!(size_of::<IoVa>(), 8);
    assert_eq!(size_of::<PciBarMapInfo>(), PCI_BAR_MAP_INFO_WIRE_SIZE);
    assert_eq!(size_of::<DmaGrantInfo>(), DMA_GRANT_INFO_WIRE_SIZE);
    assert_eq!(size_of::<IoQueueSetupReq>(), IO_QUEUE_SETUP_REQ_WIRE_SIZE);
    assert_eq!(size_of::<IoQueueSetupInfo>(), IO_QUEUE_SETUP_INFO_WIRE_SIZE);
    assert_eq!(size_of::<IoQueueChainHeader>(), IO_QUEUE_CHAIN_HEADER_WIRE_SIZE);
    assert_eq!(size_of::<IoQueueBufSeg>(), IO_QUEUE_BUF_SEG_WIRE_SIZE);
    assert_eq!(size_of::<IoQueueCqe>(), IO_QUEUE_CQE_WIRE_SIZE);
    assert_eq!(size_of::<halos_abi::IrqBindInfo>(), halos_abi::IRQ_BIND_INFO_WIRE_SIZE);
    assert_eq!(halos_abi::IRQ_BIND_INFO_WIRE_SIZE, 16);
    assert_eq!(halos_abi::BLK_REQ_HEADER_WIRE_SIZE, 20);
    assert_eq!(halos_abi::BLK_RESP_HEADER_WIRE_SIZE, 20);
    assert_eq!(halos_abi::MAX_BLK_INFLIGHT, 32);
    assert_eq!(halos_abi::MAX_DMA_PAGES_PER_GRANT, 64);
    assert_eq!(halos_abi::MAX_IO_QUEUE_POOL_PAGES, 64);
    assert_eq!(halos_abi::IOVA_ARENA_BASE, 0x0000_0001_0000_0000);
    assert_eq!(halos_abi::IOVA_ARENA_END, 0x0000_007F_FFFF_F000);
    assert_eq!(halos_abi::MAX_PCI_BAR_BYTES, 64 * 1024 * 1024);
    assert_eq!(halos_abi::MAX_PCI_FUNCTIONS, 64);
    assert_eq!(halos_abi::MAX_IO_QUEUES_PER_DEV, 4);
    assert_eq!(halos_abi::MAX_IO_QUEUE_SIZE, 256);
    assert_eq!(halos_abi::MAX_IO_QUEUE_CHAIN_SEGS, 8);
    assert_eq!(halos_abi::MAX_IO_QUEUE_SUBMIT_CHAINS, 32);
    assert_eq!(halos_abi::MAX_IO_QUEUE_CQE_BATCH, 64);
    assert_eq!(halos_abi::FaultKind::DmaViolation as u32, 7);
    assert_eq!(halos_abi::FaultKind::from_u32(7), Some(halos_abi::FaultKind::DmaViolation));
    assert_eq!(halos_abi::syscall::cap_invoke::IO_MAP_MMIO, 0x10);
    assert_eq!(halos_abi::syscall::cap_invoke::IO_ALLOC_DMA, 0x11);
    assert_eq!(halos_abi::syscall::cap_invoke::IO_FREE_DMA, 0x12);
    assert_eq!(halos_abi::syscall::cap_invoke::IO_BIND_IRQ, 0x13);
    assert_eq!(halos_abi::syscall::cap_invoke::IO_ACK_IRQ, 0x14);
    assert_eq!(halos_abi::syscall::cap_invoke::IO_RESET_DEVICE, 0x15);
    assert_eq!(halos_abi::syscall::cap_invoke::IO_QUEUE_SETUP, 0x16);
    assert_eq!(halos_abi::syscall::cap_invoke::IO_QUEUE_SUBMIT, 0x17);
    assert_eq!(halos_abi::syscall::cap_invoke::IO_QUEUE_COMPLETE, 0x18);
    assert_eq!(halos_abi::syscall::cap_invoke::IO_READ_DEVICE_CFG, 0x19);
}

#[test]
fn normative_constants_and_unified_hex_selectors_match_qa000() {
    assert_eq!(FRAME_SIZE, 4096);
    assert_eq!(MAX_REGIONS, 32);
    assert_eq!(MAX_START_HANDLES, 32);
    assert_eq!(MAX_CSPACE_SLOTS, 64);
    assert_eq!(halos_abi::ROOT_CORE_DOMAIN_EPOCH.get(), 2);
    assert_eq!(START_RECORD_MAGIC, 0x4841_4C53);
    assert_eq!(START_RECORD_VERSION, 2);
    assert_eq!(USER_SPACE_VA_LIMIT, 0x0000_7F80_0000_0000);
    assert_eq!(HALOS_ELF_OSABI, 0x53);
    assert_eq!(HALOS_NOTE_NAME, b"HALOS\0");
    assert_eq!(HALOS_NOTE_TYPE_ABI_V2, 0x4841_0002);
    assert_eq!(HALOS_NOTE_TYPE_CSPACE_SCHEMA, 0x4841_0003);

    assert_eq!(AT_NULL, 0);
    assert_eq!(AT_PAGESZ, 6);
    assert_eq!(AT_HALOS_HEAP_START, 0x5800);
    assert_eq!(AT_HALOS_HEAP_LEN, 0x5801);
    assert_eq!(AT_HALOS_HANDLE_COUNT, 0x5802);
    assert_eq!(AT_HALOS_HANDLE_BASE, 0x5810);

    // Unified OpSelector (0x00..=0x07, 0x100..=0x109)
    for raw in 0x00..=0x07u64 {
        let op = OpSelector::from_u64(raw).expect("valid unprivileged op");
        assert!(!op.is_privileged());
        assert_eq!(op as u64, raw);
    }
    assert_eq!(OpSelector::from_u64(0x05), Some(OpSelector::PollPark));
    assert_eq!(OpSelector::from_u64(0x06), Some(OpSelector::EndpointWait));
    assert_eq!(OpSelector::from_u64(0x07), Some(OpSelector::ProcessExit));
    assert_eq!(OpSelector::from_u64(0x08), None);

    for raw in 0x100..=0x109u64 {
        let op = OpSelector::from_u64(raw).expect("valid supervisor op");
        assert!(op.is_privileged());
        assert_eq!(op as u64, raw);
    }
    assert_eq!(OpSelector::from_u64(0x108), Some(OpSelector::ManageDomain));
    assert_eq!(OpSelector::from_u64(0x109), Some(OpSelector::CommitTopologyRegion));
    assert_eq!(OpSelector::from_u64(0x10A), None);

    // Unified hex cap_invoke sub-selectors
    assert_eq!(cap_invoke::IMAGE_READ_LEN, 0x01);
    assert_eq!(cap_invoke::IMAGE_READ_SLICE, 0x02);
    assert_eq!(cap_invoke::POP_KERNEL_EVENT, 0x03);
    assert_eq!(cap_invoke::CREATE_ENDPOINT, 0x04);
    assert_eq!(cap_invoke::CLOSE_ENDPOINT, 0x05);
    assert_eq!(cap_invoke::FIND_BOOT_MODULE, 0x06);
    assert_eq!(cap_invoke::IO_MAP_MMIO, 0x10);
    assert_eq!(cap_invoke::IO_ALLOC_DMA, 0x11);
    assert_eq!(cap_invoke::IO_FREE_DMA, 0x12);
    assert_eq!(cap_invoke::IO_BIND_IRQ, 0x13);
    assert_eq!(cap_invoke::IO_ACK_IRQ, 0x14);
    assert_eq!(cap_invoke::IO_RESET_DEVICE, 0x15);
    assert_eq!(cap_invoke::IO_QUEUE_SETUP, 0x16);
    assert_eq!(cap_invoke::IO_QUEUE_SUBMIT, 0x17);
    assert_eq!(cap_invoke::IO_QUEUE_COMPLETE, 0x18);
    assert_eq!(cap_invoke::IO_READ_DEVICE_CFG, 0x19);
    assert_eq!(cap_invoke::TRACE_SESSION_CONFIGURE, 0x20);
    assert_eq!(cap_invoke::TRACE_SESSION_DRAIN, 0x21);
    assert_eq!(cap_invoke::VFS_VERIFY_CLIENT_MOUNT, 0x25);
    assert_eq!(cap_invoke::SYSTEM_SHUTDOWN, 0x30);

    // SyscallStatus (0..=13)
    for raw in 0..=13u64 {
        let st = SyscallStatus::from_u64(raw).expect("valid status");
        assert_eq!(st as u64, raw);
    }
    assert_eq!(SyscallStatus::from_u64(14), None);

    // ProcessState (0..=8)
    for raw in 0..=8u32 {
        let st = ProcessState::from_u32(raw).expect("valid process state");
        assert_eq!(st as u32, raw);
    }
    assert_eq!(ProcessState::from_u32(9), None);

    // FaultKind (0..=7)
    for raw in 0..=7u32 {
        let fk = FaultKind::from_u32(raw).expect("valid fault kind");
        assert_eq!(fk as u32, raw);
    }
    assert_eq!(FaultKind::from_u32(8), None);

    // HandleKind (0..=8)
    for raw in 0..=8u32 {
        let hk = HandleKind::from_u32(raw).expect("valid handle kind");
        assert_eq!(hk as u32, raw);
    }
    assert_eq!(HandleKind::from_u32(9), None);

    // ExpectedCapKind (0..=11)
    for raw in 0..=11u8 {
        let ek = ExpectedCapKind::from_u8(raw).expect("valid expected cap kind");
        assert_eq!(ek as u8, raw);
    }
    assert_eq!(ExpectedCapKind::from_u8(12), None);
}

#[test]
fn epoch_64bit_boundary_crossing_has_zero_truncation() {
    assert_eq!(Epoch::INITIAL.get(), 1);
    let pre = Epoch::new((1u64 << 32) - 1).unwrap();
    let wrap = pre.checked_next().unwrap();
    let post = wrap.checked_next().unwrap();
    assert_eq!(wrap.get(), 1u64 << 32);
    assert_eq!(post.get(), (1u64 << 32) + 1);
    assert_ne!(wrap, Epoch::INITIAL);
    assert_ne!(post, Epoch::INITIAL);
    assert_eq!(Epoch::new(u64::MAX).unwrap().checked_next(), None);
}

#[test]
fn protection_none_and_wx_subset_matrix() {
    assert_eq!(Protection::from_u8(0), Some(Protection::None));
    assert_eq!(Protection::from_u8(1), Some(Protection::ReadOnly));
    assert_eq!(Protection::from_u8(2), Some(Protection::ReadWrite));
    assert_eq!(Protection::from_u8(3), Some(Protection::ReadExecute));
    assert_eq!(Protection::from_u8(4), None);

    assert!(!Protection::None.permits_read());
    assert!(!Protection::None.permits_write());
    assert!(!Protection::None.permits_exec());

    for p in [
        Protection::None,
        Protection::ReadOnly,
        Protection::ReadWrite,
        Protection::ReadExecute,
    ] {
        assert!(!(p.permits_write() && p.permits_exec()));
        assert!(Protection::None.is_subset_of(p));
    }

    assert!(!Protection::ReadOnly.is_subset_of(Protection::None));
    assert!(Protection::ReadOnly.is_subset_of(Protection::ReadOnly));
    assert!(Protection::ReadOnly.is_subset_of(Protection::ReadWrite));
    assert!(Protection::ReadOnly.is_subset_of(Protection::ReadExecute));
    assert!(!Protection::ReadWrite.is_subset_of(Protection::ReadExecute));
    assert!(!Protection::ReadExecute.is_subset_of(Protection::ReadWrite));

    // RegionBacking variants construct cleanly
    let bdf = PciBdf::new(0, 1, 2, 3).unwrap();
    assert_eq!(bdf.dev(), 2);
    assert_eq!(bdf.func(), 3);
    assert_eq!(PciBdf::from_u32(bdf.to_u32()), bdf);
    let backings = [
        RegionBacking::Ram,
        RegionBacking::Guard,
        RegionBacking::MmioBar { bdf, bar_index: 2 },
        RegionBacking::DmaPinned {
            bdf,
            iova_base: IoVa(0x1_0000_0000),
            perm: DmaPerm::Bidirectional,
        },
        RegionBacking::IoQueuePool { bdf },
        RegionBacking::TopologyState,
    ];
    assert_eq!(backings.len(), 6);
}

#[test]
fn domain_policy_berth_ceiling_and_monotonic_subset() {
    assert_eq!(DomainPolicy::BERTH_CEILING, DomainPolicy::BERTH_ZERO_PRIVILEGE);
    assert!(DomainPolicy::BERTH_ZERO_PRIVILEGE.is_subset_of(&DomainPolicy::SENTINEL_CORE_ROOT));
    assert!(!DomainPolicy::SENTINEL_CORE_ROOT.is_subset_of(&DomainPolicy::BERTH_ZERO_PRIVILEGE));
    assert!(DomainPolicy::NONE.is_subset_of(&DomainPolicy::BERTH_ZERO_PRIVILEGE));

    assert!(DomainPolicy::BERTH_ZERO_PRIVILEGE.allowed_cap_classes.contains(CapClass::IMAGE_READ));
    assert!(DomainPolicy::BERTH_ZERO_PRIVILEGE.allowed_cap_classes.contains(CapClass::ENDPOINT_SEND));
    assert!(DomainPolicy::BERTH_ZERO_PRIVILEGE.allowed_cap_classes.contains(CapClass::ENDPOINT_RECV));
    assert!(!DomainPolicy::BERTH_ZERO_PRIVILEGE.allowed_cap_classes.contains(CapClass::CONSTRUCT));
    assert!(!DomainPolicy::BERTH_ZERO_PRIVILEGE.allowed_cap_classes.contains(CapClass::PROC_LIFECYCLE));
    const {
        assert!(!DomainPolicy::BERTH_ZERO_PRIVILEGE.allow_io_queue);
        assert!(!DomainPolicy::BERTH_ZERO_PRIVILEGE.allow_vfs_mount);
        assert!(!DomainPolicy::BERTH_ZERO_PRIVILEGE.allow_shutdown);
    }
    assert_eq!(DomainPolicy::BERTH_ZERO_PRIVILEGE.allowed_io_classes, IoClass::NONE);
    assert_eq!(DomainPolicy::BERTH_ZERO_PRIVILEGE.allowed_trace_classes, TraceClass::NONE);
    assert_eq!(DomainPolicy::BERTH_ZERO_PRIVILEGE.max_trace_scope, TraceScopeCeiling::None);

    assert!(MountRights::ReadOnly.is_subset_of(MountRights::ReadWrite));
    assert!(MountRights::ReadWrite.is_subset_of(MountRights::SnapshotAdmin));
    assert!(!MountRights::SnapshotAdmin.is_subset_of(MountRights::ReadOnly));
    assert!(EpRights::Send.is_subset_of(EpRights::SendRecv));
    assert!(!EpRights::SendRecv.is_subset_of(EpRights::Send));

    let pid = ProcessId::new(7).unwrap();
    let dom = DomainId::new(2).unwrap();
    assert!(TraceScope::System.matches(None, None));
    assert!(!TraceScope::Process(pid).matches(None, Some(dom)));
    assert!(TraceScope::Process(pid).matches(Some(pid), Some(dom)));
    assert!(TraceScope::Domain(dom).matches(None, Some(dom)));
}

#[test]
fn start_record_v2_and_scope_buf_and_page_range() {
    let mut rec = StartRecord::new(0x10_0000, 0x4_0000);
    assert!(rec.is_valid_header());
    assert_eq!(rec.rehydrated_epoch(), None);
    rec.rehydrated_from_epoch = 42;
    assert_eq!(rec.rehydrated_epoch(), Epoch::new(42));
    for i in 0..MAX_START_HANDLES {
        let i_u32 = u32::try_from(i).unwrap();
        rec.push_handle(StartHandle {
            slot: i_u32,
            kind: HandleKind::from_u32(i_u32 % 9).unwrap(),
        })
        .expect("within capacity");
    }
    assert_eq!(rec.push_handle(StartHandle::EMPTY), Err(CapacityError));
    assert_eq!(rec.try_handles().map(<[_]>::len), Some(MAX_START_HANDLES));

    let mut scope = DefineRestartScopeBuf::new(42);
    for i in 1..=MAX_SCOPE_MEMBERS {
        scope.push_member(ProcessId::new(i as u64).unwrap()).expect("fits");
    }
    assert_eq!(
        scope.push_member(ProcessId::new(999).unwrap()),
        Err(CapacityError)
    );
    assert_eq!(scope.members().len(), MAX_SCOPE_MEMBERS);

    let a = PageRange::new(VirtAddr(0x1000), 2 * FRAME_SIZE).unwrap();
    let b = PageRange::new(VirtAddr(0x3000), FRAME_SIZE).unwrap();
    let c = PageRange::new(VirtAddr(0x2000), 2 * FRAME_SIZE).unwrap();
    assert!(!a.overlaps(b));
    assert!(a.overlaps(c));

    let tr = TraceRecord::new(7, TraceLevel::Warn, 12345, &[1, 2, 3, 4, 5]);
    assert_eq!(tr.args(), &[1, 2, 3, 4]);
    assert_eq!(RecvMode::from_u64(0), Some(RecvMode::NonBlocking));
    assert_eq!(RecvMode::from_u64(1), Some(RecvMode::Blocking));
    assert_eq!(RecvMode::from_u64(2), None);
    assert_eq!(RegionAttrs::from_bits(1 << 31), None);
}

#[cfg(feature = "manifest")]
#[test]
fn segment_perms_relro_and_manifest_load_bias() {
    use halos_abi::privileged::{
        MAX_RELOCATIONS, MAX_SEGMENTS, ManifestBuf, ParseError, ProgramAbi, Relocation,
        RelocationKind, Segment, SegmentPerms,
    };

    assert!(!SegmentPerms::ReadOnly.permits_relocation());
    assert!(!SegmentPerms::ReadExecute.permits_relocation());
    assert!(SegmentPerms::ReadWrite.permits_relocation());
    assert!(SegmentPerms::RelRo.permits_relocation());
    assert_eq!(SegmentPerms::READ_ONLY_AFTER_RELOC, SegmentPerms::RelRo);

    assert_eq!(SegmentPerms::ReadOnly.final_protection(), Protection::ReadOnly);
    assert_eq!(SegmentPerms::RelRo.final_protection(), Protection::ReadOnly);
    assert_eq!(SegmentPerms::ReadWrite.final_protection(), Protection::ReadWrite);
    assert_eq!(SegmentPerms::ReadExecute.final_protection(), Protection::ReadExecute);

    assert_eq!(ParseError::from_u32(6), Some(ParseError::TextRelocationForbidden));
    assert_eq!(ParseError::from_u32(7), Some(ParseError::TlsForbiddenInStackless));
    assert_eq!(ParseError::from_u32(8), Some(ParseError::InvalidHalosNote));
    assert_eq!(ParseError::from_u32(9), None);

    let mut m = ManifestBuf::new(
        ProcessId::new(1).unwrap(),
        Epoch::new(2).unwrap(),
        ProgramAbi::halos_native_stackless(256, 0, [0x42; 32]),
        0x40_0000,
    );
    m.load_bias = 0x10_0000;
    for i in 0..MAX_SEGMENTS {
        m.push_segment(Segment {
            virt_addr: 0x40_0000 + (i as u64) * 0x1000,
            file_size: 0x1000,
            mem_size: 0x1000,
            source_offset: (i as u64) * 0x1000,
            perms: SegmentPerms::RelRo,
        })
        .expect("segment fits");
    }
    assert_eq!(m.push_segment(Segment::EMPTY), Err(CapacityError));
    for i in 0..MAX_RELOCATIONS {
        m.push_relocation(Relocation {
            at_virt_addr: 0x50_0000 + (i as u64) * 8,
            kind: RelocationKind::Relative64,
            addend: -i64::try_from(i).unwrap(),
        })
        .expect("reloc fits");
    }
    assert_eq!(m.push_relocation(Relocation::EMPTY), Err(CapacityError));
}
