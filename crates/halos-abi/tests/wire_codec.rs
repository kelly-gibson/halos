//! Exhaustive canonical fixed-record wire codec round-trip, zero-sentinel
//! rejection, and malformed-wire tests for `halos-abi` v0.6.0.

#![no_std]
#![forbid(unsafe_code)]

use core::fmt::Debug;

use halos_abi::{
    CAP_TRANSFER_WIRE_SIZE, CapClass, CapGrantSpec, CapSlot, CapTransfer, CapTransferMode,
    DefineRestartScopeBuf, DmaGrantInfo, DmaPerm, DomainId, DomainPolicy, EndpointId, EpRights,
    Epoch, FaultKind, FaultNotification, GroupId, HandleKind, IoClass, IoQueueBufSeg,
    IoQueueChainHeader, IoQueueCqe, IoQueueSetupInfo, IoQueueSetupReq, IoVa, KernelEvent,
    LinkProcesses, MAX_REGIONS, MAX_SCOPE_MEMBERS, MAX_START_HANDLES, ModuleId, MonitorProcess,
    MountRights, PciBarMapInfo, PciBdf, PlacementHint, ProcessExit, ProcessId,
    ProcessSnapshotRecord, ProcessState, Protection, RECV_NO_LEASED_SLOT, RecvFlags, RecvMeta,
    RegionAttrs, RegionId, ResourceBudget, RightsAttenuation, SentinelFaultEvent, SlotMutation,
    SlotOp, StartHandle, StartProgram, StartRecord, SyscallStatus, TopologyRequest, TraceClass,
    TraceLevel, TraceRecord, TraceScope, TraceScopeCeiling, VolumeId, WireCodec, WireError,
    WireReader, WireWriter,
};

fn assert_round_trip_and_truncation<T>(val: &T, scratch: &mut [u8])
where
    T: WireCodec + PartialEq + Debug,
{
    let len = val.encode_to_slice(scratch).expect("encode must succeed");
    assert!(len > 0, "encoded record should be non-empty");

    let decoded = T::decode_exact(&scratch[..len]).expect("decode_exact must succeed");
    assert_eq!(&decoded, val);

    if len < scratch.len() {
        scratch[len] = 0xAA;
        assert_eq!(
            T::decode_exact(&scratch[..=len]),
            Err(WireError::TrailingBytes(1))
        );
    }

    for cut in 0..len {
        let mut r = WireReader::new(&scratch[..cut]);
        assert_eq!(
            T::decode(&mut r),
            Err(WireError::UnexpectedEof),
            "truncation at offset {cut}/{len} must fail with UnexpectedEof"
        );
    }

    let mut small = [0u8; 4096];
    let limit = len.min(small.len());
    for cap in 0..limit {
        let mut w = WireWriter::new(&mut small[..cap]);
        assert_eq!(
            val.encode(&mut w),
            Err(WireError::BufferTooSmall),
            "encoding into capacity {cap}/{len} must fail with BufferTooSmall"
        );
    }
}

#[test]
fn zero_sentinel_rejected_fail_closed_across_all_nonzero_ids() {
    let zero8 = 0u64.to_le_bytes();
    let zero4 = 0u32.to_le_bytes();

    assert_eq!(Epoch::decode_exact(&zero8), Err(WireError::ZeroSentinelForbidden));
    assert_eq!(ProcessId::decode_exact(&zero8), Err(WireError::ZeroSentinelForbidden));
    assert_eq!(DomainId::decode_exact(&zero8), Err(WireError::ZeroSentinelForbidden));
    assert_eq!(GroupId::decode_exact(&zero8), Err(WireError::ZeroSentinelForbidden));
    assert_eq!(EndpointId::decode_exact(&zero8), Err(WireError::ZeroSentinelForbidden));
    assert_eq!(VolumeId::decode_exact(&zero8), Err(WireError::ZeroSentinelForbidden));
    assert_eq!(ModuleId::decode_exact(&zero4), Err(WireError::ZeroSentinelForbidden));
    assert_eq!(
        WireError::ZeroSentinelForbidden.to_syscall_status(),
        SyscallStatus::InvalidArgument
    );

    // Dense index types accept 0 cleanly, and RegionId::from_raw_u64/u32 validate bounds.
    assert_eq!(RegionId::decode_exact(&0u16.to_le_bytes()), Ok(RegionId(0)));
    assert_eq!(CapSlot::decode_exact(&zero4), Ok(CapSlot(0)));
    assert_eq!(RegionId::from_raw_u64(0), Some(RegionId(0)));
    assert_eq!(
        RegionId::from_raw_u64((MAX_REGIONS - 1) as u64),
        Some(RegionId((MAX_REGIONS - 1) as u16))
    );
    assert_eq!(RegionId::from_raw_u64(MAX_REGIONS as u64), None);
    assert_eq!(RegionId::from_raw_u64(u64::MAX), None);
    assert_eq!(RegionId::from_raw_u32(0), Some(RegionId(0)));
    assert_eq!(
        RegionId::from_raw_u32((MAX_REGIONS - 1) as u32),
        Some(RegionId((MAX_REGIONS - 1) as u16))
    );
    assert_eq!(RegionId::from_raw_u32(MAX_REGIONS as u32), None);
    assert_eq!(RegionId::from_raw_u32(u32::MAX), None);
}

#[test]
fn round_trip_recv_meta_and_process_snapshot_and_io_records() {
    let mut buf = [0u8; 256];

    let meta = RecvMeta {
        sender_pid: ProcessId::new(7).unwrap(),
        sender_domain: DomainId::new(2).unwrap(),
        sender_epoch: Epoch::new((1u64 << 32) + 5).unwrap(),
        tag: 0x7101,
        len: 512,
        flags: RecvFlags::TIER_A_INLINE.union(RecvFlags::LEASE_ATTACHED),
        leased_cap_slot: 4,
    };
    let n = meta.encode_to_slice(&mut buf).unwrap();
    assert_eq!(n, 40);
    assert_round_trip_and_truncation(&meta, &mut buf);

    // Zero sender_pid in RecvMeta bytes must fail with ZeroSentinelForbidden!
    let mut bad_meta = [0u8; 40];
    meta.encode_to_slice(&mut bad_meta).unwrap();
    bad_meta[0..8].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(
        RecvMeta::decode_exact(&bad_meta),
        Err(WireError::ZeroSentinelForbidden)
    );

    let snap = ProcessSnapshotRecord {
        pid: ProcessId::new(1).unwrap(),
        epoch: Epoch::new(1u64 << 32).unwrap(),
        domain: DomainId::new(1).unwrap(),
        state: ProcessState::QuiescentAwait,
        priority: 32,
        entry_endpoint: 0,
    };
    assert_eq!(snap.encode_to_slice(&mut buf).unwrap(), 40);
    assert_round_trip_and_truncation(&snap, &mut buf);

    let bar = PciBarMapInfo {
        mmio_base_va: 0x1000_0000,
        bar_size: 0x4000,
        region_id: 5,
        common_cfg_off: 0,
        notify_cfg_off: 0x1000,
        notify_off_multiplier: 4,
        isr_cfg_off: 0x2000,
        device_cfg_off: 0x3000,
        vendor_id: 0x1AF4,
        device_id: 0x1042,
    };
    assert_eq!(bar.encode_to_slice(&mut buf).unwrap(), 48);
    assert_round_trip_and_truncation(&bar, &mut buf);

    let dma = DmaGrantInfo {
        region_id: 6,
        user_va: 0x2000_0000,
        iova: IoVa(0x0000_0001_0000_1000),
        byte_len: 16384,
        perm: DmaPerm::Bidirectional,
        reserved: [0; 3],
    };
    assert_eq!(dma.encode_to_slice(&mut buf).unwrap(), 32);
    assert_round_trip_and_truncation(&dma, &mut buf);

    let qreq = IoQueueSetupReq {
        requested_features: 1u64 << 32,
        pool_pages: 16,
        notify_ep_slot: 3,
        queue_count: 1,
        flags: 0,
        queue_sizes: [64, 0, 0, 0],
        reserved: 0,
    };
    assert_eq!(qreq.encode_to_slice(&mut buf).unwrap(), 32);
    assert_round_trip_and_truncation(&qreq, &mut buf);

    let qinfo = IoQueueSetupInfo {
        negotiated_features: 1u64 << 32,
        pool_user_va: 0x3000_0000,
        pool_byte_len: 65536,
        pool_region_id: 7,
        actual_queue_sizes: [64, 0, 0, 0],
    };
    assert_eq!(qinfo.encode_to_slice(&mut buf).unwrap(), 32);
    assert_round_trip_and_truncation(&qinfo, &mut buf);

    let hdr = IoQueueChainHeader {
        req_cookie: 0xABCD,
        seg_count: 3,
        flags: 0,
        reserved: 0,
    };
    assert_round_trip_and_truncation(&hdr, &mut buf);

    let seg = IoQueueBufSeg {
        pool_offset: 4096,
        byte_len: 512,
        buf_flags: 1,
    };
    assert_round_trip_and_truncation(&seg, &mut buf);

    let cqe = IoQueueCqe {
        req_cookie: 0xABCD,
        bytes_written: 512,
        status: 0,
    };
    assert_round_trip_and_truncation(&cqe, &mut buf);
    let _ = RECV_NO_LEASED_SLOT;
}

#[test]
fn round_trip_slot_mutations_cap_grant_specs_cap_transfers_and_policies() {
    let mut buf = [0u8; 512];

    for policy in [
        DomainPolicy::NONE,
        DomainPolicy::BERTH_ZERO_PRIVILEGE,
        DomainPolicy::LOGIC_SANDBOX,
        DomainPolicy::SENTINEL_CORE_ROOT,
    ] {
        assert!(policy.is_well_formed());
        assert_round_trip_and_truncation(&policy, &mut buf);
    }
    assert!(
        !(DomainPolicy {
            _pad: 1,
            ..DomainPolicy::NONE
        })
        .is_well_formed()
    );
    assert!(
        !(DomainPolicy {
            allowed_io_classes: IoClass(0x08),
            ..DomainPolicy::NONE
        })
        .is_well_formed()
    );
    assert!(
        !(DomainPolicy {
            allowed_trace_classes: TraceClass(0x04),
            ..DomainPolicy::NONE
        })
        .is_well_formed()
    );

    let bdf = PciBdf::new(0, 2, 5, 1).unwrap();
    let specs = [
        CapGrantSpec::DelegateFromCaller {
            caller_slot: CapSlot(2),
            move_from_caller: false,
            attenuate_rights: RightsAttenuation::Endpoint(EpRights::SendRecv),
        },
        CapGrantSpec::MintEndpoint {
            endpoint: EndpointId::new(10).unwrap(),
            rights: EpRights::SendRecv,
        },
        CapGrantSpec::MintImageRead {
            module_id: ModuleId::new(3).unwrap(),
        },
        CapGrantSpec::MintDeviceIo {
            bdf,
            iommu_domain: DomainId::new(4).unwrap(),
            rights: IoClass::ALL,
        },
        CapGrantSpec::MintIoQueue {
            bdf,
            queue_index: 0,
            max_descriptors: 128,
        },
        CapGrantSpec::MintTraceSession {
            scope: TraceScope::Domain(DomainId::new(2).unwrap()),
            rights: TraceClass::ALL,
            ring_pages_per_cpu: 16,
            exclude_owner_domain: true,
        },
        CapGrantSpec::MintVfsMount {
            volume_id: VolumeId::new(9).unwrap(),
            volume_epoch: Epoch::INITIAL,
            rights: MountRights::ReadWrite,
        },
        CapGrantSpec::MintSupervisor {
            target_domain: DomainId::new(1).unwrap(),
            rights: CapClass::SENTINEL_CORE,
        },
        CapGrantSpec::MintShutdown,
    ];

    for spec in specs {
        let m = SlotMutation {
            target_slot: CapSlot(5),
            op: SlotOp::Replace(spec),
        };
        assert_round_trip_and_truncation(&m, &mut buf);
    }
    assert_round_trip_and_truncation(
        &SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Keep,
        },
        &mut buf,
    );
    assert_round_trip_and_truncation(
        &SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Revoke,
        },
        &mut buf,
    );

    for att in [
        RightsAttenuation::Keep,
        RightsAttenuation::Memory(Protection::ReadOnly),
        RightsAttenuation::Memory(Protection::ReadWrite),
        RightsAttenuation::Memory(Protection::ReadExecute),
        RightsAttenuation::Endpoint(EpRights::Send),
        RightsAttenuation::Endpoint(EpRights::Recv),
        RightsAttenuation::Endpoint(EpRights::SendRecv),
        RightsAttenuation::Authority(CapClass::OBSERVE),
        RightsAttenuation::Authority(CapClass::SENTINEL_CORE),
        RightsAttenuation::DeviceIo(IoClass::MMIO),
        RightsAttenuation::DeviceIo(IoClass::ALL),
        RightsAttenuation::Trace(TraceClass::READ_RING),
        RightsAttenuation::Trace(TraceClass::ALL),
        RightsAttenuation::VfsMount(MountRights::ReadOnly),
        RightsAttenuation::VfsMount(MountRights::ReadWrite),
        RightsAttenuation::VfsMount(MountRights::SnapshotAdmin),
        RightsAttenuation::ImageRead,
    ] {
        assert_round_trip_and_truncation(&att, &mut buf);
    }

    // Fail-closed wire rejections (`QA-006`): non-zero payload on Keep/ImageRead,
    // Protection::None, empty bitmasks, non-supervisory Authority bits, undefined upper bits, unknown tag.
    for bad in [
        [0u8, 1],    // Keep with non-zero payload
        [1u8, 0],    // Memory(Protection::None)
        [1u8, 4],    // Invalid Protection
        [2u8, 0],    // Invalid EpRights
        [2u8, 4],    // Invalid EpRights
        [3u8, 0],    // Authority(CapClass::NONE)
        [3u8, 0x20], // Authority(ENDPOINT_SEND) - outside SENTINEL_CORE
        [3u8, 0x80], // Authority(IMAGE_READ) - outside SENTINEL_CORE
        [3u8, 0xFF], // Authority(CapClass::ALL) - outside SENTINEL_CORE
        [4u8, 0],    // DeviceIo(IoClass::NONE)
        [4u8, 0x08], // Undefined IoClass bit
        [5u8, 0],    // Trace(TraceClass::NONE)
        [5u8, 0x04], // Undefined TraceClass bit
        [6u8, 3],    // Invalid MountRights
        [7u8, 1],    // ImageRead with non-zero payload
        [8u8, 0],    // Unknown tag
    ] {
        assert!(
            RightsAttenuation::decode_exact(&bad).is_err(),
            "bad RightsAttenuation bytes {bad:?} must fail closed"
        );
    }
    assert!(
        RightsAttenuation::Authority(CapClass::IMAGE_READ)
            .encode_to_slice(&mut buf)
            .is_err()
    );
    assert!(
        RightsAttenuation::Authority(CapClass::ALL)
            .encode_to_slice(&mut buf)
            .is_err()
    );

    // Reject empty bitmasks & non-supervisory rights in CapGrantSpec encode & decode!
    for bad_spec in [
        CapGrantSpec::MintDeviceIo {
            bdf,
            iommu_domain: DomainId::new(1).unwrap(),
            rights: IoClass::NONE,
        },
        CapGrantSpec::MintTraceSession {
            scope: TraceScope::System,
            rights: TraceClass::NONE,
            ring_pages_per_cpu: 4,
            exclude_owner_domain: false,
        },
        CapGrantSpec::MintSupervisor {
            target_domain: DomainId::new(1).unwrap(),
            rights: CapClass::NONE,
        },
        CapGrantSpec::MintSupervisor {
            target_domain: DomainId::new(1).unwrap(),
            rights: CapClass::IMAGE_READ,
        },
        CapGrantSpec::MintSupervisor {
            target_domain: DomainId::new(1).unwrap(),
            rights: CapClass::ALL,
        },
    ] {
        assert!(
            bad_spec.encode_to_slice(&mut buf).is_err(),
            "malformed CapGrantSpec {bad_spec:?} must fail encode"
        );
    }
    // Wire-level decode rejection for empty MintDeviceIo / MintTraceSession / non-supervisory MintSupervisor:
    {
        // MintDeviceIo (disc 3): 4B disc + 4B bdf + 8B dom + 1B rights=0
        let mut raw_dev = [0u8; 17];
        raw_dev[0..4].copy_from_slice(&3u32.to_le_bytes());
        raw_dev[8..16].copy_from_slice(&1u64.to_le_bytes());
        raw_dev[16] = 0;
        assert_eq!(CapGrantSpec::decode_exact(&raw_dev), Err(WireError::InvalidFlags(0)));

        // MintTraceSession (disc 5): 4B disc + 4B scope(System=0) + 1B rights=0 + 2B pages + 1B bool
        let mut raw_tr = [0u8; 12];
        raw_tr[0..4].copy_from_slice(&5u32.to_le_bytes());
        raw_tr[4..8].copy_from_slice(&0u32.to_le_bytes());
        raw_tr[8] = 0;
        assert_eq!(CapGrantSpec::decode_exact(&raw_tr), Err(WireError::InvalidFlags(0)));

        // MintSupervisor (disc 7): 4B disc + 8B dom + 1B rights=IMAGE_READ (0x80)
        let mut raw_sup = [0u8; 13];
        raw_sup[0..4].copy_from_slice(&7u32.to_le_bytes());
        raw_sup[4..12].copy_from_slice(&1u64.to_le_bytes());
        raw_sup[12] = CapClass::IMAGE_READ.bits();
        assert_eq!(
            CapGrantSpec::decode_exact(&raw_sup),
            Err(WireError::InvalidFlags(u32::from(CapClass::IMAGE_READ.bits())))
        );
    }

    // All 3 CapTransferMode arms MUST encode to the exact fixed CAP_TRANSFER_WIRE_SIZE (18 bytes)!
    for mode in [
        CapTransferMode::Copy { dst_slot: CapSlot(3) },
        CapTransferMode::Move { dst_slot: CapSlot(4) },
        CapTransferMode::LeaseUntilReply {
            reply_ep_slot: CapSlot(2),
            dst_lease_slot: CapSlot(5),
        },
    ] {
        let xfer = CapTransfer {
            src_slot: CapSlot(1),
            mode,
            attenuate_rights: RightsAttenuation::ImageRead,
        };
        let encoded_len = xfer.encode_to_slice(&mut buf).unwrap();
        assert_eq!(encoded_len, CAP_TRANSFER_WIRE_SIZE);
        assert_round_trip_and_truncation(&xfer, &mut buf);
    }

    // Non-zero padding in bytes 12..16 for Copy/Move MUST fail closed with InvalidFlags!
    for mode in [
        CapTransferMode::Copy { dst_slot: CapSlot(3) },
        CapTransferMode::Move { dst_slot: CapSlot(4) },
    ] {
        let xfer = CapTransfer {
            src_slot: CapSlot(1),
            mode,
            attenuate_rights: RightsAttenuation::Keep,
        };
        let mut wire = [0u8; CAP_TRANSFER_WIRE_SIZE];
        assert_eq!(xfer.encode_to_slice(&mut wire).unwrap(), CAP_TRANSFER_WIRE_SIZE);
        assert_eq!(&wire[12..16], &[0, 0, 0, 0]);
        wire[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(CapTransfer::decode_exact(&wire), Err(WireError::InvalidFlags(1)));
    }
}

#[test]
fn round_trip_events_start_record_v2_and_topology_requests() {
    let mut buf = [0u8; 512];
    for kind in [
        FaultKind::PageFault,
        FaultKind::IllegalInstruction,
        FaultKind::CapabilityViolation,
        FaultKind::EndpointFault,
        FaultKind::PollTimeout,
        FaultKind::ArithmeticTrap,
        FaultKind::GeneralProtection,
        FaultKind::DmaViolation,
    ] {
        let ev = KernelEvent::Fault(FaultNotification {
            pid: ProcessId::new(7).unwrap(),
            epoch: Epoch::new(99).unwrap(),
            fault: kind,
            instruction_pointer: 0x40_1234,
            timestamp: 1_234_567_890,
        });
        assert_round_trip_and_truncation(&ev, &mut buf);
    }

    let sf = KernelEvent::SentinelFault(SentinelFaultEvent {
        fault: FaultKind::PollTimeout,
        faulted_core_epoch: Epoch::new((1u64 << 32) - 1).unwrap(),
        new_core_epoch: Epoch::new(1u64 << 32).unwrap(),
        recovery_seq: 1,
    });
    assert_round_trip_and_truncation(&sf, &mut buf);

    let exit = KernelEvent::ProcessExited(ProcessExit {
        pid: ProcessId::new(11).unwrap(),
        epoch: Epoch::new(3).unwrap(),
        exit_code: -1,
    });
    assert_round_trip_and_truncation(&exit, &mut buf);

    let mut rec = StartRecord::new(0x2000_0000, 0x0020_0000);
    rec.rehydrated_from_epoch = 7;
    for i in 0..MAX_START_HANDLES {
        rec.push_handle(StartHandle {
            slot: i as u32,
            kind: HandleKind::from_u32((i % 9) as u32).unwrap(),
        })
        .unwrap();
    }
    assert_round_trip_and_truncation(&rec, &mut buf);

    // StartRecord wire codec MUST enforce START_RECORD_MAGIC and START_RECORD_VERSION == 2!
    let mut bad_magic = rec;
    bad_magic.magic = 0xDEAD_BEEF;
    assert_eq!(bad_magic.encode_to_slice(&mut buf), Err(WireError::InvalidFlags(0xDEAD_BEEF)));
    let mut bad_ver = rec;
    bad_ver.version = 1;
    assert_eq!(bad_ver.encode_to_slice(&mut buf), Err(WireError::InvalidDiscriminant(1)));
    let valid_len = rec.encode_to_slice(&mut buf).unwrap();
    let mut corrupted = [0u8; 256];
    corrupted[..valid_len].copy_from_slice(&buf[..valid_len]);
    corrupted[0..4].copy_from_slice(&0xBAD0_0001u32.to_le_bytes());
    assert_eq!(
        StartRecord::decode_exact(&corrupted[..valid_len]),
        Err(WireError::InvalidFlags(0xBAD0_0001))
    );
    corrupted[..valid_len].copy_from_slice(&buf[..valid_len]);
    corrupted[4..6].copy_from_slice(&3u16.to_le_bytes());
    assert_eq!(
        StartRecord::decode_exact(&corrupted[..valid_len]),
        Err(WireError::InvalidDiscriminant(3))
    );

    let budget = ResourceBudget {
        arena_bytes: 1 << 20,
        stack_bytes: 64 << 10,
        max_regions: 16,
        poll_quota_tsc: 2_000_000,
    };
    assert_round_trip_and_truncation(&budget, &mut buf);

    let sp = StartProgram {
        module_id: ModuleId::new(4).unwrap(),
        budget,
        placement: PlacementHint {
            preferred_core: Some(2),
        },
    };
    assert_round_trip_and_truncation(&sp, &mut buf);

    let mut scope = DefineRestartScopeBuf::new(0xCAFE);
    for i in 1..=MAX_SCOPE_MEMBERS {
        scope.push_member(ProcessId::new(i as u64).unwrap()).unwrap();
    }
    for req in [
        TopologyRequest::LinkProcesses(LinkProcesses {
            a: ProcessId::new(1).unwrap(),
            b: ProcessId::new(2).unwrap(),
        }),
        TopologyRequest::MonitorProcess(MonitorProcess {
            observer: ProcessId::new(3).unwrap(),
            target: ProcessId::new(4).unwrap(),
        }),
        TopologyRequest::DefineRestartScope(scope),
    ] {
        assert_round_trip_and_truncation(&req, &mut buf);
    }

    let tr = TraceRecord::new(99, TraceLevel::Error, 0x1234_5678, &[10, 20, 30]);
    assert_round_trip_and_truncation(&tr, &mut buf);

    assert_eq!(Protection::decode_exact(&99u32.to_le_bytes()), Err(WireError::InvalidDiscriminant(99)));
    assert_eq!(RegionAttrs::decode_exact(&(1u32 << 31).to_le_bytes()), Err(WireError::InvalidFlags(1 << 31)));
    assert_eq!(TraceScopeCeiling::decode_exact(&[9]), Err(WireError::InvalidDiscriminant(9)));
}

#[cfg(feature = "kernel-cmd")]
#[test]
fn round_trip_slot_pure_kernel_commands_and_manage_domain() {
    use halos_abi::privileged::{
        ActivateProcess, ConstructAddressSpaceCmd, CreateProcessCmd, DestroyProcess, KernelCommand,
        ManageDomainCmd, ManageDomainOp, ManifestBuf, ProgramAbi, RebindCapabilitiesCmd,
        RehydrationSliceRef, Segment, SegmentPerms, SuspendProcess,
    };

    let mut buf = [0u8; 8192];
    let pid = ProcessId::new(3).unwrap();
    let epoch = Epoch::new((1u64 << 32) + 1).unwrap();
    let dom = DomainId::new(2).unwrap();

    let mut create = CreateProcessCmd::new(pid, epoch, dom, 16);
    create
        .push_mutation(SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: EndpointId::new(10).unwrap(),
                rights: EpRights::SendRecv,
            }),
        })
        .unwrap();

    let mut manifest = ManifestBuf::new(
        pid,
        epoch,
        ProgramAbi::halos_native_stackless(128, 0, [0xAB; 32]),
        0x40_1000,
    );
    manifest.set_cspace_layout(&halos_abi::CSpaceLayout::heap_only());
    manifest.load_bias = 0x10_0000;
    manifest
        .push_segment(Segment {
            virt_addr: 0x40_1000,
            file_size: 0x100,
            mem_size: 0x100,
            source_offset: 0x100,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    manifest
        .push_segment(Segment {
            virt_addr: 0x40_2000,
            file_size: 0x80,
            mem_size: 0x80,
            source_offset: 0x200,
            perms: SegmentPerms::RelRo,
        })
        .unwrap();

    let mut construct = ConstructAddressSpaceCmd::new(
        pid,
        epoch,
        CapSlot(4),
        manifest,
        ResourceBudget {
            arena_bytes: 65_536,
            stack_bytes: 0,
            max_regions: 8,
            poll_quota_tsc: 2_000_000,
        },
    );
    construct.synth_va_base = 0x1000_0000;
    construct.rehydrate_frame = Some(RehydrationSliceRef {
        ptr: 0x2000_0000,
        len: 128,
    });
    construct
        .push_mutation(SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                module_id: ModuleId::new(1).unwrap(),
            }),
        })
        .unwrap();

    let mut rebind = RebindCapabilitiesCmd::new(pid, epoch);
    rebind
        .push_mutation(SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Revoke,
        })
        .unwrap();

    for cmd in [
        KernelCommand::CreateProcess(create),
        KernelCommand::ConstructAddressSpace(construct),
        KernelCommand::ActivateProcess(ActivateProcess {
            pid,
            epoch,
            entry_endpoint: Some(EndpointId::new(10).unwrap()),
        }),
        KernelCommand::SuspendProcess(SuspendProcess { pid, epoch }),
        KernelCommand::DestroyProcess(DestroyProcess { pid, epoch }),
        KernelCommand::RebindCapabilities(rebind),
        KernelCommand::ManageDomain(ManageDomainCmd {
            op: ManageDomainOp::Register {
                domain: dom,
                policy: DomainPolicy::BERTH_ZERO_PRIVILEGE,
            },
        }),
        KernelCommand::ManageDomain(ManageDomainCmd {
            op: ManageDomainOp::Derive {
                domain: DomainId::new(3).unwrap(),
                parent: dom,
                parent_epoch: epoch,
                policy: DomainPolicy::BERTH_ZERO_PRIVILEGE,
            },
        }),
        KernelCommand::ManageDomain(ManageDomainCmd {
            op: ManageDomainOp::Revoke {
                domain: dom,
                expected_epoch: epoch,
            },
        }),
    ] {
        assert_round_trip_and_truncation(&cmd, &mut buf);
    }

    // [N-2]: ManifestBuf::decode_into zeroes unused tail entries on buffer reuse!
    let mut reused = manifest;
    reused
        .push_relocation(halos_abi::privileged::Relocation {
            at_virt_addr: 0x40_2000,
            kind: halos_abi::privileged::RelocationKind::Relative64,
            addend: 16,
        })
        .unwrap();
    assert_eq!(reused.segment_count, 2);
    assert_eq!(reused.relocation_count, 1);

    let smaller = ManifestBuf::new(pid, epoch, ProgramAbi::systemv_amd64(16), 0x50_0000);
    let n = smaller.encode_to_slice(&mut buf).unwrap();
    reused.decode_exact_into(&buf[..n]).unwrap();
    assert_eq!(reused.segment_count, 0);
    assert_eq!(reused.relocation_count, 0);
    assert_eq!(reused.cspace_slot_count, 0);
    assert_eq!(reused.segments[0], Segment::EMPTY);
    assert_eq!(reused.segments[1], Segment::EMPTY);
    assert_eq!(
        reused.relocations[0],
        halos_abi::privileged::Relocation::EMPTY
    );
    assert_eq!(reused.cspace_layout[0], halos_abi::CSpaceSlotSpec::EMPTY);
}

#[test]
fn round_trip_v06_m3_abi_v2_cspace_layout_captured_frame_and_logic_v2() {
    use halos_abi::{
        CAPTURED_FRAME_HEADER_SIZE, CSpaceLayout, CSpaceSlotSpec, CapturedFrameHeader, ExecFlavour,
        ExpectedCapKind, HALOS_ABI_DESC_V2_SIZE, HalosAbiDescV2, LOGIC_ACTION_REPLY_TAG,
        LogicActionReply, LogicPolicyReq, LogicVmStatus, MAX_REBIND_MUTATIONS,
        POLL_PARK_SELF_WAKE_MASK, PolicyEvent, PolicyEventKind, PollKind, ProgramAbi, RestartMode,
        RuntimeSubstrate, SELF_WAKE_IMMEDIATE, SLOT_FLAG_LEASE_TARGET, SLOT_FLAG_OPTIONAL,
        TopologyAction, TopologyActionBatch, ct_eq_32,
    };

    let mut buf = [0u8; 2048];
    let hash_a = [0x11u8; 32];
    let hash_b = [0x12u8; 32];
    assert!(ct_eq_32(&hash_a, &hash_a));
    assert!(!ct_eq_32(&hash_a, &hash_b));

    // Orthogonal ProgramAbi variants + forbidden (SystemVAmd64, Stackless) rejection.
    for abi in [
        ProgramAbi::halos_native_stackless(64, 0, hash_a),
        ProgramAbi::halos_native_stackful(16),
        ProgramAbi::halos_rune_stackless(128, 1, hash_b),
        ProgramAbi::halos_rune_stackful(32),
        ProgramAbi::systemv_amd64(16),
    ] {
        assert!(abi.is_well_formed());
        assert_round_trip_and_truncation(&abi, &mut buf);
        let desc = HalosAbiDescV2::from_program_abi(abi);
        let raw = desc.to_le_bytes();
        assert_eq!(raw.len(), HALOS_ABI_DESC_V2_SIZE);
        assert_eq!(HalosAbiDescV2::from_le_bytes(&raw), desc);
    }

    let forbidden = ProgramAbi {
        substrate: RuntimeSubstrate::SystemVAmd64,
        flavour: ExecFlavour::Stackless {
            frame_bytes: 64,
            initial_state: 0,
            schema_hash: hash_a,
        },
    };
    assert!(forbidden.is_forbidden_combination());
    assert!(!forbidden.is_well_formed());
    assert!(forbidden.encode_to_slice(&mut buf).is_err());

    // CSpaceSlotSpec & CSpaceLayout validation + WireCodec.
    let lease_spec = CSpaceSlotSpec::new(
        3,
        ExpectedCapKind::ImageRead,
        0,
        SLOT_FLAG_OPTIONAL | SLOT_FLAG_LEASE_TARGET,
    );
    assert!(lease_spec.is_well_formed());
    let bad_lease_non_opt = CSpaceSlotSpec::new(
        3,
        ExpectedCapKind::ImageRead,
        0,
        SLOT_FLAG_LEASE_TARGET,
    );
    assert!(!bad_lease_non_opt.is_well_formed());
    let layout = CSpaceLayout::from_validated_slice(&[
        CSpaceSlotSpec::SELF_HEAP,
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSend, 0, 0),
        lease_spec,
    ])
    .expect("valid CSpaceLayout");
    assert_round_trip_and_truncation(&layout, &mut buf);

    // 56-byte CapturedFrameHeader + PollKind packing.
    let hdr = CapturedFrameHeader::new(Epoch::new(42).unwrap(), 7, 128, hash_a);
    assert!(hdr.is_valid());
    let hdr_bytes = hdr.to_le_bytes();
    assert_eq!(hdr_bytes.len(), CAPTURED_FRAME_HEADER_SIZE);
    assert_eq!(CapturedFrameHeader::from_le_bytes(&hdr_bytes), Some(hdr));
    assert_round_trip_and_truncation(&hdr, &mut buf);

    for kind in [PollKind::Initial, PollKind::Ready, PollKind::Rehydrated] {
        let packed = kind.pack_rdx(0xCAFE_BABE);
        assert_eq!(PollKind::unpack_rdx(packed), Some((kind, 0xCAFE_BABE)));
        assert_round_trip_and_truncation(&kind, &mut buf);
    }
    assert_eq!(PollKind::unpack_rdx(3u64 << 32), None);

    // PolicyEvent + LogicPolicyReq + TopologyActionBatch + LogicActionReply (`QA-018 §5`, `QA-019`).
    assert_eq!(LOGIC_ACTION_REPLY_TAG, 0xD004);
    assert_eq!(POLL_PARK_SELF_WAKE_MASK, 1);
    assert_eq!(SELF_WAKE_IMMEDIATE, 1);
    let members = [
        ProcessId::new(2).unwrap(),
        ProcessId::new(3).unwrap(),
        ProcessId::new(4).unwrap(),
    ];
    let pev = PolicyEvent::new(
        PolicyEventKind::Fault,
        ProcessId::new(3).unwrap(),
        Epoch::new(5).unwrap(),
        DomainId::new(2).unwrap(),
        Some(GroupId::new(9).unwrap()),
        FaultKind::PollTimeout as u32,
        1_234_567,
    )
    .with_group_members(&members)
    .unwrap();
    assert_round_trip_and_truncation(&pev, &mut buf);
    let req = LogicPolicyReq {
        event: pev,
        fuel: 10_000,
    };
    assert_round_trip_and_truncation(&req, &mut buf);

    let mut batch = TopologyActionBatch::empty();
    batch
        .push(TopologyAction::RestartProcess {
            target: ProcessId::new(3).unwrap(),
            mode: RestartMode::RehydrateIfAvailable,
            reason_hint: 0x3002,
        })
        .unwrap();
    batch
        .push(TopologyAction::TeardownProcess {
            target: ProcessId::new(4).unwrap(),
            reason_hint: 0x3003,
        })
        .unwrap();
    let mut muts = [SlotMutation::EMPTY; MAX_REBIND_MUTATIONS];
    muts[0] = SlotMutation {
        target_slot: CapSlot(2),
        op: SlotOp::Revoke,
    };
    batch
        .push(TopologyAction::RebindSlots {
            target: ProcessId::new(2).unwrap(),
            mutation_count: 1,
            mutations: muts,
        })
        .unwrap();
    let reply = LogicActionReply {
        vm_status: LogicVmStatus::Ok,
        fuel_remaining: 4096,
        batch,
    };
    assert_round_trip_and_truncation(&reply, &mut buf);
}
