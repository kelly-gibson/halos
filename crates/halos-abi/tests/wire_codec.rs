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
    let len = match val.encode_to_slice(scratch) {
        Ok(n) => n,
        Err(err) => panic!("encode must succeed: {err:?}"),
    };
    assert!(len > 0, "encoded record should be non-empty");

    let decoded = match T::decode_exact(&scratch[..len]) {
        Ok(v) => v,
        Err(err) => panic!("decode_exact must succeed: {err:?}"),
    };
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
    let max_reg_u16 = u16::try_from(MAX_REGIONS).unwrap();
    let max_reg_u32 = u32::try_from(MAX_REGIONS).unwrap();
    assert_eq!(
        RegionId::from_raw_u64((MAX_REGIONS - 1) as u64),
        Some(RegionId(max_reg_u16 - 1))
    );
    assert_eq!(RegionId::from_raw_u64(MAX_REGIONS as u64), None);
    assert_eq!(RegionId::from_raw_u64(u64::MAX), None);
    assert_eq!(RegionId::from_raw_u32(0), Some(RegionId(0)));
    assert_eq!(
        RegionId::from_raw_u32(max_reg_u32 - 1),
        Some(RegionId(max_reg_u16 - 1))
    );
    assert_eq!(RegionId::from_raw_u32(max_reg_u32), None);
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
fn round_trip_slot_mutations_cap_grant_specs_and_policies() {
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
    assert!(!(DomainPolicy { pad: 1, ..DomainPolicy::NONE }).is_well_formed());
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
}

#[test]
fn round_trip_rights_attenuation_and_bad_cap_grant_specs() {
    let mut buf = [0u8; 512];
    let bdf = PciBdf::new(0, 2, 5, 1).unwrap();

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

    for bad in [
        [0u8, 1],
        [1u8, 0],
        [1u8, 4],
        [2u8, 0],
        [2u8, 4],
        [3u8, 0],
        [3u8, 0x20],
        [3u8, 0x80],
        [3u8, 0xFF],
        [4u8, 0],
        [4u8, 0x08],
        [5u8, 0],
        [5u8, 0x04],
        [6u8, 3],
        [7u8, 1],
        [8u8, 0],
    ] {
        assert!(
            RightsAttenuation::decode_exact(&bad).is_err(),
            "bad RightsAttenuation bytes {bad:?} must fail closed"
        );
    }
    assert!(RightsAttenuation::Authority(CapClass::IMAGE_READ).encode_to_slice(&mut buf).is_err());
    assert!(RightsAttenuation::Authority(CapClass::ALL).encode_to_slice(&mut buf).is_err());

    for bad_spec in [
        CapGrantSpec::MintDeviceIo {
            bdf,
            iommu_domain: DomainId::new(1).unwrap(),
            rights: IoClass::NONE,
        },
        CapGrantSpec::MintTraceSession {
            scope: TraceScope::System,
            rights: TraceClass::NONE,
            ring_pages_per_cpu: 16,
            exclude_owner_domain: false,
        },
        CapGrantSpec::MintTraceSession {
            scope: TraceScope::System,
            rights: TraceClass::ALL,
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
        assert!(bad_spec.encode_to_slice(&mut buf).is_err());
    }
}

#[test]
fn round_trip_cap_transfers_and_raw_cap_grant_rejections() {
    let mut buf = [0u8; 512];

    let mut raw_dev = [0u8; 17];
    raw_dev[0..4].copy_from_slice(&3u32.to_le_bytes());
    raw_dev[8..16].copy_from_slice(&1u64.to_le_bytes());
    assert_eq!(CapGrantSpec::decode_exact(&raw_dev), Err(WireError::InvalidFlags(0)));

    let mut raw_tr = [0u8; 12];
    raw_tr[0..4].copy_from_slice(&5u32.to_le_bytes());
    assert_eq!(CapGrantSpec::decode_exact(&raw_tr), Err(WireError::InvalidFlags(0)));

    let mut raw_sup = [0u8; 13];
    raw_sup[0..4].copy_from_slice(&7u32.to_le_bytes());
    raw_sup[4..12].copy_from_slice(&1u64.to_le_bytes());
    raw_sup[12] = CapClass::IMAGE_READ.bits();
    assert_eq!(
        CapGrantSpec::decode_exact(&raw_sup),
        Err(WireError::InvalidFlags(u32::from(CapClass::IMAGE_READ.bits())))
    );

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
}

#[test]
fn round_trip_start_record_v2_and_topology_requests() {
    let mut buf = [0u8; 512];
    let mut rec = StartRecord::new(0x2000_0000, 0x0020_0000);
    rec.rehydrated_from_epoch = 7;
    for i in 0..MAX_START_HANDLES {
        let i_u32 = u32::try_from(i).unwrap();
        rec.push_handle(StartHandle {
            slot: i_u32,
            kind: HandleKind::from_u32(i_u32 % 9).unwrap(),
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
    let mut corrupted = [0u8; 512];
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
fn build_sample_stackless_manifest(pid: ProcessId, epoch: Epoch) -> halos_abi::privileged::ManifestBuf {
    use halos_abi::privileged::{ManifestBuf, ProgramAbi, Segment, SegmentPerms};
    let mut manifest = ManifestBuf::new(
        pid,
        epoch,
        ProgramAbi::halos_native_stackless(128, 0, [0xAB; 32]),
        0x40_1000,
    );
    manifest.set_cspace_layout(&halos_abi::CSpaceLayout::heap_only());
    manifest.load_bias = 0x10_0000;
    assert!(manifest
        .push_segment(Segment {
            virt_addr: 0x40_1000,
            file_size: 0x100,
            mem_size: 0x100,
            source_offset: 0x100,
            perms: SegmentPerms::ReadExecute,
        })
        .is_ok());
    assert!(manifest
        .push_segment(Segment {
            virt_addr: 0x40_2000,
            file_size: 0x80,
            mem_size: 0x80,
            source_offset: 0x200,
            perms: SegmentPerms::RelRo,
        })
        .is_ok());
    manifest
}

#[cfg(feature = "kernel-cmd")]
fn assert_manifest_reuse_zeroes_tail(
    manifest: &halos_abi::privileged::ManifestBuf,
    pid: ProcessId,
    epoch: Epoch,
    buf: &mut [u8],
) {
    use halos_abi::privileged::{ManifestBuf, ProgramAbi, Relocation, RelocationKind, Segment};

    let mut reused = *manifest;
    assert!(reused
        .push_relocation(Relocation {
            at_virt_addr: 0x40_2000,
            kind: RelocationKind::Relative64,
            addend: 16,
        })
        .is_ok());
    assert_eq!(reused.segment_count, 2);
    assert_eq!(reused.relocation_count, 1);

    let smaller = ManifestBuf::new(pid, epoch, ProgramAbi::systemv_amd64(16), 0x50_0000);
    let Ok(n) = smaller.encode_to_slice(buf) else { panic!("encode smaller"); };
    assert!(reused.decode_exact_into(&buf[..n]).is_ok());
    assert_eq!(reused.segment_count, 0);
    assert_eq!(reused.relocation_count, 0);
    assert_eq!(reused.cspace_slot_count, 0);
    assert_eq!(reused.segments[0], Segment::EMPTY);
    assert_eq!(reused.segments[1], Segment::EMPTY);
    assert_eq!(reused.relocations[0], Relocation::EMPTY);
    assert_eq!(reused.cspace_layout[0], halos_abi::CSpaceSlotSpec::EMPTY);
}

#[cfg(feature = "kernel-cmd")]
#[test]
fn round_trip_slot_pure_kernel_commands_and_manage_domain() {
    use halos_abi::privileged::{
        ActivateProcess, ConstructAddressSpaceCmd, CreateProcessCmd, DestroyProcess, KernelCommand,
        ManageDomainCmd, ManageDomainOp, RebindCapabilitiesCmd, RehydrationSliceRef,
        SuspendProcess,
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

    let manifest = build_sample_stackless_manifest(pid, epoch);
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
    rebind.push_mutation(SlotMutation { target_slot: CapSlot(1), op: SlotOp::Revoke }).unwrap();

    assert_round_trip_and_truncation(&KernelCommand::CreateProcess(create), &mut buf);
    assert_round_trip_and_truncation(&KernelCommand::ConstructAddressSpace(construct), &mut buf);
    assert_round_trip_and_truncation(
        &KernelCommand::ActivateProcess(ActivateProcess {
            pid,
            epoch,
            entry_endpoint: Some(EndpointId::new(10).unwrap()),
        }),
        &mut buf,
    );
    assert_round_trip_and_truncation(
        &KernelCommand::SuspendProcess(SuspendProcess { pid, epoch }),
        &mut buf,
    );
    assert_round_trip_and_truncation(
        &KernelCommand::DestroyProcess(DestroyProcess { pid, epoch }),
        &mut buf,
    );
    assert_round_trip_and_truncation(&KernelCommand::RebindCapabilities(rebind), &mut buf);
    assert_round_trip_and_truncation(
        &KernelCommand::ManageDomain(ManageDomainCmd {
            op: ManageDomainOp::Register { domain: dom, policy: DomainPolicy::BERTH_ZERO_PRIVILEGE },
        }),
        &mut buf,
    );
    assert_round_trip_and_truncation(
        &KernelCommand::ManageDomain(ManageDomainCmd {
            op: ManageDomainOp::Derive {
                domain: DomainId::new(3).unwrap(),
                parent: dom,
                parent_epoch: epoch,
                policy: DomainPolicy::BERTH_ZERO_PRIVILEGE,
            },
        }),
        &mut buf,
    );
    assert_round_trip_and_truncation(
        &KernelCommand::ManageDomain(ManageDomainCmd {
            op: ManageDomainOp::Revoke { domain: dom, expected_epoch: epoch },
        }),
        &mut buf,
    );
    // [N-2]: ManifestBuf::decode_into zeroes unused tail entries on buffer reuse!
    assert_manifest_reuse_zeroes_tail(&manifest, pid, epoch, &mut buf);
}

#[test]
fn round_trip_v06_m3_abi_v2_cspace_layout_captured_frame_and_logic_v2() {
    use halos_abi::{
        CAPTURED_FRAME_HEADER_SIZE, CSpaceLayout, CSpaceSlotSpec, CapturedFrameHeader, ExecFlavour,
        ExpectedCapKind, HALOS_ABI_DESC_V2_SIZE, HalosAbiDescV2, PollKind, ProgramAbi,
        RuntimeSubstrate, SLOT_FLAG_LEASE_TARGET, SLOT_FLAG_OPTIONAL, ct_eq_32,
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
}

#[test]
fn round_trip_v06_m3_logic_v2_policy_and_actions() {
    use halos_abi::{
        LOGIC_ACTION_REPLY_TAG, LogicActionReply, LogicPolicyReq, LogicVmStatus,
        MAX_REBIND_MUTATIONS, POLL_PARK_SELF_WAKE_MASK, PolicyEvent, PolicyEventKind, RestartMode,
        SELF_WAKE_IMMEDIATE, TopologyAction, TopologyActionBatch,
    };

    let mut buf = [0u8; 2048];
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

#[test]
fn round_trip_and_adversarial_v06_m5_io_and_storage_wire_layouts() {
    use halos_abi::{
        IO_BUF_FLAG_DEV_READ, IO_BUF_FLAG_DEV_WRITE, IO_QUEUE_CHAIN_WIRE_MAX_SIZE, IoQueueBufSeg,
        IoQueueChainWire, IoQueueSegWire, MAX_IO_QUEUE_CHAIN_SEGS,
    };

    let mut buf = [0u8; 256];

    // 1. IoQueueChainWire variable-length `16 + 12 * seg_count` encoding & sequential decoding.
    let segs: [IoQueueSegWire; 3] = [
        IoQueueBufSeg {
            pool_offset: 0,
            byte_len: 16,
            buf_flags: IO_BUF_FLAG_DEV_READ,
        },
        IoQueueBufSeg {
            pool_offset: 4096,
            byte_len: 4096,
            buf_flags: IO_BUF_FLAG_DEV_WRITE,
        },
        IoQueueBufSeg {
            pool_offset: 64,
            byte_len: 1,
            buf_flags: IO_BUF_FLAG_DEV_WRITE,
        },
    ];
    let chain = IoQueueChainWire::new(0xDEAD_BEEF_CAFE_0001, &segs).expect("valid 3-seg chain");
    assert_eq!(chain.wire_len(), Some(16 + 3 * 12));
    assert_eq!(chain.active_segs(), Some(&segs[..]));
    let n = chain.encode_to_slice(&mut buf).unwrap();
    assert_eq!(n, 52);
    assert_round_trip_and_truncation(&chain, &mut buf);

    // Max-segment chain (8 segs = 112 B).
    let max_segs = [IoQueueBufSeg {
        pool_offset: 128,
        byte_len: 64,
        buf_flags: IO_BUF_FLAG_DEV_READ,
    }; MAX_IO_QUEUE_CHAIN_SEGS];
    let max_chain = IoQueueChainWire::new(7, &max_segs).expect("valid 8-seg chain");
    assert_eq!(max_chain.encode_to_slice(&mut buf).unwrap(), IO_QUEUE_CHAIN_WIRE_MAX_SIZE);
    assert_round_trip_and_truncation(&max_chain, &mut buf);

    // Packed multi-chain batch round-trip through a single WireWriter / WireReader.
    {
        let mut w = WireWriter::new(&mut buf);
        chain.encode(&mut w).unwrap();
        max_chain.encode(&mut w).unwrap();
        let total = w.written().len();
        assert_eq!(total, 52 + IO_QUEUE_CHAIN_WIRE_MAX_SIZE);
        let mut r = WireReader::new(&buf[..total]);
        assert_eq!(IoQueueChainWire::decode(&mut r).unwrap(), chain);
        assert_eq!(IoQueueChainWire::decode(&mut r).unwrap(), max_chain);
        assert_eq!(r.remaining(), 0);
    }

    // Adversarial IoQueueChainWire inputs rejected fail-closed.
    assert!(IoQueueChainWire::new(1, &[]).is_none());
    assert!(
        IoQueueChainWire::new(
            1,
            &[IoQueueBufSeg {
                pool_offset: 0,
                byte_len: 0,
                buf_flags: IO_BUF_FLAG_DEV_READ
            }]
        )
        .is_none()
    );
    assert!(
        IoQueueChainWire::new(
            1,
            &[IoQueueBufSeg {
                pool_offset: 0,
                byte_len: 16,
                buf_flags: 3
            }]
        )
        .is_none()
    );
}

#[test]
fn adversarial_v06_m5_io_queue_chain_wire_raw_malformed() {
    use halos_abi::{
        IO_BUF_FLAG_DEV_READ, IO_BUF_FLAG_DEV_WRITE, IO_QUEUE_CHAIN_HEADER_WIRE_SIZE,
        IoQueueBufSeg, IoQueueChainHeader, IoQueueChainWire, WireError,
    };

    let mut buf = [0u8; 256];
    let chain = IoQueueChainWire::new(
        0xDEAD_BEEF_CAFE_0001,
        &[
            IoQueueBufSeg {
                pool_offset: 0,
                byte_len: 16,
                buf_flags: IO_BUF_FLAG_DEV_READ,
            },
            IoQueueBufSeg {
                pool_offset: 4096,
                byte_len: 4096,
                buf_flags: IO_BUF_FLAG_DEV_WRITE,
            },
        ],
    )
    .unwrap();
    // Raw malformed wire bytes: seg_count == 0, seg_count == 9, reserved != 0, zero byte_len, bad flags.
    let valid_len = chain.encode_to_slice(&mut buf).unwrap();
    let mut bad = [0u8; 64];
    bad[..valid_len].copy_from_slice(&buf[..valid_len]);
    bad[8..10].copy_from_slice(&0u16.to_le_bytes()); // seg_count = 0
    assert!(matches!(
        IoQueueChainWire::decode_exact(&bad[..IO_QUEUE_CHAIN_HEADER_WIRE_SIZE]),
        Err(WireError::CountExceedsMax { count: 0, max: 8 })
    ));

    bad[..valid_len].copy_from_slice(&buf[..valid_len]);
    bad[8..10].copy_from_slice(&9u16.to_le_bytes()); // seg_count = 9
    assert!(matches!(
        IoQueueChainWire::decode_exact(&bad[..valid_len]),
        Err(WireError::CountExceedsMax { count: 9, max: 8 })
    ));

    bad[..valid_len].copy_from_slice(&buf[..valid_len]);
    bad[10..12].copy_from_slice(&1u16.to_le_bytes()); // header.flags != 0
    assert!(matches!(
        IoQueueChainWire::decode_exact(&bad[..valid_len]),
        Err(WireError::InvalidFlags(1))
    ));
    let bad_hdr = IoQueueChainHeader {
        req_cookie: 1,
        seg_count: 1,
        flags: 2,
        reserved: 0,
    };
    assert!(matches!(
        bad_hdr.encode_to_slice(&mut buf),
        Err(WireError::InvalidFlags(2))
    ));

    // Direct IoQueueBufSeg validation: zero byte_len, bad flags, and u32 offset+len overflow.
    let overflow_seg = IoQueueBufSeg {
        pool_offset: u32::MAX - 8,
        byte_len: 16,
        buf_flags: IO_BUF_FLAG_DEV_READ,
    };
    assert!(overflow_seg.validate().is_err());
    assert!(overflow_seg.encode_to_slice(&mut buf).is_err());
    assert!(IoQueueChainWire::new(1, &[overflow_seg]).is_none());
    let zero_len_seg = IoQueueBufSeg {
        pool_offset: 0,
        byte_len: 0,
        buf_flags: IO_BUF_FLAG_DEV_READ,
    };
    assert!(zero_len_seg.encode_to_slice(&mut buf).is_err());
    let bad_flag_seg = IoQueueBufSeg {
        pool_offset: 0,
        byte_len: 16,
        buf_flags: 3,
    };
    assert!(bad_flag_seg.encode_to_slice(&mut buf).is_err());
    bad[..valid_len].copy_from_slice(&buf[..valid_len]);
    bad[16..20].copy_from_slice(&(u32::MAX - 4).to_le_bytes()); // seg[0].pool_offset overflows u32
    bad[20..24].copy_from_slice(&16u32.to_le_bytes());
    assert!(IoQueueChainWire::decode_exact(&bad[..valid_len]).is_err());
    assert!(IoQueueBufSeg::decode_exact(&bad[16..28]).is_err());

    bad[..valid_len].copy_from_slice(&buf[..valid_len]);
    bad[12] = 1; // header.reserved != 0
    assert!(matches!(
        IoQueueChainWire::decode_exact(&bad[..valid_len]),
        Err(WireError::InvalidFlags(1))
    ));

    bad[..valid_len].copy_from_slice(&buf[..valid_len]);
    bad[20..24].copy_from_slice(&0u32.to_le_bytes()); // seg[0].byte_len = 0
    assert!(matches!(
        IoQueueChainWire::decode_exact(&bad[..valid_len]),
        Err(WireError::InvalidFlags(0))
    ));

    bad[..valid_len].copy_from_slice(&buf[..valid_len]);
    bad[24..28].copy_from_slice(&0u32.to_le_bytes()); // seg[0].buf_flags = 0
    assert!(matches!(
        IoQueueChainWire::decode_exact(&bad[..valid_len]),
        Err(WireError::InvalidFlags(0))
    ));
}

#[test]
fn round_trip_and_adversarial_v06_m5_irq_dma_and_blk_headers() {
    use halos_abi::{
        IO_IRQ_VECTOR_MAX, IO_IRQ_VECTOR_MIN, IRQ_BIND_INFO_WIRE_SIZE, IoIrqTriggerMode,
        IrqBindInfo, MAX_CSPACE_SLOTS, TriggerMode,
    };

    let mut buf = [0u8; 256];

    // 2. IrqBindInfo (16 B) & IoIrqTriggerMode / TriggerMode.
    for trigger in [IoIrqTriggerMode::Edge, TriggerMode::Level] {
        let info = IrqBindInfo {
            bdf: PciBdf::new(0, 1, 2, 3).unwrap(),
            irq_src_idx: 2,
            vector: 0x52,
            signal_bit: 63,
            trigger,
            pad: [0; 3],
            notify_ep_slot: CapSlot(4),
        };
        assert_eq!(info.encode_to_slice(&mut buf).unwrap(), IRQ_BIND_INFO_WIRE_SIZE);
        assert_round_trip_and_truncation(&info, &mut buf);
    }

    // Adversarial IrqBindInfo: signal_bit >= 64, non-zero pad, invalid trigger discriminant.
    let mut bad_irq = IrqBindInfo {
        bdf: PciBdf::new(0, 0, 4, 0).unwrap(),
        irq_src_idx: 0,
        vector: 0x50,
        signal_bit: 64,
        trigger: IoIrqTriggerMode::Edge,
        pad: [0; 3],
        notify_ep_slot: CapSlot(2),
    };
    assert!(bad_irq.encode_to_slice(&mut buf).is_err());
    bad_irq.signal_bit = 5;
    bad_irq.pad = [0, 1, 0];
    assert!(bad_irq.encode_to_slice(&mut buf).is_err());
    bad_irq.pad = [0; 3];
    let n = bad_irq.encode_to_slice(&mut buf).unwrap();
    let mut raw_irq = [0u8; 16];
    raw_irq.copy_from_slice(&buf[..n]);
    raw_irq[7] = 64;
    assert!(IrqBindInfo::decode_exact(&raw_irq).is_err());
    raw_irq[7] = 5;
    raw_irq[8] = 2;
    assert!(IrqBindInfo::decode_exact(&raw_irq).is_err());
    raw_irq[8] = 1;
    raw_irq[10] = 0xFF;
    assert!(IrqBindInfo::decode_exact(&raw_irq).is_err());

    for bad_vec in [0u8, IO_IRQ_VECTOR_MIN - 1, IO_IRQ_VECTOR_MAX + 1, 0xFF] {
        let bad_v = IrqBindInfo {
            vector: bad_vec,
            ..bad_irq
        };
        assert!(bad_v.encode_to_slice(&mut buf).is_err());
        let mut raw_v = [0u8; 16];
        raw_v.copy_from_slice(&buf[..n]);
        raw_v[6] = bad_vec;
        assert!(IrqBindInfo::decode_exact(&raw_v).is_err());
    }
    let max_slots_u32 = u32::try_from(MAX_CSPACE_SLOTS).unwrap();
    let bad_slot = IrqBindInfo {
        notify_ep_slot: CapSlot(max_slots_u32),
        ..bad_irq
    };
    assert!(bad_slot.encode_to_slice(&mut buf).is_err());
    let mut raw_s = [0u8; 16];
    raw_s.copy_from_slice(&buf[..n]);
    raw_s[12..16].copy_from_slice(&max_slots_u32.to_le_bytes());
    assert!(IrqBindInfo::decode_exact(&raw_s).is_err());

    let dma = DmaGrantInfo {
        region_id: 1,
        user_va: 0x1000_0000,
        iova: IoVa(0x0000_0001_0000_1000),
        byte_len: 4096,
        perm: DmaPerm::DevWrite,
        reserved: [0; 3],
    };
    let n = dma.encode_to_slice(&mut buf).unwrap();
    let mut raw_dma = [0u8; 32];
    raw_dma.copy_from_slice(&buf[..n]);
    raw_dma[28] = 4;
    assert!(DmaGrantInfo::decode_exact(&raw_dma).is_err());
    raw_dma[28] = 2;
    raw_dma[31] = 1;
    assert!(DmaGrantInfo::decode_exact(&raw_dma).is_err());
}

#[test]
fn round_trip_and_adversarial_v06_m5_blk_headers() {
    use halos_abi::{
        BLK_REQ_HEADER_WIRE_SIZE, BLK_RESP_HEADER_WIRE_SIZE, BlkOp, BlkReqHeader, BlkRespHeader,
    };

    let mut buf = [0u8; 256];
    for op in [BlkOp::Read, BlkOp::Write, BlkOp::Flush, BlkOp::Capacity] {
        let req = BlkReqHeader {
            req_id: 0x1122_3344_5566_7788,
            op,
            block_idx: 0x0000_0000_0000_0400,
        };
        assert_eq!(req.encode_to_slice(&mut buf).unwrap(), BLK_REQ_HEADER_WIRE_SIZE);
        assert_round_trip_and_truncation(&req, &mut buf);
    }
    let resp = BlkRespHeader {
        req_id: 0x1122_3344_5566_7788,
        status: 0,
        capacity_blocks: 65_536,
    };
    assert_eq!(resp.encode_to_slice(&mut buf).unwrap(), BLK_RESP_HEADER_WIRE_SIZE);
    assert_round_trip_and_truncation(&resp, &mut buf);

    #[cfg(not(feature = "fault-injection"))]
    {
        let mut raw_blk = [0u8; 20];
        raw_blk[8..12].copy_from_slice(&0xFFu32.to_le_bytes());
        assert!(matches!(
            BlkReqHeader::decode_exact(&raw_blk),
            Err(WireError::InvalidDiscriminant(0xFF))
        ));
        assert!(matches!(
            halos_abi::ConsoleReqHeader::decode_exact(&raw_blk),
            Err(WireError::InvalidDiscriminant(0xFF))
        ));
    }
}

#[test]
fn round_trip_and_adversarial_v06_m5_virtio_console_rng_net_headers() {
    use halos_abi::{
        CONSOLE_REQ_HEADER_WIRE_SIZE, CONSOLE_RESP_HEADER_WIRE_SIZE, ConsoleOp, ConsoleReqHeader,
        ConsoleRespHeader, RNG_REQ_HEADER_WIRE_SIZE, RNG_RESP_HEADER_WIRE_SIZE, RngOp,
        RngReqHeader, RngRespHeader,
    };

    let mut buf = [0u8; 256];

    for op in [
        ConsoleOp::QueryPorts,
        ConsoleOp::WritePort,
        ConsoleOp::WriteHtrace,
        ConsoleOp::ReadPort,
    ] {
        let req = ConsoleReqHeader {
            req_id: 0xABCD_EF01_2345_6789,
            op,
            port_id: 1,
            flags: 0,
        };
        assert_eq!(
            req.encode_to_slice(&mut buf).unwrap(),
            CONSOLE_REQ_HEADER_WIRE_SIZE
        );
        assert_round_trip_and_truncation(&req, &mut buf);
    }
    let aux = ConsoleRespHeader::pack_query_aux(true, Some(1));
    assert_eq!(ConsoleRespHeader::unpack_query_aux(aux), (true, Some(1)));
    let con_resp = ConsoleRespHeader {
        req_id: 0xABCD_EF01_2345_6789,
        status: 0,
        port_id: 1,
        aux,
    };
    assert_eq!(
        con_resp.encode_to_slice(&mut buf).unwrap(),
        CONSOLE_RESP_HEADER_WIRE_SIZE
    );
    assert_round_trip_and_truncation(&con_resp, &mut buf);
    let mut bad_con = [0u8; CONSOLE_REQ_HEADER_WIRE_SIZE];
    bad_con[8..12].copy_from_slice(&99u32.to_le_bytes());
    assert!(matches!(
        ConsoleReqHeader::decode_exact(&bad_con),
        Err(WireError::InvalidDiscriminant(99))
    ));

    let rng_req = RngReqHeader {
        req_id: 0x42,
        op: RngOp::GetEntropy,
        byte_len: 64,
    };
    assert_eq!(
        rng_req.encode_to_slice(&mut buf).unwrap(),
        RNG_REQ_HEADER_WIRE_SIZE
    );
    assert_round_trip_and_truncation(&rng_req, &mut buf);
    let rng_resp = RngRespHeader {
        req_id: 0x42,
        status: 0,
        byte_len: 64,
    };
    assert_eq!(
        rng_resp.encode_to_slice(&mut buf).unwrap(),
        RNG_RESP_HEADER_WIRE_SIZE
    );
    assert_round_trip_and_truncation(&rng_resp, &mut buf);
    let mut bad_rng = [0u8; RNG_REQ_HEADER_WIRE_SIZE];
    bad_rng[8..10].copy_from_slice(&7u16.to_le_bytes());
    assert!(matches!(
        RngReqHeader::decode_exact(&bad_rng),
        Err(WireError::InvalidDiscriminant(7))
    ));
}

#[test]
fn round_trip_and_adversarial_v06_m5_virtio_net_headers() {
    use halos_abi::{
        NET_REQ_HEADER_WIRE_SIZE, NET_RESP_HEADER_WIRE_SIZE, NetOp, NetReqHeader, NetRespHeader,
    };

    let mut buf = [0u8; 256];
    for op in [NetOp::QueryInfo, NetOp::TxFrame, NetOp::PollRx] {
        let net_req = NetReqHeader {
            req_id: 0x999,
            op,
            flags: 0,
        };
        assert_eq!(
            net_req.encode_to_slice(&mut buf).unwrap(),
            NET_REQ_HEADER_WIRE_SIZE
        );
        assert_round_trip_and_truncation(&net_req, &mut buf);
    }
    let net_resp = NetRespHeader {
        req_id: 0x999,
        status: 0,
        link_up: 1,
        has_mac: 1,
        mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        frame_len: 64,
    };
    assert_eq!(
        net_resp.encode_to_slice(&mut buf).unwrap(),
        NET_RESP_HEADER_WIRE_SIZE
    );
    assert_round_trip_and_truncation(&net_resp, &mut buf);
    let mut bad_net = [0u8; NET_REQ_HEADER_WIRE_SIZE];
    bad_net[8..12].copy_from_slice(&42u32.to_le_bytes());
    assert!(matches!(
        NetReqHeader::decode_exact(&bad_net),
        Err(WireError::InvalidDiscriminant(42))
    ));
}

#[test]
fn v06_m6_vfs_and_trace_wire_codecs_and_register_packers() {
    use halos_abi::{
        MAX_VFS_VOLUMES, TRACE_RING_DEFAULT_PAGES_PER_CPU, TRACE_RING_MAX_PAGES_PER_CPU,
        TRACE_RING_MIN_PAGES_PER_CPU, TraceNotifyBindOp, VFS_MAX_INLINE_DATA, cap_invoke,
        pack_trace_notify_bind, unpack_trace_notify_bind, validate_trace_ring_pages,
    };

    assert_eq!(MAX_VFS_VOLUMES, 28);
    assert_eq!(VFS_MAX_INLINE_DATA, 61_440);
    assert_eq!(TRACE_RING_MIN_PAGES_PER_CPU, 16);
    assert_eq!(TRACE_RING_MAX_PAGES_PER_CPU, 64);
    assert_eq!(TRACE_RING_DEFAULT_PAGES_PER_CPU, 16);
    assert_eq!(cap_invoke::TRACE_CONFIGURE_QUERY, u64::MAX);

    // 1. validate_trace_ring_pages (`QA-031 §4b`)
    assert_eq!(validate_trace_ring_pages(0), Some(16));
    assert_eq!(validate_trace_ring_pages(16), Some(16));
    assert_eq!(validate_trace_ring_pages(32), Some(32));
    assert_eq!(validate_trace_ring_pages(64), Some(64));
    for bad in [1u16, 2, 4, 8, 15, 17, 24, 48, 65, 128, u16::MAX] {
        assert_eq!(validate_trace_ring_pages(bad), None);
    }

    // 2. VFS_VERIFY_CLIENT_MOUNT (0x25) R8 packer (`QA-031 §1`)
    for rights in [
        MountRights::ReadOnly,
        MountRights::ReadWrite,
        MountRights::SnapshotAdmin,
    ] {
        let r8 = cap_invoke::pack_vfs_verify_r8(CapSlot(7), rights);
        assert_eq!(cap_invoke::unpack_vfs_verify_r8(r8), Some((CapSlot(7), rights)));
    }
    // Reject non-zero reserved bits (> bit 39) and invalid MountRights discriminant.
    assert_eq!(cap_invoke::unpack_vfs_verify_r8(1u64 << 40), None);
    assert_eq!(cap_invoke::unpack_vfs_verify_r8(3u64 << 32), None);

    // 3. TRACE_SESSION_CONFIGURE (0x20) R9 TraceNotifyBindOp packer (`QA-031 §3b`)
    assert_eq!(pack_trace_notify_bind(TraceNotifyBindOp::Keep), Some(0));
    assert_eq!(unpack_trace_notify_bind(0), Some(TraceNotifyBindOp::Keep));
    assert_eq!(unpack_trace_notify_bind(1), None); // bit 63 == 0 with non-zero payload!

    let unbind_raw = pack_trace_notify_bind(TraceNotifyBindOp::Unbind).unwrap();
    assert_eq!(unpack_trace_notify_bind(unbind_raw), Some(TraceNotifyBindOp::Unbind));
    assert_eq!(unpack_trace_notify_bind(unbind_raw | (1u64 << 16)), None); // non-zero signal_bit
    assert_eq!(unpack_trace_notify_bind(unbind_raw | (1u64 << 32)), None); // non-zero watermark

    let bind_op = TraceNotifyBindOp::Bind {
        ep_slot: CapSlot(2),
        signal_bit: 5,
        watermark: 256,
    };
    let bind_raw = pack_trace_notify_bind(bind_op).unwrap();
    assert_eq!(unpack_trace_notify_bind(bind_raw), Some(bind_op));
    // Reject slot 0 (HEAP), slot >= 64, signal_bit >= 64, watermark 0 or > 4096, reserved bits.
    assert_eq!(
        pack_trace_notify_bind(TraceNotifyBindOp::Bind {
            ep_slot: CapSlot(0),
            signal_bit: 0,
            watermark: 1,
        }),
        None
    );
    assert_eq!(
        pack_trace_notify_bind(TraceNotifyBindOp::Bind {
            ep_slot: CapSlot(64),
            signal_bit: 0,
            watermark: 1,
        }),
        None
    );
    assert_eq!(
        pack_trace_notify_bind(TraceNotifyBindOp::Bind {
            ep_slot: CapSlot(2),
            signal_bit: 64,
            watermark: 1,
        }),
        None
    );
    assert_eq!(
        pack_trace_notify_bind(TraceNotifyBindOp::Bind {
            ep_slot: CapSlot(2),
            signal_bit: 0,
            watermark: 0,
        }),
        None
    );
    assert_eq!(
        pack_trace_notify_bind(TraceNotifyBindOp::Bind {
            ep_slot: CapSlot(2),
            signal_bit: 0,
            watermark: 4097,
        }),
        None
    );
    assert_eq!(unpack_trace_notify_bind(bind_raw | (1u64 << 24)), None); // reserved byte non-zero
}

#[test]
fn v06_m6_trace_status_symbol_and_ctrl_codecs() {
    use halos_abi::{
        HTRACE_SYMBOL_RECORD_WIRE_SIZE, HtraceSymbolRecord, TRACE_CTRL_REPLY_WIRE_SIZE,
        TRACE_SESSION_STATUS_WIRE_SIZE, TraceCtrlCmd, TraceCtrlReply, TraceSessionStatus,
    };

    // 4. TraceSessionStatus (40 B), HtraceSymbolRecord (96 B), TraceCtrlCmd & TraceCtrlReply (48 B)
    let mut buf = [0u8; 1024];
    let st = TraceSessionStatus {
        session_provider_mask: 0x00FF,
        online_cpus: 4,
        session_epoch: 0x0001_0000_0005,
        ring_slots_per_cpu: 1024,
        total_emitted_session: 99_999,
        total_missed_session: 7,
    };
    assert_eq!(st.encode_to_slice(&mut buf).unwrap(), TRACE_SESSION_STATUS_WIRE_SIZE);
    assert_round_trip_and_truncation(&st, &mut buf);
    let mut bad_st = [0u8; TRACE_SESSION_STATUS_WIRE_SIZE];
    st.encode_bytes(&mut bad_st).unwrap();
    bad_st[0..4].copy_from_slice(&0x0100u32.to_le_bytes());
    assert!(TraceSessionStatus::decode_bytes(&bad_st).is_none());
    assert!(TraceSessionStatus::decode_exact(&bad_st).is_err());

    let sym = HtraceSymbolRecord::new(
        ProcessId::new(12).unwrap(),
        Epoch::new(3).unwrap(),
        DomainId::new(4).unwrap(),
        "vfs-svc",
        [0xAB; 32],
    )
    .unwrap();
    assert_eq!(sym.name_str(), Some("vfs-svc"));
    assert_eq!(sym.encode_to_slice(&mut buf).unwrap(), HTRACE_SYMBOL_RECORD_WIRE_SIZE);
    assert_round_trip_and_truncation(&sym, &mut buf);
    // Reject non-zero padding in symbol name tail.
    let mut bad_sym = [0u8; HTRACE_SYMBOL_RECORD_WIRE_SIZE];
    sym.encode_to_slice(&mut bad_sym).unwrap();
    bad_sym[25 + 10] = 0x55;
    assert!(HtraceSymbolRecord::decode_exact(&bad_sym).is_err());

    for cmd in [
        TraceCtrlCmd::HotSwapUnit {
            unit_cap_slot: CapSlot(5),
        },
        TraceCtrlCmd::FlushNow,
        TraceCtrlCmd::SetProviderMask {
            provider_mask: 0x0083,
        },
        TraceCtrlCmd::RegisterSymbol(sym),
    ] {
        assert_round_trip_and_truncation(&cmd, &mut buf);
    }
    assert!(
        TraceCtrlCmd::SetProviderMask {
            provider_mask: 0x0100,
        }
        .encode_to_slice(&mut buf)
        .is_err()
    );
    // `N-3`: `TraceCtrlCmd::HotSwapUnit` MUST reject `CapSlot(0)` (`CAP_SLOT_HEAP`) on encode & decode!
    assert_eq!(
        TraceCtrlCmd::HotSwapUnit {
            unit_cap_slot: CapSlot(0),
        }
        .encode_to_slice(&mut buf),
        Err(WireError::InvalidFlags(0))
    );
    {
        let mut raw_hotswap = [0u8; 8];
        raw_hotswap[0..4].copy_from_slice(&1u32.to_le_bytes()); // disc 1 = HotSwapUnit
        raw_hotswap[4..8].copy_from_slice(&0u32.to_le_bytes()); // CapSlot(0)
        assert_eq!(
            TraceCtrlCmd::decode_exact(&raw_hotswap),
            Err(WireError::InvalidFlags(0))
        );
    }
    let reply = TraceCtrlReply {
        status: 0,
        active_provider_mask: 0x00FF,
        frames_flushed: 42,
        active_unit_blake3: [0xCD; 32],
    };
    assert_eq!(reply.encode_to_slice(&mut buf).unwrap(), TRACE_CTRL_REPLY_WIRE_SIZE);
    assert_round_trip_and_truncation(&reply, &mut buf);
}

#[test]
fn v06_m6_vfs_request_and_response_wire_codecs() {
    use halos_abi::{
        FileId, SnapshotId, VFS_WRITE_TRUNCATE, VfsRequest, VfsRequestHeader, decode_vfs_request,
        encode_vfs_request,
    };

    let mut buf = [0u8; 1024];
    // 5. All 13 de-spoofed VfsRequest variants
    let s = CapSlot(3);
    let f = FileId(101);
    let snap = SnapshotId(7);
    let req_headers = [
        VfsRequestHeader::ReadFileRange { cap_slot: s, file_id: f, offset: 4096, max_len: 8192 },
        VfsRequestHeader::WriteFileRange { cap_slot: s, file_id: f, offset: 0, flags: VFS_WRITE_TRUNCATE, data_len: 16 },
        VfsRequestHeader::WriteFileRange { cap_slot: s, file_id: FileId(102), offset: 0, flags: 0, data_len: 0 },
        VfsRequestHeader::StatFile { cap_slot: s, file_id: f },
        VfsRequestHeader::DeleteFile { cap_slot: s, file_id: f },
        VfsRequestHeader::CreateSnapshot { cap_slot: s, snap_id: snap },
        VfsRequestHeader::ReadSnapshotRange { cap_slot: s, snap_id: snap, file_id: f, offset: 128, max_len: 512 },
        VfsRequestHeader::RestoreSnapshot { cap_slot: s, snap_id: snap },
        VfsRequestHeader::DeleteSnapshot { cap_slot: s, snap_id: snap },
        VfsRequestHeader::MerkleRoot { cap_slot: s },
        VfsRequestHeader::ProveFile { cap_slot: s, file_id: f },
        VfsRequestHeader::Scrub { cap_slot: s },
        VfsRequestHeader::Checkpoint { cap_slot: s },
        VfsRequestHeader::ExpireDomain { cap_slot: s },
    ];
    for hdr in req_headers {
        assert_round_trip_and_truncation(&hdr, &mut buf);
        let payload: &[u8] = if let VfsRequestHeader::WriteFileRange { data_len: 16, .. } = hdr {
            b"0123456789abcdef"
        } else {
            &[]
        };
        let req = VfsRequest {
            header: hdr,
            data: payload,
        };
        let n = encode_vfs_request(&req, &mut buf).unwrap();
        let dec = decode_vfs_request(&buf[..n]).unwrap();
        assert_eq!(dec, req);
        buf[n] = 0xFF;
        assert_eq!(decode_vfs_request(&buf[..=n]), Err(WireError::TrailingBytes(1)));
    }
    // Fail-closed unknown WriteFileRange flags & invalid max_len == 0 / > 61_440.
    assert!(
        VfsRequestHeader::WriteFileRange {
            cap_slot: CapSlot(3),
            file_id: FileId(1),
            offset: 0,
            flags: 2,
            data_len: 0,
        }
        .encode_to_slice(&mut buf)
        .is_err()
    );
    assert!(
        VfsRequestHeader::ReadFileRange {
            cap_slot: CapSlot(3),
            file_id: FileId(1),
            offset: 0,
            max_len: 0,
        }
        .encode_to_slice(&mut buf)
        .is_err()
    );
}

#[test]
fn v06_m6_vfs_response_wire_codecs() {
    use halos_abi::{
        FileId, StorageError, VfsFileStat, VfsProofStep, VfsResponse, VfsResponseHeader,
        VfsScrubReport, decode_vfs_response, encode_vfs_response,
    };

    let mut buf = [0u8; 1024];
    let step = VfsProofStep {
        sibling: [0x5A; 32],
        is_right: true,
    };
    let mut step_bytes = [0u8; 33];
    step.encode_to_slice(&mut step_bytes).unwrap();
    let resps = [
        VfsResponse {
            header: VfsResponseHeader::Ok {
                tx_seq: 99,
                merkle_root: [0x11; 32],
            },
            data: &[],
        },
        VfsResponse {
            header: VfsResponseHeader::ReadData {
                tx_seq: 99,
                total_byte_len: 4096,
                data_len: 8,
            },
            data: b"halosvfs",
        },
        VfsResponse {
            header: VfsResponseHeader::FileStat(VfsFileStat {
                file_id: FileId(5),
                byte_len: 8192,
                extent_count: 2,
                flags: 0,
                file_merkle_root: [0x22; 32],
            }),
            data: &[],
        },
        VfsResponse {
            header: VfsResponseHeader::MerkleRoot {
                tx_seq: 99,
                merkle_root: [0x33; 32],
            },
            data: &[],
        },
        VfsResponse {
            header: VfsResponseHeader::FileProof {
                file_id: FileId(5),
                byte_len: 8192,
                file_merkle_root: [0x22; 32],
                domain_merkle_root: [0x33; 32],
                proof_depth: 1,
                leaf_count: 2,
            },
            data: &step_bytes,
        },
        VfsResponse {
            header: VfsResponseHeader::ScrubReport(VfsScrubReport {
                blocks_checked: 120,
                corrupted_blocks: 0,
                orphan_blocks: 0,
                live_files: 4,
                snapshots: 1,
            }),
            data: &[],
        },
        VfsResponse {
            header: VfsResponseHeader::Err(StorageError::InvalidCapability),
            data: &[],
        },
    ];
    for resp in resps {
        let n = encode_vfs_response(&resp, &mut buf).unwrap();
        let dec = decode_vfs_response(&buf[..n]).unwrap();
        assert_eq!(dec, resp);
    }
}

#[test]
fn v06_m6_vfs_admin_wire_codecs() {
    use halos_abi::{StorageError, VfsAdminCmd, VfsAdminReply, VfsBootMode};

    let mut buf = [0u8; 1024];
    let admin_cmds = [
        VfsAdminCmd::CreateVolume {
            volume_id: VolumeId::new((1u64 << 33) + 7).unwrap(),
            owner_domain: DomainId::new(4).unwrap(),
            initial_epoch: Epoch::INITIAL,
        },
        VfsAdminCmd::RegisterMountGrant {
            client_pid: ProcessId::new(9).unwrap(),
            client_domain: DomainId::new(4).unwrap(),
            client_epoch: Epoch::new(2).unwrap(),
            cap_slot: CapSlot(6),
            volume_id: VolumeId::new((1u64 << 33) + 7).unwrap(),
            volume_epoch: Epoch::INITIAL,
            rights: MountRights::SnapshotAdmin,
        },
        VfsAdminCmd::RevokeProcessGrants {
            client_pid: ProcessId::new(9).unwrap(),
            client_epoch: Epoch::new(2).unwrap(),
        },
        VfsAdminCmd::RebindDomainEpoch {
            volume_id: VolumeId::new((1u64 << 33) + 7).unwrap(),
            new_epoch: Epoch::new(3).unwrap(),
        },
        VfsAdminCmd::ExpireVolume {
            volume_id: VolumeId::new((1u64 << 33) + 7).unwrap(),
        },
        VfsAdminCmd::QueryStatus,
    ];
    for cmd in admin_cmds {
        assert_round_trip_and_truncation(&cmd, &mut buf);
    }
    // `N-3`: `VfsAdminCmd::RegisterMountGrant` MUST reject `CapSlot(0)` (`CAP_SLOT_HEAP`) on encode & decode!
    {
        let bad_reg = VfsAdminCmd::RegisterMountGrant {
            client_pid: ProcessId::new(9).unwrap(),
            client_domain: DomainId::new(4).unwrap(),
            client_epoch: Epoch::new(2).unwrap(),
            cap_slot: CapSlot(0),
            volume_id: VolumeId::new(7).unwrap(),
            volume_epoch: Epoch::INITIAL,
            rights: MountRights::ReadWrite,
        };
        assert_eq!(bad_reg.encode_to_slice(&mut buf), Err(WireError::InvalidFlags(0)));

        // Encode a valid RegisterMountGrant and patch its `cap_slot` field (bytes 28..32) to `0`!
        let good_reg = VfsAdminCmd::RegisterMountGrant {
            client_pid: ProcessId::new(9).unwrap(),
            client_domain: DomainId::new(4).unwrap(),
            client_epoch: Epoch::new(2).unwrap(),
            cap_slot: CapSlot(6),
            volume_id: VolumeId::new(7).unwrap(),
            volume_epoch: Epoch::INITIAL,
            rights: MountRights::ReadWrite,
        };
        let n = good_reg.encode_to_slice(&mut buf).unwrap();
        let mut raw_reg = [0u8; 64];
        raw_reg[..n].copy_from_slice(&buf[..n]);
        // Layout: 4B disc(2) + 8B pid + 8B dom + 8B client_epoch + 4B cap_slot (offset 28..32)
        raw_reg[28..32].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            VfsAdminCmd::decode_exact(&raw_reg[..n]),
            Err(WireError::InvalidFlags(0))
        );
    }
    for rep in [
        VfsAdminReply::Ok {
            tx_seq: 12,
            volume_epoch: Some(Epoch::new(3).unwrap()),
            merkle_root: [0x44; 32],
        },
        VfsAdminReply::Status {
            boot_mode: VfsBootMode::Recovered,
            tx_seq: 12,
            checkpoint_lsn: 8,
            head_lsn: 12,
            sb_gen: 2,
            total_blocks: 16_384,
            allocated_blocks: 128,
            volume_count: 2,
        },
        VfsAdminReply::Err(StorageError::UnformattedOrCorrupt),
    ] {
        assert_round_trip_and_truncation(&rep, &mut buf);
    }
}
