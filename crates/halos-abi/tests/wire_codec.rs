//! Exhaustive canonical fixed-record wire codec round-trip and malformed-wire
//! rejection tests (SENTINEL-SPEC v0.5.0 §5.6.1).

#![no_std]
#![forbid(unsafe_code)]

use core::fmt::Debug;

use halos_abi::{
    Capability, DefineRestartScopeBuf, Epoch, FaultKind, FaultNotification, HandleKind,
    KernelEvent, LifecycleState, LinkProcesses, MAX_SCOPE_MEMBERS, MAX_START_HANDLES,
    MonitorProcess, PlacementHint, ProcessExit, ProcessId, ProposeRestart, ProposeTeardown,
    Protection, RegionAttrs, ResourceBudget, SentinelFaultEvent, StartHandle, StartProgram,
    StartRecord, TopologyRequest, TraceLevel, TraceRecord, WireCodec, WireError, WireReader,
    WireWriter,
};

/// Assert round-trip equality, exact-length decode, trailing-byte rejection,
/// buffer-too-small rejection at every byte offset `0..len`, and truncation
/// rejection (`UnexpectedEof`) at every byte offset `0..len`.
fn assert_round_trip_and_truncation<T>(val: &T, scratch: &mut [u8])
where
    T: WireCodec + PartialEq + Debug,
{
    let len = val.encode_to_slice(scratch).expect("encode must succeed");
    assert!(len > 0, "encoded record should be non-empty");

    // Exact decode succeeds and equals original.
    let decoded = T::decode_exact(&scratch[..len]).expect("decode_exact must succeed");
    assert_eq!(&decoded, val);

    // Trailing byte must be rejected by decode_exact.
    if len < scratch.len() {
        scratch[len] = 0xAA;
        assert_eq!(
            T::decode_exact(&scratch[..=len]),
            Err(WireError::TrailingBytes(1))
        );
    }

    // Truncation at EVERY byte offset 0..len must yield UnexpectedEof.
    for cut in 0..len {
        let mut r = WireReader::new(&scratch[..cut]);
        assert_eq!(
            T::decode(&mut r),
            Err(WireError::UnexpectedEof),
            "truncation at offset {cut}/{len} must fail with UnexpectedEof"
        );
    }

    // Encode into a too-small buffer at EVERY size 0..len must yield BufferTooSmall.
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
fn golden_little_endian_no_padding_encoding() {
    let budget = ResourceBudget {
        arena_bytes: 0x0102_0304_0506_0708,
        stack_bytes: 0x1112_1314_1516_1718,
        max_regions: 0x2122_2324,
    };
    let mut buf = [0u8; 64];
    let n = budget.encode_to_slice(&mut buf).unwrap();
    // 8 + 8 + 4 = 20 bytes, zero padding.
    assert_eq!(n, 20);
    assert_eq!(
        &buf[..n],
        &[
            0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // arena_bytes LE
            0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, // stack_bytes LE
            0x24, 0x23, 0x22, 0x21, // max_regions LE
        ]
    );
}

#[test]
fn round_trip_kernel_events() {
    let mut buf = [0u8; 256];
    for kind in [
        FaultKind::PageFault,
        FaultKind::IllegalInstruction,
        FaultKind::CapabilityViolation,
        FaultKind::EndpointFault,
    ] {
        let ev = KernelEvent::Fault(FaultNotification {
            pid: ProcessId(7),
            epoch: Epoch(99),
            fault: kind,
            instruction_pointer: 0xFFFF_8000_0040_1234,
            timestamp: 1_234_567_890,
        });
        assert_round_trip_and_truncation(&ev, &mut buf);
    }

    for exit_code in [-1, 0, 42, i32::MIN, i32::MAX] {
        let ev = KernelEvent::ProcessExited(ProcessExit {
            pid: ProcessId(11),
            epoch: Epoch(3),
            exit_code,
        });
        assert_round_trip_and_truncation(&ev, &mut buf);
    }

    let sf = KernelEvent::SentinelFault(SentinelFaultEvent {
        fault: FaultKind::CapabilityViolation,
        core_epoch: Epoch(5),
    });
    assert_round_trip_and_truncation(&sf, &mut buf);
}

#[test]
fn round_trip_topology_requests_and_start_program() {
    let mut buf = [0u8; 512];

    let link = TopologyRequest::LinkProcesses(LinkProcesses {
        a: ProcessId(1),
        b: ProcessId(2),
    });
    assert_round_trip_and_truncation(&link, &mut buf);

    let mon = TopologyRequest::MonitorProcess(MonitorProcess {
        observer: ProcessId(10),
        target: ProcessId(20),
    });
    assert_round_trip_and_truncation(&mon, &mut buf);

    let mut scope = DefineRestartScopeBuf::new(0xCAFE_BABE);
    assert_round_trip_and_truncation(&TopologyRequest::DefineRestartScope(scope), &mut buf);
    for i in 0..MAX_SCOPE_MEMBERS {
        scope.push_member(ProcessId(100 + i as u64)).unwrap();
    }
    assert_round_trip_and_truncation(&TopologyRequest::DefineRestartScope(scope), &mut buf);

    let restart = TopologyRequest::ProposeRestart(ProposeRestart {
        target: ProcessId(42),
        reason_hint: 0xBEEF,
    });
    assert_round_trip_and_truncation(&restart, &mut buf);

    let teardown = TopologyRequest::ProposeTeardown(ProposeTeardown {
        target: ProcessId(43),
        reason_hint: 0xDEAD,
    });
    assert_round_trip_and_truncation(&teardown, &mut buf);

    let budget = ResourceBudget {
        arena_bytes: 1 << 20,
        stack_bytes: 64 << 10,
        max_regions: 16,
    };
    assert_round_trip_and_truncation(&budget, &mut buf);

    let sp_none = StartProgram {
        image: Capability(0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00),
        budget,
        placement: PlacementHint {
            preferred_core: None,
        },
    };
    assert_round_trip_and_truncation(&sp_none, &mut buf);

    let sp_some = StartProgram {
        image: Capability(0xAABB_CCDD_EEFF_0011_2233_4455_6677_8899),
        budget,
        placement: PlacementHint {
            preferred_core: Some(3),
        },
    };
    assert_round_trip_and_truncation(&sp_some, &mut buf);
}

#[test]
fn round_trip_start_record_and_trace_record() {
    let mut buf = [0u8; 512];

    let empty = StartRecord::new(0x1000_0000, 0x0010_0000);
    assert_round_trip_and_truncation(&empty, &mut buf);

    let mut full = StartRecord::new(0x2000_0000, 0x0020_0000);
    for i in 0..MAX_START_HANDLES {
        full.push_handle(StartHandle {
            slot: (i * 2) as u32,
            kind: if i % 2 == 0 {
                HandleKind::RegionGrant
            } else {
                HandleKind::Endpoint
            },
        })
        .unwrap();
    }
    assert_round_trip_and_truncation(&full, &mut buf);

    let tr = TraceRecord::new(99, TraceLevel::Error, 0x1234_5678, &[10, 20, 30]);
    assert_round_trip_and_truncation(&tr, &mut buf);
}

#[test]
fn reject_invalid_enum_discriminants_unprivileged() {
    let bad = 99u32.to_le_bytes();
    assert_eq!(
        KernelEvent::decode_from_slice(&bad),
        Err(WireError::InvalidDiscriminant(99))
    );
    assert_eq!(
        FaultKind::decode_from_slice(&bad),
        Err(WireError::InvalidDiscriminant(99))
    );
    assert_eq!(
        TopologyRequest::decode_from_slice(&bad),
        Err(WireError::InvalidDiscriminant(99))
    );
    assert_eq!(
        HandleKind::decode_from_slice(&bad),
        Err(WireError::InvalidDiscriminant(99))
    );
    assert_eq!(
        Protection::decode_from_slice(&bad),
        Err(WireError::InvalidDiscriminant(99))
    );
    assert_eq!(
        LifecycleState::decode_from_slice(&bad),
        Err(WireError::InvalidDiscriminant(99))
    );
}

#[test]
fn region_attrs_wire_round_trip_and_rejects_unknown_bits() {
    let mut buf = [0u8; 16];
    assert_round_trip_and_truncation(&RegionAttrs::NONE, &mut buf);
    assert_round_trip_and_truncation(&RegionAttrs::ALL_KNOWN, &mut buf);
    assert_round_trip_and_truncation(&RegionAttrs::STACK.union(RegionAttrs::GUARD), &mut buf);

    for bad_bits in [1u32 << 6, 1u32 << 31, RegionAttrs::ALL_KNOWN.bits() | (1 << 7), u32::MAX] {
        let raw = bad_bits.to_le_bytes();
        assert_eq!(
            RegionAttrs::decode_exact(&raw),
            Err(WireError::InvalidFlags(bad_bits)),
            "unknown RegionAttrs bits {bad_bits:#x} must fail decode"
        );
    }
}

#[test]
fn reject_invalid_option_tag_bytes() {
    for bad_tag in [2u8, 3u8, 0x7F, 0xFF] {
        let raw = [bad_tag, 0, 0, 0, 0];
        assert_eq!(
            PlacementHint::decode_from_slice(&raw),
            Err(WireError::InvalidOptionTag(bad_tag))
        );
    }
}

#[test]
fn reject_count_exceeds_max_unprivileged() {
    // DefineRestartScopeBuf with count = MAX_SCOPE_MEMBERS + 1
    let mut raw = [0u8; 32];
    let bad_count = (MAX_SCOPE_MEMBERS as u32) + 1;
    raw[0..4].copy_from_slice(&2u32.to_le_bytes()); // TopologyRequest::DefineRestartScope
    raw[4..8].copy_from_slice(&bad_count.to_le_bytes());
    assert_eq!(
        TopologyRequest::decode_from_slice(&raw),
        Err(WireError::CountExceedsMax {
            count: bad_count,
            max: MAX_SCOPE_MEMBERS as u32,
        })
    );

    // Encode-side guard when public `count` field is corrupted > MAX
    let mut corrupted = DefineRestartScopeBuf::new(1);
    corrupted.count = bad_count;
    let mut out = [0u8; 512];
    assert_eq!(
        corrupted.encode_to_slice(&mut out),
        Err(WireError::CountExceedsMax {
            count: bad_count,
            max: MAX_SCOPE_MEMBERS as u32,
        })
    );

    // StartRecord with handle_count = MAX_START_HANDLES + 1
    let mut sr = StartRecord::new(0x1000, 0x4000);
    let len = sr.encode_to_slice(&mut out).unwrap();
    let bad_handles = (MAX_START_HANDLES as u16) + 1;
    out[6..8].copy_from_slice(&bad_handles.to_le_bytes());
    assert_eq!(
        StartRecord::decode_from_slice(&out[..len]),
        Err(WireError::CountExceedsMax {
            count: u32::from(bad_handles),
            max: MAX_START_HANDLES as u32,
        })
    );

    // Encode-side guard for corrupted StartRecord.handle_count
    sr.handle_count = bad_handles;
    assert_eq!(
        sr.encode_to_slice(&mut out),
        Err(WireError::CountExceedsMax {
            count: u32::from(bad_handles),
            max: MAX_START_HANDLES as u32,
        })
    );
}

#[test]
fn round_trip_logic_protocol_records() {
    use halos_abi::{
        CapSlot, Decision, EVENT_KIND_FAULT, GroupId, LogicDecisionReply, LogicLoadReply,
        LogicLoadReq, LogicPolicyReq, LogicProposal, LogicProposalKind, LogicVmStatus, PolicyEvent,
    };
    let mut buf = [0u8; 256];

    let load_req = LogicLoadReq {
        unit_cap_slot: CapSlot(3),
    };
    assert_round_trip_and_truncation(&load_req, &mut buf);

    let load_reply = LogicLoadReply {
        status: 0,
        unit_len: 512,
        global_slots: 6,
    };
    assert_round_trip_and_truncation(&load_reply, &mut buf);

    let policy_req = LogicPolicyReq {
        event: PolicyEvent {
            kind: EVENT_KIND_FAULT,
            pid: ProcessId(5),
            epoch: Epoch(2),
            group_id: GroupId(3),
            fault_kind: 1,
            timestamp: 123_456,
        },
        fuel: 10_000,
    };
    assert_round_trip_and_truncation(&policy_req, &mut buf);

    let props = [
        LogicProposal {
            kind: LogicProposalKind::Restart,
            target_pid: ProcessId(5),
            reason_hint: 0x3001,
        },
        LogicProposal {
            kind: LogicProposalKind::Restart,
            target_pid: ProcessId(6),
            reason_hint: 0x3002,
        },
        LogicProposal {
            kind: LogicProposalKind::Teardown,
            target_pid: ProcessId(7),
            reason_hint: 0x30FF,
        },
    ];
    for dec in [
        Decision::Ignore,
        Decision::Restart {
            pid: ProcessId(5),
            reason: 0x1001,
        },
        Decision::RestartGroup {
            group_id: GroupId(2),
            reason: 0x2001,
        },
        Decision::Teardown {
            pid: ProcessId(5),
            reason: 0x10FF,
        },
        Decision::Escalate {
            group_id: GroupId(3),
            reason: 0x30FF,
        },
    ] {
        let reply = LogicDecisionReply::new(LogicVmStatus::Ok, dec, 9_500, true, &props);
        assert_round_trip_and_truncation(&reply, &mut buf);
    }
}

#[test]
fn round_trip_storage_protocol_records() {
    use halos_abi::{
        BLK_REQ_HEADER_WIRE_SIZE, BLK_RESP_HEADER_WIRE_SIZE, BlkOp, BlkReqHeader, BlkRespHeader,
        CapSlot, DMA_ALLOC_INFO_WIRE_SIZE, DmaAllocInfo, VFS_FILE_BLOCK_SIZE, VFS_REPLY_WIRE_SIZE,
        VIRTIO_PCI_INFO_WIRE_SIZE, VfsBootMode, VfsClientCmd, VfsReply, VirtioPciInfo,
    };
    let mut buf = [0u8; 256];

    let pci = VirtioPciInfo {
        mmio_base_va: 0x0000_7FFF_E000_0000,
        bar_size: 16384,
        common_cfg_off: 0x0000,
        notify_cfg_off: 0x3000,
        notify_off_multiplier: 4,
        isr_cfg_off: 0x1000,
        device_cfg_off: 0x2000,
        device_id: 0x1042,
        vendor_id: 0x1AF4,
    };
    assert_eq!(pci.encode_to_slice(&mut buf).unwrap(), VIRTIO_PCI_INFO_WIRE_SIZE);
    assert_round_trip_and_truncation(&pci, &mut buf);

    let dma = DmaAllocInfo {
        user_va: 0x0000_7FFF_D000_0000,
        phys_addr: 0x0012_3000,
    };
    assert_eq!(dma.encode_to_slice(&mut buf).unwrap(), DMA_ALLOC_INFO_WIRE_SIZE);
    assert_round_trip_and_truncation(&dma, &mut buf);

    for op in [
        BlkOp::Read,
        BlkOp::Write,
        BlkOp::Flush,
        BlkOp::Capacity,
        BlkOp::FaultTrigger,
    ] {
        let req = BlkReqHeader { op, block_idx: 42 };
        assert_eq!(req.encode_to_slice(&mut buf).unwrap(), BLK_REQ_HEADER_WIRE_SIZE);
        assert_round_trip_and_truncation(&req, &mut buf);
    }

    let resp = BlkRespHeader {
        status: 0,
        capacity_blocks: 256,
    };
    assert_eq!(resp.encode_to_slice(&mut buf).unwrap(), BLK_RESP_HEADER_WIRE_SIZE);
    assert_round_trip_and_truncation(&resp, &mut buf);

    for cmd in [
        VfsClientCmd::InitOrRecover,
        VfsClientCmd::WriteFile {
            file_id: 1,
            data: [0xAB; VFS_FILE_BLOCK_SIZE],
        },
        VfsClientCmd::ReadFile { file_id: 2 },
        VfsClientCmd::CreateSnapshot { snap_id: 1 },
        VfsClientCmd::ScrubAndAudit,
        VfsClientCmd::Checkpoint,
        VfsClientCmd::TriggerBlkFault,
        VfsClientCmd::RebindBlockDriver {
            blk_req_slot: CapSlot(4),
            blk_reply_slot: CapSlot(5),
        },
        VfsClientCmd::VerifyDiskReload,
    ] {
        assert_round_trip_and_truncation(&cmd, &mut buf);
    }

    let vfs_reply = VfsReply {
        status: 0,
        boot_mode: VfsBootMode::Recovered as u32,
        merkle_root: [0x5A; 32],
        aux0: 4,
        aux1: 24,
        file_data: [0x33; VFS_FILE_BLOCK_SIZE],
    };
    assert_eq!(vfs_reply.encode_to_slice(&mut buf).unwrap(), VFS_REPLY_WIRE_SIZE);
    assert_round_trip_and_truncation(&vfs_reply, &mut buf);
}

#[cfg(feature = "manifest")]
mod manifest_wire_tests {
    use super::*;
    use halos_abi::privileged::{
        BerthCommand, BerthEvent, ImageParsed, MAX_RELOCATIONS, MAX_SEGMENTS, ManifestBuf,
        ParseError, ParseFailed, ParseImage, ProgramAbi, Relocation, RelocationKind, RuneMode,
        Segment, SegmentPerms, StackRequest, TlsTemplate,
    };

    pub(super) fn sample_manifest(abi: ProgramAbi, with_tls: bool) -> ManifestBuf {
        let mut m = ManifestBuf::new(ProcessId(77), Epoch(12), abi, 0x0040_1000);
        m.push_segment(Segment {
            virt_addr: 0x0040_0000,
            file_size: 0x2000,
            mem_size: 0x2000,
            source_offset: 0x1000,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
        m.push_segment(Segment {
            virt_addr: 0x0040_2000,
            file_size: 0x0800,
            mem_size: 0x1000,
            source_offset: 0x3000,
            perms: SegmentPerms::ReadOnly,
        })
        .unwrap();
        m.push_segment(Segment {
            virt_addr: 0x0040_3000,
            file_size: 0x0400,
            mem_size: 0x2000,
            source_offset: 0x3800,
            perms: SegmentPerms::ReadWrite,
        })
        .unwrap();
        m.push_relocation(Relocation {
            at_virt_addr: 0x0040_3010,
            kind: RelocationKind::Absolute64,
            addend: 0x1234,
        })
        .unwrap();
        m.push_relocation(Relocation {
            at_virt_addr: 0x0040_3020,
            kind: RelocationKind::Relative64,
            addend: -4096,
        })
        .unwrap();
        m.stack = StackRequest { size: 65_536 };
        if with_tls {
            m.tls = Some(TlsTemplate {
                source_offset: 0x4000,
                file_size: 128,
                mem_size: 256,
                align: 16,
            });
        }
        m
    }

    #[test]
    fn round_trip_manifest_all_abi_arms() {
        let mut buf = [0u8; 4096];
        for (abi, with_tls) in [
            (
                ProgramAbi::HalosNative {
                    root_frame_size: 256,
                    initial_state: 0,
                },
                false,
            ),
            (
                ProgramAbi::HalosRune(RuneMode::Stackless {
                    root_frame_size: 512,
                    initial_state: 3,
                }),
                false,
            ),
            (ProgramAbi::HalosRune(RuneMode::Stackful), true),
            (ProgramAbi::SystemVAmd64, true),
        ] {
            let m = sample_manifest(abi, with_tls);
            assert_round_trip_and_truncation(&m, &mut buf);
        }
    }

    #[test]
    fn round_trip_berth_command_and_events() {
        let mut buf = [0u8; 4096];

        let cmd = BerthCommand::ParseImage(ParseImage {
            pid: ProcessId(5),
            epoch: Epoch(1),
            elf_image: Capability(0xDEAD_BEEF_CAFE_BABE_0123_4567_89AB_CDEF),
        });
        assert_round_trip_and_truncation(&cmd, &mut buf);

        let parsed = BerthEvent::ImageParsed(ImageParsed {
            pid: ProcessId(5),
            epoch: Epoch(1),
            manifest: sample_manifest(
                ProgramAbi::HalosRune(RuneMode::Stackless {
                    root_frame_size: 128,
                    initial_state: 0,
                }),
                false,
            ),
        });
        assert_round_trip_and_truncation(&parsed, &mut buf);

        for reason in [
            ParseError::InvalidElf,
            ParseError::UnsupportedAbi,
            ParseError::MalformedSegments,
            ParseError::ResourceExhaustion,
            ParseError::UnsupportedDynamicLink,
            ParseError::ExecutableStackRejected,
        ] {
            let failed = BerthEvent::ParseFailed(ParseFailed {
                pid: ProcessId(5),
                epoch: Epoch(1),
                reason,
            });
            assert_round_trip_and_truncation(&failed, &mut buf);
        }
    }

    #[test]
    fn reject_invalid_discriminants_manifest() {
        let bad = 0xDEAD_BEEFu32.to_le_bytes();
        assert_eq!(
            ProgramAbi::decode_from_slice(&bad),
            Err(WireError::InvalidDiscriminant(0xDEAD_BEEF))
        );
        assert_eq!(
            RuneMode::decode_from_slice(&bad),
            Err(WireError::InvalidDiscriminant(0xDEAD_BEEF))
        );
        assert_eq!(
            SegmentPerms::decode_from_slice(&bad),
            Err(WireError::InvalidDiscriminant(0xDEAD_BEEF))
        );
        assert_eq!(
            RelocationKind::decode_from_slice(&bad),
            Err(WireError::InvalidDiscriminant(0xDEAD_BEEF))
        );
        assert_eq!(
            ParseError::decode_from_slice(&bad),
            Err(WireError::InvalidDiscriminant(0xDEAD_BEEF))
        );
        assert_eq!(
            BerthCommand::decode_from_slice(&bad),
            Err(WireError::InvalidDiscriminant(0xDEAD_BEEF))
        );
        assert_eq!(
            BerthEvent::decode_from_slice(&bad),
            Err(WireError::InvalidDiscriminant(0xDEAD_BEEF))
        );

        // Nested invalid RuneMode inside ProgramAbi::HalosRune (discriminant 1)
        let mut nested = [0u8; 8];
        nested[0..4].copy_from_slice(&1u32.to_le_bytes());
        nested[4..8].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(
            ProgramAbi::decode_from_slice(&nested),
            Err(WireError::InvalidDiscriminant(7))
        );
    }

    #[test]
    fn reject_invalid_manifest_tls_option_tag() {
        let m = ManifestBuf::new(ProcessId(1), Epoch(1), ProgramAbi::SystemVAmd64, 0x40_0000);
        let mut buf = [0u8; 256];
        let len = m.encode_to_slice(&mut buf).unwrap();
        // Last byte of a manifest with tls=None is the 0u8 Option tag.
        assert_eq!(buf[len - 1], 0);
        buf[len - 1] = 2;
        assert_eq!(
            ManifestBuf::decode_exact(&buf[..len]),
            Err(WireError::InvalidOptionTag(2))
        );
    }

    #[test]
    fn reject_count_exceeds_max_manifest() {
        let mut buf = [0u8; 256];

        // 1. ManifestBuf segment_count > MAX_SEGMENTS
        let m = ManifestBuf::new(ProcessId(1), Epoch(1), ProgramAbi::SystemVAmd64, 0x40_0000);
        let len = m.encode_to_slice(&mut buf).unwrap();
        // Layout for SystemVAmd64: pid(8) + epoch(8) + abi(4) + entry(8) = offset 28 for segment_count
        let bad_segs = (MAX_SEGMENTS as u32) + 1;
        buf[28..32].copy_from_slice(&bad_segs.to_le_bytes());
        assert_eq!(
            ManifestBuf::decode_from_slice(&buf[..len]),
            Err(WireError::CountExceedsMax {
                count: bad_segs,
                max: MAX_SEGMENTS as u32,
            })
        );

        // 2. ManifestBuf relocation_count > MAX_RELOCATIONS
        let len = m.encode_to_slice(&mut buf).unwrap();
        // With 0 segments, relocation_count is at offset 32.
        let bad_relocs = (MAX_RELOCATIONS as u32) + 1;
        buf[32..36].copy_from_slice(&bad_relocs.to_le_bytes());
        assert_eq!(
            ManifestBuf::decode_from_slice(&buf[..len]),
            Err(WireError::CountExceedsMax {
                count: bad_relocs,
                max: MAX_RELOCATIONS as u32,
            })
        );
    }
}

#[cfg(feature = "kernel-cmd")]
mod kernel_cmd_wire_tests {
    use super::manifest_wire_tests::sample_manifest;
    use super::*;
    use halos_abi::{
        EndpointId,
        privileged::{
            ActivateProcess, ConstructAddressSpace, CreateProcess, DestroyProcess, KernelCommand,
            MAX_INSTALL_CAPS, MAX_INSTALL_ENDPOINTS, ManifestBuf, ProgramAbi, RebindCapabilities,
            SuspendProcess,
        },
    };

    #[test]
    fn round_trip_all_kernel_commands() {
        let mut buf = [0u8; 4096];

        let mut create = CreateProcess::new(ProcessId(1), Epoch(1));
        create.push_cap(Capability(0x11)).unwrap();
        create.push_cap(Capability(0x22)).unwrap();
        assert_round_trip_and_truncation(&KernelCommand::CreateProcess(create), &mut buf);

        let manifest = sample_manifest(
            ProgramAbi::HalosNative {
                root_frame_size: 1024,
                initial_state: 0,
            },
            true,
        );
        let budget = ResourceBudget {
            arena_bytes: 2 << 20,
            stack_bytes: 0,
            max_regions: 24,
        };
        let mut construct = ConstructAddressSpace::new(ProcessId(1), Epoch(1), manifest, budget);
        construct.push_cap(Capability(0xAA)).unwrap();
        construct.push_cap(Capability(0xBB)).unwrap();
        construct.push_endpoint(EndpointId(7)).unwrap();
        construct.push_endpoint(EndpointId(8)).unwrap();
        assert_round_trip_and_truncation(
            &KernelCommand::ConstructAddressSpace(construct),
            &mut buf,
        );

        let activate = ActivateProcess {
            pid: ProcessId(1),
            epoch: Epoch(1),
            entry_endpoint: EndpointId(7),
        };
        assert_round_trip_and_truncation(&KernelCommand::ActivateProcess(activate), &mut buf);

        let suspend = SuspendProcess {
            pid: ProcessId(1),
            epoch: Epoch(1),
        };
        assert_round_trip_and_truncation(&KernelCommand::SuspendProcess(suspend), &mut buf);

        let destroy = DestroyProcess {
            pid: ProcessId(1),
            epoch: Epoch(1),
        };
        assert_round_trip_and_truncation(&KernelCommand::DestroyProcess(destroy), &mut buf);

        let mut rebind = RebindCapabilities::new(ProcessId(1), Epoch(2));
        rebind.push_cap(Capability(0xCC)).unwrap();
        assert_round_trip_and_truncation(&KernelCommand::RebindCapabilities(rebind), &mut buf);
    }

    #[test]
    fn reject_invalid_discriminant_and_counts_kernel_cmd() {
        let bad = 0xDEAD_BEEFu32.to_le_bytes();
        assert_eq!(
            KernelCommand::decode_from_slice(&bad),
            Err(WireError::InvalidDiscriminant(0xDEAD_BEEF))
        );

        let mut buf = [0u8; 256];
        let m = ManifestBuf::new(ProcessId(1), Epoch(1), ProgramAbi::SystemVAmd64, 0x40_0000);
        let bad_caps = (MAX_INSTALL_CAPS as u32) + 1;

        // 1. CreateProcess initial_cap_count > MAX_INSTALL_CAPS
        let create = KernelCommand::CreateProcess(CreateProcess::new(ProcessId(1), Epoch(1)));
        let len = create.encode_to_slice(&mut buf).unwrap();
        buf[20..24].copy_from_slice(&bad_caps.to_le_bytes());
        assert_eq!(
            KernelCommand::decode_from_slice(&buf[..len]),
            Err(WireError::CountExceedsMax {
                count: bad_caps,
                max: MAX_INSTALL_CAPS as u32,
            })
        );

        // 2. ConstructAddressSpace install_cap_count > MAX_INSTALL_CAPS
        let c = KernelCommand::ConstructAddressSpace(ConstructAddressSpace::new(
            ProcessId(1),
            Epoch(1),
            m,
            ResourceBudget::default(),
        ));
        let len = c.encode_to_slice(&mut buf).unwrap();
        buf[len - 8..len - 4].copy_from_slice(&bad_caps.to_le_bytes());
        assert_eq!(
            KernelCommand::decode_from_slice(&buf[..len]),
            Err(WireError::CountExceedsMax {
                count: bad_caps,
                max: MAX_INSTALL_CAPS as u32,
            })
        );

        // 3. ConstructAddressSpace ipc_endpoint_count > MAX_INSTALL_ENDPOINTS
        let len = c.encode_to_slice(&mut buf).unwrap();
        let bad_eps = (MAX_INSTALL_ENDPOINTS as u32) + 1;
        buf[len - 4..len].copy_from_slice(&bad_eps.to_le_bytes());
        assert_eq!(
            KernelCommand::decode_from_slice(&buf[..len]),
            Err(WireError::CountExceedsMax {
                count: bad_eps,
                max: MAX_INSTALL_ENDPOINTS as u32,
            })
        );

        // 4. RebindCapabilities new_cap_count > MAX_INSTALL_CAPS
        let rebind =
            KernelCommand::RebindCapabilities(RebindCapabilities::new(ProcessId(1), Epoch(1)));
        let len = rebind.encode_to_slice(&mut buf).unwrap();
        buf[20..24].copy_from_slice(&bad_caps.to_le_bytes());
        assert_eq!(
            KernelCommand::decode_from_slice(&buf[..len]),
            Err(WireError::CountExceedsMax {
                count: bad_caps,
                max: MAX_INSTALL_CAPS as u32,
            })
        );
    }
}

#[cfg(feature = "manifest")]
mod zero_stack_and_snapshot_codecs {
    use super::*;
    use halos_abi::privileged::{
        BERTH_PARSE_REQ_WIRE_SIZE, BerthEvent, BerthParseReq, DecodedBerthEvent, ImageParsed,
        ManifestBuf, ParseError, ParseFailed, ProgramAbi, Segment, SegmentPerms,
    };
    use halos_abi::syscall::{PROCESS_SNAPSHOT_WIRE_SIZE, ProcessSnapshotRecord};
    use halos_abi::{CapSlot, DomainId};

    #[test]
    fn process_snapshot_record_and_berth_parse_req_round_trip() {
        let mut buf = [0u8; 64];
        let snap = ProcessSnapshotRecord {
            pid: ProcessId(3),
            epoch: Epoch(2),
            domain: DomainId(3),
            state: 2,
            priority: 32,
            entry_endpoint: 30,
        };
        let n = snap.encode_to_slice(&mut buf).unwrap();
        assert_eq!(n, PROCESS_SNAPSHOT_WIRE_SIZE);
        assert_round_trip_and_truncation(&snap, &mut buf);

        let req = BerthParseReq {
            pid: ProcessId(9),
            epoch: Epoch(1),
            img_cap_slot: CapSlot(4),
            reply_ep_slot: 0,
            flags: 1,
        };
        let m = req.encode_to_slice(&mut buf).unwrap();
        assert_eq!(m, BERTH_PARSE_REQ_WIRE_SIZE);
        assert_round_trip_and_truncation(&req, &mut buf);
    }

    #[test]
    fn manifest_and_berth_event_decode_into_zero_stack() {
        let mut manifest = ManifestBuf::new(
            ProcessId(7),
            Epoch(2),
            ProgramAbi::HalosNative {
                root_frame_size: 64,
                initial_state: 0,
            },
            0x40_1000,
        );
        manifest
            .push_segment(Segment {
                virt_addr: 0x40_1000,
                file_size: 128,
                mem_size: 128,
                source_offset: 0,
                perms: SegmentPerms::ReadExecute,
            })
            .unwrap();

        let mut wire = [0u8; 512];
        let mlen = manifest.encode_to_slice(&mut wire).unwrap();
        let mut decoded_m =
            ManifestBuf::new(ProcessId(0), Epoch::INITIAL, ProgramAbi::SystemVAmd64, 0);
        decoded_m.decode_exact_into(&wire[..mlen]).unwrap();
        assert_eq!(decoded_m, manifest);
        assert_eq!(
            decoded_m.decode_exact_into(&wire[..mlen + 1]),
            Err(WireError::TrailingBytes(1))
        );

        let ev_ok = BerthEvent::ImageParsed(ImageParsed {
            pid: ProcessId(7),
            epoch: Epoch(2),
            manifest,
        });
        let elen = ev_ok.encode_to_slice(&mut wire).unwrap();
        let mut out_m =
            ManifestBuf::new(ProcessId(0), Epoch::INITIAL, ProgramAbi::SystemVAmd64, 0);
        assert_eq!(
            BerthEvent::decode_exact_into(&wire[..elen], &mut out_m).unwrap(),
            DecodedBerthEvent::ImageParsed {
                pid: ProcessId(7),
                epoch: Epoch(2),
            }
        );
        assert_eq!(out_m, manifest);

        let failed = ParseFailed {
            pid: ProcessId(99),
            epoch: Epoch(1),
            reason: ParseError::ResourceExhaustion,
        };
        let mut w = WireWriter::new(&mut wire);
        BerthEvent::encode_parse_failed(&mut w, &failed).unwrap();
        let flen = w.pos();
        assert_eq!(
            BerthEvent::decode_exact_into(&wire[..flen], &mut out_m).unwrap(),
            DecodedBerthEvent::ParseFailed(failed)
        );
    }
}
