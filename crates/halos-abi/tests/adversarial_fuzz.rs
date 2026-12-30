//! Zero-dependency deterministic adversarial fuzzer & canonical round-trip
//! property suite for `halos-abi` v0.6.0 (`WireCodec` + BLAKE3-sealed `BundleView::parse`).

#[path = "../../fuzz_rng.rs"]
mod fuzz_rng;

use fuzz_rng::XorShift64;
use halos_abi::privileged::{
    ActivateProcess, BerthEvent, ConstructAddressSpaceCmd, CreateProcessCmd, DecodedBerthEvent,
    DestroyProcess, KernelCommand, ManageDomainCmd, ManageDomainOp, ManifestBuf, ParseError,
    ParseFailed, ProgramAbi, RebindCapabilitiesCmd, Segment, SegmentPerms, SuspendProcess,
};
use halos_abi::{
    BUNDLE_ENTRY_SIZE, BUNDLE_HASH_DOMAIN, BUNDLE_HEADER_SIZE, BUNDLE_MAGIC, BUNDLE_VERSION,
    BundleEntry, BundleHeader, BundleKind, BundleView, CapGrantSpec, CapSlot, CapTransfer,
    CapTransferMode, DomainId, DomainPolicy, EndpointId, EpRights, Epoch, LogicActionReply,
    LogicVmStatus, ModuleId, ProcessId, RecvMeta, ResourceBudget, RestartMode, RightsAttenuation,
    SlotMutation, SlotOp, SnapshotId, TopologyAction, TopologyActionBatch, TraceCtrlCmd,
    VFS_WRITE_TRUNCATE, VfsAdminCmd, VfsRequest, VfsRequestHeader, VolumeId, WireCodec, WireWriter,
    decode_vfs_request, encode_name, encode_vfs_request, write_entry, write_header,
    FileId, MountRights,
};

fn mutate_bytes(rng: &mut XorShift64, seed: &[u8], mode: usize) -> Vec<u8> {
    match mode {
        0 => {
            let mut b = seed.to_vec();
            rng.flip_bits(&mut b, 8);
            b
        }
        1 => seed[..rng.next_usize(seed.len() + 1)].to_vec(),
        2 => {
            let mut b = seed.to_vec();
            let extra = 1 + rng.next_usize(16);
            for _ in 0..extra {
                b.push((rng.next_u64() & 0xFF) as u8);
            }
            b
        }
        _ => rng.random_bytes(256),
    }
}

fn reseal_bundle_blake3(buf: &mut [u8]) {
    if buf.len() < BUNDLE_HEADER_SIZE {
        return;
    }
    let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
    h.update(&buf[0..24]);
    h.update(&buf[BUNDLE_HEADER_SIZE..]);
    let digest = h.finalize();
    buf[24..56].copy_from_slice(&digest);
}

fn build_seed_bundle() -> Vec<u8> {
    let payload_elf = b"\x7fELF-HALOS-SEED-PAYLOAD-1234";
    let payload_unit = b"HRNEUNIT-SEED-UNIT-PAYLOAD-5678";
    let table_end = BUNDLE_HEADER_SIZE + 2 * BUNDLE_ENTRY_SIZE;
    let off0 = table_end;
    let off1 = off0 + payload_elf.len();
    let total = off1 + payload_unit.len();
    let mut buf = vec![0u8; total];

    let hdr = BundleHeader {
        magic: BUNDLE_MAGIC,
        version: BUNDLE_VERSION,
        entry_count: 2,
        total_size: total as u64,
        bundle_blake3: [0u8; 32],
    };
    let e0 = BundleEntry {
        name: encode_name("seed.elf").unwrap(),
        kind: BundleKind::ElfImage,
        offset: off0 as u64,
        len: payload_elf.len() as u64,
        entry_blake3: halos_hash::hash(payload_elf),
    };
    let e1 = BundleEntry {
        name: encode_name("policy.unit").unwrap(),
        kind: BundleKind::RuneUnit,
        offset: off1 as u64,
        len: payload_unit.len() as u64,
        entry_blake3: halos_hash::hash(payload_unit),
    };
    write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
    write_entry(
        &mut buf[BUNDLE_HEADER_SIZE..BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE],
        &e0,
    )
    .unwrap();
    write_entry(&mut buf[BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE..table_end], &e1).unwrap();
    buf[off0..off1].copy_from_slice(payload_elf);
    buf[off1..total].copy_from_slice(payload_unit);
    reseal_bundle_blake3(&mut buf);
    buf
}

fn build_seed_manifest() -> ManifestBuf {
    let mut m = ManifestBuf::new(
        ProcessId::new(3).unwrap(),
        Epoch::new(1).unwrap(),
        ProgramAbi::halos_native_stackless(64, 0, [0x5A; 32]),
        0x0040_1000,
    );
    m.set_cspace_layout(&halos_abi::CSpaceLayout::heap_only());
    m.load_bias = 0x0010_0000;
    m.push_segment(Segment {
        virt_addr: 0x0040_1000,
        file_size: 0x100,
        mem_size: 0x100,
        source_offset: 0x100,
        perms: SegmentPerms::ReadExecute,
    })
    .unwrap();
    m.push_segment(Segment {
        virt_addr: 0x0040_2000,
        file_size: 0x40,
        mem_size: 0x100,
        source_offset: 0x200,
        perms: SegmentPerms::RelRo,
    })
    .unwrap();
    m
}

#[test]
fn fuzz_abi_wire_codecs_and_bundle_5000_cases() {
    #[cfg(miri)]
    const CASES: usize = 64;
    #[cfg(not(miri))]
    const CASES: usize = 5_000;

    let mut rng = XorShift64(0xAB10_C0DE_0600_F022);
    let mut enc_buf = [0u8; 8192];

    let pid = ProcessId::new(3).unwrap();
    let epoch1 = Epoch::new(1).unwrap();
    let epoch2 = Epoch::new(2).unwrap();
    let dom = DomainId::new(2).unwrap();

    let seed_manifest = build_seed_manifest();
    let mut construct_cmd = ConstructAddressSpaceCmd::new(
        pid,
        epoch1,
        CapSlot(4),
        seed_manifest,
        ResourceBudget {
            arena_bytes: 65_536,
            stack_bytes: 0,
            max_regions: 8,
            poll_quota_tsc: 2_000_000,
        },
    );
    construct_cmd
        .push_mutation(SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: EndpointId::new(30).unwrap(),
                rights: EpRights::SendRecv,
            }),
        })
        .unwrap();

    let mut rebind_cmd = RebindCapabilitiesCmd::new(pid, epoch2);
    rebind_cmd
        .push_mutation(SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                module_id: ModuleId::new(7).unwrap(),
            }),
        })
        .unwrap();

    let mut kc_seeds = Vec::new();
    for cmd in [
        KernelCommand::CreateProcess(CreateProcessCmd::new(pid, epoch1, dom, 8)),
        KernelCommand::ConstructAddressSpace(construct_cmd),
        KernelCommand::ActivateProcess(ActivateProcess {
            pid,
            epoch: epoch1,
            entry_endpoint: Some(EndpointId::new(30).unwrap()),
        }),
        KernelCommand::SuspendProcess(SuspendProcess { pid, epoch: epoch1 }),
        KernelCommand::DestroyProcess(DestroyProcess { pid, epoch: epoch1 }),
        KernelCommand::RebindCapabilities(rebind_cmd),
        KernelCommand::ManageDomain(ManageDomainCmd {
            op: ManageDomainOp::Register {
                domain: dom,
                policy: DomainPolicy::BERTH_ZERO_PRIVILEGE,
            },
        }),
    ] {
        let n = cmd.encode_to_slice(&mut enc_buf).unwrap();
        kc_seeds.push(enc_buf[..n].to_vec());
    }

    let berth_seeds = [
        {
            let mut w = WireWriter::new(&mut enc_buf);
            BerthEvent::encode_parse_failed(
                &mut w,
                &ParseFailed {
                    pid: ProcessId::new(9).unwrap(),
                    epoch: epoch2,
                    reason: ParseError::TextRelocationForbidden,
                },
            )
            .unwrap();
            w.written().to_vec()
        },
        {
            let mut w = WireWriter::new(&mut enc_buf);
            w.write_u32(0).unwrap();
            pid.encode(&mut w).unwrap();
            epoch1.encode(&mut w).unwrap();
            seed_manifest.encode(&mut w).unwrap();
            w.written().to_vec()
        },
    ];

    let logic_seed = {
        let mut batch = TopologyActionBatch::empty();
        batch
            .push(TopologyAction::RestartProcess {
                target: ProcessId::new(5).unwrap(),
                mode: RestartMode::RehydrateIfAvailable,
                reason_hint: 0x5002,
            })
            .unwrap();
        let reply = LogicActionReply {
            vm_status: LogicVmStatus::Ok,
            fuel_remaining: 9_500,
            batch,
        };
        let n = reply.encode_to_slice(&mut enc_buf).unwrap();
        enc_buf[..n].to_vec()
    };

    let xfer_seed = {
        let xfer = CapTransfer {
            src_slot: CapSlot(2),
            mode: CapTransferMode::LeaseUntilReply {
                reply_ep_slot: CapSlot(1),
                dst_lease_slot: CapSlot(5),
            },
            attenuate_rights: RightsAttenuation::ImageRead,
        };
        let n = xfer.encode_to_slice(&mut enc_buf).unwrap();
        enc_buf[..n].to_vec()
    };

    let vfs_seeds = [
        VfsRequest {
            header: VfsRequestHeader::WriteFileRange {
                cap_slot: CapSlot(3),
                file_id: FileId(42),
                offset: 0,
                flags: VFS_WRITE_TRUNCATE,
                data_len: 16,
            },
            data: b"0123456789abcdef",
        },
        VfsRequest {
            header: VfsRequestHeader::ReadFileRange {
                cap_slot: CapSlot(3),
                file_id: FileId(42),
                offset: 0,
                max_len: 4096,
            },
            data: &[],
        },
        VfsRequest {
            header: VfsRequestHeader::CreateSnapshot {
                cap_slot: CapSlot(3),
                snap_id: SnapshotId(1),
            },
            data: &[],
        },
        VfsRequest {
            header: VfsRequestHeader::Checkpoint {
                cap_slot: CapSlot(3),
            },
            data: &[],
        },
    ]
    .iter()
    .map(|req| {
        let n = encode_vfs_request(req, &mut enc_buf).unwrap();
        enc_buf[..n].to_vec()
    })
    .collect::<Vec<_>>();

    let vfs_admin_seed = {
        let cmd = VfsAdminCmd::RegisterMountGrant {
            client_pid: ProcessId::new(7).unwrap(),
            client_domain: DomainId::new(2).unwrap(),
            client_epoch: Epoch::INITIAL,
            cap_slot: CapSlot(4),
            volume_id: VolumeId::new(100).unwrap(),
            volume_epoch: Epoch::INITIAL,
            rights: MountRights::ReadWrite,
        };
        let n = cmd.encode_to_slice(&mut enc_buf).unwrap();
        enc_buf[..n].to_vec()
    };

    let trace_ctrl_seed = {
        let cmd = TraceCtrlCmd::SetProviderMask {
            provider_mask: 0x00FF,
        };
        let n = cmd.encode_to_slice(&mut enc_buf).unwrap();
        enc_buf[..n].to_vec()
    };

    let bundle_seed = build_seed_bundle();
    let mut reenc = [0u8; 8192];
    let mut manifest_scratch = build_seed_manifest();

    for i in 0..CASES {
        let mode = i % 4;

        let kc_in = mutate_bytes(&mut rng, &kc_seeds[i % kc_seeds.len()], mode);
        if let Ok(decoded) = KernelCommand::decode_exact(&kc_in) {
            let n = decoded.encode_to_slice(&mut reenc).unwrap();
            assert_eq!(&reenc[..n], kc_in.as_slice());
        }

        let b_in = mutate_bytes(&mut rng, &berth_seeds[i % berth_seeds.len()], mode);
        if let Ok(ev) = BerthEvent::decode_exact_into(&b_in, &mut manifest_scratch) {
            let mut w = WireWriter::new(&mut reenc);
            match ev {
                DecodedBerthEvent::ImageParsed { pid, epoch } => {
                    w.write_u32(0).unwrap();
                    pid.encode(&mut w).unwrap();
                    epoch.encode(&mut w).unwrap();
                    manifest_scratch.encode(&mut w).unwrap();
                }
                DecodedBerthEvent::ParseFailed(pf) => {
                    BerthEvent::encode_parse_failed(&mut w, &pf).unwrap();
                }
            }
            assert_eq!(w.written(), b_in.as_slice());
        }

        let l_in = mutate_bytes(&mut rng, &logic_seed, mode);
        if let Ok(decoded) = LogicActionReply::decode_exact(&l_in) {
            let n = decoded.encode_to_slice(&mut reenc).unwrap();
            assert_eq!(&reenc[..n], l_in.as_slice());
        }

        let x_in = mutate_bytes(&mut rng, &xfer_seed, mode);
        if let Ok(decoded) = CapTransfer::decode_exact(&x_in) {
            let n = decoded.encode_to_slice(&mut reenc).unwrap();
            assert_eq!(&reenc[..n], x_in.as_slice());
        }

        let r_in = rng.random_bytes(48);
        if let Ok(decoded) = RecvMeta::decode_exact(&r_in) {
            let n = decoded.encode_to_slice(&mut reenc).unwrap();
            assert_eq!(&reenc[..n], r_in.as_slice());
        }

        let v_in = mutate_bytes(&mut rng, &vfs_seeds[i % vfs_seeds.len()], mode);
        if let Ok(decoded) = decode_vfs_request(&v_in) {
            let n = encode_vfs_request(&decoded, &mut reenc).unwrap();
            assert_eq!(&reenc[..n], v_in.as_slice());
        }

        let va_in = mutate_bytes(&mut rng, &vfs_admin_seed, mode);
        if let Ok(decoded) = VfsAdminCmd::decode_exact(&va_in) {
            let n = decoded.encode_to_slice(&mut reenc).unwrap();
            assert_eq!(&reenc[..n], va_in.as_slice());
        }

        let tc_in = mutate_bytes(&mut rng, &trace_ctrl_seed, mode);
        if let Ok(decoded) = TraceCtrlCmd::decode_exact(&tc_in) {
            let n = decoded.encode_to_slice(&mut reenc).unwrap();
            assert_eq!(&reenc[..n], tc_in.as_slice());
        }

        let mut bun_in = mutate_bytes(&mut rng, &bundle_seed, mode);
        if i % 3 == 0 {
            reseal_bundle_blake3(&mut bun_in);
        }
        let _ = BundleView::parse(&bun_in);
    }
}
