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
    let Ok(name0) = encode_name("seed.elf") else { panic!("name0"); };
    let Ok(name1) = encode_name("policy.unit") else { panic!("name1"); };
    let e0 = BundleEntry {
        name: name0,
        kind: BundleKind::ElfImage,
        offset: off0 as u64,
        len: payload_elf.len() as u64,
        entry_blake3: halos_hash::hash(payload_elf),
    };
    let e1 = BundleEntry {
        name: name1,
        kind: BundleKind::RuneUnit,
        offset: off1 as u64,
        len: payload_unit.len() as u64,
        entry_blake3: halos_hash::hash(payload_unit),
    };
    assert!(write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).is_ok());
    assert!(write_entry(
        &mut buf[BUNDLE_HEADER_SIZE..BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE],
        &e0,
    )
    .is_ok());
    assert!(write_entry(&mut buf[BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE..table_end], &e1).is_ok());
    buf[off0..off1].copy_from_slice(payload_elf);
    buf[off1..total].copy_from_slice(payload_unit);
    reseal_bundle_blake3(&mut buf);
    buf
}

fn build_seed_manifest() -> ManifestBuf {
    let Some(pid3) = ProcessId::new(3) else { panic!("pid"); };
    let Some(ep1) = Epoch::new(1) else { panic!("ep"); };
    let mut m = ManifestBuf::new(
        pid3,
        ep1,
        ProgramAbi::halos_native_stackless(64, 0, [0x5A; 32]),
        0x0040_1000,
    );
    m.set_cspace_layout(&halos_abi::CSpaceLayout::heap_only());
    m.load_bias = 0x0010_0000;
    assert!(m
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 0x100,
            mem_size: 0x100,
            source_offset: 0x100,
            perms: SegmentPerms::ReadExecute,
        })
        .is_ok());
    assert!(m
        .push_segment(Segment {
            virt_addr: 0x0040_2000,
            file_size: 0x40,
            mem_size: 0x100,
            source_offset: 0x200,
            perms: SegmentPerms::RelRo,
        })
        .is_ok());
    m
}

struct FuzzSeeds {
    kc: Vec<Vec<u8>>,
    berth: [Vec<u8>; 2],
    logic: Vec<u8>,
    xfer: Vec<u8>,
    vfs: Vec<Vec<u8>>,
    vfs_admin: Vec<u8>,
    trace_ctrl: Vec<u8>,
    bundle: Vec<u8>,
}

fn build_kc_and_berth_seeds(enc_buf: &mut [u8]) -> (Vec<Vec<u8>>, [Vec<u8>; 2]) {
    let Some(pid) = ProcessId::new(3) else { panic!("pid"); };
    let Some(epoch1) = Epoch::new(1) else { panic!("ep1"); };
    let Some(epoch2) = Epoch::new(2) else { panic!("ep2"); };
    let Some(dom) = DomainId::new(2) else { panic!("dom"); };
    let Some(ep30) = EndpointId::new(30) else { panic!("ep30"); };
    let Some(mod7) = ModuleId::new(7) else { panic!("mod7"); };
    let Some(pid9) = ProcessId::new(9) else { panic!("pid9"); };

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
    assert!(construct_cmd
        .push_mutation(SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: ep30,
                rights: EpRights::SendRecv,
            }),
        })
        .is_ok());

    let mut rebind_cmd = RebindCapabilitiesCmd::new(pid, epoch2);
    assert!(rebind_cmd
        .push_mutation(SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id: mod7 }),
        })
        .is_ok());

    let cmds = vec![
        KernelCommand::CreateProcess(CreateProcessCmd::new(pid, epoch1, dom, 8)),
        KernelCommand::ConstructAddressSpace(construct_cmd),
        KernelCommand::ActivateProcess(ActivateProcess {
            pid,
            epoch: epoch1,
            entry_endpoint: Some(ep30),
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
    ];
    let mut kc_seeds = Vec::new();
    for cmd in cmds {
        let Ok(n) = cmd.encode_to_slice(enc_buf) else { panic!("encode cmd"); };
        kc_seeds.push(enc_buf[..n].to_vec());
    }

    let berth_0 = {
        let mut w = WireWriter::new(enc_buf);
        assert!(BerthEvent::encode_parse_failed(
            &mut w,
            &ParseFailed {
                pid: pid9,
                epoch: epoch2,
                reason: ParseError::TextRelocationForbidden,
            },
        )
        .is_ok());
        w.written().to_vec()
    };
    let berth_1 = {
        let mut w = WireWriter::new(enc_buf);
        assert!(w.write_u32(0).is_ok());
        assert!(pid.encode(&mut w).is_ok());
        assert!(epoch1.encode(&mut w).is_ok());
        assert!(seed_manifest.encode(&mut w).is_ok());
        w.written().to_vec()
    };
    (kc_seeds, [berth_0, berth_1])
}

fn build_vfs_fuzz_seeds(enc_buf: &mut [u8]) -> Vec<Vec<u8>> {
    [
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
        let Ok(n) = encode_vfs_request(req, enc_buf) else { panic!("vfs"); };
        enc_buf[..n].to_vec()
    })
    .collect()
}

fn build_all_fuzz_seeds() -> FuzzSeeds {
    let mut enc_buf = [0u8; 8192];
    let (kc, berth) = build_kc_and_berth_seeds(&mut enc_buf);

    let Some(pid5) = ProcessId::new(5) else { panic!("pid5"); };
    let Some(pid7) = ProcessId::new(7) else { panic!("pid7"); };
    let Some(dom2) = DomainId::new(2) else { panic!("dom2"); };
    let Some(vol100) = VolumeId::new(100) else { panic!("vol100"); };

    let logic = {
        let mut batch = TopologyActionBatch::empty();
        assert!(batch
            .push(TopologyAction::RestartProcess {
                target: pid5,
                mode: RestartMode::RehydrateIfAvailable,
                reason_hint: 0x5002,
            })
            .is_ok());
        let reply = LogicActionReply {
            vm_status: LogicVmStatus::Ok,
            fuel_remaining: 9_500,
            batch,
        };
        let Ok(n) = reply.encode_to_slice(&mut enc_buf) else { panic!("logic"); };
        enc_buf[..n].to_vec()
    };

    let xfer = {
        let x = CapTransfer {
            src_slot: CapSlot(2),
            mode: CapTransferMode::LeaseUntilReply {
                reply_ep_slot: CapSlot(1),
                dst_lease_slot: CapSlot(5),
            },
            attenuate_rights: RightsAttenuation::ImageRead,
        };
        let Ok(n) = x.encode_to_slice(&mut enc_buf) else { panic!("xfer"); };
        enc_buf[..n].to_vec()
    };

    let vfs = build_vfs_fuzz_seeds(&mut enc_buf);

    let vfs_admin = {
        let cmd = VfsAdminCmd::RegisterMountGrant {
            client_pid: pid7,
            client_domain: dom2,
            client_epoch: Epoch::INITIAL,
            cap_slot: CapSlot(4),
            volume_id: vol100,
            volume_epoch: Epoch::INITIAL,
            rights: MountRights::ReadWrite,
        };
        let Ok(n) = cmd.encode_to_slice(&mut enc_buf) else { panic!("vfs_admin"); };
        enc_buf[..n].to_vec()
    };

    let trace_ctrl = {
        let cmd = TraceCtrlCmd::SetProviderMask {
            provider_mask: 0x00FF,
        };
        let Ok(n) = cmd.encode_to_slice(&mut enc_buf) else { panic!("trace_ctrl"); };
        enc_buf[..n].to_vec()
    };

    FuzzSeeds {
        kc,
        berth,
        logic,
        xfer,
        vfs,
        vfs_admin,
        trace_ctrl,
        bundle: build_seed_bundle(),
    }
}

#[test]
fn fuzz_abi_wire_codecs_and_bundle_5000_cases() {
    #[cfg(miri)]
    const CASES: usize = 64;
    #[cfg(not(miri))]
    const CASES: usize = 5_000;

    let mut rng = XorShift64(0xAB10_C0DE_0600_F022);
    let seeds = build_all_fuzz_seeds();
    let mut reenc = [0u8; 8192];
    let mut manifest_scratch = build_seed_manifest();

    for i in 0..CASES {
        let mode = i % 4;

        let kc_in = mutate_bytes(&mut rng, &seeds.kc[i % seeds.kc.len()], mode);
        if let Ok(decoded) = KernelCommand::decode_exact(&kc_in) {
            let n = decoded.encode_to_slice(&mut reenc).unwrap();
            assert_eq!(&reenc[..n], kc_in.as_slice());
        }

        let b_in = mutate_bytes(&mut rng, &seeds.berth[i % seeds.berth.len()], mode);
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

        let l_in = mutate_bytes(&mut rng, &seeds.logic, mode);
        if let Ok(decoded) = LogicActionReply::decode_exact(&l_in) {
            let n = decoded.encode_to_slice(&mut reenc).unwrap();
            assert_eq!(&reenc[..n], l_in.as_slice());
        }

        let x_in = mutate_bytes(&mut rng, &seeds.xfer, mode);
        if let Ok(decoded) = CapTransfer::decode_exact(&x_in) {
            let n = decoded.encode_to_slice(&mut reenc).unwrap();
            assert_eq!(&reenc[..n], x_in.as_slice());
        }

        let r_in = rng.random_bytes(48);
        if let Ok(decoded) = RecvMeta::decode_exact(&r_in) {
            let n = decoded.encode_to_slice(&mut reenc).unwrap();
            assert_eq!(&reenc[..n], r_in.as_slice());
        }

        let vfs_in = mutate_bytes(&mut rng, &seeds.vfs[i % seeds.vfs.len()], mode);
        if let Ok(decoded) = decode_vfs_request(&vfs_in) {
            let n = encode_vfs_request(&decoded, &mut reenc).unwrap();
            assert_eq!(&reenc[..n], vfs_in.as_slice());
        }

        let admin_in = mutate_bytes(&mut rng, &seeds.vfs_admin, mode);
        if let Ok(decoded) = VfsAdminCmd::decode_exact(&admin_in) {
            let n = decoded.encode_to_slice(&mut reenc).unwrap();
            assert_eq!(&reenc[..n], admin_in.as_slice());
        }

        let tc_in = mutate_bytes(&mut rng, &seeds.trace_ctrl, mode);
        if let Ok(decoded) = TraceCtrlCmd::decode_exact(&tc_in) {
            let n = decoded.encode_to_slice(&mut reenc).unwrap();
            assert_eq!(&reenc[..n], tc_in.as_slice());
        }

        let mut bun_in = mutate_bytes(&mut rng, &seeds.bundle, mode);
        if i % 3 == 0 {
            reseal_bundle_blake3(&mut bun_in);
        }
        let _parsed = BundleView::parse(&bun_in);
    }
}
