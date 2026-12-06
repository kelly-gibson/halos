//! Zero-dependency deterministic adversarial fuzzer & canonical round-trip
//! property suite for `halos-abi` (`WireCodec` + BLAKE3-sealed `BundleView::parse`).
//!
//! Feeds 5,000 mutated / truncated / hostile byte streams into:
//! - `KernelCommand::decode_exact` (including `ConstructAddressSpace` & `RebindCapabilities`)
//! - `BerthEvent::decode_exact_into` (both `ImageParsed` & `ParseFailed`)
//! - `LogicDecisionReply::decode_exact`
//! - `VfsClientCmd::decode_exact`
//! - `BundleView::parse` (real BLAKE3-sealed multi-entry `HALOS_BUNDLE` + re-sealed mutations)
//!
//! Verifying zero panics and exact canonical decode -> re-encode byte equality
//! on every `Ok` result.

#[path = "../../fuzz_rng.rs"]
mod fuzz_rng;

use fuzz_rng::XorShift64;
use halos_abi::privileged::{
    ActivateProcess, BerthEvent, ConstructAddressSpace, CreateProcess, DecodedBerthEvent,
    DestroyProcess, KernelCommand, ManifestBuf, ParseError, ParseFailed, ProgramAbi,
    RebindCapabilities, Segment, SegmentPerms, SuspendProcess,
};
use halos_abi::{
    BUNDLE_ENTRY_SIZE, BUNDLE_HASH_DOMAIN, BUNDLE_HEADER_SIZE, BUNDLE_MAGIC, BUNDLE_VERSION,
    BundleEntry, BundleHeader, BundleKind, BundleView, CapSlot, Capability, Decision, EndpointId,
    Epoch, LogicDecisionReply, LogicProposal, LogicProposalKind, LogicVmStatus, ProcessId,
    ResourceBudget, VFS_FILE_BLOCK_SIZE, VfsClientCmd, WireCodec, WireWriter, encode_name,
    write_entry, write_header,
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
        ProcessId(3),
        Epoch(1),
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
        0x0040_1000,
    );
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
        perms: SegmentPerms::ReadWrite,
    })
    .unwrap();
    m
}

#[test]
fn fuzz_abi_wire_codecs_and_bundle_5000_cases() {
    let mut rng = XorShift64(0xAB10_C0DE_0500_F022);
    let mut enc_buf = [0u8; 8192];

    let seed_manifest = build_seed_manifest();
    let mut construct_cmd = ConstructAddressSpace::new(
        ProcessId(3),
        Epoch(1),
        seed_manifest,
        ResourceBudget {
            arena_bytes: 65_536,
            stack_bytes: 0,
            max_regions: 8,
        },
    );
    construct_cmd
        .push_cap(Capability(0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF01))
        .unwrap();
    construct_cmd.push_endpoint(EndpointId(30)).unwrap();

    let mut rebind_cmd = RebindCapabilities::new(ProcessId(3), Epoch(2));
    rebind_cmd
        .push_cap(Capability(0xCAFE_BABE_DEAD_BEEF_0123_4567_89AB_CDEF))
        .unwrap();

    // Canonical valid seeds covering ALL KernelCommand variants (including Construct & Rebind).
    let mut kc_seeds = Vec::new();
    for cmd in [
        KernelCommand::CreateProcess(CreateProcess::new(ProcessId(3), Epoch(1))),
        KernelCommand::ConstructAddressSpace(construct_cmd),
        KernelCommand::ActivateProcess(ActivateProcess {
            pid: ProcessId(3),
            epoch: Epoch(1),
            entry_endpoint: EndpointId(30),
        }),
        KernelCommand::SuspendProcess(SuspendProcess {
            pid: ProcessId(3),
            epoch: Epoch(1),
        }),
        KernelCommand::DestroyProcess(DestroyProcess {
            pid: ProcessId(3),
            epoch: Epoch(1),
        }),
        KernelCommand::RebindCapabilities(rebind_cmd),
    ] {
        let n = cmd.encode_to_slice(&mut enc_buf).unwrap();
        kc_seeds.push(enc_buf[..n].to_vec());
    }

    // Both BerthEvent variants: ParseFailed AND ImageParsed!
    let berth_seeds = [
        {
            let mut w = WireWriter::new(&mut enc_buf);
            BerthEvent::encode_parse_failed(
                &mut w,
                &ParseFailed {
                    pid: ProcessId(9),
                    epoch: Epoch(2),
                    reason: ParseError::MalformedSegments,
                },
            )
            .unwrap();
            w.written().to_vec()
        },
        {
            let mut w = WireWriter::new(&mut enc_buf);
            w.write_u32(0).unwrap();
            ProcessId(3).encode(&mut w).unwrap();
            Epoch(1).encode(&mut w).unwrap();
            seed_manifest.encode(&mut w).unwrap();
            w.written().to_vec()
        },
    ];

    let logic_seed = {
        let reply = LogicDecisionReply::new(
            LogicVmStatus::Ok,
            Decision::Restart {
                pid: ProcessId(5),
                reason: 0x5002,
            },
            9_500,
            false,
            &[LogicProposal {
                kind: LogicProposalKind::Restart,
                target_pid: ProcessId(5),
                reason_hint: 0x5002,
            }],
        );
        let n = reply.encode_to_slice(&mut enc_buf).unwrap();
        enc_buf[..n].to_vec()
    };

    let vfs_seeds = [
        VfsClientCmd::InitOrRecover,
        VfsClientCmd::WriteFile {
            file_id: 42,
            data: [0x42; VFS_FILE_BLOCK_SIZE],
        },
        VfsClientCmd::ReadFile { file_id: 42 },
        VfsClientCmd::CreateSnapshot { snap_id: 1 },
        VfsClientCmd::RebindBlockDriver {
            blk_req_slot: CapSlot(5),
            blk_reply_slot: CapSlot(6),
        },
    ]
    .iter()
    .map(|cmd| {
        let n = cmd.encode_to_slice(&mut enc_buf).unwrap();
        enc_buf[..n].to_vec()
    })
    .collect::<Vec<_>>();

    let bundle_seed = build_seed_bundle();
    // Sanity-check real BLAKE3-sealed seed bundle parses and matches digests.
    {
        let view = BundleView::parse(&bundle_seed).expect("seed bundle valid");
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&bundle_seed[0..24]);
        h.update(&bundle_seed[BUNDLE_HEADER_SIZE..]);
        assert_eq!(h.finalize(), view.header().bundle_blake3);
        for e in view.entries() {
            assert_eq!(halos_hash::hash(view.entry_data(e)), e.entry_blake3);
        }
    }

    let mut manifest_scratch = ManifestBuf::new(ProcessId(0), Epoch(0), ProgramAbi::SystemVAmd64, 0);
    let mut reenc = [0u8; 8192];

    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    // 5,000 deterministic adversarial cases across all 5 parsers (1,000 each).
    for iter in 0..5_000usize {
        let mode = rng.next_usize(4);
        match iter % 5 {
            0 => {
                let seed = &kc_seeds[rng.next_usize(kc_seeds.len())];
                let data = mutate_bytes(&mut rng, seed, mode);
                match KernelCommand::decode_exact(&data) {
                    Ok(decoded) => {
                        let n = decoded.encode_to_slice(&mut reenc).expect("reencode");
                        assert_eq!(&reenc[..n], data.as_slice(), "KernelCommand non-canonical");
                        ok_count += 1;
                    }
                    Err(_) => err_count += 1,
                }
            }
            1 => {
                let seed = &berth_seeds[rng.next_usize(berth_seeds.len())];
                let data = mutate_bytes(&mut rng, seed, mode);
                match BerthEvent::decode_exact_into(&data, &mut manifest_scratch) {
                    Ok(DecodedBerthEvent::ParseFailed(pf)) => {
                        let mut w = WireWriter::new(&mut reenc);
                        BerthEvent::encode_parse_failed(&mut w, &pf).expect("reencode");
                        assert_eq!(w.written(), data.as_slice(), "BerthEvent non-canonical");
                        ok_count += 1;
                    }
                    Ok(DecodedBerthEvent::ImageParsed { pid, epoch }) => {
                        let mut w = WireWriter::new(&mut reenc);
                        w.write_u32(0).unwrap();
                        pid.encode(&mut w).unwrap();
                        epoch.encode(&mut w).unwrap();
                        manifest_scratch.encode(&mut w).unwrap();
                        assert_eq!(w.written(), data.as_slice(), "BerthEvent non-canonical");
                        ok_count += 1;
                    }
                    Err(_) => err_count += 1,
                }
            }
            2 => {
                let data = mutate_bytes(&mut rng, &logic_seed, mode);
                match LogicDecisionReply::decode_exact(&data) {
                    Ok(decoded) => {
                        let n = decoded.encode_to_slice(&mut reenc).expect("reencode");
                        assert_eq!(
                            &reenc[..n],
                            data.as_slice(),
                            "LogicDecisionReply non-canonical"
                        );
                        ok_count += 1;
                    }
                    Err(_) => err_count += 1,
                }
            }
            3 => {
                let seed = &vfs_seeds[rng.next_usize(vfs_seeds.len())];
                let data = mutate_bytes(&mut rng, seed, mode);
                match VfsClientCmd::decode_exact(&data) {
                    Ok(decoded) => {
                        let n = decoded.encode_to_slice(&mut reenc).expect("reencode");
                        assert_eq!(&reenc[..n], data.as_slice(), "VfsClientCmd non-canonical");
                        ok_count += 1;
                    }
                    Err(_) => err_count += 1,
                }
            }
            _ => {
                let mut data = mutate_bytes(&mut rng, &bundle_seed, mode);
                if mode == 0 && data.len() >= BUNDLE_HEADER_SIZE {
                    // Re-seal whole-bundle BLAKE3 on half of header/entry mutations to test deep parsing!
                    reseal_bundle_blake3(&mut data);
                }
                match BundleView::parse(&data) {
                    Ok(view) => {
                        assert_eq!(view.raw_bytes().len() as u64, view.header().total_size);
                        let mut hdr_reenc = [0u8; BUNDLE_HEADER_SIZE];
                        write_header(&mut hdr_reenc, view.header()).unwrap();
                        assert_eq!(&hdr_reenc, &data[..BUNDLE_HEADER_SIZE]);
                        for (idx, entry) in view.entries().iter().enumerate() {
                            assert!(entry.name_str().is_ok());
                            let mut ent_reenc = [0u8; BUNDLE_ENTRY_SIZE];
                            write_entry(&mut ent_reenc, entry).unwrap();
                            let off = BUNDLE_HEADER_SIZE + idx * BUNDLE_ENTRY_SIZE;
                            assert_eq!(&ent_reenc, &data[off..off + BUNDLE_ENTRY_SIZE]);
                            let _ = view.entry_data(entry);
                        }
                        ok_count += 1;
                    }
                    Err(_) => err_count += 1,
                }
            }
        }
    }

    assert_eq!(ok_count + err_count, 5_000);
    assert!(ok_count > 0, "expected some valid canonical mutations");
    assert!(err_count > 1_000, "expected hostile wire inputs to fail");
}
