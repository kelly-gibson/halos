//! Zero-dependency deterministic adversarial fuzzer & property suite for
//! `halos-berth` (ELF64-to-Manifest parser, v0.6-M3 `.note.halos` v2).

#[path = "../../fuzz_rng.rs"]
mod fuzz_rng;

use fuzz_rng::XorShift64;
use halos_abi::cap::CSpaceSlotSpec;
use halos_abi::memory::{HalosAbiDescV2, ProgramAbi, RuntimeSubstrate};
use halos_abi::privileged::{MAX_SEGMENTS, ManifestBuf, ParseError, SegmentPerms};
use halos_abi::{
    Epoch, FRAME_SIZE, HALOS_ELF_OSABI, HALOS_NOTE_TYPE_ABI_V2, HALOS_NOTE_TYPE_CSPACE_SCHEMA,
    ProcessId,
};
use halos_berth::{DEFAULT_STACK_PAGES, USER_VA_LIMIT, parse_elf64_into, parse_image_to_wire};

fn put_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

/// Construct a valid stackful ELF64 image with RX code, RW data (split by `PT_GNU_RELRO`),
/// `.note.halos` v2 (`0x4841_0002` + `0x4841_0003`), `PT_TLS`, and a real `SHT_RELA` section.
fn build_seed_elf64() -> Vec<u8> {
    let mut img = vec![0u8; 0x3000];

    // ELF64 Header (64 bytes)
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[7] = HALOS_ELF_OSABI;
    put_u16(&mut img, 16, 2); // ET_EXEC
    put_u16(&mut img, 18, 62); // EM_X86_64
    put_u32(&mut img, 20, 1); // EV_CURRENT
    put_u64(&mut img, 24, 0x0040_1200); // e_entry
    put_u64(&mut img, 32, 64); // e_phoff
    put_u64(&mut img, 40, 0x500); // e_shoff
    put_u16(&mut img, 52, 64);
    put_u16(&mut img, 54, 56);
    put_u16(&mut img, 56, 5); // RX, RW, PT_NOTE, PT_TLS, PT_GNU_RELRO
    put_u16(&mut img, 58, 64);
    put_u16(&mut img, 60, 2);

    // PHDR 0: PT_LOAD RX @ 0x401200
    let p0 = 64;
    put_u32(&mut img, p0, 1);
    put_u32(&mut img, p0 + 4, 5);
    put_u64(&mut img, p0 + 8, 0x200);
    put_u64(&mut img, p0 + 16, 0x0040_1200);
    put_u64(&mut img, p0 + 32, 0x100);
    put_u64(&mut img, p0 + 40, 0x100);
    put_u64(&mut img, p0 + 48, 0x1000);

    // PHDR 1: PT_LOAD RW @ 0x402000
    let p1 = 64 + 56;
    put_u32(&mut img, p1, 1);
    put_u32(&mut img, p1 + 4, 6);
    put_u64(&mut img, p1 + 8, 0x1000);
    put_u64(&mut img, p1 + 16, 0x0040_2000);
    put_u64(&mut img, p1 + 32, 0x1200);
    put_u64(&mut img, p1 + 40, 0x1400);
    put_u64(&mut img, p1 + 48, 0x1000);

    // PHDR 2: PT_NOTE `.note.halos` v2 @ file_off=0x380, size = 64 + 24 = 88 bytes
    let p2 = 64 + 112;
    put_u32(&mut img, p2, 4);
    put_u32(&mut img, p2 + 4, 4);
    put_u64(&mut img, p2 + 8, 0x380);
    put_u64(&mut img, p2 + 16, 0x0040_4000);
    put_u64(&mut img, p2 + 32, 88);
    put_u64(&mut img, p2 + 40, 88);
    put_u64(&mut img, p2 + 48, 4);

    // PHDR 3: PT_TLS @ file_off=0x440
    let p3 = 64 + 168;
    put_u32(&mut img, p3, 7);
    put_u32(&mut img, p3 + 4, 4);
    put_u64(&mut img, p3 + 8, 0x440);
    put_u64(&mut img, p3 + 16, 0x0040_5000);
    put_u64(&mut img, p3 + 32, 16);
    put_u64(&mut img, p3 + 40, 32);
    put_u64(&mut img, p3 + 48, 16);
    img[0x440..0x450].copy_from_slice(&[0xAB; 16]);

    // PHDR 4: PT_GNU_RELRO
    let p4 = 64 + 224;
    put_u32(&mut img, p4, 0x6474_E552);
    put_u32(&mut img, p4 + 4, 4);
    put_u64(&mut img, p4 + 8, 0x1000);
    put_u64(&mut img, p4 + 16, 0x0040_2000);
    put_u64(&mut img, p4 + 32, 0x1000);
    put_u64(&mut img, p4 + 40, 0x1000);
    put_u64(&mut img, p4 + 48, 1);

    // Note 1 at 0x380: ABI v2 (HalosRune + Stackful, 16 pages) = 64 bytes
    let n = 0x380;
    put_u32(&mut img, n, 6);
    put_u32(&mut img, n + 4, 44);
    put_u32(&mut img, n + 8, HALOS_NOTE_TYPE_ABI_V2);
    img[n + 12..n + 18].copy_from_slice(b"HALOS\0");
    let desc =
        HalosAbiDescV2::from_program_abi(ProgramAbi::halos_rune_stackful(DEFAULT_STACK_PAGES));
    img[n + 20..n + 64].copy_from_slice(&desc.to_le_bytes());

    // Note 2 at 0x3C0: CSpace schema (SELF_HEAP) = 24 bytes
    let c = 0x3C0;
    put_u32(&mut img, c, 6);
    put_u32(&mut img, c + 4, 4);
    put_u32(&mut img, c + 8, HALOS_NOTE_TYPE_CSPACE_SCHEMA);
    img[c + 12..c + 18].copy_from_slice(b"HALOS\0");
    img[c + 20..c + 24].copy_from_slice(&CSpaceSlotSpec::SELF_HEAP.to_le_bytes());

    // SHDR 1 (SHT_RELA @ 0x540)
    let sh1 = 0x540;
    put_u32(&mut img, sh1 + 4, 4);
    put_u64(&mut img, sh1 + 24, 0x600);
    put_u64(&mut img, sh1 + 32, 48);
    put_u64(&mut img, sh1 + 48, 8);
    put_u64(&mut img, sh1 + 56, 24);

    let r0 = 0x600;
    put_u64(&mut img, r0, 0x0040_2300);
    put_u64(&mut img, r0 + 8, 8);
    put_u64(&mut img, r0 + 16, 0x0040_1200);

    let r1 = 0x618;
    put_u64(&mut img, r1, 0x0040_3008);
    put_u64(&mut img, r1 + 8, 1);
    put_u64(&mut img, r1 + 16, 0x0040_2340);

    img
}

fn page_floor(addr: u64) -> u64 {
    addr & !(FRAME_SIZE as u64 - 1)
}

fn page_ceil(addr: u64) -> u64 {
    let mask = FRAME_SIZE as u64 - 1;
    (addr + mask) & !mask
}

fn verify_accepted_manifest(manifest: &ManifestBuf, image_len: usize) {
    assert!(
        manifest.abi.is_well_formed(),
        "accepted manifest ABI must be valid"
    );
    assert!(
        !(manifest.abi.substrate == RuntimeSubstrate::SystemVAmd64 && manifest.abi.is_stackless()),
        "SystemVAmd64+Stackless must never be accepted"
    );
    if manifest.abi.substrate != RuntimeSubstrate::SystemVAmd64 {
        assert!(
            manifest.validated_cspace_layout().is_some(),
            "HalosNative/HalosRune must always carry validated CSpaceLayout"
        );
    }

    let segs = manifest.segments();
    assert!(!segs.is_empty() && segs.len() <= MAX_SEGMENTS);

    let mut ranges = Vec::with_capacity(segs.len());
    for seg in segs {
        assert!(matches!(
            seg.perms,
            SegmentPerms::ReadOnly
                | SegmentPerms::ReadWrite
                | SegmentPerms::ReadExecute
                | SegmentPerms::RelRo
        ));
        assert!(seg.mem_size > 0);
        assert!(seg.file_size <= seg.mem_size);
        let src_end = seg
            .source_offset
            .checked_add(seg.file_size)
            .expect("source_offset + file_size overflow");
        assert!(src_end <= image_len as u64);

        let seg_end = seg
            .virt_addr
            .checked_add(seg.mem_size)
            .expect("virt_addr + mem_size overflow");
        let ps = page_floor(seg.virt_addr);
        let pe = page_ceil(seg_end);
        assert!(ps >= FRAME_SIZE as u64);
        assert!(pe > ps && pe <= USER_VA_LIMIT);
        ranges.push((ps, pe));
    }

    for i in 0..ranges.len() {
        for j in (i + 1)..ranges.len() {
            assert!(
                !(ranges[i].0 < ranges[j].1 && ranges[j].0 < ranges[i].1),
                "overlapping segments {:?} and {:?}",
                ranges[i],
                ranges[j]
            );
        }
    }

    let entry_in_rx = segs.iter().any(|s| {
        s.perms == SegmentPerms::ReadExecute
            && manifest.entry_point >= s.virt_addr
            && (manifest.entry_point - s.virt_addr) < s.file_size
    });
    assert!(entry_in_rx, "accepted ELF entry_point not in RX file_size");

    assert!(
        !(manifest.abi.is_stackless() && manifest.tls.is_some()),
        "stackless manifest must never carry PT_TLS"
    );

    for reloc in manifest.relocations() {
        let end = reloc
            .at_virt_addr
            .checked_add(8)
            .expect("relocation end overflow");
        let ok = segs.iter().any(|s| {
            s.perms.permits_relocation()
                && reloc.at_virt_addr >= s.virt_addr
                && end <= s.virt_addr + s.mem_size
        });
        assert!(
            ok,
            "accepted relocation {:?} violates NO-TEXT-RELOC-EVER",
            reloc
        );
    }
}

#[test]
fn fuzz_berth_5000_hostile_elf64_images() {
    let seed_elf = build_seed_elf64();
    let pid1 = ProcessId::new(1).unwrap();
    let ep1 = Epoch::new(1).unwrap();
    let mut manifest = ManifestBuf::new(
        pid1,
        ep1,
        ProgramAbi::systemv_amd64(DEFAULT_STACK_PAGES),
        0,
    );
    parse_elf64_into(pid1, ep1, &seed_elf, &mut manifest).expect("seed ELF valid");
    verify_accepted_manifest(&manifest, seed_elf.len());
    assert!(manifest.tls.is_some(), "seed ELF must exercise PT_TLS");
    assert_eq!(manifest.segment_count, 3, "seed ELF must split PT_GNU_RELRO");
    assert_eq!(manifest.segments()[1].perms, SegmentPerms::RelRo);
    assert_eq!(manifest.relocation_count, 2);

    // Mutating seed ABI to stackless while keeping PT_TLS must fail with TlsForbiddenInStackless.
    let mut stackless_tls = seed_elf.clone();
    let sl_desc = HalosAbiDescV2::from_program_abi(ProgramAbi::halos_native_stackless(
        64,
        0,
        [0x55; 32],
    ));
    stackless_tls[0x380 + 20..0x380 + 64].copy_from_slice(&sl_desc.to_le_bytes());
    assert_eq!(
        parse_elf64_into(pid1, ep1, &stackless_tls, &mut manifest),
        Err(ParseError::TlsForbiddenInStackless)
    );

    let mut rng = XorShift64(0x5EED_B3A7_0500_F022);
    let mut wire_buf = [0u8; 8192];
    let mut accepted = 0usize;
    let mut rejected = 0usize;

    for iter in 0..5_000usize {
        let mut buf = match iter % 5 {
            0 => {
                let mut b = seed_elf.clone();
                rng.flip_bits(&mut b, 16);
                b
            }
            1 => {
                let mut b = seed_elf.clone();
                let target = match rng.next_usize(3) {
                    0 => rng.next_usize(300),
                    1 => 0x500 + rng.next_usize(120),
                    _ => 0x600 + rng.next_usize(40),
                };
                let val = match rng.next_usize(6) {
                    0 => 0u64,
                    1 => u64::MAX,
                    2 => 7u64,
                    3 => USER_VA_LIMIT,
                    4 => 0x0040_1000,
                    _ => rng.next_u64(),
                };
                if target + 8 <= b.len() {
                    b[target..target + 8].copy_from_slice(&val.to_le_bytes());
                }
                b
            }
            2 => seed_elf[..rng.next_usize(seed_elf.len())].to_vec(),
            3 => {
                let mut b = seed_elf.clone();
                let ph_idx = rng.next_usize(5);
                let ph_off = 64 + ph_idx * 56;
                let malicious_type = match rng.next_usize(6) {
                    0 => 3u32,
                    1 => 0x6474_E551u32,
                    2 => 7u32,
                    3 => 4u32,
                    4 => 0x6474_E552u32,
                    _ => 1u32,
                };
                put_u32(&mut b, ph_off, malicious_type);
                put_u32(&mut b, ph_off + 4, (rng.next_u64() & 0xF) as u32);
                b
            }
            _ => {
                let mut b = rng.random_bytes(512);
                if b.len() >= 4 && (iter & 1) == 0 {
                    b[0..4].copy_from_slice(b"\x7fELF");
                }
                b
            }
        };

        let pid7 = ProcessId::new(7).unwrap();
        let ep3 = Epoch::new(3).unwrap();
        let res = parse_elf64_into(pid7, ep3, &buf, &mut manifest);
        let wire_res = parse_image_to_wire(pid7, ep3, &buf, &mut wire_buf);
        assert!(wire_res.is_ok(), "parse_image_to_wire overflowed 8 KiB buf");

        match res {
            Ok(()) => {
                accepted += 1;
                verify_accepted_manifest(&manifest, buf.len());
            }
            Err(_) => {
                rejected += 1;
                assert_eq!(manifest.segment_count, 0);
                assert_eq!(manifest.relocation_count, 0);
                assert_eq!(manifest.cspace_slot_count, 0);
            }
        }

        std::hint::black_box(&mut buf);
    }

    assert_eq!(accepted + rejected, 5_000);
    assert!(accepted > 0, "expected some valid mutated ELFs to pass");
    assert!(rejected > 1_000, "expected hostile ELFs to be rejected");
}
