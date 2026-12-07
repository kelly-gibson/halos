//! Pure `#![no_std]` / `#![forbid(unsafe_code)]` integration hygiene tests for
//! `halos-berth`.
//!
//! This test crate itself declares `#![no_std]` and `#![forbid(unsafe_code)]`
//! with zero `alloc` usage, proving every public API of `halos-berth` works in
//! a bare-metal / unprivileged environment.

#![no_std]
#![forbid(unsafe_code)]

use halos_abi::privileged::{
    BerthEvent, ManifestBuf, ParseError, ProgramAbi, Relocation, Segment, SegmentPerms,
    StackRequest,
};
use halos_abi::types::{ELFOSABI_SYSV, Epoch, ProcessId};
use halos_abi::wire::WireCodec;
use halos_berth::{
    DEFAULT_STACK_PAGES, DEFAULT_STACK_SIZE, USER_VA_LIMIT, decode_perms, parse_elf64,
    parse_elf64_into, parse_image_to_wire, synthesized_regions,
};

/// Build a tiny valid ELF64 image entirely on the stack (zero `std`, zero `alloc`).
fn build_minimal_stack_elf() -> [u8; 0x1040] {
    let mut img = [0u8; 0x1040];

    // Ehdr64
    img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[7] = ELFOSABI_SYSV;
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    img[24..32].copy_from_slice(&0x0040_1000u64.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Single PT_LOAD (RX) at offset 0x1000 -> VA 0x0040_1000, size 64.
    let ph = 64;
    img[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
    img[ph + 16..ph + 24].copy_from_slice(&0x0040_1000u64.to_le_bytes()); // p_vaddr
    img[ph + 24..ph + 32].copy_from_slice(&0x0040_1000u64.to_le_bytes()); // p_paddr
    img[ph + 32..ph + 40].copy_from_slice(&64u64.to_le_bytes()); // p_filesz
    img[ph + 40..ph + 48].copy_from_slice(&64u64.to_le_bytes()); // p_memsz
    img[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    // Single `ret` instruction at code start.
    img[0x1000] = 0xC3;

    img
}

#[test]
fn no_std_parse_and_wire_roundtrip() {
    assert_eq!(DEFAULT_STACK_SIZE, 64 * 1024);
    assert_eq!(USER_VA_LIMIT, 0x0000_7F80_0000_0000);
    assert_eq!(decode_perms(0x5), Ok(SegmentPerms::ReadExecute));
    assert_eq!(decode_perms(0x7), Err(ParseError::MalformedSegments));
    assert_eq!(
        synthesized_regions(ProgramAbi::systemv_amd64(DEFAULT_STACK_PAGES), false),
        3
    );

    let img = build_minimal_stack_elf();
    let pid = ProcessId::new(9).unwrap();
    let epoch = Epoch::new(2).unwrap();

    let manifest = parse_elf64(pid, epoch, &img).expect("no_std parse_elf64");
    assert_eq!(manifest.abi, ProgramAbi::systemv_amd64(DEFAULT_STACK_PAGES));
    assert_eq!(manifest.entry_point, 0x0040_1000);
    assert_eq!(manifest.load_bias, 0);
    assert_eq!(manifest.segment_count, 1);
    assert_eq!(manifest.stack, StackRequest { size: DEFAULT_STACK_SIZE });

    // Verify in-place parse_elf64_into overwrites stale state identically.
    let mut reused = ManifestBuf::new(
        ProcessId::new(99).unwrap(),
        Epoch::new(99).unwrap(),
        ProgramAbi::systemv_amd64(DEFAULT_STACK_PAGES),
        0xDEAD,
    );
    reused.push_segment(Segment::EMPTY).unwrap();
    reused.push_relocation(Relocation::EMPTY).unwrap();
    parse_elf64_into(pid, epoch, &img, &mut reused).expect("in-place parse_elf64_into");
    assert_eq!(reused, manifest);

    // Verify failed parse_elf64_into clears segment_count & relocation_count.
    assert!(parse_elf64_into(pid, epoch, &[0u8; 8], &mut reused).is_err());
    assert_eq!(reused.segment_count, 0);
    assert_eq!(reused.relocation_count, 0);

    let mut wire = [0u8; 4096];
    let written = parse_image_to_wire(pid, epoch, &img, &mut wire).expect("wire encode");
    let decoded = BerthEvent::decode_exact(&wire[..written]).expect("wire decode");
    assert!(matches!(decoded, BerthEvent::ImageParsed(ev) if ev.manifest == manifest));
}
