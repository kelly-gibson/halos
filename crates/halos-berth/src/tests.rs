//! Comprehensive unit & adversarial test suite for `halos-berth` (v0.6-M3).

extern crate std;

use std::vec;
use std::vec::Vec;

use halos_abi::cap::{
    CSpaceLayout, CSpaceSlotSpec, ExpectedCapKind, SLOT_FLAG_LEASE_TARGET, SLOT_FLAG_OPTIONAL,
};
use halos_abi::memory::{
    ExecFlavour, HalosAbiDescV2, MAX_FRAME_BYTES, ProgramAbi, RuntimeSubstrate,
};
use halos_abi::privileged::{
    BerthEvent, MAX_RELOCATIONS, MAX_SEGMENTS, ParseError, Relocation, RelocationKind,
    SegmentPerms, StackRequest, TlsTemplate,
};
use halos_abi::types::{
    ELFOSABI_SYSV, Epoch, HALOS_ELF_OSABI, HALOS_NOTE_NAME, HALOS_NOTE_TYPE_ABI_V2,
    HALOS_NOTE_TYPE_CSPACE_SCHEMA, ProcessId,
};
use halos_abi::wire::{WireCodec, WireError};

use crate::elf::{
    EHDR64_SIZE, ELFCLASS64, ELFDATA2LSB, EM_X86_64, ET_DYN, ET_EXEC, EV_CURRENT, PF_R, PF_W, PF_X,
    PHDR64_SIZE, PT_GNU_RELRO, PT_GNU_STACK, PT_INTERP, PT_LOAD, PT_NOTE, PT_TLS, SHDR64_SIZE,
    SHT_NOTE, SHT_RELA, align4_u32, page_ceil, page_floor,
};
use crate::{
    DEFAULT_STACK_PAGES, DEFAULT_STACK_SIZE, USER_SPACE_VA_LIMIT, USER_VA_LIMIT, decode_perms,
    parse_elf64, parse_image_to_wire, synthesized_regions,
};

const PID: ProcessId = ProcessId::new(42).unwrap();
const EPOCH: Epoch = Epoch::new(7).unwrap();
const TEST_SCHEMA_HASH: [u8; 32] = [0xA5; 32];

/// Raw ELF64 program header descriptor for synthetic test images.
#[derive(Clone, Debug)]
struct PhdrSpec {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    paddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

/// Raw ELF64 section header descriptor for synthetic test images.
#[derive(Clone, Debug)]
struct ShdrSpec {
    name: u32,
    kind: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    addralign: u64,
    entsize: u64,
}

/// Synthetic ELF64 image builder for deterministic happy-path and adversarial tests.
struct Elf64Builder {
    class: u8,
    data: u8,
    ident_version: u8,
    osabi: u8,
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_ehsize: u16,
    e_phentsize: u16,
    e_shentsize: u16,
    e_phoff_override: Option<u64>,
    e_shoff_override: Option<u64>,
    e_phnum_override: Option<u16>,
    e_shnum_override: Option<u16>,
    phdrs: Vec<PhdrSpec>,
    shdrs: Vec<ShdrSpec>,
    payload: Vec<u8>,
}

impl Elf64Builder {
    fn new(osabi: u8, entry: u64) -> Self {
        Self {
            class: ELFCLASS64,
            data: ELFDATA2LSB,
            ident_version: EV_CURRENT,
            osabi,
            e_type: ET_EXEC,
            e_machine: EM_X86_64,
            e_version: u32::from(EV_CURRENT),
            e_entry: entry,
            e_ehsize: EHDR64_SIZE,
            e_phentsize: PHDR64_SIZE,
            e_shentsize: SHDR64_SIZE,
            e_phoff_override: None,
            e_shoff_override: None,
            e_phnum_override: None,
            e_shnum_override: None,
            phdrs: Vec::new(),
            shdrs: Vec::new(),
            payload: Vec::new(),
        }
    }

    fn push_payload_aligned(&mut self, bytes: &[u8], align: usize) -> usize {
        let a = align.max(1);
        let rem = self.payload.len() % a;
        if rem != 0 {
            self.payload.resize(self.payload.len() + (a - rem), 0);
        }
        let rel = self.payload.len();
        self.payload.extend_from_slice(bytes);
        rel
    }

    fn build(&self) -> Vec<u8> {
        let phoff: u64 = 64;
        let ph_bytes = self.phdrs.len() * usize::from(PHDR64_SIZE);
        let payload_base: usize = (64 + ph_bytes).div_ceil(4096) * 4096;

        let mut out = vec![0u8; payload_base];
        out.extend_from_slice(&self.payload);

        let rem = out.len() % 8;
        if rem != 0 {
            out.resize(out.len() + (8 - rem), 0);
        }

        let shoff: u64 = if self.shdrs.is_empty() {
            0
        } else {
            out.len() as u64
        };

        for sh in &self.shdrs {
            out.extend_from_slice(&sh.name.to_le_bytes());
            out.extend_from_slice(&sh.kind.to_le_bytes());
            out.extend_from_slice(&sh.flags.to_le_bytes());
            out.extend_from_slice(&sh.addr.to_le_bytes());
            out.extend_from_slice(&sh.offset.to_le_bytes());
            out.extend_from_slice(&sh.size.to_le_bytes());
            out.extend_from_slice(&sh.link.to_le_bytes());
            out.extend_from_slice(&sh.info.to_le_bytes());
            out.extend_from_slice(&sh.addralign.to_le_bytes());
            out.extend_from_slice(&sh.entsize.to_le_bytes());
        }

        let phdr_off = self.e_phoff_override.unwrap_or(if self.phdrs.is_empty() {
            0
        } else {
            phoff
        });
        let sect_off = self.e_shoff_override.unwrap_or(shoff);
        let phdr_count = self
            .e_phnum_override
            .unwrap_or_else(|| u16::try_from(self.phdrs.len()).expect("phdr count"));
        let sect_count = self
            .e_shnum_override
            .unwrap_or_else(|| u16::try_from(self.shdrs.len()).expect("shdr count"));

        out[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        out[4] = self.class;
        out[5] = self.data;
        out[6] = self.ident_version;
        out[7] = self.osabi;
        out[16..18].copy_from_slice(&self.e_type.to_le_bytes());
        out[18..20].copy_from_slice(&self.e_machine.to_le_bytes());
        out[20..24].copy_from_slice(&self.e_version.to_le_bytes());
        out[24..32].copy_from_slice(&self.e_entry.to_le_bytes());
        out[32..40].copy_from_slice(&phdr_off.to_le_bytes());
        out[40..48].copy_from_slice(&sect_off.to_le_bytes());
        out[52..54].copy_from_slice(&self.e_ehsize.to_le_bytes());
        out[54..56].copy_from_slice(&self.e_phentsize.to_le_bytes());
        out[56..58].copy_from_slice(&phdr_count.to_le_bytes());
        out[58..60].copy_from_slice(&self.e_shentsize.to_le_bytes());
        out[60..62].copy_from_slice(&sect_count.to_le_bytes());

        for (i, ph) in self.phdrs.iter().enumerate() {
            let base = 64 + i * usize::from(PHDR64_SIZE);
            out[base..base + 4].copy_from_slice(&ph.kind.to_le_bytes());
            out[base + 4..base + 8].copy_from_slice(&ph.flags.to_le_bytes());
            out[base + 8..base + 16].copy_from_slice(&ph.offset.to_le_bytes());
            out[base + 16..base + 24].copy_from_slice(&ph.vaddr.to_le_bytes());
            out[base + 24..base + 32].copy_from_slice(&ph.paddr.to_le_bytes());
            out[base + 32..base + 40].copy_from_slice(&ph.filesz.to_le_bytes());
            out[base + 40..base + 48].copy_from_slice(&ph.memsz.to_le_bytes());
            out[base + 48..base + 56].copy_from_slice(&ph.align.to_le_bytes());
        }

        out
    }

    fn add_load(&mut self, vaddr: u64, data: &[u8], memsz: u64, flags: u32, align: u64) -> u64 {
        let page_off = usize::from_le_bytes((vaddr & 0xFFF).to_le_bytes());
        let cur_mod = self.payload.len() & 0xFFF;
        let pad = if page_off >= cur_mod {
            page_off - cur_mod
        } else {
            4096 - cur_mod + page_off
        };
        self.payload.resize(self.payload.len() + pad, 0);
        let rel = self.payload.len();
        self.payload.extend_from_slice(data);
        let file_off = 0x1000u64 + rel as u64;

        self.phdrs.push(PhdrSpec {
            kind: PT_LOAD,
            flags,
            offset: file_off,
            vaddr,
            paddr: vaddr,
            filesz: data.len() as u64,
            memsz,
            align,
        });
        file_off
    }

    fn add_pt_note_bytes(&mut self, raw_note: &[u8]) -> u64 {
        let rel = self.push_payload_aligned(raw_note, 4);
        let file_off = 0x1000u64 + rel as u64;
        self.phdrs.push(PhdrSpec {
            kind: PT_NOTE,
            flags: PF_R,
            offset: file_off,
            vaddr: 0,
            paddr: 0,
            filesz: raw_note.len() as u64,
            memsz: raw_note.len() as u64,
            align: 4,
        });
        file_off
    }

    fn add_sht_note_at(&mut self, file_off: u64, size: u64) {
        self.shdrs.push(ShdrSpec {
            name: 0,
            kind: SHT_NOTE,
            flags: 0,
            addr: 0,
            offset: file_off,
            size,
            link: 0,
            info: 0,
            addralign: 4,
            entsize: 0,
        });
    }

    fn add_sht_note_bytes(&mut self, raw_note: &[u8]) -> u64 {
        let rel = self.push_payload_aligned(raw_note, 4);
        let file_off = 0x1000u64 + rel as u64;
        self.add_sht_note_at(file_off, raw_note.len() as u64);
        file_off
    }

    fn add_gnu_stack(&mut self, flags: u32, memsz: u64) {
        self.phdrs.push(PhdrSpec {
            kind: PT_GNU_STACK,
            flags,
            offset: 0,
            vaddr: 0,
            paddr: 0,
            filesz: 0,
            memsz,
            align: 16,
        });
    }

    fn add_gnu_relro(&mut self, offset: u64, vaddr: u64, filesz: u64, memsz: u64) {
        self.phdrs.push(PhdrSpec {
            kind: PT_GNU_RELRO,
            flags: PF_R,
            offset,
            vaddr,
            paddr: vaddr,
            filesz,
            memsz,
            align: 1,
        });
    }

    fn add_tls(&mut self, data: &[u8], memsz: u64, align: u64) -> u64 {
        let rel = self.push_payload_aligned(data, 16);
        let file_off = 0x1000u64 + rel as u64;
        self.phdrs.push(PhdrSpec {
            kind: PT_TLS,
            flags: PF_R,
            offset: file_off,
            vaddr: 0x0050_0000,
            paddr: 0x0050_0000,
            filesz: data.len() as u64,
            memsz,
            align,
        });
        file_off
    }

    fn add_rela_section(&mut self, entries: &[(u64, u32, u32, i64)], entsize: u64) {
        let mut raw = Vec::with_capacity(entries.len() * 24);
        for &(r_offset, r_type, r_sym, r_addend) in entries {
            raw.extend_from_slice(&r_offset.to_le_bytes());
            raw.extend_from_slice(&r_type.to_le_bytes());
            raw.extend_from_slice(&r_sym.to_le_bytes());
            raw.extend_from_slice(&r_addend.to_le_bytes());
        }
        let rel = self.push_payload_aligned(&raw, 8);
        let file_off = 0x1000u64 + rel as u64;
        self.shdrs.push(ShdrSpec {
            name: 0,
            kind: SHT_RELA,
            flags: 0,
            addr: 0,
            offset: file_off,
            size: raw.len() as u64,
            link: 0,
            info: 0,
            addralign: 8,
            entsize,
        });
    }
}

/// Encode a single 4-byte-aligned ELF64 note record.
fn encode_note(name: &[u8], n_type: u32, desc: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let name_len = u32::try_from(name.len()).expect("note name fits u32");
    let desc_len = u32::try_from(desc.len()).expect("note desc fits u32");
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&desc_len.to_le_bytes());
    out.extend_from_slice(&n_type.to_le_bytes());
    out.extend_from_slice(name);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out.extend_from_slice(desc);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

/// Encode a canonical 44-byte `.note.halos` ABI v2 note record (`0x4841_0002`).
fn encode_abi_v2_note(desc: HalosAbiDescV2) -> Vec<u8> {
    encode_note(HALOS_NOTE_NAME, HALOS_NOTE_TYPE_ABI_V2, &desc.to_le_bytes())
}

/// Encode a `.note.halos` `CSpace` schema note record (`0x4841_0003`).
fn encode_cspace_note(specs: &[CSpaceSlotSpec]) -> Vec<u8> {
    let mut desc = Vec::with_capacity(specs.len() * 4);
    for spec in specs {
        desc.extend_from_slice(&spec.to_le_bytes());
    }
    encode_note(HALOS_NOTE_NAME, HALOS_NOTE_TYPE_CSPACE_SCHEMA, &desc)
}

/// Encode a pair of ABI v2 + heap-only `CSpace` schema notes.
fn encode_halos_v2_notes(abi: ProgramAbi, specs: &[CSpaceSlotSpec]) -> Vec<u8> {
    let desc = HalosAbiDescV2::from_program_abi(abi);
    let mut out = encode_abi_v2_note(desc);
    out.extend_from_slice(&encode_cspace_note(specs));
    out
}

/// Minimal valid `SystemVAmd64` ELF64 builder helper.
fn minimal_sysv_builder() -> Elf64Builder {
    let mut b = Elf64Builder::new(ELFOSABI_SYSV, 0x0040_1000);
    b.add_load(0x0040_1000, &[0xC3; 64], 64, PF_R | PF_X, 0x1000);
    b
}

// ── Happy-path tests across all orthogonal ABI flavours + wire round-trip ──

#[test]
fn happy_halos_native_stackless_with_cspace_and_wire_roundtrip() {
    let mut b = Elf64Builder::new(HALOS_ELF_OSABI, 0x0040_1010);
    let abi = ProgramAbi::halos_native_stackless(128, 0, TEST_SCHEMA_HASH);
    let specs = [
        CSpaceSlotSpec::SELF_HEAP,
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
        CSpaceSlotSpec::new(
            2,
            ExpectedCapKind::ImageRead,
            0,
            SLOT_FLAG_OPTIONAL | SLOT_FLAG_LEASE_TARGET,
        ),
    ];
    let notes = encode_halos_v2_notes(abi, &specs);
    let note_off = b.add_pt_note_bytes(&notes);
    // Real ELF images carry both PT_NOTE and SHT_NOTE for the same note bytes.
    b.add_sht_note_at(note_off, notes.len() as u64);

    let text_off = b.add_load(0x0040_1000, &[0x90; 128], 128, PF_R | PF_X, 0x1000);
    let ro_off = b.add_load(0x0040_2000, &[0xAA; 32], 32, PF_R, 0x1000);
    let data_off = b.add_load(0x0040_3000, &[0x55; 64], 256, PF_R | PF_W, 0x1000);

    let image = b.build();
    let manifest = parse_elf64(PID, EPOCH, &image).expect("HalosNative+Stackless should parse");

    assert_eq!(manifest.pid, PID);
    assert_eq!(manifest.epoch, EPOCH);
    assert_eq!(manifest.abi, abi);
    assert_eq!(manifest.entry_point, 0x0040_1010);
    assert_eq!(manifest.segment_count, 3);
    assert_eq!(manifest.segments()[0].source_offset, text_off);
    assert_eq!(manifest.segments()[0].perms, SegmentPerms::ReadExecute);
    assert_eq!(manifest.segments()[1].source_offset, ro_off);
    assert_eq!(manifest.segments()[1].perms, SegmentPerms::ReadOnly);
    assert_eq!(manifest.segments()[2].source_offset, data_off);
    assert_eq!(manifest.segments()[2].file_size, 64);
    assert_eq!(manifest.segments()[2].mem_size, 256);
    assert_eq!(manifest.segments()[2].perms, SegmentPerms::ReadWrite);
    // Stackless bijection: stack.size == 0.
    assert_eq!(manifest.stack, StackRequest { size: 0 });
    assert_eq!(manifest.tls, None);
    assert_eq!(manifest.cspace_slots(), &specs);
    let layout = manifest.validated_cspace_layout().expect("layout valid");
    assert_eq!(layout.slots(), &specs);

    // Wire round-trip via parse_image_to_wire.
    let mut wire = [0u8; 8192];
    let n = parse_image_to_wire(PID, EPOCH, &image, &mut wire).expect("wire encode");
    let decoded = BerthEvent::decode_exact(&wire[..n]).expect("wire decode");
    match decoded {
        BerthEvent::ImageParsed(ev) => {
            assert_eq!(ev.pid, PID);
            assert_eq!(ev.epoch, EPOCH);
            assert_eq!(ev.manifest, manifest);
        }
        other @ BerthEvent::ParseFailed(_) => panic!("expected ImageParsed, got {other:?}"),
    }
}

#[test]
fn happy_halos_native_stackful_with_custom_stack_pages_and_tls() {
    let mut b = Elf64Builder::new(HALOS_ELF_OSABI, 0x0030_0000);
    let abi = ProgramAbi::halos_native_stackful(32); // 128 KiB
    let notes = encode_halos_v2_notes(abi, &[CSpaceSlotSpec::SELF_HEAP]);
    b.add_pt_note_bytes(&notes);
    let tls_off = b.add_tls(&[0x11, 0x22, 0x33, 0x44], 32, 16);
    b.add_load(0x0030_0000, &[0xC3; 64], 64, PF_R | PF_X, 0x1000);

    let manifest = parse_elf64(PID, EPOCH, &b.build()).expect("HalosNative+Stackful should parse");
    assert_eq!(manifest.abi, abi);
    assert_eq!(manifest.stack, StackRequest { size: 32 * 4096 });
    assert_eq!(
        manifest.tls,
        Some(TlsTemplate {
            source_offset: tls_off,
            file_size: 4,
            mem_size: 32,
            align: 16,
        })
    );
}

#[test]
fn happy_halos_rune_stackless_via_sht_note_fallback_and_et_dyn() {
    let mut b = Elf64Builder::new(HALOS_ELF_OSABI, 0x0020_0000);
    b.e_type = ET_DYN;
    // PT_NOTE contains only a foreign GNU note; .note.halos lives in SHT_NOTE.
    let gnu_note = encode_note(b"GNU\0", 3, &[1, 2, 3, 4]);
    b.add_pt_note_bytes(&gnu_note);
    let abi = ProgramAbi::halos_rune_stackless(64, 7, TEST_SCHEMA_HASH);
    let halos_notes = encode_halos_v2_notes(abi, &[CSpaceSlotSpec::SELF_HEAP]);
    b.add_sht_note_bytes(&halos_notes);
    b.add_load(0x0020_0000, &[0xC3; 32], 32, PF_R | PF_X, 0x1000);

    let image = b.build();
    let manifest = parse_elf64(PID, EPOCH, &image).expect("HalosRune+Stackless should parse");

    assert_eq!(manifest.abi, abi);
    assert_eq!(manifest.stack, StackRequest { size: 0 });
    assert_eq!(manifest.entry_point, 0x0020_0000);
    assert_eq!(manifest.cspace_slots(), &[CSpaceSlotSpec::SELF_HEAP]);

    let mut wire = [0u8; 8192];
    let n = parse_image_to_wire(PID, EPOCH, &image, &mut wire).expect("wire encode");
    let decoded = BerthEvent::decode_exact(&wire[..n]).expect("wire decode");
    assert!(matches!(decoded, BerthEvent::ImageParsed(ev) if ev.manifest == manifest));
}

#[test]
fn happy_halos_rune_stackful_with_custom_stack_and_tls() {
    let mut b = Elf64Builder::new(HALOS_ELF_OSABI, 0x0030_0000);
    let abi = ProgramAbi::halos_rune_stackful(32);
    let notes = encode_halos_v2_notes(abi, &[CSpaceSlotSpec::SELF_HEAP]);
    b.add_pt_note_bytes(&notes);
    // Matching PT_GNU_STACK (32 * 4096 = 128 KiB) succeeds.
    b.add_gnu_stack(PF_R | PF_W, 128 * 1024);
    let tls_off = b.add_tls(&[0x11, 0x22, 0x33, 0x44], 32, 16);
    b.add_load(0x0030_0000, &[0xC3; 64], 64, PF_R | PF_X, 0x1000);

    let image = b.build();
    let manifest = parse_elf64(PID, EPOCH, &image).expect("HalosRune+Stackful should parse");

    assert_eq!(manifest.abi, abi);
    assert_eq!(manifest.stack, StackRequest { size: 128 * 1024 });
    assert_eq!(
        manifest.tls,
        Some(TlsTemplate {
            source_offset: tls_off,
            file_size: 4,
            mem_size: 32,
            align: 16,
        })
    );

    let mut wire = [0u8; 8192];
    let n = parse_image_to_wire(PID, EPOCH, &image, &mut wire).expect("wire encode");
    let decoded = BerthEvent::decode_exact(&wire[..n]).expect("wire decode");
    assert!(matches!(decoded, BerthEvent::ImageParsed(ev) if ev.manifest == manifest));
}

#[test]
fn happy_sysv_amd64_with_bss_tls_gnu_stack_relocs_and_wire_roundtrip() {
    let mut b = Elf64Builder::new(ELFOSABI_SYSV, 0x0040_1000);
    // PT_GNU_STACK with p_memsz == 0 falls back to DEFAULT_STACK_SIZE (16 pages).
    b.add_gnu_stack(PF_R | PF_W, 0);
    let tls_off = b.add_tls(&[0xAB; 16], 64, 32);
    b.add_load(0x0040_1000, &[0xC3; 256], 256, PF_R | PF_X, 0x1000);
    b.add_load(0x0040_2000, &[0x77; 64], 512, PF_R | PF_W, 0x1000);
    b.add_rela_section(
        &[
            (0x0040_2000, 8, 0, 0x0040_1000),
            (0x0040_21F8, 1, 0, -16),
        ],
        24,
    );

    let image = b.build();
    let manifest = parse_elf64(PID, EPOCH, &image).expect("SystemVAmd64 should parse");

    assert_eq!(
        manifest.abi,
        ProgramAbi::systemv_amd64(DEFAULT_STACK_PAGES)
    );
    assert_eq!(manifest.stack, StackRequest { size: DEFAULT_STACK_SIZE });
    assert_eq!(manifest.cspace_slot_count, 0);
    assert_eq!(
        manifest.tls,
        Some(TlsTemplate {
            source_offset: tls_off,
            file_size: 16,
            mem_size: 64,
            align: 32,
        })
    );
    assert_eq!(manifest.relocation_count, 2);
    assert_eq!(
        manifest.relocations(),
        &[
            Relocation {
                at_virt_addr: 0x0040_2000,
                kind: RelocationKind::Relative64,
                addend: 0x0040_1000,
            },
            Relocation {
                at_virt_addr: 0x0040_21F8,
                kind: RelocationKind::Absolute64,
                addend: -16,
            },
        ]
    );

    let mut wire = [0u8; 8192];
    let n = parse_image_to_wire(PID, EPOCH, &image, &mut wire).expect("wire encode");
    let decoded = BerthEvent::decode_exact(&wire[..n]).expect("wire decode");
    assert!(matches!(decoded, BerthEvent::ImageParsed(ev) if ev.manifest == manifest));
}

#[test]
fn happy_explicit_sysv_v2_note_under_halos_osabi_without_cspace_note() {
    let mut b = Elf64Builder::new(HALOS_ELF_OSABI, 0x0040_1000);
    let abi = ProgramAbi::systemv_amd64(24);
    let mut combined = encode_note(b"GNU\0", 3, &[0xDE, 0xAD, 0xBE, 0xEF]);
    combined.extend_from_slice(&encode_abi_v2_note(HalosAbiDescV2::from_program_abi(abi)));
    b.add_pt_note_bytes(&combined);
    b.add_load(0x0040_1000, &[0xC3; 32], 32, PF_R | PF_X, 0x1000);

    let manifest = parse_elf64(PID, EPOCH, &b.build()).expect("explicit sysv v2 note should parse");
    assert_eq!(manifest.abi, abi);
    assert_eq!(manifest.stack, StackRequest { size: 24 * 4096 });
    assert_eq!(manifest.cspace_slot_count, 0);
}

#[test]
fn wire_encodes_parse_failed_and_detects_small_buffer() {
    let mut wire = [0u8; 64];
    let n = parse_image_to_wire(PID, EPOCH, b"not-an-elf", &mut wire).expect("encode failure");
    let decoded = BerthEvent::decode_exact(&wire[..n]).expect("decode failure");
    match decoded {
        BerthEvent::ParseFailed(pf) => {
            assert_eq!(pf.pid, PID);
            assert_eq!(pf.epoch, EPOCH);
            assert_eq!(pf.reason, ParseError::InvalidElf);
        }
        other @ BerthEvent::ImageParsed(_) => panic!("expected ParseFailed, got {other:?}"),
    }

    let mut tiny = [0u8; 4];
    assert_eq!(
        parse_image_to_wire(PID, EPOCH, b"not-an-elf", &mut tiny),
        Err(WireError::BufferTooSmall)
    );
}

// ── Helper & truth-table tests ──

#[test]
fn decode_perms_complete_truth_table() {
    assert_eq!(decode_perms(0), Err(ParseError::MalformedSegments));
    assert_eq!(decode_perms(PF_X), Err(ParseError::MalformedSegments));
    assert_eq!(decode_perms(PF_W), Err(ParseError::MalformedSegments));
    assert_eq!(decode_perms(PF_W | PF_X), Err(ParseError::MalformedSegments));
    assert_eq!(decode_perms(PF_R), Ok(SegmentPerms::ReadOnly));
    assert_eq!(decode_perms(PF_R | PF_X), Ok(SegmentPerms::ReadExecute));
    assert_eq!(decode_perms(PF_R | PF_W), Ok(SegmentPerms::ReadWrite));
    assert_eq!(
        decode_perms(PF_R | PF_W | PF_X),
        Err(ParseError::MalformedSegments)
    );
    assert_eq!(decode_perms(0xF000_0000 | PF_R), Ok(SegmentPerms::ReadOnly));
}

#[test]
fn page_ceil_and_align4_overflow_safety() {
    assert_eq!(page_floor(0x1234), 0x1000);
    assert_eq!(page_ceil(0), Some(0));
    assert_eq!(page_ceil(0x1000), Some(0x1000));
    assert_eq!(page_ceil(0x1001), Some(0x2000));
    assert_eq!(
        page_ceil(0xFFFF_FFFF_FFFF_F000),
        Some(0xFFFF_FFFF_FFFF_F000)
    );
    assert_eq!(page_ceil(0xFFFF_FFFF_FFFF_F001), None);
    assert_eq!(page_ceil(u64::MAX), None);

    assert_eq!(align4_u32(0), Some(0));
    assert_eq!(align4_u32(6), Some(8));
    assert_eq!(align4_u32(u32::MAX - 3), Some(u32::MAX - 3));
    assert_eq!(align4_u32(u32::MAX - 2), None);
    assert_eq!(align4_u32(u32::MAX), None);
}

#[test]
fn synthesized_regions_matches_memory_spec() {
    let native_stackless = ProgramAbi::halos_native_stackless(64, 0, TEST_SCHEMA_HASH);
    let native_stackful = ProgramAbi::halos_native_stackful(16);
    let rune_stackless = ProgramAbi::halos_rune_stackless(64, 0, TEST_SCHEMA_HASH);
    let rune_stackful = ProgramAbi::halos_rune_stackful(16);
    let sysv = ProgramAbi::systemv_amd64(16);

    assert_eq!(synthesized_regions(native_stackless, false), 1);
    assert_eq!(synthesized_regions(native_stackless, true), 1);
    assert_eq!(synthesized_regions(rune_stackless, false), 1);
    assert_eq!(synthesized_regions(rune_stackless, true), 1);
    assert_eq!(synthesized_regions(native_stackful, false), 3);
    assert_eq!(synthesized_regions(native_stackful, true), 4);
    assert_eq!(synthesized_regions(rune_stackful, false), 3);
    assert_eq!(synthesized_regions(rune_stackful, true), 4);
    assert_eq!(synthesized_regions(sysv, false), 3);
    assert_eq!(synthesized_regions(sysv, true), 4);
}

// ── v0.6-M3 ABI v2 & CSpaceSchema adversarial vectors ──

#[test]
fn reject_v05_legacy_abi_note_fail_closed() {
    let mut b = minimal_sysv_builder();
    b.osabi = HALOS_ELF_OSABI;
    let legacy_note_type = HALOS_NOTE_TYPE_ABI_V2 - 1;
    let legacy = encode_note(HALOS_NOTE_NAME, legacy_note_type, &[0u8; 12]);
    b.add_pt_note_bytes(&legacy);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b.build()),
        Err(ParseError::UnsupportedAbi)
    );
}

#[test]
fn reject_systemv_amd64_stackless_combination_fail_closed() {
    let mut b = minimal_sysv_builder();
    b.osabi = HALOS_ELF_OSABI;
    let mut bad_desc = HalosAbiDescV2 {
        substrate: RuntimeSubstrate::SystemVAmd64 as u8,
        flavour: HalosAbiDescV2::FLAVOUR_STACKLESS,
        flags: 0,
        size_param: 64,
        initial_state: 0,
        schema_hash: TEST_SCHEMA_HASH,
    };
    b.add_pt_note_bytes(&encode_abi_v2_note(bad_desc));
    assert_eq!(
        parse_elf64(PID, EPOCH, &b.build()),
        Err(ParseError::UnsupportedAbi)
    );

    // Unknown substrate / flavour also fail closed.
    bad_desc.substrate = 9;
    let mut b2 = minimal_sysv_builder();
    b2.add_pt_note_bytes(&encode_abi_v2_note(bad_desc));
    assert_eq!(
        parse_elf64(PID, EPOCH, &b2.build()),
        Err(ParseError::UnsupportedAbi)
    );

    let bad_flavour = HalosAbiDescV2 {
        substrate: RuntimeSubstrate::HalosNative as u8,
        flavour: 3,
        flags: 0,
        size_param: 16,
        initial_state: 0,
        schema_hash: [0u8; 32],
    };
    let mut b3 = minimal_sysv_builder();
    b3.add_pt_note_bytes(&encode_abi_v2_note(bad_flavour));
    assert_eq!(
        parse_elf64(PID, EPOCH, &b3.build()),
        Err(ParseError::UnsupportedAbi)
    );
}

#[test]
fn reject_invalid_abi_v2_fields_and_missing_cspace_schema() {
    // 1. HalosNative without mandatory CSpace schema note -> InvalidHalosNote.
    let mut b_no_cs = minimal_sysv_builder();
    b_no_cs.osabi = HALOS_ELF_OSABI;
    b_no_cs.add_pt_note_bytes(&encode_abi_v2_note(HalosAbiDescV2::from_program_abi(
        ProgramAbi::halos_native_stackful(16),
    )));
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_no_cs.build()),
        Err(ParseError::InvalidHalosNote)
    );

    // 2. Stackless frame_bytes == 0, non-8-byte-aligned, or > MAX_FRAME_BYTES -> InvalidHalosNote.
    let max_frame_u32 = u32::try_from(MAX_FRAME_BYTES).expect("max frame fits u32");
    for bad_frame in [0u32, 7, 65, max_frame_u32 + 8] {
        let desc = HalosAbiDescV2 {
            substrate: RuntimeSubstrate::HalosNative as u8,
            flavour: HalosAbiDescV2::FLAVOUR_STACKLESS,
            flags: 0,
            size_param: bad_frame,
            initial_state: 0,
            schema_hash: TEST_SCHEMA_HASH,
        };
        let mut b = minimal_sysv_builder();
        b.osabi = HALOS_ELF_OSABI;
        let mut notes = encode_abi_v2_note(desc);
        notes.extend_from_slice(&encode_cspace_note(&[CSpaceSlotSpec::SELF_HEAP]));
        b.add_pt_note_bytes(&notes);
        assert_eq!(
            parse_elf64(PID, EPOCH, &b.build()),
            Err(ParseError::InvalidHalosNote),
            "frame_bytes={bad_frame} must fail"
        );
    }

    // 3. Stackful with non-zero flags/initial_state/schema_hash or stack_pages == 0 -> InvalidHalosNote.
    let bad_stackfuls = [
        HalosAbiDescV2 {
            substrate: RuntimeSubstrate::HalosNative as u8,
            flavour: HalosAbiDescV2::FLAVOUR_STACKFUL,
            flags: 0,
            size_param: 0, // stack_pages == 0
            initial_state: 0,
            schema_hash: [0u8; 32],
        },
        HalosAbiDescV2 {
            substrate: RuntimeSubstrate::HalosNative as u8,
            flavour: HalosAbiDescV2::FLAVOUR_STACKFUL,
            flags: 1, // non-zero reserved flags
            size_param: 16,
            initial_state: 0,
            schema_hash: [0u8; 32],
        },
        HalosAbiDescV2 {
            substrate: RuntimeSubstrate::HalosNative as u8,
            flavour: HalosAbiDescV2::FLAVOUR_STACKFUL,
            flags: 0,
            size_param: 16,
            initial_state: 1, // non-zero initial_state
            schema_hash: [0u8; 32],
        },
        HalosAbiDescV2 {
            substrate: RuntimeSubstrate::HalosNative as u8,
            flavour: HalosAbiDescV2::FLAVOUR_STACKFUL,
            flags: 0,
            size_param: 16,
            initial_state: 0,
            schema_hash: [1u8; 32], // non-zero schema_hash on stackful
        },
    ];
    for desc in bad_stackfuls {
        let mut b = minimal_sysv_builder();
        b.osabi = HALOS_ELF_OSABI;
        let mut notes = encode_abi_v2_note(desc);
        notes.extend_from_slice(&encode_cspace_note(&[CSpaceSlotSpec::SELF_HEAP]));
        b.add_pt_note_bytes(&notes);
        assert_eq!(
            parse_elf64(PID, EPOCH, &b.build()),
            Err(ParseError::InvalidHalosNote)
        );
    }
}

#[test]
fn reject_malformed_or_duplicate_cspace_schema_and_verify_stack_precedence() {
    // 4. Malformed CSpace schema notes:
    let valid_abi_desc =
        HalosAbiDescV2::from_program_abi(ProgramAbi::halos_native_stackful(16));
    let bad_cspace_lists: &[&[CSpaceSlotSpec]] = &[
        // Missing slot 0 SELF_HEAP
        &[CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0)],
        // Slot 0 wrong kind
        &[CSpaceSlotSpec::new(0, ExpectedCapKind::EndpointRecv, 0, 0)],
        // Unsorted
        &[
            CSpaceSlotSpec::SELF_HEAP,
            CSpaceSlotSpec::new(3, ExpectedCapKind::EndpointSend, 0, 0),
            CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointRecv, 0, 0),
        ],
        // Duplicate slot index
        &[
            CSpaceSlotSpec::SELF_HEAP,
            CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSend, 0, 0),
            CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointRecv, 0, 0),
        ],
        // Lease target without optional flag
        &[
            CSpaceSlotSpec::SELF_HEAP,
            CSpaceSlotSpec::new(1, ExpectedCapKind::ImageRead, 0, SLOT_FLAG_LEASE_TARGET),
        ],
        // Lease target on non-ImageRead kind
        &[
            CSpaceSlotSpec::SELF_HEAP,
            CSpaceSlotSpec::new(
                1,
                ExpectedCapKind::EndpointSend,
                0,
                SLOT_FLAG_OPTIONAL | SLOT_FLAG_LEASE_TARGET,
            ),
        ],
        // Unknown flag bit 0x80
        &[
            CSpaceSlotSpec::SELF_HEAP,
            CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSend, 0, 0x80),
        ],
    ];
    for specs in bad_cspace_lists {
        let mut b = minimal_sysv_builder();
        b.osabi = HALOS_ELF_OSABI;
        let mut notes = encode_abi_v2_note(valid_abi_desc);
        notes.extend_from_slice(&encode_cspace_note(specs));
        b.add_pt_note_bytes(&notes);
        assert_eq!(
            parse_elf64(PID, EPOCH, &b.build()),
            Err(ParseError::InvalidHalosNote),
            "bad CSpace specs {specs:?} must be rejected"
        );
    }

    // 5. Duplicate CSpace schema note -> InvalidHalosNote.
    let mut b_dup_cs = minimal_sysv_builder();
    b_dup_cs.osabi = HALOS_ELF_OSABI;
    let mut notes = encode_abi_v2_note(valid_abi_desc);
    notes.extend_from_slice(&encode_cspace_note(&[CSpaceSlotSpec::SELF_HEAP]));
    notes.extend_from_slice(&encode_cspace_note(&[CSpaceSlotSpec::SELF_HEAP]));
    b_dup_cs.add_pt_note_bytes(&notes);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_dup_cs.build()),
        Err(ParseError::InvalidHalosNote)
    );

    // 6. `.note.halos` v2 `stack_pages` is authoritative for `ManifestBuf.stack.size`
    //    even when `PT_GNU_STACK` carries another `p_memsz` (while `PF_X` is still rejected).
    let mut b_stack_auth = minimal_sysv_builder();
    b_stack_auth.osabi = HALOS_ELF_OSABI;
    b_stack_auth.add_pt_note_bytes(&encode_halos_v2_notes(
        ProgramAbi::halos_native_stackful(16),
        &[CSpaceSlotSpec::SELF_HEAP],
    ));
    b_stack_auth.add_gnu_stack(PF_R | PF_W, 32 * 4096);
    let m_auth = parse_elf64(PID, EPOCH, &b_stack_auth.build()).expect("v2 note stack_pages wins");
    assert_eq!(m_auth.stack, StackRequest { size: 16 * 4096 });
}

// ── Existing adversarial security audit vectors ──

#[test]
fn reject_pt_interp_dynamic_linking() {
    let mut b = minimal_sysv_builder();
    b.phdrs.push(PhdrSpec {
        kind: PT_INTERP,
        flags: PF_R,
        offset: 0,
        vaddr: 0,
        paddr: 0,
        filesz: 0,
        memsz: 0,
        align: 1,
    });
    assert_eq!(
        parse_elf64(PID, EPOCH, &b.build()),
        Err(ParseError::UnsupportedDynamicLink)
    );
}

#[test]
fn reject_linux_and_unknown_osabi() {
    let mut b = minimal_sysv_builder();
    b.osabi = 3; // ELFOSABI_LINUX
    assert_eq!(
        parse_elf64(PID, EPOCH, &b.build()),
        Err(ParseError::UnsupportedAbi)
    );

    b.osabi = 9; // ELFOSABI_FREEBSD
    assert_eq!(
        parse_elf64(PID, EPOCH, &b.build()),
        Err(ParseError::UnsupportedAbi)
    );
}

#[test]
fn reject_halos_osabi_without_note_halos() {
    let mut b = minimal_sysv_builder();
    b.osabi = HALOS_ELF_OSABI;
    assert_eq!(
        parse_elf64(PID, EPOCH, &b.build()),
        Err(ParseError::InvalidHalosNote)
    );
}

#[test]
fn reject_executable_gnu_stack() {
    let mut b = minimal_sysv_builder();
    b.add_gnu_stack(PF_R | PF_W | PF_X, 64 * 1024);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b.build()),
        Err(ParseError::ExecutableStackRejected)
    );
}

#[test]
fn reject_duplicate_gnu_stack() {
    let mut b = minimal_sysv_builder();
    b.add_gnu_stack(PF_R | PF_W, 64 * 1024);
    b.add_gnu_stack(PF_R | PF_W, 128 * 1024);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b.build()),
        Err(ParseError::MalformedSegments)
    );
}

#[test]
fn reject_duplicate_tls_and_malformed_tls() {
    let mut b = minimal_sysv_builder();
    b.add_tls(&[1, 2, 3, 4], 16, 8);
    b.add_tls(&[5, 6, 7, 8], 16, 8);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b2 = minimal_sysv_builder();
    b2.add_tls(&[1, 2, 3, 4], 16, 12);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b2.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b3 = minimal_sysv_builder();
    b3.add_tls(&[1, 2, 3, 4, 5, 6, 7, 8], 4, 8);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b3.build()),
        Err(ParseError::MalformedSegments)
    );
}

#[test]
fn reject_duplicate_note_halos_in_pt_note_and_sht_note() {
    let desc = HalosAbiDescV2::from_program_abi(ProgramAbi::halos_native_stackful(16));
    let n1 = encode_abi_v2_note(desc);
    let cs = encode_cspace_note(&[CSpaceSlotSpec::SELF_HEAP]);

    let mut b = minimal_sysv_builder();
    let mut notes = n1.clone();
    notes.extend_from_slice(&n1);
    notes.extend_from_slice(&cs);
    b.add_pt_note_bytes(&notes);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b.build()),
        Err(ParseError::InvalidHalosNote)
    );

    let mut b2 = minimal_sysv_builder();
    b2.add_pt_note_bytes(&n1);
    b2.add_pt_note_bytes(&n1);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b2.build()),
        Err(ParseError::InvalidHalosNote)
    );

    let mut b3 = minimal_sysv_builder();
    b3.add_sht_note_bytes(&n1);
    b3.add_sht_note_bytes(&n1);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b3.build()),
        Err(ParseError::InvalidHalosNote)
    );
}

#[test]
fn reject_malformed_and_overflowing_note_headers() {
    // n_namesz = u32::MAX (align4 overflow).
    let mut bad_namesz = [0u8; 16];
    bad_namesz[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    bad_namesz[4..8].copy_from_slice(&44u32.to_le_bytes());
    bad_namesz[8..12].copy_from_slice(&HALOS_NOTE_TYPE_ABI_V2.to_le_bytes());
    let mut b1 = minimal_sysv_builder();
    b1.add_pt_note_bytes(&bad_namesz);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b1.build()),
        Err(ParseError::InvalidElf)
    );

    // n_descsz = u32::MAX (align4 overflow).
    let mut bad_descsz = [0u8; 24];
    bad_descsz[0..4].copy_from_slice(&6u32.to_le_bytes());
    bad_descsz[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    bad_descsz[8..12].copy_from_slice(&HALOS_NOTE_TYPE_ABI_V2.to_le_bytes());
    bad_descsz[12..18].copy_from_slice(HALOS_NOTE_NAME);
    let mut b2 = minimal_sysv_builder();
    b2.add_pt_note_bytes(&bad_descsz);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b2.build()),
        Err(ParseError::InvalidElf)
    );

    // n_namesz = u32::MAX - 3.
    let mut huge_namesz = [0u8; 16];
    huge_namesz[0..4].copy_from_slice(&(u32::MAX - 3).to_le_bytes());
    let mut b3 = minimal_sysv_builder();
    b3.add_pt_note_bytes(&huge_namesz);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b3.build()),
        Err(ParseError::InvalidElf)
    );

    // Wrong descsz (12 bytes instead of 44) for ABI v2.
    let mut b4 = minimal_sysv_builder();
    let short_desc = encode_note(HALOS_NOTE_NAME, HALOS_NOTE_TYPE_ABI_V2, &[0u8; 12]);
    b4.add_pt_note_bytes(&short_desc);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b4.build()),
        Err(ParseError::InvalidHalosNote)
    );
}

#[test]
fn reject_wx_xonly_wonly_and_zero_perms_segments() {
    for bad_flags in [PF_R | PF_W | PF_X, PF_W | PF_X, PF_X, PF_W, 0] {
        let mut b = minimal_sysv_builder();
        b.add_load(0x0040_2000, &[0u8; 32], 32, bad_flags, 0x1000);
        assert_eq!(
            parse_elf64(PID, EPOCH, &b.build()),
            Err(ParseError::MalformedSegments),
            "flags={bad_flags:#x} must be rejected"
        );
    }
}

#[test]
fn reject_offset_and_table_wraparounds() {
    let mut b1 = minimal_sysv_builder();
    b1.phdrs.push(PhdrSpec {
        kind: PT_LOAD,
        flags: PF_R,
        offset: u64::MAX - 8,
        vaddr: 0x0040_2000,
        paddr: 0x0040_2000,
        filesz: 16,
        memsz: 16,
        align: 1,
    });
    assert_eq!(
        parse_elf64(PID, EPOCH, &b1.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b2 = minimal_sysv_builder();
    b2.e_phoff_override = Some(u64::MAX - 10);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b2.build()),
        Err(ParseError::InvalidElf)
    );

    let mut b3 = minimal_sysv_builder();
    b3.e_shoff_override = Some(u64::MAX - 10);
    b3.e_shnum_override = Some(1);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b3.build()),
        Err(ParseError::InvalidElf)
    );
}

#[test]
fn reject_vaddr_memsz_and_page_ceil_overflows() {
    let mut b1 = minimal_sysv_builder();
    b1.phdrs.push(PhdrSpec {
        kind: PT_LOAD,
        flags: PF_R,
        offset: 0x1000,
        vaddr: u64::MAX - 0x100,
        paddr: 0,
        filesz: 0,
        memsz: 0x200,
        align: 1,
    });
    assert_eq!(
        parse_elf64(PID, EPOCH, &b1.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b2 = minimal_sysv_builder();
    b2.phdrs.push(PhdrSpec {
        kind: PT_LOAD,
        flags: PF_R,
        offset: 0x1000,
        vaddr: u64::MAX - 0x200,
        paddr: 0,
        filesz: 0,
        memsz: 0x100,
        align: 1,
    });
    assert_eq!(
        parse_elf64(PID, EPOCH, &b2.build()),
        Err(ParseError::MalformedSegments)
    );
}

#[test]
fn reject_shared_4kib_page_segment_overlap() {
    let mut b = Elf64Builder::new(ELFOSABI_SYSV, 0x1000);
    b.add_load(0x1000, &[0xC3; 0x1100], 0x1100, PF_R | PF_X, 0x1000);
    b.add_load(0x2200, &[0x55; 0x100], 0x100, PF_R | PF_W, 0x1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut ok_b = Elf64Builder::new(ELFOSABI_SYSV, 0x1000);
    ok_b.add_load(0x1000, &[0xC3; 0x1000], 0x1000, PF_R | PF_X, 0x1000);
    ok_b.add_load(0x2000, &[0x55; 0x100], 0x100, PF_R | PF_W, 0x1000);
    assert!(parse_elf64(PID, EPOCH, &ok_b.build()).is_ok());
}

#[test]
fn reject_invalid_entry_points_zero_bss_rw_ro() {
    let mut b0 = Elf64Builder::new(ELFOSABI_SYSV, 0);
    b0.add_load(0x0040_1000, &[0xC3; 64], 64, PF_R | PF_X, 0x1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b0.build()),
        Err(ParseError::InvalidElf)
    );

    let mut b_bss = Elf64Builder::new(ELFOSABI_SYSV, 0x0040_1040);
    b_bss.add_load(0x0040_1000, &[0xC3; 64], 128, PF_R | PF_X, 0x1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_bss.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b_writable = Elf64Builder::new(ELFOSABI_SYSV, 0x0040_2000);
    b_writable.add_load(0x0040_1000, &[0xC3; 64], 64, PF_R | PF_X, 0x1000);
    b_writable.add_load(0x0040_2000, &[0xC3; 64], 64, PF_R | PF_W, 0x1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_writable.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b_readonly = Elf64Builder::new(ELFOSABI_SYSV, 0x0040_2000);
    b_readonly.add_load(0x0040_1000, &[0xC3; 64], 64, PF_R | PF_X, 0x1000);
    b_readonly.add_load(0x0040_2000, &[0xC3; 64], 64, PF_R, 0x1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_readonly.build()),
        Err(ParseError::MalformedSegments)
    );
}

#[test]
fn reject_null_page_and_kernel_half_vas() {
    let mut b_null = Elf64Builder::new(ELFOSABI_SYSV, 0x800);
    b_null.add_load(0x800, &[0xC3; 64], 64, PF_R | PF_X, 0x1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_null.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b_at_limit = minimal_sysv_builder();
    b_at_limit.add_load(USER_VA_LIMIT, &[0u8; 32], 32, PF_R, 0x1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_at_limit.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b_high_half = minimal_sysv_builder();
    b_high_half.add_load(0xFFFF_8000_0000_0000, &[0u8; 32], 32, PF_R, 0x1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_high_half.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b_cross = minimal_sysv_builder();
    b_cross.add_load(USER_VA_LIMIT - 0x1000, &[0u8; 32], 0x2000, PF_R, 0x1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_cross.build()),
        Err(ParseError::MalformedSegments)
    );
}

#[test]
fn reject_relocation_straddling_segment_end_and_nonzero_rsym() {
    let mut b1 = minimal_sysv_builder();
    b1.add_load(0x0040_2000, &[0u8; 64], 64, PF_R | PF_W, 0x1000);
    b1.add_rela_section(&[(0x0040_203C, 8, 0, 0)], 24);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b1.build()),
        Err(ParseError::TextRelocationForbidden)
    );

    let mut b2 = Elf64Builder::new(ELFOSABI_SYSV, 0x0040_1000);
    b2.add_load(0x0040_1000, &[0xC3; 0x1000], 0x1000, PF_R | PF_X, 0x1000);
    b2.add_load(0x0040_2000, &[0u8; 0x1000], 0x1000, PF_R | PF_W, 0x1000);
    b2.add_rela_section(&[(0x0040_1FFC, 8, 0, 0)], 24);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b2.build()),
        Err(ParseError::TextRelocationForbidden)
    );

    for r_type in [1u32, 8u32] {
        let mut b3 = minimal_sysv_builder();
        b3.add_load(0x0040_2000, &[0u8; 64], 64, PF_R | PF_W, 0x1000);
        b3.add_rela_section(&[(0x0040_2000, r_type, 1, 0)], 24);
        assert_eq!(
            parse_elf64(PID, EPOCH, &b3.build()),
            Err(ParseError::UnsupportedDynamicLink)
        );
    }

    let mut b4 = minimal_sysv_builder();
    b4.add_load(0x0040_2000, &[0u8; 64], 64, PF_R | PF_W, 0x1000);
    b4.add_rela_section(&[(0x0040_2000, 7, 0, 0)], 24);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b4.build()),
        Err(ParseError::UnsupportedDynamicLink)
    );

    let mut b5 = minimal_sysv_builder();
    b5.add_load(0x0040_2000, &[0u8; 64], 64, PF_R | PF_W, 0x1000);
    b5.add_rela_section(&[(0x0040_2000, 8, 0, 0)], 16);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b5.build()),
        Err(ParseError::InvalidElf)
    );

    let mut b6 = minimal_sysv_builder();
    b6.add_rela_section(&[(u64::MAX - 4, 8, 0, 0)], 24);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b6.build()),
        Err(ParseError::TextRelocationForbidden)
    );

    let mut b7 = minimal_sysv_builder();
    b7.shdrs.push(ShdrSpec {
        name: 0,
        kind: SHT_RELA,
        flags: 0,
        addr: 0,
        offset: 0x1000,
        size: 20,
        link: 0,
        info: 0,
        addralign: 8,
        entsize: 24,
    });
    assert_eq!(
        parse_elf64(PID, EPOCH, &b7.build()),
        Err(ParseError::InvalidElf)
    );

    let mut b8 = minimal_sysv_builder();
    b8.shdrs.push(ShdrSpec {
        name: 0,
        kind: SHT_RELA,
        flags: 0,
        addr: 0,
        offset: u64::MAX - 8,
        size: 24,
        link: 0,
        info: 0,
        addralign: 8,
        entsize: 24,
    });
    assert_eq!(
        parse_elf64(PID, EPOCH, &b8.build()),
        Err(ParseError::InvalidElf)
    );
}

#[test]
fn reject_segment_and_relocation_capacity_exhaustion() {
    let mut b1 = Elf64Builder::new(ELFOSABI_SYSV, 0x0040_1000);
    for i in 0..=(MAX_SEGMENTS as u64) {
        let flags = if i == 0 { PF_R | PF_X } else { PF_R };
        b1.add_load(0x0040_1000 + i * 0x1000, &[0xC3; 16], 16, flags, 0x1000);
    }
    assert_eq!(
        parse_elf64(PID, EPOCH, &b1.build()),
        Err(ParseError::ResourceExhaustion)
    );

    let mut b2 = minimal_sysv_builder();
    b2.add_load(0x0040_2000, &[0u8; 0x1000], 0x1000, PF_R | PF_W, 0x1000);
    let relocs: Vec<(u64, u32, u32, i64)> = (0..=(MAX_RELOCATIONS as u64))
        .map(|i| (0x0040_2000 + (i % 64) * 8, 8, 0, 0))
        .collect();
    b2.add_rela_section(&relocs, 24);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b2.build()),
        Err(ParseError::ResourceExhaustion)
    );
}

#[test]
fn reject_ehdr_and_alignment_malformations() {
    assert_eq!(
        parse_elf64(PID, EPOCH, &[0u8; 63]),
        Err(ParseError::InvalidElf)
    );

    let mut b_mach = minimal_sysv_builder();
    b_mach.e_machine = 183;
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_mach.build()),
        Err(ParseError::UnsupportedAbi)
    );

    let mut b_type = minimal_sysv_builder();
    b_type.e_type = 1;
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_type.build()),
        Err(ParseError::InvalidElf)
    );

    let b_empty = Elf64Builder::new(ELFOSABI_SYSV, 0x0040_1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_empty.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b_align = minimal_sysv_builder();
    b_align.phdrs.push(PhdrSpec {
        kind: PT_LOAD,
        flags: PF_R,
        offset: 0x1004,
        vaddr: 0x0040_2000,
        paddr: 0x0040_2000,
        filesz: 16,
        memsz: 16,
        align: 0x1000,
    });
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_align.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b_npot = minimal_sysv_builder();
    b_npot.add_load(0x0040_2000, &[0u8; 16], 16, PF_R, 3000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_npot.build()),
        Err(ParseError::MalformedSegments)
    );
}

#[test]
fn pt_gnu_relro_splits_rw_prefix_cleanly_and_permits_relro_relocs() {
    let mut b = Elf64Builder::new(ELFOSABI_SYSV, 0x0040_1000);
    b.add_load(0x0040_1000, &[0xC3; 0x100], 0x100, PF_R | PF_X, 0x1000);
    let rw_off = b.add_load(0x0040_2000, &[0xAA; 0x1100], 0x1400, PF_R | PF_W, 0x1000);
    b.add_gnu_relro(rw_off, 0x0040_2000, 0x1000, 0x1000);
    b.add_rela_section(
        &[
            (0x0040_2FF8, 1, 0, 0x0040_1000),
            (0x0040_3000, 8, 0, 0x0040_1000),
        ],
        24,
    );

    let manifest = parse_elf64(PID, EPOCH, &b.build()).expect("RELRO split should parse");
    assert_eq!(manifest.load_bias, 0);
    assert_eq!(manifest.segment_count, 3);
    assert_eq!(manifest.segments()[0].perms, SegmentPerms::ReadExecute);
    assert_eq!(manifest.segments()[1].perms, SegmentPerms::RelRo);
    assert_eq!(manifest.segments()[1].virt_addr, 0x0040_2000);
    assert_eq!(manifest.segments()[1].file_size, 0x1000);
    assert_eq!(manifest.segments()[1].mem_size, 0x1000);
    assert_eq!(manifest.segments()[1].source_offset, rw_off);
    assert_eq!(manifest.segments()[2].perms, SegmentPerms::ReadWrite);
    assert_eq!(manifest.segments()[2].virt_addr, 0x0040_3000);
    assert_eq!(manifest.segments()[2].file_size, 0x100);
    assert_eq!(manifest.segments()[2].mem_size, 0x400);
    assert_eq!(manifest.segments()[2].source_offset, rw_off + 0x1000);
    assert_eq!(manifest.relocation_count, 2);

    let mut b_full = Elf64Builder::new(ELFOSABI_SYSV, 0x0040_1000);
    b_full.add_load(0x0040_1000, &[0xC3; 0x100], 0x100, PF_R | PF_X, 0x1000);
    let rw_off2 = b_full.add_load(0x0040_2000, &[0xBB; 0x200], 0x200, PF_R | PF_W, 0x1000);
    b_full.add_gnu_relro(rw_off2, 0x0040_2000, 0x200, 0x200);
    let m_full = parse_elf64(PID, EPOCH, &b_full.build()).expect("full RELRO converts cleanly");
    assert_eq!(m_full.segment_count, 2);
    assert_eq!(m_full.segments()[1].perms, SegmentPerms::RelRo);
}

#[test]
fn reject_malformed_pt_gnu_relro_cases() {
    let mut b1 = minimal_sysv_builder();
    let rw_off = b1.add_load(0x0040_2000, &[0xAA; 0x1200], 0x1200, PF_R | PF_W, 0x1000);
    b1.add_gnu_relro(rw_off, 0x0040_2000, 0x800, 0x800);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b1.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b2 = minimal_sysv_builder();
    let rw_off2 = b2.add_load(0x0040_2000, &[0xAA; 0x2000], 0x2000, PF_R | PF_W, 0x1000);
    b2.add_gnu_relro(rw_off2 + 0x1000, 0x0040_3000, 0x1000, 0x1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b2.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b3 = minimal_sysv_builder();
    b3.add_gnu_relro(0x1000, 0x0040_1000, 64, 64);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b3.build()),
        Err(ParseError::MalformedSegments)
    );

    let mut b4 = minimal_sysv_builder();
    let rw_off4 = b4.add_load(0x0040_2000, &[0xAA; 0x1000], 0x1000, PF_R | PF_W, 0x1000);
    b4.add_gnu_relro(rw_off4, 0x0040_2000, 0x1000, 0x1000);
    b4.add_gnu_relro(rw_off4, 0x0040_2000, 0x1000, 0x1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b4.build()),
        Err(ParseError::MalformedSegments)
    );
}

#[test]
fn reject_text_rodata_and_relro_boundary_straddle_relocations() {
    let mut b_text = minimal_sysv_builder();
    b_text.add_rela_section(&[(0x0040_1008, 1, 0, 0x0040_1000)], 24);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_text.build()),
        Err(ParseError::TextRelocationForbidden)
    );

    let mut b_ro = minimal_sysv_builder();
    b_ro.add_load(0x0040_2000, &[0xAA; 64], 64, PF_R, 0x1000);
    b_ro.add_rela_section(&[(0x0040_2008, 8, 0, 0x0040_1000)], 24);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_ro.build()),
        Err(ParseError::TextRelocationForbidden)
    );

    let mut b_straddle = minimal_sysv_builder();
    let rw_off = b_straddle.add_load(0x0040_2000, &[0xAA; 0x1200], 0x1200, PF_R | PF_W, 0x1000);
    b_straddle.add_gnu_relro(rw_off, 0x0040_2000, 0x1000, 0x1000);
    b_straddle.add_rela_section(&[(0x0040_2FFC, 1, 0, 0)], 24);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_straddle.build()),
        Err(ParseError::TextRelocationForbidden)
    );
}

#[test]
fn reject_pt_tls_on_stackless_abi_images() {
    let mut b_native = Elf64Builder::new(HALOS_ELF_OSABI, 0x0040_1000);
    b_native.add_pt_note_bytes(&encode_halos_v2_notes(
        ProgramAbi::halos_native_stackless(64, 0, TEST_SCHEMA_HASH),
        &[CSpaceSlotSpec::SELF_HEAP],
    ));
    b_native.add_load(0x0040_1000, &[0xC3; 64], 64, PF_R | PF_X, 0x1000);
    b_native.add_tls(&[0x11; 8], 16, 8);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_native.build()),
        Err(ParseError::TlsForbiddenInStackless)
    );

    let mut b_rune = Elf64Builder::new(HALOS_ELF_OSABI, 0x0040_1000);
    b_rune.add_pt_note_bytes(&encode_halos_v2_notes(
        ProgramAbi::halos_rune_stackless(64, 0, TEST_SCHEMA_HASH),
        &[CSpaceSlotSpec::SELF_HEAP],
    ));
    b_rune.add_load(0x0040_1000, &[0xC3; 64], 64, PF_R | PF_X, 0x1000);
    b_rune.add_tls(&[0x22; 8], 16, 8);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_rune.build()),
        Err(ParseError::TlsForbiddenInStackless)
    );
}

#[test]
fn enforce_user_space_va_limit_pml4_255_boundary() {
    assert_eq!(USER_SPACE_VA_LIMIT, 0x0000_7F80_0000_0000);
    assert_eq!(USER_VA_LIMIT, USER_SPACE_VA_LIMIT as u64);

    let mut b_ok = minimal_sysv_builder();
    b_ok.add_load(USER_VA_LIMIT - 0x1000, &[0xAA; 64], 64, PF_R, 0x1000);
    assert!(parse_elf64(PID, EPOCH, &b_ok.build()).is_ok());

    let mut b_bad = minimal_sysv_builder();
    b_bad.add_load(USER_VA_LIMIT, &[0xAA; 64], 64, PF_R, 0x1000);
    assert_eq!(
        parse_elf64(PID, EPOCH, &b_bad.build()),
        Err(ParseError::MalformedSegments)
    );
}

#[test]
fn crate_source_hygiene_no_std_and_forbid_unsafe() {
    let lib_src = include_str!("lib.rs");
    let elf_src = include_str!("elf.rs");
    let note_src = include_str!("note.rs");
    let reloc_src = include_str!("reloc.rs");

    assert!(lib_src.contains("#![no_std]"));
    assert!(lib_src.contains("#![forbid(unsafe_code)]"));

    for src in [lib_src, elf_src, note_src, reloc_src] {
        assert!(!src.contains("extern crate std"));
        assert!(!src.contains("extern crate alloc"));
        assert!(!src.contains("use std::"));
        assert!(!src.contains("unsafe {"));
        assert!(!src.contains("unsafe fn"));
    }

    // Ensure CSpaceLayout & ExecFlavour are exercised in tests.
    let _ = CSpaceLayout::heap_only();
    let _ = ExecFlavour::Stackful { stack_pages: 1 };
}
