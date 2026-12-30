//! Pure `#![forbid(unsafe_code)]` ELF64 `ET_EXEC` validator & `PT_NOTE` parser
//! for Ring-0 `\HALOS\KERNEL.ELF` (`ARCH-QA-LOG QA-036 §1 & §3`).
//!
//! Extracts:
//! - All higher-half `PT_LOAD` segments (`p_vaddr >= KERNEL_VMA_BASE`), enforcing
//!   strict W^X (`!(PF_W && PF_X)`), non-overlapping page-aligned virtual bounds,
//!   and bounded file offsets.
//! - Mandatory `.note.HalosBoot` notes:
//!   - `HALOS_ELFNOTE_UEFI64_ENTRY (0x4841_0010)` -> `_uefi_start64` VA
//!   - `HALOS_ELFNOTE_BOOT_STACK_GUARD (0x4841_0011)` -> `_boot_stack_guard` VA

use halos_abi::{
    HALOS_BOOT_ELFNOTE_NAME, HALOS_ELFNOTE_BOOT_STACK_GUARD, HALOS_ELFNOTE_UEFI64_ENTRY,
};

pub const KERNEL_VMA_BASE: u64 = 0xFFFF_FFFF_8000_0000;
pub const MAX_KERNEL_LOAD_SEGMENTS: usize = 16;

pub const PF_X: u32 = 1 << 0;
pub const PF_W: u32 = 1 << 1;
pub const PF_R: u32 = 1 << 2;

const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const MAX_KERNEL_SPAN_BYTES: u64 = 64 * 1024 * 1024;
const PAGE_SIZE: u64 = 4096;

#[derive(Copy, Clone, Debug, Default)]
pub struct KernelLoadSegment {
    pub vaddr: u64,
    pub file_offset: usize,
    pub file_size: usize,
    pub mem_size: u64,
    pub flags: u32,
}

#[derive(Copy, Clone, Debug)]
pub struct ParsedKernelElf {
    pub entry_va: u64,
    pub boot_stack_guard_va: u64,
    /// Page-aligned minimum higher-half `PT_LOAD` virtual address (`== _text_start`, `QA-036 §3(1)`).
    pub kernel_vma_base: u64,
    /// Page-aligned total higher-half virtual/physical span (`_data_end - _text_start`).
    pub kernel_span_bytes: u64,
    pub segments: [KernelLoadSegment; MAX_KERNEL_LOAD_SEGMENTS],
    pub segment_count: usize,
}

impl ParsedKernelElf {
    pub fn segments(&self) -> &[KernelLoadSegment] {
        &self.segments[..self.segment_count]
    }
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, &'static str> {
    let s = bytes.get(off..off + 2).ok_or("ELF truncated u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, &'static str> {
    let s = bytes.get(off..off + 4).ok_or("ELF truncated u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(bytes: &[u8], off: usize) -> Result<u64, &'static str> {
    let s = bytes.get(off..off + 8).ok_or("ELF truncated u64")?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

const fn align_down_4k(v: u64) -> u64 {
    v & !(PAGE_SIZE - 1)
}

fn align_up_4k(v: u64) -> Result<u64, &'static str> {
    let sum = v.checked_add(PAGE_SIZE - 1).ok_or("ELF align overflow")?;
    Ok(sum & !(PAGE_SIZE - 1))
}

fn parse_halos_boot_notes(
    note_bytes: &[u8],
    entry_va: &mut Option<u64>,
    guard_va: &mut Option<u64>,
) -> Result<(), &'static str> {
    let mut off = 0usize;
    while off + 12 <= note_bytes.len() {
        let namesz = usize::try_from(read_u32(note_bytes, off)?).map_err(|_| "note namesz")?;
        let descsz = usize::try_from(read_u32(note_bytes, off + 4)?).map_err(|_| "note descsz")?;
        let ntype = read_u32(note_bytes, off + 8)?;

        let name_start = off + 12;
        let name_end = name_start.checked_add(namesz).ok_or("note name overflow")?;
        let desc_start = (name_end.checked_add(3).ok_or("note align overflow")?) & !3usize;
        let desc_end = desc_start.checked_add(descsz).ok_or("note desc overflow")?;
        let next_off = (desc_end.checked_add(3).ok_or("note next overflow")?) & !3usize;
        if desc_end > note_bytes.len() || next_off <= off {
            return Err("malformed ELF PT_NOTE record");
        }

        let name = &note_bytes[name_start..name_end];
        let desc = &note_bytes[desc_start..desc_end];
        if name == HALOS_BOOT_ELFNOTE_NAME {
            if ntype == HALOS_ELFNOTE_UEFI64_ENTRY {
                if descsz != 8 {
                    return Err("malformed HALOS_ELFNOTE_UEFI64_ENTRY descriptor length");
                }
                if entry_va.is_some() {
                    return Err("duplicate HALOS_ELFNOTE_UEFI64_ENTRY PT_NOTE");
                }
                *entry_va = Some(read_u64(desc, 0)?);
            } else if ntype == HALOS_ELFNOTE_BOOT_STACK_GUARD {
                if descsz != 8 {
                    return Err("malformed HALOS_ELFNOTE_BOOT_STACK_GUARD descriptor length");
                }
                if guard_va.is_some() {
                    return Err("duplicate HALOS_ELFNOTE_BOOT_STACK_GUARD PT_NOTE");
                }
                *guard_va = Some(read_u64(desc, 0)?);
            }
        }
        off = next_off;
    }
    Ok(())
}

fn parse_load_segment(
    elf: &[u8],
    ph_off: usize,
) -> Result<Option<KernelLoadSegment>, &'static str> {
    let p_flags = read_u32(elf, ph_off + 4)?;
    let p_offset = read_u64(elf, ph_off + 8)?;
    let p_vaddr = read_u64(elf, ph_off + 16)?;
    let p_filesz = read_u64(elf, ph_off + 32)?;
    let p_memsz = read_u64(elf, ph_off + 40)?;

    if p_memsz == 0 || p_vaddr < KERNEL_VMA_BASE {
        return Ok(None);
    }
    if (p_flags & PF_R) == 0 {
        return Err("kernel ELF PT_LOAD missing PF_R");
    }
    if (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
        return Err("kernel ELF violates W^X (PF_W | PF_X)");
    }
    if p_filesz > p_memsz {
        return Err("kernel ELF PT_LOAD has p_filesz > p_memsz");
    }
    let file_end = p_offset
        .checked_add(p_filesz)
        .ok_or("kernel ELF PT_LOAD file overflow")?;
    if file_end > elf.len() as u64 {
        return Err("kernel ELF PT_LOAD extends past EOF");
    }
    if !p_vaddr.is_multiple_of(PAGE_SIZE) {
        return Err("higher-half kernel PT_LOAD is not 4 KiB aligned");
    }
    let file_offset = usize::try_from(p_offset).map_err(|_| "p_offset overflow")?;
    let file_size = usize::try_from(p_filesz).map_err(|_| "p_filesz overflow")?;
    Ok(Some(KernelLoadSegment {
        vaddr: p_vaddr,
        file_offset,
        file_size,
        mem_size: p_memsz,
        flags: p_flags,
    }))
}

fn validate_segments_and_notes(
    segments: &[KernelLoadSegment],
    entry: u64,
    guard: u64,
) -> Result<(), &'static str> {
    if !guard.is_multiple_of(PAGE_SIZE) {
        return Err("boot stack guard VA is not 4 KiB aligned");
    }
    let guard_end = guard
        .checked_add(PAGE_SIZE)
        .ok_or("boot stack guard VA overflow")?;
    if entry == guard || (entry >= guard && entry < guard_end) {
        return Err("UEFI64 entry VA collides with boot stack guard page");
    }

    let mut entry_in_exec = false;
    let mut guard_in_writable = false;

    for (i, seg) in segments.iter().enumerate() {
        let seg_end = align_up_4k(
            seg.vaddr
                .checked_add(seg.mem_size)
                .ok_or("PT_LOAD vaddr end overflow")?,
        )?;
        for prev in &segments[..i] {
            let prev_end = align_up_4k(
                prev.vaddr
                    .checked_add(prev.mem_size)
                    .ok_or("PT_LOAD vaddr end overflow")?,
            )?;
            if seg.vaddr < prev_end && prev.vaddr < seg_end {
                return Err("overlapping higher-half kernel PT_LOAD segments");
            }
        }

        let file_size_u64 =
            u64::try_from(seg.file_size).map_err(|_| "PT_LOAD file_size overflow")?;
        let file_end = seg
            .vaddr
            .checked_add(file_size_u64)
            .ok_or("PT_LOAD file end overflow")?;
        if (seg.flags & PF_X) != 0 && entry >= seg.vaddr && entry < file_end {
            entry_in_exec = true;
        }
        if (seg.flags & PF_W) != 0 && guard >= seg.vaddr && guard_end <= seg_end {
            guard_in_writable = true;
        }
    }

    if !entry_in_exec {
        return Err("UEFI64 entry VA outside executable PT_LOAD file range");
    }
    if !guard_in_writable {
        return Err("boot stack guard VA outside writable PT_LOAD segment");
    }
    Ok(())
}

/// Validate ELF64 header, higher-half `PT_LOAD` segments, and `.note.HalosBoot` entries.
pub fn parse_kernel_elf(elf: &[u8]) -> Result<ParsedKernelElf, &'static str> {
    if elf.len() < 64 || &elf[0..4] != b"\x7fELF" || elf[4] != 2 || elf[5] != 1 {
        return Err("not a little-endian ELF64 binary");
    }
    if read_u16(elf, 16)? != ET_EXEC || read_u16(elf, 18)? != EM_X86_64 {
        return Err("kernel ELF must be x86_64 ET_EXEC");
    }
    let e_phoff = usize::try_from(read_u64(elf, 32)?).map_err(|_| "e_phoff overflow")?;
    let e_phentsize = usize::from(read_u16(elf, 54)?);
    let e_phnum = usize::from(read_u16(elf, 56)?);
    if e_phentsize < 56 || e_phnum == 0 || e_phnum > 64 {
        return Err("invalid ELF64 program header table");
    }
    let ph_end = e_phoff
        .checked_add(
            e_phentsize
                .checked_mul(e_phnum)
                .ok_or("ph table size overflow")?,
        )
        .ok_or("ph table end overflow")?;
    if ph_end > elf.len() {
        return Err("ELF64 program header table extends past EOF");
    }

    let mut segments = [KernelLoadSegment::default(); MAX_KERNEL_LOAD_SEGMENTS];
    let mut segment_count = 0usize;
    let mut min_vma = u64::MAX;
    let mut max_vma = 0u64;
    let mut entry_va: Option<u64> = None;
    let mut guard_va: Option<u64> = None;

    for i in 0..e_phnum {
        let ph_off = e_phoff + i * e_phentsize;
        let p_type = read_u32(elf, ph_off)?;
        if p_type == PT_LOAD {
            if let Some(seg) = parse_load_segment(elf, ph_off)? {
                if segment_count >= MAX_KERNEL_LOAD_SEGMENTS {
                    return Err("too many higher-half kernel PT_LOAD segments");
                }
                let seg_end = align_up_4k(
                    seg.vaddr
                        .checked_add(seg.mem_size)
                        .ok_or("PT_LOAD vaddr end overflow")?,
                )?;
                min_vma = min_vma.min(align_down_4k(seg.vaddr));
                max_vma = max_vma.max(seg_end);
                segments[segment_count] = seg;
                segment_count += 1;
            }
        } else if p_type == PT_NOTE {
            let p_offset = usize::try_from(read_u64(elf, ph_off + 8)?).map_err(|_| "note off")?;
            let p_filesz = usize::try_from(read_u64(elf, ph_off + 32)?).map_err(|_| "note sz")?;
            let note_end = p_offset.checked_add(p_filesz).ok_or("note end overflow")?;
            if note_end > elf.len() {
                return Err("ELF PT_NOTE extends past EOF");
            }
            parse_halos_boot_notes(&elf[p_offset..note_end], &mut entry_va, &mut guard_va)?;
        }
    }

    if segment_count == 0 || min_vma >= max_vma {
        return Err("kernel ELF has no higher-half PT_LOAD segments");
    }
    let span = max_vma - min_vma;
    if span > MAX_KERNEL_SPAN_BYTES {
        return Err("kernel higher-half span exceeds 64 MiB safety bound");
    }

    let entry = entry_va.ok_or("missing HALOS_ELFNOTE_UEFI64_ENTRY PT_NOTE")?;
    let guard = guard_va.ok_or("missing HALOS_ELFNOTE_BOOT_STACK_GUARD PT_NOTE")?;
    validate_segments_and_notes(&segments[..segment_count], entry, guard)?;

    Ok(ParsedKernelElf {
        entry_va: entry,
        boot_stack_guard_va: guard,
        kernel_vma_base: min_vma,
        kernel_span_bytes: span,
        segments,
        segment_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT_VA: u64 = KERNEL_VMA_BASE + 0x0010_0000;
    const RODATA_VA: u64 = KERNEL_VMA_BASE + 0x0010_2000;
    const DATA_VA: u64 = KERNEL_VMA_BASE + 0x0010_3000;

    struct PhdrSpec {
        kind: u32,
        flags: u32,
        offset: u64,
        vaddr: u64,
        filesz: u64,
        memsz: u64,
    }

    fn write_phdr(buf: &mut [u8], idx: usize, spec: &PhdrSpec) {
        let off = 64 + idx * 56;
        buf[off..off + 4].copy_from_slice(&spec.kind.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&spec.flags.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&spec.offset.to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&spec.vaddr.to_le_bytes());
        buf[off + 32..off + 40].copy_from_slice(&spec.filesz.to_le_bytes());
        buf[off + 40..off + 48].copy_from_slice(&spec.memsz.to_le_bytes());
    }

    fn append_note(buf: &mut [u8], pos: &mut usize, ntype: u32, val: u64) {
        let p = *pos;
        buf[p..p + 4].copy_from_slice(&6u32.to_le_bytes());
        buf[p + 4..p + 8].copy_from_slice(&8u32.to_le_bytes());
        buf[p + 8..p + 12].copy_from_slice(&ntype.to_le_bytes());
        buf[p + 12..p + 18].copy_from_slice(HALOS_BOOT_ELFNOTE_NAME);
        buf[p + 20..p + 28].copy_from_slice(&val.to_le_bytes());
        *pos = p + 28;
    }

    fn build_synthetic_kernel_elf(
        segs: &[(u32, u64, u64, u64)],
        notes: &[(u32, u64)],
    ) -> [u8; 4096] {
        let mut buf = [0u8; 4096];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        buf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        let phnum = u16::try_from(segs.len() + 1).unwrap();
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());

        for (i, &(flags, vaddr, filesz, memsz)) in segs.iter().enumerate() {
            write_phdr(
                &mut buf,
                i,
                &PhdrSpec {
                    kind: PT_LOAD,
                    flags,
                    offset: 0x400,
                    vaddr,
                    filesz,
                    memsz,
                },
            );
        }

        let note_off = 0x800usize;
        let mut pos = note_off;
        for &(ntype, val) in notes {
            append_note(&mut buf, &mut pos, ntype, val);
        }
        let note_len = u64::try_from(pos - note_off).unwrap();
        write_phdr(
            &mut buf,
            segs.len(),
            &PhdrSpec {
                kind: PT_NOTE,
                flags: PF_R,
                offset: note_off as u64,
                vaddr: 0,
                filesz: note_len,
                memsz: note_len,
            },
        );
        buf
    }

    #[test]
    fn valid_higher_half_kernel_elf_passes() {
        let elf = build_synthetic_kernel_elf(
            &[
                (PF_R | PF_X, TEXT_VA, 0x400, 0x1200),
                (PF_R, RODATA_VA, 0x200, 0x200),
                (PF_R | PF_W, DATA_VA, 0x200, 0x3000),
            ],
            &[
                (HALOS_ELFNOTE_UEFI64_ENTRY, TEXT_VA + 0x100),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, DATA_VA + 0x1000),
            ],
        );
        let parsed = parse_kernel_elf(&elf).expect("valid synthetic kernel ELF");
        assert_eq!(parsed.entry_va, TEXT_VA + 0x100);
        assert_eq!(parsed.boot_stack_guard_va, DATA_VA + 0x1000);
        assert_eq!(parsed.kernel_vma_base, TEXT_VA);
        assert_eq!(parsed.kernel_span_bytes, 0x6000);
        assert_eq!(parsed.segment_count, 3);
    }

    #[test]
    fn rejects_overlapping_pt_load_segments() {
        // Text has memsz=0x1500 -> aligned end TEXT_VA + 0x2000; overlap with seg2 at TEXT_VA + 0x1000.
        let elf = build_synthetic_kernel_elf(
            &[
                (PF_R | PF_X, TEXT_VA, 0x400, 0x1500),
                (PF_R | PF_W, TEXT_VA + 0x1000, 0x200, 0x2000),
            ],
            &[
                (HALOS_ELFNOTE_UEFI64_ENTRY, TEXT_VA + 0x80),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, TEXT_VA + 0x2000),
            ],
        );
        assert!(parse_kernel_elf(&elf).is_err());

        // Identical VMA overlap (RX vs RW alias).
        let alias = build_synthetic_kernel_elf(
            &[
                (PF_R | PF_X, TEXT_VA, 0x400, 0x1000),
                (PF_R | PF_W, TEXT_VA, 0x400, 0x1000),
            ],
            &[
                (HALOS_ELFNOTE_UEFI64_ENTRY, TEXT_VA + 0x80),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, TEXT_VA),
            ],
        );
        assert!(parse_kernel_elf(&alias).is_err());
    }

    #[test]
    fn rejects_non_executable_or_out_of_file_entry_va() {
        let base_segs = [
            (PF_R | PF_X, TEXT_VA, 0x400, 0x1800),
            (PF_R, RODATA_VA, 0x200, 0x200),
            (PF_R | PF_W, DATA_VA, 0x200, 0x2000),
        ];
        // Entry inside RW segment -> reject.
        let entry_in_data = build_synthetic_kernel_elf(
            &base_segs,
            &[
                (HALOS_ELFNOTE_UEFI64_ENTRY, DATA_VA + 0x10),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, DATA_VA + 0x1000),
            ],
        );
        assert!(parse_kernel_elf(&entry_in_data).is_err());

        // Entry inside RO segment -> reject.
        let entry_in_rodata = build_synthetic_kernel_elf(
            &base_segs,
            &[
                (HALOS_ELFNOTE_UEFI64_ENTRY, RODATA_VA + 0x10),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, DATA_VA + 0x1000),
            ],
        );
        assert!(parse_kernel_elf(&entry_in_rodata).is_err());

        // Entry inside executable segment's zero-filled BSS tail (>= vaddr + filesz) -> reject.
        let entry_in_bss_tail = build_synthetic_kernel_elf(
            &base_segs,
            &[
                (HALOS_ELFNOTE_UEFI64_ENTRY, TEXT_VA + 0x400),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, DATA_VA + 0x1000),
            ],
        );
        assert!(parse_kernel_elf(&entry_in_bss_tail).is_err());
    }

    #[test]
    fn rejects_invalid_guard_va_placement() {
        let base_segs = [
            (PF_R | PF_X, TEXT_VA, 0x400, 0x1000),
            (PF_R, RODATA_VA, 0x200, 0x1000),
            (PF_R | PF_W, DATA_VA, 0x200, 0x2000),
        ];
        // Guard inside executable segment -> reject.
        let guard_in_text = build_synthetic_kernel_elf(
            &base_segs,
            &[
                (HALOS_ELFNOTE_UEFI64_ENTRY, TEXT_VA + 0x80),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, TEXT_VA),
            ],
        );
        assert!(parse_kernel_elf(&guard_in_text).is_err());

        // Guard inside RO segment -> reject.
        let guard_in_rodata = build_synthetic_kernel_elf(
            &base_segs,
            &[
                (HALOS_ELFNOTE_UEFI64_ENTRY, TEXT_VA + 0x80),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, RODATA_VA),
            ],
        );
        assert!(parse_kernel_elf(&guard_in_rodata).is_err());

        // Guard in unmapped gap between TEXT and RODATA -> reject.
        let guard_in_gap = build_synthetic_kernel_elf(
            &base_segs,
            &[
                (HALOS_ELFNOTE_UEFI64_ENTRY, TEXT_VA + 0x80),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, TEXT_VA + 0x1000),
            ],
        );
        assert!(parse_kernel_elf(&guard_in_gap).is_err());

        // Unaligned guard inside RW -> reject.
        let guard_unaligned = build_synthetic_kernel_elf(
            &base_segs,
            &[
                (HALOS_ELFNOTE_UEFI64_ENTRY, TEXT_VA + 0x80),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, DATA_VA + 0x100),
            ],
        );
        assert!(parse_kernel_elf(&guard_unaligned).is_err());
    }

    #[test]
    fn rejects_duplicate_halos_boot_notes() {
        let base_segs = [
            (PF_R | PF_X, TEXT_VA, 0x400, 0x1000),
            (PF_R | PF_W, DATA_VA, 0x200, 0x2000),
        ];
        let dup_entry = build_synthetic_kernel_elf(
            &base_segs,
            &[
                (HALOS_ELFNOTE_UEFI64_ENTRY, TEXT_VA + 0x80),
                (HALOS_ELFNOTE_UEFI64_ENTRY, TEXT_VA + 0x90),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, DATA_VA + 0x1000),
            ],
        );
        assert!(parse_kernel_elf(&dup_entry).is_err());

        let dup_guard = build_synthetic_kernel_elf(
            &base_segs,
            &[
                (HALOS_ELFNOTE_UEFI64_ENTRY, TEXT_VA + 0x80),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, DATA_VA),
                (HALOS_ELFNOTE_BOOT_STACK_GUARD, DATA_VA + 0x1000),
            ],
        );
        assert!(parse_kernel_elf(&dup_guard).is_err());
    }
}
