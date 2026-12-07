//! Unprivileged, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency
//! ELF64-to-Manifest parser for HALOS v0.6.0 **Berth**.
//!
//! Berth holds zero kernel authority, performs no memory mapping, performs no
//! heap allocation, and never resolves symbols. It validates an opaque ELF64
//! byte slice and emits a fixed-capacity, copy-only [`ManifestBuf`] (or wire-
//! encoded [`BerthEvent`]) conforming to:
//!
//! - `SENTINEL-SPEC-v0_6_0.md` (§2.1–§2.2, §5.4)
//! - `HALOS-MEMORY-SPEC-v0_6_0.md` (§1, §4.4, §6.1)
//! - `ARCH-QA-LOG.md` (`QA-005`)

#![no_std]
#![forbid(unsafe_code)]

mod elf;
mod note;
mod reloc;

#[cfg(test)]
mod tests;

use halos_abi::cap::CSpaceSlotSpec;
use halos_abi::memory::{ExecFlavour, ProgramAbi, RuntimeSubstrate};
use halos_abi::privileged::{
    BerthEvent, ImageParsed, MAX_SEGMENTS, ManifestBuf, ParseError, ParseFailed, Segment,
    SegmentPerms, StackRequest, TlsTemplate,
};
use halos_abi::types::{ELFOSABI_SYSV, Epoch, MAX_REGIONS, ProcessId};
use halos_abi::wire::{WireCodec, WireError, WireWriter};

use crate::elf::{
    Ehdr64, PAGE_SIZE, PF_R, PF_W, PF_X, PHDR64_SIZE, PT_GNU_RELRO, PT_GNU_STACK, PT_INTERP,
    PT_LOAD, PT_NOTE, PT_TLS, SHDR64_SIZE, SHT_NOTE, checked_slice, page_ceil, page_floor,
    read_u32_le, read_u64_le,
};
use crate::note::{ParsedHalosNotes, parse_note_records};

pub use halos_abi::cap::CSPACE_SLOT_SPEC_WIRE_SIZE as HALOS_NOTE_CSPACE_SLOT_SIZE;
pub use halos_abi::memory::HALOS_ABI_DESC_V2_SIZE as HALOS_NOTE_ABI_V2_DESC_SIZE;

/// Default stack size (64 KiB) for foreign System V AMD64 images when
/// `PT_GNU_STACK` is absent or carries `p_memsz == 0` (SENTINEL §5.4).
pub const DEFAULT_STACK_SIZE: u64 = 64 * 1024;

/// Default stack page count matching [`DEFAULT_STACK_SIZE`] (`16` pages = 64 KiB).
pub const DEFAULT_STACK_PAGES: u32 = (DEFAULT_STACK_SIZE / PAGE_SIZE) as u32;

/// Exclusive upper bound of per-process persistent user-space virtual addresses
/// (`0x0000_0000_0000_1000..0x0000_7F80_0000_0000`, `PML4[0..255]`, reserving
/// `PML4[255]` for Option B `CorePollStack` and the top canonical page as a
/// CVE-2012-0217 `SYSRETQ` guard).
pub use halos_abi::{USER_SPACE_VA_LIMIT, USER_VA_LIMIT, USER_VA_MIN};

/// Validated ELF64 `PT_GNU_RELRO` range recorded during PHDR scanning.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct GnuRelroSpec {
    offset: u64,
    vaddr: u64,
    filesz: u64,
    end: u64,
}

/// Decode ELF64 `p_flags` into structural W^X [`SegmentPerms`].
///
/// Enforces W^X and requires `PF_R`: only `R`, `RW`, and `RX` are legal.
/// Write+Execute, execute-only, write-only, and zero permissions are rejected
/// with [`ParseError::MalformedSegments`].
#[inline]
pub fn decode_perms(p_flags: u32) -> Result<SegmentPerms, ParseError> {
    let masked = p_flags & (PF_X | PF_W | PF_R);
    let has_r = (masked & PF_R) != 0;
    let has_w = (masked & PF_W) != 0;
    let has_x = (masked & PF_X) != 0;

    if has_w && has_x {
        return Err(ParseError::MalformedSegments);
    }

    match (has_r, has_w, has_x) {
        (true, false, false) => Ok(SegmentPerms::ReadOnly),
        (true, true, false) => Ok(SegmentPerms::ReadWrite),
        (true, false, true) => Ok(SegmentPerms::ReadExecute),
        _ => Err(ParseError::MalformedSegments),
    }
}

/// Number of regions synthesized by the kernel constructor beyond the
/// manifest's `PT_LOAD` segments (HALOS-MEMORY §4.8, §7).
///
/// - Stackless arms (`HalosNative`, `HalosRune(Stackless)`): 1 (`HEAP`).
/// - Stackful arms (`HalosRune(Stackful)`, `SystemVAmd64`): 3 (`HEAP`, `STACK`,
///   `GUARD`), plus 1 when `has_tls` is `true` (`TLS`).
#[inline]
pub const fn synthesized_regions(abi: ProgramAbi, has_tls: bool) -> usize {
    abi.synthesized_region_count(has_tls)
}

/// Parse and validate an ELF64 program image directly into a caller-supplied
/// [`ManifestBuf`] without heap allocation, unsafe code, or a large stack
/// return copy.
///
/// On error, resets `out.segment_count`, `out.relocation_count`, and
/// `out.cspace_slot_count` to `0` so failed parses never leave dirty partial
/// records in `out`.
pub fn parse_elf64_into(
    pid: ProcessId,
    epoch: Epoch,
    image: &[u8],
    out: &mut ManifestBuf,
) -> Result<(), ParseError> {
    let res = parse_elf64_inner(pid, epoch, image, out);
    if res.is_err() {
        out.load_bias = 0;
        out.segment_count = 0;
        out.relocation_count = 0;
        out.cspace_slot_count = 0;
        out.cspace_layout.fill(CSpaceSlotSpec::EMPTY);
        out.tls = None;
    }
    res
}

fn parse_elf64_inner(
    pid: ProcessId,
    epoch: Epoch,
    image: &[u8],
    out: &mut ManifestBuf,
) -> Result<(), ParseError> {
    let ehdr = Ehdr64::parse(image)?;

    out.pid = pid;
    out.epoch = epoch;
    out.abi = ProgramAbi::systemv_amd64(DEFAULT_STACK_PAGES);
    out.entry_point = ehdr.e_entry;
    out.load_bias = 0;
    out.segment_count = 0;
    out.relocation_count = 0;
    out.cspace_slot_count = 0;
    out.cspace_layout.fill(CSpaceSlotSpec::EMPTY);
    out.stack = StackRequest { size: 0 };
    out.tls = None;

    let mut seg_pages = [(0u64, 0u64); MAX_SEGMENTS];
    let mut seen_gnu_stack = false;
    let mut gnu_stack_size = DEFAULT_STACK_SIZE;
    let mut tls: Option<TlsTemplate> = None;
    let mut relro: Option<GnuRelroSpec> = None;
    let mut notes = ParsedHalosNotes::default();

    // Single-pass PHDR scan.
    let ph_stride = usize::from(PHDR64_SIZE);
    for idx in 0..usize::from(ehdr.e_phnum) {
        let base = ehdr
            .e_phoff
            .checked_add(idx * ph_stride)
            .ok_or(ParseError::InvalidElf)?;

        let p_type = read_u32_le(image, base).ok_or(ParseError::InvalidElf)?;
        let p_flags = read_u32_le(image, base + 4).ok_or(ParseError::InvalidElf)?;
        let p_offset = read_u64_le(image, base + 8).ok_or(ParseError::InvalidElf)?;
        let p_vaddr = read_u64_le(image, base + 16).ok_or(ParseError::InvalidElf)?;
        let p_filesz = read_u64_le(image, base + 32).ok_or(ParseError::InvalidElf)?;
        let p_memsz = read_u64_le(image, base + 40).ok_or(ParseError::InvalidElf)?;
        let p_align = read_u64_le(image, base + 48).ok_or(ParseError::InvalidElf)?;

        match p_type {
            PT_INTERP => return Err(ParseError::UnsupportedDynamicLink),
            PT_GNU_STACK => {
                if (p_flags & PF_X) != 0 {
                    return Err(ParseError::ExecutableStackRejected);
                }
                if seen_gnu_stack {
                    return Err(ParseError::MalformedSegments);
                }
                seen_gnu_stack = true;
                if p_memsz != 0 {
                    gnu_stack_size = p_memsz;
                }
            }
            PT_GNU_RELRO => {
                if relro.is_some() || p_memsz == 0 || p_filesz > p_memsz {
                    return Err(ParseError::MalformedSegments);
                }
                if checked_slice(image, p_offset, p_filesz).is_none() {
                    return Err(ParseError::MalformedSegments);
                }
                let relro_end = p_vaddr
                    .checked_add(p_memsz)
                    .ok_or(ParseError::MalformedSegments)?;
                let relro_page_start = page_floor(p_vaddr);
                if relro_page_start == 0 {
                    return Err(ParseError::MalformedSegments);
                }
                let relro_page_end = page_ceil(relro_end).ok_or(ParseError::MalformedSegments)?;
                if relro_page_end <= relro_page_start
                    || p_vaddr >= USER_VA_LIMIT
                    || relro_end > USER_VA_LIMIT
                    || relro_page_end > USER_VA_LIMIT
                {
                    return Err(ParseError::MalformedSegments);
                }
                relro = Some(GnuRelroSpec {
                    offset: p_offset,
                    vaddr: p_vaddr,
                    filesz: p_filesz,
                    end: relro_end,
                });
            }
            PT_TLS => {
                if tls.is_some() {
                    return Err(ParseError::MalformedSegments);
                }
                if p_filesz > p_memsz {
                    return Err(ParseError::MalformedSegments);
                }
                if checked_slice(image, p_offset, p_filesz).is_none() {
                    return Err(ParseError::MalformedSegments);
                }
                if p_align != 0 && !p_align.is_power_of_two() {
                    return Err(ParseError::MalformedSegments);
                }
                tls = Some(TlsTemplate {
                    source_offset: p_offset,
                    file_size: p_filesz,
                    mem_size: p_memsz,
                    align: p_align,
                });
            }
            PT_NOTE => {
                let note_bytes =
                    checked_slice(image, p_offset, p_filesz).ok_or(ParseError::InvalidElf)?;
                parse_note_records(note_bytes, &mut notes)?;
            }
            PT_LOAD => {
                if p_memsz == 0 || p_filesz > p_memsz {
                    return Err(ParseError::MalformedSegments);
                }
                let perms = decode_perms(p_flags)?;
                if checked_slice(image, p_offset, p_filesz).is_none() {
                    return Err(ParseError::MalformedSegments);
                }

                let seg_end = p_vaddr
                    .checked_add(p_memsz)
                    .ok_or(ParseError::MalformedSegments)?;
                let page_start = page_floor(p_vaddr);
                if page_start == 0 {
                    return Err(ParseError::MalformedSegments);
                }
                let page_end = page_ceil(seg_end).ok_or(ParseError::MalformedSegments)?;
                if page_end <= page_start
                    || p_vaddr >= USER_VA_LIMIT
                    || seg_end > USER_VA_LIMIT
                    || page_end > USER_VA_LIMIT
                {
                    return Err(ParseError::MalformedSegments);
                }

                if p_align > 1
                    && (!p_align.is_power_of_two() || (p_offset % p_align) != (p_vaddr % p_align))
                {
                    return Err(ParseError::MalformedSegments);
                }

                let seg_idx = out.segment_count as usize;
                out.push_segment(Segment {
                    virt_addr: p_vaddr,
                    file_size: p_filesz,
                    mem_size: p_memsz,
                    source_offset: p_offset,
                    perms,
                })
                .map_err(|_| ParseError::ResourceExhaustion)?;
                seg_pages[seg_idx] = (page_start, page_end);
            }
            _ => {}
        }
    }

    // Fallback to `SHT_NOTE` sections only if no `PT_NOTE` yielded `.note.halos`.
    if notes.abi.is_none() && notes.cspace.is_none() && ehdr.e_shnum > 0 {
        let sh_stride = usize::from(SHDR64_SIZE);
        for idx in 0..usize::from(ehdr.e_shnum) {
            let base = ehdr
                .e_shoff
                .checked_add(idx * sh_stride)
                .ok_or(ParseError::InvalidElf)?;
            let sh_type = read_u32_le(image, base + 4).ok_or(ParseError::InvalidElf)?;
            if sh_type != SHT_NOTE {
                continue;
            }
            let sh_offset = read_u64_le(image, base + 24).ok_or(ParseError::InvalidElf)?;
            let sh_size = read_u64_le(image, base + 32).ok_or(ParseError::InvalidElf)?;
            let note_bytes =
                checked_slice(image, sh_offset, sh_size).ok_or(ParseError::InvalidElf)?;
            parse_note_records(note_bytes, &mut notes)?;
        }
    }

    // Resolve final orthogonal ProgramAbi + CSpaceLayout against `EI_OSABI` policy (`QA-018`).
    let abi = match notes.abi {
        Some(abi) => {
            if abi.is_forbidden_combination() {
                return Err(ParseError::UnsupportedAbi);
            }
            abi
        }
        None if ehdr.osabi == ELFOSABI_SYSV => {
            let aligned = page_ceil(gnu_stack_size).ok_or(ParseError::MalformedSegments)?;
            let pages = u32::try_from(aligned / PAGE_SIZE).map_err(|_| ParseError::MalformedSegments)?;
            if pages == 0 {
                return Err(ParseError::MalformedSegments);
            }
            ProgramAbi::systemv_amd64(pages)
        }
        None => return Err(ParseError::InvalidHalosNote),
    };

    // Mandatory `HALOS_NOTE_TYPE_CSPACE_SCHEMA` (`0x4841_0003`) for all `HalosNative`
    // and `HalosRune` binaries (`QA-018` §2). Permitted absent ONLY for `SystemVAmd64`.
    if abi.substrate != RuntimeSubstrate::SystemVAmd64 {
        let layout = notes.cspace.ok_or(ParseError::InvalidHalosNote)?;
        out.set_cspace_layout(&layout);
    } else if let Some(layout) = notes.cspace {
        out.set_cspace_layout(&layout);
    }

    // Normative `PT_TLS` prohibition on stackless images (`SENTINEL-SPEC §5.4`, `QA-005`).
    if abi.is_stackless() && tls.is_some() {
        return Err(ParseError::TlsForbiddenInStackless);
    }

    // Normative `StackRequest` bijection (`QA-018` §2):
    // - Stackless: `stack.size == 0`
    // - Stackful: `stack.size == (stack_pages as u64) * PAGE_SIZE`
    let final_stack_size = match abi.flavour {
        ExecFlavour::Stackless { .. } => 0,
        ExecFlavour::Stackful { stack_pages } => (stack_pages as u64)
            .checked_mul(PAGE_SIZE)
            .ok_or(ParseError::InvalidHalosNote)?,
    };

    out.abi = abi;
    out.stack = StackRequest {
        size: final_stack_size,
    };
    out.tls = tls;

    // Cross-segment invariants before RELRO splitting.
    let mut seg_count = out.segment_count as usize;
    if seg_count == 0 {
        return Err(ParseError::MalformedSegments);
    }

    // Pairwise page-granular overlap check (zero heap).
    for i in 0..seg_count {
        let (a_start, a_end) = seg_pages[i];
        for &(b_start, b_end) in &seg_pages[(i + 1)..seg_count] {
            if a_start < b_end && b_start < a_end {
                return Err(ParseError::MalformedSegments);
            }
        }
    }

    // Apply `PT_GNU_RELRO` splitting when present: `PT_GNU_RELRO` must match
    // the prefix of a single `PF_R | PF_W` `PT_LOAD` segment and split cleanly
    // into page-aligned non-overlapping `RelRo` + `ReadWrite` segments (or
    // convert the entire segment to `RelRo` if it covers `100%` of the segment).
    if let Some(relro) = relro {
        let mut matched_idx: Option<usize> = None;
        for (i, seg) in out.segments.iter().enumerate().take(seg_count) {
            let seg_end = seg.virt_addr + seg.mem_size;
            if relro.vaddr < seg_end && seg.virt_addr < relro.end {
                if matched_idx.is_some() {
                    return Err(ParseError::MalformedSegments);
                }
                matched_idx = Some(i);
            }
        }

        let target_idx = matched_idx.ok_or(ParseError::MalformedSegments)?;
        let seg = out.segments[target_idx];
        let seg_end = seg.virt_addr + seg.mem_size;

        if seg.perms != SegmentPerms::ReadWrite
            || relro.vaddr != seg.virt_addr
            || relro.end > seg_end
            || (relro.filesz > 0 && relro.offset != seg.source_offset)
        {
            return Err(ParseError::MalformedSegments);
        }

        if relro.end == seg_end {
            // Entire RW segment is covered by PT_GNU_RELRO -> convert in place.
            out.segments[target_idx].perms = SegmentPerms::RelRo;
        } else {
            // Partial prefix split requires a 4 KiB page boundary at `relro.end`
            // so `RelRo` (`ReadOnly`) and trailing `ReadWrite` never share a page.
            if !relro.end.is_multiple_of(PAGE_SIZE) {
                return Err(ParseError::MalformedSegments);
            }
            if seg_count >= MAX_SEGMENTS {
                return Err(ParseError::ResourceExhaustion);
            }

            let prefix_len = relro.end - seg.virt_addr;
            let prefix_filesz = seg.file_size.min(prefix_len);
            let tail_memsz = seg_end - relro.end;
            let tail_filesz = seg.file_size.saturating_sub(prefix_len);
            let tail_offset = if tail_filesz > 0 {
                seg.source_offset
                    .checked_add(prefix_len)
                    .ok_or(ParseError::MalformedSegments)?
            } else {
                seg.source_offset
                    .checked_add(seg.file_size)
                    .ok_or(ParseError::MalformedSegments)?
            };

            let relro_seg = Segment {
                virt_addr: seg.virt_addr,
                file_size: prefix_filesz,
                mem_size: prefix_len,
                source_offset: seg.source_offset,
                perms: SegmentPerms::RelRo,
            };
            let rw_tail = Segment {
                virt_addr: relro.end,
                file_size: tail_filesz,
                mem_size: tail_memsz,
                source_offset: tail_offset,
                perms: SegmentPerms::ReadWrite,
            };

            // Preserve original segment ordering by shifting entries after `target_idx`.
            for j in ((target_idx + 1)..seg_count).rev() {
                out.segments[j + 1] = out.segments[j];
            }
            out.segments[target_idx] = relro_seg;
            out.segments[target_idx + 1] = rw_tail;
            seg_count += 1;
            out.segment_count = seg_count as u32;
        }
    }

    if seg_count.saturating_add(abi.synthesized_region_count(tls.is_some())) > MAX_REGIONS {
        return Err(ParseError::ResourceExhaustion);
    }

    // Entry point must lie inside a `ReadExecute` segment's initialized
    // `file_size` range (never in zero-filled BSS or non-executable segments).
    let entry_valid = out.segments().iter().any(|seg| {
        seg.perms == SegmentPerms::ReadExecute
            && ehdr.e_entry >= seg.virt_addr
            && (ehdr.e_entry - seg.virt_addr) < seg.file_size
    });
    if !entry_valid {
        return Err(ParseError::MalformedSegments);
    }

    // Static relocation extraction (`SHT_RELA`) AFTER `PT_GNU_RELRO` splitting so
    // `RelRo` relocations succeed while `.text`, `.rodata`, and cross-segment
    // straddles fail closed with `ParseError::TextRelocationForbidden`.
    reloc::extract_static_relocations(image, &ehdr, out)?;

    Ok(())
}

/// Parse and validate an ELF64 program image into a fixed-capacity
/// [`ManifestBuf`] without heap allocation or unsafe code.
pub fn parse_elf64(pid: ProcessId, epoch: Epoch, image: &[u8]) -> Result<ManifestBuf, ParseError> {
    let mut manifest = ManifestBuf::new(
        pid,
        epoch,
        ProgramAbi::systemv_amd64(DEFAULT_STACK_PAGES),
        0,
    );
    parse_elf64_into(pid, epoch, image, &mut manifest)?;
    Ok(manifest)
}

/// Parse an ELF64 image and wrap the outcome as a [`BerthEvent`]
/// ([`ImageParsed`] on success or [`ParseFailed`] on error).
pub fn parse_to_event(pid: ProcessId, epoch: Epoch, image: &[u8]) -> BerthEvent {
    match parse_elf64(pid, epoch, image) {
        Ok(manifest) => BerthEvent::ImageParsed(ImageParsed {
            pid,
            epoch,
            manifest,
        }),
        Err(reason) => BerthEvent::ParseFailed(ParseFailed { pid, epoch, reason }),
    }
}

/// Parse an ELF64 image and encode the resulting [`BerthEvent`] directly into
/// `out` using the canonical SENTINEL §5.6.1 wire codec from a single
/// [`ManifestBuf`] (avoiding a second 7.4 KiB `BerthEvent` stack copy).
///
/// Returns the number of wire bytes written to `out`, or [`WireError`] if `out`
/// is too small.
pub fn parse_image_to_wire(
    pid: ProcessId,
    epoch: Epoch,
    image: &[u8],
    out: &mut [u8],
) -> Result<usize, WireError> {
    let mut manifest = ManifestBuf::new(
        pid,
        epoch,
        ProgramAbi::systemv_amd64(DEFAULT_STACK_PAGES),
        0,
    );
    let mut w = WireWriter::new(out);
    match parse_elf64_into(pid, epoch, image, &mut manifest) {
        Ok(()) => {
            w.write_u32(0)?;
            pid.encode(&mut w)?;
            epoch.encode(&mut w)?;
            manifest.encode(&mut w)?;
        }
        Err(reason) => {
            w.write_u32(1)?;
            pid.encode(&mut w)?;
            epoch.encode(&mut w)?;
            reason.encode(&mut w)?;
        }
    }
    Ok(w.pos())
}
