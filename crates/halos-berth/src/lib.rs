//! Unprivileged, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency
//! ELF64-to-Manifest parser for HALOS v0.5.0 **Berth**.
//!
//! Berth holds zero kernel authority, performs no memory mapping, performs no
//! heap allocation, and never resolves symbols. It validates an opaque ELF64
//! byte slice and emits a fixed-capacity, copy-only [`ManifestBuf`] (or wire-
//! encoded [`BerthEvent`]) conforming to:
//!
//! - `SENTINEL-SPEC v0.5.0` (§2.1–§2.2, §5.4, §5.6.1)
//! - `HALOS-MEMORY-SPEC v0.5.0` (§4.6, §4.8, §7)

#![no_std]
#![forbid(unsafe_code)]

mod elf;
mod note;
mod reloc;

#[cfg(test)]
mod tests;

use halos_abi::privileged::{
    BerthEvent, ImageParsed, MAX_SEGMENTS, ManifestBuf, ParseError, ParseFailed, ProgramAbi,
    Segment, SegmentPerms, StackRequest, TlsTemplate,
};
use halos_abi::types::{ELFOSABI_SYSV, Epoch, MAX_REGIONS, ProcessId};
use halos_abi::wire::{WireCodec, WireError, WireWriter};

use crate::elf::{
    Ehdr64, PF_R, PF_W, PF_X, PHDR64_SIZE, PT_GNU_STACK, PT_INTERP, PT_LOAD, PT_NOTE, PT_TLS,
    SHDR64_SIZE, SHT_NOTE, checked_slice, page_ceil, page_floor, read_u32_le, read_u64_le,
};
use crate::note::parse_note_records;

pub use crate::note::{
    HALOS_NOTE_ABI_DESC_SIZE, HALOS_NOTE_ABI_TAG_NATIVE, HALOS_NOTE_ABI_TAG_RUNE_STACKFUL,
    HALOS_NOTE_ABI_TAG_RUNE_STACKLESS, HALOS_NOTE_ABI_TAG_SYSV_AMD64,
};

/// Default stack size (64 KiB) for stackful images when `PT_GNU_STACK` is
/// absent or carries `p_memsz == 0` (SENTINEL §5.4).
pub const DEFAULT_STACK_SIZE: u64 = 64 * 1024;

/// Exclusive upper bound of mappable canonical x86-64 user-space virtual
/// addresses (`0x0000_0000_0000_1000..0x0000_7FFF_FFFF_F000`, leaving the top
/// canonical page unmapped as a CVE-2012-0217 `SYSRETQ` guard).
pub use halos_abi::USER_VA_LIMIT;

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
/// [`ManifestBuf`] without heap allocation, unsafe code, or a 7.4 KiB stack
/// return copy.
///
/// On error, resets `out.segment_count` and `out.relocation_count` to `0` so
/// failed parses never leave dirty partial records in `out`.
pub fn parse_elf64_into(
    pid: ProcessId,
    epoch: Epoch,
    image: &[u8],
    out: &mut ManifestBuf,
) -> Result<(), ParseError> {
    let res = parse_elf64_inner(pid, epoch, image, out);
    if res.is_err() {
        out.segment_count = 0;
        out.relocation_count = 0;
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
    out.abi = ProgramAbi::SystemVAmd64;
    out.entry_point = ehdr.e_entry;
    out.segment_count = 0;
    out.relocation_count = 0;
    out.stack = StackRequest { size: 0 };
    out.tls = None;

    let mut seg_pages = [(0u64, 0u64); MAX_SEGMENTS];
    let mut seen_gnu_stack = false;
    let mut stack_size = DEFAULT_STACK_SIZE;
    let mut tls: Option<TlsTemplate> = None;
    let mut found_abi: Option<ProgramAbi> = None;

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
                    stack_size = p_memsz;
                }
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
                parse_note_records(note_bytes, &mut found_abi)?;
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
    if found_abi.is_none() && ehdr.e_shnum > 0 {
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
            parse_note_records(note_bytes, &mut found_abi)?;
        }
    }

    // Resolve final ProgramAbi against `EI_OSABI` policy.
    let abi = match found_abi {
        Some(abi) => abi,
        None if ehdr.osabi == ELFOSABI_SYSV => ProgramAbi::SystemVAmd64,
        None => return Err(ParseError::UnsupportedAbi),
    };

    out.abi = abi;
    out.stack = StackRequest { size: stack_size };
    out.tls = tls;

    // Cross-segment and region-budget invariants.
    let seg_count = out.segment_count as usize;
    if seg_count == 0 {
        return Err(ParseError::MalformedSegments);
    }

    if seg_count.saturating_add(abi.synthesized_region_count(tls.is_some())) > MAX_REGIONS {
        return Err(ParseError::ResourceExhaustion);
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

    // Static relocation extraction (`SHT_RELA`).
    reloc::extract_static_relocations(image, &ehdr, out)?;

    Ok(())
}

/// Parse and validate an ELF64 program image into a fixed-capacity
/// [`ManifestBuf`] without heap allocation or unsafe code.
pub fn parse_elf64(pid: ProcessId, epoch: Epoch, image: &[u8]) -> Result<ManifestBuf, ParseError> {
    let mut manifest = ManifestBuf::new(pid, epoch, ProgramAbi::SystemVAmd64, 0);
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
    let mut manifest = ManifestBuf::new(pid, epoch, ProgramAbi::SystemVAmd64, 0);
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
