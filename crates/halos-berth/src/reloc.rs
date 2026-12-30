//! Static `SHT_RELA` relocation scanner and validator (zero name resolution).

use halos_abi::privileged::{ManifestBuf, ParseError, Relocation, RelocationKind};

use crate::elf::{
    Ehdr64, SHDR64_SIZE, SHT_RELA, checked_slice, read_i64_le, read_u32_le, read_u64_le,
};

/// Exact byte size of one `Elf64_Rela` entry.
const RELA64_ENTSIZE: u64 = 24;

/// `R_X86_64_64`: direct 64-bit absolute relocation (requires `r_sym == 0`).
const R_X86_64_64: u32 = 1;

/// `R_X86_64_RELATIVE`: base-relative 64-bit relocation (requires `r_sym == 0`).
const R_X86_64_RELATIVE: u32 = 8;

/// Width in bytes written by a 64-bit relocation (`R_X86_64_64` / `R_X86_64_RELATIVE`).
const RELOC64_WIDTH: u64 = 8;

/// Scan all `SHT_RELA` sections in `image`, validate every entry, and append
/// accepted static relocations into `manifest`.
pub(crate) fn extract_static_relocations(
    image: &[u8],
    ehdr: &Ehdr64,
    manifest: &mut ManifestBuf,
) -> Result<(), ParseError> {
    if ehdr.e_shnum == 0 {
        return Ok(());
    }

    let sh_stride = usize::from(SHDR64_SIZE);

    for idx in 0..usize::from(ehdr.e_shnum) {
        let base = ehdr
            .e_shoff
            .checked_add(idx * sh_stride)
            .ok_or(ParseError::InvalidElf)?;
        let sh_type = read_u32_le(image, base + 4).ok_or(ParseError::InvalidElf)?;
        if sh_type != SHT_RELA {
            continue;
        }

        let sh_offset = read_u64_le(image, base + 24).ok_or(ParseError::InvalidElf)?;
        let sh_size = read_u64_le(image, base + 32).ok_or(ParseError::InvalidElf)?;
        let sh_entsize = read_u64_le(image, base + 56).ok_or(ParseError::InvalidElf)?;

        if sh_entsize != RELA64_ENTSIZE || !sh_size.is_multiple_of(RELA64_ENTSIZE) {
            return Err(ParseError::InvalidElf);
        }

        let section = checked_slice(image, sh_offset, sh_size).ok_or(ParseError::InvalidElf)?;
        decode_rela64_section(section, manifest)?;
    }

    Ok(())
}

/// Decode a raw `SHT_RELA` byte slice (24 bytes per `Elf64_Rela` entry) and
/// append validated entries into `manifest`.
fn decode_rela64_section(bytes: &[u8], manifest: &mut ManifestBuf) -> Result<(), ParseError> {
    let entry_size = usize::try_from(RELA64_ENTSIZE).map_err(|_| ParseError::InvalidElf)?;
    if !bytes.len().is_multiple_of(entry_size) {
        return Err(ParseError::InvalidElf);
    }

    let count = bytes.len() / entry_size;
    for i in 0..count {
        let base = i * entry_size;
        let r_offset = read_u64_le(bytes, base).ok_or(ParseError::InvalidElf)?;
        let r_type = read_u32_le(bytes, base + 8).ok_or(ParseError::InvalidElf)?;
        let r_sym = read_u32_le(bytes, base + 12).ok_or(ParseError::InvalidElf)?;
        let r_addend = read_i64_le(bytes, base + 16).ok_or(ParseError::InvalidElf)?;

        // Manifest carries zero symbol / name resolution.
        if r_sym != 0 {
            return Err(ParseError::UnsupportedDynamicLink);
        }

        let kind = match r_type {
            R_X86_64_64 => RelocationKind::Absolute64,
            R_X86_64_RELATIVE => RelocationKind::Relative64,
            _ => return Err(ParseError::UnsupportedDynamicLink),
        };

        // Normative `NO-TEXT-RELOC-EVER` (`SENTINEL-SPEC §5.4`):
        // The full 8-byte relocation span `[r_offset, r_offset + 8)` MUST lie
        // wholly within a SINGLE segment whose permission is `ReadWrite` or
        // `RelRo`. Relocations into `.text`, `.rodata`, unmapped holes, or
        // straddling any segment boundary fail closed with
        // `ParseError::TextRelocationForbidden`.
        let target_end = r_offset
            .checked_add(RELOC64_WIDTH)
            .ok_or(ParseError::TextRelocationForbidden)?;

        let permitted = manifest.segments().iter().any(|seg| {
            // `seg.virt_addr + seg.mem_size` was verified overflow-free when
            // the segment was pushed.
            let seg_end = seg.virt_addr + seg.mem_size;
            seg.perms.permits_relocation() && r_offset >= seg.virt_addr && target_end <= seg_end
        });

        if !permitted {
            return Err(ParseError::TextRelocationForbidden);
        }

        manifest
            .push_relocation(Relocation {
                at_virt_addr: r_offset,
                kind,
                addend: r_addend,
            })
            .map_err(|_| ParseError::ResourceExhaustion)?;
    }

    Ok(())
}
