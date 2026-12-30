//! ELF64 constants, wrap-proof little-endian readers, page-alignment helpers,
//! and checked `Ehdr64` header/table-bounds validation.

use halos_abi::privileged::ParseError;
use halos_abi::types::{ELFOSABI_SYSV, FRAME_SIZE, HALOS_ELF_OSABI};

/// Architectural page size in bytes (`u64` view of [`FRAME_SIZE`]).
pub(crate) const PAGE_SIZE: u64 = FRAME_SIZE as u64;

/// ELF64 file magic (`\x7fELF`).
pub(crate) const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];

/// `EI_CLASS`: 64-bit ELF objects.
pub(crate) const ELFCLASS64: u8 = 2;

/// `EI_DATA`: 2's complement little-endian.
pub(crate) const ELFDATA2LSB: u8 = 1;

/// `EI_VERSION` / `e_version`: current ELF version.
pub(crate) const EV_CURRENT: u8 = 1;

/// `e_type`: executable file.
pub(crate) const ET_EXEC: u16 = 2;

/// `e_type`: shared object / position-independent executable.
pub(crate) const ET_DYN: u16 = 3;

/// `e_machine`: AMD x86-64 architecture.
pub(crate) const EM_X86_64: u16 = 62;

/// Expected size of an ELF64 file header (`Elf64_Ehdr`).
pub(crate) const EHDR64_SIZE: u16 = 64;

/// Expected size of an ELF64 program header (`Elf64_Phdr`).
pub(crate) const PHDR64_SIZE: u16 = 56;

/// Expected size of an ELF64 section header (`Elf64_Shdr`).
pub(crate) const SHDR64_SIZE: u16 = 64;

/// `p_type`: loadable segment.
pub(crate) const PT_LOAD: u32 = 1;

/// `p_type`: program interpreter path (dynamic linking — explicitly rejected).
pub(crate) const PT_INTERP: u32 = 3;

/// `p_type`: auxiliary note information.
pub(crate) const PT_NOTE: u32 = 4;

/// `p_type`: thread-local storage template.
pub(crate) const PT_TLS: u32 = 7;

/// `p_type`: GNU stack permission and sizing header.
pub(crate) const PT_GNU_STACK: u32 = 0x6474_E551;

/// `p_type`: GNU read-only-after-relocation (`RELRO`) prefix descriptor.
pub(crate) const PT_GNU_RELRO: u32 = 0x6474_E552;

/// `p_flags`: execute permission bit.
pub(crate) const PF_X: u32 = 1 << 0;

/// `p_flags`: write permission bit.
pub(crate) const PF_W: u32 = 1 << 1;

/// `p_flags`: read permission bit.
pub(crate) const PF_R: u32 = 1 << 2;

/// `sh_type`: relocation entries with explicit addends (`Elf64_Rela`).
pub(crate) const SHT_RELA: u32 = 4;

/// `sh_type`: note section.
pub(crate) const SHT_NOTE: u32 = 7;

/// Read a little-endian `u16` at `off`, returning `None` on overflow or truncation.
#[inline]
pub(crate) fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let chunk = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([chunk[0], chunk[1]]))
}

/// Read a little-endian `u32` at `off`, returning `None` on overflow or truncation.
#[inline]
pub(crate) fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let chunk = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
}

/// Read a little-endian `u64` at `off`, returning `None` on overflow or truncation.
#[inline]
pub(crate) fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let chunk = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
    ]))
}

/// Read a little-endian `i64` at `off`, returning `None` on overflow or truncation.
#[inline]
pub(crate) fn read_i64_le(bytes: &[u8], off: usize) -> Option<i64> {
    read_u64_le(bytes, off).map(u64::cast_signed)
}

/// Slice `bytes[offset..offset + size]` with overflow-checked `u64` arithmetic
/// and `usize` conversion.
#[inline]
pub(crate) fn checked_slice(bytes: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let end = offset.checked_add(size)?;
    let start = usize::try_from(offset).ok()?;
    let end = usize::try_from(end).ok()?;
    bytes.get(start..end)
}

/// Round `addr` down to the nearest 4 KiB page boundary.
#[inline]
pub(crate) const fn page_floor(addr: u64) -> u64 {
    addr & !(PAGE_SIZE - 1)
}

/// Round `addr` up to the nearest 4 KiB page boundary without overflowing `u64`.
#[inline]
pub(crate) const fn page_ceil(addr: u64) -> Option<u64> {
    let rem = addr & (PAGE_SIZE - 1);
    if rem == 0 {
        Some(addr)
    } else {
        addr.checked_add(PAGE_SIZE - rem)
    }
}

/// Round a 32-bit length up to a 4-byte boundary without overflowing `u32`.
#[inline]
pub(crate) const fn align4_u32(n: u32) -> Option<u32> {
    let rem = n & 3;
    if rem == 0 {
        Some(n)
    } else {
        n.checked_add(4 - rem)
    }
}

/// Validated ELF64 file header (`Elf64_Ehdr`) fields needed by Berth.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub(crate) struct Ehdr64 {
    pub(crate) osabi: u8,
    pub(crate) e_entry: u64,
    pub(crate) e_phoff: usize,
    pub(crate) e_phnum: u16,
    pub(crate) e_shoff: usize,
    pub(crate) e_shnum: u16,
}

impl Ehdr64 {
    /// Parse and validate an ELF64 file header and its PHDR/SHDR table bounds.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        if bytes.len() < usize::from(EHDR64_SIZE) {
            return Err(ParseError::InvalidElf);
        }

        if bytes[0..4] != ELF_MAGIC {
            return Err(ParseError::InvalidElf);
        }
        if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB || bytes[6] != EV_CURRENT {
            return Err(ParseError::InvalidElf);
        }

        // Strict EI_OSABI policy: accept only System V (0x00) or HALOS (0x53).
        let osabi = bytes[7];
        if osabi != ELFOSABI_SYSV && osabi != HALOS_ELF_OSABI {
            return Err(ParseError::UnsupportedAbi);
        }

        let e_type = read_u16_le(bytes, 16).ok_or(ParseError::InvalidElf)?;
        let e_machine = read_u16_le(bytes, 18).ok_or(ParseError::InvalidElf)?;
        let e_version = read_u32_le(bytes, 20).ok_or(ParseError::InvalidElf)?;
        let e_entry = read_u64_le(bytes, 24).ok_or(ParseError::InvalidElf)?;
        let phdr_off_raw = read_u64_le(bytes, 32).ok_or(ParseError::InvalidElf)?;
        let shdr_off_raw = read_u64_le(bytes, 40).ok_or(ParseError::InvalidElf)?;
        let ehdr_size = read_u16_le(bytes, 52).ok_or(ParseError::InvalidElf)?;
        let phdr_entsize = read_u16_le(bytes, 54).ok_or(ParseError::InvalidElf)?;
        let phdr_count = read_u16_le(bytes, 56).ok_or(ParseError::InvalidElf)?;
        let shdr_entsize = read_u16_le(bytes, 58).ok_or(ParseError::InvalidElf)?;
        let shdr_count = read_u16_le(bytes, 60).ok_or(ParseError::InvalidElf)?;

        if e_type != ET_EXEC && e_type != ET_DYN {
            return Err(ParseError::InvalidElf);
        }
        if e_machine != EM_X86_64 {
            return Err(ParseError::UnsupportedAbi);
        }
        if e_version != u32::from(EV_CURRENT) || ehdr_size != EHDR64_SIZE || e_entry == 0 {
            return Err(ParseError::InvalidElf);
        }

        // Exact program header table bounds check.
        let e_phoff = if phdr_count > 0 {
            if phdr_entsize != PHDR64_SIZE {
                return Err(ParseError::InvalidElf);
            }
            let ph_table_size = u64::from(phdr_count)
                .checked_mul(u64::from(PHDR64_SIZE))
                .ok_or(ParseError::InvalidElf)?;
            let ph_table_end = phdr_off_raw
                .checked_add(ph_table_size)
                .ok_or(ParseError::InvalidElf)?;
            let start = usize::try_from(phdr_off_raw).map_err(|_| ParseError::InvalidElf)?;
            let end = usize::try_from(ph_table_end).map_err(|_| ParseError::InvalidElf)?;
            if end > bytes.len() {
                return Err(ParseError::InvalidElf);
            }
            start
        } else {
            0
        };

        // Exact section header table bounds check.
        let sect_hdr_off = if shdr_count > 0 {
            if shdr_entsize != SHDR64_SIZE {
                return Err(ParseError::InvalidElf);
            }
            let sh_table_size = u64::from(shdr_count)
                .checked_mul(u64::from(SHDR64_SIZE))
                .ok_or(ParseError::InvalidElf)?;
            let sh_table_end = shdr_off_raw
                .checked_add(sh_table_size)
                .ok_or(ParseError::InvalidElf)?;
            let start = usize::try_from(shdr_off_raw).map_err(|_| ParseError::InvalidElf)?;
            let end = usize::try_from(sh_table_end).map_err(|_| ParseError::InvalidElf)?;
            if end > bytes.len() {
                return Err(ParseError::InvalidElf);
            }
            start
        } else {
            0
        };

        Ok(Self {
            osabi,
            e_entry,
            e_phoff,
            e_phnum: phdr_count,
            e_shoff: sect_hdr_off,
            e_shnum: shdr_count,
        })
    }
}
