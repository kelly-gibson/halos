//! `.note.halos` (`PT_NOTE` / `SHT_NOTE`) parser and `ProgramAbi` descriptor decoder.
//!
//! # Fixed Binary `.note.halos` ABI Descriptor Layout
//!
//! A `.note.halos` ELF64 note carries:
//! - Owner name: [`HALOS_NOTE_NAME`] (`b"HALOS\0"`, `n_namesz = 6`, padded to 8 bytes)
//! - Note type: [`HALOS_NOTE_TYPE_ABI`] (`0x4841_0001`)
//! - Descriptor payload: exactly 12 little-endian bytes (`n_descsz = 12`):
//!
//! | Offset | Type | Field     | Meaning |
//! |--------|------|-----------|---------|
//! | `0..4` | `u32` | `arm_tag` | Selects the [`ProgramAbi`] arm |
//! | `4..8` | `u32` | `arg0`    | `root_frame_size` for stackless arms; must be `0` for stackful arms |
//! | `8..12`| `u32` | `arg1`    | `initial_state` for stackless arms; must be `0` for stackful arms |
//!
//! Valid `arm_tag` values:
//! - `0` ([`HALOS_NOTE_ABI_TAG_NATIVE`]): [`ProgramAbi::HalosNative`]
//!   (requires `root_frame_size as usize >= size_of::<FrameHeader>()`)
//! - `1` ([`HALOS_NOTE_ABI_TAG_RUNE_STACKLESS`]): [`ProgramAbi::HalosRune`]`(`[`RuneMode::Stackless`]`)`
//!   (requires `root_frame_size as usize >= size_of::<FrameHeader>()`)
//! - `2` ([`HALOS_NOTE_ABI_TAG_RUNE_STACKFUL`]): [`ProgramAbi::HalosRune`]`(`[`RuneMode::Stackful`]`)`
//!   (requires `arg0 == 0 && arg1 == 0`)
//! - `3` ([`HALOS_NOTE_ABI_TAG_SYSV_AMD64`]): [`ProgramAbi::SystemVAmd64`]
//!   (requires `arg0 == 0 && arg1 == 0`)

use core::mem::size_of;

use halos_abi::memory::FrameHeader;
use halos_abi::privileged::{ParseError, ProgramAbi, RuneMode};
use halos_abi::types::{HALOS_NOTE_NAME, HALOS_NOTE_TYPE_ABI};

use crate::elf::{align4_u32, read_u32_le};

/// Exact byte length of a `.note.halos` ABI descriptor payload (3 × `u32` LE).
pub const HALOS_NOTE_ABI_DESC_SIZE: usize = 12;

/// `.note.halos` `arm_tag` for [`ProgramAbi::HalosNative`].
pub const HALOS_NOTE_ABI_TAG_NATIVE: u32 = 0;

/// `.note.halos` `arm_tag` for [`ProgramAbi::HalosRune`]`(`[`RuneMode::Stackless`]`)`.
pub const HALOS_NOTE_ABI_TAG_RUNE_STACKLESS: u32 = 1;

/// `.note.halos` `arm_tag` for [`ProgramAbi::HalosRune`]`(`[`RuneMode::Stackful`]`)`.
pub const HALOS_NOTE_ABI_TAG_RUNE_STACKFUL: u32 = 2;

/// `.note.halos` `arm_tag` for [`ProgramAbi::SystemVAmd64`].
pub const HALOS_NOTE_ABI_TAG_SYSV_AMD64: u32 = 3;

/// Size of an ELF64 note record header (`n_namesz`, `n_descsz`, `n_type`).
const NOTE_HEADER_SIZE: usize = 12;

/// Walk a slice of 4-byte-aligned ELF64 note records (from `PT_NOTE` or
/// `SHT_NOTE`), decoding any matching `.note.halos` ABI note into `found_abi`.
///
/// Rejects truncated/overflowing note records and duplicate `.note.halos` notes.
pub(crate) fn parse_note_records(
    note_bytes: &[u8],
    found_abi: &mut Option<ProgramAbi>,
) -> Result<(), ParseError> {
    let mut pos: usize = 0;

    while pos < note_bytes.len() {
        let name_start = pos
            .checked_add(NOTE_HEADER_SIZE)
            .ok_or(ParseError::InvalidElf)?;
        if name_start > note_bytes.len() {
            return Err(ParseError::InvalidElf);
        }

        let n_namesz = read_u32_le(note_bytes, pos).ok_or(ParseError::InvalidElf)?;
        let n_descsz = read_u32_le(note_bytes, pos + 4).ok_or(ParseError::InvalidElf)?;
        let n_type = read_u32_le(note_bytes, pos + 8).ok_or(ParseError::InvalidElf)?;

        let namesz_aligned = align4_u32(n_namesz).ok_or(ParseError::InvalidElf)?;
        let descsz_aligned = align4_u32(n_descsz).ok_or(ParseError::InvalidElf)?;

        let namesz_usize = usize::try_from(n_namesz).map_err(|_| ParseError::InvalidElf)?;
        let namesz_aligned_usize =
            usize::try_from(namesz_aligned).map_err(|_| ParseError::InvalidElf)?;
        let descsz_usize = usize::try_from(n_descsz).map_err(|_| ParseError::InvalidElf)?;
        let descsz_aligned_usize =
            usize::try_from(descsz_aligned).map_err(|_| ParseError::InvalidElf)?;

        let name_end = name_start
            .checked_add(namesz_usize)
            .ok_or(ParseError::InvalidElf)?;
        let desc_start = name_start
            .checked_add(namesz_aligned_usize)
            .ok_or(ParseError::InvalidElf)?;
        let desc_end = desc_start
            .checked_add(descsz_usize)
            .ok_or(ParseError::InvalidElf)?;
        let next_pos = desc_start
            .checked_add(descsz_aligned_usize)
            .ok_or(ParseError::InvalidElf)?;

        if name_end > note_bytes.len()
            || desc_start > note_bytes.len()
            || desc_end > note_bytes.len()
            || next_pos > note_bytes.len()
        {
            return Err(ParseError::InvalidElf);
        }

        let name = &note_bytes[name_start..name_end];
        let desc = &note_bytes[desc_start..desc_end];

        if name == HALOS_NOTE_NAME && n_type == HALOS_NOTE_TYPE_ABI {
            if found_abi.is_some() {
                return Err(ParseError::InvalidElf);
            }
            *found_abi = Some(decode_halos_abi_desc(desc)?);
        }

        pos = next_pos;
    }

    Ok(())
}

/// Decode the fixed 12-byte `.note.halos` ABI descriptor payload.
pub(crate) fn decode_halos_abi_desc(desc: &[u8]) -> Result<ProgramAbi, ParseError> {
    if desc.len() != HALOS_NOTE_ABI_DESC_SIZE {
        return Err(ParseError::InvalidElf);
    }

    let arm_tag = read_u32_le(desc, 0).ok_or(ParseError::InvalidElf)?;
    let arg0 = read_u32_le(desc, 4).ok_or(ParseError::InvalidElf)?;
    let arg1 = read_u32_le(desc, 8).ok_or(ParseError::InvalidElf)?;

    let min_frame_size = size_of::<FrameHeader>();

    match arm_tag {
        HALOS_NOTE_ABI_TAG_NATIVE => {
            if (arg0 as usize) < min_frame_size {
                return Err(ParseError::InvalidElf);
            }
            Ok(ProgramAbi::HalosNative {
                root_frame_size: arg0,
                initial_state: arg1,
            })
        }
        HALOS_NOTE_ABI_TAG_RUNE_STACKLESS => {
            if (arg0 as usize) < min_frame_size {
                return Err(ParseError::InvalidElf);
            }
            Ok(ProgramAbi::HalosRune(RuneMode::Stackless {
                root_frame_size: arg0,
                initial_state: arg1,
            }))
        }
        HALOS_NOTE_ABI_TAG_RUNE_STACKFUL => {
            if arg0 != 0 || arg1 != 0 {
                return Err(ParseError::InvalidElf);
            }
            Ok(ProgramAbi::HalosRune(RuneMode::Stackful))
        }
        HALOS_NOTE_ABI_TAG_SYSV_AMD64 => {
            if arg0 != 0 || arg1 != 0 {
                return Err(ParseError::InvalidElf);
            }
            Ok(ProgramAbi::SystemVAmd64)
        }
        _ => Err(ParseError::UnsupportedAbi),
    }
}
