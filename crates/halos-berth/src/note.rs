//! `.note.halos` v2 (`PT_NOTE` / `SHT_NOTE`) parser for orthogonal [`ProgramAbi`]
//! (`HALOS_NOTE_TYPE_ABI_V2 = 0x4841_0002`) and declarative [`CSpaceLayout`]
//! (`HALOS_NOTE_TYPE_CSPACE_SCHEMA = 0x4841_0003`) (`EXEC-MODEL-SPEC §2.2`,
//! `SENTINEL-SPEC §3.4`, `ARCH-QA-LOG QA-018`).
//!
//! Legacy v0.5.0 `HALOS_NOTE_TYPE_ABI = 0x4841_0001` binaries fail closed with
//! [`ParseError::UnsupportedAbi`].

use halos_abi::cap::{CSPACE_SLOT_SPEC_WIRE_SIZE, CSpaceLayout, CSpaceSlotSpec};
use halos_abi::memory::{
    ExecFlavour, HALOS_ABI_DESC_V2_SIZE, HalosAbiDescV2, MAX_FRAME_BYTES, ProgramAbi,
    RuntimeSubstrate,
};
use halos_abi::privileged::ParseError;
use halos_abi::types::{
    HALOS_NOTE_NAME, HALOS_NOTE_TYPE_ABI_V2, HALOS_NOTE_TYPE_CSPACE_SCHEMA, MAX_CSPACE_SLOTS,
};

use crate::elf::{align4_u32, read_u32_le};

/// Size of an ELF64 note record header (`n_namesz`, `n_descsz`, `n_type`).
const NOTE_HEADER_SIZE: usize = 12;

/// Parsed `.note.halos` v2 pair collected across note segments/sections.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub(crate) struct ParsedHalosNotes {
    pub abi: Option<ProgramAbi>,
    pub cspace: Option<CSpaceLayout>,
}

/// Walk a slice of 4-byte-aligned ELF64 note records (from `PT_NOTE` or
/// `SHT_NOTE`), decoding `.note.halos` v2 ABI (`0x4841_0002`) and `CSpace` schema
/// (`0x4841_0003`) notes into `notes`.
///
/// - Rejects legacy v0.5.0 `0x4841_0001` notes fail-closed with [`ParseError::UnsupportedAbi`].
/// - Rejects duplicate `0x4841_0002` or `0x4841_0003` notes with [`ParseError::InvalidHalosNote`].
/// - Rejects truncated or overflowing ELF note headers with [`ParseError::InvalidElf`].
pub(crate) fn parse_note_records(
    note_bytes: &[u8],
    notes: &mut ParsedHalosNotes,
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

        if name == HALOS_NOTE_NAME {
            match n_type {
                HALOS_NOTE_TYPE_ABI_V2 => {
                    if notes.abi.is_some() {
                        return Err(ParseError::InvalidHalosNote);
                    }
                    notes.abi = Some(decode_halos_abi_v2_desc(desc)?);
                }
                HALOS_NOTE_TYPE_CSPACE_SCHEMA => {
                    if notes.cspace.is_some() {
                        return Err(ParseError::InvalidHalosNote);
                    }
                    notes.cspace = Some(decode_cspace_schema_desc(desc)?);
                }
                // Fail closed on any legacy v0.5.0 or unknown HALOS note type (`EXEC-MODEL §2.2`).
                _ => {
                    return Err(ParseError::UnsupportedAbi);
                }
            }
        }

        pos = next_pos;
    }

    Ok(())
}

/// Decode the frozen 44-byte `.note.halos` v2 ABI descriptor payload (`0x4841_0002`,
/// `EXEC-MODEL-SPEC §2.2`, `QA-018`).
pub(crate) fn decode_halos_abi_v2_desc(desc: &[u8]) -> Result<ProgramAbi, ParseError> {
    let raw: &[u8; HALOS_ABI_DESC_V2_SIZE] = desc
        .try_into()
        .map_err(|_| ParseError::InvalidHalosNote)?;
    let v2 = HalosAbiDescV2::from_le_bytes(raw);

    if v2.flags != 0 {
        return Err(ParseError::InvalidHalosNote);
    }

    let substrate = RuntimeSubstrate::from_u8(v2.substrate).ok_or(ParseError::UnsupportedAbi)?;

    match v2.flavour {
        HalosAbiDescV2::FLAVOUR_STACKLESS => {
            if substrate == RuntimeSubstrate::SystemVAmd64 {
                return Err(ParseError::UnsupportedAbi);
            }
            let frame_bytes = v2.size_param;
            if frame_bytes == 0
                || (frame_bytes as usize) > MAX_FRAME_BYTES
                || !(frame_bytes as usize).is_multiple_of(8)
            {
                return Err(ParseError::InvalidHalosNote);
            }
            if v2.schema_hash == [0u8; 32] {
                return Err(ParseError::InvalidHalosNote);
            }
            Ok(ProgramAbi {
                substrate,
                flavour: ExecFlavour::Stackless {
                    frame_bytes,
                    initial_state: v2.initial_state,
                    schema_hash: v2.schema_hash,
                },
            })
        }
        HalosAbiDescV2::FLAVOUR_STACKFUL => {
            let stack_pages = v2.size_param;
            if stack_pages == 0 || v2.initial_state != 0 || v2.schema_hash != [0u8; 32] {
                return Err(ParseError::InvalidHalosNote);
            }
            Ok(ProgramAbi {
                substrate,
                flavour: ExecFlavour::Stackful { stack_pages },
            })
        }
        _ => Err(ParseError::UnsupportedAbi),
    }
}

/// Decode and validate the `.note.halos` declarative `CSpaceLayout` payload
/// (`0x4841_0003`, `SENTINEL-SPEC §3.4`, `QA-018`).
///
/// Payload must consist of `K` packed 4-byte [`CSpaceSlotSpec`] entries
/// (`1 <= K <= MAX_CSPACE_SLOTS`, `desc.len() == 4 * K`), strictly sorted by
/// `slot`, beginning with `CapSlot(0) == HeapGrant(ReadWrite, flags = 0)`.
pub(crate) fn decode_cspace_schema_desc(desc: &[u8]) -> Result<CSpaceLayout, ParseError> {
    if desc.is_empty() || !desc.len().is_multiple_of(CSPACE_SLOT_SPEC_WIRE_SIZE) {
        return Err(ParseError::InvalidHalosNote);
    }
    let count = desc.len() / CSPACE_SLOT_SPEC_WIRE_SIZE;
    if count > MAX_CSPACE_SLOTS {
        return Err(ParseError::InvalidHalosNote);
    }

    let mut layout = CSpaceLayout::empty();
    for i in 0..count {
        let off = i * CSPACE_SLOT_SPEC_WIRE_SIZE;
        let rec = [desc[off], desc[off + 1], desc[off + 2], desc[off + 3]];
        let spec = CSpaceSlotSpec::from_le_bytes(rec).ok_or(ParseError::InvalidHalosNote)?;
        layout.push(spec).map_err(|_| ParseError::InvalidHalosNote)?;
    }

    if !layout.is_valid() {
        return Err(ParseError::InvalidHalosNote);
    }
    Ok(layout)
}
