//! ELF64 `.note.halos` v2 (`PT_NOTE`) ABI & `CSpaceLayout` schema descriptors
//! and declarative macros (`EXEC-MODEL-SPEC v0.6.0 §2.2`, `SENTINEL-SPEC §3.4`,
//! `ARCH-QA-LOG QA-018 §2`).
//!
//! Every HALOS v0.6.0 `HalosNative` and `HalosRune` binary embeds two `PT_NOTE`
//! records under owner `b"HALOS\0"` in `.note.halos`:
//! 1. [`HalosAbiNoteV2`] (`HALOS_NOTE_TYPE_ABI_V2 = 0x4841_0002`, 64 bytes total:
//!    20-byte ELF note header + 44-byte [`HalosAbiDescV2`]).
//! 2. [`CSpaceSchemaNote`] (`HALOS_NOTE_TYPE_CSPACE_SCHEMA = 0x4841_0003`,
//!    `20 + 4 * N` bytes: 20-byte ELF note header + `N` packed 4-byte
//!    [`CSpaceSlotSpec`] entries).
//!
//! Legacy v0.5.0 `0x4841_0001` (`HalosAbiNote` / `NOTE_ABI_TAG_*`) types have
//! been permanently deleted in v0.6-M3.

use core::mem::{align_of, size_of};

use halos_abi::{
    CSpaceLayout, CSpaceSlotSpec, ExecFlavour, HALOS_ABI_DESC_V2_SIZE, HALOS_NOTE_NAME,
    HALOS_NOTE_TYPE_ABI_V2, HALOS_NOTE_TYPE_CSPACE_SCHEMA, HalosAbiDescV2, MAX_CSPACE_SLOTS,
    ProgramAbi, RuntimeSubstrate,
};

use crate::pod::PodContinuation;

/// Exact 64-byte ELF64 `.note.halos` v2 ABI record (`0x4841_0002`) matching
/// `halos-berth`'s `PT_NOTE` parser (`EXEC-MODEL-SPEC §2.2`, `QA-018 §2`).
#[repr(C, align(4))]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct HalosAbiNoteV2 {
    pub namesz: u32,
    pub descsz: u32,
    pub note_type: u32,
    pub name: [u8; 8],
    pub desc: HalosAbiDescV2,
}

const _: () = {
    assert!(size_of::<HalosAbiNoteV2>() == 64);
    assert!(align_of::<HalosAbiNoteV2>() == 4);
};

#[inline]
const fn usize_to_u32_checked(v: usize) -> u32 {
    assert!(v <= u32::MAX as usize, "value exceeds u32::MAX");
    let le = v.to_le_bytes();
    u32::from_le_bytes([le[0], le[1], le[2], le[3]])
}

impl HalosAbiNoteV2 {
    /// Construct a validated `.note.halos` v2 record from an orthogonal [`ProgramAbi`].
    ///
    /// Panics at compile time (in `const` / `static` items) if `abi` is not
    /// well-formed (for example, `(SystemVAmd64, Stackless)`, zero `stack_pages`,
    /// zero `schema_hash`, or out-of-range/unaligned `frame_bytes`).
    #[inline]
    pub const fn from_program_abi(abi: ProgramAbi) -> Self {
        assert!(abi.is_well_formed(), "invalid .note.halos v2 ProgramAbi");
        Self {
            namesz: usize_to_u32_checked(HALOS_NOTE_NAME.len()),
            descsz: usize_to_u32_checked(HALOS_ABI_DESC_V2_SIZE),
            note_type: HALOS_NOTE_TYPE_ABI_V2,
            name: *b"HALOS\0\0\0",
            desc: HalosAbiDescV2::from_program_abi(abi),
        }
    }

    /// Construct a `HalosNative + Stackless` note directly from a [`PodContinuation`] type.
    #[inline]
    pub const fn stackless_pod<S: PodContinuation>() -> Self {
        Self::stackless_native(usize_to_u32_checked(size_of::<S>()), S::INITIAL_STATE, S::SCHEMA_HASH)
    }

    /// Construct a `HalosNative + Stackless` note with explicit frame metadata.
    #[inline]
    pub const fn stackless_native(
        frame_bytes: u32,
        initial_state: u32,
        schema_hash: [u8; 32],
    ) -> Self {
        Self::from_program_abi(ProgramAbi {
            substrate: RuntimeSubstrate::HalosNative,
            flavour: ExecFlavour::Stackless {
                frame_bytes,
                initial_state,
                schema_hash,
            },
        })
    }

    /// Construct a `HalosRune + Stackless` note with explicit `HRNEUNIT` v2 schema metadata.
    #[inline]
    pub const fn stackless_rune(
        frame_bytes: u32,
        initial_state: u32,
        schema_hash: [u8; 32],
    ) -> Self {
        Self::from_program_abi(ProgramAbi {
            substrate: RuntimeSubstrate::HalosRune,
            flavour: ExecFlavour::Stackless {
                frame_bytes,
                initial_state,
                schema_hash,
            },
        })
    }

    /// Construct a stackful note for any valid [`RuntimeSubstrate`] and `stack_pages > 0`.
    #[inline]
    pub const fn stackful(substrate: RuntimeSubstrate, stack_pages: u32) -> Self {
        Self::from_program_abi(ProgramAbi {
            substrate,
            flavour: ExecFlavour::Stackful { stack_pages },
        })
    }

    /// Construct a `HalosNative + Stackful` note (canonical for native Ring-3 services).
    #[inline]
    pub const fn stackful_native(stack_pages: u32) -> Self {
        Self::stackful(RuntimeSubstrate::HalosNative, stack_pages)
    }

    /// Construct a `HalosRune + Stackful` note.
    #[inline]
    pub const fn stackful_rune(stack_pages: u32) -> Self {
        Self::stackful(RuntimeSubstrate::HalosRune, stack_pages)
    }

    /// Construct an explicit policy-gated `SystemVAmd64 + Stackful` note.
    #[inline]
    pub const fn stackful_sysv(stack_pages: u32) -> Self {
        Self::stackful(RuntimeSubstrate::SystemVAmd64, stack_pages)
    }
}

/// Validate a fixed-size `[CSpaceSlotSpec; N]` array at compile time using
/// [`CSpaceLayout::is_valid`].
pub const fn validate_cspace_specs<const N: usize>(specs: &[CSpaceSlotSpec; N]) -> bool {
    if N == 0 || N > MAX_CSPACE_SLOTS {
        return false;
    }
    let mut layout = CSpaceLayout::empty();
    let mut i = 0usize;
    while i < N {
        layout.slots[i] = specs[i];
        i += 1;
    }
    layout.count = usize_to_u32_checked(N);
    layout.is_valid()
}

/// Exact `(20 + 4 * N)`-byte ELF64 `.note.halos` `CSpaceLayout` schema record
/// (`HALOS_NOTE_TYPE_CSPACE_SCHEMA = 0x4841_0003`, `SENTINEL-SPEC §3.4`, `QA-018 §2`).
#[repr(C, align(4))]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CSpaceSchemaNote<const N: usize> {
    pub namesz: u32,
    pub descsz: u32,
    pub note_type: u32,
    pub name: [u8; 8],
    pub specs: [CSpaceSlotSpec; N],
}

impl<const N: usize> CSpaceSchemaNote<N> {
    /// Construct a compile-time-validated `.note.halos` `CSpaceSchemaNote`.
    ///
    /// Panics at compile time if `specs` violates any `CSpaceLayout` invariant
    /// (empty, `> 64`, missing `CapSlot(0)` `HeapGrant`, unsorted/duplicate
    /// slots, invalid `rights_mask`, or invalid `SLOT_FLAG_LEASE_TARGET`).
    #[inline]
    pub const fn new(specs: [CSpaceSlotSpec; N]) -> Self {
        assert!(
            validate_cspace_specs(&specs),
            "invalid .note.halos CSpaceLayout schema (must start with CapSlot(0) HeapGrant, sorted unique slots, valid rights/flags)"
        );
        Self {
            namesz: usize_to_u32_checked(HALOS_NOTE_NAME.len()),
            descsz: usize_to_u32_checked(N * size_of::<CSpaceSlotSpec>()),
            note_type: HALOS_NOTE_TYPE_CSPACE_SCHEMA,
            name: *b"HALOS\0\0\0",
            specs,
        }
    }

    /// Materialize the validated [`CSpaceLayout`] corresponding to this note.
    #[inline]
    pub const fn to_layout(&self) -> CSpaceLayout {
        let mut layout = CSpaceLayout::empty();
        let mut i = 0usize;
        while i < N {
            layout.slots[i] = self.specs[i];
            i += 1;
        }
        layout.count = usize_to_u32_checked(N);
        layout
    }
}

/// Emit a `.note.halos` v2 (`0x4841_0002`) record from an explicit [`ProgramAbi`].
#[macro_export]
macro_rules! halos_note_abi_v2 {
    ($abi:expr) => {
        #[used]
        #[unsafe(link_section = ".note.halos")]
        static __HALOS_ABI_NOTE_V2: $crate::note::HalosAbiNoteV2 =
            $crate::note::HalosAbiNoteV2::from_program_abi($abi);
    };
}

/// Emit a `.note.halos` v2 (`0x4841_0002`) record for a stackful HALOS binary.
///
/// - `halos_note_stackful!(stack_pages)` emits `HalosNative + Stackful { stack_pages }`.
/// - `halos_note_stackful!(substrate, stack_pages)` emits `substrate + Stackful { stack_pages }`.
#[macro_export]
macro_rules! halos_note_stackful {
    ($stack_pages:expr) => {
        #[used]
        #[unsafe(link_section = ".note.halos")]
        static __HALOS_ABI_NOTE_V2: $crate::note::HalosAbiNoteV2 =
            $crate::note::HalosAbiNoteV2::stackful_native($stack_pages);
    };
    ($substrate:expr, $stack_pages:expr) => {
        #[used]
        #[unsafe(link_section = ".note.halos")]
        static __HALOS_ABI_NOTE_V2: $crate::note::HalosAbiNoteV2 =
            $crate::note::HalosAbiNoteV2::stackful($substrate, $stack_pages);
    };
}

/// Emit a `.note.halos` v2 (`0x4841_0002`) record for a stackless HALOS binary.
///
/// - `halos_note_stackless!(StateType)` emits `HalosNative + Stackless` derived
///   from `<StateType as PodContinuation>`.
/// - `halos_note_stackless!(substrate, frame_bytes, initial_state, schema_hash)`
///   emits an explicit stackless descriptor (e.g., for `HalosRune + Stackless`).
#[macro_export]
macro_rules! halos_note_stackless {
    ($state_ty:ty) => {
        #[used]
        #[unsafe(link_section = ".note.halos")]
        static __HALOS_ABI_NOTE_V2: $crate::note::HalosAbiNoteV2 =
            $crate::note::HalosAbiNoteV2::stackless_pod::<$state_ty>();
    };
    ($substrate:expr, $frame_bytes:expr, $initial_state:expr, $schema_hash:expr) => {
        #[used]
        #[unsafe(link_section = ".note.halos")]
        static __HALOS_ABI_NOTE_V2: $crate::note::HalosAbiNoteV2 =
            $crate::note::HalosAbiNoteV2::from_program_abi($crate::ProgramAbi {
                substrate: $substrate,
                flavour: $crate::ExecFlavour::Stackless {
                    frame_bytes: $frame_bytes,
                    initial_state: $initial_state,
                    schema_hash: $schema_hash,
                },
            });
    };
}

/// Emit a compile-time-validated `.note.halos` `CSpaceLayout` schema record
/// (`HALOS_NOTE_TYPE_CSPACE_SCHEMA = 0x4841_0003`, `SENTINEL-SPEC §3.4`).
#[macro_export]
macro_rules! halos_note_cspace_schema {
    ([$($spec:expr),+ $(,)?]) => {
        #[used]
        #[unsafe(link_section = ".note.halos")]
        static __HALOS_CSPACE_SCHEMA_NOTE: $crate::note::CSpaceSchemaNote<
            { [$($spec),+].len() },
        > = $crate::note::CSpaceSchemaNote::new([$($spec),+]);
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use halos_abi::{CapSlot, ExpectedCapKind, Protection, SLOT_FLAG_LEASE_TARGET, SLOT_FLAG_OPTIONAL};

    #[test]
    fn halos_abi_note_v2_and_cspace_schema_note_layouts_match_spec() {
        assert_eq!(size_of::<HalosAbiNoteV2>(), 64);
        assert_eq!(align_of::<HalosAbiNoteV2>(), 4);

        let schema_hash = [0xABu8; 32];
        let native_stackless = HalosAbiNoteV2::stackless_native(256, 0, schema_hash);
        assert_eq!(native_stackless.namesz, 6);
        assert_eq!(native_stackless.descsz, 44);
        assert_eq!(native_stackless.note_type, HALOS_NOTE_TYPE_ABI_V2);
        assert_eq!(&native_stackless.name[..6], HALOS_NOTE_NAME);
        assert_eq!(&native_stackless.name[6..], &[0, 0]);
        assert_eq!(native_stackless.desc.substrate, RuntimeSubstrate::HalosNative as u8);
        assert_eq!(native_stackless.desc.flavour, HalosAbiDescV2::FLAVOUR_STACKLESS);
        assert_eq!(native_stackless.desc.flags, 0);
        assert_eq!(native_stackless.desc.size_param, 256);
        assert_eq!(native_stackless.desc.initial_state, 0);
        assert_eq!(native_stackless.desc.schema_hash, schema_hash);

        let native_stackful = HalosAbiNoteV2::stackful_native(16);
        assert_eq!(native_stackful.desc.substrate, RuntimeSubstrate::HalosNative as u8);
        assert_eq!(native_stackful.desc.flavour, HalosAbiDescV2::FLAVOUR_STACKFUL);
        assert_eq!(native_stackful.desc.size_param, 16);
        assert_eq!(native_stackful.desc.initial_state, 0);
        assert_eq!(native_stackful.desc.schema_hash, [0u8; 32]);

        let rune_sf = HalosAbiNoteV2::stackful_rune(8);
        assert_eq!(rune_sf.desc.substrate, RuntimeSubstrate::HalosRune as u8);
        assert_eq!(rune_sf.desc.flavour, HalosAbiDescV2::FLAVOUR_STACKFUL);

        let sysv_sf = HalosAbiNoteV2::stackful_sysv(4);
        assert_eq!(sysv_sf.desc.substrate, RuntimeSubstrate::SystemVAmd64 as u8);

        let cspace_note = CSpaceSchemaNote::new([
            CSpaceSlotSpec::SELF_HEAP,
            CSpaceSlotSpec {
                slot: 1,
                expected_kind: ExpectedCapKind::EndpointRecv,
                rights_mask: 0,
                flags: 0,
            },
            CSpaceSlotSpec {
                slot: 4,
                expected_kind: ExpectedCapKind::ImageRead,
                rights_mask: 0,
                flags: SLOT_FLAG_OPTIONAL | SLOT_FLAG_LEASE_TARGET,
            },
        ]);
        assert_eq!(size_of::<CSpaceSchemaNote<3>>(), 20 + 12);
        assert_eq!(align_of::<CSpaceSchemaNote<3>>(), 4);
        assert_eq!(cspace_note.namesz, 6);
        assert_eq!(cspace_note.descsz, 12);
        assert_eq!(cspace_note.note_type, HALOS_NOTE_TYPE_CSPACE_SCHEMA);
        let layout = cspace_note.to_layout();
        assert!(layout.is_valid());
        assert_eq!(layout.count, 3);
        assert_eq!(
            layout.find_slot(CapSlot(0)).unwrap().rights_mask,
            Protection::ReadWrite as u8
        );
    }
}
