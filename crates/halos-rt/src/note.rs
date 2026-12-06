//! ELF64 `.note.halos` (`PT_NOTE`) ABI descriptor struct and declarative macros.
//!
//! Matches `halos-berth`'s normative `.note.halos` binary layout (`SENTINEL §5.4`):
//! - `n_namesz = 6` (`b"HALOS\0"`)
//! - `n_descsz = 12` (`3 × u32` little-endian: `[arm_tag, arg0, arg1]`)
//! - `n_type   = HALOS_NOTE_TYPE_ABI` (`0x4841_0001`)
//! - `name     = *b"HALOS\0\0\0"` (4-byte padded)
//! - `desc     = [arm_tag, arg0, arg1]`
//!
//! Valid `arm_tag` discriminants:
//! - `0`: `ProgramAbi::HalosNative { root_frame_size: arg0, initial_state: arg1 }`
//! - `1`: `ProgramAbi::HalosRune(RuneMode::Stackless { root_frame_size: arg0, initial_state: arg1 })`
//! - `2`: `ProgramAbi::HalosRune(RuneMode::Stackful)` (`arg0 == 0, arg1 == 0`)
//! - `3`: `ProgramAbi::SystemVAmd64` (`arg0 == 0, arg1 == 0`)

use halos_abi::{HALOS_NOTE_NAME, HALOS_NOTE_TYPE_ABI};

/// `.note.halos` `arm_tag` for `ProgramAbi::HalosNative` (stackless).
pub const NOTE_ABI_TAG_NATIVE: u32 = 0;

/// `.note.halos` `arm_tag` for `ProgramAbi::HalosRune(RuneMode::Stackless)`.
pub const NOTE_ABI_TAG_RUNE_STACKLESS: u32 = 1;

/// `.note.halos` `arm_tag` for `ProgramAbi::HalosRune(RuneMode::Stackful)`.
pub const NOTE_ABI_TAG_RUNE_STACKFUL: u32 = 2;

/// `.note.halos` `arm_tag` for `ProgramAbi::SystemVAmd64`.
pub const NOTE_ABI_TAG_SYSV_AMD64: u32 = 3;

/// Exact 32-byte ELF64 `.note.halos` record matching `halos-berth`'s `PT_NOTE` parser.
#[repr(C, align(4))]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct HalosAbiNote {
    pub namesz: u32,
    pub descsz: u32,
    pub note_type: u32,
    pub name: [u8; 8],
    pub desc: [u32; 3],
}

impl HalosAbiNote {
    /// Construct a `.note.halos` record with explicit `[arm_tag, arg0, arg1]`.
    #[inline]
    pub const fn new(arm_tag: u32, arg0: u32, arg1: u32) -> Self {
        Self {
            namesz: HALOS_NOTE_NAME.len() as u32,
            descsz: 12,
            note_type: HALOS_NOTE_TYPE_ABI,
            name: *b"HALOS\0\0\0",
            desc: [arm_tag, arg0, arg1],
        }
    }

    /// Construct a `ProgramAbi::HalosNative` (stackless) note descriptor.
    #[inline]
    pub const fn native(root_frame_size: u32, initial_state: u32) -> Self {
        Self::new(NOTE_ABI_TAG_NATIVE, root_frame_size, initial_state)
    }

    /// Construct a `ProgramAbi::HalosRune(RuneMode::Stackless)` note descriptor.
    #[inline]
    pub const fn rune_stackless(root_frame_size: u32, initial_state: u32) -> Self {
        Self::new(NOTE_ABI_TAG_RUNE_STACKLESS, root_frame_size, initial_state)
    }

    /// Construct a stackful HALOS service note descriptor (`RuneMode::Stackful`),
    /// accepted by the kernel constructor under default `allow_systemv_amd64 = false`.
    #[inline]
    pub const fn stackful() -> Self {
        Self::new(NOTE_ABI_TAG_RUNE_STACKFUL, 0, 0)
    }

    /// Construct an explicit `ProgramAbi::SystemVAmd64` note descriptor.
    #[inline]
    pub const fn sysv_amd64() -> Self {
        Self::new(NOTE_ABI_TAG_SYSV_AMD64, 0, 0)
    }
}

/// Emit a `.note.halos` ELF64 `PT_NOTE` declaring a `ProgramAbi::HalosNative`
/// stackless process with `(root_frame_size, initial_state)`.
#[macro_export]
macro_rules! halos_note_native {
    ($root_frame_size:expr, $initial_state:expr) => {
        #[used]
        #[unsafe(link_section = ".note.halos")]
        static __HALOS_ABI_NOTE: $crate::note::HalosAbiNote =
            $crate::note::HalosAbiNote::native($root_frame_size, $initial_state);
    };
}

/// Emit a `.note.halos` ELF64 `PT_NOTE` declaring a
/// `ProgramAbi::HalosRune(RuneMode::Stackless)` process with
/// `(root_frame_size, initial_state)`.
#[macro_export]
macro_rules! halos_note_rune_stackless {
    ($root_frame_size:expr, $initial_state:expr) => {
        #[used]
        #[unsafe(link_section = ".note.halos")]
        static __HALOS_ABI_NOTE: $crate::note::HalosAbiNote =
            $crate::note::HalosAbiNote::rune_stackless($root_frame_size, $initial_state);
    };
}

/// Emit a `.note.halos` ELF64 `PT_NOTE` declaring a stackful HALOS process
/// (`ProgramAbi::HalosRune(RuneMode::Stackful)`).
#[macro_export]
macro_rules! halos_note_stackful {
    () => {
        #[used]
        #[unsafe(link_section = ".note.halos")]
        static __HALOS_ABI_NOTE: $crate::note::HalosAbiNote =
            $crate::note::HalosAbiNote::stackful();
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    #[test]
    fn halos_abi_note_matches_berth_pt_note_layout() {
        assert_eq!(size_of::<HalosAbiNote>(), 32);
        assert_eq!(align_of::<HalosAbiNote>(), 4);

        let native = HalosAbiNote::native(256, 0);
        assert_eq!(native.namesz, 6);
        assert_eq!(native.descsz, 12);
        assert_eq!(native.note_type, HALOS_NOTE_TYPE_ABI);
        assert_eq!(&native.name[..6], HALOS_NOTE_NAME);
        assert_eq!(&native.name[6..], &[0, 0]);
        assert_eq!(native.desc, [NOTE_ABI_TAG_NATIVE, 256, 0]);

        let rune_stackless = HalosAbiNote::rune_stackless(128, 0);
        assert_eq!(
            rune_stackless.desc,
            [NOTE_ABI_TAG_RUNE_STACKLESS, 128, 0]
        );

        let stackful = HalosAbiNote::stackful();
        assert_eq!(stackful.desc, [NOTE_ABI_TAG_RUNE_STACKFUL, 0, 0]);

        let sysv = HalosAbiNote::sysv_amd64();
        assert_eq!(sysv.desc, [NOTE_ABI_TAG_SYSV_AMD64, 0, 0]);
    }
}
