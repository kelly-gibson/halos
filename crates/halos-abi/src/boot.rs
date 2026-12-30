//! Platform-neutral UEFI -> Ring-0 64-bit boot handoff ABI (`BOOT-SUPPLY-CHAIN-SPEC §5.2`,
//! `ARCH-QA-LOG QA-036`).
//!
//! Shared `#![no_std]`, `#![forbid(unsafe_code)]` wire/memory contract between
//! standalone `boot/halos-uefi-loader` (`x86_64-unknown-uefi`) and Ring-0
//! `src/boot/uefi_info.rs` (`x86_64-halos`).

use core::mem::{align_of, offset_of, size_of};

/// 8-byte ASCII magic identifying a HALOS v0.6.0 64-bit UEFI handoff block.
pub const UEFI_HANDOFF_MAGIC: [u8; 8] = *b"HLOSUEFI";

/// Canonical ABI version of [`UefiBootHandoff`].
pub const UEFI_HANDOFF_VERSION: u32 = 1;

/// ELF `PT_NOTE` descriptor type (`name = "HALOS\0"`) carrying the 8-byte LE
/// higher-half virtual address of Ring-0 `_uefi_start64` (`QA-036 §3`).
pub const HALOS_ELFNOTE_UEFI64_ENTRY: u32 = 0x4841_0010;

/// ELF `PT_NOTE` descriptor type (`name = "HALOS\0"`) carrying the 8-byte LE
/// higher-half virtual address of Ring-0 `_boot_stack_guard` so the UEFI loader
/// leaves the guard page strictly `NOT PRESENT` in its initial `PML4[511]` map.
pub const HALOS_ELFNOTE_BOOT_STACK_GUARD: u32 = 0x4841_0011;

/// Canonical ELF `PT_NOTE` vendor name (including NUL terminator) for HALOS boot notes.
pub const HALOS_BOOT_ELFNOTE_NAME: &[u8; 6] = b"HALOS\0";

/// Maximum usable physical RAM regions carried across the UEFI -> Ring-0 handoff
/// boundary and inside Ring-0 `BootInfo` (`QA-036 §3`).
pub const MAX_BOOT_MEMORY_REGIONS: usize = 256;

/// `UefiBootHandoff.flags` bit 0: `\HALOS\KERNEL.ELF` passed `HLOSSIG2` verification.
pub const UEFI_HANDOFF_FLAG_KERNEL_SIGNED: u32 = 1 << 0;

/// `UefiBootHandoff.flags` bit 1: `\HALOS\BUNDLE.IMG` passed `HLOSSIG2` verification.
pub const UEFI_HANDOFF_FLAG_BUNDLE_SIGNED: u32 = 1 << 1;

/// `UefiBootHandoff.flags` bit 2: Kernel ELF & bundle were measured into TCG2 PCR `4` & `8`.
pub const UEFI_HANDOFF_FLAG_TCG2_MEASURED: u32 = 1 << 2;

/// `UefiBootHandoff.flags` bit 3: Monotonic UEFI NVRAM `HalosRollbackSvn` enforcement active.
pub const UEFI_HANDOFF_FLAG_NV_SVN_ACTIVE: u32 = 1 << 3;

/// Mask of all defined [`UefiBootHandoff::flags`] bits (`bits 0..4`; upper bits MUST be `0`).
pub const UEFI_HANDOFF_FLAGS_KNOWN_MASK: u32 = UEFI_HANDOFF_FLAG_KERNEL_SIGNED
    | UEFI_HANDOFF_FLAG_BUNDLE_SIGNED
    | UEFI_HANDOFF_FLAG_TCG2_MEASURED
    | UEFI_HANDOFF_FLAG_NV_SVN_ACTIVE;

/// One contiguous usable physical RAM region handed from UEFI loader to Ring 0.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct UefiMemoryRegion {
    pub phys_start: u64,
    pub len: u64,
}

/// Canonical `#[repr(C)]` handoff structure allocated below `4 GiB` (`EfiLoaderData`)
/// by `boot/halos-uefi-loader` and passed in `RDI` (`handoff_phys`) to Ring-0
/// `_uefi_start64` -> `uefi_rust_entry` (`QA-036 §3`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct UefiBootHandoff {
    pub magic: [u8; 8],
    pub version: u32,
    pub struct_size: u32,
    pub flags: u32,
    pub usable_region_count: u32,
    pub rsdp_phys: u64,
    /// Page-aligned lowest higher-half `PT_LOAD` VMA (`== _text_start`, `QA-036 §3(1)`).
    pub kernel_vma_base: u64,
    /// Contiguous physical base allocated for higher-half kernel segments (`< 2 GiB`).
    pub kernel_phys_base: u64,
    /// Page-aligned total physical byte span of higher-half kernel (`_data_end - _text_start`).
    pub kernel_phys_size: u64,
    /// Physical address of loaded `\HALOS\BUNDLE.IMG` (excluded from `usable_regions`).
    pub bundle_phys: u64,
    /// Exact byte length of `\HALOS\BUNDLE.IMG`.
    pub bundle_len: u64,
    /// Verified `rollback_svn` enforced pre-`ExitBootServices` (`0` if unsigned).
    pub verified_rollback_svn: u64,
    /// Persisted UEFI NVRAM `HalosRollbackSvn` value after boot ratchet check.
    pub stored_nv_svn: u64,
    /// Unkeyed BLAKE3 digest of `\HALOS\KERNEL.ELF` (measured into PCR `4`).
    pub kernel_blake3: [u8; 32],
    /// Domain-separated `HALOS_BUNDLE` v2 BLAKE3 digest of `\HALOS\BUNDLE.IMG` (measured into PCR `8`).
    pub bundle_blake3: [u8; 32],
    pub usable_regions: [UefiMemoryRegion; MAX_BOOT_MEMORY_REGIONS],
}

impl UefiBootHandoff {
    /// Zeroed, version-stamped initializer for static/in-place construction.
    pub const EMPTY: Self = Self {
        magic: UEFI_HANDOFF_MAGIC,
        version: UEFI_HANDOFF_VERSION,
        struct_size: 4248,
        flags: 0,
        usable_region_count: 0,
        rsdp_phys: 0,
        kernel_vma_base: 0,
        kernel_phys_base: 0,
        kernel_phys_size: 0,
        bundle_phys: 0,
        bundle_len: 0,
        verified_rollback_svn: 0,
        stored_nv_svn: 0,
        kernel_blake3: [0u8; 32],
        bundle_blake3: [0u8; 32],
        usable_regions: [UefiMemoryRegion {
            phys_start: 0,
            len: 0,
        }; MAX_BOOT_MEMORY_REGIONS],
    };

    /// Validated slice of usable RAM regions populated by the UEFI loader.
    #[inline]
    pub fn usable_regions(&self) -> &[UefiMemoryRegion] {
        let count = (self.usable_region_count as usize).min(MAX_BOOT_MEMORY_REGIONS);
        &self.usable_regions[..count]
    }

    /// Structural self-check of fixed ABI invariants (`magic`, `version`, `struct_size`,
    /// defined `flags`, and bounded `usable_region_count`).
    #[inline]
    pub const fn has_valid_header(&self) -> bool {
        self.magic[0] == UEFI_HANDOFF_MAGIC[0]
            && self.magic[1] == UEFI_HANDOFF_MAGIC[1]
            && self.magic[2] == UEFI_HANDOFF_MAGIC[2]
            && self.magic[3] == UEFI_HANDOFF_MAGIC[3]
            && self.magic[4] == UEFI_HANDOFF_MAGIC[4]
            && self.magic[5] == UEFI_HANDOFF_MAGIC[5]
            && self.magic[6] == UEFI_HANDOFF_MAGIC[6]
            && self.magic[7] == UEFI_HANDOFF_MAGIC[7]
            && self.version == UEFI_HANDOFF_VERSION
            && self.struct_size == 4248
            && (self.flags & !UEFI_HANDOFF_FLAGS_KNOWN_MASK) == 0
            && (self.usable_region_count as usize) <= MAX_BOOT_MEMORY_REGIONS
    }
}

const _: () = {
    assert!(size_of::<UefiMemoryRegion>() == 16);
    assert!(align_of::<UefiMemoryRegion>() == 8);
    assert!(size_of::<UefiBootHandoff>() == 4248);
    assert!(align_of::<UefiBootHandoff>() == 8);
    assert!(offset_of!(UefiBootHandoff, magic) == 0);
    assert!(offset_of!(UefiBootHandoff, version) == 8);
    assert!(offset_of!(UefiBootHandoff, struct_size) == 12);
    assert!(offset_of!(UefiBootHandoff, flags) == 16);
    assert!(offset_of!(UefiBootHandoff, usable_region_count) == 20);
    assert!(offset_of!(UefiBootHandoff, rsdp_phys) == 24);
    assert!(offset_of!(UefiBootHandoff, kernel_vma_base) == 32);
    assert!(offset_of!(UefiBootHandoff, kernel_phys_base) == 40);
    assert!(offset_of!(UefiBootHandoff, kernel_phys_size) == 48);
    assert!(offset_of!(UefiBootHandoff, bundle_phys) == 56);
    assert!(offset_of!(UefiBootHandoff, bundle_len) == 64);
    assert!(offset_of!(UefiBootHandoff, verified_rollback_svn) == 72);
    assert!(offset_of!(UefiBootHandoff, stored_nv_svn) == 80);
    assert!(offset_of!(UefiBootHandoff, kernel_blake3) == 88);
    assert!(offset_of!(UefiBootHandoff, bundle_blake3) == 120);
    assert!(offset_of!(UefiBootHandoff, usable_regions) == 152);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uefi_handoff_layout_and_header_checks() {
        let mut h = UefiBootHandoff::EMPTY;
        assert!(h.has_valid_header());
        assert_eq!(h.usable_regions().len(), 0);

        h.flags = UEFI_HANDOFF_FLAG_KERNEL_SIGNED | UEFI_HANDOFF_FLAG_BUNDLE_SIGNED;
        assert!(h.has_valid_header());

        h.flags |= 1 << 31;
        assert!(!h.has_valid_header());

        h.flags = 0;
        h.usable_region_count = u32::try_from(MAX_BOOT_MEMORY_REGIONS + 1).unwrap();
        assert!(!h.has_valid_header());
    }
}
