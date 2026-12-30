//! Xen x86/HVM Direct Boot ABI (PVH) `hvm_start_info` structures and parser.
//!
//! Reference: Xen `include/public/arch-x86/hvm/start_info.h` (ABI version 1).
//! All physical pointers are dereferenced exclusively through the kernel's
//! higher-half physical direct-map (`PHYS_MAP_BASE + phys`), with zero reliance
//! on a low identity map.

use core::mem::size_of;
use core::slice;

use crate::arch::paging::{direct_map_limit, phys_to_virt};

/// Magic value `"xEn3"` in little-endian placed in `HvmStartInfo::magic`.
pub const HVM_START_MAGIC_VALUE: u32 = 0x336e_c578;

/// Standard PVH `HvmMemmapTableEntry::entry_type` values (E820-compatible).
pub const HVM_MEMMAP_TYPE_RAM: u32 = 1;
pub const HVM_MEMMAP_TYPE_RESERVED: u32 = 2;
pub const HVM_MEMMAP_TYPE_ACPI: u32 = 3;
pub const HVM_MEMMAP_TYPE_NVS: u32 = 4;
pub const HVM_MEMMAP_TYPE_UNUSABLE: u32 = 5;
pub const HVM_MEMMAP_TYPE_PMEM: u32 = 7;

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct HvmStartInfo {
    /// Must equal [`HVM_START_MAGIC_VALUE`] (`0x336ec578`).
    pub magic: u32,
    /// ABI version (version >= 1 includes `memmap_paddr` and `memmap_entries`).
    pub version: u32,
    pub flags: u32,
    pub nr_modules: u32,
    pub modlist_paddr: u64,
    pub cmdline_paddr: u64,
    pub rsdp_paddr: u64,
    pub memmap_paddr: u64,
    pub memmap_entries: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct HvmMemmapTableEntry {
    pub addr: u64,
    pub size: u64,
    pub entry_type: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct HvmModlistEntry {
    pub paddr: u64,
    pub size: u64,
    pub cmdline_paddr: u64,
    pub reserved: u64,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PvhInfoError {
    NullPointer,
    OutOfDirectMap(u64),
    BadMagic(u32),
}

/// Validated, read-only view over the PVH `hvm_start_info` table handed by Xen / QEMU.
#[derive(Copy, Clone, Debug)]
pub struct PvhBootInfo {
    info: &'static HvmStartInfo,
}

impl PvhBootInfo {
    /// Validate a physical pointer to `HvmStartInfo` through the higher-half
    /// physical direct-map (`PHYS_MAP_BASE + start_info_phys`).
    ///
    /// # Safety
    /// `start_info_phys` must point to a valid `HvmStartInfo` structure within
    /// the direct-mapped physical window provided by a Xen PVH-compliant loader.
    pub unsafe fn from_phys_addr(start_info_phys: u64) -> Result<Self, PvhInfoError> {
        if start_info_phys == 0 {
            return Err(PvhInfoError::NullPointer);
        }
        let end = start_info_phys
            .checked_add(size_of::<HvmStartInfo>() as u64)
            .ok_or(PvhInfoError::OutOfDirectMap(start_info_phys))?;
        if end > direct_map_limit() {
            return Err(PvhInfoError::OutOfDirectMap(start_info_phys));
        }
        let va = usize::try_from(phys_to_virt(start_info_phys))
            .map_err(|_| PvhInfoError::OutOfDirectMap(start_info_phys))?;
        let ptr = va as *const HvmStartInfo;
        // SAFETY: Caller guarantees `start_info_phys` points to a valid PVH `HvmStartInfo`
        // within the direct-mapped physical window, verified above.
        let info = unsafe { &*ptr };
        if info.magic != HVM_START_MAGIC_VALUE {
            return Err(PvhInfoError::BadMagic(info.magic));
        }
        Ok(Self { info })
    }

    pub fn version(&self) -> u32 {
        self.info.version
    }

    pub fn rsdp_paddr(&self) -> Option<u64> {
        (self.info.rsdp_paddr != 0).then_some(self.info.rsdp_paddr)
    }

    pub fn memmap_paddr(&self) -> u64 {
        self.info.memmap_paddr
    }

    pub fn modlist_paddr(&self) -> u64 {
        self.info.modlist_paddr
    }

    pub fn cmdline_paddr(&self) -> u64 {
        self.info.cmdline_paddr
    }

    /// Measure a NUL-terminated C string at `paddr` through the physical direct-map,
    /// returning the byte length INCLUDING the NUL terminator (capped at `max_len`),
    /// or `0` if `paddr` is zero or outside `DIRECT_MAP_LIMIT`.
    pub fn phys_cstr_byte_len(paddr: u64, max_len: usize) -> u64 {
        let dm_limit = direct_map_limit();
        if paddr == 0 || paddr >= dm_limit || max_len == 0 {
            return 0;
        }
        let limit = usize::try_from((dm_limit - paddr).min(max_len as u64)).unwrap_or(max_len);
        let Ok(va) = usize::try_from(phys_to_virt(paddr)) else {
            return 0;
        };
        let base = va as *const u8;
        for i in 0..limit {
            // SAFETY: `paddr + i < dm_limit`, so `base.add(i)` stays within the direct map.
            let byte_ptr = unsafe { base.add(i) };
            // SAFETY: `byte_ptr` points to a mapped direct-map byte of the loader C-string.
            let b = unsafe { *byte_ptr };
            if b == 0 {
                return (i + 1) as u64;
            }
        }
        limit as u64
    }

    pub fn memmap(&self) -> &'static [HvmMemmapTableEntry] {
        if self.info.version < 1 || self.info.memmap_paddr == 0 || self.info.memmap_entries == 0 {
            return &[];
        }
        let count = self.info.memmap_entries as usize;
        let Some(byte_len) = (count as u64).checked_mul(size_of::<HvmMemmapTableEntry>() as u64)
        else {
            return &[];
        };
        let Some(end) = self.info.memmap_paddr.checked_add(byte_len) else {
            return &[];
        };
        if end > direct_map_limit() {
            return &[];
        }
        let Ok(va) = usize::try_from(phys_to_virt(self.info.memmap_paddr)) else {
            return &[];
        };
        let ptr = va as *const HvmMemmapTableEntry;
        // SAFETY: `memmap_paddr..memmap_paddr+byte_len` is validated within `direct_map_limit`
        // and reserved immutable for the kernel lifetime.
        unsafe { slice::from_raw_parts(ptr, count) }
    }

    pub fn modules(&self) -> &'static [HvmModlistEntry] {
        if self.info.modlist_paddr == 0 || self.info.nr_modules == 0 {
            return &[];
        }
        let count = self.info.nr_modules as usize;
        let Some(byte_len) = (count as u64).checked_mul(size_of::<HvmModlistEntry>() as u64) else {
            return &[];
        };
        let Some(end) = self.info.modlist_paddr.checked_add(byte_len) else {
            return &[];
        };
        if end > direct_map_limit() {
            return &[];
        }
        let Ok(va) = usize::try_from(phys_to_virt(self.info.modlist_paddr)) else {
            return &[];
        };
        let ptr = va as *const HvmModlistEntry;
        // SAFETY: `modlist_paddr..modlist_paddr+byte_len` is validated within `direct_map_limit`
        // and reserved immutable for the kernel lifetime.
        unsafe { slice::from_raw_parts(ptr, count) }
    }
}
