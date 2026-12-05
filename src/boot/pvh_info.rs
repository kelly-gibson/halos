//! Xen x86/HVM Direct Boot ABI (PVH) `hvm_start_info` structures and parser.
//!
//! Reference: Xen `include/public/arch-x86/hvm/start_info.h` (ABI version 1).

use core::slice;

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
    BadMagic(u32),
}

/// Validated, read-only view over the PVH `hvm_start_info` table handed by Xen / QEMU.
#[derive(Copy, Clone, Debug)]
pub struct PvhBootInfo {
    info: &'static HvmStartInfo,
}

impl PvhBootInfo {
    /// Validate a physical pointer to `HvmStartInfo` under the boot 4 GiB identity map.
    ///
    /// # Safety
    /// `start_info_phys` must point to a valid, identity-mapped `HvmStartInfo` structure
    /// provided by a Xen PVH-compliant loader (Xen or QEMU `-kernel`).
    pub unsafe fn from_phys_addr(start_info_phys: u64) -> Result<Self, PvhInfoError> {
        if start_info_phys == 0 {
            return Err(PvhInfoError::NullPointer);
        }
        let ptr = start_info_phys as usize as *const HvmStartInfo;
        let info = unsafe { &*ptr };
        if info.magic != HVM_START_MAGIC_VALUE {
            return Err(PvhInfoError::BadMagic(info.magic));
        }
        Ok(Self { info })
    }

    pub fn version(&self) -> u32 {
        self.info.version
    }

    pub fn flags(&self) -> u32 {
        self.info.flags
    }

    pub fn rsdp_paddr(&self) -> Option<u64> {
        (self.info.rsdp_paddr != 0).then_some(self.info.rsdp_paddr)
    }

    pub fn memmap(&self) -> &'static [HvmMemmapTableEntry] {
        if self.info.version < 1 || self.info.memmap_paddr == 0 || self.info.memmap_entries == 0 {
            return &[];
        }
        let ptr = self.info.memmap_paddr as usize as *const HvmMemmapTableEntry;
        unsafe { slice::from_raw_parts(ptr, self.info.memmap_entries as usize) }
    }

    pub fn modules(&self) -> &'static [HvmModlistEntry] {
        if self.info.modlist_paddr == 0 || self.info.nr_modules == 0 {
            return &[];
        }
        let ptr = self.info.modlist_paddr as usize as *const HvmModlistEntry;
        unsafe { slice::from_raw_parts(ptr, self.info.nr_modules as usize) }
    }

    pub fn total_usable_ram_bytes(&self) -> u64 {
        let mut total: u64 = 0;
        for e in self.memmap() {
            if e.entry_type == HVM_MEMMAP_TYPE_RAM {
                total = total.saturating_add(e.size);
            }
        }
        total
    }
}
