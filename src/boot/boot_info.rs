//! Platform-neutral boot handoff structure consumed by `arch` and `mm`.
//!
//! Decouples hardware bring-up and physical memory discovery from Xen PVH so
//! UEFI and Multiboot2 loaders drop in without modifying architecture or memory
//! subsystems.

use crate::arch::paging::{direct_map_limit, phys_to_virt};
use crate::boot::pvh_info::{HVM_MEMMAP_TYPE_RAM, PvhBootInfo};

/// Maximum length scanned for a PVH NUL-terminated command-line string.
pub const MAX_BOOT_CMDLINE_LEN: usize = 4096;

/// Maximum usable RAM regions tracked in [`BootInfo`].
pub const MAX_BOOT_MEMORY_REGIONS: usize = 32;

/// Maximum boot modules tracked in [`BootInfo`].
pub const MAX_BOOT_MODULES: usize = 8;

/// Contiguous usable physical RAM region reported by the boot loader.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct MemoryRegion {
    pub phys_start: u64,
    pub len: u64,
}

/// Physical range of a loader-provided boot module (e.g., initial service image).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct BootModule {
    pub phys_start: u64,
    pub len: u64,
    /// `(phys_start, byte_len)` of the module's optional NUL-terminated cmdline string.
    pub cmdline_phys_range: (u64, u64),
}

/// Platform-neutral boot summary constructed from PVH (or future UEFI/Multiboot2).
#[derive(Copy, Clone, Debug)]
pub struct BootInfo {
    usable_regions: [MemoryRegion; MAX_BOOT_MEMORY_REGIONS],
    usable_region_count: usize,
    modules: [BootModule; MAX_BOOT_MODULES],
    module_count: usize,
    pub rsdp_paddr: Option<u64>,
    pub total_usable_ram: u64,
    pub source_info_phys: u64,
    /// `(phys_start, byte_len)` of the loader's raw memory-map table to keep reserved.
    pub memmap_phys_range: (u64, u64),
    /// `(phys_start, byte_len)` of the loader's raw module-list table to keep reserved.
    pub modlist_phys_range: (u64, u64),
    /// `(phys_start, byte_len)` of the loader's kernel command-line string to keep reserved.
    pub cmdline_phys_range: (u64, u64),
}

impl BootInfo {
    /// Construct a platform-neutral [`BootInfo`] from a validated Xen PVH
    /// `hvm_start_info` table and its physical address.
    pub fn from_pvh(pvh: &PvhBootInfo, start_info_phys: u64) -> Self {
        let mut usable_regions = [MemoryRegion::default(); MAX_BOOT_MEMORY_REGIONS];
        let mut usable_region_count = 0usize;
        let mut total_usable_ram = 0u64;

        let memmap = pvh.memmap();
        for entry in memmap {
            if entry.entry_type != HVM_MEMMAP_TYPE_RAM || entry.size == 0 {
                continue;
            }
            total_usable_ram = total_usable_ram.saturating_add(entry.size);
            if usable_region_count < MAX_BOOT_MEMORY_REGIONS {
                usable_regions[usable_region_count] = MemoryRegion {
                    phys_start: entry.addr,
                    len: entry.size,
                };
                usable_region_count += 1;
            }
        }

        let raw_modules = pvh.modules();
        assert!(
            raw_modules.len() <= MAX_BOOT_MODULES,
            "PVH boot module count ({}) exceeds MAX_BOOT_MODULES ({})",
            raw_modules.len(),
            MAX_BOOT_MODULES,
        );
        let mut modules = [BootModule::default(); MAX_BOOT_MODULES];
        let mut module_count = 0usize;
        for m in raw_modules {
            let mod_cmd_len = PvhBootInfo::phys_cstr_byte_len(m.cmdline_paddr, MAX_BOOT_CMDLINE_LEN);
            modules[module_count] = BootModule {
                phys_start: m.paddr,
                len: m.size,
                cmdline_phys_range: if mod_cmd_len == 0 {
                    (0, 0)
                } else {
                    (m.cmdline_paddr, mod_cmd_len)
                },
            };
            module_count += 1;
        }

        let memmap_phys_range = if memmap.is_empty() {
            (0, 0)
        } else {
            (pvh.memmap_paddr(), core::mem::size_of_val(memmap) as u64)
        };

        let modlist_phys_range = if raw_modules.is_empty() {
            (0, 0)
        } else {
            (
                pvh.modlist_paddr(),
                core::mem::size_of_val(raw_modules) as u64,
            )
        };

        let cmd_paddr = pvh.cmdline_paddr();
        let cmd_len = PvhBootInfo::phys_cstr_byte_len(cmd_paddr, MAX_BOOT_CMDLINE_LEN);
        let cmdline_phys_range = if cmd_len == 0 {
            (0, 0)
        } else {
            (cmd_paddr, cmd_len)
        };

        Self {
            usable_regions,
            usable_region_count,
            modules,
            module_count,
            rsdp_paddr: pvh.rsdp_paddr(),
            total_usable_ram,
            source_info_phys: start_info_phys,
            memmap_phys_range,
            modlist_phys_range,
            cmdline_phys_range,
        }
    }

    /// Usable physical RAM regions discovered by the loader.
    #[inline]
    pub fn usable_regions(&self) -> &[MemoryRegion] {
        &self.usable_regions[..self.usable_region_count]
    }

    /// Loader-provided boot modules whose physical pages must stay reserved.
    #[inline]
    pub fn modules(&self) -> &[BootModule] {
        &self.modules[..self.module_count]
    }

    /// Kernel command-line bytes (excluding trailing NUL) if provided by the loader.
    pub fn cmdline_bytes(&self) -> Option<&'static [u8]> {
        let (paddr, len) = self.cmdline_phys_range;
        if paddr == 0 || len == 0 {
            return None;
        }
        let end = paddr.checked_add(len)?;
        if end > direct_map_limit() {
            return None;
        }
        let ptr = phys_to_virt(paddr) as usize as *const u8;
        let raw = unsafe { core::slice::from_raw_parts(ptr, len as usize) };
        Some(match raw.last() {
            Some(&0) => &raw[..raw.len() - 1],
            _ => raw,
        })
    }
}
