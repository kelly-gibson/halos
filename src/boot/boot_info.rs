//! Platform-neutral boot handoff structure consumed by `arch` and `mm`.
//!
//! Decouples hardware bring-up and physical memory discovery from Xen PVH and
//! 64-bit UEFI (`boot/halos-uefi-loader`, `QA-036 §3`) and stores the active
//! boot summary directly in `.bss` (`BootInfoCell`) so `MAX_BOOT_MEMORY_REGIONS = 256`
//! (`4 KiB`) never sits on `pvh_rust_entry` or `uefi_rust_entry` Ring-0 stacks.

use core::cell::UnsafeCell;
use core::mem::size_of;
use core::sync::atomic::{AtomicU8, Ordering};

use halos_abi::UefiBootHandoff;

use crate::arch::paging::{direct_map_limit, phys_to_virt};
use crate::boot::pvh_info::{HVM_MEMMAP_TYPE_RAM, HvmStartInfo, PvhBootInfo};
use crate::boot::uefi_info::UefiBootInfo;

/// Maximum length scanned for a PVH NUL-terminated command-line string.
pub const MAX_BOOT_CMDLINE_LEN: usize = 4096;

/// Maximum usable RAM regions tracked in [`BootInfo`] (`256`, matching `UefiBootHandoff`).
pub use halos_abi::MAX_BOOT_MEMORY_REGIONS;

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

/// Platform-neutral boot summary constructed from Xen PVH or 64-bit UEFI.
#[derive(Copy, Clone, Debug)]
pub struct BootInfo {
    usable_regions: [MemoryRegion; MAX_BOOT_MEMORY_REGIONS],
    usable_region_count: usize,
    modules: [BootModule; MAX_BOOT_MODULES],
    module_count: usize,
    pub rsdp_paddr: Option<u64>,
    pub total_usable_ram: u64,
    pub source_info_phys: u64,
    /// Exact byte size of the loader handoff table at `source_info_phys` to keep reserved.
    pub source_info_len: u64,
    /// `(phys_start, byte_len)` of the loader's raw memory-map table to keep reserved.
    pub memmap_phys_range: (u64, u64),
    /// `(phys_start, byte_len)` of the loader's raw module-list table to keep reserved.
    pub modlist_phys_range: (u64, u64),
    /// `(phys_start, byte_len)` of the loader's kernel command-line string to keep reserved.
    pub cmdline_phys_range: (u64, u64),
    /// Minimum anti-rollback SVN floor propagated from UEFI NVRAM (`0` on PVH).
    min_rollback_svn: u64,
}

impl BootInfo {
    const fn empty() -> Self {
        Self {
            usable_regions: [MemoryRegion {
                phys_start: 0,
                len: 0,
            }; MAX_BOOT_MEMORY_REGIONS],
            usable_region_count: 0,
            modules: [BootModule {
                phys_start: 0,
                len: 0,
                cmdline_phys_range: (0, 0),
            }; MAX_BOOT_MODULES],
            module_count: 0,
            rsdp_paddr: None,
            total_usable_ram: 0,
            source_info_phys: 0,
            source_info_len: 0,
            memmap_phys_range: (0, 0),
            modlist_phys_range: (0, 0),
            cmdline_phys_range: (0, 0),
            min_rollback_svn: 0,
        }
    }

    fn reset(&mut self) {
        self.usable_region_count = 0;
        self.module_count = 0;
        self.rsdp_paddr = None;
        self.total_usable_ram = 0;
        self.source_info_phys = 0;
        self.source_info_len = 0;
        self.memmap_phys_range = (0, 0);
        self.modlist_phys_range = (0, 0);
        self.cmdline_phys_range = (0, 0);
        self.min_rollback_svn = 0;
    }

    /// Populate `self` in place from a validated Xen PVH `hvm_start_info` table
    /// (zero 4 KiB stack return slot).
    #[inline(never)]
    pub fn populate_from_pvh(&mut self, pvh: &PvhBootInfo, start_info_phys: u64) {
        self.reset();

        let memmap = pvh.memmap();
        for entry in memmap {
            if entry.entry_type != HVM_MEMMAP_TYPE_RAM || entry.size == 0 {
                continue;
            }
            self.total_usable_ram = self.total_usable_ram.saturating_add(entry.size);
            if self.usable_region_count < MAX_BOOT_MEMORY_REGIONS {
                self.usable_regions[self.usable_region_count] = MemoryRegion {
                    phys_start: entry.addr,
                    len: entry.size,
                };
                self.usable_region_count += 1;
            }
        }

        let raw_modules = pvh.modules();
        assert!(
            raw_modules.len() <= MAX_BOOT_MODULES,
            "PVH boot module count ({}) exceeds MAX_BOOT_MODULES ({})",
            raw_modules.len(),
            MAX_BOOT_MODULES,
        );
        for m in raw_modules {
            let mod_cmd_len = PvhBootInfo::phys_cstr_byte_len(m.cmdline_paddr, MAX_BOOT_CMDLINE_LEN);
            self.modules[self.module_count] = BootModule {
                phys_start: m.paddr,
                len: m.size,
                cmdline_phys_range: if mod_cmd_len == 0 {
                    (0, 0)
                } else {
                    (m.cmdline_paddr, mod_cmd_len)
                },
            };
            self.module_count += 1;
        }

        if !memmap.is_empty() {
            self.memmap_phys_range = (pvh.memmap_paddr(), core::mem::size_of_val(memmap) as u64);
        }
        if !raw_modules.is_empty() {
            self.modlist_phys_range = (
                pvh.modlist_paddr(),
                core::mem::size_of_val(raw_modules) as u64,
            );
        }

        let cmd_paddr = pvh.cmdline_paddr();
        let cmd_len = PvhBootInfo::phys_cstr_byte_len(cmd_paddr, MAX_BOOT_CMDLINE_LEN);
        if cmd_len > 0 {
            self.cmdline_phys_range = (cmd_paddr, cmd_len);
        }

        self.rsdp_paddr = pvh.rsdp_paddr();
        self.source_info_phys = start_info_phys;
        self.source_info_len = size_of::<HvmStartInfo>() as u64;
    }

    /// Populate `self` in place from a validated 64-bit UEFI [`UefiBootInfo`] handoff
    /// (`QA-036 §3`).
    #[inline(never)]
    pub fn populate_from_uefi(&mut self, uefi: &UefiBootInfo, handoff_phys: u64) {
        self.reset();

        for region in uefi.usable_regions() {
            if region.len == 0 {
                continue;
            }
            self.total_usable_ram = self.total_usable_ram.saturating_add(region.len);
            if self.usable_region_count < MAX_BOOT_MEMORY_REGIONS {
                self.usable_regions[self.usable_region_count] = MemoryRegion {
                    phys_start: region.phys_start,
                    len: region.len,
                };
                self.usable_region_count += 1;
            }
        }

        if let Some((bundle_phys, bundle_len)) = uefi.bundle_range() {
            self.modules[0] = BootModule {
                phys_start: bundle_phys,
                len: bundle_len,
                cmdline_phys_range: (0, 0),
            };
            self.module_count = 1;
        }

        self.rsdp_paddr = uefi.rsdp_paddr();
        self.source_info_phys = handoff_phys;
        self.source_info_len = size_of::<UefiBootHandoff>() as u64;
        self.min_rollback_svn = uefi.stored_nv_svn().max(uefi.verified_rollback_svn());
    }

    /// Minimum anti-rollback SVN floor propagated from UEFI NVRAM (`0` on PVH).
    #[inline]
    pub const fn min_rollback_svn(&self) -> u64 {
        self.min_rollback_svn
    }

    #[cfg(test)]
    pub(crate) const fn empty_for_test() -> Self {
        Self::empty()
    }

    #[cfg(test)]
    pub(crate) fn set_test_bundle_and_min_svn(
        &mut self,
        bundle_phys: u64,
        bundle_len: u64,
        min_rollback_svn: u64,
    ) {
        self.reset();
        self.modules[0] = BootModule {
            phys_start: bundle_phys,
            len: bundle_len,
            cmdline_phys_range: (0, 0),
        };
        self.module_count = 1;
        self.min_rollback_svn = min_rollback_svn;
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
        let va = usize::try_from(phys_to_virt(paddr)).ok()?;
        let len_usize = usize::try_from(len).ok()?;
        let ptr = va as *const u8;
        // SAFETY: `paddr..paddr+len` is within the higher-half physical direct-map
        // and reserved immutable for the lifetime of the kernel.
        let raw = unsafe { core::slice::from_raw_parts(ptr, len_usize) };
        Some(match raw.last() {
            Some(&0) => &raw[..raw.len() - 1],
            _ => raw,
        })
    }
}

struct BootInfoCell {
    state: AtomicU8,
    inner: UnsafeCell<BootInfo>,
}

// SAFETY: `inner` is populated once during single-threaded early BSP boot while
// `state == BOOT_INFO_INITING` and shared immutably only after `Release` publication
// of `BOOT_INFO_READY`.
unsafe impl Sync for BootInfoCell {}

const BOOT_INFO_UNINIT: u8 = 0;
const BOOT_INFO_INITING: u8 = 1;
const BOOT_INFO_READY: u8 = 2;

static BOOT_INFO: BootInfoCell = BootInfoCell {
    state: AtomicU8::new(BOOT_INFO_UNINIT),
    inner: UnsafeCell::new(BootInfo::empty()),
};

/// Populate the `.bss` [`BootInfo`] singleton once from Xen PVH and return `&'static BootInfo`.
#[inline(never)]
pub fn init_boot_info_from_pvh(pvh: &PvhBootInfo, start_info_phys: u64) -> &'static BootInfo {
    if BOOT_INFO
        .state
        .compare_exchange(
            BOOT_INFO_UNINIT,
            BOOT_INFO_INITING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    {
        // SAFETY: Exclusive initialization ownership while `state == BOOT_INFO_INITING`.
        let slot = unsafe { &mut *BOOT_INFO.inner.get() };
        slot.populate_from_pvh(pvh, start_info_phys);
        BOOT_INFO.state.store(BOOT_INFO_READY, Ordering::Release);
    }
    assert_eq!(
        BOOT_INFO.state.load(Ordering::Acquire),
        BOOT_INFO_READY,
        "BootInfo initialization did not complete"
    );
    // SAFETY: `state == BOOT_INFO_READY` guarantees permanently immutable `.bss` storage.
    unsafe { &*BOOT_INFO.inner.get() }
}

/// Populate the `.bss` [`BootInfo`] singleton once from 64-bit UEFI and return `&'static BootInfo`.
#[inline(never)]
pub fn init_boot_info_from_uefi(uefi: &UefiBootInfo, handoff_phys: u64) -> &'static BootInfo {
    if BOOT_INFO
        .state
        .compare_exchange(
            BOOT_INFO_UNINIT,
            BOOT_INFO_INITING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok()
    {
        // SAFETY: Exclusive initialization ownership while `state == BOOT_INFO_INITING`.
        let slot = unsafe { &mut *BOOT_INFO.inner.get() };
        slot.populate_from_uefi(uefi, handoff_phys);
        BOOT_INFO.state.store(BOOT_INFO_READY, Ordering::Release);
    }
    assert_eq!(
        BOOT_INFO.state.load(Ordering::Acquire),
        BOOT_INFO_READY,
        "BootInfo initialization did not complete"
    );
    // SAFETY: `state == BOOT_INFO_READY` guarantees permanently immutable `.bss` storage.
    unsafe { &*BOOT_INFO.inner.get() }
}

/// Access the globally published `.bss` [`BootInfo`], if initialized.
#[inline]
pub fn boot_info() -> Option<&'static BootInfo> {
    if BOOT_INFO.state.load(Ordering::Acquire) == BOOT_INFO_READY {
        // SAFETY: `state == BOOT_INFO_READY` guarantees permanently immutable `.bss` storage.
        Some(unsafe { &*BOOT_INFO.inner.get() })
    } else {
        None
    }
}
