//! Multi-bus `PCIe` ECAM (`ACPI MCFG`) + legacy bridge-traversing fallback
//! enumerator, 64-bit BAR validator, `VirtIO` 1.2 multi-BAR & MSI-X capability
//! parser, and bounded [`PciDeviceRegistry`] (`MAX_PCI_FUNCTIONS = 64`;
//! `IOMMU-IO-SPEC-v0_6_0.md §2`).
//!
//! # Security Invariants
//! - **Fail-closed boot posture:** Every discovered non-bridge `PCIe` function has
//!   `PCI_CMD_BUS_MASTER = 0`, `PCI_CMD_INTX_DISABLE = 1`, and `MSIX_CTRL.MASKALL = 1`
//!   before any Ring-3 process executes.
//! - **Full 64-bit physical width:** Validates BARs up to `paging::max_phys_addr()`
//!   and `MAX_PCI_BAR_BYTES = 64 MiB` (no 4 GiB ceiling), enforcing strict physical
//!   disjointness from RAM, kernel, boot modules, ECAM, LAPIC, IOAPIC, and IOMMU
//!   register banks.
//! - **MSI-X Table/PBA isolation:** Maps MSI-X Table pages exclusively in Ring-0
//!   `MMIO_WINDOW_BASE` and computes exact excluded 4 KiB page intervals so
//!   `IO_MAP_MMIO` never exposes MSI-X registers to Ring 3.

use core::ptr;
use core::sync::atomic::{Ordering, fence};
use halos_abi::{
    FRAME_SIZE, MAX_PCI_BAR_BYTES, MAX_PCI_FUNCTIONS, PciBarMapInfo, PciBdf, SyscallStatus,
    VIRTIO_PCI_DEV_BLK_MODERN, VIRTIO_PCI_DEV_IOMMU_MODERN, VIRTIO_PCI_VENDOR_ID,
};
use halos_kmem::FrameAllocator;

use crate::arch::acpi::AcpiInfo;
use crate::arch::x86::{inl, outl};
use crate::arch::{self, idt, paging};
use crate::boot::boot_info::BootInfo;
use crate::serial::{IrqSpinGuard, IrqSpinLock};

const PCI_CONFIG_ADDRESS: u16 = 0x0CF8;
const PCI_CONFIG_DATA: u16 = 0x0CFC;

/// `VirtIO` Transitional `PCIe` Block Device ID (`0x1001`).
pub const VIRTIO_BLK_DEVICE_ID_TRANSITIONAL: u16 = 0x1001;

// PCI Command register (`0x04`) bits.
pub const PCI_CMD_IO_SPACE: u16 = 1 << 0;
pub const PCI_CMD_MEMORY_SPACE: u16 = 1 << 1;
pub const PCI_CMD_BUS_MASTER: u16 = 1 << 2;
pub const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;

// PCI Status register (`0x06`) bits.
const PCI_STATUS_CAP_LIST: u16 = 1 << 4;

// Standard PCI capability IDs.
const PCI_CAP_ID_VENDOR_SPECIFIC: u8 = 0x09;
const PCI_CAP_ID_PCIE: u8 = 0x10;
const PCI_CAP_ID_MSIX: u8 = 0x11;

// PCIe Capability Device Capabilities (`cap + 0x04`) & Device Control (`cap + 0x08`).
const PCIE_DEVCAP_FLR: u32 = 1 << 28;
const PCIE_DEVCTL_BCR_FLR: u16 = 1 << 15;

// MSI-X Message Control (`cap + 0x02`) bits.
const MSIX_CTRL_TABLE_SIZE_MASK: u16 = 0x07FF;
const MSIX_CTRL_FUNCTION_MASK: u16 = 1 << 14;
const MSIX_CTRL_ENABLE: u16 = 1 << 15;

// VirtIO 1.2 PCI capability types (`cap + 3`).
const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

/// Offsets inside `struct virtio_pci_common_cfg`.
pub const COMMON_CFG_DEVICE_STATUS_OFF: usize = 0x14;
pub const COMMON_CFG_CONFIG_GENERATION_OFF: usize = 0x15;

/// Validated 32-bit or 64-bit `PCIe` Memory BAR (`IOMMU-IO-SPEC §2.4`).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct PciMemoryBar {
    pub phys_base: u64,
    pub size: u64,
    pub is_64bit: bool,
    pub prefetchable: bool,
}

/// Parsed `VirtIO` 1.0/1.2 PCI vendor capability locations across up to 2 Memory BARs.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct VirtioPciCaps {
    pub common_bar: u8,
    pub common_off: u32,
    pub common_len: u32,
    pub notify_bar: u8,
    pub notify_off: u32,
    pub notify_len: u32,
    pub notify_off_multiplier: u32,
    pub isr_bar: u8,
    pub isr_off: u32,
    pub isr_len: u32,
    pub has_device_cfg: bool,
    pub device_bar: u8,
    pub device_off: u32,
    pub device_len: u32,
    /// Pre-mapped supervisor VAs inside `MMIO_WINDOW_BASE` (`0` if unmapped/mock).
    pub kernel_common_va: u64,
    pub kernel_notify_va: u64,
    pub kernel_isr_va: u64,
    pub kernel_device_va: u64,
}

/// Parsed `PCIe` MSI-X capability & supervisor-only Table mapping (`IOMMU-IO-SPEC §2.4, §5.1`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct MsixCapInfo {
    pub cap_off: u8,
    pub table_bar: u8,
    pub table_offset: u32,
    pub pba_bar: u8,
    pub pba_offset: u32,
    /// Number of MSI-X table entries (`1..=2048`).
    pub table_size: u16,
    /// Pre-mapped supervisor VA of `MSIX_TABLE[0]` in `MMIO_WINDOW_BASE` (`0` if mock/unmapped).
    pub kernel_table_va: u64,
}

impl MsixCapInfo {
    /// Return the 4 KiB-aligned byte intervals `[start, end)` within `bar_idx`
    /// that overlap the MSI-X Table or PBA and MUST be excluded from Ring-3
    /// `IO_MAP_MMIO` (`IOMMU-IO-SPEC §2.4(4)`).
    pub fn excluded_byte_ranges_for_bar(&self, bar_idx: u8) -> [Option<(u64, u64)>; 2] {
        let page = FRAME_SIZE as u64;
        let mut out = [None; 2];
        let mut n = 0usize;

        if self.table_bar == bar_idx && self.table_size > 0 {
            let start = u64::from(self.table_offset) & !(page - 1);
            let raw_end = u64::from(self.table_offset).saturating_add(u64::from(self.table_size) * 16);
            let end = raw_end.div_ceil(page).saturating_mul(page);
            out[n] = Some((start, end));
            n += 1;
        }
        if self.pba_bar == bar_idx && self.table_size > 0 {
            let pba_bytes = (u64::from(self.table_size).div_ceil(64)).saturating_mul(8);
            let start = u64::from(self.pba_offset) & !(page - 1);
            let raw_end = u64::from(self.pba_offset).saturating_add(pba_bytes);
            let end = raw_end.div_ceil(page).saturating_mul(page);
            out[n] = Some((start, end));
        }
        out
    }

    /// Returns `true` iff the 4 KiB page at byte offset `page_off` inside `bar_idx`
    /// overlaps the MSI-X Table or PBA.
    #[inline]
    pub fn page_is_excluded(&self, bar_idx: u8, page_off: u64) -> bool {
        let page_end = page_off.saturating_add(FRAME_SIZE as u64);
        for range in self.excluded_byte_ranges_for_bar(bar_idx).into_iter().flatten() {
            if page_off < range.1 && range.0 < page_end {
                return true;
            }
        }
        false
    }

    /// Returns `true` iff any `VirtIO` capability window (`COMMON_CFG`, `NOTIFY_CFG`,
    /// `ISR_CFG`, `DEVICE_CFG`) shares a 4 KiB page with the MSI-X Table or PBA
    /// (`IOMMU-IO-SPEC §2.4(4)` fail-closed gate).
    pub fn collides_with_virtio_caps(&self, vcaps: &VirtioPciCaps, bar_idx: u8) -> bool {
        let page = FRAME_SIZE as u64;
        let check = |cap_bar: u8, off: u32, len: u32| -> bool {
            if cap_bar != bar_idx || len == 0 {
                return false;
            }
            let start = u64::from(off) & !(page - 1);
            let end = u64::from(off)
                .saturating_add(u64::from(len))
                .div_ceil(page)
                .saturating_mul(page);
            let mut cur = start;
            while cur < end {
                if self.page_is_excluded(bar_idx, cur) {
                    return true;
                }
                cur = cur.saturating_add(page);
            }
            false
        };

        check(vcaps.common_bar, vcaps.common_off, vcaps.common_len)
            || check(vcaps.notify_bar, vcaps.notify_off, vcaps.notify_len)
            || check(vcaps.isr_bar, vcaps.isr_off, vcaps.isr_len)
            || (vcaps.has_device_cfg && check(vcaps.device_bar, vcaps.device_off, vcaps.device_len))
    }
}

/// Discovered `PCIe` function record stored in [`PciDeviceRegistry`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PciFunctionDesc {
    pub bdf: PciBdf,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision_id: u8,
    pub header_type: u8,
    pub bridge_secondary_bus: u8,
    pub bridge_subordinate_bus: u8,
    pub interrupt_pin: u8,
    pub interrupt_line: u8,
    pub ecam_va: Option<u64>,
    pub bars: [Option<PciMemoryBar>; 6],
    pub virtio: Option<VirtioPciCaps>,
    pub msix: Option<MsixCapInfo>,
    pub pcie_cap_off: Option<u8>,
    pub has_flr: bool,
    pub in_rmrr: bool,
    #[cfg(test)]
    pub is_mock: bool,
}

impl PciFunctionDesc {
    /// 24-bit PCI class code `(class_code << 16) | (subclass << 8) | prog_if`.
    #[inline]
    pub const fn class_code_24(&self) -> u32 {
        ((self.class_code as u32) << 16)
            | ((self.subclass as u32) << 8)
            | (self.prog_if as u32)
    }

    /// Returns `true` iff this `PCIe` function is a bridge (Header Type != 0).
    #[inline]
    pub const fn is_bridge(&self) -> bool {
        (self.header_type & 0x7F) != 0
    }

    /// Returns `true` iff this function has BOTH MSI-X and `VirtIO` capabilities
    /// and any `VirtIO` capability shares a 4 KiB page with the MSI-X Table or PBA.
    pub fn has_msix_virtio_collision(&self) -> bool {
        if let (Some(msix), Some(vcaps)) = (self.msix, self.virtio) {
            for bar_idx in 0..6u8 {
                if msix.collides_with_virtio_caps(&vcaps, bar_idx) {
                    return true;
                }
            }
        }
        false
    }

    /// Returns `true` iff this function is a verified `VirtIO` 1.0/1.2 `PCIe` device.
    #[inline]
    pub const fn is_virtio_modern(&self) -> bool {
        self.vendor_id == VIRTIO_PCI_VENDOR_ID
            && self.device_id >= 0x1000
            && self.device_id <= 0x107F
            && self.virtio.is_some()
    }

    /// Build the canonical 48-byte [`PciBarMapInfo`] for `bar_idx` (`u32::MAX` for
    /// `VirtIO` capabilities not residing in `bar_idx`; `IOMMU-IO-SPEC §6.3`).
    pub fn build_bar_map_info(
        &self,
        bar_idx: u8,
        mmio_base_va: u64,
        region_id: u64,
    ) -> Option<PciBarMapInfo> {
        let bar = self.bars.get(bar_idx as usize)?.as_ref()?;
        let (common_off, notify_off, notify_mult, isr_off, dev_off) = match self.virtio {
            Some(vc) => (
                if vc.common_bar == bar_idx {
                    vc.common_off
                } else {
                    u32::MAX
                },
                if vc.notify_bar == bar_idx {
                    vc.notify_off
                } else {
                    u32::MAX
                },
                if vc.notify_bar == bar_idx {
                    vc.notify_off_multiplier
                } else {
                    0
                },
                if vc.isr_bar == bar_idx {
                    vc.isr_off
                } else {
                    u32::MAX
                },
                if vc.has_device_cfg && vc.device_bar == bar_idx {
                    vc.device_off
                } else {
                    u32::MAX
                },
            ),
            None => (u32::MAX, u32::MAX, 0, u32::MAX, u32::MAX),
        };
        Some(PciBarMapInfo {
            mmio_base_va,
            bar_size: bar.size,
            region_id,
            common_cfg_off: common_off,
            notify_cfg_off: notify_off,
            notify_off_multiplier: notify_mult,
            isr_cfg_off: isr_off,
            device_cfg_off: dev_off,
            vendor_id: self.vendor_id,
            device_id: self.device_id,
        })
    }
}

struct PciDeviceRegistry {
    entries: [Option<PciFunctionDesc>; MAX_PCI_FUNCTIONS],
    count: usize,
    used_ecam: bool,
}

impl PciDeviceRegistry {
    fn clear(&mut self) {
        self.entries.fill(None);
        self.count = 0;
        self.used_ecam = false;
    }

    fn insert(&mut self, desc: &PciFunctionDesc) -> bool {
        if self.entries[..self.count]
            .iter()
            .flatten()
            .any(|e| e.bdf == desc.bdf)
        {
            return false;
        }
        if self.count >= MAX_PCI_FUNCTIONS {
            return false;
        }
        self.entries[self.count] = Some(*desc);
        self.count += 1;
        true
    }

    fn get_by_bdf(&self, bdf: PciBdf) -> Option<PciFunctionDesc> {
        for desc in self.entries[..self.count].iter().flatten() {
            if desc.bdf == bdf {
                return Some(*desc);
            }
        }
        None
    }
}

static PCI_CFG_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());
static PCI_REGISTRY: IrqSpinLock<PciDeviceRegistry> = IrqSpinLock::new(PciDeviceRegistry {
    entries: [None; MAX_PCI_FUNCTIONS],
    count: 0,
    used_ecam: false,
});

#[inline]
fn va_usize(va: u64) -> usize {
    usize::try_from(va).unwrap_or(0)
}

#[inline]
fn mask_msix_table_entry(table_va: u64, entry: u16) {
    let ctrl_va = va_usize(table_va + u64::from(entry) * 16 + 12);
    // SAFETY: `table_va` is a mapped UC MSI-X Table in `MMIO_WINDOW_BASE` and `entry < table_size`.
    let cur = unsafe { ptr::read_volatile(ctrl_va as *const u32) };
    // SAFETY: Setting bit 0 masks this MSI-X table vector control register.
    unsafe {
        ptr::write_volatile(ctrl_va as *mut u32, cur | 1);
    }
}

// ── Low-Level Config Space Accessors (ECAM primary, 0xCF8/0xCFC fallback) ──

#[inline]
fn legacy_cfg_addr(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    0x8000_0000u32
        | (u32::from(bus) << 16)
        | (u32::from(dev & 0x1F) << 11)
        | (u32::from(func & 0x07) << 8)
        | u32::from(offset & 0xFC)
}

#[inline]
fn legacy_read_u32_locked(
    _locked: &IrqSpinGuard<'_, ()>,
    bus: u8,
    dev: u8,
    func: u8,
    offset: u8,
) -> u32 {
    let addr = legacy_cfg_addr(bus, dev, func, offset);
    // SAFETY: Caller holds `PCI_CFG_LOCK`, serializing Mechanism #1 `0xCF8`/`0xCFC` accesses.
    unsafe {
        outl(PCI_CONFIG_ADDRESS, addr);
    }
    // SAFETY: `PCI_CONFIG_ADDRESS` was programmed under `PCI_CFG_LOCK`.
    unsafe { inl(PCI_CONFIG_DATA) }
}

#[inline]
fn legacy_write_u32_locked(
    _locked: &IrqSpinGuard<'_, ()>,
    bus: u8,
    dev: u8,
    func: u8,
    offset: u8,
    value: u32,
) {
    let addr = legacy_cfg_addr(bus, dev, func, offset);
    // SAFETY: Caller holds `PCI_CFG_LOCK`, serializing Mechanism #1 `0xCF8`/`0xCFC` accesses.
    unsafe {
        outl(PCI_CONFIG_ADDRESS, addr);
    }
    // SAFETY: `PCI_CONFIG_ADDRESS` was programmed under `PCI_CFG_LOCK`.
    unsafe {
        outl(PCI_CONFIG_DATA, value);
    }
}

#[derive(Copy, Clone)]
enum CfgAccess {
    Ecam(u64),
    Legacy(u8, u8, u8),
}

impl CfgAccess {
    #[inline]
    fn read_u32(&self, locked: &IrqSpinGuard<'_, ()>, offset: u16) -> u32 {
        let aligned = offset & 0xFFC;
        match *self {
            Self::Ecam(va) => {
                let addr = va_usize(va + u64::from(aligned));
                // SAFETY: `va` is a mapped 4 KiB UC PCIe ECAM page and `aligned <= 0xFFC`.
                unsafe { ptr::read_volatile(addr as *const u32) }
            }
            Self::Legacy(bus, dev, func) => {
                if let Ok(off_u8) = u8::try_from(aligned) {
                    legacy_read_u32_locked(locked, bus, dev, func, off_u8)
                } else {
                    u32::MAX
                }
            }
        }
    }

    #[inline]
    fn write_u32(&self, locked: &IrqSpinGuard<'_, ()>, offset: u16, value: u32) {
        let aligned = offset & 0xFFC;
        match *self {
            Self::Ecam(va) => {
                let addr = va_usize(va + u64::from(aligned));
                // SAFETY: `va` is a mapped 4 KiB UC PCIe ECAM page and `aligned <= 0xFFC`.
                unsafe {
                    ptr::write_volatile(addr as *mut u32, value);
                }
            }
            Self::Legacy(bus, dev, func) => {
                if let Ok(off_u8) = u8::try_from(aligned) {
                    legacy_write_u32_locked(locked, bus, dev, func, off_u8, value);
                }
            }
        }
    }

    #[inline]
    fn read_u16(&self, locked: &IrqSpinGuard<'_, ()>, offset: u16) -> u16 {
        let dword = self.read_u32(locked, offset & 0xFFC);
        let shift = u32::from(offset & 0x02) * 8;
        ((dword >> shift) & 0xFFFF) as u16
    }

    #[inline]
    fn write_u16(&self, locked: &IrqSpinGuard<'_, ()>, offset: u16, val: u16) {
        match *self {
            Self::Ecam(va) => {
                let addr = va_usize(va + u64::from(offset & 0xFFE));
                // SAFETY: `va` is a mapped 4 KiB UC PCIe ECAM page and `offset & 0xFFE <= 0xFFE`.
                unsafe {
                    ptr::write_volatile(addr as *mut u16, val);
                }
            }
            Self::Legacy(bus, dev, func) => {
                if let Ok(aligned) = u8::try_from(offset & 0xFC) {
                    let shift = u32::from(offset & 0x02) * 8;
                    let cur = if aligned == 0x04 {
                        // Never write 1s into RW1C Status bits [31:16].
                        self.read_u32(locked, 0x04) & 0x0000_FFFF
                    } else {
                        self.read_u32(locked, u16::from(aligned))
                    };
                    let mask = !(0xFFFFu32 << shift);
                    let next = (cur & mask) | (u32::from(val) << shift);
                    legacy_write_u32_locked(locked, bus, dev, func, aligned, next);
                }
            }
        }
    }

    #[inline]
    fn read_u8(&self, locked: &IrqSpinGuard<'_, ()>, offset: u16) -> u8 {
        let dword = self.read_u32(locked, offset & 0xFFC);
        let shift = u32::from(offset & 0x03) * 8;
        ((dword >> shift) & 0xFF) as u8
    }

    /// Write PCI `COMMAND` (`0x04`) while preserving RW1C `STATUS` (`0x06`) bits as 0.
    #[inline]
    fn write_cmd(&self, locked: &IrqSpinGuard<'_, ()>, cmd: u16) {
        self.write_u32(locked, 0x04, u32::from(cmd));
    }

    #[inline]
    fn update_cmd(&self, locked: &IrqSpinGuard<'_, ()>, set_mask: u16, clear_mask: u16) -> u16 {
        let cur = self.read_u16(locked, 0x04);
        let next = (cur | set_mask) & !clear_mask;
        self.write_cmd(locked, next);
        self.read_u16(locked, 0x04)
    }
}

/// Read an aligned 32-bit dword from PCI Configuration Space (Mechanism #1, bus 0..255).
pub fn pci_read_u32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    let locked = PCI_CFG_LOCK.lock();
    legacy_read_u32_locked(&locked, bus, dev, func, offset)
}

/// Write an aligned 32-bit dword to PCI Configuration Space (Mechanism #1, bus 0..255).
pub fn pci_write_u32(bus: u8, dev: u8, func: u8, offset: u8, value: u32) {
    let locked = PCI_CFG_LOCK.lock();
    legacy_write_u32_locked(&locked, bus, dev, func, offset, value);
}

#[inline]
fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_len: u64) -> bool {
    if b_len == 0 {
        return false;
    }
    let b_end = b_start.saturating_add(b_len);
    a_start < b_end && b_start < a_end
}

struct PciDiscoverCtx<'a> {
    boot: &'a BootInfo,
    acpi: Option<&'a AcpiInfo>,
    lapic_phys: u64,
    kernel_phys: (u64, u64),
    phys_alloc: &'static FrameAllocator,
}

fn bar_range_is_safe(phys_base: u64, bar_size: u64, ctx: &PciDiscoverCtx<'_>) -> bool {
    let page = FRAME_SIZE as u64;
    if phys_base == 0
        || phys_base < 0x0010_0000
        || bar_size < page
        || bar_size > MAX_PCI_BAR_BYTES
        || !bar_size.is_power_of_two()
        || (phys_base & (bar_size - 1)) != 0
    {
        return false;
    }
    let Some(bar_end) = phys_base.checked_add(bar_size) else {
        return false;
    };
    if bar_end > paging::max_phys_addr() {
        return false;
    }

    if ranges_overlap(
        phys_base,
        bar_end,
        ctx.kernel_phys.0,
        ctx.kernel_phys.1.saturating_sub(ctx.kernel_phys.0),
    ) {
        return false;
    }
    for region in ctx.boot.usable_regions() {
        if ranges_overlap(phys_base, bar_end, region.phys_start, region.len) {
            return false;
        }
    }
    for module in ctx.boot.modules() {
        if ranges_overlap(phys_base, bar_end, module.phys_start, module.len)
            || ranges_overlap(
                phys_base,
                bar_end,
                module.cmdline_phys_range.0,
                module.cmdline_phys_range.1,
            )
        {
            return false;
        }
    }
    if ranges_overlap(phys_base, bar_end, ctx.lapic_phys, page) {
        return false;
    }
    if let Some(acpi) = ctx.acpi {
        if ranges_overlap(phys_base, bar_end, acpi.lapic_phys_base, page) {
            return false;
        }
        for ioapic in acpi.ioapics() {
            if ranges_overlap(phys_base, bar_end, u64::from(ioapic.mmio_phys), page) {
                return false;
            }
        }
        for ecam in acpi.ecam_regions() {
            if ranges_overlap(phys_base, bar_end, ecam.ecam_phys_base, ecam.byte_len()) {
                return false;
            }
        }
        if let Some(dmar) = &acpi.dmar {
            for drhd in dmar.drhds() {
                if ranges_overlap(phys_base, bar_end, drhd.register_base_addr, page) {
                    return false;
                }
            }
        }
        if let Some(ivrs) = &acpi.ivrs {
            for ivhd in ivrs.ivhds() {
                if ranges_overlap(phys_base, bar_end, ivhd.mmio_base, 16 * 1024) {
                    return false;
                }
            }
        }
    }

    true
}

fn probe_all_memory_bars(
    locked: &IrqSpinGuard<'_, ()>,
    cfg: CfgAccess,
    ctx: &PciDiscoverCtx<'_>,
) -> [Option<PciMemoryBar>; 6] {
    let mut bars = [None; 6];
    let saved_cmd = cfg.read_u16(locked, 0x04);
    // Quiesce decoding & Bus Master during BAR sizing; keep INTx disabled.
    cfg.write_cmd(
        locked,
        (saved_cmd | PCI_CMD_INTX_DISABLE)
            & !(PCI_CMD_IO_SPACE | PCI_CMD_MEMORY_SPACE | PCI_CMD_BUS_MASTER),
    );

    let mut idx = 0u8;
    while idx < 6 {
        let bar_off = 0x10u16 + u16::from(idx) * 4;
        let orig_lo = cfg.read_u32(locked, bar_off);
        if (orig_lo & 0x01) != 0 {
            // I/O Space BAR: skip.
            idx += 1;
            continue;
        }
        let mem_type = (orig_lo >> 1) & 0x03;
        let prefetchable = (orig_lo & (1 << 3)) != 0;
        let is_64bit = mem_type == 0x02;
        if is_64bit && idx >= 5 {
            break;
        }

        let orig_hi = if is_64bit {
            cfg.read_u32(locked, bar_off + 4)
        } else {
            0
        };

        cfg.write_u32(locked, bar_off, u32::MAX);
        let size_lo = cfg.read_u32(locked, bar_off);
        cfg.write_u32(locked, bar_off, orig_lo);

        let (phys_base, bar_size) = if is_64bit {
            cfg.write_u32(locked, bar_off + 4, u32::MAX);
            let size_hi = cfg.read_u32(locked, bar_off + 4);
            cfg.write_u32(locked, bar_off + 4, orig_hi);

            let base = (u64::from(orig_hi) << 32) | u64::from(orig_lo & !0xFu32);
            let mask = (u64::from(size_hi) << 32) | u64::from(size_lo & !0xFu32);
            let size = (!mask).wrapping_add(1);
            (base, size)
        } else {
            let base = u64::from(orig_lo & !0xFu32);
            let mask = u64::from(size_lo & !0xFu32);
            let size = ((!mask) & 0xFFFF_FFFF).wrapping_add(1);
            (base, size)
        };

        if bar_range_is_safe(phys_base, bar_size, ctx) {
            bars[idx as usize] = Some(PciMemoryBar {
                phys_base,
                size: bar_size,
                is_64bit,
                prefetchable,
            });
        }

        idx += if is_64bit { 2 } else { 1 };
    }

    // Fail-closed boot posture: keep BUS_MASTER = 0 and INTX_DISABLE = 1!
    // Enable MEMORY_SPACE if any valid BAR exists so supervisor MMIO works when needed.
    let has_valid_bar = bars.iter().any(Option::is_some);
    let final_cmd = if has_valid_bar {
        (saved_cmd | PCI_CMD_MEMORY_SPACE | PCI_CMD_INTX_DISABLE) & !PCI_CMD_BUS_MASTER
    } else {
        (saved_cmd | PCI_CMD_INTX_DISABLE) & !PCI_CMD_BUS_MASTER
    };
    cfg.write_cmd(locked, final_cmd);
    bars
}

#[derive(Copy, Clone, Default)]
struct RawVirtioCap {
    found: bool,
    bar: u8,
    offset: u32,
    length: u32,
    notify_mult: u32,
}

fn map_supervisor_cap_window(
    phys_alloc: &'static FrameAllocator,
    bar: PciMemoryBar,
    offset: u32,
    length: u32,
    max_map_bytes: usize,
) -> Option<u64> {
    let max_u32 = u32::try_from(max_map_bytes).unwrap_or(u32::MAX);
    let len = length.min(max_u32);
    if len == 0 {
        return None;
    }
    let end = u64::from(offset).checked_add(u64::from(len))?;
    if end > bar.size {
        return None;
    }
    let phys = bar.phys_base.checked_add(u64::from(offset))?;
    let page = FRAME_SIZE as u64;
    let aligned_phys = phys & !(page - 1);
    let page_off = phys - aligned_phys;
    let span = usize::try_from((page_off + u64::from(len)).div_ceil(page) * page).ok()?;
    let va_base = paging::map_mmio_range(phys_alloc, aligned_phys, span);
    Some(va_base + page_off)
}

fn parse_msix_capability(
    locked: &IrqSpinGuard<'_, ()>,
    cfg: CfgAccess,
    cap_ptr: u8,
    bars: &[Option<PciMemoryBar>; 6],
    phys_alloc: &'static FrameAllocator,
) -> MsixCapInfo {
    let cp = u16::from(cap_ptr);
    let msg_ctrl = cfg.read_u16(locked, cp + 2);
    let table_reg = cfg.read_u32(locked, cp + 4);
    let pba_reg = cfg.read_u32(locked, cp + 8);
    let table_size = (msg_ctrl & MSIX_CTRL_TABLE_SIZE_MASK) + 1;
    let table_bar = (table_reg & 0x07) as u8;
    let table_offset = table_reg & !0x07u32;
    let pba_bar = (pba_reg & 0x07) as u8;
    let pba_offset = pba_reg & !0x07u32;

    // Mask all MSI-X interrupts at boot (`IOMMU-IO-SPEC §2.3`).
    let masked_ctrl = (msg_ctrl | MSIX_CTRL_FUNCTION_MASK) & !MSIX_CTRL_ENABLE;
    cfg.write_u16(locked, cp + 2, masked_ctrl);

    let table_bytes = u32::from(table_size).saturating_mul(16);
    let kernel_table_va = bars
        .get(table_bar as usize)
        .and_then(|b| *b)
        .and_then(|bar| map_supervisor_cap_window(phys_alloc, bar, table_offset, table_bytes, 64 * 1024))
        .unwrap_or(0);

    // Mask every individual MSI-X Table vector entry at boot.
    if kernel_table_va != 0 {
        for entry in 0..table_size {
            mask_msix_table_entry(kernel_table_va, entry);
        }
        fence(Ordering::SeqCst);
    }

    MsixCapInfo {
        cap_off: cap_ptr,
        table_bar,
        table_offset,
        pba_bar,
        pba_offset,
        table_size,
        kernel_table_va,
    }
}

fn finalize_virtio_caps(
    v_common: RawVirtioCap,
    v_notify: RawVirtioCap,
    v_isr: RawVirtioCap,
    v_device: RawVirtioCap,
    bars: &[Option<PciMemoryBar>; 6],
    phys_alloc: &'static FrameAllocator,
) -> Option<VirtioPciCaps> {
    if !(v_common.found && v_notify.found && v_isr.found) {
        return None;
    }
    // Validate up to 2 distinct Memory BARs (`IOMMU-IO-SPEC §2.4(4)`).
    let mut distinct_bars = [u8::MAX; 4];
    let mut distinct_count = 0usize;
    let bar_list = [
        Some(v_common.bar),
        Some(v_notify.bar),
        Some(v_isr.bar),
        v_device.found.then_some(v_device.bar),
    ];
    for b in bar_list.into_iter().flatten() {
        if !distinct_bars[..distinct_count].contains(&b) {
            distinct_bars[distinct_count] = b;
            distinct_count += 1;
        }
    }
    if distinct_count > 2 {
        return None;
    }
    let common_bar_desc = (*bars.get(v_common.bar as usize)?)?;
    let notify_bar_desc = (*bars.get(v_notify.bar as usize)?)?;
    let isr_bar_desc = (*bars.get(v_isr.bar as usize)?)?;
    let device_bar_desc = if v_device.found {
        Some((*bars.get(v_device.bar as usize)?)?)
    } else {
        None
    };

    let common_ok = u64::from(v_common.offset)
        .checked_add(u64::from(v_common.length))
        .is_some_and(|e| e <= common_bar_desc.size);
    let notify_ok = u64::from(v_notify.offset)
        .checked_add(u64::from(v_notify.length))
        .is_some_and(|e| e <= notify_bar_desc.size);
    let isr_ok = u64::from(v_isr.offset)
        .checked_add(u64::from(v_isr.length))
        .is_some_and(|e| e <= isr_bar_desc.size);
    let dev_ok = device_bar_desc.is_none_or(|db| {
        u64::from(v_device.offset)
            .checked_add(u64::from(v_device.length))
            .is_some_and(|e| e <= db.size)
    });
    if !(common_ok && notify_ok && isr_ok && dev_ok) {
        return None;
    }

    let kernel_common_va =
        map_supervisor_cap_window(phys_alloc, common_bar_desc, v_common.offset, v_common.length, 4096)
            .unwrap_or(0);
    let kernel_notify_va =
        map_supervisor_cap_window(phys_alloc, notify_bar_desc, v_notify.offset, v_notify.length, 4096)
            .unwrap_or(0);
    let kernel_isr_va =
        map_supervisor_cap_window(phys_alloc, isr_bar_desc, v_isr.offset, v_isr.length, 4096)
            .unwrap_or(0);
    let kernel_device_va = device_bar_desc
        .and_then(|db| map_supervisor_cap_window(phys_alloc, db, v_device.offset, v_device.length, 4096))
        .unwrap_or(0);

    Some(VirtioPciCaps {
        common_bar: v_common.bar,
        common_off: v_common.offset,
        common_len: v_common.length,
        notify_bar: v_notify.bar,
        notify_off: v_notify.offset,
        notify_len: v_notify.length,
        notify_off_multiplier: v_notify.notify_mult,
        isr_bar: v_isr.bar,
        isr_off: v_isr.offset,
        isr_len: v_isr.length,
        has_device_cfg: v_device.found,
        device_bar: v_device.bar,
        device_off: v_device.offset,
        device_len: v_device.length,
        kernel_common_va,
        kernel_notify_va,
        kernel_isr_va,
        kernel_device_va,
    })
}

fn parse_function_capabilities(
    locked: &IrqSpinGuard<'_, ()>,
    cfg: CfgAccess,
    vendor_id: u16,
    device_id: u16,
    bars: &[Option<PciMemoryBar>; 6],
    phys_alloc: &'static FrameAllocator,
) -> (Option<VirtioPciCaps>, Option<MsixCapInfo>, Option<u8>, bool) {
    let status = cfg.read_u16(locked, 0x06);
    if (status & PCI_STATUS_CAP_LIST) == 0 {
        return (None, None, None, false);
    }

    let mut v_common = RawVirtioCap::default();
    let mut v_notify = RawVirtioCap::default();
    let mut v_isr = RawVirtioCap::default();
    let mut v_device = RawVirtioCap::default();
    let mut msix: Option<MsixCapInfo> = None;
    let mut pcie_cap_off: Option<u8> = None;
    let mut has_flr = false;

    let mut cap_ptr = cfg.read_u8(locked, 0x34) & 0xFC;
    for _ in 0..48 {
        if cap_ptr < 0x40 {
            break;
        }
        let cp = u16::from(cap_ptr);
        let cap_id = cfg.read_u8(locked, cp);
        let next_ptr = cfg.read_u8(locked, cp + 1) & 0xFC;

        match cap_id {
            PCI_CAP_ID_VENDOR_SPECIFIC
                if vendor_id == VIRTIO_PCI_VENDOR_ID && (0x1000..=0x107F).contains(&device_id) =>
            {
                let cap_len = cfg.read_u8(locked, cp + 2);
                let cfg_type = cfg.read_u8(locked, cp + 3);
                let bar = cfg.read_u8(locked, cp + 4);
                if cap_len >= 16 && bar < 6 {
                    let offset = cfg.read_u32(locked, cp + 8);
                    let length = cfg.read_u32(locked, cp + 12);
                    match cfg_type {
                        VIRTIO_PCI_CAP_COMMON_CFG if !v_common.found && length >= 0x38 => {
                            v_common = RawVirtioCap { found: true, bar, offset, length, notify_mult: 0 };
                        }
                        VIRTIO_PCI_CAP_NOTIFY_CFG if !v_notify.found && cap_len >= 20 && length >= 2 => {
                            let mult = cfg.read_u32(locked, cp + 16);
                            v_notify = RawVirtioCap { found: true, bar, offset, length, notify_mult: mult };
                        }
                        VIRTIO_PCI_CAP_ISR_CFG if !v_isr.found && length >= 1 => {
                            v_isr = RawVirtioCap { found: true, bar, offset, length, notify_mult: 0 };
                        }
                        VIRTIO_PCI_CAP_DEVICE_CFG if !v_device.found && length >= 1 => {
                            v_device = RawVirtioCap { found: true, bar, offset, length, notify_mult: 0 };
                        }
                        _ => {}
                    }
                }
            }
            PCI_CAP_ID_MSIX if msix.is_none() => {
                msix = Some(parse_msix_capability(locked, cfg, cap_ptr, bars, phys_alloc));
            }
            PCI_CAP_ID_PCIE if pcie_cap_off.is_none() => {
                pcie_cap_off = Some(cap_ptr);
                let dev_cap = cfg.read_u32(locked, cp + 4);
                has_flr = (dev_cap & PCIE_DEVCAP_FLR) != 0;
            }
            _ => {}
        }

        if next_ptr == cap_ptr {
            break;
        }
        cap_ptr = next_ptr;
    }

    let virtio = finalize_virtio_caps(v_common, v_notify, v_isr, v_device, bars, phys_alloc);
    (virtio, msix, pcie_cap_off, has_flr)
}

fn probe_pci_function(
    locked: &IrqSpinGuard<'_, ()>,
    bdf: PciBdf,
    ctx: &PciDiscoverCtx<'_>,
    reg: &mut PciDeviceRegistry,
) -> Option<(u8, u8)> {
    let ecam_phys = ctx.acpi.and_then(|a| a.ecam_config_phys(bdf));
    let probe_cfg = match ecam_phys {
        Some(pa) => CfgAccess::Ecam(paging::remap_ecam_probe_page(ctx.phys_alloc, pa)),
        None if bdf.segment == 0 => CfgAccess::Legacy(bdf.bus, bdf.dev(), bdf.func()),
        None => return None,
    };
    let vendor_id = probe_cfg.read_u16(locked, 0x00);
    if vendor_id == 0xFFFF {
        return None;
    }
    let device_id = probe_cfg.read_u16(locked, 0x02);
    let class_rev = probe_cfg.read_u32(locked, 0x08);
    let [revision_id, prog_if, subclass, class_code] = class_rev.to_le_bytes();
    let header_type = probe_cfg.read_u8(locked, 0x0E) & 0x7F;
    let interrupt_line = probe_cfg.read_u8(locked, 0x3C);
    let interrupt_pin = probe_cfg.read_u8(locked, 0x3D);

    // Permanently map the 4 KiB ECAM page ONLY for actually present functions!
    let ecam_va = ecam_phys.map(|pa| paging::map_mmio_page(ctx.phys_alloc, pa));
    let cfg = match ecam_va {
        Some(va) => CfgAccess::Ecam(va),
        None => CfgAccess::Legacy(bdf.bus, bdf.dev(), bdf.func()),
    };

    if header_type == 0x01 {
        let secondary = cfg.read_u8(locked, 0x19);
        let subordinate = cfg.read_u8(locked, 0x1A);
        let desc = PciFunctionDesc {
            bdf,
            vendor_id,
            device_id,
            class_code,
            subclass,
            prog_if,
            revision_id,
            header_type,
            bridge_secondary_bus: secondary,
            bridge_subordinate_bus: subordinate,
            interrupt_pin,
            interrupt_line,
            ecam_va,
            bars: [None; 6],
            virtio: None,
            msix: None,
            pcie_cap_off: None,
            has_flr: false,
            in_rmrr: ctx.acpi.is_some_and(|a| a.is_bdf_in_rmrr(bdf)),
            #[cfg(test)]
            is_mock: false,
        };
        reg.insert(&desc);
        return (secondary != 0 && subordinate >= secondary).then_some((secondary, subordinate));
    }

    let bars = if header_type == 0x00 {
        probe_all_memory_bars(locked, cfg, ctx)
    } else {
        [None; 6]
    };
    let (virtio, msix, pcie_cap_off, has_flr) = if header_type == 0x00 {
        parse_function_capabilities(locked, cfg, vendor_id, device_id, &bars, ctx.phys_alloc)
    } else {
        (None, None, None, false)
    };

    let desc = PciFunctionDesc {
        bdf,
        vendor_id,
        device_id,
        class_code,
        subclass,
        prog_if,
        revision_id,
        header_type,
        bridge_secondary_bus: 0,
        bridge_subordinate_bus: 0,
        interrupt_pin,
        interrupt_line,
        ecam_va,
        bars,
        virtio,
        msix,
        pcie_cap_off,
        has_flr,
        in_rmrr: ctx.acpi.is_some_and(|a| a.is_bdf_in_rmrr(bdf)),
        #[cfg(test)]
        is_mock: false,
    };
    reg.insert(&desc);
    None
}

/// Strictly iterative (zero-recursion) PCI bus enumeration starting at `(segment, root_bus)`.
fn scan_bus_iterative_locked(
    locked: &IrqSpinGuard<'_, ()>,
    segment: u16,
    root_bus: u8,
    ctx: &PciDiscoverCtx<'_>,
    reg: &mut PciDeviceRegistry,
    visited_buses: &mut [bool; 256],
) {
    if visited_buses[root_bus as usize] {
        return;
    }
    let mut queue = [0u8; 256];
    let mut q_head = 0usize;
    let mut q_tail = 0usize;
    visited_buses[root_bus as usize] = true;
    queue[q_tail] = root_bus;
    q_tail += 1;

    while q_head < q_tail {
        let bus = queue[q_head];
        q_head += 1;

        for dev in 0..32u8 {
            let Some(bdf0) = PciBdf::new(segment, bus, dev, 0) else {
                continue;
            };
            let ecam_phys0 = ctx.acpi.and_then(|a| a.ecam_config_phys(bdf0));
            let probe_cfg0 = match ecam_phys0 {
                Some(pa) => CfgAccess::Ecam(paging::remap_ecam_probe_page(ctx.phys_alloc, pa)),
                None if segment == 0 => CfgAccess::Legacy(bus, dev, 0),
                None => continue,
            };
            if probe_cfg0.read_u16(locked, 0x00) == 0xFFFF {
                continue;
            }
            let max_func = if (probe_cfg0.read_u8(locked, 0x0E) & 0x80) != 0 {
                8
            } else {
                1
            };

            for func in 0..max_func {
                let Some(bdf) = PciBdf::new(segment, bus, dev, func) else {
                    continue;
                };
                if let Some((secondary, subordinate)) = probe_pci_function(locked, bdf, ctx, reg) {
                    for sub_bus in secondary..=subordinate {
                        if !visited_buses[sub_bus as usize] && q_tail < queue.len() {
                            visited_buses[sub_bus as usize] = true;
                            queue[q_tail] = sub_bus;
                            q_tail += 1;
                        }
                    }
                }
            }
        }
    }
}

/// Enumerate all `PCIe` functions across ACPI `MCFG` ECAM segments (falling back to
/// legacy `0xCF8`/`0xCFC` bridge traversal on segment 0 if `MCFG` is absent),
/// populating the bounded [`PciDeviceRegistry`] (`MAX_PCI_FUNCTIONS = 64`) strictly
/// in-place in `.bss` (`QA-035`).
///
/// Returns `(discovered_function_count, used_ecam)`.
#[inline(never)]
pub fn discover_all(
    boot: &BootInfo,
    acpi: Option<&AcpiInfo>,
    lapic_phys: u64,
    phys_alloc: &'static FrameAllocator,
) -> (usize, bool) {
    let ctx = PciDiscoverCtx {
        boot,
        acpi,
        lapic_phys,
        kernel_phys: paging::kernel_phys_range(),
        phys_alloc,
    };

    let mut reg = PCI_REGISTRY.lock();
    reg.clear();
    {
        let locked = PCI_CFG_LOCK.lock();
        if let Some(a) = acpi
            && !a.ecam_regions().is_empty()
        {
            reg.used_ecam = true;
            for ecam in a.ecam_regions() {
                let mut visited = [false; 256];
                scan_bus_iterative_locked(
                    &locked,
                    ecam.pci_segment,
                    ecam.start_bus,
                    &ctx,
                    &mut reg,
                    &mut visited,
                );
                // Check multi-function root host bridges at (start_bus, 0, 1..8) for additional root buses.
                if let Some(hb0) = PciBdf::new(ecam.pci_segment, ecam.start_bus, 0, 0)
                    && let Some(pa0) = ecam.config_phys_addr(hb0)
                {
                    let va0 = paging::remap_ecam_probe_page(phys_alloc, pa0);
                    let hdr = CfgAccess::Ecam(va0).read_u8(&locked, 0x0E);
                    if (hdr & 0x80) != 0 {
                        for func in 1..8u8 {
                            if let Some(hbf) = PciBdf::new(ecam.pci_segment, ecam.start_bus, 0, func)
                                && let Some(paf) = ecam.config_phys_addr(hbf)
                            {
                                let vaf = paging::remap_ecam_probe_page(phys_alloc, paf);
                                if CfgAccess::Ecam(vaf).read_u16(&locked, 0x00) != 0xFFFF
                                    && func >= ecam.start_bus
                                    && func <= ecam.end_bus
                                {
                                    scan_bus_iterative_locked(
                                        &locked,
                                        ecam.pci_segment,
                                        func,
                                        &ctx,
                                        &mut reg,
                                        &mut visited,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        } else {
            let mut visited = [false; 256];
            scan_bus_iterative_locked(&locked, 0, 0, &ctx, &mut reg, &mut visited);
            let hdr0 = CfgAccess::Legacy(0, 0, 0).read_u8(&locked, 0x0E);
            if (hdr0 & 0x80) != 0 {
                for func in 1..8u8 {
                    if CfgAccess::Legacy(0, 0, func).read_u16(&locked, 0x00) != 0xFFFF {
                        scan_bus_iterative_locked(&locked, 0, func, &ctx, &mut reg, &mut visited);
                    }
                }
            }
        }
    }

    // Sort deterministically by `PciBdf` so `instance_ordinal` is reproducible.
    let n = reg.count;
    for i in 1..n {
        let mut j = i;
        while j > 0 {
            if let (Some(prev), Some(cur)) = (reg.entries[j - 1], reg.entries[j])
                && prev.bdf > cur.bdf
            {
                reg.entries.swap(j - 1, j);
                j -= 1;
            } else {
                break;
            }
        }
    }

    (reg.count, reg.used_ecam)
}

/// Number of `PCIe` functions registered in [`PciDeviceRegistry`].
pub fn function_count() -> usize {
    PCI_REGISTRY.lock().count
}

/// Returns `true` iff enumeration used ACPI `MCFG` ECAM.
pub fn used_ecam() -> bool {
    PCI_REGISTRY.lock().used_ecam
}

/// Look up a discovered `PCIe` function by canonical [`PciBdf`].
pub fn find_by_bdf(bdf: PciBdf) -> Option<PciFunctionDesc> {
    PCI_REGISTRY.lock().get_by_bdf(bdf)
}

/// Read `(secondary_bus, subordinate_bus)` for a PCI-to-PCI bridge (`Header Type == 1`).
/// Checks [`PciDeviceRegistry`] first, then falls back to legacy PCI config reads on segment 0.
pub fn read_bridge_bus_range(bdf: PciBdf) -> Option<(u8, u8)> {
    if let Some(desc) = find_by_bdf(bdf) {
        if desc.is_bridge()
            && desc.bridge_secondary_bus != 0
            && desc.bridge_subordinate_bus >= desc.bridge_secondary_bus
        {
            return Some((desc.bridge_secondary_bus, desc.bridge_subordinate_bus));
        }
        return None;
    }
    if bdf.segment == 0 {
        let locked = PCI_CFG_LOCK.lock();
        let cfg = CfgAccess::Legacy(bdf.bus, bdf.dev(), bdf.func());
        if cfg.read_u16(&locked, 0x00) == 0xFFFF {
            return None;
        }
        let ht = cfg.read_u8(&locked, 0x0E) & 0x7F;
        if ht != 0x01 {
            return None;
        }
        let sec = cfg.read_u8(&locked, 0x19);
        let sub = cfg.read_u8(&locked, 0x1A);
        if sec != 0 && sub >= sec {
            return Some((sec, sub));
        }
    }
    None
}

/// Return the maximum discovered 16-bit `PCIe` Requester ID (`(bus << 8) | dev_func`)
/// on `segment` (including subordinate buses reachable behind any PCI-to-PCI bridge).
pub fn max_requester_id_for_segment(segment: u16) -> Option<u16> {
    let reg = PCI_REGISTRY.lock();
    let mut max_rid: Option<u16> = None;
    for desc in reg.entries[..reg.count].iter().flatten() {
        if desc.bdf.segment != segment {
            continue;
        }
        let mut rid = desc.bdf.requester_id();
        if desc.is_bridge() && desc.bridge_subordinate_bus > 0 {
            let sub_max = (u16::from(desc.bridge_subordinate_bus) << 8) | 0xFF;
            if sub_max > rid {
                rid = sub_max;
            }
        }
        max_rid = Some(match max_rid {
            Some(cur) => cur.max(rid),
            None => rid,
        });
    }
    max_rid
}

/// Copy all discovered functions into `out`, returning the count copied.
pub fn list_functions(out: &mut [Option<PciFunctionDesc>]) -> usize {
    let reg = PCI_REGISTRY.lock();
    let count = reg.count.min(out.len());
    for (dst, src) in out.iter_mut().zip(reg.entries.iter()).take(count) {
        *dst = *src;
    }
    count
}

/// Match a discovered `PCIe` function by `(vendor_id, device_id, instance_ordinal, class_code_mask)`
/// in deterministic ascending `PciBdf` order (`cap_invoke::FIND_PCI_DEVICE = 0x07`, `QA-008`).
pub fn find_device(
    vendor_id: u16,
    device_id: u16,
    instance_ordinal: u8,
    class_code_mask: u32,
) -> Option<PciFunctionDesc> {
    let reg = PCI_REGISTRY.lock();
    let mut matched = 0u8;
    for desc in reg.entries[..reg.count].iter().flatten() {
        if vendor_id != 0 && desc.vendor_id != vendor_id {
            continue;
        }
        if device_id != 0 && desc.device_id != device_id {
            continue;
        }
        if class_code_mask != 0 {
            // Match non-zero bytes of 24-bit `(class << 16) | (subclass << 8) | prog_if`.
            let cc = desc.class_code_24();
            if (class_code_mask & 0x00FF_0000) != 0
                && (cc & 0x00FF_0000) != (class_code_mask & 0x00FF_0000)
            {
                continue;
            }
            if (class_code_mask & 0x0000_FF00) != 0
                && (cc & 0x0000_FF00) != (class_code_mask & 0x0000_FF00)
            {
                continue;
            }
            if (class_code_mask & 0x0000_00FF) != 0
                && (cc & 0x0000_00FF) != (class_code_mask & 0x0000_00FF)
            {
                continue;
            }
        }
        if matched == instance_ordinal {
            return Some(*desc);
        }
        matched = matched.saturating_add(1);
    }
    None
}

/// Find the first `VirtIO` 1.2 Modern or Transitional Block Device in [`PciDeviceRegistry`].
pub fn first_virtio_blk() -> Option<PciFunctionDesc> {
    find_device(VIRTIO_PCI_VENDOR_ID, VIRTIO_PCI_DEV_BLK_MODERN, 0, 0)
        .or_else(|| find_device(VIRTIO_PCI_VENDOR_ID, VIRTIO_BLK_DEVICE_ID_TRANSITIONAL, 0, 0))
}

/// Find a paravirtual `virtio-iommu` `PCIe` function (`0x1AF4:0x1057`).
pub fn find_virtio_iommu() -> Option<PciFunctionDesc> {
    find_device(VIRTIO_PCI_VENDOR_ID, VIRTIO_PCI_DEV_IOMMU_MODERN, 0, 0)
}

#[inline]
fn cfg_for_desc(desc: &PciFunctionDesc) -> Option<CfgAccess> {
    if let Some(va) = desc.ecam_va {
        Some(CfgAccess::Ecam(va))
    } else if desc.bdf.segment == 0 {
        Some(CfgAccess::Legacy(desc.bdf.bus, desc.bdf.dev(), desc.bdf.func()))
    } else {
        None
    }
}

/// Read the live hardware 16-bit PCI `COMMAND` register for `bdf`.
pub fn read_command(bdf: PciBdf) -> Option<u16> {
    let desc = find_by_bdf(bdf)?;
    #[cfg(test)]
    if desc.is_mock {
        return Some(PCI_CMD_MEMORY_SPACE | PCI_CMD_INTX_DISABLE);
    }
    let cfg = cfg_for_desc(&desc)?;
    let locked = PCI_CFG_LOCK.lock();
    Some(cfg.read_u16(&locked, 0x04))
}

/// Atomically update `COMMAND` bits on `bdf`, returning the read-back `COMMAND` value.
pub fn update_command(bdf: PciBdf, set_mask: u16, clear_mask: u16) -> Option<u16> {
    let desc = find_by_bdf(bdf)?;
    #[cfg(test)]
    if desc.is_mock {
        return Some((PCI_CMD_MEMORY_SPACE | set_mask) & !clear_mask);
    }
    let cfg = cfg_for_desc(&desc)?;
    let locked = PCI_CFG_LOCK.lock();
    Some(cfg.update_cmd(&locked, set_mask, clear_mask))
}

/// Enable or disable `PCI_CMD_BUS_MASTER` on `bdf` while preserving `PCI_CMD_MEMORY_SPACE`.
pub fn set_bus_master(bdf: PciBdf, enabled: bool) -> bool {
    let (set_mask, clear_mask) = if enabled {
        (PCI_CMD_MEMORY_SPACE | PCI_CMD_BUS_MASTER, 0)
    } else {
        (PCI_CMD_MEMORY_SPACE, PCI_CMD_BUS_MASTER)
    };
    let Some(cmd) = update_command(bdf, set_mask, clear_mask) else {
        return false;
    };
    if enabled {
        (cmd & PCI_CMD_BUS_MASTER) != 0
    } else {
        (cmd & PCI_CMD_BUS_MASTER) == 0
    }
}

/// Mask all MSI-X interrupts on `bdf` (`MSIX_CTRL.MASKALL = 1`, `ENABLE = 0`) and set
/// `PCI_CMD_INTX_DISABLE = 1`.
pub fn quiesce_interrupts(bdf: PciBdf) {
    let Some(desc) = find_by_bdf(bdf) else {
        return;
    };
    #[cfg(test)]
    if desc.is_mock {
        return;
    }
    let Some(cfg) = cfg_for_desc(&desc) else {
        return;
    };
    let locked = PCI_CFG_LOCK.lock();
    let _ = cfg.update_cmd(&locked, PCI_CMD_INTX_DISABLE, 0);
    if let Some(msix) = desc.msix {
        let cp = u16::from(msix.cap_off);
        let ctrl = cfg.read_u16(&locked, cp + 2);
        cfg.write_u16(
            &locked,
            cp + 2,
            (ctrl | MSIX_CTRL_FUNCTION_MASK) & !MSIX_CTRL_ENABLE,
        );
        if msix.kernel_table_va != 0 {
            for entry in 0..msix.table_size {
                mask_msix_table_entry(msix.kernel_table_va, entry);
            }
            fence(Ordering::SeqCst);
        }
    }
}

/// Program one hardware MSI-X Table entry (`entry_idx < table_size`) exclusively in
/// Ring-0 `MMIO_WINDOW_BASE`, unmasking it if `!masked` and enabling MSI-X globally
/// (`MSIX_CTRL.ENABLE = 1, MASKALL = 0`, `PCI_CMD_INTX_DISABLE = 1`).
pub fn program_msix_entry(
    bdf: PciBdf,
    entry_idx: u16,
    msg_addr: u64,
    msg_data: u32,
    masked: bool,
) -> bool {
    let Some(desc) = find_by_bdf(bdf) else {
        return false;
    };
    let Some(msix) = desc.msix else {
        return false;
    };
    if entry_idx >= msix.table_size {
        return false;
    }
    #[cfg(test)]
    if desc.is_mock {
        return true;
    }
    if msix.kernel_table_va == 0 {
        return false;
    }
    let Some(cfg) = cfg_for_desc(&desc) else {
        return false;
    };

    let locked = PCI_CFG_LOCK.lock();
    let entry_base = va_usize(msix.kernel_table_va + u64::from(entry_idx) * 16);
    let ctrl_ptr = (entry_base + 12) as *mut u32;
    let addr_bytes = msg_addr.to_le_bytes();
    let addr_lo = u32::from_le_bytes([addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3]]);
    let addr_hi = u32::from_le_bytes([addr_bytes[4], addr_bytes[5], addr_bytes[6], addr_bytes[7]]);

    // Mask entry while updating addr/data so partial writes never fire a bogus MSI.
    // SAFETY: `ctrl_ptr` is within the mapped UC MSI-X Table for `entry_idx < table_size`.
    let cur_ctrl = unsafe { ptr::read_volatile(ctrl_ptr) };
    // SAFETY: Setting bit 0 masks this MSI-X vector prior to updating its message registers.
    unsafe {
        ptr::write_volatile(ctrl_ptr, cur_ctrl | 1);
    }
    fence(Ordering::SeqCst);

    // SAFETY: `entry_base + 0` is MSI-X Message Address Lower for `entry_idx`.
    unsafe {
        ptr::write_volatile(entry_base as *mut u32, addr_lo);
    }
    // SAFETY: `entry_base + 4` is MSI-X Message Address Upper for `entry_idx`.
    unsafe {
        ptr::write_volatile((entry_base + 4) as *mut u32, addr_hi);
    }
    // SAFETY: `entry_base + 8` is MSI-X Message Data for `entry_idx`.
    unsafe {
        ptr::write_volatile((entry_base + 8) as *mut u32, msg_data);
    }
    fence(Ordering::SeqCst);

    let new_ctrl = if masked { cur_ctrl | 1 } else { cur_ctrl & !1 };
    // SAFETY: Commits final mask state after addr/data writes are fenced.
    unsafe {
        ptr::write_volatile(ctrl_ptr, new_ctrl);
    }
    fence(Ordering::SeqCst);

    // Ensure INTx is disabled and MSI-X is enabled & globally unmasked.
    let _ = cfg.update_cmd(&locked, PCI_CMD_MEMORY_SPACE | PCI_CMD_INTX_DISABLE, 0);
    let cp = u16::from(msix.cap_off);
    let ctrl = cfg.read_u16(&locked, cp + 2);
    let next = (ctrl | MSIX_CTRL_ENABLE) & !MSIX_CTRL_FUNCTION_MASK;
    cfg.write_u16(&locked, cp + 2, next);
    true
}

/// Mask a single MSI-X Table entry (`entry_idx`) on `bdf`.
pub fn mask_msix_entry(bdf: PciBdf, entry_idx: u16) {
    let Some(desc) = find_by_bdf(bdf) else {
        return;
    };
    #[cfg(test)]
    if desc.is_mock {
        return;
    }
    let Some(msix) = desc.msix else {
        return;
    };
    if entry_idx >= msix.table_size || msix.kernel_table_va == 0 {
        return;
    }
    mask_msix_table_entry(msix.kernel_table_va, entry_idx);
    fence(Ordering::SeqCst);
}

/// Synchronously clear `PCI_CMD_BUS_MASTER = 0`, mask interrupts, and reset `bdf`
/// (`VirtIO` `COMMON_CFG.device_status = 0` with bounded 2 ms `RDTSC` poll — zero
/// 5 ms IRQ-disabled PIT spin! — or `PCIe` FLR if `has_flr`).
///
/// Re-enables `PCI_CMD_BUS_MASTER` ONLY if `enable_bus_master_after && reset_ok`.
pub fn reset_device(bdf: PciBdf, enable_bus_master_after: bool) -> bool {
    let Some(desc) = find_by_bdf(bdf) else {
        return false;
    };
    #[cfg(test)]
    if desc.is_mock {
        return true;
    }

    // 1. Halt upstream Bus Master DMA immediately and keep Memory Space enabled for MMIO reset.
    let bus_master_off = set_bus_master(bdf, false);
    if !bus_master_off {
        return false;
    }

    // 2. Device-level reset: VirtIO `device_status = 0` or PCIe FLR.
    let mut reset_ok = true;
    if let Some(vc) = desc.virtio
        && vc.kernel_common_va != 0
    {
        let status_ptr = (va_usize(vc.kernel_common_va) + COMMON_CFG_DEVICE_STATUS_OFF) as *mut u8;
        fence(Ordering::SeqCst);
        // SAFETY: `vc.kernel_common_va` is the mapped UC VirtIO `common_cfg` MMIO page.
        unsafe {
            ptr::write_volatile(status_ptr, 0u8);
        }
        fence(Ordering::SeqCst);

        let deadline = idt::read_tsc().saturating_add(arch::us_to_tsc(2_000));
        reset_ok = false;
        for _ in 0..10_000_000u32 {
            // SAFETY: Polling `device_status` inside the mapped UC VirtIO `common_cfg` page.
            if unsafe { ptr::read_volatile(status_ptr) } == 0 {
                reset_ok = true;
                break;
            }
            if idt::read_tsc() >= deadline {
                break;
            }
            core::hint::spin_loop();
        }
    } else if desc.has_flr
        && let Some(pcie_off) = desc.pcie_cap_off
        && let Some(cfg) = cfg_for_desc(&desc)
    {
        let locked = PCI_CFG_LOCK.lock();
        let cp = u16::from(pcie_off);
        let ctl = cfg.read_u16(&locked, cp + 8);
        cfg.write_u16(&locked, cp + 8, ctl | PCIE_DEVCTL_BCR_FLR);
    }

    if enable_bus_master_after && reset_ok {
        let _ = set_bus_master(bdf, true);
    }
    reset_ok
}

/// Bounds-checked, `COMMON_CONFIG_GENERATION`-consistent read of read-only `VirtIO`
/// `DEVICE_CFG[cfg_offset..cfg_offset + dst.len()]` (`cap_invoke::IO_READ_DEVICE_CFG = 0x19`).
pub fn read_virtio_device_cfg(
    bdf: PciBdf,
    cfg_offset: u16,
    dst: &mut [u8],
) -> Result<usize, SyscallStatus> {
    if cfg_offset > 256 || dst.is_empty() || dst.len() > 64 {
        return Err(SyscallStatus::InvalidArgument);
    }
    let desc = find_by_bdf(bdf).ok_or(SyscallStatus::NotFound)?;
    #[cfg(test)]
    if desc.is_mock {
        dst.fill(0);
        return Ok(dst.len());
    }
    let vc = desc.virtio.ok_or(SyscallStatus::NotFound)?;
    if !vc.has_device_cfg || vc.kernel_device_va == 0 || vc.kernel_common_va == 0 {
        return Err(SyscallStatus::NotFound);
    }
    let end = (cfg_offset as usize)
        .checked_add(dst.len())
        .ok_or(SyscallStatus::InvalidArgument)?;
    if end > (vc.device_len as usize).min(4096) {
        return Err(SyscallStatus::InvalidArgument);
    }

    let gen_ptr = (va_usize(vc.kernel_common_va) + COMMON_CFG_CONFIG_GENERATION_OFF) as *const u8;
    let dev_base = va_usize(vc.kernel_device_va) + cfg_offset as usize;
    for _ in 0..16 {
        // SAFETY: `gen_ptr` points to `config_generation` in the mapped UC VirtIO `common_cfg`.
        let g1 = unsafe { ptr::read_volatile(gen_ptr) };
        fence(Ordering::Acquire);
        for (i, b) in dst.iter_mut().enumerate() {
            // SAFETY: `cfg_offset + i < vc.device_len.min(4096)` inside mapped UC `device_cfg`.
            *b = unsafe { ptr::read_volatile((dev_base + i) as *const u8) };
        }
        fence(Ordering::Acquire);
        // SAFETY: Re-reading `config_generation` to verify torn-read freedom.
        let g2 = unsafe { ptr::read_volatile(gen_ptr) };
        if g1 == g2 {
            return Ok(dst.len());
        }
    }
    Err(SyscallStatus::InvalidState)
}

/// RAII test helper registering a synthetic [`PciFunctionDesc`] inside
/// [`PciDeviceRegistry`] for bare-metal `kernel_tests.rs` unit tests.
#[cfg(test)]
pub(crate) struct MockPciFunctionGuard {
    bdf: PciBdf,
    replaced: Option<PciFunctionDesc>,
}

#[cfg(test)]
impl MockPciFunctionGuard {
    pub(crate) fn install(desc: &PciFunctionDesc) -> Self {
        let mut reg = PCI_REGISTRY.lock();
        let mut replaced = None;
        let count = reg.count;
        for slot in &mut reg.entries[..count] {
            if let Some(existing) = slot
                && existing.bdf == desc.bdf
            {
                replaced = Some(*existing);
                *existing = *desc;
                return Self {
                    bdf: desc.bdf,
                    replaced,
                };
            }
        }
        assert!(reg.insert(desc), "PciDeviceRegistry full during mock install");
        Self {
            bdf: desc.bdf,
            replaced,
        }
    }

    /// Build a synthetic VirtIO-Blk [`PciFunctionDesc`] with optional MSI-X layout.
    pub(crate) fn synthetic_virtio_blk(
        bdf: PciBdf,
        bar_phys_base: u64,
        bar_size: u64,
        msix: Option<MsixCapInfo>,
    ) -> PciFunctionDesc {
        let mut bars = [None; 6];
        bars[4] = Some(PciMemoryBar {
            phys_base: bar_phys_base,
            size: bar_size,
            is_64bit: true,
            prefetchable: false,
        });
        PciFunctionDesc {
            bdf,
            vendor_id: VIRTIO_PCI_VENDOR_ID,
            device_id: VIRTIO_PCI_DEV_BLK_MODERN,
            class_code: 0x01,
            subclass: 0x00,
            prog_if: 0x00,
            revision_id: 1,
            header_type: 0x00,
            bridge_secondary_bus: 0,
            bridge_subordinate_bus: 0,
            interrupt_pin: 1,
            interrupt_line: 0,
            ecam_va: None,
            bars,
            virtio: Some(VirtioPciCaps {
                common_bar: 4,
                common_off: 0x000,
                common_len: 0x100,
                notify_bar: 4,
                notify_off: 0x100,
                notify_len: 0x100,
                notify_off_multiplier: 4,
                isr_bar: 4,
                isr_off: 0x200,
                isr_len: 0x100,
                has_device_cfg: true,
                device_bar: 4,
                device_off: 0x300,
                device_len: 0x100,
                kernel_common_va: 0,
                kernel_notify_va: 0,
                kernel_isr_va: 0,
                kernel_device_va: 0,
            }),
            msix,
            pcie_cap_off: None,
            has_flr: false,
            in_rmrr: false,
            is_mock: true,
        }
    }
}

#[cfg(test)]
impl Drop for MockPciFunctionGuard {
    fn drop(&mut self) {
        let mut reg = PCI_REGISTRY.lock();
        if let Some(prev) = self.replaced {
            let count = reg.count;
        for slot in &mut reg.entries[..count] {
                if let Some(existing) = slot
                    && existing.bdf == self.bdf
                {
                    *existing = prev;
                    return;
                }
            }
        } else if let Some(pos) = reg.entries[..reg.count]
            .iter()
            .position(|e| matches!(e, Some(d) if d.bdf == self.bdf))
        {
            let last = reg.count - 1;
            reg.entries.swap(pos, last);
            reg.entries[last] = None;
            reg.count -= 1;
        }
    }
}
