//! Safe x86_64 PCI Configuration Mechanism #1 (`0xCF8` / `0xCFC`) enumerator
//! and VirtIO 1.0/1.2 Modern PCIe Block Device discovery.
//!
//! Scans bus 0 (`device 0..32`, `func 0..8`) for VirtIO-blk PCIe devices
//! (`vendor_id == 0x1AF4`, `device_id == 0x1042` modern or `0x1001` transitional),
//! parses vendor-specific capabilities (`cap_id == 0x09`) for `COMMON_CFG`,
//! `NOTIFY_CFG`, `ISR_CFG`, and `DEVICE_CFG`, sizes the 64-bit/32-bit MMIO BAR,
//! and pre-maps a single supervisor MMIO page covering `common_cfg` so the kernel
//! can synchronously reset the device (`device_status = 0`) and halt DMA whenever
//! an unprivileged Ring-3 driver faults or is destroyed.

use core::ptr;
use core::sync::atomic::{Ordering, fence};
use halos_abi::{FRAME_SIZE, PciBdf};
use halos_kmem::FrameAllocator;
use x86_64::instructions::port::Port;

use crate::arch::acpi::AcpiInfo;
use crate::arch::apic;
use crate::arch::paging::{self, direct_map_limit};
use crate::boot::boot_info::BootInfo;
use crate::serial::IrqSpinLock;

const PCI_CONFIG_ADDRESS: u16 = 0x0CF8;
const PCI_CONFIG_DATA: u16 = 0x0CFC;

/// VirtIO PCI vendor ID (Red Hat / Qumranet).
pub const VIRTIO_PCI_VENDOR_ID: u16 = 0x1AF4;
/// VirtIO 1.0+ Modern PCIe Block Device ID (`0x1040 + 2`).
pub const VIRTIO_BLK_DEVICE_ID_MODERN: u16 = 0x1042;
/// VirtIO Transitional PCIe Block Device ID.
pub const VIRTIO_BLK_DEVICE_ID_TRANSITIONAL: u16 = 0x1001;

const PCI_CAP_ID_VENDOR_SPECIFIC: u8 = 0x09;
const PCI_STATUS_CAP_LIST: u16 = 1 << 4;
const PCI_CMD_IO_SPACE: u16 = 1 << 0;
const PCI_CMD_MEMORY_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;

const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

/// Offset of `device_status: u8` within `struct virtio_pci_common_cfg`.
const COMMON_CFG_DEVICE_STATUS_OFF: usize = 0x14;

/// Maximum PCI BAR size we accept for VirtIO modern MMIO (16 MiB).
const MAX_VIRTIO_BAR_SIZE: u64 = 16 * 1024 * 1024;

/// Discovered VirtIO 1.0/1.2 Modern PCIe Block Device descriptor.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct VirtioBlkPciDevice {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub bar_index: u8,
    pub bar_phys_base: u64,
    pub bar_size: u64,
    pub common_cfg_off: u32,
    pub notify_cfg_off: u32,
    pub notify_off_multiplier: u32,
    pub isr_cfg_off: u32,
    pub device_cfg_off: u32,
    /// Pre-mapped supervisor VA pointing directly to `common_cfg` for synchronous
    /// kernel-side device reset on driver fault isolation (zero runtime frame allocs).
    pub kernel_common_cfg_va: u64,
}

impl VirtioBlkPciDevice {
    /// Canonical [`PciBdf`] (`segment = 0`) for this discovered VirtIO-blk device.
    #[inline]
    pub const fn bdf(&self) -> PciBdf {
        match PciBdf::new(0, self.bus, self.dev, self.func) {
            Some(bdf) => bdf,
            None => PciBdf {
                segment: 0,
                bus: self.bus,
                dev_func: 0,
            },
        }
    }
}

static PCI_CFG_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());
static VIRTIO_BLK_DEV: IrqSpinLock<Option<VirtioBlkPciDevice>> = IrqSpinLock::new(None);

#[inline]
fn pci_cfg_addr(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    0x8000_0000u32
        | ((bus as u32) << 16)
        | (((dev & 0x1F) as u32) << 11)
        | (((func & 0x07) as u32) << 8)
        | ((offset & 0xFC) as u32)
}

#[inline]
fn pci_read_u32_locked(_locked: &(), bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    let addr = pci_cfg_addr(bus, dev, func, offset);
    unsafe {
        let mut addr_port = Port::<u32>::new(PCI_CONFIG_ADDRESS);
        let mut data_port = Port::<u32>::new(PCI_CONFIG_DATA);
        addr_port.write(addr);
        data_port.read()
    }
}

#[inline]
fn pci_write_u32_locked(_locked: &(), bus: u8, dev: u8, func: u8, offset: u8, value: u32) {
    let addr = pci_cfg_addr(bus, dev, func, offset);
    unsafe {
        let mut addr_port = Port::<u32>::new(PCI_CONFIG_ADDRESS);
        let mut data_port = Port::<u32>::new(PCI_CONFIG_DATA);
        addr_port.write(addr);
        data_port.write(value);
    }
}

#[inline]
fn pci_read_u16_locked(locked: &(), bus: u8, dev: u8, func: u8, offset: u8) -> u16 {
    let dword = pci_read_u32_locked(locked, bus, dev, func, offset & 0xFC);
    let shift = ((offset & 0x02) as u32) * 8;
    ((dword >> shift) & 0xFFFF) as u16
}

#[inline]
fn pci_read_u8_locked(locked: &(), bus: u8, dev: u8, func: u8, offset: u8) -> u8 {
    let dword = pci_read_u32_locked(locked, bus, dev, func, offset & 0xFC);
    let shift = ((offset & 0x03) as u32) * 8;
    ((dword >> shift) & 0xFF) as u8
}

/// Write the 16-bit PCI Command register at offset `0x04` while keeping the upper
/// 16 bits strictly `0x0000` so RW1C PCI `Status` bits (`31:16`) are NEVER clobbered.
#[inline]
fn pci_write_cmd_locked(locked: &(), bus: u8, dev: u8, func: u8, cmd: u16) {
    pci_write_u32_locked(locked, bus, dev, func, 0x04, cmd as u32);
}

/// Atomically read-modify-write the PCI `COMMAND` register while `PCI_CFG_LOCK`
/// is held, returning the hardware read-back value of `COMMAND`.
#[inline]
fn pci_update_cmd_locked(
    locked: &(),
    bus: u8,
    dev: u8,
    func: u8,
    set_mask: u16,
    clear_mask: u16,
) -> u16 {
    let cur = pci_read_u16_locked(locked, bus, dev, func, 0x04);
    let next = (cur | set_mask) & !clear_mask;
    pci_write_cmd_locked(locked, bus, dev, func, next);
    pci_read_u16_locked(locked, bus, dev, func, 0x04)
}

/// Read an aligned 32-bit dword from PCI Configuration Space (Mechanism #1).
pub fn pci_read_u32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    let locked = PCI_CFG_LOCK.lock();
    pci_read_u32_locked(&locked, bus, dev, func, offset)
}

/// Write an aligned 32-bit dword to PCI Configuration Space (Mechanism #1).
pub fn pci_write_u32(bus: u8, dev: u8, func: u8, offset: u8, value: u32) {
    let locked = PCI_CFG_LOCK.lock();
    pci_write_u32_locked(&locked, bus, dev, func, offset, value);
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
    phys_alloc: &'static FrameAllocator,
}

fn bar_range_is_safe(phys_base: u64, bar_size: u64, ctx: &PciDiscoverCtx<'_>) -> bool {
    let page = FRAME_SIZE as u64;
    if phys_base == 0
        || !phys_base.is_multiple_of(page)
        || bar_size < page
        || bar_size > MAX_VIRTIO_BAR_SIZE
        || !bar_size.is_power_of_two()
    {
        return false;
    }
    let Some(bar_end) = phys_base.checked_add(bar_size) else {
        return false;
    };
    if bar_end > direct_map_limit() || phys_base < 0x0010_0000 {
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
            if ranges_overlap(phys_base, bar_end, ioapic.mmio_phys as u64, page) {
                return false;
            }
        }
    }

    true
}

#[derive(Copy, Clone, Default)]
struct CapEntry {
    found: bool,
    bar: u8,
    offset: u32,
    length: u32,
    notify_mult: u32,
}

/// Probe and strictly validate a PCI Memory BAR (`bar_idx` in `0..=5`) while
/// holding `PCI_CFG_LOCK` across the entire sizing + command restore RMW.
///
/// Keeps `PCI_CMD_BUS_MASTER` strictly OFF; enables `PCI_CMD_MEMORY_SPACE` ONLY
/// AFTER `phys_base`/`bar_size` pass every physical bounds & overlap check.
fn probe_memory_bar_locked(
    locked: &(),
    bus: u8,
    dev: u8,
    func: u8,
    bar_idx: u8,
    ctx: &PciDiscoverCtx<'_>,
) -> Option<(u64, u64)> {
    if bar_idx >= 6 {
        return None;
    }
    let bar_off = 0x10u8 + bar_idx * 4;
    let orig_lo = pci_read_u32_locked(locked, bus, dev, func, bar_off);
    // Must be a Memory Space BAR (bit 0 == 0).
    if (orig_lo & 0x01) != 0 {
        return None;
    }
    let mem_type = (orig_lo >> 1) & 0x03;
    let is_64bit = mem_type == 0x02;
    if is_64bit && bar_idx >= 5 {
        return None;
    }

    let orig_hi = if is_64bit {
        pci_read_u32_locked(locked, bus, dev, func, bar_off + 4)
    } else {
        0
    };

    // Disable Memory/IO decoding and Bus Mastering while probing BAR size mask.
    let saved_cmd = pci_read_u16_locked(locked, bus, dev, func, 0x04);
    pci_write_cmd_locked(
        locked,
        bus,
        dev,
        func,
        saved_cmd & !(PCI_CMD_IO_SPACE | PCI_CMD_MEMORY_SPACE | PCI_CMD_BUS_MASTER),
    );

    pci_write_u32_locked(locked, bus, dev, func, bar_off, u32::MAX);
    let size_lo = pci_read_u32_locked(locked, bus, dev, func, bar_off);
    pci_write_u32_locked(locked, bus, dev, func, bar_off, orig_lo);

    let (phys_base, bar_size) = if is_64bit {
        pci_write_u32_locked(locked, bus, dev, func, bar_off + 4, u32::MAX);
        let size_hi = pci_read_u32_locked(locked, bus, dev, func, bar_off + 4);
        pci_write_u32_locked(locked, bus, dev, func, bar_off + 4, orig_hi);

        let base = ((orig_hi as u64) << 32) | ((orig_lo & !0xFu32) as u64);
        let mask = ((size_hi as u64) << 32) | ((size_lo & !0xFu32) as u64);
        let size = (!mask).wrapping_add(1);
        (base, size)
    } else {
        let base = (orig_lo & !0xFu32) as u64;
        let mask = (size_lo & !0xFu32) as u64;
        let size = ((!mask) & 0xFFFF_FFFF).wrapping_add(1);
        (base, size)
    };

    // Restore original PCI Command register with Bus Master strictly OFF first.
    pci_write_cmd_locked(locked, bus, dev, func, saved_cmd & !PCI_CMD_BUS_MASTER);

    if !bar_range_is_safe(phys_base, bar_size, ctx) {
        return None;
    }

    // Enable Memory Space decoding ONLY AFTER BAR bounds pass all checks;
    // Bus Master remains strictly OFF until `IO_MAP_MMIO` succeeds (`[MF-1]`).
    pci_write_cmd_locked(
        locked,
        bus,
        dev,
        func,
        (saved_cmd | PCI_CMD_MEMORY_SPACE) & !PCI_CMD_BUS_MASTER,
    );

    Some((phys_base, bar_size))
}

fn parse_virtio_blk_function_locked(
    locked: &(),
    bdf: (u8, u8, u8),
    ids: (u16, u16),
    ctx: &PciDiscoverCtx<'_>,
) -> Option<VirtioBlkPciDevice> {
    let (bus, dev, func) = bdf;
    let (vendor_id, device_id) = ids;
    let status = pci_read_u16_locked(locked, bus, dev, func, 0x06);
    if (status & PCI_STATUS_CAP_LIST) == 0 {
        return None;
    }

    let mut common = CapEntry::default();
    let mut notify = CapEntry::default();
    let mut isr = CapEntry::default();
    let mut device = CapEntry::default();

    let mut cap_ptr = pci_read_u8_locked(locked, bus, dev, func, 0x34) & 0xFC;
    for _ in 0..48 {
        if cap_ptr < 0x40 {
            break;
        }
        let cap_id = pci_read_u8_locked(locked, bus, dev, func, cap_ptr);
        let next_ptr = pci_read_u8_locked(locked, bus, dev, func, cap_ptr + 1) & 0xFC;
        if cap_id == PCI_CAP_ID_VENDOR_SPECIFIC {
            let cap_len = pci_read_u8_locked(locked, bus, dev, func, cap_ptr + 2);
            let cfg_type = pci_read_u8_locked(locked, bus, dev, func, cap_ptr + 3);
            let bar = pci_read_u8_locked(locked, bus, dev, func, cap_ptr + 4);
            if cap_len >= 16 && bar < 6 {
                let offset = pci_read_u32_locked(locked, bus, dev, func, cap_ptr + 8);
                let length = pci_read_u32_locked(locked, bus, dev, func, cap_ptr + 12);
                match cfg_type {
                    VIRTIO_PCI_CAP_COMMON_CFG if !common.found && length >= 0x38 => {
                        common = CapEntry {
                            found: true,
                            bar,
                            offset,
                            length,
                            notify_mult: 0,
                        };
                    }
                    VIRTIO_PCI_CAP_NOTIFY_CFG if !notify.found && cap_len >= 20 && length >= 2 => {
                        let mult = pci_read_u32_locked(locked, bus, dev, func, cap_ptr + 16);
                        notify = CapEntry {
                            found: true,
                            bar,
                            offset,
                            length,
                            notify_mult: mult,
                        };
                    }
                    VIRTIO_PCI_CAP_ISR_CFG if !isr.found && length >= 1 => {
                        isr = CapEntry {
                            found: true,
                            bar,
                            offset,
                            length,
                            notify_mult: 0,
                        };
                    }
                    VIRTIO_PCI_CAP_DEVICE_CFG if !device.found && length >= 8 => {
                        device = CapEntry {
                            found: true,
                            bar,
                            offset,
                            length,
                            notify_mult: 0,
                        };
                    }
                    _ => {}
                }
            }
        }
        if next_ptr == cap_ptr {
            break;
        }
        cap_ptr = next_ptr;
    }

    if !common.found || !notify.found || !isr.found || !device.found {
        return None;
    }
    // Require all 4 modern VirtIO regions to reside in the same MMIO BAR
    // (standard QEMU `virtio-blk-pci` layout: BAR 4).
    let bar_index = common.bar;
    if notify.bar != bar_index || isr.bar != bar_index || device.bar != bar_index {
        return None;
    }

    let (bar_phys_base, bar_size) = probe_memory_bar_locked(locked, bus, dev, func, bar_index, ctx)?;
    for cap in [common, notify, isr, device] {
        let end = (cap.offset as u64).checked_add(cap.length as u64)?;
        if end > bar_size {
            return None;
        }
    }

    // Pre-map the single 4 KiB page containing `common_cfg` into the kernel MMIO
    // window during early boot so synchronous device reset during Ring-3 fault
    // cleanup never allocates frames after `free_before` is snapshotted.
    let page = FRAME_SIZE as u64;
    let common_phys = bar_phys_base.checked_add(common.offset as u64)?;
    let common_page_phys = common_phys & !(page - 1);
    let common_page_off = common_phys & (page - 1);
    if common_page_off + 0x38 > page {
        return None;
    }
    let common_page_va = paging::map_mmio_page(ctx.phys_alloc, common_page_phys);
    let kernel_common_cfg_va = common_page_va + common_page_off;

    Some(VirtioBlkPciDevice {
        bus,
        dev,
        func,
        vendor_id,
        device_id,
        bar_index,
        bar_phys_base,
        bar_size,
        common_cfg_off: common.offset,
        notify_cfg_off: notify.offset,
        notify_off_multiplier: notify.notify_mult,
        isr_cfg_off: isr.offset,
        device_cfg_off: device.offset,
        kernel_common_cfg_va,
    })
}

/// Scan PCI Bus 0 for a VirtIO 1.0/1.2 Modern PCIe Block Device and cache the result.
///
/// Returns `None` gracefully when QEMU runs without `-device virtio-blk-pci`.
pub fn discover_virtio_blk(
    boot: &BootInfo,
    acpi: Option<&AcpiInfo>,
    lapic_phys: u64,
    phys_alloc: &'static FrameAllocator,
) -> Option<VirtioBlkPciDevice> {
    let ctx = PciDiscoverCtx {
        boot,
        acpi,
        lapic_phys,
        phys_alloc,
    };
    let found = {
        let locked = PCI_CFG_LOCK.lock();
        let mut res = None;
        'scan: for dev in 0..32u8 {
            let vendor0 = pci_read_u16_locked(&locked, 0, dev, 0, 0x00);
            if vendor0 == 0xFFFF {
                continue;
            }
            let header_type = pci_read_u8_locked(&locked, 0, dev, 0, 0x0E);
            let max_func = if (header_type & 0x80) != 0 { 8 } else { 1 };
            for func in 0..max_func {
                let vendor_id = pci_read_u16_locked(&locked, 0, dev, func, 0x00);
                if vendor_id == 0xFFFF {
                    continue;
                }
                let device_id = pci_read_u16_locked(&locked, 0, dev, func, 0x02);
                if vendor_id == VIRTIO_PCI_VENDOR_ID
                    && (device_id == VIRTIO_BLK_DEVICE_ID_MODERN
                        || device_id == VIRTIO_BLK_DEVICE_ID_TRANSITIONAL)
                    && let Some(desc) = parse_virtio_blk_function_locked(
                        &locked,
                        (0, dev, func),
                        (vendor_id, device_id),
                        &ctx,
                    )
                {
                    res = Some(desc);
                    break 'scan;
                }
            }
        }
        res
    };

    *VIRTIO_BLK_DEV.lock() = found;
    found
}

#[cfg(test)]
static MOCK_VIRTIO_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// RAII test helper installing a synthetic [`VirtioBlkPciDevice`] for bare-metal
/// `kernel_tests.rs` `IO_ALLOC_DMA` / `IO_FREE_DMA` / `report_fault` /
/// `revoke_domain_subtree` lifecycle tests when QEMU runs without `-drive`.
#[cfg(test)]
pub(crate) struct MockVirtioGuard {
    prev: Option<VirtioBlkPciDevice>,
}

#[cfg(test)]
impl MockVirtioGuard {
    pub(crate) fn install(dev: VirtioBlkPciDevice) -> Self {
        let mut slot = VIRTIO_BLK_DEV.lock();
        let prev = *slot;
        *slot = Some(dev);
        MOCK_VIRTIO_ACTIVE.store(true, Ordering::Release);
        Self { prev }
    }
}

#[cfg(test)]
impl Drop for MockVirtioGuard {
    fn drop(&mut self) {
        MOCK_VIRTIO_ACTIVE.store(false, Ordering::Release);
        *VIRTIO_BLK_DEV.lock() = self.prev;
    }
}

/// Return the discovered VirtIO-blk PCIe device descriptor, if present.
pub fn virtio_blk_device() -> Option<VirtioBlkPciDevice> {
    *VIRTIO_BLK_DEV.lock()
}

/// Enable or disable PCI Memory Space + Bus Master bits on the discovered
/// VirtIO-blk PCIe device under `PCI_CFG_LOCK`.
pub fn set_virtio_blk_bus_master(enabled: bool) {
    #[cfg(test)]
    if MOCK_VIRTIO_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let Some(dev) = virtio_blk_device() else {
        return;
    };
    let locked = PCI_CFG_LOCK.lock();
    let (set_mask, clear_mask) = if enabled {
        (PCI_CMD_MEMORY_SPACE | PCI_CMD_BUS_MASTER, 0)
    } else {
        (PCI_CMD_MEMORY_SPACE, PCI_CMD_BUS_MASTER)
    };
    let _ = pci_update_cmd_locked(&locked, dev.bus, dev.dev, dev.func, set_mask, clear_mask);
}

/// Synchronously reset the VirtIO-blk device (`device_status = 0`, polling with
/// bounded microsecond delay per VirtIO 1.2 §2.4.1) while holding `PCI_CFG_LOCK`.
///
/// Returns `true` iff PCI Bus Master was confirmed OFF via hardware read-back AND
/// `COMMON_DEVICE_STATUS` read back `0` within 5 ms. Re-enables PCI Bus Master
/// ONLY when `enable_bus_master_after && reset_ok`.
pub fn reset_virtio_blk_device(enable_bus_master_after: bool) -> bool {
    #[cfg(test)]
    if MOCK_VIRTIO_ACTIVE.load(Ordering::Acquire) {
        return true;
    }
    let Some(dev) = virtio_blk_device() else {
        return false;
    };
    let locked = PCI_CFG_LOCK.lock();

    // 1. Disable Bus Master while keeping Memory Space enabled so MMIO reaches `common_cfg`.
    let cmd_after = pci_update_cmd_locked(
        &locked,
        dev.bus,
        dev.dev,
        dev.func,
        PCI_CMD_MEMORY_SPACE,
        PCI_CMD_BUS_MASTER,
    );
    let bus_master_off = (cmd_after & PCI_CMD_BUS_MASTER) == 0;

    // 2. Write `0` to `COMMON_DEVICE_STATUS` and poll for `0` with bounded 5 ms timeout.
    let status_ptr = (dev.kernel_common_cfg_va as usize + COMMON_CFG_DEVICE_STATUS_OFF) as *mut u8;
    fence(Ordering::SeqCst);
    unsafe {
        ptr::write_volatile(status_ptr, 0u8);
    }
    fence(Ordering::SeqCst);

    let mut status_zero = false;
    for _ in 0..500 {
        if unsafe { ptr::read_volatile(status_ptr) } == 0 {
            status_zero = true;
            break;
        }
        apic::busy_wait_us(10);
    }

    let reset_ok = bus_master_off && status_zero;

    // 3. Only re-enable Bus Master when requested AND hardware reset succeeded.
    if enable_bus_master_after && reset_ok {
        let _ = pci_update_cmd_locked(
            &locked,
            dev.bus,
            dev.dev,
            dev.func,
            PCI_CMD_MEMORY_SPACE | PCI_CMD_BUS_MASTER,
            0,
        );
    }

    reset_ok
}
