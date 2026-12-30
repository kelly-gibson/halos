//! Dynamic Hardware Interrupt Routing (`IrqRouteTable`, IDT Vectors `0x50..=0xDF`)
//! & Wait-Free Asynchronous `CAP_IRQ` Delivery (`IOMMU-IO-SPEC-v0_6_0.md §5.1`,
//! `QA-027 §2`, `QA-028 §2`).
//!
//! - **Tier 1 (Default):** `PCIe` MSI-X (`IoIrqTriggerMode::Edge`), programmed via
//!   VT-d Interrupt Remapping (`IRTE`, `EIME = 0` xAPIC `DST[47:40]`) whenever active,
//!   else physical xAPIC MSI (`0xFEE0_0000 | (dest_apic_id << 12)`). Edge-triggered
//!   MSI-X ISRs NEVER mask `MSIX_TABLE[i].vector_ctrl`; `IO_ACK_IRQ` is an O(1) no-op.
//! - **Tier 2 (Fallback):** Legacy IOAPIC GSI (`IoIrqTriggerMode::Level`) when MSI-X
//!   is absent: masked in the ISR before `LAPIC EOI`, unmasked by `IO_ACK_IRQ (0x14)`.
//! - **Lock Order:** `IRQ_ROUTES` is a leaf lock (never acquires `KERNEL_STATE`).
//!   `irq_device_dispatch` snapshots the route, releases `IRQ_ROUTES`, emits
//!   `io:irq_deliver (0x0802)`, calls `signal_endpoint_irq` + `enqueue_woken_under_lock`
//!   under `KERNEL_STATE`, releases `KERNEL_STATE`, issues `LAPIC EOI`, and fires
//!   `send_wake_ipis(wake_mask)`.

use core::ptr;
use core::sync::atomic::{Ordering, fence};
use halos_abi::{
    EndpointId, Epoch, IO_IRQ_VECTOR_MAX, IO_IRQ_VECTOR_MIN, IoIrqTriggerMode, PciBdf, ProcessId,
    SyscallStatus,
};
use halos_cap::EndpointHandle;
use halos_trace::{ProbeEvent, ProbeProvider, probe_id};

use crate::arch::acpi::{self, AcpiInfo};
use crate::arch::{apic, gdt, iommu, paging, pci};
use crate::kernel::htrace;
use crate::kernel::scheduler::{
    GlobalKernelState, KERNEL_STATE, enqueue_irq_woken_under_lock, send_wake_ipis,
};
use crate::serial::IrqSpinLock;

/// Total dynamic hardware IRQ IDT vectors (`0x50..=0xDF` = 144).
pub const NUM_IRQ_VECTORS: usize = (IO_IRQ_VECTOR_MAX as usize) - (IO_IRQ_VECTOR_MIN as usize) + 1;

#[derive(Copy, Clone, Debug)]
struct IrqRouteEntry {
    bdf: PciBdf,
    irq_src_idx: u16,
    owner_pid: ProcessId,
    owner_epoch: Epoch,
    notify_ep: EndpointHandle,
    notify_ep_id: EndpointId,
    signal_bit: u8,
    trigger: IoIrqTriggerMode,
    irte: Option<(usize, u16)>,
    ioapic_gsi: Option<u32>,
    irq_count: u64,
}

struct IrqRouteTable {
    slots: [Option<IrqRouteEntry>; NUM_IRQ_VECTORS],
}

impl IrqRouteTable {
    const fn new() -> Self {
        Self {
            slots: [None; NUM_IRQ_VECTORS],
        }
    }

    fn alloc_slot(&self) -> Option<usize> {
        self.slots.iter().position(Option::is_none)
    }

    fn find_by_bdf_src(&self, bdf: PciBdf, irq_src_idx: u16) -> Option<usize> {
        self.slots.iter().position(|s| {
            matches!(s, Some(e) if e.bdf == bdf && e.irq_src_idx == irq_src_idx)
        })
    }
}

static IRQ_ROUTES: IrqSpinLock<IrqRouteTable> = IrqSpinLock::new(IrqRouteTable::new());

// ── Minimal IOAPIC MMIO Helper (Fallback when MSI-X is absent) ──

fn ioapic_write_reg(mmio_va: u64, reg: u8, val: u32) {
    let base = usize::try_from(mmio_va).unwrap_or(0);
    // SAFETY: `mmio_va` is a mapped UC IOAPIC MMIO page; offset `0x00` is IOREGSEL.
    unsafe {
        ptr::write_volatile(base as *mut u32, u32::from(reg));
    }
    // SAFETY: `mmio_va + 0x10` is the architectural IOAPIC IOWIN register.
    unsafe {
        ptr::write_volatile((base + 0x10) as *mut u32, val);
    }
    fence(Ordering::SeqCst);
}

fn ioapic_read_reg(mmio_va: u64, reg: u8) -> u32 {
    let base = usize::try_from(mmio_va).unwrap_or(0);
    // SAFETY: `mmio_va` is a mapped UC IOAPIC MMIO page; offset `0x00` is IOREGSEL.
    unsafe {
        ptr::write_volatile(base as *mut u32, u32::from(reg));
    }
    // SAFETY: `mmio_va + 0x10` is the architectural IOAPIC IOWIN register.
    unsafe { ptr::read_volatile((base + 0x10) as *const u32) }
}

fn find_ioapic_for_gsi(acpi: &AcpiInfo, gsi: u32) -> Option<(u64, u8)> {
    let alloc = paging::phys_frame_allocator()?;
    for ioapic in acpi.ioapics() {
        if gsi < ioapic.gsi_base {
            continue;
        }
        let va = paging::map_mmio_page(alloc, u64::from(ioapic.mmio_phys));
        let ver = ioapic_read_reg(va, 0x01);
        let max_redir = ((ver >> 16) & 0xFF) + 1;
        let pin = gsi - ioapic.gsi_base;
        if pin < max_redir
            && let Ok(pin_u8) = u8::try_from(pin)
        {
            return Some((va, pin_u8));
        }
    }
    None
}

fn ioapic_program_gsi(
    gsi: u32,
    vector: u8,
    dest_apic_id: u8,
    irte_handle: Option<u16>,
    masked: bool,
) -> bool {
    let Some(acpi) = acpi::acpi_info_ref() else {
        return false;
    };
    let Some((va, pin)) = find_ioapic_for_gsi(acpi, gsi) else {
        return false;
    };
    let reg_lo = 0x10u8 + pin * 2;
    let reg_hi = reg_lo + 1;
    let mask_bit = if masked { 1u32 << 16 } else { 0 };
    // Level-triggered (bit 15 = 1), active-low (bit 13 = 1) for PCI INTx.
    let (lo, hi) = if let Some(handle) = irte_handle {
        // VT-d Remappable IOAPIC RTE format: bit 48 = 1 (bit 16 of hi),
        // handle[14:0] in bits [63:49] (hi[31:17]), handle[15] in bit 11 (lo[11]).
        let lo_val = u32::from(vector)
            | (((u32::from(handle) >> 15) & 1) << 11)
            | (1 << 13)
            | (1 << 15)
            | mask_bit;
        let hi_val = (1u32 << 16) | ((u32::from(handle) & 0x7FFF) << 17);
        (lo_val, hi_val)
    } else {
        let lo_val = u32::from(vector) | (1 << 13) | (1 << 15) | mask_bit;
        let hi_val = u32::from(dest_apic_id) << 24;
        (lo_val, hi_val)
    };
    ioapic_write_reg(va, reg_hi, hi);
    ioapic_write_reg(va, reg_lo, lo);
    true
}

fn ioapic_set_masked(gsi: u32, masked: bool) {
    let Some(acpi) = acpi::acpi_info_ref() else {
        return;
    };
    let Some((va, pin)) = find_ioapic_for_gsi(acpi, gsi) else {
        return;
    };
    let reg_lo = 0x10u8 + pin * 2;
    let cur = ioapic_read_reg(va, reg_lo);
    let next = if masked {
        cur | (1u32 << 16)
    } else {
        cur & !(1u32 << 16)
    };
    ioapic_write_reg(va, reg_lo, next);
}

fn resolve_pci_legacy_gsi(interrupt_line: u8) -> u32 {
    let irq = interrupt_line;
    if let Some(acpi) = acpi::acpi_info() {
        for iso in acpi.isos() {
            if iso.source_irq == irq {
                return iso.gsi;
            }
        }
    }
    u32::from(irq)
}

type HwBindRoute = (IoIrqTriggerMode, Option<(usize, u16)>, Option<u32>);

fn program_hw_irq_route(
    desc: &pci::PciFunctionDesc,
    bdf: PciBdf,
    irq_src_idx: u16,
    vector: u8,
    dest_apic_id: u8,
) -> Result<HwBindRoute, SyscallStatus> {
    // Tier 1: PCIe MSI-X (`IoIrqTriggerMode::Edge`).
    if let Some(msix) = desc.msix {
        if irq_src_idx >= msix.table_size {
            return Err(SyscallStatus::InvalidArgument);
        }
        let (irte, msi_addr, msi_data) = if iommu::is_interrupt_remapping_active()
            && let Some((uidx, irte_idx, addr, data)) =
                iommu::alloc_interrupt_remap(bdf, vector, dest_apic_id, false)
        {
            (Some((uidx, irte_idx)), addr, data)
        } else {
            let addr = 0xFEE0_0000u64 | (u64::from(dest_apic_id) << 12);
            (None, addr, u32::from(vector))
        };

        if pci::program_msix_entry(bdf, irq_src_idx, msi_addr, msi_data, false) {
            return Ok((IoIrqTriggerMode::Edge, irte, None));
        }
        if let Some((uidx, irte_idx)) = irte {
            iommu::free_interrupt_remap(uidx, irte_idx);
        }
        return Err(SyscallStatus::InvalidState);
    }

    if irq_src_idx == 0 && desc.interrupt_pin != 0 {
        // Tier 2: Legacy IOAPIC GSI fallback (`IoIrqTriggerMode::Level`).
        let gsi = resolve_pci_legacy_gsi(desc.interrupt_line);
        let irte = if iommu::is_interrupt_remapping_active() {
            iommu::alloc_interrupt_remap(bdf, vector, dest_apic_id, true).map(|(u, idx, _, _)| (u, idx))
        } else {
            None
        };
        if ioapic_program_gsi(gsi, vector, dest_apic_id, irte.map(|(_, i)| i), false) {
            let _ = pci::update_command(bdf, pci::PCI_CMD_MEMORY_SPACE, pci::PCI_CMD_INTX_DISABLE);
            return Ok((IoIrqTriggerMode::Level, irte, Some(gsi)));
        }
        if let Some((uidx, irte_idx)) = irte {
            iommu::free_interrupt_remap(uidx, irte_idx);
        }
        return Err(SyscallStatus::NotFound);
    }

    Err(SyscallStatus::NotFound)
}

/// Bind hardware IRQ source `irq_src_idx` on `bdf` to `(notify_ep, notify_ep_id, signal_bit)`
/// for `(owner_pid, owner_epoch)`, programming MSI-X (with VT-d Interrupt Remapping when
/// active) or IOAPIC fallback, and returning the allocated IDT vector (`0x50..=0xDF`).
pub fn bind_irq(
    bdf: PciBdf,
    irq_src_idx: u16,
    owner: (ProcessId, Epoch),
    notify: (EndpointHandle, EndpointId, u8),
) -> Result<u8, SyscallStatus> {
    let (owner_pid, owner_epoch) = owner;
    let (notify_ep, notify_ep_id, signal_bit) = notify;
    if signal_bit >= 64 {
        return Err(SyscallStatus::InvalidArgument);
    }

    let desc = pci::find_by_bdf(bdf).ok_or(SyscallStatus::NotFound)?;

    // Check existing binding for `(bdf, irq_src_idx)` and rebind cleanly if same owner.
    let existing_to_free = {
        let mut table = IRQ_ROUTES.lock();
        if let Some(idx) = table.find_by_bdf_src(bdf, irq_src_idx)
            && let Some(entry) = table.slots[idx]
        {
            if entry.owner_pid != owner_pid || entry.owner_epoch != owner_epoch {
                return Err(SyscallStatus::PermissionDenied);
            }
            table.slots[idx].take()
        } else {
            None
        }
    };
    if let Some(old) = existing_to_free {
        teardown_hardware_route(&old);
    }

    // Reserve a free IDT vector in `0x50..=0xDF`.
    let slot_idx = {
        let mut table = IRQ_ROUTES.lock();
        let idx = table.alloc_slot().ok_or(SyscallStatus::CapacityExceeded)?;
        // Reserve slot immediately so no concurrent binder steals this vector.
        table.slots[idx] = Some(IrqRouteEntry {
            bdf,
            irq_src_idx,
            owner_pid,
            owner_epoch,
            notify_ep,
            notify_ep_id,
            signal_bit,
            trigger: IoIrqTriggerMode::Edge,
            irte: None,
            ioapic_gsi: None,
            irq_count: 0,
        });
        idx
    };
    let slot_u8 = u8::try_from(slot_idx).map_err(|_| SyscallStatus::CapacityExceeded)?;
    let vector = IO_IRQ_VECTOR_MIN + slot_u8;
    let dest_apic_id = gdt::apic_id_for_core(0).unwrap_or(0);

    match program_hw_irq_route(&desc, bdf, irq_src_idx, vector, dest_apic_id) {
        Ok((trigger, irte, ioapic_gsi)) => {
            let mut table = IRQ_ROUTES.lock();
            if let Some(entry) = table.slots[slot_idx].as_mut() {
                entry.trigger = trigger;
                entry.irte = irte;
                entry.ioapic_gsi = ioapic_gsi;
            }
            Ok(vector)
        }
        Err(status) => {
            IRQ_ROUTES.lock().slots[slot_idx] = None;
            Err(status)
        }
    }
}

/// Acknowledge a bound hardware interrupt (`cap_invoke::IO_ACK_IRQ = 0x14`, `QA-028 §2`):
/// - For `IoIrqTriggerMode::Edge` (MSI-X): O(1) no-op returning `Ok(())`.
/// - For `IoIrqTriggerMode::Level` (IOAPIC): unmasks the IOAPIC redirection entry.
pub fn ack_irq(
    bdf: PciBdf,
    owner: (ProcessId, Epoch),
    irq_src_idx: u16,
) -> Result<(), SyscallStatus> {
    let (owner_pid, owner_epoch) = owner;
    let level_gsi = {
        let table = IRQ_ROUTES.lock();
        let idx = table
            .find_by_bdf_src(bdf, irq_src_idx)
            .ok_or(SyscallStatus::NotFound)?;
        let entry = table.slots[idx].ok_or(SyscallStatus::NotFound)?;
        if entry.owner_pid != owner_pid || entry.owner_epoch != owner_epoch {
            return Err(SyscallStatus::PermissionDenied);
        }
        if entry.trigger == IoIrqTriggerMode::Level {
            entry.ioapic_gsi
        } else {
            None
        }
    };
    if let Some(gsi) = level_gsi {
        ioapic_set_masked(gsi, false);
    }
    Ok(())
}

#[inline(never)]
fn teardown_hardware_route(entry: &IrqRouteEntry) {
    match entry.trigger {
        IoIrqTriggerMode::Edge => {
            pci::mask_msix_entry(entry.bdf, entry.irq_src_idx);
        }
        IoIrqTriggerMode::Level => {
            if let Some(gsi) = entry.ioapic_gsi {
                ioapic_set_masked(gsi, true);
            }
        }
    }
    if let Some((uidx, irte_idx)) = entry.irte {
        iommu::free_interrupt_remap(uidx, irte_idx);
    }
}

/// Unbind and reclaim every dynamic IDT vector (`0x50..=0xDF`) and VT-d IRTE
/// associated with `bdf` (`leaked_vectors == 0`, `leaked_irtes == 0`; `MF-4`).
#[inline(never)]
pub fn unbind_all_for_bdf(bdf: PciBdf) -> usize {
    let mut total = 0usize;
    for _ in 0..NUM_IRQ_VECTORS {
        let detached = {
            let mut table = IRQ_ROUTES.lock();
            let mut found = None;
            for slot in &mut table.slots {
                if matches!(slot, Some(e) if e.bdf == bdf) {
                    found = slot.take();
                    break;
                }
            }
            found
        };
        let Some(entry) = detached else {
            break;
        };
        teardown_hardware_route(&entry);
        total += 1;
    }
    total
}

/// Wait-free Ring-0 hardware device ISR for IDT vectors `0x50..=0xDF`
/// (`IOMMU-IO-SPEC §5.1(3)`, `QA-027 §2`, `QA-028 §2`).
///
/// Called with `IF = 0` from `idt::halos_trap_entry`. Never masks MSI-X (`Edge`);
/// masks IOAPIC (`Level`) prior to `LAPIC EOI`, emits `io:irq_deliver (0x0802)`,
/// signals `notify_ep.irq_pending_bits`, wakes parked `EndpointWait`/`QuiescentAwait`
/// waiters, sends `LAPIC EOI`, and fires remote wake IPIs.
pub fn handle_device_irq_vector(vector: u8) {
    let Some(idx) = vector.checked_sub(IO_IRQ_VECTOR_MIN) else {
        apic::eoi();
        return;
    };
    let slot_idx = idx as usize;
    if slot_idx >= NUM_IRQ_VECTORS {
        apic::eoi();
        return;
    }

    let snapshot = {
        let mut table = IRQ_ROUTES.lock();
        if let Some(entry) = table.slots[slot_idx].as_mut() {
            entry.irq_count = entry.irq_count.saturating_add(1);
            Some((
                entry.bdf,
                entry.notify_ep,
                entry.notify_ep_id,
                entry.signal_bit,
                entry.trigger,
                entry.ioapic_gsi,
            ))
        } else {
            None
        }
    };

    let Some((bdf, notify_ep, notify_ep_id, signal_bit, trigger, ioapic_gsi)) = snapshot else {
        apic::eoi();
        return;
    };

    // QA-028 §2: mask ONLY level-triggered IOAPIC GSIs before EOI; NEVER mask Edge MSI-X!
    if trigger == IoIrqTriggerMode::Level
        && let Some(gsi) = ioapic_gsi
    {
        ioapic_set_masked(gsi, true);
    }

    if htrace::is_provider_enabled(ProbeProvider::IO) {
        htrace::emit_probe(ProbeEvent::new_optional(
            ProbeProvider::IO,
            probe_id::IO_IRQ_DELIVER,
            None,
            None,
            [
                u64::from(bdf.to_u32()),
                u64::from(vector),
                u64::from(signal_bit),
                notify_ep_id.get(),
            ],
        ));
    }

    let wake_mask = {
        let mut st = KERNEL_STATE.lock();
        let signalled = {
            let GlobalKernelState {
                coord, irq_woken, ..
            } = &mut *st;
            irq_woken.clear();
            coord
                .runtime_mut()
                .signal_endpoint_irq_into(notify_ep, signal_bit, irq_woken)
                .is_ok()
        };
        let mut wm = if signalled {
            enqueue_irq_woken_under_lock(&mut st)
        } else {
            0
        };
        wm |= htrace::flush_pending_wakes_under_lock(&mut st);
        wm
    };

    apic::eoi();
    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }
}

/// Number of currently bound hardware IRQ routes in `0x50..=0xDF`.
pub fn active_route_count() -> usize {
    IRQ_ROUTES
        .lock()
        .slots
        .iter()
        .filter(|s| s.is_some())
        .count()
}

/// Returns `true` if `bdf` currently has at least one active hardware IRQ route.
pub fn has_route_for_bdf(bdf: PciBdf) -> bool {
    IRQ_ROUTES
        .lock()
        .slots
        .iter()
        .any(|s| matches!(s, Some(e) if e.bdf == bdf))
}

/// Number of hardware interrupts delivered on `vector` (`0x50..=0xDF`).
pub fn route_irq_count(vector: u8) -> u64 {
    let Some(idx) = vector.checked_sub(IO_IRQ_VECTOR_MIN) else {
        return 0;
    };
    IRQ_ROUTES
        .lock()
        .slots
        .get(idx as usize)
        .and_then(|s| *s)
        .map_or(0, |e| e.irq_count)
}

/// Reset all IRQ routes between bare-metal `#[test_case]` runs (`MF-4`: drains all 144 slots).
#[cfg(test)]
pub fn reset_all_routes_for_test() {
    loop {
        let mut detached: [Option<IrqRouteEntry>; 32] = [None; 32];
        let mut count = 0usize;
        {
            let mut table = IRQ_ROUTES.lock();
            for slot in &mut table.slots {
                if count >= detached.len() {
                    break;
                }
                if let Some(e) = slot.take() {
                    detached[count] = Some(e);
                    count += 1;
                }
            }
        }
        if count == 0 {
            break;
        }
        for entry in detached[..count].iter().flatten() {
            teardown_hardware_route(entry);
        }
    }
}
