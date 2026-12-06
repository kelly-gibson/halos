//! x86_64 Local APIC (xAPIC MMIO) driver & legacy 8259 PIC masker.
//!
//! Remaps and masks all legacy 8259 PIC IRQs so spurious ISA interrupts never
//! collide with CPU exceptions, maps the BSP Local APIC register page into
//! [`crate::arch::paging::MMIO_WINDOW_BASE`] via strong-uncacheable MMIO flags,
//! and drives hardware timer preemption on vector [`TIMER_IRQ_VECTOR`] (`0x20`).

use core::arch::asm;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};
use halos_rt::FrameAllocator;
use x86_64::registers::model_specific::Msr;

use crate::arch::paging;

/// IDT interrupt vector assigned to the Local APIC timer.
pub const TIMER_IRQ_VECTOR: u8 = 0x20;

/// IDT interrupt vector assigned to the Local APIC spurious interrupt register.
pub const SPURIOUS_IRQ_VECTOR: u8 = 0xFF;

/// Disjoint remapped legacy 8259 PIC Master/Slave base vectors (`0x30..0x3F`).
pub const LEGACY_PIC1_OFFSET: u8 = 0x30;
pub const LEGACY_PIC2_OFFSET: u8 = 0x38;
pub const LEGACY_PIC1_SPURIOUS_VECTOR: u8 = LEGACY_PIC1_OFFSET + 7; // 0x37
pub const LEGACY_PIC2_SPURIOUS_VECTOR: u8 = LEGACY_PIC2_OFFSET + 7; // 0x3F

const IA32_APIC_BASE_MSR: u32 = 0x1B;
const IA32_APIC_BASE_EXTD: u64 = 1 << 10;
const IA32_APIC_BASE_ENABLE: u64 = 1 << 11;
const IA32_APIC_BASE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

// Local APIC MMIO register offsets (32-bit registers on 16-byte boundaries).
const REG_ID: u32 = 0x020;
const REG_VERSION: u32 = 0x030;
const REG_TPR: u32 = 0x080;
const REG_EOI: u32 = 0x0B0;
const REG_SVR: u32 = 0x0F0;
const REG_LVT_TIMER: u32 = 0x320;
const REG_TIMER_INITIAL: u32 = 0x380;
const REG_TIMER_CURRENT: u32 = 0x390;
const REG_TIMER_DCR: u32 = 0x3E0;

const SVR_APIC_ENABLE: u32 = 1 << 8;
const LVT_MASKED: u32 = 1 << 16;
const LVT_TIMER_PERIODIC: u32 = 1 << 17;
const DCR_DIVIDE_BY_16: u32 = 0x03;

static LAPIC_MMIO_VA: AtomicU64 = AtomicU64::new(0);

/// Summary of Local APIC hardware bring-up.
#[derive(Copy, Clone, Debug)]
pub struct LapicInfo {
    pub phys_base: u64,
    pub mmio_va: u64,
    pub lapic_id: u32,
    pub version: u32,
}

#[inline]
unsafe fn outb(port: u16, val: u8) {
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") val,
            options(nomem, nostack, preserves_flags),
        );
    }
}

#[inline]
unsafe fn io_wait() {
    unsafe {
        outb(0x80, 0);
    }
}

/// Remap legacy 8259 PIC vectors to `0x30..0x3F` (disjoint from LAPIC `0x20`) and mask all 16 ISA IRQs.
fn remap_and_mask_legacy_pic() {
    const PIC1_CMD: u16 = 0x20;
    const PIC1_DATA: u16 = 0x21;
    const PIC2_CMD: u16 = 0xA0;
    const PIC2_DATA: u16 = 0xA1;

    unsafe {
        // ICW1: begin initialization sequence with ICW4 present.
        outb(PIC1_CMD, 0x11);
        io_wait();
        outb(PIC2_CMD, 0x11);
        io_wait();

        // ICW2: remap master to 0x30..0x37 and slave to 0x38..0x3F (disjoint from LAPIC 0x20).
        outb(PIC1_DATA, LEGACY_PIC1_OFFSET);
        io_wait();
        outb(PIC2_DATA, LEGACY_PIC2_OFFSET);
        io_wait();

        // ICW3: slave PIC wired to IRQ2 (0x04) with cascade identity 2.
        outb(PIC1_DATA, 0x04);
        io_wait();
        outb(PIC2_DATA, 0x02);
        io_wait();

        // ICW4: 8086/88 mode.
        outb(PIC1_DATA, 0x01);
        io_wait();
        outb(PIC2_DATA, 0x01);
        io_wait();

        // OCW1: mask ALL legacy PIC IRQs permanently.
        outb(PIC1_DATA, 0xFF);
        io_wait();
        outb(PIC2_DATA, 0xFF);
        io_wait();
    }
}

/// Virtual address of the mapped Local APIC MMIO page (`0` if uninitialized).
#[inline]
pub fn mmio_va() -> u64 {
    LAPIC_MMIO_VA.load(Ordering::Acquire)
}

/// Volatile 32-bit read from a Local APIC MMIO register offset.
#[inline]
pub fn read_reg(offset: u32) -> u32 {
    let base = mmio_va();
    assert!(base != 0, "LAPIC MMIO must be initialized before read_reg");
    debug_assert!(
        offset < 0x1000 && offset.is_multiple_of(16),
        "invalid LAPIC register offset {:#x}",
        offset
    );
    unsafe { ptr::read_volatile((base + offset as u64) as usize as *const u32) }
}

/// Volatile 32-bit write to a Local APIC MMIO register offset.
#[inline]
pub fn write_reg(offset: u32, val: u32) {
    let base = mmio_va();
    assert!(base != 0, "LAPIC MMIO must be initialized before write_reg");
    debug_assert!(
        offset < 0x1000 && offset.is_multiple_of(16),
        "invalid LAPIC register offset {:#x}",
        offset
    );
    unsafe {
        ptr::write_volatile((base + offset as u64) as usize as *mut u32, val);
    }
}

/// Initialize the BSP Local APIC via `IA32_APIC_BASE` MSR and [`paging::map_mmio_page`]:
/// 1. Remaps and masks all legacy 8259 PIC IRQs.
/// 2. Ensures global APIC enable (`IA32_APIC_BASE[11] = 1`).
/// 3. Maps the 4 KiB LAPIC register page into `MMIO_WINDOW_BASE` (UC, RW+NX, `U=0`).
/// 4. Clears TPR (`0`), sets SVR (`0x100 | SPURIOUS_IRQ_VECTOR`), sets timer divide-by-16,
///    and leaves the LVT Timer masked with initial count `0`.
pub fn init(phys_alloc: &'static FrameAllocator) -> LapicInfo {
    remap_and_mask_legacy_pic();

    let mut msr = Msr::new(IA32_APIC_BASE_MSR);
    let mut apic_base = unsafe { msr.read() };
    if (apic_base & IA32_APIC_BASE_EXTD) != 0 {
        // Intel SDM Vol. 3A Table 10-5: two-step transition from x2APIC back to xAPIC MMIO.
        let disabled = apic_base & !(IA32_APIC_BASE_ENABLE | IA32_APIC_BASE_EXTD);
        unsafe {
            msr.write(disabled);
            msr.write(disabled | IA32_APIC_BASE_ENABLE);
        }
        apic_base = unsafe { msr.read() };
    } else if (apic_base & IA32_APIC_BASE_ENABLE) == 0 {
        apic_base |= IA32_APIC_BASE_ENABLE;
        unsafe {
            msr.write(apic_base);
        }
    }
    assert_eq!(
        unsafe { msr.read() } & IA32_APIC_BASE_EXTD,
        0,
        "x2APIC mode active; xAPIC MMIO unavailable"
    );

    let phys_base = apic_base & IA32_APIC_BASE_ADDR_MASK;
    assert!(phys_base != 0, "LAPIC physical base is zero");
    let va = paging::map_mmio_page(phys_alloc, phys_base);
    LAPIC_MMIO_VA.store(va, Ordering::Release);

    // Accept all interrupt priority classes.
    write_reg(REG_TPR, 0);
    // Software-enable LAPIC and configure spurious interrupt vector (0xFF).
    write_reg(REG_SVR, SVR_APIC_ENABLE | (SPURIOUS_IRQ_VECTOR as u32));
    // Configure timer divider = 16 and keep timer strictly masked until armed.
    write_reg(REG_TIMER_DCR, DCR_DIVIDE_BY_16);
    write_reg(REG_LVT_TIMER, LVT_MASKED | (TIMER_IRQ_VECTOR as u32));
    write_reg(REG_TIMER_INITIAL, 0);

    let lapic_id = lapic_id();
    let version = read_reg(REG_VERSION) & 0xFF;

    LapicInfo {
        phys_base,
        mmio_va: va,
        lapic_id,
        version,
    }
}

/// Arm the Local APIC timer in periodic mode on vector [`TIMER_IRQ_VECTOR`].
#[inline]
pub fn arm_timer_periodic(initial_count: u32) {
    assert!(initial_count > 0, "LAPIC periodic timer count must be > 0");
    write_reg(REG_TIMER_DCR, DCR_DIVIDE_BY_16);
    write_reg(REG_LVT_TIMER, LVT_TIMER_PERIODIC | (TIMER_IRQ_VECTOR as u32));
    write_reg(REG_TIMER_INITIAL, initial_count);
}

/// Arm the Local APIC timer in one-shot mode on vector [`TIMER_IRQ_VECTOR`].
#[inline]
pub fn arm_timer_oneshot(initial_count: u32) {
    assert!(initial_count > 0, "LAPIC one-shot timer count must be > 0");
    write_reg(REG_TIMER_DCR, DCR_DIVIDE_BY_16);
    write_reg(REG_LVT_TIMER, TIMER_IRQ_VECTOR as u32);
    write_reg(REG_TIMER_INITIAL, initial_count);
}

/// Mask the Local APIC timer and stop its countdown immediately (safe no-op if uninitialized).
#[inline]
pub fn stop_timer() {
    if mmio_va() == 0 {
        return;
    }
    write_reg(REG_LVT_TIMER, LVT_MASKED | (TIMER_IRQ_VECTOR as u32));
    write_reg(REG_TIMER_INITIAL, 0);
}

/// Read the Local APIC timer current count register (useful for diagnostics).
#[inline]
pub fn timer_current_count() -> u32 {
    read_reg(REG_TIMER_CURRENT)
}

/// Signal End-of-Interrupt (EOI) to the Local APIC.
#[inline]
pub fn eoi() {
    write_reg(REG_EOI, 0);
}

/// Read the hardware Local APIC ID of the current CPU core.
#[inline]
pub fn lapic_id() -> u32 {
    read_reg(REG_ID) >> 24
}
