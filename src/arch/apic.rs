//! x86_64 Local APIC (xAPIC MMIO) driver & legacy 8259 PIC masker.
//!
//! Remaps and masks all legacy 8259 PIC IRQs so spurious ISA interrupts never
//! collide with CPU exceptions, maps the BSP Local APIC register page into
//! [`crate::arch::paging::MMIO_WINDOW_BASE`] via strong-uncacheable MMIO flags,
//! and drives hardware timer preemption on vector [`TIMER_IRQ_VECTOR`] (`0x20`).

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use halos_kmem::FrameAllocator;

use crate::arch::IrqSavedGuard;
use crate::arch::paging;
use crate::arch::x86::{Msr, inb, outb};

/// IDT interrupt vector assigned to the Local APIC timer.
pub const TIMER_IRQ_VECTOR: u8 = 0x20;

/// IDT interrupt vector assigned to the Local APIC spurious interrupt register.
pub const SPURIOUS_IRQ_VECTOR: u8 = 0xFF;

/// IDT interrupt vector assigned to synchronous cross-core TLB shootdown IPIs.
pub const IPI_TLB_SHOOTDOWN_VECTOR: u8 = 0x40;

/// IDT interrupt vector assigned to wake halted APs for SMP work dispatch.
pub const IPI_WORK_WAKE_VECTOR: u8 = 0x41;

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
const REG_ICR_LO: u32 = 0x300;
const REG_ICR_HI: u32 = 0x310;
const REG_LVT_TIMER: u32 = 0x320;
const REG_TIMER_INITIAL: u32 = 0x380;
const REG_TIMER_CURRENT: u32 = 0x390;
const REG_TIMER_DCR: u32 = 0x3E0;

const SVR_APIC_ENABLE: u32 = 1 << 8;
const LVT_MASKED: u32 = 1 << 16;
const LVT_TIMER_PERIODIC: u32 = 1 << 17;
const DCR_DIVIDE_BY_16: u32 = 0x03;

const ICR_DELIVERY_FIXED: u32 = 0b000 << 8;
const ICR_DELIVERY_INIT: u32 = 0b101 << 8;
const ICR_DELIVERY_STARTUP: u32 = 0b110 << 8;
const ICR_DELIVERY_STATUS_PENDING: u32 = 1 << 12;
const ICR_LEVEL_DEASSERT: u32 = 0 << 14;
const ICR_LEVEL_ASSERT: u32 = 1 << 14;
const ICR_TRIGGER_EDGE: u32 = 0 << 15;
const ICR_TRIGGER_LEVEL: u32 = 1 << 15;
const ICR_DEST_SHORTHAND_NONE: u32 = 0b00 << 18;
const ICR_DEST_SHORTHAND_ALL_INCL_SELF: u32 = 0b10 << 18;
const ICR_DEST_SHORTHAND_ALL_EXCL_SELF: u32 = 0b11 << 18;

const ICR_IDLE_SPIN_LIMIT: u32 = 1_000_000;
const PIT_FREQ_HZ: u64 = 1_193_182;

static LAPIC_MMIO_VA: AtomicU64 = AtomicU64::new(0);
static PIT_AVAILABLE: AtomicBool = AtomicBool::new(false);

/// Summary of Local APIC hardware bring-up.
#[derive(Copy, Clone, Debug)]
pub struct LapicInfo {
    pub phys_base: u64,
    pub mmio_va: u64,
    pub lapic_id: u32,
    pub version: u32,
}

#[inline]
fn pic_outb_wait(port: u16, val: u8) {
    // SAFETY: Legacy 8259 PIC ports (`0x20`/`0x21`/`0xA0`/`0xA1`) are Ring-0 architectural PIO ports.
    unsafe {
        outb(port, val);
    }
    // SAFETY: Port `0x80` is the standard x86 POST delay I/O port.
    unsafe {
        outb(0x80, 0);
    }
}

/// Ensure the executing CPU's `IA32_APIC_BASE` MSR is enabled in xAPIC MMIO mode
/// (two-step transition out of x2APIC if needed) and return its physical base address.
fn ensure_xapic_msr_enabled() -> u64 {
    let mut msr = Msr::new(IA32_APIC_BASE_MSR);
    // SAFETY: `IA32_APIC_BASE` (`0x1B`) is architecturally present on all x86_64 CPUs.
    let mut apic_base = unsafe { msr.read() };
    if (apic_base & IA32_APIC_BASE_EXTD) != 0 {
        // Intel SDM Vol. 3A Table 10-5: two-step transition from x2APIC back to xAPIC MMIO.
        let disabled = apic_base & !(IA32_APIC_BASE_ENABLE | IA32_APIC_BASE_EXTD);
        // SAFETY: Step 1 of SDM Table 10-5 clears both EN and EXTD on `IA32_APIC_BASE`.
        unsafe {
            msr.write(disabled);
        }
        // SAFETY: Step 2 of SDM Table 10-5 sets EN=1 with EXTD=0 to activate xAPIC MMIO mode.
        unsafe {
            msr.write(disabled | IA32_APIC_BASE_ENABLE);
        }
        // SAFETY: Re-reading `IA32_APIC_BASE` after mode transition.
        apic_base = unsafe { msr.read() };
    } else if (apic_base & IA32_APIC_BASE_ENABLE) == 0 {
        apic_base |= IA32_APIC_BASE_ENABLE;
        // SAFETY: Enabling xAPIC global enable bit in `IA32_APIC_BASE`.
        unsafe {
            msr.write(apic_base);
        }
    }
    // SAFETY: Final verification read of `IA32_APIC_BASE`.
    let verified = unsafe { msr.read() };
    assert_eq!(
        verified & IA32_APIC_BASE_EXTD,
        0,
        "x2APIC mode active; xAPIC MMIO unavailable"
    );
    apic_base & IA32_APIC_BASE_ADDR_MASK
}

/// Remap legacy 8259 PIC vectors to `0x30..0x3F` (disjoint from LAPIC `0x20`) and mask all 16 ISA IRQs.
fn remap_and_mask_legacy_pic() {
    const PIC1_CMD: u16 = 0x20;
    const PIC1_DATA: u16 = 0x21;
    const PIC2_CMD: u16 = 0xA0;
    const PIC2_DATA: u16 = 0xA1;

    // ICW1: begin initialization sequence with ICW4 present.
    pic_outb_wait(PIC1_CMD, 0x11);
    pic_outb_wait(PIC2_CMD, 0x11);

    // ICW2: remap master to 0x30..0x37 and slave to 0x38..0x3F (disjoint from LAPIC 0x20).
    pic_outb_wait(PIC1_DATA, LEGACY_PIC1_OFFSET);
    pic_outb_wait(PIC2_DATA, LEGACY_PIC2_OFFSET);

    // ICW3: slave PIC wired to IRQ2 (0x04) with cascade identity 2.
    pic_outb_wait(PIC1_DATA, 0x04);
    pic_outb_wait(PIC2_DATA, 0x02);

    // ICW4: 8086/88 mode.
    pic_outb_wait(PIC1_DATA, 0x01);
    pic_outb_wait(PIC2_DATA, 0x01);

    // OCW1: mask ALL legacy PIC IRQs permanently.
    pic_outb_wait(PIC1_DATA, 0xFF);
    pic_outb_wait(PIC2_DATA, 0xFF);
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
    assert!(
        offset < 0x1000 && offset.is_multiple_of(16),
        "invalid LAPIC register offset {offset:#x}"
    );
    let addr = usize::try_from(base + u64::from(offset)).unwrap_or(0);
    // SAFETY: `base` points to the mapped 4 KiB UC Local APIC MMIO page and `offset`
    // is a validated 16-byte-aligned register offset `< 0x1000`.
    unsafe { ptr::read_volatile(addr as *const u32) }
}

/// Volatile 32-bit write to a Local APIC MMIO register offset.
#[inline]
pub fn write_reg(offset: u32, val: u32) {
    let base = mmio_va();
    assert!(base != 0, "LAPIC MMIO must be initialized before write_reg");
    assert!(
        offset < 0x1000 && offset.is_multiple_of(16),
        "invalid LAPIC register offset {offset:#x}"
    );
    let addr = usize::try_from(base + u64::from(offset)).unwrap_or(0);
    // SAFETY: `base` points to the mapped 4 KiB UC Local APIC MMIO page and `offset`
    // is a validated 16-byte-aligned register offset `< 0x1000`.
    unsafe {
        ptr::write_volatile(addr as *mut u32, val);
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

    let phys_base = ensure_xapic_msr_enabled();
    assert!(phys_base != 0, "LAPIC physical base is zero");
    let va = paging::map_mmio_page(phys_alloc, phys_base);
    LAPIC_MMIO_VA.store(va, Ordering::Release);

    // Accept all interrupt priority classes.
    write_reg(REG_TPR, 0);
    // Software-enable LAPIC and configure spurious interrupt vector (0xFF).
    write_reg(REG_SVR, SVR_APIC_ENABLE | u32::from(SPURIOUS_IRQ_VECTOR));
    // Configure timer divider = 16 and keep timer strictly masked until armed.
    write_reg(REG_TIMER_DCR, DCR_DIVIDE_BY_16);
    write_reg(REG_LVT_TIMER, LVT_MASKED | u32::from(TIMER_IRQ_VECTOR));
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

/// Enable the calling Application Processor's Local APIC in xAPIC mode using the
/// shared `MMIO_WINDOW_BASE` mapping established by BSP, and return its hardware LAPIC ID.
pub fn enable_ap_lapic() -> u32 {
    let _phys_base = ensure_xapic_msr_enabled();
    assert!(
        mmio_va() != 0,
        "BSP must map LAPIC MMIO before AP calls enable_ap_lapic"
    );
    write_reg(REG_TPR, 0);
    write_reg(REG_SVR, SVR_APIC_ENABLE | u32::from(SPURIOUS_IRQ_VECTOR));
    write_reg(REG_TIMER_DCR, DCR_DIVIDE_BY_16);
    write_reg(REG_LVT_TIMER, LVT_MASKED | u32::from(TIMER_IRQ_VECTOR));
    write_reg(REG_TIMER_INITIAL, 0);
    lapic_id()
}

/// Bounded spin waiting for the Local APIC ICR Delivery Status bit (bit 12) to clear.
#[inline]
fn wait_icr_idle() {
    for _ in 0..ICR_IDLE_SPIN_LIMIT {
        if (read_reg(REG_ICR_LO) & ICR_DELIVERY_STATUS_PENDING) == 0 {
            return;
        }
        core::hint::spin_loop();
    }
    assert!(
        (read_reg(REG_ICR_LO) & ICR_DELIVERY_STATUS_PENDING) == 0,
        "LAPIC ICR delivery timeout"
    );
}

/// Atomically program `ICR_HI` + `ICR_LO` with local IRQs masked so no local
/// interrupt handler can clobber `REG_ICR_HI` before `REG_ICR_LO` is written.
fn send_icr(hi: u32, lo: u32) {
    let _irq = IrqSavedGuard::new();
    wait_icr_idle();
    write_reg(REG_ICR_HI, hi);
    write_reg(REG_ICR_LO, lo);
    wait_icr_idle();
}

/// Send an INIT IPI (level assert) to `dest_apic_id` (Intel SDM Vol. 3A §8.4.4.1).
pub fn send_init_ipi(dest_apic_id: u8) {
    send_icr(
        u32::from(dest_apic_id) << 24,
        ICR_DELIVERY_INIT | ICR_LEVEL_ASSERT | ICR_TRIGGER_LEVEL | ICR_DEST_SHORTHAND_NONE,
    );
}

/// Send an INIT Level De-assert broadcast (synchronizes xAPIC arbitration IDs).
pub fn send_init_deassert() {
    send_icr(
        0,
        ICR_DELIVERY_INIT
            | ICR_LEVEL_DEASSERT
            | ICR_TRIGGER_LEVEL
            | ICR_DEST_SHORTHAND_ALL_INCL_SELF,
    );
}

/// Send a Startup IPI (SIPI) to `dest_apic_id` targeting real-mode vector page
/// `start_page` (physical address `start_page << 12`).
pub fn send_sipi(dest_apic_id: u8, start_page: u8) {
    send_icr(
        u32::from(dest_apic_id) << 24,
        u32::from(start_page)
            | ICR_DELIVERY_STARTUP
            | ICR_LEVEL_ASSERT
            | ICR_TRIGGER_EDGE
            | ICR_DEST_SHORTHAND_NONE,
    );
}

/// Send a Fixed IPI on `vector` to a single target `dest_apic_id`.
pub fn send_fixed_ipi(dest_apic_id: u8, vector: u8) {
    send_icr(
        u32::from(dest_apic_id) << 24,
        u32::from(vector)
            | ICR_DELIVERY_FIXED
            | ICR_LEVEL_ASSERT
            | ICR_TRIGGER_EDGE
            | ICR_DEST_SHORTHAND_NONE,
    );
}

/// Broadcast a Fixed IPI on `vector` to all online CPUs excluding the sender.
pub fn send_ipi_all_excluding_self(vector: u8) {
    send_icr(
        0,
        u32::from(vector)
            | ICR_DELIVERY_FIXED
            | ICR_LEVEL_ASSERT
            | ICR_TRIGGER_EDGE
            | ICR_DEST_SHORTHAND_ALL_EXCL_SELF,
    );
}

/// Attempt a single 8254 PIT channel 2 one-shot countdown (`<= 20_000 µs`).
///
/// Returns `true` iff hardware PIT channel 2 actually armed (port `0x61 != 0xFF`
/// and Mode 0 `0xB0` drove OUT2 bit 5 LOW prior to loading the countdown), and
/// `false` on PIT-less microVMs (Cloud Hypervisor, Firecracker) where port
/// `0x61` floats `0xFF` or bit 5 is stuck high.
pub fn try_pit_wait_us(chunk_us: u64) -> bool {
    const PIT_CH2_DATA: u16 = 0x42;
    const PIT_CMD: u16 = 0x43;
    const PIT_GATE_PORT: u16 = 0x61;
    const MAX_CHUNK_US: u64 = 20_000;

    // SAFETY: Port `0x61` is the architectural PC speaker/PIT ch2 gate control port.
    let initial_port61 = unsafe { inb(PIT_GATE_PORT) };
    if initial_port61 == 0xFF {
        PIT_AVAILABLE.store(false, Ordering::Release);
        return false;
    }

    let chunk = chunk_us.min(MAX_CHUNK_US);
    let ticks = u16::try_from(((chunk * PIT_FREQ_HZ) / 1_000_000).clamp(1, 0xFFFF)).unwrap_or(1);
    let [lo, hi] = ticks.to_le_bytes();
    let gate = (initial_port61 & 0xFC) | 0x01;
    // SAFETY: Enables PIT channel 2 gate while keeping speaker data disabled.
    unsafe {
        outb(PIT_GATE_PORT, gate);
    }
    // SAFETY: Port `0x43` is the architectural 8254 PIT command register (ch2 mode 0 binary).
    // Per Intel 8254 spec, Mode 0 immediately drives OUT2 (port 0x61 bit 5) LOW and
    // holds it LOW until both `lo` and `hi` are written, making detection immune to
    // QEMU TCG / host scheduling jitter.
    unsafe {
        outb(PIT_CMD, 0xB0);
    }
    // SAFETY: Port `0x61` bit 5 reflects PIT channel 2 OUT2 status prior to countdown start.
    let armed_port61 = unsafe { inb(PIT_GATE_PORT) };
    if armed_port61 == 0xFF || (armed_port61 & 0x20) != 0 {
        PIT_AVAILABLE.store(false, Ordering::Release);
        return false;
    }

    // SAFETY: Port `0x42` is the architectural 8254 PIT channel 2 lobyte data port.
    unsafe {
        outb(PIT_CH2_DATA, lo);
    }
    // SAFETY: Port `0x42` is the architectural 8254 PIT channel 2 hibyte data port.
    unsafe {
        outb(PIT_CH2_DATA, hi);
    }

    for _ in 0..10_000_000u32 {
        // SAFETY: Port `0x61` bit 5 reflects PIT channel 2 terminal count status.
        let status = unsafe { inb(PIT_GATE_PORT) };
        if status == 0xFF {
            PIT_AVAILABLE.store(false, Ordering::Release);
            return false;
        }
        if (status & 0x20) != 0 {
            PIT_AVAILABLE.store(true, Ordering::Release);
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Busy-wait for approximately `us` microseconds using hardware PIT channel 2
/// when present (QEMU KVM/TCG, bare metal) or calibrated `RDTSC` on PIT-less
/// microVMs (Cloud Hypervisor, Firecracker).
pub fn busy_wait_us(mut us: u64) {
    const PIT_CH2_DATA: u16 = 0x42;
    const PIT_CMD: u16 = 0x43;
    const PIT_GATE_PORT: u16 = 0x61;
    const MAX_CHUNK_US: u64 = 20_000; // ~23,864 PIT ticks (< 65,535)

    if !PIT_AVAILABLE.load(Ordering::Acquire) {
        let target_ticks = crate::arch::us_to_tsc(us);
        let start = crate::arch::idt::read_tsc();
        for _ in 0..100_000_000u32 {
            if crate::arch::idt::read_tsc().saturating_sub(start) >= target_ticks {
                break;
            }
            core::hint::spin_loop();
        }
        return;
    }

    while us > 0 {
        let chunk = us.min(MAX_CHUNK_US);
        us -= chunk;

        let ticks = u16::try_from(((chunk * PIT_FREQ_HZ) / 1_000_000).clamp(1, 0xFFFF)).unwrap_or(1);
        let [lo, hi] = ticks.to_le_bytes();
        // SAFETY: Port `0x61` is the architectural PC speaker/PIT ch2 gate control port.
        let gate = (unsafe { inb(PIT_GATE_PORT) } & 0xFC) | 0x01;
        // SAFETY: Enables PIT channel 2 gate while keeping speaker data disabled.
        unsafe {
            outb(PIT_GATE_PORT, gate);
        }
        // SAFETY: Port `0x43` is the architectural 8254 PIT command register (ch2 mode 0 binary).
        unsafe {
            outb(PIT_CMD, 0xB0);
        }
        // SAFETY: Port `0x42` is the architectural 8254 PIT channel 2 lobyte data port.
        unsafe {
            outb(PIT_CH2_DATA, lo);
        }
        // SAFETY: Port `0x42` is the architectural 8254 PIT channel 2 hibyte data port.
        unsafe {
            outb(PIT_CH2_DATA, hi);
        }

        // Poll PIT channel 2 output (port 0x61 bit 5) until terminal count is reached.
        for _ in 0..10_000_000u32 {
            // SAFETY: Port `0x61` bit 5 reflects PIT channel 2 terminal count status.
            if (unsafe { inb(PIT_GATE_PORT) } & 0x20) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }
}

/// Arm the Local APIC timer in periodic mode on vector [`TIMER_IRQ_VECTOR`].
#[inline]
pub fn arm_timer_periodic(initial_count: u32) {
    assert!(initial_count > 0, "LAPIC periodic timer count must be > 0");
    write_reg(REG_TIMER_DCR, DCR_DIVIDE_BY_16);
    write_reg(REG_LVT_TIMER, LVT_TIMER_PERIODIC | u32::from(TIMER_IRQ_VECTOR));
    write_reg(REG_TIMER_INITIAL, initial_count);
}

/// Arm the Local APIC timer in **masked** one-shot `/16` mode starting at `u32::MAX`
/// for single-pass boot calibration against PIT channel 2 (`QA-020` rule 1).
#[inline]
pub fn arm_timer_masked_calibration() {
    write_reg(REG_TIMER_DCR, DCR_DIVIDE_BY_16);
    write_reg(REG_LVT_TIMER, LVT_MASKED | u32::from(TIMER_IRQ_VECTOR));
    write_reg(REG_TIMER_INITIAL, u32::MAX);
}

/// Arm the Local APIC timer in one-shot mode on vector [`TIMER_IRQ_VECTOR`].
#[inline]
pub fn arm_timer_oneshot(initial_count: u32) {
    assert!(initial_count > 0, "LAPIC one-shot timer count must be > 0");
    write_reg(REG_TIMER_DCR, DCR_DIVIDE_BY_16);
    write_reg(REG_LVT_TIMER, u32::from(TIMER_IRQ_VECTOR));
    write_reg(REG_TIMER_INITIAL, initial_count);
}

/// Mask the Local APIC timer and stop its countdown immediately (safe no-op if uninitialized).
#[inline]
pub fn stop_timer() {
    if mmio_va() == 0 {
        return;
    }
    write_reg(REG_LVT_TIMER, LVT_MASKED | u32::from(TIMER_IRQ_VECTOR));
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
