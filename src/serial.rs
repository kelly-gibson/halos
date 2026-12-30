//! Zero-dependency, IRQ-safe COM1 (`0x3F8`) 16550 PIO UART driver.
//!
//! Provides an interrupt-disabling spinlock ([`IrqSpinLock`]) for normal logging
//! and a lock-free [`serial_panic_write`] path for `#[panic_handler]` and `#DF`
//! so fatal diagnostics never deadlock even if [`SERIAL1`] is held.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering, compiler_fence};

const COM1_PORT: u16 = 0x3F8;
const LSR_THRE: u8 = 1 << 5;
const THRE_POLL_LIMIT: u32 = 100_000;

/// Interrupt-safe spinlock that saves `RFLAGS.IF`, executes `cli` before
/// spinning, and restores `IF` when the guard drops.
pub struct IrqSpinLock<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: Access to `value` is serialized by `locked` with local IRQs masked.
unsafe impl<T: Send> Sync for IrqSpinLock<T> {}
// SAFETY: Owning an `IrqSpinLock<T>` transfers exclusive ownership of `T: Send`.
unsafe impl<T: Send> Send for IrqSpinLock<T> {}

pub struct IrqSpinGuard<'a, T> {
    lock: &'a IrqSpinLock<T>,
    irq_was_enabled: bool,
    _not_send: PhantomData<*const ()>,
}

impl<T> IrqSpinLock<T> {
    #[inline]
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Attempt to acquire the lock without blocking (`QA-017` rule 1: cross-core
    /// work-stealing `try_lock` on peer `PerCpu.local_runq`).
    #[inline]
    pub fn try_lock(&self) -> Option<IrqSpinGuard<'_, T>> {
        let rflags: u64;
        // SAFETY: Ring-0 code saves local RFLAGS and masks maskable IRQs before lock attempt.
        unsafe {
            asm!("pushfq; pop {}; cli", out(reg) rflags);
        }
        let irq_was_enabled = (rflags & (1 << 9)) != 0;
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(IrqSpinGuard {
                lock: self,
                irq_was_enabled,
                _not_send: PhantomData,
            })
        } else {
            if irq_was_enabled {
                // SAFETY: Restores the exact `RFLAGS.IF = 1` state saved above via
                // `pushfq`/`popfq` (zero literal `sti`, full compiler memory barrier).
                unsafe {
                    asm!("pushfq; or qword ptr [rsp], 0x200; popfq");
                }
            }
            None
        }
    }

    pub fn lock(&self) -> IrqSpinGuard<'_, T> {
        let rflags: u64;
        // SAFETY: Ring-0 code saves local RFLAGS and masks maskable IRQs while holding spinlock.
        unsafe {
            asm!("pushfq; pop {}; cli", out(reg) rflags);
        }
        let irq_was_enabled = (rflags & (1 << 9)) != 0;
        loop {
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
            while self.locked.load(Ordering::Relaxed) {
                // Service any pending cross-core TLB shootdown even with IF=0
                // so spinning on a lock can never deadlock a shootdown initiator (`QA-017`).
                crate::arch::tlb::service_pending_if_needed();
                core::hint::spin_loop();
            }
        }
        IrqSpinGuard {
            lock: self,
            irq_was_enabled,
            _not_send: PhantomData,
        }
    }
}

impl<T> Deref for IrqSpinGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: Holding `IrqSpinGuard` guarantees exclusive access to `self.lock.value`.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for IrqSpinGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: Holding `&mut IrqSpinGuard` guarantees exclusive mutable access to `self.lock.value`.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for IrqSpinGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        compiler_fence(Ordering::SeqCst);
        if self.irq_was_enabled {
            // SAFETY: Restores the exact `RFLAGS.IF = 1` state saved upon lock acquisition
            // via `pushfq`/`popfq` (zero literal `sti`, full compiler memory barrier).
            unsafe {
                asm!("pushfq; or qword ptr [rsp], 0x200; popfq");
            }
        }
    }
}

#[inline]
fn com1_write_reg(offset: u16, val: u8) {
    // SAFETY: COM1 (`0x3F8..=0x3FF`) is the Ring-0 legacy 16550 UART PIO register bank.
    unsafe {
        crate::arch::x86::outb(COM1_PORT + offset, val);
    }
}

#[inline]
fn com1_read_reg(offset: u16) -> u8 {
    // SAFETY: COM1 (`0x3F8..=0x3FF`) is the Ring-0 legacy 16550 UART PIO register bank.
    unsafe { crate::arch::x86::inb(COM1_PORT + offset) }
}

/// Explicitly initialize COM1 (`0x3F8`) at 115200 8N1 with FIFO enabled.
/// Must be called once at the start of `pvh_rust_entry`.
pub fn init() {
    let _guard = SERIAL1.lock();
    com1_write_reg(1, 0x00); // Disable interrupts
    com1_write_reg(3, 0x80); // Enable DLAB (baud divisor latch)
    com1_write_reg(0, 0x01); // 115200 baud (divisor = 1)
    com1_write_reg(1, 0x00);
    com1_write_reg(3, 0x03); // 8N1, clear DLAB
    com1_write_reg(2, 0xC7); // Enable + clear FIFO (14-byte trigger)
    com1_write_reg(4, 0x0B); // RTS/DSR + OUT2
}

fn write_raw_byte(byte: u8) {
    for _ in 0..THRE_POLL_LIMIT {
        if com1_read_reg(5) & LSR_THRE != 0 {
            break;
        }
        core::hint::spin_loop();
    }
    com1_write_reg(0, byte);
}

/// Owned COM1 16550 PIO UART writer.
pub struct Com1Writer;

impl Com1Writer {
    #[inline]
    pub const fn new() -> Self {
        Self
    }

    fn write_byte(byte: u8) {
        if byte == b'\n' {
            write_raw_byte(b'\r');
        }
        write_raw_byte(byte);
    }
}

impl Write for Com1Writer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            Self::write_byte(b);
        }
        Ok(())
    }
}

pub static SERIAL1: IrqSpinLock<Com1Writer> = IrqSpinLock::new(Com1Writer::new());

#[doc(hidden)]
pub fn _print(args: fmt::Arguments) {
    let _res = SERIAL1.lock().write_fmt(args);
}

/// Lock-free COM1 writer for `#[panic_handler]` and `#DF` (never deadlocks even if [`SERIAL1`] is held).
pub fn serial_panic_write(args: fmt::Arguments) {
    // Force DLAB = 0 (8N1) so writes reach THR even if a fault interrupted UART init.
    com1_write_reg(3, 0x03);
    let mut writer = Com1Writer::new();
    let _res = writer.write_fmt(args);
}

/// Prints to the host through COM1 with IRQs masked.
#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {
        $crate::serial::_print(format_args!($($arg)*));
    };
}

/// Prints to the host through COM1 with IRQs masked, appending a newline.
#[macro_export]
macro_rules! serial_println {
    () => ($crate::serial_print!("\n"));
    ($fmt:expr) => ($crate::serial_print!(concat!($fmt, "\n")));
    ($fmt:expr, $($arg:tt)*) => ($crate::serial_print!(
        concat!($fmt, "\n"), $($arg)*));
}
