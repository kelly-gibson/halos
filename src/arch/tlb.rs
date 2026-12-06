//! Deadlock-free synchronous cross-core TLB shootdown over Local APIC IPIs.
//!
//! Uses vector [`apic::IPI_TLB_SHOOTDOWN_VECTOR`] (`0x40`) for synchronous TLB
//! invalidation across all online cores, and registers the lightweight
//! [`apic::IPI_WORK_WAKE_VECTOR`] (`0x41`) handler to wake halted APs.
//!
//! # Deadlock Avoidance
//! Because Ring-0 kernel paths (syscalls, `IrqSpinLock` callers, or BSP boot tests)
//! may invoke [`shootdown_page`] / [`shootdown_all`] with `RFLAGS.IF == 0`, waiting
//! blindly on a global spinlock with `IF == 0` would deadlock if two cores initiated
//! shootdowns simultaneously. Instead, each core tracks its last serviced shootdown
//! generation in `CORE_LAST_GEN[core_id]`, and any core spinning to acquire
//! `SHOOTDOWN_LOCK` actively polls [`service_pending_if_needed`] (with local `IF`
//! masked only around the per-core generation check/ack), making concurrent
//! multi-core shootdowns 100% deadlock-free and idempotent against late/coalesced IPIs.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use x86_64::VirtAddr;
use x86_64::instructions::tlb as x86_tlb;
use x86_64::structures::idt::InterruptStackFrame;

use crate::arch::IrqSavedGuard;
use crate::arch::acpi::MAX_CPUS;
use crate::arch::apic;
use crate::arch::gdt;
use crate::arch::security;
use crate::arch::smp;

const MODE_PAGE: u8 = 0;
const MODE_ALL: u8 = 1;

static SHOOTDOWN_LOCK: AtomicBool = AtomicBool::new(false);
static SHOOTDOWN_GEN: AtomicU64 = AtomicU64::new(0);
static SHOOTDOWN_MODE: AtomicU8 = AtomicU8::new(MODE_ALL);
static SHOOTDOWN_VA: AtomicU64 = AtomicU64::new(0);
static SHOOTDOWN_ACKS: AtomicUsize = AtomicUsize::new(0);
static SHOOTDOWN_TOTAL_ACKS: AtomicU64 = AtomicU64::new(0);
static CORE_LAST_GEN: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

#[inline]
fn flush_local(mode: u8, va: u64) {
    if mode == MODE_PAGE {
        x86_tlb::flush(VirtAddr::new(va));
    } else {
        x86_tlb::flush_all();
    }
}

/// Synchronize a newly booted AP's `CORE_LAST_GEN` with the current global shootdown
/// generation before it publishes itself online.
pub fn sync_ap_generation(core_id: usize) {
    if core_id < MAX_CPUS {
        let current = SHOOTDOWN_GEN.load(Ordering::Acquire);
        CORE_LAST_GEN[core_id].store(current, Ordering::Relaxed);
    }
}

/// Total remote-core TLB shootdown acknowledgments observed since boot (diagnostic counter).
#[inline]
pub fn total_shootdown_acks() -> u64 {
    SHOOTDOWN_TOTAL_ACKS.load(Ordering::Acquire)
}

/// Service any pending cross-core TLB shootdown request targeting this core if it
/// has not yet been serviced for the current generation.
///
/// Safe to invoke both from the `0x40` IPI handler and inline while spinning with
/// `IF == 0` (e.g., waiting on `SHOOTDOWN_LOCK` or an SMP join barrier).
pub fn service_pending_if_needed() {
    let current_gen = SHOOTDOWN_GEN.load(Ordering::Acquire);
    if current_gen == 0 {
        return;
    }
    let core = gdt::active_core_id();
    if core >= MAX_CPUS || CORE_LAST_GEN[core].load(Ordering::Relaxed) >= current_gen {
        return;
    }

    // Mask local IRQs across the check-flush-ack sequence so an asynchronous
    // 0x40 IPI on the same core cannot double-ack the same generation.
    let _irq = IrqSavedGuard::new();
    let gen_now = SHOOTDOWN_GEN.load(Ordering::Acquire);
    if gen_now != 0 && CORE_LAST_GEN[core].load(Ordering::Relaxed) < gen_now {
        let mode = SHOOTDOWN_MODE.load(Ordering::Acquire);
        let va = SHOOTDOWN_VA.load(Ordering::Acquire);
        flush_local(mode, va);
        CORE_LAST_GEN[core].store(gen_now, Ordering::Relaxed);
        SHOOTDOWN_TOTAL_ACKS.fetch_add(1, Ordering::Relaxed);
        SHOOTDOWN_ACKS.fetch_add(1, Ordering::Release);
    }
}

fn execute_shootdown(mode: u8, va: u64) {
    // Local flush ALWAYS runs on the calling core.
    flush_local(mode, va);

    if smp::online_cpu_count() <= 1 {
        return;
    }

    // Acquire SHOOTDOWN_LOCK without deadlocking even if called with IF == 0:
    // service any in-flight shootdown from another core on every spin iteration.
    let _irq = loop {
        service_pending_if_needed();
        let irq = IrqSavedGuard::new();
        if SHOOTDOWN_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            break irq;
        }
        drop(irq);
        core::hint::spin_loop();
    };

    let online = smp::online_cpu_count();
    if online > 1 {
        let my_core = gdt::active_core_id();
        let mut next_gen = SHOOTDOWN_GEN.load(Ordering::Relaxed).wrapping_add(1);
        if next_gen == 0 {
            next_gen = 1;
        }
        if my_core < MAX_CPUS {
            CORE_LAST_GEN[my_core].store(next_gen, Ordering::Relaxed);
        }

        SHOOTDOWN_MODE.store(mode, Ordering::Relaxed);
        SHOOTDOWN_VA.store(va, Ordering::Relaxed);
        SHOOTDOWN_ACKS.store(0, Ordering::Relaxed);
        SHOOTDOWN_GEN.store(next_gen, Ordering::Release);

        apic::send_ipi_all_excluding_self(apic::IPI_TLB_SHOOTDOWN_VECTOR);

        let expected = online - 1;
        while SHOOTDOWN_ACKS.load(Ordering::Acquire) < expected {
            core::hint::spin_loop();
        }
    }

    SHOOTDOWN_LOCK.store(false, Ordering::Release);
}

/// Synchronously invalidate a single virtual page `va` across the local core
/// and every other online CPU core.
pub fn shootdown_page(va: u64) {
    execute_shootdown(MODE_PAGE, va);
}

/// Synchronously flush the entire non-global TLB (CR3 reload) across the local
/// core and every other online CPU core.
pub fn shootdown_all() {
    execute_shootdown(MODE_ALL, 0);
}

/// IDT handler for [`apic::IPI_TLB_SHOOTDOWN_VECTOR`] (`0x40`).
pub extern "x86-interrupt" fn tlb_shootdown_ipi_handler(stack_frame: InterruptStackFrame) {
    security::clac_on_entry();
    service_pending_if_needed();
    apic::eoi();
    if (stack_frame.code_segment.0 & 0x3) == 3 {
        security::mds_clear_buffers();
    }
}

/// IDT handler for [`apic::IPI_WORK_WAKE_VECTOR`] (`0x41`).
pub extern "x86-interrupt" fn work_wake_ipi_handler(stack_frame: InterruptStackFrame) {
    security::clac_on_entry();
    apic::eoi();
    if (stack_frame.code_segment.0 & 0x3) == 3 {
        security::mds_clear_buffers();
    }
}
