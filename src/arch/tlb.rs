//! Deadlock-free synchronous targeted cross-core TLB & PCID shootdowns over Local APIC IPIs.
//!
//! Uses vector [`apic::IPI_TLB_SHOOTDOWN_VECTOR`] (`0x40`) for synchronous targeted
//! TLB/PCID invalidation strictly to cores present in `SHOOTDOWN_PENDING_MASK`, and
//! registers [`apic::IPI_WORK_WAKE_VECTOR`] (`0x41`) to wake halted APs.
//!
//! # Local Flush Matrix (`QA-015`)
//! - `pcide && invpcid`: `INVPCID` type `1` (`SINGLE_CONTEXT`) for targeted PCID flushes,
//!   or type `3` (`ALL_CONTEXTS_EXCLUDING_GLOBALS`) for full flushes.
//! - `pcide && !invpcid` (`CR4.PGE` guaranteed enabled): toggle `CR4.PGE` off and back on
//!   under `IrqSavedGuard` to flush all PCIDs safely on CPUs / 2-core TCG lacking `INVPCID`.
//! - `!pcide`: reload `CR3` (`mov rax, cr3; mov cr3, rax`).
//!
//! # Deadlock Avoidance
//! Any core spinning to acquire `SHOOTDOWN_LOCK` (even with `RFLAGS.IF == 0`) polls
//! [`service_pending_if_needed`] on every iteration. Target cores atomically test-and-clear
//! their own bit in `SHOOTDOWN_PENDING_MASK` under `IrqSavedGuard`, guaranteeing exact-once
//! acks and zero deadlocks under concurrent multi-core shootdowns.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, Ordering};

use crate::arch::IrqSavedGuard;
use crate::arch::acpi::MAX_CPUS;
use crate::arch::apic;
use crate::arch::gdt;
use crate::arch::security;
use crate::arch::smp;
use crate::arch::x86::{Cr4, VirtAddr, invlpg};

const MODE_PAGE: u8 = 0;
const MODE_ALL: u8 = 1;
const MODE_PCID: u8 = 2;

const INVPCID_SINGLE_CONTEXT: u64 = 1;
const INVPCID_ALL_EXCL_GLOBAL: u64 = 3;

#[repr(C, align(16))]
struct InvpcidDescriptor {
    pcid: u64,
    addr: u64,
}

static SHOOTDOWN_LOCK: AtomicBool = AtomicBool::new(false);
static SHOOTDOWN_PENDING_MASK: AtomicU64 = AtomicU64::new(0);
static SHOOTDOWN_MODE: AtomicU8 = AtomicU8::new(MODE_ALL);
static SHOOTDOWN_PCID: AtomicU16 = AtomicU16::new(0);
static SHOOTDOWN_VA: AtomicU64 = AtomicU64::new(0);
static SHOOTDOWN_IPI_COUNT: AtomicU64 = AtomicU64::new(0);
static SHOOTDOWN_TOTAL_ACKS: AtomicU64 = AtomicU64::new(0);

#[inline]
fn invpcid_exec(kind: u64, pcid: u16, addr: u64) {
    let desc = InvpcidDescriptor {
        pcid: u64::from(pcid),
        addr,
    };
    // SAFETY: Caller verified `security::invpcid_enabled()`. `desc` is 16-byte aligned
    // on the stack with a valid architectural `kind` (1 or 3) and 12-bit `pcid`.
    unsafe {
        asm!(
            "invpcid {kind}, [{desc}]",
            kind = in(reg) kind,
            desc = in(reg) core::ptr::from_ref(&desc),
            options(nostack, preserves_flags),
        );
    }
}

#[inline]
fn flush_all_pcids_via_pge_toggle() {
    let _irq = IrqSavedGuard::new();
    let cr4 = security::read_cr4_raw();
    // SAFETY: `CR4.PGE` is guaranteed active whenever `pcide && !invpcid` (`QA-015`).
    // Clearing `CR4.PGE` flushes all TLB entries across all PCIDs.
    unsafe {
        Cr4::write_raw(cr4 & !security::CR4_PGE);
    }
    // SAFETY: Restoring `CR4.PGE` re-enables global kernel mappings after the PCID flush.
    unsafe {
        Cr4::write_raw(cr4 | security::CR4_PGE);
    }
}

#[inline]
fn reload_cr3_flush() {
    // SAFETY: Rewriting the current CR3 with bit 63 clear flushes non-global TLB entries.
    unsafe {
        asm!(
            "mov {tmp}, cr3",
            "mov cr3, {tmp}",
            tmp = out(reg) _,
            options(nostack, preserves_flags),
        );
    }
}

#[inline]
fn flush_local(mode: u8, pcid: u16, va: u64) {
    match mode {
        MODE_PAGE => {
            invlpg(VirtAddr::new(va));
        }
        MODE_PCID => {
            if security::pcide_enabled() {
                if security::invpcid_enabled() {
                    invpcid_exec(INVPCID_SINGLE_CONTEXT, pcid, 0);
                } else {
                    flush_all_pcids_via_pge_toggle();
                }
            } else {
                reload_cr3_flush();
            }
        }
        _ => {
            if security::pcide_enabled() {
                if security::invpcid_enabled() {
                    invpcid_exec(INVPCID_ALL_EXCL_GLOBAL, 0, 0);
                } else {
                    flush_all_pcids_via_pge_toggle();
                }
            } else {
                reload_cr3_flush();
            }
        }
    }
}

/// Flush local TLB and paging-structure caches for a single address-space `pcid`
/// on the executing CPU ONLY (`0` cross-core IPIs, `0` `SHOOTDOWN_IPI_COUNT` increments;
/// `HALOS-MEMORY-SPEC §4.7`, `QA-015`, `QA-020`).
#[inline]
pub fn flush_local_pcid(pcid: u16) {
    flush_local(MODE_PCID, pcid, 0);
}

/// Synchronize a newly booted AP before it publishes itself online (clear its bit
/// in `SHOOTDOWN_PENDING_MASK` if any stale bit was ever set).
pub fn sync_ap_generation(core_id: usize) {
    if core_id < MAX_CPUS {
        SHOOTDOWN_PENDING_MASK.fetch_and(!(1u64 << core_id), Ordering::Release);
    }
}

/// Total number of cross-core TLB shootdown IPI batches initiated since boot.
///
/// Telemetry counter used to prove `0` IPIs during `ConstructAddressSpace`
/// (`X86StagingRoot`) and `<= 1` IPI batch on `DestroyProcess` / `unmap_published_range`.
#[inline]
pub fn shootdown_ipi_count() -> u64 {
    SHOOTDOWN_IPI_COUNT.load(Ordering::Acquire)
}

/// Total remote-core TLB shootdown acknowledgments observed since boot (diagnostic counter).
#[inline]
pub fn total_shootdown_acks() -> u64 {
    SHOOTDOWN_TOTAL_ACKS.load(Ordering::Acquire)
}

/// Service any pending cross-core TLB shootdown request targeting this core.
///
/// Safe to invoke both from the `0x40` IPI handler and inline while spinning with
/// `IF == 0` (e.g., waiting on `SHOOTDOWN_LOCK` or an SMP join barrier).
pub fn service_pending_if_needed() {
    // Fast-path before reading RDTSCP/IA32_TSC_AUX: safe even during early boot
    // (before `gdt::init`) and zero-overhead when no shootdown is in flight.
    let pending = SHOOTDOWN_PENDING_MASK.load(Ordering::Acquire);
    if pending == 0 {
        return;
    }
    let core = gdt::active_core_id();
    if core >= MAX_CPUS || core >= 64 {
        return;
    }
    let bit = 1u64 << core;
    if (pending & bit) == 0 {
        return;
    }

    // Mask local IRQs across check-flush-clear so an asynchronous 0x40 IPI on the
    // same core cannot double-ack the same shootdown bit.
    let _irq = IrqSavedGuard::new();
    if (SHOOTDOWN_PENDING_MASK.load(Ordering::Acquire) & bit) != 0 {
        let mode = SHOOTDOWN_MODE.load(Ordering::Relaxed);
        let pcid = SHOOTDOWN_PCID.load(Ordering::Relaxed);
        let va = SHOOTDOWN_VA.load(Ordering::Relaxed);
        flush_local(mode, pcid, va);
        SHOOTDOWN_TOTAL_ACKS.fetch_add(1, Ordering::Relaxed);
        SHOOTDOWN_PENDING_MASK.fetch_and(!bit, Ordering::Release);
    }
}

/// Execute a synchronous targeted TLB shootdown strictly to `target_mask & online_cpu_mask()`.
///
/// - If `local_bit` is in `target_mask`, flushes locally.
/// - If `remote_mask == 0`, fires **0 IPIs** and returns immediately without acquiring `SHOOTDOWN_LOCK`.
/// - Otherwise sends **1 batched targeted shootdown** strictly to the APIC IDs in `remote_mask`,
///   incrementing [`shootdown_ipi_count`] by 1 and spinning until all target bits clear.
fn execute_targeted_shootdown(mode: u8, pcid: u16, va: u64, target_mask: u64) {
    let my_core = gdt::active_core_id();
    let local_bit = if my_core < 64 { 1u64 << my_core } else { 0 };
    if (target_mask & local_bit) != 0 {
        flush_local(mode, pcid, va);
    }

    let remote_mask = target_mask & smp::online_cpu_mask() & !local_bit;
    if remote_mask == 0 {
        return;
    }

    // Acquire SHOOTDOWN_LOCK without deadlocking even if called with IF == 0:
    // service any in-flight shootdown targeting this core on every spin iteration.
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

    // Recompute against live online_cpu_mask under lock.
    let mut dispatch_mask = target_mask & smp::online_cpu_mask() & !local_bit;
    // Strip any bit whose APIC ID is somehow unrecorded (defensive; every online core has one).
    let mut verified_mask = 0u64;
    let mut scan = dispatch_mask;
    while scan != 0 {
        let cid = scan.trailing_zeros() as usize;
        scan &= scan - 1;
        if gdt::apic_id_for_core(cid).is_some() {
            verified_mask |= 1u64 << cid;
        }
    }
    dispatch_mask = verified_mask;

    if dispatch_mask != 0 {
        SHOOTDOWN_MODE.store(mode, Ordering::Relaxed);
        SHOOTDOWN_PCID.store(pcid, Ordering::Relaxed);
        SHOOTDOWN_VA.store(va, Ordering::Relaxed);
        SHOOTDOWN_PENDING_MASK.store(dispatch_mask, Ordering::Release);
        SHOOTDOWN_IPI_COUNT.fetch_add(1, Ordering::Release);

        let mut iter = dispatch_mask;
        while iter != 0 {
            let cid = iter.trailing_zeros() as usize;
            iter &= iter - 1;
            if let Some(apic_id) = gdt::apic_id_for_core(cid) {
                apic::send_fixed_ipi(apic_id, apic::IPI_TLB_SHOOTDOWN_VECTOR);
            }
        }

        while SHOOTDOWN_PENDING_MASK.load(Ordering::Acquire) != 0 {
            core::hint::spin_loop();
        }
    }

    SHOOTDOWN_LOCK.store(false, Ordering::Release);
}

/// Synchronously shoot down a published address-space `pcid` strictly across
/// `ever_loaded_cpus`:
/// - **0 local flushes and 0 IPIs** when `ever_loaded_cpus == 0`!
/// - Local flush iff `local_cpu` is in `ever_loaded_cpus`.
/// - **At most 1 targeted IPI batch** strictly to `ever_loaded_cpus \ {local_cpu}`.
pub fn shootdown_pcid_targeted(pcid: u16, ever_loaded_cpus: u64) {
    if ever_loaded_cpus == 0 {
        return;
    }
    execute_targeted_shootdown(MODE_PCID, pcid, 0, ever_loaded_cpus);
}

/// Synchronously invalidate a single virtual page `va` across the local core
/// and every other online CPU core.
pub fn shootdown_page(va: u64) {
    execute_targeted_shootdown(MODE_PAGE, 0, va, smp::online_cpu_mask());
}

/// Synchronously flush the entire non-global TLB across the local core
/// and every other online CPU core.
pub fn shootdown_all() {
    execute_targeted_shootdown(MODE_ALL, 0, 0, smp::online_cpu_mask());
}
