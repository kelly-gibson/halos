//! Real x86_64 SMP bring-up: 16-bit Real Mode -> 32-bit Protected Mode ->
//! 64-bit Higher-Half Long Mode AP trampoline, INIT-SIPI-SIPI handshake, and
//! parallel cross-core work dispatch (`run_on_all_aps`).
//!
//! Trampoline layout inside reserved low physical page `0x8000..0x9000`
//! (`SIPI_VECTOR_PAGE = 0x08`):
//! - `0x8000..`: position-independent 16->32->64 trampoline + embedded GDT (<= 2 KiB)
//! - `0x8F00..`: `#[repr(C)]` [`ApMailbox`] populated by BSP before each AP SIPI
//!
//! Temporary `ap_boot_pml4` + 3 low PT frames identity-map `0..2 MiB` solely
//! during trampoline transition and are freed back to `FrameAllocator` once all
//! APs switch `CR3` to `master_pml4`, leaking zero frames and keeping
//! `master_pml4[0]` permanently empty.

use core::arch::{asm, global_asm};
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
use halos_abi::FRAME_SIZE;
use halos_kmem::{FrameAllocator, FrameState, OwnedPhysFrame};

use crate::arch::acpi::{AcpiInfo, MAX_CPUS};
use crate::arch::x86::{PageTable, PageTableFlags, PhysAddr};
use crate::arch::{apic, context, gdt, idt, paging, security, syscall, tlb};
use crate::serial::IrqSpinLock;

/// Physical base address where the 16->32->64 AP trampoline is copied (`0x8000`).
pub const AP_TRAMPOLINE_PHYS: u64 = 0x8000;

/// Startup IPI vector page (`AP_TRAMPOLINE_PHYS >> 12 == 0x08`).
pub const SIPI_VECTOR_PAGE: u8 = 0x08;

const _: () = {
    assert!(((SIPI_VECTOR_PAGE as u64) << 12) == AP_TRAMPOLINE_PHYS);
};

/// Physical address of the [`ApMailbox`] inside the trampoline page (`0x8F00`).
const AP_MAILBOX_PHYS: u64 = 0x8F00;
const MAX_TRAMPOLINE_BYTES: usize = 0x0800; // <= 2 KiB

/// Per-AP guard-bounded stack sizes (in 4 KiB pages, each with an unmapped guard page below).
const AP_BOOT_STACK_PAGES: usize = 8; // 32 KiB (boot / idle / run_on_all_aps)
const AP_KERNEL_STACK_PAGES: usize = 32; // 128 KiB (unified PerCpu.kernel_rsp == TSS.RSP0)
const AP_DF_STACK_PAGES: usize = 4; // 16 KiB (dedicated #DF IST1, distinct from kernel_rsp)
const AP_NMI_MC_STACK_PAGES: usize = 4; // 16 KiB (dedicated NMI/#MC IST2, distinct from kernel_rsp & IST1)

/// Summary of SMP hardware bring-up.
#[derive(Copy, Clone, Debug)]
pub struct SmpInfo {
    pub online_cpus: usize,
    pub discovered_cpus: usize,
}

/// Parameter mailbox at physical `0x8F00` shared between BSP and waking AP.
#[repr(C)]
struct ApMailbox {
    pml4_phys: u64,
    master_cr3_phys: u64,
    stack_top: u64,
    rust_entry: u64,
    core_id: u64,
    apic_id: u64,
    claim_core_id: u64,
}

const _: () = {
    assert!(offset_of!(ApMailbox, pml4_phys) == 0x00);
    assert!(offset_of!(ApMailbox, master_cr3_phys) == 0x08);
    assert!(offset_of!(ApMailbox, stack_top) == 0x10);
    assert!(offset_of!(ApMailbox, rust_entry) == 0x18);
    assert!(offset_of!(ApMailbox, core_id) == 0x20);
    assert!(offset_of!(ApMailbox, apic_id) == 0x28);
    assert!(offset_of!(ApMailbox, claim_core_id) == 0x30);
    assert!(size_of::<ApMailbox>() <= 0x100);
};

struct ApStackTops {
    kernel_rsp: AtomicU64,
    df: AtomicU64,
    nmi_mc: AtomicU64,
}

impl ApStackTops {
    const fn empty() -> Self {
        Self {
            kernel_rsp: AtomicU64::new(0),
            df: AtomicU64::new(0),
            nmi_mc: AtomicU64::new(0),
        }
    }
}

static AP_STACKS: [ApStackTops; MAX_CPUS] = [const { ApStackTops::empty() }; MAX_CPUS];
static AP_ONLINE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
static ONLINE_CPU_MASK: AtomicU64 = AtomicU64::new(1);
static ONLINE_CPU_COUNT: AtomicUsize = AtomicUsize::new(1);
static DISCOVERED_CPU_COUNT: AtomicUsize = AtomicUsize::new(1);
static SMP_BOOT_WINDOW_OPEN: AtomicBool = AtomicBool::new(false);

// Parallel work dispatch barrier state for `run_on_all_aps` (typed `Option<fn(usize)>`, zero `transmute`).
static WORK_BUSY: AtomicBool = AtomicBool::new(false);
static WORK_FN: IrqSpinLock<Option<fn(usize)>> = IrqSpinLock::new(None);
static WORK_GEN: AtomicU64 = AtomicU64::new(0);
static WORK_DONE: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" {
    static _ap_trampoline_start: u8;
    static _ap_trampoline_end: u8;
}

/// Number of CPU cores currently online (always `>= 1` for BSP).
#[inline]
pub fn online_cpu_count() -> usize {
    ONLINE_CPU_COUNT.load(Ordering::Acquire)
}

/// Bitmask of logical CPU cores currently online (bit `i` set iff core `i` is online).
#[inline]
pub fn online_cpu_mask() -> u64 {
    ONLINE_CPU_MASK.load(Ordering::Acquire)
}

/// Total number of CPU cores discovered from ACPI MADT (`1` if ACPI unavailable).
#[inline]
pub fn discovered_cpu_count() -> usize {
    DISCOVERED_CPU_COUNT.load(Ordering::Acquire)
}

/// Returns `true` if logical core `core_id` is online.
#[inline]
pub fn is_cpu_online(core_id: usize) -> bool {
    core_id < MAX_CPUS && AP_ONLINE[core_id].load(Ordering::Acquire)
}

fn alloc_zeroed_frame(phys_alloc: &'static FrameAllocator) -> (OwnedPhysFrame, u64) {
    let Some(frame) = phys_alloc.alloc_frame(FrameState::PageTable) else {
        panic!("out of physical frames during SMP AP bring-up");
    };
    let phys = frame.phys_addr();
    let dst_va = usize::try_from(paging::phys_to_virt(phys)).unwrap_or(0);
    // SAFETY: `frame` is a newly allocated, uniquely owned 4 KiB page-table frame
    // mapped RW+NX in the higher-half physical direct-map.
    unsafe {
        ptr::write_bytes(dst_va as *mut u8, 0, FRAME_SIZE);
    }
    (frame, phys)
}

/// Temporary 4-frame page table hierarchy cloning `master_pml4[256..512]` plus an
/// executable 4 KiB identity mapping of `0..2 MiB` in `PML4[0]` for the AP trampoline.
struct TempApBootTables {
    pml4: OwnedPhysFrame,
    pdpt: OwnedPhysFrame,
    pdir: OwnedPhysFrame,
    ptab: OwnedPhysFrame,
    pml4_phys: u64,
}

impl TempApBootTables {
    fn build(phys_alloc: &'static FrameAllocator, master_cr3_phys: u64) -> Self {
        let (pml4, pml4_phys) = alloc_zeroed_frame(phys_alloc);
        let (pdpt, pdpt_phys) = alloc_zeroed_frame(phys_alloc);
        let (pdir, pdir_phys) = alloc_zeroed_frame(phys_alloc);
        let (ptab, ptab_phys) = alloc_zeroed_frame(phys_alloc);

        assert!(
            pml4_phys < 0xFFFF_F000,
            "ap_boot_pml4 physical address {pml4_phys:#x} must fit in 32-bit CR3 load"
        );

        let master_va = usize::try_from(paging::phys_to_virt(master_cr3_phys)).unwrap_or(0);
        let pml4_va = usize::try_from(paging::phys_to_virt(pml4_phys)).unwrap_or(0);
        let pdpt_va = usize::try_from(paging::phys_to_virt(pdpt_phys)).unwrap_or(0);
        let pdir_va = usize::try_from(paging::phys_to_virt(pdir_phys)).unwrap_or(0);
        let ptab_va = usize::try_from(paging::phys_to_virt(ptab_phys)).unwrap_or(0);

        // SAFETY: `master_cr3_phys` is the initialized, 4 KiB-aligned master kernel PML4.
        let master_tbl = unsafe { &*(master_va as *const PageTable) };
        // SAFETY: `pml4_phys` is a freshly allocated, uniquely owned 4 KiB `PageTable` frame.
        let ap_pml4 = unsafe { &mut *(pml4_va as *mut PageTable) };
        for idx in 256..512 {
            ap_pml4[idx] = master_tbl[idx];
        }

        let rw_exec = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
        ap_pml4[0].set_addr(PhysAddr::new(pdpt_phys), rw_exec);

        // SAFETY: `pdpt_phys` is a freshly allocated, uniquely owned 4 KiB `PageTable` frame.
        let ap_pdpt = unsafe { &mut *(pdpt_va as *mut PageTable) };
        ap_pdpt[0].set_addr(PhysAddr::new(pdir_phys), rw_exec);

        // SAFETY: `pdir_phys` is a freshly allocated, uniquely owned 4 KiB `PageTable` frame.
        let ap_pdir = unsafe { &mut *(pdir_va as *mut PageTable) };
        ap_pdir[0].set_addr(PhysAddr::new(ptab_phys), rw_exec);

        // Identity-map low 0..2 MiB (512 x 4 KiB) so trampoline at 0x8000 and mailbox at 0x8F00 survive paging enable.
        // SAFETY: `ptab_phys` is a freshly allocated, uniquely owned 4 KiB `PageTable` frame.
        let ap_ptab = unsafe { &mut *(ptab_va as *mut PageTable) };
        for i in 0..512usize {
            ap_ptab[i].set_addr(PhysAddr::new((i as u64) * (FRAME_SIZE as u64)), rw_exec);
        }

        Self {
            pml4,
            pdpt,
            pdir,
            ptab,
            pml4_phys,
        }
    }

    fn free_all(self, phys_alloc: &'static FrameAllocator) {
        phys_alloc.free_frame(self.ptab, FrameState::PageTable);
        phys_alloc.free_frame(self.pdir, FrameState::PageTable);
        phys_alloc.free_frame(self.pdpt, FrameState::PageTable);
        phys_alloc.free_frame(self.pml4, FrameState::PageTable);
    }
}

fn wake_single_ap(
    core_id: usize,
    apic_id: u8,
    temp_pml4_phys: u64,
    master_cr3_phys: u64,
    boot_stack_top: u64,
    mailbox_ptr: *mut ApMailbox,
) -> bool {
    AP_ONLINE[core_id].store(false, Ordering::Release);

    // SAFETY: `mailbox_ptr` points to the reserved 4 KiB trampoline page (`0x8F00`)
    // mapped in `PHYS_MAP_BASE`, exclusively written by BSP prior to INIT-SIPI.
    unsafe {
        ptr::write_volatile(
            mailbox_ptr,
            ApMailbox {
                pml4_phys: temp_pml4_phys,
                master_cr3_phys,
                stack_top: boot_stack_top,
                rust_entry: ap_rust_entry as *const () as usize as u64,
                core_id: core_id as u64,
                apic_id: u64::from(apic_id),
                claim_core_id: core_id as u64,
            },
        );
    }
    fence(Ordering::SeqCst);

    // Intel SDM Vol. 3A §8.4.4.1 INIT -> de-assert -> 10 ms -> SIPI -> poll -> optional 2nd SIPI.
    apic::send_init_ipi(apic_id);
    apic::send_init_deassert();
    apic::busy_wait_us(10_000);

    apic::send_sipi(apic_id, SIPI_VECTOR_PAGE);
    let mut online = wait_for_ap_online(core_id, 2_000);

    if !online {
        apic::send_sipi(apic_id, SIPI_VECTOR_PAGE);
        online = wait_for_ap_online(core_id, 500_000);
    }

    if !online {
        // Cancel the mailbox CAS claim slot so a late-waking AP halts before
        // touching `stack_top`, and assert INIT to hold the timed-out AP in reset.
        // SAFETY: `mailbox_ptr` is aligned and points to mapped `ApMailbox` storage in `0x8F00`.
        let claim_ptr = unsafe { ptr::addr_of!((*mailbox_ptr).claim_core_id) }.cast::<AtomicU64>();
        // SAFETY: `claim_core_id` is an 8-byte aligned `u64` accessed atomically by BSP and AP trampoline.
        let prev = unsafe { (*claim_ptr).swap(u64::MAX, Ordering::AcqRel) };
        if prev == u64::MAX {
            online = wait_for_ap_online(core_id, 50_000);
        }
        if !online {
            apic::send_init_ipi(apic_id);
            return false;
        }
    }
    true
}

/// Bring up all discovered Application Processors via INIT-SIPI-SIPI.
///
/// If `acpi_info` is `None` or reports only 1 CPU, falls back gracefully to
/// single-core BSP mode with zero allocations.
#[inline(never)]
pub fn init(acpi_info: Option<&AcpiInfo>, phys_alloc: &'static FrameAllocator) -> SmpInfo {
    AP_ONLINE[0].store(true, Ordering::Release);
    ONLINE_CPU_MASK.store(1, Ordering::Release);
    ONLINE_CPU_COUNT.store(1, Ordering::Release);

    let Some(acpi) = acpi_info else {
        DISCOVERED_CPU_COUNT.store(1, Ordering::Release);
        return SmpInfo {
            online_cpus: 1,
            discovered_cpus: 1,
        };
    };

    let cpu_count = acpi.cpu_count.clamp(1, MAX_CPUS);
    DISCOVERED_CPU_COUNT.store(cpu_count, Ordering::Release);
    if cpu_count <= 1 {
        return SmpInfo {
            online_cpus: 1,
            discovered_cpus: 1,
        };
    }

    // Copy position-independent 16->32->64 trampoline into physical 0x8000.
    let tramp_start = (&raw const _ap_trampoline_start) as usize;
    let tramp_end = (&raw const _ap_trampoline_end) as usize;
    let Some(tramp_len) = tramp_end.checked_sub(tramp_start) else {
        panic!("trampoline bounds");
    };
    assert!(
        tramp_len > 0 && tramp_len <= MAX_TRAMPOLINE_BYTES,
        "AP trampoline size {tramp_len} exceeds {MAX_TRAMPOLINE_BYTES} bytes"
    );

    let dst = usize::try_from(paging::phys_to_virt(AP_TRAMPOLINE_PHYS)).unwrap_or(0) as *mut u8;
    // SAFETY: Reserved 4 KiB low trampoline page `0x8000` is mapped RW in `PHYS_MAP_BASE`.
    unsafe {
        ptr::write_bytes(dst, 0, FRAME_SIZE);
    }
    // SAFETY: `tramp_start..tramp_end` is `.rodata` trampoline code (`<= 2 KiB`), disjoint from `dst`.
    unsafe {
        ptr::copy_nonoverlapping(tramp_start as *const u8, dst, tramp_len);
    }

    // Pre-allocate guard-bounded stacks for every AP inside master_pml4's PML4[416]
    // BEFORE cloning master_pml4[256..512] into ap_boot_pml4.
    let mut boot_stack_tops = [0u64; MAX_CPUS];
    for (core_id, boot_top) in boot_stack_tops.iter_mut().enumerate().take(cpu_count).skip(1) {
        let boot_stack = paging::alloc_guarded_kernel_stack(phys_alloc, AP_BOOT_STACK_PAGES);
        let kernel_stack = paging::alloc_guarded_kernel_stack(phys_alloc, AP_KERNEL_STACK_PAGES);
        let df_stack = paging::alloc_guarded_kernel_stack(phys_alloc, AP_DF_STACK_PAGES);
        let nmi_mc_stack = paging::alloc_guarded_kernel_stack(phys_alloc, AP_NMI_MC_STACK_PAGES);
        let core_u32 = u32::try_from(core_id).unwrap_or(0);
        crate::arch::percpu::by_id(core_id)
            .init_core_poll_stack(paging::CorePollStack::alloc(phys_alloc, core_u32));

        *boot_top = boot_stack.top_va;
        AP_STACKS[core_id]
            .kernel_rsp
            .store(kernel_stack.top_va, Ordering::Relaxed);
        AP_STACKS[core_id]
            .df
            .store(df_stack.top_va, Ordering::Relaxed);
        AP_STACKS[core_id]
            .nmi_mc
            .store(nmi_mc_stack.top_va, Ordering::Relaxed);
    }

    let master_cr3_phys = paging::boot_cr3_phys();
    assert!(master_cr3_phys != 0, "master CR3 must be initialized before SMP");
    let temp_tables = TempApBootTables::build(phys_alloc, master_cr3_phys);
    let mailbox_ptr =
        usize::try_from(paging::phys_to_virt(AP_MAILBOX_PHYS)).unwrap_or(0) as *mut ApMailbox;

    SMP_BOOT_WINDOW_OPEN.store(true, Ordering::Release);

    let mut all_online = true;
    for core_id in 1..cpu_count {
        if !wake_single_ap(
            core_id,
            acpi.apic_ids[core_id],
            temp_tables.pml4_phys,
            master_cr3_phys,
            boot_stack_tops[core_id],
            mailbox_ptr,
        ) {
            all_online = false;
        }
    }

    // Close the SMP bring-up window BEFORE returning or freeing temp tables so
    // any straggler AP cannot mutate ONLINE_CPU_COUNT after `smp::init` returns.
    SMP_BOOT_WINDOW_OPEN.store(false, Ordering::Release);

    // Free temporary ap_boot_pml4 + 3 low PT frames once every woken AP has switched to master CR3.
    if all_online {
        // SAFETY: All APs are online on `master_pml4`; zeroing mailbox storage inside `0x8F00`.
        unsafe {
            ptr::write_bytes(mailbox_ptr.cast::<u8>(), 0, size_of::<ApMailbox>());
        }
        temp_tables.free_all(phys_alloc);
    }

    assert!(
        !paging::is_pml4_entry_present(master_cr3_phys, 0),
        "master PML4[0] must remain permanently empty after SMP bring-up"
    );

    SmpInfo {
        online_cpus: online_cpu_count(),
        discovered_cpus: cpu_count,
    }
}

fn wait_for_ap_online(core_id: usize, timeout_us: u64) -> bool {
    const STEP_US: u64 = 50;
    let mut waited = 0u64;
    while waited < timeout_us {
        if AP_ONLINE[core_id].load(Ordering::Acquire) {
            return true;
        }
        apic::busy_wait_us(STEP_US);
        waited += STEP_US;
    }
    AP_ONLINE[core_id].load(Ordering::Acquire)
}

/// Dispatch `work(core_id)` concurrently on EVERY online AP while the calling core
/// (BSP) executes `work(my_core_id)`, joining all cores on a `Release`/`Acquire`
/// completion barrier before returning.
pub fn run_on_all_aps(work: fn(usize)) {
    let my_core = gdt::active_core_id();
    assert_eq!(my_core, 0, "run_on_all_aps requires BSP caller");
    let online = online_cpu_count();
    if online <= 1 {
        work(my_core);
        return;
    }

    while WORK_BUSY
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        tlb::service_pending_if_needed();
        core::hint::spin_loop();
    }

    WORK_DONE.store(0, Ordering::Relaxed);
    *WORK_FN.lock() = Some(work);
    let next_gen = WORK_GEN.load(Ordering::Relaxed).wrapping_add(1);
    WORK_GEN.store(next_gen, Ordering::Release);

    // Wake all online APs from `hlt` immediately via Fixed IPI vector 0x41.
    apic::send_ipi_all_excluding_self(apic::IPI_WORK_WAKE_VECTOR);

    // Execute work on the calling core in parallel with all APs.
    work(my_core);
    WORK_DONE.fetch_add(1, Ordering::AcqRel);

    // Join all online cores, servicing any pending TLB shootdown even if IF == 0.
    while WORK_DONE.load(Ordering::Acquire) < online {
        tlb::service_pending_if_needed();
        core::hint::spin_loop();
    }

    WORK_BUSY.store(false, Ordering::Release);
}

/// Higher-half 64-bit Rust entry point reached by each Application Processor from
/// `_ap_lm64` with its dedicated guard-bounded kernel stack already active.
extern "C" fn ap_rust_entry(core_id: u64, apic_id: u64, master_cr3_phys: u64) -> ! {
    // 1. Immediately switch CR3 to master_pml4 (dropping temporary PML4[0]).
    // SAFETY: `master_cr3_phys` is the validated higher-half master kernel PML4 mapping
    // this AP's running code and stack in `PML4[256..512]`.
    unsafe {
        paging::write_cr3_phys(master_cr3_phys);
    }

    let cid = usize::try_from(core_id).unwrap_or(MAX_CPUS);
    assert!(cid > 0 && cid < MAX_CPUS, "invalid AP core_id {cid}");

    let kernel_rsp_top = AP_STACKS[cid].kernel_rsp.load(Ordering::Acquire);
    let df_top = AP_STACKS[cid].df.load(Ordering::Acquire);
    let nmi_mc_top = AP_STACKS[cid].nmi_mc.load(Ordering::Acquire);
    let apic_id_u32 = u32::try_from(apic_id).unwrap_or(u32::MAX);

    // 2. Per-AP hardware initialization: FPU/SSE, CPU security hardening (SMEP/SMAP/UMIP/PGE/PCIDE),
    //    GDT/TSS/PerCpu/MSRs (IA32_GS_BASE = &PER_CPU[cid], IA32_TSC_AUX = cid),
    //    shared IDT, SYSCALL MSRs, and Local APIC.
    context::init_fpu();
    let _ap_sec = security::init_ap();
    // SAFETY: Executed once on AP `cid` with guard-bounded higher-half stack tops.
    let sel = unsafe { gdt::init_ap(cid, apic_id_u32, kernel_rsp_top, df_top, nmi_mc_top) };
    idt::init();
    syscall::init(sel);
    let hw_apic_id = apic::enable_ap_lapic();
    assert_eq!(
        hw_apic_id, apic_id_u32,
        "AP {cid} hardware LAPIC ID mismatch"
    );
    assert_eq!(
        crate::arch::percpu::current().core_id as usize,
        cid,
        "AP PerCpu gs:0x00 self_ptr/core_id mismatch"
    );

    // 3. Verify ADR-0001 Release/Acquire visibility of FrameAllocator and core_id().
    let Some(phys_alloc) = paging::phys_frame_allocator() else {
        panic!("AP must observe published FrameAllocator across Release/Acquire edge");
    };
    assert!(
        phys_alloc.frame_count() > 0,
        "AP observed uninitialized FrameAllocator"
    );
    assert_eq!(
        gdt::active_core_id(),
        cid,
        "AP active_core_id() IA32_TSC_AUX mismatch"
    );
    assert_eq!(
        halos_kmem::core_id(),
        cid,
        "AP halos_kmem::core_id() mismatch"
    );

    // 4. Sync TLB shootdown generation and current work generation BEFORE publishing online.
    tlb::sync_ap_generation(cid);
    let mut seen_gen = WORK_GEN.load(Ordering::Acquire);

    // 5. Refuse late online publication if BSP already closed the SMP boot window.
    if !SMP_BOOT_WINDOW_OPEN.load(Ordering::Acquire) {
        loop {
            // SAFETY: Permanently parking a late-waking AP with interrupts disabled.
            unsafe {
                asm!("cli; hlt", options(nostack));
            }
        }
    }
    ONLINE_CPU_MASK.fetch_or(1u64 << cid, Ordering::Release);
    ONLINE_CPU_COUNT.fetch_add(1, Ordering::Release);
    AP_ONLINE[cid].store(true, Ordering::Release);

    // 6. Enter lost-wakeup-free SMP scheduler / work loop (responds immediately to IPI 0x40 & 0x41).
    //    `cli` / `sti; hlt` / `sti` deliberately omit `nomem` so LLVM CANNOT hoist
    //    atomic loads above `cli`.
    loop {
        if crate::kernel::scheduler::is_smp_scheduler_active() {
            crate::kernel::scheduler::ap_join_smp_scheduler();
            continue;
        }

        // SAFETY: Masking IRQs before checking wake/scheduler flags prevents lost wakeups.
        unsafe {
            asm!("cli", options(nostack, preserves_flags));
        }
        if crate::kernel::scheduler::is_smp_scheduler_active() {
            // SAFETY: Re-enabling IRQs before entering the SMP scheduler loop.
            unsafe {
                asm!("sti", options(nostack, preserves_flags));
            }
            continue;
        }
        let current_gen = WORK_GEN.load(Ordering::Acquire);
        if current_gen == seen_gen {
            security::mds_clear_buffers();
            // Atomic interrupt enable + halt (Intel SDM Vol. 2B `STI` one-instruction shadow).
            // SAFETY: Atomically re-enables interrupts and halts until the next IPI.
            unsafe {
                asm!("sti; hlt", options(nostack));
            }
            continue;
        }
        // SAFETY: Re-enabling IRQs before executing the dispatched SMP work closure.
        unsafe {
            asm!("sti", options(nostack, preserves_flags));
        }
        seen_gen = current_gen;

        let work_opt = *WORK_FN.lock();
        if let Some(work) = work_opt {
            work(cid);
        }
        WORK_DONE.fetch_add(1, Ordering::Release);
    }
}

global_asm!(
    r#"
.section .rodata
.balign 16
.global _ap_trampoline_start
.global _ap_trampoline_end
_ap_trampoline_start:

/* ===== Stage 1: 16-bit Real Mode (CS=0x0800, IP=0x0000 -> physical 0x8000) ===== */
.code16
    cli
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax

    /* Load flat 32/64-bit trampoline GDT descriptor (mov bx, imm16 -> lgdt [bx]) */
    .byte 0xbb
    .word 0x8000 + (_ap_gdt_desc - _ap_trampoline_start)
    lgdt [bx]

    /* Enable Protected Mode (CR0.PE = bit 0) */
    mov eax, cr0
    or eax, 1
    mov cr0, eax

    /* Far jump to 32-bit Protected Mode (CS = 0x08) */
    .byte 0x66, 0xea
    .long 0x8000 + (_ap_pm32 - _ap_trampoline_start)
    .word 0x08

/* ===== Stage 2: 32-bit Protected Mode (flat base 0) ===== */
.code32
.balign 8
_ap_pm32:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    /* Enable PAE (CR4.PAE = bit 5) */
    mov eax, cr4
    or eax, (1 << 5)
    mov cr4, eax

    /* Load temporary ap_boot_pml4 physical address from ApMailbox[0x00] (phys 0x8F00) */
    mov ebx, 0x8F00
    mov eax, dword ptr [ebx]
    mov cr3, eax

    /* Enable Long Mode (LME = bit 8) and No-Execute (NXE = bit 11) in IA32_EFER */
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8) | (1 << 11)
    wrmsr

    /* Enable Paging (CR0.PG = bit 31), Write Protect (CR0.WP = bit 16), PE (bit 0) */
    mov eax, cr0
    or eax, 0x80010001
    mov cr0, eax

    /* Far jump to 64-bit Long Mode (CS = 0x18) */
    .byte 0xea
    .long 0x8000 + (_ap_lm64 - _ap_trampoline_start)
    .word 0x18

/* ===== Stage 3: 64-bit Long Mode -> Higher-Half Rust Entry ===== */
.code64
.balign 8
_ap_lm64:
    mov ax, 0x20
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    /* Atomically claim ApMailbox.claim_core_id (0x8F30) via `lock cmpxchg`
     * against u64::MAX BEFORE touching `rsp`. If BSP timed out and cancelled
     * the slot (or a duplicate SIPI raced), halt permanently. */
    mov ebx, 0x8F00
    mov rax, qword ptr [rbx + 0x20]     /* expected: core_id */
    mov rcx, -1                         /* desired: u64::MAX (claimed/cancelled) */
    cmp rax, rcx
    je 1f
    lock cmpxchg qword ptr [rbx + 0x30], rcx
    jne 1f

    mov rsp, qword ptr [rbx + 0x10]     /* stack_top (higher-half PML4[416]) */
    and rsp, -16
    xor rbp, rbp
    mov rdi, rax                        /* arg0: claimed core_id */
    mov rsi, qword ptr [rbx + 0x28]     /* arg1: apic_id */
    mov rdx, qword ptr [rbx + 0x08]     /* arg2: master_cr3_phys */
    mov rax, qword ptr [rbx + 0x18]     /* rust_entry (ap_rust_entry) */
    call rax

1:
    cli
    hlt
    jmp 1b

/* ===== Embedded Trampoline GDT ===== */
.balign 8
_ap_gdt:
    .quad 0x0000000000000000            /* 0x00: null */
    .quad 0x00CF9A000000FFFF            /* 0x08: 32-bit flat code (RX) */
    .quad 0x00CF92000000FFFF            /* 0x10: 32-bit flat data (RW) */
    .quad 0x00AF9A000000FFFF            /* 0x18: 64-bit code (L=1, RX) */
    .quad 0x00CF92000000FFFF            /* 0x20: 64-bit data (RW) */
_ap_gdt_end:

_ap_gdt_desc:
    .word (_ap_gdt_end - _ap_gdt - 1)
    .long 0x8000 + (_ap_gdt - _ap_trampoline_start)

_ap_trampoline_end:
.section .text
"#
);
