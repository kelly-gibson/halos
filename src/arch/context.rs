//! Unified `#[repr(C)] TrapFrame`, `SavedRegs`, x87/SSE `FXSAVE64`/`FXRSTOR64`,
//! canonical `IRETQ` Ring-3 entry (`return_to_ring3`), and symmetric per-CPU
//! scheduler stack trampolines (`HALOS-DESIGN-OVERVIEW §3.2`, `ARCH-QA-LOG QA-015, QA-017`).
//!
//! All legacy single-core runners (`ActivePreemptSession`, `ActiveLiveSlice`) are
//! permanently deleted: every online CPU (BSP and APs `1..online_cpus`) enters
//! Ring 3 exclusively via [`return_to_ring3`] (sanitized canonical `IRETQ` + `SWAPGS`)
//! and returns to Ring 0 exclusively via unified [`TrapFrame`] (`SYSCALL`, hardware
//! exceptions, LAPIC timer `0x20`, and IPIs `0x40`/`0x41`).

use core::arch::{asm, global_asm};
use core::mem::{align_of, offset_of, size_of};
use core::sync::atomic::{AtomicU32, Ordering};
use halos_abi::USER_SPACE_VA_LIMIT;

use crate::arch::gdt::{USER_CS_RAW, USER_SS_RAW};
use crate::arch::percpu::PerCpu;
use crate::arch::x86::{Cr0, Cr0Flags, Cr4, Cr4Flags, interrupts};

/// Clean Ring-3 `RFLAGS` for preemptive execution (`IF = 1`, reserved bit 1 = `1`).
pub const USER_PREEMPT_RFLAGS: u64 = 0x0202;

/// Privileged / debug / SMAP `RFLAGS` bits unconditionally stripped before any Ring-3 `IRETQ`
/// (`IOPL = 0x3000`, `NT = 0x4000`, `RF = 0x10000`, `VM = 0x20000`, `AC = 0x40000`, `TF = 0x0100`).
pub const FORBIDDEN_USER_RFLAGS_MASK: u64 = 0x3000 | 0x4000 | 0x1_0000 | 0x2_0000 | 0x4_0000 | 0x0100;

/// Synthetic [`TrapFrame::vector`] tag identifying hardware `SYSCALL` entry (`0x100`, disjoint from IDT `0..=0xFF`).
pub const TRAP_VECTOR_SYSCALL: u64 = 0x100;

/// Default architectural `MXCSR_MASK` when CPU reports `0` (Intel SDM Vol. 2A `FXSAVE`).
const DEFAULT_MXCSR_MASK: u32 = 0x0000_FFBF;

/// Hardware-probed `MXCSR_MASK` cached during [`init_fpu`].
static MXCSR_MASK: AtomicU32 = AtomicU32::new(DEFAULT_MXCSR_MASK);

/// Returns the hardware-probed `MXCSR_MASK` used to sanitize `FxSaveArea` before `FXRSTOR64`.
#[inline]
pub fn mxcsr_mask() -> u32 {
    MXCSR_MASK.load(Ordering::Acquire)
}

/// Unified 176-byte (22-qword, 16-byte-aligned) Ring-0 trap frame pushed identically
/// by `_halos_syscall_entry` (`vector = 0x100`) and every IDT stub (`vector = 0..=0xFF`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error_code: u64,
    // Hardware IRETQ frame:
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl TrapFrame {
    /// Returns `true` iff this trap originated from Ring 3 (`CPL == 3`).
    #[inline]
    pub const fn is_from_ring3(&self) -> bool {
        (self.cs & 0x3) == 3
    }

    /// Snapshot the 15 GPRs and hardware `IRETQ` frame into a [`SavedRegs`].
    #[inline]
    pub const fn to_saved_regs(&self) -> SavedRegs {
        SavedRegs {
            r15: self.r15,
            r14: self.r14,
            r13: self.r13,
            r12: self.r12,
            r11: self.r11,
            r10: self.r10,
            r9: self.r9,
            r8: self.r8,
            rbp: self.rbp,
            rdi: self.rdi,
            rsi: self.rsi,
            rdx: self.rdx,
            rcx: self.rcx,
            rbx: self.rbx,
            rax: self.rax,
            rip: self.rip,
            cs: self.cs,
            rflags: self.rflags,
            rsp: self.rsp,
            ss: self.ss,
        }
    }

    /// Enforce Ring-3 segment selectors (`USER_CS_RAW`/`USER_SS_RAW`), strip
    /// privileged/debug/SMAP `RFLAGS` bits, force `USER_PREEMPT_RFLAGS`, and
    /// verify canonical lower-half `RIP < USER_SPACE_VA_LIMIT` and `RSP` (`QA-017` rule 3).
    #[inline]
    #[must_use]
    pub fn sanitize_for_ring3(&mut self) -> bool {
        self.cs = u64::from(USER_CS_RAW);
        self.ss = u64::from(USER_SS_RAW);
        self.rflags = (self.rflags & !FORBIDDEN_USER_RFLAGS_MASK) | USER_PREEMPT_RFLAGS;
        self.rip < (USER_SPACE_VA_LIMIT as u64) && (self.rsp >> 47) == 0
    }

    /// Zero caller-saved kernel scratch registers before a synchronous `SYSCALL`
    /// returns to Ring 3 via unified canonical `IRETQ` (`QA-017` rule 3).
    #[inline]
    pub fn scrub_syscall_caller_saved(&mut self, ret_val: u64, ret_status: u64) {
        self.rax = ret_val;
        self.rdx = ret_status;
        self.rdi = 0;
        self.rsi = 0;
        self.rcx = 0;
        self.r8 = 0;
        self.r9 = 0;
        self.r10 = 0;
        self.r11 = 0;
    }
}

/// Full Ring-3 GPR + hardware `IRETQ` state stored inline inside `LiveProcBody.ctx` (`QA-015`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SavedRegs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    // Hardware IRETQ frame:
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl SavedRegs {
    /// Construct an initial Ring-3 context ready for preemptive execution (`IF = 1`).
    #[inline]
    pub const fn new_user(rip: u64, rsp: u64) -> Self {
        Self {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rbp: 0,
            rdi: 0,
            rsi: 0,
            rdx: 0,
            rcx: 0,
            rbx: 0,
            rax: 0,
            rip,
            cs: USER_CS_RAW as u64,
            rflags: USER_PREEMPT_RFLAGS,
            rsp,
            ss: USER_SS_RAW as u64,
        }
    }

    /// Enforce Ring-3 segment selectors, strip privileged/debug/SMAP `RFLAGS` bits,
    /// ensure `USER_PREEMPT_RFLAGS`, and return `true` iff both `RIP < USER_SPACE_VA_LIMIT`
    /// and `RSP` lie in canonical lower-half user space (`QA-017` rule 3).
    #[inline]
    #[must_use]
    pub fn sanitize_for_ring3(&mut self) -> bool {
        self.cs = u64::from(USER_CS_RAW);
        self.ss = u64::from(USER_SS_RAW);
        self.rflags = (self.rflags & !FORBIDDEN_USER_RFLAGS_MASK) | USER_PREEMPT_RFLAGS;
        self.rip < (USER_SPACE_VA_LIMIT as u64) && (self.rsp >> 47) == 0
    }
}

/// 16-byte-aligned 512-byte x87/MMX/SSE `FXSAVE64` / `FXRSTOR64` save area.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct FxSaveArea(pub [u8; 512]);

impl FxSaveArea {
    /// Initialize a clean architectural x87/SSE state (`FCW = 0x037F`, `MXCSR = 0x1F80`).
    #[inline]
    pub const fn new_clean() -> Self {
        let mut buf = [0u8; 512];
        buf[0] = 0x7F;
        buf[1] = 0x03;
        buf[24] = 0x80;
        buf[25] = 0x1F;
        Self(buf)
    }

    /// Mask `MXCSR` (`buf[24..28]`) against hardware `MXCSR_MASK` so `FXRSTOR64`
    /// can never fault with `#GP` on reserved MXCSR bits.
    #[inline]
    pub fn sanitize(&mut self) {
        let mxcsr = u32::from_le_bytes([self.0[24], self.0[25], self.0[26], self.0[27]]);
        let clean = mxcsr & mxcsr_mask();
        self.0[24..28].copy_from_slice(&clean.to_le_bytes());
    }
}

impl Default for FxSaveArea {
    #[inline]
    fn default() -> Self {
        Self::new_clean()
    }
}

/// Complete saved Ring-3 architectural context stored inline inside single-root
/// `KernelRuntime<ProcessMemory<X86PublishedRoot>, SavedProcessCtx>` (`QA-015`).
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct SavedProcessCtx {
    pub regs: SavedRegs,
    pub fpu: FxSaveArea,
}

impl SavedProcessCtx {
    /// Construct a fresh Ring-3 saved context at `(rip, rsp)` with clean x87/SSE state.
    #[inline]
    pub const fn new_user(rip: u64, rsp: u64) -> Self {
        Self {
            regs: SavedRegs::new_user(rip, rsp),
            fpu: FxSaveArea::new_clean(),
        }
    }
}

impl Default for SavedProcessCtx {
    #[inline]
    fn default() -> Self {
        Self::new_user(0, 0)
    }
}

// Compile-time ABI layout proofs locking Rust structs to assembly offsets.
const _: () = {
    assert!(size_of::<TrapFrame>() == 22 * 8);
    assert!(offset_of!(TrapFrame, r15) == 0x00);
    assert!(offset_of!(TrapFrame, rax) == 0x70);
    assert!(offset_of!(TrapFrame, vector) == 0x78);
    assert!(offset_of!(TrapFrame, error_code) == 0x80);
    assert!(offset_of!(TrapFrame, rip) == 0x88);
    assert!(offset_of!(TrapFrame, cs) == 0x90);
    assert!(offset_of!(TrapFrame, rflags) == 0x98);
    assert!(offset_of!(TrapFrame, rsp) == 0xA0);
    assert!(offset_of!(TrapFrame, ss) == 0xA8);

    assert!(size_of::<SavedRegs>() == 20 * 8);
    assert!(offset_of!(SavedRegs, r15) == 0);
    assert!(offset_of!(SavedRegs, rdi) == 72);
    assert!(offset_of!(SavedRegs, rax) == 112);
    assert!(offset_of!(SavedRegs, rip) == 120);
    assert!(offset_of!(SavedRegs, cs) == 128);
    assert!(offset_of!(SavedRegs, rflags) == 136);
    assert!(offset_of!(SavedRegs, rsp) == 144);
    assert!(offset_of!(SavedRegs, ss) == 152);

    assert!(size_of::<FxSaveArea>() == 512);
    assert!(align_of::<FxSaveArea>() == 16);
    assert!(size_of::<SavedProcessCtx>() == 672);
    assert!(align_of::<SavedProcessCtx>() == 16);
    assert!(offset_of!(SavedProcessCtx, regs) == 0);
    assert!(offset_of!(SavedProcessCtx, fpu) == 160);
};

/// Enable hardware x87/SSE support (`CR0.MP=1`, `CR0.EM=0`, `CR0.TS=0`, `CR4.OSFXSR=1`,
/// `CR4.OSXMMEXCPT=1`) and probe hardware `MXCSR_MASK` via `FXSAVE64`.
    pub fn init_fpu() {
        // SAFETY: Ring-0 CPU bring-up configures x87/SSE control bits in CR0.
        unsafe {
            Cr0::update(|flags| {
                flags.remove(Cr0Flags::EMULATE_COPROCESSOR | Cr0Flags::TASK_SWITCHED);
                flags.insert(Cr0Flags::MONITOR_COPROCESSOR | Cr0Flags::NUMERIC_ERROR);
            });
        }
        // SAFETY: Ring-0 CPU bring-up enables FXSAVE/FXRSTOR and SSE exceptions in CR4.
        unsafe {
            Cr4::update(|flags| {
                flags.insert(Cr4Flags::OSFXSR | Cr4Flags::OSXMMEXCPT_ENABLE);
            });
        }
        // SAFETY: x87/SSE are now enabled above; `fninit` resets x87 FPU state.
        unsafe {
            asm!("fninit", options(nomem, nostack, preserves_flags));
        }

        let mut probe = FxSaveArea([0u8; 512]);
        // SAFETY: CR0/CR4 OSFXSR was enabled above and `probe` is 16-byte aligned.
        unsafe {
            fxsave(&mut probe);
        }
        let hw_mask = u32::from_le_bytes([probe.0[28], probe.0[29], probe.0[30], probe.0[31]]);
        let mask = if hw_mask == 0 {
            DEFAULT_MXCSR_MASK
        } else {
            hw_mask
        };
        MXCSR_MASK.store(mask, Ordering::Release);
    }

/// Save current x87/SSE hardware state into 16-byte-aligned `area`.
///
/// # Safety
/// [`init_fpu`] must have been called prior to invoking `fxsave64`.
#[inline]
pub unsafe fn fxsave(area: &mut FxSaveArea) {
    assert_eq!((area.0.as_ptr() as usize) % 16, 0);
    // SAFETY: Caller guarantees `init_fpu` has run; `area` is 16-byte aligned 512-byte storage.
    unsafe {
        asm!(
            "fxsave64 [{ptr}]",
            ptr = in(reg) area.0.as_mut_ptr(),
            options(nostack, preserves_flags),
        );
    }
}

/// Sanitize `MXCSR` and restore x87/SSE hardware state from 16-byte-aligned `area`.
///
/// # Safety
/// [`init_fpu`] must have been called and `area` must contain valid `FXSAVE64` state.
#[inline]
pub unsafe fn fxrstor(area: &mut FxSaveArea) {
    assert_eq!((area.0.as_ptr() as usize) % 16, 0);
    area.sanitize();
    // SAFETY: Caller guarantees `init_fpu` has run; `area` is 16-byte aligned and MXCSR-sanitized.
    unsafe {
        asm!(
            "fxrstor64 [{ptr}]",
            ptr = in(reg) area.0.as_ptr(),
            options(nostack, preserves_flags),
        );
    }
}

/// Enter Ring 3 via canonical `IRETQ` (`SWAPGS` + optional MDS `VERW` + `IRETQ`),
/// unwinding the local CPU's kernel stack cleanly back to `cpu.kernel_rsp` (`QA-017` rule 3).
///
/// # Safety
/// - Local interrupts MUST be disabled (`IF = 0`).
/// - Caller MUST have already entered the target process's `PublishedRoot` (`CR3`),
///   restored its FPU state (`fxrstor`), verified `regs.sanitize_for_ring3() == true`,
///   and staged `regs` into `cpu.staging_regs` (static `.bss`, disjoint from `kernel_rsp`).
#[inline]
pub unsafe fn return_to_ring3(cpu: &'static PerCpu, regs: &SavedRegs) -> ! {
    assert!(
        !interrupts::are_enabled(),
        "return_to_ring3 requires IF=0"
    );
    let staging_ptr = cpu.stage_regs_for_iret(regs);
    // SAFETY: Caller guarantees IF=0, target user CR3 & FPU loaded, sanitized Ring-3 `regs`,
    // and `staging_ptr` lives in static `.bss` disjoint from `cpu.kernel_rsp`.
    unsafe {
        _halos_return_to_ring3(staging_ptr, cpu.kernel_rsp);
    }
}

/// Save caller callee-saved registers on the caller's stack (BSP boot stack or AP boot stack),
/// record the saved RSP in `cpu.sched_caller_rsp`, switch to `cpu.kernel_rsp`, and run `entry(cpu)`.
/// Returns cleanly when `entry` invokes [`exit_scheduler_loop`].
///
/// # Safety
/// Must be called on `cpu` with interrupts disabled (`IF = 0`) and `cpu.in_scheduler == false`.
#[inline]
pub unsafe fn enter_scheduler_loop(cpu: &'static PerCpu, entry: extern "C" fn(*const ()) -> !) {
    assert!(
        !interrupts::are_enabled(),
        "enter_scheduler_loop requires IF=0"
    );
    let caller_rsp_slot = cpu.sched_caller_rsp.as_ptr();
    // SAFETY: Caller guarantees IF=0, single entry on `cpu`, valid `cpu.kernel_rsp`, and
    // `'static` `cpu` / `caller_rsp_slot`.
    unsafe {
        _halos_enter_scheduler_loop(
            core::ptr::from_ref::<PerCpu>(cpu).cast::<()>(),
            cpu.kernel_rsp,
            entry,
            caller_rsp_slot,
        );
    }
}

/// Reset `RSP` cleanly to `cpu.kernel_rsp` and re-enter `entry(cpu)` (used from
/// `halos_trap_entry` on reschedule, timer preemption, or Ring-3 fault so Ring-0
/// stack frames never accumulate across context switches).
///
/// # Safety
/// Must be called on `cpu` with `IF = 0` and `CR3 = master_pml4`.
#[inline]
pub unsafe fn jump_to_scheduler_loop(
    cpu: &'static PerCpu,
    entry: extern "C" fn(*const ()) -> !,
) -> ! {
    assert!(
        !interrupts::are_enabled(),
        "jump_to_scheduler_loop requires IF=0"
    );
    // SAFETY: Caller guarantees IF=0, `CR3 = master_pml4`, and valid `'static` `cpu` + `kernel_rsp`.
    unsafe {
        _halos_jump_to_scheduler_loop(
            core::ptr::from_ref::<PerCpu>(cpu).cast::<()>(),
            cpu.kernel_rsp,
            entry,
        );
    }
}

/// Restore the caller stack saved by [`enter_scheduler_loop`] and return cleanly
/// to the BSP or AP caller (`run_init_system`, `kernel_test`, or `ap_rust_entry`).
///
/// # Safety
/// `saved_caller_rsp` MUST be the exact non-zero RSP recorded by an active
/// [`enter_scheduler_loop`] on this CPU, with `IF = 0` and `CR3 = master_pml4`.
#[inline]
pub unsafe fn exit_scheduler_loop(saved_caller_rsp: u64) -> ! {
    assert!(
        saved_caller_rsp != 0,
        "exit_scheduler_loop called without saved caller RSP"
    );
    assert!(
        !interrupts::are_enabled(),
        "exit_scheduler_loop requires IF=0"
    );
    // SAFETY: Caller guarantees `saved_caller_rsp` came from an active `enter_scheduler_loop`
    // on this CPU with IF=0 and `CR3 = master_pml4`.
    unsafe {
        _halos_exit_scheduler_loop(saved_caller_rsp);
    }
}

unsafe extern "C" {
    fn _halos_return_to_ring3(regs: *const SavedRegs, kernel_rsp_top: u64) -> !;
    fn _halos_enter_scheduler_loop(
        cpu: *const (),
        kernel_rsp_top: u64,
        entry: extern "C" fn(*const ()) -> !,
        caller_rsp_slot: *mut u64,
    );
    fn _halos_jump_to_scheduler_loop(
        cpu: *const (),
        kernel_rsp_top: u64,
        entry: extern "C" fn(*const ()) -> !,
    ) -> !;
    fn _halos_exit_scheduler_loop(saved_caller_rsp: u64) -> !;
}

global_asm!(
    r#"
.section .text

/*
 * _halos_return_to_ring3(rdi = *const SavedRegs in static .bss PerCpu, rsi = kernel_rsp_top) -> !
 * Resets RSP to kernel_rsp_top, builds canonical hardware Ring-3 IRETQ frame,
 * restores all 15 GPRs, clears MDS buffers if enabled, executes SWAPGS (Ring 0 -> Ring 3),
 * and returns to CPL=3 via IRETQ (IF=1).
 */
.global _halos_return_to_ring3
.type _halos_return_to_ring3, @function
.balign 16
_halos_return_to_ring3:
    mov rsp, rsi
    push qword ptr [rdi + 152]      /* ss = USER_SS_RAW (0x1B) */
    push qword ptr [rdi + 144]      /* rsp = canonical user RSP */
    push qword ptr [rdi + 136]      /* rflags = sanitized USER_PREEMPT_RFLAGS */
    push qword ptr [rdi + 128]      /* cs = USER_CS_RAW (0x23) */
    push qword ptr [rdi + 120]      /* rip = canonical user RIP */
    mov r15, [rdi +   0]
    mov r14, [rdi +   8]
    mov r13, [rdi +  16]
    mov r12, [rdi +  24]
    mov r11, [rdi +  32]
    mov r10, [rdi +  40]
    mov r9,  [rdi +  48]
    mov r8,  [rdi +  56]
    mov rbp, [rdi +  64]
    mov rsi, [rdi +  80]
    mov rdx, [rdi +  88]
    mov rcx, [rdi +  96]
    mov rbx, [rdi + 104]
    mov rax, [rdi + 112]
    mov rdi, [rdi +  72]
    cmp qword ptr [rip + HALOS_MD_CLEAR_ENABLED], 0
    je 1f
    verw word ptr [rip + HALOS_MDS_VERW_SELECTOR]
1:
    swapgs
    iretq
.size _halos_return_to_ring3, . - _halos_return_to_ring3

/*
 * _halos_enter_scheduler_loop(rdi = cpu, rsi = kernel_rsp_top, rdx = entry, rcx = caller_rsp_slot)
 */
.global _halos_enter_scheduler_loop
.type _halos_enter_scheduler_loop, @function
.balign 16
_halos_enter_scheduler_loop:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    mov [rcx], rsp
    mov rsp, rsi
    xor rbp, rbp
    call rdx
    ud2
.size _halos_enter_scheduler_loop, . - _halos_enter_scheduler_loop

/*
 * _halos_jump_to_scheduler_loop(rdi = cpu, rsi = kernel_rsp_top, rdx = entry) -> !
 */
.global _halos_jump_to_scheduler_loop
.type _halos_jump_to_scheduler_loop, @function
.balign 16
_halos_jump_to_scheduler_loop:
    mov rsp, rsi
    xor rbp, rbp
    call rdx
    ud2
.size _halos_jump_to_scheduler_loop, . - _halos_jump_to_scheduler_loop

/*
 * _halos_exit_scheduler_loop(rdi = saved_caller_rsp) -> !
 */
.global _halos_exit_scheduler_loop
.type _halos_exit_scheduler_loop, @function
.balign 16
_halos_exit_scheduler_loop:
    mov rsp, rdi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.size _halos_exit_scheduler_loop, . - _halos_exit_scheduler_loop
"#
);
