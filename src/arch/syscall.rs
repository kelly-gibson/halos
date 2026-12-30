//! Real x86_64 `SYSCALL` MSR bring-up and unified [`crate::arch::context::TrapFrame`]
//! entry trampoline (`SENTINEL-SPEC-v0_6_0.md §5.2`, `ARCH-QA-LOG QA-017`).
//!
//! Register convention:
//! - Selector: `RAX` (`halos_abi::OpSelector`)
//! - Args 0..5: `RDI`, `RSI`, `RDX`, `R10`, `R8`, `R9` (`R10` replaces clobbered `RCX`)
//! - Return: `RAX` = return value, `RDX` = [`halos_abi::SyscallStatus`]
//!
//! `_halos_syscall_entry` unconditionally executes `swapgs` (CPL=3 -> CPL=0),
//! saves user RSP in `gs:0x10` (`PerCpu.user_rsp_scratch`), loads `gs:0x08`
//! (`PerCpu.kernel_rsp`), pushes the exact 176-byte unified `TrapFrame`
//! (`vector = 0x100`), invokes `halos_trap_entry`, and returns to Ring 3
//! via unified canonical `IRETQ` (`_halos_trap_exit`), completely eliminating
//! `SYSRETQ` CVE-2012-0217 and all `ACTIVE_LIVE_SESSION` / `transmute` hacks.

use core::arch::global_asm;
use core::sync::atomic::{AtomicU64, Ordering};
use halos_abi::{SyscallStatus, TraceRecord, WireCodec};
use halos_ipc::AuditRing;
use halos_mem::ValidatedUserSlice;
use crate::arch::gdt::Selectors;
use crate::arch::idt;
use crate::arch::uaccess;
use crate::arch::x86::{Efer, EferFlags, LStar, RFlags, SFMask, Star, VirtAddr};
use crate::serial::IrqSpinLock;

/// Decoded register view over a [`crate::arch::context::TrapFrame`] for `SYSCALL` dispatch.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct SyscallFrame {
    pub selector: u64, // RAX
    pub arg0: u64,     // RDI
    pub arg1: u64,     // RSI
    pub arg2: u64,     // RDX
    pub arg3: u64,     // R10
    pub arg4: u64,     // R8
    pub arg5: u64,     // R9
    pub user_rip: u64, // RIP (saved from RCX)
    pub user_rflags: u64, // RFLAGS (saved from R11)
    pub ret_val: u64,
    pub ret_status: u64,
}

impl SyscallFrame {
    #[inline]
    pub const fn from_trap(tf: &crate::arch::context::TrapFrame) -> Self {
        Self {
            selector: tf.rax,
            arg0: tf.rdi,
            arg1: tf.rsi,
            arg2: tf.rdx,
            arg3: tf.r10,
            arg4: tf.r8,
            arg5: tf.r9,
            user_rip: tf.rip,
            user_rflags: tf.rflags,
            ret_val: 0,
            ret_status: 0,
        }
    }
}

static SYSCALL_COUNT: AtomicU64 = AtomicU64::new(0);
static YIELD_COUNT: AtomicU64 = AtomicU64::new(0);
static KERNEL_TRACE_RING: IrqSpinLock<AuditRing<TraceRecord, 32>> =
    IrqSpinLock::new(AuditRing::new());

/// Program `IA32_EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, and `IA32_FMASK` for x86_64 `SYSCALL`.
pub fn init(selectors: Selectors) {
    // SAFETY: Enabling `SCE` and `NXE` preserves long-mode invariants in Ring 0.
    unsafe {
        Efer::update(|flags| {
            flags.insert(EferFlags::SYSTEM_CALL_EXTENSIONS);
            flags.insert(EferFlags::NO_EXECUTE_ENABLE);
        });
    }
    // SAFETY: `selectors` matches the active HALOS GDT layout verified by `Star::write`.
    unsafe {
        Star::write(
            selectors.user_code,
            selectors.user_data,
            selectors.kernel_code,
            selectors.kernel_data,
        );
    }
    // SAFETY: `_halos_syscall_entry` is the canonical Ring-0 `SYSCALL` trampoline entry point.
    unsafe {
        LStar::write(VirtAddr::new(
            _halos_syscall_entry as *const () as usize as u64,
        ));
    }
    // Clear IF, DF, TF, and AC on syscall entry so Ring-3 can never smuggle AC=1
    // across SYSCALL when hardware SMAP is active.
    // SAFETY: Masking `IF | DF | TF | AC` matches the `_halos_syscall_entry` ABI contract.
    unsafe {
        SFMask::write(
            RFlags::INTERRUPT_FLAG
                | RFlags::DIRECTION_FLAG
                | RFlags::TRAP_FLAG
                | RFlags::ALIGNMENT_CHECK,
        );
    }
}

/// Increment the global hardware `SYSCALL` counter (called by `halos_trap_entry`).
#[inline]
pub fn record_syscall() {
    SYSCALL_COUNT.fetch_add(1, Ordering::AcqRel);
}

/// Total hardware `SYSCALL` instructions dispatched since boot.
#[inline]
pub fn syscall_count() -> u64 {
    SYSCALL_COUNT.load(Ordering::Acquire)
}

/// Increment and return the global `OpSelector::Yield` counter.
#[inline]
pub fn record_yield() -> u64 {
    YIELD_COUNT.fetch_add(1, Ordering::AcqRel) + 1
}

/// Total `OpSelector::Yield` syscalls observed.
#[inline]
pub fn yield_count() -> u64 {
    YIELD_COUNT.load(Ordering::Acquire)
}

/// Record a `TraceRecord` into the global kernel trace ring.
#[inline]
pub fn record_trace(rec: TraceRecord) {
    KERNEL_TRACE_RING.lock().push(rec);
}

/// Snapshot the most recent `TraceRecord` emitted via `OpSelector::Trace`.
#[inline]
pub fn latest_trace_record() -> Option<TraceRecord> {
    KERNEL_TRACE_RING.lock().latest().copied()
}

/// Decode and record a wire-encoded [`TraceRecord`] from a validated Ring-3
/// [`ValidatedUserSlice`] via `PHYS_MAP_BASE` (`OpSelector::Trace`).
pub fn emit_trace_from_frame(
    wire_slice: &ValidatedUserSlice<'_>,
) -> Result<TraceRecord, SyscallStatus> {
    let wire_len = wire_slice.len();
    if wire_len == 0 || wire_len > 64 {
        return Err(SyscallStatus::InvalidArgument);
    }
    let mut wire = [0u8; 64];
    uaccess::copy_from_validated(wire_slice, &mut wire[..wire_len])
        .map_err(|_| SyscallStatus::InvalidArgument)?;
    let mut rec =
        TraceRecord::decode_exact(&wire[..wire_len]).map_err(|_| SyscallStatus::InvalidArgument)?;
    if rec.timestamp == 0 {
        rec.timestamp = idt::read_tsc();
    }
    record_trace(rec);
    Ok(rec)
}

unsafe extern "C" {
    fn _halos_syscall_entry();
}

global_asm!(
    r#"
.section .text
.global _halos_syscall_entry
.type _halos_syscall_entry, @function
.balign 16
_halos_syscall_entry:
    /* Ring 3 -> Ring 0: swap user GS_BASE (0) with IA32_KERNEL_GS_BASE (&PER_CPU[core_id]) */
    swapgs
    /* Save user RSP in PerCpu.user_rsp_scratch (gs:0x10) and load PerCpu.kernel_rsp (gs:0x08) */
    mov gs:[0x10], rsp
    mov rsp, gs:[0x08]

    /* Build exact 176-byte unified TrapFrame (22 qwords -> 16-byte aligned!) */
    push 0x1B                   /* ss = USER_SS_RAW */
    push qword ptr gs:[0x10]    /* rsp = user RSP */
    push r11                    /* rflags (saved by SYSCALL) */
    push 0x23                   /* cs = USER_CS_RAW */
    push rcx                    /* rip (saved by SYSCALL) */
    push 0                      /* error_code = 0 */
    push 0x100                  /* vector = TRAP_VECTOR_SYSCALL */
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    cld
    /* IA32_FMASK already cleared IF, DF, TF, and AC (SMAP safe). */
    mov rdi, rsp
    call halos_trap_entry

    /* Synchronous syscall return passes through unified CPL-aware SWAPGS + VERW + IRETQ */
    jmp _halos_trap_exit
.size _halos_syscall_entry, . - _halos_syscall_entry
"#
);
