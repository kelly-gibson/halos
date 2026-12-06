//! Real x86_64 `SYSCALL` / `SYSRETQ` MSR bring-up, register-ABI trampoline,
//! kernel syscall dispatcher (`SENTINEL-SPEC v0.5.0 §5.3.1`), and Ring-3 entry trampoline.
//!
//! Register convention (`SENTINEL-SPEC §5.3.1`):
//! - Selector: `RAX` (`halos_abi::OpSelector`)
//! - Args 0..5: `RDI`, `RSI`, `RDX`, `R10`, `R8`, `R9` (`R10` replaces clobbered `RCX`)
//! - Return: `RAX` = return value, `RDX` = [`halos_abi::SyscallStatus`]

use core::arch::global_asm;
use core::sync::atomic::{AtomicU64, Ordering};
use halos_abi::{
    CapPair, Capability, DomainId, Epoch, FaultKind, FaultNotification, OpSelector, ProcessId,
    RecvMode, SyscallStatus, TraceLevel, TraceRecord,
};
use halos_cap::CapClass;
use halos_ipc::{AuditRing, ProcessSnapshot};
use x86_64::registers::model_specific::{Efer, EferFlags, LStar, SFMask, Star};
use x86_64::registers::rflags::RFlags;

use crate::arch::gdt::Selectors;
use crate::arch::idt::{self, ArmedExecContext, HardwareFaultRecord};
use crate::kernel::KernelCoordinator;
use crate::kernel::ipc_bridge::SyscallSessionOps;
use crate::serial::IrqSpinLock;

/// Callee-saved GPRs and user `RSP` pushed immediately above [`SyscallFrame`] by `_halos_syscall_entry`.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct SyscallCalleeSaved {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub user_rsp: u64,
}

/// Register frame saved by `_halos_syscall_entry` on the kernel syscall stack.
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
    pub user_rip: u64, // RCX (saved by SYSCALL)
    pub user_rflags: u64, // R11 (saved by SYSCALL)
    pub ret_val: u64,  // written back to RAX
    pub ret_status: u64, // written back to RDX
}

static SYSCALL_COUNT: AtomicU64 = AtomicU64::new(0);
static YIELD_COUNT: AtomicU64 = AtomicU64::new(0);
static PENDING_FAULT_DOMAIN: AtomicU64 = AtomicU64::new(0);
static LAST_CAP_PAIR: IrqSpinLock<Option<CapPair>> = IrqSpinLock::new(None);
static KERNEL_TRACE_RING: IrqSpinLock<AuditRing<TraceRecord, 32>> =
    IrqSpinLock::new(AuditRing::new());

/// Program `IA32_EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, and `IA32_FMASK` for x86_64 `SYSCALL`/`SYSRETQ`.
pub fn init(selectors: Selectors) {
    unsafe {
        Efer::update(|flags| {
            flags.insert(EferFlags::SYSTEM_CALL_EXTENSIONS);
            flags.insert(EferFlags::NO_EXECUTE_ENABLE);
        });
        Star::write(
            selectors.user_code,
            selectors.user_data,
            selectors.kernel_code,
            selectors.kernel_data,
        )
        .expect("GDT selector order must satisfy IA32_STAR layout");
        LStar::write(x86_64::VirtAddr::new(
            _halos_syscall_entry as *const () as usize as u64,
        ));
        // Clear IF, DF, TF, and AC on syscall entry so Ring-3 can never smuggle AC=1
        // across SYSCALL when hardware SMAP is active.
        SFMask::write(
            RFlags::INTERRUPT_FLAG
                | RFlags::DIRECTION_FLAG
                | RFlags::TRAP_FLAG
                | RFlags::ALIGNMENT_CHECK,
        );
    }
}

/// Total hardware `SYSCALL` instructions dispatched since boot.
pub fn syscall_count() -> u64 {
    SYSCALL_COUNT.load(Ordering::Acquire)
}

/// Total `OpSelector::Yield` syscalls observed.
pub fn yield_count() -> u64 {
    YIELD_COUNT.load(Ordering::Acquire)
}

/// Snapshot the most recent `TraceRecord` emitted via `OpSelector::Trace`.
pub fn latest_trace_record() -> Option<TraceRecord> {
    KERNEL_TRACE_RING.lock().latest().copied()
}

/// Last `CapPair` observed across `OpSelector::CapInvoke` (proves `(lo, hi)` register-pair marshalling).
pub fn last_cap_pair() -> Option<CapPair> {
    *LAST_CAP_PAIR.lock()
}

/// Privileged kernel handler backing `OpSelector::QueryProcessTable`, gated on
/// a validated `CAP_OBSERVE` authority capability (`SENTINEL §5.2, §6.3`).
pub fn dispatch_query_process_table<const MAX_PROCS: usize>(
    coord: &KernelCoordinator<MAX_PROCS>,
    observe_cap: Capability,
    expected_subject: u64,
    live_epoch: Epoch,
    out: &mut [ProcessSnapshot],
) -> (usize, SyscallStatus) {
    match coord.runtime().authority().validate_authority(
        observe_cap,
        expected_subject,
        live_epoch,
        CapClass::OBSERVE,
    ) {
        Ok(_) => (coord.query_process_table(out), SyscallStatus::Ok),
        Err(err) => (0, err.to_syscall_status()),
    }
}

struct LiveSessionPtr(*mut (dyn SyscallSessionOps + 'static));

// SAFETY: Accessed strictly on BSP under `IrqSpinLock` with interrupts masked.
unsafe impl Send for LiveSessionPtr {}

static ACTIVE_LIVE_SESSION: IrqSpinLock<Option<LiveSessionPtr>> = IrqSpinLock::new(None);

/// RAII guard detaching the active [`SyscallSessionOps`] bridge on drop.
pub struct LiveSessionGuard {
    _private: (),
}

impl Drop for LiveSessionGuard {
    fn drop(&mut self) {
        *ACTIVE_LIVE_SESSION.lock() = None;
    }
}

/// Attach a live [`SyscallSessionOps`] implementation to `halos_syscall_dispatch`
/// for the lifetime of the returned [`LiveSessionGuard`].
///
/// # Safety
/// The caller must drop the returned [`LiveSessionGuard`] before `session` is
/// moved or dropped, and must not concurrently mutate `session` while Ring-3
/// syscalls can fire.
pub unsafe fn attach_live_session(session: &mut dyn SyscallSessionOps) -> LiveSessionGuard {
    let raw: *mut dyn SyscallSessionOps = session;
    // SAFETY: Lifetime erased strictly for the scope guarded by `LiveSessionGuard`.
    let erased: *mut (dyn SyscallSessionOps + 'static) = unsafe { core::mem::transmute(raw) };
    let mut guard = ACTIVE_LIVE_SESSION.lock();
    assert!(guard.is_none(), "nested LiveKernelSession attach unsupported");
    *guard = Some(LiveSessionPtr(erased));
    LiveSessionGuard { _private: () }
}

/// Record a `TraceRecord` into the global kernel trace ring.
#[inline]
pub fn record_trace(rec: TraceRecord) {
    KERNEL_TRACE_RING.lock().push(rec);
}

/// Construct and push a [`TraceRecord`] from an `OpSelector::Trace` syscall frame,
/// returning the emitted `event_id`.
#[inline]
pub fn emit_trace_from_frame(frame: &SyscallFrame) -> u32 {
    let event_id = frame.arg0 as u32;
    let level = TraceLevel::from_u32(frame.arg1 as u32).unwrap_or(TraceLevel::Info);
    let ts = idt::read_tsc();
    let rec = TraceRecord::new(
        event_id,
        level,
        ts,
        &[frame.arg2, frame.arg3, frame.arg4, frame.arg5],
    );
    record_trace(rec);
    event_id
}

/// Increment and return the global `OpSelector::Yield` counter.
#[inline]
pub fn record_yield() -> u64 {
    YIELD_COUNT.fetch_add(1, Ordering::AcqRel) + 1
}

/// Rust syscall dispatcher invoked by `_halos_syscall_entry` (`SENTINEL-SPEC §5.3.1`).
///
/// Returns `0` for normal `SYSRETQ` return to Ring 3, or `1` when cooperative
/// rescheduling exits directly to the live multi-process Ring-0 scheduler loop
/// (with `frame.ret_val = exit_rip` and `frame.ret_status = exit_rsp`).
#[unsafe(no_mangle)]
pub extern "C" fn halos_syscall_dispatch(
    frame: &mut SyscallFrame,
    saved: &SyscallCalleeSaved,
) -> u64 {
    SYSCALL_COUNT.fetch_add(1, Ordering::AcqRel);

    {
        let mut active = ACTIVE_LIVE_SESSION.lock();
        if let Some(ptr) = active.as_mut() {
            // SAFETY: Guarded by `LiveSessionGuard` and `IrqSpinLock` (IF=0 on SYSCALL).
            let session = unsafe { &mut *ptr.0 };
            let reschedule = session.dispatch_syscall(frame);
            if reschedule
                && let Some((exit_rip, exit_rsp)) =
                    crate::arch::context::live_slice_try_syscall_exit(frame, saved)
            {
                frame.ret_val = exit_rip;
                frame.ret_status = exit_rsp;
                return 1;
            }
            return 0;
        }
    }

    let Some(selector) = OpSelector::from_u64(frame.selector) else {
        frame.ret_val = 0;
        frame.ret_status = SyscallStatus::InvalidSelector as u64;
        return 0;
    };

    match selector {
        OpSelector::Trace => {
            let event_id = emit_trace_from_frame(frame);
            frame.ret_val = event_id as u64;
            frame.ret_status = SyscallStatus::Ok as u64;
        }
        OpSelector::Yield => {
            let n = YIELD_COUNT.fetch_add(1, Ordering::AcqRel) + 1;
            frame.ret_val = n;
            frame.ret_status = SyscallStatus::Ok as u64;
        }
        OpSelector::CapInvoke => {
            // SENTINEL §5.3.1: demonstrate register-pair Capability marshalling (R10=lo, R8=hi)
            // alongside CSpace slot index (RDI) and sub-selector (RSI).
            let slot = frame.arg0;
            let sub_sel = frame.arg1;
            let pair = CapPair {
                lo: frame.arg3, // R10 (4th arg, substitutes for clobbered RCX)
                hi: frame.arg4, // R8  (5th arg)
            };
            let cap = Capability::from_reg_pair(pair);
            *LAST_CAP_PAIR.lock() = Some(cap.to_reg_pair());
            frame.ret_val = (slot << 32) | (sub_sel & 0xFFFF_FFFF);
            frame.ret_status = SyscallStatus::Ok as u64;
        }
        OpSelector::EndpointRecv => {
            // Validate single blocking/non-blocking mode flag in RSI (`SENTINEL §5.3.1`).
            match RecvMode::from_u64(frame.arg1) {
                Some(RecvMode::NonBlocking) => {
                    frame.ret_val = 0;
                    frame.ret_status = SyscallStatus::WouldBlock as u64;
                }
                Some(RecvMode::Blocking) => {
                    frame.ret_val = 0;
                    frame.ret_status = SyscallStatus::NotFound as u64;
                }
                None => {
                    frame.ret_val = 0;
                    frame.ret_status = SyscallStatus::InvalidArgument as u64;
                }
            }
        }
        OpSelector::EndpointSend => {
            frame.ret_val = 0;
            frame.ret_status = SyscallStatus::NotFound as u64;
        }
        // Privileged Sentinel-Core primitives (including `QueryProcessTable`, which
        // requires a validated `CAP_OBSERVE` authority capability) require Ring-0/CAP_CONSTRUCT/CAP_OBSERVE gate.
        s if s.is_privileged() => {
            frame.ret_val = 0;
            frame.ret_status = SyscallStatus::PermissionDenied as u64;
        }
        _ => {
            frame.ret_val = 0;
            frame.ret_status = SyscallStatus::InvalidSelector as u64;
        }
    }
    0
}

/// Arm the IDT fault bridge, switch `CR3` to `user_cr3`, drop to Ring 3 via `IRETQ`
/// at `(user_rip, user_rsp)`, and return the captured [`HardwareFaultRecord`] once
/// Ring 3 triggers a hardware fault (`#PF`, `#UD`, `#GP`).
///
/// # Safety
/// - `user_cr3` must be a valid PML4 physical address that maps the higher-half kernel
///   entries (`PML4[256..512]`) and the user code/stack pages (`USER_ACCESSIBLE`).
/// - `user_rip` and `user_rsp` must point to mapped Ring-3 code/stack that eventually
///   faults (e.g., `ud2` or guard-page access).
pub unsafe fn run_ring3_until_fault(
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainId,
    user_cr3: u64,
    kernel_cr3: u64,
    user_rip: u64,
    user_rsp: u64,
) -> Option<HardwareFaultRecord> {
    if (user_rip >> 47) != 0 || (user_rsp >> 47) != 0 {
        return Some(HardwareFaultRecord {
            notification: FaultNotification {
                pid,
                epoch,
                fault: FaultKind::CapabilityViolation,
                instruction_pointer: user_rip,
                timestamp: idt::read_tsc(),
            },
            cr2: 0,
            error_code: 0,
            from_ring3: true,
        });
    }
    PENDING_FAULT_DOMAIN.store(domain.0, Ordering::Release);
    unsafe {
        _halos_enter_ring3_catch_fault(
            pid.0,
            epoch.0,
            user_cr3,
            kernel_cr3,
            user_rip,
            user_rsp,
        );
    }
    idt::take_last_fault()
}

/// Helper invoked by `_halos_enter_ring3_catch_fault` right before switching `CR3` and `IRETQ`.
#[unsafe(no_mangle)]
extern "C" fn halos_arm_ring3_fault_ctx(
    pid_raw: u64,
    epoch_raw: u64,
    recover_rip: u64,
    recover_rsp: u64,
    kernel_cr3: u64,
) {
    let domain = DomainId(PENDING_FAULT_DOMAIN.swap(0, Ordering::AcqRel));
    idt::arm_exec_context(ArmedExecContext {
        pid: ProcessId(pid_raw),
        epoch: Epoch(epoch_raw),
        domain,
        recover_rip,
        recover_rsp,
        kernel_cr3,
    });
}

unsafe extern "C" {
    fn _halos_syscall_entry();
    fn _halos_enter_ring3_catch_fault(
        pid_raw: u64,
        epoch_raw: u64,
        user_cr3: u64,
        kernel_cr3: u64,
        user_rip: u64,
        user_rsp: u64,
    );
}

global_asm!(
    r#"
.section .text
.global _halos_syscall_entry
.balign 16
_halos_syscall_entry:
    /* Swap user GS_BASE (0) with kernel IA32_KERNEL_GS_BASE (&BSP_PER_CPU) */
    swapgs
    /* Save user RSP in BSP_PER_CPU.user_rsp_scratch (offset 8) and load kernel syscall RSP (offset 0) */
    mov gs:[8], rsp
    mov rsp, gs:[0]

    /* Save callee-saved registers + user RSP so Rust dispatch preserves full Ring-3 context */
    push qword ptr gs:[8]   /* saved user RSP */
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    /* Allocate 11-qword SyscallFrame (88 bytes -> sub 104 after 7 pushes = 160B, 16-byte aligned!) */
    sub rsp, 104
    mov [rsp +  0], rax     /* selector */
    mov [rsp +  8], rdi     /* arg0 */
    mov [rsp + 16], rsi     /* arg1 */
    mov [rsp + 24], rdx     /* arg2 */
    mov [rsp + 32], r10     /* arg3 (replaces clobbered RCX) */
    mov [rsp + 40], r8      /* arg4 */
    mov [rsp + 48], r9      /* arg5 */
    mov [rsp + 56], rcx     /* user_rip */
    mov [rsp + 64], r11     /* user_rflags */
    mov qword ptr [rsp + 72], 0 /* ret_val */
    mov qword ptr [rsp + 80], 0 /* ret_status */

    mov rdi, rsp
    lea rsi, [rsp + 104]
    call halos_syscall_dispatch
    test rax, rax
    jnz .Lsyscall_reschedule_exit

    /* Load SENTINEL §5.3.1 return pair (RAX = ret_val, RDX = ret_status) and restore RCX/R11 */
    mov rax, [rsp + 72]
    mov rdx, [rsp + 80]
    mov rcx, [rsp + 56]
    mov r11, [rsp + 64]
    add rsp, 104

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx

    /* Zero caller-saved kernel scratch registers before returning to Ring 3 */
    xor edi, edi
    xor esi, esi
    xor r8d, r8d
    xor r9d, r9d

    /* Guard SYSRETQ against non-canonical RCX (CVE-2012-0217): must be < 0x0000_8000_0000_0000 */
    mov r10, rcx
    shr r10, 47
    test r10, r10
    jnz .Lsysret_non_canonical

    xor r10d, r10d

    /* MDS mitigation: clear microarchitectural CPU buffers on kernel RSP before restoring user RSP */
    cmp qword ptr [rip + HALOS_MD_CLEAR_ENABLED], 0
    je 4f
    verw word ptr [rip + HALOS_MDS_VERW_SELECTOR]
4:
    pop rsp                 /* restore user RSP directly */
    /* Restore user GS_BASE and return to Ring 3 */
    swapgs
    sysretq

.Lsysret_non_canonical:
    /* Build Ring-3 IRETQ frame on kernel stack so any #GP on non-canonical RCX faults on kernel RSP */
    pop r10                 /* user RSP */
    and r11, -0x7001        /* strip IOPL (0x3000) and NT (0x4000) before IRETQ */
    push 0x1B               /* USER_SS */
    push r10                /* user RSP */
    push r11                /* user RFLAGS */
    push 0x23               /* USER_CS */
    push rcx                /* user RIP */
    xor r10d, r10d
    cmp qword ptr [rip + HALOS_MD_CLEAR_ENABLED], 0
    je 5f
    verw word ptr [rip + HALOS_MDS_VERW_SELECTOR]
5:
    swapgs
    iretq

.Lsyscall_reschedule_exit:
    /* Cooperative reschedule exit into Ring-0 live scheduler loop (IF=0, CR3=kernel_cr3). */
    mov rcx, [rsp + 72]     /* exit_rip */
    mov rsp, [rsp + 80]     /* exit_rsp */
    swapgs                  /* restore GS_BASE = 0, KERNEL_GS_BASE = &BSP_PER_CPU */
    jmp rcx

/*
 * _halos_enter_ring3_catch_fault(
 *   rdi = pid_raw,
 *   rsi = epoch_raw,
 *   rdx = user_cr3,
 *   rcx = kernel_cr3,
 *   r8  = user_rip,
 *   r9  = user_rsp
 * )
 *
 * Saves callee-saved registers, arms the IDT fault bridge with recovery target
 * `.Lring3_fault_recovered` and current RSP, switches CR3 to user_cr3, and
 * enters Ring 3 via IRETQ. When Ring 3 faults, the IDT handler restores
 * kernel_cr3 and redirects IRETQ straight to `.Lring3_fault_recovered`.
 */
.global _halos_enter_ring3_catch_fault
.balign 16
_halos_enter_ring3_catch_fault:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    /* Preserve arguments across helper call */
    mov r12, rdx            /* user_cr3 */
    mov r13, r8             /* user_rip */
    mov r14, r9             /* user_rsp */
    mov r15, rcx            /* kernel_cr3 */

    /* halos_arm_ring3_fault_ctx(rdi=pid, rsi=epoch, rdx=recover_rip, rcx=recover_rsp, r8=kernel_cr3) */
    lea rdx, [rip + .Lring3_fault_recovered]
    mov rcx, rsp
    mov r8, r15
    /* Align stack before call if needed: 6 pushes + return addr = 7 qwords -> sub 8 aligns to 16 */
    sub rsp, 8
    call halos_arm_ring3_fault_ctx
    add rsp, 8

    /* Switch to the process's real hardware 4-level PML4 */
    mov cr3, r12

    /* Build hardware Ring-3 IRETQ frame: [SS=0x1B, RSP=user_rsp, RFLAGS=0x0002, CS=0x23, RIP=user_rip] */
    push 0x1B
    push r14
    push 0x0002             /* clean RFLAGS (IF=0 while deterministic test runs) */
    push 0x23
    push r13
    cmp qword ptr [rip + HALOS_MD_CLEAR_ENABLED], 0
    je 6f
    verw word ptr [rip + HALOS_MDS_VERW_SELECTOR]
6:
    iretq

.Lring3_fault_recovered:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
"#
);
