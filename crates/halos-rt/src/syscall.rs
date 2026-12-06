//! Raw x86_64 Ring-3 `SYSCALL` inline-assembly wrappers and [`SyscallEndpointPoller`].
//!
//! Implements the normative `SENTINEL-SPEC v0.5.0 §5.3.1` register ABI:
//! - Selector: `RAX` (`halos_abi::OpSelector`)
//! - Args 0..5: `RDI`, `RSI`, `RDX`, `R10`, `R8`, `R9` (`R10` replaces clobbered `RCX`)
//! - Clobbers: `RCX`, `R11`
//! - Return: `RAX` = return value, `RDX` = [`halos_abi::SyscallStatus`]

use core::arch::asm;

use halos_abi::syscall::cap_invoke;
use halos_abi::{CapSlot, OpSelector, RecvMode, SyscallStatus, TraceLevel, TraceRecord};

use crate::reactor::{EndpointPoller, RecvOutcome};

/// Execute a raw HALOS `SYSCALL` instruction with up to 6 arguments (`SENTINEL §5.3.1`).
///
/// Returns `(ret_val, status)` unpacked from `(RAX, RDX)`.
#[inline]
pub fn syscall_raw(
    selector: OpSelector,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> (u64, SyscallStatus) {
    let ret_val: u64;
    let raw_status: u64;
    // SAFETY: Executes the architectural `syscall` trap into Ring 0 following
    // SENTINEL §5.3.1 register assignment (`RAX, RDI, RSI, RDX, R10, R8, R9`),
    // declaring clobbers for `rcx`, `r11`, and caller-saved scratch registers
    // zeroed by the kernel trampoline (`rdi`, `rsi`, `r8`, `r9`, `r10`).
    unsafe {
        asm!(
            "syscall",
            inout("rax") selector as u64 => ret_val,
            inout("rdi") arg0 => _,
            inout("rsi") arg1 => _,
            inout("rdx") arg2 => raw_status,
            inout("r10") arg3 => _,
            inout("r8") arg4 => _,
            inout("r9") arg5 => _,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    let status = SyscallStatus::from_u64(raw_status).unwrap_or(SyscallStatus::InvalidSelector);
    (ret_val, status)
}

/// Send a copy-only Tier-A or Tier-B IPC message on CSpace `slot` (`OpSelector::EndpointSend`).
#[inline]
pub fn syscall_send(slot: CapSlot, tag: u32, payload: &[u8]) -> Result<usize, SyscallStatus> {
    let (ret, status) = syscall_raw(
        OpSelector::EndpointSend,
        slot.0 as u64,
        tag as u64,
        payload.as_ptr() as usize as u64,
        payload.len() as u64,
        0,
        0,
    );
    if status == SyscallStatus::Ok {
        Ok(ret as usize)
    } else {
        Err(status)
    }
}

/// Receive a copy-only Tier-A or Tier-B IPC message from CSpace `slot` (`OpSelector::EndpointRecv`).
///
/// On success returns `Ok((tag, bytes_copied))` unpacked from `RAX`.
#[inline]
pub fn syscall_recv(
    slot: CapSlot,
    mode: RecvMode,
    buf: &mut [u8],
) -> Result<(u32, usize), SyscallStatus> {
    let (ret, status) = syscall_raw(
        OpSelector::EndpointRecv,
        slot.0 as u64,
        mode as u64,
        buf.as_mut_ptr() as usize as u64,
        buf.len() as u64,
        0,
        0,
    );
    if status == SyscallStatus::Ok {
        let tag = (ret >> 32) as u32;
        let len = (ret & 0xFFFF_FFFF) as usize;
        Ok((tag, len))
    } else {
        Err(status)
    }
}

/// Invoke an authority capability in CSpace `slot` (`OpSelector::CapInvoke`)
/// with 4 extra register arguments (`RDX`, `R10`, `R8`, `R9`).
#[inline]
pub fn syscall_cap_invoke5(
    slot: CapSlot,
    sub_sel: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> Result<u64, SyscallStatus> {
    let (ret, status) = syscall_raw(
        OpSelector::CapInvoke,
        slot.0 as u64,
        sub_sel,
        arg2,
        arg3,
        arg4,
        arg5,
    );
    if status == SyscallStatus::Ok {
        Ok(ret)
    } else {
        Err(status)
    }
}

/// Invoke an authority capability in CSpace `slot` (`OpSelector::CapInvoke`)
/// with 3 extra register arguments (`RDX`, `R10`, `R8`).
#[inline]
pub fn syscall_cap_invoke(
    slot: CapSlot,
    sub_sel: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> Result<u64, SyscallStatus> {
    syscall_cap_invoke5(slot, sub_sel, arg2, arg3, arg4, 0)
}

/// Emit a structured audit trace record (`OpSelector::Trace`, zero authority).
#[inline]
pub fn syscall_trace(event_id: u32, level: TraceLevel, args: &[u64; 4]) -> Result<u64, SyscallStatus> {
    let (ret, status) = syscall_raw(
        OpSelector::Trace,
        event_id as u64,
        level as u64,
        args[0],
        args[1],
        args[2],
        args[3],
    );
    if status == SyscallStatus::Ok {
        Ok(ret)
    } else {
        Err(status)
    }
}

/// Cooperatively yield the remaining time slice back to the scheduler (`OpSelector::Yield`).
#[inline]
pub fn syscall_yield() -> Result<u64, SyscallStatus> {
    let (ret, status) = syscall_raw(OpSelector::Yield, 0, 0, 0, 0, 0, 0);
    if status == SyscallStatus::Ok {
        Ok(ret)
    } else {
        Err(status)
    }
}

/// Invoke a privileged Sentinel-Core kernel primitive (`CreateProcess`,
/// `ConstructAddressSpace`, `ActivateProcess`, `SuspendProcess`, `DestroyProcess`,
/// `RebindCapabilities`) with a wire-encoded payload slice.
#[inline]
pub fn syscall_privileged(
    selector: OpSelector,
    cap_slot: CapSlot,
    wire_payload: &[u8],
    aux_arg: u64,
) -> Result<u64, SyscallStatus> {
    let (ret, status) = syscall_raw(
        selector,
        cap_slot.0 as u64,
        wire_payload.as_ptr() as usize as u64,
        wire_payload.len() as u64,
        aux_arg,
        0,
        0,
    );
    if status == SyscallStatus::Ok {
        Ok(ret)
    } else {
        Err(status)
    }
}

/// Read the live kernel process table as packed 40-byte LE `ProcessSnapshot` records
/// (`OpSelector::QueryProcessTable`, gated on `CAP_OBSERVE` in `observe_slot`).
///
/// Returns the number of snapshot records written into `dst`.
#[inline]
pub fn syscall_query_process_table(
    observe_slot: CapSlot,
    dst: &mut [u8],
) -> Result<usize, SyscallStatus> {
    let (ret, status) = syscall_raw(
        OpSelector::QueryProcessTable,
        observe_slot.0 as u64,
        dst.as_mut_ptr() as usize as u64,
        dst.len() as u64,
        0,
        0,
        0,
    );
    if status == SyscallStatus::Ok {
        Ok(ret as usize)
    } else {
        Err(status)
    }
}

/// Maximum bytes copied per `cap_invoke::IMAGE_READ_SLICE` syscall.
pub const IMAGE_READ_CHUNK_BYTES: usize = 4_096;

/// Maximum extra register arguments supported by `OpSelector::CapInvoke`
/// (`RDX`, `R10`, `R8`, `R9`, `SENTINEL §5.3.1`).
pub const MAX_CAP_INVOKE_REG_ARGS: usize = 4;

/// Read an entire immutable boot-module image from CSpace `slot` (`CapClass::IMAGE_READ`)
/// into `dst`, returning the exact number of bytes read.
///
/// Fails with [`SyscallStatus::CapacityExceeded`] if the module exceeds `dst.len()`,
/// or [`SyscallStatus::InvalidArgument`] if the module is empty or returns a short/zero read.
pub fn read_image_cap(slot: CapSlot, dst: &mut [u8]) -> Result<usize, SyscallStatus> {
    let img_len_u64 = syscall_cap_invoke(slot, cap_invoke::IMAGE_READ_LEN, 0, 0, 0)?;
    if img_len_u64 == 0 {
        return Err(SyscallStatus::InvalidArgument);
    }
    if img_len_u64 > dst.len() as u64 {
        return Err(SyscallStatus::CapacityExceeded);
    }
    let img_len = img_len_u64 as usize;
    let mut offset = 0usize;
    while offset < img_len {
        let chunk = (img_len - offset).min(IMAGE_READ_CHUNK_BYTES);
        let dst_ptr = dst[offset..].as_mut_ptr() as usize as u64;
        let n = syscall_cap_invoke(
            slot,
            cap_invoke::IMAGE_READ_SLICE,
            offset as u64,
            dst_ptr,
            chunk as u64,
        )? as usize;
        if n == 0 || n > chunk {
            return Err(SyscallStatus::InvalidArgument);
        }
        offset += n;
    }
    Ok(img_len)
}

/// Forward a Rune `bound_native::cap_invoke` invocation to hardware `OpSelector::CapInvoke`
/// (`syscall_cap_invoke5`), rejecting `args.len() > 4` with [`SyscallStatus::InvalidArgument`].
#[inline]
pub fn syscall_bound_cap_invoke(slot: u32, selector: u32, args: &[u64]) -> (u64, u32) {
    if args.len() > MAX_CAP_INVOKE_REG_ARGS {
        return (0, SyscallStatus::InvalidArgument as u32);
    }
    let a2 = args.first().copied().unwrap_or(0);
    let a3 = args.get(1).copied().unwrap_or(0);
    let a4 = args.get(2).copied().unwrap_or(0);
    let a5 = args.get(3).copied().unwrap_or(0);
    match syscall_cap_invoke5(CapSlot(slot), selector as u64, a2, a3, a4, a5) {
        Ok(val) => (val, SyscallStatus::Ok as u32),
        Err(status) => (0, status as u32),
    }
}

/// Forward a Rune `bound_native::trace` record to hardware `OpSelector::Trace`.
#[inline]
pub fn syscall_bound_trace(record: &TraceRecord) {
    let _ = syscall_trace(record.event_id, record.level, &record.args);
}

/// Production Ring-3 [`EndpointPoller`] backed by hardware `OpSelector::EndpointRecv` syscalls.
#[derive(Copy, Clone, Debug, Default)]
pub struct SyscallEndpointPoller;

impl EndpointPoller for SyscallEndpointPoller {
    #[inline]
    fn endpoint_recv(&self, slot: CapSlot, mode: RecvMode, buf: &mut [u8]) -> RecvOutcome {
        match syscall_recv(slot, mode, buf) {
            Ok((tag, len)) => RecvOutcome::Received { tag, len },
            Err(SyscallStatus::WouldBlock) => RecvOutcome::WouldBlock,
            Err(status) => RecvOutcome::Error(status),
        }
    }
}
