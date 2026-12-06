//! Raw x86_64 Ring-3 `SYSCALL` inline-assembly wrappers and [`SyscallEndpointPoller`].
//!
//! Implements the normative `SENTINEL-SPEC v0.5.0 §5.3.1` register ABI:
//! - Selector: `RAX` (`halos_abi::OpSelector`)
//! - Args 0..5: `RDI`, `RSI`, `RDX`, `R10`, `R8`, `R9` (`R10` replaces clobbered `RCX`)
//! - Clobbers: `RCX`, `R11`
//! - Return: `RAX` = return value, `RDX` = [`halos_abi::SyscallStatus`]

use core::arch::asm;

use halos_abi::syscall::cap_invoke;
use halos_abi::{
    CapSlot, Epoch, FRAME_SIZE, OpSelector, ProcessId, RecvMode, SyscallStatus, TraceClass,
    TraceLevel, TraceRecord, TraceScope,
};

/// Exclusive upper bound for Ring-3 synthesized/fixed virtual address spaces,
/// keeping the per-driver DMA/MMIO aperture (`0x0000_7FFF_D000_0000..`) strictly disjoint.
pub const USER_IO_DMA_BASE: u64 = 0x0000_7FFF_D000_0000;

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

/// Mint a `CSpaceKind::Trace` capability into `(target_pid, target_epoch)`'s CSpace
/// (`cap_invoke::MINT_TRACE_CAP`, requires `CapClass::SENTINEL_CORE`).
#[inline]
pub fn syscall_mint_trace_cap(
    auth_slot: CapSlot,
    target_pid: ProcessId,
    target_epoch: Epoch,
    scope: TraceScope,
    rights: TraceClass,
) -> Result<CapSlot, SyscallStatus> {
    let Some(scope_subject) = scope.checked_to_subject() else {
        return Err(SyscallStatus::InvalidArgument);
    };
    let slot = syscall_cap_invoke5(
        auth_slot,
        cap_invoke::MINT_TRACE_CAP,
        target_pid.0,
        target_epoch.0,
        scope_subject,
        rights.bits() as u64,
    )?;
    Ok(CapSlot(slot as u32))
}

/// Configure or query global Ring-0 HTrace probe providers (`cap_invoke::TRACE_CONFIGURE`).
///
/// Pass `cap_invoke::TRACE_CONFIGURE_QUERY` in `provider_mask_or_query` to query
/// without modifying the active mask. Optionally receives the 24-byte LE
/// `TraceStatus` snapshot into `out_status`.
#[inline]
pub fn syscall_trace_configure(
    trace_slot: CapSlot,
    provider_mask_or_query: u64,
    out_status: Option<&mut [u8; cap_invoke::TRACE_STATUS_WIRE_SIZE]>,
) -> Result<u32, SyscallStatus> {
    let (ptr, cap) = match out_status {
        Some(buf) => (
            buf.as_mut_ptr() as usize as u64,
            cap_invoke::TRACE_STATUS_WIRE_SIZE as u64,
        ),
        None => (0u64, 0u64),
    };
    let active = syscall_cap_invoke(
        trace_slot,
        cap_invoke::TRACE_CONFIGURE,
        provider_mask_or_query,
        ptr,
        cap,
    )?;
    Ok(active as u32)
}

/// Drain scope-confined 64-byte `ProbeEvent` records from Ring-0 per-CPU trace
/// rings into `dst` (`cap_invoke::TRACE_DRAIN`).
///
/// Returns `Ok((events_written, missed_clamped))` unpacked from `RAX`, and
/// optionally writes the full 64-bit missed count to `out_missed`.
#[inline]
pub fn syscall_trace_drain(
    trace_slot: CapSlot,
    dst: &mut [u8],
    max_events: usize,
    out_missed: Option<&mut u64>,
) -> Result<(u32, u32), SyscallStatus> {
    let missed_ptr = match out_missed {
        Some(slot) => (slot as *mut u64) as usize as u64,
        None => 0u64,
    };
    let rax = syscall_cap_invoke5(
        trace_slot,
        cap_invoke::TRACE_DRAIN,
        dst.as_mut_ptr() as usize as u64,
        dst.len() as u64,
        max_events as u64,
        missed_ptr,
    )?;
    Ok(cap_invoke::unpack_trace_drain_rax(rax))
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

/// Capture the live stackless continuation `Frame` bytes of a quiescent
/// (`Suspended` or `ParkedOnEndpoint`) target process into `dst`
/// (`OpSelector::CaptureFrame`, gated on `CAP_OBSERVE | CAP_PROC_LIFECYCLE`).
///
/// Returns the exact number of frame bytes copied into `dst`.
#[inline]
pub fn syscall_capture_frame(
    auth_slot: CapSlot,
    target_pid: ProcessId,
    target_epoch: Epoch,
    dst: &mut [u8],
) -> Result<usize, SyscallStatus> {
    let (ret, status) = syscall_raw(
        OpSelector::CaptureFrame,
        auth_slot.0 as u64,
        target_pid.0,
        target_epoch.0,
        dst.as_mut_ptr() as usize as u64,
        dst.len() as u64,
        0,
    );
    if status == SyscallStatus::Ok {
        Ok(ret as usize)
    } else {
        Err(status)
    }
}

/// Invoke `OpSelector::ConstructAddressSpace` with optional cross-ASLR
/// `synth_va_base` (`0` = kernel default `DEFAULT_SYNTH_VA_BASE`) and optional
/// captured stackless `initial_frame` rehydration bytes.
///
/// Register encoding preserves 100% backward compatibility with `syscall_privileged`:
/// - `RDI`: `auth_slot` (`CapClass::CONSTRUCT`)
/// - `RSI`/`RDX`: `wire_payload` pointer & length
/// - `R10`: `module_id` (`0` for empty image)
/// - `R8`: `initial_frame` pointer (`0` when `None`)
/// - `R9`: `(frame_len & 0xFF_FFFF) | ((synth_va_base >> 12) << 24)`
#[inline]
pub fn syscall_construct_rehydrated(
    auth_slot: CapSlot,
    wire_payload: &[u8],
    module_id: u64,
    synth_va_base: usize,
    initial_frame: Option<&[u8]>,
) -> Result<u64, SyscallStatus> {
    if synth_va_base != 0
        && (!synth_va_base.is_multiple_of(FRAME_SIZE)
            || (synth_va_base as u64) >= USER_IO_DMA_BASE)
    {
        return Err(SyscallStatus::InvalidArgument);
    }
    let (frame_ptr, frame_len) = match initial_frame {
        Some(bytes) => {
            if bytes.is_empty() || bytes.len() > 0x00FF_FFFF {
                return Err(SyscallStatus::InvalidArgument);
            }
            (bytes.as_ptr() as usize as u64, bytes.len() as u64)
        }
        None => (0u64, 0u64),
    };
    let packed_r9 = frame_len | (((synth_va_base as u64) >> 12) << 24);
    let (ret, status) = syscall_raw(
        OpSelector::ConstructAddressSpace,
        auth_slot.0 as u64,
        wire_payload.as_ptr() as usize as u64,
        wire_payload.len() as u64,
        module_id,
        frame_ptr,
        packed_r9,
    );
    if status == SyscallStatus::Ok {
        Ok(ret)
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
