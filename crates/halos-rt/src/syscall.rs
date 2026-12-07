//! Raw x86_64 Ring-3 `SYSCALL` inline-assembly wrappers and [`SyscallEndpointPoller`]
//! for HALOS v0.6.0 (`SENTINEL-SPEC-v0_6_0.md §5.1–§5.2` Table 5.2a/5.2b).
//!
//! Register ABI (`x86_64` `SYSCALL`):
//! - Selector: `RAX` (`halos_abi::OpSelector`)
//! - Args 0..5: `RDI`, `RSI`, `RDX`, `R10`, `R8`, `R9` (`R10` replaces clobbered `RCX`)
//! - Clobbers: `RCX`, `R11`
//! - Return: `RAX` = return value, `RDX` = [`halos_abi::SyscallStatus`]

use core::arch::asm;

use halos_abi::syscall::cap_invoke;
use halos_abi::{
    CAP_TRANSFER_WIRE_SIZE, CapSlot, CapTransfer, DomainId, EndpointId, Epoch, OpSelector, PciBdf,
    ProcessId, RECV_META_WIRE_SIZE, RecvMeta, RecvMode, SyscallStatus, TraceRecord, WireCodec,
};

use crate::reactor::{EndpointPoller, RecvOutcome};
use crate::typed_slot::{SystemShutdownRole, TypedSlot};

/// Execute a raw HALOS `SYSCALL` instruction with up to 6 arguments (`SENTINEL §5.1`).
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
    // SENTINEL §5.1 register assignment (`RAX, RDI, RSI, RDX, R10, R8, R9`),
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

/// Send an IPC message on CSpace `slot` (`OpSelector::EndpointSend`, Table 5.2a)
/// with optional wire-encoded [`CapTransfer`] (`Copy`, `Move`, or `LeaseUntilReply`)
/// and flags.
///
/// Register layout:
/// `RDI=ep_slot, RSI=msg_ptr, RDX=msg_len, R10=tag, R8=cap_xfer_ptr_or_0, R9=flags`.
#[inline]
pub fn syscall_send(
    slot: CapSlot,
    tag: u32,
    payload: &[u8],
    cap_transfer: Option<&CapTransfer>,
    flags: u64,
) -> Result<usize, SyscallStatus> {
    let mut xfer_buf = [0u8; CAP_TRANSFER_WIRE_SIZE];
    let xfer_ptr = match cap_transfer {
        Some(xfer) => {
            if xfer.encode_to_slice(&mut xfer_buf).is_err() {
                return Err(SyscallStatus::InvalidArgument);
            }
            xfer_buf.as_ptr().expose_provenance() as u64
        }
        None => 0u64,
    };
    let (ret, status) = syscall_raw(
        OpSelector::EndpointSend,
        slot.0 as u64,
        payload.as_ptr().expose_provenance() as u64,
        payload.len() as u64,
        tag as u64,
        xfer_ptr,
        flags,
    );
    // Keep stack-local wire buffer live across `syscall_raw` so LLVM DSE cannot
    // elide the encoded bytes before Ring 0 reads them.
    let _ = core::hint::black_box(&xfer_buf);
    if status == SyscallStatus::Ok {
        Ok(ret as usize)
    } else {
        Err(status)
    }
}

/// Receive an IPC message from CSpace `slot` (`OpSelector::EndpointRecv`, Table 5.2a),
/// decoding the kernel-stamped 40-byte [`RecvMeta`] envelope via
/// [`WireCodec::decode_exact`] on BOTH `SyscallStatus::Ok` AND
/// `SyscallStatus::CapacityExceeded` (so callers can read `meta.len` to resize
/// and retry without losing the queued head message; `QA-013`).
///
/// Always resets `*out_meta = None` before trapping and stores `Some(meta)`
/// whenever Ring 0 stamped a valid envelope.
///
/// Register layout:
/// `RDI=ep_slot, RSI=buf_ptr, RDX=buf_cap, R10=mode, R8=meta_out_ptr, R9=0`.
#[inline]
pub fn syscall_recv_with_meta(
    slot: CapSlot,
    mode: RecvMode,
    buf: &mut [u8],
    out_meta: &mut Option<RecvMeta>,
) -> Result<RecvMeta, SyscallStatus> {
    *out_meta = None;
    let mut meta_buf = [0u8; RECV_META_WIRE_SIZE];
    let (_ret, status) = syscall_raw(
        OpSelector::EndpointRecv,
        slot.0 as u64,
        buf.as_mut_ptr().expose_provenance() as u64,
        buf.len() as u64,
        mode as u64,
        meta_buf.as_mut_ptr().expose_provenance() as u64,
        0,
    );
    match status {
        SyscallStatus::Ok => {
            let meta =
                RecvMeta::decode_exact(&meta_buf).map_err(|_| SyscallStatus::IntegrityError)?;
            *out_meta = Some(meta);
            Ok(meta)
        }
        SyscallStatus::CapacityExceeded => {
            if let Ok(meta) = RecvMeta::decode_exact(&meta_buf) {
                *out_meta = Some(meta);
            }
            Err(SyscallStatus::CapacityExceeded)
        }
        err => Err(err),
    }
}

/// Receive an IPC message from CSpace `slot` (`OpSelector::EndpointRecv`, Table 5.2a),
/// returning the kernel-authenticated 40-byte [`RecvMeta`] envelope (decoded safely
/// via [`WireCodec::decode_exact`] without `transmute`).
///
/// Callers needing `RecvMeta.len` on [`SyscallStatus::CapacityExceeded`] to
/// resize and retry should use [`syscall_recv_with_meta`].
///
/// Register layout:
/// `RDI=ep_slot, RSI=buf_ptr, RDX=buf_cap, R10=mode, R8=meta_out_ptr, R9=0`.
#[inline]
pub fn syscall_recv(
    slot: CapSlot,
    mode: RecvMode,
    buf: &mut [u8],
) -> Result<RecvMeta, SyscallStatus> {
    let mut _ignored_meta = None;
    syscall_recv_with_meta(slot, mode, buf, &mut _ignored_meta)
}

/// Invoke a scoped capability in CSpace `slot` (`OpSelector::CapInvoke`, Table 5.2b)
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

/// Invoke a scoped capability in CSpace `slot` (`OpSelector::CapInvoke`)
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

/// Create an IPC endpoint (`cap_invoke::CREATE_ENDPOINT = 0x04`, `SENTINEL-SPEC` Table 5.2b).
///
/// Register layout:
/// `RDI=auth_slot, RSI=0x04, RDX=ep_id, R10=owner_domain, R8=peer_domain_or_0, R9=bulk_quota`
/// (`bulk_quota == 0` selects `DEFAULT_ENDPOINT_BULK_QUOTA`). Returns the created [`EndpointId`]
/// in `RAX`.
#[inline]
pub fn syscall_create_endpoint(
    auth_slot: CapSlot,
    ep_id: EndpointId,
    owner_domain: DomainId,
    peer_domain: Option<DomainId>,
    bulk_quota: u32,
) -> Result<EndpointId, SyscallStatus> {
    let raw = syscall_cap_invoke5(
        auth_slot,
        cap_invoke::CREATE_ENDPOINT,
        ep_id.get(),
        owner_domain.get(),
        peer_domain.map_or(0, DomainId::get),
        bulk_quota as u64,
    )?;
    EndpointId::new(raw).ok_or(SyscallStatus::IntegrityError)
}

/// Discover a hardware PCIe function's canonical [`PciBdf`] (`cap_invoke::FIND_PCI_DEVICE`, `QA-008`).
///
/// Requires a `SupervisorCore` capability with `CapClass::OBSERVE`.
/// Pass `device_id = 0` to match by `class_code_mask` alone, and `class_code_mask = 0`
/// to ignore PCI class code filtering.
#[inline]
pub fn syscall_find_pci_device(
    auth_slot: CapSlot,
    vendor_id: u16,
    device_id: u16,
    instance_ordinal: u8,
    class_code_mask: u32,
) -> Result<PciBdf, SyscallStatus> {
    let raw = syscall_cap_invoke5(
        auth_slot,
        cap_invoke::FIND_PCI_DEVICE,
        vendor_id as u64,
        device_id as u64,
        instance_ordinal as u64,
        class_code_mask as u64,
    )?;
    Ok(PciBdf::from_u32(raw as u32))
}

/// Configure or query a capability-owned HTrace session (`cap_invoke::TRACE_SESSION_CONFIGURE`).
///
/// Pass `cap_invoke::TRACE_CONFIGURE_QUERY` in `provider_mask_or_query` to query
/// without modifying the active mask. Optionally receives the 40-byte LE
/// `TraceSessionStatus` snapshot into `out_status`.
#[inline]
pub fn syscall_trace_configure(
    trace_slot: CapSlot,
    provider_mask_or_query: u64,
    out_status: Option<&mut [u8; cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE]>,
) -> Result<u32, SyscallStatus> {
    let (ptr, cap) = match out_status {
        Some(buf) => (
            buf.as_mut_ptr().expose_provenance() as u64,
            cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE as u64,
        ),
        None => (0u64, 0u64),
    };
    let active = syscall_cap_invoke(
        trace_slot,
        cap_invoke::TRACE_SESSION_CONFIGURE,
        provider_mask_or_query,
        ptr,
        cap,
    )?;
    Ok(active as u32)
}

/// Drain scope-confined 64-byte `ProbeEvent` records from this session's per-CPU
/// trace rings into `dst` (`cap_invoke::TRACE_SESSION_DRAIN`).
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
        Some(slot) => core::ptr::from_mut(slot).expose_provenance() as u64,
        None => 0u64,
    };
    let rax = syscall_cap_invoke5(
        trace_slot,
        cap_invoke::TRACE_SESSION_DRAIN,
        dst.as_mut_ptr().expose_provenance() as u64,
        dst.len() as u64,
        max_events as u64,
        missed_ptr,
    )?;
    Ok(cap_invoke::unpack_trace_drain_rax(rax))
}

/// Emit a structured ambient USDT trace record (`OpSelector::Trace`, Table 5.2a).
///
/// Wire-encodes `record` into a stack buffer and passes `RDI=ptr, RSI=len`.
#[inline]
pub fn syscall_trace(record: &TraceRecord) -> Result<u64, SyscallStatus> {
    let mut wire = [0u8; 64];
    let len = record
        .encode_to_slice(&mut wire)
        .map_err(|_| SyscallStatus::InvalidArgument)?;
    let (ret, status) = syscall_raw(
        OpSelector::Trace,
        wire.as_ptr().expose_provenance() as u64,
        len as u64,
        0,
        0,
        0,
        0,
    );
    // Keep stack-local wire buffer live across `syscall_raw` so LLVM DSE cannot
    // elide the encoded trace record before Ring 0 reads it.
    let _ = core::hint::black_box(&wire);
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

/// Stackless cooperative park at a quiescent suspension point (`OpSelector::PollPark`, Table 5.2a).
///
/// Register layout: `RDI=next_state(u32), RSI=wait_ep_mask(u64), RDX=arena_bump_off(u32)`.
/// Returns the resumed `ready_ep_mask` in `RAX`.
#[inline]
pub fn syscall_poll_park(
    next_state: u32,
    wait_ep_mask: u64,
    arena_bump_off: u32,
) -> Result<u64, SyscallStatus> {
    let (ret, status) = syscall_raw(
        OpSelector::PollPark,
        next_state as u64,
        wait_ep_mask,
        arena_bump_off as u64,
        0,
        0,
        0,
    );
    if status == SyscallStatus::Ok {
        Ok(ret)
    } else {
        Err(status)
    }
}

/// Wait for readiness on any endpoint bit in `wait_ep_mask` up to `timeout_ns`
/// (`u64::MAX` = infinite; `OpSelector::EndpointWait`, Table 5.2a).
///
/// Returns `ready_ep_mask` in `RAX`.
#[inline]
pub fn syscall_endpoint_wait(wait_ep_mask: u64, timeout_ns: u64) -> Result<u64, SyscallStatus> {
    let (ret, status) = syscall_raw(
        OpSelector::EndpointWait,
        wait_ep_mask,
        timeout_ns,
        0,
        0,
        0,
        0,
    );
    if status == SyscallStatus::Ok {
        Ok(ret)
    } else {
        Err(status)
    }
}

/// Cleanly terminate the calling process with `exit_code` (`OpSelector::ProcessExit`, Table 5.2a).
#[inline]
pub fn syscall_exit(exit_code: i32) -> ! {
    let _ = syscall_raw(
        OpSelector::ProcessExit,
        exit_code as i64 as u64,
        0,
        0,
        0,
        0,
        0,
    );
    // SAFETY: `OpSelector::ProcessExit` never returns on `Ok`; trap cleanly if
    // a broken environment ever resumes past the syscall.
    unsafe { asm!("ud2", options(noreturn)) }
}

/// Terminal unwind epilogue invoked by `halos_entry_stackless!` after
/// `poll_step` returns (`EXEC-MODEL-SPEC v0.6.0 §4.2`).
#[inline]
pub fn finish_stackless_poll(disp: crate::pod::PollDisposition, arena_bump_off: u32) -> ! {
    match disp {
        crate::pod::PollDisposition::WaitEndpoints { mask, next_state } => {
            let _ = syscall_poll_park(next_state, mask, arena_bump_off);
            // SAFETY: `OpSelector::PollPark` unmaps `CorePollStack` and does not
            // resume inline on success; trap cleanly if a broken contract returns.
            unsafe { asm!("ud2", options(noreturn)) }
        }
        crate::pod::PollDisposition::Exit(code) => syscall_exit(code),
    }
}

/// Architectural trap invoked by `halos_entry_stackless!` if `StartRecord`
/// validation, `PollKind` decoding, or `PodContinuation::validate_bytes` fails.
#[inline]
pub fn trap_invalid_poll() -> ! {
    // SAFETY: Intentional fail-closed trap prior to forming invalid references.
    unsafe { asm!("ud2", options(noreturn)) }
}

/// Invoke a privileged wire-command Sentinel-Core kernel primitive
/// (`CreateProcess`, `ConstructAddressSpace`, `RebindCapabilities`, `ManageDomain`;
/// Table 5.2a: `RDI=auth_slot, RSI=cmd_ptr, RDX=cmd_len`).
#[inline]
pub fn syscall_privileged(
    selector: OpSelector,
    auth_slot: CapSlot,
    wire_payload: &[u8],
) -> Result<u64, SyscallStatus> {
    let (ret, status) = syscall_raw(
        selector,
        auth_slot.0 as u64,
        wire_payload.as_ptr().expose_provenance() as u64,
        wire_payload.len() as u64,
        0,
        0,
        0,
    );
    if status == SyscallStatus::Ok {
        Ok(ret)
    } else {
        Err(status)
    }
}

/// Activate a constructed process (`OpSelector::ActivateProcess`, Table 5.2a).
#[inline]
pub fn syscall_activate_process(
    auth_slot: CapSlot,
    pid: ProcessId,
    epoch: Epoch,
    entry_ep: Option<EndpointId>,
) -> Result<(), SyscallStatus> {
    let (_ret, status) = syscall_raw(
        OpSelector::ActivateProcess,
        auth_slot.0 as u64,
        pid.get(),
        epoch.get(),
        entry_ep.map_or(0, EndpointId::get),
        0,
        0,
    );
    if status == SyscallStatus::Ok {
        Ok(())
    } else {
        Err(status)
    }
}

/// Administratively suspend a process (`OpSelector::SuspendProcess`, Table 5.2a).
#[inline]
pub fn syscall_suspend_process(
    auth_slot: CapSlot,
    pid: ProcessId,
    epoch: Epoch,
) -> Result<(), SyscallStatus> {
    let (_ret, status) = syscall_raw(
        OpSelector::SuspendProcess,
        auth_slot.0 as u64,
        pid.get(),
        epoch.get(),
        0,
        0,
        0,
    );
    if status == SyscallStatus::Ok {
        Ok(())
    } else {
        Err(status)
    }
}

/// Atomically destroy a process (`OpSelector::DestroyProcess`, Table 5.2a),
/// returning the number of physical frames reclaimed.
#[inline]
pub fn syscall_destroy_process(
    auth_slot: CapSlot,
    pid: ProcessId,
    epoch: Epoch,
) -> Result<u64, SyscallStatus> {
    let (ret, status) = syscall_raw(
        OpSelector::DestroyProcess,
        auth_slot.0 as u64,
        pid.get(),
        epoch.get(),
        0,
        0,
        0,
    );
    if status == SyscallStatus::Ok {
        Ok(ret)
    } else {
        Err(status)
    }
}

/// Read the live kernel process table as packed 40-byte LE `ProcessSnapshotRecord`s
/// (`OpSelector::QueryProcessTable`, Table 5.2a).
#[inline]
pub fn syscall_query_process_table(
    observe_slot: CapSlot,
    dst: &mut [u8],
) -> Result<usize, SyscallStatus> {
    let (ret, status) = syscall_raw(
        OpSelector::QueryProcessTable,
        observe_slot.0 as u64,
        dst.as_mut_ptr().expose_provenance() as u64,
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

/// Capture the live stackless continuation bytes of a `QuiescentAwait` process
/// into `dst` (`OpSelector::CaptureFrame`, Table 5.2a).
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
        target_pid.get(),
        target_epoch.get(),
        dst.as_mut_ptr().expose_provenance() as u64,
        dst.len() as u64,
        0,
    );
    if status == SyscallStatus::Ok {
        Ok(ret as usize)
    } else {
        Err(status)
    }
}

/// Invoke qualification-only controlled hypervisor shutdown
/// (`cap_invoke::SYSTEM_SHUTDOWN = 0x30`, `SENTINEL-SPEC §5.2` Table 5.2b,
/// `BOOT-SUPPLY-CHAIN-SPEC §4.1`).
///
/// Requires a compile-time-typed [`TypedSlot<SystemShutdownRole>`] backed by
/// `KernelCap::SystemShutdown` in a domain with `DomainPolicy.allow_shutdown == true`
/// inside an `ARCH_FLAG_QUALIFICATION_IMAGE`-signed bundle.
///
/// Never returns on `Ok` (Ring 0 halts/exits the hypervisor); returns
/// `Err(status)` if Ring 0 rejects the capability or domain policy.
#[inline]
pub fn syscall_system_shutdown(
    shutdown_slot: TypedSlot<SystemShutdownRole>,
    shutdown_code: u32,
) -> Result<core::convert::Infallible, SyscallStatus> {
    let _ = syscall_cap_invoke(
        shutdown_slot.slot(),
        cap_invoke::SYSTEM_SHUTDOWN,
        shutdown_code as u64,
        0,
        0,
    )?;
    // SAFETY: `cap_invoke::SYSTEM_SHUTDOWN` never returns on `Ok`; trap cleanly
    // if a broken environment ever resumes past a successful shutdown request.
    unsafe { asm!("ud2", options(noreturn)) }
}

/// Atomically verify and commit `TopologyStateRegion` bank `bank_id` (`0` or `1`)
/// at sequence `commit_seq` (`OpSelector::CommitTopologyRegion`, Table 5.2a).
#[inline]
pub fn syscall_commit_topology_region(
    auth_slot: CapSlot,
    bank_id: u32,
    commit_seq: u64,
) -> Result<u64, SyscallStatus> {
    let (ret, status) = syscall_raw(
        OpSelector::CommitTopologyRegion,
        auth_slot.0 as u64,
        bank_id as u64,
        commit_seq,
        0,
        0,
        0,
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
/// (`RDX`, `R10`, `R8`, `R9`, `SENTINEL §5.1`).
pub const MAX_CAP_INVOKE_REG_ARGS: usize = 4;

/// Read an entire immutable boot-module image from CSpace `slot` (`KernelCap::ImageRead`)
/// into `dst`, returning the exact number of bytes read.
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
        let dst_ptr = dst[offset..].as_mut_ptr().expose_provenance() as u64;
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
    let _ = syscall_trace(record);
}

/// Production Ring-3 [`EndpointPoller`] backed by hardware `OpSelector::EndpointRecv` syscalls.
#[derive(Copy, Clone, Debug, Default)]
pub struct SyscallEndpointPoller;

impl EndpointPoller for SyscallEndpointPoller {
    #[inline]
    fn endpoint_recv(&self, slot: CapSlot, mode: RecvMode, buf: &mut [u8]) -> RecvOutcome {
        match syscall_recv(slot, mode, buf) {
            Ok(meta) => RecvOutcome::Received {
                tag: meta.tag,
                len: meta.len as usize,
            },
            Err(SyscallStatus::WouldBlock) => RecvOutcome::WouldBlock,
            Err(status) => RecvOutcome::Error(status),
        }
    }

    #[inline]
    fn register_waker(&self, slot: CapSlot, waker: &core::task::Waker) {
        crate::reactor::record_watched_endpoint(slot, waker);
    }
}
