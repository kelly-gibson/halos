//! Stateless multi-core SMP pure slot-capability syscall dispatcher
//! (`SENTINEL-SPEC-v0_6_0.md §5.2`, `HALOS-MEMORY-SPEC-v0_6_0.md §4.5`,
//! `ARCH-QA-LOG QA-013, QA-014, QA-015, QA-017`).
//!
//! # Wave 2b Structural Guarantees
//! - **`LiveKernelSession`, `SyscallSessionOps`, and all 7 global scratch
//!   spinlocks are permanently deleted.**
//! - Every scratch buffer (`wire`, `manifest`, `snaps`, `snap_wire`, `frame`,
//!   `drain_wire`) is borrowed lock-free from the executing CPU's
//!   `PerCpu.scratch` (`IF = 0` non-reentrant guard) and dropped BEFORE
//!   yielding, parking, or re-entering the scheduler.
//! - Every `ProcessMemory<X86PublishedRoot>` teardown (`ProcessExit`,
//!   `DestroyProcess`, `ManageDomain(Revoke)`) extracts the dead memory root
//!   into [`DeferredMemSlot`] under `KERNEL_STATE`, drops `KERNEL_STATE`, runs
//!   the batched targeted TLB shootdown (`<= 1` IPI) + frame reclamation
//!   outside the lock, and credits `DomainTable` strictly AFTER physical free.
//! - Cross-core `DestroyProcess` / `ManageDomain(Revoke)` on a process actively
//!   `Running` on a remote CPU sets `pending_teardown` + `resched_pending`,
//!   fires `IPI_WORK_WAKE_VECTOR (0x41)`, and waits (servicing TLB shootdowns)
//!   until the remote core leaves `active_cpus`.

use core::sync::atomic::Ordering;

use halos_abi::privileged::{
    CreateProcessCmd, ManageDomainCmd, ManageDomainOp, ManifestBuf, RebindCapabilitiesCmd,
    RehydrationSliceRef,
};
use halos_abi::syscall::{PROCESS_SNAPSHOT_WIRE_SIZE, cap_invoke};
use halos_abi::{
    CAP_TRANSFER_WIRE_SIZE, CapClass, CapSlot, CapTransfer, DmaPerm, DomainId, EndpointId,
    EpRights, Epoch, FRAME_SIZE, IO_QUEUE_SETUP_REQ_WIRE_SIZE, IoClass, IoQueueSetupReq,
    MAX_SLOT_MUTATIONS, NonZeroEpoch, OpSelector, PciBdf, ProcessId, RECV_META_WIRE_SIZE,
    RecvMode, ResourceBudget, SlotMutation, SyscallStatus, TopologyBankId, TraceClass,
    TraceNotifyBindOp, USER_SPACE_VA_LIMIT, VirtAddr, VolumeId, WireCodec, WireError, WireReader,
    WireWriter,
};
use halos_cap::{AuthorityScope, DomainHandle, EndpointHandle, KernelCap, MAX_DOMAINS};
use halos_ipc::{
    CreateProcessShellSpec, EndpointWaitOutcome, LivePhase, MAX_BULK_BYTES, PollParkOutcome,
    PollParkRequest, Priority, ProcessSlotState, ProcessSnapshot, RunningMode, SlotRole,
    UserIpcServices, UserRecvOutcome, UserVaRecvRequest, UserVaSendRequest, WaitTimeout,
};
use halos_kmem::FrameAllocator;
use halos_mem::{
    ConstructRequest, DEFAULT_SYNTH_VA_BASE, USER_VA_MIN, ValidatedUserSlice,
    ValidatedUserSliceMut,
};
use halos_trace::{PROBE_EVENT_WIRE_SIZE, ProbeEvent, ProbeProvider, probe_id};

use crate::arch::context::TrapFrame;
use crate::arch::paging::{self, X86PageMapper};
use crate::arch::percpu::{self, FRAME_SCRATCH_BYTES, PerCpu, WIRE_SCRATCH_BYTES};
use crate::arch::syscall::{self, SyscallFrame};
use crate::arch::{self, idt, pci, uaccess};
use crate::kernel::KernelError;
use crate::kernel::htrace::{
    self, MAX_DRAIN_EVENTS_PER_CALL, ResolvedNotifyUpdate, TraceDrainRequest,
};
use crate::kernel::io_caps::DeferredIoReclaim;
use crate::kernel::{io_queue, irq};
use crate::kernel::pcb::{
    DeferredMemSlot, ResetOutcomeLog, ResolvedGrantTable, Ring0CapReclaimer,
};
use crate::kernel::scheduler::{
    GlobalKernelState, KERNEL_STATE, enqueue_runnable_under_lock, enqueue_woken_under_lock,
    evict_remote_running_core, finish_deferred_io_reclaim, finish_deferred_reclaim,
    isolate_running_async_fault_out_of_line, remove_from_runq_under_lock, request_scheduler_stop,
    save_and_leave_running_under_lock, send_wake_ipis, ungraft_stackless_if_active,
};

/// Maximum single validated slice chunk copied per iteration of `IMAGE_READ_SLICE`
/// (64 KiB = at most 17 pages <= `MAX_VALIDATED_SLICE_PAGES = 20`).
const IMAGE_SLICE_COPY_CHUNK: usize = 64 * 1024;

/// Post-syscall scheduling disposition returned by [`dispatch_syscall_smp`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SyscallDisposition {
    /// Return synchronously to the caller in Ring 3 via canonical `IRETQ`.
    ReturnToRing3,
    /// Save context (unless `already_left_root`) and enter `scheduler_loop_entry`.
    Reschedule { already_left_root: bool },
}

/// Complete result of one SMP syscall execution.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SyscallDispatchResult {
    pub ret_val: u64,
    pub status: SyscallStatus,
    pub disposition: SyscallDisposition,
}

/// Encode a single [`ProcessSnapshot`] into its canonical 40-byte LE wire record.
#[inline]
pub fn encode_process_snapshot_record(snap: &ProcessSnapshot, dst: &mut [u8]) {
    debug_assert!(dst.len() >= PROCESS_SNAPSHOT_WIRE_SIZE);
    if let Some(rec) = snap.to_abi_record() {
        let mut w = WireWriter::new(dst);
        let _ = rec.encode(&mut w);
    }
}

#[derive(Copy, Clone)]
struct CallerCtx {
    pid: ProcessId,
    epoch: Epoch,
    domain: Option<DomainId>,
    core: usize,
    phys_alloc: &'static FrameAllocator,
}

#[inline]
fn emit_cap_deny(caller: CallerCtx, slot_raw: u64, status: SyscallStatus, op: u64) {
    if htrace::is_provider_enabled(ProbeProvider::CAP) {
        htrace::emit_probe(ProbeEvent::new_optional(
            ProbeProvider::CAP,
            probe_id::CAP_DENY,
            Some(caller.pid),
            caller.domain,
            [slot_raw, status as u64, op, 0],
        ));
    }
}

#[inline]
fn process_domain(st: &GlobalKernelState, pid: ProcessId, epoch: Epoch) -> Option<DomainId> {
    st.coord
        .runtime()
        .processes()
        .get_live(pid, epoch)
        .ok()
        .and_then(|p| p.domain())
}

fn validate_caller_read<'a>(
    st: &'a GlobalKernelState,
    mapper: &X86PageMapper,
    caller: CallerCtx,
    user_va: u64,
    len: usize,
) -> Result<ValidatedUserSlice<'a>, SyscallStatus> {
    let va_usize = usize::try_from(user_va).map_err(|_| SyscallStatus::InvalidArgument)?;
    let mem = st
        .coord
        .runtime()
        .proc_mem(caller.pid, caller.epoch)
        .map_err(|_| SyscallStatus::InvalidState)?;
    let cpu = percpu::by_id(caller.core);
    let poll_frames = cpu
        .is_in_stackless_poll()
        .then(|| cpu.core_poll_stack_active_frames());
    mem.validate_user_read_with_poll_stack(mapper, VirtAddr(va_usize), len, poll_frames.as_ref())
        .map_err(|_| SyscallStatus::InvalidArgument)
}

fn validate_caller_write<'a>(
    st: &'a GlobalKernelState,
    mapper: &X86PageMapper,
    caller: CallerCtx,
    user_va: u64,
    len: usize,
) -> Result<ValidatedUserSliceMut<'a>, SyscallStatus> {
    let va_usize = usize::try_from(user_va).map_err(|_| SyscallStatus::InvalidArgument)?;
    let mem = st
        .coord
        .runtime()
        .proc_mem(caller.pid, caller.epoch)
        .map_err(|_| SyscallStatus::InvalidState)?;
    let cpu = percpu::by_id(caller.core);
    let poll_frames = cpu
        .is_in_stackless_poll()
        .then(|| cpu.core_poll_stack_active_frames());
    let slice = mem
        .validate_user_write_with_poll_stack(mapper, VirtAddr(va_usize), len, poll_frames.as_ref())
        .map_err(|_| SyscallStatus::InvalidArgument)?;
    if poll_frames.is_some() {
        cpu.mark_poll_stack_dirty_range(user_va, len);
    }
    Ok(slice)
}

fn validate_caller_write_pair<'a>(
    st: &'a GlobalKernelState,
    mapper: &X86PageMapper,
    caller: CallerCtx,
    first: (u64, usize),
    second: (u64, usize),
) -> Result<(ValidatedUserSliceMut<'a>, ValidatedUserSliceMut<'a>), SyscallStatus> {
    let va1 = usize::try_from(first.0).map_err(|_| SyscallStatus::InvalidArgument)?;
    let va2 = usize::try_from(second.0).map_err(|_| SyscallStatus::InvalidArgument)?;
    let mem = st
        .coord
        .runtime()
        .proc_mem(caller.pid, caller.epoch)
        .map_err(|_| SyscallStatus::InvalidState)?;
    let cpu = percpu::by_id(caller.core);
    let poll_frames = cpu
        .is_in_stackless_poll()
        .then(|| cpu.core_poll_stack_active_frames());
    let pair = mem
        .validate_user_write_pair_with_poll_stack(
            mapper,
            (VirtAddr(va1), first.1),
            (VirtAddr(va2), second.1),
            poll_frames.as_ref(),
        )
        .map_err(|_| SyscallStatus::InvalidArgument)?;
    if poll_frames.is_some() {
        cpu.mark_poll_stack_dirty_range(first.0, first.1);
        cpu.mark_poll_stack_dirty_range(second.0, second.1);
    }
    Ok(pair)
}

fn validate_caller_authority(
    st: &GlobalKernelState,
    caller: CallerCtx,
    slot_raw: u64,
    required: CapClass,
    op: u64,
) -> Result<(AuthorityScope, CapClass, DomainHandle), SyscallStatus> {
    let Ok(slot_u32) = u32::try_from(slot_raw) else {
        emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
        return Err(SyscallStatus::InvalidCapability);
    };
    let cspace = st
        .coord
        .runtime()
        .cspace(caller.pid, caller.epoch)
        .map_err(|e| {
            let s = e.to_syscall_status();
            emit_cap_deny(caller, slot_raw, s, op);
            s
        })?;
    let entry = cspace
        .get_live(st.coord.domains(), CapSlot(slot_u32))
        .map_err(|e| {
            let s = e.to_syscall_status();
            emit_cap_deny(caller, slot_raw, s, op);
            s
        })?;
    match &entry.cap {
        KernelCap::Authority { scope, rights } => {
            if !required.is_subset_of(*rights) {
                emit_cap_deny(caller, slot_raw, SyscallStatus::PermissionDenied, op);
                return Err(SyscallStatus::PermissionDenied);
            }
            Ok((*scope, *rights, entry.grant_domain))
        }
        _ => {
            emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
            Err(SyscallStatus::InvalidCapability)
        }
    }
}

fn validate_caller_image_read(
    st: &GlobalKernelState,
    caller: CallerCtx,
    slot_raw: u64,
    op: u64,
) -> Result<halos_cap::BootImageHandle, SyscallStatus> {
    let Ok(slot_u32) = u32::try_from(slot_raw) else {
        emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
        return Err(SyscallStatus::InvalidCapability);
    };
    let cspace = st
        .coord
        .runtime()
        .cspace(caller.pid, caller.epoch)
        .map_err(|e| e.to_syscall_status())?;
    let entry = cspace
        .get_live(st.coord.domains(), CapSlot(slot_u32))
        .map_err(|e| {
            let s = e.to_syscall_status();
            emit_cap_deny(caller, slot_raw, s, op);
            s
        })?;
    match &entry.cap {
        KernelCap::ImageRead { image, .. } => Ok(*image),
        _ => {
            emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
            Err(SyscallStatus::InvalidCapability)
        }
    }
}

fn validate_caller_device_io(
    st: &GlobalKernelState,
    caller: CallerCtx,
    slot_raw: u64,
    required: IoClass,
    op: u64,
) -> Result<(halos_abi::PciBdf, IoClass, NonZeroEpoch), SyscallStatus> {
    let Ok(slot_u32) = u32::try_from(slot_raw) else {
        emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
        return Err(SyscallStatus::InvalidCapability);
    };
    let cspace = st
        .coord
        .runtime()
        .cspace(caller.pid, caller.epoch)
        .map_err(|e| e.to_syscall_status())?;
    let entry = cspace
        .get_live(st.coord.domains(), CapSlot(slot_u32))
        .map_err(|e| {
            let s = e.to_syscall_status();
            emit_cap_deny(caller, slot_raw, s, op);
            s
        })?;
    match &entry.cap {
        KernelCap::DeviceIo { grant, rights } => {
            if !required.is_subset_of(*rights) {
                emit_cap_deny(caller, slot_raw, SyscallStatus::PermissionDenied, op);
                return Err(SyscallStatus::PermissionDenied);
            }
            Ok((grant.bdf(), *rights, grant.grant_epoch()))
        }
        _ => {
            emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
            Err(SyscallStatus::InvalidCapability)
        }
    }
}

fn validate_caller_io_queue(
    st: &GlobalKernelState,
    caller: CallerCtx,
    slot_raw: u64,
    op: u64,
) -> Result<(PciBdf, u16, u16, NonZeroEpoch), SyscallStatus> {
    let Ok(slot_u32) = u32::try_from(slot_raw) else {
        emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
        return Err(SyscallStatus::InvalidCapability);
    };
    let cspace = st
        .coord
        .runtime()
        .cspace(caller.pid, caller.epoch)
        .map_err(|e| e.to_syscall_status())?;
    let entry = cspace
        .get_live(st.coord.domains(), CapSlot(slot_u32))
        .map_err(|e| {
            let s = e.to_syscall_status();
            emit_cap_deny(caller, slot_raw, s, op);
            s
        })?;
    match &entry.cap {
        KernelCap::IoQueue { grant } => Ok((
            grant.bdf(),
            grant.queue_index(),
            grant.max_descriptors(),
            grant.grant_epoch(),
        )),
        _ => {
            emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
            Err(SyscallStatus::InvalidCapability)
        }
    }
}

/// Validate a caller slot for `IO_BIND_IRQ` / `IO_ACK_IRQ`: accepts EITHER
/// `KernelCap::DeviceIo` with `IoClass::IRQ` OR `KernelCap::IoQueue`.
/// Returns `(bdf, is_io_queue, grant_epoch)`.
fn validate_caller_irq_cap(
    st: &GlobalKernelState,
    caller: CallerCtx,
    slot_raw: u64,
    op: u64,
) -> Result<(PciBdf, bool, NonZeroEpoch), SyscallStatus> {
    let Ok(slot_u32) = u32::try_from(slot_raw) else {
        emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
        return Err(SyscallStatus::InvalidCapability);
    };
    let cspace = st
        .coord
        .runtime()
        .cspace(caller.pid, caller.epoch)
        .map_err(|e| e.to_syscall_status())?;
    let entry = cspace
        .get_live(st.coord.domains(), CapSlot(slot_u32))
        .map_err(|e| {
            let s = e.to_syscall_status();
            emit_cap_deny(caller, slot_raw, s, op);
            s
        })?;
    match &entry.cap {
        KernelCap::DeviceIo { grant, rights } => {
            if !IoClass::IRQ.is_subset_of(*rights) {
                emit_cap_deny(caller, slot_raw, SyscallStatus::PermissionDenied, op);
                return Err(SyscallStatus::PermissionDenied);
            }
            Ok((grant.bdf(), false, grant.grant_epoch()))
        }
        KernelCap::IoQueue { grant } => Ok((grant.bdf(), true, grant.grant_epoch())),
        _ => {
            emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
            Err(SyscallStatus::InvalidCapability)
        }
    }
}

/// Validate a caller slot for `IO_READ_DEVICE_CFG`: accepts EITHER
/// `KernelCap::DeviceIo` with `IoClass::MMIO` OR `KernelCap::IoQueue`.
fn validate_caller_dev_cfg_cap(
    st: &GlobalKernelState,
    caller: CallerCtx,
    slot_raw: u64,
    op: u64,
) -> Result<PciBdf, SyscallStatus> {
    let Ok(slot_u32) = u32::try_from(slot_raw) else {
        emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
        return Err(SyscallStatus::InvalidCapability);
    };
    let cspace = st
        .coord
        .runtime()
        .cspace(caller.pid, caller.epoch)
        .map_err(|e| e.to_syscall_status())?;
    let entry = cspace
        .get_live(st.coord.domains(), CapSlot(slot_u32))
        .map_err(|e| {
            let s = e.to_syscall_status();
            emit_cap_deny(caller, slot_raw, s, op);
            s
        })?;
    match &entry.cap {
        KernelCap::DeviceIo { grant, rights } => {
            if !IoClass::MMIO.is_subset_of(*rights) {
                emit_cap_deny(caller, slot_raw, SyscallStatus::PermissionDenied, op);
                return Err(SyscallStatus::PermissionDenied);
            }
            Ok(grant.bdf())
        }
        KernelCap::IoQueue { grant } => Ok(grant.bdf()),
        _ => {
            emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
            Err(SyscallStatus::InvalidCapability)
        }
    }
}

/// Validate that `notify_slot_raw` (`0..64`) holds a live `Endpoint` capability
/// with `EpRights::RECV` targeting an open endpoint, returning `(EndpointHandle, EndpointId)`.
fn validate_caller_notify_endpoint(
    st: &GlobalKernelState,
    caller: CallerCtx,
    notify_slot_raw: u64,
    op: u64,
) -> Result<(EndpointHandle, EndpointId), SyscallStatus> {
    let Ok(slot_u32) = u32::try_from(notify_slot_raw) else {
        emit_cap_deny(caller, notify_slot_raw, SyscallStatus::InvalidCapability, op);
        return Err(SyscallStatus::InvalidCapability);
    };
    if slot_u32 >= 64 {
        emit_cap_deny(caller, notify_slot_raw, SyscallStatus::InvalidCapability, op);
        return Err(SyscallStatus::InvalidCapability);
    }
    let cspace = st
        .coord
        .runtime()
        .cspace(caller.pid, caller.epoch)
        .map_err(|e| e.to_syscall_status())?;
    let entry = cspace
        .get_live(st.coord.domains(), CapSlot(slot_u32))
        .map_err(|e| {
            let s = e.to_syscall_status();
            emit_cap_deny(caller, notify_slot_raw, s, op);
            s
        })?;
    match &entry.cap {
        KernelCap::Endpoint { ep, rights } => {
            if !EpRights::Recv.is_subset_of(*rights) {
                emit_cap_deny(caller, notify_slot_raw, SyscallStatus::PermissionDenied, op);
                return Err(SyscallStatus::PermissionDenied);
            }
            let Some(ep_obj) = st.coord.runtime().endpoints().get_by_handle(*ep) else {
                return Err(SyscallStatus::NotFound);
            };
            if !ep_obj.open {
                return Err(SyscallStatus::NotFound);
            }
            // N-1: Defense-in-depth domain isolation check on IRQ notification endpoint.
            let caller_domain_handle = st
                .coord
                .runtime()
                .processes()
                .get_live(caller.pid, caller.epoch)
                .ok()
                .and_then(|s| s.body())
                .map(|b| b.domain_handle)
                .ok_or(SyscallStatus::InvalidState)?;
            if !ep_obj.is_domain_permitted(caller_domain_handle) {
                emit_cap_deny(caller, notify_slot_raw, SyscallStatus::PermissionDenied, op);
                return Err(SyscallStatus::PermissionDenied);
            }
            Ok((*ep, ep_obj.id))
        }
        _ => {
            emit_cap_deny(caller, notify_slot_raw, SyscallStatus::InvalidCapability, op);
            Err(SyscallStatus::InvalidCapability)
        }
    }
}

fn validate_caller_trace(
    st: &GlobalKernelState,
    caller: CallerCtx,
    slot_raw: u64,
    required: TraceClass,
    op: u64,
) -> Result<(halos_cap::TraceSessionHandle, halos_abi::TraceScope, TraceClass), SyscallStatus> {
    let Ok(slot_u32) = u32::try_from(slot_raw) else {
        emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
        return Err(SyscallStatus::InvalidCapability);
    };
    let cspace = st
        .coord
        .runtime()
        .cspace(caller.pid, caller.epoch)
        .map_err(|e| e.to_syscall_status())?;
    let entry = cspace
        .get_live(st.coord.domains(), CapSlot(slot_u32))
        .map_err(|e| {
            let s = e.to_syscall_status();
            emit_cap_deny(caller, slot_raw, s, op);
            s
        })?;
    match &entry.cap {
        KernelCap::Trace { session, rights } => {
            if !required.is_subset_of(*rights) {
                emit_cap_deny(caller, slot_raw, SyscallStatus::PermissionDenied, op);
                return Err(SyscallStatus::PermissionDenied);
            }
            Ok((session.handle(), session.scope(), *rights))
        }
        _ => {
            emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, op);
            Err(SyscallStatus::InvalidCapability)
        }
    }
}

/// Primary multi-core Ring-0 `SYSCALL` dispatcher invoked by `scheduler::handle_syscall_trap`.
pub fn dispatch_syscall_smp(
    cpu: &'static PerCpu,
    pid: ProcessId,
    epoch: Epoch,
    domain: Option<DomainId>,
    tf: &TrapFrame,
) -> SyscallDispatchResult {
    let frame = SyscallFrame::from_trap(tf);
    let Some(selector) = OpSelector::from_u64(frame.selector) else {
        return SyscallDispatchResult {
            ret_val: 0,
            status: SyscallStatus::InvalidSelector,
            disposition: SyscallDisposition::ReturnToRing3,
        };
    };

    let phys_alloc = paging::phys_frame_allocator().expect("FrameAllocator initialized");
    let caller = CallerCtx {
        pid,
        epoch,
        domain,
        core: cpu.core_id as usize,
        phys_alloc,
    };

    let emitted_entry = htrace::is_provider_enabled(ProbeProvider::SYSCALL);
    let start_tsc = if emitted_entry {
        let ts = idt::read_tsc();
        let mut entry_evt = ProbeEvent::new_optional(
            ProbeProvider::SYSCALL,
            probe_id::SYSCALL_ENTRY,
            Some(pid),
            domain,
            [frame.selector, frame.arg0, frame.arg1, frame.arg2],
        );
        entry_evt.timestamp_tsc = ts;
        htrace::emit_probe(entry_evt);
        ts
    } else {
        0
    };

    let result = match selector {
        OpSelector::EndpointSend => handle_endpoint_send(cpu, caller, &frame),
        OpSelector::EndpointRecv => handle_endpoint_recv(cpu, caller, &frame, tf),
        OpSelector::EndpointWait => handle_endpoint_wait(cpu, caller, &frame, tf),
        OpSelector::CapInvoke => handle_cap_invoke(cpu, caller, &frame, tf),
        OpSelector::Trace => handle_trace(caller, &frame),
        OpSelector::Yield => handle_yield(cpu, caller, tf),
        OpSelector::PollPark => handle_poll_park(cpu, caller, &frame),
        OpSelector::ProcessExit => handle_process_exit(cpu, caller, &frame),
        OpSelector::QueryProcessTable => handle_query_process_table(cpu, caller, &frame),
        OpSelector::CaptureFrame => handle_capture_frame(cpu, caller, &frame),
        OpSelector::ActivateProcess
        | OpSelector::SuspendProcess
        | OpSelector::DestroyProcess => handle_direct_lifecycle(cpu, selector, caller, &frame, tf),
        OpSelector::CreateProcess
        | OpSelector::ConstructAddressSpace
        | OpSelector::RebindCapabilities
        | OpSelector::ManageDomain => handle_privileged_wire_command(cpu, selector, caller, &frame),
        OpSelector::CommitTopologyRegion => handle_commit_topology_region(caller, &frame),
    };

    if emitted_entry {
        let end_tsc = idt::read_tsc();
        let elapsed = end_tsc.wrapping_sub(start_tsc);
        let mut evt = ProbeEvent::new_optional(
            ProbeProvider::SYSCALL,
            probe_id::SYSCALL_EXIT,
            Some(pid),
            domain,
            [frame.selector, result.status as u64, elapsed, result.ret_val],
        );
        evt.timestamp_tsc = end_tsc;
        htrace::emit_probe(evt);
    }

    result
}

fn handle_endpoint_send(
    cpu: &'static PerCpu,
    caller: CallerCtx,
    frame: &SyscallFrame,
) -> SyscallDispatchResult {
    let Ok(slot_u32) = u32::try_from(frame.arg0) else {
        return ok_ret(0, SyscallStatus::InvalidCapability);
    };
    let Ok(src_va_usize) = usize::try_from(frame.arg1) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let Ok(user_len) = usize::try_from(frame.arg2) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let Ok(tag_u32) = u32::try_from(frame.arg3) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let cap_xfer_ptr = frame.arg4;
    if frame.arg5 != 0 || user_len > MAX_BULK_BYTES {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    }

    let mut wake_mask = 0u64;
    let mut deferred_io = DeferredIoReclaim::EMPTY;
    let res = {
        let mut st = KERNEL_STATE.lock();
        let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);

        let cap_transfer = if cap_xfer_ptr != 0 {
            let xfer_slice =
                match validate_caller_read(&st, &mapper, caller, cap_xfer_ptr, CAP_TRANSFER_WIRE_SIZE) {
                    Ok(s) => s,
                    Err(status) => return ok_ret(0, status),
                };
            let mut xfer_wire = [0u8; CAP_TRANSFER_WIRE_SIZE];
            if uaccess::copy_from_validated(&xfer_slice, &mut xfer_wire).is_err() {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            match CapTransfer::decode_exact(&xfer_wire) {
                Ok(xfer) => Some(xfer),
                Err(_) => return ok_ret(0, SyscallStatus::InvalidArgument),
            }
        } else {
            None
        };

        let poll_frames = cpu
            .is_in_stackless_poll()
            .then(|| cpu.core_poll_stack_active_frames());
        let reset_log = ResetOutcomeLog::new(&mut deferred_io);
        let send_res = {
            let (rt, io, vfs) = st.coord.split_mut();
            let mut cap = Ring0CapReclaimer::new(io, vfs, &reset_log);
            rt.send_user_va_message(
                caller.pid,
                caller.epoch,
                UserVaSendRequest {
                    slot: CapSlot(slot_u32),
                    tag: tag_u32,
                    src_va: VirtAddr(src_va_usize),
                    src_len: user_len,
                    cap_transfer,
                    core: caller.core,
                },
                UserIpcServices {
                    mapper: &mut mapper,
                    frame_alloc: caller.phys_alloc,
                    reclaimer: &mut cap,
                    poll_stack: poll_frames.as_ref(),
                },
            )
        };
        reset_log.flush_live_unpins(
            st.coord.runtime_mut(),
            &mut mapper,
            caller.phys_alloc,
        );
        if let Ok((_, ref woken)) = send_res {
            wake_mask = enqueue_woken_under_lock(&mut st, woken);
        }
        send_res
    };

    finish_deferred_io_reclaim(&mut deferred_io, caller.phys_alloc);
    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }

    match res {
        Ok(_) => {
            if htrace::is_provider_enabled(ProbeProvider::IPC) {
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_SEND,
                    Some(caller.pid),
                    caller.domain,
                    [slot_u32 as u64, user_len as u64, tag_u32 as u64, 0],
                ));
            }
            ok_ret(user_len as u64, SyscallStatus::Ok)
        }
        Err(err) => {
            let status = err.to_syscall_status();
            if htrace::is_provider_enabled(ProbeProvider::IPC) {
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_SEND,
                    Some(caller.pid),
                    caller.domain,
                    [slot_u32 as u64, user_len as u64, tag_u32 as u64, status as u64],
                ));
            }
            ok_ret(0, status)
        }
    }
}

fn handle_endpoint_recv(
    cpu: &'static PerCpu,
    caller: CallerCtx,
    frame: &SyscallFrame,
    tf: &TrapFrame,
) -> SyscallDispatchResult {
    let Ok(slot_u32) = u32::try_from(frame.arg0) else {
        return ok_ret(0, SyscallStatus::InvalidCapability);
    };
    let Ok(dst_va_usize) = usize::try_from(frame.arg1) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let Ok(user_buf_cap) = usize::try_from(frame.arg2) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let Some(mode) = RecvMode::from_u64(frame.arg3) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let Ok(meta_va_usize) = usize::try_from(frame.arg4) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    if frame.arg5 != 0 {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    }

    let mut deferred_io = DeferredIoReclaim::EMPTY;
    let in_stackless = cpu.is_in_stackless_poll();
    let poll_frames = in_stackless.then(|| cpu.core_poll_stack_active_frames());
    // Mark CorePollStack write ranges dirty up front on synchronous non-blocking
    // receives so cross-domain zero-scrubbing is structurally immune to any
    // partial-write error path inside `park_on_recv_user_va` (`SIMPLIFY-1`).
    if in_stackless && matches!(mode, RecvMode::NonBlocking) {
        cpu.mark_poll_stack_dirty_range(frame.arg1, user_buf_cap);
        if frame.arg4 != 0 {
            cpu.mark_poll_stack_dirty_range(frame.arg4, RECV_META_WIRE_SIZE);
        }
    }
    let mut need_async_fault = false;
    let recv_res = {
        let mut st = KERNEL_STATE.lock();
        // MF-3 Barrier 1: If a Case B async DMA fault latched while entering `EndpointRecv`,
        // isolate out-of-line instead of parking as a zombie driver!
        if st.has_pending_async_fault(caller.pid, caller.epoch) {
            need_async_fault = true;
            Ok(UserRecvOutcome::Parked)
        } else {
            let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
            let reset_log = ResetOutcomeLog::new(&mut deferred_io);
            let r = {
                let (rt, io, vfs) = st.coord.split_mut();
                let mut cap = Ring0CapReclaimer::new(io, vfs, &reset_log);
                rt.park_on_recv_user_va(
                    caller.pid,
                    caller.epoch,
                    UserVaRecvRequest {
                        slot: CapSlot(slot_u32),
                        mode,
                        dst_va: VirtAddr(dst_va_usize),
                        dst_cap: user_buf_cap,
                        meta_va: VirtAddr(meta_va_usize),
                    },
                    UserIpcServices {
                        mapper: &mut mapper,
                        frame_alloc: caller.phys_alloc,
                        reclaimer: &mut cap,
                        poll_stack: poll_frames.as_ref(),
                    },
                )
            };
            reset_log.flush_live_unpins(
                st.coord.runtime_mut(),
                &mut mapper,
                caller.phys_alloc,
            );
            if matches!(r, Ok(UserRecvOutcome::Parked)) {
                save_and_leave_running_under_lock(
                    cpu,
                    &mut st,
                    caller.pid,
                    caller.epoch,
                    tf,
                    0,
                    SyscallStatus::WouldBlock,
                );
                cpu.async_fault_pending.store(false, Ordering::Release);
            }
            r
        }
    };
    finish_deferred_io_reclaim(&mut deferred_io, caller.phys_alloc);
    if need_async_fault && isolate_running_async_fault_out_of_line(cpu, caller.pid, caller.epoch, tf)
    {
        return SyscallDispatchResult {
            ret_val: 0,
            status: SyscallStatus::InvalidState,
            disposition: SyscallDisposition::Reschedule {
                already_left_root: true,
            },
        };
    }

    match recv_res {
        Ok(UserRecvOutcome::Delivered(meta)) => {
            if htrace::is_provider_enabled(ProbeProvider::IPC) {
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_RECV,
                    Some(caller.pid),
                    caller.domain,
                    [
                        slot_u32 as u64,
                        meta.len as u64,
                        meta.sender_pid.get(),
                        meta.sender_domain.get(),
                    ],
                ));
            }
            ok_ret(meta.len as u64, SyscallStatus::Ok)
        }
        Ok(UserRecvOutcome::CapacityExceeded(meta)) => {
            if htrace::is_provider_enabled(ProbeProvider::IPC) {
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_RECV,
                    Some(caller.pid),
                    caller.domain,
                    [
                        slot_u32 as u64,
                        0,
                        meta.tag as u64,
                        SyscallStatus::CapacityExceeded as u64,
                    ],
                ));
            }
            ok_ret(0, SyscallStatus::CapacityExceeded)
        }
        Ok(UserRecvOutcome::WouldBlock) => {
            if htrace::is_provider_enabled(ProbeProvider::IPC) {
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_RECV,
                    Some(caller.pid),
                    caller.domain,
                    [slot_u32 as u64, 0, 0, SyscallStatus::WouldBlock as u64],
                ));
            }
            ok_ret(0, SyscallStatus::WouldBlock)
        }
        Ok(UserRecvOutcome::Parked) => {
            if htrace::is_provider_enabled(ProbeProvider::IPC) {
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_PARK,
                    Some(caller.pid),
                    caller.domain,
                    [slot_u32 as u64, user_buf_cap as u64, 0, 0],
                ));
            }
            SyscallDispatchResult {
                ret_val: 0,
                status: SyscallStatus::WouldBlock,
                disposition: SyscallDisposition::Reschedule {
                    already_left_root: false,
                },
            }
        }
        Err(err) => {
            let status = err.to_syscall_status();
            if htrace::is_provider_enabled(ProbeProvider::IPC) {
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_RECV,
                    Some(caller.pid),
                    caller.domain,
                    [slot_u32 as u64, 0, 0, status as u64],
                ));
            }
            ok_ret(0, status)
        }
    }
}

fn handle_endpoint_wait(
    cpu: &'static PerCpu,
    caller: CallerCtx,
    frame: &SyscallFrame,
    tf: &TrapFrame,
) -> SyscallDispatchResult {
    let ep_slot_mask = frame.arg0;
    let timeout_ns = frame.arg1;
    if ep_slot_mask == 0 || (frame.arg2 | frame.arg3 | frame.arg4 | frame.arg5) != 0 {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    }
    let timeout = match timeout_ns {
        0 => WaitTimeout::NonBlockingProbe,
        u64::MAX => WaitTimeout::Infinite,
        ns => WaitTimeout::Finite {
            deadline_tsc: idt::read_tsc().saturating_add(arch::ns_to_tsc(ns)),
        },
    };
    let mut need_async_fault = false;
    let outcome = {
        let mut st = KERNEL_STATE.lock();
        // MF-3 Barrier 1: Close Case B `EndpointWait` parking race — isolate immediately
        // if an asynchronous DMA fault is latched rather than parking as an un-isolated zombie!
        if st.has_pending_async_fault(caller.pid, caller.epoch) {
            need_async_fault = true;
            Ok(EndpointWaitOutcome::Parked)
        } else {
            let r = st
                .coord
                .runtime_mut()
                .endpoint_wait(caller.pid, caller.epoch, ep_slot_mask, timeout);
            if matches!(r, Ok(EndpointWaitOutcome::Parked)) {
                save_and_leave_running_under_lock(
                    cpu,
                    &mut st,
                    caller.pid,
                    caller.epoch,
                    tf,
                    0,
                    SyscallStatus::WouldBlock,
                );
                cpu.async_fault_pending.store(false, Ordering::Release);
            }
            r
        }
    };
    if need_async_fault && isolate_running_async_fault_out_of_line(cpu, caller.pid, caller.epoch, tf)
    {
        return SyscallDispatchResult {
            ret_val: 0,
            status: SyscallStatus::InvalidState,
            disposition: SyscallDisposition::Reschedule {
                already_left_root: true,
            },
        };
    }
    match outcome {
        Ok(EndpointWaitOutcome::Ready(ready_mask)) => {
            if htrace::is_provider_enabled(ProbeProvider::IPC) {
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_WAIT,
                    Some(caller.pid),
                    caller.domain,
                    [ep_slot_mask, ready_mask, timeout_ns, SyscallStatus::Ok as u64],
                ));
            }
            ok_ret(ready_mask, SyscallStatus::Ok)
        }
        Ok(EndpointWaitOutcome::WouldBlock) => {
            if htrace::is_provider_enabled(ProbeProvider::IPC) {
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_WAIT,
                    Some(caller.pid),
                    caller.domain,
                    [
                        ep_slot_mask,
                        0,
                        timeout_ns,
                        SyscallStatus::WouldBlock as u64,
                    ],
                ));
            }
            ok_ret(0, SyscallStatus::WouldBlock)
        }
        Ok(EndpointWaitOutcome::Parked) => {
            if htrace::is_provider_enabled(ProbeProvider::IPC) {
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_WAIT,
                    Some(caller.pid),
                    caller.domain,
                    [
                        ep_slot_mask,
                        0,
                        timeout_ns,
                        SyscallStatus::WouldBlock as u64,
                    ],
                ));
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_PARK,
                    Some(caller.pid),
                    caller.domain,
                    [ep_slot_mask, timeout_ns, 0, 0],
                ));
            }
            SyscallDispatchResult {
                ret_val: 0,
                status: SyscallStatus::WouldBlock,
                disposition: SyscallDisposition::Reschedule {
                    already_left_root: false,
                },
            }
        }
        Err(err) => {
            let status = err.to_syscall_status();
            if htrace::is_provider_enabled(ProbeProvider::IPC) {
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_WAIT,
                    Some(caller.pid),
                    caller.domain,
                    [ep_slot_mask, 0, timeout_ns, status as u64],
                ));
            }
            ok_ret(0, status)
        }
    }
}

fn handle_commit_topology_region(
    caller: CallerCtx,
    frame: &SyscallFrame,
) -> SyscallDispatchResult {
    // Table 5.2a (`SENTINEL-SPEC §4.3.2, §5.2`, `QA-024 §4`):
    // RDI = CapSlot (PROC_LIFECYCLE), RSI = bank_id (0 | 1), RDX = commit_seq,
    // R10 | R8 | R9 == 0.
    if (frame.arg3 | frame.arg4 | frame.arg5) != 0 {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    }
    let Some(bank) = u32::try_from(frame.arg1).ok().and_then(TopologyBankId::from_u32) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let expected_commit_seq = frame.arg2;
    let op = OpSelector::CommitTopologyRegion as u64;

    let st = KERNEL_STATE.lock();
    let caller_role = st
        .coord
        .runtime()
        .processes()
        .get_live(caller.pid, caller.epoch)
        .ok()
        .and_then(ProcessSlotState::role);
    if caller_role != Some(SlotRole::SupervisorCore) {
        emit_cap_deny(caller, frame.arg0, SyscallStatus::PermissionDenied, op);
        return ok_ret(0, SyscallStatus::PermissionDenied);
    }
    if let Err(status) =
        validate_caller_authority(&st, caller, frame.arg0, CapClass::PROC_LIFECYCLE, op)
    {
        return ok_ret(0, status);
    }
    let Some(topo) = crate::kernel::pcb::topology_state_frames() else {
        return ok_ret(0, SyscallStatus::NotFound);
    };
    let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
    match halos_mem::verify_and_commit_topology_bank(
        &mut mapper,
        topo,
        bank,
        expected_commit_seq,
        caller.epoch,
    ) {
        Ok(hdr) => ok_ret(hdr.committed_seq, SyscallStatus::Ok),
        Err(err) => ok_ret(0, err.to_syscall_status()),
    }
}

fn handle_trace(caller: CallerCtx, frame: &SyscallFrame) -> SyscallDispatchResult {
    let Ok(wire_len) = usize::try_from(frame.arg1) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    if wire_len == 0 || wire_len > 64 {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    }

    let res = {
        let st = KERNEL_STATE.lock();
        let mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
        validate_caller_read(&st, &mapper, caller, frame.arg0, wire_len)
            .and_then(|slice| syscall::emit_trace_from_frame(&slice))
    };

    match res {
        Ok(rec) => {
            if htrace::is_provider_enabled(ProbeProvider::USDT) {
                let mut evt = ProbeEvent::new_optional(
                    ProbeProvider::USDT,
                    probe_id::USDT_USER,
                    Some(caller.pid),
                    caller.domain,
                    [rec.event_id as u64, rec.args[0], rec.args[1], rec.args[2]],
                );
                evt.flags = rec.level as u16;
                htrace::emit_probe(evt);
            }
            ok_ret(rec.event_id as u64, SyscallStatus::Ok)
        }
        Err(status) => ok_ret(0, status),
    }
}

fn handle_yield(cpu: &'static PerCpu, caller: CallerCtx, tf: &TrapFrame) -> SyscallDispatchResult {
    // Stackless processes must yield cooperatively via `PollPark` (`POLL_PARK_SELF_WAKE_MASK`),
    // never `OpSelector::Yield` (`EXEC-MODEL-SPEC §4.3`, `QA-019`).
    if cpu.is_in_stackless_poll() {
        return ok_ret(0, SyscallStatus::InvalidState);
    }
    let n = syscall::record_yield();
    if htrace::is_provider_enabled(ProbeProvider::SCHED) {
        htrace::emit_probe(ProbeEvent::new_optional(
            ProbeProvider::SCHED,
            probe_id::SCHED_YIELD,
            Some(caller.pid),
            caller.domain,
            [caller.epoch.get(), 0, 0, 0],
        ));
    }
    let mut need_async_fault = false;
    let wake_mask = {
        let mut st = KERNEL_STATE.lock();
        if st.has_pending_async_fault(caller.pid, caller.epoch) {
            need_async_fault = true;
            0
        } else {
            save_and_leave_running_under_lock(
                cpu,
                &mut st,
                caller.pid,
                caller.epoch,
                tf,
                n,
                SyscallStatus::Ok,
            );
            cpu.async_fault_pending.store(false, Ordering::Release);
            if let Ok(Some((slot_idx, ep, prio))) = st
                .coord
                .runtime_mut()
                .yield_running_smp(caller.pid, caller.epoch)
            {
                enqueue_runnable_under_lock(&mut st, slot_idx, ep, prio)
            } else {
                0
            }
        }
    };
    if need_async_fault {
        let _ = isolate_running_async_fault_out_of_line(cpu, caller.pid, caller.epoch, tf);
    }
    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }
    SyscallDispatchResult {
        ret_val: n,
        status: SyscallStatus::Ok,
        disposition: SyscallDisposition::Reschedule {
            already_left_root: true,
        },
    }
}

fn handle_poll_park(
    cpu: &'static PerCpu,
    caller: CallerCtx,
    frame: &SyscallFrame,
) -> SyscallDispatchResult {
    // Table 5.2a (`SENTINEL-SPEC §5.2`, `QA-020` rule 2b):
    // RDI = next_state (u32), RSI = wait_ep_mask (u64), RDX = arena_bump_off (u32),
    // R10 | R8 | R9 == 0.
    if (frame.arg3 | frame.arg4 | frame.arg5) != 0 {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    }
    let Ok(next_state) = u32::try_from(frame.arg0) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let Ok(arena_bump_off) = u32::try_from(frame.arg2) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let req = PollParkRequest {
        next_state,
        wait_ep_mask: frame.arg1,
        arena_bump_off,
    };

    let mut wake_mask = 0u64;
    let mut need_async_fault = false;
    let res = {
        let mut st = KERNEL_STATE.lock();
        // MF-3 Barrier 1: Isolate latched Case B async DMA fault on `PollPark` before
        // parking in `QuiescentAwait` or re-enqueuing `ReadyImmediate`!
        if st.has_pending_async_fault(caller.pid, caller.epoch) {
            need_async_fault = true;
            Ok(PollParkOutcome::Parked)
        } else {
            let r = st
                .coord
                .runtime_mut()
                .poll_park_atomic(caller.pid, caller.epoch, req);
            if let Ok(outcome) = r {
                if let Ok(slot) = st
                    .coord
                    .runtime()
                    .processes()
                    .get_live(caller.pid, caller.epoch)
                    && let Some(body) = slot.body()
                {
                    let prio = body.priority;
                    ungraft_stackless_if_active(cpu, &body.mem.space.root);
                    unsafe {
                        body.mem.space.root.leave_published_root(caller.core);
                    }
                    if matches!(outcome, PollParkOutcome::ReadyImmediate { .. }) {
                        wake_mask = enqueue_runnable_under_lock(
                            &mut st,
                            caller.pid.slot_index(),
                            caller.epoch,
                            prio,
                        );
                    }
                } else {
                    cpu.in_stackless_poll.store(false, Ordering::Release);
                }
                cpu.clear_current_proc();
                cpu.async_fault_pending.store(false, Ordering::Release);
            }
            r
        }
    };
    if need_async_fault {
        let zero_tf = TrapFrame::default();
        let _ = isolate_running_async_fault_out_of_line(cpu, caller.pid, caller.epoch, &zero_tf);
    }
    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }
    match res {
        Ok(_) => {
            if !need_async_fault && htrace::is_provider_enabled(ProbeProvider::SCHED) {
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::SCHED,
                    probe_id::SCHED_POLL_PARK,
                    Some(caller.pid),
                    caller.domain,
                    [caller.epoch.get(), next_state as u64, req.wait_ep_mask, 0],
                ));
            }
            SyscallDispatchResult {
                ret_val: 0,
                status: SyscallStatus::Ok,
                disposition: SyscallDisposition::Reschedule {
                    already_left_root: true,
                },
            }
        }
        Err(err) => ok_ret(0, err.to_syscall_status()),
    }
}

fn handle_process_exit(
    cpu: &'static PerCpu,
    caller: CallerCtx,
    frame: &SyscallFrame,
) -> SyscallDispatchResult {
    let exit_code = frame.arg0 as i32;
    let mut deferred = DeferredMemSlot::EMPTY;
    let mut wake_mask = 0u64;
    {
        let mut st = KERNEL_STATE.lock();
        // Fail closed BEFORE touching CR3 / `current_proc`: `SupervisorCore` MUST
        // never silently exit unrecovered (`SENTINEL-SPEC §4.3.1`), and invalid/stale
        // callers must not leave their address space before erroring.
        match st.coord.runtime().processes().get_live(caller.pid, caller.epoch) {
            Ok(slot) => {
                if slot.role() == Some(SlotRole::SupervisorCore) {
                    return ok_ret(0, SyscallStatus::PermissionDenied);
                }
                if matches!(
                    slot,
                    ProcessSlotState::Faulted { .. } | ProcessSlotState::Exited { .. }
                ) {
                    return ok_ret(0, SyscallStatus::InvalidState);
                }
            }
            Err(err) => return ok_ret(0, err.to_syscall_status()),
        }

        // Ungraft + scrub `CorePollStack` (if stackless), switch CR3 back to master_pml4,
        // and clear `active_cpus` + `current_proc` BEFORE extracting ProcessMemory.
        if let Ok(mem) = st.coord.runtime().proc_mem(caller.pid, caller.epoch) {
            ungraft_stackless_if_active(cpu, &mem.space.root);
            unsafe {
                mem.space.root.leave_published_root(caller.core);
            }
        } else {
            cpu.in_stackless_poll.store(false, Ordering::Release);
        }
        cpu.clear_current_proc();
        remove_from_runq_under_lock(&mut st, caller.pid.slot_index());
        let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
        if let Ok((_, woken)) = st.coord.exit_process_deferred(
            caller.pid,
            caller.epoch,
            exit_code,
            (&mut mapper, caller.phys_alloc),
            &mut deferred,
        ) {
            wake_mask = enqueue_woken_under_lock(&mut st, &woken);
        }
    }

    // Execute batched shootdown IPI + frame free STRICTLY OUTSIDE KERNEL_STATE (`QA-017` rule 2).
    finish_deferred_reclaim(&mut deferred, caller.phys_alloc);
    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }

    SyscallDispatchResult {
        ret_val: 0,
        status: SyscallStatus::Ok,
        disposition: SyscallDisposition::Reschedule {
            already_left_root: true,
        },
    }
}

#[allow(clippy::too_many_lines)]
fn handle_cap_invoke(
    cpu: &'static PerCpu,
    caller: CallerCtx,
    frame: &SyscallFrame,
    tf: &TrapFrame,
) -> SyscallDispatchResult {
    let slot_raw = frame.arg0;
    let sub_sel = frame.arg1;
    match sub_sel {
        cap_invoke::IMAGE_READ_LEN => {
            let st = KERNEL_STATE.lock();
            let image = match validate_caller_image_read(&st, caller, slot_raw, sub_sel) {
                Ok(h) => h,
                Err(status) => return ok_ret(0, status),
            };
            let Some(reg) = st.modules else {
                return ok_ret(0, SyscallStatus::NotFound);
            };
            match reg.get_by_handle(image) {
                Some(rec) => ok_ret(rec.bytes.len() as u64, SyscallStatus::Ok),
                None => ok_ret(0, SyscallStatus::NotFound),
            }
        }
        cap_invoke::IMAGE_READ_SLICE => {
            let offset = frame.arg2;
            let user_dst_ptr = frame.arg3;
            let Ok(req_len) = usize::try_from(frame.arg4) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let st = KERNEL_STATE.lock();
            let image = match validate_caller_image_read(&st, caller, slot_raw, sub_sel) {
                Ok(h) => h,
                Err(status) => return ok_ret(0, status),
            };
            let Some(reg) = st.modules else {
                return ok_ret(0, SyscallStatus::NotFound);
            };
            let Some(slice) = reg.read_slice_by_handle(image, offset, req_len) else {
                return ok_ret(0, SyscallStatus::NotFound);
            };
            if !slice.is_empty() {
                let mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
                let mut check_off = 0usize;
                while check_off < slice.len() {
                    let step = (slice.len() - check_off).min(IMAGE_SLICE_COPY_CHUNK);
                    let Some(chunk_va) = user_dst_ptr.checked_add(check_off as u64) else {
                        return ok_ret(0, SyscallStatus::InvalidArgument);
                    };
                    if let Err(status) = validate_caller_write(&st, &mapper, caller, chunk_va, step)
                    {
                        return ok_ret(0, status);
                    }
                    check_off += step;
                }
                let mut copy_off = 0usize;
                while copy_off < slice.len() {
                    let step = (slice.len() - copy_off).min(IMAGE_SLICE_COPY_CHUNK);
                    let chunk_va = user_dst_ptr + copy_off as u64;
                    let dst_slice = match validate_caller_write(&st, &mapper, caller, chunk_va, step)
                    {
                        Ok(s) => s,
                        Err(status) => return ok_ret(0, status),
                    };
                    if uaccess::copy_to_validated(&dst_slice, &slice[copy_off..copy_off + step])
                        .is_err()
                    {
                        return ok_ret(0, SyscallStatus::InvalidArgument);
                    }
                    copy_off += step;
                }
            }
            ok_ret(slice.len() as u64, SyscallStatus::Ok)
        }
        cap_invoke::POP_KERNEL_EVENT => {
            let user_dst_ptr = frame.arg2;
            let Ok(user_cap) = usize::try_from(frame.arg3) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let mut st = KERNEL_STATE.lock();
            if let Err(status) =
                validate_caller_authority(&st, caller, slot_raw, CapClass::OBSERVE, sub_sel)
            {
                return ok_ret(0, status);
            }
            let Some(&evt) = st.coord.peek_kernel_event() else {
                return ok_ret(0, SyscallStatus::WouldBlock);
            };
            let mut buf = [0u8; 64];
            let mut writer = WireWriter::new(&mut buf);
            if evt.encode(&mut writer).is_err() {
                return ok_ret(0, SyscallStatus::CapacityExceeded);
            }
            let encoded = writer.written();
            if encoded.len() > user_cap {
                return ok_ret(0, SyscallStatus::CapacityExceeded);
            }
            let mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
            let dst_slice = match validate_caller_write(&st, &mapper, caller, user_dst_ptr, encoded.len()) {
                Ok(s) => s,
                Err(status) => return ok_ret(0, status),
            };
            if uaccess::copy_to_validated(&dst_slice, encoded).is_err() {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let _ = st.coord.pop_kernel_event();
            ok_ret(encoded.len() as u64, SyscallStatus::Ok)
        }
        cap_invoke::CREATE_ENDPOINT => {
            let Some(ep_id) = EndpointId::new(frame.arg2) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let Some(domain_id) = DomainId::new(frame.arg3) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let bulk_quota = if frame.arg5 == 0 {
                halos_ipc::DEFAULT_ENDPOINT_BULK_QUOTA
            } else if frame.arg5 <= halos_ipc::MAX_ENDPOINT_BULK_QUOTA as u64 {
                frame.arg5 as u32
            } else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let mut st = KERNEL_STATE.lock();
            if let Err(status) =
                validate_caller_authority(&st, caller, slot_raw, CapClass::IPC_ROUTE, sub_sel)
            {
                return ok_ret(0, status);
            }
            let Some(domain_handle) = st.coord.domains().lookup_by_id(domain_id) else {
                return ok_ret(0, SyscallStatus::NotFound);
            };
            let peer_handle = if frame.arg4 == 0 {
                None
            } else {
                let Some(peer_id) = DomainId::new(frame.arg4) else {
                    return ok_ret(0, SyscallStatus::InvalidArgument);
                };
                let Some(ph) = st.coord.domains().lookup_by_id(peer_id) else {
                    return ok_ret(0, SyscallStatus::NotFound);
                };
                Some(ph)
            };
            let ep_epoch = match st.coord.runtime().endpoints().get(ep_id) {
                None => Epoch::INITIAL,
                Some(existing) if !existing.open => match existing.epoch.checked_next() {
                    Some(next) => next,
                    None => return ok_ret(0, SyscallStatus::CapacityExceeded),
                },
                Some(_) => return ok_ret(0, SyscallStatus::AlreadyExists),
            };
            let res = match peer_handle {
                None => st
                    .coord
                    .create_endpoint_with_quota(ep_id, domain_handle, ep_epoch, bulk_quota),
                Some(ph) => st.coord.create_bridged_endpoint_with_quota(
                    ep_id,
                    domain_handle,
                    ph,
                    ep_epoch,
                    bulk_quota,
                ),
            };
            match res {
                Ok(_) => ok_ret(ep_id.get(), SyscallStatus::Ok),
                Err(KernelError::Ipc(e)) => ok_ret(0, e.to_syscall_status()),
                Err(KernelError::Mem(_)) => ok_ret(0, SyscallStatus::InvalidArgument),
            }
        }
        cap_invoke::CLOSE_ENDPOINT => {
            let Some(ep_id) = EndpointId::new(frame.arg2) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let mut wake_mask = 0u64;
            let mut deferred_io = DeferredIoReclaim::EMPTY;
            let res = {
                let mut st = KERNEL_STATE.lock();
                if let Err(status) =
                    validate_caller_authority(&st, caller, slot_raw, CapClass::IPC_ROUTE, sub_sel)
                {
                    return ok_ret(0, status);
                }
                let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
                let reset_log = ResetOutcomeLog::new(&mut deferred_io);
                let close_res = {
                    let (rt, io, vfs) = st.coord.split_mut();
                    let mut cap = Ring0CapReclaimer::new(io, vfs, &reset_log);
                    rt.close_endpoint_with(ep_id, &mut cap, Some(caller.phys_alloc))
                };
                reset_log.flush_live_unpins(
                    st.coord.runtime_mut(),
                    &mut mapper,
                    caller.phys_alloc,
                );
                if let Ok((_, ref woken)) = close_res {
                    wake_mask = enqueue_woken_under_lock(&mut st, woken);
                }
                close_res
            };
            finish_deferred_io_reclaim(&mut deferred_io, caller.phys_alloc);
            if wake_mask != 0 {
                send_wake_ipis(wake_mask);
            }
            match res {
                Ok((evicted, _)) => ok_ret(evicted.len() as u64, SyscallStatus::Ok),
                Err(err) => ok_ret(0, err.to_syscall_status()),
            }
        }
        cap_invoke::FIND_BOOT_MODULE => {
            let name_ptr = frame.arg2;
            let Ok(name_len) = usize::try_from(frame.arg3) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            if name_len == 0 || name_len > halos_abi::BUNDLE_NAME_SIZE {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let st = KERNEL_STATE.lock();
            if let Err(status) =
                validate_caller_authority(&st, caller, slot_raw, CapClass::OBSERVE, sub_sel)
            {
                return ok_ret(0, status);
            }
            let mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
            let name_slice = match validate_caller_read(&st, &mapper, caller, name_ptr, name_len) {
                Ok(s) => s,
                Err(status) => return ok_ret(0, status),
            };
            let mut name_buf = [0u8; halos_abi::BUNDLE_NAME_SIZE];
            if uaccess::copy_from_validated(&name_slice, &mut name_buf[..name_len]).is_err() {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let Ok(name_str) = core::str::from_utf8(&name_buf[..name_len]) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let Some(reg) = st.modules else {
                return ok_ret(0, SyscallStatus::NotFound);
            };
            match reg.find_by_name(name_str) {
                Some(rec) => ok_ret(rec.module_id.get() as u64, SyscallStatus::Ok),
                None => ok_ret(0, SyscallStatus::NotFound),
            }
        }
        cap_invoke::FIND_PCI_DEVICE => {
            {
                let st = KERNEL_STATE.lock();
                if let Err(status) =
                    validate_caller_authority(&st, caller, slot_raw, CapClass::OBSERVE, sub_sel)
                {
                    return ok_ret(0, status);
                }
            }
            let Ok(vendor_id) = u16::try_from(frame.arg2) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let Ok(device_id) = u16::try_from(frame.arg3) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let Ok(instance_ordinal) = u8::try_from(frame.arg4) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let Ok(class_code_mask) = u32::try_from(frame.arg5) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            if vendor_id == 0 {
                return ok_ret(0, SyscallStatus::NotFound);
            }
            match pci::find_device(vendor_id, device_id, instance_ordinal, class_code_mask) {
                Some(dev) => ok_ret(dev.bdf.to_u32() as u64, SyscallStatus::Ok),
                None => ok_ret(0, SyscallStatus::NotFound),
            }
        }
        cap_invoke::IO_MAP_MMIO
        | cap_invoke::IO_ALLOC_DMA
        | cap_invoke::IO_FREE_DMA
        | cap_invoke::IO_BIND_IRQ
        | cap_invoke::IO_ACK_IRQ
        | cap_invoke::IO_RESET_DEVICE
        | cap_invoke::IO_QUEUE_SETUP
        | cap_invoke::IO_QUEUE_SUBMIT
        | cap_invoke::IO_QUEUE_COMPLETE
        | cap_invoke::IO_READ_DEVICE_CFG => handle_cap_invoke_io(caller, frame, slot_raw, sub_sel),
        cap_invoke::TRACE_SESSION_CONFIGURE => {
            let new_mask_raw = frame.arg2;
            let out_status_ptr = frame.arg3;
            let Ok(out_status_cap) = usize::try_from(frame.arg4) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let mut wake_mask = 0u64;
            let cfg_res = {
                let mut st = KERNEL_STATE.lock();
                let (session_handle, _scope, _) = match validate_caller_trace(
                    &st,
                    caller,
                    slot_raw,
                    TraceClass::CONFIGURE,
                    sub_sel,
                ) {
                    Ok(t) => t,
                    Err(status) => return ok_ret(0, status),
                };
                let Some(notify_op) = cap_invoke::unpack_trace_notify_bind(frame.arg5) else {
                    return ok_ret(0, SyscallStatus::InvalidArgument);
                };
                let resolved_notify = match notify_op {
                    TraceNotifyBindOp::Keep => ResolvedNotifyUpdate::Keep,
                    TraceNotifyBindOp::Unbind => ResolvedNotifyUpdate::Unbind,
                    TraceNotifyBindOp::Bind {
                        ep_slot,
                        signal_bit,
                        watermark,
                    } => {
                        let slots_per_cpu = match htrace::session_ring_slots_per_cpu(session_handle)
                        {
                            Ok(n) => n,
                            Err(status) => return ok_ret(0, status),
                        };
                        if watermark == 0 || u64::from(watermark) > slots_per_cpu {
                            return ok_ret(0, SyscallStatus::InvalidArgument);
                        }
                        let (ep_handle, _) = match validate_caller_notify_endpoint(
                            &st,
                            caller,
                            u64::from(ep_slot.0),
                            sub_sel,
                        ) {
                            Ok(pair) => pair,
                            Err(status) => return ok_ret(0, status),
                        };
                        ResolvedNotifyUpdate::Bind {
                            ep: ep_handle,
                            signal_bit,
                            watermark,
                        }
                    }
                };
                let target_mask = if new_mask_raw == cap_invoke::TRACE_CONFIGURE_QUERY {
                    None
                } else {
                    let Ok(mask_u32) = u32::try_from(new_mask_raw) else {
                        return ok_ret(0, SyscallStatus::InvalidArgument);
                    };
                    let Some(new_mask) = ProbeProvider::from_bits(mask_u32) else {
                        return ok_ret(0, SyscallStatus::InvalidArgument);
                    };
                    Some(new_mask)
                };
                let status_rec = match htrace::preview_session_status(session_handle, target_mask) {
                    Ok(s) => s,
                    Err(status) => return ok_ret(0, status),
                };
                if out_status_ptr != 0 {
                    if out_status_cap < cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE {
                        return ok_ret(0, SyscallStatus::CapacityExceeded);
                    }
                    let mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
                    let status_slice = match validate_caller_write(
                        &st,
                        &mapper,
                        caller,
                        out_status_ptr,
                        cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE,
                    ) {
                        Ok(s) => s,
                        Err(status) => return ok_ret(0, status),
                    };
                    let mut buf = [0u8; cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE];
                    let _ = status_rec.encode_bytes(&mut buf);
                    if uaccess::copy_to_validated(&status_slice, &buf).is_err() {
                        return ok_ret(0, SyscallStatus::InvalidArgument);
                    }
                }
                match htrace::commit_session_config(session_handle, target_mask, resolved_notify) {
                    Ok(active_mask) => {
                        wake_mask = htrace::flush_pending_wakes_under_lock(&mut st);
                        Ok(active_mask)
                    }
                    Err(status) => Err(status),
                }
            };
            if wake_mask != 0 {
                send_wake_ipis(wake_mask);
            }
            match cfg_res {
                Ok(active_mask) => ok_ret(active_mask as u64, SyscallStatus::Ok),
                Err(status) => ok_ret(0, status),
            }
        }
        cap_invoke::TRACE_SESSION_DRAIN => {
            let dst_ptr = frame.arg2;
            let Ok(dst_cap_bytes) = usize::try_from(frame.arg3) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let Ok(max_events) = usize::try_from(frame.arg4) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let out_missed_ptr = frame.arg5;
            let cap_events = dst_cap_bytes / PROBE_EVENT_WIRE_SIZE;
            if cap_events == 0 {
                return ok_ret(0, SyscallStatus::CapacityExceeded);
            }
            let requested_limit = if max_events == 0 {
                cap_events
            } else {
                max_events.min(cap_events)
            }
            .min(MAX_DRAIN_EVENTS_PER_CALL);
            let Some(max_copy_bytes) = requested_limit.checked_mul(PROBE_EVENT_WIRE_SIZE) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };

            let mut wake_mask = 0u64;
            let drain_res = {
                let mut scratch = cpu.borrow_scratch();
                let mut st = KERNEL_STATE.lock();
                let (session_handle, scope, _) = match validate_caller_trace(
                    &st,
                    caller,
                    slot_raw,
                    TraceClass::READ_RING,
                    sub_sel,
                ) {
                    Ok(t) => t,
                    Err(status) => return ok_ret(0, status),
                };
                let mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
                let (dst_slice, out_missed_slice) = if out_missed_ptr != 0 {
                    match validate_caller_write_pair(
                        &st,
                        &mapper,
                        caller,
                        (dst_ptr, max_copy_bytes),
                        (out_missed_ptr, 8),
                    ) {
                        Ok((d, m)) => (d, Some(m)),
                        Err(status) => return ok_ret(0, status),
                    }
                } else {
                    match validate_caller_write(&st, &mapper, caller, dst_ptr, max_copy_bytes) {
                        Ok(d) => (d, None),
                        Err(status) => return ok_ret(0, status),
                    }
                };
                let res = htrace::drain_to_user(
                    TraceDrainRequest {
                        session: session_handle,
                        scope,
                        dst: dst_slice,
                        max_events: requested_limit,
                        out_missed: out_missed_slice,
                    },
                    &mut scratch.drain_wire,
                );
                if res.is_ok() {
                    wake_mask = htrace::flush_pending_wakes_under_lock(&mut st);
                }
                res
            };
            if wake_mask != 0 {
                send_wake_ipis(wake_mask);
            }
            match drain_res {
                Ok((written, missed)) => {
                    let missed_clamped = missed.min(u32::MAX as u64) as u32;
                    ok_ret(
                        cap_invoke::pack_trace_drain_rax(written, missed_clamped),
                        SyscallStatus::Ok,
                    )
                }
                Err(status) => ok_ret(0, status),
            }
        }
        cap_invoke::VFS_VERIFY_CLIENT_MOUNT => {
            // VFS-SPEC §5.1, QA-031 §1, QA-032 §4c:
            // RDI = client_ep CapSlot (live Endpoint + EpRights::Recv + ep.domain == caller_domain + allow_vfs_mount)
            // RSI = 0x25, RDX = sender_pid, R10 = sender_epoch,
            // R8 = pack_vfs_verify_r8(client_slot, required_rights), R9 = full 64-bit volume_id.
            let st = KERNEL_STATE.lock();
            let Ok(ep_slot_u32) = u32::try_from(slot_raw) else {
                emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, sub_sel);
                return ok_ret(0, SyscallStatus::InvalidCapability);
            };
            if ep_slot_u32 >= 64 {
                emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, sub_sel);
                return ok_ret(0, SyscallStatus::InvalidCapability);
            }
            let caller_cspace = match st.coord.runtime().cspace(caller.pid, caller.epoch) {
                Ok(cs) => cs,
                Err(err) => {
                    let status = err.to_syscall_status();
                    emit_cap_deny(caller, slot_raw, status, sub_sel);
                    return ok_ret(0, status);
                }
            };
            let ep_entry = match caller_cspace.get_live(st.coord.domains(), CapSlot(ep_slot_u32)) {
                Ok(e) => e,
                Err(halos_cap::CapError::DomainRevoked) => {
                    emit_cap_deny(caller, slot_raw, SyscallStatus::StaleEpoch, sub_sel);
                    return ok_ret(0, SyscallStatus::StaleEpoch);
                }
                Err(err) => {
                    let status = err.to_syscall_status();
                    emit_cap_deny(caller, slot_raw, status, sub_sel);
                    return ok_ret(0, status);
                }
            };
            let KernelCap::Endpoint { ep, rights } = &ep_entry.cap else {
                emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, sub_sel);
                return ok_ret(0, SyscallStatus::InvalidCapability);
            };
            if !EpRights::Recv.is_subset_of(*rights) {
                emit_cap_deny(caller, slot_raw, SyscallStatus::PermissionDenied, sub_sel);
                return ok_ret(0, SyscallStatus::PermissionDenied);
            }
            let Some(ep_obj) = st.coord.runtime().endpoints().get_by_handle(*ep) else {
                return ok_ret(0, SyscallStatus::NotFound);
            };
            if !ep_obj.open {
                return ok_ret(0, SyscallStatus::NotFound);
            }
            let Some(caller_domain_handle) = st
                .coord
                .runtime()
                .processes()
                .get_live(caller.pid, caller.epoch)
                .ok()
                .and_then(|s| s.body())
                .map(|b| b.domain_handle)
            else {
                return ok_ret(0, SyscallStatus::InvalidState);
            };
            if ep_obj.domain_handle != caller_domain_handle {
                emit_cap_deny(caller, slot_raw, SyscallStatus::PermissionDenied, sub_sel);
                return ok_ret(0, SyscallStatus::PermissionDenied);
            }
            let caller_policy = match st.coord.domains().policy_of(caller_domain_handle) {
                Ok(p) => p,
                Err(err) => {
                    let status = err.to_syscall_status();
                    emit_cap_deny(caller, slot_raw, status, sub_sel);
                    return ok_ret(0, status);
                }
            };
            if !caller_policy.allow_vfs_mount {
                emit_cap_deny(caller, slot_raw, SyscallStatus::PermissionDenied, sub_sel);
                return ok_ret(0, SyscallStatus::PermissionDenied);
            }

            let Some(sender_pid) = ProcessId::new(frame.arg2) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let Some(sender_epoch) = Epoch::new(frame.arg3) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let Some((client_slot, required_rights)) = cap_invoke::unpack_vfs_verify_r8(frame.arg4)
            else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let Some(volume_id) = VolumeId::new(frame.arg5) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            if client_slot == CapSlot(0) || !client_slot.is_valid() {
                return ok_ret(0, SyscallStatus::InvalidCapability);
            }

            let sender_slot = match st
                .coord
                .runtime()
                .processes()
                .get_live(sender_pid, sender_epoch)
            {
                Ok(s) => s,
                Err(err) => return ok_ret(0, err.to_syscall_status()),
            };
            let ProcessSlotState::Live { body, .. } = sender_slot else {
                return ok_ret(0, SyscallStatus::InvalidState);
            };
            let mount_entry = match body.cspace.get_live(st.coord.domains(), client_slot) {
                Ok(e) => e,
                Err(halos_cap::CapError::DomainRevoked) => {
                    return ok_ret(0, SyscallStatus::StaleEpoch);
                }
                Err(err) => return ok_ret(0, err.to_syscall_status()),
            };
            let KernelCap::VfsMount { mount } = &mount_entry.cap else {
                return ok_ret(0, SyscallStatus::InvalidCapability);
            };
            if mount.volume_id() != volume_id {
                return ok_ret(0, SyscallStatus::InvalidCapability);
            }
            if !st.coord.vfs_mounts().verify_live(
                mount.handle(),
                volume_id,
                mount.volume_epoch(),
            ) {
                return ok_ret(0, SyscallStatus::StaleEpoch);
            }
            if !required_rights.is_subset_of(mount.rights()) {
                return ok_ret(0, SyscallStatus::PermissionDenied);
            }
            ok_ret(mount.volume_epoch().get(), SyscallStatus::Ok)
        }
        cap_invoke::SYSTEM_SHUTDOWN => {
            // Table 5.2b (`SENTINEL-SPEC §5.2`, `BOOT-SUPPLY-CHAIN-SPEC §4.1`, `QA-024 §2`):
            // RDI = CapSlot (KernelCap::SystemShutdown), RSI = 0x30, RDX = shutdown_code (u32),
            // R10 | R8 | R9 == 0.
            if (frame.arg3 | frame.arg4 | frame.arg5) != 0 {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let Ok(shutdown_code) = u32::try_from(frame.arg2) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let Ok(slot_u32) = u32::try_from(slot_raw) else {
                emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, sub_sel);
                return ok_ret(0, SyscallStatus::InvalidCapability);
            };
            let mut wake_mask = 0u64;
            {
                let mut st = KERNEL_STATE.lock();
                // 1. Verify caller holds live `KernelCap::SystemShutdown` in `CapSlot(slot_u32)`.
                let cspace = match st.coord.runtime().cspace(caller.pid, caller.epoch) {
                    Ok(cs) => cs,
                    Err(err) => {
                        let status = err.to_syscall_status();
                        emit_cap_deny(caller, slot_raw, status, sub_sel);
                        return ok_ret(0, status);
                    }
                };
                let entry = match cspace.get_live(st.coord.domains(), CapSlot(slot_u32)) {
                    Ok(e) => e,
                    Err(err) => {
                        let status = err.to_syscall_status();
                        emit_cap_deny(caller, slot_raw, status, sub_sel);
                        return ok_ret(0, status);
                    }
                };
                if !matches!(entry.cap, KernelCap::SystemShutdown { .. }) {
                    emit_cap_deny(caller, slot_raw, SyscallStatus::InvalidCapability, sub_sel);
                    return ok_ret(0, SyscallStatus::InvalidCapability);
                }

                // 2. Verify caller's domain is live AND `DomainPolicy.allow_shutdown == true`.
                let Some(caller_dom_h) = st
                    .coord
                    .runtime()
                    .processes()
                    .get_live(caller.pid, caller.epoch)
                    .ok()
                    .and_then(ProcessSlotState::domain_handle)
                else {
                    emit_cap_deny(caller, slot_raw, SyscallStatus::StaleEpoch, sub_sel);
                    return ok_ret(0, SyscallStatus::StaleEpoch);
                };
                let policy = match st.coord.domains().policy_of(caller_dom_h) {
                    Ok(p) => p,
                    Err(err) => {
                        let status = err.to_syscall_status();
                        emit_cap_deny(caller, slot_raw, status, sub_sel);
                        return ok_ret(0, status);
                    }
                };
                if !policy.allow_shutdown || !st.is_qualification_image() {
                    emit_cap_deny(caller, slot_raw, SyscallStatus::PermissionDenied, sub_sel);
                    return ok_ret(0, SyscallStatus::PermissionDenied);
                }

                // 3. Latch authorized shutdown and stop SMP scheduler so BSP exits QEMU cleanly.
                st.shutdown_requested = Some((caller.pid, shutdown_code));
                request_scheduler_stop();
                wake_mask |= crate::arch::smp::online_cpu_mask();
                save_and_leave_running_under_lock(
                    cpu,
                    &mut st,
                    caller.pid,
                    caller.epoch,
                    tf,
                    0,
                    SyscallStatus::Ok,
                );
                // Park caller cleanly in `LivePhase::Suspended { was_quiescent: false }`
                // (`enqueued_core == None`, preserving `LivePhase::Runnable <-> PerCpu.local_runq`
                // SMP invariant until BSP runs `teardown_all_live_state`).
                let _ = st
                    .coord
                    .runtime_mut()
                    .mark_pending_teardown(caller.pid, caller.epoch);
                let _ = st
                    .coord
                    .runtime_mut()
                    .yield_running_smp(caller.pid, caller.epoch);
            }
            crate::serial_println!(
                "[KERNEL] Authorized SystemShutdown (pid={}, exit_code={})",
                caller.pid.get(),
                shutdown_code,
            );
            if wake_mask != 0 {
                send_wake_ipis(wake_mask);
            }
            SyscallDispatchResult {
                ret_val: 0,
                status: SyscallStatus::Ok,
                disposition: SyscallDisposition::Reschedule {
                    already_left_root: true,
                },
            }
        }
        _ => ok_ret(0, SyscallStatus::InvalidArgument),
    }
}

/// Out-of-line hardware I/O & `IoQueue` `CapInvoke` dispatcher (`0x10..=0x19`)
/// keeping `handle_cap_invoke`'s stack frame compact even in debug builds.
#[inline(never)]
#[allow(clippy::too_many_lines)]
fn handle_cap_invoke_io(
    caller: CallerCtx,
    frame: &SyscallFrame,
    slot_raw: u64,
    sub_sel: u64,
) -> SyscallDispatchResult {
    let mut deferred_io = DeferredIoReclaim::EMPTY;
    match sub_sel {
        cap_invoke::IO_MAP_MMIO => {
            let bar_idx = frame.arg2;
            let user_info_ptr = frame.arg3;
            let Ok(user_info_cap) = usize::try_from(frame.arg4) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let res = {
                let mut st = KERNEL_STATE.lock();
                let (bdf, held_rights, grant_epoch) =
                    match validate_caller_device_io(&st, caller, slot_raw, IoClass::MMIO, sub_sel) {
                        Ok(t) => t,
                        Err(status) => return ok_ret(0, status),
                    };
                let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
                let (rt, io, _) = st.coord.split_mut();
                let Ok((domains, mem)) = rt.domains_and_proc_mem_mut(caller.pid, caller.epoch)
                else {
                    return ok_ret(0, SyscallStatus::NotFound);
                };
                io.map_mmio(
                    (caller.pid, caller.epoch, bdf, held_rights, grant_epoch),
                    bar_idx,
                    (user_info_ptr, user_info_cap),
                    mem,
                    domains,
                    (&mut mapper, caller.phys_alloc, &mut deferred_io),
                )
            };
            finish_deferred_io_reclaim(&mut deferred_io, caller.phys_alloc);
            match res {
                Ok(va) => ok_ret(va, SyscallStatus::Ok),
                Err(status) => ok_ret(0, status),
            }
        }
        cap_invoke::IO_ALLOC_DMA => {
            let num_pages = frame.arg2;
            let Ok(perm_u8) = u8::try_from(frame.arg3) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let Some(perm) = DmaPerm::from_u8(perm_u8) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let user_out_ptr = frame.arg4;
            let Ok(user_out_cap) = usize::try_from(frame.arg5) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let res = {
                let mut st = KERNEL_STATE.lock();
                let (bdf, _, grant_epoch) =
                    match validate_caller_device_io(&st, caller, slot_raw, IoClass::DMA, sub_sel) {
                        Ok(t) => t,
                        Err(status) => return ok_ret(0, status),
                    };
                let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
                let (rt, io, _) = st.coord.split_mut();
                let Ok((domains, mem)) = rt.domains_and_proc_mem_mut(caller.pid, caller.epoch)
                else {
                    return ok_ret(0, SyscallStatus::NotFound);
                };
                io.alloc_dma_pages(
                    (caller.pid, caller.epoch, bdf, grant_epoch),
                    (num_pages, perm),
                    (user_out_ptr, user_out_cap),
                    mem,
                    domains,
                    (&mut mapper, caller.phys_alloc, &mut deferred_io),
                )
            };
            finish_deferred_io_reclaim(&mut deferred_io, caller.phys_alloc);
            match res {
                Ok(iova_raw) => ok_ret(iova_raw, SyscallStatus::Ok),
                Err(status) => ok_ret(0, status),
            }
        }
        cap_invoke::IO_FREE_DMA => {
            if (frame.arg3 | frame.arg4 | frame.arg5) != 0 {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let res = {
                let mut st = KERNEL_STATE.lock();
                let (bdf, _, grant_epoch) =
                    match validate_caller_device_io(&st, caller, slot_raw, IoClass::DMA, sub_sel) {
                        Ok(t) => t,
                        Err(status) => return ok_ret(0, status),
                    };
                let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
                let (rt, io, _) = st.coord.split_mut();
                let Ok((domains, mem)) = rt.domains_and_proc_mem_mut(caller.pid, caller.epoch)
                else {
                    return ok_ret(0, SyscallStatus::NotFound);
                };
                io.free_dma_region(
                    (caller.pid, caller.epoch, bdf, grant_epoch),
                    frame.arg2,
                    mem,
                    domains,
                    (&mut mapper, caller.phys_alloc, &mut deferred_io),
                )
            };
            finish_deferred_io_reclaim(&mut deferred_io, caller.phys_alloc);
            match res {
                Ok(pages_freed) => ok_ret(pages_freed, SyscallStatus::Ok),
                Err(status) => ok_ret(0, status),
            }
        }
        cap_invoke::IO_BIND_IRQ => {
            if frame.arg5 != 0 {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let Ok(irq_src_idx) = u16::try_from(frame.arg2) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let Ok(signal_bit) = u8::try_from(frame.arg4) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            if signal_bit >= 64 {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let bind_res = {
                let mut st = KERNEL_STATE.lock();
                let (bdf, is_io_queue, grant_epoch) =
                    match validate_caller_irq_cap(&st, caller, slot_raw, sub_sel) {
                        Ok(t) => t,
                        Err(status) => return ok_ret(0, status),
                    };
                let (ep_handle, ep_id) =
                    match validate_caller_notify_endpoint(&st, caller, frame.arg3, sub_sel) {
                        Ok(pair) => pair,
                        Err(status) => return ok_ret(0, status),
                    };
                if is_io_queue {
                    if let Err(status) =
                        io_queue::verify_active_grant(bdf, caller.pid, caller.epoch, grant_epoch)
                    {
                        Err(status)
                    } else {
                        match irq::bind_irq(
                            bdf,
                            irq_src_idx,
                            (caller.pid, caller.epoch),
                            (ep_handle, ep_id, signal_bit),
                        ) {
                            Ok(vector) => {
                                io_queue::attach_msix_vector(bdf, irq_src_idx);
                                Ok(vector)
                            }
                            Err(status) => Err(status),
                        }
                    }
                } else {
                    let (rt, io, _) = st.coord.split_mut();
                    let Ok(mem) = rt.proc_mem(caller.pid, caller.epoch) else {
                        return ok_ret(0, SyscallStatus::NotFound);
                    };
                    io.bind_irq_for_grant(
                        (caller.pid, caller.epoch, mem.domain, bdf, grant_epoch),
                        irq_src_idx,
                        (ep_handle, ep_id, signal_bit),
                        mem,
                        &mut deferred_io,
                    )
                }
            };
            finish_deferred_io_reclaim(&mut deferred_io, caller.phys_alloc);
            match bind_res {
                Ok(vector) => ok_ret(vector as u64, SyscallStatus::Ok),
                Err(status) => ok_ret(0, status),
            }
        }
        cap_invoke::IO_ACK_IRQ => {
            if (frame.arg3 | frame.arg4 | frame.arg5) != 0 {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let Ok(irq_src_idx) = u16::try_from(frame.arg2) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let st = KERNEL_STATE.lock();
            let (bdf, is_io_queue, grant_epoch) =
                match validate_caller_irq_cap(&st, caller, slot_raw, sub_sel) {
                    Ok(t) => t,
                    Err(status) => return ok_ret(0, status),
                };
            let check = if is_io_queue {
                io_queue::verify_active_grant(bdf, caller.pid, caller.epoch, grant_epoch)
            } else {
                st.coord.io_tracker().verify_grant_for_irq_ack(
                    caller.pid,
                    caller.epoch,
                    bdf,
                    grant_epoch,
                )
            };
            if let Err(status) = check {
                return ok_ret(0, status);
            }
            match irq::ack_irq(bdf, (caller.pid, caller.epoch), irq_src_idx) {
                Ok(()) => ok_ret(0, SyscallStatus::Ok),
                Err(status) => ok_ret(0, status),
            }
        }
        cap_invoke::IO_RESET_DEVICE => {
            if (frame.arg2 | frame.arg3 | frame.arg4 | frame.arg5) != 0 {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let mut st = KERNEL_STATE.lock();
            let (bdf, _, grant_epoch) =
                match validate_caller_device_io(&st, caller, slot_raw, IoClass::MMIO, sub_sel) {
                    Ok(t) => t,
                    Err(status) => return ok_ret(0, status),
                };
            let Ok(dom) = st
                .coord
                .runtime()
                .proc_mem(caller.pid, caller.epoch)
                .map(|m| m.domain)
            else {
                return ok_ret(0, SyscallStatus::NotFound);
            };
            let (_, io, _) = st.coord.split_mut();
            match io.reset_device((caller.pid, caller.epoch, dom, bdf, grant_epoch)) {
                Ok(()) => ok_ret(0, SyscallStatus::Ok),
                Err(status) => ok_ret(0, status),
            }
        }
        cap_invoke::IO_QUEUE_SETUP => {
            let req_ptr = frame.arg2;
            let Ok(req_len) = usize::try_from(frame.arg3) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let out_ptr = frame.arg4;
            let Ok(out_cap) = usize::try_from(frame.arg5) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            if req_len != IO_QUEUE_SETUP_REQ_WIRE_SIZE {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let res = {
                let mut st = KERNEL_STATE.lock();
                let (bdf, _queue_index, max_desc_grant, grant_epoch) =
                    match validate_caller_io_queue(&st, caller, slot_raw, sub_sel) {
                        Ok(t) => t,
                        Err(status) => return ok_ret(0, status),
                    };
                if st.coord.io_tracker().owner_of_bdf(bdf).is_some() {
                    return ok_ret(0, SyscallStatus::PermissionDenied);
                }
                let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
                let req_slice = match validate_caller_read(&st, &mapper, caller, req_ptr, req_len) {
                    Ok(s) => s,
                    Err(status) => return ok_ret(0, status),
                };
                let mut req_wire = [0u8; IO_QUEUE_SETUP_REQ_WIRE_SIZE];
                if uaccess::copy_from_validated(&req_slice, &mut req_wire).is_err() {
                    return ok_ret(0, SyscallStatus::InvalidArgument);
                }
                let Ok(req_preview) = IoQueueSetupReq::decode_exact(&req_wire) else {
                    return ok_ret(0, SyscallStatus::InvalidArgument);
                };
                let notify_ep_resolved = if req_preview.notify_ep_slot == u32::MAX {
                    None
                } else {
                    match validate_caller_notify_endpoint(
                        &st,
                        caller,
                        u64::from(req_preview.notify_ep_slot),
                        sub_sel,
                    ) {
                        Ok(pair) => Some(pair),
                        Err(status) => return ok_ret(0, status),
                    }
                };
                let Ok((domains, mem)) = st
                    .coord
                    .runtime_mut()
                    .domains_and_proc_mem_mut(caller.pid, caller.epoch)
                else {
                    return ok_ret(0, SyscallStatus::NotFound);
                };
                io_queue::setup_io_queue(
                    (caller.pid, caller.epoch, bdf, max_desc_grant, grant_epoch),
                    (req_ptr, req_len, out_ptr, out_cap),
                    notify_ep_resolved,
                    mem,
                    domains,
                    (&mut mapper, caller.phys_alloc, &mut deferred_io),
                )
            };
            finish_deferred_io_reclaim(&mut deferred_io, caller.phys_alloc);
            match res {
                Ok(pool_va) => ok_ret(pool_va, SyscallStatus::Ok),
                Err(status) => ok_ret(0, status),
            }
        }
        cap_invoke::IO_QUEUE_SUBMIT => {
            let st = KERNEL_STATE.lock();
            let (bdf, _, _, grant_epoch) =
                match validate_caller_io_queue(&st, caller, slot_raw, sub_sel) {
                    Ok(t) => t,
                    Err(status) => return ok_ret(0, status),
                };
            let mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
            let Ok(mem) = st.coord.runtime().proc_mem(caller.pid, caller.epoch) else {
                return ok_ret(0, SyscallStatus::NotFound);
            };
            match io_queue::submit_io_queue(
                (caller.pid, caller.epoch, bdf, grant_epoch),
                (frame.arg2, frame.arg3, frame.arg4, frame.arg5),
                mem,
                &mapper,
            ) {
                Ok(submitted) => ok_ret(submitted, SyscallStatus::Ok),
                Err(status) => ok_ret(0, status),
            }
        }
        cap_invoke::IO_QUEUE_COMPLETE => {
            if frame.arg5 != 0 {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let st = KERNEL_STATE.lock();
            let (bdf, _, _, grant_epoch) =
                match validate_caller_io_queue(&st, caller, slot_raw, sub_sel) {
                    Ok(t) => t,
                    Err(status) => return ok_ret(0, status),
                };
            let mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
            let Ok(mem) = st.coord.runtime().proc_mem(caller.pid, caller.epoch) else {
                return ok_ret(0, SyscallStatus::NotFound);
            };
            match io_queue::complete_io_queue(
                (caller.pid, caller.epoch, bdf, grant_epoch),
                (frame.arg2, frame.arg3, frame.arg4),
                mem,
                &mapper,
            ) {
                Ok(drained) => ok_ret(drained, SyscallStatus::Ok),
                Err(status) => ok_ret(0, status),
            }
        }
        cap_invoke::IO_READ_DEVICE_CFG => {
            if frame.arg5 != 0 {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let Ok(cfg_offset) = u16::try_from(frame.arg2) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let dst_ptr = frame.arg3;
            let Ok(dst_len) = usize::try_from(frame.arg4) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            if cfg_offset > 256 || dst_len == 0 || dst_len > 64 {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let st = KERNEL_STATE.lock();
            let bdf = match validate_caller_dev_cfg_cap(&st, caller, slot_raw, sub_sel) {
                Ok(b) => b,
                Err(status) => return ok_ret(0, status),
            };
            let mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
            let dst_slice = match validate_caller_write(&st, &mapper, caller, dst_ptr, dst_len) {
                Ok(s) => s,
                Err(status) => return ok_ret(0, status),
            };
            let mut tmp = [0u8; 64];
            let copied = match pci::read_virtio_device_cfg(bdf, cfg_offset, &mut tmp[..dst_len]) {
                Ok(n) => n,
                Err(status) => return ok_ret(0, status),
            };
            if uaccess::copy_to_validated(&dst_slice, &tmp[..copied]).is_err() {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            ok_ret(copied as u64, SyscallStatus::Ok)
        }
        _ => ok_ret(0, SyscallStatus::InvalidArgument),
    }
}

fn handle_query_process_table(
    cpu: &'static PerCpu,
    caller: CallerCtx,
    frame: &SyscallFrame,
) -> SyscallDispatchResult {
    let user_dst_ptr = frame.arg1;
    let Ok(user_cap) = usize::try_from(frame.arg2) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };

    let mut scratch = cpu.borrow_scratch();
    let st = KERNEL_STATE.lock();
    if let Err(status) = validate_caller_authority(
        &st,
        caller,
        frame.arg0,
        CapClass::OBSERVE,
        OpSelector::QueryProcessTable as u64,
    ) {
        return ok_ret(0, status);
    }

    let count = st.coord.runtime().snapshot_abi_records(&mut scratch.snaps);
    let needed_bytes = count * PROCESS_SNAPSHOT_WIRE_SIZE;
    if needed_bytes > user_cap {
        return ok_ret(0, SyscallStatus::CapacityExceeded);
    }
    let mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
    let dst_slice = if needed_bytes > 0 {
        match validate_caller_write(&st, &mapper, caller, user_dst_ptr, needed_bytes) {
            Ok(s) => Some(s),
            Err(status) => return ok_ret(0, status),
        }
    } else {
        None
    };

    for i in 0..count {
        let off = i * PROCESS_SNAPSHOT_WIRE_SIZE;
        if let Some(rec) = scratch.snaps[i] {
            let mut w = WireWriter::new(&mut scratch.snap_wire[off..off + PROCESS_SNAPSHOT_WIRE_SIZE]);
            let _ = rec.encode(&mut w);
        }
    }
    if let Some(slice) = dst_slice
        && uaccess::copy_to_validated(&slice, &scratch.snap_wire[..needed_bytes]).is_err()
    {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    }
    ok_ret(count as u64, SyscallStatus::Ok)
}

fn handle_capture_frame(
    cpu: &'static PerCpu,
    caller: CallerCtx,
    frame: &SyscallFrame,
) -> SyscallDispatchResult {
    let Some(target_pid) = ProcessId::new(frame.arg1) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let Some(target_epoch) = Epoch::new(frame.arg2) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let user_dst_ptr = frame.arg3;
    let Ok(user_dst_cap) = usize::try_from(frame.arg4) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    if user_dst_cap == 0 || frame.arg5 != 0 {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    }
    let cap_len = user_dst_cap.min(FRAME_SCRATCH_BYTES);

    let mut scratch = cpu.borrow_scratch();
    let st = KERNEL_STATE.lock();
    let required = CapClass::OBSERVE.union(CapClass::PROC_LIFECYCLE);
    if let Err(status) = validate_caller_authority(
        &st,
        caller,
        frame.arg0,
        required,
        OpSelector::CaptureFrame as u64,
    ) {
        return ok_ret(0, status);
    }
    let mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
    let dst_slice = match validate_caller_write(&st, &mapper, caller, user_dst_ptr, cap_len) {
        Ok(s) => s,
        Err(status) => return ok_ret(0, status),
    };
    let captured_len = match st.coord.capture_process_frame(
        target_pid,
        target_epoch,
        &mapper,
        &mut scratch.frame[..cap_len],
    ) {
        Ok(n) => n,
        Err(KernelError::Ipc(e)) => return ok_ret(0, e.to_syscall_status()),
        Err(KernelError::Mem(e)) => return ok_ret(0, e.to_syscall_status()),
    };
    if uaccess::copy_to_validated(&dst_slice, &scratch.frame[..captured_len]).is_err() {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    }
    if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
        let domain = process_domain(&st, target_pid, target_epoch);
        htrace::emit_probe(ProbeEvent::new_optional(
            ProbeProvider::LIFECYCLE,
            probe_id::LIFECYCLE_CAPTURE,
            Some(target_pid),
            domain,
            [target_epoch.get(), captured_len as u64, 0, 0],
        ));
    }
    ok_ret(captured_len as u64, SyscallStatus::Ok)
}

fn handle_direct_lifecycle(
    cpu: &'static PerCpu,
    selector: OpSelector,
    caller: CallerCtx,
    frame: &SyscallFrame,
    tf: &TrapFrame,
) -> SyscallDispatchResult {
    let Some(target_pid) = ProcessId::new(frame.arg1) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let Some(target_epoch) = Epoch::new(frame.arg2) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };

    match selector {
        OpSelector::ActivateProcess => {
            let Some(entry_ep) = EndpointId::new(frame.arg3) else {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            };
            let mut wake_mask = 0u64;
            let res = {
                let mut st = KERNEL_STATE.lock();
                if let Err(status) = validate_caller_authority(
                    &st,
                    caller,
                    frame.arg0,
                    CapClass::PROC_LIFECYCLE,
                    selector as u64,
                ) {
                    return ok_ret(0, status);
                }
                match st
                    .coord
                    .runtime_mut()
                    .activate_process(target_pid, target_epoch, entry_ep)
                {
                    Ok(()) => {
                        let prio = st
                            .coord
                            .runtime()
                            .processes()
                            .get_live(target_pid, target_epoch)
                            .ok()
                            .and_then(|s| s.priority())
                            .unwrap_or(Priority::DEFAULT);
                        wake_mask = enqueue_runnable_under_lock(
                            &mut st,
                            target_pid.slot_index(),
                            target_epoch,
                            prio,
                        );
                        if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                            let dom = process_domain(&st, target_pid, target_epoch);
                            htrace::emit_probe(ProbeEvent::new_optional(
                                ProbeProvider::LIFECYCLE,
                                probe_id::LIFECYCLE_ACTIVATE,
                                Some(target_pid),
                                dom,
                                [target_epoch.get(), entry_ep.get(), 0, 0],
                            ));
                        }
                        Ok(target_pid.get())
                    }
                    Err(e) => Err(e.to_syscall_status()),
                }
            };
            if wake_mask != 0 {
                send_wake_ipis(wake_mask);
            }
            match res {
                Ok(v) => ok_ret(v, SyscallStatus::Ok),
                Err(status) => ok_ret(0, status),
            }
        }
        OpSelector::SuspendProcess => {
            if (target_pid, target_epoch) != (caller.pid, caller.epoch) {
                loop {
                    let remote_opt = {
                        let mut st = KERNEL_STATE.lock();
                        if let Err(status) = validate_caller_authority(
                            &st,
                            caller,
                            frame.arg0,
                            CapClass::PROC_LIFECYCLE,
                            selector as u64,
                        ) {
                            return ok_ret(0, status);
                        }
                        // QA-020 rule 3 / EXEC-MODEL-SPEC §4.4 rule 4:
                        // If target is actively `RunningMode::StacklessPolling`, do NOT call
                        // `mark_pending_teardown` or `evict_remote_running_core` — fall straight
                        // through to `runtime.suspend_process` (which latches `pending_suspend`
                        // and defers transition until `PollPark` or `PollTimeout`).
                        let target_is_stackless_polling = matches!(
                            st.coord.runtime().processes().get_live(target_pid, target_epoch),
                            Ok(ProcessSlotState::Live {
                                phase: LivePhase::Running {
                                    mode: RunningMode::StacklessPolling { .. },
                                    ..
                                },
                                ..
                            })
                        );
                        if target_is_stackless_polling {
                            None
                        } else {
                            match st
                                .coord
                                .runtime_mut()
                                .mark_pending_teardown(target_pid, target_epoch)
                            {
                                Ok(Some(remote_core)) => Some(remote_core as usize),
                                Ok(None) => None,
                                Err(err) => return ok_ret(0, err.to_syscall_status()),
                            }
                        }
                    };
                    if let Some(remote_core) = remote_opt {
                        evict_remote_running_core(remote_core, target_pid);
                        // Core B transitioned target directly to `Suspended` via `pending_teardown`;
                        // clear the flag and verify it is now Suspended!
                        let mut st = KERNEL_STATE.lock();
                        if let Ok(slot) = st
                            .coord
                            .runtime_mut()
                            .processes_mut()
                            .get_live_mut(target_pid, target_epoch)
                        {
                            let dom = if let Some(body) = slot.body_mut() {
                                body.pending_teardown = false;
                                Some(body.domain)
                            } else {
                                None
                            };
                            if slot.summary_state() == halos_ipc::ProcessState::Suspended {
                                if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                                    htrace::emit_probe(ProbeEvent::new_optional(
                                        ProbeProvider::LIFECYCLE,
                                        probe_id::LIFECYCLE_SUSPEND,
                                        Some(target_pid),
                                        dom,
                                        [target_epoch.get(), 0, 0, 0],
                                    ));
                                }
                                return ok_ret(target_pid.get(), SyscallStatus::Ok);
                            }
                        }
                    } else {
                        break;
                    }
                }
            }
            let mut need_async_fault = false;
            let res = {
                let mut st = KERNEL_STATE.lock();
                if let Err(status) = validate_caller_authority(
                    &st,
                    caller,
                    frame.arg0,
                    CapClass::PROC_LIFECYCLE,
                    selector as u64,
                ) {
                    return ok_ret(0, status);
                }
                let is_self_stackful = (target_pid, target_epoch) == (caller.pid, caller.epoch)
                    && !cpu.is_in_stackless_poll();
                if is_self_stackful && st.has_pending_async_fault(caller.pid, caller.epoch) {
                    need_async_fault = true;
                    SyscallDispatchResult {
                        ret_val: 0,
                        status: SyscallStatus::InvalidState,
                        disposition: SyscallDisposition::Reschedule {
                            already_left_root: true,
                        },
                    }
                } else {
                    remove_from_runq_under_lock(&mut st, target_pid.slot_index());
                    match st
                        .coord
                        .runtime_mut()
                        .suspend_process(target_pid, target_epoch)
                    {
                        Ok(()) => {
                            if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                                let dom = process_domain(&st, target_pid, target_epoch);
                                htrace::emit_probe(ProbeEvent::new_optional(
                                    ProbeProvider::LIFECYCLE,
                                    probe_id::LIFECYCLE_SUSPEND,
                                    Some(target_pid),
                                    dom,
                                    [target_epoch.get(), 0, 0, 0],
                                ));
                            }
                            if is_self_stackful {
                                save_and_leave_running_under_lock(
                                    cpu,
                                    &mut st,
                                    caller.pid,
                                    caller.epoch,
                                    tf,
                                    target_pid.get(),
                                    SyscallStatus::Ok,
                                );
                                cpu.async_fault_pending.store(false, Ordering::Release);
                            }
                            SyscallDispatchResult {
                                ret_val: target_pid.get(),
                                status: SyscallStatus::Ok,
                                disposition: if is_self_stackful {
                                    SyscallDisposition::Reschedule {
                                        already_left_root: true,
                                    }
                                } else {
                                    SyscallDisposition::ReturnToRing3
                                },
                            }
                        }
                        Err(err) => ok_ret(0, err.to_syscall_status()),
                    }
                }
            };
            if need_async_fault {
                let _ = isolate_running_async_fault_out_of_line(cpu, caller.pid, caller.epoch, tf);
            }
            res
        }
        OpSelector::DestroyProcess => {
            if target_pid == caller.pid {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            let free_before = caller.phys_alloc.free_frame_count();
            let (destroy_res, destroy_domain) =
                destroy_process_smp_with_auth(caller, frame.arg0, target_pid, target_epoch);
            match destroy_res {
                Ok(next_epoch) => {
                    let free_after = caller.phys_alloc.free_frame_count();
                    let reclaimed = free_after.saturating_sub(free_before) as u64;
                    if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                        htrace::emit_probe(ProbeEvent::new_optional(
                            ProbeProvider::LIFECYCLE,
                            probe_id::LIFECYCLE_DESTROY,
                            Some(target_pid),
                            destroy_domain,
                            [target_epoch.get(), next_epoch.get(), reclaimed, 0],
                        ));
                    }
                    ok_ret(reclaimed, SyscallStatus::Ok)
                }
                Err(status) => ok_ret(0, status),
            }
        }
        _ => ok_ret(0, SyscallStatus::InvalidSelector),
    }
}

/// Lock-safe cross-core `DestroyProcess` (`QA-017` rule 2):
/// 1. If target is actively `Running` on a remote CPU `B`, sets `pending_teardown = true`,
///    fires `IPI_WORK_WAKE_VECTOR (0x41)` to `B`, drops `KERNEL_STATE`, spins (servicing
///    shootdowns) until `B` exits Ring 3, and retries.
/// 2. Extracts dead `ProcessMemory<X86PublishedRoot>` into `DeferredMemSlot` under `KERNEL_STATE`.
/// 3. Drops `KERNEL_STATE`, runs batched shootdown + physical free, then credits `DomainTable`.
fn destroy_process_smp_with_auth(
    caller: CallerCtx,
    auth_slot_raw: u64,
    target_pid: ProcessId,
    target_epoch: Epoch,
) -> (Result<Epoch, SyscallStatus>, Option<DomainId>) {
    let mut marked_teardown = false;
    loop {
        let mut deferred = DeferredMemSlot::EMPTY;
        let mut wake_mask = 0u64;
        let step = {
            let mut st = KERNEL_STATE.lock();
            if let Err(status) = validate_caller_authority(
                &st,
                caller,
                auth_slot_raw,
                CapClass::PROC_LIFECYCLE,
                OpSelector::DestroyProcess as u64,
            ) {
                if marked_teardown
                    && let Ok(slot) = st
                        .coord
                        .runtime_mut()
                        .processes_mut()
                        .get_live_mut(target_pid, target_epoch)
                {
                    let was_suspended =
                        slot.summary_state() == halos_ipc::ProcessState::Suspended;
                    let prio_opt = if let Some(body) = slot.body_mut() {
                        body.pending_teardown = false;
                        Some(body.priority)
                    } else {
                        None
                    };
                    // If the target was forced into `Suspended` solely by our failed
                    // eviction attempt, resume it cleanly so it is never left orphaned.
                    if was_suspended
                        && let Some(prio) = prio_opt
                        && st
                            .coord
                            .runtime_mut()
                            .resume_suspended(target_pid, target_epoch)
                            .is_ok()
                    {
                        wake_mask = enqueue_runnable_under_lock(
                            &mut st,
                            target_pid.slot_index(),
                            target_epoch,
                            prio,
                        );
                    }
                }
                Err(Err(status))
            } else {
                match st
                    .coord
                    .runtime_mut()
                    .mark_pending_teardown(target_pid, target_epoch)
                {
                    Ok(Some(remote_core)) => {
                        marked_teardown = true;
                        Err(Ok(remote_core as usize))
                    }
                    Err(e) => Err(Err(e.to_syscall_status())),
                    Ok(None) => {
                        let dom = process_domain(&st, target_pid, target_epoch);
                        remove_from_runq_under_lock(&mut st, target_pid.slot_index());
                        let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
                        let r = st.coord.destroy_process_deferred(
                            target_pid,
                            target_epoch,
                            (&mut mapper, caller.phys_alloc),
                            &mut deferred,
                        );
                        Ok((r, dom))
                    }
                }
            }
        };

        if wake_mask != 0 {
            send_wake_ipis(wake_mask);
        }

        match step {
            Err(Ok(remote_core)) => {
                evict_remote_running_core(remote_core, target_pid);
            }
            Err(Err(status)) => return (Err(status), None),
            Ok((res, dom)) => {
                finish_deferred_reclaim(&mut deferred, caller.phys_alloc);
                return match res {
                    Ok(next_epoch) => (Ok(next_epoch), dom),
                    Err(KernelError::Ipc(e)) => (Err(e.to_syscall_status()), dom),
                    Err(KernelError::Mem(e)) => (Err(e.to_syscall_status()), dom),
                };
            }
        }
    }
}

fn handle_privileged_wire_command(
    cpu: &'static PerCpu,
    selector: OpSelector,
    caller: CallerCtx,
    frame: &SyscallFrame,
) -> SyscallDispatchResult {
    let required_class = match selector {
        OpSelector::ConstructAddressSpace => CapClass::CONSTRUCT,
        OpSelector::ManageDomain => CapClass::SANDBOX,
        _ => CapClass::PROC_LIFECYCLE,
    };
    let user_ptr = frame.arg1;
    let Ok(user_len) = usize::try_from(frame.arg2) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };

    // Borrow per-CPU SyscallScratchArena lock-free (`IF=0`, non-reentrant; `QA-017`).
    let mut scratch = cpu.borrow_scratch();

    let (caller_rights, caller_grant_domain) = {
        let st = KERNEL_STATE.lock();
        let (_, rights, grant_dom) = match validate_caller_authority(
            &st,
            caller,
            frame.arg0,
            required_class,
            selector as u64,
        ) {
            Ok(v) => v,
            Err(status) => return ok_ret(0, status),
        };
        if user_len == 0 || user_len > WIRE_SCRATCH_BYTES {
            return ok_ret(0, SyscallStatus::CapacityExceeded);
        }
        let mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
        let cmd_slice = match validate_caller_read(&st, &mapper, caller, user_ptr, user_len) {
            Ok(s) => s,
            Err(status) => return ok_ret(0, status),
        };
        if uaccess::copy_from_validated(&cmd_slice, &mut scratch.wire[..user_len]).is_err() {
            return ok_ret(0, SyscallStatus::InvalidArgument);
        }
        (rights, grant_dom)
    };

    match selector {
        OpSelector::CreateProcess => handle_create_process_wire(
            caller,
            caller_rights,
            caller_grant_domain,
            &mut scratch,
            user_len,
        ),
        OpSelector::ConstructAddressSpace => handle_construct_address_space_wire(
            caller,
            caller_rights,
            caller_grant_domain,
            &mut scratch,
            user_len,
        ),
        OpSelector::RebindCapabilities => handle_rebind_capabilities_wire(
            caller,
            caller_rights,
            caller_grant_domain,
            &mut scratch,
            user_len,
        ),
        OpSelector::ManageDomain => {
            // Decode small ManageDomainCmd and drop scratch BEFORE any cross-core loop.
            let decoded = ManageDomainCmd::decode_exact(&scratch.wire[..user_len]);
            drop(scratch);
            match decoded {
                Ok(cmd) => handle_manage_domain_cmd(caller, cmd),
                Err(_) => ok_ret(0, SyscallStatus::InvalidArgument),
            }
        }
        _ => ok_ret(0, SyscallStatus::InvalidSelector),
    }
}

#[inline(never)]
fn handle_create_process_wire(
    caller: CallerCtx,
    caller_rights: CapClass,
    caller_grant_domain: DomainHandle,
    scratch: &mut crate::arch::percpu::SyscallScratchArena,
    payload_len: usize,
) -> SyscallDispatchResult {
    let Ok(cmd) = CreateProcessCmd::decode_exact(&scratch.wire[..payload_len]) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    let Some(prio) = Priority::new(cmd.priority) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };

    let deferred_io = &mut scratch.deferred.io;
    let create_res = {
        let mut st = KERNEL_STATE.lock();
        let Some(domain_handle) = st.coord.domains().lookup_by_id(cmd.domain) else {
            return ok_ret(0, SyscallStatus::NotFound);
        };
        let modules = st.modules;
        let resolved = match ResolvedGrantTable::prepare(
            st.coord.runtime_mut(),
            modules,
            caller_grant_domain,
            domain_handle,
            Some(caller_rights),
            cmd.initial_mutations(),
        ) {
            Ok(t) => t,
            Err(e) => return ok_ret(0, e.to_syscall_status()),
        };
        let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
        let res = st.coord.create_process_shell_deferred(
            CreateProcessShellSpec {
                pid: cmd.pid,
                epoch: cmd.epoch,
                domain: domain_handle,
                priority: prio,
                caller: Some((caller.pid, caller.epoch)),
                initial_mutations: cmd.initial_mutations(),
            },
            |spec, rec| resolved.resolve(spec, rec),
            (&mut mapper, caller.phys_alloc),
            deferred_io,
        );
        resolved.refund_unclaimed_trace_frames(st.coord.runtime_mut().domains_mut());
        if res.is_ok() && htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
            htrace::emit_probe(ProbeEvent::new(
                ProbeProvider::LIFECYCLE,
                probe_id::LIFECYCLE_CREATE,
                cmd.pid,
                cmd.domain,
                [cmd.epoch.get(), caller.pid.get(), cmd.priority as u64, 0],
            ));
        }
        res
    };
    finish_deferred_io_reclaim(deferred_io, caller.phys_alloc);
    match create_res {
        Ok(()) => ok_ret(cmd.pid.get(), SyscallStatus::Ok),
        Err(KernelError::Ipc(e)) => ok_ret(0, e.to_syscall_status()),
        Err(KernelError::Mem(e)) => ok_ret(0, e.to_syscall_status()),
    }
}

#[inline(never)]
fn handle_construct_address_space_wire(
    caller: CallerCtx,
    caller_rights: CapClass,
    caller_grant_domain: DomainHandle,
    scratch: &mut crate::arch::percpu::SyscallScratchArena,
    payload_len: usize,
) -> SyscallDispatchResult {
    let mut reader = WireReader::new(&scratch.wire[..payload_len]);
    let Ok(decoded) = decode_construct_cmd_into(&mut reader, &mut scratch.manifest) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };
    if reader.remaining() != 0 {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    }

    let synth_va_base = if decoded.synth_va_base == 0 {
        DEFAULT_SYNTH_VA_BASE
    } else {
        if decoded.synth_va_base < USER_VA_MIN as u64
            || decoded.synth_va_base >= USER_SPACE_VA_LIMIT as u64
            || !(decoded.synth_va_base as usize).is_multiple_of(FRAME_SIZE)
        {
            return ok_ret(0, SyscallStatus::InvalidArgument);
        }
        decoded.synth_va_base as usize
    };

    let construct_res: Result<(), SyscallStatus> = {
        let mut st = KERNEL_STATE.lock();
        let img_handle = match validate_caller_image_read(
            &st,
            caller,
            decoded.source_image_slot.0 as u64,
            OpSelector::ConstructAddressSpace as u64,
        ) {
            Ok(h) => h,
            Err(status) => return ok_ret(0, status),
        };
        let Some(reg) = st.modules else {
            return ok_ret(0, SyscallStatus::NotFound);
        };
        let Some(rec) = reg.get_by_handle(img_handle) else {
            return ok_ret(0, SyscallStatus::NotFound);
        };
        let image_bytes: &[u8] = rec.bytes;

        let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
        let initial_frame: Option<&[u8]> = if let Some(slice_ref) = decoded.rehydrate_frame {
            let flen = slice_ref.len as usize;
            if slice_ref.ptr == 0 || flen == 0 {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            if flen > FRAME_SCRATCH_BYTES {
                return ok_ret(0, SyscallStatus::CapacityExceeded);
            }
            let frame_slice = match validate_caller_read(&st, &mapper, caller, slice_ref.ptr, flen)
            {
                Ok(s) => s,
                Err(status) => return ok_ret(0, status),
            };
            if uaccess::copy_from_validated(&frame_slice, &mut scratch.frame[..flen]).is_err() {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }
            Some(&scratch.frame[..flen])
        } else {
            None
        };

        let target_domain = match st
            .coord
            .runtime()
            .processes()
            .get_live(decoded.pid, decoded.epoch)
            .ok()
            .and_then(|p| p.domain_handle())
        {
            Some(dh) => dh,
            None => return ok_ret(0, SyscallStatus::NotFound),
        };

        let install_muts = &decoded.install_mutations[..decoded.mutation_count];
        let modules = st.modules;
        let resolved = match ResolvedGrantTable::prepare(
            st.coord.runtime_mut(),
            modules,
            caller_grant_domain,
            target_domain,
            Some(caller_rights),
            install_muts,
        ) {
            Ok(t) => t,
            Err(e) => return ok_ret(0, e.to_syscall_status()),
        };

        let req = ConstructRequest {
            pid: decoded.pid,
            epoch: decoded.epoch,
            target_domain,
            grant_domain: caller_grant_domain,
            manifest: &scratch.manifest,
            budget: decoded.budget,
            image_bytes,
            install_mutations: install_muts,
            allow_systemv_amd64: false,
            synth_va_base,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: caller.core,
            // `CapturedFrameHeader.prior_epoch` is authoritative when `initial_frame.is_some()`.
            rehydrated_from_epoch: None,
        };

        let construct_call = st.coord.construct_process_with_rehydration_deferred(
            &req,
            (initial_frame, Some((caller.pid, caller.epoch))),
            (&mut mapper, caller.phys_alloc),
            |spec, rec| resolved.resolve(spec, rec),
            &mut scratch.deferred,
        );
        resolved.refund_unclaimed_trace_frames(st.coord.runtime_mut().domains_mut());
        match construct_call {
            Ok(_) => {
                if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                    let dom = process_domain(&st, decoded.pid, decoded.epoch);
                    htrace::emit_probe(ProbeEvent::new_optional(
                        ProbeProvider::LIFECYCLE,
                        probe_id::LIFECYCLE_CONSTRUCT,
                        Some(decoded.pid),
                        dom,
                        [
                            decoded.epoch.get(),
                            decoded.source_image_slot.0 as u64,
                            0,
                            0,
                        ],
                    ));
                }
                Ok(())
            }
            Err(KernelError::Ipc(e)) => Err(e.to_syscall_status()),
            Err(KernelError::Mem(e)) => Err(e.to_syscall_status()),
        }
    };
    finish_deferred_reclaim(&mut scratch.deferred, caller.phys_alloc);
    match construct_res {
        Ok(()) => ok_ret(decoded.pid.get(), SyscallStatus::Ok),
        Err(status) => ok_ret(0, status),
    }
}

#[inline(never)]
fn handle_rebind_capabilities_wire(
    caller: CallerCtx,
    caller_rights: CapClass,
    caller_grant_domain: DomainHandle,
    scratch: &mut crate::arch::percpu::SyscallScratchArena,
    payload_len: usize,
) -> SyscallDispatchResult {
    let Ok(cmd) = RebindCapabilitiesCmd::decode_exact(&scratch.wire[..payload_len]) else {
        return ok_ret(0, SyscallStatus::InvalidArgument);
    };

    let mut wake_mask = 0u64;
    let deferred_io = &mut scratch.deferred.io;
    let res = {
        let mut st = KERNEL_STATE.lock();
        let target_domain = match st
            .coord
            .runtime()
            .processes()
            .get_live(cmd.pid, cmd.epoch)
            .ok()
            .and_then(|p| p.domain_handle())
        {
            Some(dh) => dh,
            None => return ok_ret(0, SyscallStatus::NotFound),
        };
        let modules = st.modules;
        let resolved = match ResolvedGrantTable::prepare(
            st.coord.runtime_mut(),
            modules,
            caller_grant_domain,
            target_domain,
            Some(caller_rights),
            cmd.mutations(),
        ) {
            Ok(t) => t,
            Err(e) => return ok_ret(0, e.to_syscall_status()),
        };
        let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
        let reset_log = ResetOutcomeLog::new(deferred_io);
        let rebind_res = {
            let (rt, io, vfs) = st.coord.split_mut();
            let mut cap = Ring0CapReclaimer::new(io, vfs, &reset_log);
            let caller_opt = if (cmd.pid, cmd.epoch) == (caller.pid, caller.epoch) {
                None
            } else {
                Some((caller.pid, caller.epoch))
            };
            rt.rebind_capabilities(
                cmd.pid,
                cmd.epoch,
                caller_opt,
                cmd.mutations(),
                |spec, rec| resolved.resolve(spec, rec),
                &mut cap,
            )
        };
        reset_log.flush_live_unpins(
            st.coord.runtime_mut(),
            &mut mapper,
            caller.phys_alloc,
        );
        resolved.refund_unclaimed_trace_frames(st.coord.runtime_mut().domains_mut());
        match rebind_res {
            Ok((n, woken)) => {
                wake_mask = enqueue_woken_under_lock(&mut st, &woken);
                if htrace::is_provider_enabled(ProbeProvider::CAP) {
                    let dom = process_domain(&st, cmd.pid, cmd.epoch);
                    htrace::emit_probe(ProbeEvent::new_optional(
                        ProbeProvider::CAP,
                        probe_id::CAP_SLOT_MUTATE,
                        Some(cmd.pid),
                        dom,
                        [cmd.pid.get(), cmd.epoch.get(), n as u64, 0],
                    ));
                }
                Ok(n as u64)
            }
            Err(err) => Err(err.to_syscall_status()),
        }
    };
    finish_deferred_io_reclaim(deferred_io, caller.phys_alloc);
    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }
    match res {
        Ok(n) => ok_ret(n, SyscallStatus::Ok),
        Err(status) => ok_ret(0, status),
    }
}

/// Lock-splitting SMP `ManageDomain` (`QA-017` rule 2):
/// On `Revoke`, marks subtree inactive + closes endpoints upfront under `KERNEL_STATE`,
/// then destroys constituent processes ONE `ProcessMemory<X86PublishedRoot>` per lock
/// drop/re-acquire iteration (`< 2 KiB` stack, evicting remotely-running cores cleanly!).
#[inline(never)]
fn handle_manage_domain_cmd(caller: CallerCtx, cmd: ManageDomainCmd) -> SyscallDispatchResult {
    match cmd.op {
        ManageDomainOp::Register { domain, policy } => {
            let mut st = KERNEL_STATE.lock();
            match st.coord.create_root_domain(domain, policy) {
                Ok(h) => ok_ret(h.epoch().get(), SyscallStatus::Ok),
                Err(KernelError::Ipc(e)) => ok_ret(0, e.to_syscall_status()),
                Err(KernelError::Mem(e)) => ok_ret(0, e.to_syscall_status()),
            }
        }
        ManageDomainOp::Derive {
            domain,
            parent,
            parent_epoch,
            policy,
        } => {
            let mut st = KERNEL_STATE.lock();
            let Some(parent_h) = st.coord.domains().lookup_by_id(parent) else {
                return ok_ret(0, SyscallStatus::NotFound);
            };
            if parent_h.epoch() != parent_epoch {
                return ok_ret(0, SyscallStatus::StaleEpoch);
            }
            match st.coord.create_child_domain(parent_h, domain, policy) {
                Ok(h) => ok_ret(h.epoch().get(), SyscallStatus::Ok),
                Err(KernelError::Ipc(e)) => ok_ret(0, e.to_syscall_status()),
                Err(KernelError::Mem(e)) => ok_ret(0, e.to_syscall_status()),
            }
        }
        ManageDomainOp::Revoke {
            domain,
            expected_epoch,
        } => {
            if caller.domain == Some(domain) {
                return ok_ret(0, SyscallStatus::InvalidArgument);
            }

            // Phase 1: Revoke subtree + close endpoints + wake surviving waiters upfront!
            let mut revoked: [Option<DomainHandle>; MAX_DOMAINS] = [None; MAX_DOMAINS];
            let mut deferred_io = DeferredIoReclaim::EMPTY;
            let phase1_res: Result<(usize, u64), SyscallStatus> = {
                let mut st = KERNEL_STATE.lock();
                let Some(dom_h) = st.coord.domains().lookup_by_id(domain) else {
                    return ok_ret(0, SyscallStatus::NotFound);
                };
                if dom_h.epoch() != expected_epoch {
                    return ok_ret(0, SyscallStatus::StaleEpoch);
                }
                let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
                let reset_log = ResetOutcomeLog::new(&mut deferred_io);
                let begin_res = {
                    let (rt, io, vfs) = st.coord.split_mut();
                    let mut cap = Ring0CapReclaimer::new(io, vfs, &reset_log);
                    rt.revoke_domain_begin_and_close_endpoints(
                        dom_h,
                        &mut revoked,
                        &mut cap,
                        Some(caller.phys_alloc),
                    )
                };
                reset_log.flush_live_unpins(
                    st.coord.runtime_mut(),
                    &mut mapper,
                    caller.phys_alloc,
                );
                match begin_res {
                    Ok((count, woken)) => {
                        let wm = enqueue_woken_under_lock(&mut st, &woken);
                        Ok((count, wm))
                    }
                    Err(e) => Err(e.to_syscall_status()),
                }
            };

            finish_deferred_io_reclaim(&mut deferred_io, caller.phys_alloc);
            let (revoked_count, wake_mask) = match phase1_res {
                Ok(pair) => pair,
                Err(status) => return ok_ret(0, status),
            };
            if wake_mask != 0 {
                send_wake_ipis(wake_mask);
            }

            // Phase 2: Iteratively destroy processes in `revoked[..revoked_count]` ONE
            // `ProcessMemory<X86PublishedRoot>` per lock drop/re-acquire (`QA-017` rule 2).
            loop {
                let mut deferred = DeferredMemSlot::EMPTY;
                let next_step = {
                    let mut st = KERNEL_STATE.lock();
                    let Some((pid, epoch)) = st
                        .coord
                        .runtime()
                        .find_process_in_domains(&revoked[..revoked_count])
                    else {
                        break;
                    };
                    match st.coord.runtime_mut().mark_pending_teardown(pid, epoch) {
                        Ok(Some(remote_core)) => Some((remote_core as usize, pid)),
                        _ => {
                            remove_from_runq_under_lock(&mut st, pid.slot_index());
                            let mut mapper = X86PageMapper::new(caller.phys_alloc, caller.core);
                            let _ = st.coord.destroy_process_deferred(
                                pid,
                                epoch,
                                (&mut mapper, caller.phys_alloc),
                                &mut deferred,
                            );
                            None
                        }
                    }
                };
                if let Some((remote_core, pid)) = next_step {
                    evict_remote_running_core(remote_core, pid);
                } else {
                    finish_deferred_reclaim(&mut deferred, caller.phys_alloc);
                }
            }

            ok_ret(revoked_count as u64, SyscallStatus::Ok)
        }
    }
}

#[inline]
const fn ok_ret(ret_val: u64, status: SyscallStatus) -> SyscallDispatchResult {
    SyscallDispatchResult {
        ret_val,
        status,
        disposition: SyscallDisposition::ReturnToRing3,
    }
}

struct DecodedConstructCmd {
    pid: ProcessId,
    epoch: Epoch,
    source_image_slot: CapSlot,
    synth_va_base: u64,
    budget: ResourceBudget,
    install_mutations: [SlotMutation; MAX_SLOT_MUTATIONS],
    mutation_count: usize,
    rehydrate_frame: Option<RehydrationSliceRef>,
}

/// Zero-stack-copy decoder for `ConstructAddressSpaceCmd` wire payloads.
fn decode_construct_cmd_into(
    r: &mut WireReader<'_>,
    manifest_out: &mut ManifestBuf,
) -> Result<DecodedConstructCmd, WireError> {
    let pid = ProcessId::decode(r)?;
    let epoch = Epoch::decode(r)?;
    let source_image_slot = CapSlot::decode(r)?;
    let synth_va_base = r.read_u64()?;
    manifest_out.decode_into(r)?;
    let budget = ResourceBudget::decode(r)?;
    let mut install_mutations = [SlotMutation::EMPTY; MAX_SLOT_MUTATIONS];
    let mutation_count = r.read_bounded_array(&mut install_mutations)? as usize;
    let rehydrate_frame = r.read_option()?;
    Ok(DecodedConstructCmd {
        pid,
        epoch,
        source_image_slot,
        synth_va_base,
        budget,
        install_mutations,
        mutation_count,
        rehydrate_frame,
    })
}
