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
    CAP_TRANSFER_WIRE_SIZE, CapSlot, CapTransfer, DMA_GRANT_INFO_WIRE_SIZE, DmaGrantInfo, DmaPerm,
    DomainId, EndpointId, Epoch, IO_IRQ_VECTOR_MAX, IO_IRQ_VECTOR_MIN,
    IO_QUEUE_CHAIN_WIRE_MAX_SIZE, IO_QUEUE_CQE_WIRE_SIZE, IO_QUEUE_SETUP_INFO_WIRE_SIZE,
    IO_QUEUE_SETUP_REQ_WIRE_SIZE, IoQueueChainWire, IoQueueCqe, IoQueueSetupInfo, IoQueueSetupReq,
    MAX_DMA_PAGES_PER_GRANT, MAX_IO_QUEUE_CQE_BATCH, MAX_IO_QUEUE_SUBMIT_CHAINS, MountRights,
    OpSelector, PCI_BAR_MAP_INFO_WIRE_SIZE, PciBarMapInfo, PciBdf, ProcessId, RECV_META_WIRE_SIZE,
    RecvMeta, RecvMode, SyscallStatus, TRACE_SESSION_STATUS_WIRE_SIZE, TraceNotifyBindOp,
    TraceRecord, TraceSessionStatus, VolumeId, WireCodec, WireReader, WireWriter,
    pack_trace_notify_bind,
};

use crate::io_mem::{DmaRegion, MmioRegion};
use crate::reactor::{EndpointPoller, RecvOutcome};
use crate::typed_slot::{
    DeviceIoRole, IoQueueRole, SystemShutdownRole, TraceSessionRole, TypedSlot,
};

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

/// Send an IPC message on `CSpace` `slot` (`OpSelector::EndpointSend`, Table 5.2a)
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
        u64::from(slot.0),
        payload.as_ptr().expose_provenance() as u64,
        payload.len() as u64,
        u64::from(tag),
        xfer_ptr,
        flags,
    );
    // Keep stack-local wire buffer live across `syscall_raw` so LLVM DSE cannot
    // elide the encoded bytes before Ring 0 reads them.
    let _ = core::hint::black_box(&xfer_buf);
    if status == SyscallStatus::Ok {
        usize::try_from(ret).map_err(|_| SyscallStatus::IntegrityError)
    } else {
        Err(status)
    }
}

/// Receive an IPC message from `CSpace` `slot` (`OpSelector::EndpointRecv`, Table 5.2a),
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
        u64::from(slot.0),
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

/// Receive an IPC message from `CSpace` `slot` (`OpSelector::EndpointRecv`, Table 5.2a),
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
    let mut ignored_meta = None;
    syscall_recv_with_meta(slot, mode, buf, &mut ignored_meta)
}

/// Invoke a scoped capability in `CSpace` `slot` (`OpSelector::CapInvoke`, Table 5.2b)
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
        u64::from(slot.0),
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

/// Invoke a scoped capability in `CSpace` `slot` (`OpSelector::CapInvoke`)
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
        u64::from(bulk_quota),
    )?;
    EndpointId::new(raw).ok_or(SyscallStatus::IntegrityError)
}

/// Discover a hardware `PCIe` function's canonical [`PciBdf`] (`cap_invoke::FIND_PCI_DEVICE`, `QA-008`).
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
        u64::from(vendor_id),
        u64::from(device_id),
        u64::from(instance_ordinal),
        u64::from(class_code_mask),
    )?;
    let raw_u32 = u32::try_from(raw).map_err(|_| SyscallStatus::IntegrityError)?;
    Ok(PciBdf::from_u32(raw_u32))
}

// ── Hardware I/O & Mediated `IoQueue` Syscall Wrappers (`0x10..=0x19`) ────

/// Map `PCIe` Memory BAR `bar_idx` (`0..=5`) into Ring 3 (excluding MSI-X Table/PBA
/// pages) and decode the 48-byte LE [`PciBarMapInfo`] (`cap_invoke::IO_MAP_MMIO = 0x10`,
/// `IOMMU-IO-SPEC §6.2–§6.3`).
#[inline]
pub fn syscall_io_map_mmio(
    slot: TypedSlot<DeviceIoRole>,
    bar_idx: u8,
) -> Result<PciBarMapInfo, SyscallStatus> {
    if bar_idx > 5 {
        return Err(SyscallStatus::InvalidArgument);
    }
    let mut out_buf = [0u8; PCI_BAR_MAP_INFO_WIRE_SIZE];
    let va = syscall_cap_invoke(
        slot.slot(),
        cap_invoke::IO_MAP_MMIO,
        u64::from(bar_idx),
        out_buf.as_mut_ptr().expose_provenance() as u64,
        out_buf.len() as u64,
    )?;
    let info = PciBarMapInfo::decode_exact(&out_buf).map_err(|_| SyscallStatus::IntegrityError)?;
    if va != info.mmio_base_va {
        return Err(SyscallStatus::IntegrityError);
    }
    Ok(info)
}

/// Safe linear wrapper combining [`syscall_io_map_mmio`] with [`MmioRegion`]
/// construction so Ring-3 drivers never need `unsafe` to map a `PCIe` Memory BAR.
#[inline]
pub fn syscall_io_map_mmio_region(
    slot: TypedSlot<DeviceIoRole>,
    bar_idx: u8,
) -> Result<(PciBarMapInfo, MmioRegion), SyscallStatus> {
    let info = syscall_io_map_mmio(slot, bar_idx)?;
    // SAFETY: `syscall_io_map_mmio` just mapped `[info.mmio_base_va,
    // info.mmio_base_va + info.bar_size)` in this address space and verified
    // `RAX == info.mmio_base_va`.
    let region =
        unsafe { MmioRegion::from_bar_map_info(&info) }.map_err(|_| SyscallStatus::IntegrityError)?;
    Ok((info, region))
}

/// Allocate `num_pages` (`1..=MAX_DMA_PAGES_PER_GRANT`) zeroed IOMMU-isolated DMA
/// pages with directional [`DmaPerm`], returning the 32-byte LE [`DmaGrantInfo`]
/// containing strictly opaque `IoVa` (ZERO `PhysAddr`; `cap_invoke::IO_ALLOC_DMA = 0x11`).
#[inline]
pub fn syscall_io_alloc_dma(
    slot: TypedSlot<DeviceIoRole>,
    num_pages: u32,
    perm: DmaPerm,
) -> Result<DmaGrantInfo, SyscallStatus> {
    if num_pages == 0 || (num_pages as usize) > MAX_DMA_PAGES_PER_GRANT {
        return Err(SyscallStatus::InvalidArgument);
    }
    let mut out_buf = [0u8; DMA_GRANT_INFO_WIRE_SIZE];
    let iova = syscall_cap_invoke5(
        slot.slot(),
        cap_invoke::IO_ALLOC_DMA,
        u64::from(num_pages),
        u64::from(perm as u8),
        out_buf.as_mut_ptr().expose_provenance() as u64,
        out_buf.len() as u64,
    )?;
    let grant = DmaGrantInfo::decode_exact(&out_buf).map_err(|_| SyscallStatus::IntegrityError)?;
    if iova != grant.iova.0 {
        return Err(SyscallStatus::IntegrityError);
    }
    Ok(grant)
}

/// Safe linear wrapper combining [`syscall_io_alloc_dma`] with [`DmaRegion`]
/// construction (`1..=MAX_DMA_PAGES_PER_GRANT` zeroed IOMMU-isolated pages).
#[inline]
pub fn syscall_io_alloc_dma_region(
    slot: TypedSlot<DeviceIoRole>,
    num_pages: usize,
    perm: DmaPerm,
) -> Result<(DmaGrantInfo, DmaRegion), SyscallStatus> {
    if num_pages == 0 || num_pages > MAX_DMA_PAGES_PER_GRANT {
        return Err(SyscallStatus::InvalidArgument);
    }
    let pages_u32 = u32::try_from(num_pages).map_err(|_| SyscallStatus::InvalidArgument)?;
    let grant = syscall_io_alloc_dma(slot, pages_u32, perm)?;
    // SAFETY: `syscall_io_alloc_dma` just created a fresh `RegionBacking::DmaPinned`
    // grant owned exclusively by this newly constructed linear `DmaRegion`.
    let region =
        unsafe { DmaRegion::from_dma_grant(&grant) }.map_err(|_| SyscallStatus::IntegrityError)?;
    Ok((grant, region))
}

/// Unmap and reclaim a previously allocated DMA region (`region_id` from
/// [`DmaGrantInfo::region_id`]), returning `pages_freed` (`cap_invoke::IO_FREE_DMA = 0x12`).
///
/// Prefer the safe linear wrapper [`syscall_io_free_dma_region`] in Ring-3 drivers.
///
/// # Safety
/// - Caller MUST ensure NO live [`DmaRegion`] handle, reference, or raw pointer
///   targeting `region_id`'s mapped virtual address range can ever be dereferenced
///   after this call.
/// - Caller MUST ensure the hardware device is no longer actively issuing DMA
///   against the reclaimed grant's `IoVa`.
#[inline]
pub unsafe fn syscall_io_free_dma(
    slot: TypedSlot<DeviceIoRole>,
    region_id: u64,
) -> Result<usize, SyscallStatus> {
    let freed = syscall_cap_invoke(slot.slot(), cap_invoke::IO_FREE_DMA, region_id, 0, 0)?;
    usize::try_from(freed).map_err(|_| SyscallStatus::IntegrityError)
}

/// Safe linear wrapper consuming a [`DmaRegion`] allocated by
/// [`syscall_io_alloc_dma_region`] and reclaiming it via `cap_invoke::IO_FREE_DMA`.
///
/// Returns `Err(SyscallStatus::InvalidArgument)` if `region` is an `IoQueuePool`
/// or host-emulated region without a DMA `region_id`.
#[inline]
pub fn syscall_io_free_dma_region(
    slot: TypedSlot<DeviceIoRole>,
    region: DmaRegion,
) -> Result<usize, SyscallStatus> {
    let Some(region_id) = region.into_region_id() else {
        return Err(SyscallStatus::InvalidArgument);
    };
    // SAFETY: `DmaRegion` is non-`Copy` and consumed by value here, so no safe
    // handle to its mapped virtual addresses survives past `IO_FREE_DMA`.
    unsafe { syscall_io_free_dma(slot, region_id) }
}

/// Bind hardware interrupt source `irq_src_idx` on a `DeviceIo(IRQ)` or `IoQueue`
/// capability slot to `notify_ep_slot` (`EndpointRecv`/`EndpointSendRecv`) with
/// notification `signal_bit` (`0..64`), returning the allocated IDT vector
/// (`0x50..=0xDF`; `cap_invoke::IO_BIND_IRQ = 0x13`).
#[inline]
pub fn syscall_io_bind_irq(
    io_slot: CapSlot,
    irq_src_idx: u16,
    notify_ep_slot: CapSlot,
    signal_bit: u8,
) -> Result<u8, SyscallStatus> {
    if signal_bit >= 64 || !notify_ep_slot.is_valid() {
        return Err(SyscallStatus::InvalidArgument);
    }
    let vec = syscall_cap_invoke(
        io_slot,
        cap_invoke::IO_BIND_IRQ,
        u64::from(irq_src_idx),
        u64::from(notify_ep_slot.0),
        u64::from(signal_bit),
    )?;
    let vec_u8 = u8::try_from(vec).map_err(|_| SyscallStatus::IntegrityError)?;
    if !(IO_IRQ_VECTOR_MIN..=IO_IRQ_VECTOR_MAX).contains(&vec_u8) {
        return Err(SyscallStatus::IntegrityError);
    }
    Ok(vec_u8)
}

/// Acknowledge and unmask a level-triggered IOAPIC GSI (`O(1)` no-op for MSI-X)
/// on a `DeviceIo(IRQ)` or `IoQueue` capability slot (`cap_invoke::IO_ACK_IRQ = 0x14`).
#[inline]
pub fn syscall_io_ack_irq(io_slot: CapSlot, irq_src_idx: u16) -> Result<(), SyscallStatus> {
    let _ = syscall_cap_invoke(
        io_slot,
        cap_invoke::IO_ACK_IRQ,
        u64::from(irq_src_idx),
        0,
        0,
    )?;
    Ok(())
}

/// Perform hardware FLR / `VirtIO` `device_status = 0` reset while preserving the
/// active `IommuDomain` (`cap_invoke::IO_RESET_DEVICE = 0x15`).
#[inline]
pub fn syscall_io_reset_device(slot: TypedSlot<DeviceIoRole>) -> Result<(), SyscallStatus> {
    let _ = syscall_cap_invoke(slot.slot(), cap_invoke::IO_RESET_DEVICE, 0, 0, 0)?;
    Ok(())
}

/// Configure a kernel-mediated paravirtual `IoQueue` device (feature negotiation,
/// kernel virtqueues, and user `RegionBacking::IoQueuePool`), returning the 32-byte
/// LE [`IoQueueSetupInfo`] (`cap_invoke::IO_QUEUE_SETUP = 0x16`).
#[inline]
pub fn syscall_io_queue_setup(
    slot: TypedSlot<IoQueueRole>,
    req: &IoQueueSetupReq,
) -> Result<IoQueueSetupInfo, SyscallStatus> {
    let mut req_buf = [0u8; IO_QUEUE_SETUP_REQ_WIRE_SIZE];
    req.encode_to_slice(&mut req_buf)
        .map_err(|_| SyscallStatus::InvalidArgument)?;
    let mut out_buf = [0u8; IO_QUEUE_SETUP_INFO_WIRE_SIZE];
    let pool_va = syscall_cap_invoke5(
        slot.slot(),
        cap_invoke::IO_QUEUE_SETUP,
        req_buf.as_ptr().expose_provenance() as u64,
        req_buf.len() as u64,
        out_buf.as_mut_ptr().expose_provenance() as u64,
        out_buf.len() as u64,
    )?;
    let _ = core::hint::black_box(&req_buf);
    let info = IoQueueSetupInfo::decode_exact(&out_buf).map_err(|_| SyscallStatus::IntegrityError)?;
    if pool_va != info.pool_user_va {
        return Err(SyscallStatus::IntegrityError);
    }
    Ok(info)
}

/// Safe linear wrapper combining [`syscall_io_queue_setup`] with [`DmaRegion`]
/// construction over the mapped `RegionBacking::IoQueuePool`.
#[inline]
pub fn syscall_io_queue_setup_region(
    slot: TypedSlot<IoQueueRole>,
    req: &IoQueueSetupReq,
) -> Result<(IoQueueSetupInfo, DmaRegion), SyscallStatus> {
    let info = syscall_io_queue_setup(slot, req)?;
    // SAFETY: `syscall_io_queue_setup` just mapped `[info.pool_user_va,
    // info.pool_user_va + info.pool_byte_len)` as `RegionBacking::IoQueuePool`
    // and verified `RAX == info.pool_user_va`.
    let region = unsafe { DmaRegion::from_io_queue_pool(&info) }
        .map_err(|_| SyscallStatus::IntegrityError)?;
    Ok((info, region))
}

/// Submit a pre-encoded batch of `chain_count` (`1..=MAX_IO_QUEUE_SUBMIT_CHAINS`)
/// [`IoQueueChainWire`] records on `queue_idx` (`cap_invoke::IO_QUEUE_SUBMIT = 0x17`).
///
/// Validates all `chain_count` records inside `chains_wire` upfront via
/// [`IoQueueChainWire::decode`] so Ring 0 can never read past `chains_wire.len()`.
#[inline]
pub fn syscall_io_queue_submit_wire(
    slot: TypedSlot<IoQueueRole>,
    queue_idx: u16,
    chains_wire: &[u8],
    chain_count: usize,
    flags: u64,
) -> Result<usize, SyscallStatus> {
    if chain_count == 0 || chain_count > MAX_IO_QUEUE_SUBMIT_CHAINS || chains_wire.is_empty() {
        return Err(SyscallStatus::InvalidArgument);
    }
    let mut r = WireReader::new(chains_wire);
    for _ in 0..chain_count {
        let _ = IoQueueChainWire::decode(&mut r).map_err(|_| SyscallStatus::InvalidArgument)?;
    }
    let submitted = syscall_cap_invoke5(
        slot.slot(),
        cap_invoke::IO_QUEUE_SUBMIT,
        u64::from(queue_idx),
        chains_wire.as_ptr().expose_provenance() as u64,
        chain_count as u64,
        flags,
    )?;
    let _ = core::hint::black_box(chains_wire);
    usize::try_from(submitted).map_err(|_| SyscallStatus::IntegrityError)
}

/// Encode and submit `1..=MAX_IO_QUEUE_SUBMIT_CHAINS` [`IoQueueChainWire`]
/// descriptor chains on `queue_idx` (`cap_invoke::IO_QUEUE_SUBMIT = 0x17`).
pub fn syscall_io_queue_submit(
    slot: TypedSlot<IoQueueRole>,
    queue_idx: u16,
    chains: &[IoQueueChainWire],
    flags: u64,
) -> Result<usize, SyscallStatus> {
    if chains.is_empty() || chains.len() > MAX_IO_QUEUE_SUBMIT_CHAINS {
        return Err(SyscallStatus::InvalidArgument);
    }
    let mut wire = [0u8; MAX_IO_QUEUE_SUBMIT_CHAINS * IO_QUEUE_CHAIN_WIRE_MAX_SIZE];
    let mut w = WireWriter::new(&mut wire);
    for chain in chains {
        chain
            .encode(&mut w)
            .map_err(|_| SyscallStatus::InvalidArgument)?;
    }
    let written = w.written().len();
    let res = syscall_io_queue_submit_wire(slot, queue_idx, &wire[..written], chains.len(), flags);
    let _ = core::hint::black_box(&wire);
    res
}

/// Drain up to `out_cqes.len()` (`1..=MAX_IO_QUEUE_CQE_BATCH`) completed
/// [`IoQueueCqe`] entries from `queue_idx` (`cap_invoke::IO_QUEUE_COMPLETE = 0x18`).
pub fn syscall_io_queue_complete(
    slot: TypedSlot<IoQueueRole>,
    queue_idx: u16,
    out_cqes: &mut [IoQueueCqe],
) -> Result<usize, SyscallStatus> {
    if out_cqes.is_empty() || out_cqes.len() > MAX_IO_QUEUE_CQE_BATCH {
        return Err(SyscallStatus::InvalidArgument);
    }
    let mut wire = [0u8; MAX_IO_QUEUE_CQE_BATCH * IO_QUEUE_CQE_WIRE_SIZE];
    let drained_u64 = syscall_cap_invoke(
        slot.slot(),
        cap_invoke::IO_QUEUE_COMPLETE,
        u64::from(queue_idx),
        wire.as_mut_ptr().expose_provenance() as u64,
        out_cqes.len() as u64,
    )?;
    let drained = usize::try_from(drained_u64).map_err(|_| SyscallStatus::IntegrityError)?;
    if drained > out_cqes.len() {
        return Err(SyscallStatus::IntegrityError);
    }
    let byte_len = drained * IO_QUEUE_CQE_WIRE_SIZE;
    let mut r = WireReader::new(&wire[..byte_len]);
    for cqe in &mut out_cqes[..drained] {
        *cqe = IoQueueCqe::decode(&mut r).map_err(|_| SyscallStatus::IntegrityError)?;
    }
    Ok(drained)
}

/// Safely read `1..=64` bytes from read-only `VirtIO` `DEVICE_CFG` at `cfg_offset`
/// (`<= 256`) on a `DeviceIo(MMIO)` or `IoQueue` slot (`cap_invoke::IO_READ_DEVICE_CFG = 0x19`).
#[inline]
pub fn syscall_io_read_device_cfg(
    io_slot: CapSlot,
    cfg_offset: u16,
    dst: &mut [u8],
) -> Result<usize, SyscallStatus> {
    if cfg_offset > 256 || dst.is_empty() || dst.len() > 64 {
        return Err(SyscallStatus::InvalidArgument);
    }
    let copied = syscall_cap_invoke(
        io_slot,
        cap_invoke::IO_READ_DEVICE_CFG,
        u64::from(cfg_offset),
        dst.as_mut_ptr().expose_provenance() as u64,
        dst.len() as u64,
    )?;
    usize::try_from(copied).map_err(|_| SyscallStatus::IntegrityError)
}

/// Configure or query a capability-owned `HTrace` session (`cap_invoke::TRACE_SESSION_CONFIGURE`).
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
    u32::try_from(active).map_err(|_| SyscallStatus::IntegrityError)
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

/// Configure or query a capability-owned `HTrace` session (`cap_invoke::TRACE_SESSION_CONFIGURE = 0x20`)
/// with optional watermark wakeup binding (`R9 = pack_trace_notify_bind(...)`), decoding
/// the canonical 40-byte LE [`TraceSessionStatus`] (`HTRACE-SPEC §4.2`, `QA-031 §3b`).
///
/// Pass `cap_invoke::TRACE_CONFIGURE_QUERY` in `provider_mask_or_query` to query
/// without modifying the active provider mask.
#[inline]
pub fn syscall_trace_session_configure(
    trace_slot: TypedSlot<TraceSessionRole>,
    provider_mask_or_query: u64,
    notify_bind: TraceNotifyBindOp,
) -> Result<TraceSessionStatus, SyscallStatus> {
    let r9 = pack_trace_notify_bind(notify_bind).ok_or(SyscallStatus::InvalidArgument)?;
    let mut out_buf = [0u8; TRACE_SESSION_STATUS_WIRE_SIZE];
    let active_mask = syscall_cap_invoke5(
        trace_slot.slot(),
        cap_invoke::TRACE_SESSION_CONFIGURE,
        provider_mask_or_query,
        out_buf.as_mut_ptr().expose_provenance() as u64,
        out_buf.len() as u64,
        r9,
    )?;
    let _ = core::hint::black_box(&out_buf);
    let status =
        TraceSessionStatus::decode_exact(&out_buf).map_err(|_| SyscallStatus::IntegrityError)?;
    if active_mask != u64::from(status.session_provider_mask) {
        return Err(SyscallStatus::IntegrityError);
    }
    Ok(status)
}

/// Drain scope-confined 64-byte `ProbeEvent` records from a `TraceSession` into `dst`
/// (`cap_invoke::TRACE_SESSION_DRAIN = 0x21`; `HTRACE-SPEC §4.3`), returning
/// `Ok((events_written, full_64bit_missed_delta))`.
///
/// Fails closed with `SyscallStatus::InvalidArgument` if `dst.len() < 64`.
#[inline]
pub fn syscall_trace_session_drain(
    trace_slot: TypedSlot<TraceSessionRole>,
    dst: &mut [u8],
    max_events: usize,
) -> Result<(usize, u64), SyscallStatus> {
    const PROBE_EVENT_BYTES: usize = 64;
    if dst.len() < PROBE_EVENT_BYTES {
        return Err(SyscallStatus::InvalidArgument);
    }
    let mut missed_delta = 0u64;
    let rax = syscall_cap_invoke5(
        trace_slot.slot(),
        cap_invoke::TRACE_SESSION_DRAIN,
        dst.as_mut_ptr().expose_provenance() as u64,
        dst.len() as u64,
        max_events as u64,
        core::ptr::from_mut(&mut missed_delta).expose_provenance() as u64,
    )?;
    let _ = core::hint::black_box(&missed_delta);
    let _ = core::hint::black_box(&*dst);
    let (events_written, _missed_clamped) = cap_invoke::unpack_trace_drain_rax(rax);
    let written_usize = events_written as usize;
    if written_usize
        .checked_mul(PROBE_EVENT_BYTES)
        .is_none_or(|b| b > dst.len())
    {
        return Err(SyscallStatus::IntegrityError);
    }
    Ok((written_usize, missed_delta))
}

/// Verify in Ring 0 that `(sender_pid, sender_epoch, client_mount_slot)` currently
/// holds an unrevoked `KernelCap::VfsMount` matching full 64-bit `volume_id` and
/// `>= required_rights`, returning the mount's authoritative `volume_epoch`
/// (`cap_invoke::VFS_VERIFY_CLIENT_MOUNT = 0x25`, `VFS-SPEC §5.1`, `QA-031 §1`).
///
/// Register layout (`QA-031 §1`):
/// `RDI = client_ep_slot, RSI = 0x25, RDX = sender_pid, R10 = sender_epoch,
///  R8 = pack_vfs_verify_r8(client_mount_slot, required_rights), R9 = volume_id`.
#[inline]
pub fn syscall_vfs_verify_client_mount(
    client_ep_slot: CapSlot,
    sender_pid: ProcessId,
    sender_epoch: Epoch,
    client_mount_slot: CapSlot,
    volume_id: VolumeId,
    required_rights: MountRights,
) -> Result<Epoch, SyscallStatus> {
    if !client_ep_slot.is_valid() || !client_mount_slot.is_valid() {
        return Err(SyscallStatus::InvalidArgument);
    }
    let r8 = cap_invoke::pack_vfs_verify_r8(client_mount_slot, required_rights);
    let raw_vol_epoch = syscall_cap_invoke5(
        client_ep_slot,
        cap_invoke::VFS_VERIFY_CLIENT_MOUNT,
        sender_pid.get(),
        sender_epoch.get(),
        r8,
        volume_id.get(),
    )?;
    Epoch::new(raw_vol_epoch).ok_or(SyscallStatus::IntegrityError)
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
        u64::from(next_state),
        wait_ep_mask,
        u64::from(arena_bump_off),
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
        i64::from(exit_code).cast_unsigned(),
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
            let _park_res = syscall_poll_park(next_state, mask, arena_bump_off);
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
        u64::from(auth_slot.0),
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
        u64::from(auth_slot.0),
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
        u64::from(auth_slot.0),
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
        u64::from(auth_slot.0),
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
        u64::from(observe_slot.0),
        dst.as_mut_ptr().expose_provenance() as u64,
        dst.len() as u64,
        0,
        0,
        0,
    );
    if status == SyscallStatus::Ok {
        usize::try_from(ret).map_err(|_| SyscallStatus::IntegrityError)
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
        u64::from(auth_slot.0),
        target_pid.get(),
        target_epoch.get(),
        dst.as_mut_ptr().expose_provenance() as u64,
        dst.len() as u64,
        0,
    );
    if status == SyscallStatus::Ok {
        usize::try_from(ret).map_err(|_| SyscallStatus::IntegrityError)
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
        u64::from(shutdown_code),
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
        u64::from(auth_slot.0),
        u64::from(bank_id),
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

/// Read an entire immutable boot-module image from `CSpace` `slot` (`KernelCap::ImageRead`)
/// into `dst`, returning the exact number of bytes read.
pub fn read_image_cap(slot: CapSlot, dst: &mut [u8]) -> Result<usize, SyscallStatus> {
    let img_len_u64 = syscall_cap_invoke(slot, cap_invoke::IMAGE_READ_LEN, 0, 0, 0)?;
    if img_len_u64 == 0 {
        return Err(SyscallStatus::InvalidArgument);
    }
    if img_len_u64 > dst.len() as u64 {
        return Err(SyscallStatus::CapacityExceeded);
    }
    let img_len = usize::try_from(img_len_u64).map_err(|_| SyscallStatus::IntegrityError)?;
    let mut offset = 0usize;
    while offset < img_len {
        let chunk = (img_len - offset).min(IMAGE_READ_CHUNK_BYTES);
        let dst_ptr = dst[offset..].as_mut_ptr().expose_provenance() as u64;
        let n_u64 = syscall_cap_invoke(
            slot,
            cap_invoke::IMAGE_READ_SLICE,
            offset as u64,
            dst_ptr,
            chunk as u64,
        )?;
        let n = usize::try_from(n_u64).map_err(|_| SyscallStatus::IntegrityError)?;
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
    match syscall_cap_invoke5(CapSlot(slot), u64::from(selector), a2, a3, a4, a5) {
        Ok(val) => (val, SyscallStatus::Ok as u32),
        Err(status) => (0, status as u32),
    }
}

/// Forward a Rune `bound_native::trace` record to hardware `OpSelector::Trace`.
#[inline]
pub fn syscall_bound_trace(record: &TraceRecord) {
    let _trace_res = syscall_trace(record);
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
