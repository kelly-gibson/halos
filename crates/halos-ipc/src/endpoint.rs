//! Bounded, Two-Tier (`512 B` Tier-A inline + RAII `64 KiB` Tier-B frame-backed),
//! MAC-free capability-validated kernel IPC endpoints, generational
//! [`EndpointHandle`] minting, canonical 40-byte [`RecvMeta`], queued
//! [`InFlightCapTransfer`] staging, `dst_cap < msg.len` preservation, and
//! deterministic wait queues (`EXEC-MODEL-SPEC-v0_6_0.md §3.3–§3.4`,
//! `SENTINEL-SPEC-v0_6_0.md §3.3, §3.5, Table 5.2e`, `ARCH-QA-LOG QA-007, QA-013`).

use core::sync::atomic::{AtomicU64, Ordering};

use halos_abi::{
    CapSlot, CapTransfer, DomainId, EndpointId, EpRights, Epoch, FRAME_SIZE, ProcessId,
    RECV_NO_LEASED_SLOT, RecvFlags, RecvMeta, RecvMode,
};
use halos_cap::{
    CSpace, CapError, CapReclaimer, DomainHandle, DomainTable, EndpointHandle, EndpointTag,
    InFlightCapTransfer, InstallTransferError, TableMinter,
};
use halos_kmem::{FrameAllocator, FrameState, OwnedPhysFrame, PhysFrameId};
use halos_mem::{PageMapper, ValidatedUserSlice, ValidatedUserSliceMut};

use crate::error::IpcError;
use crate::scheduler::Priority;

/// System upper bound on concurrently registered IPC endpoints
/// (aligned 1:1 with `halos_abi::MAX_BOOT_ENDPOINTS`, `QA-030`).
pub const MAX_ENDPOINTS: usize = 64;

/// Maximum copy-only inline payload bytes per Tier-A IPC message (`0..=512` B;
/// ZERO stolen envelope bytes; `EXEC-MODEL-SPEC §3.4`, `QA-013`).
pub const MAX_MSG_BYTES: usize = 512;

/// Maximum 4 KiB physical frames backing one Tier-B bulk IPC payload (`16 × 4 KiB = 64 KiB`).
pub const MAX_BULK_FRAMES: usize = 16;

/// Maximum Tier-B bulk IPC payload bytes (`65_536` B; `EXEC-MODEL-SPEC §3.4`).
pub const MAX_BULK_BYTES: usize = MAX_BULK_FRAMES * FRAME_SIZE;

/// Default per-endpoint quota of concurrent in-flight `FrameState::IpcBulk` frames.
pub const DEFAULT_ENDPOINT_BULK_QUOTA: u32 = 32;

/// Maximum per-endpoint quota of concurrent in-flight `FrameState::IpcBulk` frames
/// (`ENDPOINT_QUEUE_CAP * MAX_BULK_FRAMES = 128` frames = `512 KiB`).
pub const MAX_ENDPOINT_BULK_QUOTA: u32 = 128;

const _: () = assert!(
    MAX_ENDPOINT_BULK_QUOTA as usize == ENDPOINT_QUEUE_CAP * MAX_BULK_FRAMES,
    "MAX_ENDPOINT_BULK_QUOTA must equal ENDPOINT_QUEUE_CAP * MAX_BULK_FRAMES"
);

/// Per-endpoint power-of-two ring mailbox capacity.
pub const ENDPOINT_QUEUE_CAP: usize = 8;

/// System upper bound on concurrently parked endpoint waiters across all
/// endpoints.
pub const MAX_WAITERS: usize = 64;

const _: () = assert!(
    ENDPOINT_QUEUE_CAP > 0 && ENDPOINT_QUEUE_CAP.is_power_of_two(),
    "ENDPOINT_QUEUE_CAP must be a non-zero power of two"
);

const ENDPOINT_QUEUE_MASK: usize = ENDPOINT_QUEUE_CAP - 1;

/// Non-`Copy`, non-`Clone` Two-Tier RAII IPC payload (`EXEC-MODEL-SPEC §3.4`,
/// `ARCH-QA-LOG QA-013` rule 4).
///
/// - **`TierAInline` (`0..=512` B):** Full 512-byte inline payload with zero
///   stolen envelope tag bytes.
/// - **`TierBBulk` (`513..=65_536` B):** Owns `1..=16` linear [`OwnedPhysFrame`]s
///   (`FrameState::IpcBulk`) protected by an **unconditional release-mode
///   `assert!(!*armed)` in `Drop`** (`QA-004`, `QA-013`), disarmed exclusively
///   via [`Self::reclaim`].
#[derive(Debug)]
pub enum OwnedIpcPayload {
    TierAInline {
        len: u16,
        bytes: [u8; MAX_MSG_BYTES],
    },
    TierBBulk {
        len: u32,
        page_count: u8,
        frames: [Option<OwnedPhysFrame>; MAX_BULK_FRAMES],
        armed: bool,
    },
}

impl PartialEq for OwnedIpcPayload {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::TierAInline { len: l1, bytes: b1 },
                Self::TierAInline { len: l2, bytes: b2 },
            ) => l1 == l2 && b1[..*l1 as usize] == b2[..*l2 as usize],
            (
                Self::TierBBulk {
                    len: l1,
                    page_count: p1,
                    frames: f1,
                    armed: a1,
                },
                Self::TierBBulk {
                    len: l2,
                    page_count: p2,
                    frames: f2,
                    armed: a2,
                },
            ) => {
                if l1 != l2 || p1 != p2 || a1 != a2 {
                    return false;
                }
                let n = (*p1 as usize).min(MAX_BULK_FRAMES);
                for i in 0..n {
                    if f1[i].as_ref().map(OwnedPhysFrame::id)
                        != f2[i].as_ref().map(OwnedPhysFrame::id)
                    {
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    }
}

impl Eq for OwnedIpcPayload {}

impl Drop for OwnedIpcPayload {
    fn drop(&mut self) {
        if let Self::TierBBulk { armed, .. } = self {
            assert!(
                !*armed,
                "halos-ipc: OwnedIpcPayload::TierBBulk dropped without FrameAllocator reclamation (QA-013)"
            );
        }
    }
}

impl OwnedIpcPayload {
    /// Construct a full `0..=512` B Tier-A inline payload (zero byte theft).
    pub fn new_inline(data: &[u8]) -> Result<Self, IpcError> {
        if data.len() > MAX_MSG_BYTES {
            return Err(IpcError::MessageTooLarge);
        }
        let len_u16 = u16::try_from(data.len()).map_err(|_| IpcError::MessageTooLarge)?;
        let mut bytes = [0u8; MAX_MSG_BYTES];
        bytes[..data.len()].copy_from_slice(data);
        Ok(Self::TierAInline {
            len: len_u16,
            bytes,
        })
    }

    /// Stage a `513..=65_536` B Tier-B payload directly from a validated user
    /// slice through `PHYS_MAP_BASE` (`mapper.copy_frame_to_frame`, 0 `CR3`
    /// switches, 0 `STAC`/`CLAC`), rolling back 100% of frames on OOM or error.
    pub fn stage_bulk_from_slice<M: PageMapper>(
        frame_alloc: &FrameAllocator,
        core: usize,
        mapper: &mut M,
        src: &ValidatedUserSlice<'_>,
    ) -> Result<Self, IpcError> {
        let len = src.len();
        if len <= MAX_MSG_BYTES || len > MAX_BULK_BYTES {
            return Err(IpcError::MessageTooLarge);
        }
        let needed = len.div_ceil(FRAME_SIZE);
        let mut frames: [Option<OwnedPhysFrame>; MAX_BULK_FRAMES] =
            [const { None }; MAX_BULK_FRAMES];
        let mut fids = [PhysFrameId(0); MAX_BULK_FRAMES];

        for i in 0..needed {
            let Some(frame) = frame_alloc.alloc_frame_from(core, FrameState::IpcBulk) else {
                free_bulk_frame_array(&mut frames, needed, frame_alloc);
                return Err(IpcError::OutOfFrames);
            };
            let fid = frame.id();
            if let Err(err) = mapper.zero_frame(fid) {
                frame_alloc.free_frame(frame, FrameState::IpcBulk);
                free_bulk_frame_array(&mut frames, i, frame_alloc);
                return Err(IpcError::Mem(err));
            }
            fids[i] = fid;
            frames[i] = Some(frame);
        }

        if let Err(err) = src.copy_to_frames(mapper, &fids[..needed]) {
            free_bulk_frame_array(&mut frames, needed, frame_alloc);
            return Err(IpcError::Mem(err));
        }

        let len_u32 = u32::try_from(len).map_err(|_| IpcError::MessageTooLarge)?;
        let page_count = u8::try_from(needed).map_err(|_| IpcError::MessageTooLarge)?;
        Ok(Self::TierBBulk {
            len: len_u32,
            page_count,
            frames,
            armed: true,
        })
    }

    /// Stage a `513..=65_536` B Tier-B payload from a kernel/host byte slice via
    /// `mapper.write_frame` (rolling back 100% of frames on OOM or error).
    pub fn stage_bulk_from_bytes<M: PageMapper>(
        frame_alloc: &FrameAllocator,
        core: usize,
        mapper: &mut M,
        data: &[u8],
    ) -> Result<Self, IpcError> {
        let len = data.len();
        if len <= MAX_MSG_BYTES || len > MAX_BULK_BYTES {
            return Err(IpcError::MessageTooLarge);
        }
        let needed = len.div_ceil(FRAME_SIZE);
        let mut frames: [Option<OwnedPhysFrame>; MAX_BULK_FRAMES] =
            [const { None }; MAX_BULK_FRAMES];

        let mut offset = 0usize;
        for i in 0..needed {
            let Some(frame) = frame_alloc.alloc_frame_from(core, FrameState::IpcBulk) else {
                free_bulk_frame_array(&mut frames, i, frame_alloc);
                return Err(IpcError::OutOfFrames);
            };
            let fid = frame.id();
            let chunk_len = (len - offset).min(FRAME_SIZE);
            if let Err(err) = mapper
                .zero_frame(fid)
                .and_then(|()| mapper.write_frame(fid, 0, &data[offset..offset + chunk_len]))
            {
                frame_alloc.free_frame(frame, FrameState::IpcBulk);
                free_bulk_frame_array(&mut frames, i, frame_alloc);
                return Err(IpcError::Mem(err));
            }
            frames[i] = Some(frame);
            offset += chunk_len;
        }

        let len_u32 = u32::try_from(len).map_err(|_| IpcError::MessageTooLarge)?;
        let page_count = u8::try_from(needed).map_err(|_| IpcError::MessageTooLarge)?;
        Ok(Self::TierBBulk {
            len: len_u32,
            page_count,
            frames,
            armed: true,
        })
    }

    /// Exact byte length of this payload (`0..=65_536`).
    #[inline]
    pub const fn len(&self) -> usize {
        match self {
            Self::TierAInline { len, .. } => *len as usize,
            Self::TierBBulk { len, .. } => *len as usize,
        }
    }

    /// Returns `true` if `self.len() == 0`.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` iff this payload is a `TierBBulk` frame-backed transfer.
    #[inline]
    pub const fn is_bulk(&self) -> bool {
        matches!(self, Self::TierBBulk { .. })
    }

    /// Number of physical `FrameState::IpcBulk` frames owned (`0` for Tier-A).
    #[inline]
    pub const fn frame_count(&self) -> u32 {
        match self {
            Self::TierAInline { .. } => 0,
            Self::TierBBulk { page_count, .. } => *page_count as u32,
        }
    }

    /// Canonical [`RecvFlags`] tier bit (`TIER_A_INLINE` or `TIER_B_BULK`).
    #[inline]
    pub const fn tier_flag(&self) -> RecvFlags {
        match self {
            Self::TierAInline { .. } => RecvFlags::TIER_A_INLINE,
            Self::TierBBulk { .. } => RecvFlags::TIER_B_BULK,
        }
    }

    /// Borrow inline bytes if this is a `TierAInline` payload.
    #[inline]
    pub fn inline_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::TierAInline { len, bytes } => {
                let n = (*len as usize).min(MAX_MSG_BYTES);
                Some(&bytes[..n])
            }
            Self::TierBBulk { .. } => None,
        }
    }

    /// Extract read-only physical frame coordinates of a `TierBBulk` payload.
    pub fn bulk_frame_ids(&self, out: &mut [PhysFrameId; MAX_BULK_FRAMES]) -> usize {
        match self {
            Self::TierAInline { .. } => 0,
            Self::TierBBulk {
                page_count, frames, ..
            } => {
                let n = (*page_count as usize).min(MAX_BULK_FRAMES);
                for i in 0..n {
                    if let Some(f) = &frames[i] {
                        out[i] = f.id();
                    }
                }
                n
            }
        }
    }

    /// Copy this payload into a contiguous kernel/host slice via `mapper.read_frame`.
    pub fn copy_into_slice<M: PageMapper>(
        &self,
        mapper: &M,
        dst: &mut [u8],
    ) -> Result<usize, IpcError> {
        let len = self.len();
        if dst.len() < len {
            return Err(IpcError::CapacityExceeded);
        }
        match self {
            Self::TierAInline { bytes, .. } => {
                dst[..len].copy_from_slice(&bytes[..len]);
                Ok(len)
            }
            Self::TierBBulk {
                page_count, frames, ..
            } => {
                let n = (*page_count as usize).min(MAX_BULK_FRAMES);
                let mut off = 0usize;
                for frame_opt in frames.iter().take(n) {
                    let Some(f) = frame_opt else {
                        return Err(IpcError::InvalidStateTransition);
                    };
                    let step = (len - off).min(FRAME_SIZE);
                    mapper.read_frame(f.id(), 0, &mut dst[off..off + step])?;
                    off += step;
                }
                Ok(off)
            }
        }
    }

    /// Copy the full payload bytes into a validated writable user slice
    /// (`TierAInline` via `copy_from_slice`, `TierBBulk` via `copy_from_frames`
    /// with 0 `CR3` switches and 0 `STAC`/`CLAC`).
    pub fn copy_to_user_slice<M: PageMapper>(
        &self,
        mapper: &mut M,
        dst: &ValidatedUserSliceMut<'_>,
    ) -> Result<usize, IpcError> {
        match self {
            Self::TierAInline { len, bytes } => {
                let n = *len as usize;
                Ok(dst.copy_from_slice(mapper, &bytes[..n])?)
            }
            Self::TierBBulk {
                len,
                page_count,
                frames,
                ..
            } => {
                let n = (*page_count as usize).min(MAX_BULK_FRAMES);
                let mut fids = [PhysFrameId(0); MAX_BULK_FRAMES];
                for (i, frame_opt) in frames.iter().take(n).enumerate() {
                    let Some(f) = frame_opt else {
                        return Err(IpcError::InvalidStateTransition);
                    };
                    fids[i] = f.id();
                }
                Ok(dst.copy_from_frames(mapper, &fids[..n], *len as usize)?)
            }
        }
    }

    /// Linearly disarm and reclaim all owned `FrameState::IpcBulk` frames back
    /// to `frame_alloc`, returning the exact number of physical frames freed.
    pub fn reclaim(mut self, frame_alloc: Option<&FrameAllocator>) -> usize {
        match &mut self {
            Self::TierAInline { .. } => 0,
            Self::TierBBulk {
                page_count,
                frames,
                armed,
                ..
            } => {
                if !*armed {
                    return 0;
                }
                let Some(alloc) = frame_alloc else {
                    panic!("halos-ipc: FrameAllocator required to reclaim TierBBulk payload");
                };
                let count = (*page_count as usize).min(MAX_BULK_FRAMES);
                let freed = free_bulk_frame_array(frames, count, alloc);
                *armed = false;
                freed
            }
        }
    }
}

fn free_bulk_frame_array(
    frames: &mut [Option<OwnedPhysFrame>; MAX_BULK_FRAMES],
    count: usize,
    frame_alloc: &FrameAllocator,
) -> usize {
    let mut freed = 0usize;
    for slot in frames.iter_mut().take(count) {
        if let Some(frame) = slot.take() {
            frame_alloc.free_frame(frame, FrameState::IpcBulk);
            freed += 1;
        }
    }
    freed
}

/// Non-`Copy`, non-`Clone` Two-Tier IPC message carrying canonical 40-byte
/// kernel-authenticated [`RecvMeta`] and RAII [`OwnedIpcPayload`]
/// (`SENTINEL-SPEC v0.6.0` Table 5.2e, `EXEC-MODEL §3.3–§3.4`, `QA-013`).
#[derive(Eq, PartialEq, Debug)]
pub struct IpcMessage {
    pub meta: RecvMeta,
    pub payload: OwnedIpcPayload,
}

impl IpcMessage {
    /// Construct a Tier-A inline [`IpcMessage`] (`0..=512` B, zero byte theft).
    pub fn new(
        sender_pid: ProcessId,
        sender_domain: DomainId,
        sender_epoch: Epoch,
        tag: u32,
        data: &[u8],
    ) -> Result<Self, IpcError> {
        let payload = OwnedIpcPayload::new_inline(data)?;
        Ok(Self::from_owned(
            sender_pid,
            sender_domain,
            sender_epoch,
            tag,
            payload,
        ))
    }

    /// Construct an [`IpcMessage`] wrapping either a `TierAInline` or armed
    /// `TierBBulk` [`OwnedIpcPayload`].
    #[inline]
    pub fn from_owned(
        sender_pid: ProcessId,
        sender_domain: DomainId,
        sender_epoch: Epoch,
        tag: u32,
        payload: OwnedIpcPayload,
    ) -> Self {
        let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
        let flags = payload.tier_flag();
        Self {
            meta: RecvMeta {
                sender_pid,
                sender_domain,
                sender_epoch,
                tag,
                len,
                flags,
                leased_cap_slot: RECV_NO_LEASED_SLOT,
            },
            payload,
        }
    }

    /// Stamp the installed capability destination slot and lease flag onto
    /// [`RecvMeta`] (`ARCH-QA-LOG QA-007` rule 3).
    #[must_use]
    #[inline]
    pub fn with_attached_cap(mut self, installed_slot: CapSlot, is_lease: bool) -> Self {
        self.meta.leased_cap_slot = installed_slot.0;
        if is_lease {
            self.meta.flags = self.meta.flags.union(RecvFlags::LEASE_ATTACHED);
        }
        self
    }

    /// Canonical 40-byte kernel-authenticated envelope metadata.
    #[inline]
    pub const fn meta(&self) -> RecvMeta {
        self.meta
    }

    /// Authenticated sender [`ProcessId`].
    #[inline]
    pub const fn sender_pid(&self) -> ProcessId {
        self.meta.sender_pid
    }

    /// Authenticated sender [`DomainId`].
    #[inline]
    pub const fn sender_domain(&self) -> DomainId {
        self.meta.sender_domain
    }

    /// Authenticated sender 64-bit [`Epoch`].
    #[inline]
    pub const fn sender_epoch(&self) -> Epoch {
        self.meta.sender_epoch
    }

    /// Out-of-band message tag.
    #[inline]
    pub const fn tag(&self) -> u32 {
        self.meta.tag
    }

    /// Exact payload byte length (`0..=65_536`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.payload.len()
    }

    /// Returns `true` if payload length is zero.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.payload.is_empty()
    }

    /// Returns `true` iff this message carries a `TierBBulk` frame-backed payload.
    #[inline]
    pub const fn is_bulk(&self) -> bool {
        self.payload.is_bulk()
    }

    /// Installed capability slot in the receiver's `CSpace`, if any
    /// `CapTransfer` (`Copy`, `Move`, or `LeaseUntilReply`) was attached.
    #[inline]
    pub const fn leased_cap_slot(&self) -> Option<CapSlot> {
        if self.meta.leased_cap_slot == RECV_NO_LEASED_SLOT {
            None
        } else {
            Some(CapSlot(self.meta.leased_cap_slot))
        }
    }

    /// Returns `true` iff this message delivered an auto-revoking
    /// `LeaseUntilReply` capability (`RecvFlags::LEASE_ATTACHED`).
    #[inline]
    pub const fn is_lease_attached(&self) -> bool {
        self.meta.flags.contains(RecvFlags::LEASE_ATTACHED)
    }

    /// Inline payload bytes (panics on `TierBBulk`; prefer [`Self::inline_payload`]
    /// or [`OwnedIpcPayload::copy_into_slice`] for generic Two-Tier code).
    #[inline]
    pub fn payload(&self) -> &[u8] {
        let Some(bytes) = self.payload.inline_bytes() else {
            panic!("halos-ipc: payload() called on TierBBulk message; use copy_to_user_slice/copy_into_slice");
        };
        bytes
    }

    /// Borrow inline payload bytes if `TierAInline`, or `None` if `TierBBulk`.
    #[inline]
    pub fn inline_payload(&self) -> Option<&[u8]> {
        self.payload.inline_bytes()
    }

    /// Disarm and reclaim any `FrameState::IpcBulk` frames owned by this message.
    #[inline]
    pub fn reclaim(self, frame_alloc: Option<&FrameAllocator>) -> usize {
        self.payload.reclaim(frame_alloc)
    }
}

/// Non-`Copy`, non-`Clone` mailbox entry pairing a Two-Tier [`IpcMessage`] with
/// an optional linear [`InFlightCapTransfer`] (`QA-007`, `QA-013`).
#[derive(Debug)]
struct QueuedMessage {
    msg: IpcMessage,
    cap_xfer: Option<InFlightCapTransfer>,
}

/// Caller identity bundle for standalone [`EndpointTable`] `send`/`recv`.
pub struct IpcCaller<'a> {
    pub cspace: &'a mut CSpace,
    pub domain_id: DomainId,
    pub domain_handle: DomainHandle,
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub priority: Priority,
}

/// One parked receiver entry in an endpoint wait queue.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct EndpointWaiter {
    pub endpoint: EndpointId,
    pub endpoint_handle: EndpointHandle,
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub priority: Priority,
    pub enqueue_seq: u64,
}

/// Fixed-capacity list of `(ProcessId, Epoch)` waiters evicted when an endpoint
/// is closed or a domain's endpoints are torn down (zero `ProcessId(0)` sentinel).
#[derive(Copy, Clone, Debug)]
pub struct EvictedWaiters {
    entries: [Option<(ProcessId, Epoch)>; MAX_WAITERS],
    len: usize,
}

impl Default for EvictedWaiters {
    fn default() -> Self {
        Self::new()
    }
}

impl EvictedWaiters {
    /// Construct an empty evicted-waiter list.
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_WAITERS],
            len: 0,
        }
    }

    /// Number of evicted waiters recorded.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no waiters were evicted.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Retrieve the `index`-th evicted waiter, if present.
    #[inline]
    pub const fn get(&self, index: usize) -> Option<(ProcessId, Epoch)> {
        if index < self.len {
            self.entries[index]
        } else {
            None
        }
    }

    /// Iterate over evicted `(ProcessId, Epoch)` pairs in deterministic order.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (ProcessId, Epoch)> + '_ {
        self.entries[..self.len].iter().filter_map(|e| *e)
    }

    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }

    #[inline]
    fn push(&mut self, pid: ProcessId, epoch: Epoch) {
        if self.len < MAX_WAITERS {
            self.entries[self.len] = Some((pid, epoch));
            self.len += 1;
        }
    }
}

impl PartialEq for EvictedWaiters {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.entries[..self.len] == other.entries[..other.len]
    }
}

impl Eq for EvictedWaiters {}

/// Typed IPC send parameters bundling endpoint slot, tag, inline payload, and
/// optional [`CapTransfer`] (`SENTINEL §5.2`, `QA-010`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SendRequest<'a> {
    pub slot: CapSlot,
    pub tag: u32,
    pub payload: &'a [u8],
    pub cap_transfer: Option<CapTransfer>,
}

/// Typed Two-Tier IPC send parameters taking a pre-built [`OwnedIpcPayload`]
/// (`TierAInline` `0..=512` B or armed `TierBBulk` `513..=65_536` B; `QA-013`).
#[derive(Debug)]
pub struct OwnedSendRequest {
    pub slot: CapSlot,
    pub tag: u32,
    pub payload: OwnedIpcPayload,
    pub cap_transfer: Option<CapTransfer>,
}

/// Result of a capability-validated `send`.
#[derive(Eq, PartialEq, Debug)]
pub enum SendOutcome {
    /// A parked `ParkedRecv` receiver was selected and immediately handed the
    /// message (with any `CapTransfer` already installed into its `CSpace`);
    /// for direct `PHYS_MAP_BASE` rendezvous (`copy_user_to_user`), `msg` is
    /// `None` because bytes were already written directly into the receiver's
    /// `ParkedUserSliceMut` with 0 frame allocations (`QA-013`).
    DeliveredToWaiter {
        woken_pid: ProcessId,
        woken_epoch: Epoch,
        bytes_len: u32,
        msg: Option<IpcMessage>,
    },
    /// Message (and any staged [`InFlightCapTransfer`]) was appended to the
    /// endpoint's ring mailbox (either no `ParkedRecv` waiter existed, OR the
    /// `ParkedRecv` waiter's destination buffer was too small and was woken
    /// with `RecvCapacityExceeded`; `QA-013` rule 4).
    Enqueued { queued_len: usize },
}

/// Result of a capability-validated `recv` (`EXEC-MODEL §3.3`, `QA-013`).
#[derive(Eq, PartialEq, Debug)]
pub enum RecvOutcome {
    /// Oldest message popped immediately from the endpoint's ring mailbox
    /// (with any queued [`InFlightCapTransfer`] installed into the caller's `CSpace`).
    Message(IpcMessage),
    /// Head message's byte length exceeded caller's `dst_cap`. The message and
    /// any attached [`InFlightCapTransfer`] remain **intact at queue head**,
    /// and the returned [`RecvMeta`] carries the required `len` (`LEASE_ATTACHED`
    /// cleared, `leased_cap_slot = RECV_NO_LEASED_SLOT`) for retry (`QA-013`).
    CapacityExceeded(RecvMeta),
    /// Mailbox was empty and [`RecvMode::NonBlocking`] was requested.
    WouldBlock,
    /// Mailbox was empty and [`RecvMode::Blocking`] parked the caller in the
    /// endpoint's wait queue.
    Parked,
}

/// One kernel-managed, domain-scoped Two-Tier IPC endpoint with a bounded ring
/// mailbox holding optional linear [`InFlightCapTransfer`] grants and RAII
/// `OwnedIpcPayload::TierBBulk` frames (`QA-007`, `QA-013`).
#[derive(Debug)]
pub struct Endpoint {
    pub id: EndpointId,
    pub handle: EndpointHandle,
    pub domain: DomainId,
    pub domain_handle: DomainHandle,
    pub peer_domain: Option<DomainId>,
    pub peer_domain_handle: Option<DomainHandle>,
    pub epoch: Epoch,
    pub open: bool,
    pub bulk_frame_quota: u32,
    bulk_frames_held: u32,
    ring_head: usize,
    ring_len: usize,
    waiter_count: usize,
    irq_pending_bits: AtomicU64,
}

impl Endpoint {
    #[inline]
    const fn new(
        id: EndpointId,
        handle: EndpointHandle,
        domain: DomainId,
        domain_handle: DomainHandle,
        peer_domain: Option<(DomainId, DomainHandle)>,
        epoch: Epoch,
        bulk_frame_quota: u32,
    ) -> Self {
        let (peer_id, peer_handle) = match peer_domain {
            Some((pid, ph)) => (Some(pid), Some(ph)),
            None => (None, None),
        };
        Self {
            id,
            handle,
            domain,
            domain_handle,
            peer_domain: peer_id,
            peer_domain_handle: peer_handle,
            epoch,
            open: true,
            bulk_frame_quota,
            bulk_frames_held: 0,
            ring_head: 0,
            ring_len: 0,
            waiter_count: 0,
            irq_pending_bits: AtomicU64::new(0),
        }
    }

    /// Atomically latch hardware IRQ notification bit `signal_bit` (`0..64`)
    /// into this endpoint's wait-free `irq_pending_bits` word (`IOMMU-IO-SPEC §5.1`,
    /// `QA-027 §2`).
    ///
    /// Returns the previous bitmask prior to `OR`ing `1u64 << signal_bit`, or
    /// [`IpcError::InvalidArgument`] if `signal_bit >= 64`.
    #[inline]
    pub fn signal_irq_bit(&self, signal_bit: u8) -> Result<u64, IpcError> {
        if signal_bit >= 64 {
            return Err(IpcError::InvalidArgument);
        }
        Ok(self
            .irq_pending_bits
            .fetch_or(1u64 << signal_bit, Ordering::Release))
    }

    /// Returns `true` if any hardware IRQ notification bit is currently latched.
    #[inline]
    pub fn has_pending_irq(&self) -> bool {
        self.irq_pending_bits.load(Ordering::Acquire) != 0
    }

    /// Snapshot of the currently latched 64-bit hardware IRQ notification mask.
    #[inline]
    pub fn irq_pending_bits(&self) -> u64 {
        self.irq_pending_bits.load(Ordering::Acquire)
    }

    /// Atomically drain (`swap(0, AcqRel)`) and return all latched IRQ notification bits.
    #[inline]
    pub fn drain_irq_bits(&self) -> u64 {
        self.irq_pending_bits.swap(0, Ordering::AcqRel)
    }

    /// Atomically clear a single IRQ notification bit (`0..64`), returning the previous mask.
    #[inline]
    pub fn clear_irq_bit(&self, signal_bit: u8) -> u64 {
        if signal_bit >= 64 {
            return self.irq_pending_bits.load(Ordering::Acquire);
        }
        self.irq_pending_bits
            .fetch_and(!(1u64 << signal_bit), Ordering::AcqRel)
    }

    /// Number of messages currently queued in the ring mailbox.
    #[inline]
    pub const fn mailbox_len(&self) -> usize {
        self.ring_len
    }

    /// Returns `true` if the ring mailbox contains no messages.
    #[inline]
    pub const fn is_mailbox_empty(&self) -> bool {
        self.ring_len == 0
    }

    /// Returns `true` if the ring mailbox is at capacity (`ENDPOINT_QUEUE_CAP`).
    #[inline]
    pub const fn is_mailbox_full(&self) -> bool {
        self.ring_len == ENDPOINT_QUEUE_CAP
    }

    /// Number of `FrameState::IpcBulk` frames currently queued in this mailbox.
    #[inline]
    pub const fn bulk_frames_held(&self) -> u32 {
        self.bulk_frames_held
    }

    /// Verify whether `additional_frames` fits inside this endpoint's bulk quota.
    #[inline]
    pub const fn can_accept_bulk_frames(&self, additional_frames: u32) -> bool {
        match self.bulk_frames_held.checked_add(additional_frames) {
            Some(total) => total <= self.bulk_frame_quota,
            None => false,
        }
    }

    /// Number of receivers currently parked on this endpoint.
    #[inline]
    pub const fn waiter_count(&self) -> usize {
        self.waiter_count
    }

    /// Returns `true` if `caller_domain` (exact generational [`DomainHandle`])
    /// is permitted to access this endpoint (`SENTINEL §4.1, §7`).
    #[inline]
    pub fn is_domain_permitted(&self, caller_domain: DomainHandle) -> bool {
        if self.domain_handle == caller_domain {
            return true;
        }
        self.peer_domain_handle == Some(caller_domain)
    }

    /// Resolve the expected destination [`DomainHandle`] for upfront
    /// `EndpointSend` ceiling validation on queued `CapTransfer`s (`QA-007`).
    #[inline]
    pub fn expected_dst_domain(&self, sender_domain: DomainHandle) -> DomainHandle {
        if sender_domain == self.domain_handle {
            self.peer_domain_handle.unwrap_or(self.domain_handle)
        } else {
            self.domain_handle
        }
    }

    fn push_queued(
        &mut self,
        mailbox: &mut [Option<QueuedMessage>; ENDPOINT_QUEUE_CAP],
        queued: QueuedMessage,
        reclaimer: &mut impl CapReclaimer,
        frame_alloc: Option<&FrameAllocator>,
    ) -> Result<usize, IpcError> {
        let bulk_frames = queued.msg.payload.frame_count();
        if self.ring_len == ENDPOINT_QUEUE_CAP {
            if let Some(xfer) = queued.cap_xfer {
                xfer.disarm_and_reclaim(reclaimer);
            }
            queued.msg.reclaim(frame_alloc);
            return Err(IpcError::MailboxFull);
        }
        if bulk_frames > 0 && !self.can_accept_bulk_frames(bulk_frames) {
            if let Some(xfer) = queued.cap_xfer {
                xfer.disarm_and_reclaim(reclaimer);
            }
            queued.msg.reclaim(frame_alloc);
            return Err(IpcError::BulkQuotaExceeded);
        }
        let tail = (self.ring_head + self.ring_len) & ENDPOINT_QUEUE_MASK;
        mailbox[tail] = Some(queued);
        self.ring_len += 1;
        self.bulk_frames_held += bulk_frames;
        Ok(self.ring_len)
    }

    /// Pop the oldest queued message if `dst_cap >= msg.len()`, installing any
    /// staged [`InFlightCapTransfer`] into `dst_cspace` per `QA-007` and `QA-013`:
    ///
    /// - **`dst_cap < msg.len()`:** Leaves BOTH the message AND any staged
    ///   [`InFlightCapTransfer`] intact at queue head, and returns
    ///   `Ok(Some(PopResult::CapacityExceeded(meta)))` with `meta.len == msg.len()`.
    /// - **Security/liveness failure (`Rejected`):** Disarms cap, pops and
    ///   reclaims any `TierBBulk` frames (preventing `HoL` `DoS` and frame leaks!).
    /// - **Transient `SlotOccupied`:** Restores `cap_xfer` intact at queue head
    ///   and returns `Err(IpcError::Cap(CapError::SlotOccupied))`.
    fn pop_into(
        &mut self,
        mailbox: &mut [Option<QueuedMessage>; ENDPOINT_QUEUE_CAP],
        dst_cap: usize,
        domains: &DomainTable,
        dst: (&mut CSpace, DomainHandle),
        reclaimer: &mut impl CapReclaimer,
        frame_alloc: Option<&FrameAllocator>,
    ) -> Result<Option<PopResult>, IpcError> {
        let (dst_cspace, dst_domain) = dst;
        if self.ring_len == 0 {
            return Ok(None);
        }
        let head = self.ring_head;
        let head_ref = mailbox[head]
            .as_ref()
            .ok_or(IpcError::InvalidStateTransition)?;
        if dst_cap < head_ref.msg.len() {
            let mut meta = head_ref.msg.meta;
            meta.leased_cap_slot = RECV_NO_LEASED_SLOT;
            meta.flags = head_ref.msg.payload.tier_flag();
            return Ok(Some(PopResult::CapacityExceeded(meta)));
        }

        let cap_xfer = mailbox[head]
            .as_mut()
            .and_then(|q| q.cap_xfer.take());

        match cap_xfer {
            None => {
                let queued = mailbox[head].take();
                self.ring_head = (self.ring_head + 1) & ENDPOINT_QUEUE_MASK;
                self.ring_len -= 1;
                if let Some(q) = queued {
                    self.bulk_frames_held = self
                        .bulk_frames_held
                        .saturating_sub(q.msg.payload.frame_count());
                    Ok(Some(PopResult::Message(q.msg)))
                } else {
                    Ok(None)
                }
            }
            Some(xfer) => match xfer.install_into(dst_cspace, domains, dst_domain, reclaimer) {
                Ok((installed_slot, is_lease)) => {
                    let queued = mailbox[head].take();
                    self.ring_head = (self.ring_head + 1) & ENDPOINT_QUEUE_MASK;
                    self.ring_len -= 1;
                    if let Some(q) = queued {
                        self.bulk_frames_held = self
                            .bulk_frames_held
                            .saturating_sub(q.msg.payload.frame_count());
                        Ok(Some(PopResult::Message(
                            q.msg.with_attached_cap(installed_slot, is_lease),
                        )))
                    } else {
                        Ok(None)
                    }
                }
                Err(InstallTransferError::SlotOccupied(returned_xfer)) => {
                    if let Some(q) = &mut mailbox[head] {
                        q.cap_xfer = Some(returned_xfer);
                    }
                    Err(IpcError::Cap(CapError::SlotOccupied))
                }
                Err(InstallTransferError::Rejected(err)) => {
                    // `install_into` already disarmed/reclaimed the cap; discard poisoned entry
                    // AND reclaim any TierBBulk frames to prevent HoL DoS & frame leaks (`QA-007`, `QA-013`).
                    if let Some(q) = mailbox[head].take() {
                        self.bulk_frames_held = self
                            .bulk_frames_held
                            .saturating_sub(q.msg.payload.frame_count());
                        q.msg.reclaim(frame_alloc);
                    }
                    self.ring_head = (self.ring_head + 1) & ENDPOINT_QUEUE_MASK;
                    self.ring_len -= 1;
                    Err(IpcError::Cap(err))
                }
            },
        }
    }

    /// Clear every queued message, deterministically disarm/reclaim all staged
    /// [`InFlightCapTransfer`] grants, and reclaim every `TierBBulk` physical
    /// frame (`QA-007`, `QA-013`).
    fn clear_mailbox(
        &mut self,
        mailbox: &mut [Option<QueuedMessage>; ENDPOINT_QUEUE_CAP],
        reclaimer: &mut impl CapReclaimer,
        frame_alloc: Option<&FrameAllocator>,
    ) {
        for slot in mailbox.iter_mut() {
            if let Some(queued) = slot.take() {
                if let Some(xfer) = queued.cap_xfer {
                    xfer.disarm_and_reclaim(reclaimer);
                }
                queued.msg.reclaim(frame_alloc);
            }
        }
        self.ring_head = 0;
        self.ring_len = 0;
        self.bulk_frames_held = 0;
        self.irq_pending_bits.store(0, Ordering::Release);
    }
}

enum PopResult {
    Message(IpcMessage),
    CapacityExceeded(RecvMeta),
}

/// Typed receive parameters for [`EndpointTable::recv_with_cap`].
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct RecvRequest {
    pub slot: CapSlot,
    pub mode: RecvMode,
    pub dst_cap: usize,
}

/// One slot in [`EndpointTable`] retaining a monotonic per-slot `next_epoch`
/// across close and cross-ID slot recycle cycles to prevent ABA
/// `GenHandle<EndpointTag>` forgery (`QA-003`), plus permanent in-place `.bss`
/// storage for the 8-entry ring mailbox so [`EndpointTable::create_endpoint_inner`]
/// never constructs a 5 KiB mailbox on the Ring-0 kernel stack.
#[derive(Debug)]
pub(crate) struct EndpointSlot {
    pub(crate) next_epoch: Epoch,
    pub(crate) endpoint: Option<Endpoint>,
    mailbox: [Option<QueuedMessage>; ENDPOINT_QUEUE_CAP],
}

impl EndpointSlot {
    #[inline]
    const fn empty() -> Self {
        Self {
            next_epoch: Epoch::INITIAL,
            endpoint: None,
            mailbox: [const { None }; ENDPOINT_QUEUE_CAP],
        }
    }

    pub(crate) fn count_queued_bulk_frames(&self) -> u32 {
        let mut sum = 0u32;
        for slot in self.mailbox.iter().flatten() {
            sum = sum.saturating_add(slot.msg.payload.frame_count());
        }
        sum
    }
}

/// Fixed-capacity kernel IPC endpoint table, private [`TableMinter<EndpointTag>`],
/// and indexed wait-queue pool (`QA-035`: const-generic `CAP` defaults to `MAX_ENDPOINTS`).
pub struct EndpointTable<const CAP: usize = MAX_ENDPOINTS> {
    minter: TableMinter<EndpointTag>,
    endpoints: [EndpointSlot; CAP],
    waiters: [Option<EndpointWaiter>; MAX_WAITERS],
    active_waiters: usize,
    next_wait_seq: u64,
}

impl<const CAP: usize> core::fmt::Debug for EndpointTable<CAP> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EndpointTable")
            .field("open_count", &self.open_count())
            .field("active_waiters", &self.active_waiters)
            .field("next_wait_seq", &self.next_wait_seq)
            .finish_non_exhaustive()
    }
}

impl<const CAP: usize> EndpointTable<CAP> {
    /// Static `.bss` constant empty [`EndpointTable`] (`P10-R6`, `QA-030`, `QA-035`).
    pub const EMPTY: Self = {
        assert!(CAP > 0 && CAP <= MAX_ENDPOINTS);
        Self {
            minter: TableMinter::new(),
            endpoints: [const { EndpointSlot::empty() }; CAP],
            waiters: [const { None }; MAX_WAITERS],
            active_waiters: 0,
            next_wait_seq: 1,
        }
    };

    /// Reset an already-drained [`EndpointTable`] in-place (zero stack allocation).
    /// Panics if any endpoint is still open or holds queued messages/waiters.
    pub fn reset_empty_in_place(&mut self) {
        for slot in &mut self.endpoints {
            if let Some(ep) = &slot.endpoint {
                assert!(
                    !ep.open
                        && ep.is_mailbox_empty()
                        && ep.waiter_count() == 0
                        && !ep.has_pending_irq(),
                    "EndpointTable::reset_empty_in_place requires prior teardown"
                );
            }
            slot.endpoint = None;
            slot.next_epoch = Epoch::INITIAL;
        }
        self.waiters.fill(None);
        self.active_waiters = 0;
        self.next_wait_seq = 1;
    }

    /// Register a new strictly domain-scoped IPC endpoint with default bulk quota
    /// and mint its unforgeable 64-bit generational [`EndpointHandle`] (`QA-003`).
    pub fn create_endpoint(
        &mut self,
        domains: &DomainTable,
        id: EndpointId,
        domain: DomainHandle,
        epoch: Epoch,
    ) -> Result<EndpointHandle, IpcError> {
        self.create_endpoint_with_quota(domains, id, domain, epoch, DEFAULT_ENDPOINT_BULK_QUOTA)
    }

    /// Register a new strictly domain-scoped IPC endpoint with an explicit
    /// per-endpoint `bulk_frame_quota` (`SENTINEL-SPEC` Table 5.2b `CREATE_ENDPOINT`).
    pub fn create_endpoint_with_quota(
        &mut self,
        domains: &DomainTable,
        id: EndpointId,
        domain: DomainHandle,
        epoch: Epoch,
        bulk_frame_quota: u32,
    ) -> Result<EndpointHandle, IpcError> {
        let domain_id = domains.domain_id_of(domain)?;
        self.create_endpoint_inner(id, domain_id, domain, None, epoch, bulk_frame_quota)
    }

    /// Register an explicitly cross-domain bridged IPC endpoint with default bulk quota.
    pub fn create_bridged_endpoint(
        &mut self,
        domains: &DomainTable,
        id: EndpointId,
        domain: DomainHandle,
        peer_domain: DomainHandle,
        epoch: Epoch,
    ) -> Result<EndpointHandle, IpcError> {
        self.create_bridged_endpoint_with_quota(
            domains,
            id,
            domain,
            peer_domain,
            epoch,
            DEFAULT_ENDPOINT_BULK_QUOTA,
        )
    }

    /// Register an explicitly cross-domain bridged IPC endpoint with explicit `bulk_frame_quota`.
    pub fn create_bridged_endpoint_with_quota(
        &mut self,
        domains: &DomainTable,
        id: EndpointId,
        domain: DomainHandle,
        peer_domain: DomainHandle,
        epoch: Epoch,
        bulk_frame_quota: u32,
    ) -> Result<EndpointHandle, IpcError> {
        let domain_id = domains.domain_id_of(domain)?;
        let peer_id = domains.domain_id_of(peer_domain)?;
        self.create_endpoint_inner(
            id,
            domain_id,
            domain,
            Some((peer_id, peer_domain)),
            epoch,
            bulk_frame_quota,
        )
    }

    fn create_endpoint_inner(
        &mut self,
        id: EndpointId,
        domain_id: DomainId,
        domain_handle: DomainHandle,
        peer_domain: Option<(DomainId, DomainHandle)>,
        epoch: Epoch,
        bulk_frame_quota: u32,
    ) -> Result<EndpointHandle, IpcError> {
        if let Some(idx) = self.find_endpoint_idx(id) {
            let slot = &self.endpoints[idx];
            if let Some(existing) = &slot.endpoint {
                if existing.open {
                    return Err(IpcError::EndpointAlreadyExists);
                }
                if epoch < slot.next_epoch || epoch <= existing.epoch {
                    return Err(IpcError::StaleEpoch);
                }
            } else if epoch < slot.next_epoch {
                return Err(IpcError::StaleEpoch);
            }
            let idx_u16 = u16::try_from(idx).map_err(|_| IpcError::EndpointTableFull)?;
            let handle = self.minter.mint(idx_u16, epoch);
            self.endpoints[idx].endpoint = Some(Endpoint::new(
                id,
                handle,
                domain_id,
                domain_handle,
                peer_domain,
                epoch,
                bulk_frame_quota,
            ));
            return Ok(handle);
        }

        let mut free_idx = None;
        let mut closed_compat_idx = None;
        let mut has_stale_recyclable = false;
        for (idx, slot) in self.endpoints.iter().enumerate() {
            match &slot.endpoint {
                None => {
                    if epoch >= slot.next_epoch {
                        if free_idx.is_none() {
                            free_idx = Some(idx);
                        }
                    } else {
                        has_stale_recyclable = true;
                    }
                }
                Some(ep) if !ep.open => {
                    if epoch >= slot.next_epoch && epoch > ep.epoch {
                        if closed_compat_idx.is_none() {
                            closed_compat_idx = Some(idx);
                        }
                    } else {
                        has_stale_recyclable = true;
                    }
                }
                Some(_) => {}
            }
        }

        let target_idx = match free_idx.or(closed_compat_idx) {
            Some(idx) => idx,
            None if has_stale_recyclable => return Err(IpcError::StaleEpoch),
            None => return Err(IpcError::EndpointTableFull),
        };
        let target_u16 = u16::try_from(target_idx).map_err(|_| IpcError::EndpointTableFull)?;
        let handle = self.minter.mint(target_u16, epoch);
        self.endpoints[target_idx].endpoint = Some(Endpoint::new(
            id,
            handle,
            domain_id,
            domain_handle,
            peer_domain,
            epoch,
            bulk_frame_quota,
        ));
        Ok(handle)
    }

    /// Look up an endpoint by [`EndpointId`].
    pub fn get(&self, id: EndpointId) -> Option<&Endpoint> {
        self.find_endpoint_idx(id)
            .and_then(|idx| self.endpoints[idx].endpoint.as_ref())
    }

    /// Look up an endpoint in $O(1)$ by its exact generational [`EndpointHandle`].
    #[inline]
    pub fn get_by_handle(&self, handle: EndpointHandle) -> Option<&Endpoint> {
        let idx = handle.slot_index();
        if idx >= CAP {
            return None;
        }
        self.endpoints[idx]
            .endpoint
            .as_ref()
            .filter(|ep| ep.handle == handle)
    }

    /// Resolve a live open [`EndpointId`] to its current generational [`EndpointHandle`].
    pub fn resolve_handle(&self, id: EndpointId) -> Option<EndpointHandle> {
        self.get(id).filter(|ep| ep.open).map(|ep| ep.handle)
    }

    /// Number of currently open endpoints.
    pub fn open_count(&self) -> usize {
        self.endpoints
            .iter()
            .filter(|slot| matches!(&slot.endpoint, Some(ep) if ep.open))
            .count()
    }

    /// Total `FrameState::IpcBulk` frames currently queued across all endpoints.
    pub fn total_bulk_frames_held(&self) -> u32 {
        self.endpoints
            .iter()
            .filter_map(|slot| slot.endpoint.as_ref())
            .map(Endpoint::bulk_frames_held)
            .sum()
    }

    /// Total number of parked waiters across all endpoints.
    #[inline]
    pub const fn active_waiter_count(&self) -> usize {
        self.active_waiters
    }

    /// Standalone capability-validated Tier-A `send` (zero-alloc inline `0..=512` B).
    pub fn send(
        &mut self,
        domains: &DomainTable,
        caller: &mut IpcCaller<'_>,
        req: SendRequest<'_>,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<SendOutcome, IpcError> {
        let payload = OwnedIpcPayload::new_inline(req.payload)?;
        self.send_owned(
            domains,
            caller,
            OwnedSendRequest {
                slot: req.slot,
                tag: req.tag,
                payload,
                cap_transfer: req.cap_transfer,
            },
            reclaimer,
            None,
        )
    }

    /// Standalone capability-validated Two-Tier `send` (`TierAInline` or armed
    /// `TierBBulk`), automatically reclaiming `req.payload` on any error.
    pub fn send_owned(
        &mut self,
        domains: &DomainTable,
        caller: &mut IpcCaller<'_>,
        req: OwnedSendRequest,
        reclaimer: &mut impl CapReclaimer,
        frame_alloc: Option<&FrameAllocator>,
    ) -> Result<SendOutcome, IpcError> {
        let OwnedSendRequest {
            slot,
            tag,
            payload,
            cap_transfer,
        } = req;
        let (ep_idx, ep_handle, ep_id, expected_dst_domain) = match self.validate_endpoint_cap(
            domains,
            caller.cspace,
            caller.domain_handle,
            slot,
            EpRights::Send,
        ) {
            Ok(v) => v,
            Err(err) => {
                payload.reclaim(frame_alloc);
                return Err(err);
            }
        };

        let msg = IpcMessage::from_owned(
            caller.pid,
            caller.domain_id,
            caller.epoch,
            tag,
            payload,
        );

        if let Some(waiter_idx) = self.select_best_waiter(ep_id) {
            if cap_transfer.is_some() {
                msg.reclaim(frame_alloc);
                return Err(IpcError::InvalidStateTransition);
            }
            if let Some(waiter) = self.waiters[waiter_idx].take() {
                self.active_waiters -= 1;
                if let Some(ep) = &mut self.endpoints[ep_idx].endpoint {
                    ep.waiter_count = ep.waiter_count.saturating_sub(1);
                }
                caller
                    .cspace
                    .revoke_leases_for_endpoint(ep_handle, reclaimer);
                let bytes_len = u32::try_from(msg.len()).unwrap_or(u32::MAX);
                return Ok(SendOutcome::DeliveredToWaiter {
                    woken_pid: waiter.pid,
                    woken_epoch: waiter.epoch,
                    bytes_len,
                    msg: Some(msg),
                });
            }
        }

        if let Err(err) = self.check_enqueue_capacity(ep_idx, msg.payload.frame_count()) {
            msg.reclaim(frame_alloc);
            return Err(err);
        }

        let staged_xfer = if let Some(xfer) = cap_transfer {
            match InFlightCapTransfer::stage(
                caller.cspace,
                domains,
                Some(expected_dst_domain),
                xfer,
                reclaimer,
            ) {
                Ok(s) => Some(s),
                Err(err) => {
                    msg.reclaim(frame_alloc);
                    return Err(IpcError::Cap(err));
                }
            }
        } else {
            None
        };

        let queued_len =
            self.enqueue_at(ep_idx, msg, staged_xfer, reclaimer, frame_alloc)?;

        caller
            .cspace
            .revoke_leases_for_endpoint(ep_handle, reclaimer);
        Ok(SendOutcome::Enqueued { queued_len })
    }

    /// Standalone capability-validated, copy-only receive (`dst_cap` defaults to
    /// `MAX_BULK_BYTES` for caller-unbounded Tier-A/B receives; use
    /// [`Self::recv_with_cap`] for explicit `dst_cap < msg.len()` checks).
    pub fn recv(
        &mut self,
        domains: &DomainTable,
        caller: &mut IpcCaller<'_>,
        slot: CapSlot,
        mode: RecvMode,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<RecvOutcome, IpcError> {
        self.recv_with_cap(
            domains,
            caller,
            RecvRequest {
                slot,
                mode,
                dst_cap: MAX_BULK_BYTES,
            },
            reclaimer,
            None,
        )
    }

    /// Standalone capability-validated receive enforcing `dst_cap < msg.len()`
    /// preservation (`QA-013` rule 4) and reclaiming `TierBBulk` frames on `HoL`
    /// poisoned-entry discard.
    pub fn recv_with_cap(
        &mut self,
        domains: &DomainTable,
        caller: &mut IpcCaller<'_>,
        req: RecvRequest,
        reclaimer: &mut impl CapReclaimer,
        frame_alloc: Option<&FrameAllocator>,
    ) -> Result<RecvOutcome, IpcError> {
        let (_, _, outcome) =
            self.recv_with_endpoint(domains, caller, req, reclaimer, frame_alloc)?;
        Ok(outcome)
    }

    /// Internal variant of [`Self::recv_with_cap`] returning `(EndpointHandle, EndpointId, RecvOutcome)`.
    pub(crate) fn recv_with_endpoint(
        &mut self,
        domains: &DomainTable,
        caller: &mut IpcCaller<'_>,
        req: RecvRequest,
        reclaimer: &mut impl CapReclaimer,
        frame_alloc: Option<&FrameAllocator>,
    ) -> Result<(EndpointHandle, EndpointId, RecvOutcome), IpcError> {
        let (ep_idx, ep_handle, ep_id, _) = self.validate_endpoint_cap(
            domains,
            caller.cspace,
            caller.domain_handle,
            req.slot,
            EpRights::Recv,
        )?;

        let slot = &mut self.endpoints[ep_idx];
        if let Some(ep) = &mut slot.endpoint
            && let Some(popped) = ep.pop_into(
                &mut slot.mailbox,
                req.dst_cap,
                domains,
                (caller.cspace, caller.domain_handle),
                reclaimer,
                frame_alloc,
            )?
        {
            return match popped {
                PopResult::Message(msg) => Ok((ep_handle, ep_id, RecvOutcome::Message(msg))),
                PopResult::CapacityExceeded(meta) => {
                    Ok((ep_handle, ep_id, RecvOutcome::CapacityExceeded(meta)))
                }
            };
        }

        match req.mode {
            RecvMode::NonBlocking => Ok((ep_handle, ep_id, RecvOutcome::WouldBlock)),
            RecvMode::Blocking => {
                if self.find_waiter_idx_by_pid(caller.pid).is_some() {
                    return Err(IpcError::AlreadyParked);
                }
                let free_idx = self
                    .waiters
                    .iter()
                    .position(Option::is_none)
                    .ok_or(IpcError::WaitQueueFull)?;
                let seq = self.alloc_seq();
                self.waiters[free_idx] = Some(EndpointWaiter {
                    endpoint: ep_id,
                    endpoint_handle: ep_handle,
                    pid: caller.pid,
                    epoch: caller.epoch,
                    priority: caller.priority,
                    enqueue_seq: seq,
                });
                self.active_waiters += 1;
                if let Some(ep) = &mut self.endpoints[ep_idx].endpoint {
                    ep.waiter_count += 1;
                }
                Ok((ep_handle, ep_id, RecvOutcome::Parked))
            }
        }
    }

    /// Return the live generational [`EndpointHandle`] of an open endpoint `id`,
    /// if present and open.
    #[inline]
    pub fn open_handle_of(&self, id: EndpointId) -> Option<EndpointHandle> {
        let ep_idx = self.find_endpoint_idx(id)?;
        match &self.endpoints[ep_idx].endpoint {
            Some(ep) if ep.open => Some(ep.handle),
            _ => None,
        }
    }

    /// Collect all live generational [`EndpointHandle`]s currently open and
    /// owned by `domain_handle` into `out`, returning the number written.
    pub fn collect_open_handles_for_domain(
        &self,
        domain_handle: DomainHandle,
        out: &mut [Option<EndpointHandle>; CAP],
    ) -> usize {
        let mut count = 0usize;
        for slot in &self.endpoints {
            if let Some(ep) = &slot.endpoint
                && ep.open
                && ep.domain_handle == domain_handle
            {
                out[count] = Some(ep.handle);
                count += 1;
            }
        }
        count
    }

    /// Close an open endpoint, writing evicted waiters into `evicted_out`
    /// without returning a 1 KiB [`EvictedWaiters`] by value.
    #[inline(never)]
    pub fn close_endpoint_into(
        &mut self,
        id: EndpointId,
        reclaimer: &mut impl CapReclaimer,
        frame_alloc: Option<&FrameAllocator>,
        evicted_out: &mut EvictedWaiters,
    ) -> Result<(), IpcError> {
        let ep_idx = self
            .find_endpoint_idx(id)
            .ok_or(IpcError::EndpointNotFound)?;
        match &self.endpoints[ep_idx].endpoint {
            Some(ep) if ep.open => {}
            Some(_) => return Err(IpcError::EndpointClosed),
            None => return Err(IpcError::EndpointNotFound),
        }

        self.evict_endpoint_waiters(id, evicted_out);

        let slot = &mut self.endpoints[ep_idx];
        if let Some(ep) = &mut slot.endpoint {
            ep.open = false;
            ep.clear_mailbox(&mut slot.mailbox, reclaimer, frame_alloc);
            ep.waiter_count = 0;
            if let Some(next) = ep.epoch.checked_next()
                && next > slot.next_epoch
            {
                slot.next_epoch = next;
            }
        }
        Ok(())
    }

    /// Close an open endpoint, deterministically disarming/reclaiming all
    /// queued [`InFlightCapTransfer`]s and `TierBBulk` frames, advancing the
    /// slot's monotonic `next_epoch`, and evicting all parked waiters in
    /// priority/FIFO order (`QA-007`, `QA-013`).
    pub fn close_endpoint(
        &mut self,
        id: EndpointId,
        reclaimer: &mut impl CapReclaimer,
        frame_alloc: Option<&FrameAllocator>,
    ) -> Result<EvictedWaiters, IpcError> {
        let mut evicted = EvictedWaiters::new();
        self.close_endpoint_into(id, reclaimer, frame_alloc, &mut evicted)?;
        Ok(evicted)
    }

    /// Close every open endpoint owned by `domain_handle`, writing evicted
    /// waiters into `evicted_out` without returning [`EvictedWaiters`] by value.
    #[inline(never)]
    pub fn teardown_domain_endpoints_into(
        &mut self,
        domain_handle: DomainHandle,
        reclaimer: &mut impl CapReclaimer,
        frame_alloc: Option<&FrameAllocator>,
        evicted_out: &mut EvictedWaiters,
    ) {
        for idx in 0..CAP {
            let target_id = match &self.endpoints[idx].endpoint {
                Some(ep) if ep.open && ep.domain_handle == domain_handle => Some(ep.id),
                _ => None,
            };
            if let Some(ep_id) = target_id {
                self.evict_endpoint_waiters(ep_id, evicted_out);
                let slot = &mut self.endpoints[idx];
                if let Some(ep) = &mut slot.endpoint {
                    ep.open = false;
                    ep.clear_mailbox(&mut slot.mailbox, reclaimer, frame_alloc);
                    ep.waiter_count = 0;
                    if let Some(next) = ep.epoch.checked_next()
                        && next > slot.next_epoch
                    {
                        slot.next_epoch = next;
                    }
                }
            }
        }
    }

    /// Close every open endpoint owned by `domain_handle`, disarming/reclaiming
    /// all queued [`InFlightCapTransfer`]s and `TierBBulk` frames, advancing
    /// each closed slot's monotonic `next_epoch`, and evicting all parked waiters.
    pub fn teardown_domain_endpoints(
        &mut self,
        domain_handle: DomainHandle,
        reclaimer: &mut impl CapReclaimer,
        frame_alloc: Option<&FrameAllocator>,
    ) -> EvictedWaiters {
        let mut evicted = EvictedWaiters::new();
        self.teardown_domain_endpoints_into(domain_handle, reclaimer, frame_alloc, &mut evicted);
        evicted
    }

    // ── Crate-Internal Primitives for Atomic KernelRuntime Rendezvous (`QA-007`, `QA-013`) ──

    pub fn validate_endpoint_cap(
        &self,
        domains: &DomainTable,
        cspace: &CSpace,
        caller_domain: DomainHandle,
        slot: CapSlot,
        required_rights: EpRights,
    ) -> Result<(usize, EndpointHandle, EndpointId, DomainHandle), IpcError> {
        let (ep_handle, _) = cspace.validate_endpoint(domains, slot, required_rights)?;
        let ep_idx = ep_handle.slot_index();
        if ep_idx >= CAP {
            return Err(IpcError::EndpointNotFound);
        }
        let ep = self.endpoints[ep_idx]
            .endpoint
            .as_ref()
            .ok_or(IpcError::EndpointNotFound)?;
        if ep.handle != ep_handle {
            return Err(IpcError::StaleEpoch);
        }
        if !ep.open {
            return Err(IpcError::EndpointClosed);
        }
        if !domains.is_live(ep.domain_handle) {
            return Err(IpcError::Cap(CapError::DomainRevoked));
        }
        if !ep.is_domain_permitted(caller_domain) {
            return Err(IpcError::CrossDomainDenied);
        }
        let expected_dst = ep.expected_dst_domain(caller_domain);
        Ok((ep_idx, ep_handle, ep.id, expected_dst))
    }

    /// Inspect the best parked waiter for `ep_id` WITHOUT popping it, so
    /// [`crate::KernelRuntime`] can check `dst_payload.len()` and execute
    /// `transfer_cap` atomically BEFORE removing the waiter (`QA-007`, `QA-013`).
    pub(crate) fn peek_best_waiter(&self, ep_id: EndpointId) -> Option<(usize, EndpointWaiter)> {
        let idx = self.select_best_waiter(ep_id)?;
        Some((idx, self.waiters[idx]?))
    }

    /// Pop a previously peeked waiter after `transfer_cap` / capacity handling succeeded.
    pub(crate) fn take_waiter_at(
        &mut self,
        ep_idx: usize,
        waiter_idx: usize,
    ) -> Option<EndpointWaiter> {
        let waiter = self.waiters[waiter_idx].take()?;
        self.active_waiters -= 1;
        if let Some(ep) = &mut self.endpoints[ep_idx].endpoint {
            ep.waiter_count = ep.waiter_count.saturating_sub(1);
        }
        Some(waiter)
    }

    /// Check whether `endpoints[ep_idx]` can enqueue a message requiring `bulk_frames`.
    pub(crate) fn check_enqueue_capacity(
        &self,
        ep_idx: usize,
        bulk_frames: u32,
    ) -> Result<(), IpcError> {
        let ep = self.endpoints[ep_idx]
            .endpoint
            .as_ref()
            .ok_or(IpcError::EndpointNotFound)?;
        if ep.is_mailbox_full() {
            return Err(IpcError::MailboxFull);
        }
        if bulk_frames > 0 && !ep.can_accept_bulk_frames(bulk_frames) {
            return Err(IpcError::BulkQuotaExceeded);
        }
        Ok(())
    }

    /// Append a queued message (with optional staged [`InFlightCapTransfer`]) to
    /// `endpoints[ep_idx]`.
    pub(crate) fn enqueue_at(
        &mut self,
        ep_idx: usize,
        msg: IpcMessage,
        cap_xfer: Option<InFlightCapTransfer>,
        reclaimer: &mut impl CapReclaimer,
        frame_alloc: Option<&FrameAllocator>,
    ) -> Result<usize, IpcError> {
        let slot = &mut self.endpoints[ep_idx];
        if let Some(ep) = &mut slot.endpoint {
            ep.push_queued(
                &mut slot.mailbox,
                QueuedMessage { msg, cap_xfer },
                reclaimer,
                frame_alloc,
            )
        } else {
            if let Some(xfer) = cap_xfer {
                xfer.disarm_and_reclaim(reclaimer);
            }
            msg.reclaim(frame_alloc);
            Err(IpcError::EndpointNotFound)
        }
    }

    /// Remove a specific process from whichever endpoint wait queue it is
    /// parked in (used by fault isolation, suspend, exit, rebind, and teardown).
    pub(crate) fn remove_waiter_by_pid(&mut self, pid: ProcessId) -> Option<EndpointWaiter> {
        let idx = self.find_waiter_idx_by_pid(pid)?;
        let waiter = self.waiters[idx].take()?;
        self.active_waiters -= 1;
        if let Some(ep_idx) = self.find_endpoint_idx(waiter.endpoint)
            && let Some(ep) = &mut self.endpoints[ep_idx].endpoint
        {
            ep.waiter_count = ep.waiter_count.saturating_sub(1);
        }
        Some(waiter)
    }

    /// Update the priority of a parked waiter if `pid` is currently parked.
    pub(crate) fn set_waiter_priority(&mut self, pid: ProcessId, priority: Priority) {
        if let Some(idx) = self.find_waiter_idx_by_pid(pid)
            && let Some(waiter) = &mut self.waiters[idx]
        {
            waiter.priority = priority;
        }
    }

    /// Inspect raw endpoint slots for invariant auditing.
    #[inline]
    pub(crate) fn endpoints_raw(&self) -> &[EndpointSlot; CAP] {
        &self.endpoints
    }

    /// Inspect raw waiter slots for invariant auditing.
    #[inline]
    pub(crate) fn waiters_raw(&self) -> &[Option<EndpointWaiter>; MAX_WAITERS] {
        &self.waiters
    }

    fn select_best_waiter(&self, endpoint: EndpointId) -> Option<usize> {
        let mut best: Option<(usize, Priority, u64)> = None;
        for (idx, slot) in self.waiters.iter().enumerate() {
            let Some(waiter) = slot else {
                continue;
            };
            if waiter.endpoint != endpoint {
                continue;
            }
            let key = (waiter.priority, waiter.enqueue_seq);
            let replace = match best {
                None => true,
                Some((_, best_prio, best_seq)) => key < (best_prio, best_seq),
            };
            if replace {
                best = Some((idx, waiter.priority, waiter.enqueue_seq));
            }
        }
        best.map(|(idx, _, _)| idx)
    }

    fn evict_endpoint_waiters(&mut self, endpoint: EndpointId, out: &mut EvictedWaiters) {
        while let Some(idx) = self.select_best_waiter(endpoint) {
            if let Some(waiter) = self.waiters[idx].take() {
                self.active_waiters -= 1;
                out.push(waiter.pid, waiter.epoch);
            }
        }
    }

    fn find_endpoint_idx(&self, id: EndpointId) -> Option<usize> {
        for (idx, slot) in self.endpoints.iter().enumerate() {
            if let Some(ep) = &slot.endpoint
                && ep.id == id
            {
                return Some(idx);
            }
        }
        None
    }

    fn find_waiter_idx_by_pid(&self, pid: ProcessId) -> Option<usize> {
        for (idx, slot) in self.waiters.iter().enumerate() {
            if let Some(waiter) = slot
                && waiter.pid == pid
            {
                return Some(idx);
            }
        }
        None
    }

    #[inline]
    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_wait_seq;
        self.next_wait_seq = self.next_wait_seq.wrapping_add(1);
        seq
    }
}
