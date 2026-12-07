//! Bounded, copy-only, MAC-free capability-validated kernel IPC endpoints,
//! generational [`EndpointHandle`] minting, canonical 40-byte [`RecvMeta`],
//! queued [`InFlightCapTransfer`] staging, and deterministic wait queues
//! (`SENTINEL-SPEC-v0_6_0.md §3.3, §3.5, Table 5.2e`, `ARCH-QA-LOG QA-003, QA-007`).

use halos_abi::{
    CapSlot, CapTransfer, DomainId, EndpointId, EpRights, Epoch, ProcessId, RECV_NO_LEASED_SLOT,
    RecvFlags, RecvMeta, RecvMode,
};
use halos_cap::{
    CSpace, CapError, CapReclaimer, DomainHandle, DomainTable, EndpointHandle, EndpointTag,
    InFlightCapTransfer, InstallTransferError, TableMinter,
};

use crate::error::IpcError;
use crate::scheduler::Priority;

/// System upper bound on concurrently registered IPC endpoints.
pub const MAX_ENDPOINTS: usize = 32;

/// Maximum copy-only inline payload bytes per [`IpcMessage`] (Tier-A fast IPC).
pub const MAX_MSG_BYTES: usize = 512;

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

/// Fixed-capacity, copy-only Tier-A IPC message carrying the canonical 40-byte
/// kernel-authenticated [`RecvMeta`] (`SENTINEL-SPEC v0.6.0` Table 5.2e).
///
/// Carries zero pointers, zero shared-memory references, and zero armed grants
/// (any attached [`InFlightCapTransfer`] is installed into the receiver's
/// `CSpace` before [`IpcMessage`] is returned to user space).
#[derive(Copy, Clone, Debug)]
pub struct IpcMessage {
    pub meta: RecvMeta,
    pub payload: [u8; MAX_MSG_BYTES],
}

impl IpcMessage {
    /// Copy `data` into a new bounded Tier-A [`IpcMessage`].
    ///
    /// Returns [`IpcError::MessageTooLarge`] if `data.len() > MAX_MSG_BYTES`.
    pub fn new(
        sender_pid: ProcessId,
        sender_domain: DomainId,
        sender_epoch: Epoch,
        tag: u32,
        data: &[u8],
    ) -> Result<Self, IpcError> {
        if data.len() > MAX_MSG_BYTES {
            return Err(IpcError::MessageTooLarge);
        }
        let mut payload = [0u8; MAX_MSG_BYTES];
        payload[..data.len()].copy_from_slice(data);
        Ok(Self {
            meta: RecvMeta {
                sender_pid,
                sender_domain,
                sender_epoch,
                tag,
                len: data.len() as u32,
                flags: RecvFlags::TIER_A_INLINE,
                leased_cap_slot: RECV_NO_LEASED_SLOT,
            },
            payload,
        })
    }

    /// Stamp the installed capability destination slot and lease flag onto
    /// [`RecvMeta`] (`ARCH-QA-LOG QA-007` rule 3).
    ///
    /// - `meta.leased_cap_slot` is set to `installed_slot.0` for ANY installed
    ///   `CapTransfer` (`Copy`, `Move`, or `LeaseUntilReply`).
    /// - `RecvFlags::LEASE_ATTACHED` is set if and only if `is_lease == true`.
    #[inline]
    pub const fn with_attached_cap(mut self, installed_slot: CapSlot, is_lease: bool) -> Self {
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

    /// Active payload byte length.
    #[inline]
    pub const fn len(&self) -> usize {
        let n = self.meta.len as usize;
        if n <= MAX_MSG_BYTES { n } else { MAX_MSG_BYTES }
    }

    /// Returns `true` if payload length is zero.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.meta.len == 0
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

    /// Active payload byte slice, clamped to [`MAX_MSG_BYTES`].
    #[inline]
    pub fn payload(&self) -> &[u8] {
        &self.payload[..self.len()]
    }
}

impl PartialEq for IpcMessage {
    fn eq(&self, other: &Self) -> bool {
        self.meta == other.meta && self.payload() == other.payload()
    }
}

impl Eq for IpcMessage {}

/// Non-`Copy`, non-`Clone` mailbox entry pairing a Tier-A [`IpcMessage`] with
/// an optional linear [`InFlightCapTransfer`] (`ARCH-QA-LOG QA-007`).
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

/// Result of a capability-validated `send`.
#[allow(clippy::large_enum_variant)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SendOutcome {
    /// A parked receiver was selected and immediately handed the copy-only
    /// message (with any `CapTransfer` already installed into its `CSpace`);
    /// the scheduler must transition `(woken_pid, woken_epoch)` back to `Runnable`.
    DeliveredToWaiter {
        woken_pid: ProcessId,
        woken_epoch: Epoch,
        msg: IpcMessage,
    },
    /// No receiver was parked; the message (and any staged [`InFlightCapTransfer`])
    /// was appended to the endpoint's ring mailbox.
    Enqueued { queued_len: usize },
}

/// Result of a capability-validated `recv`.
#[allow(clippy::large_enum_variant)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum RecvOutcome {
    /// Oldest message popped immediately from the endpoint's ring mailbox
    /// (with any queued [`InFlightCapTransfer`] installed into the caller's `CSpace`).
    Message(IpcMessage),
    /// Mailbox was empty and [`RecvMode::NonBlocking`] was requested.
    WouldBlock,
    /// Mailbox was empty and [`RecvMode::Blocking`] parked the caller in the
    /// endpoint's wait queue.
    Parked,
}

/// One kernel-managed, domain-scoped IPC endpoint with a bounded copy-only
/// ring mailbox holding optional linear [`InFlightCapTransfer`] grants.
///
/// Intentionally non-`Clone` because queued messages may hold armed linear
/// capability grants (`QA-004`, `QA-007`).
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
    mailbox: [Option<QueuedMessage>; ENDPOINT_QUEUE_CAP],
    ring_head: usize,
    ring_len: usize,
    waiter_count: usize,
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
            mailbox: [const { None }; ENDPOINT_QUEUE_CAP],
            ring_head: 0,
            ring_len: 0,
            waiter_count: 0,
        }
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
    ///
    /// - For a same-domain endpoint: returns `self.domain_handle`.
    /// - For a cross-domain bridged endpoint (`domain_handle <-> peer_domain_handle`):
    ///   returns `peer_domain_handle` when `sender_domain == self.domain_handle`,
    ///   and `self.domain_handle` when `sender_domain == peer_domain_handle`.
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
        queued: QueuedMessage,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<usize, IpcError> {
        if self.ring_len == ENDPOINT_QUEUE_CAP {
            if let Some(xfer) = queued.cap_xfer {
                xfer.disarm_and_reclaim(reclaimer);
            }
            return Err(IpcError::MailboxFull);
        }
        let tail = (self.ring_head + self.ring_len) & ENDPOINT_QUEUE_MASK;
        self.mailbox[tail] = Some(queued);
        self.ring_len += 1;
        Ok(self.ring_len)
    }

    /// Pop the oldest queued message, installing any staged
    /// [`InFlightCapTransfer`] into `dst_cspace` per `QA-007` rule 2:
    ///
    /// - Security/liveness failures (`DomainRevoked`, `DomainCeilingExceeded`,
    ///   etc.) are checked FIRST: the staged transfer is disarmed/reclaimed,
    ///   the poisoned entry is popped and discarded (no HoL DoS), and `Err` is
    ///   returned.
    /// - Transient `SlotOccupied` leaves the message + intact transfer at the
    ///   head of the mailbox so the receiver can clear the slot and retry.
    fn pop_into(
        &mut self,
        domains: &DomainTable,
        dst_cspace: &mut CSpace,
        dst_domain: DomainHandle,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<Option<IpcMessage>, IpcError> {
        if self.ring_len == 0 {
            return Ok(None);
        }
        let head = self.ring_head;
        let cap_xfer = self.mailbox[head]
            .as_mut()
            .and_then(|q| q.cap_xfer.take());

        match cap_xfer {
            None => {
                let queued = self.mailbox[head].take();
                self.ring_head = (self.ring_head + 1) & ENDPOINT_QUEUE_MASK;
                self.ring_len -= 1;
                Ok(queued.map(|q| q.msg))
            }
            Some(xfer) => match xfer.install_into(dst_cspace, domains, dst_domain, reclaimer) {
                Ok((installed_slot, is_lease)) => {
                    let queued = self.mailbox[head].take();
                    self.ring_head = (self.ring_head + 1) & ENDPOINT_QUEUE_MASK;
                    self.ring_len -= 1;
                    Ok(queued.map(|q| q.msg.with_attached_cap(installed_slot, is_lease)))
                }
                Err(InstallTransferError::SlotOccupied(returned_xfer)) => {
                    // Put the intact transfer back; leave message at ring_head for retry.
                    if let Some(q) = &mut self.mailbox[head] {
                        q.cap_xfer = Some(returned_xfer);
                    }
                    Err(IpcError::Cap(CapError::SlotOccupied))
                }
                Err(InstallTransferError::Rejected(err)) => {
                    // `install_into` already disarmed/reclaimed the cap; discard poisoned entry
                    // to prevent Head-of-Line mailbox DoS (`QA-007`).
                    let _ = self.mailbox[head].take();
                    self.ring_head = (self.ring_head + 1) & ENDPOINT_QUEUE_MASK;
                    self.ring_len -= 1;
                    Err(IpcError::Cap(err))
                }
            },
        }
    }

    /// Clear every queued message and deterministically disarm/reclaim all
    /// staged [`InFlightCapTransfer`] grants (`QA-007`).
    fn clear_mailbox(&mut self, reclaimer: &mut impl CapReclaimer) {
        for slot in &mut self.mailbox {
            if let Some(queued) = slot.take()
                && let Some(xfer) = queued.cap_xfer
            {
                xfer.disarm_and_reclaim(reclaimer);
            }
        }
        self.ring_head = 0;
        self.ring_len = 0;
    }
}

/// Fixed-capacity kernel IPC endpoint table, private [`TableMinter<EndpointTag>`],
/// and indexed wait-queue pool.
///
/// Intentionally non-`Clone` (`QA-003`, `QA-004`, `QA-007`).
pub struct EndpointTable {
    minter: TableMinter<EndpointTag>,
    endpoints: [Option<Endpoint>; MAX_ENDPOINTS],
    waiters: [Option<EndpointWaiter>; MAX_WAITERS],
    active_waiters: usize,
    next_wait_seq: u64,
}

impl core::fmt::Debug for EndpointTable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EndpointTable")
            .field("open_count", &self.open_count())
            .field("active_waiters", &self.active_waiters)
            .field("next_wait_seq", &self.next_wait_seq)
            .finish()
    }
}

impl Default for EndpointTable {
    fn default() -> Self {
        Self::new()
    }
}

impl EndpointTable {
    /// Create an empty [`EndpointTable`] in a `const` context.
    #[inline]
    pub const fn new() -> Self {
        Self {
            minter: TableMinter::new(),
            endpoints: [const { None }; MAX_ENDPOINTS],
            waiters: [const { None }; MAX_WAITERS],
            active_waiters: 0,
            next_wait_seq: 1,
        }
    }

    /// Register a new strictly domain-scoped IPC endpoint and mint its
    /// unforgeable 64-bit generational [`EndpointHandle`] (`QA-003`).
    ///
    /// If a closed endpoint with the same `id` exists, `epoch` MUST be strictly
    /// greater than the closed endpoint's epoch to prevent temporal replay.
    pub fn create_endpoint(
        &mut self,
        domains: &DomainTable,
        id: EndpointId,
        domain: DomainHandle,
        epoch: Epoch,
    ) -> Result<EndpointHandle, IpcError> {
        let domain_id = domains.domain_id_of(domain)?;
        self.create_endpoint_inner(id, domain_id, domain, None, epoch)
    }

    /// Register an explicitly cross-domain bridged IPC endpoint permitting
    /// `domain` and `peer_domain`, minting its generational [`EndpointHandle`].
    pub fn create_bridged_endpoint(
        &mut self,
        domains: &DomainTable,
        id: EndpointId,
        domain: DomainHandle,
        peer_domain: DomainHandle,
        epoch: Epoch,
    ) -> Result<EndpointHandle, IpcError> {
        let domain_id = domains.domain_id_of(domain)?;
        let peer_id = domains.domain_id_of(peer_domain)?;
        self.create_endpoint_inner(id, domain_id, domain, Some((peer_id, peer_domain)), epoch)
    }

    fn create_endpoint_inner(
        &mut self,
        id: EndpointId,
        domain_id: DomainId,
        domain_handle: DomainHandle,
        peer_domain: Option<(DomainId, DomainHandle)>,
        epoch: Epoch,
    ) -> Result<EndpointHandle, IpcError> {
        // Check if this EndpointId already occupies a slot (open or closed).
        if let Some(idx) = self.find_endpoint_idx(id) {
            if let Some(existing) = &self.endpoints[idx] {
                if existing.open {
                    return Err(IpcError::EndpointAlreadyExists);
                }
                if epoch <= existing.epoch {
                    return Err(IpcError::StaleEpoch);
                }
            }
            let handle = self.minter.mint(idx as u16, epoch);
            self.endpoints[idx] = Some(Endpoint::new(
                id,
                handle,
                domain_id,
                domain_handle,
                peer_domain,
                epoch,
            ));
            return Ok(handle);
        }

        // Prefer an empty slot; fall back to reclaiming a closed tombstone slot.
        let mut free_idx = None;
        let mut closed_idx = None;
        for (idx, slot) in self.endpoints.iter().enumerate() {
            match slot {
                None if free_idx.is_none() => free_idx = Some(idx),
                Some(ep) if !ep.open && closed_idx.is_none() => closed_idx = Some(idx),
                _ => {}
            }
        }

        let target_idx = free_idx
            .or(closed_idx)
            .ok_or(IpcError::EndpointTableFull)?;
        let handle = self.minter.mint(target_idx as u16, epoch);
        self.endpoints[target_idx] = Some(Endpoint::new(
            id,
            handle,
            domain_id,
            domain_handle,
            peer_domain,
            epoch,
        ));
        Ok(handle)
    }

    /// Look up an endpoint by [`EndpointId`].
    pub fn get(&self, id: EndpointId) -> Option<&Endpoint> {
        self.find_endpoint_idx(id)
            .and_then(|idx| self.endpoints[idx].as_ref())
    }

    /// Look up an endpoint in $O(1)$ by its exact generational [`EndpointHandle`].
    #[inline]
    pub fn get_by_handle(&self, handle: EndpointHandle) -> Option<&Endpoint> {
        let idx = handle.slot_index();
        if idx >= MAX_ENDPOINTS {
            return None;
        }
        self.endpoints[idx]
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
            .filter(|slot| matches!(slot, Some(ep) if ep.open))
            .count()
    }

    /// Total number of parked waiters across all endpoints.
    #[inline]
    pub const fn active_waiter_count(&self) -> usize {
        self.active_waiters
    }

    /// Standalone capability-validated `send` (without a direct-rendezvous
    /// receiver `CSpace` — for `CapTransfer` with parked waiters, prefer
    /// [`crate::KernelRuntime::send_message`]).
    ///
    /// Automatically revokes any `LeaseUntilReply` capabilities in
    /// `caller.cspace` bound to the target endpoint before returning.
    pub fn send(
        &mut self,
        domains: &DomainTable,
        caller: IpcCaller<'_>,
        req: SendRequest<'_>,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<SendOutcome, IpcError> {
        let (ep_idx, ep_handle, ep_id, expected_dst_domain) = self.validate_endpoint_cap(
            domains,
            caller.cspace,
            caller.domain_handle,
            req.slot,
            EpRights::Send,
        )?;

        let msg = IpcMessage::new(
            caller.pid,
            caller.domain_id,
            caller.epoch,
            req.tag,
            req.payload,
        )?;

        if let Some(waiter_idx) = self.select_best_waiter(ep_id) {
            // Standalone EndpointTable::send does not own the parked waiter's
            // CSpace; reject CapTransfer here instead of silently dropping it.
            if req.cap_transfer.is_some() {
                return Err(IpcError::InvalidStateTransition);
            }
            if let Some(waiter) = self.waiters[waiter_idx].take() {
                self.active_waiters -= 1;
                if let Some(ep) = &mut self.endpoints[ep_idx] {
                    ep.waiter_count = ep.waiter_count.saturating_sub(1);
                }
                caller
                    .cspace
                    .revoke_leases_for_endpoint(ep_handle, reclaimer);
                return Ok(SendOutcome::DeliveredToWaiter {
                    woken_pid: waiter.pid,
                    woken_epoch: waiter.epoch,
                    msg,
                });
            }
        }

        // Check mailbox capacity BEFORE staging CapTransfer out of `caller.cspace` (`QA-007`).
        let is_full = match &self.endpoints[ep_idx] {
            Some(ep) => ep.is_mailbox_full(),
            None => return Err(IpcError::EndpointNotFound),
        };
        if is_full {
            return Err(IpcError::MailboxFull);
        }

        let staged_xfer = match req.cap_transfer {
            Some(xfer) => Some(InFlightCapTransfer::stage(
                caller.cspace,
                domains,
                Some(expected_dst_domain),
                xfer,
                reclaimer,
            )?),
            None => None,
        };

        let queued_len = match &mut self.endpoints[ep_idx] {
            Some(ep) => ep.push_queued(
                QueuedMessage {
                    msg,
                    cap_xfer: staged_xfer,
                },
                reclaimer,
            )?,
            None => {
                if let Some(xfer) = staged_xfer {
                    xfer.disarm_and_reclaim(reclaimer);
                }
                return Err(IpcError::EndpointNotFound);
            }
        };

        caller
            .cspace
            .revoke_leases_for_endpoint(ep_handle, reclaimer);
        Ok(SendOutcome::Enqueued { queued_len })
    }

    /// Standalone capability-validated, copy-only receive (`SENTINEL §3.5, §5.2`,
    /// `QA-007`).
    pub fn recv(
        &mut self,
        domains: &DomainTable,
        caller: IpcCaller<'_>,
        slot: CapSlot,
        mode: RecvMode,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<RecvOutcome, IpcError> {
        let (_, outcome) = self.recv_with_endpoint(domains, caller, slot, mode, reclaimer)?;
        Ok(outcome)
    }

    /// Internal variant of [`Self::recv`] returning `(EndpointId, RecvOutcome)`.
    pub(crate) fn recv_with_endpoint(
        &mut self,
        domains: &DomainTable,
        caller: IpcCaller<'_>,
        slot: CapSlot,
        mode: RecvMode,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<(EndpointId, RecvOutcome), IpcError> {
        let (ep_idx, ep_handle, ep_id, _) = self.validate_endpoint_cap(
            domains,
            caller.cspace,
            caller.domain_handle,
            slot,
            EpRights::Recv,
        )?;

        if let Some(ep) = &mut self.endpoints[ep_idx]
            && let Some(msg) =
                ep.pop_into(domains, caller.cspace, caller.domain_handle, reclaimer)?
        {
            return Ok((ep_id, RecvOutcome::Message(msg)));
        }

        match mode {
            RecvMode::NonBlocking => Ok((ep_id, RecvOutcome::WouldBlock)),
            RecvMode::Blocking => {
                if self.find_waiter_idx_by_pid(caller.pid).is_some() {
                    return Err(IpcError::AlreadyParked);
                }
                let free_idx = self
                    .waiters
                    .iter()
                    .position(|w| w.is_none())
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
                if let Some(ep) = &mut self.endpoints[ep_idx] {
                    ep.waiter_count += 1;
                }
                Ok((ep_id, RecvOutcome::Parked))
            }
        }
    }

    /// Return the live generational [`EndpointHandle`] of an open endpoint `id`,
    /// if present and open.
    #[inline]
    pub fn open_handle_of(&self, id: EndpointId) -> Option<EndpointHandle> {
        let ep_idx = self.find_endpoint_idx(id)?;
        match &self.endpoints[ep_idx] {
            Some(ep) if ep.open => Some(ep.handle),
            _ => None,
        }
    }

    /// Collect all live generational [`EndpointHandle`]s currently open and
    /// owned by `domain_handle` into `out`, returning the number written.
    pub fn collect_open_handles_for_domain(
        &self,
        domain_handle: DomainHandle,
        out: &mut [Option<EndpointHandle>; MAX_ENDPOINTS],
    ) -> usize {
        let mut count = 0usize;
        for slot in &self.endpoints {
            if let Some(ep) = slot
                && ep.open
                && ep.domain_handle == domain_handle
            {
                out[count] = Some(ep.handle);
                count += 1;
            }
        }
        count
    }

    /// Close an open endpoint, deterministically disarming/reclaiming all
    /// queued [`InFlightCapTransfer`]s and evicting all parked waiters in
    /// priority/FIFO order (`QA-007`).
    pub fn close_endpoint(
        &mut self,
        id: EndpointId,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<EvictedWaiters, IpcError> {
        let ep_idx = self
            .find_endpoint_idx(id)
            .ok_or(IpcError::EndpointNotFound)?;
        match &self.endpoints[ep_idx] {
            Some(ep) if ep.open => {}
            Some(_) => return Err(IpcError::EndpointClosed),
            None => return Err(IpcError::EndpointNotFound),
        }

        let mut evicted = EvictedWaiters::new();
        self.evict_endpoint_waiters(id, &mut evicted);

        if let Some(ep) = &mut self.endpoints[ep_idx] {
            ep.open = false;
            ep.clear_mailbox(reclaimer);
            ep.waiter_count = 0;
        }
        Ok(evicted)
    }

    /// Close every open endpoint owned by `domain_handle`, disarming/reclaiming
    /// all queued [`InFlightCapTransfer`]s and evicting all parked waiters.
    pub fn teardown_domain_endpoints(
        &mut self,
        domain_handle: DomainHandle,
        reclaimer: &mut impl CapReclaimer,
    ) -> EvictedWaiters {
        let mut evicted = EvictedWaiters::new();
        for idx in 0..MAX_ENDPOINTS {
            let target_id = match &self.endpoints[idx] {
                Some(ep) if ep.open && ep.domain_handle == domain_handle => Some(ep.id),
                _ => None,
            };
            if let Some(ep_id) = target_id {
                self.evict_endpoint_waiters(ep_id, &mut evicted);
                if let Some(ep) = &mut self.endpoints[idx] {
                    ep.open = false;
                    ep.clear_mailbox(reclaimer);
                    ep.waiter_count = 0;
                }
            }
        }
        evicted
    }

    // ── Crate-Internal Primitives for Atomic KernelRuntime Rendezvous (`QA-007`) ──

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
        if ep_idx >= MAX_ENDPOINTS {
            return Err(IpcError::EndpointNotFound);
        }
        let ep = self.endpoints[ep_idx]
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
    /// [`crate::KernelRuntime::send_message`] can execute `transfer_cap`
    /// atomically BEFORE removing the waiter (`QA-007`).
    pub(crate) fn peek_best_waiter(&self, ep_id: EndpointId) -> Option<(usize, EndpointWaiter)> {
        let idx = self.select_best_waiter(ep_id)?;
        Some((idx, self.waiters[idx]?))
    }

    /// Pop a previously peeked waiter after `transfer_cap` has succeeded.
    pub(crate) fn take_waiter_at(&mut self, ep_idx: usize, waiter_idx: usize) -> Option<EndpointWaiter> {
        let waiter = self.waiters[waiter_idx].take()?;
        self.active_waiters -= 1;
        if let Some(ep) = &mut self.endpoints[ep_idx] {
            ep.waiter_count = ep.waiter_count.saturating_sub(1);
        }
        Some(waiter)
    }

    /// Check whether `endpoints[ep_idx]` has a full mailbox.
    pub(crate) fn is_mailbox_full_at(&self, ep_idx: usize) -> Result<bool, IpcError> {
        self.endpoints[ep_idx]
            .as_ref()
            .map(Endpoint::is_mailbox_full)
            .ok_or(IpcError::EndpointNotFound)
    }

    /// Append a queued message (with optional staged [`InFlightCapTransfer`]) to
    /// `endpoints[ep_idx]`.
    pub(crate) fn enqueue_at(
        &mut self,
        ep_idx: usize,
        msg: IpcMessage,
        cap_xfer: Option<InFlightCapTransfer>,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<usize, IpcError> {
        match &mut self.endpoints[ep_idx] {
            Some(ep) => ep.push_queued(QueuedMessage { msg, cap_xfer }, reclaimer),
            None => {
                if let Some(xfer) = cap_xfer {
                    xfer.disarm_and_reclaim(reclaimer);
                }
                Err(IpcError::EndpointNotFound)
            }
        }
    }

    /// Remove a specific process from whichever endpoint wait queue it is
    /// parked in (used by fault isolation, suspend, exit, and process teardown).
    pub(crate) fn remove_waiter_by_pid(&mut self, pid: ProcessId) -> Option<EndpointWaiter> {
        let idx = self.find_waiter_idx_by_pid(pid)?;
        let waiter = self.waiters[idx].take()?;
        self.active_waiters -= 1;
        if let Some(ep_idx) = self.find_endpoint_idx(waiter.endpoint)
            && let Some(ep) = &mut self.endpoints[ep_idx]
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
    pub(crate) fn endpoints_raw(&self) -> &[Option<Endpoint>; MAX_ENDPOINTS] {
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
            if let Some(ep) = slot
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
