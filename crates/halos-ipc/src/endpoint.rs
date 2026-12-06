//! Bounded, copy-only, capability-validated kernel IPC endpoints and wait queues.
//!
//! Implements `SENTINEL-SPEC v0.5.0 §5.3.1, §5.6, §7`:
//! - All messages are fixed-capacity, copy-only [`IpcMessage`] values (zero
//!   shared memory, zero pointers).
//! - Traffic is addressed exclusively by opaque [`CapSlot`] index into the
//!   caller's kernel-held [`CSpace`], validated against `CapClass::ENDPOINT_SEND`
//!   or `CapClass::ENDPOINT_RECV`, live endpoint [`Epoch`], and failure-domain
//!   isolation (`DomainId`).
//! - Single receive operation parameterized by [`RecvMode`] (`NonBlocking` for
//!   stackless `Future` polls, `Blocking` to park on the endpoint's wait queue).
//! - Waiter selection is strictly deterministic: highest [`Priority`] (lowest
//!   numeric level `0..64`) first, breaking ties in strict monotonic FIFO
//!   `enqueue_seq: u64` order.

use halos_abi::{CapSlot, DomainId, EndpointId, Epoch, ProcessId, RecvMode};
use halos_cap::{CSpace, CSpaceKind, CapAuthority, CapClass, CapError};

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

/// Fixed-capacity, copy-only IPC message (`SENTINEL §5.6`).
///
/// Carries zero pointers and zero shared-memory references.
#[derive(Copy, Clone, Debug)]
pub struct IpcMessage {
    pub sender_pid: ProcessId,
    pub sender_epoch: Epoch,
    pub tag: u32,
    pub payload: [u8; MAX_MSG_BYTES],
    pub len: u16,
}

impl IpcMessage {
    /// Zero-initialized placeholder message.
    pub const EMPTY: Self = Self {
        sender_pid: ProcessId(0),
        sender_epoch: Epoch::INITIAL,
        tag: 0,
        payload: [0u8; MAX_MSG_BYTES],
        len: 0,
    };

    /// Copy `data` into a new bounded [`IpcMessage`].
    ///
    /// Returns [`IpcError::MessageTooLarge`] if `data.len() > MAX_MSG_BYTES`.
    pub fn new(
        sender_pid: ProcessId,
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
            sender_pid,
            sender_epoch,
            tag,
            payload,
            len: data.len() as u16,
        })
    }

    /// Active payload byte slice, clamped to [`MAX_MSG_BYTES`].
    #[inline]
    pub fn payload(&self) -> &[u8] {
        let n = (self.len as usize).min(MAX_MSG_BYTES);
        &self.payload[..n]
    }
}

impl Default for IpcMessage {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl PartialEq for IpcMessage {
    fn eq(&self, other: &Self) -> bool {
        self.sender_pid == other.sender_pid
            && self.sender_epoch == other.sender_epoch
            && self.tag == other.tag
            && self.len == other.len
            && self.payload() == other.payload()
    }
}

impl Eq for IpcMessage {}

/// Copy-only caller identity bundle for capability-validated IPC `send`/`recv`.
#[derive(Copy, Clone, Debug)]
pub struct IpcCaller<'a> {
    pub cspace: &'a CSpace,
    pub domain: DomainId,
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub priority: Priority,
}

/// One parked receiver entry in an endpoint wait queue.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct EndpointWaiter {
    pub endpoint: EndpointId,
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub priority: Priority,
    pub enqueue_seq: u64,
}

/// Fixed-capacity list of `(ProcessId, Epoch)` waiters evicted when an endpoint
/// is closed or a domain's endpoints are torn down.
#[derive(Copy, Clone, Debug)]
pub struct EvictedWaiters {
    entries: [(ProcessId, Epoch); MAX_WAITERS],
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
            entries: [(ProcessId(0), Epoch::INITIAL); MAX_WAITERS],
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

    /// Active slice of evicted `(ProcessId, Epoch)` pairs.
    #[inline]
    pub fn as_slice(&self) -> &[(ProcessId, Epoch)] {
        &self.entries[..self.len]
    }

    #[inline]
    fn push(&mut self, pid: ProcessId, epoch: Epoch) {
        if self.len < MAX_WAITERS {
            self.entries[self.len] = (pid, epoch);
            self.len += 1;
        }
    }
}

impl PartialEq for EvictedWaiters {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for EvictedWaiters {}

/// Result of a capability-validated [`EndpointTable::send`].
///
/// Inline copy-only [`IpcMessage`] payload is mandated by the zero-alloc
/// `#![no_std]` message discipline (`SENTINEL §5.6`).
#[allow(clippy::large_enum_variant)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SendOutcome {
    /// A parked receiver was selected and immediately handed the copy-only
    /// message; the scheduler must transition `(woken_pid, woken_epoch)` back
    /// to `Runnable`.
    DeliveredToWaiter {
        woken_pid: ProcessId,
        woken_epoch: Epoch,
        msg: IpcMessage,
    },
    /// No receiver was parked; the message was appended to the endpoint's ring
    /// mailbox.
    Enqueued { queued_len: usize },
}

/// Result of a capability-validated [`EndpointTable::recv`].
///
/// Inline copy-only [`IpcMessage`] payload is mandated by the zero-alloc
/// `#![no_std]` message discipline (`SENTINEL §5.6`).
#[allow(clippy::large_enum_variant)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum RecvOutcome {
    /// Oldest message popped immediately from the endpoint's ring mailbox.
    Message(IpcMessage),
    /// Mailbox was empty and [`RecvMode::NonBlocking`] was requested.
    WouldBlock,
    /// Mailbox was empty and [`RecvMode::Blocking`] parked the caller in the
    /// endpoint's wait queue.
    Parked,
}

/// One kernel-managed, domain-scoped IPC endpoint with a bounded copy-only
/// ring mailbox.
#[derive(Clone, Debug)]
pub struct Endpoint {
    pub id: EndpointId,
    pub domain: DomainId,
    pub peer_domain: Option<DomainId>,
    pub epoch: Epoch,
    pub open: bool,
    mailbox: [IpcMessage; ENDPOINT_QUEUE_CAP],
    ring_head: usize,
    ring_len: usize,
    waiter_count: usize,
}

impl Endpoint {
    #[inline]
    const fn new(
        id: EndpointId,
        domain: DomainId,
        peer_domain: Option<DomainId>,
        epoch: Epoch,
    ) -> Self {
        Self {
            id,
            domain,
            peer_domain,
            epoch,
            open: true,
            mailbox: [IpcMessage::EMPTY; ENDPOINT_QUEUE_CAP],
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

    /// Returns `true` if `caller_domain` is permitted to access this endpoint.
    ///
    /// By default endpoints are strictly scoped to `self.domain` (`SENTINEL §4.1, §7`);
    /// an explicitly bridged endpoint also permits `self.peer_domain`.
    #[inline]
    pub const fn is_domain_permitted(&self, caller_domain: DomainId) -> bool {
        if self.domain.0 == caller_domain.0 {
            return true;
        }
        match self.peer_domain {
            Some(peer) => peer.0 == caller_domain.0,
            None => false,
        }
    }

    fn push_msg(&mut self, msg: IpcMessage) -> Result<usize, IpcError> {
        if self.ring_len == ENDPOINT_QUEUE_CAP {
            return Err(IpcError::MailboxFull);
        }
        let tail = (self.ring_head + self.ring_len) & ENDPOINT_QUEUE_MASK;
        self.mailbox[tail] = msg;
        self.ring_len += 1;
        Ok(self.ring_len)
    }

    fn pop_msg(&mut self) -> Option<IpcMessage> {
        if self.ring_len == 0 {
            return None;
        }
        let msg = self.mailbox[self.ring_head];
        self.mailbox[self.ring_head] = IpcMessage::EMPTY;
        self.ring_head = (self.ring_head + 1) & ENDPOINT_QUEUE_MASK;
        self.ring_len -= 1;
        Some(msg)
    }

    fn clear_mailbox(&mut self) {
        self.mailbox = [IpcMessage::EMPTY; ENDPOINT_QUEUE_CAP];
        self.ring_head = 0;
        self.ring_len = 0;
    }
}

/// Fixed-capacity kernel IPC endpoint table and indexed wait-queue pool.
#[derive(Clone, Debug)]
pub struct EndpointTable {
    endpoints: [Option<Endpoint>; MAX_ENDPOINTS],
    waiters: [Option<EndpointWaiter>; MAX_WAITERS],
    active_waiters: usize,
    next_wait_seq: u64,
}

impl Default for EndpointTable {
    fn default() -> Self {
        Self::new()
    }
}

impl EndpointTable {
    /// Create an empty [`EndpointTable`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            endpoints: [const { None }; MAX_ENDPOINTS],
            waiters: [const { None }; MAX_WAITERS],
            active_waiters: 0,
            next_wait_seq: 1,
        }
    }

    /// Register a new strictly domain-scoped IPC endpoint.
    ///
    /// If a closed endpoint with the same `id` exists, `epoch` MUST be strictly
    /// greater than the closed endpoint's epoch to prevent temporal replay.
    pub fn create_endpoint(
        &mut self,
        id: EndpointId,
        domain: DomainId,
        epoch: Epoch,
    ) -> Result<(), IpcError> {
        self.create_endpoint_inner(id, domain, None, epoch)
    }

    /// Register an explicitly cross-domain bridged IPC endpoint permitting
    /// `domain` and `peer_domain`.
    pub fn create_bridged_endpoint(
        &mut self,
        id: EndpointId,
        domain: DomainId,
        peer_domain: DomainId,
        epoch: Epoch,
    ) -> Result<(), IpcError> {
        self.create_endpoint_inner(id, domain, Some(peer_domain), epoch)
    }

    fn create_endpoint_inner(
        &mut self,
        id: EndpointId,
        domain: DomainId,
        peer_domain: Option<DomainId>,
        epoch: Epoch,
    ) -> Result<(), IpcError> {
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
            self.endpoints[idx] = Some(Endpoint::new(id, domain, peer_domain, epoch));
            return Ok(());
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
        self.endpoints[target_idx] = Some(Endpoint::new(id, domain, peer_domain, epoch));
        Ok(())
    }

    /// Look up an endpoint by [`EndpointId`].
    pub fn get(&self, id: EndpointId) -> Option<&Endpoint> {
        self.find_endpoint_idx(id)
            .and_then(|idx| self.endpoints[idx].as_ref())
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

    /// Capability-validated, copy-only message send (`SENTINEL §5.3.1, §5.6`).
    ///
    /// Validates that `caller.cspace[slot]` holds an authenticated authority
    /// capability with `CapClass::ENDPOINT_SEND` for a live open endpoint,
    /// matching that endpoint's current [`Epoch`] and permitting `caller.domain`.
    ///
    /// If one or more receivers are parked on the endpoint, selects the next
    /// waiter by highest [`Priority`] (lowest numeric level) with strict FIFO
    /// `enqueue_seq` tie-breaking and delivers the message directly without
    /// touching the ring. Otherwise appends the message to the endpoint's ring
    /// mailbox.
    pub fn send(
        &mut self,
        authority: &CapAuthority,
        caller: IpcCaller<'_>,
        slot: CapSlot,
        tag: u32,
        payload: &[u8],
    ) -> Result<SendOutcome, IpcError> {
        let (ep_idx, ep_id) = self.validate_endpoint_cap(
            authority,
            caller.cspace,
            caller.domain,
            slot,
            CapClass::ENDPOINT_SEND,
        )?;

        let msg = IpcMessage::new(caller.pid, caller.epoch, tag, payload)?;

        // If any waiter is parked on this endpoint, wake the highest-priority
        // (FIFO enqueue_seq tie-break) waiter directly.
        if let Some(waiter_idx) = self.select_best_waiter(ep_id)
            && let Some(waiter) = self.waiters[waiter_idx].take()
        {
            self.active_waiters -= 1;
            if let Some(ep) = &mut self.endpoints[ep_idx] {
                ep.waiter_count = ep.waiter_count.saturating_sub(1);
            }
            return Ok(SendOutcome::DeliveredToWaiter {
                woken_pid: waiter.pid,
                woken_epoch: waiter.epoch,
                msg,
            });
        }

        let queued_len = match &mut self.endpoints[ep_idx] {
            Some(ep) => ep.push_msg(msg)?,
            None => return Err(IpcError::EndpointNotFound),
        };
        Ok(SendOutcome::Enqueued { queued_len })
    }

    /// Capability-validated, copy-only receive (`SENTINEL §5.3.1, EXEC-MODEL §5.5`).
    ///
    /// Validates `CapClass::ENDPOINT_RECV`, live endpoint [`Epoch`], and domain
    /// isolation. Pops the oldest queued message immediately if available;
    /// otherwise returns [`RecvOutcome::WouldBlock`] for [`RecvMode::NonBlocking`]
    /// or parks `(caller.pid, caller.epoch, caller.priority)` in the endpoint's
    /// wait queue for [`RecvMode::Blocking`].
    pub fn recv(
        &mut self,
        authority: &CapAuthority,
        caller: IpcCaller<'_>,
        slot: CapSlot,
        mode: RecvMode,
    ) -> Result<RecvOutcome, IpcError> {
        let (_, outcome) = self.recv_with_endpoint(authority, caller, slot, mode)?;
        Ok(outcome)
    }

    /// Internal variant of [`Self::recv`] that also returns the validated
    /// [`EndpointId`] so [`crate::KernelRuntime`] can record
    /// `ProcessState::ParkedOnEndpoint(ep_id)` without re-decoding the token.
    pub(crate) fn recv_with_endpoint(
        &mut self,
        authority: &CapAuthority,
        caller: IpcCaller<'_>,
        slot: CapSlot,
        mode: RecvMode,
    ) -> Result<(EndpointId, RecvOutcome), IpcError> {
        let (ep_idx, ep_id) = self.validate_endpoint_cap(
            authority,
            caller.cspace,
            caller.domain,
            slot,
            CapClass::ENDPOINT_RECV,
        )?;

        if let Some(ep) = &mut self.endpoints[ep_idx]
            && let Some(msg) = ep.pop_msg()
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

    /// Close an open endpoint, dropping queued messages and evicting ALL parked
    /// waiters in FIFO `enqueue_seq` order so no waiter leaks.
    pub fn close_endpoint(&mut self, id: EndpointId) -> Result<EvictedWaiters, IpcError> {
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
            ep.clear_mailbox();
            ep.waiter_count = 0;
        }
        Ok(evicted)
    }

    /// Close every open endpoint owned by `domain` and evict all parked waiters
    /// across those endpoints cleanly.
    pub fn teardown_domain_endpoints(&mut self, domain: DomainId) -> EvictedWaiters {
        let mut evicted = EvictedWaiters::new();
        for idx in 0..MAX_ENDPOINTS {
            let target_id = match &self.endpoints[idx] {
                Some(ep) if ep.open && ep.domain == domain => Some(ep.id),
                _ => None,
            };
            if let Some(ep_id) = target_id {
                self.evict_endpoint_waiters(ep_id, &mut evicted);
                if let Some(ep) = &mut self.endpoints[idx] {
                    ep.open = false;
                    ep.clear_mailbox();
                    ep.waiter_count = 0;
                }
            }
        }
        evicted
    }

    /// Remove a specific process from whichever endpoint wait queue it is
    /// parked in (used by fault isolation, suspend, and process teardown).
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

    fn validate_endpoint_cap(
        &self,
        authority: &CapAuthority,
        cspace: &CSpace,
        caller_domain: DomainId,
        slot: CapSlot,
        required_class: CapClass,
    ) -> Result<(usize, EndpointId), IpcError> {
        let entry = cspace.get(slot)?;
        if entry.kind != CSpaceKind::Authority {
            return Err(IpcError::Cap(CapError::KindMismatch));
        }
        let decoded = authority.decode_authority(entry.cap)?;
        let ep_id = EndpointId(decoded.subject);
        let ep_idx = self
            .find_endpoint_idx(ep_id)
            .ok_or(IpcError::EndpointNotFound)?;
        let ep = self.endpoints[ep_idx]
            .as_ref()
            .ok_or(IpcError::EndpointNotFound)?;
        if !ep.open {
            return Err(IpcError::EndpointClosed);
        }

        // Constant-time subject, low-32 epoch, full 64-bit internal CSpaceEntry epoch,
        // and rights check on the already MAC-verified grant (eliminates redundant second BLAKE3 MAC).
        CapAuthority::verify_decoded_authority(&decoded, ep.id.0, ep.epoch, required_class)?;
        entry.check_full_epoch(ep.epoch)?;

        if !ep.is_domain_permitted(caller_domain) {
            return Err(IpcError::CrossDomainDenied);
        }

        Ok((ep_idx, ep_id))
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
