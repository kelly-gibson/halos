//! Minimal `#![no_std]` cooperative single-threaded reactor
//! (`EXEC-MODEL-SPEC-v0_6_0.md §3.2`).
//!
//! Zero heap allocation (`no_std`, no `alloc`, no `std`, no crossbeam).
//! Tasks are pinned stackless `Future`s stored by pinned mutable reference in
//! fixed-capacity slots. Readiness is signaled through provenance-free
//! [`RawWaker`] tokens backed by a static atomic wake-bitset bank, so moving
//! or dropping a [`Reactor`] can never create a dangling waker pointer.

use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use halos_abi::{CapSlot, RecvMode, SyscallStatus};

/// Number of independent static wake-bitset banks (one per live [`Reactor`]).
const WAKE_BANK_COUNT: usize = 64;

/// Overflow sentinel bank id used if more than `WAKE_BANK_COUNT` reactors
/// exist simultaneously.
const OVERFLOW_BANK: u8 = WAKE_BANK_COUNT as u8;

/// Bit `i` in `WAKE_BANKS[bank]` indicates that task slot `i` (or any slot
/// `>= 63` when `i == 63`) has been woken by a [`Waker`].
static WAKE_BANKS: [AtomicU64; WAKE_BANK_COUNT] = [const { AtomicU64::new(0) }; WAKE_BANK_COUNT];

/// Bitmap tracking which entries in `WAKE_BANKS` are currently owned by a live
/// [`Reactor`] (`0` = free, `1` = claimed).
static WAKE_BANK_USED: AtomicU64 = AtomicU64::new(0);

/// Fallback wake flag used only when all `WAKE_BANK_COUNT` banks are occupied.
static WAKE_OVERFLOW: AtomicBool = AtomicBool::new(false);

/// Per-bank accumulator capturing `ep_slot_mask` bits registered via
/// [`record_watched_endpoint`] during a single synchronous `Future::poll`.
static POLL_WATCH_ACCUM: [AtomicU64; WAKE_BANK_COUNT] =
    [const { AtomicU64::new(0) }; WAKE_BANK_COUNT];

/// Fallback endpoint-watch accumulator when a reactor runs on `OVERFLOW_BANK`.
static POLL_WATCH_OVERFLOW: AtomicU64 = AtomicU64::new(0);

/// Claim an unused wake bank from `WAKE_BANK_USED`, or return `OVERFLOW_BANK`.
fn claim_wake_bank() -> u8 {
    let mut word = WAKE_BANK_USED.load(Ordering::Relaxed);
    while word != u64::MAX {
        let bit = word.trailing_ones();
        match WAKE_BANK_USED.compare_exchange_weak(
            word,
            word | (1u64 << bit),
            Ordering::Acquire,
            Ordering::Relaxed,
        ) {
            Ok(_) => {
                WAKE_BANKS[bit as usize].store(0, Ordering::Release);
                POLL_WATCH_ACCUM[bit as usize].store(0, Ordering::Release);
                return bit as u8;
            }
            Err(observed) => word = observed,
        }
    }
    OVERFLOW_BANK
}

/// Release a previously claimed wake bank back to `WAKE_BANK_USED`.
fn release_wake_bank(bank: u8) {
    if (bank as usize) < WAKE_BANK_COUNT {
        WAKE_BANKS[bank as usize].store(0, Ordering::Relaxed);
        POLL_WATCH_ACCUM[bank as usize].store(0, Ordering::Relaxed);
        WAKE_BANK_USED.fetch_and(!(1u64 << bank), Ordering::Release);
    }
}

/// Pack `(bank, slot)` into a provenance-free `*const ()` payload for [`RawWaker`].
#[inline]
fn encode_waker_data(bank: u8, slot: usize) -> *const () {
    let bit = slot.min(63);
    let encoded = ((bank as usize) << 8) | bit;
    core::ptr::without_provenance(encoded)
}

unsafe fn waker_clone(data: *const ()) -> RawWaker {
    RawWaker::new(data, &WAKER_VTABLE)
}

unsafe fn waker_wake(data: *const ()) {
    unsafe { waker_wake_by_ref(data) };
}

unsafe fn waker_wake_by_ref(data: *const ()) {
    let encoded = data.addr();
    let bank = encoded >> 8;
    if bank < WAKE_BANK_COUNT {
        let bit = encoded & 0x3F;
        WAKE_BANKS[bank].fetch_or(1u64 << bit, Ordering::Release);
    } else {
        WAKE_OVERFLOW.store(true, Ordering::Release);
    }
}

unsafe fn waker_drop(_data: *const ()) {}

static WAKER_VTABLE: RawWakerVTable =
    RawWakerVTable::new(waker_clone, waker_wake, waker_wake_by_ref, waker_drop);

/// Construct a [`Waker`] targeting `(bank, slot)`.
#[inline]
fn make_waker(bank: u8, slot: usize) -> Waker {
    let raw = RawWaker::new(encode_waker_data(bank, slot), &WAKER_VTABLE);
    // SAFETY: `WAKER_VTABLE` is `'static`, thread-safe, performs no heap
    // allocation, and never dereferences `data` as a memory pointer.
    unsafe { Waker::from_raw(raw) }
}

/// Record that the currently polled [`Reactor`] task owning `waker` is awaiting
/// readiness on CSpace endpoint `slot` (`0..64`), enabling zero-spin blocking
/// via `OpSelector::EndpointWait` (`EXEC-MODEL-SPEC §3.2`).
///
/// Safe no-op if `slot.0 >= 64` or if `waker` did not originate from a
/// [`Reactor`].
#[inline]
pub fn record_watched_endpoint(slot: CapSlot, waker: &Waker) {
    if slot.0 >= 64 || !core::ptr::eq(waker.vtable(), &WAKER_VTABLE) {
        return;
    }
    let bit = 1u64 << slot.0;
    let bank = waker.data().addr() >> 8;
    if bank < WAKE_BANK_COUNT {
        POLL_WATCH_ACCUM[bank].fetch_or(bit, Ordering::Release);
    } else {
        POLL_WATCH_OVERFLOW.fetch_or(bit, Ordering::Release);
    }
}

/// Result of a single receive attempt on an IPC endpoint (`SENTINEL-SPEC §5.2`,
/// `EXEC-MODEL-SPEC-v0_6_0.md §3.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum RecvOutcome {
    /// A message with IPC `tag` and `len` payload bytes was written into the caller's buffer.
    Received { tag: u32, len: usize },
    /// No message was ready (`SyscallStatus::WouldBlock`); returned only for
    /// [`RecvMode::NonBlocking`].
    WouldBlock,
    /// The endpoint receive failed with a non-blocking [`SyscallStatus`].
    Error(SyscallStatus),
}

/// Abstract IPC endpoint receive substrate (`EXEC-MODEL-SPEC-v0_6_0.md §3.2`).
///
/// Production builds implement this over the `OpSelector::EndpointRecv`
/// syscall trampoline; host tests implement it with an in-memory queue so
/// stackless async state machines can be driven deterministically under
/// `cargo test` and Miri.
pub trait EndpointPoller {
    /// Attempt to receive one message from CSpace `slot` into `buf` using
    /// `mode` (`NonBlocking` for stackless futures, `Blocking` for stackful
    /// programs).
    fn endpoint_recv(&self, slot: CapSlot, mode: RecvMode, buf: &mut [u8]) -> RecvOutcome;

    /// Register `waker` to be notified when the endpoint at `slot` transitions
    /// to readable.
    ///
    /// Implementations that wake tasks externally (e.g., via
    /// [`Reactor::wake_task`]) may keep the default no-op; queue- or
    /// notification-backed pollers store `waker` and call `waker.wake()` when
    /// a message becomes ready.
    fn register_waker(&self, _slot: CapSlot, _waker: &Waker) {}
}

/// Blocking receive helper for stackful programs over the shared
/// [`EndpointPoller`] trampoline (`EXEC-MODEL-SPEC-v0_6_0.md §3.2`).
///
/// On success returns `Ok((tag, bytes_copied))`.
#[inline]
pub fn endpoint_recv_blocking<P: EndpointPoller + ?Sized>(
    poller: &P,
    slot: CapSlot,
    buf: &mut [u8],
) -> Result<(u32, usize), SyscallStatus> {
    match poller.endpoint_recv(slot, RecvMode::Blocking, buf) {
        RecvOutcome::Received { tag, len } => Ok((tag, len)),
        RecvOutcome::WouldBlock => Err(SyscallStatus::WouldBlock),
        RecvOutcome::Error(status) => Err(status),
    }
}

/// Stackless [`Future`] that receives a single message from an IPC endpoint
/// using [`RecvMode::NonBlocking`] polls (`EXEC-MODEL-SPEC-v0_6_0.md §3.2`).
///
/// On [`RecvOutcome::WouldBlock`], it registers the task's [`Waker`] via
/// [`EndpointPoller::register_waker`] and yields [`Poll::Pending`].
pub struct EndpointRecvFuture<'p, 'b, P: EndpointPoller + ?Sized> {
    poller: &'p P,
    slot: CapSlot,
    buf: &'b mut [u8],
    completed: bool,
}

impl<'p, 'b, P: EndpointPoller + ?Sized> EndpointRecvFuture<'p, 'b, P> {
    /// Create a non-blocking receive future targeting `slot`.
    #[inline]
    pub fn new(poller: &'p P, slot: CapSlot, buf: &'b mut [u8]) -> Self {
        Self {
            poller,
            slot,
            buf,
            completed: false,
        }
    }

    /// Return the CSpace endpoint slot targeted by this future.
    #[inline]
    pub const fn slot(&self) -> CapSlot {
        self.slot
    }
}

impl<P: EndpointPoller + ?Sized> Future for EndpointRecvFuture<'_, '_, P> {
    type Output = Result<(u32, usize), SyscallStatus>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        assert!(
            !this.completed,
            "EndpointRecvFuture polled after completion"
        );

        match this
            .poller
            .endpoint_recv(this.slot, RecvMode::NonBlocking, this.buf)
        {
            RecvOutcome::Received { tag, len } => {
                this.completed = true;
                Poll::Ready(Ok((tag, len)))
            }
            RecvOutcome::WouldBlock => {
                this.poller.register_waker(this.slot, cx.waker());
                Poll::Pending
            }
            RecvOutcome::Error(status) => {
                this.completed = true;
                Poll::Ready(Err(status))
            }
        }
    }
}

/// Construct an [`EndpointRecvFuture`] for stackless `.await` usage
/// (`EXEC-MODEL-SPEC-v0_6_0.md §3.2`).
#[inline]
pub fn endpoint_recv<'p, 'b, P: EndpointPoller + ?Sized>(
    poller: &'p P,
    slot: CapSlot,
    buf: &'b mut [u8],
) -> EndpointRecvFuture<'p, 'b, P> {
    EndpointRecvFuture::new(poller, slot, buf)
}

/// Identifier of a task slot inside a [`Reactor`].
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct TaskId(pub usize);

/// Errors returned by [`Reactor`] task management operations.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ReactorError {
    /// All `MAX_TASKS` task slots are currently occupied.
    CapacityExceeded,
}

/// Zero-allocation, fixed-capacity cooperative single-threaded executor
/// (`EXEC-MODEL-SPEC-v0_6_0.md §3.2`).
///
/// Holds up to `MAX_TASKS` pinned futures without heap allocation. Newly
/// spawned tasks are marked ready immediately so the first poll executes their
/// proactive state-0 work until their first suspension point (`EXEC-MODEL-SPEC-v0_6_0.md §4.1`).
pub struct Reactor<'a, const MAX_TASKS: usize> {
    slots: [Option<Pin<&'a mut (dyn Future<Output = ()> + 'a)>>; MAX_TASKS],
    ready: [bool; MAX_TASKS],
    watched_eps: [u64; MAX_TASKS],
    bank: u8,
}

impl<const MAX_TASKS: usize> Default for Reactor<'_, MAX_TASKS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a, const MAX_TASKS: usize> Reactor<'a, MAX_TASKS> {
    /// Create an empty cooperative reactor with capacity `MAX_TASKS`.
    pub fn new() -> Self {
        Self {
            slots: [const { None }; MAX_TASKS],
            ready: [false; MAX_TASKS],
            watched_eps: [0; MAX_TASKS],
            bank: claim_wake_bank(),
        }
    }

    /// Spawn a pinned stackless future into the first free slot.
    ///
    /// Marks the task ready immediately for its proactive initial poll
    /// (`EXEC-MODEL-SPEC-v0_6_0.md §4.1`). Returns [`ReactorError::CapacityExceeded`] if all
    /// `MAX_TASKS` slots are occupied.
    pub fn spawn(
        &mut self,
        future: Pin<&'a mut (dyn Future<Output = ()> + 'a)>,
    ) -> Result<TaskId, ReactorError> {
        for i in 0..MAX_TASKS {
            if self.slots[i].is_none() {
                self.slots[i] = Some(future);
                self.ready[i] = true;
                self.watched_eps[i] = 0;
                return Ok(TaskId(i));
            }
        }
        Err(ReactorError::CapacityExceeded)
    }

    /// Deterministically mark `id` ready to be polled on the next turn.
    #[inline]
    pub fn wake_task(&mut self, id: TaskId) {
        if id.0 < MAX_TASKS && self.slots[id.0].is_some() {
            self.ready[id.0] = true;
        }
    }

    /// Cancel and remove the task in slot `id`, returning `true` if a live
    /// task was removed.
    pub fn cancel(&mut self, id: TaskId) -> bool {
        if id.0 < MAX_TASKS && self.slots[id.0].is_some() {
            self.slots[id.0] = None;
            self.ready[id.0] = false;
            self.watched_eps[id.0] = 0;
            true
        } else {
            false
        }
    }

    /// Union of all CSpace endpoint slot bits (`0..64`) currently awaited by
    /// active tasks in this reactor (`EXEC-MODEL-SPEC §3.2`).
    #[inline]
    pub fn watched_ep_mask(&self) -> u64 {
        let mut mask = 0u64;
        for i in 0..MAX_TASKS {
            if self.slots[i].is_some() {
                mask |= self.watched_eps[i];
            }
        }
        mask
    }

    /// Watched CSpace endpoint slot bitmask for a specific task slot.
    #[inline]
    pub fn task_watched_ep_mask(&self, id: TaskId) -> u64 {
        if id.0 < MAX_TASKS && self.slots[id.0].is_some() {
            self.watched_eps[id.0]
        } else {
            0
        }
    }

    /// Wake strictly those active tasks whose watched endpoint bitmask
    /// intersects `ready_mask`, returning the number of tasks marked ready.
    pub fn wake_ready_endpoints(&mut self, ready_mask: u64) -> usize {
        if ready_mask == 0 {
            return 0;
        }
        let mut woken = 0usize;
        for i in 0..MAX_TASKS {
            if self.slots[i].is_some() && (self.watched_eps[i] & ready_mask) != 0 {
                self.ready[i] = true;
                woken += 1;
            }
        }
        woken
    }

    /// Block via `wait_fn(watched_ep_mask, timeout_ns)` until at least one
    /// watched endpoint becomes ready (or `timeout_ns` expires), waking ONLY
    /// tasks watching the returned ready bits (`EXEC-MODEL-SPEC §3.2`).
    ///
    /// - If any task is already ready (or no task is watching an endpoint),
    ///   returns `Ok(0)` immediately without invoking `wait_fn`.
    /// - Maps `Err(SyscallStatus::WouldBlock)` (non-blocking probe or timeout
    ///   expiry) cleanly to `Ok(0)`.
    pub fn wait_for_ready_with<F>(
        &mut self,
        timeout_ns: u64,
        wait_fn: F,
    ) -> Result<usize, SyscallStatus>
    where
        F: FnOnce(u64, u64) -> Result<u64, SyscallStatus>,
    {
        if self.has_ready_tasks() {
            return Ok(0);
        }
        let mask = self.watched_ep_mask();
        if mask == 0 {
            return Ok(0);
        }
        match wait_fn(mask, timeout_ns) {
            Ok(ready_mask) => Ok(self.wake_ready_endpoints(ready_mask)),
            Err(SyscallStatus::WouldBlock) => Ok(0),
            Err(status) => Err(status),
        }
    }

    /// Block in Ring 0 via `OpSelector::EndpointWait (0x06)` until at least one
    /// watched endpoint becomes ready or `timeout_ns` expires (`u64::MAX` =
    /// infinite), waking ONLY tasks whose watched endpoint bits are set in the
    /// returned readiness mask (zero `syscall_yield()` busy-spin loops!).
    #[cfg(all(feature = "user-syscall", target_arch = "x86_64"))]
    #[inline]
    pub fn wait_for_ready(&mut self, timeout_ns: u64) -> Result<usize, SyscallStatus> {
        self.wait_for_ready_with(timeout_ns, crate::syscall::syscall_endpoint_wait)
    }

    /// Drive all spawned tasks to completion using `wait_fn(ep_slot_mask, timeout_ns)`
    /// whenever the ready queue drains (zero `syscall_yield()` busy-spin loops;
    /// `EXEC-MODEL-SPEC-v0_6_0.md §3.2`, `QA-014`).
    ///
    /// Returns the total number of task polls executed, propagates any
    /// `Err(status)` returned by `wait_fn` (including `SyscallStatus::WouldBlock`)
    /// immediately without spinning, and returns `Err(SyscallStatus::InvalidState)`
    /// if tasks remain alive with an empty `watched_ep_mask` or if `wait_fn`
    /// returns zero matching ready bits.
    pub fn run_with<F>(&mut self, mut wait_fn: F) -> Result<usize, SyscallStatus>
    where
        F: FnMut(u64, u64) -> Result<u64, SyscallStatus>,
    {
        let mut total = 0usize;
        loop {
            total += self.run_until_stalled();
            if self.is_idle() {
                return Ok(total);
            }
            if self.has_ready_tasks() {
                continue;
            }
            let mask = self.watched_ep_mask();
            if mask == 0 {
                return Err(SyscallStatus::InvalidState);
            }
            let ready_mask = wait_fn(mask, u64::MAX)?;
            let woken = self.wake_ready_endpoints(ready_mask);
            if woken == 0 && !self.has_ready_tasks() {
                return Err(SyscallStatus::InvalidState);
            }
        }
    }

    /// Drive all spawned tasks to completion using blocking Ring-0
    /// `OpSelector::EndpointWait (0x06)` (`EXEC-MODEL-SPEC §3.2`, `QA-014`).
    #[cfg(all(feature = "user-syscall", target_arch = "x86_64"))]
    #[inline]
    pub fn run(&mut self) -> Result<usize, SyscallStatus> {
        self.run_with(crate::syscall::syscall_endpoint_wait)
    }

    /// Number of currently live (incomplete) tasks in this reactor.
    #[inline]
    pub fn active_tasks(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Returns `true` if no incomplete tasks remain.
    #[inline]
    pub fn is_idle(&self) -> bool {
        self.active_tasks() == 0
    }

    /// Drain pending atomic wake signals from this reactor's wake bank into
    /// `self.ready`.
    fn drain_wakes(&mut self) {
        let bank = self.bank as usize;
        if bank < WAKE_BANK_COUNT {
            let mask = WAKE_BANKS[bank].swap(0, Ordering::Acquire);
            if mask == 0 {
                return;
            }
            let direct_limit = MAX_TASKS.min(63);
            for i in 0..direct_limit {
                if (mask & (1u64 << i)) != 0 && self.slots[i].is_some() {
                    self.ready[i] = true;
                }
            }
            if (mask & (1u64 << 63)) != 0 {
                for i in 63..MAX_TASKS {
                    if self.slots[i].is_some() {
                        self.ready[i] = true;
                    }
                }
            }
        } else if WAKE_OVERFLOW.swap(false, Ordering::Acquire) {
            for i in 0..MAX_TASKS {
                if self.slots[i].is_some() {
                    self.ready[i] = true;
                }
            }
        }
    }

    /// Returns `true` if at least one live task is currently ready to poll.
    pub fn has_ready_tasks(&mut self) -> bool {
        self.drain_wakes();
        (0..MAX_TASKS).any(|i| self.ready[i] && self.slots[i].is_some())
    }

    /// Execute one deterministic pass over all currently ready tasks in slot
    /// order, returning the number of tasks polled.
    ///
    /// Tasks that return `Poll::Ready(())` are removed immediately and their
    /// slots become available for reuse.
    pub fn poll_ready(&mut self) -> usize {
        self.drain_wakes();
        let mut polled = 0;

        for i in 0..MAX_TASKS {
            if !self.ready[i] {
                continue;
            }
            // Clear readiness and prior endpoint watch mask before polling so a
            // synchronous self-wake or fresh endpoint registration is captured cleanly.
            self.ready[i] = false;
            self.watched_eps[i] = 0;

            let Some(fut) = self.slots[i].as_mut() else {
                continue;
            };

            let bank = self.bank as usize;
            if bank < WAKE_BANK_COUNT {
                POLL_WATCH_ACCUM[bank].store(0, Ordering::Relaxed);
            } else {
                POLL_WATCH_OVERFLOW.store(0, Ordering::Relaxed);
            }

            let waker = make_waker(self.bank, i);
            let mut cx = Context::from_waker(&waker);
            polled += 1;
            let poll_res = fut.as_mut().poll(&mut cx);
            let watched = if bank < WAKE_BANK_COUNT {
                POLL_WATCH_ACCUM[bank].swap(0, Ordering::Acquire)
            } else {
                POLL_WATCH_OVERFLOW.swap(0, Ordering::Acquire)
            };
            if poll_res.is_ready() {
                self.slots[i] = None;
                self.ready[i] = false;
                self.watched_eps[i] = 0;
            } else {
                self.watched_eps[i] = watched;
            }
        }

        polled
    }

    /// Repeatedly poll ready tasks until no tasks remain ready (either all
    /// tasks completed or all remaining tasks are parked awaiting external
    /// endpoint readiness). Returns the total number of polls executed.
    pub fn run_until_stalled(&mut self) -> usize {
        let mut total = 0;
        loop {
            let n = self.poll_ready();
            if n == 0 {
                return total;
            }
            total += n;
        }
    }
}

impl<const MAX_TASKS: usize> Drop for Reactor<'_, MAX_TASKS> {
    fn drop(&mut self) {
        release_wake_bank(self.bank);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::{Cell, RefCell};
    use core::pin::pin;
    use std::collections::VecDeque;
    use std::vec::Vec;

    type MockMsgQueue = RefCell<VecDeque<(u32, Vec<u8>)>>;

    /// Deterministic in-memory mock implementing [`EndpointPoller`] over fixed
    /// CSpace slots with per-slot message queues, stored wakers, and optional
    /// injected error status.
    struct MockEndpointHub<const SLOTS: usize> {
        queues: [MockMsgQueue; SLOTS],
        wakers: [RefCell<Option<Waker>>; SLOTS],
        injected_err: [Cell<Option<SyscallStatus>>; SLOTS],
        nonblocking_polls: [Cell<usize>; SLOTS],
        blocking_polls: [Cell<usize>; SLOTS],
    }

    impl<const SLOTS: usize> MockEndpointHub<SLOTS> {
        fn new() -> Self {
            Self {
                queues: [const { RefCell::new(VecDeque::new()) }; SLOTS],
                wakers: [const { RefCell::new(None) }; SLOTS],
                injected_err: [const { Cell::new(None) }; SLOTS],
                nonblocking_polls: [const { Cell::new(0) }; SLOTS],
                blocking_polls: [const { Cell::new(0) }; SLOTS],
            }
        }

        fn deliver(&self, slot: CapSlot, payload: &[u8]) {
            self.deliver_tagged(slot, 0, payload);
        }

        fn deliver_tagged(&self, slot: CapSlot, tag: u32, payload: &[u8]) {
            let idx = slot.0 as usize;
            self.queues[idx]
                .borrow_mut()
                .push_back((tag, payload.to_vec()));
            if let Some(waker) = self.wakers[idx].borrow_mut().take() {
                waker.wake();
            }
        }

        fn fail_next(&self, slot: CapSlot, status: SyscallStatus) {
            let idx = slot.0 as usize;
            self.injected_err[idx].set(Some(status));
            if let Some(waker) = self.wakers[idx].borrow_mut().take() {
                waker.wake();
            }
        }

        fn nonblocking_poll_count(&self, slot: CapSlot) -> usize {
            self.nonblocking_polls[slot.0 as usize].get()
        }

        fn blocking_poll_count(&self, slot: CapSlot) -> usize {
            self.blocking_polls[slot.0 as usize].get()
        }
    }

    impl<const SLOTS: usize> EndpointPoller for MockEndpointHub<SLOTS> {
        fn endpoint_recv(&self, slot: CapSlot, mode: RecvMode, buf: &mut [u8]) -> RecvOutcome {
            let idx = slot.0 as usize;
            match mode {
                RecvMode::NonBlocking => {
                    self.nonblocking_polls[idx].set(self.nonblocking_polls[idx].get() + 1);
                }
                RecvMode::Blocking => {
                    self.blocking_polls[idx].set(self.blocking_polls[idx].get() + 1);
                }
            }

            if let Some(err) = self.injected_err[idx].take() {
                return RecvOutcome::Error(err);
            }

            if let Some((tag, msg)) = self.queues[idx].borrow_mut().pop_front() {
                let n = msg.len().min(buf.len());
                buf[..n].copy_from_slice(&msg[..n]);
                RecvOutcome::Received { tag, len: n }
            } else {
                RecvOutcome::WouldBlock
            }
        }

        fn register_waker(&self, slot: CapSlot, waker: &Waker) {
            *self.wakers[slot.0 as usize].borrow_mut() = Some(waker.clone());
        }
    }

    #[test]
    fn reactor_drives_multi_step_async_endpoint_state_machine() {
        let hub = MockEndpointHub::<4>::new();
        let ep = CapSlot(1);
        let stage = Cell::new(0u32);
        let sum = Cell::new(0u32);

        let task = pin!(async {
            // State-0 proactive work before first receive (EXEC-MODEL §4.3).
            stage.set(1);

            let mut buf = [0u8; 16];
            let (t1, n1) = endpoint_recv(&hub, ep, &mut buf).await.expect("first msg");
            assert_eq!(t1, 0x101);
            let v1 = u32::from_le_bytes(buf[..n1].try_into().unwrap());
            stage.set(2);

            let (t2, n2) = endpoint_recv(&hub, ep, &mut buf).await.expect("second msg");
            assert_eq!(t2, 0x202);
            let v2 = u32::from_le_bytes(buf[..n2].try_into().unwrap());
            sum.set(v1 + v2);
            stage.set(3);
        });

        let mut reactor = Reactor::<4>::new();
        let _id = reactor.spawn(task).unwrap();
        assert_eq!(reactor.active_tasks(), 1);

        // Proactive state-0 poll runs until first `.await`, then parks.
        assert_eq!(reactor.run_until_stalled(), 1);
        assert_eq!(stage.get(), 1);
        assert_eq!(hub.nonblocking_poll_count(ep), 1);
        assert_eq!(reactor.active_tasks(), 1);

        // No message yet: reactor remains stalled with zero spurious polls.
        assert_eq!(reactor.run_until_stalled(), 0);

        // Deliver first message -> wakes task -> consumes msg 1 -> parks on msg 2.
        hub.deliver_tagged(ep, 0x101, &17u32.to_le_bytes());
        assert_eq!(reactor.run_until_stalled(), 1);
        assert_eq!(stage.get(), 2);
        assert_eq!(hub.nonblocking_poll_count(ep), 3); // 1 ready + 1 WouldBlock on 2nd recv
        assert_eq!(reactor.active_tasks(), 1);

        // Deliver second message -> wakes task -> completes state machine.
        hub.deliver_tagged(ep, 0x202, &25u32.to_le_bytes());
        assert_eq!(reactor.run_until_stalled(), 1);
        assert_eq!(stage.get(), 3);
        assert_eq!(sum.get(), 42);
        assert!(reactor.is_idle());
    }

    #[test]
    fn reactor_wakes_only_targeted_task_deterministically() {
        let hub = MockEndpointHub::<4>::new();
        let ep_a = CapSlot(0);
        let ep_b = CapSlot(2);
        let a_done = Cell::new(false);
        let b_done = Cell::new(false);

        let task_a = pin!(async {
            let mut buf = [0u8; 8];
            let (_tag, n) = EndpointRecvFuture::new(&hub, ep_a, &mut buf)
                .await
                .unwrap();
            assert_eq!(&buf[..n], b"alpha");
            a_done.set(true);
        });
        let task_b = pin!(async {
            let mut buf = [0u8; 8];
            let (_tag, n) = EndpointRecvFuture::new(&hub, ep_b, &mut buf)
                .await
                .unwrap();
            assert_eq!(&buf[..n], b"beta");
            b_done.set(true);
        });

        let mut reactor = Reactor::<4>::new();
        reactor.spawn(task_a).unwrap();
        reactor.spawn(task_b).unwrap();

        // Both tasks perform initial poll and park.
        assert_eq!(reactor.run_until_stalled(), 2);
        assert_eq!(hub.nonblocking_poll_count(ep_a), 1);
        assert_eq!(hub.nonblocking_poll_count(ep_b), 1);

        // Deliver ONLY to ep_b: ONLY task_b should be polled and finish.
        hub.deliver(ep_b, b"beta");
        assert_eq!(reactor.run_until_stalled(), 1);
        assert!(!a_done.get());
        assert!(b_done.get());
        assert_eq!(hub.nonblocking_poll_count(ep_a), 1, "task_a not polled");
        assert_eq!(hub.nonblocking_poll_count(ep_b), 2);
        assert_eq!(reactor.active_tasks(), 1);

        // Now deliver to ep_a: task_a finishes cleanly.
        hub.deliver(ep_a, b"alpha");
        assert_eq!(reactor.run_until_stalled(), 1);
        assert!(a_done.get());
        assert!(reactor.is_idle());
    }

    #[test]
    fn endpoint_recv_propagates_syscall_errors_and_supports_blocking_helper() {
        let hub = MockEndpointHub::<2>::new();
        let ep = CapSlot(0);
        let observed_err = Cell::new(None);

        let task = pin!(async {
            let mut buf = [0u8; 8];
            let res = endpoint_recv(&hub, ep, &mut buf).await;
            observed_err.set(res.err());
        });

        let mut reactor = Reactor::<2>::new();
        reactor.spawn(task).unwrap();
        assert_eq!(reactor.run_until_stalled(), 1);
        assert_eq!(observed_err.get(), None);

        hub.fail_next(ep, SyscallStatus::StaleEpoch);
        assert_eq!(reactor.run_until_stalled(), 1);
        assert_eq!(observed_err.get(), Some(SyscallStatus::StaleEpoch));
        assert!(reactor.is_idle());

        // Blocking helper for stackful callers uses RecvMode::Blocking.
        hub.deliver_tagged(ep, 0x55, b"sync");
        let mut buf = [0u8; 8];
        let (tag, n) = endpoint_recv_blocking(&hub, ep, &mut buf).expect("blocking recv");
        assert_eq!(tag, 0x55);
        assert_eq!(&buf[..n], b"sync");
        assert_eq!(hub.blocking_poll_count(ep), 1);
    }

    #[test]
    fn reactor_enforces_capacity_and_reuses_completed_slots() {
        let hub = MockEndpointHub::<2>::new();
        let ep = CapSlot(0);

        let t1 = pin!(async {
            let mut buf = [0u8; 4];
            let _ = endpoint_recv(&hub, ep, &mut buf).await;
        });
        let t2 = pin!(async {});
        let t3 = pin!(async {});
        let t4 = pin!(async {});

        let mut reactor = Reactor::<2>::new();
        let id1 = reactor.spawn(t1).unwrap();
        let _id2 = reactor.spawn(t2).unwrap();
        assert_eq!(reactor.spawn(t3), Err(ReactorError::CapacityExceeded));

        // Poll once: t1 parks, t2 completes and frees its slot.
        assert_eq!(reactor.run_until_stalled(), 2);
        assert_eq!(reactor.active_tasks(), 1);

        // New task reuses the freed slot.
        reactor.spawn(t4).expect("freed slot reused");
        assert_eq!(reactor.run_until_stalled(), 1);
        assert_eq!(reactor.active_tasks(), 1);

        // Cancel remaining parked task.
        assert!(reactor.cancel(id1));
        assert!(!reactor.cancel(id1));
        assert!(reactor.is_idle());
    }

    #[test]
    fn stale_waker_after_reactor_drop_is_sound_under_miri() {
        let captured: RefCell<Option<Waker>> = RefCell::new(None);
        {
            struct CaptureWaker<'a>(&'a RefCell<Option<Waker>>);
            impl Future for CaptureWaker<'_> {
                type Output = ();
                fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                    *self.0.borrow_mut() = Some(cx.waker().clone());
                    Poll::Pending
                }
            }

            let fut = pin!(CaptureWaker(&captured));
            let mut reactor = Reactor::<2>::new();
            reactor.spawn(fut).unwrap();
            assert_eq!(reactor.run_until_stalled(), 1);
            // Reactor drops here while `captured` still holds a cloned Waker.
        }

        // Invoking the cloned Waker after Reactor drop must be 100% sound.
        let waker = captured.borrow_mut().take().expect("waker captured");
        waker.wake_by_ref();
        waker.wake();
    }

    #[test]
    fn reactor_multi_endpoint_watch_bitmask_and_targeted_wait_for_ready() {
        /// Mock poller matching `SyscallEndpointPoller::register_waker` behavior:
        /// records watched endpoint slots into `Reactor` without waking eagerly.
        struct WaitBitmaskHub<const SLOTS: usize> {
            queues: [MockMsgQueue; SLOTS],
            polls: [Cell<usize>; SLOTS],
        }

        impl<const SLOTS: usize> WaitBitmaskHub<SLOTS> {
            fn new() -> Self {
                Self {
                    queues: [const { RefCell::new(VecDeque::new()) }; SLOTS],
                    polls: [const { Cell::new(0) }; SLOTS],
                }
            }

            fn push(&self, slot: CapSlot, tag: u32, payload: &[u8]) {
                self.queues[slot.0 as usize]
                    .borrow_mut()
                    .push_back((tag, payload.to_vec()));
            }
        }

        impl<const SLOTS: usize> EndpointPoller for WaitBitmaskHub<SLOTS> {
            fn endpoint_recv(&self, slot: CapSlot, _mode: RecvMode, buf: &mut [u8]) -> RecvOutcome {
                let idx = slot.0 as usize;
                self.polls[idx].set(self.polls[idx].get() + 1);
                if let Some((tag, msg)) = self.queues[idx].borrow_mut().pop_front() {
                    let n = msg.len().min(buf.len());
                    buf[..n].copy_from_slice(&msg[..n]);
                    RecvOutcome::Received { tag, len: n }
                } else {
                    RecvOutcome::WouldBlock
                }
            }

            fn register_waker(&self, slot: CapSlot, waker: &Waker) {
                record_watched_endpoint(slot, waker);
            }
        }

        let hub = WaitBitmaskHub::<8>::new();
        let ep_a = CapSlot(1);
        let ep_b = CapSlot(5);
        let ep_c = CapSlot(6);
        let a_done = Cell::new(false);
        let b_done = Cell::new(false);
        let c_done = Cell::new(false);

        let task_a = pin!(async {
            let mut buf = [0u8; 8];
            let (tag, n) = endpoint_recv(&hub, ep_a, &mut buf).await.unwrap();
            assert_eq!(tag, 10);
            assert_eq!(&buf[..n], b"aaa");
            a_done.set(true);
        });
        let task_b = pin!(async {
            let mut buf = [0u8; 8];
            let (tag, n) = endpoint_recv(&hub, ep_b, &mut buf).await.unwrap();
            assert_eq!(tag, 20);
            assert_eq!(&buf[..n], b"bbb");
            b_done.set(true);
        });
        // Multi-endpoint task: registers BOTH ep_b and ep_c in a single poll.
        struct DualWaitFut<'a>(&'a WaitBitmaskHub<8>, CapSlot, CapSlot, &'a Cell<bool>);
        impl Future for DualWaitFut<'_> {
            type Output = ();
            fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
                let mut buf = [0u8; 8];
                if let RecvOutcome::Received { tag, .. } =
                    self.0.endpoint_recv(self.2, RecvMode::NonBlocking, &mut buf)
                {
                    assert_eq!(tag, 30);
                    self.3.set(true);
                    return Poll::Ready(());
                }
                self.0.register_waker(self.1, cx.waker());
                self.0.register_waker(self.2, cx.waker());
                Poll::Pending
            }
        }
        let task_c = pin!(DualWaitFut(&hub, ep_b, ep_c, &c_done));

        let mut reactor = Reactor::<4>::new();
        let id_a = reactor.spawn(task_a).unwrap();
        let id_b = reactor.spawn(task_b).unwrap();
        let id_c = reactor.spawn(task_c).unwrap();

        // While tasks are already ready, wait_for_ready_with MUST NOT invoke wait_fn.
        let called = Cell::new(false);
        assert_eq!(
            reactor
                .wait_for_ready_with(u64::MAX, |_, _| {
                    called.set(true);
                    Ok(0)
                })
                .unwrap(),
            0
        );
        assert!(!called.get());

        // Initial proactive polls park all 3 tasks and record exact watch bits.
        assert_eq!(reactor.run_until_stalled(), 3);
        assert_eq!(reactor.task_watched_ep_mask(id_a), 1u64 << ep_a.0);
        assert_eq!(reactor.task_watched_ep_mask(id_b), 1u64 << ep_b.0);
        assert_eq!(
            reactor.task_watched_ep_mask(id_c),
            (1u64 << ep_b.0) | (1u64 << ep_c.0)
        );
        assert_eq!(
            reactor.watched_ep_mask(),
            (1u64 << ep_a.0) | (1u64 << ep_b.0) | (1u64 << ep_c.0)
        );

        // Timeout (`WouldBlock`) returns Ok(0) and wakes 0 tasks.
        let timeout_res = reactor
            .wait_for_ready_with(1_000, |mask, timeout| {
                assert_eq!(mask, (1u64 << 1) | (1u64 << 5) | (1u64 << 6));
                assert_eq!(timeout, 1_000);
                Err(SyscallStatus::WouldBlock)
            })
            .unwrap();
        assert_eq!(timeout_res, 0);
        assert_eq!(reactor.run_until_stalled(), 0);

        // Deliver ONLY on ep_b: wakes task_b and task_c, NOT task_a!
        hub.push(ep_b, 20, b"bbb");
        let woken = reactor
            .wait_for_ready_with(u64::MAX, |mask, timeout| {
                assert_eq!(mask, (1u64 << 1) | (1u64 << 5) | (1u64 << 6));
                assert_eq!(timeout, u64::MAX);
                Ok(1u64 << ep_b.0)
            })
            .unwrap();
        assert_eq!(woken, 2);
        assert_eq!(reactor.run_until_stalled(), 2);
        assert!(!a_done.get());
        assert!(b_done.get());
        assert!(!c_done.get());
        assert_eq!(hub.polls[ep_a.0 as usize].get(), 1, "task_a must NOT be polled");

        // Now deliver on ep_a and ep_c simultaneously.
        hub.push(ep_a, 10, b"aaa");
        hub.push(ep_c, 30, b"ccc");
        let woken2 = reactor
            .wait_for_ready_with(u64::MAX, |mask, _| {
                assert_eq!(mask, (1u64 << 1) | (1u64 << 5) | (1u64 << 6));
                Ok((1u64 << ep_a.0) | (1u64 << ep_c.0))
            })
            .unwrap();
        assert_eq!(woken2, 2);
        assert_eq!(reactor.run_until_stalled(), 2);
        assert!(a_done.get());
        assert!(c_done.get());
        assert!(reactor.is_idle());
        assert_eq!(reactor.watched_ep_mask(), 0);

        // Empty watched mask MUST NOT invoke wait_fn (would pass ep_slot_mask == 0).
        let empty_called = Cell::new(false);
        assert_eq!(
            reactor
                .wait_for_ready_with(u64::MAX, |_, _| {
                    empty_called.set(true);
                    Err(SyscallStatus::InvalidArgument)
                })
                .unwrap(),
            0
        );
        assert!(!empty_called.get());
    }

    #[test]
    fn reactor_run_with_drives_tasks_via_endpoint_wait_until_idle() {
        struct ScriptedHub {
            queues: [MockMsgQueue; 4],
        }
        impl ScriptedHub {
            fn new() -> Self {
                Self {
                    queues: [const { RefCell::new(VecDeque::new()) }; 4],
                }
            }
            fn push(&self, slot: CapSlot, tag: u32, payload: &[u8]) {
                self.queues[slot.0 as usize]
                    .borrow_mut()
                    .push_back((tag, payload.to_vec()));
            }
        }
        impl EndpointPoller for ScriptedHub {
            fn endpoint_recv(&self, slot: CapSlot, _mode: RecvMode, buf: &mut [u8]) -> RecvOutcome {
                if let Some((tag, msg)) = self.queues[slot.0 as usize].borrow_mut().pop_front() {
                    let n = msg.len().min(buf.len());
                    buf[..n].copy_from_slice(&msg[..n]);
                    RecvOutcome::Received { tag, len: n }
                } else {
                    RecvOutcome::WouldBlock
                }
            }
            fn register_waker(&self, slot: CapSlot, waker: &Waker) {
                record_watched_endpoint(slot, waker);
            }
        }

        let hub = ScriptedHub::new();
        let done = Cell::new(0u32);
        let t1 = pin!(async {
            let mut buf = [0u8; 8];
            let (tag, n) = endpoint_recv(&hub, CapSlot(1), &mut buf).await.unwrap();
            assert_eq!(tag, 1);
            assert_eq!(&buf[..n], b"one");
            done.set(done.get() + 1);
        });
        let t2 = pin!(async {
            let mut buf = [0u8; 8];
            let (tag, n) = endpoint_recv(&hub, CapSlot(2), &mut buf).await.unwrap();
            assert_eq!(tag, 2);
            assert_eq!(&buf[..n], b"two");
            done.set(done.get() + 1);
        });

        let mut reactor = Reactor::<4>::new();
        reactor.spawn(t1).unwrap();
        reactor.spawn(t2).unwrap();

        let mut wait_round = 0usize;
        let polls = reactor
            .run_with(|mask, timeout| {
                assert_eq!(timeout, u64::MAX);
                wait_round += 1;
                match wait_round {
                    1 => {
                        assert_eq!(mask, (1u64 << 1) | (1u64 << 2));
                        hub.push(CapSlot(2), 2, b"two");
                        Ok(1u64 << 2)
                    }
                    2 => {
                        assert_eq!(mask, 1u64 << 1);
                        hub.push(CapSlot(1), 1, b"one");
                        Ok(1u64 << 1)
                    }
                    _ => unreachable!("unexpected extra wait round"),
                }
            })
            .unwrap();
        assert_eq!(polls, 4);
        assert_eq!(wait_round, 2);
        assert_eq!(done.get(), 2);
        assert!(reactor.is_idle());
    }

    #[test]
    fn record_watched_endpoint_ignores_invalid_slots_and_foreign_wakers() {
        let foreign_waker = Waker::noop();
        record_watched_endpoint(CapSlot(3), foreign_waker);

        let waker = make_waker(0, 0);
        // Slot >= 64 must be safely ignored without shift overflow.
        record_watched_endpoint(CapSlot(64), &waker);
        record_watched_endpoint(CapSlot(u32::MAX), &waker);
    }

    #[test]
    fn reactor_run_with_exits_immediately_on_would_block_or_unmatched_ready_bits() {
        struct EmptyWatchHub;
        impl EndpointPoller for EmptyWatchHub {
            fn endpoint_recv(
                &self,
                _slot: CapSlot,
                _mode: RecvMode,
                _buf: &mut [u8],
            ) -> RecvOutcome {
                RecvOutcome::WouldBlock
            }
            fn register_waker(&self, slot: CapSlot, waker: &Waker) {
                record_watched_endpoint(slot, waker);
            }
        }

        let hub = EmptyWatchHub;

        // Case 1: wait_fn returns Err(WouldBlock) -> exits immediately after 1 call without spinning!
        {
            let task = pin!(async {
                let mut buf = [0u8; 8];
                let _ = endpoint_recv(&hub, CapSlot(3), &mut buf).await;
            });
            let mut reactor = Reactor::<2>::new();
            reactor.spawn(task).unwrap();
            let mut calls = 0usize;
            let res = reactor.run_with(|mask, timeout| {
                calls += 1;
                assert_eq!(mask, 1u64 << 3);
                assert_eq!(timeout, u64::MAX);
                Err(SyscallStatus::WouldBlock)
            });
            assert_eq!(res, Err(SyscallStatus::WouldBlock));
            assert_eq!(calls, 1);
        }

        // Case 2: wait_fn returns Ok(0) -> exits immediately with Err(InvalidState) after 1 call!
        {
            let task = pin!(async {
                let mut buf = [0u8; 8];
                let _ = endpoint_recv(&hub, CapSlot(3), &mut buf).await;
            });
            let mut reactor = Reactor::<2>::new();
            reactor.spawn(task).unwrap();
            let mut calls = 0usize;
            let res = reactor.run_with(|mask, _| {
                calls += 1;
                assert_eq!(mask, 1u64 << 3);
                Ok(0)
            });
            assert_eq!(res, Err(SyscallStatus::InvalidState));
            assert_eq!(calls, 1);
        }

        // Case 3: wait_fn returns Ok(non-matching bit) -> exits immediately with Err(InvalidState)!
        {
            let task = pin!(async {
                let mut buf = [0u8; 8];
                let _ = endpoint_recv(&hub, CapSlot(3), &mut buf).await;
            });
            let mut reactor = Reactor::<2>::new();
            reactor.spawn(task).unwrap();
            let mut calls = 0usize;
            let res = reactor.run_with(|mask, _| {
                calls += 1;
                assert_eq!(mask, 1u64 << 3);
                Ok(1u64 << 7)
            });
            assert_eq!(res, Err(SyscallStatus::InvalidState));
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn reactor_peer_closed_not_found_terminates_cleanly_in_one_poll_without_spinning() {
        struct PeerClosedHub {
            closed: Cell<bool>,
            polls: Cell<usize>,
        }
        impl EndpointPoller for PeerClosedHub {
            fn endpoint_recv(&self, _slot: CapSlot, _mode: RecvMode, _buf: &mut [u8]) -> RecvOutcome {
                self.polls.set(self.polls.get() + 1);
                if self.closed.get() {
                    RecvOutcome::Error(SyscallStatus::NotFound)
                } else {
                    RecvOutcome::WouldBlock
                }
            }
            fn register_waker(&self, slot: CapSlot, waker: &Waker) {
                record_watched_endpoint(slot, waker);
            }
        }

        let hub = PeerClosedHub {
            closed: Cell::new(false),
            polls: Cell::new(0),
        };
        let ep = CapSlot(1);
        let exited_cleanly = Cell::new(false);

        let task = pin!(async {
            let mut buf = [0u8; 16];
            loop {
                match endpoint_recv(&hub, ep, &mut buf).await {
                    Ok(_) => {}
                    Err(
                        SyscallStatus::NotFound
                        | SyscallStatus::StaleEpoch
                        | SyscallStatus::InvalidCapability,
                    ) => break,
                    Err(other) => panic!("unexpected endpoint_recv error: {:?}", other),
                }
            }
            exited_cleanly.set(true);
        });

        let mut reactor = Reactor::<2>::new();
        reactor.spawn(task).unwrap();

        let mut wait_calls = 0usize;
        let total_polls = reactor
            .run_with(|mask, timeout| {
                wait_calls += 1;
                assert_eq!(
                    wait_calls, 1,
                    "reactor must not re-enter EndpointWait after PeerClosed -> NotFound"
                );
                assert_eq!(mask, 1u64 << ep.0);
                assert_eq!(timeout, u64::MAX);
                hub.closed.set(true);
                Ok(1u64 << ep.0)
            })
            .unwrap();

        assert_eq!(wait_calls, 1);
        assert_eq!(
            total_polls, 2,
            "1 initial park poll + 1 PeerClosed termination poll"
        );
        assert_eq!(hub.polls.get(), 2);
        assert!(exited_cleanly.get());
        assert!(reactor.is_idle());
        assert_eq!(reactor.watched_ep_mask(), 0);
    }
}
