//! Minimal `#![no_std]` cooperative single-threaded reactor (EXEC-MODEL-SPEC
//! v0.5.0 §5.2 & §5.5).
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

/// Result of a single receive attempt on an IPC endpoint (SENTINEL §5.3.1,
/// EXEC-MODEL §5.5).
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

/// Abstract IPC endpoint receive substrate (EXEC-MODEL §5.5).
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
/// [`EndpointPoller`] trampoline (EXEC-MODEL §5.5).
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
/// using [`RecvMode::NonBlocking`] polls (EXEC-MODEL §5.5).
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
        debug_assert!(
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
/// (EXEC-MODEL §5.5).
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
/// (EXEC-MODEL §5.2).
///
/// Holds up to `MAX_TASKS` pinned futures without heap allocation. Newly
/// spawned tasks are marked ready immediately so the first poll executes their
/// proactive state-0 work until their first suspension point (EXEC-MODEL §4.3).
pub struct Reactor<'a, const MAX_TASKS: usize> {
    slots: [Option<Pin<&'a mut (dyn Future<Output = ()> + 'a)>>; MAX_TASKS],
    ready: [bool; MAX_TASKS],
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
            bank: claim_wake_bank(),
        }
    }

    /// Spawn a pinned stackless future into the first free slot.
    ///
    /// Marks the task ready immediately for its proactive initial poll
    /// (EXEC-MODEL §4.3). Returns [`ReactorError::CapacityExceeded`] if all
    /// `MAX_TASKS` slots are occupied.
    pub fn spawn(
        &mut self,
        future: Pin<&'a mut (dyn Future<Output = ()> + 'a)>,
    ) -> Result<TaskId, ReactorError> {
        for i in 0..MAX_TASKS {
            if self.slots[i].is_none() {
                self.slots[i] = Some(future);
                self.ready[i] = true;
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
            true
        } else {
            false
        }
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
            // Clear readiness before polling so a synchronous self-wake inside
            // `Future::poll` is retained for the next pass.
            self.ready[i] = false;

            let Some(fut) = self.slots[i].as_mut() else {
                continue;
            };

            let waker = make_waker(self.bank, i);
            let mut cx = Context::from_waker(&waker);
            polled += 1;
            if fut.as_mut().poll(&mut cx).is_ready() {
                self.slots[i] = None;
                self.ready[i] = false;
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
}
