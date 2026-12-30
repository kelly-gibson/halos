//! Zero-dependency Ring-0 synchronization primitives (`ADR-0001 §1, §5`).
//!
//! - [`OnceInit<T>`]: 3-state atomic one-time publication cell (`UNINIT ->
//!   RUNNING -> READY`) replacing `spin::Once` with a strict `Release`/`Acquire`
//!   publication edge.
//! - [`ClaimOnceStatic<T>`]: safe single-claim `&'static mut T` static storage
//!   replacing `SingleThreadStatic::get_mut` (`#[allow(clippy::mut_from_ref)]`).

#[cfg(not(loom))]
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
#[cfg(not(loom))]
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
#[cfg(loom)]
use loom::cell::UnsafeCell;
#[cfg(loom)]
use loom::sync::atomic::{AtomicBool, AtomicU8, Ordering};

const STATE_UNINIT: u8 = 0;
const STATE_RUNNING: u8 = 1;
const STATE_READY: u8 = 2;

/// Hand-rolled `#![no_std]` one-time initialization cell replacing `spin::Once`
/// (`ADR-0001 §1, §3.1`).
///
/// The winning initializer transitions `UNINIT -> RUNNING`, writes `T`, and
/// publishes `READY` with `Ordering::Release`. Readers observe `READY` with
/// `Ordering::Acquire`, establishing a happens-before edge for both `T` and any
/// pointed-to boot structures (such as `FrameAllocator`'s sealed bitmap tail
/// and `[FrameMeta; N]`).
pub struct OnceInit<T> {
    state: AtomicU8,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: `OnceInit<T>` publishes a single immutable `&T` across threads via a
// `Release`/`Acquire` edge after exclusive initialization completes.
unsafe impl<T: Send + Sync> Sync for OnceInit<T> {}
// SAFETY: Moving an owned `OnceInit<T>` transfers ownership of its `T` (if initialized).
unsafe impl<T: Send> Send for OnceInit<T> {}

/// Resets `OnceInit` back to `STATE_UNINIT` if the initializer closure panics
/// on unwind-enabled test hosts so other threads do not spin forever.
struct InitPanicGuard<'a> {
    state: &'a AtomicU8,
    disarmed: bool,
}

impl Drop for InitPanicGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            self.state.store(STATE_UNINIT, Ordering::Release);
        }
    }
}

impl<T> OnceInit<T> {
    /// Construct an uninitialized [`OnceInit`] cell in a `const` context.
    #[cfg(not(loom))]
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(STATE_UNINIT),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Construct an uninitialized [`OnceInit`] cell under `cfg(loom)`.
    #[cfg(loom)]
    #[inline]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(STATE_UNINIT),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    #[inline]
    unsafe fn write_value(&self, val: T) {
        #[cfg(not(loom))]
        {
            let ptr = self.value.get();
            // SAFETY: Caller won `STATE_UNINIT -> STATE_RUNNING`, granting
            // exclusive write access to `self.value` before `STATE_READY`.
            let slot = unsafe { &mut *ptr };
            slot.write(val);
        }
        #[cfg(loom)]
        self.value.with_mut(|ptr| {
            // SAFETY: Caller won `STATE_UNINIT -> STATE_RUNNING`, granting
            // exclusive write access to `self.value`.
            let slot = unsafe { &mut *ptr };
            slot.write(val);
        });
    }

    #[inline]
    unsafe fn assume_init_ref(&self) -> &T {
        #[cfg(not(loom))]
        {
            let ptr = self.value.get();
            // SAFETY: `STATE_READY` has been observed with `Ordering::Acquire`
            // and `self.value` is never mutated after publication.
            let slot = unsafe { &*ptr };
            // SAFETY: `self.value` was initialized prior to publishing `STATE_READY`.
            unsafe { slot.assume_init_ref() }
        }
        #[cfg(loom)]
        self.value.with(|ptr| {
            // SAFETY: `STATE_READY` has been observed with `Ordering::Acquire`.
            let slot = unsafe { &*ptr };
            // SAFETY: `self.value` was initialized prior to publishing `STATE_READY`.
            unsafe { slot.assume_init_ref() }
        })
    }

    /// Returns `true` if the value has been fully initialized and published.
    #[inline]
    pub fn is_initialized(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_READY
    }

    /// Return a shared reference to the initialized value, or `None` if not yet
    /// published.
    #[inline]
    pub fn get(&self) -> Option<&T> {
        if self.state.load(Ordering::Acquire) == STATE_READY {
            // SAFETY: `STATE_READY` was published with `Ordering::Release` after
            // `value` was fully written, and `value` is never mutated again.
            Some(unsafe { self.assume_init_ref() })
        } else {
            None
        }
    }

    /// Initialize the cell at most once using `f` and return a shared reference
    /// to the published value.
    ///
    /// Concurrent callers racing with initialization spin until the winning
    /// initializer publishes `STATE_READY` with `Ordering::Release`.
    pub fn init(&self, f: impl FnOnce() -> T) -> &T {
        if let Some(v) = self.get() {
            return v;
        }
        loop {
            match self.state.compare_exchange(
                STATE_UNINIT,
                STATE_RUNNING,
                Ordering::Acquire,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let mut guard = InitPanicGuard {
                        state: &self.state,
                        disarmed: false,
                    };
                    let val = f();
                    // SAFETY: We won the `UNINIT -> RUNNING` transition, so we
                    // have exclusive access to `self.value` until we store `READY`.
                    unsafe {
                        self.write_value(val);
                    }
                    guard.disarmed = true;
                    self.state.store(STATE_READY, Ordering::Release);
                    // SAFETY: Value was just initialized and will never be mutated again.
                    return unsafe { self.assume_init_ref() };
                }
                Err(STATE_READY) => {
                    // SAFETY: `Acquire` failure load synchronized with the
                    // initializer's `Release` store of `STATE_READY`.
                    return unsafe { self.assume_init_ref() };
                }
                Err(_) => {
                    #[cfg(not(loom))]
                    core::hint::spin_loop();
                    #[cfg(loom)]
                    loom::thread::yield_now();
                }
            }
        }
    }

    /// Attempt to publish `value` if uninitialized.
    ///
    /// Returns `Ok(&T)` if this caller initialized the cell, or `Err(value)` if
    /// another caller has already started or completed initialization.
    pub fn try_init(&self, value: T) -> Result<&T, T> {
        if self
            .state
            .compare_exchange(
                STATE_UNINIT,
                STATE_RUNNING,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return Err(value);
        }
        // SAFETY: Exclusive write access won via `UNINIT -> RUNNING`.
        unsafe {
            self.write_value(value);
        }
        self.state.store(STATE_READY, Ordering::Release);
        // SAFETY: Value is now immutably initialized for the lifetime of `self`.
        Ok(unsafe { self.assume_init_ref() })
    }
}

impl<T> Default for OnceInit<T> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for OnceInit<T> {
    fn drop(&mut self) {
        #[cfg(not(loom))]
        if *self.state.get_mut() == STATE_READY {
            // SAFETY: `&mut self` guarantees exclusive access and `STATE_READY`
            // guarantees `value` was initialized.
            unsafe {
                self.value.get_mut().assume_init_drop();
            }
        }
        #[cfg(loom)]
        if self.state.with_mut(|s| *s == STATE_READY) {
            self.value.with_mut(|ptr| {
                // SAFETY: `&mut self` guarantees exclusive access during `Drop`.
                let slot = unsafe { &mut *ptr };
                // SAFETY: `STATE_READY` guarantees `self.value` was initialized.
                unsafe {
                    slot.assume_init_drop();
                }
            });
        }
    }
}

/// Safe single-claim static mutable storage replacing `SingleThreadStatic`
/// (`ADR-0001 §5`).
///
/// `claim()` atomically flips `claimed` from `false` to `true` at most once
/// across the lifetime of `'static`, making aliasing `&mut T` references
/// structurally unrepresentable in safe Rust.
pub struct ClaimOnceStatic<T> {
    claimed: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: `claimed.swap(true, Ordering::Acquire)` transitions `false -> true`
// at most once across all threads/contexts, granting unique `'static` mutable
// ownership to the single winning caller. `T: Send` ensures safe cross-core
// transfer if claimed on APs.
unsafe impl<T: Send> Sync for ClaimOnceStatic<T> {}

/// Zero-cost move-only handle granting exclusive `&'static mut T` ownership
/// obtained from [`ClaimOnceStatic::claim`] without triggering
/// `clippy::mut_from_ref`.
#[repr(transparent)]
#[derive(Debug)]
pub struct ClaimedStatic<T: 'static>(&'static mut T);

impl<T: 'static> ClaimedStatic<T> {
    /// Unwrap this handle into the underlying unique `&'static mut T`.
    #[inline]
    pub fn into_mut(self) -> &'static mut T {
        self.0
    }
}

impl<T: 'static> Deref for ClaimedStatic<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.0
    }
}

impl<T: 'static> DerefMut for ClaimedStatic<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0
    }
}

impl<T: 'static> ClaimOnceStatic<T> {
    /// Construct a new unclaimed static storage cell in a `const` context.
    #[cfg(not(loom))]
    #[inline]
    pub const fn new(value: T) -> Self {
        Self {
            claimed: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Construct a new unclaimed cell under `cfg(loom)`.
    #[cfg(loom)]
    #[inline]
    pub fn new(value: T) -> Self {
        Self {
            claimed: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Returns `true` if exclusive ownership has already been claimed.
    #[inline]
    pub fn is_claimed(&self) -> bool {
        self.claimed.load(Ordering::Relaxed)
    }

    /// Safely claim exclusive ownership of the static `T` at most once.
    ///
    /// Returns `None` on any subsequent or re-entrant call — zero `unsafe` at
    /// call sites and zero `#[allow(clippy::mut_from_ref)]` suppressions!
    #[inline]
    pub fn claim(&'static self) -> Option<ClaimedStatic<T>> {
        if self.claimed.swap(true, Ordering::Acquire) {
            None
        } else {
            // SAFETY: Guaranteed unique across the entire lifetime of `'static`.
            #[cfg(not(loom))]
            let r = unsafe { &mut *self.value.get() };
            #[cfg(loom)]
            let r = self.value.with_mut(|ptr| {
                // SAFETY: Guaranteed unique across the entire lifetime of `'static`.
                unsafe { &mut *ptr }
            });
            Some(ClaimedStatic(r))
        }
    }

    /// Claim exclusive ownership of the static `T`, panicking/aborting if
    /// already claimed.
    #[inline]
    pub fn claim_or_abort(&'static self) -> ClaimedStatic<T> {
        let Some(claimed) = self.claim() else {
            panic!("ClaimOnceStatic claimed more than once");
        };
        claimed
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::vec::Vec;

    #[test]
    fn once_init_publishes_once_across_threads() {
        let cell = Arc::new(OnceInit::<usize>::new());
        let calls = Arc::new(AtomicUsize::new(0));

        assert!(!cell.is_initialized());
        assert_eq!(cell.get(), None);

        let mut handles = Vec::new();
        for tid in 0..4usize {
            let cell = Arc::clone(&cell);
            let calls = Arc::clone(&calls);
            handles.push(thread::spawn(move || {
                *cell.init(|| {
                    calls.fetch_add(1, Ordering::Relaxed);
                    100 + tid
                })
            }));
        }

        let results: Vec<usize> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(cell.is_initialized());
        assert!(results.iter().all(|&v| v == results[0]));
        assert_eq!(cell.get(), Some(&results[0]));
    }

    #[test]
    fn once_init_try_init_rejects_second_publisher_and_drops_cleanly() {
        let cell = OnceInit::<std::boxed::Box<u64>>::new();
        let r = cell.try_init(std::boxed::Box::new(42)).unwrap();
        assert_eq!(**r, 42);
        let err = cell.try_init(std::boxed::Box::new(99)).unwrap_err();
        assert_eq!(*err, 99);
        assert_eq!(cell.get().map(|b| **b), Some(42));
    }

    #[test]
    fn claim_once_static_grants_unique_mut_once() {
        static CELL: ClaimOnceStatic<[u64; 4]> = ClaimOnceStatic::new([1, 2, 3, 4]);
        assert!(!CELL.is_claimed());
        let first = CELL.claim().expect("first claim must succeed").into_mut();
        assert!(CELL.is_claimed());
        first[0] = 99;
        assert_eq!(first, &[99, 2, 3, 4]);
        assert!(CELL.claim().is_none(), "second claim must return None");
    }

    #[test]
    fn claim_once_static_multithreaded_single_winner() {
        static CONTENDED: ClaimOnceStatic<u64> = ClaimOnceStatic::new(0);
        let wins = AtomicUsize::new(0);
        thread::scope(|s| {
            for tid in 0..4u64 {
                let wins_ref = &wins;
                s.spawn(move || {
                    if let Some(mut slot) = CONTENDED.claim() {
                        *slot = tid + 1;
                        wins_ref.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });
        assert_eq!(wins.load(Ordering::SeqCst), 1);
    }

    #[test]
    #[should_panic(expected = "ClaimOnceStatic claimed more than once")]
    fn claim_once_static_double_claim_aborts_even_in_release() {
        static ABORT_CELL: ClaimOnceStatic<u32> = ClaimOnceStatic::new(7);
        let _first = ABORT_CELL.claim_or_abort();
        let _second = ABORT_CELL.claim_or_abort();
    }
}
