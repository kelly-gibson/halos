//! Statically verified flat continuations ([`PodContinuation`]) and returning
//! stackless poll dispatch (`EXEC-MODEL-SPEC v0.6.0 §4.1–§4.3`, `ARCH-QA-LOG QA-018 §1–§2`).
//!
//! Stackless HALOS processes (`HalosNative + Stackless`) store all cross-await
//! state in a flat, zero-padding `#[repr(C)]` struct deriving [`PodContinuation`].
//! On every poll:
//! 1. One-time per-epoch [`StartContext`] and [`ProcessArena`] initialization runs
//!    once on the first poll of an epoch and persists across intra-epoch `Ready`
//!    polls without re-reading [`StartRecord`].
//! 2. [`PodContinuation::validate_bytes`] runs on the raw `*const u8` slice
//!    **before** forming `&mut S`, eliminating UB on adversarial rehydrated bytes.
//! 3. `poll_step` returns [`PollDisposition`] cleanly, unwinding `CorePollStack`
//!    before `OpSelector::PollPark` or `OpSelector::ProcessExit`.

use core::cell::UnsafeCell;
use core::mem::{align_of, size_of};
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

use halos_abi::{
    CapSlot, Epoch, HandleKind, MAX_START_HANDLES, PollKind, StartHandle, StartRecord, VirtAddr,
};
use halos_hash::Hasher;
use halos_kmem::OnceInit;

use crate::arena::ProcessArena;
use crate::entry::{StartRecordError, ValidatedStartRecord, parse_start_record};

/// Domain-separation context string for compile-time [`PodContinuation::SCHEMA_HASH`]
/// computation (`EXEC-MODEL-SPEC v0.6.0 §4.1`, `ARCH-QA-LOG QA-018 §1`).
pub const POD_SCHEMA_HASH_CONTEXT: &str = "HALOS-v0.6.0-NATIVE-FRAME-SCHEMA-v2";

/// Statically verified flat continuation record (`EXEC-MODEL-SPEC §4.1`, `QA-018 §1`).
///
/// # Safety
/// Must be derived exclusively via `#[derive(PodContinuation)]` (or implemented
/// by `halos-rt` for primitive scalar types and fixed arrays `[T; N]`), guaranteeing:
/// 1. Deterministic `#[repr(C)]` layout with zero implicit padding bytes.
/// 2. No references, raw pointers, `NonNull`, heap handles, or non-POD fields.
/// 3. [`Self::validate_bytes`] returns `true` **only** when `bytes` has length
///    `size_of::<Self>()` and represents a valid, inhabited bit pattern of `Self`.
///
/// # Compile-Time Rejections
///
/// Implicit padding is rejected at compile time:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Copy, Clone, halos_rt::PodContinuation)]
/// struct ImplicitPad { a: u8, b: u64 }
/// ```
///
/// Raw pointers and references are rejected at compile time:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Copy, Clone, halos_rt::PodContinuation)]
/// struct HasPtr { p: *const u8 }
/// ```
///
/// Missing `#[repr(C)]` is rejected at compile time:
/// ```compile_fail
/// #[derive(Copy, Clone, halos_rt::PodContinuation)]
/// struct NoReprC { a: u64 }
/// ```
///
/// `#[repr(C, packed)]` is rejected at compile time:
/// ```compile_fail
/// #[repr(C, packed)]
/// #[derive(Copy, Clone, halos_rt::PodContinuation)]
/// struct Packed { a: u8, b: u64 }
/// ```
///
/// Generic parameters are rejected at compile time:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Copy, Clone, halos_rt::PodContinuation)]
/// struct Generic<T: Copy + 'static> { a: T }
/// ```
///
/// Enums are rejected at compile time:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Copy, Clone, halos_rt::PodContinuation)]
/// enum NotAStruct { A = 0 }
/// ```
///
/// Empty structs are rejected at compile time:
/// ```compile_fail
/// #[repr(C)]
/// #[derive(Copy, Clone, halos_rt::PodContinuation)]
/// struct Empty {}
/// ```
///
/// Alignment exceeding 16 bytes is rejected at compile time:
/// ```compile_fail
/// #[repr(C, align(32))]
/// #[derive(Copy, Clone, halos_rt::PodContinuation)]
/// struct OverAligned { a: [u8; 32] }
/// ```
pub unsafe trait PodContinuation: Copy + Sized + 'static {
    /// Compile-time BLAKE3 schema digest embedded in `.note.halos` (`0x4841_0002`)
    /// and verified via constant-time `ct_eq_32` on rehydration.
    const SCHEMA_HASH: [u8; 32];

    /// Initial logical state discriminant passed to Ring 0 on cold start.
    const INITIAL_STATE: u32 = 0;

    /// Validate that `bytes` has length `size_of::<Self>()` and contains only
    /// inhabited bit patterns for every field (e.g., `bool` bytes in `0..=1`).
    fn validate_bytes(bytes: &[u8]) -> bool;
}

const fn usize_to_u32_le(v: usize) -> [u8; 4] {
    assert!(v <= u32::MAX as usize, "value exceeds u32::MAX");
    let le = v.to_le_bytes();
    [le[0], le[1], le[2], le[3]]
}

const fn prim_schema_hash(name: &str, size: usize, align: usize) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(POD_SCHEMA_HASH_CONTEXT);
    h.update(b"prim:");
    h.update(name.as_bytes());
    h.update(&usize_to_u32_le(size));
    h.update(&usize_to_u32_le(align));
    h.finalize()
}

macro_rules! impl_pod_int {
    ($($ty:ty => $name:literal),+ $(,)?) => {
        $(
            // SAFETY: Fixed-width integer types have no invalid bit patterns,
            // no padding bytes, no pointers, and are `Copy + Sized + 'static`.
            unsafe impl PodContinuation for $ty {
                const SCHEMA_HASH: [u8; 32] =
                    prim_schema_hash($name, size_of::<$ty>(), align_of::<$ty>());

                #[inline]
                fn validate_bytes(bytes: &[u8]) -> bool {
                    bytes.len() == size_of::<$ty>()
                }
            }
        )+
    };
}

impl_pod_int!(
    u8 => "u8",
    u16 => "u16",
    u32 => "u32",
    u64 => "u64",
    u128 => "u128",
    usize => "usize",
    i8 => "i8",
    i16 => "i16",
    i32 => "i32",
    i64 => "i64",
    i128 => "i128",
    isize => "isize",
);

// SAFETY: `bool` is 1 byte with no padding; `validate_bytes` strictly requires
// `bytes.len() == 1 && bytes[0] <= 1`, rejecting all uninhabited bit patterns
// before any `&mut bool` reference is formed.
unsafe impl PodContinuation for bool {
    const SCHEMA_HASH: [u8; 32] = prim_schema_hash("bool", size_of::<bool>(), align_of::<bool>());

    #[inline]
    fn validate_bytes(bytes: &[u8]) -> bool {
        bytes.len() == 1 && bytes[0] <= 1
    }
}

// SAFETY: Fixed-size arrays `[T; N]` are tightly packed with stride `size_of::<T>()`
// and zero inter-element padding when `T: PodContinuation`. `validate_bytes` checks
// total byte length and validates every element slice in order.
unsafe impl<T: PodContinuation, const N: usize> PodContinuation for [T; N] {
    const SCHEMA_HASH: [u8; 32] = {
        let mut h = Hasher::new_derive_key(POD_SCHEMA_HASH_CONTEXT);
        h.update(b"array:");
        h.update(&(N as u64).to_le_bytes());
        h.update(&usize_to_u32_le(size_of::<[T; N]>()));
        h.update(&usize_to_u32_le(align_of::<[T; N]>()));
        h.update(&T::SCHEMA_HASH);
        h.finalize()
    };

    #[inline]
    fn validate_bytes(bytes: &[u8]) -> bool {
        if bytes.len() != size_of::<[T; N]>() {
            return false;
        }
        let elem_sz = size_of::<T>();
        if elem_sz == 0 {
            return true;
        }
        let mut i = 0usize;
        while i < N {
            let start = i * elem_sz;
            if !T::validate_bytes(&bytes[start..start + elem_sz]) {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Owned, validated per-epoch startup context initialized once on the first
/// poll of a stackless epoch (`EXEC-MODEL-SPEC v0.6.0 §4.1–§4.3`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct StartContext {
    heap_start: VirtAddr,
    heap_len: usize,
    rehydrated_from_epoch: Option<Epoch>,
    handles: [StartHandle; MAX_START_HANDLES],
    handle_count: usize,
}

impl StartContext {
    /// Snapshot a validated [`ValidatedStartRecord`] into an owned `'static` [`StartContext`].
    pub fn from_validated(validated: &ValidatedStartRecord<'_>) -> Self {
        let mut handles = [StartHandle::EMPTY; MAX_START_HANDLES];
        let src = validated.handles();
        handles[..src.len()].copy_from_slice(src);
        Self {
            heap_start: validated.heap_start(),
            heap_len: validated.heap_len(),
            rehydrated_from_epoch: validated.rehydrated_from_epoch(),
            handles,
            handle_count: src.len(),
        }
    }

    /// Parse and snapshot a raw [`StartRecord`] v2.
    pub fn from_start_record(record: &StartRecord) -> Result<Self, StartRecordError> {
        let validated = parse_start_record(record)?;
        Ok(Self::from_validated(&validated))
    }

    /// Base virtual address of the process's usable heap arena.
    #[inline]
    pub const fn heap_start(&self) -> VirtAddr {
        self.heap_start
    }

    /// Total usable byte capacity of the process's heap arena.
    #[inline]
    pub const fn heap_len(&self) -> usize {
        self.heap_len
    }

    /// Exclusive end virtual address (`heap_start + heap_len`).
    #[inline]
    pub const fn heap_end(&self) -> VirtAddr {
        VirtAddr(self.heap_start.0 + self.heap_len)
    }

    /// Prior process epoch if this epoch was rehydrated from a captured frame,
    /// or `None` on cold start.
    #[inline]
    pub const fn rehydrated_from_epoch(&self) -> Option<Epoch> {
        self.rehydrated_from_epoch
    }

    /// Active slice of constructor-installed initial handles.
    #[inline]
    pub fn handles(&self) -> &[StartHandle] {
        let n = self.handle_count.min(MAX_START_HANDLES);
        &self.handles[..n]
    }

    /// Iterate over all initial `CSpace` slots of a given [`HandleKind`].
    #[inline]
    pub fn handles_of_kind(&self, kind: HandleKind) -> impl Iterator<Item = CapSlot> + '_ {
        self.handles()
            .iter()
            .filter(move |h| h.kind == kind)
            .map(|h| CapSlot(h.slot))
    }

    /// Return the `nth` (0-indexed) initial handle matching `kind`.
    #[inline]
    pub fn find_handle(&self, kind: HandleKind, nth: usize) -> Option<CapSlot> {
        self.handles_of_kind(kind).nth(nth)
    }

    /// Return the first initial IPC endpoint handle, if any.
    #[inline]
    pub fn first_endpoint(&self) -> Option<CapSlot> {
        self.find_handle(HandleKind::Endpoint, 0)
    }
}

pub use halos_abi::{PollDisposition, PollInput};

/// Canonical returning step function signature for `HalosNative + Stackless` binaries.
pub type PollStepFn<S> = fn(ctx: &StartContext, state: &mut S, input: PollInput) -> PollDisposition;

/// Contract failure detected by [`EpochRuntime`] prior to invoking user `poll_step`
/// (traps via `ud2` in Ring 3 before forming any invalid reference).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum PollDispatchError {
    /// `start_record_ptr` was null, misaligned, or failed `StartRecord` v2 validation.
    InvalidStartRecord,
    /// `frame_ptr` was null or misaligned for `S`.
    InvalidFramePointer,
    /// `S::validate_bytes` returned `false` (uninhabited bit pattern).
    InvalidFrameBytes,
    /// High 32 bits of `RDX` did not decode to a valid [`PollKind`].
    InvalidPollKind,
    /// `PollKind::Rehydrated` arrived without a non-zero `StartRecord.rehydrated_from_epoch`.
    MissingRehydratedEpoch,
}

/// Per-epoch stackless runtime state holding one-time [`StartContext`] and
/// [`ProcessArena`] (`EXEC-MODEL-SPEC §4.2–§4.3`).
pub struct EpochRuntime {
    ctx: OnceInit<StartContext>,
    arena: OnceInit<ProcessArena>,
    first_poll_completed: AtomicBool,
}

impl Default for EpochRuntime {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl EpochRuntime {
    /// Construct an uninitialized per-epoch runtime cell in `const` `.bss`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            ctx: OnceInit::new(),
            arena: OnceInit::new(),
            first_poll_completed: AtomicBool::new(false),
        }
    }

    /// Access the initialized [`StartContext`], if the first poll has run.
    #[inline]
    pub fn context(&self) -> Option<&StartContext> {
        self.ctx.get()
    }

    /// Access the initialized [`ProcessArena`], if the first poll has run.
    #[inline]
    pub fn arena(&self) -> Option<&ProcessArena> {
        self.arena.get()
    }

    /// Current monotonic `arena_bump_off` recorded in `exec::FrameMeta` on `PollPark`.
    #[inline]
    pub fn arena_bump_off(&self) -> u32 {
        self.arena
            .get()
            .map_or(0, |a| u32::try_from(a.used_bytes()).unwrap_or(u32::MAX))
    }

    /// Ring-3 production poll dispatcher called by `halos_entry_stackless!`.
    ///
    /// On the first poll of an epoch, parses `start_record_ptr` once, initializes
    /// the mapped [`ProcessArena`], and publishes it via [`crate::init_process_arena`].
    /// On subsequent intra-epoch polls, `start_record_ptr` is never dereferenced
    /// and the arena bump cursor persists monotonically.
    ///
    /// # Safety
    /// - On the first poll of an epoch, `start_record_ptr` must be null (returns
    ///   `Err(InvalidStartRecord)`) or point to a valid, readable [`StartRecord`]
    ///   whose `[heap_start, heap_start + heap_len)` range is exclusively mapped
    ///   writable for the epoch.
    /// - `frame_ptr` must be null (returns `Err(InvalidFramePointer)`) or point
    ///   to `size_of::<S>()` exclusively accessible, initialized bytes aligned
    ///   to `align_of::<S>()`.
    pub unsafe fn dispatch_ring3<S: PodContinuation>(
        &'static self,
        start_record_ptr: *const StartRecord,
        frame_ptr: *mut u8,
        packed_rdx: u64,
        ready_ep_mask: u64,
        poll_step: PollStepFn<S>,
    ) -> Result<(PollDisposition, u32), PollDispatchError> {
        if self.ctx.get().is_none() {
            // SAFETY: Caller guarantees `start_record_ptr` is null or points to
            // a valid `StartRecord` with exclusively mapped heap on first poll.
            let (ctx, arena) = unsafe { parse_start_and_mapped_arena(start_record_ptr) }?;
            let published_arena = self.arena.init(|| arena);
            let _already_init = crate::alloc::init_process_arena(published_arena);
            let _ = self.ctx.init(|| ctx);
        }
        // SAFETY: `self.ctx` is initialized above and caller upholds `frame_ptr` invariants.
        unsafe { self.dispatch_initialized(frame_ptr, packed_rdx, ready_ep_mask, poll_step) }
    }

    /// Host- and Miri-testable poll dispatcher accepting an explicit provenance-carrying
    /// `arena_base` pointer instead of mapping virtual addresses via `with_exposed_provenance_mut`.
    ///
    /// On the first poll of an epoch (`self.ctx.get().is_none()`), validates
    /// `start_record_ptr` and initializes the epoch's [`ProcessArena`] over
    /// `[arena_base, arena_base + start_record.heap_len)`. On subsequent polls
    /// within the same epoch, neither `start_record_ptr` nor `arena_base` is touched.
    ///
    /// # Safety
    /// - On the first poll of an epoch, `start_record_ptr` must be null (returns
    ///   `Err(InvalidStartRecord)`) or point to a valid [`StartRecord`], and
    ///   `arena_base` must point to an exclusively owned writable buffer of at
    ///   least `start_record.heap_len` bytes that outlives `self`.
    /// - `frame_ptr` must be null (returns `Err(InvalidFramePointer)`) or point
    ///   to `size_of::<S>()` exclusively accessible, initialized bytes aligned
    ///   to `align_of::<S>()`.
    pub unsafe fn dispatch_with_arena_ptr<S: PodContinuation>(
        &self,
        start_record_ptr: *const StartRecord,
        arena_base: *mut u8,
        frame_ptr: *mut u8,
        packed_rdx: u64,
        ready_ep_mask: u64,
        poll_step: PollStepFn<S>,
    ) -> Result<(PollDisposition, u32), PollDispatchError> {
        if self.ctx.get().is_none() {
            // SAFETY: Caller guarantees `start_record_ptr` is null or valid on first poll.
            let validated = unsafe { validate_start_ptr(start_record_ptr) }?;
            let ctx = StartContext::from_validated(&validated);
            // SAFETY: Caller guarantees `arena_base` owns at least `heap_len` writable bytes.
            let arena = unsafe { validated.init_arena_from_ptr(arena_base) }
                .map_err(|_| PollDispatchError::InvalidStartRecord)?;
            let _ = self.arena.init(|| arena);
            let _ = self.ctx.init(|| ctx);
        }
        // SAFETY: `self.ctx` is initialized above and caller upholds `frame_ptr` invariants.
        unsafe { self.dispatch_initialized(frame_ptr, packed_rdx, ready_ep_mask, poll_step) }
    }

    unsafe fn dispatch_initialized<S: PodContinuation>(
        &self,
        frame_ptr: *mut u8,
        packed_rdx: u64,
        ready_ep_mask: u64,
        poll_step: PollStepFn<S>,
    ) -> Result<(PollDisposition, u32), PollDispatchError> {
        let ctx = self
            .ctx
            .get()
            .ok_or(PollDispatchError::InvalidStartRecord)?;
        let (kind, resume_state) =
            PollKind::unpack_rdx(packed_rdx).ok_or(PollDispatchError::InvalidPollKind)?;
        let first_done = self.first_poll_completed.load(Ordering::Acquire);
        let input = if first_done {
            match kind {
                PollKind::Ready => PollInput::Ready {
                    resume_state,
                    ready_ep_mask,
                },
                PollKind::Initial | PollKind::Rehydrated => {
                    return Err(PollDispatchError::InvalidPollKind);
                }
            }
        } else {
            match (ctx.rehydrated_from_epoch(), kind) {
                (None, PollKind::Initial) => PollInput::Initial,
                (Some(prior_epoch), PollKind::Rehydrated) => PollInput::Rehydrated {
                    resume_state,
                    prior_epoch,
                    ready_ep_mask,
                },
                (None, PollKind::Rehydrated) => {
                    return Err(PollDispatchError::MissingRehydratedEpoch);
                }
                _ => return Err(PollDispatchError::InvalidPollKind),
            }
        };

        if frame_ptr.is_null() || !frame_ptr.addr().is_multiple_of(align_of::<S>()) {
            return Err(PollDispatchError::InvalidFramePointer);
        }

        // Validate bit-pattern soundness on the raw byte slice BEFORE forming `&mut S`
        // (eliminating UB on adversarial rehydrated bytes such as `bool == 2`).
        let bytes_valid = {
            // SAFETY: Caller guarantees `frame_ptr` points to `size_of::<S>()`
            // initialized, exclusively accessible bytes.
            let raw_bytes =
                unsafe { core::slice::from_raw_parts(frame_ptr.cast_const(), size_of::<S>()) };
            S::validate_bytes(raw_bytes)
        };
        if !bytes_valid {
            return Err(PollDispatchError::InvalidFrameBytes);
        }

        if !first_done {
            self.first_poll_completed.store(true, Ordering::Release);
        }

        // SAFETY: `frame_ptr` is non-null, properly aligned for `S`, exclusively
        // accessible for the duration of `poll_step`, and `S::validate_bytes`
        // confirmed an inhabited bit pattern for `S` (and `raw_bytes` was already
        // dropped before creating this mutable reference).
        let state = unsafe { &mut *frame_ptr.cast::<S>() };
        let disp = poll_step(ctx, state, input);
        let bump_off = self.arena_bump_off();
        Ok((disp, bump_off))
    }
}

unsafe fn validate_start_ptr<'a>(
    ptr: *const StartRecord,
) -> Result<ValidatedStartRecord<'a>, PollDispatchError> {
    if ptr.is_null() || !ptr.addr().is_multiple_of(align_of::<StartRecord>()) {
        return Err(PollDispatchError::InvalidStartRecord);
    }
    // SAFETY: Caller guarantees `ptr` points to a valid `StartRecord` on the
    // first poll of an epoch.
    let rec = unsafe { &*ptr };
    parse_start_record(rec).map_err(|_| PollDispatchError::InvalidStartRecord)
}

unsafe fn parse_start_and_mapped_arena(
    ptr: *const StartRecord,
) -> Result<(StartContext, ProcessArena), PollDispatchError> {
    // SAFETY: Caller guarantees `ptr` is null or points to a valid `StartRecord`.
    let validated = unsafe { validate_start_ptr(ptr) }?;
    let ctx = StartContext::from_validated(&validated);
    // SAFETY: Ring-3 constructor mapped `[heap_start, heap_start + heap_len)`
    // writable and exclusive for this process epoch.
    let arena = unsafe { validated.init_arena_mapped() };
    Ok((ctx, arena))
}

/// SMP-safe, non-reentrant, poll-scoped static cell for returning stackless
/// `poll_step` actors (`ARCH-QA-LOG QA-021 §1b`).
///
/// Unlike [`halos_kmem::ClaimOnceStatic`] (which permanently claims `&'static mut T`
/// for diverging stackful `fn main() -> !` services), `PollScopedStatic<T>` lends
/// `&mut T` strictly for the duration of one `poll_step` via an RAII
/// [`PollScopedGuard`]. `try_borrow` acquires with `Ordering::Acquire` and `Drop`
/// releases with `Ordering::Release`, establishing a sound cross-core happens-before
/// edge across `Core A PollPark` -> `Core B PollInput::Ready` while failing closed
/// on re-entrant borrows without `debug_assert!`.
pub struct PollScopedStatic<T> {
    in_use: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: `PollScopedStatic<T>` enforces exclusive access via the `in_use`
// Acquire/Release atomic guard so at most one `&mut T` can exist at any instant.
unsafe impl<T: Send> Sync for PollScopedStatic<T> {}

/// RAII exclusive borrow guard returned by [`PollScopedStatic::try_borrow`].
pub struct PollScopedGuard<'a, T> {
    cell: &'a PollScopedStatic<T>,
}

impl<T> PollScopedStatic<T> {
    /// Construct a new `PollScopedStatic` in `const` `.bss` storage.
    #[inline]
    pub const fn new(value: T) -> Self {
        Self {
            in_use: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Acquire exclusive mutable access for the current poll step, returning
    /// `None` if already borrowed (fail-closed against re-entrancy).
    #[inline]
    pub fn try_borrow(&self) -> Option<PollScopedGuard<'_, T>> {
        self.in_use
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| PollScopedGuard { cell: self })
    }
}

impl<T> Deref for PollScopedGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        // SAFETY: `self.cell.in_use` was atomically transitioned `false -> true`
        // with `Acquire` ordering and remains `true` until `Drop`.
        unsafe { &*self.cell.value.get() }
    }
}

impl<T> DerefMut for PollScopedGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: `self.cell.in_use` guarantees unique mutable access for the
        // lifetime of this guard.
        unsafe { &mut *self.cell.value.get() }
    }
}

impl<T> Drop for PollScopedGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.cell.in_use.store(false, Ordering::Release);
    }
}
