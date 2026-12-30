//! Allocator integration: process-local `GlobalAlloc` shim and explicit
//! per-region allocation (HALOS-MEMORY-SPEC v0.5.0 §5, ADR-0001 Decision 2).

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::arena::ProcessArena;

/// Process-local arena published once at startup via [`init_process_arena`].
///
/// Publication uses `Ordering::Release` on store and `Ordering::Acquire` on
/// load so that the arena's initial state (`base`, `bump`, `end`) is visible
/// before any allocation proceeds (ADR-0001 Decision 2).
static PROCESS_ARENA: AtomicPtr<ProcessArena> = AtomicPtr::new(core::ptr::null_mut());

/// Error returned when [`init_process_arena`] is invoked more than once in the
/// same process.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ArenaAlreadyInitialized;

/// Publish the single process-local [`ProcessArena`] backing [`ArenaGlobal`].
///
/// Must be called once by `halos-rt` entry glue (from the validated
/// `StartRecord` or stackful auxv heap bounds) before any global allocation
/// occurs. Uses `Ordering::Release` on the winning CAS to pair with the
/// `Ordering::Acquire` load in [`process_arena`] (ADR-0001 Decision 2).
///
/// Returns `Err(ArenaAlreadyInitialized)` if the process arena was already
/// published.
pub fn init_process_arena(arena: &'static ProcessArena) -> Result<(), ArenaAlreadyInitialized> {
    let ptr = core::ptr::from_ref::<ProcessArena>(arena).cast_mut();
    PROCESS_ARENA
        .compare_exchange(
            core::ptr::null_mut(),
            ptr,
            Ordering::Release,
            Ordering::Relaxed,
        )
        .map(|_| ())
        .map_err(|_| ArenaAlreadyInitialized)
}

/// Return the published process-local [`ProcessArena`], or `None` if
/// [`init_process_arena`] has not yet been called.
#[inline]
pub fn process_arena() -> Option<&'static ProcessArena> {
    let ptr = PROCESS_ARENA.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        // SAFETY: `init_process_arena` only publishes non-null pointers derived
        // from `&'static ProcessArena` with `Release` ordering, synchronized
        // with this `Acquire` load.
        Some(unsafe { &*ptr })
    }
}

/// Process-local `#[global_allocator]` shim backed by the [`ProcessArena`]
/// published through [`init_process_arena`] (HALOS-MEMORY §5).
///
/// `dealloc` is an intentional no-op under HALOS's region-lifecycle model:
/// memory is reclaimed in bulk when the process's region expires.
#[derive(Copy, Clone, Debug, Default)]
pub struct ArenaGlobal;

// SAFETY: `ArenaGlobal` delegates strictly to the lock-free `ProcessArena`
// published via `init_process_arena`, which hands out disjoint aligned regions
// derived from the process heap's provenance-carrying base pointer, and treats
// `dealloc` as a region-lifecycle no-op.
unsafe impl GlobalAlloc for ArenaGlobal {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match process_arena() {
            Some(arena) => arena.alloc_raw(layout),
            None => core::ptr::null_mut(),
        }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        match process_arena() {
            Some(arena) => arena.alloc_zeroed(layout),
            None => core::ptr::null_mut(),
        }
    }

    #[inline]
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // Intentional no-op: memory expires with its owning region.
    }
}

/// Error returned when an explicit per-region allocation cannot be satisfied
/// (HALOS-MEMORY §5, §9.8).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RegionAllocError;

mod sealed {
    pub trait Sealed {}
}

/// Safe, sealed per-region allocation trait (HALOS-MEMORY §5).
///
/// Provides explicit non-default region allocation on stable Rust without
/// requiring nightly `allocator_api`. Zero-sized layouts succeed without
/// consuming arena bytes and return an aligned dangling slice pointer.
/// Because the trait is sealed to HALOS region allocators whose `deallocate`
/// is an intentional no-op, all methods on this trait are safe.
pub trait RegionAlloc: sealed::Sealed {
    /// Allocate a byte slice satisfying `layout`.
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, RegionAllocError>;

    /// Allocate a zero-initialized byte slice satisfying `layout`.
    fn allocate_zeroed(&self, layout: Layout) -> Result<NonNull<[u8]>, RegionAllocError>;

    /// Release a previously allocated block (intentional no-op under HALOS
    /// region-lifecycle semantics; memory expires with its region).
    fn deallocate(&self, ptr: NonNull<u8>, layout: Layout);
}

/// Construct an aligned dangling zero-length slice pointer for zero-sized
/// allocations without fabricating provenance or consuming arena capacity.
#[inline]
fn dangling_aligned_slice(layout: Layout) -> NonNull<[u8]> {
    let ptr = core::ptr::without_provenance_mut::<u8>(layout.align());
    // SAFETY: `Layout::align` is guaranteed to be a non-zero power of two.
    let nn = unsafe { NonNull::new_unchecked(ptr) };
    NonNull::slice_from_raw_parts(nn, 0)
}

/// Explicit per-region allocator adapter wrapping a borrowed [`ProcessArena`]
/// (HALOS-MEMORY §5).
///
/// Implements [`RegionAlloc`] unconditionally on stable Rust, and additionally
/// implements `core::alloc::Allocator` when the optional `allocator-api` Cargo
/// feature is enabled.
#[derive(Copy, Clone)]
pub struct ArenaAllocator<'a> {
    pub arena: &'a ProcessArena,
}

impl<'a> ArenaAllocator<'a> {
    /// Wrap `arena` for explicit per-region allocation.
    #[inline]
    pub const fn new(arena: &'a ProcessArena) -> Self {
        Self { arena }
    }
}

impl sealed::Sealed for ArenaAllocator<'_> {}

impl RegionAlloc for ArenaAllocator<'_> {
    #[inline]
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, RegionAllocError> {
        if layout.size() == 0 {
            return Ok(dangling_aligned_slice(layout));
        }
        let ptr = self.arena.alloc_raw(layout);
        let nn = NonNull::new(ptr).ok_or(RegionAllocError)?;
        Ok(NonNull::slice_from_raw_parts(nn, layout.size()))
    }

    #[inline]
    fn allocate_zeroed(&self, layout: Layout) -> Result<NonNull<[u8]>, RegionAllocError> {
        if layout.size() == 0 {
            return Ok(dangling_aligned_slice(layout));
        }
        let ptr = self.arena.alloc_zeroed(layout);
        let nn = NonNull::new(ptr).ok_or(RegionAllocError)?;
        Ok(NonNull::slice_from_raw_parts(nn, layout.size()))
    }

    #[inline]
    fn deallocate(&self, _ptr: NonNull<u8>, _layout: Layout) {
        // Intentional no-op: memory is reclaimed when the owning region expires.
    }
}

// SAFETY: `ArenaAllocator` delegates directly to the lock-free `ProcessArena`
// via `RegionAlloc`, which obeys all `core::alloc::Allocator` alignment,
// disjointness, and zeroed-memory invariants.
#[cfg(feature = "allocator-api")]
unsafe impl core::alloc::Allocator for ArenaAllocator<'_> {
    #[inline]
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, core::alloc::AllocError> {
        <Self as RegionAlloc>::allocate(self, layout).map_err(|_| core::alloc::AllocError)
    }

    #[inline]
    fn allocate_zeroed(&self, layout: Layout) -> Result<NonNull<[u8]>, core::alloc::AllocError> {
        <Self as RegionAlloc>::allocate_zeroed(self, layout).map_err(|_| core::alloc::AllocError)
    }

    #[inline]
    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        <Self as RegionAlloc>::deallocate(self, ptr, layout);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::UnsafeCell;
    use std::sync::OnceLock;
    use std::vec;

    /// Static aligned backing buffer for `ArenaGlobal` tests (zero heap leaks
    /// under Miri).
    #[repr(align(64))]
    struct StaticBacking<const N: usize>(UnsafeCell<[u8; N]>);

    // SAFETY: Only accessed through the single `ProcessArena` created once in
    // `arena_global_lifecycle_and_alloc`.
    unsafe impl<const N: usize> Sync for StaticBacking<N> {}

    /// Single sequenced test covering the global `PROCESS_ARENA` lifecycle:
    /// uninitialized -> init -> duplicate-init error -> alloc / `alloc_zeroed` /
    /// dealloc -> OOM. Keeping all `ArenaGlobal` assertions in one test avoids
    /// parallel test races on the process-global `AtomicPtr`.
    #[test]
    fn arena_global_lifecycle_and_alloc() {
        static BACKING: StaticBacking<512> = StaticBacking(UnsafeCell::new([0xCCu8; 512]));
        static ARENA: OnceLock<ProcessArena> = OnceLock::new();

        // 1. Before initialization: `process_arena()` is None and GlobalAlloc returns null.
        assert!(process_arena().is_none());
        let l16 = Layout::from_size_align(16, 16).unwrap();
        // SAFETY: Valid non-zero layout; uninitialized `ArenaGlobal` returns null.
        assert!(unsafe { ArenaGlobal.alloc(l16) }.is_null());
        // SAFETY: Valid non-zero layout; uninitialized `ArenaGlobal` returns null.
        assert!(unsafe { ArenaGlobal.alloc_zeroed(l16) }.is_null());

        // 2. Publish arena once with Release/Acquire.
        let arena: &'static ProcessArena =
            ARENA.get_or_init(|| ProcessArena::new(BACKING.0.get().cast::<u8>(), 512));
        assert_eq!(init_process_arena(arena), Ok(()));
        assert!(process_arena().is_some());

        // 3. Second initialization is rejected cleanly.
        assert_eq!(init_process_arena(arena), Err(ArenaAlreadyInitialized));

        // 4. Direct GlobalAlloc::alloc returns aligned, writable memory.
        // SAFETY: Valid non-zero layout backed by `ARENA`.
        let p1 = unsafe { ArenaGlobal.alloc(Layout::from_size_align(32, 16).unwrap()) };
        assert!(!p1.is_null());
        assert_eq!(p1.addr() % 16, 0);
        // SAFETY: `p1` owns 32 writable bytes exclusively.
        unsafe { core::ptr::write_bytes(p1, 0x5A, 32) };
        for off in 0..32 {
            // SAFETY: `off < 32` is within `p1`.
            let byte_ptr = unsafe { p1.add(off) };
            // SAFETY: `byte_ptr` was initialized above.
            assert_eq!(unsafe { *byte_ptr }, 0x5A);
        }

        // 5. GlobalAlloc::alloc_zeroed clears dirty 0xCC backing bytes.
        // SAFETY: Valid non-zero layout backed by `ARENA`.
        let p2 = unsafe { ArenaGlobal.alloc_zeroed(Layout::from_size_align(64, 32).unwrap()) };
        assert!(!p2.is_null());
        assert_eq!(p2.addr() % 32, 0);
        for off in 0..64 {
            // SAFETY: `off < 64` is within `p2`.
            let byte_ptr = unsafe { p2.add(off) };
            // SAFETY: `byte_ptr` was zero-initialized by `alloc_zeroed`.
            assert_eq!(unsafe { *byte_ptr }, 0);
        }

        // 6. dealloc is a safe no-op that preserves bump monotonicity.
        let used_before = arena.used_bytes();
        // SAFETY: `p1` was allocated from `ArenaGlobal` with this layout.
        unsafe { ArenaGlobal.dealloc(p1, Layout::from_size_align(32, 16).unwrap()) };
        assert_eq!(arena.used_bytes(), used_before);

        // 7. Request larger than remaining space yields null (OOM).
        // SAFETY: Valid non-zero layout; OOM returns null cleanly.
        let huge = unsafe { ArenaGlobal.alloc(Layout::from_size_align(1024, 8).unwrap()) };
        assert!(huge.is_null());
    }

    #[test]
    fn arena_allocator_zst_returns_aligned_dangling_even_when_exhausted() {
        let mut backing = vec![0u8; 32];
        let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
        let alloc = ArenaAllocator::new(&arena);

        // ZST before exhaustion: consumes 0 bytes, returns properly aligned dangling ptr.
        for align in [1usize, 2, 8, 16, 64, 4096] {
            let zst = Layout::from_size_align(0, align).unwrap();
            let block = alloc.allocate(zst).expect("ZST allocate must succeed");
            assert_eq!(block.len(), 0);
            assert_eq!(block.as_ptr().cast::<u8>().addr() % align, 0);

            let zst_zero = alloc
                .allocate_zeroed(zst)
                .expect("ZST allocate_zeroed must succeed");
            assert_eq!(zst_zero.len(), 0);
            assert_eq!(zst_zero.as_ptr().cast::<u8>().addr() % align, 0);

            alloc.deallocate(block.cast::<u8>(), zst);
        }
        assert_eq!(arena.used_bytes(), 0, "ZST allocations must not move bump");

        // Exhaust the arena completely.
        let full = alloc
            .allocate(Layout::from_size_align(32, 1).unwrap())
            .expect("full backing allocation");
        assert_eq!(full.len(), 32);
        assert_eq!(arena.remaining_bytes(), 0);

        // Non-zero allocation now fails with RegionAllocError.
        assert_eq!(
            alloc.allocate(Layout::from_size_align(1, 1).unwrap()),
            Err(RegionAllocError)
        );

        // ZST allocation STILL succeeds even on an exhausted arena!
        let zst_exhausted = alloc
            .allocate(Layout::from_size_align(0, 64).unwrap())
            .expect("ZST must not OOM on exhausted arena");
        assert_eq!(zst_exhausted.len(), 0);
        assert_eq!(zst_exhausted.as_ptr().cast::<u8>().addr() % 64, 0);
    }

    #[test]
    fn arena_allocator_alloc_and_zeroed_non_zst() {
        let mut backing = vec![0xFFu8; 256];
        let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
        let alloc = ArenaAllocator::new(&arena);

        let layout = Layout::from_size_align(48, 16).unwrap();
        let block = alloc.allocate_zeroed(layout).expect("zeroed block");
        assert_eq!(block.len(), 48);
        let ptr = block.as_ptr().cast::<u8>();
        assert_eq!(ptr.addr() % 16, 0);
        for i in 0..48 {
            // SAFETY: `i < 48` lies inside the allocated block.
            let byte_ptr = unsafe { ptr.add(i) };
            // SAFETY: `byte_ptr` was zero-initialized by `allocate_zeroed`.
            assert_eq!(unsafe { *byte_ptr }, 0);
        }
        alloc.deallocate(block.cast::<u8>(), layout);
    }

    #[cfg(feature = "allocator-api")]
    #[test]
    fn arena_allocator_core_allocator_api_integration() {
        use core::alloc::Allocator;

        let mut backing = vec![0xEEu8; 256];
        let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
        let alloc = ArenaAllocator::new(&arena);

        let zst = Allocator::allocate(&alloc, Layout::from_size_align(0, 32).unwrap()).unwrap();
        assert_eq!(zst.len(), 0);
        assert_eq!(zst.as_ptr().cast::<u8>().addr() % 32, 0);

        let buf =
            Allocator::allocate_zeroed(&alloc, Layout::from_size_align(32, 16).unwrap()).unwrap();
        assert_eq!(buf.len(), 32);
        let ptr = buf.as_ptr().cast::<u8>();
        for i in 0..32 {
            assert_eq!(unsafe { *ptr.add(i) }, 0);
        }
        unsafe { Allocator::deallocate(&alloc, buf.cast::<u8>(), Layout::from_size_align(32, 16).unwrap()) };
    }
}
