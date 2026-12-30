# ADR-0001: Crate Partition, Linear Frame Ownership, Out-of-Band Slab Recycling, and Memory-Ordering Discipline

**Version:** 0.6.0  
**Status:** Accepted (Normative Architecture Decision Record)  
**Scope:** `halos-kmem` (`FrameAllocator`, `OwnedPhysFrame`, `[FrameMeta; N]`, `OnceInit`, `ClaimOnceStatic`) and `halos-rt` (`ProcessArena`, `ArenaRecycler`) — `HALOS-MEMORY-SPEC-v0_6_0.md §4.2, §4.6`  
**Supersedes:** `docs/v0.5.0/ADR-0001-frame-and-arena-ordering.md`

---

## Context

In HALOS v0.5.0, `ADR-0001` established the memory-ordering, overflow, and pointer-provenance discipline for the flat physical frame bitmap and monotonic `ProcessArena`. The v0.5.0 → v0.6.0 Principal Architect Audit (`AUDIT-BASELINE-v0_5_0.md`) exposed five structural flaws in how those primitives evolved across Milestones M1–M7:

1. **Ring-0 / Ring-3 TCB Inversion:** `FrameAllocator` lived inside the Ring-3 user runtime crate `halos-rt` (`features = ["kernel-frame-alloc"]`), forcing the Ring-0 kernel and `halos-mem` to depend on `halos-rt`, while `src/arch/paging.rs` relied on the external `spin::Once` crate to publish the allocator.
2. **Copyable `PhysFrame(pub u64)` + Release-Elided `free_frame` Checks:** `FrameAllocator::free_frame` guarded `frame.0 < self.frame_count` and `(prev & mask) != 0` with `debug_assert!` only. Because `PhysFrame(pub u64)` was publicly constructible and `Copy`, freeing an out-of-range or duplicated frame in a release build would silently clear a sealed phantom tail bit (`>= frame_count`), breaking `alloc_frame`'s bounds-check-free invariant and handing out non-existent physical RAM.
3. **Dynamic `[FrameMeta; N]` Ownership-Transfer Ordering:** Lifting `MAX_PHYS_FRAMES = 65_536` and `MAX_PT_FRAMES = 64` introduces a boot-sized `[halos_kmem::FrameMeta; N]` array in `PHYS_MAP_BASE` whose intrusive `next_frame`, `owner_tag`, and `state` fields (plus the 4 KiB frame's `PHYS_MAP_BASE` bytes) are mutated by successive frame owners. Under `Relaxed`-only bitmap CAS/clear, a frame freed on Core A and immediately claimed on Core B lacks a Rust memory-model happens-before edge over `FrameMeta[idx]`.
4. **In-Band Intrusive Freelist Corruption in `ArenaRecycler`:** `halos-rt::ArenaRecycler` wrote freelist `next` offsets directly into freed user payload memory (`block_ptr.cast::<usize>()`) and only checked `prev_head == offset` on `dealloc_raw` — allowing `free(a); free(b); free(a)` infinite cycles and allowing a use-after-free payload write to corrupt the freelist head.
5. **Unsound-Prone `SingleThreadStatic::get_mut`:** `halos-rt` exposed `unsafe fn get_mut(&self) -> &mut T` (`#[allow(clippy::mut_from_ref)]`), permitting silent aliasing `&mut T` UB if called re-entrantly or across helper functions.

This v0.6.0 revision retains the proven mathematical foundations of v0.5.0 (sealed phantom tails, overflow-checked `align_up`, strict pointer provenance) while locking six normative decisions that close every gap above by construction.

---

## Decision 1: Extract `#![no_std]` Zero-Dependency `halos-kmem` from Ring-3 `halos-rt`

`FrameAllocator`, `OwnedPhysFrame`, `PhysFrameId`, `FrameMeta`, `FrameState`, `OnceInit<T>`, `ClaimOnceStatic<T>`, and `align_up` are extracted into a dedicated, zero-external-crate **`halos-kmem`** crate:

- **Strict TCB Directionality:** Ring-0 crates (`halos`, `halos-mem`, `halos-ipc`, `halos-cap`) depend on `halos-kmem` and **never** import `halos-rt`. Conversely, Ring-3 `halos-rt` contains exclusively user-space primitives (`ProcessArena`, `ArenaRecycler`, `StartRecord`/`auxv` shims, `Reactor`, syscall wrappers) and re-exports `ClaimOnceStatic<T>` and `align_up` from `halos-kmem` (or `halos-abi`).
- **Purging `spin::Once`:** `halos-kmem::OnceInit<T>` provides a hand-rolled 3-state atomic cell (`UNINIT = 0`, `RUNNING = 1`, `READY = 2` on `AtomicU8`) storing `UnsafeCell<MaybeUninit<T>>`. The initializer writes `T` and commits `state.store(READY, Ordering::Release)`; readers check `state.load(Ordering::Acquire) == READY`, eliminating `spin` and `lazy_static` from Ring 0.

---

## Decision 2: Linear `OwnedPhysFrame` & Unconditional Release-Mode Assertions

Physical frame coordinates (`PhysFrameId`) are separated at the type level from physical frame ownership (`OwnedPhysFrame`):

```rust
/// Copyable read-only frame coordinate (`phys_addr = id.0 * 4096`).
/// Cannot be passed to `FrameAllocator::free_frame`.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct PhysFrameId(pub u64);

/// Move-only linear ownership token for an allocated 4 KiB physical frame.
/// Private inner field; NOT `Copy` and NOT `Clone`.
#[must_use = "OwnedPhysFrame is a linear resource; pass to free_frame or store in an owning table"]
#[repr(transparent)]
#[derive(Eq, PartialEq, Debug)]
pub struct OwnedPhysFrame(u64);
```

1. **Private Minting:** `OwnedPhysFrame` has a module-private `u64` field inside `halos-kmem` and is minted only by `FrameAllocator::alloc_frame_from` (or reconstructed strictly inside `halos-kmem`'s intrusive list drain `drain_frame_chain` when tearing down an `X86PageTableRoot` or `RegionBacking::Ram`). Arbitrary callers cannot forge or duplicate an `OwnedPhysFrame`.
2. **Unconditional Release-Mode Policing (`assert!`, never `debug_assert!`):** With the phantom tail of `bitmap[last]` sealed to `1` at construction, `alloc_frame_from` continues to require **zero** hot-path `idx < frame_count` checks (the proof from v0.5.0 Decision 3 holds verbatim *provided the tail stays sealed*). To guarantee the tail can never be unsealed in production builds, `free_frame` enforces **unconditional release-mode `assert!`** checks:

```rust
pub fn free_frame(&self, frame: OwnedPhysFrame, expected: FrameState) {
    let idx = frame.0 as usize;
    core::mem::forget(frame); // Consumed linearly here
    assert!(
        idx < self.frame_count,
        "halos-kmem: out-of-bounds frame free ({idx} >= {})",
        self.frame_count
    );
    assert!(
        matches!(
            expected,
            FrameState::PageTable | FrameState::UserRam | FrameState::IpcBulk | FrameState::TraceRing
        ),
        "halos-kmem: illegal free_frame expected state {expected:?} (Reserved/Free/DmaPinned/IoQueuePool/VmmResetQuarantined must unpin or never free)"
    );

    let meta = &self.meta[idx];
    meta.next_frame.store(FRAME_LIST_END, Ordering::Relaxed);
    meta.owner_tag.store(0, Ordering::Relaxed);
    let prev_state = meta.state.swap(FrameState::Free as u8, Ordering::Relaxed);
    assert_eq!(
        prev_state, expected as u8,
        "halos-kmem: frame {idx} state mismatch on free (was {prev_state}, expected {expected:?})"
    );

    let mask = 1u64 << (idx % 64);
    // `Release` publishes all prior `FrameMeta[idx]` and `PHYS_MAP_BASE` stores before clearing the bit!
    let prev_word = self.bitmap[idx / 64].fetch_and(!mask, Ordering::Release);
    assert!(
        (prev_word & mask) != 0,
        "halos-kmem: double free of physical frame {idx}"
    );
}
```

---

## Decision 3: Two-Edge Memory Ordering for Dynamic `[FrameMeta; N]` & `ProcessArena`

### 3.1 Boot Publication Edge (`Release` / `Acquire`)
During single-threaded BSP `init_phys_memory`, the kernel carves `bitmap: &'static [AtomicU64]` and `meta: &'static [FrameMeta]` in `PHYS_MAP_BASE`, initializes `FrameMeta[0..frame_count]`, marks reserved/module/metadata frames `FrameState::Reserved`, and seals the phantom tail bits of `bitmap[frame_count / 64]` with `Ordering::Relaxed`. Publishing `&'static FrameAllocator` through `OnceInit::init` issues a **`Release` store** paired with every core's **`Acquire` load** (and the AP SIPI startup barrier), guaranteeing global visibility of both the sealed bitmap tail and initial `[FrameMeta; N]` state before any AP calls `alloc_frame`.

### 3.2 Steady-State `FrameAllocator` Handoff Edge (`Release` Free → `Acquire` Claim)
In v0.5.0, `FrameAllocator` carried no per-frame metadata, so `Relaxed` RMW sufficed for disjointness by per-word modification order alone. In v0.6.0, freeing frame `idx` and subsequently reallocating `idx` on another core transfers exclusive ownership of **two non-bitmap memory locations**:
1. `FrameMeta[idx]` (`next_frame`, `owner_tag`, `state`), and
2. The 4 KiB physical page accessed via `PHYS_MAP_BASE + idx * 4096`.

Therefore:
- `free_frame` clears ` bitmap[word]` with **`Ordering::Release`** (`fetch_and(!mask, Ordering::Release)`).
- `alloc_frame_from` claims a bit with **`compare_exchange_weak(word, word | mask, Ordering::Acquire, Ordering::Relaxed)`**, then transitions `meta[idx].state` from `Free` to the requested `FrameState`.

Under the Rust/C++20 atomic memory model (verified directly under `loom`), the `Release` clear synchronizes-with the `Acquire` CAS on that bit in the word's release sequence, establishing a strict **happens-before** edge from all prior `PHYS_MAP_BASE` and `FrameMeta[idx]` accesses by the previous owner to the new owner. On x86_64 TSO, `LOCK AND` and `LOCK CMPXCHG` already enforce full barrier semantics, so upgrading `Relaxed` → `Release`/`Acquire` incurs **zero additional instructions and zero cycle overhead**.

### 3.3 `ProcessArena` Retains `Ordering::Relaxed` + Strict Provenance + Checked Alignment
Inside a single process's `ProcessArena`, the bump cursor never rewinds and never recycles memory:
- `bump.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)` remains optimal and sound because no data is published through `bump`.
- `align_up(addr: usize, align: usize) -> Option<usize>` uses `checked_add(align - 1)` so near-`usize::MAX` requests return `None` → null rather than wrapping to `0x0`.
- `ProcessArena` stores `base: *mut u8` and computes every allocation via `self.base.wrapping_add(aligned_offset)`, preserving strict Miri pointer provenance. Zero-size layouts (`size == 0`) return `core::ptr::without_provenance_mut(layout.align())` without advancing `bump`.

---

## Decision 4: Out-of-Band `u64` Bitmap Slab `ArenaRecycler` (`halos-rt`)

To eliminate all allocator metadata from user-accessible heap blocks while preserving $O(1)$ deterministic recycling for long-running Ring-3 services (`sentinel-logic`, `vfs-svc`, `trace-svc`, `HalosRune`), `halos-rt::ArenaRecycler` replaces intrusive freelists with an **out-of-band `u64` bitmap slab architecture**:

1. **Segregated Size Classes (`16 ..= 4096` B) + Oversized Bump Fallback:** Retains the 9 power-of-two size classes (`16, 32, 64, 128, 256, 512, 1024, 2048, 4096` bytes). Allocations `> 4096` bytes fall back to monotonic bump carving inside `[base, base + len)`.
2. **Out-of-Band `SlabDesc` Metadata Table:** At initialization over `[base, base + len)`, `ArenaRecycler` reserves a fixed out-of-band `SlabDesc` array at the start of the region (below `payload_base`, never handed out to callers):
   ```rust
   struct SlabDesc {
       /// Byte offset from `payload_base` to this slab's contiguous `slot_count * class_size` run.
       run_offset: u32,
       /// Occupancy bitmap: `0` = free slot, `1` = allocated (or permanently sealed tail bit!).
       /// `occupied == u64::MAX` means zero free slots remain in this slab.
       occupied: u64,
       /// Next partial slab index in `partial_heads[class_idx]` (`u16::MAX` = none).
       next_partial: u16,
       class_idx: u8,
       slot_count: u8, // `1..=64`; bits `slot_count..64` in `occupied` are sealed to `1` at slab init!
   }
   ```
3. **Allocation (`alloc_raw`):** Acquires `SpinGuard` (`Acquire`/`Release`), inspects `partial_heads[class_idx]` (or carves a fresh `16 KiB` / `64-slot` slab from `bump_offset` with tail bits `slot_count..64` sealed to `1`), selects `slot = slab.occupied.trailing_ones()`, sets `slab.occupied |= 1u64 << slot` (popping from `partial_heads` if `occupied == u64::MAX`), and returns `self.payload_base.add(slab.run_offset as usize + slot as usize * class_size)`. **Zero bytes are ever read from freed payload memory.**
4. **Deallocation (`dealloc_raw`):** Maps `offset = ptr.addr().checked_sub(payload_base.addr())` via a direct chunk-to-slab index table `chunk_to_slab[offset / SLAB_QUANTUM]`, verifies `slab.class_idx == expected_class_idx`, verifies `(offset - slab.run_offset) % class_size == 0`, computes `slot`, and executes an **unconditional release-mode assertion**:
   ```rust
   let mask = 1u64 << slot;
   assert!(
       (slab.occupied & mask) != 0,
       "ArenaRecycler: double-free or unallocated pointer free at offset {offset:#x}"
   );
   let was_full = slab.occupied == u64::MAX;
   slab.occupied &= !mask;
   if was_full {
       slab.next_partial = state.partial_heads[class_idx];
       state.partial_heads[class_idx] = slab_idx;
   }
   ```
   Every double-free (`free(a); free(a)` and arbitrary `free(a); free(b); free(a)` patterns), cross-class free, or interior-pointer free deterministically aborts the buggy process (`panic = "abort"`), and overwriting a freed payload block cannot corrupt `SlabDesc`.

---

## Decision 5: Safe `ClaimOnceStatic<T>::claim()` Replaces `SingleThreadStatic::get_mut`

`SingleThreadStatic<T>` and `#[allow(clippy::mut_from_ref)]` are deleted across the workspace and replaced by **`halos_kmem::ClaimOnceStatic<T>`** (re-exported by `halos-rt`):

```rust
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

pub struct ClaimOnceStatic<T> {
    claimed: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: `claimed.swap(true, Ordering::Acquire)` transitions `false -> true` at most
// once across all threads/contexts, granting unique `'static` mutable ownership to
// the single winning caller. `T: Send` ensures safe cross-core transfer if claimed on APs.
unsafe impl<T: Send> Sync for ClaimOnceStatic<T> {}

impl<T> ClaimOnceStatic<T> {
    #[inline]
    pub const fn new(value: T) -> Self {
        Self {
            claimed: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Safely claim exclusive `&'static mut T` access at most once.
    /// Returns `None` on any subsequent or re-entrant call — zero `unsafe` at call sites!
    #[inline]
    pub fn claim(&'static self) -> Option<&'static mut T> {
        if !self.claimed.swap(true, Ordering::Acquire) {
            // SAFETY: Guaranteed unique across the entire lifetime of `'static`.
            Some(unsafe { &mut *self.value.get() })
        } else {
            None
        }
    }

    #[inline]
    pub fn claim_or_abort(&'static self) -> &'static mut T {
        self.claim().expect("ClaimOnceStatic claimed more than once")
    }
}
```

Aliasing `&mut T` references from static storage become unrepresentable in safe Rust across every service, driver, and runtime shim.

---

## Verification Gates (`halos-kmem` & `halos-rt`)

1. **`audit_tcb.sh` Gate:** Fails CI if `cargo tree -p halos --edges normal` contains any crate outside the workspace Ring-0 set or contains `halos-rt`, `spin`, `lazy_static`, or `x86_64`.
2. **Miri Strict-Provenance Gate (`-Zmiri-strict-provenance`):** Runs multi-threaded `FrameAllocator`, `ProcessArena`, `ArenaRecycler` (10,000-cycle churn + out-of-band corruption resistance), and `ClaimOnceStatic` suites.
3. **Loom Model-Checking Gate (`--cfg loom`):** Exhaustively checks (a) `OnceInit<FrameAllocator>` tail-seal + `FrameMeta` publication across threads and (b) `free_frame` (`Release`) → `alloc_frame_from` (`Acquire`) non-atomic `FrameMeta` handoff freedom from data races.
4. **Release-Mode Negative Panic Tests:** Verifies under `--release` that double-freeing an `ArenaRecycler` block (`free(a); free(b); free(a)`), double-claiming `ClaimOnceStatic`, or passing a mismatched `FrameState` to `free_frame` deterministically panics/aborts rather than silently corrupting state.
