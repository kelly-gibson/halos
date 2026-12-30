# HALOS Memory Management

## Core Structures and v0.5.0 ABI for the Region-Oriented Memory Lifecycle

**Version:** 0.5.0 (Predevelopment Draft)
**Status:** Research-Grade Draft
**Supersedes:** HALOS-MEMORY-SPEC v0.2.0
**Depends on:** SENTINEL-SPEC v0.5.0 (architecture, shared ABI types, the manifest and its three-arm `ProgramAbi`, the constructor primitive, the `ResourceBudget`), EXEC-MODEL-SPEC v0.5.0 (the execution model these structures back — the single authority on suspension, resume, recovery, and the Rune substrate), HALOS Memory Lifecycle System — Design Overview v0.5.0 (principles).
**Audience:** Kernel engineers implementing the memory subsystem, and reviewers evaluating its soundness against the canonical architecture.

⸻

## 0. What Changed in v0.5.0

v0.2.0 made System V AMD64 ELF the near-term primary execution model: a process was *stackful* by default, owning a contiguous guard-bounded stack, and the stackless `Frame` model was demoted to a forward target. v0.5.0 **re-inverts that priority** to match the corpus-wide v0.5.0 alignment (SENTINEL §0), and it does so without changing the shape of the two-way execution discriminant:

1. **The stackless model is the near-term primary path again.** A process is, by default, a state machine whose live-across-suspension state is a single position-independent `Frame` in its arena, and the only stacks it touches are the per-scheduler running stacks reused across processes. What changed since v0.1.0 — which also made stackless primary — is that the stackless `Frame` now has **two producers**, not one: rustc coroutine lowering (for `ProgramAbi::HalosNative`) and the `#[sentinelproc]` Rune macro (for `ProgramAbi::HalosRune(Stackless)`). Both emit the same `Frame`/note shape, so the memory subsystem serves both with one abstraction.
2. **The stackful machinery is retained and exercised near-term, not dormant.** A process can still be *stackful*, owning a persistent guard-bounded stack — and that path is live in the near term, because `ProgramAbi::HalosRune(Stackful)` runs a plain Rune program on the VM atop exactly such a stack. The `ProcessStack` type and the per-process-stack construction path remain in force.
3. **System V AMD64 ELF is demoted to a far-forward target.** Its parse/construct path is retained in full (segments at fixed VAs, the System V initial process image, TLS, the brk heap) but the toolchain that produces such images is not built in-house yet, so the arm is dormant. The persistent-stack memory machinery it used is the same machinery the stackful Rune flavour now exercises, so nothing about it is untested.
4. **`ExecModel` stays a two-way `Stackful` XOR `Stackless` enum.** The manifest's richer three-arm `ProgramAbi` (SENTINEL §5.4) collapses onto this two-way discriminant at the memory layer: the two stackless arms map to `ExecModel::Stackless`, the two stackful arms to `ExecModel::Stackful`. The memory subsystem never sees the `ProgramAbi`/`RuneMode` distinction; it sees only which kind of continuation a process holds.

Two consequences of the corpus alignment touch this document directly. First, `FrameHeader.poll_entry` now has a **producer-dependent referent**: native code for `HalosNative`, a Runestick resume thunk for `HalosRune(Stackless)`. The memory subsystem is indifferent to this, because it treats the `Frame` body as opaque and interprets only the header (§4.6). Second, a stackless process has no stack image to receive its startup handoff on, so the constructor writes a **`StartRecord`** at the base of the arena; its layout is fixed in §7.

The full list of reconciliations against prior versions is in §13. The execution-model semantics these structures back — how a process suspends, resumes, cold-starts, and is recovered, and how the Rune VM is hosted — are owned by EXEC-MODEL-SPEC v0.5.0 and not restated here.

⸻

## 1. Purpose and Scope

This document specifies the core data structures and the v0.5.0 Application Binary Interface (ABI) of the HALOS memory subsystem: the kernel-resident machinery that turns a validated manifest into a live process address space and reclaims it deterministically at end of life.

The memory subsystem is **kernel-resident mechanism**. It holds no supervision policy, parses no binary formats, and makes no decision about *whether* or *why* a process should exist. It implements exactly one structural responsibility on behalf of the rest of the system — building an address space from a validated manifest, and tearing it down — which is the memory-side realisation of the constructor primitive defined in SENTINEL §5.3. Everything in this document sits beneath that primitive.

This revision is normative with respect to the *shape* of the core types, the *guarantees* the kernel makes about memory, and the *invariants* that must hold. It is intentionally non-prescriptive about the exact page-table format, the physical layout of the frame bitmap, the precise bit encoding of capability tokens, and the register-save mechanics of suspension (owned by the scheduler subsystem), all of which are flagged as implementation latitude or as out-of-subsystem.

⸻

## 2. Design Principles

The memory subsystem inherits the system's separation of mechanism and policy and adds six principles specific to memory.

**Memory is owned, not allocated.** Every byte lives inside a *region* that belongs to exactly one lifecycle domain. Allocation never escapes its region, and a region never outlives its owning process generation. There is no global heap and no ambient allocation authority.

**Memory expires; it is not freed.** Reclamation happens in bulk at lifecycle boundaries — process termination or restart — by discarding whole regions. No correctness property depends on fine-grained deallocation. Individual `free` is not part of v0.5.0.

**Contiguity is a virtual property only.** Regions are contiguous in virtual address space. The physical frames backing them need not be contiguous, because the page mapper assembles scattered frames into a contiguous virtual range. This decouples the frame allocator from any fragmentation concern and is the single largest simplification in the subsystem.

**Safety is structural, not procedural.** W^X is expressed as an enum with no representable write-and-execute state. Isolation is expressed as region ownership the hardware enforces. Temporal validity is expressed as an epoch tag the kernel compares in constant time. None of these is a runtime check bolted onto a permissive substrate; each is a property of the type surface.

**Execution shape is explicit and dual.** A process is either *stackless* (its surviving state is a `Frame` in the arena) or *stackful* (it owns a per-process contiguous stack). The choice is recorded in the `ExecModel` enum (§4.8); a process that is neither, or both, is unrepresentable. In v0.5.0 the stackless model is the near-term primary path, with two producers, and the stackful model is exercised near-term by the stackful Rune flavour and held far-forward for System V ELF (§4.6). The two models share the region machinery beneath them and diverge only in what holds their suspended continuation.

**No external crates in the trusted base.** Bitflags, allocator helpers, and collection types used inside the kernel are hand-rolled against `core` and `#![no_std]`. The subsystem depends on nothing it does not own. The default allocation path is a stable `GlobalAlloc` shim (§5); Rust's unstable `Allocator` trait is retained only for explicit per-region allocation, with its trade-off stated plainly there. (The vendored Rune VM that composes Sentinel-Logic and the Rune user-space arm is *not* part of the kernel's trusted base — it lives in user-space process TCBs only, SENTINEL §8 — so it does not bear on this principle for the memory subsystem.)

⸻

## 3. The Layered Model

Memory is a downward transformation through four layers, each owning exactly one concern and ignorant of the layers above it.

```
Frame Allocator (physical frames, bitmap, lock-free)
        │  hands out PhysFrame
        ▼
Page Mapper / AddressSpace (virtual layout, monotonic for synthesized regions)
        │  assembles frames into contiguous PageRange; maps fixed VAs directly
        ▼
Region (ownership + protection + epoch + attributes)
        │  the capability boundary
        ▼
ProcessArena (bump allocator within one region; the Frame backing, and the brk/heap for ELF)
        │  hands out raw bytes
        ▼
Structured allocations (the state-machine Frame, the process stack image, boxed values, …)
```

The frame allocator owns physical memory and tracks free frames precisely. The address-space layer owns virtual layout: it maps fixed manifest VAs directly and allocates synthesized-region bases monotonically, tracking no free list because regions are reclaimed wholesale at teardown. The arena owns allocation *within* a region and tracks nothing — it advances a bump pointer and never rewinds. Precise tracking exists at exactly one layer, the physical one, where it is unavoidable; every layer above it trades reclamation granularity for determinism and lock-freedom.

⸻

## 4. Core Types

All types assume `#![no_std]` Rust and are intended to be inspectable, copy-cheap where they cross a boundary, and free of hidden allocation.

### 4.1 Shared Types (from SENTINEL §5.1)

The memory subsystem composes with, and does not redefine, the system-wide ABI newtypes. The two it uses pervasively are restated here for reference:

```rust
/// Monotonically increasing generation identifier. Rejects stale authority.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Debug)]
pub struct Epoch(pub u64);

/// Kernel-assigned process identifier. Stable for the life of a process;
/// not reused while live.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ProcessId(pub u64);
```

`Capability(pub u128)` is also drawn from SENTINEL §5.1; its memory-specific decoding is given in §6. The manifest types (`Manifest`, `Segment`, `ProgramAbi`, `RuneMode`, `StackRequest`, `TlsTemplate`, `SegmentPerms`, `Relocation`) and the `ResourceBudget` are defined in SENTINEL §5.4–§5.5 and consumed, not redefined, here.

### 4.2 Physical Layer — Frames and the Frame Allocator

A frame is identified by its **frame number** rather than its byte address, which keeps the identifier compact and makes bitmap indexing a direct shift.

```rust
pub const FRAME_SIZE: usize = 4096;

/// Physical frame number. Byte address = (number as usize) * FRAME_SIZE.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PhysFrame(pub u64);
```

The allocator is a lock-free bitmap: one bit per frame, `0` free and `1` allocated. Allocation claims a bit with a single compare-and-swap on the containing word; freeing clears it. Per-core search hints reduce contention by starting each core's scan at a different word.

```rust
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

pub struct FrameAllocator {
    /// One bit per frame. `0` = free, `1` = allocated.
    bitmap: &'static [AtomicU64],
    frame_count: usize,
    /// Per-core starting-word hints to spread CAS traffic.
    hints: &'static [AtomicUsize],
}

impl FrameAllocator {
    /// Claim one free frame, or `None` under physical exhaustion.
    pub fn alloc_frame(&self) -> Option<PhysFrame> {
        // Sketch of the inner claim on a single bitmap word:
        //   loop {
        //       let word = self.bitmap[i].load(Ordering::Relaxed);
        //       if word == u64::MAX { advance to next word; continue }
        //       let bit = word.trailing_ones() as u64;        // first free bit
        //       let set = word | (1 << bit);
        //       if self.bitmap[i].compare_exchange_weak(
        //              word, set, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        //           return Some(PhysFrame(i as u64 * 64 + bit));
        //       }
        //   }
        unimplemented!("v0.5.0 spec: flat bitmap + per-core hints")
    }

    /// Return a frame to the free pool. Idempotency is the caller's contract:
    /// a frame is freed exactly once, at teardown or constructor rollback, by
    /// the region (or the staging list) that owns it. A second free of an
    /// already-free frame is therefore a caller bug, not a tolerated operation.
    pub fn free_frame(&self, frame: PhysFrame) { /* clear bit via CAS */ }
}
```

`Relaxed` ordering is sufficient on the bitmap word: the bit is pure bookkeeping, and the validity of the memory a frame backs is established by the page mapping, not by the bitmap write. A hierarchical top-level summary bitmap and batched multi-frame claims are forward targets (§12); construction is their principal beneficiary, since building an address space claims many frames at once. v0.5.0 specifies only the flat bitmap with per-core hints, which is correct and adequate for early bring-up.

### 4.3 Virtual Layer — Page Ranges and Address Spaces

```rust
/// A page-aligned, contiguous run of virtual memory.
/// Invariant: start and len are both multiples of FRAME_SIZE.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PageRange {
    pub start: VirtAddr,
    pub len: usize, // bytes, page-aligned
}
```

`VirtAddr` is the platform virtual-address newtype. The address space owns one process's virtual layout and a handle to its top-level page table. It supports two placement disciplines, used by the constructor for two different purposes:

- **Fixed placement** for manifest segments. A segment carries an explicit `virt_addr`; the constructor maps it there directly with `map_page`, because a statically resolved image's code and data references assume those addresses. This holds for the primary stackless arms (whose state-machine code and rodata sit at fixed VAs) exactly as for the dormant System V arm. `reserve` is *not* used for segments.
- **Monotonic placement** for constructor-synthesized regions (the arena always; the process stack, its guard, and any TLS region for the stackful arms). These have no externally fixed address, so the constructor allocates their bases from a monotonic cursor and overlap-checks them against the recorded fixed-VA segments (a cheap scan over at most `MAX_REGIONS` entries). A process that exhausts its monotonic cursor is simply out of address space.

```rust
/// Opaque handle to the architecture's top-level page table.
pub struct PageTableRoot(/* arch-specific */);

pub struct AddressSpace {
    pub root: PageTableRoot,
    next_base: AtomicUsize, // monotonic cursor for synthesized regions
    limit: usize,           // end of the usable VA window
}

impl AddressSpace {
    /// Reserve a contiguous, page-aligned virtual run for a synthesized region.
    /// Backing frames are mapped separately by the constructor. The caller
    /// overlap-checks the result against fixed-VA segments. None on VA exhaustion.
    pub fn reserve(&self, size: usize) -> Option<PageRange> {
        let size = align_up(size, FRAME_SIZE);
        let base = self.next_base.fetch_add(size, Ordering::Relaxed);
        if base.checked_add(size).map_or(true, |end| end > self.limit) {
            return None;
        }
        Some(PageRange { start: VirtAddr(base), len: size })
    }

    /// Map one virtual page onto one physical frame with the given protection.
    /// Used both for fixed-VA segments and for synthesized regions.
    pub fn map_page(&self, virt: VirtAddr, frame: PhysFrame, prot: Protection) { /* … */ }

    /// Drop write permission on an already-mapped page (used to seal W^X).
    pub fn reseal(&self, range: PageRange, prot: Protection) { /* … */ }
}
```

### 4.4 Regions — The Ownership and Capability Boundary

A region is the unit that is mapped, that capabilities point at, that carries protection, and that is destroyed on crash. It carries the **epoch** in which it was created, which is the basis of the use-after-free guard in §6.

```rust
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RegionId(pub u64);

pub struct Region {
    pub id: RegionId,
    pub epoch: Epoch,        // generation in which the region was created
    pub pages: PageRange,
    pub prot: Protection,    // W^X-safe by construction
    pub attrs: RegionAttrs,  // orthogonal, non-protection attributes
}
```

Protection is an enum, not a flag set, so that no write-and-execute state is even representable. It is the identity mapping of SENTINEL's `SegmentPerms`:

```rust
/// W^X is enforced structurally: there is no Read-Write-Execute variant.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum Protection {
    ReadOnly    = 0,
    ReadWrite   = 1,
    ReadExecute = 2,
}
```

Attributes that are genuinely orthogonal to protection — whether a region is shared, is stack memory, is TLS, is the heap, is an IPC window, or is an unmapped guard — are carried in a hand-rolled flag newtype.

```rust
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RegionAttrs(u32);

impl RegionAttrs {
    pub const NONE:   Self = Self(0);
    pub const SHARED: Self = Self(1 << 0);
    pub const STACK:  Self = Self(1 << 1); // a process or scheduler stack
    pub const IPC:    Self = Self(1 << 2);
    pub const GUARD:  Self = Self(1 << 3); // reserved, intentionally unmapped
    pub const TLS:    Self = Self(1 << 4); // thread-local storage image (ELF)
    pub const HEAP:   Self = Self(1 << 5); // the arena/brk region (and Frame backing)

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}
```

The `HEAP`-attributed arena region is present in **every** process regardless of model: for a stackless process it backs the root `Frame`, the `StartRecord`, and all boxed sub-state; for a stackful process it is additionally the brk/heap. `STACK` and `TLS` regions appear only for the stackful arms.

### 4.5 The Process Arena — Bump Allocation, the Frame Backing, and the ELF Heap

The arena is the primary allocator primitive. It hands out raw bytes from a single backing region by advancing a bump cursor and never rewinding. It is lock-free, allocation-only, and trivially correct.

```rust
use core::alloc::Layout;

pub struct ProcessArena {
    pub region: RegionId, // the single region this arena draws from
    base: usize,          // arena base VA (== region.pages.start)
    bump: AtomicUsize,    // current cursor
    end: usize,           // one past the last usable byte
}

impl ProcessArena {
    /// Allocate `layout`-sized, `layout`-aligned bytes, or null on OOM.
    /// Lock-free, overflow-checked, never rewinds.
    #[inline]
    pub fn alloc_raw(&self, layout: Layout) -> *mut u8 {
        let size = layout.size();
        let align = layout.align(); // power of two, by Layout's invariant
        let mut current = self.bump.load(Ordering::Relaxed);
        loop {
            let aligned = align_up(current, align);
            let next = match aligned.checked_add(size) {
                Some(n) if n <= self.end => n,
                _ => return core::ptr::null_mut(), // OOM or overflow
            };
            match self.bump.compare_exchange_weak(
                current, next,
                Ordering::Relaxed, // success
                Ordering::Relaxed, // failure
            ) {
                Ok(_) => return aligned as *mut u8,
                Err(observed) => current = observed,
            }
        }
    }
}

/// `align` must be a power of two. `addr` is a VA well below usize::MAX
/// (it lies inside a bounded arena), so the add cannot wrap in practice.
#[inline]
const fn align_up(addr: usize, align: usize) -> usize {
    (addr + align - 1) & !(align - 1)
}
```

The addition is `checked_add` so that a large `size` cannot wrap past `end` and hand out an aliasing pointer. The orderings are `Relaxed` on both the load and the CAS, and the loop uses `compare_exchange_weak`: each successful CAS hands out a disjoint byte range, no thread ever reads memory another thread wrote *through* the bump word, and the validity of the returned memory comes from the page mapping installed before the arena was published. No acquire/release fence on the cursor is required.

**The arena is sized from policy.** The constructor synthesizes the `HEAP`/arena region at `ResourceBudget.arena_bytes` (SENTINEL §5.5) — never from a manifest segment — and initialises the `ProcessArena` over it. For a stackless process the constructor also writes the `StartRecord` at the base of this region (§7) and advances the initial bump cursor past it, so the process's own allocations cannot clobber the startup handoff.

**The arena is also the C heap for stackful System V ELF processes.** The program break (`brk`/`sbrk`) maps directly onto the bump cursor: advancing the break is advancing the cursor, and `free`/`munmap`-shrink is the no-op already specified by the region-lifecycle model. This is a clean fit for short-lived programs and for programs whose allocation high-water mark is bounded. It has one honest limitation: because the cursor never rewinds, a program that performs unbounded alloc/free churn will exhaust the arena even though its live set stays small. Real reclamation for such workloads (a recycling allocator over the region, or per-request arena reset) is a forward target (§12); v0.5.0 specifies only the monotonic break. Because System V ELF is itself a far-forward arm, this limitation does not bind any near-term path.

### 4.6 Execution — Two Models: Stackless (Primary) and Stackful

v0.5.0 supports two execution models, chosen per process and recorded in `ExecModel` (§4.8). They are mutually exclusive by construction. The manifest's three-arm `ProgramAbi` collapses onto these two: `HalosNative` and `HalosRune(Stackless)` are stackless; `HalosRune(Stackful)` and the far-forward `SystemVAmd64` are stackful. The execution-model *semantics* — suspension, resume, cold-start, recovery — are owned by EXEC-MODEL §4–§7; this section specifies only the memory structures.

#### Stackless — state machine in the arena (near-term primary)

A stackless process compiles to a state machine whose live-across-suspension state lives in a single bounded, fixed-layout heap object — the **Frame** — allocated from the process arena. The producer computes the Frame's size as the maximum live set across the process's suspension points, so it is statically bounded and reclaimed in bulk with everything else in the arena. The runtime treats the Frame body as opaque bytes; only its header is interpreted.

In v0.5.0 the Frame has **two producers**, and the memory subsystem is indifferent to which one emitted a given Frame:

- For `ProgramAbi::HalosNative`, the Frame layout comes from **rustc coroutine lowering** (the toolchain extracts the computed maximum live set and emits it through the `.note.halos` note), and `FrameHeader.poll_entry` points at native state-machine code.
- For `ProgramAbi::HalosRune(Stackless)`, the Frame layout comes from the **`#[sentinelproc]` macro** (which hoists surviving locals into one flat-state object), and `FrameHeader.poll_entry` points at a Runestick resume thunk that drives the VM to the recorded flat state.

Because the kernel treats the Frame body as opaque and interprets only the header, one `Frame` abstraction, one arena, and one teardown path serve both producers. The producer difference is invisible below the header.

```rust
/// Structured reference into an arena region: (region, byte offset). Position-
/// independent, so it survives rehydration into a fresh address space (design
/// overview §6.2). Frames reference one another through this, never through raw
/// pointers, which is what makes a captured Frame relocatable.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct FrameRef {
    pub region: RegionId,
    pub offset: usize,
}

/// Header of a process's state-machine frame. The body that follows is the
/// producer-generated live-variable record for the current suspension state;
/// the runtime never interprets it. `poll_entry`'s referent is producer-
/// dependent — native code for HalosNative, a Runestick resume thunk for
/// HalosRune(Stackless) — but the header shape is identical for both, so the
/// memory subsystem and the scheduler hand-off are producer-agnostic.
#[repr(C)]
pub struct FrameHeader {
    pub state: u32,        // which suspension point the process is parked at
    pub size: u32,         // full frame size (header + body), statically bounded
    pub poll_entry: usize, // entry point of this state machine's resume routine
}
```

While a stackless process runs on-core it borrows the **running stack** of the scheduler thread — a conventional contiguous System V stack, reused across every process that thread runs. It is owned by the scheduler subsystem; its shape is defined here because it is memory.

```rust
/// A conventional System V AMD64 running stack. One per scheduler thread,
/// reused across stackless processes. Backed by a STACK-attributed region with
/// a GUARD page below `limit`. Owned by the scheduler subsystem.
pub struct SchedulerStack {
    pub region: RegionId, // STACK-attributed backing region, GUARD-bounded
    pub base: usize,      // highest address; the stack grows down from here
    pub limit: usize,     // lowest usable address; a GUARD page lies just below
}
```

The stackless model's advantage — a serializable, migratable continuation — survives precisely because at a suspension point there is nothing live on the borrowed running stack to capture; the entire surviving state is the position-independent Frame. **This advantage does not extend to the stackful model**, whose continuation includes a live stack of absolute addresses. Frame capture, serialisation, rehydration, and process migration are forward targets (§12) and are defined only for the stackless model — now for both of its producers.

#### Stackful — persistent per-process stack (near-term via Rune; far-forward via System V)

A stackful process owns a conventional, contiguous, descending stack with an intact red zone, sized at construction from the manifest's `StackRequest` and reclaimed in bulk at teardown. Unlike the per-scheduler running stack of the stackless model, **this stack belongs to the process and persists across suspension**: a process blocked in IPC, or preempted mid-execution, keeps its live stack and a saved register file (the register file is owned by the scheduler subsystem; the stack is memory and is owned here). It is therefore not freely relocatable — the live stack holds absolute return addresses, saved frame pointers, and pointers to stack locals.

This is deliberately **not** the segmented, heap-backed stack model retired in v0.1.0 (§13). There is no segment chain, no boundary protocol, and no decoupling of the hardware stack pointer from the logical call chain. It is a single contiguous region with a guard page — exactly the property the running stack was praised for, now granted per process — so ABI-conformant precompiled code runs natively at arbitrary call depth.

Two arms are stackful. `ProgramAbi::HalosRune(Stackful)` is a plain Rune program whose Runestick VM runs on this per-process stack; it is the arm that exercises this path in the near term. `ProgramAbi::SystemVAmd64` is statically linked System V AMD64 ELF — the far-forward arm — which uses the identical stack machinery when it is promoted. The memory structures are the same for both.

```rust
/// A conventional process stack: contiguous, descending, red zone intact, with
/// a GUARD region immediately below `limit`. Owned by ONE process; persists
/// across suspension; reclaimed in bulk at teardown. Used by the stackful arms
/// (HalosRune(Stackful) near-term; SystemVAmd64 far-forward). Its region lives
/// in the process region table (§4.8).
pub struct ProcessStack {
    pub region: RegionId, // STACK-attributed, ReadWrite, GUARD-bounded
    pub base: usize,      // highest address; the stack grows down from here
    pub limit: usize,     // lowest usable address; a GUARD page lies just below
}
```

A `GUARD` region below `limit` turns stack overflow into a hardware page fault, reported to Sentinel as `FaultKind::PageFault` (SENTINEL §5.3) rather than silent corruption of the adjacent heap. The stack region is always `ReadWrite` and never executable: an executable stack is rejected at manifest validation (SENTINEL §5.4, `ExecutableStackRejected`) and is in any case unrepresentable in `Protection`.

For the stackful arms the constructor writes the **System V initial process image** — `argc`, `argv`, `envp`, and the auxiliary vector, plus heap bounds and initial handles carried as halos-private `AT_` auxv entries — at the top of the stack before first entry, and the process's initial stack pointer points just below it (the startup handoff, §7; EXEC-MODEL §6). v0.5.0 writes a *minimal valid* image (`argc = 0`, empty `argv`/`envp`, a minimal auxiliary vector plus the halos-private entries); full `argv`/`envp`/`auxv` population is a forward item (§12).

### 4.7 Resume Context

A process's schedulable continuation depends on its execution model, so `ResumeContext` is an enum.

```rust
/// The schedulable context of a suspended process. The variant is fixed by the
/// process's ExecModel (§4.8).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub enum ResumeContext {
    /// Stackful. The memory side names the process stack and the cold-start
    /// (entry_ip, entry_sp). For a process suspended at a blocking point, the
    /// live register set and live SP are held by the scheduler subsystem; the
    /// stack region named here is where they point. Used by HalosRune(Stackful)
    /// and the far-forward SystemVAmd64.
    Stackful {
        stack: RegionId,
        entry_ip: usize, // VM/ELF entry at cold start
        entry_sp: usize, // top of the initial process image at cold start
    },
    /// Stackless. Resume reads `poll_entry` and `state` from the Frame header and
    /// calls on a borrowed running stack. Used by HalosNative and
    /// HalosRune(Stackless); poll_entry's referent is producer-dependent (§4.6).
    Stackless { frame: FrameRef },
}
```

There is no single per-process saved `(ip, sp)` claim that holds across both models: a stackful process *does* have a per-process instruction and stack pointer and a live stack, while a stackless suspended process has neither — its resume point is the Frame's state discriminant. The stackless resume point is the discriminant, not an instruction pointer into a preserved stack, which is what makes a suspended stackless continuation serialisable (EXEC-MODEL §7).

### 4.8 The Process Memory Root

`ProcessMemory` is the per-process lifecycle root the kernel holds in its process table, keyed by `(ProcessId, Epoch)`. It aggregates the address space, the arena, the execution model, and the region table.

```rust
/// Which execution model this process runs under, with the constructed handle
/// for that model. Stackful XOR Stackless; the mixed state is unrepresentable.
/// The manifest's three-arm ProgramAbi (SENTINEL §5.4) collapses onto this
/// two-way discriminant: HalosNative and HalosRune(Stackless) -> Stackless;
/// HalosRune(Stackful) and SystemVAmd64 -> Stackful.
pub enum ExecModel {
    /// Owns a persistent, guard-bounded process stack.
    Stackful { stack: RegionId },
    /// Live-across-suspension state is a position-independent Frame in the arena.
    Stackless { frame: FrameRef },
}

/// System constant. Bounds the region table and matches the manifest's
/// segment-count bound (SENTINEL §5.4). Note that a stackful process consumes
/// several synthesized regions (stack, guard, optional TLS, arena) in addition
/// to its mapped segments, while a stackless process consumes only its segments
/// plus the arena; MAX_REGIONS bounds the total. The per-process ResourceBudget
/// (SENTINEL §5.5) may set a lower max_regions, but never a higher one.
pub const MAX_REGIONS: usize = 32;

pub struct ProcessMemory {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub space: AddressSpace,
    pub arena: ProcessArena, // Frame backing + StartRecord (stackless); brk/heap (stackful)
    pub exec: ExecModel,
    regions: [Option<Region>; MAX_REGIONS],
    region_count: usize,
}
```

Scheduling state (run queue position, BORE bookkeeping), the saved register set of a running or preempted process, and IPC endpoint tables are owned by their respective subsystems and are intentionally absent here; `ProcessMemory` is memory only. The `ResumeContext` produced at construction is stored alongside this record in the process table.

⸻

## 5. Allocator Integration

The default allocation path is a **stable `GlobalAlloc` shim** registered as the process's `#[global_allocator]`, so that `Box`, `Vec`, `String`, and the fallible collections inside the vendored Rune VM all draw from the process arena with no per-type plumbing and no nightly requirement on the allocator itself.

```rust
use core::alloc::{GlobalAlloc, Layout};

/// The process-wide allocator. Registered as #[global_allocator]. Each process
/// is its own address space with its own arena, so this resolves to a process-
/// local arena that halos-rt's entry glue initialises from the StartRecord's
/// heap bounds (§7) before any allocation occurs. dealloc is a no-op under the
/// region-lifecycle model: memory is reclaimed when the region expires.
pub struct ArenaGlobal;

unsafe impl GlobalAlloc for ArenaGlobal {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // process_arena() returns the process-local ProcessArena set up at entry.
        process_arena().alloc_raw(layout)
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // Intentional no-op. Reclaimed when the region expires, not per alloc.
    }
}
```

Using `GlobalAlloc` for the default path is deliberate: it is stable Rust, it covers every allocating type including the Rune VM's collections without modification, and it expresses the region-lifecycle model honestly (a no-op `dealloc`). The single process-local arena is unambiguous, because a process is one address space with one default heap region.

For the cases that need to direct an allocation at a **specific, non-default region** — explicit per-region placement rather than the default heap — the unstable `Allocator` trait is retained as a secondary, opt-in mechanism:

```rust
use core::alloc::{AllocError, Allocator};
use core::ptr::NonNull;

pub struct ArenaAllocator<'a> {
    pub arena: &'a ProcessArena,
}

unsafe impl<'a> Allocator for ArenaAllocator<'a> {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        let ptr = self.arena.alloc_raw(layout);
        if ptr.is_null() {
            return Err(AllocError);
        }
        let slice = core::ptr::slice_from_raw_parts_mut(ptr, layout.size());
        Ok(unsafe { NonNull::new_unchecked(slice) })
    }

    unsafe fn deallocate(&self, _ptr: NonNull<u8>, _layout: Layout) {
        // Intentional no-op. Memory is reclaimed when the region expires.
    }

    // grow / shrink fall back to the trait's default (allocate-new + copy);
    // the bump arena cannot resize in place. Acceptable in v0.5.0.
}
```

The `Allocator` trait is, as of this draft, unstable and available only on nightly Rust (the `allocator_api` feature). It is part of the standard library rather than a third-party crate, so it does not violate the no-external-dependencies principle, and in v0.5.0 it is confined to the explicit per-region path — the default `GlobalAlloc` path does not depend on it. (The build may already be pinned to nightly by the rustc-coroutine-lowering toolchain that produces `HalosNative` images, but that pin comes from the toolchain, not from this allocator: a Rune-only or stable-codegen build can use the default path without nightly.) If a stable toolchain becomes a hard requirement for the per-region path too, a sealed internal `RegionAlloc` trait with the same two methods substitutes at no change to lifecycle semantics; the `ArenaAllocator` adapter is the only code that moves.

⸻

## 6. The Capability Layer

At the ABI boundary a capability is the opaque `u128` token (SENTINEL §5.1) that only the kernel can mint, validate, or revoke. Inside the kernel, a memory-bearing token *decodes* to a structured grant. User space never sees the decoded form; user code names a capability by its CSpace slot index (SENTINEL §5.2), not by its bits.

```rust
// ABI token (SENTINEL §5.1), opaque to user space:
//   #[repr(transparent)] pub struct Capability(pub u128);

/// Kernel-internal decoded view of a memory-bearing capability.
pub struct MemoryGrant {
    pub region: RegionId,
    pub rights: Protection,
    pub epoch: Epoch,
}
```

The `u128` token layout — a candidate in v0.2.0, fixed in v0.5.0 — packs the region identity, the epoch, the rights, and an integrity field that lets the kernel reject a forged or corrupted token without an out-of-band lookup:

```
bits   0..64   region id      (RegionId)
bits  64..96   epoch          (low 32 bits of Epoch)
bits  96..104  rights         (Protection)
bits 104..128  integrity/mac  (kernel-private)
```

Validation is constant-time and consults no global allocator state: decode the bitfields, index the owning process's region table directly by `RegionId` (an `O(1)` array probe, not a search), confirm the region exists, compare the token's epoch against the region's epoch, and confirm the requested access is a subset of `rights`. An epoch mismatch is the use-after-free guard: after a restart bumps the generation, every token minted against the prior epoch fails this comparison, with no deallocation tracking and no scan. Only the kernel mints tokens. No actor — Sentinel included — can widen the rights or change the epoch of a token it holds.

**Epoch comparison width (decision).** The token carries the **low 32 bits** of `Epoch`, while `Region.epoch` is a full `u64`. v0.5.0 fixes the validation comparison at **32 bits on both sides**: the kernel compares the token's 32-bit epoch field against the low 32 bits of the region's epoch. This accepts a bounded aliasing hazard — a stale token whose true epoch differs from the live region's by *exactly* 2³² would compare equal — and the bound is documented and accepted rather than engineered away, because reaching it requires 2³² generations of a single `(pid)` slot. The integrity/MAC field mitigates *forgery and corruption*, not this honest aliasing; widening the token's epoch field beyond 32 bits is the forward remedy (§12) if the aliasing bound is ever judged too weak.

⸻

## 7. The Constructor Primitive (Memory Side)

The constructor is the kernel-resident operation that realises `ConstructAddressSpace` (SENTINEL §5.3) in memory. It is the formal transition from *specification* — a validated manifest — to *execution* — a live address space. It is the only path by which a process address space comes into being, and it is atomic.

Its input is a `Manifest` (SENTINEL §5.4) that Sentinel-Core has already validated, together with the capability bundle to install and the process's `ResourceBudget` (SENTINEL §5.5). The manifest carries the three-arm `abi` discriminant, per-segment `file_size`/`mem_size`, a `StackRequest`, and an optional `TlsTemplate`. The kernel performs its own cheap structural re-check (segment counts in bounds, `mem_size >= file_size` per segment, no overlapping fixed VAs, permissions in the legal set, no executable stack, entry point inside an executable segment, an `abi` it is prepared to host) but never parses a binary, because it never sees one. The manifest is copied into kernel memory before construction begins, so that no user-space mutation can race the build (this closes the time-of-check/time-of-use window and is required for the atomicity guarantee).

Construction proceeds as an ordered sequence against an **unpublished** address space, recording each physical frame it claims in a **staging list** so that rollback frees exactly those frames and nothing else:

1. **Allocate** a fresh `AddressSpace` with a new top-level page table. It is unreachable from any process for the duration of construction.

2. **Map segments at their fixed VAs.** For each `Segment`: claim backing frames from the `FrameAllocator` (recording each in the staging list; frames need not be physically contiguous); `map_page` each page at the segment's `virt_addr` with `Protection` derived from `SegmentPerms`; copy `file_size` source bytes (the kernel copies, never executes, source bytes — SENTINEL §5.4); zero-fill `[file_size, mem_size)` (ELF/BSS); and record a `Region` carrying the manifest's epoch. A segment destined to be `ReadExecute` is mapped `ReadWrite` for now (see step 4).

3. **Apply relocations.** Apply each `Relocation` to the mapped segment regions.

4. **Reseal.** Re-protect every soon-to-be-executable segment from `ReadWrite` to `ReadExecute`, so that the committed state is W^X-clean.

5. **Synthesize the model-specific regions** (monotonic placement via `reserve`, overlap-checked against the fixed segment VAs of step 2; all claimed frames recorded in the staging list). The arena is sized from `ResourceBudget.arena_bytes`:

   - **Stackless arms (`HalosNative`, `HalosRune(Stackless)`):**
     - Reserve and map the `HEAP`-attributed arena region; initialise the `ProcessArena`.
     - Write the **`StartRecord`** at the base of the arena (below the arena's initial bump cursor): the heap bounds and the initial handle table (see layout below). This is the startup handoff for a process that has no stack image (EXEC-MODEL §4.3). It is uniform across both stackless producers.
     - Allocate the root `Frame` of `root_frame_size` in the arena and initialise it to its start state: `state = initial_state`, `poll_entry` derived from `entry_point` (native code for `HalosNative`, a Runestick resume thunk for `HalosRune(Stackless)`), live set empty. No process stack and no running stack is created here — running stacks belong to scheduler threads and are assigned at resume.
     - Set `exec = ExecModel::Stackless { frame }`.
   - **Stackful arms (`HalosRune(Stackful)`; far-forward `SystemVAmd64`):**
     - Reserve a process stack of the page-rounded `StackRequest.size` (bounded by `ResourceBudget.stack_bytes`), attribute `STACK`, map `ReadWrite`; reserve and leave unmapped a `GUARD` region immediately below its limit.
     - If `tls` is present: reserve a `TLS`-attributed region; copy `file_size` of the init image; zero the rest to `mem_size`; map `ReadWrite`.
     - Reserve and map the `HEAP`-attributed arena region; initialise the `ProcessArena` over it.
     - Write the System V initial process image (`argc`/`argv`/`envp`/`auxv`, plus the heap bounds and initial handles as halos-private `AT_` auxv entries) at the top of the stack and compute `entry_sp`. v0.5.0 writes a minimal valid image (§4.6).
     - Set `exec = ExecModel::Stackful { stack }`. No Frame is allocated.

6. **Record the `ResumeContext`** for the chosen model (§4.7): `Stackless { frame }`, or `Stackful { stack, entry_ip = entry_point, entry_sp }`.

7. **Bind capabilities.** Decode and bind the install capabilities as `MemoryGrant`s scoped to the new regions under this epoch, and record their CSpace slot assignments so the `StartRecord` (stackless) or auxv handle entries (stackful) name them correctly.

8. **Commit:** publish the `ProcessMemory` record into the process table keyed by `(pid, epoch)`.

The address space is reachable only after step 8. Any failure before commit triggers rollback: unmap the staged pages, free **exactly the staged frames** back to the bitmap (the staging list makes this precise, and `free_frame`'s idempotency contract means a frame is freed exactly once — a double free would be a constructor bug, not a tolerated operation), and discard the region table. Because nothing was published, no fault and no other core can observe a partially constructed address space. This satisfies SENTINEL's all-or-nothing guarantee and the design overview's atomicity requirement.

The `StartRecord` is the fixed-layout, pointer-free startup handoff for the stackless arms:

```rust
/// System constant bounding the inline handle table in a StartRecord.
pub const MAX_START_HANDLES: usize = 16;

/// Written by the constructor at the base of the HEAP region for stackless
/// processes, below the arena's initial bump cursor. Read once by halos-rt's
/// entry glue at state-0 to learn its heap bounds and initial handles, then
/// never again. Fixed layout, no pointers: the handle table is a bounded inline
/// array plus a count, so the record encodes and decodes as a flat structure.
/// Uniform across HalosNative and HalosRune(Stackless).
#[repr(C)]
pub struct StartRecord {
    pub magic: u32,          // identifies a StartRecord to the entry glue
    pub version: u16,        // StartRecord schema version
    pub handle_count: u16,   // valid entries in `handles`
    pub heap_start: u64,     // base VA the process may allocate within
    pub heap_len: u64,       // usable heap length in bytes
    pub handles: [StartHandle; MAX_START_HANDLES],
}

/// One initial handle, named by CSpace slot index (never by bearer token).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct StartHandle {
    pub slot: u32,        // CSpace slot index the kernel validates at use
    pub kind: HandleKind, // what the slot grants
}

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum HandleKind {
    RegionGrant = 0, // a MemoryGrant over one of this process's regions
    Endpoint    = 1, // an IPC endpoint wired in at construction
}
```

`halos-rt`'s entry glue reads the `StartRecord` once at state-0, initialises the process-local `ProcessArena` from `heap_start`/`heap_len` (which is what the `GlobalAlloc` shim of §5 then uses), and records the initial handles by slot. The `StartRecord` form was chosen over passing a start-descriptor argument to `poll_entry` so that the poll-entry signature stays byte-identical to the `FrameHeader` contract, and over a side channel because every stackless process already has an arena — so every stackless process already has a place to put this, and nothing is invented (EXEC-MODEL §4.3).

A subtlety worth restating: in steps 2–4 a soon-to-be-executable segment is transiently writable. This does not violate W^X *for the process*, because the process does not yet exist as a schedulable entity — only the kernel touches the region during construction, and `ActivateProcess` cannot be issued until after commit, by which point the segment is resealed.

⸻

## 8. Lifecycle and Failure

**Construction** is §7, driven by Sentinel-Core after it validates a Berth-produced manifest.

**Fault.** A bad access faults in hardware; the kernel stops the process before any further instruction executes and reports a `FaultNotification` to Sentinel-Core. Overflow of a process stack into its `GUARD` region (stackful) or of a scheduler thread's running stack into its `GUARD` page (stackless) is one such fault. The memory subsystem takes no recovery decision — it preserves the faulted address space intact until Sentinel-Core directs teardown or restart.

**Teardown.** On `DestroyProcess(pid, epoch)`, the kernel reserves a fresh successor generation, then makes a single pass over the region table: for each region — segment, stack, guard, TLS, or arena alike — unmap its `PageRange` and free its frames to the bitmap. The arena, the process stack (if any), and any Frame vanish with their regions; no per-allocation traversal occurs. Every capability minted against the old epoch now fails validation by epoch mismatch. This is the bulk-reclamation guarantee, realised in one loop over at most `MAX_REGIONS` entries.

**Restart** is teardown followed by construction under the new epoch. Logical identity (`ProcessId`) is stable across the restart; physical identity (frames, mappings, region ids, and any stack) is entirely fresh. The recovery *semantics* are owned by EXEC-MODEL §7; their memory consequences are:

- A **stackless** process (`HalosNative`, `HalosRune(Stackless)`) — the near-term primary path — may rebuild at its start state with a new Frame, or, once Frame capture and rehydration ship (§12), rehydrate a previously captured Frame into the new arena, which is a copy plus a capability rebind rather than a stack walk, because the Frame is fixed-layout and position-independent. This is the model that buys rehydrate cheaply, and it does so identically for both producers.
- A **stackful** process (`HalosRune(Stackful)`; far-forward `SystemVAmd64`) restarts by fresh construction: a new stack is provisioned and execution resumes at the entry point. Its previous live stack is *not* rehydrated, because a stackful continuation holds absolute addresses that a fresh address space cannot reproduce. Any state that must survive a restart is the responsibility of Sentinel-Logic policy (snapshots, supervisor-held state), not of the memory subsystem.

A delayed message or stale capability authored against the prior generation cannot affect the successor, because the epoch comparison rejects it even though the `ProcessId` matches.

⸻

## 9. v0.5.0 ABI Guarantees

The kernel guarantees the following about memory. Each is enforced by the structure above rather than by defensive checks at use sites.

1. **Region isolation.** A process can access only memory inside regions it owns. Access elsewhere faults in hardware.
2. **Page alignment.** Every region base and length is a multiple of `FRAME_SIZE`.
3. **W^X, including stacks.** No region is simultaneously writable and executable in any committed state; the property is unrepresentable in `Protection`. Process stacks and TLS regions are `ReadWrite` and never executable; an executable-stack request is rejected at validation.
4. **Atomic construction.** `ConstructAddressSpace` is all-or-nothing. No reachable state contains a partially built address space; rollback frees exactly the staged frames.
5. **Virtual contiguity.** Every region is contiguous in virtual memory; physical backing may be scattered. Segments occupy their fixed manifest VAs; synthesized regions occupy monotonic, overlap-checked bases.
6. **Deterministic teardown.** Destroying a process unmaps all its regions and frees all its frames in a single bounded pass.
7. **Epoch-tagged validity.** Every region and every capability carries an epoch; a capability whose epoch does not match its target region is rejected in constant time (compared at 32 bits, §6).
8. **OOM is explicit.** Allocation may fail and signals failure by a null pointer (`alloc_raw`, the `GlobalAlloc` shim) or `AllocError` (`Allocator`); it never blocks, never grows the system silently, and never returns aliasing memory.
9. **Deallocation is optional.** Per-allocation `free` is a permitted no-op; memory remains valid until its region is destroyed. The ELF program break is monotonic.
10. **Execution model is determinate.** Every process is stackful or stackless, fixed at construction and recorded in `ExecModel`; the suspended continuation is the matching `ResumeContext` variant. A stackless process additionally has a `StartRecord` at its arena base.

⸻

## 10. Invariants and Their Enforcement

**Structural invariants** — no region overlaps another in the same address space (fixed segment VAs and monotonic synthesized bases are jointly overlap-checked); the region table holds no dangling or duplicate `RegionId`; `region_count <= MAX_REGIONS` and `<= ResourceBudget.max_regions` — are enforced by the constructor at staging time and by the address space being the sole issuer of synthesized bases.

**Isolation invariants** — a process touches only owned regions; shared regions appear in a process's table only by explicit grant — are enforced by the hardware page tables plus capability validation.

**Temporal invariants** — no capability outlives the generation it was minted against — are enforced by the epoch comparison in §6, with the epoch bump in teardown (§8) as the trigger.

**Atomicity invariants** — construction and teardown are observable only at their commit points — are enforced by constructing against an unpublished address space and tearing down after a generation bump.

**Execution-model invariants** — a process's `ResumeContext` variant matches its `ExecModel`; a stackful process always has exactly one `STACK` region with a `GUARD` below it; a stackless process always has a root `Frame` and a `StartRecord` in its arena — are enforced by the constructor, which is the sole writer of those fields.

⸻

## 11. Region Operations (Conceptual Surface)

For completeness, the high-level region operations Sentinel-Core may drive map onto the primitives above. These are not a syscall surface (SENTINEL §10 rejects that); they are the conceptual vocabulary the constructor and teardown paths implement.

```rust
pub enum RegionOp {
    Create { size: usize, prot: Protection, attrs: RegionAttrs },
    MapShared { region: RegionId },   // install an existing region into a peer
    Destroy { region: RegionId },     // reclaim; normally implicit in teardown
}
```

In v0.5.0, `Create` and `Destroy` are exercised only through construction and teardown; `MapShared` is the seam for the shared-memory and IPC-window work deferred to a later revision.

⸻

## 12. Non-Goals and Forward Targets

Explicitly **out of scope** for v0.5.0:

- Per-allocation `free`, free lists, or any fine-grained reclamation.
- Garbage collection of any kind, including epoch-driven GC.
- A shared global heap or any cross-process allocator. (The `GlobalAlloc` shim of §5 is process-local — one arena per address space — not a cross-process heap.)
- Cross-thread / cross-core epoch reclamation.
- Dynamic linking (`PT_INTERP`); v0.5.0 hosts statically resolved images only.
- Multiple threads per process; the model is one execution context per process.
- Stackful continuation capture, serialisation, or migration (a stackful continuation holds absolute addresses; local resume only).
- Physical-contiguity guarantees or large-page/huge-page support.

**Forward targets**, shaped to drop in without disturbing the v0.5.0 surface:

- **`Frame` capture, serialisation, and rehydration, and stackless process migration** across scheduler threads, building on the position-independent `Frame` — defined for both stackless producers (`HalosNative` and `HalosRune(Stackless)`).
- **Promotion of `SystemVAmd64` from far-forward to a first-class peer** once the foreign-interop need is concrete, together with its toolchain. The `ExecModel::Stackful` arm, the `ProcessStack` type, and the full construction path already exist for this and are exercised in the near term by `HalosRune(Stackful)`.
- **A user-space dynamic loader** and `PT_INTERP` support, so dynamically linked ELF can be hosted; the loader is a process, not kernel mechanism.
- **PIE / load-bias addressing and ASLR.** v0.5.0 honours fixed segment VAs (static, non-PIE) for the primary arms. A single per-address-space load bias, applied to segment placement and to `Absolute64` relocations, adds position-independent loading and per-restart randomisation; it requires the relocation pass to carry the bias.
- **Full System V process image:** complete `argv`/`envp`/`auxv` population (including `AT_RANDOM`, `AT_PHDR`, `AT_PAGESZ`, `AT_ENTRY`) and the plumbing to carry process arguments through `ConstructAddressSpace`, for the stackful arms.
- **Real heap reclamation for long-running processes:** a recycling allocator over the arena region, or per-request arena reset, for programs with unbounded alloc/free churn.
- **Shared and IPC-window regions** via `MapShared`, with cross-domain capability grants.
- **A hierarchical top-level summary bitmap and batched multi-frame claims** in the frame allocator, to bound worst-case scan cost; construction is the primary beneficiary.
- **Capability epoch width:** widen the token's epoch field beyond 32 bits if the documented 2³² aliasing bound of the constant-time comparison (§6) is judged too weak.
- **Verification hooks** aligned with SENTINEL §9: a constructor-atomicity proof (no reachable partially built address space), a manifest-soundness proof (every accepted manifest yields a W^X-respecting, non-overlapping space with an in-segment entry point; a stackful-arm manifest a `ReadWrite` guard-bounded stack; a stackless-arm manifest a root `Frame` of the declared size and no process stack), and a capability-flow proof (no token's scope or epoch widens after minting).

⸻

## 13. Reconciliation Log

### 13.1 Changes From the v0.1 Outline (carried forward)

1. **Dropped the `bitflags` crate** for a hand-rolled `RegionAttrs(u32)` newtype with `const` associated values and `const fn` combinators.
2. **Split protection from attributes:** a W^X-safe `enum Protection` (identical to SENTINEL `SegmentPerms`) plus orthogonal `RegionAttrs`. Write-and-execute is unrepresentable.
3. **Reconciled the capability type:** opaque `Capability(u128)` at the ABI, `MemoryGrant` as the kernel-internal decode, with constant-time, lookup-free validation and an epoch field.
4. **Added epochs to regions and the process root**, required by `(pid, epoch)` keying. Tagging is in scope; epoch-GC is not.
5. **Replaced `Vec<Region>` with a fixed-capacity `[Option<Region>; MAX_REGIONS]` table** to avoid a bootstrap cycle on the allocator the subsystem itself provides.
6. **Hardened `alloc_raw`** with `checked_add`, `compare_exchange_weak`, and a stated `Relaxed`-ordering justification.
7. **Made the constructor the ABI centerpiece:** a formal, atomic, rollback-disciplined manifest-to-address-space transition with relocation-then-reseal ordering.
8. **Stated the `Allocator` trait's nightly dependency** and offered a stable-toolchain fallback.
9. **Trimmed the standalone `Process` struct:** memory state and resume state are defined here; scheduling and IPC state are owned elsewhere.

### 13.2 Changes Introduced in v0.2.0 (carried forward)

10. **Introduced contiguous per-process stacks** as a `STACK`-attributed, `GUARD`-bounded, `ReadWrite` region that persists across suspension — explicitly **not** the segmented heap-backed stack model retired in v0.1.0.
11. **Made execution shape an explicit `ExecModel` enum** (`Stackful` XOR `Stackless`), keeping the mixed state unrepresentable in the spirit of the W^X `Protection` enum.
12. **`ProcessMemory.frame: FrameRef` became `ProcessMemory.exec: ExecModel`.** The suspended continuation is model-tagged.
13. **`ResumeContext` became an enum** with `Stackful` and `Stackless` variants.
14. **Added `RegionAttrs::TLS` and `RegionAttrs::HEAP`**, a `ProcessStack` type paralleling `SchedulerStack`, and per-segment `file_size`/`mem_size`.
15. **The arena doubles as the C heap (`brk`/`sbrk`)** for stackful ELF, with the honest no-rewind exhaustion limit recorded.
16. **Resolved segment addressing toward fixed VAs:** fixed manifest VAs honoured via direct `map_page`; the monotonic `reserve` cursor used only for synthesized regions, overlap-checked.
17. **Required the kernel to copy the manifest into kernel memory before construction**, closing a time-of-check/time-of-use window.

### 13.3 Changes Introduced in v0.5.0

18. **Re-inverted the execution priority to stackless-primary.** The stackless `Frame` model is the near-term primary path again; System V AMD64 ELF is demoted to a far-forward target. `ExecModel` is unchanged in shape — the inversion is a change of which arm is primary, not of the type surface.
19. **The stackless `Frame` now has two producers.** rustc coroutine lowering produces `HalosNative` Frames; the `#[sentinelproc]` Rune macro produces `HalosRune(Stackless)` Frames. Both emit the same `Frame`/note shape; the memory subsystem serves both with one abstraction. `FrameHeader.poll_entry` gains a producer-dependent referent (native code vs a Runestick resume thunk), invisible below the header.
20. **The stackful path is retained and exercised near-term, not dormant.** `HalosRune(Stackful)` runs a plain Rune program on the VM atop a persistent `ProcessStack`, so the per-process-stack machinery is live in the near term even though the System V arm that originally motivated it is far-forward. (Depends on the SENTINEL v0.5.0 three-arm `Manifest`: `ProgramAbi` with the `HalosRune(RuneMode)` arm, `RuneMode::Stackless`/`Stackful`.)
21. **Defined the `StartRecord`.** A fixed-layout, pointer-free record written at the base of the arena for stackless processes, carrying heap bounds and the initial handle table, read once by `halos-rt`'s entry glue at state-0. This is the startup handoff for a process with no stack image, chosen over a `poll_entry` argument (to keep the poll-entry signature byte-identical to the `FrameHeader` contract) and over a side channel (nothing invented; every stackless process has an arena).
22. **Made the default allocation path a stable `GlobalAlloc` shim** registered as `#[global_allocator]` over the process-local `ProcessArena`. The unstable `Allocator` trait is retained only for explicit per-region allocation, so the default path no longer pins nightly on the allocator's account.
23. **Sized the arena from policy.** The constructor-synthesized `HEAP` region is sized from `ResourceBudget.arena_bytes` (SENTINEL §5.5), never from a manifest segment; the budget's `max_regions` may tighten `MAX_REGIONS` but never loosen it.
24. **Fixed the capability epoch comparison at 32 bits on both sides** (token and region), documenting and accepting the 2³² aliasing bound and noting the integrity/MAC field mitigates forgery, not honest aliasing. (Was flagged for resolution in v0.2.0.)
25. **Made constructor rollback frame-exact** via an explicit staging list, with `free_frame`'s idempotency restated as a caller contract so a double free is a constructor bug rather than a tolerated operation.
26. **Pointed execution-model semantics to EXEC-MODEL-SPEC v0.5.0.** This document owns the memory structures; suspension, resume, cold-start, recovery, and the Rune substrate are owned there and are not duplicated here.

⸻

*End of Specification.*
