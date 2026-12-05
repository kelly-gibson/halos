# ADR-0001: Memory-ordering discipline for the frame allocator and arena

Status: Accepted (spike outcome; feeds the production `frame-alloc` and `arena` work)
Scope: HALOS-MEMORY-SPEC v0.5.0, §4.2 (frame allocator) and §4.5 (arena)
Supersedes: nothing
Spike: `infra-memory-subsystem-spike` (throwaway; this ADR is its durable output)

## Context

The spike asked whether the lock-free frame allocator and bump arena can be
built `#![no_std]` with no external crates, and whether their `Relaxed` /
`compare_exchange_weak` discipline is correct under real concurrency. The two
"answered when green" targets — `arena_is_correct_under_concurrency` and
`frame_allocator_never_double_allocates` — were initially treated as the proof
of ordering correctness. They are not, and recognizing why is the substance of
this decision.

## Decision 1: The steady-state correctness is settled by argument, not by the stress run

Both allocators mutate shared state exclusively through read-modify-write (RMW)
operations on individual atomics: the arena advances a single `bump`; the frame
allocator claims a bit within a single bitmap word. The memory model guarantees
that an atomic RMW always observes the immediately preceding value in that
location's *modification order*, and this guarantee holds at `Relaxed`.

For the arena, the modification order of `bump` is a total order; each
successful `compare_exchange` reads the value its predecessor wrote, so no two
successful allocations can read the same `current`, so the handed-out ranges are
pairwise disjoint. For the frame allocator, the same argument applies per word:
once a successful CAS sets bit *k*, the next successful CAS on that word reads a
value with bit *k* already set, so `trailing_ones` selects a different bit; no
frame is claimed twice.

Two consequences follow. First, the disjointness and no-double-allocate
properties are **ordering-independent** — they hold identically under `Relaxed`,
`Acquire`/`Release`, `SeqCst`, or a mutex. The stress tests therefore cannot
distinguish a correct ordering choice from an incorrect one; passing green
validates the *implementation* (that a failed CAS retries on the freshly
observed value rather than reusing a stale one), not the ordering. Second,
because no data is published *through* either location — the bytes an arena
hands out are already-mapped memory, and a bitmap bit is bookkeeping whose
backing validity comes from the page mapping — there is no acquire/release
obligation in the steady state. `Relaxed` is correct, and is retained.

## Decision 2: Initial-state publication is the one ordering-sensitive obligation, and is a stated precondition

The single place where ordering genuinely bites is *initialization*, not steady
state. `FrameAllocator::new` seals the phantom tail of the final bitmap word
with a `Relaxed` store, sound only under the single ownership that holds during
construction. For that seal to be visible to a *different* core's first
`alloc_frame`, the shared `&FrameAllocator` must be published across a
`Release`/`Acquire` edge. A `Relaxed` publication would permit another core to
observe an unsealed tail word and hand out a frame past `frame_count`.

The type cannot enforce this; it is a boot-discipline invariant. The production
boot path must publish the allocator through a once-cell whose ready flag is
stored `Release` and loaded `Acquire`, or rely on an equivalent edge in the
secondary-core startup (SIPI) handshake. This ADR records the requirement as a
precondition on the allocator's construction, and the type carries it as a
prominent doc comment.

## Decision 3: The post-seal bounds check is dead code, and its removal is proven sound

With the tail sealed, the hot path carries no `frame >= frame_count` guard. This
is sound: within any word, `trailing_ones` returns the index of the lowest clear
bit; sealed phantom bits are set, so the returned bit is either a valid frame or,
if every valid bit in that word is taken, the word reads `u64::MAX` and the scan
skips it. In the final word the only clear bits are positions `0..(frame_count %
64)`, which map exactly to frames below `frame_count`. No phantom frame is ever
returned, so the guard could never fire. The retained `frame_count` field exists
solely to police `free_frame`'s exactly-once contract via debug assertions.

## Decision 4: Alignment round-up is overflow-checked (hazard, confirmed empirically)

The prior `align_up` rounded with an unchecked `addr + align - 1`, guarded only
by a comment claiming the add "cannot wrap in practice." For an arena mapped near
the top of the address space it can. Reproduced directly: with `addr =
usize::MAX - 32` and `align = 64`, a debug build panics (`attempt to add with
overflow`) and a release build computes an aligned address of `0x0` — a pointer
*below* `base`, which then passes the `<= end` check and is returned. The fix
makes `align_up` return `Option<usize>`, with overflow yielding `None` that
`alloc_raw` turns into a null return. The cost is one `checked_add` on a path
that is already a CAS loop; there is no SIMD opportunity in two ALU operations.

## Decision 5: The arena carries provenance; the kernel exposes it, the host inherits it

`alloc_raw` previously returned `aligned as *mut u8`, a pointer fabricated from
an integer and therefore without provenance. Address-only comparison can show
disjointness of *numbers*; it cannot show disjointness of *memory*, and the
moment a test writes through a returned pointer to prove real non-aliasing, the
integer-to-pointer cast is what a provenance checker (Miri) flags.

The arena now stores `base` as a pointer and derives every result by offsetting
from it (`base.wrapping_add(offset)`), so handed-out pointers carry the backing
allocation's provenance. In the kernel, `base` is the mapped region address
exposed as a pointer — honest, because a kernel's addresses come from the page
tables. On the host harness, `base` is a real allocation's pointer, which keeps
the write-through-pointer concurrency test sound under Miri. The same
`alloc_raw` body serves both; only the construction of `base` differs. The raw
pointer field withholds the auto-derived `Send`/`Sync`; both are reinstated by
hand with the justification that `base` is never dereferenced by the arena and
all observable mutation is serialized through `bump`, so no two threads can
obtain aliasing pointers.

## Decision 6: Zero-size allocation is a caller error

`Layout` permits a zero-size request, but a zero-size allocation does not advance
`bump`, so two of them would return the same pointer and silently violate the
pairwise-disjoint invariant. The arena backs a `GlobalAlloc` shim, whose contract
already forbids a zero-size request. `alloc_raw` therefore documents `size > 0`
as a precondition and debug-asserts it, rather than minting dangling pointers for
a case that cannot legitimately arise.

## What each form of testing validates

- **Single-threaded examples** fix behavior at boundaries (exact fill, the
  sealed tail, non-monotone exhaustion, the high-address overflow). They are the
  cheapest regression net and are retained.
- **Thread stress** (the two SPIKE targets) guards the *implementation* against
  stale-value reuse and exercises the provenance-carrying write path; it does
  not, and cannot, validate the ordering choice (Decision 1). Both now pass,
  repeatedly, under release optimization.
- **`loom` (planned, dev-dependency)** is the mechanical complement. For the
  steady state it offers exhaustive interleaving coverage of the CAS loops,
  stronger than random stress, though still ordering-agnostic by Decision 1.
  Its decisive value is modeling **publication** (Decision 2): seal-then-publish
  on one thread, `alloc_frame` on another, asserting that a missing
  `Release`/`Acquire` edge is caught. Wiring note: alias the atomics behind a
  `#[cfg(loom)]` module, and drop `const` from any constructor `loom` touches,
  since `loom`'s atomics are not `const`-constructible.
- **`proptest` (planned, dev-dependency)** over random `(size, align)` sequences:
  every non-null return aligned and within `[base, end)`, all live ranges
  pairwise disjoint, `bump` monotone, and a failed allocation leaving `bump`
  untouched.

The "no external crates" rule binds the shipped `#![no_std]` trusted base only;
`loom` and `proptest` are dev-dependencies invisible to the production build and
consistent with that constraint.

## Status of the spike question

Answered. The allocators build `#![no_std]` with no external crates; `Relaxed`
is correct for steady state by Decision 1; the residual publication obligation is
specified by Decision 2; the two latent hazards are closed by Decisions 4 and 5.
The remaining mechanical confirmation (loom on publication, proptest on the
arena) is scoped above and does not gate the spec, which may proceed to the
constructor.
