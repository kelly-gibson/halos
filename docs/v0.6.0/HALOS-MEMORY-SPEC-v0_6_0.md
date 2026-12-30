# HALOS Memory & Capability-Isolation Specification

## Core Structures, Typestate Page Tables, `RegionBacking`, and Pure Slot-Capability Isolation

**Version:** 0.6.0  
**Status:** Normative Specification  
**Supersedes:** `HALOS-MEMORY-SPEC-v0_5_0.md`  
**Depends on:** `HALOS-DESIGN-OVERVIEW-v0_6_0.md`, `SENTINEL-SPEC-v0_6_0.md`, `EXEC-MODEL-SPEC-v0_6_0.md`, `SENTINELPROC-CONTRACT-v0_6_0.md`, `IOMMU-IO-SPEC-v0_6_0.md`, `BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md`, `HTRACE-SPEC-v0_6_0.md`, `VFS-SPEC-v0_6_0.md`, `ADR-0001-frame-and-arena-ordering.md`.  
**Audience:** Kernel and runtime engineers implementing `halos-kmem`, `halos-mem`, `halos-cap`, `halos-rt`, and `src/arch/paging.rs`; formal verification engineers maintaining `RegionOwnership.als`, `CSpaceIsolation.als`, `CapFlow.tla`, and `ConstructorAtomicity.tla`.

---

## 0. Summary of Normative Changes in v0.6.0

1. **Crate Decoupling (`halos-kmem` vs. `halos-rt`) & Zero-External-Crate Ring 0:** Ring 0 never imports `halos-rt`, `spin`, `lazy_static`, or `x86_64`. Physical frame allocation (`FrameAllocator`, linear `OwnedPhysFrame`, dynamic `[FrameMeta; N]`) lives in `halos-kmem` (`ADR-0001-frame-and-arena-ordering.md`).
2. **Dynamic Boot-Sized `[halos_kmem::FrameMeta; N]` & Unbounded Page Tables:** Lifts both `MAX_PHYS_FRAMES = 65_536` (256 MiB ceiling) and `MAX_PT_FRAMES = 64` per page-table root via boot-carved `PHYS_MAP_BASE` metadata arrays, explicit `FrameState` typestates, and intrusive `FrameMeta.next_frame` lists (§4.2).
3. **`Protection::None`, `SegmentPerms::ReadOnlyAfterReloc` (`RELRO`), & Direct-Map `.text` Population:** Adds `Protection::None` so `GUARD` regions never masquerade as `ReadOnly`. Adds `SegmentPerms::ReadOnlyAfterReloc` for GOT/vtable relocation sections and **unconditionally forbids relocations into `ReadExecute` or `ReadOnly`**. `.text` frames are populated via `PHYS_MAP_BASE` and mapped directly as `Protection::ReadExecute` — user PTEs are **never** writable for executable frames at any instant (§4.4, §7).
4. **Complete `RegionBacking` Ownership:** Introduces `RegionBacking::{Ram, Guard, MmioBar, DmaPinned, IoQueuePool, TopologyState}` so **100% of persistent user PTEs (`PML4[0..255]`)** reside in `ProcessMemory.regions`. Ring 3 never receives host `PhysFrameId` or `PhysAddr` values (`IOMMU-IO-SPEC-v0_6_0.md`) (§4.4).
5. **Linear Page-Table Typestates (`StagingRoot` → `PublishedRoot`):** Separates unpublished construction roots (`StagingRoot`, **0 TLB shootdown IPIs**) from live `PCID`-tagged roots (`PublishedRoot { inner, pcid, active_cpus: AtomicCpuMask }`, **at most 1 targeted batched IPI** on teardown) (§4.3).
6. **`PHYS_MAP_BASE` `ValidatedUserSlice<'space>`:** Replaces byte-loop `STAC`/`CLAC` `uaccess`, hardcoded `USER_IO_MMIO_BASE` blacklists, and `CR3`-swapping IPC copies with region-resolved slices over `RegionBacking::Ram` copied directly through `PHYS_MAP_BASE` (§4.5).
7. **Pure Slot-Capability `CSpace`, MAC-Free `KernelCap`, & Ring-0 `DomainTable`:** Deletes `Capability(u128)`, `CapPair`, `CapSecret`, 24-bit MACs, and 32-bit epochs. `CSpace` stores non-`Copy` `KernelCap` variants with 64-bit `NonZeroEpoch` and linear RAII resource handles (`OwnedDeviceGrant`, `OwnedIoQueueGrant`, `OwnedTraceSession`). Replaces the dead v0.5.0 `CapDomainTable` sidecar with the kernel's live `DomainTable` enforcing `DomainPolicy` ceilings and $O(\text{subtree})$ generational revocation (§6).
8. **Option B $O(\text{cores})$ `CorePollStack` & Kernel-Owned `exec::FrameMeta`:** Eliminates per-process 16 KiB `STACKLESS_POLL_STACK_BASE_VA` allocations. Each CPU owns one `CorePollStack` grafted at `PML4[255]` (`CORE_POLL_STACK_VA`) exclusively during bounded stackless poll steps and hardware-dirty-bit scrubbed + unmapped + `INVPCID`-flushed on exit (§4.7). Stackless continuation metadata (`exec::FrameMeta`) moves out of Ring-3 writable `HEAP` into Ring-0 `ProcessMemory` (§4.8).

---

## 1. Canonical x86_64 Virtual Address Map

HALOS enforces a strict 48-bit canonical virtual address partition across all `CR3` roots:

| PML4 Indices | Canonical Virtual Range | Access | Purpose & Ownership |
| :--- | :--- | :---: | :--- |
| `PML4[0]` (`[0..0x1000)`) | `0x0000_0000_0000_0000 .. 0x0000_0000_0000_1000` | Unmapped | Null-dereference hardware guard page (`USER_VA_MIN = 0x1000`). |
| `PML4[0..255]` | `0x0000_0000_0000_1000 .. 0x0000_7F80_0000_0000` | `U=1` | Per-process persistent `AddressSpace` (`USER_SPACE_VA_LIMIT`). **100% of present PTEs map to `ProcessMemory.regions`.** |
| `PML4[255]` | `0x0000_7F80_0000_0000 .. 0x0000_7FFF_FFFF_F000` | `U=1` (transient) | Reserved system-wide for Option B `CorePollStack` (`CORE_POLL_STACK_VA`). **`PML4[255] == 0` whenever not actively `StacklessPolling`.** |
| Top Lower Page | `0x0000_7FFF_FFFF_F000 .. 0x0000_8000_0000_0000` | Unmapped | Structural `SYSRETQ` canonical boundary guard (CVE-2012-0217). |
| `PML4[256..384]` | `0xFFFF_8000_0000_0000 .. 0xFFFF_C000_0000_0000` | `U=0, RW+NX` | `PHYS_MAP_BASE`: Physical RAM direct map (up to 64 TiB, dynamically populated from `BootInfo` usable RAM). |
| `PML4[384..416]` | `0xFFFF_C000_0000_0000 .. 0xFFFF_D000_0000_0000` | `U=0, UC+RW+NX` | `MMIO_WINDOW_BASE`: Supervisor MMIO remap window (LAPIC, IOAPIC, VT-d/AMD-Vi, PCIe ECAM `MCFG` > 4 GiB). |
| `PML4[416..448]` | `0xFFFF_D000_0000_0000 .. 0xFFFF_E000_0000_0000` | `U=0, RW+NX` | `KERNEL_STACK_WINDOW_BASE`: Guard-bounded `PerCpu` supervisor stacks (`guard_va` strictly `NOT PRESENT`). |
| `PML4[511]` | `0xFFFF_FFFF_8000_0000 .. 0xFFFF_FFFF_FFFF_FFFF` | `U=0, 4K W^X` | `KERNEL_VMA_BASE`: Higher-half kernel `.text` (`RX`), `.rodata` (`RO+NX`), `.data`/`.bss` (`RW+NX`). |

Hardware `IA32_EFER.NXE = 1`, `CR0.WP = 1`, `CR4.SMEP = 1`, `CR4.SMAP = 1` (with zero `STAC`/`CLAC` user-memory dereferences; see §4.5), and `CR4.PCIDE = 1` (where supported by CPUID) are enabled on the BSP and every AP before entering the scheduler.

---

## 2. Generational Handles & Temporal Identity

Raw `u64` identifiers with `0` sentinels are prohibited in kernel state. All kernel object references use `NonZeroEpoch` and private-field `GenHandle<Tag>`:

```rust
use core::marker::PhantomData;
use core::num::{NonZeroU32, NonZeroU64};

/// Monotonically advancing 64-bit lifecycle generation (`>= 1`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct NonZeroEpoch(NonZeroU64);

impl NonZeroEpoch {
    pub const INITIAL: Self = Self(NonZeroU64::MIN); // 1

    #[inline]
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    #[inline]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

/// Stable 1-based process slot identifier (`1..=MAX_PROCESSES`); `0` is unrepresentable.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct ProcessId(pub NonZeroU64);

impl ProcessId {
    #[inline]
    pub const fn slot_index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

/// Stable 1-based domain slot identifier (`1..=MAX_DOMAINS`); `0` is unrepresentable.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct DomainId(pub NonZeroU64);

pub type Epoch = NonZeroEpoch;

/// Zero-overhead niche-optimized generational handle (`Option<GenHandle<T>>` == 16 bytes).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct GenHandle<Tag> {
    slot: u16,
    epoch: NonZeroEpoch,
    _tag: PhantomData<fn() -> Tag>,
}

impl<Tag> GenHandle<Tag> {
    #[inline]
    pub const fn slot_index(self) -> usize {
        self.slot as usize
    }

    #[inline]
    pub const fn epoch(self) -> NonZeroEpoch {
        self.epoch
    }
}

pub enum ProcessTag {}
pub enum DomainTag {}
pub enum EndpointTag {}
pub enum BootImageTag {}
pub enum TraceSessionTag {}
pub enum VfsMountTag {}

pub type ProcessHandle      = GenHandle<ProcessTag>;
pub type DomainHandle       = GenHandle<DomainTag>;
pub type EndpointHandle     = GenHandle<EndpointTag>;
pub type BootImageHandle    = GenHandle<BootImageTag>;
pub type TraceSessionHandle = GenHandle<TraceSessionTag>;
pub type VfsMountHandle     = GenHandle<VfsMountTag>;

/// Dense index (`0..MAX_REGIONS`) into a single `ProcessMemory.regions` array (`0` is valid for slot 0).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct RegionId(pub u16);
```

**Crate Placement & Unforgeable Minting (`ARCH-QA-LOG QA-003`):** `Epoch(pub NonZeroU64)` (aliased as `NonZeroEpoch`) and `RegionId(pub u16)` live in `halos-abi::types`. `GenHandle<Tag>` and the kernel tag types live in the Ring-0-only `halos-cap::handle` module (unreachable from all Ring-3 crates): `DomainHandle` is `pub(crate)`-minted solely by `DomainTable` inside `halos-cap`, while cross-crate Ring-0 tables (`ProcessTable`, `EndpointTable`, `BootModuleRegistry`, `TraceSessionTable`, `VfsMountRegistry`) mint handles exclusively through a non-`Copy`, non-`Clone` `TableMinter<Tag>` stored as a private field on the owning table.

---

## 3. Namespace Disambiguation: `halos_kmem::FrameMeta` vs. `halos_mem::exec::FrameMeta`

To prevent type-name ambiguity across physical frame management and stackless execution:

- **`halos_kmem::FrameMeta` (re-exported in `halos-mem` as `PhysFrameMeta`):** Per-4 KiB physical RAM frame bookkeeping record in the boot-sized `[halos_kmem::FrameMeta; N]` table (§4.2, `ADR-0001-frame-and-arena-ordering.md`).
- **`halos_mem::exec::FrameMeta`:** Kernel-authoritative stackless continuation descriptor (`schema_hash`, `frame_bytes`, `resume_state`, `arena_bump_off`, `poll_entry`, `frame_va`) stored inside `ProcessMemory` (§4.8, `EXEC-MODEL-SPEC-v0_6_0.md §4.2`).

---

## 4. Core Memory Subsystem Types

### 4.1 Layered Ownership Graph

```text
halos_kmem::FrameAllocator (dynamic bitmap + [halos_kmem::FrameMeta; N] in PHYS_MAP_BASE)
        │  mints linear, non-Copy OwnedPhysFrame across Acquire/Release edge
        ▼
StagingRoot (0 IPIs) ──.publish(pcid)──► PublishedRoot { pcid, active_cpus: AtomicCpuMask }
        │  maps fixed manifest VAs & monotonic synthesized ranges in PML4[0..255]
        ▼
ProcessMemory.regions: [Option<Region>; MAX_REGIONS]
        │  Protection::{None, ReadOnly, ReadWrite, ReadExecute}
        │  RegionBacking::{Ram, Guard, MmioBar, DmaPinned, IoQueuePool, TopologyState}
        ▼
ValidatedUserSlice<'space> (Ring-0 PHYS_MAP_BASE copy) & ProcessArena / ArenaRecycler (Ring-3 HEAP)
```

### 4.2 Physical Layer (`halos-kmem`): Dynamic `[FrameMeta; N]`, Typestates, & Linear `OwnedPhysFrame`

At boot (`init_phys_memory`), the kernel computes `frame_count = max_usable_ram_phys / FRAME_SIZE` across all usable `BootInfo` memory map entries, maps `[0, max_usable_ram_phys)` into `PHYS_MAP_BASE`, and carves two static slices directly from usable physical RAM:

1. `bitmap: &'static [AtomicU64]` (`frame_count.div_ceil(64)` words; `32 KiB` per GiB of RAM; `0` = free, `1` = allocated/reserved, phantom tail bits permanently sealed to `1`).
2. `meta: &'static [halos_kmem::FrameMeta]` (`frame_count` records × 16 bytes = `4 MiB` per GiB of RAM).

All reserved low memory (`< 1 MiB`), the kernel physical image, boot modules, and the carved `bitmap`/`meta` frames themselves are marked `FrameState::Reserved` with bitmap bits `1` before publishing `&'static FrameAllocator` through `OnceInit<FrameAllocator>` (`Release` store / `Acquire` load; `ADR-0001-frame-and-arena-ordering.md §2`).

```rust
pub const FRAME_SIZE: usize = 4096;
pub const FRAME_LIST_END: u64 = u64::MAX;

/// Read-only physical frame index (`phys_addr = id.0 * 4096`).
/// Copyable coordinate for intrusive list heads; NEVER accepted by `free_frame`.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct PhysFrameId(pub u64);

/// Linear, move-only ownership token for one allocated 4 KiB physical RAM frame.
/// Deliberately NOT `Copy` and NOT `Clone`. Constructible ONLY inside `halos-kmem`.
#[must_use = "OwnedPhysFrame is a linear physical resource; transfer to an owner or pass to free_frame"]
#[repr(transparent)]
#[derive(Eq, PartialEq, Debug)]
pub struct OwnedPhysFrame(u64);

impl OwnedPhysFrame {
    #[inline]
    pub const fn id(&self) -> PhysFrameId {
        PhysFrameId(self.0)
    }

    #[inline]
    pub const fn phys_addr(&self) -> u64 {
        self.0 * (FRAME_SIZE as u64)
    }
}

/// Explicit lifecycle typestate of every physical 4 KiB frame in `[FrameMeta; N]`.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum FrameState {
    Reserved            = 0, // Firmware, kernel image, boot modules, or allocator metadata (never freeable)
    Free                = 1, // Unallocated in bitmap (`bit == 0`)
    KernelStatic        = 2, // Permanent PerCpu, master PML4, CorePollStack, TopologyStateRegion, or supervisor stacks
    PageTable           = 3, // CPU user PML4/PDPT/PD/PT or IOMMU SLPT intermediate page-table frame (`next_frame`)
    UserRam             = 4, // Owned by `RegionBacking::Ram`, linked via `next_frame`
    DmaPinned           = 5, // Pinned in an `IommuDomain` SLPT (`RegionBacking::DmaPinned`); free forbidden!
    IpcBulk             = 6, // Owned by in-flight `OwnedIpcPayload::TierBBulk`
    TraceRing           = 7, // Owned by `OwnedTraceSession` per-CPU trace ring
    IoQueuePool         = 8, // Pinned in `OwnedIoQueueGrant` (`RegionBacking::IoQueuePool`); unpinned on reset before free
    VmmResetQuarantined = 9, // Defective vIOMMU-less VMM failed `IoQueue` reset; permanently isolated (`IOMMU-IO-SPEC §4.2`)
}

/// 16-byte per-frame metadata record in `PHYS_MAP_BASE` (4 records per 64-byte cache line).
#[repr(C, align(16))]
pub struct FrameMeta {
    /// Intrusive singly-linked list next-frame index (`FRAME_LIST_END` at tail).
    /// Mutated exclusively by the unique owner of the containing `PageTableRoot` or `RegionBacking`.
    pub next_frame: AtomicU64,
    /// Diagnostic owner tag (`ProcessId`, `DeviceId`, or `CoreId`).
    pub owner_tag: AtomicU32,
    /// Current `FrameState` discriminant.
    pub state: AtomicU8,
    pub flags: AtomicU8,
    pub _pad: [u8; 2],
}

pub struct FrameAllocator {
    bitmap: &'static [AtomicU64],
    meta: &'static [FrameMeta],
    frame_count: usize,
    hints: &'static [AtomicUsize],
}
```

**Allocator Invariants:**
- **Zero Arbitrary Frame Ceilings:** Both `MAX_PHYS_FRAMES = 65_536` and `MAX_PT_FRAMES = 64` are abolished. Intermediate `PDPT`/`PD`/`PT` frames of an `X86PageTableRoot` and leaf frames of `RegionBacking::{Ram, DmaPinned}` chain directly through `FrameMeta.next_frame` with $O(1)$ prepend and zero auxiliary array limits.
- **Unconditional Release-Mode Bounds & State Policing:** `FrameAllocator::free_frame(&self, frame: OwnedPhysFrame, expected_state: FrameState)` executes unconditional `assert!` checks in **both debug and release builds** (`idx < self.frame_count`, `expected_state != Reserved && expected_state != Free && expected_state != DmaPinned`, `meta[idx].state == expected_state`, and `(prev_bitmap & mask) != 0`), preventing phantom-tail unsealing and double-frees (`ADR-0001-frame-and-arena-ordering.md §3`).
- **Absorbing `KernelStatic` Stage-Then-Seal Commit (`ARCH-QA-LOG QA-023`):** `FrameState::KernelStatic` is strictly absorbing (never transitions to `Free` or any other state). Fallible multi-frame boot/supervisor allocations (`TopologyStateFrames::allocate_kernel_static`) stage linear `OwnedPhysFrame`s in a directly-freeable state (`FrameState::UserRam`) so partial OOM/mapper errors roll back cleanly via `free_frame`, and then commit each frame one-way via `FrameAllocator::seal_kernel_static(&self, frame: OwnedPhysFrame, expected: FrameState) -> PhysFrameId`.
- **DMA Unpin Gate:** A `FrameState::DmaPinned` frame **cannot** be passed to `free_frame`. Only `IommuDomain::unmap_and_flush_iotlb` (`IOMMU-IO-SPEC-v0_6_0.md`) may transition a frame from `FrameState::DmaPinned` to `FrameState::UserRam` after synchronous SLPT clearing and IOTLB invalidation completion, after which `free_frame(..., FrameState::UserRam)` reclaims it cleanly.

### 4.3 Virtual Layer: Linear Typestate Page Tables (`StagingRoot` → `PublishedRoot`)

v0.5.0 used a single mutable page-table root type, causing `ConstructAddressSpace` to broadcast synchronous all-CPU TLB shootdown IPIs on unpublished page tables and `destroy_process` to fire $N + 1$ all-CPU IPIs. v0.6.0 encodes TLB visibility as a linear Rust typestate:

```rust
/// Hardware x86_64 4-level page-table ownership record.
/// Owns `pml4_frame` (`PML4[256..512]` cloned from master kernel PML4; `PML4[0..256]` initially 0)
/// plus an unbounded intrusive list of intermediate `PDPT`/`PD`/`PT` frames rooted at `pt_head`.
pub struct X86PageTableRoot {
    pml4_frame: OwnedPhysFrame,
    pt_head: u64,   // `PhysFrameId` raw index or `FRAME_LIST_END`
    pt_count: u32,
}

/// Unpublished page-table root used exclusively during `ConstructAddressSpace`.
/// Provably never loaded into any CPU's `CR3` and carries no `Pcid`.
#[must_use]
pub struct StagingRoot {
    inner: X86PageTableRoot,
}

impl StagingRoot {
    /// Install a leaf PTE in `PML4[0..255]` via `PHYS_MAP_BASE`.
    /// Rejects `Protection::None` (guard pages remain NOT PRESENT) and rejects `va >= USER_SPACE_VA_LIMIT`.
    /// Performs ZERO TLB flushes and ZERO cross-CPU IPIs.
    pub fn map_user_page(
        &mut self,
        alloc: &FrameAllocator,
        va: VirtAddr,
        phys: PhysFrameId,
        prot: Protection,
        cache: CacheMode, // WriteBack for Ram/DmaPinned, StrongUncacheable for MmioBar
    ) -> Result<(), MemError>;

    /// Drop write permission (`ReadWrite -> ReadOnly`) on an unpublished range (0 IPIs).
    pub fn seal_read_only(&mut self, range: PageRange) -> Result<(), MemError>;

    /// Issue a `Release` memory fence (guaranteeing all PTE and `PHYS_MAP_BASE` payload writes
    /// are globally visible before any CPU can load `pml4_phys`) and transition to `PublishedRoot`
    /// (`PageMapper::publish_root` returns `Result<PublishedRoot, (MemError, StagingRoot)>` so
    /// linear rollback never leaks frames; `ARCH-QA-LOG QA-011`).
    pub fn publish(self, pcid: Pcid) -> PublishedRoot;
}

/// Live `CR3`-loadable page-table root with exact per-CPU TLB residency tracking.
pub struct PublishedRoot {
    inner: X86PageTableRoot,
    pcid: Pcid,                  // Non-zero 12-bit hardware PCID (1..=4095) + generation epoch
    ever_loaded_cpus: AtomicCpuMask, // Cumulative bitmask of CPUs whose TLBs may cache `(pml4, pcid)`
    active_cpus: AtomicCpuMask,      // Bitmask of CPUs with this root CURRENTLY in `CR3` (0 or 1)
}
```

**TLB & Shootdown Protocol:**
1. **Construction (`StagingRoot`):** Executes **0 `INVLPG` instructions and 0 IPIs**.
2. **Context Switch (`CR3` Enter/Exit & `PCID_IN_USE` Live Bitmap, `QA-015`):** Active 12-bit hardware PCIDs (`1..=4095`; `0` reserved for `master_pml4`) are tracked in an atomic `PCID_IN_USE` bitmap and released strictly *after* `destroy_published_root`'s shootdown barrier completes, preventing wraparound collisions with long-lived daemons. `CR4.PCIDE` is enabled iff `CPUID.PCIDE && (CPUID.INVPCID || CPUID.PGE)` across BSP and all APs. When CPU $c$ loads `PublishedRoot`, it sets bit $c$ in `active_cpus` (`SeqCst`) and `prev_ever = ever_loaded_cpus.fetch_or(1 << c, SeqCst)` **before** writing `CR3`: when `CR4.PCIDE == 1`, it loads `CR3` with `NOFLUSH = 0` on first entry on CPU $c$ (`(prev_ever & (1 << c)) == 0`) and `NOFLUSH = 1` (`bit 63 = 1`) on all subsequent entries (when `CR4.PCIDE == 0`, `bit 63` is kept `0`). On switching away, CPU $c$ switches `CR3` first and then clears bit $c$ in `active_cpus` (`Release`). Targeted shootdowns use `INVPCID(SINGLE_CONTEXT, pcid)` when `INVPCID` is present, toggle `CR4.PGE` when `PCIDE && !INVPCID`, and reload `CR3` when `!PCIDE`.
3. **Runtime Device Mapping & Single-Barrier Bulk Teardown (`QA-011`):** `IO_MAP_MMIO` / `IO_ALLOC_DMA` append a `Region` (`MmioBar` or `DmaPinned`) at a fresh previously-unmapped monotonic VA (`x86_64` never caches negative TLB entries on `NOT PRESENT → PRESENT`). Full process teardown (`reclaim_published_memory`) calls `destroy_published_root` **first** without per-page unmap loops: it unconditionally `assert!`s `active_cpus.is_empty()`, sends **at most 1 batched `INVPCID` shootdown IPI strictly to `ever_loaded_cpus \ {local_cpu}`** (plus local `INVPCID` if `local_cpu` is in `ever_loaded_cpus`; `0` flushes and `0` IPIs if `ever_loaded_cpus == 0`), walks `pt_head` + `pml4_frame` once to return `PageTable` frames to `FrameAllocator`, and **only after** the shootdown barrier completes frees leaf `RegionBacking::Ram` (and unpinned `DmaPinned` / `IoQueuePool`) `OwnedFrameChain`s.

### 4.4 Regions, `Protection::None`, `SegmentPerms::ReadOnlyAfterReloc`, & `RegionBacking`

Every virtual range inside `PML4[0..255]` (`USER_VA_MIN .. USER_SPACE_VA_LIMIT`, i.e., `0x1000 .. 0x0000_7F80_0000_0000`) is represented in `ProcessMemory.regions`:

```rust
pub const USER_VA_MIN: usize = FRAME_SIZE;
pub const USER_SPACE_VA_LIMIT: usize = 0x0000_7F80_0000_0000;
pub const MAX_REGIONS: usize = 32;

/// Hardware PTE protection. W+X is structurally unrepresentable.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum Protection {
    /// Unmapped guard reservation (`PRESENT = 0`). Any read, write, or instruction fetch faults.
    None        = 0,
    /// `PRESENT | USER_ACCESSIBLE | NO_EXECUTE`
    ReadOnly    = 1,
    /// `PRESENT | WRITABLE | USER_ACCESSIBLE | NO_EXECUTE`
    ReadWrite   = 2,
    /// `PRESENT | USER_ACCESSIBLE` (`WRITABLE = 0`, `NO_EXECUTE = 0`)
    ReadExecute = 3,
}

impl Protection {
    #[inline]
    pub const fn permits_read(self) -> bool {
        !matches!(self, Self::None)
    }

    #[inline]
    pub const fn permits_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }

    #[inline]
    pub const fn permits_exec(self) -> bool {
        matches!(self, Self::ReadExecute)
    }

    #[inline]
    pub const fn is_subset_of(self, grant: Self) -> bool {
        match (self, grant) {
            (Self::None, _) => true,
            (Self::ReadOnly, Self::ReadOnly | Self::ReadWrite | Self::ReadExecute) => true,
            (Self::ReadWrite, Self::ReadWrite) => true,
            (Self::ReadExecute, Self::ReadExecute) => true,
            _ => false,
        }
    }
}

/// Manifest segment permissions (`SENTINEL-SPEC-v0_6_0.md §5.4`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum SegmentPerms {
    ReadOnly           = 0, // .rodata: relocations FORBIDDEN; mapped ReadOnly
    ReadWrite          = 1, // .data / .bss: relocations permitted; mapped ReadWrite
    ReadExecute        = 2, // .text: relocations FORBIDDEN; populated via PHYS_MAP_BASE, mapped ReadExecute
    ReadOnlyAfterReloc = 3, // .data.rel.ro / GOT (RELRO, alias `RelRo`): relocated via PHYS_MAP_BASE, mapped ReadOnly!
}

impl SegmentPerms {
    pub const RELRO: Self = Self::ReadOnlyAfterReloc;
}

/// Authoritative physical backing classification of a `Region`.
pub enum RegionBacking {
    /// Kernel-allocated RAM frames (`FrameState::UserRam`) chained via `FrameMeta.next_frame`.
    /// Eligible for `ValidatedUserSlice` access and bulk-reclaimed to `FrameAllocator` on Drop.
    Ram {
        frame_head: u64, // `PhysFrameId` raw index or `FRAME_LIST_END`
        page_count: u32,
    },
    /// Unmapped virtual address reservation (`prot` MUST equal `Protection::None`).
    /// Owns zero frames; prevents overlapping allocations and triggers `#PF` on stack overflow.
    Guard,
    /// Device PCIe MMIO BAR (`IOMMU-IO-SPEC-v0_6_0.md`). Mapped `StrongUncacheable` (`PCD | PWT | NX`).
    /// Structurally excluded from `ValidatedUserSlice`; physical BAR is never passed to `FrameAllocator`.
    MmioBar {
        phys_base: u64,
        bdf: PciBdf,
        bar_index: u8,
    },
    /// IOMMU-isolated DMA buffer (`FrameState::DmaPinned`, `IOMMU-IO-SPEC-v0_6_0.md`).
    /// Ring 3 observes `(pages.start, iova_base)` ONLY — NEVER `PhysFrameId`!
    /// Reclaimed ONLY after `OwnedDeviceGrant` unmaps SLPT and flushes IOTLB.
    DmaPinned {
        frame_head: u64,
        iova_base: IoVa,
        bdf: PciBdf,
        perm: DmaPerm,
        page_count: u32,
    },
    /// Kernel-mediated `IoQueue` zero-copy pool (`FrameState::IoQueuePool`, `IOMMU-IO-SPEC-v0_6_0.md §4.2`).
    /// Pinned inside `OwnedIoQueueGrant` for vIOMMU-less microVMs; unpinned after verified device reset.
    IoQueuePool {
        frame_head: u64,
        bdf: PciBdf,
        page_count: u32,
    },
    /// Kernel-preserved `TopologyStateRegion` (`FrameState::KernelStatic`, `SENTINEL-SPEC-v0_6_0.md §4.3.2`).
    /// Mapped exclusively in `SupervisorCore` (`TOPOLOGY_REGION_VA`); PTEs unmapped on Core fault WITHOUT freeing frames!
    TopologyState {
        frame_head: u64,
        page_count: u32,
    },
}

pub struct Region {
    pub id: RegionId,
    pub epoch: NonZeroEpoch,
    pub pages: PageRange,
    pub prot: Protection,
    pub attrs: RegionAttrs,
    pub backing: RegionBacking,
}
```

**`RegionOwnership` Bijection Invariant:**
1. `matches!(region.backing, RegionBacking::Guard) <==> (region.prot == Protection::None) <==> region.attrs.contains(RegionAttrs::GUARD)`.
2. Every `PRESENT` leaf PTE in `PML4[0..255]` of a `PublishedRoot` belongs to a unique `(Region, page_offset)` in `ProcessMemory.regions` whose `RegionBacking` is `Ram`, `MmioBar`, `DmaPinned`, `IoQueuePool`, or `TopologyState`, and whose PTE flags match `(region.prot, region.backing)`.
3. No ad-hoc out-of-table mappings (`IoResourceTracker` side-maps or `STACKLESS_POLL_STACK_BASE_VA` side-maps) exist anywhere in Ring 0.

### 4.5 Cross-Address-Space Memory Access: `ValidatedUserSlice<'space>` via `PHYS_MAP_BASE`

HALOS has zero demand paging: every readable/writable user buffer is backed by pinned physical RAM frames. v0.6.0 deletes byte-at-a-time `STAC`/`CLAC` `uaccess`, deletes `[USER_IO_MMIO_BASE, +64 pages)` VA blacklists, and deletes `CR3`-swapping IPC delivery in favor of **`ValidatedUserSlice<'space>`** and **`ValidatedUserSliceMut<'space>`**:

```rust
pub const MAX_VALIDATED_SLICE_PAGES: usize = 20; // Covers 64 KiB Tier-B IPC + page straddle

/// Safe, provenance-free physical-frame chunk descriptor (`ARCH-QA-LOG QA-013`).
/// Translated to `PHYS_MAP_BASE + frame.0 * 4096 + offset` inside `X86PageMapper`,
/// keeping `halos-mem` and `halos-ipc` 100% `#![forbid(unsafe_code)]` and Miri-clean.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PhysSliceChunk {
    pub frame: PhysFrameId,
    pub offset: u16,
    pub len: u16,
}

/// Proof that a contiguous user virtual byte slice `[va, va + len)` lies entirely within a single
/// `RegionBacking::Ram` region (or local `CorePollStack` during synchronous syscalls) with required rights,
/// pre-resolved to direct-mapped `PHYS_MAP_BASE` physical frame chunks.
pub struct ValidatedUserSlice<'space> {
    va: u64,
    total_len: usize,
    chunk_count: u8,
    chunks: [PhysSliceChunk; MAX_VALIDATED_SLICE_PAGES],
    _borrow: PhantomData<&'space ProcessMemory<PublishedRoot>>,
}

pub struct ValidatedUserSliceMut<'space> {
    va: u64,
    total_len: usize,
    chunk_count: u8,
    chunks: [PhysSliceChunk; MAX_VALIDATED_SLICE_PAGES],
    _borrow: PhantomData<&'space ProcessMemory<PublishedRoot>>,
}

/// Lifetime-free writable slice descriptor stored exclusively inside `ProcessSlotState::ParkedRecv`
/// while `(owner_pid, owner_epoch)`'s `ProcessMemory` remains pinned in its `ProcessTable` slot (`QA-013`).
pub struct ParkedUserSliceMut {
    owner_pid: ProcessId,
    owner_epoch: NonZeroEpoch,
    va: u64,
    total_len: usize,
    chunk_count: u8,
    chunks: [PhysSliceChunk; MAX_VALIDATED_SLICE_PAGES],
}
```

**Resolution & Copy Guarantees (`ARCH-QA-LOG QA-013`):**
1. **Single-Region `Ram` Containment & Structural MMIO/Guard Exclusion:** For `len > 0` (`<= 65_536`), `validate_slice` / `validate_slice_mut` require `[va, va + len)` (`< USER_SPACE_VA_LIMIT`) to lie **wholly within a single `Region`** in `ProcessMemory.regions` whose `backing == RegionBacking::Ram` and whose `prot` permits read/write, resolving every covered 4 KiB page via `lookup_published`. Cross-region straddles, unmapped holes, `Guard`, `MmioBar`, `DmaPinned`, `IoQueuePool`, and `TopologyState` fail immediately with `SyscallStatus::InvalidArgument`. For `len == 0`, validation succeeds cleanly with `chunk_count = 0` provided `va < USER_SPACE_VA_LIMIT` and `va` does not lie inside any `MmioBar` or `Guard` region. Multi-output syscalls (`EndpointRecv`, `TRACE_SESSION_DRAIN`) validate both output slices against `&'space ProcessMemory` and reject `a.overlaps(&b)` (`InvalidArgument`).
2. **Synchronous Stackless Poll-Stack Allowance (`ActivePollStackFrames` & `try_into_parked`, `QA-018`):** When resolving a **non-parked, synchronous** syscall buffer for the currently executing process on `cpu` while `cpu.current` is `RunningMode::StacklessPolling` (`poll_stack: Some(&ActivePollStackFrames)` and `mem.is_stackless()`), a slice lying wholly within `[CORE_POLL_STACK_VA, CORE_POLL_STACK_TOP_VA)` resolves directly to `cpu.poll_stack.stack_frames[0..4]` in `PHYS_MAP_BASE`. `ValidatedUserSliceMut` exposes only fallible `try_into_parked(self) -> Result<ParkedUserSliceMut, MemError>`, rejecting poll-stack slices with `MemError::CorePollStackCannotPark` (`SyscallStatus::InvalidArgument`) so `ParkedRecv` can structurally never reference `CorePollStack`.
3. **Zero-`CR3`-Switch Direct-Map Copy:** `copy_to_kernel`, `copy_from_kernel`, and direct sender-to-receiver `copy_user_to_user` iterate `chunks[..chunk_count]` via `PageMapper::{read_frame, write_frame, copy_frame_to_frame}` (`ptr::copy_nonoverlapping` over `PHYS_MAP_BASE` on x86_64), requiring **zero `CR3` switches, zero TLB flushes, zero bounce buffers, and zero `SMAP` `STAC`/`CLAC` windows**.

### 4.6 Ring-3 Allocators (`halos-rt`): `ProcessArena` & Bitmap-Slab `ArenaRecycler`

Inside Ring 3 (`halos-rt`), the constructor-synthesized `HEAP` region (`RegionAttrs::HEAP`, `Protection::ReadWrite`, `RegionBacking::Ram`) backs two `#![no_std]` allocators whose memory-ordering and provenance rules are specified in `ADR-0001-frame-and-arena-ordering.md`:

1. **`ProcessArena`:** Lock-free `Relaxed` CAS bump allocator (`ArenaGlobal` `#[global_allocator]`) deriving pointers strictly from provenance-carrying `base: *mut u8` with overflow-checked `align_up -> Option<usize>`.
2. **`ArenaRecycler`:** Bounded segregated slab allocator (`RecyclerGlobal` `#[global_allocator]` for long-running services) maintaining 9 power-of-two size classes (`16 ..= 4096` bytes) over **out-of-band `u64` occupancy bitmaps (`SlabDesc.occupied`)**. Zero freelist pointers are stored inside freed user payload blocks, eliminating in-band heap corruption and detecting 100% of double-frees (`free(a); free(b); free(a)`) and invalid frees in $O(1)$.

### 4.7 Execution Stacks: Persistent `ProcessStack` vs. Option B $O(\text{cores})$ `CorePollStack`

HALOS v0.6.0 enforces an exact physical separation between stackful and stackless stack memory:

#### A. Stackful Processes (`ExecFlavour::Stackful`)
Own a dedicated per-process `STACK` region (`Protection::ReadWrite`, `RegionBacking::Ram`) bounded immediately below by a `GUARD` region (`Protection::None`, `RegionBacking::Guard`) inside `PML4[0..255]`. Both regions sit in `ProcessMemory.regions` and count against `ResourceBudget`.

#### B. Stackless Processes (`ExecFlavour::Stackless` — Option B `CorePollStack`)
Own **zero per-process stack frames and zero stack regions** in `ProcessMemory.regions`. Instead, each online CPU core $c$ owns one dedicated **`CorePollStack`** allocated once at SMP bring-up (`7 × 4 KiB = 28 KiB` per CPU core; $O(\text{cores})$ total system cost):

```rust
pub const CORE_POLL_GUARD_LOWER_VA: usize = 0x0000_7F80_0000_0000; // PML4[255]->PDPT[0]->PD[0]->PT[0][0]: NOT PRESENT
pub const CORE_POLL_STACK_VA: usize       = 0x0000_7F80_0000_1000; // PT[0][1..=4]: 16 KiB U=1 | RW | NX (G=0!)
pub const CORE_POLL_STACK_TOP_VA: usize   = 0x0000_7F80_0000_5000; // PT[0][5]: NOT PRESENT (upper underflow guard)
pub const CORE_POLL_STACK_PAGES: usize    = 4;

pub struct CorePollStack {
    pdpt_frame: OwnedPhysFrame,                        // FrameState::KernelStatic
    pd_frame: OwnedPhysFrame,                          // FrameState::KernelStatic
    pt_frame: OwnedPhysFrame,                          // FrameState::KernelStatic
    stack_frames: [OwnedPhysFrame; CORE_POLL_STACK_PAGES], // FrameState::KernelStatic, zeroed at boot
    pt_virt: *mut [u64; 512],                          // Direct-mapped leaf PT in PHYS_MAP_BASE
    pml4e_bits: u64,                                   // pdpt_phys | PRESENT | WRITABLE | USER | NX
}
```

**Hardware-Sound Zero-Leakage Protocol (Normative):**
1. **Quiescent Invariant:** Whenever a stackless process $P$ is not actively executing on a CPU (`Constructed`, `Runnable`, `QuiescentAwait`, `Suspended`, `Faulted`), `PML4[255]` in $P$'s `PublishedRoot` is **strictly `0` (`NOT PRESENT`)**.
2. **Poll Enter (CPU $c$):**
   - Assert $P$'s `active_cpus` is empty (single-threaded process exclusivity).
   - Write `pml4_virt(P)[255] = cpu.poll_stack.pml4e_bits` via `PHYS_MAP_BASE` (single 8-byte write).
   - Load $P$'s `(cr3_phys, pcid)`, arm CPU $c$'s LAPIC one-shot watchdog timer for `MAX_POLL_SLICE_US`, scrub non-argument GPRs and XMM/YMM registers, and enter `_halos_poll_entry` at `RSP = CORE_POLL_STACK_TOP_VA - 8`.
3. **Non-Preemptible Across Domains:** While $P$ is in `RunningMode::StacklessPolling` on CPU $c$, CPU $c$ **never** context-switches to another Ring-3 process. If $P$ fails to invoke `OpSelector::PollPark` or `Exit` before `poll_deadline_tsc`, CPU $c$ faults $P$ with `FaultKind::PollTimeout` (`EXEC-MODEL-SPEC-v0_6_0.md §4.4`).
4. **Poll Exit (`PollPark`, `Exit`, `PollTimeout`, Hardware Exception, or `DestroyProcess`):**
   - **Step 1 (Unmap):** Write `pml4_virt(P)[255] = 0`.
   - **Step 2 (Hardware + Direct-Map Dirty-Bit Scrub, `ARCH-QA-LOG QA-020`):** Read `cpu.poll_stack.pt_virt` entries `1..=4` and atomically take `kdirty = cpu.poll_stack_kernel_dirty.swap(0)` (the 4-bit mask set whenever a Ring-0 output syscall writes into a validated `CorePollStack` slice through `PHYS_MAP_BASE`, which sets `PTE.D` on `PHYS_MAP_BASE` rather than `PT[0][1..=4]`). For each page $k \in \{0..3\}$ where `(PT[0][k + 1] & PTE_DIRTY) != 0 || (kdirty & (1 << k)) != 0`, zero all 4,096 bytes of `stack_frames[k]` via `PHYS_MAP_BASE` and clear `PTE_ACCESSED | PTE_DIRTY` in `PT[0][k + 1]`. (Pages touched by neither Ring 3 nor Ring-0 `PHYS_MAP_BASE` writes remain provably `0x00` and skip zeroing.)
   - **Step 3 (Local TLB & Paging-Structure Cache Flush):** Execute `INVPCID(SINGLE_CONTEXT, P.pcid)` on CPU $c$ (falling back to reloading `CR3` with `NOFLUSH = 0` on CPUs lacking `INVPCID`). Because `PML4[255]` was non-zero **only** while $P$ ran exclusively on CPU $c$, no remote CPU could have cached `PML4[255]` in its TLB or paging-structure caches — **0 cross-CPU IPIs are required**, and cross-domain stack data leakage is mathematically impossible.

### 4.8 `ProcessMemory` & Kernel-Authoritative `exec::FrameMeta`

`FrameHeader` is deleted from Ring-3 writable `HEAP` memory. Continuation metadata resides exclusively in Ring-0 `ProcessMemory`:

```rust
pub mod exec {
    use super::VirtAddr;

    pub const MAX_CAPTURED_FRAME_BYTES: usize = 4096;
    pub const MAX_FRAME_BYTES: usize = MAX_CAPTURED_FRAME_BYTES;

    /// Kernel-authoritative stackless continuation metadata (NEVER mapped writable in Ring 3).
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub struct FrameMeta {
        pub schema_hash: [u8; 32], // BLAKE3 schema hash from validated Manifest / .note.halos
        pub frame_bytes: u32,      // Exact byte size of `S: PodContinuation` (`1..=MAX_CAPTURED_FRAME_BYTES`)
        pub resume_state: u32,     // Updated ONLY by Constructor or `OpSelector::PollPark`
        pub arena_bump_off: u32,   // Intra-epoch ProcessArena offset recorded on `PollPark`
        pub poll_entry: VirtAddr,  // Validated RX entry thunk VA
        pub frame_va: VirtAddr,    // Base VA of `S` inside `heap_range` (`[frame_va, frame_va + frame_bytes)`)
    }
}

pub enum ExecState {
    Stackful {
        stack_region: RegionId,
        guard_region: RegionId,
        entry_ip: VirtAddr,
        initial_sp: VirtAddr,
    },
    Stackless(exec::FrameMeta),
}

pub struct ProcessMemory<R> {
    pub pid: ProcessId,
    pub epoch: NonZeroEpoch,
    pub space: R,                  // `StagingRoot` during construction; `PublishedRoot` once committed
    pub heap_region: RegionId,
    pub heap_range: PageRange,
    pub heap_bump_start: VirtAddr, // `heap_range.start + align_up(sizeof(StartRecord) + frame_bytes, 16)`
    pub exec: ExecState,
    pub(crate) regions: [Option<Region>; MAX_REGIONS],
    pub(crate) region_count: usize,
}
```

---

## 5. Pure Slot-Capability Layer (`halos-cap`)

### 5.1 Elimination of Wire Tokens & Keyed MACs

`Capability(u128)`, `CapPair`, `CapSecret`, `CapAuthority::compute_mac24`, and `CSpaceEntry.full_epoch` are **deleted**. User space never holds, serializes, or passes capability values in registers or memory buffers; every capability operation references a `CapSlot(u32)` (`0..MAX_CSPACE_SLOTS`, `MAX_CSPACE_SLOTS = 64`).

### 5.2 `KernelCap` & RAII Resource Handles

Each occupied slot in a process's `CSpace` stores a non-`Copy` `CSpaceSlotEntry`:

```rust
pub struct CSpaceSlotEntry {
    /// Originating domain under which this capability was minted/delegated.
    /// Checked in O(1) against `DomainTable::is_live(grant_domain)` on every invocation!
    pub grant_domain: DomainHandle,
    pub cap: KernelCap,
}

/// MAC-free, strongly typed, non-`Copy`, non-`Clone` kernel capability object.
pub enum KernelCap {
    Memory {
        owner_pid: ProcessId,
        region: RegionId,
        epoch: NonZeroEpoch,
        rights: Protection, // ReadOnly | ReadWrite | ReadExecute (never None)
    },
    Endpoint {
        ep: EndpointHandle,
        rights: EpRights, // Send | Recv | SendRecv (`SENTINEL-SPEC §3.5`)
    },
    ImageRead {
        image: BootImageHandle,
        module_id: ModuleId,
        /// Present when installed via `CapTransferMode::LeaseUntilReply`.
        lease_reply_ep: Option<EndpointHandle>,
    },
    Authority {
        scope: AuthorityScope, // System | Domain(DomainHandle) | Process(ProcessHandle)
        rights: CapClass,      // PROC_LIFECYCLE | CONSTRUCT | IPC_ROUTE | OBSERVE | SANDBOX
    },
    /// Linear (move-only) hardware PCIe/IOMMU device capability (`IOMMU-IO-SPEC-v0_6_0.md`).
    /// Reclaimed via `CapReclaimer`: disables Bus Master, clears SLPT, flushes IOTLB, transitions `DmaPinned -> UserRam`.
    DeviceIo {
        grant: OwnedDeviceGrant,
        rights: IoClass, // MMIO | DMA | IRQ
    },
    /// Linear (move-only) paravirtual I/O queue capability (`IOMMU-IO-SPEC-v0_6_0.md`).
    IoQueue {
        grant: OwnedIoQueueGrant,
    },
    /// Linear (move-only) HTrace session capability (`HTRACE-SPEC-v0_6_0.md`).
    /// Reclaimed via `CapReclaimer`: detaches session probes and frees per-CPU session trace ring frames.
    Trace {
        session: OwnedTraceSession,
        rights: TraceClass, // READ_RING | CONFIGURE
    },
    /// Domain-scoped persistent VFS mount grant (`VFS-SPEC-v0_6_0.md`).
    VfsMount {
        mount: OwnedVfsMount,
    },
    /// Qualification-only controlled VMM shutdown capability (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md`).
    SystemShutdown {
        grant: OwnedShutdownGrant,
    },
}
```

Slot `CapSlot(0)` (`SLOT_SELF_HEAP`) is reserved in every constructed process for its own `HEAP` `KernelCap::Memory` grant and cannot be revoked or overwritten while the process generation is live. In `#![forbid(unsafe_code)]` `halos-cap`, `OwnedDeviceGrant`, `OwnedIoQueueGrant`, `OwnedTraceSession`, `OwnedVfsMount`, and `OwnedShutdownGrant` carry an armed linear drop-guard (`assert!(!self.armed)` in `Drop`) disarmed exclusively through `CapReclaimer` during `CSpace::apply_slot_mutations`, `revoke_slot`, `revoke_leases_for_endpoint`, and `drain_all` (`ARCH-QA-LOG QA-004`).

### 5.3 Explicit Slot-to-Slot Delegation & Atomic Minting (`SlotMutation`, `CapGrantSpec`, & `CapTransfer`)

`CreateProcess`, `ConstructAddressSpace`, and `RebindCapabilities` accept bounded arrays of explicit `SlotMutation` descriptors (`SENTINEL-SPEC-v0_6_0.md §3.5`), while IPC `OpSelector::EndpointSend` accepts an optional `CapTransfer` descriptor:

```rust
/// Explicit, sentinel-free monotonic rights attenuation (`ARCH-QA-LOG QA-006`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum RightsAttenuation {
    #[default]
    Keep,
    Memory(Protection),     // ReadOnly | ReadWrite | ReadExecute (`Protection::None` rejected)
    Endpoint(EpRights),     // Send | Recv | SendRecv
    Authority(CapClass),    // Non-empty subset of source `CapClass`
    DeviceIo(IoClass),      // Non-empty subset of source `IoClass`
    Trace(TraceClass),      // Non-empty subset of source `TraceClass`
    VfsMount(MountRights),  // ReadOnly (0) <= ReadWrite (1) <= SnapshotAdmin (2)
    ImageRead,              // Explicit confirmation for `KernelCap::ImageRead`
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CapTransferMode {
    /// Duplicate a copyable capability (`Memory`, `Endpoint`, `ImageRead`, `VfsMount`, `Authority`)
    /// into `dst_slot` with monotonic `RightsAttenuation`.
    /// Rejected with `CapError::LinearCapCannotCopy` for `DeviceIo`, `IoQueue`, `Trace`, and `SystemShutdown`!
    Copy { dst_slot: CapSlot },
    /// Move capability out of `src_slot` (leaving caller's `src_slot` empty) into `dst_slot`.
    /// Required for linear `DeviceIo`, `IoQueue`, `Trace`, and `SystemShutdown` grants.
    Move { dst_slot: CapSlot },
    /// Install a temporary, non-delegable `ImageRead` capability into `dst_lease_slot` of the receiver,
    /// bound to automatic kernel revocation on first send to `reply_ep_slot` (or receiver fault/exit).
    LeaseUntilReply {
        reply_ep_slot: CapSlot,
        dst_lease_slot: CapSlot,
    },
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CapTransfer {
    pub src_slot: CapSlot,
    pub mode: CapTransferMode,
    pub attenuate_rights: RightsAttenuation,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SlotOp {
    Keep,
    Revoke,
    /// Atomically mint or delegate a capability (`CapGrantSpec`, `SENTINEL-SPEC-v0_6_0.md §3.5`),
    /// checked upfront against `DomainTable` `DomainPolicy` ceilings and `.note.halos` `CSpaceLayout`.
    Replace(CapGrantSpec),
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SlotMutation {
    pub target_slot: CapSlot,
    pub op: SlotOp,
}
```

`RebindCapabilities` validates all `SlotMutation` entries upfront against a staging view and the target process's `CSpaceLayout` before committing atomically: untouched slots retain their exact `CapSlot` indices (`CapSlot(0)` `HEAP` is never wiped), and any overwritten or `Revoke`d slot drops its displaced `KernelCap` immediately upon commit.

### 5.4 Authoritative Ring-0 `DomainTable`, `DomainPolicy` Ceilings, & Subtree Revocation

v0.5.0's unused `CapDomainTable` (keyed by 32-bit `Capability(u128)` MAC tokens) is retired and replaced by the kernel's live **`DomainTable`** (`MAX_DOMAINS = 64`), indexed in $O(1)$ by `DomainHandle` and enforcing the exact `DomainPolicy` schema defined in `SENTINEL-SPEC-v0_6_0.md §3.3`:

```rust
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct DomainPolicy {
    pub allowed_cap_classes: CapClass,
    pub allowed_io_classes: IoClass,
    pub allow_io_queue: bool,
    pub allowed_trace_classes: TraceClass,
    pub max_trace_scope: TraceScopeCeiling,
    pub allow_vfs_mount: bool,
    pub allow_shutdown: bool,
    pub _pad: u8,
    pub max_processes: u16,
    pub max_memory_frames: u32,
}
// `DomainPolicy::BERTH_ZERO_PRIVILEGE` (aliased as `DomainPolicy::BERTH_CEILING`) permits ONLY
// `ENDPOINT_SEND | ENDPOINT_RECV | IMAGE_READ`, denying all lifecycle, construct, I/O, trace, VFS, and shutdown rights.

pub struct DomainSlot {
    pub epoch: NonZeroEpoch,
    pub active: bool,
    pub parent: Option<DomainHandle>,
    pub policy: DomainPolicy,
}
```

**Kernel Enforcement Rules:**
1. **Monotonic Derivation:** `derive_child_domain(parent, requested_policy)` requires `requested_policy.is_subset_of(parent.policy)` (`CapError::RightsEscalation` otherwise).
2. **Ring-0 `DomainPolicy` Ceiling Check (`BerthZeroPrivilege` by Construction):** Every `CapTransfer` and `SlotMutation` into a target process checks `cap.required_domain_policy().is_subset_of(target_domain.policy)`. Even a Byzantine `sentinel-core` attempting to transfer `Authority(CONSTRUCT)` or `DeviceIo` into `berth` is synchronously rejected by Ring 0 with `CapError::DomainCeilingExceeded`.
3. **$O(1)$ Validation + Iterative BFS `revoke_subtree`:** Every syscall capability lookup verifies `domain_table.is_live(entry.grant_domain)` (a single array index `slots[h.slot_index()]` testing `slot.active && slot.epoch == h.epoch()`). Calling `DomainTable::revoke_subtree(root)` runs a bounded zero-allocation iterative BFS (`[u16; MAX_DOMAINS]`), advances `epoch` and sets `active = false` across `root` and all descendants, and tears down all `ProcessSlot`s belonging to the revoked domains — achieving instantaneous $O(\text{subtree})$ revocation across **both** live processes and cross-domain delegated capabilities (`RevokedImpliesUnusable` in `CapFlow.tla` / `CSpaceIsolation.als`).

---

## 6. Atomic `ConstructAddressSpace` Primitive

`ConstructAddressSpace` consumes a `Manifest` validated by `sentinel-core`, a `CapSlot` holding `KernelCap::ImageRead` for the verified binary image, an optional `load_bias` (`synth_va_base`), an optional captured continuation slice (`rehydrate_frame`), a `ResourceBudget`, and `&[SlotMutation]`.

### 6.1 Mandatory Structural & W^X Validation

Before allocating frames, the kernel copies the wire command and `Manifest` into `PerCpu.scratch` via `ValidatedUserSlice` and verifies:
1. Target `ProcessSlot` is in `ProcessSlotState::ShellReserved` with matching `(pid, epoch)`.
2. `manifest.segments.len() <= MAX_REGIONS`, `mem_size >= file_size`, non-overlapping page-aligned VAs strictly inside `[USER_VA_MIN, USER_SPACE_VA_LIMIT)` (`PML4[0..255]`).
3. **Absolute Prohibition of Text & Read-Only Relocations:** Every `Relocation` (`Absolute64`, `Relative64`) must lie strictly within a segment whose `SegmentPerms` is **`SegmentPerms::ReadWrite` or `SegmentPerms::ReadOnlyAfterReloc`**. Any relocation targeting `SegmentPerms::ReadExecute` or `SegmentPerms::ReadOnly` fails immediately with `MemError::TextRelocationForbidden` / `MemError::ReadOnlyRelocationForbidden` -> `SyscallStatus::PermissionDenied` (enforced identically in `halos-berth`, `halos-sentinel-core`, and `halos-mem`).
4. `entry_point` lies strictly inside a `SegmentPerms::ReadExecute` segment.
5. **Strict `PT_TLS` Check:** If `manifest.abi.flavour` is `ExecFlavour::Stackless { .. }` and `manifest.tls.is_some()`, reject with `MemError::TlsForbiddenOnStackless` -> `SyscallStatus::InvalidArgument` (never silently drop!).
6. Total `Region` count (`segments + synthesized regions`) `<= budget.max_regions.min(MAX_REGIONS as u32)`.

### 6.2 Ordered Zero-IPI Staging Sequence

All mutations occur against an unpublished `StagingRoot` (**0 TLB shootdowns**):

1. **Allocate `StagingRoot`:** Claim one zeroed PML4 frame (`FrameState::PageTable`) with `PML4[256..512]` copied from the master kernel PML4 and `PML4[0..256]` zeroed.
2. **Populate Segments via `PHYS_MAP_BASE`:** For each `Segment`, claim zeroed `OwnedPhysFrame`s (`FrameState::UserRam`), copy `[source_offset .. source_offset + file_size)` directly from the `ImageRead` boot/bundle module through `PHYS_MAP_BASE`, and record the `Region` (`RegionBacking::Ram`).
   - For `SegmentPerms::ReadExecute` and `SegmentPerms::ReadOnly`: install leaf PTEs in `StagingRoot` **immediately** with final `Protection::ReadExecute` or `Protection::ReadOnly`. **Executable frames never have `WRITABLE = 1` in any user PTE.**
   - For `SegmentPerms::ReadWrite`: install leaf PTEs as `Protection::ReadWrite`.
   - For `SegmentPerms::ReadOnlyAfterReloc`: defer leaf PTE installation until Step 3 completes (or install `ReadOnly` after Step 3 writes through `PHYS_MAP_BASE`).
3. **Apply Relocations via `PHYS_MAP_BASE`:** Apply validated `Absolute64` / `Relative64` relocations to `ReadWrite` and `ReadOnlyAfterReloc` backing frames via `PHYS_MAP_BASE`, then install `ReadOnlyAfterReloc` leaf PTEs in `StagingRoot` as `Protection::ReadOnly` (`Region.prot = Protection::ReadOnly`).
4. **Synthesize Model-Specific Regions** (monotonic non-overlapping placement inside `[synth_va_base, USER_SPACE_VA_LIMIT)`):
   - **If `ExecFlavour::Stackless { frame_bytes, initial_state, schema_hash }`:**
     - Reserve and map `HEAP` (`Protection::ReadWrite`, `RegionAttrs::HEAP`, `RegionBacking::Ram`) sized to page-rounded `budget.arena_bytes`, verifying `sizeof(StartRecord) + frame_bytes <= budget.arena_bytes`.
     - Write `StartRecord` v2 at `heap_range.start` via `PHYS_MAP_BASE`.
     - Initialize `[frame_va .. frame_va + frame_bytes)` (`frame_va = align_up(heap_range.start + sizeof(StartRecord), 16)`):
       - *Cold start:* already zeroed (`resume_state = initial_state`, `arena_bump_off = 0`).
       - *Rehydration:* verify caller-supplied `CapturedFrame` (`captured.schema_hash == schema_hash` in constant time and `captured.bytes.len() == frame_bytes as usize`), copy `captured.bytes` into `frame_va` via `PHYS_MAP_BASE`, set `resume_state = captured.resume_state`, `arena_bump_off = 0`, and stamp `StartRecord.rehydrated_from_epoch = captured.prior_epoch.get()`.
     - Record `ExecState::Stackless(exec::FrameMeta { schema_hash, frame_bytes, resume_state, arena_bump_off: 0, poll_entry: VirtAddr(manifest.entry_point as usize), frame_va })`. **Zero stack frames are allocated.**
   - **If `ExecFlavour::Stackful { stack_pages }`:**
     - Reserve a 4 KiB `GUARD` region (`Protection::None`, `RegionAttrs::GUARD`, `RegionBacking::Guard` — no frames allocated, PTEs strictly `NOT PRESENT`), and immediately above it map `STACK` (`stack_pages * 4096 <= budget.stack_bytes`, `Protection::ReadWrite`, `RegionAttrs::STACK`, `RegionBacking::Ram`).
     - If `manifest.tls` is `Some(tls)`: reserve, populate via `PHYS_MAP_BASE`, and map `TLS` (`Protection::ReadWrite`, `RegionAttrs::TLS`, `RegionBacking::Ram`).
     - Reserve and map `HEAP` (`budget.arena_bytes`, `Protection::ReadWrite`, `RegionAttrs::HEAP`, `RegionBacking::Ram`).
     - Write the System V initial stack image (`argc`, `argv`, `envp`, `auxv` carrying `AT_PAGESZ`, `AT_HALOS_HEAP_START`, `AT_HALOS_HEAP_LEN`, `AT_HALOS_HANDLE_COUNT`, `AT_HALOS_HANDLE_BASE + i`) at the top of `STACK` via `PHYS_MAP_BASE` and record `ExecState::Stackful`.
5. **Install Capabilities:** Mint `SLOT_SELF_HEAP` (`CapSlot(0)`) and execute validated `SlotMutation`s into the shell's `CSpace` (checking `DomainPolicy` ceilings and `.note.halos` `CSpaceLayout` for every slot).
6. **Publish & Commit:** Call `staging_root.publish(alloc_pcid()) -> PublishedRoot` (issuing the `Release` fence) and transition the `ProcessSlot` atomically from `ShellReserved` to `ProcessSlotState::Constructed(LiveProcBody)`.

On any error prior to Step 6, dropping `StagingRoot` and the uncommitted `Region` array walks `FrameMeta.next_frame` lists to free **100% of staged frames** with zero TLB traffic and leaves `ProcessSlotState::ShellReserved` clean.

### 6.3 `StartRecord` v2 Layout

```rust
pub const START_RECORD_MAGIC: u32 = 0x4841_4C53; // "HALS"
pub const START_RECORD_VERSION: u16 = 2;
pub const MAX_START_HANDLES: usize = 32; // Matches `MAX_SLOT_MUTATIONS = 32` (`START_RECORD_BYTES = 288`; `QA-026`)

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum HandleKind {
    RegionGrant   = 0,
    Endpoint      = 1,
    ImageRead     = 2,
    Authority     = 3,
    DeviceIo       = 4,
    IoQueue        = 5,
    TraceSession   = 6,
    VfsMount       = 7,
    SystemShutdown = 8,
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct StartHandle {
    pub slot: u32,
    pub kind: HandleKind,
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct StartRecord {
    pub magic: u32,                  // START_RECORD_MAGIC
    pub version: u16,                // START_RECORD_VERSION (2)
    pub handle_count: u16,
    pub heap_start: u64,             // Equal to `ProcessMemory.heap_bump_start` (past StartRecord + Frame!)
    pub heap_len: u64,               // Usable ProcessArena byte length (`heap_range.end - heap_bump_start`)
    pub rehydrated_from_epoch: u64,  // `0` on cold start; `prior_epoch.get()` (`>= 1`) on rehydration
    pub handles: [StartHandle; MAX_START_HANDLES],
}
```

Note that `HandleKind` v2 distinguishes `Authority`, `DeviceIo`, `IoQueue`, and `TraceSession` from `Endpoint`, eliminating v0.5.0's mislabeling of `CapClass::SENTINEL_CORE` as `HandleKind::Endpoint`.

---

## 7. Deterministic Fault & Teardown Reclamation

Transitioning a `ProcessSlot` out of any `LiveProcBody`-owning state (`Constructed`, `Runnable`, `Running`, `QuiescentAwait`, `ParkedRecv`, `ParkedWaitSet`, `Suspended`) into `ProcessSlotState::Faulted` (on hardware exception, `PollTimeout`, or `DmaViolation`), `ProcessSlotState::Exited` (on `OpSelector::ProcessExit`), or `ProcessSlotState::Empty { next_epoch }` (on `DestroyProcess`) drops `LiveProcBody` in a deterministic, safe order:

1. **Unmap & Scrub `CorePollStack` (if `StacklessPolling`):** Clears `PML4[255] = 0`, scrubs dirty `CorePollStack` frames via `PTE.D`, and runs local `INVPCID`.
2. **Drop `CSpace` (`OwnedDeviceGrant`, `OwnedIoQueueGrant`, `OwnedTraceSession`, `OwnedVfsMount`, `ReplyLeaseToken`):**
   - For any `DeviceIo` grant: disables PCI Bus Master, clears IOMMU SLPT mappings, flushes IOTLB synchronously, and transitions `DmaPinned` frames in `ProcessMemory.regions` to `FrameState::UserRam` (`IOMMU-IO-SPEC-v0_6_0.md`).
   - For any `IoQueue` grant: resets device and transitions `IoQueuePool` frames to `FrameState::UserRam` (`IOMMU-IO-SPEC-v0_6_0.md §4.2`).
   - For any `Trace` session: detaches probes and frees per-CPU session trace ring frames (`HTRACE-SPEC-v0_6_0.md`).
   - For any `VfsMount` grant: invalidates handle in `VfsMountRegistry` (`VFS-SPEC-v0_6_0.md`).
   - Revokes any active outbound `LeaseUntilReply` slots.
3. **Drop `ProcessMemory<PublishedRoot>`:**
   - Executes **at most 1 batched TLB shootdown IPI** strictly to `ever_loaded_cpus \ {local_cpu}` (local CPU runs `INVPCID(SINGLE_CONTEXT, pcid)`).
   - Iterates `regions[0..region_count]`: frees all `FrameMeta.next_frame` lists of `RegionBacking::Ram` (and now-unpinned `DmaPinned` / `IoQueuePool` frames) to `FrameAllocator`; skips `Guard`, `MmioBar`, and kernel-preserved `TopologyState` physical ranges.
   - Walks `PublishedRoot.inner.pt_head` to free all intermediate `PageTable` frames and `pml4_frame`.
4. **Drop Pending IPC Payloads:** Any `OwnedIpcPayload::TierBBulk` held in endpoint queues closed by this teardown drops its `OwnedPhysFrame` array automatically.
5. **Epoch Advance on `DestroyProcess`:** `DestroyProcess(pid, epoch)` transitions `Faulted` (or live state) to `Empty { next_epoch: epoch.checked_next()? }`, permanently invalidating every `ProcessHandle`, `Region`, and `KernelCap::Memory` from generation `epoch`.

---

## 8. Normative Invariants & Formal Verification Correspondence

| Invariant | Formal Model | v0.6.0 Structural Mechanism |
| :--- | :--- | :--- |
| **`CompleteRegionOwnership`** | `RegionOwnership.als` | `Protection::None` + `RegionBacking::{Ram, Guard, MmioBar, DmaPinned, IoQueuePool, TopologyState}` cover 100% of `PML4[0..255]` PTEs; `PML4[255] == 0` when quiescent. |
| **`StrictHardwareWX`** | `RegionOwnership.als` | `Protection` has no W+X variant; `TextRelocationForbidden` rejects `.text`/`.rodata` relocations; `.text` populated via `PHYS_MAP_BASE` and mapped directly `ReadExecute`. |
| **`ZeroCapabilityForgery`** | `CSpaceIsolation.als` | Zero wire `Capability(u128)` tokens or MACs; Ring 3 passes `CapSlot` indices only; 64-bit `NonZeroEpoch` eliminates $2^{32}$ wraparound aliasing. |
| **`BerthZeroPrivilege`** | `CapFlow.tla`, `CSpaceIsolation.als` | Enforced in Ring 0 by `DomainPolicy::BERTH_CEILING` inside `DomainTable` on every `CapTransfer`/`SlotMutation`, even against a Byzantine `CoreMint`. |
| **`RevokedImpliesUnusable`** | `CapFlow.tla` | Every `CSpaceSlotEntry` checks `DomainTable::is_live(grant_domain)` in $O(1)$; `revoke_subtree` invalidates entire domain subtrees and drops descendant `CSpace`s. |
| **`ZeroCrossDomainStackLeak`** | `PollStackIsolation.tla` | `CorePollStack` mapped at `PML4[255]` only during non-preemptible `StacklessPolling`; `PTE.D` scrub + `PML4[255] = 0` + `INVPCID` on every exit. |
| **`ConstructorAllOrNothing`** | `ConstructorAtomicity.tla` | `StagingRoot` unpublished (0 IPIs) until `.publish(pcid)` `Release` fence; error rollback frees exact `FrameMeta.next_frame` chains. |

---

*End of Specification.*
