//! Capability-owned, budget-charged Ring-0 `HTrace` observability engine
//! (`HTRACE-SPEC-v0_6_0.md §1–§4`, `ARCH-QA-LOG QA-009, QA-031, QA-032`).
//!
//! # Structural Invariants (v0.6.0)
//! - **Zero Static Global Rings / Zero Global Mask Override:** Static `HTRACE_RINGS`,
//!   `HTRACE_ENABLED_MASK`, `CONSUMER_CURSORS`, and `overwritten_missed = 0` suppression
//!   are permanently deleted. Every active `TraceSession` (`MAX_TRACE_SESSIONS = 16`)
//!   linearly owns its own budget-charged `FrameState::TraceRing` pages (`16 | 32 | 64`
//!   pages/CPU => `1,024 | 2,048 | 4,096` exact 64-byte `ProbeEvent` slots per active CPU),
//!   its own `provider_mask`, its own `TraceScope`, its own `exclude_owner_domain`, its
//!   own inline `cursors: [AtomicU64; MAX_CPUS]`, and its own optional watermark
//!   `notify_target`.
//! - **1-Cycle Disabled Fast Path:** `GLOBAL_ACTIVE_PROVIDERS: AtomicU32` is maintained
//!   strictly as the bitwise OR of `provider_mask` over all active slots in
//!   `ACTIVE_SESSION_MASK: AtomicU16`.
//! - **Zero-Overhead Page-Indexed Seqlock (`QA-032 §1a`):** Each 4 KiB `FrameState::TraceRing`
//!   page holds exact `64 × 64 B` `ProbeEvent` slots in `PHYS_MAP_BASE`, guarded by
//!   per-CPU-ring `(write_start_seq, write_done_seq)` with `SeqCst` barriers and zero
//!   contiguous-frame requirement.
//! - **2-Phase Outside-`KERNEL_STATE` Reclamation (`QA-032 §1b`):** Phase 1 (`detach_session`)
//!   clears `ACTIVE_SESSION_MASK` under leaf `TRACE_META_LOCK` (zero spinning under
//!   `KERNEL_STATE`). Phase 2 (`reclaim_detached_sessions_outside_lock`) waits strictly
//!   OUTSIDE `KERNEL_STATE` for all remote online CPUs' `PerCpu::in_htrace_emit == false`,
//!   frees all `FrameState::TraceRing` frames via `FrameAllocator::free_frame_chain`,
//!   releases the session slot, and emits `(owner_domain, frame_count)` for post-free
//!   `DomainTable::credit_frames` (`leaked_frames == 0`).
//! - **Wait-Free Watermark Wakeups (`QA-032 §2`):** `emit_slow` never locks `KERNEL_STATE`
//!   or `TRACE_META_LOCK`; watermark crossings latch `PENDING_TRACE_WAKES` bits and flush
//!   safely via `try_lock` or at `KERNEL_STATE` scheduler/syscall/IRQ choke points.

use core::ptr;
use core::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence,
};

use halos_abi::{
    DomainId, FRAME_SIZE, NonZeroEpoch, SyscallStatus, TRACE_RING_MAX_PAGES_PER_CPU,
    TraceScope, validate_trace_ring_pages,
};
use halos_cap::{
    CapError, DomainHandle, EndpointHandle, TableMinter, TraceSessionHandle, TraceSessionTag,
};
use halos_kmem::{FrameAllocator, FrameState, OwnedFrameChain};
use halos_mem::ValidatedUserSliceMut;
use halos_trace::{PROBE_EVENT_WIRE_SIZE, ProbeEvent, ProbeProvider, TraceSessionStatus};

use crate::arch::acpi::MAX_CPUS;
use crate::arch::paging::PHYS_MAP_BASE;
use crate::arch::percpu::{self, DRAIN_CHUNK_EVENTS};
use crate::arch::{self, idt, smp, tlb, uaccess};
use crate::kernel::io_caps::DeferredDomainCredits;
use crate::kernel::scheduler::{
    GlobalKernelState, KERNEL_STATE, send_wake_ipis,
};
use crate::serial::IrqSpinLock;

/// Maximum concurrently open capability-owned `HTrace` sessions (`HTRACE-SPEC §3.1`, `QA-032`).
pub const MAX_TRACE_SESSIONS: usize = 16;

/// Number of cache-line-aligned 64-byte [`ProbeEvent`] records per 4 KiB `TraceRing` page.
pub const SLOTS_PER_TRACE_PAGE: usize = FRAME_SIZE / PROBE_EVENT_WIRE_SIZE;

/// Maximum 4 KiB pages per CPU per `TraceSession` (`64` pages = 256 KiB = 4,096 slots/CPU).
pub const MAX_PAGES_PER_CPU: usize = TRACE_RING_MAX_PAGES_PER_CPU as usize;

/// Hard upper bound on events drained in a single `TRACE_SESSION_DRAIN` syscall
/// (`1024 × 64 B = 64 KiB <= 17` pages `<= MAX_VALIDATED_SLICE_PAGES = 20`; `QA-032 §1a`).
pub const MAX_DRAIN_EVENTS_PER_CALL: usize = 1024;

const SLOT_STATE_FREE: u8 = 0;
const SLOT_STATE_ACTIVE: u8 = 1;
const SLOT_STATE_RECLAIMING: u8 = 2;

const SCOPE_KIND_SYSTEM: u8 = 0;
const SCOPE_KIND_PROCESS: u8 = 1;
const SCOPE_KIND_DOMAIN: u8 = 2;

/// Global 1-cycle fast-path provider mask: strictly the bitwise OR of
/// `session.provider_mask` over all active slots in [`ACTIVE_SESSION_MASK`].
static GLOBAL_ACTIVE_PROVIDERS: AtomicU32 = AtomicU32::new(0);

/// Bitmask of currently active `TraceSession` slots (`bits 0..16`).
static ACTIVE_SESSION_MASK: AtomicU16 = AtomicU16::new(0);

/// Lock-free bitmask of `TraceSession` slots that crossed their watermark and
/// need `signal_endpoint_irq` delivery under `KERNEL_STATE` (`QA-032 §2`).
static PENDING_TRACE_WAKES: AtomicU16 = AtomicU16::new(0);

/// Read 8 `AtomicU64` words from a 64-byte slot inside a direct-mapped `TraceRing` frame.
///
/// # Safety
/// `phys` must be a 4 KiB-aligned physical address of a live `FrameState::TraceRing`
/// frame mapped in `PHYS_MAP_BASE`, and `off` must be a 64-byte-aligned offset `< 4096`.
#[inline]
unsafe fn read_slot_words(phys: u64, off: usize) -> [u64; 8] {
    let va = usize::try_from(PHYS_MAP_BASE + phys).unwrap_or(0) + off;
    // SAFETY: Caller guarantees `phys` is a live `TraceRing` frame in `PHYS_MAP_BASE`
    // and `off` is 64-byte-aligned `< 4096`.
    let slot_words = unsafe { &*(va as *const [AtomicU64; 8]) };
    let mut out = [0u64; 8];
    for (dst, src) in out.iter_mut().zip(slot_words.iter()) {
        *dst = src.load(Ordering::Relaxed);
    }
    out
}

/// Write 8 `AtomicU64` words into a 64-byte slot inside a direct-mapped `TraceRing` frame.
///
/// # Safety
/// `phys` must be a 4 KiB-aligned physical address of a live `FrameState::TraceRing`
/// frame mapped in `PHYS_MAP_BASE`, and `off` must be a 64-byte-aligned offset `< 4096`.
/// Caller must be the sole producer for this CPU's ring (`IF = 0`).
#[inline]
unsafe fn write_slot_words(phys: u64, off: usize, words: [u64; 8]) {
    let va = usize::try_from(PHYS_MAP_BASE + phys).unwrap_or(0) + off;
    // SAFETY: Caller guarantees sole producer access (`IF = 0`) to a live `TraceRing`
    // frame in `PHYS_MAP_BASE` at 64-byte-aligned `off < 4096`.
    let slot_words = unsafe { &*(va as *const [AtomicU64; 8]) };
    for (dst, &val) in slot_words.iter().zip(words.iter()) {
        dst.store(val, Ordering::Relaxed);
    }
}

/// Page-indexed lock-free per-CPU seqlock ring backed by `16 | 32 | 64` non-contiguous
/// `FrameState::TraceRing` physical pages (`QA-032 §1a`).
struct SessionCpuRing {
    write_start_seq: AtomicU64,
    write_done_seq: AtomicU64,
    page_count: AtomicU16,
    frame_phys: [AtomicU64; MAX_PAGES_PER_CPU],
}

impl SessionCpuRing {
    const fn new() -> Self {
        Self {
            write_start_seq: AtomicU64::new(0),
            write_done_seq: AtomicU64::new(0),
            page_count: AtomicU16::new(0),
            frame_phys: [const { AtomicU64::new(0) }; MAX_PAGES_PER_CPU],
        }
    }

    fn reset_inactive(&self) {
        self.page_count.store(0, Ordering::Relaxed);
        self.write_start_seq.store(0, Ordering::Relaxed);
        self.write_done_seq.store(0, Ordering::Relaxed);
        for slot in &self.frame_phys {
            slot.store(0, Ordering::Relaxed);
        }
    }

    #[inline]
    fn write_done_seq(&self) -> u64 {
        self.write_done_seq.load(Ordering::Acquire)
    }

    /// Wait-free single-producer push on the local CPU (`IF = 0`, `in_htrace_emit == true`).
    /// Returns `Some(new_head_seq)` if this CPU has an allocated ring, else `None`.
    #[inline]
    fn push(&self, event: ProbeEvent) -> Option<u64> {
        let pages = self.page_count.load(Ordering::Relaxed) as usize;
        if pages == 0 {
            return None;
        }
        let cap = (pages * SLOTS_PER_TRACE_PAGE) as u64;
        let s = self.write_done_seq.load(Ordering::Relaxed);
        let idx = usize::try_from(s & (cap - 1)).unwrap_or(0);
        let page = idx / SLOTS_PER_TRACE_PAGE;
        let off = (idx & (SLOTS_PER_TRACE_PAGE - 1)) * PROBE_EVENT_WIRE_SIZE;
        let phys = self.frame_phys[page].load(Ordering::Relaxed);

        // QA-032 §1a: publish `write_start_seq = s + 1` with `SeqCst` BEFORE touching
        // any word of the 64-byte slot so concurrent readers detect wraps deterministically.
        self.write_start_seq.store(s + 1, Ordering::SeqCst);
        fence(Ordering::SeqCst);

        // SAFETY: `ACTIVE_SESSION_MASK` bit is set while `in_htrace_emit == true`, so
        // Phase 2 reclamation cannot free `phys` until we finish and clear `in_htrace_emit`.
        unsafe {
            write_slot_words(phys, off, event.to_words());
        }

        self.write_done_seq.store(s + 1, Ordering::SeqCst);
        Some(s + 1)
    }

    /// Lock-free consumer read of at most one [`ProbeEvent`] from `*cursor`, updating
    /// `*cursor` and accumulating exact session-local `*missed_out` on wrap/contention.
    fn drain_one(&self, cursor: &mut u64, missed_out: &mut u64) -> Option<ProbeEvent> {
        let pages = self.page_count.load(Ordering::Acquire) as usize;
        if pages == 0 {
            return None;
        }
        let cap = (pages * SLOTS_PER_TRACE_PAGE) as u64;
        let mut head = self.write_done_seq.load(Ordering::Acquire);
        if head <= *cursor {
            return None;
        }
        if head - *cursor > cap {
            let jump = head - cap;
            *missed_out = missed_out.saturating_add(jump - *cursor);
            *cursor = jump;
        }

        let max_attempts = usize::try_from(cap).unwrap_or(usize::MAX).saturating_add(4);
        for _ in 0..max_attempts {
            if *cursor >= head {
                break;
            }
            let s = *cursor;
            let ws1 = self.write_start_seq.load(Ordering::Acquire);
            if ws1.saturating_sub(s) > cap {
                head = self.write_done_seq.load(Ordering::Acquire);
                if head.saturating_sub(s) > cap {
                    let jump = head - cap;
                    *missed_out = missed_out.saturating_add(jump - s);
                    *cursor = jump;
                } else {
                    *missed_out = missed_out.saturating_add(1);
                    *cursor = s + 1;
                }
                continue;
            }

            let idx = usize::try_from(s & (cap - 1)).unwrap_or(0);
            let page = idx / SLOTS_PER_TRACE_PAGE;
            let off = (idx & (SLOTS_PER_TRACE_PAGE - 1)) * PROBE_EVENT_WIRE_SIZE;
            let phys = self.frame_phys[page].load(Ordering::Relaxed);
            // SAFETY: Caller holds `KERNEL_STATE` and verified this session is active, so
            // Phase 2 cannot free `phys` while `drain_to_user` runs.
            let words = unsafe { read_slot_words(phys, off) };

            fence(Ordering::SeqCst);
            let ws2 = self.write_start_seq.load(Ordering::SeqCst);
            if ws2.saturating_sub(s) > cap {
                head = self.write_done_seq.load(Ordering::Acquire);
                if head.saturating_sub(s) > cap {
                    let jump = head - cap;
                    *missed_out = missed_out.saturating_add(jump - s);
                    *cursor = jump;
                } else {
                    *missed_out = missed_out.saturating_add(1);
                    *cursor = s + 1;
                }
                continue;
            }

            *cursor = s + 1;
            return Some(ProbeEvent::from_words(words));
        }
        None
    }
}

/// Lock-free atomic hot-path state for one `TraceSession` slot (`0..MAX_TRACE_SESSIONS`).
struct SessionSlot {
    state: AtomicU8,
    epoch: AtomicU64,
    scope_kind: AtomicU8,
    scope_subject: AtomicU64,
    owner_domain_id: AtomicU64,
    exclude_owner_domain: AtomicBool,
    provider_mask: AtomicU32,
    ring_pages_per_cpu: AtomicU16,
    notify_watermark: AtomicU32,
    notify_armed: AtomicBool,
    notify_signal_bit: AtomicU8,
    cursors: [AtomicU64; MAX_CPUS],
    cumulative_missed: AtomicU64,
    next_drain_cpu: AtomicUsize,
    rings: [SessionCpuRing; MAX_CPUS],
}

impl SessionSlot {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(SLOT_STATE_FREE),
            epoch: AtomicU64::new(0),
            scope_kind: AtomicU8::new(SCOPE_KIND_SYSTEM),
            scope_subject: AtomicU64::new(0),
            owner_domain_id: AtomicU64::new(0),
            exclude_owner_domain: AtomicBool::new(false),
            provider_mask: AtomicU32::new(0),
            ring_pages_per_cpu: AtomicU16::new(0),
            notify_watermark: AtomicU32::new(0),
            notify_armed: AtomicBool::new(false),
            notify_signal_bit: AtomicU8::new(0),
            cursors: [const { AtomicU64::new(0) }; MAX_CPUS],
            cumulative_missed: AtomicU64::new(0),
            next_drain_cpu: AtomicUsize::new(0),
            rings: [const { SessionCpuRing::new() }; MAX_CPUS],
        }
    }

    fn clear_after_quiescent(&self) {
        self.provider_mask.store(0, Ordering::Relaxed);
        self.notify_watermark.store(0, Ordering::Relaxed);
        self.notify_armed.store(false, Ordering::Relaxed);
        self.notify_signal_bit.store(0, Ordering::Relaxed);
        self.ring_pages_per_cpu.store(0, Ordering::Relaxed);
        self.exclude_owner_domain.store(false, Ordering::Relaxed);
        self.owner_domain_id.store(0, Ordering::Relaxed);
        self.scope_kind.store(SCOPE_KIND_SYSTEM, Ordering::Relaxed);
        self.scope_subject.store(0, Ordering::Relaxed);
        self.cumulative_missed.store(0, Ordering::Relaxed);
        self.next_drain_cpu.store(0, Ordering::Relaxed);
        self.epoch.store(0, Ordering::Relaxed);
        for c in &self.cursors {
            c.store(0, Ordering::Relaxed);
        }
        for r in &self.rings {
            r.reset_inactive();
        }
        self.state.store(SLOT_STATE_FREE, Ordering::Release);
    }

    #[inline]
    fn scope_matches(&self, event: &ProbeEvent) -> bool {
        match self.scope_kind.load(Ordering::Relaxed) {
            SCOPE_KIND_SYSTEM => true,
            SCOPE_KIND_PROCESS => {
                let target = self.scope_subject.load(Ordering::Relaxed);
                event.pid != 0 && event.pid == target
            }
            SCOPE_KIND_DOMAIN => {
                let target = self.scope_subject.load(Ordering::Relaxed);
                event.domain != 0 && event.domain == target
            }
            _ => false,
        }
    }

    #[inline]
    fn matches_event(&self, event: &ProbeEvent) -> bool {
        if !self.scope_matches(event) {
            return false;
        }
        if self.exclude_owner_domain.load(Ordering::Relaxed) {
            let owner = self.owner_domain_id.load(Ordering::Relaxed);
            if event.domain != 0 && event.domain == owner {
                return false;
            }
        }
        true
    }

    #[inline]
    fn total_emitted(&self) -> u64 {
        let bound = discovered_cpu_bound();
        let mut total = 0u64;
        for (c, ring) in self.rings.iter().enumerate().take(bound) {
            if ring.page_count.load(Ordering::Relaxed) != 0 && cpu_is_active(c) {
                total = total.saturating_add(ring.write_done_seq());
            }
        }
        total
    }

    #[inline]
    fn ring_slots_per_cpu(&self) -> u64 {
        u64::from(self.ring_pages_per_cpu.load(Ordering::Acquire)) * (SLOTS_PER_TRACE_PAGE as u64)
    }

    /// Check if any active CPU ring has `head - cursor >= watermark` after re-arming
    /// `notify_armed` (`QA-032 §2` Dekker closure).
    fn rearm_and_check_backlog(&self, slot_idx: usize) -> bool {
        let wm = self.notify_watermark.load(Ordering::Acquire);
        if wm == 0 {
            return false;
        }
        self.notify_armed.store(true, Ordering::SeqCst);
        let bound = discovered_cpu_bound();
        let wm_u64 = u64::from(wm);
        for c in 0..bound {
            if self.rings[c].page_count.load(Ordering::Relaxed) == 0 {
                continue;
            }
            let head = self.rings[c].write_done_seq.load(Ordering::SeqCst);
            let cur = self.cursors[c].load(Ordering::Acquire);
            if head.saturating_sub(cur) >= wm_u64 {
                if self.notify_armed.swap(false, Ordering::SeqCst) {
                    PENDING_TRACE_WAKES.fetch_or(1u16 << slot_idx, Ordering::Release);
                    return true;
                }
                break;
            }
        }
        false
    }
}

/// Static lock-free session slots (`MAX_TRACE_SESSIONS = 16`, ~140 KiB `.bss`).
static TRACE_SESSION_SLOTS: [SessionSlot; MAX_TRACE_SESSIONS] =
    [const { SessionSlot::new() }; MAX_TRACE_SESSIONS];

/// Linear ownership metadata guarded by leaf lock [`TRACE_META_LOCK`].
struct TraceSlotOwnerMeta {
    handle: TraceSessionHandle,
    scope: TraceScope,
    owner_domain_handle: DomainHandle,
    frame_count: u32,
    frame_chain: OwnedFrameChain,
    notify_ep: Option<EndpointHandle>,
}

struct TraceMetaTable {
    slots: [Option<TraceSlotOwnerMeta>; MAX_TRACE_SESSIONS],
    reclaiming: [Option<DetachedTraceSession>; MAX_TRACE_SESSIONS],
    minter: TableMinter<TraceSessionTag>,
    next_epoch: u64,
}

impl TraceMetaTable {
    const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_TRACE_SESSIONS],
            reclaiming: [const { None }; MAX_TRACE_SESSIONS],
            minter: TableMinter::new(),
            next_epoch: 1,
        }
    }

    fn recompute_global_providers(&self) -> u32 {
        let mut mask = 0u32;
        for (idx, meta) in self.slots.iter().enumerate() {
            if meta.is_some()
                && TRACE_SESSION_SLOTS[idx].state.load(Ordering::Acquire) == SLOT_STATE_ACTIVE
            {
                mask |= TRACE_SESSION_SLOTS[idx].provider_mask.load(Ordering::Acquire);
            }
        }
        GLOBAL_ACTIVE_PROVIDERS.store(mask, Ordering::Release);
        mask
    }
}

/// Leaf spinlock protecting session allocation, detachment, and notify endpoint metadata.
///
/// Lock hierarchy: `KERNEL_STATE` (outer) -> `TRACE_META_LOCK` (leaf).
/// `TRACE_META_LOCK` NEVER acquires `KERNEL_STATE` or `PerCpu.local_runq`.
static TRACE_META_LOCK: IrqSpinLock<TraceMetaTable> = IrqSpinLock::new(TraceMetaTable::new());

/// Detached `TraceSession` payload carried from Phase 1 (`CapReclaimer::reclaim_trace_session`
/// under `KERNEL_STATE`) to Phase 2 (`reclaim_detached_sessions_outside_lock` strictly
/// OUTSIDE `KERNEL_STATE`; `QA-032 §1b`).
pub struct DetachedTraceSession {
    pub slot_idx: u16,
    pub owner_domain: DomainHandle,
    pub frame_count: u32,
    pub chain: OwnedFrameChain,
}

/// Parameters for a Ring-3 `cap_invoke::TRACE_SESSION_DRAIN` copy-out request.
#[derive(Copy, Clone, Debug)]
pub struct TraceDrainRequest<'a> {
    pub session: TraceSessionHandle,
    pub scope: TraceScope,
    pub dst: ValidatedUserSliceMut<'a>,
    pub max_events: usize,
    pub out_missed: Option<ValidatedUserSliceMut<'a>>,
}

/// Resolved notification binding update for `cap_invoke::TRACE_SESSION_CONFIGURE (0x20)`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ResolvedNotifyUpdate {
    Keep,
    Unbind,
    Bind {
        ep: EndpointHandle,
        signal_bit: u8,
        watermark: u32,
    },
}

/// Fast-path 1-cycle relaxed check for whether any active session enables `provider`.
#[inline]
pub fn is_provider_enabled(provider: ProbeProvider) -> bool {
    (GLOBAL_ACTIVE_PROVIDERS.load(Ordering::Relaxed) & provider.bits()) != 0
}

/// Return the currently active global [`ProbeProvider`] union bitmask.
#[inline]
pub fn enabled_mask() -> ProbeProvider {
    ProbeProvider::from_bits_truncate(GLOBAL_ACTIVE_PROVIDERS.load(Ordering::Acquire))
}

/// Returns `true` iff any `TraceSession` has a pending watermark wakeup latched (`QA-032 §2`).
#[inline]
pub fn has_pending_wakes() -> bool {
    PENDING_TRACE_WAKES.load(Ordering::Acquire) != 0
}

/// Exclusive upper bound of discovered logical CPU indices (`1..=MAX_CPUS`).
#[inline]
pub fn discovered_cpu_bound() -> usize {
    smp::discovered_cpu_count().clamp(1, MAX_CPUS)
}

/// Returns `true` if logical CPU `cpu` is online (BSP `0` is always active).
#[inline]
pub fn cpu_is_active(cpu: usize) -> bool {
    cpu == 0 || smp::is_cpu_online(cpu)
}

/// Count of active online CPUs that receive per-CPU trace rings (`>= 1`).
#[inline]
pub fn active_cpu_count() -> u32 {
    let bound = discovered_cpu_bound();
    let mut count = 0u32;
    for c in 0..bound {
        if cpu_is_active(c) {
            count += 1;
        }
    }
    count.max(1)
}

/// Compute total `FrameState::TraceRing` frames required for a session with `ring_pages_per_cpu`
/// (`0` selects default `16` pages/CPU; returns `None` for invalid page counts).
#[inline]
pub fn compute_session_frame_count(ring_pages_per_cpu: u16) -> Option<(u16, u32)> {
    let pages = validate_trace_ring_pages(ring_pages_per_cpu)?;
    let total = active_cpu_count().checked_mul(u32::from(pages))?;
    Some((pages, total))
}

/// Allocate and activate a capability-owned, budget-charged `TraceSession` backed by
/// `active_cpu_count() * ring_pages_per_cpu` `FrameState::TraceRing` frames (`QA-032 §1`).
///
/// Caller MUST have pre-charged `total_frames` against `owner_domain_handle` in `DomainTable`.
/// Returns `(handle, normalized_pages_per_cpu, total_frames)`.
pub fn create_session(
    scope: TraceScope,
    owner_domain_id: DomainId,
    owner_domain_handle: DomainHandle,
    ring_pages_per_cpu: u16,
    exclude_owner_domain: bool,
    frame_alloc: &FrameAllocator,
) -> Result<(TraceSessionHandle, u16, u32), CapError> {
    let (pages, expected_frames) =
        compute_session_frame_count(ring_pages_per_cpu).ok_or(CapError::InvalidGrantSpec)?;

    // 1. Reserve a `SLOT_STATE_FREE` slot under `TRACE_META_LOCK` (mark `RECLAIMING`
    //    temporarily while we allocate and zero physical frames outside the lock).
    let (idx, handle) = {
        let mut table = TRACE_META_LOCK.lock();
        let Some(slot_idx) = (0..MAX_TRACE_SESSIONS).find(|&i| {
            table.slots[i].is_none()
                && TRACE_SESSION_SLOTS[i].state.load(Ordering::Acquire) == SLOT_STATE_FREE
        }) else {
            return Err(CapError::CSpaceFull);
        };
        let Some(epoch) = NonZeroEpoch::new(table.next_epoch) else {
            return Err(CapError::EpochExhausted);
        };
        table.next_epoch = table.next_epoch.saturating_add(1);
        TRACE_SESSION_SLOTS[slot_idx]
            .state
            .store(SLOT_STATE_RECLAIMING, Ordering::Release);
        let slot_u16 = u16::try_from(slot_idx).map_err(|_| CapError::CSpaceFull)?;
        (slot_idx, table.minter.mint(slot_u16, epoch))
    };

    // 2. Allocate `pages` non-contiguous `FrameState::TraceRing` frames per active CPU
    //    and zero each frame via `PHYS_MAP_BASE`. Roll back cleanly on physical OOM.
    let slot = &TRACE_SESSION_SLOTS[idx];
    let bound = discovered_cpu_bound();
    let owner_tag = u32::try_from(owner_domain_id.get()).unwrap_or(u32::MAX);
    let mut chain = OwnedFrameChain::empty(FrameState::TraceRing);
    let mut alloc_failed = false;

    'alloc: for (c, cpu_ring) in slot.rings.iter().enumerate().take(bound) {
        if !cpu_is_active(c) {
            cpu_ring.reset_inactive();
            continue;
        }
        cpu_ring.write_start_seq.store(0, Ordering::Relaxed);
        cpu_ring.write_done_seq.store(0, Ordering::Relaxed);
        for phys_slot in cpu_ring.frame_phys.iter().take(pages as usize) {
            let Some(frame) = frame_alloc.alloc_frame_from(c, FrameState::TraceRing) else {
                alloc_failed = true;
                break 'alloc;
            };
            let phys = frame.phys_addr();
            // SAFETY: `frame` is a newly allocated, uniquely owned `TraceRing` RAM page
            // mapped RW+NX inside `PHYS_MAP_BASE`.
            unsafe {
                ptr::write_bytes((PHYS_MAP_BASE + phys) as *mut u8, 0, FRAME_SIZE);
            }
            phys_slot.store(phys, Ordering::Relaxed);
            frame_alloc.link_frame_chain(&mut chain, frame, owner_tag);
        }
        cpu_ring.page_count.store(pages, Ordering::Relaxed);
    }

    if alloc_failed {
        let _ = frame_alloc.free_frame_chain(chain, FrameState::TraceRing);
        let _lock = TRACE_META_LOCK.lock();
        slot.clear_after_quiescent();
        return Err(CapError::MemoryBudgetExceeded);
    }

    let allocated_frames = chain.len();
    assert_eq!(allocated_frames, expected_frames);

    // 3. Publish immutable session metadata before enabling bit `idx` in `ACTIVE_SESSION_MASK`.
    let (scope_kind, scope_subject) = match scope {
        TraceScope::System => (SCOPE_KIND_SYSTEM, 0u64),
        TraceScope::Process(p) => (SCOPE_KIND_PROCESS, p.get()),
        TraceScope::Domain(d) => (SCOPE_KIND_DOMAIN, d.get()),
    };
    slot.epoch.store(handle.epoch().get(), Ordering::Relaxed);
    slot.scope_kind.store(scope_kind, Ordering::Relaxed);
    slot.scope_subject.store(scope_subject, Ordering::Relaxed);
    slot.owner_domain_id
        .store(owner_domain_id.get(), Ordering::Relaxed);
    slot.exclude_owner_domain
        .store(exclude_owner_domain, Ordering::Relaxed);
    slot.provider_mask.store(0, Ordering::Relaxed);
    slot.ring_pages_per_cpu.store(pages, Ordering::Relaxed);
    slot.notify_watermark.store(0, Ordering::Relaxed);
    slot.notify_armed.store(false, Ordering::Relaxed);
    slot.notify_signal_bit.store(0, Ordering::Relaxed);
    slot.cumulative_missed.store(0, Ordering::Relaxed);
    slot.next_drain_cpu.store(0, Ordering::Relaxed);
    for cur in &slot.cursors {
        cur.store(0, Ordering::Relaxed);
    }
    fence(Ordering::Release);

    {
        let mut table = TRACE_META_LOCK.lock();
        table.slots[idx] = Some(TraceSlotOwnerMeta {
            handle,
            scope,
            owner_domain_handle,
            frame_count: allocated_frames,
            frame_chain: chain,
            notify_ep: None,
        });
        slot.state.store(SLOT_STATE_ACTIVE, Ordering::Release);
        ACTIVE_SESSION_MASK.fetch_or(1u16 << idx, Ordering::SeqCst);
    }

    Ok((handle, pages, allocated_frames))
}

/// Phase 1 (under `KERNEL_STATE`, zero spinning; `QA-032 §1b`): detach an owned
/// `TraceSession` from `ACTIVE_SESSION_MASK`, recompute `GLOBAL_ACTIVE_PROVIDERS`,
/// mark the slot `RECLAIMING` (preventing reuse until Phase 2 completes), stash the
/// [`DetachedTraceSession`] in `.bss` `TRACE_META_LOCK.reclaiming[idx]`, and return
/// its `u16` slot index (`0..MAX_TRACE_SESSIONS`) for outside-`KERNEL_STATE` Phase 2
/// reclamation (only 2 bytes in `DeferredIoReclaim`!).
pub fn detach_session(handle: TraceSessionHandle) -> Option<u16> {
    let idx = handle.slot_index();
    if idx >= MAX_TRACE_SESSIONS {
        return None;
    }
    let mut table = TRACE_META_LOCK.lock();
    if !matches!(table.slots[idx], Some(ref m) if m.handle == handle) {
        return None;
    }
    ACTIVE_SESSION_MASK.fetch_and(!(1u16 << idx), Ordering::SeqCst);
    PENDING_TRACE_WAKES.fetch_and(!(1u16 << idx), Ordering::AcqRel);

    let slot = &TRACE_SESSION_SLOTS[idx];
    slot.provider_mask.store(0, Ordering::Release);
    slot.notify_watermark.store(0, Ordering::Release);
    slot.notify_armed.store(false, Ordering::Release);
    slot.state.store(SLOT_STATE_RECLAIMING, Ordering::Release);

    let owner_meta = table.slots[idx].take()?;
    let _ = table.recompute_global_providers();
    assert!(table.reclaiming[idx].is_none());
    let idx_u16 = u16::try_from(idx).ok()?;
    table.reclaiming[idx] = Some(DetachedTraceSession {
        slot_idx: idx_u16,
        owner_domain: owner_meta.owner_domain_handle,
        frame_count: owner_meta.frame_count,
        chain: owner_meta.frame_chain,
    });

    Some(idx_u16)
}

/// Phase 2 (strictly OUTSIDE `KERNEL_STATE`; `QA-032 §1b`): execute a single cross-CPU
/// IRQ-quiescent barrier waiting for all remote online CPUs to exit `emit_slow`,
/// return all `FrameState::TraceRing` frames for every detached slot in `detached_mask`
/// to `frame_alloc`, release session slots back to `FREE`, and append
/// `(owner_domain, frame_count)` into `credits` for post-free `DomainTable::credit_frames`.
pub fn reclaim_detached_sessions_outside_lock(
    mut detached_mask: u16,
    frame_alloc: &FrameAllocator,
    credits: &mut DeferredDomainCredits,
) {
    if detached_mask == 0 {
        return;
    }

    // Full SeqCst fence paired with `PerCpu::in_htrace_emit.store(true, SeqCst)` +
    // `ACTIVE_SESSION_MASK.load(SeqCst)` inside `emit_slow`.
    fence(Ordering::SeqCst);
    let my_core = arch::core_id();
    let bound = discovered_cpu_bound();
    for c in 0..bound {
        if c == my_core || !cpu_is_active(c) {
            continue;
        }
        let remote = percpu::by_id(c);
        while remote.in_htrace_emit.load(Ordering::Acquire) {
            tlb::service_pending_if_needed();
            core::hint::spin_loop();
        }
    }

    while detached_mask != 0 {
        let idx = detached_mask.trailing_zeros() as usize;
        detached_mask &= detached_mask - 1;
        if idx >= MAX_TRACE_SESSIONS {
            continue;
        }
        let det_opt = {
            let mut table = TRACE_META_LOCK.lock();
            table.reclaiming[idx].take()
        };
        let Some(det) = det_opt else {
            continue;
        };
        let freed = frame_alloc.free_frame_chain(det.chain, FrameState::TraceRing);
        assert_eq!(freed, det.frame_count as usize);

        {
            let _table = TRACE_META_LOCK.lock();
            TRACE_SESSION_SLOTS[det.slot_idx as usize].clear_after_quiescent();
        }

        credits.push(det.owner_domain, det.frame_count);
    }
}

/// Number of currently active capability-owned `HTrace` sessions (diagnostic/test helper).
pub fn active_session_count() -> usize {
    TRACE_META_LOCK
        .lock()
        .slots
        .iter()
        .filter(|s| s.is_some())
        .count()
}

/// Inspect per-CPU ring capacity in slots for a live session handle (`1024 | 2048 | 4096`).
pub fn session_ring_slots_per_cpu(handle: TraceSessionHandle) -> Result<u64, SyscallStatus> {
    let idx = handle.slot_index();
    let table = TRACE_META_LOCK.lock();
    let Some(meta) = table.slots.get(idx).and_then(|s| s.as_ref()) else {
        return Err(SyscallStatus::InvalidCapability);
    };
    if meta.handle != handle {
        return Err(SyscallStatus::StaleEpoch);
    }
    Ok(TRACE_SESSION_SLOTS[idx].ring_slots_per_cpu())
}

/// Build a canonical 40-byte [`TraceSessionStatus`] preview for `handle`,
/// optionally projecting `preview_mask` without mutating state (`HTRACE-SPEC §4.2`, `QA-009`).
pub fn preview_session_status(
    handle: TraceSessionHandle,
    preview_mask: Option<ProbeProvider>,
) -> Result<TraceSessionStatus, SyscallStatus> {
    let idx = handle.slot_index();
    let online_cpus = active_cpu_count();
    let table = TRACE_META_LOCK.lock();
    let Some(meta) = table.slots.get(idx).and_then(|s| s.as_ref()) else {
        return Err(SyscallStatus::InvalidCapability);
    };
    if meta.handle != handle {
        return Err(SyscallStatus::StaleEpoch);
    }
    let slot = &TRACE_SESSION_SLOTS[idx];
    let mask =
        preview_mask.map_or_else(|| slot.provider_mask.load(Ordering::Acquire), ProbeProvider::bits);
    Ok(TraceSessionStatus {
        session_provider_mask: mask,
        online_cpus,
        session_epoch: meta.handle.epoch().get(),
        ring_slots_per_cpu: slot.ring_slots_per_cpu(),
        total_emitted_session: slot.total_emitted(),
        total_missed_session: slot.cumulative_missed.load(Ordering::Acquire),
    })
}

/// Atomically commit `new_mask` (if `Some`) and `notify_update` to `handle`,
/// recomputing [`GLOBAL_ACTIVE_PROVIDERS`] and performing the mandatory post-re-arm
/// backlog re-check on `ResolvedNotifyUpdate::Bind` (`QA-032 §2`).
pub fn commit_session_config(
    handle: TraceSessionHandle,
    new_mask: Option<ProbeProvider>,
    notify_update: ResolvedNotifyUpdate,
) -> Result<u32, SyscallStatus> {
    let idx = handle.slot_index();
    let mut table = TRACE_META_LOCK.lock();
    let Some(meta) = table.slots.get_mut(idx).and_then(|s| s.as_mut()) else {
        return Err(SyscallStatus::InvalidCapability);
    };
    if meta.handle != handle {
        return Err(SyscallStatus::StaleEpoch);
    }
    let slot = &TRACE_SESSION_SLOTS[idx];
    let slots_per_cpu = slot.ring_slots_per_cpu();

    if let ResolvedNotifyUpdate::Bind {
        signal_bit,
        watermark,
        ..
    } = notify_update
        && (signal_bit >= 64 || watermark == 0 || u64::from(watermark) > slots_per_cpu)
    {
        return Err(SyscallStatus::InvalidArgument);
    }

    if let Some(m) = new_mask {
        slot.provider_mask.store(m.bits(), Ordering::Release);
    }

    let mut recheck_backlog = false;
    match notify_update {
        ResolvedNotifyUpdate::Keep => {}
        ResolvedNotifyUpdate::Unbind => {
            slot.notify_watermark.store(0, Ordering::Release);
            slot.notify_armed.store(false, Ordering::Release);
            slot.notify_signal_bit.store(0, Ordering::Relaxed);
            PENDING_TRACE_WAKES.fetch_and(!(1u16 << idx), Ordering::AcqRel);
            meta.notify_ep = None;
        }
        ResolvedNotifyUpdate::Bind {
            ep,
            signal_bit,
            watermark,
        } => {
            meta.notify_ep = Some(ep);
            slot.notify_signal_bit.store(signal_bit, Ordering::Relaxed);
            slot.notify_watermark.store(watermark, Ordering::Release);
            recheck_backlog = true;
        }
    }

    let active_session_mask = slot.provider_mask.load(Ordering::Acquire);
    let _ = table.recompute_global_providers();
    drop(table);

    if recheck_backlog {
        let _ = slot.rearm_and_check_backlog(idx);
    }
    Ok(active_session_mask)
}

/// Emit one 64-byte [`ProbeEvent`] across all matching active `TraceSession` rings.
///
/// Fast-path compiles to a single relaxed atomic load + predicted not-taken branch
/// when no active session subscribes to `event.provider`.
///
/// # Non-Reentrancy Precondition
/// Must **NOT** be called from non-maskable or fatal exception handlers (`NMI`,
/// `#DF`, `#MC`).
#[inline]
pub fn emit_probe(event: ProbeEvent) {
    let prov_bits = u32::from(event.provider);
    if (GLOBAL_ACTIVE_PROVIDERS.load(Ordering::Relaxed) & prov_bits) == 0 {
        return;
    }
    emit_slow(event);
}

#[cold]
#[inline(never)]
fn emit_slow(mut event: ProbeEvent) {
    let prov_bits = u32::from(event.provider);
    let cpu_idx = arch::core_id() % MAX_CPUS;
    event.cpu_id = u16::try_from(cpu_idx).unwrap_or(0);
    if event.timestamp_tsc == 0 {
        event.timestamp_tsc = idt::read_tsc();
    }

    let mut triggered_wake = false;
    arch::x86::interrupts::without_interrupts(|| {
        let per_cpu = percpu::by_id(cpu_idx);
        per_cpu.in_htrace_emit.store(true, Ordering::SeqCst);

        let mut active = ACTIVE_SESSION_MASK.load(Ordering::SeqCst);
        while active != 0 {
            let idx = active.trailing_zeros() as usize;
            active &= active - 1;
            let slot = &TRACE_SESSION_SLOTS[idx];
            if (slot.provider_mask.load(Ordering::Relaxed) & prov_bits) == 0 {
                continue;
            }
            if !slot.matches_event(&event) {
                continue;
            }
            if let Some(head_seq) = slot.rings[cpu_idx].push(event) {
                let wm = slot.notify_watermark.load(Ordering::Acquire);
                if wm > 0 {
                    let cur = slot.cursors[cpu_idx].load(Ordering::Relaxed);
                    if head_seq.saturating_sub(cur) >= u64::from(wm)
                        && slot.notify_armed.swap(false, Ordering::SeqCst)
                    {
                        PENDING_TRACE_WAKES.fetch_or(1u16 << idx, Ordering::Release);
                        triggered_wake = true;
                    }
                }
            }
        }

        per_cpu.in_htrace_emit.store(false, Ordering::Release);
    });

    if triggered_wake {
        try_flush_pending_wakes();
    }
}

/// Drain all latched [`PENDING_TRACE_WAKES`] notifications while already holding
/// `KERNEL_STATE` (`QA-032 §2`), returning the bitmask of CPUs requiring `0x41` wake IPIs
/// AFTER releasing `KERNEL_STATE`.
pub fn flush_pending_wakes_under_lock(st: &mut GlobalKernelState) -> u64 {
    let mut pending = PENDING_TRACE_WAKES.swap(0, Ordering::AcqRel);
    if pending == 0 {
        return 0;
    }
    let mut wake_mask = 0u64;
    while pending != 0 {
        let idx = pending.trailing_zeros() as usize;
        pending &= pending - 1;
        if idx >= MAX_TRACE_SESSIONS {
            continue;
        }
        let target = {
            let table = TRACE_META_LOCK.lock();
            if TRACE_SESSION_SLOTS[idx].state.load(Ordering::Acquire) == SLOT_STATE_ACTIVE
                && TRACE_SESSION_SLOTS[idx].notify_watermark.load(Ordering::Acquire) > 0
            {
                table.slots[idx].as_ref().and_then(|m| {
                    m.notify_ep.map(|ep| {
                        (
                            ep,
                            TRACE_SESSION_SLOTS[idx]
                                .notify_signal_bit
                                .load(Ordering::Relaxed),
                        )
                    })
                })
            } else {
                None
            }
        };
        if let Some((ep_handle, signal_bit)) = target {
            let signalled = {
                let GlobalKernelState {
                    coord, irq_woken, ..
                } = st;
                irq_woken.clear();
                coord
                    .runtime_mut()
                    .signal_endpoint_irq_into(ep_handle, signal_bit, irq_woken)
                    .is_ok()
            };
            if signalled {
                wake_mask |= crate::kernel::scheduler::enqueue_irq_woken_under_lock(st);
            }
        }
    }
    wake_mask
}

/// Non-blocking `try_lock` flush called at the end of `emit_slow` (outside `without_interrupts`)
/// and at syscall exit before returning to Ring 3 (`QA-032 §2`).
///
/// If `KERNEL_STATE` is currently held by this core or a peer core, `PENDING_TRACE_WAKES`
/// stays latched and is flushed deterministically by `scheduler_loop_entry` / syscall exit /
/// IRQ dispatch.
pub fn try_flush_pending_wakes() {
    if PENDING_TRACE_WAKES.load(Ordering::Acquire) == 0 {
        return;
    }
    let wake_mask = {
        let Some(mut st) = KERNEL_STATE.try_lock() else {
            return;
        };
        flush_pending_wakes_under_lock(&mut st)
    };
    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }
}

/// Blocking flush for unlocked contexts (`handle_syscall_trap` before `IRETQ` when
/// `has_pending_wakes()` is true; `QA-032 §2`).
pub fn flush_pending_wakes_blocking() {
    if PENDING_TRACE_WAKES.load(Ordering::Acquire) == 0 {
        return;
    }
    let wake_mask = {
        let mut st = KERNEL_STATE.lock();
        flush_pending_wakes_under_lock(&mut st)
    };
    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }
}

fn drain_chunk_round_robin(
    slot: &SessionSlot,
    bound: usize,
    want: usize,
    chunk_cursors: &mut [u64; MAX_CPUS],
    chunk_rr: &mut usize,
    drain_wire: &mut [u8],
) -> (usize, u64) {
    let mut chunk_written = 0usize;
    let mut chunk_missed = 0u64;
    while chunk_written < want {
        let mut sweep_found = false;
        for step in 0..bound {
            if chunk_written >= want {
                break;
            }
            let cpu = (*chunk_rr + step) % bound;
            if slot.rings[cpu].page_count.load(Ordering::Relaxed) == 0 {
                continue;
            }
            if let Some(evt) =
                slot.rings[cpu].drain_one(&mut chunk_cursors[cpu], &mut chunk_missed)
            {
                let off = chunk_written * PROBE_EVENT_WIRE_SIZE;
                let _ = evt.encode_bytes(&mut drain_wire[off..off + PROBE_EVENT_WIRE_SIZE]);
                chunk_written += 1;
                sweep_found = true;
                *chunk_rr = (cpu + 1) % bound;
            }
        }
        if !sweep_found {
            break;
        }
    }
    (chunk_written, chunk_missed)
}

/// Drain session-local [`ProbeEvent`] wire records round-robin across `0..online_cpus`
/// into Ring 3 for `cap_invoke::TRACE_SESSION_DRAIN (0x21)` (`HTRACE-SPEC §4.3`, `QA-032 §1a, §2`).
///
/// Reports 100% exact session-local `missed_delta` across ALL `TraceScope` variants
/// (zero masking/suppression!), commits `session.cursors` atomically ONLY after all
/// user copies succeed, and executes the mandatory post-re-arm backlog re-check.
pub fn drain_to_user(
    req: TraceDrainRequest<'_>,
    drain_wire: &mut [u8],
) -> Result<(u32, u64), SyscallStatus> {
    let cap_events = req.dst.len() / PROBE_EVENT_WIRE_SIZE;
    if cap_events == 0 {
        return Err(SyscallStatus::CapacityExceeded);
    }
    let requested_limit = if req.max_events == 0 {
        cap_events
    } else {
        req.max_events.min(cap_events)
    };
    if let Some(missed_slice) = req.out_missed
        && missed_slice.len() < 8
    {
        return Err(SyscallStatus::InvalidArgument);
    }

    let limit = requested_limit.min(MAX_DRAIN_EVENTS_PER_CALL);
    let idx = req.session.slot_index();
    let (mut working_cursors, mut rr_cursor) = {
        let table = TRACE_META_LOCK.lock();
        let Some(meta) = table.slots.get(idx).and_then(|s| s.as_ref()) else {
            return Err(SyscallStatus::InvalidCapability);
        };
        if meta.handle != req.session {
            return Err(SyscallStatus::StaleEpoch);
        }
        if meta.scope != req.scope {
            return Err(SyscallStatus::PermissionDenied);
        }
        let slot = &TRACE_SESSION_SLOTS[idx];
        let mut curs = [0u64; MAX_CPUS];
        let bound = discovered_cpu_bound();
        for (c, dst) in curs.iter_mut().enumerate().take(bound) {
            *dst = slot.cursors[c].load(Ordering::Acquire);
        }
        (curs, slot.next_drain_cpu.load(Ordering::Relaxed))
    };

    let chunk_cap = (drain_wire.len() / PROBE_EVENT_WIRE_SIZE).min(DRAIN_CHUNK_EVENTS);
    if chunk_cap == 0 {
        return Err(SyscallStatus::CapacityExceeded);
    }

    let slot = &TRACE_SESSION_SLOTS[idx];
    let bound = discovered_cpu_bound();
    let mut total_written = 0usize;
    let mut total_missed = 0u64;

    while total_written < limit {
        let want = (limit - total_written).min(chunk_cap);
        let mut chunk_cursors = working_cursors;
        let mut chunk_rr = rr_cursor;
        let (chunk_written, chunk_missed) = drain_chunk_round_robin(
            slot,
            bound,
            want,
            &mut chunk_cursors,
            &mut chunk_rr,
            drain_wire,
        );

        if chunk_written > 0 {
            let byte_len = chunk_written * PROBE_EVENT_WIRE_SIZE;
            let chunk_off = total_written * PROBE_EVENT_WIRE_SIZE;
            if uaccess::copy_to_validated_at(&req.dst, chunk_off, &drain_wire[..byte_len]).is_err()
            {
                return Err(SyscallStatus::InvalidArgument);
            }
        }

        working_cursors = chunk_cursors;
        rr_cursor = chunk_rr;
        total_written += chunk_written;
        total_missed = total_missed.saturating_add(chunk_missed);

        if chunk_written < want {
            break;
        }
    }

    if let Some(missed_slice) = req.out_missed
        && uaccess::copy_to_validated(&missed_slice, &total_missed.to_le_bytes()).is_err()
    {
        return Err(SyscallStatus::InvalidArgument);
    }

    // Commit cursors and cumulative_missed atomically ONLY after all user copies succeeded!
    {
        let table = TRACE_META_LOCK.lock();
        let Some(meta) = table.slots.get(idx).and_then(|s| s.as_ref()) else {
            return Err(SyscallStatus::InvalidCapability);
        };
        if meta.handle != req.session {
            return Err(SyscallStatus::StaleEpoch);
        }
        for (c, &val) in working_cursors.iter().enumerate().take(bound) {
            slot.cursors[c].store(val, Ordering::Release);
        }
        if total_missed > 0 {
            slot.cumulative_missed
                .fetch_add(total_missed, Ordering::Relaxed);
        }
        slot.next_drain_cpu.store(rr_cursor, Ordering::Relaxed);
    }

    // QA-032 §2: Mandatory post-re-arm backlog re-check (closes partial-drain stranding).
    let _ = slot.rearm_and_check_backlog(idx);

    let written_u32 = u32::try_from(total_written).unwrap_or(u32::MAX);
    Ok((written_u32, total_missed))
}

/// Direct in-kernel drain helper for bare-metal `#[test_case]` tests using a real
/// capability-owned `TraceSessionHandle` (exact same seqlock & cursor protocol as Ring 3).
#[cfg(test)]
pub fn drain_session_events_for_test(
    handle: TraceSessionHandle,
    out: &mut [ProbeEvent],
) -> Result<(usize, u64), SyscallStatus> {
    if out.is_empty() {
        return Ok((0, 0));
    }
    let idx = handle.slot_index();
    let (mut working_cursors, mut rr_cursor) = {
        let table = TRACE_META_LOCK.lock();
        let Some(meta) = table.slots.get(idx).and_then(|s| s.as_ref()) else {
            return Err(SyscallStatus::InvalidCapability);
        };
        if meta.handle != handle {
            return Err(SyscallStatus::StaleEpoch);
        }
        let slot = &TRACE_SESSION_SLOTS[idx];
        let mut curs = [0u64; MAX_CPUS];
        let bound = discovered_cpu_bound();
        for (c, dst) in curs.iter_mut().enumerate().take(bound) {
            *dst = slot.cursors[c].load(Ordering::Acquire);
        }
        (curs, slot.next_drain_cpu.load(Ordering::Relaxed))
    };

    let slot = &TRACE_SESSION_SLOTS[idx];
    let bound = discovered_cpu_bound();
    let mut written = 0usize;
    let mut total_missed = 0u64;

    while written < out.len() {
        let mut sweep_found = false;
        for step in 0..bound {
            if written >= out.len() {
                break;
            }
            let cpu = (rr_cursor + step) % bound;
            if slot.rings[cpu].page_count.load(Ordering::Relaxed) == 0 {
                continue;
            }
            if let Some(evt) =
                slot.rings[cpu].drain_one(&mut working_cursors[cpu], &mut total_missed)
            {
                out[written] = evt;
                written += 1;
                sweep_found = true;
                rr_cursor = (cpu + 1) % bound;
            }
        }
        if !sweep_found {
            break;
        }
    }

    {
        let table = TRACE_META_LOCK.lock();
        let Some(meta) = table.slots.get(idx).and_then(|s| s.as_ref()) else {
            return Err(SyscallStatus::InvalidCapability);
        };
        if meta.handle != handle {
            return Err(SyscallStatus::StaleEpoch);
        }
        for (c, &val) in working_cursors.iter().enumerate().take(bound) {
            slot.cursors[c].store(val, Ordering::Release);
        }
        if total_missed > 0 {
            slot.cumulative_missed
                .fetch_add(total_missed, Ordering::Relaxed);
        }
        slot.next_drain_cpu.store(rr_cursor, Ordering::Relaxed);
    }

    let _ = slot.rearm_and_check_backlog(idx);
    Ok((written, total_missed))
}
