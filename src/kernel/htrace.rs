//! Minimal Ring-0 HTrace observability engine (`HTRACE-SPEC-v0_6_0.md §4.2`, `QA-009`).
//!
//! # Invariants
//! - **Zero dynamic allocation:** Static `.bss` `[PerCpuTraceRing<64>; MAX_CPUS]`
//!   and fixed-capacity `TraceSessionTable` (`leaked_frames == 0`).
//! - **Strict hardware W^X preserved:** Zero runtime `.text` patching; static
//!   probe sites check [`HTRACE_ENABLED_MASK`] with `Ordering::Relaxed` (default
//!   `0` at boot -> single predicted not-taken branch).
//! - **Capability-Owned Sessions:** Every `KernelCap::TraceSession` linearly owns
//!   an unforgeable [`TraceSessionHandle`] minted by `TraceSessionTable`'s private
//!   [`TableMinter<TraceSessionTag>`]. Revocation, rebind, or teardown invokes
//!   [`destroy_session`] synchronously via `CapReclaimer::reclaim_trace_session`,
//!   recomputing [`HTRACE_ENABLED_MASK`] so disabled sessions stop probe emission.
//! - **40-Byte `TraceSessionStatus` (`QA-009`):** `TRACE_SESSION_CONFIGURE`
//!   writes the canonical 40-byte snapshot to user memory BEFORE mutating the
//!   active provider mask, ensuring zero side effects on bad user pointers.

use core::sync::atomic::{AtomicU32, Ordering};

use halos_abi::{NonZeroEpoch, SyscallStatus, TraceScope};
use halos_cap::{CapError, TableMinter, TraceSessionHandle, TraceSessionTag};
use halos_trace::{
    DrainStats, PROBE_EVENT_WIRE_SIZE, PerCpuTraceRing, ProbeEvent, ProbeProvider,
    TraceSessionStatus,
};

use crate::arch::acpi::MAX_CPUS;
use crate::arch::uaccess::{self, ValidatedCallerRange};
use crate::arch::{self, idt, smp};
use crate::serial::IrqSpinLock;

/// Fixed per-CPU seqlock ring capacity (power of two; 64 × 64 B = 4 KiB payload/CPU).
pub const HTRACE_RING_SLOTS: usize = 64;

/// Maximum concurrently open capability-owned HTrace sessions.
pub const MAX_TRACE_SESSIONS: usize = 32;

/// Maximum events staged per Ring-0 -> Ring-3 copy chunk (4 KiB static scratch).
const DRAIN_CHUNK_EVENTS: usize = 64;

/// Hard upper bound on events drained in a single `TRACE_SESSION_DRAIN` syscall
/// (`MAX_CPUS * HTRACE_RING_SLOTS`), preventing concurrent producers from
/// keeping Ring 0 spinning indefinitely.
const MAX_DRAIN_EVENTS_PER_CALL: usize = MAX_CPUS * HTRACE_RING_SLOTS;

/// Static `.bss` per-CPU lock-free seqlock trace rings (zero physical frames allocated).
static HTRACE_RINGS: [PerCpuTraceRing<HTRACE_RING_SLOTS>; MAX_CPUS] =
    [const { PerCpuTraceRing::new() }; MAX_CPUS];

/// Global atomic provider enable bitmask (`0` at boot = all providers disabled).
/// Equals the bitwise OR of all active sessions' `provider_mask`s (or test overrides).
static HTRACE_ENABLED_MASK: AtomicU32 = AtomicU32::new(0);

#[derive(Copy, Clone, Debug)]
struct TraceSessionEntry {
    handle: TraceSessionHandle,
    scope: TraceScope,
    provider_mask: u32,
    cursors: [u64; MAX_CPUS],
    base_emitted: u64,
    total_missed: u64,
}

struct TraceSessionTable {
    slots: [Option<TraceSessionEntry>; MAX_TRACE_SESSIONS],
    minter: TableMinter<TraceSessionTag>,
    next_epoch: u64,
}

impl TraceSessionTable {
    const fn new() -> Self {
        Self {
            slots: [None; MAX_TRACE_SESSIONS],
            minter: TableMinter::new(),
            next_epoch: 1,
        }
    }

    fn recompute_enabled_mask(&self) -> u32 {
        let mut mask = 0u32;
        for entry in self.slots.iter().flatten() {
            mask |= entry.provider_mask;
        }
        HTRACE_ENABLED_MASK.store(mask, Ordering::Release);
        mask
    }
}

static TRACE_SESSIONS: IrqSpinLock<TraceSessionTable> = IrqSpinLock::new(TraceSessionTable::new());

/// Single 4 KiB static kernel scratch buffer for zero-stack-bloat `TRACE_SESSION_DRAIN`
/// wire marshalling.
static DRAIN_WIRE_SCRATCH: IrqSpinLock<[u8; DRAIN_CHUNK_EVENTS * PROBE_EVENT_WIRE_SIZE]> =
    IrqSpinLock::new([0u8; DRAIN_CHUNK_EVENTS * PROBE_EVENT_WIRE_SIZE]);

/// Parameters for a Ring-3 `cap_invoke::TRACE_SESSION_DRAIN` copy-out request.
///
/// Both `dst_range` and optional `out_missed_range` MUST be validated non-MMIO,
/// non-Guard [`ValidatedCallerRange`] witnesses constructed against the caller's
/// `ProcessMemory.regions`.
#[derive(Copy, Clone, Debug)]
pub struct TraceDrainRequest {
    pub session: TraceSessionHandle,
    pub scope: TraceScope,
    pub dst_range: ValidatedCallerRange,
    pub max_events: usize,
    pub out_missed_range: Option<ValidatedCallerRange>,
}

/// Fast-path relaxed check for whether any provider in `provider` is enabled.
#[inline(always)]
pub fn is_provider_enabled(provider: ProbeProvider) -> bool {
    (HTRACE_ENABLED_MASK.load(Ordering::Relaxed) & provider.bits()) != 0
}

/// Return the currently active global [`ProbeProvider`] bitmask.
#[inline]
pub fn enabled_mask() -> ProbeProvider {
    ProbeProvider::from_bits_truncate(HTRACE_ENABLED_MASK.load(Ordering::Acquire))
}

/// Atomically replace the global [`ProbeProvider`] bitmask (for tests/teardown reset).
#[inline]
pub fn set_enabled_mask(mask: ProbeProvider) -> ProbeProvider {
    HTRACE_ENABLED_MASK.store(mask.bits(), Ordering::Release);
    mask
}

/// Exclusive upper bound of discovered logical CPU indices (`1..=MAX_CPUS`).
#[inline]
pub fn discovered_cpu_bound() -> usize {
    smp::discovered_cpu_count().clamp(1, MAX_CPUS)
}

/// Returns `true` if logical CPU `cpu` is online (BSP `0` is always active).
#[inline]
fn cpu_is_active(cpu: usize) -> bool {
    cpu == 0 || smp::is_cpu_online(cpu)
}

/// Sum of per-CPU `write_seq` counters across all active CPUs.
fn total_ring_emitted() -> u64 {
    let bound = discovered_cpu_bound();
    let mut total = 0u64;
    for (c, ring) in HTRACE_RINGS.iter().enumerate().take(bound) {
        if cpu_is_active(c) {
            total = total.saturating_add(ring.write_seq());
        }
    }
    total
}

/// Snapshot current per-CPU `write_seq` watermarks across all online cores.
pub fn snapshot_write_seqs() -> [u64; MAX_CPUS] {
    let mut seqs = [0u64; MAX_CPUS];
    let bound = discovered_cpu_bound();
    for (c, dst) in seqs.iter_mut().enumerate().take(bound) {
        if cpu_is_active(c) {
            *dst = HTRACE_RINGS[c].write_seq();
        }
    }
    seqs
}

/// Create a fresh capability-owned HTrace session seeded to [`snapshot_write_seqs`],
/// returning its unforgeable [`TraceSessionHandle`].
pub fn create_session(scope: TraceScope) -> Result<TraceSessionHandle, CapError> {
    let seeded = snapshot_write_seqs();
    let base_emitted = total_ring_emitted();
    let mut table = TRACE_SESSIONS.lock();
    let Some(idx) = table.slots.iter().position(|s| s.is_none()) else {
        return Err(CapError::CSpaceFull);
    };
    let Some(epoch) = NonZeroEpoch::new(table.next_epoch) else {
        return Err(CapError::InvalidGrantSpec);
    };
    table.next_epoch = table.next_epoch.saturating_add(1);
    let handle = table.minter.mint(idx as u16, epoch);
    table.slots[idx] = Some(TraceSessionEntry {
        handle,
        scope,
        provider_mask: 0,
        cursors: seeded,
        base_emitted,
        total_missed: 0,
    });
    Ok(handle)
}

/// Destroy an owned HTrace session (invoked synchronously from
/// `CapReclaimer::reclaim_trace_session`), freeing its slot and recomputing
/// [`HTRACE_ENABLED_MASK`] from all remaining live sessions.
pub fn destroy_session(handle: TraceSessionHandle) {
    let idx = handle.slot_index();
    let mut table = TRACE_SESSIONS.lock();
    if idx < MAX_TRACE_SESSIONS
        && matches!(table.slots[idx], Some(entry) if entry.handle == handle)
    {
        table.slots[idx] = None;
        let _ = table.recompute_enabled_mask();
    }
}

/// Number of currently open capability-owned HTrace sessions (diagnostic/test helper).
pub fn active_session_count() -> usize {
    TRACE_SESSIONS
        .lock()
        .slots
        .iter()
        .filter(|s| s.is_some())
        .count()
}

/// Build a canonical 40-byte [`TraceSessionStatus`] preview for `handle`,
/// optionally projecting `preview_mask` without mutating state (`QA-009`).
pub fn preview_session_status(
    handle: TraceSessionHandle,
    preview_mask: Option<ProbeProvider>,
) -> Result<TraceSessionStatus, SyscallStatus> {
    let idx = handle.slot_index();
    let total_now = total_ring_emitted();
    let online_cpus = smp::online_cpu_count().clamp(1, MAX_CPUS) as u32;
    let table = TRACE_SESSIONS.lock();
    let Some(entry) = table.slots.get(idx).and_then(|s| s.as_ref()) else {
        return Err(SyscallStatus::InvalidCapability);
    };
    if entry.handle != handle {
        return Err(SyscallStatus::StaleEpoch);
    }
    let mask = preview_mask.map_or(entry.provider_mask, |m| m.bits());
    Ok(TraceSessionStatus {
        session_provider_mask: mask,
        online_cpus,
        session_epoch: entry.handle.epoch().get(),
        ring_slots_per_cpu: HTRACE_RING_SLOTS as u64,
        total_emitted_session: total_now.saturating_sub(entry.base_emitted),
        total_missed_session: entry.total_missed,
    })
}

/// Commit `new_mask` to `handle` and recompute the global [`HTRACE_ENABLED_MASK`].
pub fn commit_session_mask(
    handle: TraceSessionHandle,
    new_mask: ProbeProvider,
) -> Result<u32, SyscallStatus> {
    let idx = handle.slot_index();
    let mut table = TRACE_SESSIONS.lock();
    let Some(entry) = table.slots.get_mut(idx).and_then(|s| s.as_mut()) else {
        return Err(SyscallStatus::InvalidCapability);
    };
    if entry.handle != handle {
        return Err(SyscallStatus::StaleEpoch);
    }
    entry.provider_mask = new_mask.bits();
    let _ = table.recompute_enabled_mask();
    Ok(new_mask.bits())
}

/// Emit one 64-byte [`ProbeEvent`] into the local CPU's lock-free seqlock ring.
///
/// Fast-path returns immediately via a single relaxed atomic load when the
/// event's provider bit is disabled.
///
/// # Non-Reentrancy Precondition
/// Must **NOT** be called from non-maskable or fatal exception handlers (`NMI`,
/// `#DF`, `#MC`).
#[inline]
pub fn emit_probe(mut event: ProbeEvent) {
    let prov_bits = event.provider as u32;
    if (HTRACE_ENABLED_MASK.load(Ordering::Relaxed) & prov_bits) == 0 {
        return;
    }
    let cpu = arch::core_id() % MAX_CPUS;
    event.cpu_id = cpu as u16;
    if event.timestamp_tsc == 0 {
        event.timestamp_tsc = idt::read_tsc();
    }
    x86_64::instructions::interrupts::without_interrupts(|| {
        HTRACE_RINGS[cpu].push(event);
    });
}

/// Non-destructively drain scope-filtered [`ProbeEvent`] records across all
/// online CPUs using caller-owned monotonic `cursors`.
pub fn drain_with_cursors(
    cursors: &mut [u64; MAX_CPUS],
    scope: TraceScope,
    out: &mut [ProbeEvent],
) -> DrainStats {
    let mut total = DrainStats::default();
    if out.is_empty() {
        return total;
    }
    let bound = discovered_cpu_bound();
    for (cpu, cursor) in cursors.iter_mut().enumerate().take(bound) {
        if !cpu_is_active(cpu) {
            continue;
        }
        if total.read >= out.len() {
            break;
        }
        let st = HTRACE_RINGS[cpu].drain_filtered(cursor, scope, &mut out[total.read..]);
        total.read += st.read;
        if scope == TraceScope::System {
            total.overwritten_missed =
                total.overwritten_missed.saturating_add(st.overwritten_missed);
        }
    }
    total
}

/// Drain up to `max_events` scope-filtered [`ProbeEvent`] records directly into
/// little-endian wire bytes (`wire_out.len() >= max_events * PROBE_EVENT_WIRE_SIZE`).
fn drain_wire_with_cursors(
    cursors: &mut [u64; MAX_CPUS],
    scope: TraceScope,
    max_events: usize,
    wire_out: &mut [u8],
) -> DrainStats {
    let cap_events = (wire_out.len() / PROBE_EVENT_WIRE_SIZE).min(max_events);
    let mut total = DrainStats::default();
    if cap_events == 0 {
        return total;
    }
    let bound = discovered_cpu_bound();
    for (cpu, cursor) in cursors.iter_mut().enumerate().take(bound) {
        if !cpu_is_active(cpu) {
            continue;
        }
        if total.read >= cap_events {
            break;
        }
        let remaining = cap_events - total.read;
        let mut written = total.read;
        let st = HTRACE_RINGS[cpu].drain_filtered_with(cursor, scope, remaining, |evt| {
            let off = written * PROBE_EVENT_WIRE_SIZE;
            let _ = evt.encode_bytes(&mut wire_out[off..off + PROBE_EVENT_WIRE_SIZE]);
            written += 1;
        });
        total.read = written;
        if scope == TraceScope::System {
            total.overwritten_missed =
                total.overwritten_missed.saturating_add(st.overwritten_missed);
        }
    }
    total
}

fn snapshot_session_cursors(
    handle: TraceSessionHandle,
    expected_scope: TraceScope,
) -> Result<[u64; MAX_CPUS], SyscallStatus> {
    let idx = handle.slot_index();
    let table = TRACE_SESSIONS.lock();
    let Some(entry) = table.slots.get(idx).and_then(|s| s.as_ref()) else {
        return Err(SyscallStatus::InvalidCapability);
    };
    if entry.handle != handle {
        return Err(SyscallStatus::StaleEpoch);
    }
    if entry.scope != expected_scope {
        return Err(SyscallStatus::PermissionDenied);
    }
    Ok(entry.cursors)
}

fn commit_session_cursors(
    handle: TraceSessionHandle,
    cursors: [u64; MAX_CPUS],
    missed_delta: u64,
) -> Result<(), SyscallStatus> {
    let idx = handle.slot_index();
    let mut table = TRACE_SESSIONS.lock();
    let Some(entry) = table.slots.get_mut(idx).and_then(|s| s.as_mut()) else {
        return Err(SyscallStatus::InvalidCapability);
    };
    if entry.handle != handle {
        return Err(SyscallStatus::StaleEpoch);
    }
    entry.cursors = cursors;
    entry.total_missed = entry.total_missed.saturating_add(missed_delta);
    Ok(())
}

/// Drain scope-confined [`ProbeEvent`] wire records into Ring 3 for
/// `cap_invoke::TRACE_SESSION_DRAIN`, strictly filtering every candidate event
/// inside Ring 0 BEFORE copying via [`uaccess::copy_to_user`].
///
/// Never advances the session's stored cursors on any `uaccess` error.
pub fn drain_to_user(req: TraceDrainRequest) -> Result<(u32, u64), SyscallStatus> {
    let cap_events = req.dst_range.len() / PROBE_EVENT_WIRE_SIZE;
    if cap_events == 0 {
        return Err(SyscallStatus::CapacityExceeded);
    }
    let requested_limit = if req.max_events == 0 {
        cap_events
    } else {
        req.max_events.min(cap_events)
    };
    if let Some(missed_range) = req.out_missed_range
        && missed_range.len() < 8
    {
        return Err(SyscallStatus::InvalidArgument);
    }

    let limit = requested_limit.min(MAX_DRAIN_EVENTS_PER_CALL);
    let mut working_cursors = snapshot_session_cursors(req.session, req.scope)?;
    let mut total_written = 0usize;
    let mut total_missed = 0u64;

    while total_written < limit {
        let want = (limit - total_written).min(DRAIN_CHUNK_EVENTS);
        let mut chunk_cursors = working_cursors;

        let mut wire = DRAIN_WIRE_SCRATCH.lock();
        let st = drain_wire_with_cursors(&mut chunk_cursors, req.scope, want, &mut *wire);
        if st.read > 0 {
            let byte_len = st.read * PROBE_EVENT_WIRE_SIZE;
            let chunk_off = total_written * PROBE_EVENT_WIRE_SIZE;
            let dst_sub = req
                .dst_range
                .subrange(chunk_off, byte_len)
                .map_err(|_| SyscallStatus::InvalidArgument)?;
            if uaccess::copy_to_user(dst_sub, &wire[..byte_len]).is_err() {
                return Err(SyscallStatus::InvalidArgument);
            }
        }
        drop(wire);

        working_cursors = chunk_cursors;
        total_written += st.read;
        total_missed = total_missed.saturating_add(st.overwritten_missed);

        if st.read < want {
            break;
        }
    }

    if let Some(missed_range) = req.out_missed_range
        && uaccess::copy_to_user(missed_range, &total_missed.to_le_bytes()).is_err()
    {
        return Err(SyscallStatus::InvalidArgument);
    }

    commit_session_cursors(req.session, working_cursors, total_missed)?;
    let written_u32 = u32::try_from(total_written).unwrap_or(u32::MAX);
    Ok((written_u32, total_missed))
}
