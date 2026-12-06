//! Minimal Ring-0 HTrace observability engine (`HTRACE-SPEC v0.5.0`).
//!
//! # Invariants
//! - **Zero dynamic allocation:** Static `.bss` `[PerCpuTraceRing<64>; MAX_CPUS]`
//!   and fixed-capacity per-consumer cursor table (`leaked_frames == 0`).
//! - **Strict hardware W^X preserved:** Zero runtime `.text` patching; static
//!   probe sites check [`HTRACE_ENABLED_MASK`] with `Ordering::Relaxed` (default
//!   `0` at boot -> single predicted not-taken branch).
//! - **Zero Ring-0 bytecode execution:** Ring 0 only records 64-byte binary
//!   [`ProbeEvent`] records and performs scope-confined drains into Ring 3.
//! - **Non-destructive multi-consumer reads:** Each `(pid, epoch, cap_slot)`
//!   consumer registers its per-CPU monotonic read cursors at capability grant
//!   time (seeded to [`snapshot_write_seqs`]) and fails closed on missing cursor
//!   entries, guaranteeing that destroyed/rebound/reused PIDs can never observe
//!   pre-grant or revoked-window ring events.

use core::sync::atomic::{AtomicU32, Ordering};

use halos_abi::{CapSlot, Epoch, ProcessId, SyscallStatus, TraceScope};
use halos_ipc::MAX_PROCESSES;
use halos_trace::{
    DrainStats, PROBE_EVENT_WIRE_SIZE, PerCpuTraceRing, ProbeEvent, ProbeProvider, TraceStatus,
};

use crate::arch::acpi::MAX_CPUS;
use crate::arch::{idt, smp, uaccess};
use crate::serial::IrqSpinLock;

/// Fixed per-CPU seqlock ring capacity (power of two; 64 × 64 B = 4 KiB payload/CPU).
pub const HTRACE_RING_SLOTS: usize = 64;

/// Maximum events staged per Ring-0 -> Ring-3 copy chunk (4 KiB static scratch).
const DRAIN_CHUNK_EVENTS: usize = 64;

/// Hard upper bound on events drained in a single `TRACE_DRAIN` syscall
/// (`MAX_CPUS * HTRACE_RING_SLOTS`), preventing concurrent producers from
/// keeping Ring 0 spinning indefinitely.
const MAX_DRAIN_EVENTS_PER_CALL: usize = MAX_CPUS * HTRACE_RING_SLOTS;

/// Static `.bss` per-CPU lock-free seqlock trace rings (zero physical frames allocated).
static HTRACE_RINGS: [PerCpuTraceRing<HTRACE_RING_SLOTS>; MAX_CPUS] =
    [const { PerCpuTraceRing::new() }; MAX_CPUS];

/// Global atomic provider enable bitmask (`0` at boot = all providers disabled).
static HTRACE_ENABLED_MASK: AtomicU32 = AtomicU32::new(0);

#[derive(Copy, Clone, Debug)]
struct ConsumerCursor {
    pid: ProcessId,
    epoch: Epoch,
    cap_slot: CapSlot,
    cursors: [u64; MAX_CPUS],
}

/// Fixed-capacity per-consumer cursor table (touched only on grant/rebind/drain/teardown).
static CONSUMER_CURSORS: IrqSpinLock<[Option<ConsumerCursor>; MAX_PROCESSES]> =
    IrqSpinLock::new([None; MAX_PROCESSES]);

/// Single 4 KiB static kernel scratch buffer for zero-stack-bloat `TRACE_DRAIN`
/// wire marshalling (eliminates dual event+wire buffers and nested locks).
static DRAIN_WIRE_SCRATCH: IrqSpinLock<[u8; DRAIN_CHUNK_EVENTS * PROBE_EVENT_WIRE_SIZE]> =
    IrqSpinLock::new([0u8; DRAIN_CHUNK_EVENTS * PROBE_EVENT_WIRE_SIZE]);

/// Parameters for a Ring-3 `cap_invoke::TRACE_DRAIN` copy-out request.
#[derive(Copy, Clone, Debug)]
pub struct TraceDrainRequest {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub cap_slot: CapSlot,
    pub scope: TraceScope,
    pub dst_ptr: u64,
    pub dst_cap_bytes: usize,
    pub max_events: usize,
    pub out_missed_ptr: u64,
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

/// Atomically replace the global [`ProbeProvider`] bitmask and return the active mask.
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

/// Snapshot current per-CPU `write_seq` watermarks across all online cores
/// (handles sparse SMP AP bring-up cleanly).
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

/// Build the 24-byte [`TraceStatus`] snapshot returned by `cap_invoke::TRACE_CONFIGURE`.
pub fn status() -> TraceStatus {
    let bound = discovered_cpu_bound();
    let mut total_emitted = 0u64;
    for (c, ring) in HTRACE_RINGS.iter().enumerate().take(bound) {
        if cpu_is_active(c) {
            total_emitted = total_emitted.saturating_add(ring.write_seq());
        }
    }
    TraceStatus {
        active_mask: enabled_mask().bits(),
        online_cpus: smp::online_cpu_count().clamp(1, MAX_CPUS) as u32,
        total_emitted,
        ring_capacity_per_cpu: HTRACE_RING_SLOTS as u64,
    }
}

/// Emit one 64-byte [`ProbeEvent`] into the local CPU's lock-free seqlock ring.
///
/// Fast-path returns immediately via a single relaxed atomic load when the
/// event's provider bit is disabled. When enabled, stamps the local core ID
/// (`halos_rt::frame::core_id() % MAX_CPUS`) and `RDTSC` (if zero) and masks
/// local IRQs around the wait-free `PerCpuTraceRing::push` so nested maskable
/// IRQ probes on the same CPU can never interleave or deadlock.
///
/// # Non-Reentrancy Precondition
/// Must **NOT** be called from non-maskable or fatal exception handlers (`NMI`,
/// `#DF`, `#MC`), because `without_interrupts` only masks `RFLAGS.IF` and
/// cannot prevent an NMI/`#DF`/`#MC` from preempting an in-progress
/// single-producer [`PerCpuTraceRing::push`] on the same core.
#[inline]
pub fn emit_probe(mut event: ProbeEvent) {
    let prov_bits = event.provider as u32;
    if (HTRACE_ENABLED_MASK.load(Ordering::Relaxed) & prov_bits) == 0 {
        return;
    }
    let cpu = halos_rt::frame::core_id() % MAX_CPUS;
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
///
/// For `TraceScope::System`, reports the exact sum of overwritten ring slots.
/// For non-`System` scopes (`TraceScope::Process` / `TraceScope::Domain`),
/// reports `overwritten_missed = 0` so foreign-process event rates can never
/// leak through a passive ring-wrap oracle.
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

/// Register a new consumer cursor for `(pid, epoch, cap_slot)` seeded to the
/// current per-CPU `write_seq` watermarks at capability grant time.
///
/// Fails with [`SyscallStatus::CapacityExceeded`] when `CONSUMER_CURSORS` has
/// no free slot (callers MUST roll back the `CSpace` insertion so every live
/// `CSpaceKind::Trace` capability has an authoritative registered cursor).
pub fn register_consumer_cursor(
    pid: ProcessId,
    epoch: Epoch,
    cap_slot: CapSlot,
) -> Result<(), SyscallStatus> {
    let seeded = snapshot_write_seqs();
    let mut table = CONSUMER_CURSORS.lock();
    let mut free_idx = None;
    for (idx, slot) in table.iter_mut().enumerate() {
        match slot {
            Some(c) if c.pid == pid && c.epoch == epoch && c.cap_slot == cap_slot => {
                c.cursors = seeded;
                return Ok(());
            }
            None if free_idx.is_none() => {
                free_idx = Some(idx);
            }
            _ => {}
        }
    }
    let Some(idx) = free_idx else {
        return Err(SyscallStatus::CapacityExceeded);
    };
    table[idx] = Some(ConsumerCursor {
        pid,
        epoch,
        cap_slot,
        cursors: seeded,
    });
    Ok(())
}

/// Check whether `CONSUMER_CURSORS` can accommodate `needed_slots` total cursor
/// entries for `pid` (counting both `pid`'s existing entries and free slots).
pub fn has_cursor_capacity_for(pid: ProcessId, needed_slots: usize) -> bool {
    if needed_slots == 0 {
        return true;
    }
    let table = CONSUMER_CURSORS.lock();
    let mut available = 0usize;
    for slot in table.iter() {
        match slot {
            None => available += 1,
            Some(c) if c.pid == pid => available += 1,
            _ => {}
        }
    }
    available >= needed_slots
}

/// Atomically reconcile `pid`'s registered consumer cursors after
/// `CreateProcess` or `RebindCapabilities`.
///
/// Each `(cap_slot, preserve)` entry specifies a live `CSpaceKind::Trace` slot
/// under `new_epoch`:
/// - `preserve == true`: carries over the existing cursor for `(pid, cap_slot)`
///   if present (re-keyed to `new_epoch`), or seeds to [`snapshot_write_seqs`]
///   if none existed.
/// - `preserve == false`: seeds a fresh cursor to [`snapshot_write_seqs`].
///
/// Any prior cursor entries for `pid` not listed in `slots` are purged. If
/// `slots.len()` exceeds available capacity, fails atomically with
/// [`SyscallStatus::CapacityExceeded`] without mutating `CONSUMER_CURSORS`.
pub fn reconcile_process_cursors(
    pid: ProcessId,
    new_epoch: Epoch,
    slots: &[(CapSlot, bool)],
) -> Result<(), SyscallStatus> {
    let seeded = snapshot_write_seqs();
    let mut table = CONSUMER_CURSORS.lock();

    let mut available = 0usize;
    for slot in table.iter() {
        match slot {
            None => available += 1,
            Some(c) if c.pid == pid => available += 1,
            _ => {}
        }
    }
    if slots.len() > available {
        return Err(SyscallStatus::CapacityExceeded);
    }

    let mut staged = [None; MAX_PROCESSES];
    for (out_idx, &(cap_slot, preserve)) in slots.iter().enumerate() {
        let cursors = if preserve {
            table
                .iter()
                .flatten()
                .find(|c| c.pid == pid && c.cap_slot == cap_slot)
                .map_or(seeded, |c| c.cursors)
        } else {
            seeded
        };
        staged[out_idx] = Some(ConsumerCursor {
            pid,
            epoch: new_epoch,
            cap_slot,
            cursors,
        });
    }

    for entry in table.iter_mut() {
        if matches!(entry, Some(c) if c.pid == pid) {
            *entry = None;
        }
    }

    let mut next_free = 0usize;
    for new_entry in staged.iter().take(slots.len()) {
        while next_free < table.len() && table[next_free].is_some() {
            next_free += 1;
        }
        if next_free < table.len() {
            table[next_free] = *new_entry;
            next_free += 1;
        }
    }
    Ok(())
}

/// Ensure every `CSpaceKind::Trace` slot in `slots` has a registered cursor for
/// `(pid, epoch)`, preserving existing cursors and seeding newly installed ones
/// to [`snapshot_write_seqs`].
pub fn ensure_process_trace_cursors(
    pid: ProcessId,
    epoch: Epoch,
    slots: &[CapSlot],
) -> Result<(), SyscallStatus> {
    if slots.is_empty() {
        return Ok(());
    }
    let seeded = snapshot_write_seqs();
    let mut table = CONSUMER_CURSORS.lock();

    let mut missing = 0usize;
    for &cap_slot in slots {
        let exists = table
            .iter()
            .flatten()
            .any(|c| c.pid == pid && c.epoch == epoch && c.cap_slot == cap_slot);
        if !exists {
            missing += 1;
        }
    }
    if missing == 0 {
        return Ok(());
    }
    let free_count = table.iter().filter(|s| s.is_none()).count();
    if missing > free_count {
        return Err(SyscallStatus::CapacityExceeded);
    }

    for &cap_slot in slots {
        let exists = table
            .iter()
            .flatten()
            .any(|c| c.pid == pid && c.epoch == epoch && c.cap_slot == cap_slot);
        if !exists
            && let Some(slot) = table.iter_mut().find(|s| s.is_none())
        {
            *slot = Some(ConsumerCursor {
                pid,
                epoch,
                cap_slot,
                cursors: seeded,
            });
        }
    }
    Ok(())
}

/// Clear all consumer cursors associated with `pid` (called on process
/// destruction so reused PIDs never inherit cursors or consume table slots).
pub fn reset_process_cursors(pid: ProcessId) {
    let mut table = CONSUMER_CURSORS.lock();
    for slot in table.iter_mut() {
        if matches!(slot, Some(c) if c.pid == pid) {
            *slot = None;
        }
    }
}

/// Count of currently active registered consumer cursors (diagnostic/test helper).
pub fn registered_cursor_count() -> usize {
    CONSUMER_CURSORS
        .lock()
        .iter()
        .filter(|s| s.is_some())
        .count()
}

fn snapshot_consumer_cursors(
    pid: ProcessId,
    epoch: Epoch,
    cap_slot: CapSlot,
) -> Option<[u64; MAX_CPUS]> {
    let table = CONSUMER_CURSORS.lock();
    for entry in table.iter().flatten() {
        if entry.pid == pid && entry.epoch == epoch && entry.cap_slot == cap_slot {
            return Some(entry.cursors);
        }
    }
    None
}

fn commit_consumer_cursors(
    pid: ProcessId,
    epoch: Epoch,
    cap_slot: CapSlot,
    cursors: [u64; MAX_CPUS],
) -> Result<(), SyscallStatus> {
    let mut table = CONSUMER_CURSORS.lock();
    for entry in table.iter_mut().flatten() {
        if entry.pid == pid && entry.epoch == epoch && entry.cap_slot == cap_slot {
            entry.cursors = cursors;
            return Ok(());
        }
    }
    Err(SyscallStatus::InvalidCapability)
}

/// Drain scope-confined [`ProbeEvent`] wire records into Ring 3 for
/// `cap_invoke::TRACE_DRAIN`, strictly filtering every candidate event inside
/// Ring 0 BEFORE copying via [`uaccess::copy_to_user`].
///
/// - **Fail-closed:** Returns [`SyscallStatus::InvalidCapability`] if no
///   registered cursor exists for `(pid, epoch, cap_slot)`.
/// - **Atomic cursor rollback:** Never advances the stored cursor on any error
///   (including faulting `dst_ptr` or `out_missed_ptr`).
/// - **Bounded drain:** Clamps `limit` to `MAX_CPUS * HTRACE_RING_SLOTS` after
///   validating the caller's user range.
///
/// Returns `Ok((events_written, missed_count))` on success.
pub fn drain_to_user(req: TraceDrainRequest) -> Result<(u32, u64), SyscallStatus> {
    let cap_events = req.dst_cap_bytes / PROBE_EVENT_WIRE_SIZE;
    if cap_events == 0 {
        return Err(SyscallStatus::CapacityExceeded);
    }
    let requested_limit = if req.max_events == 0 {
        cap_events
    } else {
        req.max_events.min(cap_events)
    };
    let max_copy_bytes = requested_limit
        .checked_mul(PROBE_EVENT_WIRE_SIZE)
        .ok_or(SyscallStatus::InvalidArgument)?;
    uaccess::validate_user_range(req.dst_ptr, max_copy_bytes)
        .map_err(|_| SyscallStatus::InvalidArgument)?;
    if req.out_missed_ptr != 0 {
        uaccess::validate_user_range(req.out_missed_ptr, 8)
            .map_err(|_| SyscallStatus::InvalidArgument)?;
    }

    let limit = requested_limit.min(MAX_DRAIN_EVENTS_PER_CALL);
    let mut working_cursors = snapshot_consumer_cursors(req.pid, req.epoch, req.cap_slot)
        .ok_or(SyscallStatus::InvalidCapability)?;
    let mut total_written = 0usize;
    let mut total_missed = 0u64;

    while total_written < limit {
        let want = (limit - total_written).min(DRAIN_CHUNK_EVENTS);
        let mut chunk_cursors = working_cursors;

        let mut wire = DRAIN_WIRE_SCRATCH.lock();
        let st = drain_wire_with_cursors(&mut chunk_cursors, req.scope, want, &mut *wire);
        if st.read > 0 {
            let byte_len = st.read * PROBE_EVENT_WIRE_SIZE;
            let dst = req.dst_ptr + (total_written * PROBE_EVENT_WIRE_SIZE) as u64;
            if uaccess::copy_to_user(dst, &wire[..byte_len]).is_err() {
                // Rollback atomicity: NEVER commit cursors on any copy_to_user error.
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

    if req.out_missed_ptr != 0
        && uaccess::copy_to_user(req.out_missed_ptr, &total_missed.to_le_bytes()).is_err()
    {
        // Rollback atomicity: NEVER commit cursors if writing out_missed fails.
        return Err(SyscallStatus::InvalidArgument);
    }

    commit_consumer_cursors(req.pid, req.epoch, req.cap_slot, working_cursors)?;
    let written_u32 = u32::try_from(total_written).unwrap_or(u32::MAX);
    Ok((written_u32, total_missed))
}
