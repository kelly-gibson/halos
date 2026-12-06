# HALOS v0.5.0 HTrace Observability Specification (`HTRACE-SPEC-v0_5_0`)

**Status:** Normative (Milestone M7)  
**Scope:** Capability-scoped DTrace-inspired tracing (`HTrace`) spanning Ring-0 (`src/kernel/htrace.rs`), pure `#![no_std]`/`#![forbid(unsafe_code)]` crates (`crates/halos-trace`, `crates/halos-cap`, `crates/halos-abi`), Ring-3 `services/trace-svc`, and offline `tools/halos-trace-replay`.

---

## 1. Architectural Principles & Non-Negotiable Invariants

HTrace delivers DTrace-class live production observability (static SDT/USDT probes, per-CPU lock-free capture, predicates, and log2 `quantize` latency histograms) without violating HALOS's microkernel TCB and hardware-enforced security guarantees:

1. **Strict Hardware W^X Preserved (Zero Runtime `.text` Patching):** Unlike classical DTrace FBT/kprobes, HALOS never remaps `.text` writable or patches `int3`/trampoline bytes at runtime. All Ring-0 probes are static SDT points compiled into `.text`, gated by a single `Ordering::Relaxed` atomic bitmask check (`HTRACE_ENABLED_MASK`, initialized to `0` at boot).
2. **Zero Ring-0 Bytecode Execution:** Ring 0 never parses scripts or executes user-supplied predicates, filters, or aggregation VM bytecode. Ring 0 strictly emits fixed-size 64-byte binary `ProbeEvent` records into static `.bss` per-CPU rings and performs scope-confined drains into Ring 3. All Rune predicate evaluation and `AggregationTable` summarization execute inside isolated Ring-3 `trace-svc` (Wave 2).
3. **Zero Dynamic Allocation (`leaked_frames == 0`):** Ring-0 per-CPU trace rings (`[PerCpuTraceRing<64>; MAX_CPUS]`) and the per-consumer cursor table reside entirely in static `.bss`. Enabling, draining, or revoking tracing allocates zero physical frames.
4. **Capability-Scoped Confinement (`CSpaceKind::Trace`):** Observability is never ambient root authority. Every configure or drain operation requires an unforgeable `CSpaceKind::Trace` capability authenticated under a dedicated 4th domain-separated BLAKE3 MAC subkey (`"HALOS-v0.5.0-CAP-MAC-TRACE"`), enforcing unconditional 64-bit `full_epoch` validation and `TraceScope::{System, Process, Domain}` confinement inside Ring 0 before any byte crosses `uaccess::copy_to_user`.
5. **Zero External Dependencies:** `crates/halos-trace` is `#![no_std]`, `#![forbid(unsafe_code)]`, and depends solely on `halos-abi`.

---

## 2. Static SDT / USDT Providers & Probe Namespace

Providers are represented by the 32-bit bitflag type `halos_trace::ProbeProvider`:

| Bit | Constant | Value | Description |
|---:|---|---:|---|
| 0 | `ProbeProvider::SYSCALL` | `0x0001` | Ring-0 syscall exit latency (`RDTSC` delta), selector, status, return value |
| 1 | `ProbeProvider::IPC` | `0x0002` | Tier-A inline & Tier-B bulk `EndpointSend`, `EndpointRecv`, blocking park |
| 2 | `ProbeProvider::SCHED` | `0x0004` | O(1) `BitmapRunQueue` dispatch (`SCHED_SWITCH`) and cooperative `Yield` |
| 3 | `ProbeProvider::CAP` | `0x0008` | Capability minting, `RebindCapabilities`, and validation/scope denials |
| 4 | `ProbeProvider::FAULT` | `0x0010` | Ring-3 hardware faults (`#PF`/`#UD`/`#GP`/`#DE`) and Core recovery |
| 5 | `ProbeProvider::LIFECYCLE` | `0x0020` | `Create`, `Construct`, `Activate`, `Suspend`, `Destroy`, `CaptureFrame` |
| 6 | `ProbeProvider::USDT` | `0x0040` | User-space tracepoints emitted automatically from `OpSelector::Trace` |
| — | `ProbeProvider::ALL` | `0x007F` | Union of all 7 defined providers |

### Stable `probe_id` Table

| `probe_id` | Canonical Name | Provider | `arg0` | `arg1` | `arg2` | `arg3` |
|---:|---|---|---|---|---|---|
| `0x0100` | `syscall:entry` | `SYSCALL` | `selector` *(reserved; not emitted in v0.5.0)* | — | — | — |
| `0x0101` | `syscall:exit` | `SYSCALL` | `selector` | `status` | `elapsed_tsc` | `ret_val` |
| `0x0200` | `ipc:send` | `IPC` | `slot` | `payload_len` | `tag` | `status` |
| `0x0201` | `ipc:recv` | `IPC` | `slot` | `bytes_copied` | `tag` | `status` |
| `0x0202` | `ipc:park` | `IPC` | `slot` | `buf_cap` | `0` | `0` |
| `0x0300` | `sched:switch` | `SCHED` | `epoch` | `is_stackless` | `0` | `0` |
| `0x0301` | `sched:yield` | `SCHED` | `epoch` | `0` | `0` | `0` |
| `0x0400` | `cap:mint` | `CAP` | `sub_sel` | `target_pid` | `target_epoch` | `cap_slot` |
| `0x0401` | `cap:rebind` | `CAP` | `target_pid` | `target_epoch` | `rebound_count` | `0` |
| `0x0402` | `cap:deny` | `CAP` | `slot_raw` | `status` | `op_or_sub_sel` | `0` |
| `0x0500` | `fault:ring3` | `FAULT` | `fault_kind` | `rip` | `cr2` | `error_code` |
| `0x0501` | `fault:core_recovery` | `FAULT` | `faulted_epoch` | `new_epoch` | `ok_flag` | `0` |
| `0x0600` | `lifecycle:create` | `LIFECYCLE` | `epoch` | `creator_pid` | `0` | `0` |
| `0x0601` | `lifecycle:construct` | `LIFECYCLE` | `epoch` | `module_id` | `0` | `0` |
| `0x0602` | `lifecycle:activate` | `LIFECYCLE` | `epoch` | `entry_ep` | `0` | `0` |
| `0x0603` | `lifecycle:suspend` | `LIFECYCLE` | `epoch` | `0` | `0` | `0` |
| `0x0604` | `lifecycle:destroy` | `LIFECYCLE` | `old_epoch` | `next_epoch` | `0` | `0` |
| `0x0605` | `lifecycle:capture` | `LIFECYCLE` | `epoch` | `captured_bytes` | `0` | `0` |
| `0x0700` | `usdt:user` | `USDT` | `event_id` | `trace_arg0` | `trace_arg1` | `trace_arg2` |

**Observer-Effect Feedback Suppression:** `OpSelector::CapInvoke` calls for `cap_invoke::TRACE_DRAIN` and `cap_invoke::TRACE_CONFIGURE` intentionally bypass `syscall:exit` emission so a Ring-3 `trace-svc` draining loop never triggers an infinite self-amplifying probe storm.

---

## 3. Cache-Line-Aligned 64-Byte `ProbeEvent` Wire Layout

Every trace record is an exact 64-byte, 64-byte-aligned structure (`#[repr(C, align(64))]`) with zero padding bytes, mapping bijectively to 8 little-endian `u64` words:

| Offset | Size | Word | Field | Description |
|---:|---:|---:|---|---|
| `0x00` | 8 | 0 | `timestamp_tsc: u64` | Hardware `RDTSC` stamped at emission |
| `0x08` | 8 | 1 | `pid: u64` | Subject `ProcessId.0` (`0` if kernel-global) |
| `0x10` | 8 | 2 | `domain: u64` | Subject `DomainId.0` (`0` if domain-unscoped) |
| `0x18` | 2 | 3 (bits 0..16) | `probe_id: u16` | Stable probe identifier (`probe_id::*`) |
| `0x1A` | 2 | 3 (bits 16..32) | `provider: u16` | Single-bit `ProbeProvider` mask |
| `0x1C` | 2 | 3 (bits 32..48) | `cpu_id: u16` | Logical core ID (`halos_rt::frame::core_id() % MAX_CPUS`) |
| `0x1E` | 2 | 3 (bits 48..64) | `flags: u16` | Provider-specific flags (e.g., `TraceLevel` for USDT) |
| `0x20` | 8 | 4 | `arg0: u64` | Probe argument 0 |
| `0x28` | 8 | 5 | `arg1: u64` | Probe argument 1 |
| `0x30` | 8 | 6 | `arg2: u64` | Probe argument 2 |
| `0x38` | 8 | 7 | `arg3: u64` | Probe argument 3 |

### Optional 24-Byte `TraceStatus` Wire Record (`TRACE_CONFIGURE`)

| Offset | Size | Field | Description |
|---:|---:|---|---|
| `0x00` | 4 | `active_mask: u32` | Currently enabled `ProbeProvider` bitmask |
| `0x04` | 4 | `online_cpus: u32` | Online SMP CPU count (`1..=MAX_CPUS`) |
| `0x08` | 8 | `total_emitted: u64` | Sum of per-CPU `write_seq` counters across online CPUs |
| `0x10` | 8 | `ring_capacity_per_cpu: u64` | Per-CPU ring slot capacity (`64`) |

---

## 4. Lock-Free Per-CPU Seqlock Ring & Non-Destructive Cursors

Each logical CPU `c ∈ 0..MAX_CPUS` owns an independent cache-line-aligned `PerCpuTraceRing<64>` (`4 KiB` payload per core) implemented in pure `#![forbid(unsafe_code)]` Rust:

- **Single-Producer Wait-Free Write (`push`):** Ring-0 `emit_probe` masks local IRQs (`without_interrupts`) so nested interrupt handlers on CPU `c` can never interleave with an in-progress write on `HTRACE_RINGS[c]`. For sequence `s = write_seq`:
  1. `slot.seq.store((s << 1) | 1, Ordering::Release)` (unique monotonic odd tag)
  2. `fence(Ordering::Release)`
  3. Store 8 payload `AtomicU64` words (`Ordering::Relaxed`)
  4. `slot.seq.store((s + 1) << 1, Ordering::Release)` (unique monotonic even tag)
  5. `write_seq.store(s + 1, Ordering::Release)`
- **Concurrent Lock-Free Multi-Consumer Read (`drain_filtered`):** Every consumer maintains its own monotonic per-CPU cursor array `cursors: [u64; MAX_CPUS]`. Readers never mutate ring state, guaranteeing that a `TraceScope::System` `trace-svc` and a `TraceScope::Process(pid)` reader observe completely independent non-destructive streams.
  - If `head - *cursor > SLOTS`, the reader jumps `*cursor = head - SLOTS` and records exact `overwritten_missed`.
  - For each slot `s`, the reader checks `slot.seq.load(Acquire) == (s + 1) << 1`, reads the 8 `AtomicU64` words (`Relaxed`), executes `fence(Acquire)`, and re-verifies `slot.seq.load(Relaxed) == (s + 1) << 1`. Any mismatch indicates the writer lapped the slot mid-read and is cleanly accounted in `overwritten_missed` with zero torn reads (verified under Miri).
- **Per-Consumer Cursor Lifecycle & Cross-Scope Metadata Hygiene:**
  - Ring 0 keys stored consumer cursors by `(ProcessId, Epoch, CapSlot)` and seeds each cursor to `snapshot_write_seqs()` at capability grant/install time (`MINT_TRACE_CAP`, `CreateProcess`, `ConstructAddressSpace`, and `RebindCapabilities`).
  - `MINT_TRACE_CAP` rolls back `CSpace::insert` if `CONSUMER_CURSORS` is full (`SyscallStatus::CapacityExceeded`), and `TRACE_DRAIN` fails closed (`SyscallStatus::InvalidCapability`) if no registered cursor exists.
  - `destroy_process` purges all cursors for that `pid`; `RebindCapabilities` preserves a cursor only when `(pid, slot)` retains an identical `(TraceScope, TraceClass)` grant and drops/re-seeds removed or newly installed `Trace` slots so reused PIDs and post-revocation re-mints can never read prior-window ring events.
  - Non-matching events are silently skipped in Ring 0 before `uaccess::copy_to_user`.
  - For `TraceScope::System`, `overwritten_missed` reports the exact sum of overwritten ring slots. For `TraceScope::Process` / `TraceScope::Domain`, `overwritten_missed` is strictly reported as `0`, eliminating any passive foreign-event-rate ring-wrap side-channel oracle.

---

## 5. Domain-Separated `CSpaceKind::Trace` Capability Model

HTrace extends `crates/halos-cap` with a 4th capability kind while preserving the 128-bit ABI `Capability(u128)` wire size:

- **Dedicated MAC Subkey:** `halos_hash::derive_key("HALOS-v0.5.0-CAP-MAC-TRACE", secret)` — cryptographically disjoint from `Memory`, `Authority`, and `DeviceIo` tokens; cross-kind validation always fails with `CapError::InvalidMac`.
- **Rights Bitmask (`TraceClass(u8)`):**
  - `TraceClass::NONE = 0x00`
  - `TraceClass::READ_RING = 0x01` (drain scope-confined `ProbeEvent`s)
  - `TraceClass::CONFIGURE = 0x02` (modify/query global `HTRACE_ENABLED_MASK`; additionally requires `TraceScope::System`)
  - `TraceClass::ALL = 0x03`
- **Bijective 64-Bit `TraceScope` Subject Encoding (`crates/halos-abi`):**
  - Bits `63..62 == 0b00` & bits `61..0 == 0` → `TraceScope::System` (non-zero payload rejected)
  - Bits `63..62 == 0b01` & bits `61..0 != 0` → `TraceScope::Process(ProcessId(payload))` (sentinel `ProcessId(0)` rejected)
  - Bits `63..62 == 0b10` & bits `61..0 != 0` → `TraceScope::Domain(DomainId(payload))` (sentinel `DomainId(0)` rejected)
  - Bits `63..62 == 0b11` → reserved / rejected (`None`)
- **Unconditional 64-Bit Epoch & Revocation:** `CSpaceEntry::trace_with_epoch` stores the full 64-bit `full_epoch` alongside the 128-bit token, rejecting 32-bit epoch wraparound aliasing (`Epoch(1)` vs `Epoch(1 + 2^32)`) with `CapError::StaleEpoch`. `CSpace::rebind_all_for_restart` and `KernelRuntime::rebind_capabilities` support `CSpaceKind::Trace` atomically and invalidate stale epochs immediately.

---

## 6. Syscall ABI (`OpSelector::CapInvoke` Sub-Selectors 12–14)

All three HTrace syscalls use the standard `SENTINEL §5.3.1` register convention (`RAX = OpSelector::CapInvoke (2)`, `RDI = cap_slot`, `RSI = sub_sel`, args in `RDX, R10, R8, R9`, return in `RAX = value`, `RDX = SyscallStatus`):

### 6.1 `cap_invoke::MINT_TRACE_CAP = 12`
- **Required Cap:** `CSpaceKind::Authority`, `CapClass::SENTINEL_CORE`
- **Args:** `rdx = target_pid`, `r10 = target_epoch`, `r8 = scope_subject`, `r9 = trace_rights_bits` (non-empty subset of `TraceClass::ALL`)
- **Return:** `RAX = new_cap_slot` (`u64`), `RDX = SyscallStatus::Ok`
- **Errors:** `InvalidCapability`, `StaleEpoch`, `PermissionDenied`, `InvalidArgument`, `NotFound`, `CapacityExceeded`

### 6.2 `cap_invoke::TRACE_CONFIGURE = 13`
- **Required Cap:** `CSpaceKind::Trace`, `TraceClass::CONFIGURE` **AND** `grant.scope == TraceScope::System` (non-`System` scopes strictly return `SyscallStatus::PermissionDenied` even if `TraceClass::CONFIGURE` is set)
- **Args:** `rdx = new_provider_mask` (`ProbeProvider` bits, or `u64::MAX` (`TRACE_CONFIGURE_QUERY`) to query without modifying), `r10 = out_status_ptr` (`0` to skip), `r8 = out_status_cap` (`>= 24` when `r10 != 0`)
- **Return:** `RAX = active_mask as u64`, `RDX = SyscallStatus::Ok` (and writes 24-byte `TraceStatus` to `r10` if non-zero; `uaccess::copy_to_user` completes **before** mutating global `HTRACE_ENABLED_MASK` for strict rollback atomicity)

### 6.3 `cap_invoke::TRACE_DRAIN = 14`
- **Required Cap:** `CSpaceKind::Trace`, `TraceClass::READ_RING` (any valid `TraceScope`)
- **Args:** `rdx = dst_ptr`, `r10 = dst_cap_bytes` (`>= 64`), `r8 = max_events` (`0` = fill up to `dst_cap_bytes / 64`, clamped to `MAX_CPUS * HTRACE_RING_SLOTS` after range validation), `r9 = out_missed_ptr` (`0` to skip, or user `u64` pointer receiving full 64-bit missed count)
- **Return:** `RAX = ((missed_clamped_u32 as u64) << 32) | (events_written_u32 as u64)` (`pack_trace_drain_rax`), `RDX = SyscallStatus::Ok`; `dst_ptr` receives `events_written * 64` little-endian bytes of strictly scope-filtered `ProbeEvent` records. Cursors advance atomically only after **all** event chunks and optional `out_missed_ptr` `uaccess::copy_to_user` succeed (never committed on any error path).

---

## 7. Ring-3 Rune Predicate & DTrace-Style Aggregation Model (Wave 2)

To uphold Zero Ring-0 Bytecode Execution, all filtering scripts, predicates, and aggregations run in Ring 3:

1. **Isolated `services/trace-svc`:** Receives a `TraceScope::System` (or delegated `Domain`) `CSpaceKind::Trace` capability from `Sentinel-Core`, configures desired `ProbeProvider` bits via `TRACE_CONFIGURE`, and drains batches of 64-byte `ProbeEvent`s via `TRACE_DRAIN`.
2. **Fuel-Bounded Rune Predicates:** `trace-svc` evaluates hot-swappable signed Rune predicate/projection filters inside `halos-rune-vm` (bounded fuel + `ArenaRecycler`) to decide whether an event matches a probe clause and extract `(agg_key, sample_value)`.
3. **DTrace-Style `AggregationTable` (`crates/halos-trace::agg`):** Fixed-capacity (`MAX_AGG_KEYS = 32`) zero-alloc table tracking per-key `count`, `sum`, `min`, `max`, and a **64-bucket power-of-2 log2 `quantize` histogram**:
   - Bucket `0`: `value == 0`
   - Bucket `k` (`1..=62`): `2^(k-1) <= value < 2^k`
   - Bucket `63`: `value >= 2^62` (saturating cleanly through `u64::MAX`)
   Supports associative/commutative `merge`, `reset`, and compact wire serialization (40-byte scalar summary / 552-byte full histogram) shared directly with offline `tools/halos-trace-replay`.

---

## 8. Milestone M7 Exit Gates

1. **Capability & Scope Confinement Gate:** Cross-kind forgery across all 4 BLAKE3 capability domains (`Memory`, `Authority`, `DeviceIo`, `Trace`) is 100% rejected; `Process`/`Domain`-scoped caps are denied `TRACE_CONFIGURE`; `TRACE_DRAIN` leaks zero cross-PID or cross-domain events; `RebindCapabilities` and 64-bit epoch transitions revoke stale `Trace` caps immediately.
2. **SMP Lock-Free Ring & Miri Gate:** `halos-trace` passes `cargo miri test` under concurrent multi-threaded SPMC wraparound with zero torn reads and exact `read + missed == emitted` conservation; bare-metal SMP QEMU test (`4-vCPU KVM` default via `HALOS_QEMU_SMP=4`, `2-vCPU TCG CI` via `HALOS_QEMU_SMP=2`) proves parallel emission across all online cores, independent non-destructive `System`/`Process`/`Domain` consumers, exact overflow drop accounting, and `leaked_frames == 0`.
3. **Hardware W^X & Zero-TCB-Regression Gate:** Kernel `.text` remains strictly RX (`!WRITABLE`, `!NO_EXECUTE`, `!USER_ACCESSIBLE`) and `CR4` (`SMEP`/`SMAP`/`UMIP`/`PGE`) remains intact with zero runtime code patching; `scripts/audit_tcb.sh` confirms 0 external crates across `crates/*`, `services/*`, `apps/*`, `tools/*`, exact 8-crate Ring-0 allowlist, `#![forbid(unsafe_code)]` on `halos-trace`, and 0 `too_many_arguments` suppressions.
4. **End-to-End Ring-3 `trace-svc` & Replay Gate (Wave 2):** Ring-3 `services/trace-svc` runs signed Rune predicates over live drained `ProbeEvent`s (with atomic single-commit staging and self-observation filtering), builds `quantize` histograms over real IPC/syscall/USDT traffic, emits structured `OpSelector::Trace` (`0x8100..=0x8105`) records via `[R3-TRACE]` with zero Ring-0 `[HTRACE]` string formatting, and `tools/halos-trace-replay` deterministically replays both `[R3-TRACE]` serial logs (enforcing PID authentication) and `--binary` wire streams offline.
