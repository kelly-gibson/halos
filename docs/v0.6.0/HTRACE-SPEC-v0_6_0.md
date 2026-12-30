# HALOS v0.6.0 Capability-Owned HTrace Observability Specification (`HTRACE-SPEC-v0_6_0`)

**Status:** Normative (HALOS v0.6.0 Architecture Freeze)  
**Supersedes:** `docs/v0.5.0/HTRACE-SPEC-v0_5_0.md`, `HALOS-PRODUCTION-ROADMAP.md` §M7, `src/kernel/htrace.rs`, `services/trace-svc`, `tools/halos-trace-replay`  
**Scope:** Capability-owned `TraceSession` kernel objects (`KernelCap::Trace(OwnedTraceSession)`), budget-charged per-session per-CPU lock-free seqlock rings (`>= 64 KiB/core`), structural side-channel elimination, `HRNEUNIT` v2 `UnitKind::TraceProbe` bytecode & transactional DTrace VM engine, multi-dimensional `quantize`/`lquantize` aggregations, autonomous binary `HTRACE02` streaming over IPC/`virtio-console`, and manifest-driven `halos-trace-replay`.

---

## 1. Architectural Principles & Elimination of v0.5.0 Flaws

HTrace v0.6.0 preserves the two foundational microkernel safety laws of v0.5.0 — **Strict Hardware W^X (zero `.text` runtime patching)** and **Zero Ring-0 Bytecode Execution** — while eliminating every structural flaw identified in `HTRACE-SPEC-v0_5_0.md` and the Partition C audit:

1. **Pure Slot-Capability `TraceSession` Ownership (Zero `Capability(u128)` Wire Tokens):**
   - Replaces static global `HTRACE_RINGS`, global `HTRACE_ENABLED_MASK`, and the out-of-band `CONSUMER_CURSORS` table with first-class kernel `TraceSession` objects (`MAX_TRACE_SESSIONS = 16`) owned directly by MAC-free `KernelCap::Trace(OwnedTraceSession)` entries in kernel `CSpace` with full 64-bit `NonZeroEpoch` and RAII `Drop` reclamation.
2. **Structural Side-Channel & Foreign-Wrap DoS Elimination:**
   - Each `TraceSession` owns its **own** budget-charged per-CPU lock-free seqlock rings (`64 KiB .. 256 KiB` per core, `1,024 .. 4,096` slots/core), its **own** `provider_mask: AtomicU32`, its **own** `TraceScope` (`System | Process(NonZeroPid) | Domain(NonZeroDomainId)` — sentinel `0` unrepresentable), its **own** inline cursors `[AtomicU64; MAX_CPUS]`, and `exclude_owner_domain: bool`.
   - Because non-matching foreign events are never written into a session's rings, a noisy foreign domain can **never** wrap another domain's trace ring, and `overwritten_missed` is **100% session-local and exact across all `TraceScope` variants** (eliminating the `overwritten_missed = 0` suppression hack and cross-domain event-rate wrap oracles).
   - Dropping the last `KernelCap::Trace` reference reclaims the session, cursors, and ring frames in O(1) (`leaked_frames == 0`) with **zero** lifecycle sync hooks in `CreateProcess`, `ConstructAddressSpace`, `RebindCapabilities`, or `DestroyProcess`.
3. **True DTrace Expressiveness (`HRNEUNIT` v2 `UnitKind::TraceProbe`):**
   - Eliminates `UnitKind::Policy` type-punning (which dropped `timestamp_tsc`, `domain`, `cpu_id`, `flags`, `arg3`) and eliminates `bound_native::trace(0x9001|0x9002)` + fake `Decision::Restart` smuggling.
   - `UnitKind::TraceProbe = 4` exposes all 11 fields of the 64-byte `ProbeEvent`, paired `SYSCALL_ENTRY` + `SYSCALL_EXIT` probes, bounded invocation-local scratch maps (`ts[key]`), 2-D `AggKey { k0, k1 }` keys, log2 `quantize`, linear `lquantize`, and `count`/`sum`/`min`/`max` under purely transactional `StepEffects`.
4. **Autonomous Binary `HTRACE02` Streaming & Symbol-Driven Replay:**
   - `services/trace-svc` runs as an autonomous daemon woken via `OpSelector::EndpointWait` (never a passive `0x7A01..=0x7A04` test-RPC puppet), streaming BLAKE3-framed binary `HTRACE02` records over dedicated Tier-B IPC / `services/virtio-console` (`"halos.htrace.v2"`) without ever re-entering `OpSelector::Trace` or formatting `[R3-TRACE]` UART strings.
   - `tools/halos-trace-replay` ingests binary `HTRACE02` streams + `SystemBootManifest` symbol maps (zero hardcoded `CORE_PID = 1`, `TRACE_SVC_PID = 12`, or `0x8100..=0x8105` UART scraping).

---

## 2. Static SDT / USDT Providers & Paired Probe Namespace

Providers are represented by `halos_trace::ProbeProvider(u32)` (`crates/halos-trace`, `#![no_std]`, `#![forbid(unsafe_code)]`):

| Bit | Constant | Value | Description |
|---:|---|---:|---|
| 0 | `ProbeProvider::SYSCALL` | `0x0001` | Paired Ring-0 `SYSCALL` entry (`0x0100`) and exit (`0x0101`) |
| 1 | `ProbeProvider::IPC` | `0x0002` | Tier-A/Tier-B `EndpointSend`, `EndpointRecv`, `Park`, `EndpointWait` |
| 2 | `ProbeProvider::SCHED` | `0x0004` | SMP `BitmapRunQueue` switch, cooperative `Yield`, stackless `PollPark` |
| 3 | `ProbeProvider::CAP` | `0x0008` | `CapGrantSpec` minting, atomic `SlotMutation`, capability/domain denials |
| 4 | `ProbeProvider::FAULT` | `0x0010` | Ring-3 exceptions, Sentinel-Core recovery, hardware IOMMU DMA faults |
| 5 | `ProbeProvider::LIFECYCLE` | `0x0020` | `Create`, `Construct`, `Activate`, `Suspend`, `Destroy`, `CaptureFrame` |
| 6 | `ProbeProvider::USDT` | `0x0040` | Ring-3 structured tracepoints emitted via `OpSelector::Trace` |
| 7 | `ProbeProvider::IO` | `0x0080` | `IommuDomain` SLPT map/unmap, `IoQueue` submit, MSI-X/IOAPIC `CAP_IRQ` |
| — | `ProbeProvider::ALL` | `0x00FF` | Union of all 8 defined providers |

### Normative `probe_id` Catalogue

| `probe_id` | Canonical Name | Provider | `arg0` | `arg1` | `arg2` | `arg3` |
|---:|---|---|---|---|---|---|
| `0x0100` | `syscall:entry` | `SYSCALL` | `selector` | `arg_rdi` | `arg_rsi` | `arg_rdx` |
| `0x0101` | `syscall:exit` | `SYSCALL` | `selector` | `status` | `elapsed_tsc` | `ret_rax` |
| `0x0200` | `ipc:send` | `IPC` | `ep_slot` | `payload_len` | `msg_tag` | `status` |
| `0x0201` | `ipc:recv` | `IPC` | `ep_slot` | `bytes_copied` | `sender_pid` | `sender_domain` |
| `0x0202` | `ipc:park` | `IPC` | `ep_slot` | `buf_cap` | `0` | `0` |
| `0x0203` | `ipc:wait` | `IPC` | `wait_slot_mask` | `ready_slot_mask` | `timeout_tsc` | `status` |
| `0x0300` | `sched:switch` | `SCHED` | `epoch` | `exec_flavour` | `priority` | `prev_pid` |
| `0x0301` | `sched:yield` | `SCHED` | `epoch` | `0` | `0` | `0` |
| `0x0302` | `sched:poll_park` | `SCHED` | `epoch` | `next_state` | `wait_slot_mask` | `0` |
| `0x0400` | `cap:mint` | `CAP` | `grant_kind` | `target_pid` | `target_epoch` | `dst_slot` |
| `0x0401` | `cap:slot_mutate` | `CAP` | `target_pid` | `target_epoch` | `mutated_count` | `0` |
| `0x0402` | `cap:deny` | `CAP` | `slot_raw` | `status` | `op_or_sub_sel` | `0` |
| `0x0500` | `fault:ring3` | `FAULT` | `fault_kind` | `rip` | `cr2` | `error_code` |
| `0x0501` | `fault:core_recovery` | `FAULT` | `faulted_epoch` | `new_epoch` | `ok_flag` | `0` |
| `0x0502` | `fault:iommu_dma` | `FAULT` | `pci_bdf_u32` | `fault_iova` | `is_write` | `reason_code` |
| `0x0600` | `lifecycle:create` | `LIFECYCLE` | `epoch` | `creator_pid` | `domain_id` | `0` |
| `0x0601` | `lifecycle:construct` | `LIFECYCLE` | `epoch` | `module_id` | `region_count` | `0` |
| `0x0602` | `lifecycle:activate` | `LIFECYCLE` | `epoch` | `entry_ep` | `0` | `0` |
| `0x0603` | `lifecycle:suspend` | `LIFECYCLE` | `epoch` | `0` | `0` | `0` |
| `0x0604` | `lifecycle:destroy` | `LIFECYCLE` | `old_epoch` | `next_epoch` | `reclaimed_frames` | `0` |
| `0x0605` | `lifecycle:capture` | `LIFECYCLE` | `epoch` | `captured_bytes` | `resume_state` | `0` |
| `0x0700` | `usdt:user` | `USDT` | `event_id` | `trace_arg0` | `trace_arg1` | `trace_arg2` |
| `0x0800` | `io:dma_map` | `IO` | `pci_bdf_u32` | `iova` | `byte_len` | `dma_perm` |
| `0x0801` | `io:dma_unmap` | `IO` | `pci_bdf_u32` | `iova` | `byte_len` | `0` |
| `0x0802` | `io:irq_deliver` | `IO` | `pci_bdf_u32` | `idt_vector` | `signal_bit` | `notify_ep_id` |

### Cache-Line-Aligned 64-Byte `ProbeEvent` Wire Layout (`#[repr(C, align(64))]`)

Identical 64-byte zero-padding bijective layout (`8 × u64` LE words):
- `0x00` (`u64`): `timestamp_tsc` (hardware `RDTSC` at emission)
- `0x08` (`u64`): `pid` (`NonZeroPid::get()`, or `0` solely for kernel-unscoped hardware IRQ/IOMMU events)
- `0x10` (`u64`): `domain` (`NonZeroDomainId::get()`, or `0` solely for kernel-unscoped events)
- `0x18` (`u16`): `probe_id` · `0x1A` (`u16`): `provider` · `0x1C` (`u16`): `cpu_id` · `0x1E` (`u16`): `flags`
- `0x20..0x40` (`[u64; 4]`): `arg0, arg1, arg2, arg3`

---

## 3. Capability-Owned `TraceSession` Kernel Architecture

### 3.1 NonZero `TraceScope` & `TraceSession` Object Layout

Sentinel-`0` process and domain scopes are unrepresentable in Rust (`crates/halos-abi::trace`; in HALOS v0.6.0, `ProcessId(pub NonZeroU64)`, `DomainId(pub NonZeroU64)`, and `Epoch(pub NonZeroU64)` wrap `NonZeroU64` directly per `SENTINEL-SPEC-v0_6_0.md §3.2`, aliased as `NonZeroPid`, `NonZeroDomainId`, and `NonZeroEpoch`):

```rust
pub type NonZeroPid = ProcessId;       // ProcessId(pub NonZeroU64)
pub type NonZeroDomainId = DomainId;   // DomainId(pub NonZeroU64)
pub type NonZeroEpoch = Epoch;         // Epoch(pub NonZeroU64)

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum TraceScope {
    /// Observes all domains and kernel-unscoped hardware events.
    System,
    /// Strictly confined to events where `event.pid == Some(target_pid)`.
    Process(NonZeroPid),
    /// Strictly confined to events where `event.domain == Some(target_domain)`.
    Domain(NonZeroDomainId),
}
```

Ring 0 maintains `TraceSessionTable` (`MAX_TRACE_SESSIONS = 16` slots), indexed by `GenHandle<TraceSessionTag> { slot: u16, epoch: NonZeroEpoch }`, where each active session is **uniquely and linearly owned** (move-only, zero `Copy`/`Clone` duplication; `QA-004`, `QA-031`) by a single `KernelCap::Trace(OwnedTraceSession)`:

```rust
pub struct TraceSession {
    pub epoch: NonZeroEpoch,
    pub scope: TraceScope,
    pub owner_domain: NonZeroDomainId,
    pub exclude_owner_domain: bool,
    pub provider_mask: AtomicU32,
    pub ring_order: u8,       // 4..=6 => 16..=64 pages/CPU (1024..=4096 ProbeEvent slots/CPU)
    pub rings: [SessionCpuRing; MAX_CPUS],
    pub cursors: [AtomicU64; MAX_CPUS],
    pub cumulative_missed: AtomicU64,
    pub notify_target: Option<TraceNotifyBinding>, // { ep: EndpointHandle, signal_bit: u8, watermark: u32 }
}
```

### 3.2 Disabled Fast Path, Multi-Session Fan-Out & Self-Exclusion

1. **1-Cycle Disabled Fast Path (`GLOBAL_ACTIVE_PROVIDERS: AtomicU32`):**
   - Maintained strictly as the bitwise OR of `session.provider_mask` over all live `TraceSession` slots in `ACTIVE_SESSION_MASK: AtomicU16`.
   - Every static SDT site compiles to a single predicted branch:
     ```rust
     if (GLOBAL_ACTIVE_PROVIDERS.load(Ordering::Relaxed) & PROVIDER_BIT) != 0 {
         htrace::emit_slow(probe_id, PROVIDER_BIT, args);
     }
     ```
2. **Scoped Fan-Out & Structural Observer-Effect Prevention:**
   - Inside `emit_slow`, Ring 0 masks local IRQs (`without_interrupts`), reads `RDTSC` once, iterates set bits in `ACTIVE_SESSION_MASK`, and writes `ProbeEvent` into `session.rings[core_id]` **iff**:
     1. `(session.provider_mask.load(Relaxed) & provider_bit) != 0`,
     2. `session.scope.matches(cur_pid, cur_domain)` is `true`, **AND**
     3. `!(session.exclude_owner_domain && cur_domain == Some(session.owner_domain))`.
   - Setting `exclude_owner_domain = true` on `trace-svc`'s `TraceSession` structurally suppresses **all** syscalls, IPC sends (`virtio-console`), and faults originating inside `trace-svc`'s own failure domain at zero script cost — retiring `is_trace_meta_op`, `DEFAULT_TRACE_SVC_PID = 12`, and `arg0 >= 0x8100` filters permanently.
3. **Watermark Wakeup Integration (`EndpointWait` / `QuiescentAwait`):**
   - After pushing to `session.rings[core_id]`, if `notify_target` is bound and `(head_seq - session.cursors[core_id].load(Relaxed)) >= watermark`, Ring 0 sets `1u64 << signal_bit` on `notify_target.ep` and wakes any consumer parked in `OpSelector::EndpointWait` or `QuiescentAwait`.

### 3.3 Lock-Free Seqlock Ring Sizing, Exact `overwritten_missed` & RAII `Drop`

1. **Configurable Budget-Charged Rings (`>= 64 KiB/core`):**
   - `ring_order_pages_per_cpu` defaults to `4` (`16 × 4 KiB = 64 KiB/core = 1,024 slots/core`, `16×` larger than v0.5.0's 64-slot ring) and accepts `4, 5, 6` (`64 KiB, 128 KiB, 256 KiB` per online CPU).
   - All `online_cpus * (1 << ring_order)` physical frames are charged to `owner_domain`'s `max_memory_frames` budget at `CapGrantSpec::MintTraceSession` (`SyscallStatus::OutOfMemory` / `CapacityExceeded` rollback if budget exceeded).
2. **100% Exact Session-Local `overwritten_missed` (`ARCH-QA-LOG QA-032`):**
   - `SessionCpuRing` maps `64 × 64` B `ProbeEvent`s directly per 4 KiB `FrameState::TraceRing` page (`16 | 32 | 64` pages/CPU -> exact `1,024 | 2,048 | 4,096` slots/CPU with zero extra uncharged metadata frames) under a `SeqCst`-guarded `(write_start_seq, write_done_seq)` double-checked seqlock (`write_start_seq.store(s + 1, SeqCst); fence(SeqCst);` -> 8 `AtomicU64` stores -> `write_done_seq.store(s + 1, Release)`).
   - Because `session.rings` receives **only** events authorized by `session.scope`, `overwritten_missed` during `TRACE_SESSION_DRAIN` measures **exclusively** that scope's own event overflow and is reported **accurately and unmasked** for `TraceScope::System`, `TraceScope::Domain`, and `TraceScope::Process` alike.
3. **O(1) Linear RAII `CapReclaimer` Reclamation (`QA-004`, `QA-031`):**
   - `KernelCap::Trace(OwnedTraceSession)` is strictly linear (`is_linear() == true`; `CapTransferMode::Copy` fails closed with `CapError::LinearCapCannotCopy`), guaranteeing a unique 1:1 consumer slot per `TraceSession`.
   - When the owning `KernelCap::Trace` is revoked or its process tears down (`CapReclaimer::reclaim_trace_session`):
     1. Clear bit in `ACTIVE_SESSION_MASK` and recompute `GLOBAL_ACTIVE_PROVIDERS`.
     2. Execute a cross-CPU IRQ-quiescent barrier (waiting for any active `without_interrupts` `emit_slow` section on remote cores to exit).
     3. Detach `notify_target`, return all `online_cpus * (1 << ring_order)` `OwnedPhysFrame`s (`FrameState::TraceRing = 7`, `HALOS-MEMORY-SPEC-v0_6_0.md §4.2`) to `FrameAllocator::free_frame(..., FrameState::TraceRing)`, credit `owner_domain`'s `max_memory_frames` quota, and advance the slot's `NonZeroEpoch`.

---

## 4. HTrace Capability Installation & `OpSelector::CapInvoke` ABI (`0x20..=0x21`)

### 4.1 `CapGrantSpec::MintTraceSession` (`CreateProcess` / `ConstructAddressSpace` / `RebindCapabilities`)
- **Authority & Ceiling:** Installed exclusively via `SlotMutation { target_slot, op: SlotOp::Replace(CapGrantSpec::MintTraceSession { scope, rights, ring_pages_per_cpu, exclude_owner_domain }) }` (`SENTINEL-SPEC-v0_6_0.md §3.5`, `ExpectedCapKind::TraceSession = 9`; imperative `MINT_TRACE_CAP` is retired).
- **Ring-0 Validation (`DomainPolicy`):**
  - Verifies `rights.is_subset_of(target_domain.policy.allowed_trace_classes)`.
  - Verifies `scope` against `target_domain.policy.max_trace_scope`: `TraceScopeCeiling::None` rejects all; `OwnDomain` permits only `TraceScope::Domain(target_domain)` or `TraceScope::Process(p)` in `target_domain`; `System` permits `TraceScope::System`.
  - Validates `ring_pages_per_cpu` is a power of two in `16..=64` (`64 KiB .. 256 KiB` per core = `1,024 .. 4,096` `ProbeEvent` slots/core; `0` selects default `16` pages = `64 KiB/core`), charges `online_cpus * ring_pages_per_cpu` frames (`FrameState::TraceRing`) against `target_domain.max_memory_frames`, and initializes inline `cursors` to `0` on the fresh session rings.

### 4.2 `cap_invoke::TRACE_SESSION_CONFIGURE = 0x20` (`RSI = 0x20`)
- **Required Cap (`RDI`):** `KernelCap::Trace` with `TraceClass::CONFIGURE` (**permitted for ANY `TraceScope` — modifies ONLY this `TraceSession`'s `provider_mask`!**).
- **Args:** `rdx = provider_mask` (or `u64::MAX` = `TRACE_CONFIGURE_QUERY`), `r10 = out_status_ptr_or_0`, `r8 = out_cap` (`>= 40` when `r10 != 0`), `r9 = pack_trace_notify_bind(op)` (`0` = `TraceNotifyBindOp::Keep` leaving binding unchanged; when bit `63 == 1`: bits `0..16 = slot_or_u16_max` in `1..64` or `u16::MAX` to unbind, bits `16..24 = signal_bit < 64`, bits `24..32 = 0`, bits `32..63 = watermark` in `1..=4096` and `<= ring_slots_per_cpu`; non-zero reserved bits or `bit 63 == 0 && r9 != 0` rejected fail-closed with `InvalidArgument`; `ARCH-QA-LOG QA-031`).
- **40-Byte `TraceSessionStatus` Wire Record:** `session_provider_mask: u32 (0x00)`, `online_cpus: u32 (0x04)`, `session_epoch: u64 (0x08)`, `ring_slots_per_cpu: u64 (0x10)`, `total_emitted_session: u64 (0x18)`, `total_missed_session: u64 (0x20)`. Written via `ValidatedUserSlice` **before** committing mask mutation.
- **Return:** `RAX = active_provider_mask as u64`, `RDX = SyscallStatus::Ok`.

### 4.3 `cap_invoke::TRACE_SESSION_DRAIN = 0x21` (`RSI = 0x21`)
- **Required Cap (`RDI`):** `KernelCap::Trace` with `TraceClass::READ_RING`.
- **Args:** `rdx = dst_ptr`, `r10 = dst_cap` (`>= 64`), `r8 = max_events` (`0` = `dst_cap / 64`), `r9 = out_missed_ptr` (`0` or valid `u64` user pointer).
- **Semantics:** Drains round-robin across `0..online_cpus` (up to `MAX_DRAIN_EVENTS_PER_CALL = 1024` events = `64 KiB` per call so user buffers fit inside `MAX_VALIDATED_SLICE_PAGES = 20`; `QA-032`) from `session.rings` into `ValidatedUserSliceMut`, writing exact session-local `missed_delta: u64` to `out_missed_ptr` and advancing `session.cursors` **atomically only after all user copies succeed**.
- **Return:** `RAX = ((missed_clamped_u32 as u64) << 32) | (events_written_u32 as u64)`, `RDX = SyscallStatus::Ok`.

---

## 5. `HRNEUNIT` v2 & `UnitKind::TraceProbe` DTrace Bytecode Engine

### 5.1 `HRNEUNIT` v2 Binary Header (`UNIT_VERSION = 2`, `UNIT_HEADER_SIZE = 96`)

`services/trace-svc` loads AOT-compiled `UnitKind::TraceProbe = 4` units via `halos_rune_host::TraceProbeEngine<MAX_UNIT_BYTES>`, adhering strictly to the canonical 96-byte `HRNEUNIT` v2 binary contract (`SENTINELPROC-CONTRACT-v0_6_0.md §6.1–§6.2`):

- `0x00..0x08`: `magic = *b"HRNEUNIT"`
- `0x08..0x0A`: `version = 2u16` LE
- `0x0A..0x0B`: `kind = 4u8` (`UnitKind::TraceProbe`; `1 = Policy`, `2 = SentinelProcStackless`, `3 = Stackful`)
- `0x0B..0x0C`: `cspace_slot_count = 0u8` (must equal `0` for `TraceProbe`)
- `0x0C..0x10`: `frame_bytes = 0u32` (must equal `0` for `TraceProbe`)
- `0x10..0x12`: `frame_slots = 0u16` (must equal `0` for `TraceProbe`)
- `0x12..0x14`: `global_slots: u16` (`0..=MAX_GLOBALS = 64`)
- `0x14..0x18`: `entry_pc: u32` (`< code_len / 8`)
- `0x18..0x1C`: `code_len: u32` (`> 0`, multiple of `8`)
- `0x1C..0x20`: `const_count: u32` (`<= 4096`)
- `0x20..0x40`: `schema_hash = [0u8; 32]` (must equal `[0u8; 32]` for `TraceProbe`)
- `0x40..0x60`: `unit_blake3: [u8; 32]` (`BLAKE3_derive("HALOS-v0.6.0-HRNEUNIT-v2", bytes[0..64] || bytes[96..end])`, verified via `ct_eq_32`)
- **Body Sections (`offset 96..end`):**
  1. `init_globals`: `global_slots × 8` LE `i64` initial values (copied verbatim into `Vm.globals[0..global_slots]`, eliminating hidden `globals[0]` lazy-init codegen hacks),
  2. `cspace_layout`: `0` bytes (`cspace_slot_count == 0`),
  3. `consts`: `const_count × 8` LE `i64` constants,
  4. `code`: `(code_len / 8)` × 8-byte fixed-width instructions `[tag: u8, aux: u8, arg16: u16 LE, arg32: u32 LE]`.

### 5.2 `UnitKind::TraceProbe` Static Verification & Transactional `StepEffects`

In `UnitKind::TraceProbe` (`4`), `Unit::parse` **statically rejects (`UnitError::InvalidOpcode { pc }` / `InvalidOperand { pc }`)** all supervision, capability, and stackless suspension opcodes: `LoadFrameSlot`, `StoreFrameSlot`, `GetResumeState`, `YieldCoop`, `TryRecvEndpoint`, `ParkAwait`, `NativeCapInvoke`, and `0x60..=0x65` (`LoadPolicyField..EmitPolicyRebind`). Call graphs in `TraceProbe` MUST be acyclic (`MAX_PROBE_FUEL = 1_024` instructions per `ProbeEvent`).

`UnitKind::TraceProbe` executes exclusively with core arithmetic/control opcodes, `NativeTrace` (`0x53`), `TraceProbe` opcodes `0x70..=0x77`, and `Halt` (`0x45`, returning `ProbeOutcome` (`FilterOut = 0` or `RecordRawEvent = 1` on TOS) and atomically committing `StepEffects` per `SENTINELPROC-CONTRACT-v0_6_0.md §4` & `§6.3`):

| Tag | Mnemonic | Operands (`aux`, `arg16`, `arg32`) | Stack / Transactional `StepEffects` Semantics |
|---:|---|---|---|
| `0x45` | `Halt` | — | Pops TOS (`0 = FilterOut`, `1 = RecordRawEvent`); **commits** `StepEffects` (`globals_staging`, `scratch_ops`, `probe_emissions`). Any trap/fuel exhaustion drops `StepEffects` with **zero** state mutation! |
| `0x70` | `LoadProbeField` | `aux = probe_field (0..=10)` | Pushes full 64-byte `ProbeEvent` field: `0 = timestamp_tsc`, `1 = pid`, `2 = domain`, `3 = probe_id`, `4 = provider`, `5 = cpu_id`, `6 = flags`, `7 = arg0`, `8 = arg1`, `9 = arg2`, `10 = arg3`. |
| `0x71` | `ScratchSet` | `aux = map_id (0..=3)` | Pops `(key, val)`; stages `ScratchOp::Set { map_id, key, val }` into `StepEffects`; pushes `1` (`ok`) or `0` (`full`). |
| `0x72` | `ScratchGet` | `aux = take_flag \| (map_id << 1)` | Pops `key`; pushes `(val, 1)` if present in `ScratchMap[map_id]` (and stages `ScratchOp::Delete` when `take_flag == 1`), else pushes `(0, 0)`. |
| `0x73` | `ScratchDelete` | `aux = map_id (0..=3)` | Pops `key`; stages `ScratchOp::Delete { map_id, key }`. |
| `0x74` | `EmitProbeCount` | `arg16 = agg_id` | Pops `(k0, k1, delta)` (1-D keys push `k1 = 0`); stages `ProbeSampleEmission::Count { agg_id, key: AggKey { k0, k1 }, delta }`. |
| `0x75` | `EmitProbeQuantize` | `arg16 = agg_id` | Pops `(k0, k1, sample)`; stages `ProbeSampleEmission::Quantize { agg_id, key: AggKey { k0, k1 }, value: sample }` (updates `count, sum, min, max` + 64-bucket log2 `quantize`). |
| `0x76` | `EmitProbeLQuantize` | `aux = steps (1..=62), arg16 = agg_id, arg32 = step_u32` | Pops `(k0, k1, sample, base)`; stages `ProbeSampleEmission::LQuantize { agg_id, key: AggKey { k0, k1 }, value: sample, base, step: step_u32, steps }`. |
| `0x77` | `EmitProbeScalar` | `aux = 0, arg16 = agg_id` | Pops `(k0, k1, sample)`; stages `count, sum, min, max` scalar summary emission (`AggKind::ScalarStats = 2`, `QA-019`) without histogram buckets. |

#### Example: Paired `SYSCALL_ENTRY` / `SYSCALL_EXIT` Latency Clause (`policy/trace_syscall_latency.rn`, `QA-033 §2b`)
```rust
#[trace_probe]
pub fn on_probe(ev: ProbeEvent) -> ProbeOutcome {
    let scratch_key = (ev.pid << 16) | ev.cpu_id;
    if ev.probe_id == 0x0100 {
        // syscall:entry -> record RDTSC in scratch map 0 & emit raw event for lossless offline replay
        scratch_set(0, scratch_key, ev.timestamp_tsc);
        return ProbeOutcome::RecordRawEvent;
    }
    if ev.probe_id == 0x0101 {
        // syscall:exit -> atomically take entry RDTSC (`take_flag = 1`) & quantize by (pid, selector)
        let (start_tsc, ok) = scratch_take(0, scratch_key);
        if ok == 1 && ev.timestamp_tsc >= start_tsc {
            let delta = ev.timestamp_tsc - start_tsc;
            agg_quantize(0, ev.pid, ev.arg0, delta);
            agg_lquantize(1, ev.pid, ev.arg0, delta, 0, 500, 50);
            return ProbeOutcome::RecordRawEvent;
        }
    }
    return ProbeOutcome::FilterOut;
}
```

### 5.3 Multi-Dimensional `AggregationTableV2` (`quantize` & `lquantize`)

`crates/halos-trace::agg` (`MAX_AGG_ENTRIES = 128`, `#![forbid(unsafe_code)]`, zero heap allocation) keys entries by `(agg_id: u16, key: AggKey { k0: u64, k1: u64 })` across `#[repr(u8)] pub enum AggKind { Count = 1, ScalarStats = 2, QuantizeLog2 = 3, LquantizeLinear = 4 }` (`ARCH-QA-LOG QA-019`; `Count` sets `sum = count`, `min = 1` when `count > 0`, `max = count`, and zeroed buckets; `ScalarStats` records `(count, sum, min, max)` with zeroed buckets):

1. **Log2 `quantize` (`AggKind::QuantizeLog2 = 3`, `64` buckets):**
   - Bucket `0`: `sample == 0`
   - Bucket `k` (`1..=62`): `2^(k-1) <= sample < 2^k`
   - Bucket `63`: `sample >= 2^62`
2. **Linear `lquantize` (`AggKind::LquantizeLinear = 4`, `base: u64, step: NonZeroU64, levels: u16` with `1 <= levels <= 62`):**
   - Bucket `0` (underflow): `sample < base`
   - Bucket `1 + b` (`0 <= b < levels`): `base + b * step <= sample < base + (b + 1) * step`
   - Bucket `1 + levels` (overflow): `sample >= base + levels * step`
   - Unused trailing buckets `(2 + levels)..64` are strictly `0`.
3. **Wire Encoding (`AggEntryV2`):**
   - **80-Byte Summary Header (`AGG_V2_SUMMARY_WIRE_SIZE = 80`):**
     `agg_id: u16 (0x00)`, `agg_kind: u8 (0x02)`, `reserved0: u8 (0x03)`, `lq_levels: u16 (0x04)`, `reserved1: u16 (0x06)`, `key_0: u64 (0x08)`, `key_1: u64 (0x10)`, `lq_base: u64 (0x18)`, `lq_step: u64 (0x20)`, `count: u64 (0x28)`, `sum: u64 (0x30)`, `min: u64 (0x38)`, `max: u64 (0x40)`, `reserved2: u64 (0x48)`.
   - **592-Byte Full Histogram (`AGG_V2_FULL_WIRE_SIZE = 592`):**
     `80`-byte header followed by `buckets: [u64; 64]` (`512` B LE). Decoder validates `sum(buckets) == count`, `min <= max`, and exact min/max bucket occupancy fail-closed.

---

## 6. Autonomous `services/trace-svc` & Binary `HTRACE02` Framing

### 6.1 Autonomous Daemon Architecture (Zero Test-RPC Puppetry)

`services/trace-svc` boots concurrently alongside all production services via `SystemBootManifest` (`ARCH-QA-LOG QA-033 §2a–§2b`) with:
- `CapSlot(1)`: `KernelCap::Trace(OwnedTraceSession)` (`SLOT_FLAG_OPTIONAL`, `ring_pages_per_cpu = 16`, `exclude_owner_domain = true`, `notify_ep_slot = 2`),
- `CapSlot(2)`: `ring_wake_ep` (self-owned `EndpointRecv` receiving kernel watermark notifications),
- `CapSlot(3)`: `stream_sink_ep` (`EndpointSend`, `bulk_quota = 16`, bound to `services/virtio-console` primary `req_ep` for port `"halos.htrace.v2"`),
- `CapSlot(4)`: `ctrl_ep` (`EndpointRecv`, `entry_endpoint`, accepting `CORE_DOMAIN`-authenticated `TraceCtrlCmd::{HotSwapUnit, FlushNow, SetProviderMask, RegisterSymbol}` on `TRACE_CTRL_TAG = 0x7A10`),
- `CapSlot(5)`: initial signed `HRNEUNIT` v2 `UnitKind::TraceProbe` `IMAGE_READ` capability (`"trace_syscall_latency.unit"`),
- `CapSlot(6)`: `stream_reply_ep` (`EndpointRecv` from `services/virtio-console` primary `reply_ep` for lossless per-frame backpressure),
- `CapSlot(7)`: `ctrl_reply_ep` (`EndpointSend` to `CORE_DOMAIN` for `TRACE_CTRL_REPLY_TAG = 0x7A11`),
- `CapSlot(8)` / `CapSlot(9)`: optional hot-swap `UnitKind::TraceProbe` `IMAGE_READ` capabilities (`SLOT_FLAG_OPTIONAL`).

At startup, `trace-svc` loads and BLAKE3-verifies its `TraceProbe` unit via `halos_rune_host::TraceProbeEngine`, calls `TRACE_SESSION_CONFIGURE (0x20)`, emits `Htrace02FrameKind::SessionStart`, and enters a permanent `OpSelector::EndpointWait (0x006)` (`wait_ep_mask = (1 << 2) | (1 << 4), timeout_ns = flush_interval_ns`) loop:
1. Drains batches of 64-byte `ProbeEvent`s via `TRACE_SESSION_DRAIN (0x21)`.
2. Evaluates each event against the active `TraceProbe` unit in `TraceProbeEngine` (`halos-rune-host`). If `eval_probe` traps (`Err(VmError)`), `StepEffects` rolls back completely, `vm_trap_drops` increments, and the triggering raw `ProbeEvent` is recorded into `ProbeEventBatch (0x02)` so offline replay reproduces both `0` leaked mutations and exact `vm_trap_drops`.
3. Periodically (every `flush_interval_ns`, on `FlushNow`, or before `HotSwapUnit`) flushes all staged `ProbeEventBatch (0x02)` frames strictly *before* emitting per-unit-epoch `AggSnapshotBatch (0x03)` / `DropAudit (0x04)` (resetting `AggregationTableV2` and `[ScratchMap<256>; 4]` cleanly across `UnitHotSwap (0x06)`), capping each `HTRACE02` frame at `payload_len <= 61,376` (`64 + payload_len <= MAX_CONSOLE_WRITE_BYTES = 61,440`) over `stream_sink_ep` + `stream_reply_ep`. Both `production.toml` and `qual.toml` declare a `DependsOn` edge `from = "trace-svc", to = "virtio-console"` (`boot_wave = 1` -> `boot_wave = 2`), so `sentinel-core` rotates `ep 100`/`101` and rebinds `CapSlot(3)`/`CapSlot(6)` **in-place** across any `virtio-console` restart while `StreamState` executes race-free Case A (`NotFound | StaleEpoch | InvalidCapability` backoff on `SLOT_RING_WAKE` + `wait_htrace_port_ready()`) and Case B (`WouldBlock` zero-side-effect `ConsoleOp::QueryPorts` `PROBE_REQ_ID = u64::MAX` `RecvMeta.sender_epoch` jump check) re-transmission without dropping frames (`ARCH-QA-LOG QA-034 §3b`). **Zero calls to `OpSelector::Trace` and zero Ring-0 `[R3-TRACE]` UART output occur.**

### 6.2 Canonical `HTRACE02` Binary Stream Format (`crates/halos-trace::wire`)

Every `HTRACE02` frame begins with a **64-byte cache-line-aligned header** (`Htrace02FrameHeader`):

| Offset | Size | Field | Description |
|---:|---:|---|---|
| `0x00` | 8 | `magic: [u8; 8]` | Must equal `*b"HTRACE02"` |
| `0x08` | 2 | `version: u16` | Must equal `2` |
| `0x0A` | 1 | `frame_kind: u8` | `1..=6` (`Htrace02FrameKind`) |
| `0x0B` | 1 | `flags: u8` | Must equal `0` |
| `0x0C` | 4 | `payload_len: u32` | `0..=61_440` (fits inside one 64 KiB Tier-B IPC transfer) |
| `0x10` | 8 | `session_epoch: u64` | `NonZeroEpoch` of the originating `TraceSession` |
| `0x18` | 8 | `frame_seq: u64` | Strictly monotonic `0, 1, 2, ...` sequence number |
| `0x20` | 32 | `frame_blake3: [u8; 32]` | `Hasher::new_derive_key("HALOS-HTRACE02-FRAME")` over `header[0..0x20] \|\| payload` (`ct_eq_32`; `QA-031`) |

#### Frame Payload Kinds (`Htrace02FrameKind`, `ARCH-QA-LOG QA-031`)
- **`0x01` (`SessionStart`):** `scope_subject: u64` (`0` iff `System`), `provider_mask: u32`, `online_cpus: u16` (`1..=64`), `scope_kind: u8` (`0 = System`, `1 = Process`, `2 = Domain`), `reserved: u8` (`== 0`), `ring_slots_per_cpu: u64` (`1024 | 2048 | 4096`), `active_unit_blake3: [u8; 32]` (`56` B exact).
- **`0x02` (`ProbeEventBatch`):** `N × 64`-byte `ProbeEvent` records (`payload_len % 64 == 0`).
- **`0x03` (`AggSnapshotBatch`):** `window_start_tsc: u64`, `window_end_tsc: u64` (`>= window_start_tsc`), `dropped_keys: u64`, `scratch_drops: u64` (`32` B) + `M` (`0..=128`) self-describing `AggEntryV2` records (`Count = 1` and `ScalarStats = 2` encoded as `80` B summary records; `QuantizeLog2 = 3` and `LquantizeLinear = 4` encoded as `592` B full histogram records, dispatched unambiguously via `agg_kind` at byte `+0x02` with `header.flags == 0`).
- **`0x04` (`DropAudit`):** `ring_overwritten_missed: u64`, `agg_dropped_keys: u64`, `vm_trap_drops: u64` (`24` B).
- **`0x05` (`TopologySymbolBatch`):** `K × SymbolRecord` (`pid: u64, epoch: u64, domain: u64, name_len: u8, name_utf8: [u8; 39], image_blake3: [u8; 32]` = `96` B each), exported from `SystemBootManifest` / `Sentinel-Core` lifecycle updates.
- **`0x06` (`UnitHotSwap`):** `old_unit_blake3: [u8; 32]`, `new_unit_blake3: [u8; 32]`, `swap_tsc: u64` (`72` B).

---

## 7. Decoupled `tools/halos-trace-replay`

`tools/halos-trace-replay` is completely decoupled from test-harness constants and UART text logs:

1. **Deleted Legacy Couplings:** Hardcoded `CORE_PID = 1`, `TRACE_SVC_PID = 12`, `[R3-TRACE]` / `[INIT]` line parsers, and magic event IDs `0x8100..=0x8105` / `0x6010` are **removed**.
2. **Inputs (`ARCH-QA-LOG QA-033 §3b`):** Accepts `--stream <htrace02.bin|->` (captured from `virtio-console` `"halos.htrace.v2"` chardev) plus optional `--manifest <system.topology|bundle.img>` (auto-extracting `"system.topology"` from `HALOS_BUNDLE` v2 images), repeatable `--unit <probe.unit>` (matched by 32-byte `unit_blake3` across `SessionStart` and `UnitHotSwap`), `--expect-profile <production|qual>`, repeatable `--expect-usdt <u32-hex>`, and `--format <text|json>`.
3. **Deterministic Verification & Symbol Resolution:**
   - Validates every `Htrace02FrameHeader`'s `frame_blake3`, gap-free monotonic `frame_seq`, and `AggEntryV2` bucket invariants.
   - Resolves `(pid, epoch, domain)` dynamically through `TopologySymbolBatch` (`0x05`) and `--manifest` symbol tables.
   - When `--unit` and `ProbeEventBatch` frames are present, re-executes the exact `#![forbid(unsafe_code)]` `halos_rune_host::TraceProbeEngine` on the host across unit epochs and asserts **bit-for-bit equality** between offline-recomputed `AggregationTableV2` histograms (+ `vm_trap_drops`) and live-streamed `AggSnapshotBatch` / `DropAudit` frames!

---

## 8. Verification & Qualification Exit Gates

1. **Multi-Session Confinement & Zero-Wrap-Oracle Gate (`QEMU -smp 4`):**
   - Spawn `Domain A` (`TraceScope::Domain(dom_a)`) and a flood generator in `Domain B` emitting `1,000,000` syscalls/USDT events across 4 concurrent vCPUs. Prove: (a) `Domain A`'s `TraceSession` sees `0` events from `Domain B`, `0` ring wraps (`overwritten_missed == 0`), and exact conservation of `Domain A`'s own events; (b) when `Domain A` intentionally overflows its own ring, `Domain A` receives **exact non-zero `overwritten_missed`**; and (c) revoking `Domain A`'s `Trace` cap reclaims `100%` of ring frames (`leaked_frames == 0`).
2. **`HRNEUNIT` v2 Transactional DTrace & Paired Syscall Latency Gate:**
   - Compile `trace_syscall_latency.rn` (`UnitKind::TraceProbe`) using `halos-runec`, run live paired `syscall:entry` + `syscall:exit` tracing across multi-core Ring-3 IPC/VFS traffic, hot-swap to a second `TraceProbe` unit (`UnitHotSwap` frame `0x06`), and inject an intentional divide-by-zero / fuel-exhaustion probe clause — verifying 100% rollback of `StepEffects` on trap and exact `(pid, selector)` `quantize` + `lquantize` histograms.
3. **Autonomous `virtio-console` `HTRACE02` Stream & Replay Gate:**
   - Capture the raw `virtio-console` `"halos.htrace.v2"` binary output file during a multi-service boot (`sentinel-core`, `berth`, `sentinel-logic`, `virtio-blk`, `virtio-console`, `vfs-svc`, `trace-svc` all running simultaneously), confirm **zero** `[R3-TRACE]` bytes appear on COM1 UART, and verify `halos-trace-replay --stream htrace02.bin` validates every BLAKE3 frame and matches offline VM replay bit-for-bit.
