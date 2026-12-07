# SENTINELPROC-CONTRACT — Normative `halos-runec`, Transactional `halos-rune-vm`, & `HRNEUNIT` v2 Specification

**Version:** 0.6.0 (Normative)  
**Status:** Normative Compiler, Bytecode ISA, & Host Choke-Point Freeze  
**Supersedes:** `SENTINELPROC-CONTRACT.md` (v0.5.0)  
**Companion Specifications:**
- `SENTINEL-SPEC-v0_6_0.md` (Pure Slot-Capability ABI, `CSpaceLayout`, `TopologyActionBatch`, `OpSelector::PollPark`, `FrameMeta`)
- `EXEC-MODEL-SPEC-v0_6_0.md` (`(RuntimeSubstrate::HalosRune, ExecFlavour)`, `O(cores)` stackless execution, `QuiescentAwait` rehydration)
- `HTRACE-SPEC-v0_6_0.md` (64-byte `ProbeEvent`, `AggregationTableV2`, `AggEntryV2` `80 B` / `592 B` histograms, binary `HTRACE02` export)
- `BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md` (`BundleKind::RuneUnit`, reproducible AOT `halos-runec` compilation, `audit_tcb.sh`)

---

## 0. Summary of Normative v0.5.0 → v0.6.0 Changes

HALOS v0.6.0 standardizes the entire corpus on the clean-room, zero-allocation, `#![no_std]`, `#![forbid(unsafe_code)]` **`halos-rune-vm`** + **`halos-rune-host`** + **`halos-runec`** stack (retiring all legacy Runestick and `rune-alloc` prose) and eliminates every v0.5.0 VM/host structural flaw:

1. **Four First-Class `UnitKind` Schemas (`1..=4`):** Adds **`UnitKind::TraceProbe` (`4`)** (`fn on_probe(p: ProbeEvent) -> ProbeOutcome`) alongside `Policy` (`1`), `SentinelProcStackless` (`2`), and `Stackful` (`3`)—eliminating `trace-svc`'s `PolicyEvent` type-punning (which dropped `timestamp_tsc`, `domain`, `cpu_id`, `flags`, and `arg3`) and deleting the `trace(0x9001 | 0x9002, ...)` covert sample-smuggling hack.
2. **Compile-Time & Load-Time Host Capability Typing:** `halos-runec` and `Unit::parse` enforce a strict per-`UnitKind` opcode/intrinsic capability matrix: supervision action intrinsics (`emit_restart`, `emit_teardown`, `emit_start_program`, `emit_rebind_slot`) are forbidden outside `UnitKind::Policy`; probe/aggregation/scratch intrinsics are forbidden outside `UnitKind::TraceProbe`; suspension (`await ipc_recv(SLOT)`, `await yield_state()`) is forbidden outside `UnitKind::SentinelProcStackless`; and imperative `invoke!` syscalls are forbidden inside pure transducer units (`Policy` and `TraceProbe`). `halos-rune-host` becomes the **mandatory single choke point** across all four Ring-3 Rune hosts (`sentinel-logic`, `rune-stackless`, `rune-stackful`, `trace-svc`).
3. **Purely Transactional VM Step Execution (`StepEffects`):** Every VM step (`eval_policy`, `poll_sentinelproc`, `run_stackful`, `eval_probe`) stages mutations to `globals_staging`, `frame_slot_writes`, `actions` (`TopologyActionBatch`), `traces`, `scratch_writes`, and `probe_emissions` inside an isolated `StepEffects` buffer, committing atomically **if and only if** the step returns `Ok`. Any `VmError` (`FuelExhausted`, `DivisionByZero`, `EffectsOverflow`, etc.) drops `StepEffects` uncommitted with zero host rollback wrappers.
4. **`HRNEUNIT` v2 Binary Format (`UNIT_VERSION = 2`):** Expands the canonical header to `96` bytes (`schema_hash` + domain-separated `unit_blake3`) and adds dedicated `init_globals` (eliminating the hidden `globals[0]` lazy-init flag hack that broke non-`Policy` units) and `cspace_layout` sections (`CSpaceSlotSpec` array verified at compile time and load time).
5. **Option B Stackless `PollPark`, Typed `invoke!` Returns, & DTrace Probe Intrinsics:**
   - Removes writable `FrameHeader` from user `frame_bytes` (`frame_bytes == frame_slots * 8`, removing `FrameHeader.size` ping-ponging); `await ipc_recv(SLOT)` lowers directly to `ParkAwait` -> `OpSelector::PollPark(next_state, 1u64 << slot, arena_bump_off)`.
   - Replaces `invoke!`'s in-band `-1i64` error sentinel with mandatory `(i64, u32)` tuple or `Result` (`Ok(val)` / `Err(status)`) destructuring.
   - Equips `UnitKind::TraceProbe` with full 64-byte `ProbeEvent` accessors, bounded per-key `ScratchMap`s for paired entry/exit latency measurement, and native `emit_count`, `emit_quantize`, and `emit_lquantize` histograms.

---

## 1. Architecture & TCB Boundary

1. **Build-Host Only Compiler (`tools/halos-runec`):** Parses `.rn` source files, type-checks unit schemas and `CSpaceLayout` declarations, flattens `#[sentinelproc] async fn run()` coroutines into deterministic state machines, computes `schema_hash`, and emits canonical `HRNEUNIT` v2 binaries. `halos-runec` **never** enters any on-device Ring-0 or Ring-3 TCB.
2. **Clean-Room Bytecode Engine (`crates/halos-rune-vm`):** `#![no_std]`, `#![forbid(unsafe_code)]`, zero external crates, zero heap allocations (`alloc` is not linked). Operates over fixed-size deterministic `i64` operand/local/global arrays and transactional `StepEffects`.
3. **Mandatory Host Choke Point (`crates/halos-rune-host`):** `#![no_std]`, `#![forbid(unsafe_code)]`. Owns the typed host execution engines (`PolicyEngine`, `StacklessProcEngine`, `StackfulEngine`, `TraceProbeEngine`), enforces `CSpaceLayout` verification at unit load time, and commits `StepEffects` atomically. Direct execution of `halos_rune_vm::Vm` outside `halos-rune-host` in `services/*` or `apps/*` is prohibited (`Vm` step entrypoints are wrapped by `halos-rune-host` engines, verified by `scripts/audit_tcb.sh`).

---

## 2. The Four First-Class `UnitKind` Schemas

Every `.rn` source file MUST declare **exactly one** top-level unit entry point corresponding to its `UnitKind`:

```rust
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum UnitKind {
    /// Supervision policy transducer hosted by `services/sentinel-logic`.
    /// Entry: `fn on_event(ev: PolicyEvent)` -> commits `TopologyActionBatch` + `traces`.
    Policy                = 1,
    /// Cooperative flat-state stackless actor hosted by `apps/rune-stackless` (or custom actor host).
    /// Entry: `#[sentinelproc] async fn run() -> i32` -> lowers `await ipc_recv(SLOT)` to `PollPark`.
    SentinelProcStackless = 2,
    /// Conventional stackful Rune program hosted by `apps/rune-stackful`.
    /// Entry: `fn main() -> i32`.
    Stackful              = 3,
    /// Zero-syscall HTrace probe predicate & aggregator hosted by `services/trace-svc`.
    /// Entry: `fn on_probe(p: ProbeEvent) -> ProbeOutcome`.
    TraceProbe            = 4,
}
```

### 2.1 Normative Compile-Time & Load-Time Capability Matrix

Both `halos-runec` (`CompileError::ForbiddenInUnitKind`) and `halos_rune_vm::Unit::parse` (`UnitError::ModeIllegalOpcode { pc, opcode, kind }`) MUST enforce this exact capability matrix:

| Feature / Intrinsic / Opcode Family | `Policy` (`1`) | `SentinelProcStackless` (`2`) | `Stackful` (`3`) | `TraceProbe` (`4`) |
| :--- | :---: | :---: | :---: | :---: |
| `const NAME: i64 = ...;` & `fn helper(...)` | Allowed | Allowed (acyclic) | Allowed | Allowed (acyclic) |
| `state name: i64 = <const_expr>;` (`init_globals`) | Allowed | Allowed | Allowed | Allowed |
| `cspace { slot NAME: <ExpectedCapKind> = <u8>; }` | Forbidden | Allowed | Allowed | Forbidden |
| `ev.*` & `ev.group_len()` / `ev.group_member(i)` | **Allowed** | Forbidden | Forbidden | Forbidden |
| `emit_restart` / `emit_teardown` / `emit_start_program` / `emit_rebind_slot` | **Allowed** | Forbidden | Forbidden | Forbidden |
| `await ipc_recv(SLOT)` / `await yield_state()` | Forbidden | **Allowed** | Forbidden | Forbidden |
| `LoadFrameSlot` / `StoreFrameSlot` / `ParkAwait` / `YieldCoop` | Forbidden | **Allowed** | Forbidden | Forbidden |
| `invoke!(SLOT, selector, ...)` (`NativeCapInvoke`) | Forbidden | **Allowed** | **Allowed** | Forbidden |
| `probe_*()` / `scratch_*()` / `emit_count` / `emit_quantize` / `emit_lquantize` / `emit_scalar` | Forbidden | Forbidden | Forbidden | **Allowed** |
| `trace(event_id, level, a0, a1, a2, a3)` (`NativeTrace`) | Allowed | Allowed | Allowed | Allowed |

> [!IMPORTANT]
> **Why `invoke!` Is Forbidden in `Policy` and `TraceProbe`:** Supervision policies and trace probes are deterministic, fuel-bounded event transducers. Forbidding `NativeCapInvoke` inside `UnitKind::Policy` and `UnitKind::TraceProbe` guarantees that neither can perform irreversible kernel syscalls mid-step before a `FuelExhausted` or `DivisionByZero` trap, making 100% of their state transitions rollback-pure via `StepEffects`.

---

## 3. `.rn` Language Surface & v0.6.0 Upgrades

### 3.1 Common Declarations, Types, & Arithmetic

- **Scalar Domain:** Deterministic 64-bit signed two's-complement integers (`i64`); booleans encode as `0` (`false`) and `1` (`true`).
- **Arithmetic Semantics:** `+`, `-`, `*` use deterministic wrapping two's-complement arithmetic (`i64::wrapping_*`); `/`, `%` trap cleanly with `VmError::DivisionByZero` when divisor `== 0` and wrap on `i64::MIN / -1` (`i64::wrapping_div` / `wrapping_rem`). Bitwise `&`, `|`, `^`, `<<` (`rhs & 63`), `>>` (arithmetic shift `rhs & 63`) are supported.
- **Persistent State Declarations (`init_globals`):**
  ```rust
  state restart_count: i64 = 0;
  state window_budget: i64 = 5;
  state threshold_ns:  i64 = 10_000;
  ```
  Every `state` variable's compile-time `<const_expr>` initializer is emitted directly into the `HRNEUNIT` v2 `init_globals` section (§6.2) across **all four `UnitKind`s**. Zero hidden `globals[0]` flag slots or lazy runtime initialization branches are generated.

### 3.2 Declarative `CSpaceLayout` Slot Declarations & Typed `invoke!`

Any `SentinelProcStackless` or `Stackful` unit that invokes capabilities or awaits IPC endpoints MUST declare its required CSpace slots at top level:

```rust
cspace {
    slot CMD_RECV_EP: EndpointRecv     = 1;
    slot REPLY_SEND_EP: EndpointSend   = 2;
    slot CONFIG_IMG: ImageRead         = 3;
}
```

1. **Compile-Time Validation (`halos-runec`):**
   - Slot indices MUST be unique constants in `1..64` (`Slot 0` is reserved for `HeapGrant` and cannot be invoked directly by Rune code -> `CompileError::ReservedHeapSlot`).
   - Every `invoke!(SLOT_IDENT, selector, a0, ...)` (`0..=4` extra args) and `await ipc_recv(SLOT_IDENT)` MUST reference a declared `cspace` symbol (`CompileError::UndeclaredCSpaceSlot`).
   - `await ipc_recv(SLOT_IDENT)` additionally requires `SLOT_IDENT` to have kind `EndpointRecv` or `EndpointSendRecv` (`CompileError::IncompatibleSlotKind`).
   - `halos-runec` serializes the sorted `CSpaceSlotSpec` records into the `HRNEUNIT` v2 `cspace_layout` section (§6.2), which `halos-rune-host` cross-checks against the host process's `.note.halos` `CSpaceLayout` when loading the unit.

2. **Elimination of `-1i64` In-Band Error Sentinel (Mandatory `(i64, u32)` / `Result` Destructuring):**
   - `Opcode::NativeCapInvoke(argc)` pushes `[..., ret_val: i64, status_u32: i64]` onto the operand stack.
   - Assigning `invoke!(...)` to a single scalar (`let x = invoke!(...);`) or discarding its status (`invoke!(...);`) is a **compile error** (`CompileError::UnhandledInvokeStatus`).
   - Authors MUST destructure `invoke!` using either form:
     ```rust
     // Form A: Explicit (i64, u32) tuple destructuring
     let (len, status) = invoke!(CONFIG_IMG, IMAGE_READ_LEN);
     if status != SyscallStatus::Ok {
         return -1;
     }

     // Form B: Result match lowering to `status == 0` branch
     match invoke!(REPLY_SEND_EP, OP_ENDPOINT_SEND, tag, val) {
         Ok(bytes_sent) => { total_sent += bytes_sent; }
         Err(status) => {
             trace(0x4001, TraceLevel::Warn, status, 0, 0, 0);
             return -2;
         }
     }
     ```

### 3.3 `UnitKind::Policy` Surface (`TopologyActionBatch` & Group Slices)

Entry signature: `fn on_event(ev: PolicyEvent)` (returns `()` on normal fall-through or `return;`; an empty `TopologyActionBatch` means `Ignore`/no-op).

- **Read-Only `PolicyEvent` Accessors (`LoadPolicyField` / `LoadPolicyGroupMember`):**
  - `ev.kind` (`1=Fault, 2=Exit, 3=Start, 4=Tick, 5=ParseFailed, 6=CoreRecovered`)
  - `ev.pid` (`ProcessId` `u64` as `i64`)
  - `ev.epoch` (`Epoch` `u64` as `i64`)
  - `ev.domain_id` (`DomainId` `u64` as `i64`)
  - `ev.group_id` (`GroupId` `u64` as `i64`, or `0` if `None`)
  - `ev.reason_code` (`FaultKind`, `exit_code`, or `ParseError` `u32` zero-extended to `i64`)
  - `ev.timestamp_tsc` (`u64` as `i64`)
  - `ev.group_len()` -> `0..=32` (`ev.group_member_count as i64`)
  - `ev.group_member(idx)` -> returns `ev.group_members[idx]` (`ProcessId` as `i64`), or traps with `VmError::GroupIndexOutOfBounds` if `idx < 0 || idx >= ev.group_len()`.

- **Transactional Policy Action Intrinsics (appending to `StepEffects.actions`):**
  - `emit_restart(target_pid, RestartMode::Cold | RestartMode::RehydrateIfAvailable, reason_hint);`
  - `emit_teardown(target_pid, reason_hint);`
  - `emit_start_program(module_id, domain_id, group_id_or_0, arena_bytes, stack_bytes, max_regions, poll_quota_tsc);`
  - `emit_rebind_endpoint(target_pid, target_slot, endpoint_id, EpRights::Send | EpRights::Recv | EpRights::SendRecv);`
  - `emit_revoke_slot(target_pid, target_slot);`

Canonical `rest_for_one` in `.rn` (zero `ev.pid + 1` arithmetic):
```rust
fn on_event(ev: PolicyEvent) {
    if ev.kind != EventKind::Fault {
        return;
    }
    let n = ev.group_len();
    let mut found = false;
    let mut i = 0;
    while i < n {
        let member_pid = ev.group_member(i);
        if member_pid == ev.pid {
            found = true;
        }
        if found {
            emit_restart(member_pid, RestartMode::RehydrateIfAvailable, 0x3002);
        }
        i += 1;
    }
}
```

### 3.4 `UnitKind::SentinelProcStackless` Surface (`await ipc_recv` → `PollPark`)

Entry signature: `#[sentinelproc] async fn run() -> i32`.

1. **Pure Continuation Payload Layout (Zero User-Space `FrameHeader`):**
   - Per `SENTINEL-SPEC-v0_6_0.md §5.3.2`, control metadata (`schema_hash`, `poll_entry`, `frame_bytes`, `resume_state`, `arena_bump_off`, `wait_ep_mask`) lives in kernel `ProcessMemory.frame_meta`.
   - User `frame_bytes` has exact byte length `frame_slots * 8` (`slot[0..frame_slots]` little-endian `i64`s). `FrameHeader` no longer exists inside user `HEAP`, eliminating `FrameHeader.size` ping-ponging in `rune-stackless`.
2. **Real `await ipc_recv(SLOT)` Suspension Lowering:**
   - Syntax:
     ```rust
     let (sender_pid, msg_tag, w0, w1, w2, w3) = await ipc_recv(CMD_RECV_EP);
     ```
     (reads the kernel-authenticated `sender_pid`, `msg_tag`, and up to 4 inline little-endian `u64` payload words `0..32` of the received message).
   - AST Lowering at suspension ID `s` (`1..=M`):
     - Emits label `L_poll_recv_s`:
     - Emits `Opcode::TryRecvEndpoint(slot)` (`OP_TRY_RECV_EP`):
       - If `StacklessProcEngine` holds an unconsumed message delivered on `slot` for this wakeup, `TryRecvEndpoint(slot)` marks it consumed, pushes `(sender_pid, msg_tag, w0, w1, w2, w3)` + `1` (`ready == true`), stores the 6 bindings into their hoisted frame slots, and continues inline!
       - If no message is currently buffered on `slot`, `TryRecvEndpoint(slot)` pushes `0` (`ready == false`) and branches to `Opcode::ParkAwait { ep_slot: slot, next_state: s }` (`OP_PARK_AWAIT`), which commits staged `StepEffects` (`frame_slot_writes`, `globals`, `traces`) and returns `SentinelProcOutcome::Park { next_state: s, wait_ep_mask: 1u64 << slot }`.
     - `StacklessProcEngine` returns `PollDisposition::Park { next_state: s, wait_ep_mask: 1u64 << slot, arena_bump_off }` to the `halos-rt` trampoline, which unwinds the core's `CorePollStack` and invokes **`OpSelector::PollPark(s, 1u64 << slot, arena_bump_off)`**, placing the process into `ProcessState::QuiescentAwait`.
     - On endpoint wakeup, Ring 0 resumes `poll_entry` with `resume_state = s`; `StacklessProcEngine` drains one non-blocking `EndpointRecv` on `woken_slot`, dispatches state `s -> jump L_poll_recv_s`, and `TryRecvEndpoint(slot)` immediately succeeds!
   - `await yield_state();` remains supported for cooperative multi-slice yielding, lowering to `Opcode::YieldCoop(next_state)` -> `SentinelProcOutcome::Park { next_state: s, wait_ep_mask: POLL_PARK_SELF_WAKE_MASK }` (`POLL_PARK_SELF_WAKE_MASK = 1u64 << 0` in `halos-abi::syscall`, collision-free because `CapSlot(0)` is `HEAP`, handled in `KernelRuntime::poll_park_atomic` as immediate self-wake re-enqueue after `CorePollStack` scrub/unmap; `ARCH-QA-LOG QA-019`).
3. **One-Time Unit Load Invariant:** `apps/rune-stackless` MUST load and `Unit::parse`-verify its `HRNEUNIT` v2 once during state-0 initialization into its persistent `HEAP` arena (recording `arena_bump_off` in `PollPark`), reusing the validated `OwnedUnit` across all subsequent polls and rehydrations without re-invoking `IMAGE_READ_SLICE` per IPC message.

### 3.5 `UnitKind::TraceProbe` Surface (DTrace Predicates, `ScratchMap`, & 2-D `AggKey` Quantize)

Entry signature: `fn on_probe(p: ProbeEvent) -> ProbeOutcome` (`ProbeOutcome::FilterOut` (`0`) or `ProbeOutcome::RecordRawEvent` (`1`, aliased in `.rn` as `ProbeOutcome::Keep`)).

1. **Lossless 64-Byte `ProbeEvent` Accessors (`Opcode::LoadProbeField`, `aux = 0..=10`):**
   - `probe_tsc() -> i64` (`aux = 0`: `p.timestamp_tsc as i64`)
   - `probe_pid() -> i64` (`aux = 1`: `p.pid as i64`)
   - `probe_domain() -> i64` (`aux = 2`: `p.domain as i64`)
   - `probe_id() -> i64` (`aux = 3`: `p.probe_id as i64`)
   - `probe_provider() -> i64` (`aux = 4`: `p.provider as i64`)
   - `probe_cpu() -> i64` (`aux = 5`: `p.cpu_id as i64`)
   - `probe_flags() -> i64` (`aux = 6`: `p.flags as i64`)
   - `probe_arg(0..=3) -> i64` (`aux = 7..=10`: `p.arg0..p.arg3 as i64`; index must be a compile-time constant in `0..=3`)

2. **Bounded Entry/Exit Scratch Maps (`[ScratchMap<256>; 4]`, `map_id = 0..=3`, Replacing DTrace `self->ts`):**
   Each `TraceProbeEngine` owns four fixed-capacity, zero-allocation associative tables `[ScratchMap<256>; 4]` (`map_id` in `0..=3`) mapping `u64` correlation keys (e.g., `(probe_pid() << 16) | probe_cpu()`) to `u64` scratch values (e.g., entry `timestamp_tsc`):
   - `scratch_set(map_id: u8, key: i64, val: i64) -> bool`: stages `ScratchOp::Set { map_id, key: key as u64, val: val as u64 }` in `StepEffects.scratch_ops` (returns `false` if map is full for a new key, incrementing `scratch_drops`).
   - `scratch_get(map_id: u8, key: i64) -> (i64, i64)` / `scratch_take(map_id: u8, key: i64) -> (i64, i64)` (also supports `match scratch_take_opt(map_id, key) { Some(v) => ..., None => ... }`): reads read-your-own-writes through `StepEffects.scratch_ops` layered over committed `ScratchMap[map_id]`; `scratch_take` (`take_flag = 1`) additionally stages `ScratchOp::Delete { map_id, key: key as u64 }`.
   - `scratch_delete(map_id: u8, key: i64)`: stages `ScratchOp::Delete { map_id, key: key as u64 }`.

3. **Native 2-D `AggKey` DTrace Aggregation Intrinsics (`HTRACE-SPEC-v0_6_0.md §5.2–§5.3`, Staged in `StepEffects.probe_emissions`):**
   Every aggregation takes a compile-time `agg_id: u16` (`0..128`) and a lossless 128-bit 2-D key `AggKey { k0: u64, k1: u64 }` (1-D aggregations pass `k1 = 0`, preserving full 64-bit `ProcessId`/`DomainId` without 32-bit truncation; negative `delta`/`sample` clamp cleanly via `.max(0) as u64`, `QA-019`):
   - `agg_count(agg_id, k0, k1, delta)` (`Opcode::EmitProbeCount`, `AggKind::Count = 1`): accumulates `delta.max(0) as u64` (`sum = count`, `min = 1` when `count > 0`, `max = count`).
   - `agg_quantize(agg_id, k0, k1, sample)` (`Opcode::EmitProbeQuantize`, `AggKind::QuantizeLog2 = 3`): commits `(agg_id, AggKey { k0, k1 }, sample.max(0) as u64)` into `halos_trace::AggregationTableV2` (`count, sum, min, max` + 64-bucket log2 histogram, exported via `AggEntryV2` `80 B` summary / `592 B` full in `HTRACE02` frames).
   - `agg_lquantize(agg_id, k0, k1, sample, base, step, steps)` (`Opcode::EmitProbeLQuantize`, `AggKind::LquantizeLinear = 4`): `base >= 0`, `step > 0`, and `steps` (`1 <= steps <= 62`) MUST be compile-time constants (`CompileError::InvalidLQuantizeBounds`; runtime `base < 0` traps with `VmError::InvalidProbeArg`), committing `sample.max(0) as u64` into a 64-bucket linear histogram (`bucket 0`: `< base`, `bucket 1..=steps`: `[base + (b-1)*step, base + b*step)`, `bucket steps+1`: `>= base + steps*step`).
   - `agg_scalar(agg_id, k0, k1, sample)` (`Opcode::EmitProbeScalar`, `aux = 0`, `AggKind::ScalarStats = 2`): commits `sample.max(0) as u64` into `count, sum, min, max` scalar summary without histogram buckets.

Example paired syscall latency probe in `.rn` (zero `PolicyEvent` punning, zero `0x9001` `trace` hacks):
```rust
const PROBE_SYSCALL_ENTRY: i64 = 0x0100;
const PROBE_SYSCALL_EXIT:  i64 = 0x0101;

fn on_probe(p: ProbeEvent) -> ProbeOutcome {
    let pid = probe_pid();
    if pid == 0 {
        return ProbeOutcome::FilterOut;
    }
    let scratch_key = (pid << 16) | probe_cpu();
    let id = probe_id();
    if id == PROBE_SYSCALL_ENTRY {
        let _ = scratch_set(0, scratch_key, probe_tsc());
        return ProbeOutcome::FilterOut;
    }
    if id == PROBE_SYSCALL_EXIT {
        let (t0, ok) = scratch_take(0, scratch_key);
        if ok == 1 && probe_tsc() >= t0 {
            let delta = probe_tsc() - t0;
            agg_quantize(0, pid, probe_arg(0), delta);
            agg_lquantize(1, pid, probe_arg(0), delta, 0, 500, 50);
            return ProbeOutcome::RecordRawEvent;
        }
    }
    return ProbeOutcome::FilterOut;
}
```

---

## 4. Purely Transactional VM Step Execution (`StepEffects`)

### 4.1 `StepEffects` Staging Buffer

```rust
pub const MAX_GLOBALS: usize            = 64;
pub const MAX_LOCALS: usize             = 64;
pub const MAX_FRAME_SLOTS: usize        = 128; // Max 1024 B continuation payload
pub const MAX_STEP_TRACES: usize        = 8;
pub const MAX_STEP_SCRATCH_OPS: usize   = 16;
pub const MAX_STEP_EMISSIONS: usize     = 16;

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct AggKey {
    pub k0: u64,
    pub k1: u64,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ProbeSampleEmission {
    Count { agg_id: u16, key: AggKey, delta: u64 },
    Quantize { agg_id: u16, key: AggKey, value: u64 },
    LQuantize { agg_id: u16, key: AggKey, value: u64, base: u64, step: u32, steps: u8 },
    Scalar { agg_id: u16, scalar_op: u8, key: AggKey, value: u64 },
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ScratchOp {
    Set { map_id: u8, key: u64, val: u64 },
    Delete { map_id: u8, key: u64 },
}

/// Complete per-step transactional write-set of `halos-rune-vm`.
pub struct StepEffects {
    pub globals_staging: [i64; MAX_GLOBALS],
    pub frame_slot_writes: [Option<i64>; MAX_FRAME_SLOTS],
    pub actions: TopologyActionBatch,
    pub traces: [TraceRecord; MAX_STEP_TRACES],
    pub trace_count: u8,
    pub scratch_ops: [ScratchOp; MAX_STEP_SCRATCH_OPS],
    pub scratch_op_count: u8,
    pub probe_emissions: [ProbeSampleEmission; MAX_STEP_EMISSIONS],
    pub probe_emission_count: u8,
}
```

### 4.2 Atomic Commit vs. Abort Invariant (`VM-STEP-ATOMICITY`)

1. **Read-Your-Own-Writes Isolation During Step:**
   - At step entry, `StepEffects::init_from(&vm.globals)` copies `vm.globals` into `globals_staging` and zeroes all write counts and `frame_slot_writes`.
   - `LoadGlobal(s)` / `StoreGlobal(s)` access `effects.globals_staging[s]` exclusively.
   - `LoadFrameSlot(s)` returns `effects.frame_slot_writes[s]` if `Some`, else reads `committed_frame_bytes[s * 8 .. (s + 1) * 8]`. `StoreFrameSlot(s)` writes `effects.frame_slot_writes[s] = Some(val)`—**`committed_frame_bytes` is borrowed `&[u8]` (immutable) throughout bytecode execution!**
   - Exceeding `MAX_TOPOLOGY_ACTIONS` (`16`), `MAX_STEP_TRACES` (`8`), `MAX_STEP_SCRATCH_OPS` (`16`), or `MAX_STEP_EMISSIONS` (`16`) immediately aborts execution with `Err(VmError::EffectsOverflow)` (never silently truncating effects).
2. **All-or-Nothing Commit:**
   - **On `Err(vm_err)` (`FuelExhausted`, `DivisionByZero`, `StackOverflow`, `StackUnderflow`, `CallDepthExceeded`, `EffectsOverflow`, `GroupIndexOutOfBounds`):** `StepEffects` is dropped. `vm.globals`, `frame_bytes`, `ScratchMap`, and `AggregationTable` are **bit-for-bit identical** to their pre-step state, and **zero** `TraceRecord`s or `TopologyAction`s are emitted.
   - **On `Ok(step_outcome)`:** `halos-rune-host` invokes `commit_step_effects(...)`, copying `globals_staging` into `vm.globals`, applying `Some(v)` entries in `frame_slot_writes` to `&mut frame_bytes`, applying `scratch_ops` to `ScratchMap`, recording `probe_emissions` into `AggregationTable`, flushing `traces` via `OpSelector::Trace`, and returning `TopologyActionBatch` / `PollDisposition` / `ProbeOutcome`.

---

## 5. Unified `halos-rune-host` Choke Point

All four Ring-3 Rune-hosting binaries MUST link `halos-rune-host` and drive execution exclusively through its four typed host engines:

| Ring-3 Binary | `UnitKind` | Mandatory `halos-rune-host` Engine | Host Capabilities Permitted |
| :--- | :--- | :--- | :--- |
| `services/sentinel-logic` | `Policy` (`1`) | `PolicyEngine<MAX_UNIT_BYTES>` | Pure `eval_event(&PolicyEvent, fuel) -> LogicActionReply` + USDT `Trace` flush |
| `apps/rune-stackless` | `SentinelProcStackless` (`2`) | `StacklessProcEngine<MAX_UNIT_BYTES>` | `poll_step(&CSpaceLayout, &mut [u8], PollInput, fuel) -> Result<PollDisposition, VmError>` |
| `apps/rune-stackful` | `Stackful` (`3`) | `StackfulEngine<MAX_UNIT_BYTES>` | `run_main(&CSpaceLayout, fuel) -> Result<i32, VmError>` |
| `services/trace-svc` | `TraceProbe` (`4`) | `TraceProbeEngine<MAX_UNIT_BYTES>` | `eval_probe(&ProbeEvent, &mut [ScratchMap<256>; 4], &mut AggregationTableV2, fuel) -> Result<ProbeOutcome, VmError>` |

Loading a `UnitKind` into the wrong engine (e.g., passing a `UnitKind::Policy` unit to `TraceProbeEngine::load_unit`) fails closed at load time with `UnitError::InvalidKind`.

---

## 6. Canonical `HRNEUNIT` v2 Binary Format & Bytecode ISA

All multi-byte integers are **little-endian**. Zero unvalidated padding or trailing bytes are permitted.

### 6.1 96-Byte Header (`UNIT_HEADER_SIZE = 96`, `UNIT_VERSION = 2`)

> [!NOTE]
> **Cross-Spec Alignment:** `SENTINELPROC-CONTRACT-v0_6_0.md`, `EXEC-MODEL-SPEC-v0_6_0.md §5.5`, and `HTRACE-SPEC-v0_6_0.md §5.1` share this exact 96-byte `HRNEUNIT` v2 header (`UNIT_HEADER_SIZE = 96`, `UNIT_VERSION = 2`), preserving stackless `schema_hash` (`32..64`) and load-time `cspace_layout` checking uniformly across all four `UnitKind`s. Likewise, `0x70..=0x77` `TraceProbe` opcodes key directly by `(agg_id: u16, AggKey { k0: u64, k1: u64 })` inside `HTRACE-SPEC-v0_6_0.md §5.3`'s `AggregationTableV2`.

| Byte Offset | Size | Field | Type | Normative Constraints |
| :---: | :---: | :--- | :---: | :--- |
| `0..8` | `8` | `magic` | `[u8; 8]` | Exact ASCII `b"HRNEUNIT"`. |
| `8..10` | `2` | `version` | `u16` LE | Must equal **`2`** (`UNIT_VERSION`). |
| `10..11` | `1` | `kind` | `u8` | `1 = Policy`, `2 = SentinelProcStackless`, `3 = Stackful`, `4 = TraceProbe`. |
| `11..12` | `1` | `cspace_slot_count` | `u8` | `0` for `Policy`/`TraceProbe`; `0..=64` for `SentinelProcStackless`/`Stackful`. |
| `12..16` | `4` | `frame_bytes` | `u32` LE | For `SentinelProcStackless`: must equal `frame_slots as u32 * 8` (`> 0`, `<= 1024`). Must equal `0` for kinds `1, 3, 4`. |
| `16..18` | `2` | `frame_slots` | `u16` LE | `1..=MAX_FRAME_SLOTS` (`128`) for `SentinelProcStackless`; `0` otherwise. |
| `18..20` | `2` | `global_slots` | `u16` LE | `0..=MAX_GLOBALS` (`64`). |
| `20..24` | `4` | `entry_pc` | `u32` LE | `< code_len / 8`. |
| `24..28` | `4` | `code_len` | `u32` LE | Byte length of instruction stream (`> 0`, multiple of `8`). |
| `28..32` | `4` | `const_count` | `u32` LE | Number of `i64` entries in the constant pool (`<= 4096`). |
| `32..64` | `32` | `schema_hash` | `[u8; 32]` | For `SentinelProcStackless`: `BLAKE3_derive("HALOS-v0.6.0-RUNE-FRAME-SCHEMA-v2", canonical_schema_desc)`. Must equal `[0u8; 32]` for kinds `1, 3, 4`. |
| `64..96` | `32` | `unit_blake3` | `[u8; 32]` | `BLAKE3_derive("HALOS-v0.6.0-HRNEUNIT-v2", bytes[0..64] \|\| bytes[96..end])`, verified in constant time via `ct_eq_32`. |

**Canonical `schema_hash` Input (`SentinelProcStackless`):**
`halos-runec` hashes `(frame_slots: u16 LE, await_count: u16 LE, [per_slot_name_hash_and_role], [per_await_state_id_and_ep_slot])` under `BLAKE3::new_derive_key("HALOS-v0.6.0-RUNE-FRAME-SCHEMA-v2")`. Any change to hoisted local count, local declaration order, or `await` point topology alters `schema_hash`, causing Ring-0 `ConstructAddressSpace` to reject incompatible frame rehydration fail-closed with `SyscallStatus::SchemaMismatch`.

### 6.2 Four Deterministic 8-Byte-Aligned Body Sections (Starting at Offset `96`)

Let `cspace_bytes_aligned = ((cspace_slot_count as usize * 4) + 7) & !7`.

1. **`init_globals` Section (`[96 .. 96 + global_slots * 8)`):**
   - `global_slots` little-endian `i64` initial values. Copied verbatim into `Vm.globals[0..global_slots]` on unit load/reset across all `UnitKind`s.
2. **`cspace_layout` Section (`[.. + cspace_bytes_aligned)`):**
   - `cspace_slot_count` × 4-byte `CSpaceSlotSpec { slot: u8, expected_kind: u8, rights_mask: u8, flags: u8 }` records, sorted strictly ascending by `slot` (`1 <= prev.slot < curr.slot < 64`). If `cspace_slot_count` is odd, trailing 4 padding bytes MUST be `[0, 0, 0, 0]` (verified by `Unit::parse`, else `UnitError::NonZeroPadding`).
3. **Constant Pool (`[.. + const_count * 8)`):**
   - `const_count` little-endian `i64` constants.
4. **Instruction Stream (`[.. + code_len == total_len)`):**
   - `code_len / 8` fixed-width 8-byte instructions `[tag: u8, aux: u8, arg16: u16 LE, arg32: u32 LE]`.

### 6.3 Complete v0.6.0 8-Byte Bytecode Opcode Table (`Opcode`)

Unused `aux`, `arg16`, or `arg32` fields MUST be `0` (`Opcode::decode` rejects any non-zero unused byte with `None` -> `UnitError::InvalidOpcode { pc }`):

| Tag | Mnemonic | Operands (`aux`, `arg16`, `arg32`) | Valid `UnitKind`s | Stack / `StepEffects` Semantics |
| :---: | :--- | :--- | :---: | :--- |
| `0x01` | `PushConst` | `arg16 = const_idx` | `1,2,3,4` | Push `consts[const_idx]`. |
| `0x02` | `PushInt` | `arg32 = imm_i32` | `1,2,3,4` | Push `imm_i32 as i64`. |
| `0x03` | `Pop` | — | `1,2,3,4` | Pop and discard TOS. |
| `0x04` | `Dup` | — | `1,2,3,4` | Duplicate TOS. |
| `0x10` | `LoadLocal` | `arg16 = local_idx` | `1,2,3,4` | Push `locals[local_idx]`. |
| `0x11` | `StoreLocal` | `arg16 = local_idx` | `1,2,3,4` | Pop into `locals[local_idx]`. |
| `0x12` | `LoadGlobal` | `arg16 = global_idx` | `1,2,3,4` | Push `effects.globals_staging[global_idx]`. |
| `0x13` | `StoreGlobal` | `arg16 = global_idx` | `1,2,3,4` | Pop into `effects.globals_staging[global_idx]`. |
| `0x18` | `LoadFrameSlot` | `arg16 = frame_slot` | **`2` only** | Push staged-or-committed `frame_slot` (`0..frame_slots`). |
| `0x19` | `StoreFrameSlot` | `arg16 = frame_slot` | **`2` only** | Pop into `effects.frame_slot_writes[frame_slot]`. |
| `0x1B` | `GetResumeState` | — | **`2` only** | Push `poll_input.resume_state as i64`. |
| `0x20..0x29` | `Add, Sub, Mul, Div, Mod, Neg, BitAnd, BitOr, BitXor, Shl, Shr` | — | `1,2,3,4` | Deterministic `i64` arithmetic/bitwise ops (`0x20..=0x2A`). |
| `0x30..0x38` | `Eq, Ne, Lt, Le, Gt, Ge, And, Or, Not` | — | `1,2,3,4` | Relational & logical ops (`0` or `1`). |
| `0x40` | `Jump` | `arg32 = target_pc` | `1,2,3,4` | `pc = target_pc`. |
| `0x41` | `JumpIfFalse` | `arg32 = target_pc` | `1,2,3,4` | Pop `cond`; if `cond == 0`, `pc = target_pc`. |
| `0x42` | `Call` | `aux = argc, arg32 = target_pc` | `1,2,3,4` | Push call frame (acyclic in `2, 4`; max depth `16` in `1, 3`). |
| `0x43` | `Ret` | — | `1,2,3,4` | Pop call frame, preserving TOS return value. |
| `0x44` | `YieldCoop` | `arg32 = next_state` | **`2` only** | Commit `StepEffects`; return `Park { next_state, wait_ep_mask: POLL_PARK_SELF_WAKE_MASK }` (`1 << 0`, `QA-019`). |
| `0x45` | `Halt` | — | `1,2,3,4` | Commit `StepEffects`; return cleanly with TOS (`i32` / `ProbeOutcome`). |
| `0x46` | `TryRecvEndpoint` | `arg16 = ep_slot` | **`2` only** | Verified in `cspace_layout`; if staged msg ready, push `6` fields + `1`, else push `0`. |
| `0x47` | `ParkAwait` | `arg16 = ep_slot, arg32 = next_state` | **`2` only** | Verified in `cspace_layout`; commit `StepEffects`, return `Park { next_state, wait_ep_mask: 1 << ep_slot }`. |
| `0x52` | `NativeCapInvoke` | `aux = argc, arg16 = cap_slot` | **`2, 3` only** | `cap_slot` embedded as immediate & verified against `cspace_layout`! Pop `selector` + `argc` args; push `ret_val`, then `status_u32`. |
| `0x53` | `NativeTrace` | — | `1,2,3,4` | Pop `(event_id, level, a0, a1, a2, a3)`; stage in `effects.traces`. |
| `0x60` | `LoadPolicyField` | `aux = field_id (0..=7)` | **`1` only** | Push scalar field of `PolicyEvent` (`kind..group_len`). |
| `0x61` | `LoadPolicyGroupMember` | — | **`1` only** | Pop `idx`; push `ev.group_members[idx]` (or trap `GroupIndexOutOfBounds`). |
| `0x62` | `EmitPolicyRestart` | `aux = restart_mode (0\|1)` | **`1` only** | Pop `(target_pid, reason_hint)`; stage `TopologyAction::RestartProcess`. |
| `0x63` | `EmitPolicyTeardown` | — | **`1` only** | Pop `(target_pid, reason_hint)`; stage `TopologyAction::TeardownProcess`. |
| `0x64` | `EmitPolicyStart` | — | **`1` only** | Pop `(mod_id, dom_id, grp_id, arena, stack, max_reg, quota)`; stage `StartProgram`. |
| `0x65` | `EmitPolicyRebind` | `aux = sub_kind (0\|1)` | **`1` only** | `0 = RevokeSlot (pid, slot)`, `1 = RebindEndpoint (pid, slot, ep_id, rights)`; stage `TopologyAction::RebindSlots` (`QA-019`). |
| `0x70` | `LoadProbeField` | `aux = probe_field (0..=10)` | **`4` only** | Push `timestamp_tsc, pid, domain, probe_id, provider, cpu_id, flags, arg0..arg3` of `ProbeEvent`. |
| `0x71` | `ScratchSet` | `aux = map_id (0..=3)` | **`4` only** | Pop `(key, val)`; stage `ScratchOp::Set { map_id, key, val }`, push `1` (`ok`) or `0` (`full`). |
| `0x72` | `ScratchGet` | `aux = take_flag \| (map_id << 1)` | **`4` only** | Pop `key`; push `(val, 1)` if present in `ScratchMap[map_id]` (staging `Delete` when `take_flag == 1`), else `(0, 0)`. |
| `0x73` | `ScratchDelete` | `aux = map_id (0..=3)` | **`4` only** | Pop `key`; stage `ScratchOp::Delete { map_id, key }`. |
| `0x74` | `EmitProbeCount` | `arg16 = agg_id` | **`4` only** | Pop `(k0, k1, delta)`; stage `ProbeSampleEmission::Count { agg_id, key: AggKey { k0, k1 }, delta }`. |
| `0x75` | `EmitProbeQuantize` | `arg16 = agg_id` | **`4` only** | Pop `(k0, k1, sample)`; stage `ProbeSampleEmission::Quantize { agg_id, key: AggKey { k0, k1 }, value: sample }`. |
| `0x76` | `EmitProbeLQuantize` | `aux = steps (1..=62), arg16 = agg_id, arg32 = step_u32` | **`4` only** | Pop `(k0, k1, sample, base)`; stage `ProbeSampleEmission::LQuantize`. |
| `0x77` | `EmitProbeScalar` | `aux = 0, arg16 = agg_id` | **`4` only** | Pop `(k0, k1, sample)`; stage `ProbeSampleEmission::Scalar` (`AggKind::ScalarStats = 2`, `QA-019`). |

> [!NOTE]
> Notice `Opcode::NativeCapInvoke` (`0x52`): embedding `arg16 = cap_slot` as an **instruction immediate** rather than popping a dynamic integer off the stack guarantees that `Unit::parse` itself verifies at load time that **every** `NativeCapInvoke`, `TryRecvEndpoint`, and `ParkAwait` instruction in a `HRNEUNIT` v2 binary targets a statically declared slot inside `cspace_layout`! Dynamic slot computation is impossible even in hand-crafted bytecode.
