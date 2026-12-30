# SENTINELPROC-CONTRACT — Normative `#[sentinelproc]` & `HRNEUNIT` Specification (HALOS v0.5.0)

**Status:** Normative (Milestone M3 — RFD-03 C-2 Clean-Room Native VM)  
**Companion Specs:** `EXEC-MODEL-SPEC v0.5.0 §5`, `SENTINEL-SPEC v0.5.0 §4.2, §4.4`, `HALOS-MEMORY-SPEC v0.5.0 §4.6`

---

## 1. Purpose and Scope

This document fixes the normative contract for:
1. The HALOS Rune (`.rn`) source subset compiled ahead-of-time on the build host by `halos-runec`.
2. The `#[sentinelproc]` compile-time flat-state AST lowering onto the HALOS `FrameHeader` + hoisted `i64` slot layout.
3. Static compile-time safety checks (`invoke!` CSpace slot bounds, recursion prohibition, and the exhaustive 4-function `bound_native` allowlist).
4. The canonical little-endian, BLAKE3-verified `HRNEUNIT` binary format consumed by `halos-rune-vm`.

Neither the compiler front-end nor the `#[sentinelproc]` AST transformer joins any on-device TCB (`EXEC-MODEL §5.4`). On-device processes embed only the `#![no_std]`, `#![forbid(unsafe_code)]`, zero-external-crate `halos-rune-vm` and `halos-rune-host`.

---

## 2. Supported `.rn` Source Subset

All runtime values in HALOS v0.5.0 Rune units are deterministic 64-bit signed integers (`i64`); booleans are represented as `0` (`false`) and `1` (`true`).

### 2.1 Top-Level Declarations

| Form | Meaning |
|---|---|
| `const NAME: i64 = <const_expr>;` | Compile-time integer constant folded before codegen. |
| `state name: i64 = <const_expr>;` | Persistent policy global slot (`global_slots` in `HRNEUNIT`), preserved across `on_event` calls and reset on hot-swap. |
| `fn on_event(ev) { ... }` | Entry point for a `UnitKind::Policy` supervision unit returning a `Decision`. |
| `#[sentinelproc] async fn run() { ... }` | Entry point for a `UnitKind::SentinelProcStackless` flat-state actor. |
| `fn main() { ... }` | Entry point for a `UnitKind::Stackful` (`HalosRune(Stackful)`) program. |
| `fn helper(a, b, ...) { ... }` | Pure module-local helper function (statically verified acyclic for `#[sentinelproc]`). |

A single `.rn` module defines **exactly one** entry point (`on_event`, `#[sentinelproc] async fn run`, or `main`).

### 2.2 Statements and Expressions

- **Bindings & mutation:** `let [mut] x [: i64] = expr;`, `x = expr;`, `x += expr;`, `x -= expr;`
- **Control flow:** `if cond { ... } else if cond { ... } else { ... }`, `while cond { ... }`, `return [expr];`
- **Cooperative suspension (`#[sentinelproc]` only):** `await yield_state();`
- **Literals:** Decimal integers, hexadecimal integers (`0x...`), `true`, `false`.
- **Operators:** Unary `-`, `!`; binary `*`, `/`, `%`, `+`, `-`, `<`, `<=`, `>`, `>=`, `==`, `!=`, `&&`, `||` (standard precedence; wrapping `+`/`-`/`*`, trapping `/ 0` and `% 0`).
- **Policy event fields (`on_event` only):**
  - `ev.kind` (`0` -> `1 = Fault`, `2 = Exit`, `3 = Start`, `4 = Tick`)
  - `ev.pid` (`1`)
  - `ev.epoch` (`2`)
  - `ev.group_id` (`3`)
  - `ev.fault_kind` (`4`)
  - `ev.timestamp` (`5`)
- **Policy decisions (`on_event` only):**
  - `Decision::Ignore`
  - `Decision::Restart(pid, reason_hint)`
  - `Decision::RestartGroup(group_id, reason_hint)`
  - `Decision::Teardown(pid, reason_hint)`
  - `Decision::Escalate(group_id, reason_hint)`

### 2.3 Exhaustive 4-Function `bound_native` Surface (`SENTINEL §4.4`)

Only these four native host operations are reachable from `.rn` code:

1. `propose_restart(target_pid, reason_hint)` -> `Opcode::NativeProposeRestart`
2. `propose_teardown(target_pid, reason_hint)` -> `Opcode::NativeProposeTeardown`
3. `invoke!(slot, selector, arg0, ...)` -> compile-time slot bounds check (`slot < 64`, at most `MAX_CAP_INVOKE_ARGS = 4` extra register arguments matching `SENTINEL §5.3.1`) + `Opcode::NativeCapInvoke(argc)`. Evaluates to `ret_val` when `status == 0` (`SyscallStatus::Ok`), or returns `-1` as a negative error sentinel whenever `status != 0`.
4. `trace(event_id, level, a0, a1, a2, a3)` -> `Opcode::NativeTrace`

Calling any identifier not defined as a local helper function or in this 4-function allowlist fails compilation with `CompileError::UnknownFunction`.

---

## 3. `#[sentinelproc]` Flat-State AST Lowering Contract

A function annotated with `#[sentinelproc] async fn run()` is transformed at compile time into a flat, position-independent state machine backed directly by the process's `Frame` (`HALOS-MEMORY §4.6`, `EXEC-MODEL §5.3`).

### 3.1 Binary `Frame` Layout

| Byte Offset | Size | Field | Description |
|---|---|---|---|
| `0..4` | 4 | `FrameHeader.state` (`u32` LE) | Current suspension state discriminant (`0` = initial, `1..=M` = resume points, `0xFFFF_FFFF` = completed). |
| `4..8` | 4 | `FrameHeader.size` (`u32` LE) | Full frame size (`root_frame_size`), statically bounded at compile time. |
| `8..16` | 8 | `FrameHeader.poll_entry` (`u64` LE) | Entry point of the native poll/resume thunk (opaque to the VM). |
| `16 .. 16 + 8*K` | `8 * K` | Hoisted locals `slot[0..K]` (`i64` LE) | Every local variable declared in the `#[sentinelproc]` body. |

Formula:
```text
root_frame_size = 16 + (frame_slots * 8)
```

Because **all** live state across suspension points resides in `FrameHeader.state` and `slot[0..K]`, the VM operand stack is always empty at every suspension point (`YieldSuspend`), and the flat `frame_bytes` buffer can be serialized, paused, or migrated across VM instances with zero pointer fix-up.

### 3.2 State-Machine Splitting

1. The AST transformer collects all local variables in the `#[sentinelproc]` body and assigns each a deterministic frame slot index `0..K`. Every read/write of those variables lowers to `LoadFrameSlot(slot)` / `StoreFrameSlot(slot)`.
2. Every `await yield_state();` statement is assigned a monotonically increasing resume state ID `s` in `1..=M`.
3. At `entry_pc`, `halos-runec` emits a flat state-dispatch table:
   - `GetFrameState`
   - `if state == 0 -> jump L_state_0`
   - `if state == 1 -> jump L_state_1`
   - ...
   - `if state == M -> jump L_state_M`
   - `default -> PushInt(0); Halt`
4. At each `await yield_state();` with ID `s`:
   - Emit `YieldSuspend(s)` (writes `s` to `frame_bytes[0..4]` and returns `SentinelProcStatus::Pending { next_state: s }`).
   - Bind resume label `L_state_s` immediately after `YieldSuspend(s)`.
5. On `return expr;` (or implicit fall-through), emit `SetFrameState(0xFFFF_FFFF)` followed by `Halt`, returning `SentinelProcStatus::Completed(val)`.

---

## 4. Mandatory Compile-Time Static Checks

1. **`invoke!` CSpace Slot Bounds Check (`CompileError::CSpaceSlotOutOfBounds`):**
   - The `slot` argument to `invoke!(slot, selector, ...)` MUST be a compile-time integer constant (literal or `const`).
   - Compilation fails if `slot < 0` or `slot >= MAX_CSPACE_SLOTS` (`64`).
   - Rust host callers get the identical static guarantee via `halos_rune_host::invoke!` (`const { assert!(slot < MAX_CSPACE_SLOTS as u32, ...) }`).
2. **Recursion Prohibition in `#[sentinelproc]` (`CompileError::RecursionForbidden`):**
   - `halos-runec` builds the static call graph of every function reachable from a `#[sentinelproc]` entry point and rejects any direct or indirect cycle (including self-recursion of `run()`).
   - Stackless frames have statically bounded `root_frame_size`; unbounded recursion cannot be flattened.
3. **Exhaustive 4-Function Audit Surface (`CompileError::UnknownFunction`):**
   - Any call to an undeclared or disallowed native symbol (e.g., `open_file`, `syscall_raw`, `spawn_thread`) is rejected at compile time.

---

## 5. Canonical `HRNEUNIT` Binary Format

All multi-byte integers are **little-endian**. There is no implicit padding and no trailing garbage is permitted.

### 5.1 64-Byte Header

| Offset | Size | Field | Constraints |
|---|---|---|---|
| `0..8` | 8 | `magic` | Exact ASCII bytes `b"HRNEUNIT"`. |
| `8..10` | 2 | `version` | Must equal `1` (`UNIT_VERSION`). |
| `10..11` | 1 | `kind` | `1` = `Policy`, `2` = `SentinelProcStackless`, `3` = `Stackful`. |
| `11..12` | 1 | `flags` | Reserved; must equal `0`. |
| `12..16` | 4 | `root_frame_size` | For `SentinelProcStackless`, must satisfy `>= 16 + frame_slots * 8`. |
| `16..18` | 2 | `frame_slots` | Number of hoisted `i64` frame slots. |
| `18..20` | 2 | `global_slots` | Persistent policy global slots (`<= MAX_GLOBALS = 64`). |
| `20..24` | 4 | `entry_pc` | Entry instruction index (`< code_len / 8`). |
| `24..28` | 4 | `code_len` | Byte length of code section (`> 0`, multiple of `8`). |
| `28..32` | 4 | `const_count` | Number of `i64` entries in the constant pool. |
| `32..64` | 32 | `unit_blake3` | `BLAKE3(header[0..32] || body[64..end])`, verified in constant time. |

### 5.2 Body Sections

1. **Constant Pool (`64 .. 64 + const_count * 8`):** `const_count` little-endian `i64` values.
2. **Instruction Stream (`64 + const_count * 8 .. end`):** `code_len / 8` fixed-width 8-byte instructions `[opcode: u8, aux: u8, arg16: u16 LE, arg32: u32 LE]`.

`Unit::parse` performs overflow-checked size validation, constant-time BLAKE3 verification, and upfront decode validation of every instruction before returning a zero-copy `UnitView<'_>`.
