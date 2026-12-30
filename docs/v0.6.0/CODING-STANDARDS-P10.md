# CODING-STANDARDS-P10 — NASA/JPL *Power of Ten* Rules for HALOS Rust & Microkernel TCB (`HALOS-P10`)

**Version:** 0.6.0 (Normative)  
**Status:** Mandatory across all Ring-0 (`src/`), pure/runtime library (`crates/*`), Ring-3 daemon/actor (`services/*`, `apps/*`), bootloader (`boot/*`), and host compiler/supply-chain (`tools/*`) Rust sources on `dev/v0.6.0-staging` and `main`.  
**Companion Specifications:**
- `ENGINEERING-WORKFLOW.md` (Anti-Shortcut Gates, `audit_tcb.sh --release`, Cold-Context Carbon Audits)
- `BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md` (Pinned `nightly-2026-12-05` Toolchain & Literal Zero-External-Crate Lockfile Gate)
- `HALOS-MEMORY-SPEC-v0_6_0.md` & `ADR-0001-frame-and-arena-ordering.md` (`OwnedPhysFrame`, `OnceInit`, `ClaimOnceStatic`, Out-of-Band Bitmap `ArenaRecycler`)

---

## 0. Mandate & Design Philosophy

Gerard J. Holzmann's NASA/JPL *Power of Ten* rules (*IEEE Computer*, June 2006) establish ten verifiable coding constraints for mission-critical flight software where post-deployment failure is unacceptable and static analyzability is non-negotiable.

**`HALOS-P10`** adapts all ten JPL rules natively to **Rust Edition 2024** and HALOS's pure slot-capability microkernel architecture. Every rule in this specification is enforced **mechanically** at compile time (`Cargo.toml` `[lints]`, repo-root `clippy.toml`, `rustc`) and in CI (`scripts/audit_tcb.sh --release` and `scripts/verify_halos_env.sh`) — never left to informal code-review discretion.

---

## 1. The Ten `HALOS-P10` Rules (`P10-R1` .. `P10-R10`)

### `P10-R1` — Simple Control Flow & Acyclic Call Graphs (Zero Recursion)
1. **Direct and mutual recursion are strictly forbidden** across Ring-0 `src/`, all Ring-0 & Ring-3 crates in `crates/*`, `services/*`, `apps/*`, and `boot/*` (`unconditional_recursion = "forbid"` in `[lints.rust]` + whole-binary ELF `.text` Tarjan SCC cycle verification in `scripts/audit_tcb.sh --release`).
2. **Zero Indirect Function Calls in Ring-0 Logic:** Non-test Ring-0 Rust code (`halos` and Ring-0 `halos-*` crates) MUST NOT dispatch runtime logic through dynamic trait objects (`&dyn Trait`) or function-pointer tables (`callq *%reg` / `callq *(...)`). The sole permitted indirect call sites in the Ring-0 kernel ELF are:
   - Explicit per-CPU stack-reset assembly trampolines (`_halos_enter_scheduler_loop`, `_halos_jump_to_scheduler_loop`), which reset `%rsp` to `PerCpu.kernel_rsp` top before invoking `scheduler_loop_entry`, and
   - `core::fmt::*` formatting routines invoked solely on cold boot diagnostics and fatal panic paths (never on hot syscall/IPC/ISR paths), bounded conservatively in the static stack analyzer (§3).
3. Recursive host-only AST parsers in offline build tools (`tools/halos-runec`, `tools/mkinitrd`) MUST enforce an explicit nesting depth cap (`MAX_EXPR_DEPTH` / `MAX_STMT_DEPTH`) returning a typed `CompileError` before host stack exhaustion.

### `P10-R2` — Statically Bounded Loops
1. **Every non-daemon loop MUST have a statically provable finite upper bound** (`for _ in 0..MAX_*`, slice/fixed-array iterator, or `while` loop guarded by a monotonically decreasing fuel/iteration counter such as `THRE_POLL_LIMIT`, `QI_WAIT_MAX_SPINS`, `CASE_A_MAX_SLICES`, or `MAX_DRAIN_BATCHES` that terminates deterministically with a typed error or fail-closed transition when exhausted).
2. **Hardware MMIO/Register Readiness Loops:** Unbounded `while (mmio.read() & READY) == 0 {}` loops are **forbidden** across Ring 0 and Ring 3. Every hardware handshake (UART LSR, LAPIC ICR delivery, IOMMU `GSTS`/`QI`/`COMPLETION_WAIT`, PCI FLR) MUST bound iterations by an explicit constant and fail closed on timeout; Ring-3 VirtIO drivers MUST multiplex completions strictly via `OpSelector::EndpointWait` (`0` `spin_loop()` busy-waits).
3. **Sole Permitted Unbounded `loop { ... }` Sites:** Top-level permanent diverging (`-> !`) lifecycle entry points:
   - Ring-0 `scheduler_loop_entry`, `ap_idle_loop` / permanent `sti; hlt` idle loops, and `cli; hlt` fatal halt loops (`fail_boot`, `fatal_halt`);
   - Ring-3 daemon/actor top-level `EndpointWait` / `PollPark` event loops (`fn *_main(...) -> !` / `pub(crate) fn run(...) -> !`).
   Every inner drain, retry, or mailbox loop nested *inside* a daemon event loop MUST carry an explicit static iteration bound (or terminate on bounded kernel ring/queue capacity).

### `P10-R3` — Zero Post-Initialization Dynamic Heap Allocation (`No alloc`)
1. **`extern crate alloc` is strictly banned (`0` occurrences)** across Ring-0 `src/`, all `crates/*`, all `services/*`, all `apps/*`, and `boot/*`. (`tools/*` are offline host CLI compilers/verifiers running on the build host and are never linked into Ring 0 or Ring 3.)
2. **Static `.bss` & Fixed-Budget Arena Ownership:**
   - **Ring 0:** Uses compile-time-sized `.bss` structures (`OnceInit<T>`, `PerCpu`, `ProcessTable`, `EndpointTable`, `DomainTable`) plus boot-carved physical frame arrays (`[halos_kmem::FrameMeta; N]`, linear `OwnedPhysFrame`).
   - **Ring 3:** Uses `.bss` singletons (`ClaimOnceStatic<T>`) and fixed-budget startup `ProcessArena` / out-of-band `u64`-bitmap `ArenaRecycler` (`ADR-0001 §4`).
3. **`core::mem::forget` is banned** (`clippy::mem_forget = "deny"`): linear RAII handles (`OwnedPhysFrame`, `StagingRoot`, `PublishedRoot`, `OwnedDeviceGrant`, `OwnedTraceSession`) MUST never bypass Drop/disarm accounting.

### `P10-R4` — Bounded Function Size (`<= 100` Lines via `clippy.toml`)
1. Every function across the workspace (including `src/`, `crates/*`, `services/*`, `apps/*`, `boot/*`, and `tools/*`) MUST stay within **`too-many-lines-threshold = 100`** (Clippy's non-comment, non-blank logical line metric configured in repo-root `clippy.toml` and enforced via `clippy::pedantic = "deny"`).
2. Monolithic `match` dispatchers (`dispatch_syscall_smp`, `handle_cap_invoke`, `Vm::exec_opcode`, `SystemBootManifest::validate`, `qual_runner_main`) MUST be decomposed into cohesive, single-responsibility helper functions — which simultaneously prevents LLVM from merging disjoint match-arm stack locals into oversized stack frames (§3).

### `P10-R5` — Unconditional Release-Active Invariants (Ban Non-Test `debug_assert!` & `unwrap`/`expect`)
1. **Zero Non-Test `debug_assert!`:** `debug_assert!`, `debug_assert_eq!`, `debug_assert_ne!`, and `#[cfg(debug_assertions)]` invariant/bounds checks are **strictly banned (`0` occurrences)** in all non-test Rust code across `src/`, `crates/*`, `services/*`, `apps/*`, `boot/*`, and `tools/*`. Debug and `--release` binaries MUST enforce the exact same runtime invariants: either return a typed `Result<T, E>` / `Option<T>` or enforce internal structural preconditions via unconditional `assert!` / `assert_eq!` / `assert_ne!`.
2. **Zero Non-Test `.unwrap()` / `.expect(...)`:** `clippy::unwrap_used = "deny"` and `clippy::expect_used = "deny"` are enforced across all production/library/tool targets. Fallible operations MUST propagate typed errors (`?`), match explicitly, or — at architectural boot/daemon boundaries where failure is unrecoverable — invoke an explicit diverging fail-closed primitive (`fail_boot()`, `trap_invalid_poll()`, or an unconditional `assert!(cond, "...")` documenting the invariant). Unit/integration tests (`#[cfg(test)]`, `tests/*.rs`, and `src/kernel_tests.rs`) are scoped cleanly via `allow-unwrap-in-tests = true` and `allow-expect-in-tests = true` in repo-root `clippy.toml`.
3. **Zero Unfinished Placeholders or Debug Macros:** `todo!()`, `unimplemented!()`, and `dbg!()` are banned workspace-wide (`clippy::todo = "deny"`, `clippy::unimplemented = "deny"`, `clippy::dbg_macro = "deny"`).

### `P10-R6` — Minimal Lexical Scope, Zero `static mut` References, & In-Place `.bss` Initialization
1. Variables and mutable borrows MUST be declared at the narrowest scope possible.
2. **`static_mut_refs = "forbid"`:** Taking shared or mutable Rust references to `static mut` items is forbidden across the entire workspace. Shared or per-core static state MUST use `OnceInit<T>`, `ClaimOnceStatic<T>`, `IrqSpinLock<T>`, atomic primitives, or `Sync` `UnsafeCell<T>` wrappers with documented single-owner/IRQ-masked invariants.
3. **Direct `static` Initialization & Parameterized `const EMPTY` Over Stack-Returning `const fn new() -> Self` (`QA-035`):** Multi-kilobyte `.bss`-resident tables MUST NEVER expose callable `pub const fn new() -> Self` constructors that create oversized unoptimized MIR return slots (`clippy::large_unopt_stack_frames`):
   - **Module-private `.bss` singletons (`> 16 KiB`, e.g., `GlobalIommuState`, `PciDeviceRegistry`, `IoQueueTable`, `ReplyBackpressureQueue`):** Initialize fields directly inside their `static` item definition (making by-value runtime stack instantiation impossible and keeping `clippy::large_stack_arrays = "deny"` active at `16,384` B across Ring 0, `crates/*`, and Ring 3).
   - **Cross-crate encapsulated `#![no_std]` tables (`> 16 KiB`, e.g., `ProcessTable<Mem, Ctx>`, `EndpointTable<const CAP: usize = MAX_ENDPOINTS>`, `KernelRuntime<Mem, Ctx>`):** Expose `pub const EMPTY: Self` (plus in-place `&mut self` reset/init methods) on the const/type-parameterized table so `static` `.bss` roots compose across crate boundaries while unit/Miri tests can instantiate compact capacities (`EndpointTable::<8>::EMPTY`).

### `P10-R7` — Mandatory Return-Value & Linear-Handle Verification
1. `unused_must_use = "forbid"` (`[lints.rust]`) and **`clippy::let_underscore_must_use = "deny"`** (`[lints.clippy]`) are enforced workspace-wide.
2. Silently discarding a `Result`, `SyscallStatus`, or `#[must_use]` value via `let _ = expr;` is **forbidden**. Every fallible call MUST either propagate/handle its error or, in the rare case where best-effort non-blocking IPC notification delivery to a potentially restarting peer is intentionally ignored, use an explicit boolean check or `drop(expr)` with an inline rationale comment.

### `P10-R8` — Restricted Macros, Checked `cfg` Gates, & Release Feature Hygiene
1. Procedural macros are prohibited outside the zero-external-crate workspace macro crate `crates/halos-rt-macros` (`#[derive(PodContinuation)]`). Declarative `macro_rules!` are restricted to `.note.halos` ELF descriptors, safe entry shims (`halos_entry_*`), and serial logging.
2. `unexpected_cfgs = "deny"` is enforced across every manifest (declaring only sanctioned `check-cfg` values such as `cfg(loom)` in `halos-kmem`).
3. `fault-injection` and `insecure-ci-test-signing-key` MUST NEVER appear in `default` features and MUST produce zero symbols or raw marker bytes in `--release` production artifacts (`scripts/audit_tcb.sh --release`).

### `P10-R9` — `#![forbid(unsafe_code)]` Default, Single-Op Documented `unsafe`, & Strict Provenance
1. **Default `#![forbid(unsafe_code)]`:** Enforced at line 1 of **all 14 pure crates** under `crates/*` (every crate except `halos-kmem` and `halos-rt`), **all** host tools under `tools/*`, and **all** Ring-3 VirtIO driver engines (`services/virtio-*/src/driver.rs`, paired with `<= 30`-line `unsafe`-free `src/main.rs` shims).
2. **Audited `unsafe` Seams (`src/`, `crates/halos-kmem`, `crates/halos-rt`, `boot/halos-uefi-loader`):**
   - `#![forbid(unsafe_op_in_unsafe_fn)]` (`unsafe_op_in_unsafe_fn = "forbid"`): `unsafe fn` bodies are treated as safe contexts requiring explicit inner `unsafe { ... }` blocks.
   - **`clippy::undocumented_unsafe_blocks = "deny"`:** Every `unsafe { ... }` block and `unsafe impl` MUST be immediately preceded by a `// SAFETY:` comment stating the exact concrete precondition satisfied at that site.
   - **`clippy::multiple_unsafe_ops_per_block = "deny"`:** Every `unsafe { ... }` block MUST contain **at most ONE unsafe operation**, isolating every raw pointer dereference, `asm!`, MSR/port access, or `UnsafeCell` dereference to its own individually justified line.
3. **Strict Pointer Provenance & Zero `transmute`:**
   - `core::mem::transmute` is banned across `src/` and `crates/*/src/` (`clippy::transmute_ptr_to_ptr = "deny"` + mechanical AST/token gate in `audit_tcb.sh`).
   - Raw pointer casts MUST preserve provenance explicitly (`ptr_as_ptr = "deny"`, `ptr_cast_constness = "deny"`, `ref_as_ptr = "deny"`, `borrow_as_ptr = "deny"`, using `.cast::<U>()`, `.cast_mut()`, `&raw const`, `&raw mut`, and `core::ptr::with_exposed_provenance_mut`), verified under `MIRIFLAGS="-Zmiri-strict-provenance"`.

### `P10-R10` — Zero Warnings, Centralized `[lints]`, Zero Ad-Hoc `#[allow(...)]`, & Static `<= 16 KiB` Ring-0 Stack Proof
1. Every crate, service, app, bootloader, and tool compiles with **`-D warnings`**, **`clippy::all = "deny"`**, **`clippy::pedantic = "deny"`**, and the mandatory **`HALOS-P10` `clippy::restriction` safety suite** (§2).
2. **Complete Ban on Ad-Hoc Per-File / Per-Item Lint Suppressions:**
   - **`#[allow(...)]`, `#![allow(...)]`, `#[expect(...)]`, and `#![expect(...)]` attributes are strictly banned (`0` occurrences)** across all Rust source files in `src/`, `crates/*`, `services/*`, `apps/*`, `boot/*`, and `tools/*`.
   - All lint policy lives **exclusively** in `Cargo.toml` `[lints]` tables and the single repository-root `clippy.toml` (§2).
3. Every release Ring-0 kernel build MUST pass static call-graph acyclicity and **`-Z emit-stack-sizes` (`<= 16,384` B)** worst-case stack-depth verification (§3).

---

## 2. Canonical Mechanical Configuration (`clippy.toml` & `Cargo.toml` `[lints]`)

### 2.1 Single Authoritative Repository-Root `clippy.toml`

Because Cargo/Clippy discovers `clippy.toml` by walking upward from each crate's `CARGO_MANIFEST_DIR`, **one single `/clippy.toml` at the repository root** governs root `./Cargo.toml`, `crates/Cargo.toml`, `services/*/Cargo.toml`, `apps/*/Cargo.toml`, `boot/*/Cargo.toml`, and `tools/*/Cargo.toml` (do **not** scatter duplicate `clippy.toml` files into subdirectories):

```toml
# HALOS v0.6.0 Normative HALOS-P10 Clippy Configuration (`docs/v0.6.0/CODING-STANDARDS-P10.md`)
too-many-lines-threshold = 100
allow-unwrap-in-tests = true
allow-expect-in-tests = true
# `#![no_std]` zero-`alloc` sum types (`P10-R3` forbids `Box<T>`); passing large types
# by value remains `DENY` via `clippy::large_types_passed_by_value`, and Ring-0 stack
# frames are bounded <= 16 KiB via `-Z emit-stack-sizes` (§3).
enum-variant-size-threshold = 16384
# Permits linear rollback tuples such as `Result<AddressSpace<R2>, (MemError, AddressSpace<R>)>` (~624 B)
# without heap boxing while rejecting multi-KiB `Err` payloads.
large-error-threshold = 1024
```

### 2.2 Canonical `[lints]` Table Across All Shipped `Cargo.toml` Manifests

The following exact lint table MUST be configured centrally in:
- Root `./Cargo.toml` (`[lints.rust]` & `[lints.clippy]`),
- `crates/Cargo.toml` (`[workspace.lints.rust]` & `[workspace.lints.clippy]`, with `[lints] workspace = true` in all 16 `crates/*/Cargo.toml` manifests), and
- Every standalone manifest in `services/*/Cargo.toml`, `apps/*/Cargo.toml`, `boot/*/Cargo.toml`, and `tools/*/Cargo.toml`:

```toml
[lints.rust]
unsafe_op_in_unsafe_fn = "forbid"
unconditional_recursion = "forbid"
unused_must_use = "forbid"
static_mut_refs = "forbid"
non_ascii_idents = "forbid"
unexpected_cfgs = { level = "deny", check-cfg = ['cfg(loom)'] }

[lints.clippy]
all = { level = "deny", priority = -1 }
pedantic = { level = "deny", priority = -1 }

# Strictly 3 purely cosmetic prose/annotation pedantic adjustments (centralized ONLY;
# all numeric cast, pointer cast, control-flow, and `too_many_lines` pedantic lints remain DENY):
must_use_candidate = "allow"
missing_errors_doc = "allow"
missing_panics_doc = "allow"

# HALOS-P10 high-assurance clippy::restriction & strict-provenance safety lints:
undocumented_unsafe_blocks = "deny"
multiple_unsafe_ops_per_block = "deny"
let_underscore_must_use = "deny"
mem_forget = "deny"
dbg_macro = "deny"
todo = "deny"
unimplemented = "deny"
unwrap_used = "deny"
expect_used = "deny"
ptr_as_ptr = "deny"
ptr_cast_constness = "deny"
ref_as_ptr = "deny"
borrow_as_ptr = "deny"
transmute_ptr_to_ptr = "deny"
```

> [!IMPORTANT]
> **Crate-Root Attribute Alignment (`E0453` Prevention):** Because `[lints.rust]` sets `unsafe_op_in_unsafe_fn = "forbid"`, `crates/halos-kmem/src/lib.rs` and `crates/halos-rt/src/lib.rs` MUST use `#![forbid(unsafe_op_in_unsafe_fn)]` (never `#![deny(unsafe_op_in_unsafe_fn)]`, which `rustc` rejects with `E0453` under `-F unsafe-op-in-unsafe-fn`), while all 14 pure `crates/*/src/lib.rs`, `tools/*/src/{lib,main}.rs`, and `services/virtio-*/src/driver.rs` retain `#![forbid(unsafe_code)]` at line 1.

---

## 3. Static Acyclic Call-Graph & `-Z emit-stack-sizes` (`<= 16 KiB`) Ring-0 Verification

Even though HALOS maps guard-bounded 64 KiB / 128 KiB supervisor stacks in `KERNEL_STACK_WINDOW_BASE` (`PML4[416]`) as defense-in-depth, **`HALOS-P10` bounds every Ring-0 execution path to a strict `16,384`-byte (`16 KiB`) static stack budget**.

### 3.1 Build Contract for Stack-Size Emission

1. Build the release Ring-0 kernel (`--target x86_64-halos.json --release --features require-signed-boot -Z build-std=core,compiler_builtins -Z build-std-features=compiler-builtins-mem`) with **`-Z emit-stack-sizes`** included in `RUSTFLAGS` and **without** `-C strip=debuginfo` on the stack-audited ELF so both `.symtab` and `.stack_sizes` (`SHT_PROGBITS`) remain intact. (For `verify_reproducible_build.sh`, `-C strip=debuginfo` may continue to be used on the stripped reproducible release image, or `audit_tcb.sh --release` audits the unstripped release ELF produced prior to stripping.)
2. Extract `.stack_sizes` and `.text` disassembly using the pinned Rust toolchain's bundled LLVM binutils (`"$(rustc --print sysroot)/lib/rustlib/${HOST_TRIPLE}/bin/{llvm-readobj,llvm-objdump,llvm-nm}"` — zero external host packages required).

### 3.2 Four Mandatory Static Proofs in `scripts/audit_tcb.sh --release`

`scripts/audit_tcb.sh --release` MUST parse `llvm-readobj --stack-sizes` and `llvm-objdump -d --no-show-raw-insn` over the release Ring-0 kernel ELF and fail closed (`exit 1`) if ANY of the following four invariants fails:

1. **Completeness & Zero Dynamic `alloca` (`S1`):**
   - `.stack_sizes` MUST be non-empty (`>= 100` entries), and **100% of non-assembly Rust `STT_FUNC` symbols in `.text`** (`size > 0`) MUST have a resolved finite `.stack_sizes` record.
   - Hand-written `global_asm!` entry/exit/ISR stubs (`_pvh_start32`, `_pvh_start64_low`, `_pvh_start64`, `_uefi_start64` if present, `_halos_syscall_entry`, `_halos_idt_common`, `_halos_trap_exit`, `_halos_isr_*`, `_halos_irq_stub_*`, `_halos_spurious_irq_entry`, `_halos_enter_scheduler_loop`, `_halos_jump_to_scheduler_loop`) are assigned a conservative fixed frame weight of **`256` bytes** (covering hardware exception push + `176`-byte `TrapFrame` + alignment).
2. **Whole-Kernel Call-Graph Acyclicity (`S2` — Zero Recursion):**
   - Build directed graph $G = (V, E)$ across all `.text` functions:
     - Every direct `call` / `callq` instruction targeting symbol `v` from function `u` (including `v == u` self-call!) adds a **call edge** `u -> v`.
     - Every cross-function `jmp` / `jmpq` targeting symbol `v != u` adds a **tail-call edge** `u => v`. (Intra-function `jmp` / conditional `jcc` targeting offsets within `u`, including offset `+0x0` of `u`, are local loop branches and do not push return addresses.)
     - Explicit stack-reset trampolines (`_halos_enter_scheduler_loop`, `_halos_jump_to_scheduler_loop`) overwrite `%rsp` with `PerCpu.kernel_rsp` top before jumping to `scheduler_loop_entry`; they are modeled as **fresh stack roots** (`scheduler_loop_entry`) rather than additive stack callees of the faulting trap path (while still checking `scheduler_loop_entry` itself for cycles!).
   - Run Tarjan's Strongly Connected Components algorithm over $E_{\text{call}} \cup E_{\text{tail}}$: **any cycle (`|SCC| > 1` or self-call `u -> u`) fails CI immediately**.
3. **Indirect-Call Confinement (`S3`):**
   - Scan every `callq *...` / `jmpq *...` instruction in `.text`:
     - Intra-function compiler `match` jump-table `jmpq *...` branches are permitted (verified by absence of indirect `callq *`).
     - Indirect `callq *...` instructions are **strictly forbidden** inside any `halos::*` or `halos_*::*` Rust function; they are permitted **solely** in (a) the two stack-reset assembly trampolines (`_halos_enter_scheduler_loop`, `_halos_jump_to_scheduler_loop`) and (b) `core::fmt::*` (`Formatter` / `core::fmt::write`).
     - To prevent `core::fmt::write` indirect callbacks from under-counting stack usage, compute `FMT_CALLBACK_MAX = max_{f in Display::fmt / Debug::fmt / Write::write_str symbols in .text} depth(f)` and add `FMT_CALLBACK_MAX` onto every `core::fmt::*` node containing an indirect `callq *`.
4. **Worst-Case Cumulative Entry-Point Stack Budget `<= 16,384` Bytes (`S4`):**
   - Compute worst-case stack depth over the acyclic DAG:
     $$\text{depth}(u) = \max\Big(\text{frame}(u) + \max_{(u \to v) \in E_{\text{call}}} \text{depth}(v),\; \max_{(u \Rightarrow w) \in E_{\text{tail}}} \max(\text{frame}(u), \text{depth}(w))\Big)$$
   - Verify **`depth(root) <= 16,384` bytes (`16 KiB`)** across **every** Ring-0 entry root (with **zero exemptions** for boot, SMP bring-up, traps, or panic paths), plus **`depth(u) <= 16,384` bytes across every connected component root in `.text`**:
     - `pvh_rust_entry` (`<= 16,384` B),
     - `uefi_rust_entry` (`<= 16,384` B — mandatory required root alongside `pvh_rust_entry`, `QA-036 §3`),
     - `ap_rust_entry` (`<= 16,384` B),
     - `halos_trap_entry` (`256 + depth(halos_trap_entry) <= 16,384` B, i.e. `depth(halos_trap_entry) <= 16,128` B including hardware interrupt / `SYSCALL` `TrapFrame`),
     - `scheduler_loop_entry` (`<= 16,384` B), and
     - `rust_begin_unwind` / `panic` (`<= 16,384` B).
   - Print a summary table of the top-5 deepest Ring-0 call chains and their exact byte budgets in `audit_tcb.sh --release`.

---

## 4. Summary Checklist of Mechanical `scripts/audit_tcb.sh` & `verify_halos_env.sh` Gates

| Rule | Mechanical Gate | Enforced By |
| :---: | :--- | :--- |
| **`P10-R1`** | `unconditional_recursion = "forbid"` + ELF `.text` Tarjan SCC `cycles == 0` + 0 `halos*` indirect `callq *` | `[lints.rust]` + `audit_tcb.sh --release` |
| **`P10-R2`** | Bounded hardware/IPC loops; `0` `syscall_yield` & `0` `spin_loop` in reactive services/drivers | Code review + `audit_tcb.sh` |
| **`P10-R3`** | `0` `extern crate alloc` in `src/`, `crates/`, `services/`, `apps/`, `boot/`; `mem_forget = "deny"` | `audit_tcb.sh` + `[lints.clippy]` |
| **`P10-R4`** | `too-many-lines-threshold = 100` across all crates, services, apps, boot, and tools | Repo-root `clippy.toml` + `verify_halos_env.sh` |
| **`P10-R5`** | `0` non-test `debug_assert*!` / `#[cfg(debug_assertions)]` guards; `unwrap_used`/`expect_used`/`todo`/`unimplemented`/`dbg_macro = "deny"` | `audit_tcb.sh` + `[lints.clippy]` + `clippy.toml` |
| **`P10-R6`** | `static_mut_refs = "forbid"`; associated `const EMPTY` for `.bss` tables | `[lints.rust]` + `verify_halos_env.sh` |
| **`P10-R7`** | `unused_must_use = "forbid"` + `let_underscore_must_use = "deny"` | `[lints.rust]` + `[lints.clippy]` |
| **`P10-R8`** | `unexpected_cfgs = "deny"`; `0` default/release `fault-injection` or `insecure-ci-test-signing-key` markers | `[lints.rust]` + `audit_tcb.sh --release` |
| **`P10-R9`** | `#![forbid(unsafe_code)]` on pure crates/tools/drivers; `unsafe_op_in_unsafe_fn = "forbid"`; `undocumented_unsafe_blocks` + `multiple_unsafe_ops_per_block` + strict-provenance pointer lints `= "deny"`; `0` `transmute` | `audit_tcb.sh` + `[lints]` + Miri |
| **`P10-R10`** | `0` `#[allow(...)]` / `#![allow(...)]` / `#[expect(...)]` / `#![expect(...)]` attributes repo-wide; central `[lints]` in every manifest; Ring-0 `-Z emit-stack-sizes` worst-case stack `<= 16,384` B | `audit_tcb.sh --release` + `verify_halos_env.sh` |
