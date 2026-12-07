# EXEC-MODEL-SPEC

## The HALOS Execution Model: Orthogonal `ProgramAbi`, Option B $O(\text{cores})$ Stackless Polling, Two-Tier IPC, and the Transactional `halos-rune-vm` Substrate

**Version:** 0.6.0  
**Status:** Normative Specification  
**Supersedes:** `EXEC-MODEL-SPEC-v0_5_0.md`  
**Depends on:** `HALOS-DESIGN-OVERVIEW-v0_6_0.md`, `HALOS-MEMORY-SPEC-v0_6_0.md`, `SENTINEL-SPEC-v0_6_0.md`, `SENTINELPROC-CONTRACT-v0_6_0.md`, `IOMMU-IO-SPEC-v0_6_0.md`, `BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md`, `HTRACE-SPEC-v0_6_0.md`, `VFS-SPEC-v0_6_0.md`, `ADR-0001-frame-and-arena-ordering.md`.  
**Audience:** Toolchain, kernel, runtime (`halos-rt`), VM (`halos-rune-vm`, `halos-runec`), and service engineers.

---

## 0. Summary of Normative Changes in v0.6.0

1. **Orthogonal `ProgramAbi` (`RuntimeSubstrate` × `ExecFlavour`):** Replaces the asymmetric three-arm v0.5.0 `ProgramAbi` (which forced native Rust stackful services to spoof `HalosRune(RuneMode::Stackful)`) with an orthogonal product giving native Rust services a first-class `HalosNative + Stackful` ABI (§2).
2. **Kernel-Authoritative `exec::FrameMeta`:** Moves continuation metadata (`schema_hash`, `frame_bytes`, `resume_state`, `arena_bump_off`, `poll_entry`, `frame_va`) out of Ring-3 writable `HEAP` into Ring-0 `ProcessMemory`, eliminating `FrameHeader` tampering and `size` ping-ponging (§4.2).
3. **Returning `poll_step` ABI & Option B $O(\text{cores})$ `CorePollStack`:** Replaces diverging `-> !` stackless entry points and per-process 16 KiB poll stacks with a returning `poll_step(ctx, state, input) -> PollDisposition` executing on a per-CPU `CorePollStack` (`PML4[255]`, `CORE_POLL_STACK_VA`). Poll steps are non-preemptible across untrusted domains, bounded by a LAPIC poll-budget watchdog (`FaultKind::PollTimeout`), and unwind via `OpSelector::PollPark` into `ProcessSlotState::QuiescentAwait` with hardware `PTE.D` scrub + `PML4[255]` unmap + `INVPCID` (§4.3–§4.5).
4. **`QuiescentAwait`-Only `CaptureFrame` & Strict Flat `PodContinuation` Rule:** Restricts `OpSelector::CaptureFrame` exclusively to `ProcessSlotState::QuiescentAwait` (rejecting `Suspended`, `Running`, and `Faulted`), verifies `PodContinuation::SCHEMA_HASH` on rehydration, preserves `arena_bump_off` across intra-epoch polls, and retires `FrameRef` under an unambiguous flat-continuation cross-epoch rehydration rule (§4.6, §7).
5. **Blocking Multi-Endpoint `EndpointWait` & Authenticated `RecvMeta`:** Eliminates `Reactor` `syscall_yield()` busy-spin loops via kernel-parked `OpSelector::EndpointWait` readiness bitsets and stamps unforgeable `(sender_pid, sender_domain, sender_epoch, tag, len)` metadata on every `EndpointRecv` (§3.2, §3.3).
6. **Normative Two-Tier IPC:** Specifies clean `512 B` Tier-A inline IPC (with out-of-band register metadata so zero payload bytes are stolen) alongside `>512 B ..= 64 KiB` Tier-B frame-backed bulk IPC owned by RAII `OwnedIpcPayload` and copied via `PHYS_MAP_BASE` (§3.4).
7. **Clean-Room Transactional `halos-rune-vm` (`HRNEUNIT` v2):** Retires all vendored Runestick and `rune-alloc` prose. Standardizes HALOS's clean-room `#![forbid(unsafe_code)]` `halos-rune-vm` with atomic `StepEffects` commit/rollback, `HRNEUNIT` v2 `init_globals`, `UnitKind::TraceProbe`, `await ipc_recv(slot)`, and typed `(i64, u32)` `invoke!` returns (§5).

---

## 1. Process Lifecycle & Unified `ProcessSlotState` Machine

Every process in HALOS is a single-threaded isolated actor occupying one generational slot in the kernel's `ProcessTable` (`HALOS-MEMORY-SPEC-v0_6_0.md §2, §7`):

```mermaid
stateDiagram-v2
    [*] --> Empty
    Empty --> ShellReserved : CreateProcess
    ShellReserved --> Constructed : ConstructAddressSpace (StagingRoot.publish)
    ShellReserved --> Empty : DestroyProcess
    Constructed --> Runnable : ActivateProcess
    Runnable --> Running : Scheduler Dispatch (StackfulPreemptible | StacklessPolling)
    Running --> Runnable : Stackful Time-Slice Preempt / Yield
    Running --> QuiescentAwait : Stackless OpSelector::PollPark (Scrub + Unmap PML4[255])
    QuiescentAwait --> Runnable : Awaited Endpoint Ready
    Running --> ParkedRecv : Stackful EndpointRecv(Blocking)
    ParkedRecv --> Runnable : Message Delivered via PHYS_MAP_BASE
    Running --> ParkedWaitSet : Stackful EndpointWait
    ParkedWaitSet --> Runnable : Endpoint Ready or Timeout
    Runnable --> Suspended : SuspendProcess
    QuiescentAwait --> Suspended : SuspendProcess (was_quiescent = true)
    Suspended --> Runnable : ActivateProcess / Resume
    Running --> Faulted : Exception / PollTimeout / DmaViolation (Drops LiveProcBody!)
    Running --> Exited : OpSelector::ProcessExit (Drops LiveProcBody!)
    Faulted --> Empty : DestroyProcess (next_epoch = epoch + 1)
    Exited --> Empty : DestroyProcess (next_epoch = epoch + 1)
```

```rust
pub enum SlotRole {
    SupervisorCore, // Faults route directly to CoreRecovery; NEVER enqueued on worker KernelEventQueue
    Worker,
}

pub enum RunningMode {
    StackfulPreemptible {
        slice_deadline_tsc: u64,
    },
    StacklessPolling {
        poll_deadline_tsc: u64, // Enforced by LAPIC watchdog -> FaultKind::PollTimeout
    },
}

/// Factored live execution phase (`ARCH-QA-LOG QA-016`): transitions between live phases
/// mutate `phase` in place with zero stack moves of the ~10 KiB `LiveProcBody`.
pub enum LivePhase {
    Constructed,
    Runnable,
    Running {
        core: CoreId,
        mode: RunningMode,
    },
    /// Stackless process unwound via `OpSelector::PollPark`; `CorePollStack` scrubbed & unmapped.
    /// The SOLE phase in which `OpSelector::CaptureFrame` is permitted.
    QuiescentAwait {
        wait_ep_mask: u64,
    },
    ParkedRecv {
        ep: EndpointHandle,
        cap_slot: CapSlot,
        dst_payload: ParkedUserSliceMut, // Zero-`transmute` parked descriptor (`QA-013`)
        dst_meta: ParkedUserSliceMut,
    },
    ParkedWaitSet {
        wait_ep_mask: u64,
        deadline_tsc: Option<u64>,
    },
    /// Administratively paused; `OpSelector::CaptureFrame` is STRUCTURALLY REJECTED here.
    Suspended {
        was_quiescent: bool,
    },
}

pub enum ProcessSlotState {
    Empty { next_epoch: NonZeroEpoch },
    ShellReserved {
        pid: ProcessId,
        epoch: NonZeroEpoch,
        role: SlotRole,
        domain: DomainHandle,
        cspace: CSpace,
    },
    Live {
        body: LiveProcBody,
        phase: LivePhase,
    },
    /// LiveProcBody has ALREADY been dropped (DMA unmapped, frames freed); retains diagnostic record
    /// until Sentinel-Core acknowledges via `DestroyProcess(pid, epoch)`.
    Faulted {
        pid: ProcessId,
        epoch: NonZeroEpoch,
        domain: DomainHandle,
        info: FaultNotification,
    },
    /// Clean termination via `OpSelector::ProcessExit(exit_code)`; `LiveProcBody` already dropped.
    /// Projects to `ProcessState::Exited (8)` in `QueryProcessTable` until `DestroyProcess(pid, epoch)`.
    Exited {
        pid: ProcessId,
        epoch: NonZeroEpoch,
        domain: DomainHandle,
        exit_code: i32,
    },
}
```

---

## 2. Orthogonal `ProgramAbi` & `.note.halos` v2 Schema

### 2.1 `RuntimeSubstrate` × `ExecFlavour`

HALOS v0.6.0 factors program ABI into two orthogonal axes carried on `Manifest`:

```rust
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum RuntimeSubstrate {
    /// Native `#![no_std]` Rust / HALOS ABI image (`EI_OSABI == HALOS_ELF_OSABI`).
    HalosNative  = 0,
    /// Clean-room transactional `halos-rune-vm` hosting an AOT `HRNEUNIT` v2 unit.
    HalosRune    = 1,
    /// Far-forward third-party static System V AMD64 ELF (`EI_OSABI == ELFOSABI_SYSV`).
    SystemVAmd64 = 2,
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ExecFlavour {
    /// Borrows per-CPU `CorePollStack` during bounded `poll_step`; surviving cross-await
    /// state is a flat `PodContinuation` of `frame_bytes` verified by `schema_hash`.
    Stackless {
        frame_bytes: u32,
        initial_state: u32,
        schema_hash: [u8; 32],
    },
    /// Owns a persistent guard-bounded per-process `STACK` of `stack_pages * 4096` bytes.
    Stackful {
        stack_pages: u32,
    },
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ProgramAbi {
    pub substrate: RuntimeSubstrate,
    pub flavour: ExecFlavour,
}
```

| `substrate` | `flavour` | Status | Canonical Consumers | Recovery |
| :--- | :--- | :---: | :--- | :---: |
| `HalosNative` | `Stackless` | **Active Primary** | Native Rust actors (`echo-stackless`, stateless/checkpointed protocol workers) | Rehydrate or Cold-Restart |
| `HalosNative` | `Stackful` | **Active Primary** | `sentinel-core`, `berth`, `virtio-blk`, `vfs-svc`, `trace-svc`, `sentinel-logic`, `qual-runner` | Cold-Restart |
| `HalosRune` | `Stackless` | **Active Primary** | `#[sentinelproc]` `HRNEUNIT` v2 actors (`rune-stackless`) | Rehydrate or Cold-Restart |
| `HalosRune` | `Stackful` | **Active Primary** | `UnitKind::Stackful` `HRNEUNIT` v2 programs (`rune-stackful`) | Cold-Restart |
| `SystemVAmd64` | `Stackful` | Dormant (Policy-Gated) | Foreign static System V AMD64 binaries (`allow_systemv_amd64 = true`) | Cold-Restart |
| `SystemVAmd64` | `Stackless` | **Forbidden** | Rejected by `halos-berth`, `sentinel-core`, and Kernel (`UnsupportedAbi`) | N/A |

### 2.2 `.note.halos` v2 (`HalosAbiNoteV2` & `CSpaceSchemaNote`)

Every HALOS v0.6.0 binary embeds a `.note.halos` `PT_NOTE` section (`owner = b"HALOS\0"`; legacy v0.5.0 `0x4841_0001` binaries fail closed with `ParseError::UnsupportedAbi`):

1. **`HALOS_NOTE_TYPE_ABI_V2` (`0x4841_0002`, 44-byte v2 descriptor):**
   ```rust
   #[repr(C, align(4))]
   #[derive(Copy, Clone, Eq, PartialEq, Debug)]
   pub struct HalosAbiDescV2 {
       pub substrate: u8,               // RuntimeSubstrate (0 = HalosNative, 1 = HalosRune, 2 = SystemVAmd64)
       pub flavour: u8,                 // 0 = Stackless, 1 = Stackful
       pub flags: u16,                  // Must be 0
       pub size_param: u32,             // `frame_bytes` (1..=4096, % 8 == 0) if Stackless; `stack_pages` (> 0) if Stackful
       pub initial_state: u32,          // `initial_state` if Stackless; `0` if Stackful
       pub schema_hash: [u8; 32],       // Non-zero `PodContinuation::SCHEMA_HASH` or `HRNEUNIT` schema hash; `[0; 32]` if Stackful
   }
   ```
   For `Stackful` images, `HalosAbiDescV2.size_param` (`stack_pages`) is authoritative and maps 1:1 to `ManifestBuf.stack.size == (stack_pages as u64) * 4096` (`ARCH-QA-LOG QA-018`).
2. **`HALOS_NOTE_TYPE_CSPACE_SCHEMA` (`0x4841_0003`, mandatory declarative `CSpaceLayout` contract):** Carries `K` packed 4-byte `[CSpaceSlotSpec { slot: u8, expected_kind: ExpectedCapKind, rights_mask: u8, flags: u8 }; K]` entries (`n_descsz == 4 * K`, `1 <= K <= 64`, no count prefix, sorted strictly ascending by `slot` with `specs[0]` declaring `CapSlot(0)` `HeapGrant` `ReadWrite`; `SENTINEL-SPEC-v0_6_0.md §3.4`, `QA-018`). Mandatory alongside `0x4841_0002` on every `HalosNative` and `HalosRune` binary (`cspace_slot_count == 0` is permitted solely on foreign `SystemVAmd64` compatibility binaries).
3. **Strict `PT_TLS` Rejection on Stackless Images:** Any ELF image carrying `PT_TLS` alongside `ExecFlavour::Stackless` is rejected immediately with `ParseError::TlsForbiddenInStackless` (in `halos-berth`), `ValidationError::TlsForbiddenInStackless` (in `sentinel-core`), and `MemError::TlsForbiddenOnStackless` (`SyscallStatus::InvalidArgument` in Ring 0).

---

## 3. Syscall ABI, `EndpointWait`, Authenticated `RecvMeta`, & Two-Tier IPC

### 3.1 Invocation Register Convention & v0.6.0 `OpSelector` Table

`SYSCALL` passes the selector in `RAX`, up to 6 integer/pointer arguments in `RDI, RSI, RDX, R10, R8, R9` (`R10` replaces `RCX`), and returns `(value: RAX, status: RDX)` where `status` is `SyscallStatus` (`0..=13`, `SENTINEL-SPEC-v0_6_0.md` Table 5.2c). Zero `CapPair` register pairs exist; every capability reference is a single `CapSlot(u32)` integer.

| `OpSelector` (`RAX`) | Value | Allowed Caller Mode | Arguments (`RDI, RSI, RDX, R10, R8, R9`) | Semantics |
| :--- | :---: | :---: | :--- | :--- |
| `EndpointSend` | `0x00` | Stackful or Stackless | `(ep_slot, msg_ptr, msg_len, msg_tag, cap_xfer_ptr_or_0, flags)` | Non-blocking enqueue or direct rendezvous copy (`0..=64 KiB`). |
| `EndpointRecv` | `0x01` | Stackful (`Blocking`/`NonBlocking`); Stackless (`NonBlocking` ONLY) | `(ep_slot, dst_ptr, dst_cap, recv_mode, out_meta_ptr, 0)` | Pop message + write kernel-stamped 40-byte `RecvMeta`. |
| `CapInvoke` | `0x02` | Stackful or Stackless | `(cap_slot, sub_op, a0, a1, a2, a3)` | Type-checked operation (`0x01..=0x07` Core/Discovery, `0x10..=0x19` I/O & `IoQueue`, `0x20..=0x21` HTrace, `0x25` VFS, `0x30` Shutdown; `SENTINEL-SPEC` Table 5.2b). |
| `Trace` | `0x03` | Stackful or Stackless | `(trace_rec_ptr, trace_rec_len, 0, 0, 0, 0)` | Emit structured Ring-3 USDT audit/telemetry event. |
| `Yield` | `0x04` | **Stackful ONLY** | `(0, 0, 0, 0, 0, 0)` | Rotate caller to tail of its priority FIFO (`InvalidState` if `StacklessPolling`). |
| `PollPark` | `0x05` | **Stackless ONLY** | `(next_state, wait_ep_mask, arena_bump_off, 0, 0, 0)` | Scrub + unmap `CorePollStack` and park in `QuiescentAwait`. |
| `EndpointWait` | `0x06` | **Stackful ONLY** (or `timeout_ns == 0` probe) | `(ep_slot_mask, timeout_ns, 0, 0, 0, 0)` | Block on multi-endpoint readiness bitmask; returns `ready_mask` in `RAX`. |
| `ProcessExit` | `0x07` | Stackful or Stackless | `(exit_code, 0, 0, 0, 0, 0)` | Cleanly terminate current process generation (`KernelEvent::ProcessExited`). |
| `CreateProcess` | `0x100` | `CAP_PROC_LIFECYCLE` | `(cmd_slot, req_ptr, req_len, 0, 0, 0)` | Reserve `ShellReserved` slot and apply initial `SlotMutation`s. |
| `ConstructAddressSpace` | `0x101` | `CAP_CONSTRUCT` | `(cmd_slot, req_ptr, req_len, 0, 0, 0)` | Atomic `StagingRoot -> PublishedRoot` build (all fields in wire `ConstructAddressSpaceCmd` — zero `R9` bit-packing!). |
| `ActivateProcess` | `0x102` | `CAP_PROC_LIFECYCLE` | `(cmd_slot, pid, epoch, entry_ep_id, 0, 0)` | Transition `Constructed`/`Suspended` → `Runnable`. |
| `SuspendProcess` | `0x103` | `CAP_PROC_LIFECYCLE` | `(cmd_slot, pid, epoch, 0, 0, 0)` | Administrative pause (defers until poll exit if `StacklessPolling`; NOT valid for `CaptureFrame`). |
| `DestroyProcess` | `0x104` | `CAP_PROC_LIFECYCLE` | `(cmd_slot, pid, epoch, 0, 0, 0)` | Drop `LiveProcBody` (if live) and advance slot to `Empty { epoch + 1 }`. |
| `RebindCapabilities` | `0x105` | `CAP_PROC_LIFECYCLE \| IPC_ROUTE` | `(cmd_slot, req_ptr, req_len, 0, 0, 0)` | Atomic per-slot `SlotMutation` batch (preserves `CapSlot(0)` `HEAP`). |
| `QueryProcessTable` | `0x106` | `CAP_OBSERVE` | `(cmd_slot, dst_ptr, dst_cap, 0, 0, 0)` | Write typed `ProcessSnapshotRecord` array for `CoreRecovery` reconciliation. |
| `CaptureFrame` | `0x107` | `CAP_OBSERVE \| CAP_PROC_LIFECYCLE` | `(cmd_slot, pid, epoch, dst_frame_ptr, dst_cap, 0)` | Copy `CapturedFrame` **ONLY** when target is in `ProcessSlotState::QuiescentAwait`. |
| `ManageDomain` | `0x108` | `CAP_SANDBOX` | `(cmd_slot, cmd_ptr, cmd_len, 0, 0, 0)` | Register root domain, derive attenuated child domain, or `revoke_subtree`. |
| `CommitTopologyRegion` | `0x109` | `CAP_PROC_LIFECYCLE` | `(cmd_slot, bank_id, commit_seq, 0, 0, 0)` | Verify BLAKE3 bank digest and flip active `TopologyStateRegion` bank (`SENTINEL-SPEC-v0_6_0.md §4.3`). |

### 3.2 Blocking Multi-Endpoint Readiness (`OpSelector::EndpointWait`)

To eliminate 100% CPU `syscall_yield()` polling loops in `halos-rt`'s `Reactor` and multi-endpoint system daemons:

1. **Upfront Capability & Flavour Verification (`ARCH-QA-LOG QA-014, QA-022`):** `EndpointWait(ep_slot_mask, timeout_ns)` rejects `ep_slot_mask == 0` with `SyscallStatus::InvalidArgument` and rejects `timeout_ns > 0` (`WaitTimeout::Finite | WaitTimeout::Infinite`) upfront if the caller is stackless (`SyscallStatus::InvalidState`). For **every** set bit $s \in \{0..63\}$ in `ep_slot_mask`, the kernel verifies upfront that `caller.cspace[CapSlot(s)]` holds either: (a) `KernelCap::Endpoint` with `EpRights::Recv` (checking live `grant_domain` -> `StaleEpoch` and live endpoint cross-domain policy -> `PermissionDenied`), or (b) solely when `caller.role == SlotRole::SupervisorCore`, `KernelCap::Authority` with `CapClass::OBSERVE` and live `grant_domain` (`SyscallStatus::InvalidCapability` otherwise).
2. **Immediate Readiness Return (`PeerClosed` & `KernelEvent` Included):** Every validated endpoint bit $s$ whose endpoint has queued messages (`!is_mailbox_empty()`) **or** has been closed/recycled in `EndpointTable` (`!slot.open || slot.handle != ep_handle`, `PeerClosed`) sets bit $s$ in `ready_mask`, and every validated `SupervisorCore` `Authority(OBSERVE)` bit $s$ sets bit $s$ in `ready_mask` whenever `pending_sentinel_fault.is_some() || !kernel_events.is_empty()` (`QA-022`). If `ready_mask != 0`, `EndpointWait` immediately returns `RAX = ready_mask` (`RDX = SyscallStatus::Ok`) without blocking.
3. **Non-Blocking Probe vs. Zero-CPU Kernel Park:** If `ready_mask == 0` and `timeout_ns == 0` (`WaitTimeout::NonBlockingProbe`), `EndpointWait` returns `(RAX = 0, RDX = SyscallStatus::WouldBlock)`. If `ready_mask == 0` and `timeout_ns > 0`, a stackful caller transitions atomically in the same critical section to `ProcessSlotState::ParkedWaitSet { body, wait_ep_mask: ep_slot_mask, deadline_tsc }`. Whenever `EndpointSend`, `CLOSE_ENDPOINT`, domain teardown, slot rebind, or worker `KernelEvent` / `SentinelFaultEvent` enqueue touches a watched slot (or `tick_deadlines(now_tsc)` expires `deadline_tsc`, returning `WouldBlock`), the kernel wakes affected `ParkedWaitSet` / `QuiescentAwait` waiters via `WokenWaiters`.
4. **`halos-rt` `Reactor` Integration:** `SyscallEndpointPoller::register_waker(slot, task_id)` sets bit `slot.0` in the reactor's watched mask; when the local runnable task queue drains, `Reactor::run` invokes `EndpointWait(watched_mask, u64::MAX)` and wakes strictly the tasks corresponding to set bits in `ready_mask`.

### 3.3 Kernel-Authenticated Sender Credentials (`RecvMeta`)

Ring-3 services (`vfs-svc`, `sentinel-core`, `trace-svc`) **must never** trust a caller PID or domain encoded inside untrusted message bytes. Every `OpSelector::EndpointRecv` writes a kernel-authenticated 40-byte `RecvMeta` to `out_meta_ptr` (validated via `ValidatedUserSliceMut`):

```rust
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct RecvFlags(pub u32);

impl RecvFlags {
    pub const TIER_A_INLINE:  Self = Self(1 << 0);
    pub const TIER_B_BULK:    Self = Self(1 << 1);
    pub const LEASE_ATTACHED: Self = Self(1 << 2);
}

/// 40-byte kernel-authenticated envelope metadata written on `OpSelector::EndpointRecv`
/// (`SENTINEL-SPEC-v0_6_0.md` Table 5.2e, `VFS-SPEC-v0_6_0.md §5.1`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct RecvMeta {
    pub sender_pid: ProcessId,       // 0..8   (`NonZeroU64`) — Stamped by Ring 0 from sender's ProcessSlot
    pub sender_domain: DomainId,     // 8..16  (`NonZeroU64`) — Stamped by Ring 0 from sender's DomainSlot
    pub sender_epoch: NonZeroEpoch,  // 16..24 (`NonZeroU64`) — Stamped by Ring 0 from sender's generation
    pub tag: u32,                    // 24..28 — Out-of-band message type tag from sender `R10`
    pub len: u32,                    // 28..32 — Exact payload byte length (`0..=65536`)
    pub flags: RecvFlags,            // 32..36 — Tier & lease flags (`LEASE_ATTACHED` iff `LeaseUntilReply`)
    pub leased_cap_slot: u32,        // 36..40 — Installed `CapSlot` (`0..64`) for any `CapTransfer`, else `u32::MAX`
}
const _: () = assert!(core::mem::size_of::<RecvMeta>() == 40);
```

If `dst_cap < msg.len`, `EndpointRecv` leaves the message at the head of the endpoint queue without consuming it, writes the required `len` into `RecvMeta.len`, and returns `SyscallStatus::CapacityExceeded` so the receiver can retry with an appropriately sized buffer.

### 3.4 Normative Two-Tier IPC (`OwnedIpcPayload`)

Because `tag` (`R10`) and `payload_len` (`RDX`) travel out-of-band in `EndpointSend` registers, **Tier-A delivers a full, unmutilated `512 B` inline payload** (`0 ..= 512` bytes; zero envelope bytes stolen):

```rust
pub const MAX_IPC_INLINE_BYTES: usize = 512;
pub const MAX_IPC_BULK_PAGES: usize   = 16; // 64 KiB
pub const MAX_IPC_BULK_BYTES: usize   = MAX_IPC_BULK_PAGES * 4096;

/// Non-`Copy` RAII payload stored in bounded `EndpointQueue` slots when no receiver is parked.
pub enum OwnedIpcPayload {
    TierAInline {
        len: u16, // 0..=512
        bytes: [u8; MAX_IPC_INLINE_BYTES],
    },
    TierBBulk {
        len: u32, // 513..=65536
        page_count: u8,
        frames: [Option<OwnedPhysFrame>; MAX_IPC_BULK_PAGES], // FrameState::IpcBulk
    },
}
```

**Transfer Mechanics:**
1. **Direct Rendezvous Fast Path (0 Allocations, 0 `CR3` Switches, `QA-013`):** If a stackful receiver is already in `ParkedRecv` on `ep`:
   - When `dst_payload.len() >= payload_len`: `EndpointSend` validates & runs `transfer_cap` upfront (`QA-007`), copies directly from the sender's `ValidatedUserSlice` to the receiver's `ParkedUserSliceMut` through `PHYS_MAP_BASE` (`PageMapper::copy_frame_to_frame`), writes `RecvMeta` to `dst_meta`, and moves the receiver to `Runnable` (`RAX = payload_len, RDX = Ok`) — allocating **zero `OwnedPhysFrame`s** even for a 64 KiB Tier-B transfer!
   - When `dst_payload.len() < payload_len`: `EndpointSend` enqueues the intact message + staged `Option<InFlightCapTransfer>` onto `ep`'s mailbox, writes `RecvMeta` (`len = payload_len`, `leased_cap_slot = u32::MAX`, `LEASE_ATTACHED` cleared) to `dst_meta`, and wakes the receiver with `(RAX = 0, RDX = SyscallStatus::CapacityExceeded)` so it retries `EndpointRecv` with a `>= payload_len` buffer.
2. **Queued Path & Armed Reclamation (`QA-013`):** Otherwise, `0..=512 B` copies into `OwnedIpcPayload::TierAInline`, and `513..=65536 B` claims `div_ceil(len, 4096)` `OwnedPhysFrame`s (`FrameState::IpcBulk`, bounded by per-endpoint bulk quota) populated via `PHYS_MAP_BASE` with an armed release-mode `Drop` guard (`assert!(!self.armed)`), disarmed and returned to `FrameAllocator` via `OwnedIpcPayload::reclaim` on `EndpointRecv`, HoL discard, `CLOSE_ENDPOINT`, or domain/process teardown.

---

## 4. The Stackless Execution Model (Option B `CorePollStack`)

### 4.1 Returning `poll_step` Contract & `PodContinuation`

Stackless programs (`HalosNative + Stackless` and the runtime harness of `HalosRune + Stackless`) **never** use diverging `-> !` entry functions. They implement a pure returning step over a flat, pointer-free `PodContinuation` struct:

```rust
/// Statically verified flat continuation record (`ARCH-QA-LOG QA-018`).
///
/// # Safety
/// Derived exclusively via `#[derive(PodContinuation)]` (`crates/halos-rt-macros`, zero external crates),
/// which enforces at compile time:
/// 1. `#[repr(C)]` named-field struct layout with deterministic field offsets and zero implicit padding
///    (`sum(size_of::<Field>()) == size_of::<Self>()`; padding must be explicit `_pad: [u8; N]`).
/// 2. Every field implements `PodContinuation` (primitives `u8..u128`, `i8..i128`, `usize`, `isize`, `bool`,
///    fixed arrays `[T; N]`, and nested `PodContinuation` structs — NEVER references, raw pointers,
///    `Box`, `Vec`, `NonNull`, or `FrameRef`).
/// 3. Computes `SCHEMA_HASH = BLAKE3_derive("HALOS-v0.6.0-NATIVE-FRAME-SCHEMA-v2", type_layout_descriptor)` at compile time
///    and verifies inhabited bit patterns via `validate_bytes` before `_halos_poll_entry` forms `&mut Self`.
pub unsafe trait PodContinuation: Copy + Sized + 'static {
    const SCHEMA_HASH: [u8; 32];
    const INITIAL_STATE: u32 = 0;

    fn validate_bytes(bytes: &[u8]) -> bool;
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum PollInput {
    /// First proactive state-0 poll enqueued by `ActivateProcess`.
    Initial,
    /// Woken from `QuiescentAwait` because `(wait_ep_mask & ready_ep_mask) != 0`.
    Ready {
        resume_state: u32,
        ready_ep_mask: u64,
    },
    /// First poll in a fresh `NonZeroEpoch` after `ConstructAddressSpace` rehydration.
    Rehydrated {
        resume_state: u32,
        prior_epoch: NonZeroEpoch,
        ready_ep_mask: u64,
    },
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum PollDisposition {
    /// Unwind `CorePollStack` and park in `QuiescentAwait` on `mask` (`mask != 0`).
    WaitEndpoints {
        mask: u64,
        next_state: u32,
    },
    /// Cleanly exit the process with status `code`.
    Exit(i32),
}

pub type PollStepFn<S> = fn(
    ctx: &StartContext,
    state: &mut S,
    input: PollInput,
) -> PollDisposition;
```

### 4.2 Entry & Unwind Epilogue (`halos_entry_stackless!`)

`halos_entry_stackless!` supports both two-argument (`halos_entry_stackless!(StateType, poll_step)` → `RuntimeSubstrate::HalosNative`) and three-argument (`halos_entry_stackless!(substrate, StateType, poll_step)` → explicit `RuntimeSubstrate::HalosNative` or `RuntimeSubstrate::HalosRune`, `ARCH-QA-LOG QA-021`) forms. It emits both `HalosAbiDescV2` (carrying `substrate`, `size_of::<StateType>()`, `StateType::INITIAL_STATE`, and `StateType::SCHEMA_HASH`) and the `_halos_poll_entry` thunk entered by Ring 0 with:
- `RSP = CORE_POLL_STACK_TOP_VA - 8` (`0x0000_7F80_0000_4FF8`, 16-byte System V call-aligned)
- `RDI = start_record_va` (`*const StartRecord`)
- `RSI = frame_va` (`*mut u8`, validated via `StateType::validate_bytes` before casting to `&mut StateType`)
- `RDX = packed_state_and_kind` (`resume_state: u32` in low 32 bits, `PollKind: u32` in high 32 bits: `0 = Initial`, `1 = Ready`, `2 = Rehydrated`; on `Rehydrated`, `prior_epoch` is read from `StartRecord.rehydrated_from_epoch`, `QA-018`)
- `R8  = ready_ep_mask` (`u64`) *(passed in `R8` rather than `RCX` so `SYSRETQ` entry never clobbers arguments)*

Inside `_halos_poll_entry`:
1. **One-Time Per-Epoch Runtime Initialization & Scoped Per-Poll Mutable State (`EpochRuntime` & `PollScopedStatic<T>`, `QA-021`):** Uses `static __HALOS_EPOCH_RUNTIME: EpochRuntime` (`OnceInit<StartContext>` + `OnceInit<ProcessArena>`). On the first poll of an epoch (whether cold start or rehydrated into a new epoch), `EpochRuntime` parses `StartRecord` **once** and initializes `ProcessArena` at `StartRecord.heap_start` (`bump_off = 0`). On all subsequent polls within the same epoch, `EpochRuntime` is already initialized and `StartRecord` is **never read again**, nor is `ProcessArena` reset. Because `poll_step` returns on every `PollPark` (unlike diverging stackful `fn main() -> !` which holds a one-shot `ClaimOnceStatic<T>` for process life), mutable per-epoch cached state such as `StacklessProcEngine<MAX_UNIT_BYTES>` in `HalosRune + Stackless` actors uses `PollScopedStatic<T>` (`AtomicBool` Acquire-on-borrow / Release-on-`Drop` guard in `halos-rt::pod`), ensuring cross-core SMP happens-before safety and fail-closed non-reentrancy across returning polls. For `HalosRune + Stackless` hosts (`apps/rune-stackless`), the `PodContinuation` wrapper (`RuneStacklessFrame { unit_schema_hash: [u8; 32], slots: [i64; N] }`) enforces **two-layer schema verification**: Ring 0 verifies `RuneStacklessFrame::SCHEMA_HASH` on `ConstructAddressSpace` rehydration, and Ring 3 loads the `HRNEUNIT` v2 binary once per epoch from its mandatory `ImageRead` slot, recording `unit_hdr.schema_hash` on `PollInput::Initial` and verifying `ct_eq_32(&state.unit_schema_hash, &unit_hdr.schema_hash)` on `PollInput::Rehydrated` before polling `&mut slot_bytes[..unit_hdr.frame_bytes]`.
2. **Step Execution & Stack Unwind:** Calls `let disp = poll_step(&ctx, unsafe { &mut *frame_ptr }, input);`. When `poll_step` returns, all stack frames inside `CorePollStack` have unwound cleanly to `_halos_poll_entry`.
3. **Terminal Park or Exit Syscall:**
   - `PollDisposition::WaitEndpoints { mask, next_state }` → reads `arena_bump_off = process_arena().used_offset()` and executes `SYSCALL(OpSelector::PollPark, next_state, mask, arena_bump_off)`.
   - `PollDisposition::Exit(code)` → executes `SYSCALL(OpSelector::ProcessExit, code)`.
   - Followed by an architectural `ud2` fence (unreachable).

### 4.3 Arena Sub-State vs. Flat `Frame` Rehydration Rule (Normative Resolution)

v0.5.0 contained a contradiction between `SENTINEL-SPEC §5.5` ("arena backs the root Frame and all boxed sub-state") and `EXEC-MODEL-SPEC §7` ("rehydration copies only the fixed-size Frame"). v0.6.0 resolves this unambiguously with two rules:

1. **Intra-Epoch Persistence (`arena_bump_off`):** Within a single `NonZeroEpoch`, the `HEAP` region remains resident across `PollPark` → `QuiescentAwait` → next `poll_step`. `OpSelector::PollPark` records `arena_bump_off` in kernel `exec::FrameMeta` (rejecting out-of-bounds offsets with `SyscallStatus::InvalidArgument`). Read-only lookup tables, parsed `HRNEUNIT` views, or scratch slabs allocated in `ProcessArena` during `EPOCH_CTX` initialization remain valid for the life of that epoch.
2. **Cross-Epoch Strict Flat `PodContinuation` Rule (`FrameRef` Retired):** Across a crash, restart, or live migration (`CaptureFrame` → `ConstructAddressSpace` under `epoch' = epoch + 1`), **only the flat `frame_bytes` of `S: PodContinuation` is captured and rehydrated**. `FrameRef` is retired and deleted from `halos-abi`. Dynamic allocations in `ProcessArena` above `heap_bump_start` are **ephemeral to their epoch** and are never copied on rehydration; in the new epoch `arena_bump_off` starts at `0`, `StartRecord.rehydrated_from_epoch` carries `prior_epoch.get()`, and the fresh `.bss` `EPOCH_CTX` re-runs one-time epoch resource setup before resuming `poll_step` at `resume_state` with `PollInput::Rehydrated`.

### 4.4 Option B `CorePollStack` Watchdog, Scrub, & Non-Preemption Semantics

While a stackless process $P$ executes in `RunningMode::StacklessPolling { poll_deadline_tsc }` on CPU $c$:

1. **Bounded Poll Slice (`MAX_POLL_SLICE_US` / `ResourceBudget.poll_quota_tsc`, `ARCH-QA-LOG QA-020`):** `ResourceBudget.poll_quota_tsc` (`u32`, `0` -> calibrated system ceiling `MAX_POLL_SLICE_US = 5_000 µs`; explicit non-zero values clamped to `[50 µs, 5_000 µs]`) arms CPU $c$'s PIT-calibrated xAPIC one-shot watchdog timer (`LAPIC_TICKS_PER_MS`).
2. **Zero Cross-Domain Mid-Poll Preemption:** Hardware interrupts (MSI-X, IPIs including `0x41` wake IPIs) and synchronous syscall returns execute on `PerCpu.kernel_rsp` and `IRETQ` directly back to $P$ on CPU $c$ without preempting or saving a `CORE_POLL_STACK_VA` `RSP`. Blocking syscalls (`EndpointRecv(Blocking)`, `EndpointWait` with `timeout_ns > 0`, `Yield`) are **rejected** with `SyscallStatus::InvalidState` while `StacklessPolling`, and invalid `OpSelector::PollPark` arguments return their structured `SyscallStatus` via `ReturnToRing3` (`QA-020`).
3. **Watchdog Enforcement (`FaultKind::PollTimeout`):** If $P$'s calibrated one-shot LAPIC watchdog expires (`REG_TIMER_CURRENT == 0` on `0x20` ISR) before `PollPark` or `ProcessExit`, the ISR aborts the poll, runs the `CorePollStack` Scrub & Unmap Protocol (`HALOS-MEMORY-SPEC-v0_6_0.md §4.7`), drops `LiveProcBody`, transitions $P$ to `ProcessSlotState::Faulted` with **`FaultKind::PollTimeout`**, and notifies `sentinel-core`.
4. **Deferred Administrative `SuspendProcess`:** If `sentinel-core` invokes `SuspendProcess(P)` while $P$ is actively `StacklessPolling` on a remote core, Ring 0 sets `body.pending_suspend = true`. Within at most `MAX_POLL_SLICE_US`, $P$ either reaches `PollPark` (transitioning cleanly to `Suspended { body, was_quiescent: true }` after `CorePollStack` is scrubbed and unmapped) or faults with `FaultKind::PollTimeout`.

### 4.5 `QuiescentAwait`-Only `OpSelector::CaptureFrame`

`OpSelector::CaptureFrame(cmd_slot, pid, epoch, dst_ptr, dst_cap)` enforces **by state-machine construction** that continuations are never captured with live stack state:

- If `ProcessTable[pid]` is in **`ProcessSlotState::QuiescentAwait`**:
  - **Normative Rule:** `OpSelector::CaptureFrame` succeeds **exclusively** when the target slot is in **`ProcessSlotState::QuiescentAwait`**. Any call against `Suspended`, `Running`, `Runnable`, `Constructed`, `ParkedRecv`, `ParkedWaitSet`, `ShellReserved`, `Faulted`, or `Empty` fails immediately with `SyscallStatus::InvalidState`.
- When in `QuiescentAwait`, `PML4[255]` is already `0`, `CorePollStack` holds zero bytes from `pid`, and `exec::FrameMeta` holds the authoritative `(schema_hash, frame_bytes, resume_state)`. Ring 0 writes a canonical **56-byte little-endian `CapturedFrameHeader`** (`CAPTURED_FRAME_HEADER_SIZE = 56`, `ARCH-QA-LOG QA-018`: `magic: [u8; 4] = *b"HFRM"` at `0..4`, `version: u32 = 2` at `4..8`, `prior_epoch: Epoch` at `8..16`, `resume_state: u32` at `16..20`, `frame_bytes: u32` at `20..24`, `schema_hash: [u8; 32]` at `24..56`) followed immediately by `frame_bytes` (`1..=4096`, 8-byte aligned; max wire length `4152` B) copied directly from `[frame_va .. frame_va + frame_bytes)` via `PHYS_MAP_BASE` into the caller's `ValidatedUserSliceMut`.

---

## 5. Clean-Room Transactional Rune Substrate (`halos-rune-vm` & `HRNEUNIT` v2)

All references to vendored Runestick, `rune-alloc`, and dynamic interpreter heaps are **retired**. HALOS v0.6.0 standardizes on its in-house, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-external-crate, deterministic `i64` virtual machine (**`halos-rune-vm`**) and ahead-of-time compiler (**`halos-runec`**).

### 5.1 Isolation & TCB Placement

One `halos_rune_vm::Vm` instance runs inside one hardware-isolated Ring-3 process (`sentinel-logic`, `trace-svc`, or an isolated `HalosRune` actor). Neither `halos-runec` nor `halos-rune-vm` ever enters Ring 0 or `sentinel-core`. Every VM execution step is strictly bounded by an explicit instruction budget (`fuel: u32`); infinite loops terminate deterministically with `VmError::FuelExhausted` in $O(\text{fuel})$ instructions.

### 5.2 Purely Transactional `StepEffects` Commit Discipline

In v0.5.0, `Vm` rolled back `globals` on trap while mutating `frame_bytes` in place and firing host `cap_invoke`/`trace` side effects eagerly. In v0.6.0, **every VM invocation (`eval_policy`, `eval_probe`, `poll_sentinelproc`, `run_stackful`) is atomic** (`SENTINELPROC-CONTRACT-v0_6_0.md §4.1`):

```rust
pub struct StepEffects {
    /// Shadow copy of `Vm.globals` mutated during step execution; committed only on `Ok`.
    pub globals_staging: [i64; MAX_GLOBALS],
    /// Staged `Some(val)` updates to hoisted `#[sentinelproc]` continuation slots (`frame_bytes` stays `&[u8]`).
    pub frame_slot_writes: [Option<i64>; MAX_FRAME_SLOTS],
    /// Unified policy topology proposals (`UnitKind::Policy` ONLY; replaces dual Decision + propose_* split).
    pub actions: TopologyActionBatch,
    /// Staged audit trace emissions (`Opcode::NativeTrace`).
    pub traces: [TraceRecord; MAX_STEP_TRACES],
    pub trace_count: u8,
    /// Staged `ScratchMap` mutations (`UnitKind::TraceProbe` ONLY).
    pub scratch_ops: [ScratchOp; MAX_STEP_SCRATCH_OPS],
    pub scratch_op_count: u8,
    /// Staged `AggregationTableV2` sample/histogram emissions (`UnitKind::TraceProbe` ONLY).
    pub probe_emissions: [ProbeSampleEmission; MAX_STEP_EMISSIONS],
    pub probe_emission_count: u8,
}
```

- During bytecode execution, `globals` mutations run on a shadow copy `[i64; MAX_GLOBALS]` and host/frame mutations append to `StepEffects`.
- `Opcode::NativeCapInvoke` is permitted **only** in `UnitKind::SentinelProcStackless` and `UnitKind::Stackful` (forbidden at compile time and decode time in `UnitKind::Policy` and `UnitKind::TraceProbe`, which are pure deterministic event/probe transducers!).
- If execution terminates in `Ok(StepOutcome)`, `Vm` commits shadow `globals` and flushes `StepEffects` to `frame_bytes` and the host harness. If execution traps (`FuelExhausted`, `DivisionByZero`, `StackOverflow`, `BoundsFault`), both shadow `globals` and `StepEffects` are **discarded completely** — zero partial mutations escape a failed step.

### 5.3 Four Strongly Typed `UnitKind` Schemas

`HRNEUNIT` v2 (`UNIT_VERSION = 2`) supports four compile-time-separated unit kinds, each enforcing its own entry signature and intrinsic allowlist:

| `UnitKind` | Discriminant | Entry Signature | Permitted Host Intrinsics | Output Type |
| :--- | :---: | :--- | :--- | :--- |
| **`Policy`** | `1` | `fn on_event(ev: PolicyEvent)` | `emit_action(...)`, `trace(...)` (`invoke!` forbidden) | `TopologyActionBatch` (supports `Restart`, `RestartGroup`, `RestForOne` over `ev.group_members` slice, `Teardown`, `Escalate` — zero `ev.pid + 1` arithmetic!) |
| **`SentinelProcStackless`** | `2` | `#[sentinelproc] async fn run()` | `await ipc_recv(SLOT)`, `await yield_state()`, `invoke!(SLOT, ...)`, `trace(...)` | `SentinelProcDisposition` → maps 1:1 to `PollDisposition` (`WaitEndpoints` / `Exit`) |
| **`Stackful`** | `3` | `fn main()` | `invoke!(SLOT, ...)`, `trace(...)` | `i64` exit code |
| **`TraceProbe`** | `4` | `fn on_probe(p: ProbeEvent) -> ProbeOutcome` | `scratch_*`, `emit_count`, `emit_quantize`, `emit_lquantize`, `emit_scalar`, `trace(...)` (`propose_*` & `invoke!` forbidden; `HTRACE-SPEC-v0_6_0.md`) | `ProbeOutcome` (`FilterOut = 0` \| `RecordRawEvent = 1`) over full 64-byte `ProbeEvent` (`timestamp_tsc`, `domain`, `cpu_id`, `pid`, `arg0..arg3`) |

### 5.4 Typed `(i64, u32)` `invoke!` Returns & `await ipc_recv(SLOT)`

1. **Elimination of `-1` Sentinel Ambiguity:** In `.rn` v2 and `halos_rune_host::invoke!`, `invoke!(SLOT, selector, ...)` returns a two-value result `(val: i64, status: u32)` (`let (val, status) = invoke!(CMD_SLOT, OP, a0);`), allowing `.rn` actors to distinguish legitimate negative `i64` values from `SyscallStatus != Ok` and validating `SLOT` against the module's declared `CSpaceSchema` at compile time.
2. **First-Class IPC Suspension in `#[sentinelproc]`:** `let (tag, len) = await ipc_recv(EP_SLOT);` lowers to a resume state $s$ that returns `PollDisposition::WaitEndpoints { mask: 1u64 << EP_SLOT, next_state: s }` (unwinding `CorePollStack` via `OpSelector::PollPark`) and upon wakeup executes non-blocking `EndpointRecv` before continuing at `L_state_s`. Furthermore, the embedded `.hrne` unit is mapped directly from `.rodata` (verified once at `EPOCH_CTX` initialization), never re-read via `IMAGE_READ` per message.

### 5.5 Canonical `HRNEUNIT` v2 Binary Format (`SENTINELPROC-CONTRACT-v0_6_0.md §6`)

`HRNEUNIT` v2 uses a deterministic **96-byte little-endian header** (`UNIT_HEADER_SIZE = 96`, `UNIT_VERSION = 2`) with zero trailing bytes; see `SENTINELPROC-CONTRACT-v0_6_0.md §6` for the full opcode-by-opcode specification:

| Offset | Size | Field | v2 Constraints |
| :--- | :---: | :--- | :--- |
| `0..8` | 8 | `magic` | Exact ASCII `b"HRNEUNIT"`. |
| `8..10` | 2 | `version` | `2` (`UNIT_VERSION`). |
| `10..11` | 1 | `kind` | `1 = Policy`, `2 = SentinelProcStackless`, `3 = Stackful`, `4 = TraceProbe`. |
| `11..12` | 1 | `cspace_slot_count` | `0` for `Policy`/`TraceProbe`; `0..=64` for `SentinelProcStackless`/`Stackful`. |
| `12..16` | 4 | `frame_bytes` | Exact hoisted continuation payload byte size (`frame_slots * 8`; **no user `FrameHeader`!**). |
| `16..18` | 2 | `frame_slots` | Count of hoisted `i64` continuation slots (`<= 128`). |
| `18..20` | 2 | `global_slots` | Count of persistent `state` globals (`<= MAX_GLOBALS = 64`). |
| `20..24` | 4 | `entry_pc` | Entry instruction index (`< code_len / 8`). |
| `24..28` | 4 | `code_len` | Byte length of instruction stream (`> 0`, multiple of `8`). |
| `28..32` | 4 | `const_count` | Count of `i64` constant-pool entries (`<= 4096`). |
| `32..64` | 32 | `schema_hash` | `BLAKE3_derive("HALOS-v0.6.0-RUNE-FRAME-SCHEMA-v2", ...)` for `SentinelProcStackless`; `[0u8; 32]` otherwise. |
| `64..96` | 32 | `unit_blake3` | `BLAKE3_derive("HALOS-v0.6.0-HRNEUNIT-v2", bytes[0..64] \|\| bytes[96..end])`, verified in constant time. |

**8-Byte-Aligned Body Sections (`offset 96..end`):**
1. **`init_globals` Section (`[96 .. 96 + global_slots * 8)`):** Exact initial `i64` values for `globals[0..global_slots]` loaded once across **all** `UnitKind`s (retiring v0.5.0's `Policy`-only hidden `globals[0]` lazy-init flag).
2. **`cspace_layout` Section (`+ align_up(cspace_slot_count * 4, 8)`):** Sorted `CSpaceSlotSpec` records verified at unit load time by `halos-rune-host` and against instruction immediates (`NativeCapInvoke`, `TryRecvEndpoint`, `ParkAwait`) by `Unit::parse`.
3. **Constant Pool (`+ const_count * 8`):** `const_count` little-endian `i64` constants.
4. **Instruction Stream (`+ code_len`):** `code_len / 8` validated 8-byte instructions.

---

## 6. The Stackful Execution Model (`HalosNative + Stackful` & `HalosRune + Stackful`)

A stackful process (`ExecFlavour::Stackful { stack_pages }`) owns a contiguous, descending, `ReadWrite` `STACK` region bounded below by an unmapped `Protection::None` `GUARD` region (`HALOS-MEMORY-SPEC-v0_6_0.md §4.7`).

1. **Startup Handoff (`auxv`):** At cold start, `_start` (`halos_entry_stackful!`) passes initial `RSP` to `parse_stackful_auxv`, extracting `heap_start`, `heap_len`, and typed `StartHandle`s (`AT_HALOS_HANDLE_BASE + i`), claims `ClaimOnceStatic` to initialize `ProcessArena` or `ArenaRecycler`, and enters the service main loop.
2. **Preemption & Blocking:** Stackful processes block cleanly in Ring 0 via `EndpointRecv(Blocking)` (`ParkedRecv`) or `EndpointWait` (`ParkedWaitSet`) and are preemptively time-sliced by the per-CPU LAPIC timer (`StackfulPreemptible`), preserving their `TrapFrame` and `FxSaveArea` in `LiveProcBody.saved_ctx`.
3. **Cold-Restart Recovery:** Because a live stack contains absolute virtual addresses and saved return pointers, stackful processes are never rehydrated via `CaptureFrame` (`CaptureFrame` rejects stackful PIDs with `SyscallStatus::InvalidArgument`). On crash, `sentinel-core` tears down the faulted generation and constructs a fresh generation (`epoch + 1`) at `entry_point`; persistent service state survives in kernel-preserved `TopologyStateRegion` (`sentinel-core`) or durable CoW Merkle storage (`vfs-svc`, `VFS-SPEC-v0_6_0.md`).

---

## 7. End-to-End Rehydration & Live Hot-Swap Protocol

1. **Quiescent Checkpoint:** While a stackless actor (`Epoch E`) is parked in `ProcessSlotState::QuiescentAwait`, `sentinel-core` invokes `OpSelector::CaptureFrame`, receiving the verified `(schema_hash, resume_state, frame_bytes)` snapshot.
2. **Fault or Planned Upgrade:** Either `Epoch E` faults (and `sentinel-core` rehydrates from its last quiescent checkpoint) or `sentinel-core` performs a live hot-swap while `Epoch E` sits in `QuiescentAwait`.
3. **Atomic Rehydrated Construction (`Epoch E + 1`):** `sentinel-core` validates the replacement (or identical) `Manifest`, verifies `manifest.schema_hash == captured.schema_hash`, and invokes `ConstructAddressSpace` passing `captured` and atomic `SlotMutation` descriptors binding the surviving IPC endpoints to the exact same `CapSlot` indices declared in `HALOS_NOTE_TYPE_CSPACE_SCHEMA` (`0x4841_0003`).
4. **Seamless Resume:** `ActivateProcess` enqueues `Epoch E + 1` into `Runnable`. On dispatch, CPU $c$ grafts `CorePollStack` at `PML4[255]` and invokes `_halos_poll_entry` with `PollInput::Rehydrated { resume_state, prior_epoch: E, ready_ep_mask }` — resuming with zero lost endpoint messages, zero `CSpace` slot drift, and zero user-space pointer fix-ups.

---

*End of Specification.*
