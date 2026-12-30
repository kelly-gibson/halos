# HALOS v0.6.0 Formal Specifications & Adversarial Fuzzing (`specs/`, `fuzz/`)

This directory contains the 1:1 HALOS v0.6.0 formal verification models covering
single-root process lifecycles, zero-writable-instant W^X address-space
construction, MAC-free Ring-0 `DomainTable` capability enforcement, non-vacuous
concurrent Sentinel-Core & Sentinel-Logic recovery, Option B per-CPU
`CorePollStack` isolation, multi-core targeted `INVPCID` TLB shootdowns,
mandatory hardware IOMMU DMA safety, boot topology invariants, and disjoint
physical memory ownership.

All formal checks and out-of-TCB `cargo-fuzz` targets execute **unconditionally**
and **fail closed** in Gate `[6/10]` of `scripts/verify_halos_env.sh` via
SHA-256-pinned tool provisioning (`scripts/ensure_formal_tools.sh`).

---

## 1. TLA+ State-Machine Models (`specs/tla/`, 7 Models)

All 7 TLA+ models are strictly finite-state and deadlock-free (deadlock checking
enabled; explicit terminal horizon stuttering where bounded epochs terminate).

| # | Model | Config | Verified HALOS v0.6.0 Safety Invariants |
| :-: | --- | --- | --- |
| 1 | [`Lifecycle.tla`](tla/Lifecycle.tla) | [`Lifecycle.cfg`](tla/Lifecycle.cfg) | `TypeOK`, `SplitStructInvariant` (single-root `ProcessSlotState { lifecycle, cspace, boundLayout, body }`), `WaitFreeTeardownCleanup` (endpoint waiters, `CAP_IRQ` routes, `TraceSession` watchers), `ExactOnceFault`, `MonotonicEpochs` (`NonZeroEpoch`), `NoStaleUse` |
| 2 | [`ConstructorAtomicity.tla`](tla/ConstructorAtomicity.tla) | [`ConstructorAtomicity.cfg`](tla/ConstructorAtomicity.cfg) | `TypeOK`, `FrameConservation`, `ZeroWritableInstantWX` (`PHYS_MAP_BASE` direct-map load -> single final user PTE `RX`/`RO`/`RW`/`NONE`), `TextRelocationForbidden` (`NO-TEXT-RELOC-EVER`), `StagingZeroIpis` (`X86StagingRoot` 0 IPIs -> `X86PublishedRoot` + two-phase `StagedCSpaceOps`), `PublishedBackingIntegrity` (all 6 `RegionBacking` variants) |
| 3 | [`CapFlow.tla`](tla/CapFlow.tla) | [`CapFlow.cfg`](tla/CapFlow.cfg) | `TypeOK`, `BerthZeroPrivilege` (proved under non-circular Byzantine `CoreMint` & cross-domain `Transfer`), `DomainPolicyCeilingsRespected` (`CoreControl`, `DeviceIo`, `IoQueue`, `VfsMount`, `TraceSession`), `LeaseSingleUseNoLeak` (`LeaseUntilReply` auto-revocation), `RevokedSubtreeClosure` (`DomainTable::revoke_subtree` O(1) `GenHandle` invalidation) |
| 4 | [`CoreRecovery.tla`](tla/CoreRecovery.tla) | [`CoreRecovery.cfg`](tla/CoreRecovery.cfg) | `TypeOK`, `UnaffectedWorkersNeverDisturbed` (non-vacuous concurrent worker IPC + independent worker crashes alongside Core/Logic crashes), `ZeroLostWorkerFaults` (priority `SentinelFaultEvent` latch isolated from worker FIFO), `DoubleBufferConsistency` (`TopologyStateRegion` `0x109` Bank A/B mid-write fallback), `StepEffectsAtomicRollback` (`HRNEUNIT` v2 Rune trap rollback), `ZeroOrphanSlots` (in-place Logic rebind + BLAKE3 tamper fail-closed) |
| 5 | [`PollStackIsolation.tla`](tla/PollStackIsolation.tla) | [`PollStackIsolation.cfg`](tla/PollStackIsolation.cfg) | `TypeOK`, `ZeroCrossProcessStackLeak` (Option B per-CPU `PML4[255]` `CorePollStack` across core migration & xAPIC `PollTimeout`), `Pml4Slot255Exclusive`, `ScrubOnExitInvariant` (`PTE.D \/ poll_stack_kernel_dirty` zero-scrub + local `INVPCID`), `CaptureFrameQuiescentOnly` (`0x107` accepted strictly in `QuiescentAwait`) |
| 6 | [`TlbShootdown.tla`](tla/TlbShootdown.tla) | [`TlbShootdown.cfg`](tla/TlbShootdown.cfg) | `TypeOK`, `ZeroStaleTlbAccess` (4-CPU SMP PCID TLB caching vs frame reallocation), `StagingNeverInTlbZeroIpis` (`X86StagingRoot` 0 CR3 visibility / 0 IPIs), `AtMostOneTeardownIpiBatch` (targeted `INVPCID` strictly to `ever_loaded_cpus \ {initiator}`), `DeferredReclaimWaitsForAllAcks` (free outside `KERNEL_STATE` strictly post-ack) |
| 7 | [`IommuDmaSafety.tla`](tla/IommuDmaSafety.tla) | [`IommuDmaSafety.cfg`](tla/IommuDmaSafety.cfg) | `TypeOK`, `BusMasterRequiresActiveIommu` (`require-iommu`, zero `PhysAddr` exposed), `ZeroIllegalDmaAccess` (continuous Byzantine DMA device blocked outside active `DmaPerm` SLPT grant), `StrictDeferredReclaimOrdering` (`SLPT unmap -> QI IOTLB flush -> zero-fill -> Free`), `StaleReclaimerAbaPrevented` (monotonic `grant_epoch`), `FaultContainmentDisablesBusMaster` (`IDT 0x42` disables `BUS_MASTER` before SLPT teardown) |

### Running TLC Locally

```bash
eval "$(./scripts/ensure_formal_tools.sh --print-env)"
for model in Lifecycle ConstructorAtomicity CapFlow CoreRecovery PollStackIsolation TlbShootdown IommuDmaSafety; do
  java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC \
    -workers auto -cleanup -metadir "/tmp/halos-tlc-${model}" \
    -config "specs/tla/${model}.cfg" "specs/tla/${model}.tla"
done
```

---

## 2. Alloy 6 Relational Models (`specs/alloy/`, 3 Models)

All 3 Alloy 6 models use explicit state invariants `Inv[s]` and first-order
relational transitions `Step[s, sNext]`, verified with Alloy 6.2.0 (`-s glucose -n`)
where **every** `check` assertion MUST report `UNSAT` (0 counterexamples) and
**every** `run` non-vacuity witness MUST report `SAT`.

| # | Model | Modeled HALOS v0.6.0 Domain | Checked Commands |
| :-: | --- | --- | --- |
| 1 | [`CSpaceIsolation.als`](alloy/CSpaceIsolation.als) | `.note.halos` v2 `CSpaceLayout` (mandatory Slot 0 `HeapGrant` + optional `TypedSlot`s), Ring-0 `DomainPolicy` ceilings (`BERTH_ZERO_PRIVILEGE` under Byzantine `CoreMint`), `LeaseUntilReply` auto-revocation, `DomainTable::revoke_subtree` | 2 `run` witnesses (`SAT`), 6 `check` assertions (`UNSAT`) |
| 2 | [`TopologyInvariants.als`](alloy/TopologyInvariants.als) | `SystemBootManifest` (`HTOPOMAN`), unique `boot_wave = 0` (`SupervisorCore`), acyclic `DependsOn` & restart-notification edges (`vfs-svc -> virtio-blk`, `trace-svc -> virtio-console`), `HardwareIommu` vs `ParavirtIoQueue` exclusivity, endpoint capacity (`<= 64`), Core <-> Kernel bijection across `CoreRecovery` | 2 `run` witnesses (`SAT`), 4 `check` assertions (`UNSAT`) |
| 3 | [`RegionOwnership.als`](alloy/RegionOwnership.als) | Disjoint physical-frame ownership across all v0.6.0 `FrameState`s (`Free`, `Kernel`, `PageTable`, `UserRam`, `DmaPinned`, `IoQueuePool`, `TopologyState`, `TraceRing`), 6-variant `RegionBacking`, strict W^X + `Protection::None` Guard + `TextRelocationForbidden`, MSI-X Table/PBA BAR page exclusion, per-CPU `CorePollStack` `PML4[255]` isolation | 2 `run` witnesses (`SAT`), 9 `check` assertions (`UNSAT`) |

### Running Alloy 6 Locally

```bash
eval "$(./scripts/ensure_formal_tools.sh --print-env)"
for model in CSpaceIsolation TopologyInvariants RegionOwnership; do
  java --enable-native-access=ALL-UNNAMED -jar "$ALLOY_JAR" \
    exec -s glucose -n -f -t none -o "/tmp/halos-alloy-${model}" \
    "specs/alloy/${model}.als"
done
```

---

## 3. Out-of-TCB `cargo-fuzz` Suite (`fuzz/`, 5 Targets)

The standalone `fuzz/` workspace (`fuzz/Cargo.toml` with `[workspace]`,
explicitly out-of-TCB per `QA-034 §2b` and zero references from any shipped
manifest) builds 5 AddressSanitizer + coverage-guided libFuzzer harnesses with
deterministic seeded corpora under `fuzz/corpus/<target>/`:

| Target | Fuzz Scope & Verified Properties |
| --- | --- |
| [`fuzz_elf_note_halos`](../fuzz/fuzz_targets/fuzz_elf_note_halos.rs) | `halos-berth` 64-bit ELF + `.note.halos` v2 (`0x4841_0002` `ProgramAbi`, `0x4841_0003` `CSpaceLayout`), W^X, non-overlap, stackless `PT_TLS` ban, & `NO-TEXT-RELOC-EVER` |
| [`fuzz_rune_unit`](../fuzz/fuzz_targets/fuzz_rune_unit.rs) | `halos-rune-vm` 96 B `HRNEUNIT` v2 `Unit::parse` (raw + BLAKE3-resealed), `UnitKind 1..=4` opcode/call-graph verifier, & transactional fuel-bounded `Vm` rollback |
| [`fuzz_wire_codec`](../fuzz/fuzz_targets/fuzz_wire_codec.rs) | `halos-abi` `WireCodec` (`SystemBootManifest`, privileged/storage/console/rng/net/ioqueue/trace-ctrl codecs + round-trip stability) & `halos-trace` binary `HTRACE02` stream/event decoder |
| [`fuzz_vfs_ondisk`](../fuzz/fuzz_targets/fuzz_vfs_ondisk.rs) | `halos-vfs-svc` 4 KiB `SuperblockV2`, `WalBlockV2`, `CatalogRootBlock`, `InodeRecordV2`/extent/alloc/snap/freed block decoders (raw + checksum-resealed) + arbitrary op sequences on in-memory `MemBlockDev` with cold remount & `scrub_volume` |
| [`fuzz_hlossig2`](../fuzz/fuzz_targets/fuzz_hlossig2.rs) | `halos-sign` 136 B `HLOSSIG2` footer, Ed25519 torsion/blocklist/signature verification, & `halos-abi` `HALOS_BUNDLE` v2 directory parser (raw + BLAKE3-resealed) |

### Running `cargo-fuzz` Locally

```bash
cargo fuzz build --fuzz-dir fuzz
for target in fuzz_elf_note_halos fuzz_rune_unit fuzz_wire_codec fuzz_vfs_ondisk fuzz_hlossig2; do
  cargo fuzz run --fuzz-dir fuzz "$target" "fuzz/corpus/${target}" -- -runs=2000 -max_total_time=10
done
```
