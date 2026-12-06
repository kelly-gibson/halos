# HALOS v0.5.0 Formal Specifications (`specs/`)

This directory contains the formal verification models for HALOS v0.5.0
Milestone M5 covering kernel lifecycle state machines, atomic two-phase W^X
address-space construction & cross-ASLR stackless rehydration, capability
confinement & revocation, BLAKE3 Sentinel-Core recovery, topology graph
invariants, and exclusive physical memory ownership.

## TLA+ State-Machine Models (`specs/tla/`)

All 4 TLA+ models are strictly finite-state and deadlock-free (with explicit
terminal horizon stuttering where bounded epochs or full revocations terminate).

| Model | Config | Verified Safety Invariants |
|---|---|---|
| [`Lifecycle.tla`](tla/Lifecycle.tla) | [`Lifecycle.cfg`](tla/Lifecycle.cfg) | `TypeOK`, `ExactOnceFault` (at most one `FaultNotification` per `(pid, epoch)`), `MonotonicEpochs`, `NoStaleUse` (bounded `acceptedUses` log proving every accepted invocation matched the live epoch at use time and stale epochs never succeed) |
| [`ConstructorAtomicity.tla`](tla/ConstructorAtomicity.tla) | [`ConstructorAtomicity.cfg`](tla/ConstructorAtomicity.cfg) | `TypeOK`, `FrameConservation` (`free + staged + committed == TotalFrames`), `WXZeroSurvivor` (real Step 2 `RW` staging -> Step 4 `ResealSegment` to `RO`/`RX` before Step 8 commit, zero `RWX` survivors), `AtomicCommitOrRollback` |
| [`CapFlow.tla`](tla/CapFlow.tla) | [`CapFlow.cfg`](tla/CapFlow.cfg) | `TypeOK`, `NoForgedAuthority` (strict rights attenuation `rights' ⊆ rights`), `BerthZeroPrivilege` (Berth holds zero kernel/DeviceIo authority), `RevokedImpliesUnusable` (generational BFS subtree closure + disjoint `usedSlots`) |
| [`CoreRecovery.tla`](tla/CoreRecovery.tla) | [`CoreRecovery.cfg`](tla/CoreRecovery.cfg) | `TypeOK`, `WorkersUninterrupted` (sibling workers remain live at original epoch across Core fault & recovery), `FailClosedOnTamper` (BLAKE3 mismatch halts without reconstruction), `ReconciledMatchesKernel` (`QueryProcessTable` completeness) |

### Running TLC (TLA+ Model Checker)

```bash
java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC -config specs/tla/Lifecycle.cfg specs/tla/Lifecycle.tla
java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC -config specs/tla/ConstructorAtomicity.cfg specs/tla/ConstructorAtomicity.tla
java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC -config specs/tla/CapFlow.cfg specs/tla/CapFlow.tla
java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC -config specs/tla/CoreRecovery.cfg specs/tla/CoreRecovery.tla
```

## Alloy 6 Relational Models (`specs/alloy/`)

All 3 Alloy 6 models express safety properties as explicit state predicates
`Inv[s: State]` (never assumed as global `fact` axioms), prove non-vacuity via
`run Witness { ... } for 5`, and verify `InitEstablishesInv` and
`InductivePreservation` (`all s, s': State | Inv[s] and Step[s, s'] implies Inv[s']`)
up to scope 12.

| Model | Transitions (`Step[s, s']`) | Checked Assertions (Scope 12) |
|---|---|---|
| [`CSpaceIsolation.als`](alloy/CSpaceIsolation.als) | `CoreMint`, `Delegate`, `RevokeSubtree` | `Witness` (scope 5), `InitEstablishesInv`, `InductivePreservation`, `BerthHasNoKernelAuthority` |
| [`TopologyInvariants.als`](alloy/TopologyInvariants.als) | `AddNode`, `AddEdge`, `AddDependency`, `DestroyProcess` | `Witness` (scope 5), `InitEstablishesInv`, `InductivePreservation` |
| [`RegionOwnership.als`](alloy/RegionOwnership.als) | `CreateSpace`, `MapRegion`, `DestroyProcess` | `Witness` (scope 5), `InitEstablishesInv`, `InductivePreservation` |

### Running Alloy 6 Analyzer

```bash
java -jar "$ALLOY_JAR" exec -o - specs/alloy/CSpaceIsolation.als
java -jar "$ALLOY_JAR" exec -o - specs/alloy/TopologyInvariants.als
java -jar "$ALLOY_JAR" exec -o - specs/alloy/RegionOwnership.als
```

### Automated Verification in `scripts/verify_halos_env.sh`

Gate 9 of `scripts/verify_halos_env.sh` validates the presence of all 4 TLA+
and 3 Alloy 6 models and automatically invokes `tlc2.TLC` when `TLA2TOOLS_JAR`
is set and the Alloy 6 CLI when `ALLOY_JAR` is set.
