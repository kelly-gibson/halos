# HALOS Standard Engineering Workflow

**Status:** Mandatory for all feature, architecture, and kernel changes on `dev/v0.5.0-staging` and `main`.

## Guiding Ethos

Every change in HALOS is judged against the v0.5.0 architectural principles:
- *"Policy is never trusted. Mechanism is never clever. What the system is allowed to say is exactly, and only, what the ABI permits."* (`SENTINEL-SPEC v0.5.0`)
- Structural safety over procedural defensive checks (make illegal states unrepresentable).
- Zero external crates in the trusted base (`#![no_std]`, `#![forbid(unsafe_code)]` outside minimal audited arch/runtime seams).
- Radical simplicity and auditability: fewer moving parts, minimal LOC, deterministic O(1) or strictly bounded complexity, zero hidden allocations.

## Four-Stage Delivery Loop

Every landed feature or milestone passes through four mandatory stages:

1. **Stage 1 — Executor Implementation:**
   An Executor subagent implements the scoped milestone/feature strictly against the normative v0.5.0 specs, writing `#![no_std]` hygiene, invariant, and adversarial tests, and passing `cargo test`, `clippy -D warnings`, `x86_64-unknown-none`, Miri (where applicable), and QEMU KVM PVH `kernel-test`.

2. **Stage 2 — Adversarial Senior Architect Review (Two-Tier Reviewer Policy):**
   A fresh Senior Architect subagent (independent context, zero author bias) performs an adversarial audit of the Executor's diff and touched files:
   - **Landing PRs / Routine Features:** Reviewed by **Gemini 4 Neon (High)** — fast turnaround with razor-sharp focus on Rust type-system soundness, local logic bugs, and simplicity.
   - **Significant Milestones (M0–M6 gates, security boundaries, arch/MMU overhauls):** Reviewed by **Gemini 4 Carbon (High)** — deep audit of hardware/kernel security, cross-crate architectural duplication, hot-path performance, and spec invariants.

   Every review evaluates:
   - **HALOS Spec Alignment & Trust Boundaries:** Does the change preserve mechanism/policy separation, capability confinement, epoch invariants, and `#![no_std]` zero-dep discipline?
   - **Craft, Simplicity & Elegance:** Where can unnecessary LOC, boilerplate, duplicated state, over-abstraction, or defensive dead code be deleted or simplified?
   - **Soundness & Edge Cases:** Stack pressure, integer overflow, memory ordering (`ADR-0001`), concurrency/IRQ safety, and rollback atomicity.
   - Output is a concrete, prioritized **Refactor & Audit Checklist** (`[MUST-FIX]`, `[SIMPLIFY]`, `[NIT]`) with exact file/line citations.

3. **Stage 3 — Executor Refactor Pass:**
   The Architect's audit is handed back to an Executor subagent, which resolves every `[MUST-FIX]` and `[SIMPLIFY]` finding, removes unnecessary LOC/complexity, and re-runs all verification gates (host tests, clippy `-D warnings`, bare-metal `x86_64-unknown-none`, Miri, and QEMU KVM PVH `kernel-test`).

4. **Stage 4 — Coordinator Final Approval & Commit:**
   The Coordinator reviews the post-refactor diff against the Architect's checklist, runs the full verification suite independently, approves the PR/commit, and records the milestone cleanly in Git.
