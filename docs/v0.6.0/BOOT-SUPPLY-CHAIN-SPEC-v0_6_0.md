# BOOT-SUPPLY-CHAIN-SPEC — Declarative `SystemBootManifest`, `HLOSSIG2` Signed Boot, Reproducibility, & MicroVM Deployment

**Version:** 0.6.0 (Normative)  
**Status:** Normative Boot Topology, Cryptographic Supply Chain, & Operations Freeze  
**Supersedes:** `HALOS-PRODUCTION-ROADMAP.md §M6` (v0.5.0) and ABI/build sections of `docs/ops/DEPLOYMENT-AND-RUNBOOKS.md`  
**Companion Specifications:**
- `SENTINEL-SPEC-v0_6_0.md` (Pure Slot-Capability ABI, `DomainPolicy`, `CoreController`, `OpSelector` `0..=7` & `0x100..=0x109`, `SyscallStatus` `0..=13`)
- `SENTINELPROC-CONTRACT-v0_6_0.md` (`halos-runec`, `HRNEUNIT` v2 `96`-byte header, `UnitKind` `1..=4`)
- `IOMMU-IO-SPEC-v0_6_0.md` (ACPI `DMAR`/`IVRS`/`MCFG` ECAM, 64-bit BARs `>= 4 GiB`, `IommuDomain`, Firecracker `IoQueue`)
- `HTRACE-SPEC-v0_6_0.md` (Binary `HTRACE02` telemetry framing & symbol-resolved `halos-trace-replay`)
- `VFS-SPEC-v0_6_0.md` (4 KiB CoW Merkle volume & host `SIGKILL` crash-loop qualification)
- `CODING-STANDARDS-P10.md` (`HALOS-P10` NASA/JPL *Power of Ten* Rust rules, centralized `[lints]` / `clippy.toml`, & Ring-0 `<= 16 KiB` `-Z emit-stack-sizes` verification)

---

## 0. Summary of Normative v0.5.0 → v0.6.0 Changes

HALOS v0.6.0 closes all supply-chain, boot-orchestration, reproducibility, and microVM readiness gaps identified in `AUDIT-BASELINE-v0_5_0.md`:

1. **`HALOS_BUNDLE` v2 & `BundleKind::SystemTopology` (`SystemBootManifest`):** Replaces boot-module filename sniffing in `sentinel-core` and `kernel/init.rs` with a declarative, BLAKE3-measured, Ed25519-signed `SystemBootManifest` compiled by `mkinitrd` and executed by `sentinel-core` (`CoreController`), booting **all** system daemons (`berth`, `sentinel-logic`, `virtio-blk`, `vfs-svc`, `trace-svc`, workloads) concurrently inside one persistent production image.
2. **Deletion of `DEFAULT_QUAL_BOOT_PUBKEY_HEX` & Fail-Closed `build.rs` Key Gate:** Deletes the RFC 8032 §7.1 Test Vector 1 fallback key from `src/boot/modules.rs`. Under `--features require-signed-boot`, `build.rs` emits `compile_error!` if `HALOS_BOOT_PUBKEY_HEX` is unset **or** matches a hardcoded blocklist of known RFC 8032 / repository test keys (unless the explicit `insecure-ci-test-signing-key` feature is enabled, which `scripts/audit_tcb.sh --release` rejects fail-closed).
3. **Upgrade `HLOSSIG1` → `HLOSSIG2` (`136`-Byte Authenticated Envelope):** Embeds `key_id: [u8; 8]`, monotonic anti-rollback `rollback_svn: u64`, `target_arch_flags: u32`, and `build_epoch: u64` **inside the RFC 8032 Ed25519 signed message**, enforcing anti-rollback and IOMMU/platform profile matching before any boot entry is parsed.
4. **True End-to-End Bit-for-Bit Reproducibility & Literal Zero-Crate Ring 0:** Pins a dated compiler in `rust-toolchain.toml` (`nightly-2026-12-05`, distributing `rustc 1.102.0-nightly (61893d563 2026-12-04)`), eliminates the 8-crate Ring-0 allowlist in `audit_tcb.sh`, enforces `CODING-STANDARDS-P10.md` (`HALOS-P10`), and verifies bit-for-bit reproducibility of **both** the `halos` Ring-0 kernel ELF **and** the complete multi-service signed `HALOS_BUNDLE` v2 (`halos-system-bundle.signed.img` + all `HRNEUNIT` v2 units).
5. **Permanent Daemon Lifecycle & MicroVM Readiness:** Purges port `0xf4` self-termination, `MAX_DISPATCH_SLICES`, and trace-completion exits from Ring 0; isolates qualification shutdown inside an unprivileged `apps/qual-runner` actor holding `ExpectedCapKind::SystemShutdown`; aligns all ops ABI tables; and standardizes Firecracker (`--enable-pci` + `IoQueue`), Cloud Hypervisor (ECAM + 64-bit BARs + `virtio-iommu`), QEMU `q35,iommu=on`, Xen PVH, and UEFI deployments on `halos-system-bundle.signed.img`.

---

## 1. `HALOS_BUNDLE` v2 & Declarative `SystemBootManifest`

### 1.1 `HALOS_BUNDLE` v2 Wire Format (`halos-abi::bundle`)

All fields are little-endian with zero unvalidated gaps or overlapping entry slices:

```rust
pub const BUNDLE_MAGIC: [u8; 8]       = *b"HLOSBNDL";
pub const BUNDLE_VERSION: u32         = 2;
pub const BUNDLE_HEADER_SIZE: usize   = 56;
pub const BUNDLE_ENTRY_SIZE: usize    = 84;
pub const BUNDLE_NAME_SIZE: usize     = 32;
pub const MAX_BUNDLE_ENTRIES: usize   = 32; // Expanded from 16 to host full multi-service OS
pub const BUNDLE_HASH_DOMAIN: &str    = "HALOS v0.6.0 boot bundle";

#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum BundleKind {
    /// Raw ELF64 program image (`EI_OSABI == HALOS_ELF_OSABI = 0x53`).
    ElfImage       = 1,
    /// Host-pre-parsed `ManifestBuf` exclusively for Ring-0 launch of `sentinel-core`.
    BootManifest   = 2,
    /// Ahead-of-time compiled BLAKE3-verified `HRNEUNIT` v2 bytecode unit.
    RuneUnit       = 3,
    /// Canonical wire-encoded `SystemBootManifest` (`system.topology`).
    SystemTopology = 4,
}
```

- **Header (`[0..56]`):** `magic: [u8; 8]` (`b"HLOSBNDL"`), `version: u32` (`2`), `entry_count: u32` (`1..=32`), `total_size: u64`, `bundle_blake3: [u8; 32]` (`BLAKE3::new_derive_key(BUNDLE_HASH_DOMAIN)` over `bytes[0..24] || bytes[56..total_size]`).
- **Entry Table (`[56 .. 56 + entry_count * 84]`):** `name: [u8; 32]` (non-empty UTF-8, strictly zero-padded tail, unique across archive), `kind: BundleKind` (`u32`), `offset: u64`, `len: u64` (`> 0`), `entry_blake3: [u8; 32]` (unkeyed BLAKE3 over `bytes[offset..offset + len]`).
- **Mandatory Archive Well-Formedness (`mkinitrd` & Ring-0 `BootModuleRegistry`):**
  Every bootable `HALOS_BUNDLE` v2 MUST contain:
  1. Exactly **one** entry with `kind == BundleKind::SystemTopology` (canonical name `"system.topology"`),
  2. `"sentinel-core.elf"` (`BundleKind::ElfImage`), and
  3. `"sentinel-core.manifest"` (`BundleKind::BootManifest`).
  Missing or duplicate `BundleKind::SystemTopology` entries fail closed at boot (`BootModuleError::MissingOrDuplicateSystemTopology`).

### 1.2 Normative `SystemBootManifest` Binary Schema

`mkinitrd` compiles a human-auditable topology file (`deploy/topologies/production.toml` or `deploy/topologies/qual.toml`) into a pointer-free, canonical `WireCodec` `SystemBootManifest` (`magic = *b"HTOPOMAN"`, `version = 1`), cross-validating every referenced `ModuleId`, `DomainId`, `EndpointId`, `GroupId`, and ELF `.note.halos` descriptor (`HALOS_NOTE_TYPE_ABI_V2 = 0x4841_0002` and `HALOS_NOTE_TYPE_CSPACE_SCHEMA = 0x4841_0003`; legacy v0.5.0 `0x4841_0001` binaries fail closed) at build time:

```rust
pub const SYSTEM_TOPOLOGY_MAGIC: [u8; 8] = *b"HTOPOMAN";
pub const SYSTEM_TOPOLOGY_VERSION: u32   = 1;

pub const MAX_BOOT_DOMAINS: usize        = 16;
pub const MAX_BOOT_ENDPOINTS: usize      = 64;
pub const MAX_BOOT_GROUPS: usize         = 16;
pub const MAX_BOOT_SERVICES: usize       = 24;
pub const MAX_BOOT_SLOT_GRANTS: usize    = 128;
pub const MAX_BOOT_EDGES: usize          = 64;
pub const MAX_BOOT_DEVICE_BINDINGS: usize = 16;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DomainBootSpec {
    pub id: DomainId,                  // DomainId(1) reserved for Sentinel-Core root
    pub parent: Option<DomainId>,      // Must reference an earlier DomainBootSpec
    pub name: [u8; 32],
    pub policy: DomainPolicy,          // Monotonically attenuated from parent.policy
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct EndpointBootSpec {
    pub id: EndpointId,
    pub owner_domain: DomainId,
    pub peer_domain: Option<DomainId>, // Explicit cross-domain IPC bridge authorization
    pub tier_b_bulk_quota: u8,         // Max 64 KiB bulk buffers reserved for this endpoint
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GroupBootSpec {
    pub id: GroupId,
    pub domain: DomainId,
    pub member_count: u32,
    /// Ordered service indices (`0..service_count`); populates `PolicyEvent.group_members`.
    pub ordered_service_indices: [u16; 32],
}

/// Device isolation mode cross-referenced to `IOMMU-IO-SPEC-v0_6_0.md`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum DeviceIsolationMode {
    /// Hardware VT-d / AMD-Vi / `virtio-iommu` SLPT domain (`ExpectedCapKind::DeviceIo`).
    /// Fails closed if `HLOSSIG2.target_arch_flags` or host lacks active hardware IOMMU!
    HardwareIommu {
        iommu_domain: DomainId,
        rights: IoClass,
    },
    /// Kernel-validated VirtIO descriptor queue (`ExpectedCapKind::IoQueue`) for
    /// vIOMMU-less microVMs (Firecracker `--enable-pci`). Requires `ALLOW_PARAVIRT_IOQUEUE`.
    ParavirtIoQueue {
        queue_index: u16,
        max_descriptors: u16,
    },
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PciMatchRule {
    pub vendor_id: u16,                // e.g., `0x1AF4` (Red Hat / VirtIO)
    pub device_id: u16,                // e.g., `0x1042` / `0x1001` (virtio-blk); `0` = match by class_code_mask
    pub class_code_mask: u32,          // 24-bit class/subclass/prog-if or `0` for any
    pub instance_ordinal: u8,          // Deterministic match ordinal (`0` = first BDF in ECAM order; resolved via `cap_invoke::FIND_PCI_DEVICE = 0x07`, `QA-008`)
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DeviceBindingSpec {
    pub match_rule: PciMatchRule,
    pub isolation: DeviceIsolationMode,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BootGrantKind {
    Endpoint { endpoint: EndpointId, rights: EpRights },
    ImageRead { module_id: ModuleId },
    DeviceBinding { binding_idx: u16 },
    TraceSession {
        scope: TraceScope,
        rights: TraceClass,
        ring_pages_per_cpu: u16,
        exclude_owner_domain: bool,
    },
    VfsMount {
        volume_id: VolumeId,
        volume_epoch: Epoch,
        rights: MountRights,
    },
    /// Permitted ONLY when target service's `DomainPolicy.allow_shutdown == true`
    /// AND `HLOSSIG2` carries `ARCH_FLAG_QUALIFICATION_IMAGE`.
    SystemShutdown,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ServiceSlotGrantSpec {
    pub service_idx: u16,
    pub target_slot: CapSlot,          // Validated against ELF `.note.halos` `CSpaceLayout`!
    pub grant: BootGrantKind,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ServiceBootSpec {
    pub name: [u8; 32],
    pub elf_module: ModuleId,          // Must reference a `BundleKind::ElfImage`
    pub domain: DomainId,
    pub group: Option<GroupId>,
    pub budget: ResourceBudget,
    pub priority: u8,                  // 0..64 static priority
    pub placement: PlacementHint,
    pub entry_endpoint: EndpointId,
    /// `0` = Bootstrap parser (`berth`); `1` = Core infrastructure (`sentinel-logic`,
    /// `virtio-blk`, `trace-svc`); `2` = Dependent daemons/workloads (`vfs-svc`, `apps/*`).
    pub boot_wave: u8,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct EdgeBootSpec {
    pub from_service_idx: u16,
    pub to_service_idx: u16,
    pub kind: EdgeKind,                // Link | Monitor | DependsOn | MemberOf | Observes
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SystemBootManifest {
    pub magic: [u8; 8],                // *b"HTOPOMAN"
    pub version: u32,                  // 1
    pub supervision_policy_unit: ModuleId, // `BundleKind::RuneUnit` (`UnitKind::Policy`)
    pub bootstrap_manifest_module: ModuleId, // `BundleKind::BootManifest` for unique `boot_wave == 0` service (`QA-025`)
    pub domain_count: u32,
    pub domains: [DomainBootSpec; MAX_BOOT_DOMAINS],
    pub endpoint_count: u32,
    pub endpoints: [EndpointBootSpec; MAX_BOOT_ENDPOINTS],
    pub group_count: u32,
    pub groups: [GroupBootSpec; MAX_BOOT_GROUPS],
    pub device_binding_count: u32,
    pub device_bindings: [DeviceBindingSpec; MAX_BOOT_DEVICE_BINDINGS],
    pub service_count: u32,
    pub services: [ServiceBootSpec; MAX_BOOT_SERVICES],
    pub slot_grant_count: u32,
    pub slot_grants: [ServiceSlotGrantSpec; MAX_BOOT_SLOT_GRANTS],
    pub edge_count: u32,
    pub edges: [EdgeBootSpec; MAX_BOOT_EDGES],
}
```

### 1.3 Concurrent Boot Sequence (Zero Filename Sniffing)

1. **Ring-0 Bring-Up (`src/kernel/init.rs`):**
   - Seals PVH boot-module physical frames, verifies `HLOSSIG2` + `HALOS_BUNDLE` v2 (§2), initializes ACPI (`MADT`, `MCFG`, `DMAR`/`IVRS`), IOMMU domains (`IOMMU-IO-SPEC-v0_6_0.md`), and per-CPU SMP `PerCpu` state across `0..online_cpus`.
   - Registers root `DomainId(1)` in `DomainTable` (`allow_shutdown = is_qualification_image()`), constructs `SupervisorSlot` (`ProcessId(1)`, `SlotRole::SupervisorCore`) from `sentinel-core.manifest` + `sentinel-core.elf`, maps `TopologyStateRegion` (`RegionBacking::TopologyState`), installs `SupervisorCore` (`CapSlot(1)`) + `EndpointSendRecv(CORE_ENTRY_EP)` (`CapSlot(2)`) + `ImageRead(system.topology)` (`CapSlot(3)`, `QA-021 §3a`, `QA-024`), activates `SupervisorSlot`, and enters the **permanent multi-core scheduler loop** across BSP and all APs (`return_to_ring3 -> !` / `ap_idle_loop -> !`).
2. **Ring-3 `sentinel-core` Topology Enactment:**
   - Decodes `system.topology`, registers child domains via `OpSelector::ManageDomain` (enforcing `DomainPolicy::BERTH_ZERO_PRIVILEGE` on Berth's domain), creates all declared IPC endpoints (`CREATE_ENDPOINT`), populates `CoreController` groups/edges, constructs `berth` (`boot_wave == 0`), and then concurrently drives all `boot_wave >= 1` services through `BerthParseReq` (`LeaseUntilReply`) → `validate_manifest` → `ConstructAddressSpace` → `CommitTopologyRegion` → `ActivateProcess`, loading `supervision_policy_unit` into `sentinel-logic` (`LOGIC_LOAD_UNIT_TAG`).

---

## 2. Fail-Closed `require-signed-boot` & `HLOSSIG2` Cryptographic Envelope

### 2.1 Deletion of Default Test Key & `build.rs` Compile-Time Enforcement

> [!CAUTION]
> **Normative Supply-Chain Invariant (`NO-DEFAULT-PUBKEY`):** `DEFAULT_QUAL_BOOT_PUBKEY_HEX` is permanently deleted from `src/boot/modules.rs`. A kernel compiled with `--features require-signed-boot` MUST NEVER contain a default or fallback public key.

`build.rs` at the repository root enforces the following compile-time gates (`cargo:rerun-if-env-changed=HALOS_BOOT_PUBKEY_HEX` and `cargo:rerun-if-env-changed=HALOS_MIN_ROLLBACK_SVN`):

1. **Missing Key Rejection:** When `CARGO_FEATURE_REQUIRE_SIGNED_BOOT` is set, if `HALOS_BOOT_PUBKEY_HEX` is unset or empty, `build.rs` emits:
   ```rust
   compile_error!("HALOS_BOOT_PUBKEY_HEX must be explicitly provided (64 hex chars) when building with `--features require-signed-boot`.");
   ```
2. **Hardcoded Test/Known-Seed Blocklist:** `build.rs` decodes `HALOS_BOOT_PUBKEY_HEX` (failing compilation on non-64-char hex, small-order/identity points, or non-canonical Edwards `y >= p`) and compares against the mandatory blocklist of publicly known keys:
   - `[0x00; 32]` (all-zeros) and `[0x01, 0x00, .., 0x00]` (Ed25519 identity point)
   - `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` (RFC 8032 §7.1 Test 1 — the retired v0.5.0 default!)
   - `3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c` (RFC 8032 §7.1 Test 2)
   - `fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025` (RFC 8032 §7.1 Test 3)
   - `ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf` (RFC 8032 §7.1 SHA(abc))
   - Public keys derived from repository unit-test seeds `[0x24; 32]`, `[0x42; 32]`, `[0x77; 32]`, `[0x88; 32]`, and `[0xAB; 32]`.
3. **Mutually Audited CI Escape Hatch (`ARCH-QA-LOG QA-024`):** If `HALOS_BOOT_PUBKEY_HEX` matches any blocklisted key (still requiring an explicit 64-hex torsion-free canonical Ed25519 key — never a default fallback), `build.rs` emits `compile_error!("Refusing to embed blocklisted RFC 8032 / test public key under `require-signed-boot`.")` **unless** `--features insecure-ci-test-signing-key` is explicitly passed. Enabling `insecure-ci-test-signing-key` unconditionally embeds a static symbol `__HALOS_INSECURE_CI_TEST_KEY_ACTIVE` into `.rodata`, which `scripts/audit_tcb.sh --release` inspects via `llvm-nm` / `Cargo.toml` and **rejects unconditionally (`exit 1`)** for all release artifacts. When `require-signed-boot` is disabled and `HALOS_BOOT_PUBKEY_HEX` is unset, `TRUSTED_BOOT_PUBKEY` is `None` (zero embedded default key bytes) and unsigned dev bundles carry `arch_flags = 0` (`!ARCH_FLAG_QUALIFICATION_IMAGE`).

### 2.2 Canonical `136`-Byte `HLOSSIG2` Trailer (`crates/halos-sign`)

`HLOSSIG1` (`104` bytes) is superseded by `HLOSSIG2` (`136` bytes) appended immediately after `HALOS_BUNDLE` (`bytes.len() == hdr.total_size as usize + 136`):

| Trailer Offset | Size | Field | Type | Normative Constraints |
| :---: | :---: | :--- | :---: | :--- |
| `0..8` | `8` | `magic` | `[u8; 8]` | Exact ASCII **`b"HLOSSIG2"`** (`SIG_TRAILER_MAGIC_V2`). |
| `8..16` | `8` | `key_id` | `[u8; 8]` | `BLAKE3_derive("HALOS-v0.6.0-SIGN-KEYID-v2", pubkey)[0..8]`, verified in constant time. |
| `16..24` | `8` | `rollback_svn` | `u64` LE | Security Version Number (`>= 1`). Rejected (`SignError::RollbackSvnTooLow`) if `< TRUSTED_MIN_ROLLBACK_SVN` (pinned via `HALOS_MIN_ROLLBACK_SVN`, default `1`). |
| `24..28` | `4` | `target_arch_flags` | `u32` LE | Bitmask (`ARCH_FLAG_*`, see below); undefined bits (`bits 4..32`) MUST be `0`. |
| `28..32` | `4` | `reserved` | `u32` LE | Must equal `0` (`SignError::NonZeroReserved` otherwise). |
| `32..40` | `8` | `build_epoch` | `u64` LE | Deterministic UTC `SOURCE_DATE_EPOCH` build timestamp. |
| `40..72` | `32` | `pubkey` | `[u8; 32]` | Compressed RFC 8032 Ed25519 verifying key (torsion-free, canonical `y < p`). |
| `72..136` | `64` | `signature` | `[u8; 64]` | Canonical RFC 8032 Ed25519 signature (`S < L`, non-malleable). |

#### `target_arch_flags` Bitmask Definitions
- `bit 0` (`0x01`, `ARCH_FLAG_X86_64`): Mandatory (`1`) on x86_64 kernels.
- `bit 1` (`0x02`, `ARCH_FLAG_REQ_HARDWARE_IOMMU`): Kernel MUST verify active Intel VT-d (`DMAR`), AMD-Vi (`IVRS`), or `virtio-iommu` DMA translation before launching `sentinel-core`; fails boot closed if absent.
- `bit 2` (`0x04`, `ARCH_FLAG_ALLOW_PARAVIRT_IOQUEUE`): Permits `MintIoQueue` (`ExpectedCapKind::IoQueue`) for vIOMMU-less Firecracker deployments. Mutually auditable against deployment profile.
- `bit 3` (`0x08`, `ARCH_FLAG_QUALIFICATION_IMAGE`): Permits `SystemBootManifest` to grant `BootGrantKind::SystemShutdown` to `apps/qual-runner`. Forbidden (`0`) in production images!

#### Exact `90`-Byte Ed25519 Signed Transcript (`BUNDLE_SIG_DOMAIN_V2`)

```rust
pub const BUNDLE_SIG_DOMAIN_V2: &[u8; 26] = b"HALOS-v0.6.0-BUNDLE-SIG-v2";
pub const KERNEL_SIG_DOMAIN_V2: &[u8; 26] = b"HALOS-v0.6.0-KERNEL-SIG-v2";
pub const SIG_TRANSCRIPT_V2_SIZE: usize   = 90;
```

`SigningKey::sign` and `verify_signed_bundle_v2` construct the exact 90-byte message using `BUNDLE_SIG_DOMAIN_V2` over `bundle_blake3` (while detached Tier-2 UEFI kernel signatures `\HALOS\KERNEL.SIG` construct the identical 90-byte layout using `KERNEL_SIG_DOMAIN_V2` over unkeyed `BLAKE3(halos-kernel.elf)`, preventing kernel/bundle cross-artifact confusion while keeping the Ring-0 `halos` ELF byte-identical across PVH and UEFI; `ARCH-QA-LOG QA-036 §2`):
```text
msg[0..26]  = b"HALOS-v0.6.0-BUNDLE-SIG-v2"
msg[26..34] = key_id[0..8]
msg[34..42] = rollback_svn.to_le_bytes()
msg[42..46] = target_arch_flags.to_le_bytes()
msg[46..50] = [0, 0, 0, 0] // reserved
msg[50..58] = build_epoch.to_le_bytes()
msg[58..90] = bundle_blake3[0..32]
```

**Single-Pass Verification Order (`verify_signed_bundle_v2`):**
1. Validate total slice length, `b"HLOSSIG2"` magic, `reserved == 0`, valid `target_arch_flags`, and `rollback_svn >= min_svn`.
2. Recompute expected `key_id` from `pubkey` and verify `ct_eq_8(&trailer.key_id, &expected_key_id)` and, when `expected_pubkey` is `Some`, `ct_eq_32(&trailer.pubkey, expected_pubkey)`.
3. Parse `BundleView` (`version == 2`) over `bytes[..payload_len]` and verify whole-bundle keyed BLAKE3 + every per-entry BLAKE3 in constant time (`ct_eq_32`).
4. Verify canonical RFC 8032 Ed25519 signature (`S < L`, non-small-order `pubkey` and `R`) over the 90-byte transcript `msg`.
5. Enforce `target_arch_flags` against live hardware capabilities (`ARCH_FLAG_REQ_HARDWARE_IOMMU` -> active IOMMU required; `!ARCH_FLAG_ALLOW_PARAVIRT_IOQUEUE` -> reject any `DeviceIsolationMode::ParavirtIoQueue` binding in `system.topology` and any runtime `MintIoQueue` on signed bundles with `BootModuleError::ParavirtIoQueueNotAllowed` / `PermissionDenied`, `QA-037 §3c`; `!ARCH_FLAG_QUALIFICATION_IMAGE` -> reject any `BootGrantKind::SystemShutdown` or `allow_shutdown` domain in `system.topology`).

---

## 3. True Reproducible Builds & TCB Supply-Chain Gate

### 3.1 Pinned Toolchain (`rust-toolchain.toml`)

Floating `channel = "nightly"` is prohibited across `rust-toolchain.toml`, `.github/workflows/ci.yml`, and `scripts/*`. `rust-toolchain.toml` pins the exact dated Rustup nightly snapshot distributing the verified `rustc 1.102.0-nightly (61893d563 2026-12-04)` (LLVM `23.1.7`) compiler (`ARCH-QA-LOG QA-034 §2`):

```toml
[toolchain]
# Distributes rustc 1.102.0-nightly (61893d563 2026-12-04), LLVM 23.1.7
channel = "nightly-2026-12-05"
components = ["rustfmt", "clippy", "llvm-tools-preview", "rust-src", "miri"]
profile = "minimal"
targets = ["x86_64-unknown-none", "x86_64-unknown-uefi"]
```

### 3.2 End-to-End Kernel + Multi-Service Bundle Reproducibility (`scripts/verify_reproducible_build.sh`)

`verify_reproducible_build.sh` MUST execute two completely clean builds from **distinct filesystem root directories at distinct path depths** (`$TMP_WORK/alpha/workspace-alpha` vs. `$TMP_WORK/beta/nested/workspace-beta`, catching both unremapped absolute paths and path-length leaks!) under `SOURCE_DATE_EPOCH=1700000000`, `LC_ALL=C`, `TZ=UTC`, `-C debuginfo=0`, `-C strip=debuginfo`, `-C codegen-units=1`, `-C link-arg=--build-id=none` (ELF) / `-C link-arg=/BREPRO -C link-arg=/DEBUG:NONE` (UEFI PE32+), and deterministic `--remap-path-prefix`, assert zero raw occurrences of source/host path strings inside any output binary, and assert byte-for-byte `cmp` + BLAKE3 + SHA-256 equality across **all artifact tiers** (`QA-036 §3`):

1. **Tier 1 — Ring-0 Kernel ELF (`halos` + detached `halos-kernel.sig`) & Tier-2 UEFI Loader (`halos-uefi-loader.efi`):** Built with `--release --features require-signed-boot` (`HALOS_BOOT_PUBKEY_HEX` set to a freshly generated ephemeral HSM-simulating keypair, `HALOS_MIN_ROLLBACK_SVN=2`).
2. **Tier 2 — All AOT `HRNEUNIT` v2 Bytecode Units (`halos-runec`):** `default_policy.unit`, `counter.unit`, `stackful_worker.unit`, `trace_syscall_latency.unit`, and `trace_ipc_audit.unit`.
3. **Tier 3 — Full Multi-Service Production `HALOS_BUNDLE` v2 & `HLOSSIG2` Image (`halos-system-bundle.signed.img`):** Packing **every** production service (`sentinel-core.elf`, `sentinel-core.manifest`, `berth.elf`, `sentinel-logic.elf`, `virtio-blk.elf`, `virtio-console.elf`, `virtio-rng.elf`, `virtio-net.elf`, `vfs-svc.elf`, `trace-svc.elf`), workload binaries (`echo-stackless.elf`, `rune-stackless.elf`, `rune-stackful.elf`), all 5 `.unit` files, and `system.topology`, signed deterministically via `halos-sign sign-bundle --svn 2 --build-epoch "$SOURCE_DATE_EPOCH"`.

Negative live-boot verification MUST prove fail-closed kernel halt (`fail_boot()`) on:
- Missing initrd (`UnsignedBundleRejected`),
- Unsigned `halos-system-bundle.img` (`UnsignedBundleRejected`),
- Valid signature from an untrusted keypair (`PublicKeyMismatch`),
- 1-bit payload, header, or `target_arch_flags` flip (`DigestMismatch` / `InvalidSignature`), and
- Valid signature from the pinned keypair with `rollback_svn < HALOS_MIN_ROLLBACK_SVN` (`RollbackSvnTooLow`).

### 3.3 Hardened Zero-Dependency & `HALOS-P10` Audit (`scripts/audit_tcb.sh --release`)

`audit_tcb.sh` enforces:
1. **Literal `0` External Crates Across All Shipped Lockfiles (`QA-034 §2`):** Retires the v0.5.0 8-crate Ring-0 allowlist (`spin`, `lazy_static`, `x86_64`, etc. removed from root `Cargo.toml`). Every shipped `Cargo.lock` in the repository—root `./Cargo.lock`, `crates/Cargo.lock`, `tools/*/Cargo.lock`, `services/*/Cargo.lock`, `apps/*/Cargo.lock`, and `boot/*/Cargo.lock` (plus any retained historical `candidates/*/Cargo.lock`)—MUST contain **zero** `source = "..."` external packages. Full-tree `rglob("Cargo.lock")` discovery permits external crates **solely** in isolated host-only verification harnesses (`tests/loom-kmem/Cargo.lock` and `fuzz/Cargo.lock`), mechanically verifying that zero shipped `Cargo.toml` manifests ever reference `tests/*`, `fuzz/*`, or `candidates/*`.
2. **Ring-0 / Ring-3 Separation:** Zero `halos_berth`, `halos_rune_vm`, or `halos_rt` references inside Ring-0 `src/` (shared Ring-0 memory primitives live in `#![no_std]` `halos-kmem`).
3. **Mandatory `halos-rune-host` Choke Point:** Verifies that every binary linking `halos-rune-vm` in `services/*` and `apps/*` links `halos-rune-host` and never instantiates `halos_rune_vm::Vm` directly.
4. **Release Purity (`--release` flag, mandatory in CI & release tags):** Fails closed if `insecure-ci-test-signing-key` or `fault-injection` appears in default features or if release ELF symbol tables / raw bytes contain `__HALOS_INSECURE_CI_TEST_KEY_ACTIVE`, `__HALOS_FAULT_INJECTION_ACTIVE__`, or any `FAULT_TRIGGER` handler symbol.
5. **`HALOS-P10` Mechanical Hygiene & `<= 16 KiB` Ring-0 Stack Gate (`CODING-STANDARDS-P10.md`):** Enforces zero `#[allow(...)]` / `#![allow(...)]` / `#[expect(...)]` / `#![expect(...)]` attributes, zero `extern crate alloc` outside `tools/*`, zero non-test `debug_assert*!`, centralized `[lints]` across all manifests, and `--release` `-Z emit-stack-sizes` + whole-ELF `.text` call-graph DAG acyclicity proving every Ring-0 entry point stays strictly `<= 16,384` bytes (`16 KiB`).

---

## 4. Production Daemon Lifecycle, `apps/qual-runner`, & Ops Runbooks

### 4.1 Permanent Daemon Lifecycle vs. `apps/qual-runner`

1. **Production Daemon Mode (`deploy/topologies/production.toml`):**
   - `src/kernel/init.rs` and `src/main.rs` NEVER auto-terminate, NEVER cap scheduler slices (`MAX_DISPATCH_SLICES` deleted), NEVER watch magic trace IDs, and NEVER write QEMU `isa-debug-exit` port `0xf4` autonomously.
   - All domains in `production.toml` set `DomainPolicy.allow_shutdown = false`, and `HLOSSIG2.target_arch_flags` omits `ARCH_FLAG_QUALIFICATION_IMAGE`.
   - When all CPUs have no `Runnable` threads, each core executes `sti; hlt` in its per-CPU idle loop until woken by a hardware MSI-X/IOAPIC device interrupt, LAPIC timer, or cross-core reschedule IPI.
2. **Qualification Gate Mode (`deploy/topologies/qual.toml`):**
   - Adds an unprivileged Ring-3 test-orchestrator actor `apps/qual-runner` in dedicated `DomainId(15)` (`allow_shutdown = true`, `ARCH_FLAG_QUALIFICATION_IMAGE` set in `HLOSSIG2`).
   - `apps/qual-runner` exercises IPC, VFS persistence, HTrace sessions, and supervision scenarios over normal capability-scoped endpoints alongside all live services, emits structured binary attestation records, and invokes `CapInvoke(SYSTEM_SHUTDOWN, exit_code)` only when all qualification assertions complete.
   - Strictly upon returning from `run_smp_scheduler` via authorized `SYSTEM_SHUTDOWN (0x30)`, Ring-0 `src/kernel/init.rs` tears down all remaining live processes, open endpoints, and queued `TierBBulk`/linear capabilities, verifies `free_after == free_before_launch` (`leaked_frames == 0`, excluding the 33 boot-sealed `KernelStatic` `TopologyStateFrames`), logs `online_cpus=..., cpu_dispatches=[...], leaked_frames=0` in `[SHUTDOWN]`, and fails closed (`QemuExitCode::Failed`) if `exit_code != 0`, teardown fails, or `leaked_frames != 0` (`ARCH-QA-LOG QA-025`).

### 4.2 Authoritative v0.6.0 Frozen ABI & Binary Contract Table (Superseding `DEPLOYMENT-AND-RUNBOOKS.md §1`)

| Surface | v0.6.0 Normative Format / Range | Stability & Security Guarantee |
| :--- | :--- | :--- |
| **Syscall ABI** | Unprivileged `OpSelector` `0x00..=0x07`; Supervisor `0x100..=0x109`; `SyscallStatus` `0..=13` (`SENTINEL-SPEC-v0_6_0.md §5.2`) | `(RAX, RDI, RSI, RDX, R10, R8, R9) -> (RAX, RDX)` frozen; `ValidatedUserSlice` over `PHYS_MAP_BASE` excludes `MmioBar` & `Protection::None`. |
| **Capabilities** | Slot-pure `CapSlot(0..64)` -> kernel-private `KernelCap` (`Epoch(NonZeroU64)` + RAII resource handles) | Zero wire tokens or 24-bit MACs; forgery probability `= 0`; Slot 0 `HEAP` immutable; `LeaseUntilReply` auto-revokes Berth image caps. |
| **Stackless Continuation** | Pure user `frame_bytes` (`<= 4096 B`) + kernel-owned `exec::FrameMeta` (`schema_hash`, `resume_state`, `arena_bump_off`) | `O(cores)` `CorePollStack` (`PML4[255]`); `CaptureFrame` valid **only** in `ProcessState::QuiescentAwait`; `schema_hash` verified on rehydration. |
| **Boot Archive** | `HALOS_BUNDLE` v2 (`b"HLOSBNDL"`, `version = 2`, `56 B` header + `84 B` entries, `MAX_BUNDLE_ENTRIES = 32`) | Keyed BLAKE3 (`"HALOS v0.6.0 boot bundle"`) + per-entry BLAKE3; mandatory `BundleKind::SystemTopology`. |
| **Release Signature** | `HLOSSIG2` `136 B` trailer (`b"HLOSSIG2" \| key_id(8) \| svn(8) \| flags(4) \| rsv(4) \| epoch(8) \| pubkey(32) \| sig(64)`) | RFC 8032 Ed25519 over 90-byte `HALOS-v0.6.0-BUNDLE-SIG-v2` transcript; `compile_error!` if pubkey unset or test-blocklisted; anti-rollback `svn`. |
| **Rune Bytecode Unit** | `HRNEUNIT` v2 (`b"HRNEUNIT"`, `version = 2`, `96 B` header + `init_globals` + `cspace_layout` + `consts` + `code`) | Keyed BLAKE3 (`"HALOS-v0.6.0-HRNEUNIT-v2"`); `UnitKind` `1..=4`; transactional `StepEffects` atomic commit. |
| **Telemetry Stream** | Binary `HTRACE02` framed stream (`AggEntryV2` `80 B` summary / `592 B` full + `ProbeEvent` `64 B`) over IPC / `virtio-console` | Audited offline by `halos-trace-replay --bundle halos-system-bundle.signed.img` using `SystemBootManifest` symbol tables (zero hardcoded PIDs or UART text scraping). |

---

## 5. MicroVM & Hardware Deployment Profiles

All launchers under `deploy/` boot the **single byte-identical Ring-0 `halos` ELF** (emitting `.note.Xen` + `.note.HalosBoot` consolidated inside **one** `PT_NOTE` segment so `rust-vmm/linux-loader`, QEMU PVH, Xen PVH, and `boot/halos-uefi-loader` all parse the same binary cleanly; `QA-037 §1`) paired with the profile-signed `HLOSSIG2` system bundle (`retiring dead halos-m5-bundle.signed.img` paths):

### 5.1 Tier-1 PVH Direct-Boot Hypervisors (`XEN_ELFNOTE_PHYS32_ENTRY`)

| Target Platform | Launcher / Profile Artifact | PCIe / BAR / DMA Contract (`IOMMU-IO-SPEC-v0_6_0.md`) | `HLOSSIG2` Flags |
| :--- | :--- | :--- | :--- |
| **Firecracker** (`>= v1.7`, verified `v1.19.0`) | `deploy/firecracker/run_firecracker.sh` (`--enable-pci`, `deploy/topologies/firecracker.toml` -> `halos-system-bundle-firecracker.signed.img`) | Discovers PCIe ECAM + 4 SMP vCPUs (`virtio-blk` `0x1042` + `virtio-rng` `0x1044`, no `virtio-console`). Because Firecracker exposes no guest vIOMMU (`HardwareIommu` production bundles fail closed with `HardwareIommuRequired`), `firecracker.toml` binds `virtio-blk` & `virtio-rng` via `DeviceIsolationMode::ParavirtIoQueue` (`CapSlot(4)`), formatting & flushing BLAKE3 `SuperblockV2` (`b"HLOSVFS2"`) on the host backing disk. | `X86_64 \| ALLOW_PARAVIRT_IOQUEUE` (`0x05`) |
| **Cloud Hypervisor** (verified `v55.0`) | `deploy/cloud-hypervisor/run_cloud_hypervisor.sh` (`--cpus boot=4`, per-device `iommu=virtio`, `deploy/topologies/cloud-hypervisor.toml` -> `halos-system-bundle-cloud-hypervisor.signed.img`) | Discovers PCIe ECAM via ACPI `MCFG` + `virtio-iommu` (`0x1057`, Queue 0 `requestq` + Queue 1 `eventq` enabled), wires MSI-X interrupts via `IO_BIND_IRQ`, and isolates `virtio-blk` (`image_type=raw,iommu=virtio`), `virtio-rng` (`iommu=virtio`), and single-port `virtio-console` (`--console file=...,iommu=virtio`) inside `IommuDomain`s (`DeviceIo` `CapSlot(3)`), streaming pure binary `HTRACE02` verified offline by `halos-trace-replay`. | `X86_64 \| REQ_HARDWARE_IOMMU` (`0x03`) |
| **QEMU / KVM** (`>= 11.1`) | `scripts/qemu_pvh_runner.sh` (`-machine q35,accel=kvm,kernel-irqchip=split -device intel-iommu,intremap=on,caching-mode=on -smp 4`, `production.toml` / `qual.toml`) | Full Intel VT-d `DMAR` + Interrupt Remapping + PCIe ECAM + all 4 VirtIO 1.2 PCI devices (`blk`, multiport `console`, `rng`, `net`) + 4-core concurrent Ring-3 SMP stress & host `SIGKILL` crash qualification. | `X86_64 \| REQ_HARDWARE_IOMMU [\| QUAL]` (`0x03` / `0x0B`) |
| **Xen PVH DomU** | `deploy/xen/halos-domu.cfg` (`type = "pvh"`, `/var/lib/halos/halos-v0.6.0.elf` + `halos-system-bundle.signed.img`) | Supports PCI passthrough under hardware IOMMU (`HardwareIommu`) or Ring-0 grant-table `IoQueue` backend (`ParavirtIoQueue`). | `X86_64 \| REQ_HARDWARE_IOMMU` (or `ALLOW_PARAVIRT_IOQUEUE`) |

### 5.2 Tier-2 Bare-Metal UEFI x86_64 (`boot/halos-uefi-loader`, `ARCH-QA-LOG QA-036`)

1. `boot/halos-uefi-loader` (`x86_64-unknown-uefi`, standalone 20th zero-external-crate `Cargo.lock` obeying `CODING-STANDARDS-P10.md`, outside the Ring-0 kernel TCB) loads `\HALOS\KERNEL.ELF`, detached 136-byte `\HALOS\KERNEL.SIG` (`KERNEL_SIG_DOMAIN_V2`), and `\HALOS\BUNDLE.IMG` (`BUNDLE_SIG_DOMAIN_V2`) from the EFI System Partition.
2. Reads monotonic UEFI NVRAM variable `HalosRollbackSvn` (vendor GUID `{0x48414C4F, 0x5306, 0x4000, [0x80, 0x01, 0x48, 0x41, 0x4C, 0x4F, 0x53, 0x06]}`, `NV|BS|RT`, `u64` LE), enforces `effective_min_svn = TRUSTED_MIN_ROLLBACK_SVN.max(stored_svn).max(1)` and `TRUSTED_BOOT_PUBKEY` against **both** `\HALOS\KERNEL.SIG` and `\HALOS\BUNDLE.IMG` before ELF loading (invoking `ResetSystem(EfiResetShutdown, EFI_SECURITY_VIOLATION, ...)` fail-closed on any violation), ratchets `HalosRollbackSvn` (+ read-back confirmation) when `min(kernel_svn, bundle_svn) > stored_svn`, and extends kernel ELF + signed bundle measurements into TPM 2.0 PCRs `4` and `8` via `EFI_TCG2_PROTOCOL` (`EV_IPL = 0x0D`) when a hardware/virtual TPM 2.0 is present.
3. Reserves `AP_TRAMPOLINE_PHYS` (`0x8000..0x9000`) and dynamically allocates `< 2 GiB` physical frames for higher-half `PT_LOAD` segments (`min_hh_vaddr = _text_start` -> `UefiBootHandoff.kernel_vma_base`), `BUNDLE.IMG`, `UefiBootHandoff` (`*b"HLOSUEFI"` in `halos-abi::boot`), a `< 4 GiB` `CR3`-switch trampoline page, and 4-level handoff page tables (`PML4[0]` temporary `0..4 GiB` identity map, `PML4[256]` `PHYS_MAP_BASE` RW+NX, `PML4[511]` 4 KiB W^X higher-half kernel segments leaving `_boot_stack_guard` unmapped).
4. Calls `ExitBootServices` (`<= 4` bounded retries), disables interrupts (`cli; cld`), ensures `IA32_EFER.NXE = 1` and `CR0.WP = 1`, switches `CR3`, and jumps via `HALOS_ELFNOTE_UEFI64_ENTRY (0x4841_0010)` (`_uefi_start64 -> uefi_rust_entry(handoff_phys)`), where Ring 0 constructs `.bss`-backed `BootInfo` (`MAX_BOOT_MEMORY_REGIONS = 256`) and independently re-verifies `HLOSSIG2` + `HALOS_BUNDLE` v2 before launching `sentinel-core`.
