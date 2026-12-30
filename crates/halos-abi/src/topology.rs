//! Declarative `SystemBootManifest` (`*b"HTOPOMAN"`) and persistent double-buffered
//! `TopologyStateRegion` wire/memory contracts (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §1.2`,
//! `SENTINEL-SPEC-v0_6_0.md §4.3.2`, `ARCH-QA-LOG QA-022 §2 & §4`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero external crates,
//! little-endian canonical `WireCodec` encoding, with zero-stack `decode_into`
//! / `decode_exact_into` support for 16 KiB Ring-3 stacks.

use crate::bundle::{BUNDLE_NAME_SIZE, decode_name, encode_name};
use crate::cap::{DomainPolicy, EpRights, IoClass, MountRights};
use crate::event::{EdgeKind, FaultKind, PlacementHint, ResourceBudget};
use crate::trace::{TraceClass, TraceScope};
use crate::types::{
    CAP_SLOT_HEAP, CapSlot, CapacityError, DomainId, EndpointId, Epoch, FRAME_SIZE, GroupId,
    MAX_CSPACE_SLOTS, MAX_REGIONS, ModuleId, VolumeId,
};
use crate::wire::{WireCodec, WireError, WireReader, WireWriter};

// ── `SystemBootManifest` (`*b"HTOPOMAN"`) Constants (`BOOT-SUPPLY-CHAIN-SPEC §1.2`) ──

/// 8-byte canonical magic identifying a wire-encoded [`SystemBootManifest`].
pub const SYSTEM_TOPOLOGY_MAGIC: [u8; 8] = *b"HTOPOMAN";

/// Normative [`SystemBootManifest`] schema version (`1`).
pub const SYSTEM_TOPOLOGY_VERSION: u32 = 1;

/// Alias matching `SystemBootManifest` terminology (`QA-022 §4`).
pub const TOPOLOGY_MANIFEST_VERSION: u32 = SYSTEM_TOPOLOGY_VERSION;

/// Fixed NUL-padded UTF-8 identifier length in boot topology records.
pub const BOOT_NAME_SIZE: usize = BUNDLE_NAME_SIZE;

/// Maximum domains declared in one [`SystemBootManifest`].
pub const MAX_BOOT_DOMAINS: usize = 16;

/// Maximum IPC endpoints declared in one [`SystemBootManifest`].
pub const MAX_BOOT_ENDPOINTS: usize = 64;

/// Maximum supervision groups declared in one [`SystemBootManifest`].
pub const MAX_BOOT_GROUPS: usize = 16;

/// Maximum services declared in one [`SystemBootManifest`].
pub const MAX_BOOT_SERVICES: usize = 24;

/// Maximum per-service initial capability slot grants in one [`SystemBootManifest`].
pub const MAX_BOOT_SLOT_GRANTS: usize = 128;

/// Maximum topology edges declared in one [`SystemBootManifest`].
pub const MAX_BOOT_EDGES: usize = 64;

/// Maximum `PCIe` device bindings declared in one [`SystemBootManifest`].
pub const MAX_BOOT_DEVICE_BINDINGS: usize = 16;

/// Maximum service indices inline in one [`GroupBootSpec`].
pub const MAX_BOOT_GROUP_MEMBERS: usize = 32;

/// Maximum valid static scheduler priority (`0..64`).
pub const MAX_BOOT_PRIORITY: u8 = 63;

// ── `TopologyStateRegion` Wire/Memory Constants (`SENTINEL-SPEC §4.3.2`, `QA-022 §2`) ──

/// Fixed virtual address where Ring 0 maps the 33-page `TopologyStateRegion`
/// inside `SupervisorCore` across every Core epoch (`SENTINEL-SPEC §4.3.2`).
pub const TOPOLOGY_REGION_VA: usize = 0x0000_7000_0000_0000;

/// Total 4 KiB physical frames in `TopologyStateRegion`:
/// 1 RO header page + 16 RW Bank A pages + 16 RW Bank B pages (`132 KiB`).
pub const TOPOLOGY_REGION_PAGES: usize = 33;

/// Number of 4 KiB pages per double-buffered topology state bank (`64 KiB`).
pub const TOPOLOGY_BANK_PAGES: usize = 16;

/// Exact byte length of one topology state bank (`16 × 4096 = 65_536`).
pub const TOPOLOGY_BANK_BYTES: usize = TOPOLOGY_BANK_PAGES * FRAME_SIZE;

/// Exact `#[repr(C)]` byte size of [`KernelRecoveryHeader`] (`40` bytes; `QA-022 §2`).
pub const TOPOLOGY_RECOVERY_HEADER_SIZE: usize = 40;

/// Exact `#[repr(C)]` byte size of [`TopologyBankHeader`] (`72` bytes; `QA-022 §2`).
pub const TOPOLOGY_BANK_HEADER_SIZE: usize = 72;

/// Exact authenticated prefix length of [`TopologyBankHeader`] covered ahead of
/// `payload[..payload_bytes]` in `bank_blake3` (`header[0..40]`; `QA-022 §2`).
pub const TOPOLOGY_BANK_AUTH_PREFIX_SIZE: usize = 40;

/// Maximum serialized `CoreController` payload bytes inside one 64 KiB bank
/// (`65_536 - 72 = 65_464`; `QA-022 §2`).
pub const TOPOLOGY_BANK_MAX_PAYLOAD: usize = TOPOLOGY_BANK_BYTES - TOPOLOGY_BANK_HEADER_SIZE;

/// Magic header stamped in [`KernelRecoveryHeader`] and [`TopologyBankHeader`].
pub const TOPOLOGY_HDR_MAGIC: [u8; 8] = *b"HTOPOv06";

/// Normative [`TopologyBankHeader`] schema version (`1`).
pub const TOPOLOGY_BANK_VERSION: u32 = 1;

/// Domain-separation context string for keyed BLAKE3 `TopologyBankHeader::bank_blake3`
/// (`SENTINEL-SPEC §4.3.2`, `QA-022 §2`).
pub const TOPOLOGY_STATE_HASH_DOMAIN: &str = "HALOS-v0.6.0-TOPOLOGY-STATE-v1";

/// Spec alias for [`TOPOLOGY_STATE_HASH_DOMAIN`].
pub const TOPOLOGY_HASH_DOMAIN: &str = TOPOLOGY_STATE_HASH_DOMAIN;

/// Sentinel `KernelRecoveryHeader::active_bank` value prior to Core's first commit.
pub const TOPOLOGY_ACTIVE_BANK_NONE: u32 = 0xFFFF_FFFF;

// ── Canonical `sentinel-core` Control Endpoint Tags (`QA-025 §4`) ──

/// Query Core topology & recovery status (`recovery_count`, `active_bank`, `committed_seq`,
/// `core_epoch`, `last_fault_kind`, `running_count`, `last_sentinel_fault_seq`).
pub const CORE_CTRL_STATUS_TAG: u32 = 0xC001;
/// Look up a declared service's live `(pid, epoch, lifecycle_state, domain_id)` by `entry_endpoint`.
pub const CORE_CTRL_LOOKUP_SVC_TAG: u32 = 0xC002;
/// Request live supervision policy hot-swap (`LogicLoadReq` for a declared `ImageRead` slot).
pub const CORE_CTRL_HOTSWAP_POLICY_TAG: u32 = 0xC003;
/// Request `QuiescentAwait`-only `CaptureFrame` + cross-ASLR `RehydrateFrame` for a service by `entry_endpoint`.
pub const CORE_CTRL_REHYDRATE_SVC_TAG: u32 = 0xC004;
/// Rebind or revoke a `TraceSession` slot on a service identified by `entry_endpoint`.
pub const CORE_CTRL_REBIND_TRACE_SESSION_TAG: u32 = 0xC005;
/// Revoke a `VfsMount` capability slot in Ring 0 (`RebindCapabilities(SlotOp::Revoke)`)
/// on a service identified by `entry_endpoint` (`QA-033 §1c`).
pub const CORE_CTRL_REVOKE_VFS_MOUNT_TAG: u32 = 0xC006;
/// Forward an authenticated `TraceCtrlCmd` (`HotSwapUnit`, `FlushNow`, `SetProviderMask`)
/// to `trace-svc` on `CORE_DOMAIN`-owned `ctrl_ep` (`QA-033 §2a`).
pub const CORE_CTRL_TRACE_CMD_TAG: u32 = 0xC007;
/// Query read-only `VfsAdminCmd::QueryStatus` engine health (`boot_mode`, `tx_seq`,
/// `checkpoint_lsn`, `head_lsn`, `sb_gen`, `total_blocks`, `allocated_blocks`, `volume_count`).
pub const CORE_CTRL_VFS_STATUS_TAG: u32 = 0xC008;
/// Canonical reply tag emitted by `sentinel-core` on its control reply endpoint.
pub const CORE_CTRL_REPLY_TAG: u32 = 0xC080;

const _: () = {
    assert!(TOPOLOGY_REGION_PAGES == 1 + 2 * TOPOLOGY_BANK_PAGES);
    assert!(TOPOLOGY_BANK_BYTES == 65_536);
    assert!(TOPOLOGY_BANK_MAX_PAYLOAD == 65_464);
};

// ── Double-Buffered `TopologyStateRegion` Wire Headers (`QA-022 §2`) ──

/// Typed bank selector for double-buffered `TopologyStateRegion` (`0 = Bank A`, `1 = Bank B`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum TopologyBankId {
    BankA = 0,
    BankB = 1,
}

impl TopologyBankId {
    /// Decode a raw `u32` bank index (`0` or `1`).
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::BankA),
            1 => Some(Self::BankB),
            _ => None,
        }
    }

    /// Return the alternate inactive bank (`BankA <-> BankB`).
    #[must_use]
    #[inline]
    pub const fn other(self) -> Self {
        match self {
            Self::BankA => Self::BankB,
            Self::BankB => Self::BankA,
        }
    }

    /// Starting 4 KiB page index inside the 33-frame `TopologyStateRegion`
    /// (`1` for Bank A, `17` for Bank B).
    #[inline]
    pub const fn start_page_index(self) -> usize {
        match self {
            Self::BankA => 1,
            Self::BankB => 1 + TOPOLOGY_BANK_PAGES,
        }
    }

    /// Byte offset from [`TOPOLOGY_REGION_VA`] (`0x1000` for Bank A, `0x11000` for Bank B).
    #[inline]
    pub const fn va_offset(self) -> usize {
        self.start_page_index() * FRAME_SIZE
    }

    /// Fixed virtual base address of this bank inside `SupervisorCore`.
    #[inline]
    pub const fn bank_va(self) -> usize {
        TOPOLOGY_REGION_VA + self.va_offset()
    }
}

/// 40-byte read-only recovery header written solely by Ring 0 at Page `0` of
/// `TopologyStateRegion` (`TOPOLOGY_REGION_VA`, `Protection::ReadOnly`;
/// `SENTINEL-SPEC §4.3.2`, `QA-022 §2`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct KernelRecoveryHeader {
    pub magic: [u8; 8],
    /// `0` (`BankA`), `1` (`BankB`), or [`TOPOLOGY_ACTIVE_BANK_NONE`] before first commit.
    pub active_bank: u32,
    /// Number of Core recoveries since cold boot (`0` on cold start).
    pub recovery_count: u32,
    /// Monotonic commit sequence validated by Ring 0 (`0` before first commit).
    pub committed_seq: u64,
    /// Live `SupervisorCore` 64-bit generation epoch.
    pub current_core_epoch: u64,
    /// `FaultKind as u32` of the prior Core epoch when `recovery_count > 0` (`0` otherwise).
    pub last_fault_kind: u32,
    /// Reserved alignment padding; MUST equal `0`.
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<KernelRecoveryHeader>() == TOPOLOGY_RECOVERY_HEADER_SIZE);

impl KernelRecoveryHeader {
    /// Construct a fresh cold-boot recovery header (`active_bank = NONE`,
    /// `recovery_count = 0`, `committed_seq = 0`).
    #[inline]
    pub const fn cold_boot(initial_core_epoch: Epoch) -> Self {
        Self {
            magic: TOPOLOGY_HDR_MAGIC,
            active_bank: TOPOLOGY_ACTIVE_BANK_NONE,
            recovery_count: 0,
            committed_seq: 0,
            current_core_epoch: initial_core_epoch.get(),
            last_fault_kind: 0,
            reserved: 0,
        }
    }

    /// Return the currently committed [`TopologyBankId`], or `None` if no bank
    /// has been committed yet (`active_bank == TOPOLOGY_ACTIVE_BANK_NONE`).
    #[inline]
    pub const fn active_bank(&self) -> Option<TopologyBankId> {
        TopologyBankId::from_u32(self.active_bank)
    }

    /// Return the next inactive bank Core should stage into (`BankA` before
    /// first commit, else `active.other()`).
    #[inline]
    pub const fn next_staging_bank(&self) -> TopologyBankId {
        match self.active_bank() {
            Some(bank) => bank.other(),
            None => TopologyBankId::BankA,
        }
    }

    /// Decode `last_fault_kind` when `recovery_count > 0`.
    #[inline]
    pub const fn last_fault(&self) -> Option<FaultKind> {
        if self.recovery_count == 0 {
            None
        } else {
            FaultKind::from_u32(self.last_fault_kind)
        }
    }

    /// Validate structural header invariants (`magic`, `reserved == 0`,
    /// `current_core_epoch >= 1`, `active_bank` consistent with `committed_seq`,
    /// and valid `last_fault_kind` when `recovery_count > 0`).
    #[inline]
    pub const fn is_valid(&self) -> bool {
        let mut i = 0;
        while i < 8 {
            if self.magic[i] != TOPOLOGY_HDR_MAGIC[i] {
                return false;
            }
            i += 1;
        }
        if self.reserved != 0 || self.current_core_epoch == 0 {
            return false;
        }
        let bank_ok = match self.active_bank {
            TOPOLOGY_ACTIVE_BANK_NONE => self.committed_seq == 0,
            0 | 1 => self.committed_seq > 0,
            _ => false,
        };
        if !bank_ok {
            return false;
        }
        if self.recovery_count > 0 && FaultKind::from_u32(self.last_fault_kind).is_none() {
            return false;
        }
        true
    }

    /// Encode this 40-byte header into canonical little-endian bytes.
    #[inline]
    pub fn to_le_bytes(&self) -> [u8; TOPOLOGY_RECOVERY_HEADER_SIZE] {
        let mut out = [0u8; TOPOLOGY_RECOVERY_HEADER_SIZE];
        out[0..8].copy_from_slice(&self.magic);
        out[8..12].copy_from_slice(&self.active_bank.to_le_bytes());
        out[12..16].copy_from_slice(&self.recovery_count.to_le_bytes());
        out[16..24].copy_from_slice(&self.committed_seq.to_le_bytes());
        out[24..32].copy_from_slice(&self.current_core_epoch.to_le_bytes());
        out[32..36].copy_from_slice(&self.last_fault_kind.to_le_bytes());
        out[36..40].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    /// Decode a 40-byte little-endian header fail-closed.
    pub fn from_le_bytes(bytes: &[u8; TOPOLOGY_RECOVERY_HEADER_SIZE]) -> Option<Self> {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        let hdr = Self {
            magic,
            active_bank: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            recovery_count: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            committed_seq: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            current_core_epoch: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
            last_fault_kind: u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]),
            reserved: u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]),
        };
        if hdr.is_valid() { Some(hdr) } else { None }
    }
}

/// 72-byte authenticated header at offset `0` of each 64 KiB `TopologyBank`
/// (`SENTINEL-SPEC §4.3.2`, `QA-022 §2`).
///
/// `bank_blake3` is `BLAKE3_derive("HALOS-v0.6.0-TOPOLOGY-STATE-v1", header[0..40] || payload[0..payload_bytes])`.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct TopologyBankHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub bank_id: u32,
    pub commit_seq: u64,
    pub authoring_core_epoch: u64,
    pub payload_bytes: u32,
    pub reserved: u32,
    pub bank_blake3: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<TopologyBankHeader>() == TOPOLOGY_BANK_HEADER_SIZE);

impl TopologyBankHeader {
    /// Construct a new [`TopologyBankHeader`] with `magic`, `version = 1`, and `reserved = 0`.
    #[inline]
    pub const fn new(
        bank_id: TopologyBankId,
        commit_seq: u64,
        authoring_core_epoch: Epoch,
        payload_bytes: u32,
        bank_blake3: [u8; 32],
    ) -> Self {
        Self {
            magic: TOPOLOGY_HDR_MAGIC,
            version: TOPOLOGY_BANK_VERSION,
            bank_id: bank_id as u32,
            commit_seq,
            authoring_core_epoch: authoring_core_epoch.get(),
            payload_bytes,
            reserved: 0,
            bank_blake3,
        }
    }

    /// Return the decoded [`TopologyBankId`].
    #[inline]
    pub const fn bank(&self) -> Option<TopologyBankId> {
        TopologyBankId::from_u32(self.bank_id)
    }

    /// Validate structural invariants (`magic`, `version == 1`, `bank_id in 0..=1`,
    /// `commit_seq >= 1`, `authoring_core_epoch >= 1`, `payload_bytes <= 65_464`,
    /// `reserved == 0`).
    #[inline]
    pub const fn is_valid(&self) -> bool {
        let mut i = 0;
        while i < 8 {
            if self.magic[i] != TOPOLOGY_HDR_MAGIC[i] {
                return false;
            }
            i += 1;
        }
        self.version == TOPOLOGY_BANK_VERSION
            && TopologyBankId::from_u32(self.bank_id).is_some()
            && self.commit_seq > 0
            && self.authoring_core_epoch > 0
            && (self.payload_bytes as usize) <= TOPOLOGY_BANK_MAX_PAYLOAD
            && self.reserved == 0
    }

    /// Exact 40-byte little-endian prefix `[0..40]` authenticated ahead of
    /// `payload[..payload_bytes]` in `bank_blake3` (`QA-022 §2`).
    #[inline]
    pub fn authenticated_prefix_bytes(&self) -> [u8; TOPOLOGY_BANK_AUTH_PREFIX_SIZE] {
        let mut out = [0u8; TOPOLOGY_BANK_AUTH_PREFIX_SIZE];
        out[0..8].copy_from_slice(&self.magic);
        out[8..12].copy_from_slice(&self.version.to_le_bytes());
        out[12..16].copy_from_slice(&self.bank_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.commit_seq.to_le_bytes());
        out[24..32].copy_from_slice(&self.authoring_core_epoch.to_le_bytes());
        out[32..36].copy_from_slice(&self.payload_bytes.to_le_bytes());
        out[36..40].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    /// Encode this 72-byte header into canonical little-endian bytes.
    #[inline]
    pub fn to_bytes(&self) -> [u8; TOPOLOGY_BANK_HEADER_SIZE] {
        let mut out = [0u8; TOPOLOGY_BANK_HEADER_SIZE];
        out[0..40].copy_from_slice(&self.authenticated_prefix_bytes());
        out[40..72].copy_from_slice(&self.bank_blake3);
        out
    }

    /// Decode a 72-byte little-endian bank header fail-closed.
    pub fn from_bytes(bytes: &[u8; TOPOLOGY_BANK_HEADER_SIZE]) -> Option<Self> {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        let mut bank_blake3 = [0u8; 32];
        bank_blake3.copy_from_slice(&bytes[40..72]);
        let hdr = Self {
            magic,
            version: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            bank_id: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            commit_seq: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            authoring_core_epoch: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
            payload_bytes: u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]),
            reserved: u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]),
            bank_blake3,
        };
        if hdr.is_valid() { Some(hdr) } else { None }
    }
}

// ── `SystemBootManifest` Binary Schema Types (`BOOT-SUPPLY-CHAIN-SPEC §1.2`) ──

/// Validate and return the UTF-8 string slice of a NUL-padded 32-byte name field.
#[inline]
pub fn decode_boot_name(buf: &[u8; BOOT_NAME_SIZE]) -> Option<&str> {
    decode_name(buf).ok()
}

/// Encode a UTF-8 identifier into a NUL-padded 32-byte field.
#[inline]
pub fn encode_boot_name(name: &str) -> Option<[u8; BOOT_NAME_SIZE]> {
    encode_name(name).ok()
}

/// Domain declaration inside [`SystemBootManifest`] (`BOOT-SUPPLY-CHAIN-SPEC §1.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DomainBootSpec {
    pub id: DomainId,
    pub parent: Option<DomainId>,
    pub name: [u8; BOOT_NAME_SIZE],
    pub policy: DomainPolicy,
}

impl DomainBootSpec {
    pub const EMPTY: Self = Self {
        id: DomainId(core::num::NonZeroU64::MIN),
        parent: None,
        name: [0u8; BOOT_NAME_SIZE],
        policy: DomainPolicy::NONE,
    };

    #[inline]
    pub fn name_str(&self) -> Option<&str> {
        decode_boot_name(&self.name)
    }
}

/// IPC endpoint declaration inside [`SystemBootManifest`] (`BOOT-SUPPLY-CHAIN-SPEC §1.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct EndpointBootSpec {
    pub id: EndpointId,
    pub owner_domain: DomainId,
    pub peer_domain: Option<DomainId>,
    pub tier_b_bulk_quota: u8,
}

impl EndpointBootSpec {
    pub const EMPTY: Self = Self {
        id: EndpointId(core::num::NonZeroU64::MIN),
        owner_domain: DomainId(core::num::NonZeroU64::MIN),
        peer_domain: None,
        tier_b_bulk_quota: 0,
    };
}

/// Supervision group declaration inside [`SystemBootManifest`] (`BOOT-SUPPLY-CHAIN-SPEC §1.2`).
#[derive(Copy, Clone, Debug)]
pub struct GroupBootSpec {
    pub id: GroupId,
    pub domain: DomainId,
    pub member_count: u32,
    /// Ordered service indices (`0..service_count`); populates `PolicyEvent.group_members`.
    pub ordered_service_indices: [u16; MAX_BOOT_GROUP_MEMBERS],
}

impl GroupBootSpec {
    pub const EMPTY: Self = Self {
        id: GroupId(core::num::NonZeroU64::MIN),
        domain: DomainId(core::num::NonZeroU64::MIN),
        member_count: 0,
        ordered_service_indices: [0u16; MAX_BOOT_GROUP_MEMBERS],
    };

    #[inline]
    pub fn members(&self) -> &[u16] {
        let n = (self.member_count as usize).min(MAX_BOOT_GROUP_MEMBERS);
        &self.ordered_service_indices[..n]
    }
}

impl PartialEq for GroupBootSpec {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.domain == other.domain
            && self.member_count == other.member_count
            && self.members() == other.members()
    }
}

impl Eq for GroupBootSpec {}

/// Device isolation mode cross-referenced to `IOMMU-IO-SPEC-v0_6_0.md`
/// (`BOOT-SUPPLY-CHAIN-SPEC §1.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum DeviceIsolationMode {
    /// Hardware VT-d / AMD-Vi / `virtio-iommu` SLPT domain (`ExpectedCapKind::DeviceIo`).
    HardwareIommu {
        iommu_domain: DomainId,
        rights: IoClass,
    },
    /// Kernel-validated `VirtIO` descriptor queue (`ExpectedCapKind::IoQueue`) for
    /// vIOMMU-less `microVMs` (Firecracker `--enable-pci`).
    ParavirtIoQueue {
        queue_index: u16,
        max_descriptors: u16,
    },
}

/// Deterministic `PCIe` device match rule resolved via `cap_invoke::FIND_PCI_DEVICE = 0x07`
/// (`BOOT-SUPPLY-CHAIN-SPEC §1.2`, `QA-008`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct PciMatchRule {
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code_mask: u32,
    pub instance_ordinal: u8,
}

impl PciMatchRule {
    pub const EMPTY: Self = Self {
        vendor_id: 0,
        device_id: 0,
        class_code_mask: 0,
        instance_ordinal: 0,
    };

    /// Valid rule MUST specify either a non-zero `vendor_id` or a non-zero
    /// 24-bit `class_code_mask` (upper 8 bits of `class_code_mask` must be 0).
    #[inline]
    pub const fn is_valid(&self) -> bool {
        (self.class_code_mask & 0xFF00_0000) == 0
            && (self.vendor_id != 0 || self.class_code_mask != 0)
    }
}

/// `PCIe` hardware device binding inside [`SystemBootManifest`] (`BOOT-SUPPLY-CHAIN-SPEC §1.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DeviceBindingSpec {
    pub match_rule: PciMatchRule,
    pub isolation: DeviceIsolationMode,
}

impl DeviceBindingSpec {
    pub const EMPTY: Self = Self {
        match_rule: PciMatchRule::EMPTY,
        isolation: DeviceIsolationMode::ParavirtIoQueue {
            queue_index: 0,
            max_descriptors: 0,
        },
    };
}

/// Declarative initial capability grant kind inside [`ServiceSlotGrantSpec`]
/// (`BOOT-SUPPLY-CHAIN-SPEC §1.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BootGrantKind {
    Endpoint {
        endpoint: EndpointId,
        rights: EpRights,
    },
    ImageRead {
        module_id: ModuleId,
    },
    DeviceBinding {
        binding_idx: u16,
    },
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

/// One initial capability slot grant bound to a declared service
/// (`BOOT-SUPPLY-CHAIN-SPEC §1.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ServiceSlotGrantSpec {
    pub service_idx: u16,
    pub target_slot: CapSlot,
    pub grant: BootGrantKind,
}

impl ServiceSlotGrantSpec {
    pub const EMPTY: Self = Self {
        service_idx: 0,
        target_slot: CapSlot(0),
        grant: BootGrantKind::SystemShutdown,
    };
}

/// Declarative service launch specification inside [`SystemBootManifest`]
/// (`BOOT-SUPPLY-CHAIN-SPEC §1.2`, `QA-022 §4`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ServiceBootSpec {
    pub name: [u8; BOOT_NAME_SIZE],
    pub elf_module: ModuleId,
    pub domain: DomainId,
    pub group: Option<GroupId>,
    pub budget: ResourceBudget,
    /// `0..64` static FIFO scheduler priority.
    pub priority: u8,
    pub placement: PlacementHint,
    /// Mandatory control/entry IPC endpoint (`QA-022 §4`).
    pub entry_endpoint: EndpointId,
    /// `0` = Bootstrap parser (`berth`); `1` = Core infrastructure (`sentinel-logic`,
    /// `virtio-blk`, `trace-svc`); `2` = Dependent daemons/workloads (`vfs-svc`, `apps/*`).
    pub boot_wave: u8,
}

impl ServiceBootSpec {
    pub const EMPTY: Self = Self {
        name: [0u8; BOOT_NAME_SIZE],
        elf_module: ModuleId(core::num::NonZeroU32::MIN),
        domain: DomainId(core::num::NonZeroU64::MIN),
        group: None,
        budget: ResourceBudget {
            arena_bytes: 0,
            stack_bytes: 0,
            max_regions: 0,
            poll_quota_tsc: 0,
        },
        priority: 0,
        placement: PlacementHint {
            preferred_core: None,
        },
        entry_endpoint: EndpointId(core::num::NonZeroU64::MIN),
        boot_wave: 0,
    };

    #[inline]
    pub fn name_str(&self) -> Option<&str> {
        decode_boot_name(&self.name)
    }
}

/// Declarative topology edge between two services (`BOOT-SUPPLY-CHAIN-SPEC §1.2`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct EdgeBootSpec {
    pub from_service_idx: u16,
    pub to_service_idx: u16,
    pub kind: EdgeKind,
}

impl EdgeBootSpec {
    pub const EMPTY: Self = Self {
        from_service_idx: 0,
        to_service_idx: 0,
        kind: EdgeKind::Link,
    };
}

/// Structural validation failure returned by [`SystemBootManifest::validate`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum TopologyManifestError {
    BadMagic,
    UnsupportedVersion(u32),
    CountOutOfBounds,
    MissingRootDomain,
    InvalidRootDomain,
    InvalidName,
    DuplicateDomainId(DomainId),
    DuplicateDomainName,
    UnknownParentDomain(DomainId),
    InvalidDomainPolicy(DomainId),
    DomainPolicyEscalation {
        domain: DomainId,
        parent: DomainId,
    },
    DuplicateEndpointId(EndpointId),
    UnknownEndpointDomain(DomainId),
    DuplicateGroupId(GroupId),
    UnknownGroupDomain(DomainId),
    InvalidGroupMemberIndex(u16),
    DuplicateGroupMember {
        group: GroupId,
        service_idx: u16,
    },
    GroupMemberDomainMismatch {
        group: GroupId,
        service_idx: u16,
    },
    GroupMemberMismatch {
        group: GroupId,
        service_idx: u16,
    },
    InvalidDeviceBinding(usize),
    UnknownDeviceIommuDomain(DomainId),
    DuplicateServiceName,
    UnknownServiceDomain(DomainId),
    UnknownServiceGroup(GroupId),
    UnknownServiceEndpoint(EndpointId),
    ServiceEndpointDomainMismatch {
        service_idx: u16,
        endpoint: EndpointId,
        domain: DomainId,
    },
    InvalidServicePriority(u8),
    InvalidServiceBudget,
    InvalidGrantServiceIndex(u16),
    InvalidGrantSlot(CapSlot),
    DuplicateGrantSlot {
        service_idx: u16,
        slot: CapSlot,
    },
    UnknownGrantEndpoint(EndpointId),
    UnknownGrantDeviceBinding(u16),
    DuplicateDeviceBindingGrant(u16),
    DeviceBindingDomainMismatch {
        service_idx: u16,
        binding_idx: u16,
        domain: DomainId,
        iommu_domain: DomainId,
    },
    InvalidGrantRights,
    ShutdownGrantForbidden {
        service_idx: u16,
        domain: DomainId,
    },
    GrantExceedsDomainPolicy {
        service_idx: u16,
        domain: DomainId,
    },
    InvalidEdgeServiceIndex(u16),
    SelfEdgeForbidden(u16),
    DuplicateEdge,
    DependencyCycle,
    /// `SystemBootManifest` MUST declare exactly one `boot_wave == 0` bootstrap parser (`QA-025 §1`).
    InvalidBootstrapWaveCount,
}

/// Canonical pointer-free declarative boot topology compiled by `tools/mkinitrd`
/// into `"system.topology"` (`BundleKind::SystemTopology = 4`) and executed by
/// Ring-3 `sentinel-core` (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §1.2`, `QA-022 §4`, `QA-025 §1`).
#[derive(Copy, Clone, Debug)]
pub struct SystemBootManifest {
    pub magic: [u8; 8],
    pub version: u32,
    pub supervision_policy_unit: ModuleId,
    /// Pre-baked `BundleKind::BootManifest` for the unique `boot_wave == 0` parser (`QA-025 §1`).
    pub bootstrap_manifest_module: ModuleId,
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

impl SystemBootManifest {
    /// Construct an empty `SystemBootManifest` shell (`magic = *b"HTOPOMAN"`, `version = 1`).
    #[inline]
    pub const fn empty(
        supervision_policy_unit: ModuleId,
        bootstrap_manifest_module: ModuleId,
    ) -> Self {
        Self {
            magic: SYSTEM_TOPOLOGY_MAGIC,
            version: SYSTEM_TOPOLOGY_VERSION,
            supervision_policy_unit,
            bootstrap_manifest_module,
            domain_count: 0,
            domains: [DomainBootSpec::EMPTY; MAX_BOOT_DOMAINS],
            endpoint_count: 0,
            endpoints: [EndpointBootSpec::EMPTY; MAX_BOOT_ENDPOINTS],
            group_count: 0,
            groups: [GroupBootSpec::EMPTY; MAX_BOOT_GROUPS],
            device_binding_count: 0,
            device_bindings: [DeviceBindingSpec::EMPTY; MAX_BOOT_DEVICE_BINDINGS],
            service_count: 0,
            services: [ServiceBootSpec::EMPTY; MAX_BOOT_SERVICES],
            slot_grant_count: 0,
            slot_grants: [ServiceSlotGrantSpec::EMPTY; MAX_BOOT_SLOT_GRANTS],
            edge_count: 0,
            edges: [EdgeBootSpec::EMPTY; MAX_BOOT_EDGES],
        }
    }

    #[inline]
    pub fn domains(&self) -> &[DomainBootSpec] {
        &self.domains[..(self.domain_count as usize).min(MAX_BOOT_DOMAINS)]
    }

    #[inline]
    pub fn endpoints(&self) -> &[EndpointBootSpec] {
        &self.endpoints[..(self.endpoint_count as usize).min(MAX_BOOT_ENDPOINTS)]
    }

    #[inline]
    pub fn groups(&self) -> &[GroupBootSpec] {
        &self.groups[..(self.group_count as usize).min(MAX_BOOT_GROUPS)]
    }

    #[inline]
    pub fn device_bindings(&self) -> &[DeviceBindingSpec] {
        &self.device_bindings[..(self.device_binding_count as usize).min(MAX_BOOT_DEVICE_BINDINGS)]
    }

    #[inline]
    pub fn services(&self) -> &[ServiceBootSpec] {
        &self.services[..(self.service_count as usize).min(MAX_BOOT_SERVICES)]
    }

    #[inline]
    pub fn slot_grants(&self) -> &[ServiceSlotGrantSpec] {
        &self.slot_grants[..(self.slot_grant_count as usize).min(MAX_BOOT_SLOT_GRANTS)]
    }

    #[inline]
    pub fn edges(&self) -> &[EdgeBootSpec] {
        &self.edges[..(self.edge_count as usize).min(MAX_BOOT_EDGES)]
    }

    pub fn push_domain(&mut self, spec: DomainBootSpec) -> Result<(), CapacityError> {
        let idx = self.domain_count as usize;
        if idx >= MAX_BOOT_DOMAINS {
            return Err(CapacityError);
        }
        self.domains[idx] = spec;
        self.domain_count += 1;
        Ok(())
    }

    pub fn push_endpoint(&mut self, spec: EndpointBootSpec) -> Result<(), CapacityError> {
        let idx = self.endpoint_count as usize;
        if idx >= MAX_BOOT_ENDPOINTS {
            return Err(CapacityError);
        }
        self.endpoints[idx] = spec;
        self.endpoint_count += 1;
        Ok(())
    }

    pub fn push_group(&mut self, spec: GroupBootSpec) -> Result<(), CapacityError> {
        let idx = self.group_count as usize;
        if idx >= MAX_BOOT_GROUPS {
            return Err(CapacityError);
        }
        self.groups[idx] = spec;
        self.group_count += 1;
        Ok(())
    }

    pub fn push_device_binding(&mut self, spec: DeviceBindingSpec) -> Result<u16, CapacityError> {
        let idx = self.device_binding_count as usize;
        if idx >= MAX_BOOT_DEVICE_BINDINGS {
            return Err(CapacityError);
        }
        self.device_bindings[idx] = spec;
        self.device_binding_count += 1;
        u16::try_from(idx).map_err(|_| CapacityError)
    }

    pub fn push_service(&mut self, spec: ServiceBootSpec) -> Result<u16, CapacityError> {
        let idx = self.service_count as usize;
        if idx >= MAX_BOOT_SERVICES {
            return Err(CapacityError);
        }
        self.services[idx] = spec;
        self.service_count += 1;
        u16::try_from(idx).map_err(|_| CapacityError)
    }

    pub fn push_slot_grant(&mut self, spec: ServiceSlotGrantSpec) -> Result<(), CapacityError> {
        let idx = self.slot_grant_count as usize;
        if idx >= MAX_BOOT_SLOT_GRANTS {
            return Err(CapacityError);
        }
        self.slot_grants[idx] = spec;
        self.slot_grant_count += 1;
        Ok(())
    }

    pub fn push_edge(&mut self, spec: EdgeBootSpec) -> Result<(), CapacityError> {
        let idx = self.edge_count as usize;
        if idx >= MAX_BOOT_EDGES {
            return Err(CapacityError);
        }
        self.edges[idx] = spec;
        self.edge_count += 1;
        Ok(())
    }

    /// Returns `true` iff any domain enables `allow_shutdown` OR any service
    /// holds a [`BootGrantKind::SystemShutdown`] grant (`BOOT-SUPPLY-CHAIN-SPEC §2.2`).
    pub fn has_shutdown_grant(&self) -> bool {
        self.slot_grants()
            .iter()
            .any(|g| matches!(g.grant, BootGrantKind::SystemShutdown))
    }

    /// Returns `true` iff any domain enables `DomainPolicy::allow_shutdown`.
    pub fn has_shutdown_domain(&self) -> bool {
        self.domains().iter().any(|d| d.policy.allow_shutdown)
    }

    /// Returns `true` iff any device binding requests [`DeviceIsolationMode::ParavirtIoQueue`]
    /// (`BOOT-SUPPLY-CHAIN-SPEC §1.2, §2.2`, `QA-037 §3`).
    pub fn has_paravirt_ioqueue_binding(&self) -> bool {
        self.device_bindings()
            .iter()
            .any(|b| matches!(b.isolation, DeviceIsolationMode::ParavirtIoQueue { .. }))
    }

    /// Look up a domain specification by [`DomainId`].
    pub fn find_domain(&self, id: DomainId) -> Option<&DomainBootSpec> {
        self.domains().iter().find(|d| d.id == id)
    }

    /// Look up an endpoint specification by [`EndpointId`].
    pub fn find_endpoint(&self, id: EndpointId) -> Option<&EndpointBootSpec> {
        self.endpoints().iter().find(|e| e.id == id)
    }

    /// Look up a group specification by [`GroupId`].
    pub fn find_group(&self, id: GroupId) -> Option<&GroupBootSpec> {
        self.groups().iter().find(|g| g.id == id)
    }

    /// Zero-stack-copy decoder reading a wire-encoded [`SystemBootManifest`]
    /// directly into `self` and clearing unused tail slots (`QA-022 §4`).
    pub fn decode_into(&mut self, r: &mut WireReader<'_>) -> Result<(), WireError> {
        let magic = r.read_bytes::<8>()?;
        if magic != SYSTEM_TOPOLOGY_MAGIC {
            return Err(WireError::InvalidFlags(u32::from_le_bytes([
                magic[0], magic[1], magic[2], magic[3],
            ])));
        }
        let version = r.read_u32()?;
        if version != SYSTEM_TOPOLOGY_VERSION {
            return Err(WireError::InvalidDiscriminant(version));
        }
        self.magic = magic;
        self.version = version;
        self.supervision_policy_unit = ModuleId::decode(r)?;
        self.bootstrap_manifest_module = ModuleId::decode(r)?;

        self.domain_count = r.read_bounded_array(&mut self.domains)?;
        self.domains[self.domain_count as usize..].fill(DomainBootSpec::EMPTY);

        self.endpoint_count = r.read_bounded_array(&mut self.endpoints)?;
        self.endpoints[self.endpoint_count as usize..].fill(EndpointBootSpec::EMPTY);

        self.group_count = r.read_bounded_array(&mut self.groups)?;
        self.groups[self.group_count as usize..].fill(GroupBootSpec::EMPTY);

        self.device_binding_count = r.read_bounded_array(&mut self.device_bindings)?;
        self.device_bindings[self.device_binding_count as usize..].fill(DeviceBindingSpec::EMPTY);

        self.service_count = r.read_bounded_array(&mut self.services)?;
        self.services[self.service_count as usize..].fill(ServiceBootSpec::EMPTY);

        self.slot_grant_count = r.read_bounded_array(&mut self.slot_grants)?;
        self.slot_grants[self.slot_grant_count as usize..].fill(ServiceSlotGrantSpec::EMPTY);

        self.edge_count = r.read_bounded_array(&mut self.edges)?;
        self.edges[self.edge_count as usize..].fill(EdgeBootSpec::EMPTY);

        Ok(())
    }

    /// Zero-stack-copy exact decoder rejecting any trailing bytes (`QA-022 §4`).
    pub fn decode_exact_into(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        let mut r = WireReader::new(bytes);
        self.decode_into(&mut r)?;
        if !r.is_empty() {
            return Err(WireError::TrailingBytes(r.remaining()));
        }
        Ok(())
    }

    /// Full structural, domain-hierarchy, budget, grant-ceiling, and DAG-acyclicity
    /// validation (`BOOT-SUPPLY-CHAIN-SPEC §1.2`, `QA-022 §4`).
    pub fn validate(&self) -> Result<(), TopologyManifestError> {
        if self.magic != SYSTEM_TOPOLOGY_MAGIC {
            return Err(TopologyManifestError::BadMagic);
        }
        if self.version != SYSTEM_TOPOLOGY_VERSION {
            return Err(TopologyManifestError::UnsupportedVersion(self.version));
        }
        if (self.domain_count as usize) > MAX_BOOT_DOMAINS
            || (self.endpoint_count as usize) > MAX_BOOT_ENDPOINTS
            || (self.group_count as usize) > MAX_BOOT_GROUPS
            || (self.device_binding_count as usize) > MAX_BOOT_DEVICE_BINDINGS
            || (self.service_count as usize) > MAX_BOOT_SERVICES
            || (self.slot_grant_count as usize) > MAX_BOOT_SLOT_GRANTS
            || (self.edge_count as usize) > MAX_BOOT_EDGES
        {
            return Err(TopologyManifestError::CountOutOfBounds);
        }

        self.validate_domains()?;
        self.validate_endpoints()?;
        self.validate_device_bindings()?;
        self.validate_groups()?;
        self.validate_services()?;
        self.validate_group_members()?;
        self.validate_slot_grants()?;
        self.validate_edges()
    }

    fn validate_domains(&self) -> Result<(), TopologyManifestError> {
        let domains = self.domains();
        if domains.is_empty() {
            return Err(TopologyManifestError::MissingRootDomain);
        }
        // `QA-022 §4`: `domains[0]` MUST be `DomainId(1)` with `parent: None`.
        let root_dom_id = DomainId(core::num::NonZeroU64::MIN);
        if domains[0].id != root_dom_id || domains[0].parent.is_some() {
            return Err(TopologyManifestError::InvalidRootDomain);
        }
        for (i, d) in domains.iter().enumerate() {
            let d_name = d.name_str().ok_or(TopologyManifestError::InvalidName)?;
            if !d.policy.is_well_formed() {
                return Err(TopologyManifestError::InvalidDomainPolicy(d.id));
            }
            for prev in &domains[..i] {
                if prev.id == d.id {
                    return Err(TopologyManifestError::DuplicateDomainId(d.id));
                }
                if prev.name_str() == Some(d_name) {
                    return Err(TopologyManifestError::DuplicateDomainName);
                }
            }
            if i > 0 {
                let parent_id = d
                    .parent
                    .ok_or(TopologyManifestError::InvalidRootDomain)?;
                let parent = domains[..i]
                    .iter()
                    .find(|p| p.id == parent_id)
                    .ok_or(TopologyManifestError::UnknownParentDomain(parent_id))?;
                if !d.policy.is_subset_of(&parent.policy) {
                    return Err(TopologyManifestError::DomainPolicyEscalation {
                        domain: d.id,
                        parent: parent_id,
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_endpoints(&self) -> Result<(), TopologyManifestError> {
        let endpoints = self.endpoints();
        for (i, ep) in endpoints.iter().enumerate() {
            if self.find_domain(ep.owner_domain).is_none() {
                return Err(TopologyManifestError::UnknownEndpointDomain(
                    ep.owner_domain,
                ));
            }
            if let Some(peer) = ep.peer_domain
                && self.find_domain(peer).is_none()
            {
                return Err(TopologyManifestError::UnknownEndpointDomain(peer));
            }
            for prev in &endpoints[..i] {
                if prev.id == ep.id {
                    return Err(TopologyManifestError::DuplicateEndpointId(ep.id));
                }
            }
        }
        Ok(())
    }

    fn validate_device_bindings(&self) -> Result<(), TopologyManifestError> {
        for (i, b) in self.device_bindings().iter().enumerate() {
            if !b.match_rule.is_valid() {
                return Err(TopologyManifestError::InvalidDeviceBinding(i));
            }
            match b.isolation {
                DeviceIsolationMode::HardwareIommu {
                    iommu_domain,
                    rights,
                } => {
                    if self.find_domain(iommu_domain).is_none() {
                        return Err(TopologyManifestError::UnknownDeviceIommuDomain(
                            iommu_domain,
                        ));
                    }
                    if IoClass::from_bits(rights.0).is_none() || rights.is_empty() {
                        return Err(TopologyManifestError::InvalidDeviceBinding(i));
                    }
                }
                DeviceIsolationMode::ParavirtIoQueue {
                    max_descriptors, ..
                } => {
                    if max_descriptors == 0 || !max_descriptors.is_power_of_two() {
                        return Err(TopologyManifestError::InvalidDeviceBinding(i));
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_groups(&self) -> Result<(), TopologyManifestError> {
        let groups = self.groups();
        for (i, g) in groups.iter().enumerate() {
            if (g.member_count as usize) > MAX_BOOT_GROUP_MEMBERS {
                return Err(TopologyManifestError::CountOutOfBounds);
            }
            if self.find_domain(g.domain).is_none() {
                return Err(TopologyManifestError::UnknownGroupDomain(g.domain));
            }
            for prev in &groups[..i] {
                if prev.id == g.id {
                    return Err(TopologyManifestError::DuplicateGroupId(g.id));
                }
            }
        }
        Ok(())
    }

    fn validate_services(&self) -> Result<(), TopologyManifestError> {
        const FRAME_SIZE_U64: u64 = FRAME_SIZE as u64;
        let services = self.services();
        if services.iter().filter(|s| s.boot_wave == 0).count() != 1 {
            return Err(TopologyManifestError::InvalidBootstrapWaveCount);
        }
        for (i, s) in services.iter().enumerate() {
            let svc_idx = u16::try_from(i).map_err(|_| TopologyManifestError::CountOutOfBounds)?;
            let s_name = s.name_str().ok_or(TopologyManifestError::InvalidName)?;
            for prev in &services[..i] {
                if prev.name_str() == Some(s_name) {
                    return Err(TopologyManifestError::DuplicateServiceName);
                }
            }
            if self.find_domain(s.domain).is_none() {
                return Err(TopologyManifestError::UnknownServiceDomain(s.domain));
            }
            if let Some(gid) = s.group {
                let grp = self
                    .find_group(gid)
                    .ok_or(TopologyManifestError::UnknownServiceGroup(gid))?;
                if grp.domain != s.domain {
                    return Err(TopologyManifestError::GroupMemberDomainMismatch {
                        group: gid,
                        service_idx: svc_idx,
                    });
                }
                if !grp.members().contains(&svc_idx) {
                    return Err(TopologyManifestError::GroupMemberMismatch {
                        group: gid,
                        service_idx: svc_idx,
                    });
                }
            }
            let entry_ep = self
                .find_endpoint(s.entry_endpoint)
                .ok_or(TopologyManifestError::UnknownServiceEndpoint(
                    s.entry_endpoint,
                ))?;
            if entry_ep.owner_domain != s.domain && entry_ep.peer_domain != Some(s.domain) {
                return Err(TopologyManifestError::ServiceEndpointDomainMismatch {
                    service_idx: svc_idx,
                    endpoint: s.entry_endpoint,
                    domain: s.domain,
                });
            }
            if s.priority > MAX_BOOT_PRIORITY {
                return Err(TopologyManifestError::InvalidServicePriority(s.priority));
            }
            if s.budget.arena_bytes == 0
                || !s.budget.arena_bytes.is_multiple_of(FRAME_SIZE_U64)
                || !s.budget.stack_bytes.is_multiple_of(FRAME_SIZE_U64)
                || s.budget.max_regions == 0
                || (s.budget.max_regions as usize) > MAX_REGIONS
            {
                return Err(TopologyManifestError::InvalidServiceBudget);
            }
        }
        Ok(())
    }

    fn validate_group_members(&self) -> Result<(), TopologyManifestError> {
        let services = self.services();
        for g in self.groups() {
            let members = g.members();
            for (mi, &svc_idx) in members.iter().enumerate() {
                if (svc_idx as usize) >= services.len() {
                    return Err(TopologyManifestError::InvalidGroupMemberIndex(svc_idx));
                }
                for &prev in &members[..mi] {
                    if prev == svc_idx {
                        return Err(TopologyManifestError::DuplicateGroupMember {
                            group: g.id,
                            service_idx: svc_idx,
                        });
                    }
                }
                let svc = &services[svc_idx as usize];
                if svc.domain != g.domain {
                    return Err(TopologyManifestError::GroupMemberDomainMismatch {
                        group: g.id,
                        service_idx: svc_idx,
                    });
                }
                if svc.group != Some(g.id) {
                    return Err(TopologyManifestError::GroupMemberMismatch {
                        group: g.id,
                        service_idx: svc_idx,
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_single_slot_grant(
        &self,
        g: &ServiceSlotGrantSpec,
        svc: &ServiceBootSpec,
        dom: &DomainBootSpec,
        seen_bindings: &mut [bool; MAX_BOOT_DEVICE_BINDINGS],
    ) -> Result<(), TopologyManifestError> {
        match g.grant {
            BootGrantKind::Endpoint { endpoint, rights } => {
                let ep = self
                    .find_endpoint(endpoint)
                    .ok_or(TopologyManifestError::UnknownGrantEndpoint(endpoint))?;
                if (ep.owner_domain != svc.domain && ep.peer_domain != Some(svc.domain))
                    || !rights
                        .required_cap_class()
                        .is_subset_of(dom.policy.allowed_cap_classes)
                {
                    return Err(TopologyManifestError::GrantExceedsDomainPolicy {
                        service_idx: g.service_idx,
                        domain: svc.domain,
                    });
                }
            }
            BootGrantKind::ImageRead { .. } => {
                if !crate::cap::CapClass::IMAGE_READ.is_subset_of(dom.policy.allowed_cap_classes) {
                    return Err(TopologyManifestError::GrantExceedsDomainPolicy {
                        service_idx: g.service_idx,
                        domain: svc.domain,
                    });
                }
            }
            BootGrantKind::DeviceBinding { binding_idx } => {
                self.validate_device_binding_grant(g, svc, dom, binding_idx, seen_bindings)?;
            }
            BootGrantKind::TraceSession {
                scope,
                rights,
                ring_pages_per_cpu,
                ..
            } => {
                Self::validate_trace_grant(g, svc, dom, scope, rights, ring_pages_per_cpu)?;
            }
            BootGrantKind::VfsMount { .. } => {
                if !dom.policy.allow_vfs_mount {
                    return Err(TopologyManifestError::GrantExceedsDomainPolicy {
                        service_idx: g.service_idx,
                        domain: svc.domain,
                    });
                }
            }
            BootGrantKind::SystemShutdown => {
                if !dom.policy.allow_shutdown {
                    return Err(TopologyManifestError::ShutdownGrantForbidden {
                        service_idx: g.service_idx,
                        domain: svc.domain,
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_device_binding_grant(
        &self,
        g: &ServiceSlotGrantSpec,
        svc: &ServiceBootSpec,
        dom: &DomainBootSpec,
        binding_idx: u16,
        seen_bindings: &mut [bool; MAX_BOOT_DEVICE_BINDINGS],
    ) -> Result<(), TopologyManifestError> {
        let bindings = self.device_bindings();
        let b_idx = binding_idx as usize;
        if b_idx >= bindings.len() {
            return Err(TopologyManifestError::UnknownGrantDeviceBinding(
                binding_idx,
            ));
        }
        if seen_bindings[b_idx] {
            return Err(TopologyManifestError::DuplicateDeviceBindingGrant(
                binding_idx,
            ));
        }
        seen_bindings[b_idx] = true;
        match bindings[b_idx].isolation {
            DeviceIsolationMode::HardwareIommu {
                iommu_domain,
                rights,
            } => {
                if iommu_domain != svc.domain {
                    return Err(TopologyManifestError::DeviceBindingDomainMismatch {
                        service_idx: g.service_idx,
                        binding_idx,
                        domain: svc.domain,
                        iommu_domain,
                    });
                }
                if !rights.is_subset_of(dom.policy.allowed_io_classes) {
                    return Err(TopologyManifestError::GrantExceedsDomainPolicy {
                        service_idx: g.service_idx,
                        domain: svc.domain,
                    });
                }
            }
            DeviceIsolationMode::ParavirtIoQueue { .. } => {
                if !dom.policy.allow_io_queue {
                    return Err(TopologyManifestError::GrantExceedsDomainPolicy {
                        service_idx: g.service_idx,
                        domain: svc.domain,
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_trace_grant(
        g: &ServiceSlotGrantSpec,
        svc: &ServiceBootSpec,
        dom: &DomainBootSpec,
        scope: TraceScope,
        rights: TraceClass,
        ring_pages_per_cpu: u16,
    ) -> Result<(), TopologyManifestError> {
        if TraceClass::from_bits(rights.0).is_none()
            || rights.is_empty()
            || crate::trace::validate_trace_ring_pages(ring_pages_per_cpu).is_none()
        {
            return Err(TopologyManifestError::InvalidGrantRights);
        }
        if !rights.is_subset_of(dom.policy.allowed_trace_classes) {
            return Err(TopologyManifestError::GrantExceedsDomainPolicy {
                service_idx: g.service_idx,
                domain: svc.domain,
            });
        }
        let scope_ok = match scope {
            TraceScope::System => {
                dom.policy.max_trace_scope == crate::trace::TraceScopeCeiling::System
            }
            TraceScope::Domain(d) => {
                dom.policy.max_trace_scope == crate::trace::TraceScopeCeiling::System
                    || (dom.policy.max_trace_scope == crate::trace::TraceScopeCeiling::OwnDomain
                        && d == svc.domain)
            }
            TraceScope::Process(_) => {
                dom.policy.max_trace_scope != crate::trace::TraceScopeCeiling::None
            }
        };
        if !scope_ok {
            return Err(TopologyManifestError::GrantExceedsDomainPolicy {
                service_idx: g.service_idx,
                domain: svc.domain,
            });
        }
        Ok(())
    }

    fn validate_slot_grants(&self) -> Result<(), TopologyManifestError> {
        let services = self.services();
        let mut seen_slots = [0u64; MAX_BOOT_SERVICES];
        let mut seen_bindings = [false; MAX_BOOT_DEVICE_BINDINGS];
        for g in self.slot_grants() {
            let s_idx = g.service_idx as usize;
            if s_idx >= services.len() {
                return Err(TopologyManifestError::InvalidGrantServiceIndex(
                    g.service_idx,
                ));
            }
            if g.target_slot == CAP_SLOT_HEAP || !g.target_slot.is_valid() {
                return Err(TopologyManifestError::InvalidGrantSlot(g.target_slot));
            }
            let bit = 1u64 << g.target_slot.0;
            if (seen_slots[s_idx] & bit) != 0 {
                return Err(TopologyManifestError::DuplicateGrantSlot {
                    service_idx: g.service_idx,
                    slot: g.target_slot,
                });
            }
            seen_slots[s_idx] |= bit;

            let svc = &services[s_idx];
            let dom = self
                .find_domain(svc.domain)
                .ok_or(TopologyManifestError::UnknownServiceDomain(svc.domain))?;
            self.validate_single_slot_grant(g, svc, dom, &mut seen_bindings)?;
        }
        Ok(())
    }

    fn validate_edges(&self) -> Result<(), TopologyManifestError> {
        let services = self.services();
        let edges = self.edges();
        for (i, e) in edges.iter().enumerate() {
            if (e.from_service_idx as usize) >= services.len() {
                return Err(TopologyManifestError::InvalidEdgeServiceIndex(
                    e.from_service_idx,
                ));
            }
            if (e.to_service_idx as usize) >= services.len() {
                return Err(TopologyManifestError::InvalidEdgeServiceIndex(
                    e.to_service_idx,
                ));
            }
            if e.from_service_idx == e.to_service_idx {
                return Err(TopologyManifestError::SelfEdgeForbidden(e.from_service_idx));
            }
            for prev in &edges[..i] {
                if prev == e {
                    return Err(TopologyManifestError::DuplicateEdge);
                }
            }
        }

        // Iterative Kahn/BFS acyclicity check over `EdgeKind::DependsOn`.
        let n = services.len();
        let mut indegree = [0u16; MAX_BOOT_SERVICES];
        for e in edges {
            if e.kind == EdgeKind::DependsOn {
                indegree[e.to_service_idx as usize] += 1;
            }
        }
        let mut queue = [0usize; MAX_BOOT_SERVICES];
        let mut head = 0usize;
        let mut tail = 0usize;
        for (i, &deg) in indegree.iter().enumerate().take(n) {
            if deg == 0 {
                queue[tail] = i;
                tail += 1;
            }
        }
        let mut visited = 0usize;
        while head < tail {
            let cur = queue[head];
            head += 1;
            visited += 1;
            for e in edges {
                if e.kind == EdgeKind::DependsOn && e.from_service_idx as usize == cur {
                    let next = e.to_service_idx as usize;
                    indegree[next] -= 1;
                    if indegree[next] == 0 {
                        queue[tail] = next;
                        tail += 1;
                    }
                }
            }
        }
        if visited != n {
            return Err(TopologyManifestError::DependencyCycle);
        }
        Ok(())
    }
}

impl PartialEq for SystemBootManifest {
    fn eq(&self, other: &Self) -> bool {
        self.magic == other.magic
            && self.version == other.version
            && self.supervision_policy_unit == other.supervision_policy_unit
            && self.bootstrap_manifest_module == other.bootstrap_manifest_module
            && self.domain_count == other.domain_count
            && self.domains() == other.domains()
            && self.endpoint_count == other.endpoint_count
            && self.endpoints() == other.endpoints()
            && self.group_count == other.group_count
            && self.groups() == other.groups()
            && self.device_binding_count == other.device_binding_count
            && self.device_bindings() == other.device_bindings()
            && self.service_count == other.service_count
            && self.services() == other.services()
            && self.slot_grant_count == other.slot_grant_count
            && self.slot_grants() == other.slot_grants()
            && self.edge_count == other.edge_count
            && self.edges() == other.edges()
    }
}

impl Eq for SystemBootManifest {}

// ── Canonical `WireCodec` Implementations ──

fn encode_bool(w: &mut WireWriter<'_>, v: bool) -> Result<(), WireError> {
    w.write_u8(u8::from(v))
}

fn decode_bool(r: &mut WireReader<'_>) -> Result<bool, WireError> {
    match r.read_u8()? {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(WireError::InvalidOptionTag(other)),
    }
}

impl WireCodec for TopologyBankId {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        Self::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

impl WireCodec for KernelRecoveryHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if !self.is_valid() {
            return Err(WireError::InvalidFlags(self.active_bank));
        }
        w.write_bytes(&self.to_le_bytes())
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let raw = r.read_bytes::<TOPOLOGY_RECOVERY_HEADER_SIZE>()?;
        Self::from_le_bytes(&raw).ok_or(WireError::InvalidFlags(u32::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11],
        ])))
    }
}

impl WireCodec for TopologyBankHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if !self.is_valid() {
            return Err(WireError::InvalidFlags(self.payload_bytes));
        }
        w.write_bytes(&self.to_bytes())
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let raw = r.read_bytes::<TOPOLOGY_BANK_HEADER_SIZE>()?;
        Self::from_bytes(&raw).ok_or(WireError::InvalidFlags(u32::from_le_bytes([
            raw[32], raw[33], raw[34], raw[35],
        ])))
    }
}

impl WireCodec for DomainBootSpec {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if self.name_str().is_none() {
            return Err(WireError::InvalidFlags(0));
        }
        self.id.encode(w)?;
        w.write_option(&self.parent)?;
        w.write_bytes(&self.name)?;
        self.policy.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let id = DomainId::decode(r)?;
        let parent = r.read_option()?;
        let name = r.read_bytes::<BOOT_NAME_SIZE>()?;
        if decode_boot_name(&name).is_none() {
            return Err(WireError::InvalidFlags(0));
        }
        let policy = DomainPolicy::decode(r)?;
        Ok(Self {
            id,
            parent,
            name,
            policy,
        })
    }
}

impl WireCodec for EndpointBootSpec {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.id.encode(w)?;
        self.owner_domain.encode(w)?;
        w.write_option(&self.peer_domain)?;
        w.write_u8(self.tier_b_bulk_quota)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            id: EndpointId::decode(r)?,
            owner_domain: DomainId::decode(r)?,
            peer_domain: r.read_option()?,
            tier_b_bulk_quota: r.read_u8()?,
        })
    }
}

impl WireCodec for GroupBootSpec {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.id.encode(w)?;
        self.domain.encode(w)?;
        w.write_bounded_slice(
            &self.ordered_service_indices,
            self.member_count,
            MAX_BOOT_GROUP_MEMBERS,
        )
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let id = GroupId::decode(r)?;
        let domain = DomainId::decode(r)?;
        let mut ordered_service_indices = [0u16; MAX_BOOT_GROUP_MEMBERS];
        let member_count = r.read_bounded_array(&mut ordered_service_indices)?;
        Ok(Self {
            id,
            domain,
            member_count,
            ordered_service_indices,
        })
    }
}

impl WireCodec for DeviceIsolationMode {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::HardwareIommu {
                iommu_domain,
                rights,
            } => {
                w.write_u32(0)?;
                iommu_domain.encode(w)?;
                rights.encode(w)
            }
            Self::ParavirtIoQueue {
                queue_index,
                max_descriptors,
            } => {
                w.write_u32(1)?;
                w.write_u16(queue_index)?;
                w.write_u16(max_descriptors)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Self::HardwareIommu {
                iommu_domain: DomainId::decode(r)?,
                rights: IoClass::decode(r)?,
            }),
            1 => Ok(Self::ParavirtIoQueue {
                queue_index: r.read_u16()?,
                max_descriptors: r.read_u16()?,
            }),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

impl WireCodec for PciMatchRule {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if !self.is_valid() {
            return Err(WireError::InvalidFlags(self.class_code_mask));
        }
        w.write_u16(self.vendor_id)?;
        w.write_u16(self.device_id)?;
        w.write_u32(self.class_code_mask)?;
        w.write_u8(self.instance_ordinal)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let rule = Self {
            vendor_id: r.read_u16()?,
            device_id: r.read_u16()?,
            class_code_mask: r.read_u32()?,
            instance_ordinal: r.read_u8()?,
        };
        if !rule.is_valid() {
            return Err(WireError::InvalidFlags(rule.class_code_mask));
        }
        Ok(rule)
    }
}

impl WireCodec for DeviceBindingSpec {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.match_rule.encode(w)?;
        self.isolation.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            match_rule: PciMatchRule::decode(r)?,
            isolation: DeviceIsolationMode::decode(r)?,
        })
    }
}

impl WireCodec for BootGrantKind {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::Endpoint { endpoint, rights } => {
                w.write_u32(0)?;
                endpoint.encode(w)?;
                rights.encode(w)
            }
            Self::ImageRead { module_id } => {
                w.write_u32(1)?;
                module_id.encode(w)
            }
            Self::DeviceBinding { binding_idx } => {
                w.write_u32(2)?;
                w.write_u16(binding_idx)
            }
            Self::TraceSession {
                scope,
                rights,
                ring_pages_per_cpu,
                exclude_owner_domain,
            } => {
                w.write_u32(3)?;
                scope.encode(w)?;
                rights.encode(w)?;
                w.write_u16(ring_pages_per_cpu)?;
                encode_bool(w, exclude_owner_domain)
            }
            Self::VfsMount {
                volume_id,
                volume_epoch,
                rights,
            } => {
                w.write_u32(4)?;
                volume_id.encode(w)?;
                volume_epoch.encode(w)?;
                rights.encode(w)
            }
            Self::SystemShutdown => w.write_u32(5),
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Self::Endpoint {
                endpoint: EndpointId::decode(r)?,
                rights: EpRights::decode(r)?,
            }),
            1 => Ok(Self::ImageRead {
                module_id: ModuleId::decode(r)?,
            }),
            2 => Ok(Self::DeviceBinding {
                binding_idx: r.read_u16()?,
            }),
            3 => Ok(Self::TraceSession {
                scope: TraceScope::decode(r)?,
                rights: TraceClass::decode(r)?,
                ring_pages_per_cpu: r.read_u16()?,
                exclude_owner_domain: decode_bool(r)?,
            }),
            4 => Ok(Self::VfsMount {
                volume_id: VolumeId::decode(r)?,
                volume_epoch: Epoch::decode(r)?,
                rights: MountRights::decode(r)?,
            }),
            5 => Ok(Self::SystemShutdown),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

impl WireCodec for ServiceSlotGrantSpec {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if (self.target_slot.0 as usize) >= MAX_CSPACE_SLOTS {
            return Err(WireError::InvalidFlags(self.target_slot.0));
        }
        w.write_u16(self.service_idx)?;
        self.target_slot.encode(w)?;
        self.grant.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let service_idx = r.read_u16()?;
        let target_slot = CapSlot::decode(r)?;
        if (target_slot.0 as usize) >= MAX_CSPACE_SLOTS {
            return Err(WireError::InvalidFlags(target_slot.0));
        }
        let grant = BootGrantKind::decode(r)?;
        Ok(Self {
            service_idx,
            target_slot,
            grant,
        })
    }
}

impl WireCodec for ServiceBootSpec {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if self.name_str().is_none() {
            return Err(WireError::InvalidFlags(0));
        }
        w.write_bytes(&self.name)?;
        self.elf_module.encode(w)?;
        self.domain.encode(w)?;
        w.write_option(&self.group)?;
        self.budget.encode(w)?;
        w.write_u8(self.priority)?;
        self.placement.encode(w)?;
        self.entry_endpoint.encode(w)?;
        w.write_u8(self.boot_wave)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let name = r.read_bytes::<BOOT_NAME_SIZE>()?;
        if decode_boot_name(&name).is_none() {
            return Err(WireError::InvalidFlags(0));
        }
        Ok(Self {
            name,
            elf_module: ModuleId::decode(r)?,
            domain: DomainId::decode(r)?,
            group: r.read_option()?,
            budget: ResourceBudget::decode(r)?,
            priority: r.read_u8()?,
            placement: PlacementHint::decode(r)?,
            entry_endpoint: EndpointId::decode(r)?,
            boot_wave: r.read_u8()?,
        })
    }
}

impl WireCodec for EdgeBootSpec {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u16(self.from_service_idx)?;
        w.write_u16(self.to_service_idx)?;
        self.kind.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            from_service_idx: r.read_u16()?,
            to_service_idx: r.read_u16()?,
            kind: EdgeKind::decode(r)?,
        })
    }
}

impl WireCodec for SystemBootManifest {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if self.magic != SYSTEM_TOPOLOGY_MAGIC {
            return Err(WireError::InvalidFlags(u32::from_le_bytes([
                self.magic[0],
                self.magic[1],
                self.magic[2],
                self.magic[3],
            ])));
        }
        if self.version != SYSTEM_TOPOLOGY_VERSION {
            return Err(WireError::InvalidDiscriminant(self.version));
        }
        w.write_bytes(&self.magic)?;
        w.write_u32(self.version)?;
        self.supervision_policy_unit.encode(w)?;
        self.bootstrap_manifest_module.encode(w)?;
        w.write_bounded_slice(&self.domains, self.domain_count, MAX_BOOT_DOMAINS)?;
        w.write_bounded_slice(&self.endpoints, self.endpoint_count, MAX_BOOT_ENDPOINTS)?;
        w.write_bounded_slice(&self.groups, self.group_count, MAX_BOOT_GROUPS)?;
        w.write_bounded_slice(
            &self.device_bindings,
            self.device_binding_count,
            MAX_BOOT_DEVICE_BINDINGS,
        )?;
        w.write_bounded_slice(&self.services, self.service_count, MAX_BOOT_SERVICES)?;
        w.write_bounded_slice(
            &self.slot_grants,
            self.slot_grant_count,
            MAX_BOOT_SLOT_GRANTS,
        )?;
        w.write_bounded_slice(&self.edges, self.edge_count, MAX_BOOT_EDGES)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let mut out = Self::empty(
            ModuleId(core::num::NonZeroU32::MIN),
            ModuleId(core::num::NonZeroU32::MIN),
        );
        out.decode_into(r)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cap::CapClass;
    use crate::trace::TraceScopeCeiling;

    fn push_sample_domains_and_endpoints(m: &mut SystemBootManifest) {
        m.push_domain(DomainBootSpec {
            id: DomainId::new(1).unwrap(),
            parent: None,
            name: encode_boot_name("sentinel-core").unwrap(),
            policy: DomainPolicy {
                allow_shutdown: false,
                ..DomainPolicy::SENTINEL_CORE_ROOT
            },
        })
        .unwrap();
        m.push_domain(DomainBootSpec {
            id: DomainId::new(2).unwrap(),
            parent: Some(DomainId::new(1).unwrap()),
            name: encode_boot_name("berth").unwrap(),
            policy: DomainPolicy::BERTH_ZERO_PRIVILEGE,
        })
        .unwrap();
        m.push_domain(DomainBootSpec {
            id: DomainId::new(10).unwrap(),
            parent: Some(DomainId::new(1).unwrap()),
            name: encode_boot_name("virtio-blk").unwrap(),
            policy: DomainPolicy {
                allowed_cap_classes: CapClass(
                    CapClass::ENDPOINT_SEND.0 | CapClass::ENDPOINT_RECV.0,
                ),
                allowed_io_classes: IoClass(IoClass::MMIO.0 | IoClass::DMA.0 | IoClass::IRQ.0),
                allow_io_queue: true,
                allowed_trace_classes: TraceClass::NONE,
                max_trace_scope: TraceScopeCeiling::None,
                allow_vfs_mount: false,
                allow_shutdown: false,
                pad: 0,
                max_processes: 1,
                max_memory_frames: 1024,
            },
        })
        .unwrap();
        m.push_endpoint(EndpointBootSpec {
            id: EndpointId::new(10).unwrap(),
            owner_domain: DomainId::new(2).unwrap(),
            peer_domain: Some(DomainId::new(1).unwrap()),
            tier_b_bulk_quota: 4,
        })
        .unwrap();
        m.push_endpoint(EndpointBootSpec {
            id: EndpointId::new(11).unwrap(),
            owner_domain: DomainId::new(10).unwrap(),
            peer_domain: Some(DomainId::new(1).unwrap()),
            tier_b_bulk_quota: 4,
        })
        .unwrap();
    }

    fn sample_manifest() -> SystemBootManifest {
        let mut m = SystemBootManifest::empty(
            ModuleId::new(3).unwrap(),
            ModuleId::new(2).unwrap(),
        );
        push_sample_domains_and_endpoints(&mut m);

        let b_idx = m
            .push_device_binding(DeviceBindingSpec {
                match_rule: PciMatchRule {
                    vendor_id: 0x1AF4,
                    device_id: 0x1042,
                    class_code_mask: 0,
                    instance_ordinal: 0,
                },
                isolation: DeviceIsolationMode::HardwareIommu {
                    iommu_domain: DomainId::new(10).unwrap(),
                    rights: IoClass(IoClass::MMIO.0 | IoClass::DMA.0),
                },
            })
            .unwrap();

        let s0 = m
            .push_service(ServiceBootSpec {
                name: encode_boot_name("berth").unwrap(),
                elf_module: ModuleId::new(4).unwrap(),
                domain: DomainId::new(2).unwrap(),
                group: None,
                budget: ResourceBudget {
                    arena_bytes: 128 * 1024,
                    stack_bytes: 64 * 1024,
                    max_regions: 16,
                    poll_quota_tsc: 0,
                },
                priority: 8,
                placement: PlacementHint {
                    preferred_core: Some(1),
                },
                entry_endpoint: EndpointId::new(10).unwrap(),
                boot_wave: 0,
            })
            .unwrap();
        let s1 = m
            .push_service(ServiceBootSpec {
                name: encode_boot_name("virtio-blk").unwrap(),
                elf_module: ModuleId::new(5).unwrap(),
                domain: DomainId::new(10).unwrap(),
                group: None,
                budget: ResourceBudget {
                    arena_bytes: 256 * 1024,
                    stack_bytes: 64 * 1024,
                    max_regions: 16,
                    poll_quota_tsc: 0,
                },
                priority: 4,
                placement: PlacementHint {
                    preferred_core: Some(2),
                },
                entry_endpoint: EndpointId::new(11).unwrap(),
                boot_wave: 1,
            })
            .unwrap();

        m.push_slot_grant(ServiceSlotGrantSpec {
            service_idx: s0,
            target_slot: CapSlot(1),
            grant: BootGrantKind::Endpoint {
                endpoint: EndpointId::new(10).unwrap(),
                rights: EpRights::Recv,
            },
        })
        .unwrap();
        m.push_slot_grant(ServiceSlotGrantSpec {
            service_idx: s1,
            target_slot: CapSlot(1),
            grant: BootGrantKind::Endpoint {
                endpoint: EndpointId::new(11).unwrap(),
                rights: EpRights::Recv,
            },
        })
        .unwrap();
        m.push_slot_grant(ServiceSlotGrantSpec {
            service_idx: s1,
            target_slot: CapSlot(3),
            grant: BootGrantKind::DeviceBinding { binding_idx: b_idx },
        })
        .unwrap();
        m.push_edge(EdgeBootSpec {
            from_service_idx: s1,
            to_service_idx: s0,
            kind: EdgeKind::DependsOn,
        })
        .unwrap();
        m
    }

    #[test]
    fn system_boot_manifest_wire_roundtrip_and_validation() {
        let m = sample_manifest();
        assert_eq!(m.validate(), Ok(()));
        assert!(!m.has_shutdown_grant());

        let mut buf = [0u8; 4096];
        let used = m.encode_to_slice(&mut buf).expect("encode manifest");
        let mut decoded = SystemBootManifest::empty(
            ModuleId::new(1).unwrap(),
            ModuleId::new(1).unwrap(),
        );
        decoded
            .decode_exact_into(&buf[..used])
            .expect("decode_exact_into");
        assert_eq!(decoded, m);
        assert_eq!(decoded.validate(), Ok(()));
    }

    #[test]
    fn system_boot_manifest_rejects_shutdown_violation_and_cycles() {
        let mut m = sample_manifest();
        m.push_slot_grant(ServiceSlotGrantSpec {
            service_idx: 0,
            target_slot: CapSlot(2),
            grant: BootGrantKind::SystemShutdown,
        })
        .unwrap();
        assert_eq!(
            m.validate(),
            Err(TopologyManifestError::ShutdownGrantForbidden {
                service_idx: 0,
                domain: DomainId::new(2).unwrap(),
            })
        );

        let mut cyc = sample_manifest();
        cyc.push_edge(EdgeBootSpec {
            from_service_idx: 0,
            to_service_idx: 1,
            kind: EdgeKind::DependsOn,
        })
        .unwrap();
        assert_eq!(cyc.validate(), Err(TopologyManifestError::DependencyCycle));
    }

    #[test]
    fn system_boot_manifest_enforces_linear_binding_iommu_and_entry_endpoint_domains() {
        // 1. Duplicate linear device binding grant across slots/services must be rejected.
        let mut dup_binding = sample_manifest();
        dup_binding
            .push_slot_grant(ServiceSlotGrantSpec {
                service_idx: 1,
                target_slot: CapSlot(4),
                grant: BootGrantKind::DeviceBinding { binding_idx: 0 },
            })
            .unwrap();
        assert_eq!(
            dup_binding.validate(),
            Err(TopologyManifestError::DuplicateDeviceBindingGrant(0))
        );

        // 2. HardwareIommu binding whose iommu_domain != service domain must be rejected.
        let mut bad_iommu = sample_manifest();
        bad_iommu.device_bindings[0].isolation = DeviceIsolationMode::HardwareIommu {
            iommu_domain: DomainId::new(2).unwrap(),
            rights: IoClass(IoClass::MMIO.0 | IoClass::DMA.0),
        };
        assert_eq!(
            bad_iommu.validate(),
            Err(TopologyManifestError::DeviceBindingDomainMismatch {
                service_idx: 1,
                binding_idx: 0,
                domain: DomainId::new(10).unwrap(),
                iommu_domain: DomainId::new(2).unwrap(),
            })
        );

        // 3. Service entry_endpoint not owned by or peered with service domain must be rejected.
        let mut bad_entry_ep = sample_manifest();
        bad_entry_ep.services[0].entry_endpoint = EndpointId::new(11).unwrap();
        assert_eq!(
            bad_entry_ep.validate(),
            Err(TopologyManifestError::ServiceEndpointDomainMismatch {
                service_idx: 0,
                endpoint: EndpointId::new(11).unwrap(),
                domain: DomainId::new(2).unwrap(),
            })
        );
    }

    #[test]
    fn topology_recovery_and_bank_headers_roundtrip_exact_sizes() {
        assert_eq!(TOPOLOGY_RECOVERY_HEADER_SIZE, 40);
        assert_eq!(TOPOLOGY_BANK_HEADER_SIZE, 72);
        assert_eq!(TOPOLOGY_BANK_MAX_PAYLOAD, 65_464);

        let cold = KernelRecoveryHeader::cold_boot(Epoch::INITIAL);
        assert!(cold.is_valid());
        assert_eq!(cold.active_bank(), None);
        assert_eq!(cold.next_staging_bank(), TopologyBankId::BankA);
        let cold_bytes = cold.to_le_bytes();
        assert_eq!(KernelRecoveryHeader::from_le_bytes(&cold_bytes), Some(cold));

        let bank = TopologyBankHeader::new(
            TopologyBankId::BankB,
            42,
            Epoch::new(7).unwrap(),
            1024,
            [0x5A; 32],
        );
        assert!(bank.is_valid());
        assert_eq!(bank.bank(), Some(TopologyBankId::BankB));
        let raw = bank.to_bytes();
        assert_eq!(&raw[0..40], &bank.authenticated_prefix_bytes());
        assert_eq!(TopologyBankHeader::from_bytes(&raw), Some(bank));

        // Non-zero reserved byte rejected fail-closed.
        let mut bad = raw;
        bad[39] = 1;
        assert_eq!(TopologyBankHeader::from_bytes(&bad), None);

        // Oversized payload_bytes (> 65_464) rejected fail-closed.
        let mut over = raw;
        let max_u32 = u32::try_from(TOPOLOGY_BANK_MAX_PAYLOAD).unwrap();
        over[32..36].copy_from_slice(&(max_u32 + 1).to_le_bytes());
        assert_eq!(TopologyBankHeader::from_bytes(&over), None);
    }
}
