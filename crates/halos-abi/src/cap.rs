//! Pure slot-capability ABI types, `DomainPolicy` ceilings, atomic
//! `SlotMutation` / `CapGrantSpec`, and IPC `CapTransfer` descriptors
//! (`SENTINEL-SPEC-v0_6_0.md §3.3–§3.5`, `HALOS-MEMORY-SPEC-v0_6_0.md §5.3–§5.4`,
//! `VFS-SPEC-v0_6_0.md §5.1`, `ARCH-QA-LOG QA-004`).

use crate::io::PciBdf;
use crate::memory::Protection;
use crate::trace::{TraceClass, TraceScope, TraceScopeCeiling, validate_trace_ring_pages};
use crate::types::{
    CapSlot, CapacityError, DomainId, EndpointId, Epoch, MAX_CSPACE_SLOTS, ModuleId, VolumeId,
};
use crate::wire::{WireCodec, WireError, WireReader, WireWriter};

/// Maximum number of atomic [`SlotMutation`] entries carried in one
/// `CreateProcessCmd`, `ConstructAddressSpaceCmd`, or `RebindCapabilitiesCmd`
/// (`SENTINEL-SPEC §3.5`).
pub const MAX_SLOT_MUTATIONS: usize = 32;

/// Fixed canonical little-endian wire byte size of [`CapTransfer`] across all
/// three [`CapTransferMode`] arms (`SENTINEL-SPEC §3.5`, `HALOS-MEMORY §5.3`).
///
/// Canonical 18-byte layout:
/// - `0..4`: `src_slot: u32`
/// - `4..8`: `mode_tag: u32` (`0` = `Copy`, `1` = `Move`, `2` = `LeaseUntilReply`)
/// - `8..12`: `dst_slot: u32` (`Copy`/`Move`) or `reply_ep_slot: u32` (`LeaseUntilReply`)
/// - `12..16`: `0u32` zero-pad (`Copy`/`Move`, non-zero rejected fail-closed) or `dst_lease_slot: u32` (`LeaseUntilReply`)
/// - `16..18`: `attenuate_rights: [u8; 2]` ([`RightsAttenuation`])
pub const CAP_TRANSFER_WIRE_SIZE: usize = 18;

/// Hand-rolled `const fn` capability class bitflags (`SENTINEL-SPEC §3.3`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct CapClass(pub u8);

impl CapClass {
    pub const NONE: Self = Self(0);
    pub const PROC_LIFECYCLE: Self = Self(1 << 0);
    pub const IPC_ROUTE: Self = Self(1 << 1);
    pub const OBSERVE: Self = Self(1 << 2);
    pub const SANDBOX: Self = Self(1 << 3);
    pub const CONSTRUCT: Self = Self(1 << 4);
    pub const ENDPOINT_SEND: Self = Self(1 << 5);
    pub const ENDPOINT_RECV: Self = Self(1 << 6);
    pub const IMAGE_READ: Self = Self(1 << 7);

    /// Full Sentinel-Core supervisory class mask (`SENTINEL-SPEC §3.3`).
    pub const SENTINEL_CORE: Self = Self(
        Self::PROC_LIFECYCLE.0
            | Self::IPC_ROUTE.0
            | Self::OBSERVE.0
            | Self::SANDBOX.0
            | Self::CONSTRUCT.0,
    );

    /// All 8 defined capability class bits set.
    pub const ALL: Self = Self(0xFF);
}

crate::impl_u8_bitflags!(CapClass);

/// Hand-rolled `const fn` hardware device I/O capability rights bitflags
/// (`IOMMU-IO-SPEC §6.2`, `SENTINEL-SPEC §3.3`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct IoClass(pub u8);

impl IoClass {
    pub const NONE: Self = Self(0);
    pub const MMIO: Self = Self(1 << 0);
    pub const DMA: Self = Self(1 << 1);
    pub const IRQ: Self = Self(1 << 2);
    pub const ALL: Self = Self(0x07);
}

crate::impl_u8_bitflags!(IoClass);

/// Monotonically ordered VFS mount rights (`VFS-SPEC §5.1`):
/// `ReadOnly (0) < ReadWrite (1) < SnapshotAdmin (2)`.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub enum MountRights {
    ReadOnly = 0,
    ReadWrite = 1,
    SnapshotAdmin = 2,
}

impl MountRights {
    /// Decode a raw `u8` discriminant into a [`MountRights`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::ReadOnly),
            1 => Some(Self::ReadWrite),
            2 => Some(Self::SnapshotAdmin),
            _ => None,
        }
    }

    /// Returns `true` if `self` does not exceed `grant`.
    #[inline]
    pub const fn is_subset_of(self, grant: Self) -> bool {
        (self as u8) <= (grant as u8)
    }
}

/// Immutable per-domain privilege ceiling enforced in Ring 0 (`DomainTable`) on
/// every `SlotMutation` and IPC `CapTransfer` (`SENTINEL-SPEC §3.3`,
/// `HALOS-MEMORY-SPEC §5.4`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct DomainPolicy {
    pub allowed_cap_classes: CapClass,
    pub allowed_io_classes: IoClass,
    pub allow_io_queue: bool,
    pub allowed_trace_classes: TraceClass,
    pub max_trace_scope: TraceScopeCeiling,
    pub allow_vfs_mount: bool,
    pub allow_shutdown: bool,
    pub _pad: u8,
    pub max_processes: u16,
    pub max_memory_frames: u32,
}

const _: () = assert!(core::mem::size_of::<DomainPolicy>() == 16);

impl DomainPolicy {
    /// Completely empty ceiling permitting zero capabilities or resources.
    pub const NONE: Self = Self {
        allowed_cap_classes: CapClass::NONE,
        allowed_io_classes: IoClass::NONE,
        allow_io_queue: false,
        allowed_trace_classes: TraceClass::NONE,
        max_trace_scope: TraceScopeCeiling::None,
        allow_vfs_mount: false,
        allow_shutdown: false,
        _pad: 0,
        max_processes: 0,
        max_memory_frames: 0,
    };

    /// Structural Ring-0 enforcement of `BerthZeroPrivilege`: Berth can NEVER
    /// receive lifecycle, constructor, sandbox, observe, route, I/O, trace,
    /// VFS, or shutdown capabilities — even from a Byzantine `sentinel-core`!
    pub const BERTH_ZERO_PRIVILEGE: Self = Self {
        allowed_cap_classes: CapClass(
            CapClass::ENDPOINT_SEND.0 | CapClass::ENDPOINT_RECV.0 | CapClass::IMAGE_READ.0,
        ),
        allowed_io_classes: IoClass::NONE,
        allow_io_queue: false,
        allowed_trace_classes: TraceClass::NONE,
        max_trace_scope: TraceScopeCeiling::None,
        allow_vfs_mount: false,
        allow_shutdown: false,
        _pad: 0,
        max_processes: 1,
        max_memory_frames: 512,
    };

    /// Normative alias matching `HALOS-MEMORY-SPEC §5.4`.
    pub const BERTH_CEILING: Self = Self::BERTH_ZERO_PRIVILEGE;

    /// Unprivileged `sentinel-logic` sandbox ceiling (`SENTINEL-SPEC §2.2`).
    pub const LOGIC_SANDBOX: Self = Self {
        allowed_cap_classes: CapClass(
            CapClass::ENDPOINT_SEND.0 | CapClass::ENDPOINT_RECV.0 | CapClass::IMAGE_READ.0,
        ),
        allowed_io_classes: IoClass::NONE,
        allow_io_queue: false,
        allowed_trace_classes: TraceClass::NONE,
        max_trace_scope: TraceScopeCeiling::None,
        allow_vfs_mount: false,
        allow_shutdown: false,
        _pad: 0,
        max_processes: 1,
        max_memory_frames: 1024,
    };

    /// Full root authority ceiling for `SupervisorCore` (`DomainId(1)`).
    pub const SENTINEL_CORE_ROOT: Self = Self {
        allowed_cap_classes: CapClass::ALL,
        allowed_io_classes: IoClass::ALL,
        allow_io_queue: true,
        allowed_trace_classes: TraceClass::ALL,
        max_trace_scope: TraceScopeCeiling::System,
        allow_vfs_mount: true,
        allow_shutdown: true,
        _pad: 0,
        max_processes: 64,
        max_memory_frames: u32::MAX,
    };

    /// Returns `true` iff `_pad == 0` and all bitflags fields contain only
    /// defined `CapClass`, `IoClass`, and `TraceClass` bits.
    #[inline]
    pub const fn is_well_formed(&self) -> bool {
        self._pad == 0
            && CapClass::from_bits(self.allowed_cap_classes.0).is_some()
            && IoClass::from_bits(self.allowed_io_classes.0).is_some()
            && TraceClass::from_bits(self.allowed_trace_classes.0).is_some()
    }

    /// Monotonic subset check enforced on child domain derivation and
    /// capability installation (`SENTINEL-SPEC §3.3`, `HALOS-MEMORY-SPEC §5.4`).
    #[inline]
    pub const fn is_subset_of(&self, parent: &Self) -> bool {
        self.allowed_cap_classes
            .is_subset_of(parent.allowed_cap_classes)
            && self
                .allowed_io_classes
                .is_subset_of(parent.allowed_io_classes)
            && (!self.allow_io_queue || parent.allow_io_queue)
            && self
                .allowed_trace_classes
                .is_subset_of(parent.allowed_trace_classes)
            && self.max_trace_scope.is_subset_of(parent.max_trace_scope)
            && (!self.allow_vfs_mount || parent.allow_vfs_mount)
            && (!self.allow_shutdown || parent.allow_shutdown)
            && self.max_processes <= parent.max_processes
            && self.max_memory_frames <= parent.max_memory_frames
    }
}

/// Declarative capability slot kind (`SENTINEL-SPEC §3.4`, `QA-000`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ExpectedCapKind {
    Empty = 0,
    HeapGrant = 1,
    EndpointSend = 2,
    EndpointRecv = 3,
    EndpointSendRecv = 4,
    ImageRead = 5,
    SupervisorCore = 6,
    DeviceIo = 7,
    IoQueue = 8,
    TraceSession = 9,
    SystemShutdown = 10,
    VfsMount = 11,
}

impl ExpectedCapKind {
    /// Decode a raw `u8` discriminant into an [`ExpectedCapKind`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Empty),
            1 => Some(Self::HeapGrant),
            2 => Some(Self::EndpointSend),
            3 => Some(Self::EndpointRecv),
            4 => Some(Self::EndpointSendRecv),
            5 => Some(Self::ImageRead),
            6 => Some(Self::SupervisorCore),
            7 => Some(Self::DeviceIo),
            8 => Some(Self::IoQueue),
            9 => Some(Self::TraceSession),
            10 => Some(Self::SystemShutdown),
            11 => Some(Self::VfsMount),
            _ => None,
        }
    }
}

/// Bit 0 of [`CSpaceSlotSpec::flags`]: slot may start empty at construction time
/// (e.g., Berth's `LeaseUntilReply` slot or an optional runtime grant).
pub const SLOT_FLAG_OPTIONAL: u8 = 0x01;

/// Bit 1 of [`CSpaceSlotSpec::flags`]: slot exclusively accepts
/// `CapTransferMode::LeaseUntilReply` `ImageRead` capabilities (`SENTINEL §3.4`).
pub const SLOT_FLAG_LEASE_TARGET: u8 = 0x02;

/// Mask of all defined [`CSpaceSlotSpec::flags`] bits.
pub const SLOT_FLAGS_KNOWN: u8 = SLOT_FLAG_OPTIONAL | SLOT_FLAG_LEASE_TARGET;

/// Fixed byte size of one [`CSpaceSlotSpec`] record inside `.note.halos`
/// (`HALOS_NOTE_TYPE_CSPACE_SCHEMA = 0x4841_0003`) and `HRNEUNIT` v2.
pub const CSPACE_SLOT_SPEC_WIRE_SIZE: usize = 4;

/// 4-byte declarative capability slot contract entry inside `.note.halos`
/// (`HALOS_NOTE_TYPE_CSPACE_SCHEMA`), `ManifestBuf.cspace_layout`, and
/// `HRNEUNIT` v2 (`SENTINEL-SPEC §3.4`, `ARCH-QA-LOG QA-018`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct CSpaceSlotSpec {
    pub slot: u8,
    pub expected_kind: ExpectedCapKind,
    pub rights_mask: u8,
    pub flags: u8,
}

const _: () = assert!(core::mem::size_of::<CSpaceSlotSpec>() == CSPACE_SLOT_SPEC_WIRE_SIZE);

impl CSpaceSlotSpec {
    /// Zero-initialized unused placeholder entry (not valid as an active schema slot).
    pub const EMPTY: Self = Self {
        slot: 0,
        expected_kind: ExpectedCapKind::Empty,
        rights_mask: 0,
        flags: 0,
    };

    /// Mandatory `CapSlot(0)` self-HEAP specification (`SENTINEL-SPEC §3.4`, `QA-018`).
    pub const SELF_HEAP: Self = Self {
        slot: 0,
        expected_kind: ExpectedCapKind::HeapGrant,
        rights_mask: Protection::ReadWrite as u8,
        flags: 0,
    };

    /// Construct a new [`CSpaceSlotSpec`].
    #[inline]
    pub const fn new(
        slot: u8,
        expected_kind: ExpectedCapKind,
        rights_mask: u8,
        flags: u8,
    ) -> Self {
        Self {
            slot,
            expected_kind,
            rights_mask,
            flags,
        }
    }

    /// Returns `true` if `SLOT_FLAG_OPTIONAL` is set.
    #[inline]
    pub const fn is_optional(&self) -> bool {
        (self.flags & SLOT_FLAG_OPTIONAL) != 0
    }

    /// Returns `true` if `SLOT_FLAG_LEASE_TARGET` is set.
    #[inline]
    pub const fn is_lease_target(&self) -> bool {
        (self.flags & SLOT_FLAG_LEASE_TARGET) != 0
    }

    /// Validate this slot specification against the normative `QA-018` §3 matrix.
    #[inline]
    pub const fn is_well_formed(&self) -> bool {
        if (self.slot as usize) >= MAX_CSPACE_SLOTS {
            return false;
        }
        if (self.flags & !SLOT_FLAGS_KNOWN) != 0 {
            return false;
        }
        let lease = self.is_lease_target();
        let optional = self.is_optional();
        match self.expected_kind {
            ExpectedCapKind::Empty => false,
            ExpectedCapKind::HeapGrant => {
                self.slot == 0
                    && self.rights_mask == Protection::ReadWrite as u8
                    && self.flags == 0
            }
            ExpectedCapKind::EndpointSend
            | ExpectedCapKind::EndpointRecv
            | ExpectedCapKind::EndpointSendRecv => {
                self.slot != 0 && self.rights_mask == 0 && !lease
            }
            ExpectedCapKind::ImageRead => {
                self.slot != 0 && self.rights_mask == 0 && (!lease || optional)
            }
            ExpectedCapKind::SupervisorCore => {
                if self.slot == 0 || lease {
                    return false;
                }
                match CapClass::from_bits(self.rights_mask) {
                    Some(cc) => !cc.is_empty() && cc.is_subset_of(CapClass::SENTINEL_CORE),
                    None => false,
                }
            }
            ExpectedCapKind::DeviceIo => {
                if self.slot == 0 || lease {
                    return false;
                }
                match IoClass::from_bits(self.rights_mask) {
                    Some(io) => !io.is_empty(),
                    None => false,
                }
            }
            ExpectedCapKind::IoQueue => self.slot != 0 && self.rights_mask == 0 && !lease,
            ExpectedCapKind::TraceSession => {
                if self.slot == 0 || lease {
                    return false;
                }
                match TraceClass::from_bits(self.rights_mask) {
                    Some(tc) => !tc.is_empty(),
                    None => false,
                }
            }
            ExpectedCapKind::SystemShutdown => self.slot != 0 && self.rights_mask == 0 && !lease,
            ExpectedCapKind::VfsMount => {
                self.slot != 0 && !lease && MountRights::from_u8(self.rights_mask).is_some()
            }
        }
    }

    /// Encode this 4-byte spec directly to little-endian bytes.
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; CSPACE_SLOT_SPEC_WIRE_SIZE] {
        [
            self.slot,
            self.expected_kind as u8,
            self.rights_mask,
            self.flags,
        ]
    }

    /// Decode a 4-byte `.note.halos` / `HRNEUNIT` v2 slot record fail-closed.
    #[inline]
    pub const fn from_le_bytes(bytes: [u8; CSPACE_SLOT_SPEC_WIRE_SIZE]) -> Option<Self> {
        let Some(expected_kind) = ExpectedCapKind::from_u8(bytes[1]) else {
            return None;
        };
        if (bytes[3] & !SLOT_FLAGS_KNOWN) != 0 {
            return None;
        }
        let spec = Self {
            slot: bytes[0],
            expected_kind,
            rights_mask: bytes[2],
            flags: bytes[3],
        };
        if spec.is_well_formed() {
            Some(spec)
        } else {
            None
        }
    }
}

/// Validated declarative `CSpaceLayout` contract embedded in `.note.halos`
/// (`0x4841_0003`), `ManifestBuf`, and `halos-cap::CSpace` (`SENTINEL-SPEC §3.4`,
/// `ARCH-QA-LOG QA-018`).
#[derive(Copy, Clone, Debug)]
pub struct CSpaceLayout {
    pub count: u32,
    pub slots: [CSpaceSlotSpec; MAX_CSPACE_SLOTS],
}

impl CSpaceLayout {
    /// Construct a minimal valid layout declaring only mandatory `CapSlot(0)` `HeapGrant`.
    #[inline]
    pub const fn heap_only() -> Self {
        let mut slots = [CSpaceSlotSpec::EMPTY; MAX_CSPACE_SLOTS];
        slots[0] = CSpaceSlotSpec::SELF_HEAP;
        Self { count: 1, slots }
    }

    /// Construct an empty (unpopulated) layout buffer (`count = 0`).
    #[inline]
    pub const fn empty() -> Self {
        Self {
            count: 0,
            slots: [CSpaceSlotSpec::EMPTY; MAX_CSPACE_SLOTS],
        }
    }

    /// Construct and validate a [`CSpaceLayout`] from a slice of [`CSpaceSlotSpec`]s.
    pub fn from_validated_slice(src: &[CSpaceSlotSpec]) -> Option<Self> {
        if src.is_empty() || src.len() > MAX_CSPACE_SLOTS {
            return None;
        }
        let mut layout = Self::empty();
        layout.slots[..src.len()].copy_from_slice(src);
        layout.count = src.len() as u32;
        if layout.is_valid() {
            Some(layout)
        } else {
            None
        }
    }

    /// Append a slot specification to this layout buffer.
    pub fn push(&mut self, spec: CSpaceSlotSpec) -> Result<(), CapacityError> {
        let idx = self.count as usize;
        if idx >= MAX_CSPACE_SLOTS {
            return Err(CapacityError);
        }
        self.slots[idx] = spec;
        self.count += 1;
        Ok(())
    }

    /// Active slice of declared slot specifications, clamped to [`MAX_CSPACE_SLOTS`].
    #[inline]
    pub fn slots(&self) -> &[CSpaceSlotSpec] {
        let n = (self.count as usize).min(MAX_CSPACE_SLOTS);
        &self.slots[..n]
    }

    /// Checked active slice of declared slot specifications.
    #[inline]
    pub fn try_slots(&self) -> Option<&[CSpaceSlotSpec]> {
        let n = self.count as usize;
        if n <= MAX_CSPACE_SLOTS {
            Some(&self.slots[..n])
        } else {
            None
        }
    }

    /// Validate full normative `CSpaceLayout` invariants (`SENTINEL-SPEC §3.4`, `QA-018`):
    /// - `1 <= count <= MAX_CSPACE_SLOTS`
    /// - `slots[0] == CSpaceSlotSpec::SELF_HEAP`
    /// - strictly ascending unique `slot` indices (`< MAX_CSPACE_SLOTS`)
    /// - every entry satisfies [`CSpaceSlotSpec::is_well_formed`]
    pub const fn is_valid(&self) -> bool {
        let n = self.count as usize;
        if n == 0 || n > MAX_CSPACE_SLOTS {
            return false;
        }
        let first = self.slots[0];
        if first.slot != 0
            || !matches!(first.expected_kind, ExpectedCapKind::HeapGrant)
            || first.rights_mask != Protection::ReadWrite as u8
            || first.flags != 0
        {
            return false;
        }
        let mut prev_slot = 0u8;
        let mut i = 1usize;
        while i < n {
            let spec = self.slots[i];
            if spec.slot <= prev_slot || !spec.is_well_formed() {
                return false;
            }
            prev_slot = spec.slot;
            i += 1;
        }
        true
    }

    /// Look up the declared [`CSpaceSlotSpec`] for `slot` using binary search
    /// over the sorted `slots` table.
    #[inline]
    pub fn find_slot(&self, slot: CapSlot) -> Option<&CSpaceSlotSpec> {
        let target = u8::try_from(slot.0).ok()?;
        let active = self.slots();
        active
            .binary_search_by_key(&target, |s| s.slot)
            .ok()
            .map(|idx| &active[idx])
    }
}

impl PartialEq for CSpaceLayout {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.slots() == other.slots()
    }
}

impl Eq for CSpaceLayout {}

/// Endpoint capability rights (`SENTINEL-SPEC §3.5`, `QA-004`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum EpRights {
    Send = 1,
    Recv = 2,
    SendRecv = 3,
}

impl EpRights {
    /// Decode a raw `u8` discriminant into [`EpRights`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Send),
            2 => Some(Self::Recv),
            3 => Some(Self::SendRecv),
            _ => None,
        }
    }

    #[inline]
    pub const fn permits_send(self) -> bool {
        matches!(self, Self::Send | Self::SendRecv)
    }

    #[inline]
    pub const fn permits_recv(self) -> bool {
        matches!(self, Self::Recv | Self::SendRecv)
    }

    #[inline]
    pub const fn is_subset_of(self, grant: Self) -> bool {
        ((self as u8) & (grant as u8)) == (self as u8)
    }

    /// Convert to the corresponding [`CapClass`] ceiling requirement.
    #[inline]
    pub const fn required_cap_class(self) -> CapClass {
        match self {
            Self::Send => CapClass::ENDPOINT_SEND,
            Self::Recv => CapClass::ENDPOINT_RECV,
            Self::SendRecv => CapClass(CapClass::ENDPOINT_SEND.0 | CapClass::ENDPOINT_RECV.0),
        }
    }
}

/// Typed monotonic rights attenuation descriptor for [`CapTransfer`] and
/// [`CapGrantSpec::DelegateFromCaller`] (`ARCH-QA-LOG QA-006`,
/// `HALOS-MEMORY-SPEC §5.3`, `SENTINEL-SPEC §3.5`).
///
/// Replaces untyped `u8` masks (eliminating both the `MountRights::ReadOnly = 0`
/// collision and the `CapClass::ALL = 0xFF` sentinel collision, as well as
/// cross-kind integer punning). Encoded on the wire as 2 exact bytes
/// `[tag: u8, payload: u8]`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum RightsAttenuation {
    /// Preserve exact source capability rights (valid for any `KernelCap`,
    /// including non-attenuable `IoQueue` and `SystemShutdown`).
    #[default]
    Keep,
    /// Attenuate `KernelCap::Memory` (`ReadOnly | ReadWrite | ReadExecute`;
    /// `Protection::None` is rejected fail-closed).
    Memory(Protection),
    /// Attenuate `KernelCap::Endpoint` (`Send | Recv | SendRecv`).
    Endpoint(EpRights),
    /// Attenuate `KernelCap::Authority` (non-empty `CapClass` bitmask).
    Authority(CapClass),
    /// Attenuate `KernelCap::DeviceIo` (non-empty valid `IoClass` `0x01..=0x07`).
    DeviceIo(IoClass),
    /// Attenuate `KernelCap::Trace` (non-empty valid `TraceClass` `0x01..=0x03`).
    Trace(TraceClass),
    /// Attenuate `KernelCap::VfsMount` (`ReadOnly = 0 | ReadWrite = 1 | SnapshotAdmin = 2`).
    VfsMount(MountRights),
    /// Explicit confirmation for `KernelCap::ImageRead` (including `LeaseUntilReply`).
    ImageRead,
}

const _: () = assert!(core::mem::size_of::<RightsAttenuation>() == 2);

/// Explicit kernel capability specification used inside [`SlotOp::Replace`]
/// (`SENTINEL-SPEC §3.5`).
///
/// Subsumes 100% of v0.5.0's imperative `MINT_*_CAP` sub-selectors.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CapGrantSpec {
    /// Copy or move (with monotonic attenuation) a capability from the caller's `CSpace`.
    DelegateFromCaller {
        caller_slot: CapSlot,
        move_from_caller: bool,
        attenuate_rights: RightsAttenuation,
    },
    /// Mint an IPC endpoint capability (`CapClass::IPC_ROUTE` required).
    MintEndpoint {
        endpoint: EndpointId,
        rights: EpRights,
    },
    /// Mint an immutable boot-module read capability.
    MintImageRead { module_id: ModuleId },
    /// Mint a hardware IOMMU-isolated PCIe device capability (`IOMMU-IO-SPEC`).
    MintDeviceIo {
        bdf: PciBdf,
        iommu_domain: DomainId,
        rights: IoClass,
    },
    /// Mint a kernel-mediated paravirtual VirtIO queue capability (`IOMMU-IO-SPEC`).
    MintIoQueue {
        bdf: PciBdf,
        queue_index: u16,
        max_descriptors: u16,
    },
    /// Mint an isolated, budget-charged `TraceSession` capability (`HTRACE-SPEC`).
    MintTraceSession {
        scope: TraceScope,
        rights: TraceClass,
        ring_pages_per_cpu: u16,
        exclude_owner_domain: bool,
    },
    /// Mint a domain-scoped persistent VFS volume mount capability (`VFS-SPEC`).
    MintVfsMount {
        volume_id: VolumeId,
        volume_epoch: Epoch,
        rights: MountRights,
    },
    /// Mint supervisory authority scoped to `target_domain` (`CapClass::SANDBOX` required).
    MintSupervisor {
        target_domain: DomainId,
        rights: CapClass,
    },
    /// Mint controlled hypervisor shutdown authority (`DomainPolicy.allow_shutdown == true`).
    MintShutdown,
}

/// Atomic per-slot operation in `CreateProcessCmd`, `ConstructAddressSpaceCmd`,
/// and `RebindCapabilitiesCmd` (`SENTINEL-SPEC §3.5`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SlotOp {
    Keep,
    Revoke,
    Replace(CapGrantSpec),
}

/// One atomic slot mutation entry (`SENTINEL-SPEC §3.5`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SlotMutation {
    pub target_slot: CapSlot,
    pub op: SlotOp,
}

impl SlotMutation {
    /// Placeholder no-op mutation for unused inline array slots.
    pub const EMPTY: Self = Self {
        target_slot: CapSlot(0),
        op: SlotOp::Keep,
    };
}

/// Capability transfer mode attached to `OpSelector::EndpointSend`
/// (`SENTINEL-SPEC §3.5`, `HALOS-MEMORY-SPEC §5.3`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CapTransferMode {
    /// Duplicate a copyable capability into `dst_slot` with monotonic attenuation.
    Copy { dst_slot: CapSlot },
    /// Move capability out of `src_slot` into `dst_slot`.
    Move { dst_slot: CapSlot },
    /// Install a temporary, non-delegable `ImageRead` capability into
    /// `dst_lease_slot` of the receiver, automatically revoked on first send to
    /// `reply_ep_slot` or on receiver fault/exit/teardown.
    LeaseUntilReply {
        reply_ep_slot: CapSlot,
        dst_lease_slot: CapSlot,
    },
}

/// Optional capability transfer descriptor passed via `R8` on `EndpointSend`
/// (`SENTINEL-SPEC §3.5`, `HALOS-MEMORY-SPEC §5.3`, `QA-006`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CapTransfer {
    pub src_slot: CapSlot,
    pub mode: CapTransferMode,
    pub attenuate_rights: RightsAttenuation,
}

// ── WireCodec implementations ──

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

impl WireCodec for CapClass {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u8(self.0)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self(r.read_u8()?))
    }
}

impl WireCodec for IoClass {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if Self::from_bits(self.0).is_none() {
            return Err(WireError::InvalidFlags(u32::from(self.0)));
        }
        w.write_u8(self.0)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let bits = r.read_u8()?;
        Self::from_bits(bits).ok_or(WireError::InvalidFlags(u32::from(bits)))
    }
}

impl WireCodec for MountRights {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u8(*self as u8)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let raw = r.read_u8()?;
        Self::from_u8(raw).ok_or(WireError::InvalidDiscriminant(u32::from(raw)))
    }
}

impl WireCodec for DomainPolicy {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if self._pad != 0 {
            return Err(WireError::InvalidFlags(u32::from(self._pad)));
        }
        self.allowed_cap_classes.encode(w)?;
        self.allowed_io_classes.encode(w)?;
        encode_bool(w, self.allow_io_queue)?;
        self.allowed_trace_classes.encode(w)?;
        self.max_trace_scope.encode(w)?;
        encode_bool(w, self.allow_vfs_mount)?;
        encode_bool(w, self.allow_shutdown)?;
        w.write_u8(self._pad)?;
        w.write_u16(self.max_processes)?;
        w.write_u32(self.max_memory_frames)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let allowed_cap_classes = CapClass::decode(r)?;
        let allowed_io_classes = IoClass::decode(r)?;
        let allow_io_queue = decode_bool(r)?;
        let allowed_trace_classes = TraceClass::decode(r)?;
        let max_trace_scope = TraceScopeCeiling::decode(r)?;
        let allow_vfs_mount = decode_bool(r)?;
        let allow_shutdown = decode_bool(r)?;
        let pad = r.read_u8()?;
        if pad != 0 {
            return Err(WireError::InvalidFlags(u32::from(pad)));
        }
        let max_processes = r.read_u16()?;
        let max_memory_frames = r.read_u32()?;
        Ok(Self {
            allowed_cap_classes,
            allowed_io_classes,
            allow_io_queue,
            allowed_trace_classes,
            max_trace_scope,
            allow_vfs_mount,
            allow_shutdown,
            _pad: pad,
            max_processes,
            max_memory_frames,
        })
    }
}

impl WireCodec for ExpectedCapKind {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u8(*self as u8)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let raw = r.read_u8()?;
        Self::from_u8(raw).ok_or(WireError::InvalidDiscriminant(u32::from(raw)))
    }
}

impl WireCodec for CSpaceSlotSpec {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if (self.flags & !SLOT_FLAGS_KNOWN) != 0 {
            return Err(WireError::InvalidFlags(u32::from(self.flags)));
        }
        w.write_u8(self.slot)?;
        self.expected_kind.encode(w)?;
        w.write_u8(self.rights_mask)?;
        w.write_u8(self.flags)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let slot = r.read_u8()?;
        let expected_kind = ExpectedCapKind::decode(r)?;
        let rights_mask = r.read_u8()?;
        let flags = r.read_u8()?;
        if (flags & !SLOT_FLAGS_KNOWN) != 0 {
            return Err(WireError::InvalidFlags(u32::from(flags)));
        }
        Ok(Self {
            slot,
            expected_kind,
            rights_mask,
            flags,
        })
    }
}

impl WireCodec for CSpaceLayout {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_bounded_slice(&self.slots, self.count, MAX_CSPACE_SLOTS)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let mut out = Self::empty();
        out.count = r.read_bounded_array(&mut out.slots)?;
        Ok(out)
    }
}

impl WireCodec for EpRights {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u8(*self as u8)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let raw = r.read_u8()?;
        Self::from_u8(raw).ok_or(WireError::InvalidDiscriminant(u32::from(raw)))
    }
}

impl WireCodec for RightsAttenuation {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::Keep => {
                w.write_u8(0)?;
                w.write_u8(0)
            }
            Self::Memory(prot) => {
                if prot == Protection::None {
                    return Err(WireError::InvalidDiscriminant(0));
                }
                w.write_u8(1)?;
                w.write_u8(prot as u8)
            }
            Self::Endpoint(rights) => {
                w.write_u8(2)?;
                w.write_u8(rights as u8)
            }
            Self::Authority(class) => {
                if class.is_empty() || !class.is_subset_of(CapClass::SENTINEL_CORE) {
                    return Err(WireError::InvalidFlags(u32::from(class.bits())));
                }
                w.write_u8(3)?;
                w.write_u8(class.bits())
            }
            Self::DeviceIo(io) => {
                if io.is_empty() || IoClass::from_bits(io.bits()).is_none() {
                    return Err(WireError::InvalidFlags(u32::from(io.bits())));
                }
                w.write_u8(4)?;
                w.write_u8(io.bits())
            }
            Self::Trace(tc) => {
                if tc.is_empty() || TraceClass::from_bits(tc.bits()).is_none() {
                    return Err(WireError::InvalidFlags(u32::from(tc.bits())));
                }
                w.write_u8(5)?;
                w.write_u8(tc.bits())
            }
            Self::VfsMount(mr) => {
                w.write_u8(6)?;
                w.write_u8(mr as u8)
            }
            Self::ImageRead => {
                w.write_u8(7)?;
                w.write_u8(0)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let tag = r.read_u8()?;
        let payload = r.read_u8()?;
        match tag {
            0 => {
                if payload != 0 {
                    return Err(WireError::InvalidFlags(u32::from(payload)));
                }
                Ok(Self::Keep)
            }
            1 => {
                let prot = Protection::from_u8(payload)
                    .ok_or(WireError::InvalidDiscriminant(u32::from(payload)))?;
                if prot == Protection::None {
                    return Err(WireError::InvalidDiscriminant(0));
                }
                Ok(Self::Memory(prot))
            }
            2 => {
                let ep = EpRights::from_u8(payload)
                    .ok_or(WireError::InvalidDiscriminant(u32::from(payload)))?;
                Ok(Self::Endpoint(ep))
            }
            3 => {
                let cc = CapClass::from_bits(payload)
                    .ok_or(WireError::InvalidFlags(u32::from(payload)))?;
                if cc.is_empty() || !cc.is_subset_of(CapClass::SENTINEL_CORE) {
                    return Err(WireError::InvalidFlags(u32::from(payload)));
                }
                Ok(Self::Authority(cc))
            }
            4 => {
                let io = IoClass::from_bits(payload)
                    .ok_or(WireError::InvalidFlags(u32::from(payload)))?;
                if io.is_empty() {
                    return Err(WireError::InvalidFlags(0));
                }
                Ok(Self::DeviceIo(io))
            }
            5 => {
                let tc = TraceClass::from_bits(payload)
                    .ok_or(WireError::InvalidFlags(u32::from(payload)))?;
                if tc.is_empty() {
                    return Err(WireError::InvalidFlags(0));
                }
                Ok(Self::Trace(tc))
            }
            6 => {
                let mr = MountRights::from_u8(payload)
                    .ok_or(WireError::InvalidDiscriminant(u32::from(payload)))?;
                Ok(Self::VfsMount(mr))
            }
            7 => {
                if payload != 0 {
                    return Err(WireError::InvalidFlags(u32::from(payload)));
                }
                Ok(Self::ImageRead)
            }
            other => Err(WireError::InvalidDiscriminant(u32::from(other))),
        }
    }
}

impl WireCodec for CapGrantSpec {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::DelegateFromCaller {
                caller_slot,
                move_from_caller,
                attenuate_rights,
            } => {
                w.write_u32(0)?;
                caller_slot.encode(w)?;
                encode_bool(w, move_from_caller)?;
                attenuate_rights.encode(w)
            }
            Self::MintEndpoint { endpoint, rights } => {
                w.write_u32(1)?;
                endpoint.encode(w)?;
                rights.encode(w)
            }
            Self::MintImageRead { module_id } => {
                w.write_u32(2)?;
                module_id.encode(w)
            }
            Self::MintDeviceIo {
                bdf,
                iommu_domain,
                rights,
            } => {
                if rights.is_empty() || IoClass::from_bits(rights.0).is_none() {
                    return Err(WireError::InvalidFlags(u32::from(rights.0)));
                }
                w.write_u32(3)?;
                bdf.encode(w)?;
                iommu_domain.encode(w)?;
                rights.encode(w)
            }
            Self::MintIoQueue {
                bdf,
                queue_index,
                max_descriptors,
            } => {
                w.write_u32(4)?;
                bdf.encode(w)?;
                w.write_u16(queue_index)?;
                w.write_u16(max_descriptors)
            }
            Self::MintTraceSession {
                scope,
                rights,
                ring_pages_per_cpu,
                exclude_owner_domain,
            } => {
                if rights.is_empty() || TraceClass::from_bits(rights.0).is_none() {
                    return Err(WireError::InvalidFlags(u32::from(rights.0)));
                }
                if validate_trace_ring_pages(ring_pages_per_cpu).is_none() {
                    return Err(WireError::InvalidFlags(u32::from(ring_pages_per_cpu)));
                }
                w.write_u32(5)?;
                scope.encode(w)?;
                rights.encode(w)?;
                w.write_u16(ring_pages_per_cpu)?;
                encode_bool(w, exclude_owner_domain)
            }
            Self::MintVfsMount {
                volume_id,
                volume_epoch,
                rights,
            } => {
                w.write_u32(6)?;
                volume_id.encode(w)?;
                volume_epoch.encode(w)?;
                rights.encode(w)
            }
            Self::MintSupervisor {
                target_domain,
                rights,
            } => {
                if rights.is_empty() || !rights.is_subset_of(CapClass::SENTINEL_CORE) {
                    return Err(WireError::InvalidFlags(u32::from(rights.0)));
                }
                w.write_u32(7)?;
                target_domain.encode(w)?;
                rights.encode(w)
            }
            Self::MintShutdown => w.write_u32(8),
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Self::DelegateFromCaller {
                caller_slot: CapSlot::decode(r)?,
                move_from_caller: decode_bool(r)?,
                attenuate_rights: RightsAttenuation::decode(r)?,
            }),
            1 => Ok(Self::MintEndpoint {
                endpoint: EndpointId::decode(r)?,
                rights: EpRights::decode(r)?,
            }),
            2 => Ok(Self::MintImageRead {
                module_id: ModuleId::decode(r)?,
            }),
            3 => {
                let bdf = PciBdf::decode(r)?;
                let iommu_domain = DomainId::decode(r)?;
                let rights = IoClass::decode(r)?;
                if rights.is_empty() {
                    return Err(WireError::InvalidFlags(0));
                }
                Ok(Self::MintDeviceIo {
                    bdf,
                    iommu_domain,
                    rights,
                })
            }
            4 => Ok(Self::MintIoQueue {
                bdf: PciBdf::decode(r)?,
                queue_index: r.read_u16()?,
                max_descriptors: r.read_u16()?,
            }),
            5 => {
                let scope = TraceScope::decode(r)?;
                let rights = TraceClass::decode(r)?;
                if rights.is_empty() {
                    return Err(WireError::InvalidFlags(0));
                }
                let ring_pages_per_cpu = r.read_u16()?;
                if validate_trace_ring_pages(ring_pages_per_cpu).is_none() {
                    return Err(WireError::InvalidFlags(u32::from(ring_pages_per_cpu)));
                }
                Ok(Self::MintTraceSession {
                    scope,
                    rights,
                    ring_pages_per_cpu,
                    exclude_owner_domain: decode_bool(r)?,
                })
            }
            6 => Ok(Self::MintVfsMount {
                volume_id: VolumeId::decode(r)?,
                volume_epoch: Epoch::decode(r)?,
                rights: MountRights::decode(r)?,
            }),
            7 => {
                let target_domain = DomainId::decode(r)?;
                let rights = CapClass::decode(r)?;
                if rights.is_empty() || !rights.is_subset_of(CapClass::SENTINEL_CORE) {
                    return Err(WireError::InvalidFlags(u32::from(rights.0)));
                }
                Ok(Self::MintSupervisor {
                    target_domain,
                    rights,
                })
            }
            8 => Ok(Self::MintShutdown),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

impl WireCodec for SlotOp {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::Keep => w.write_u32(0),
            Self::Revoke => w.write_u32(1),
            Self::Replace(spec) => {
                w.write_u32(2)?;
                spec.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Self::Keep),
            1 => Ok(Self::Revoke),
            2 => Ok(Self::Replace(CapGrantSpec::decode(r)?)),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

impl WireCodec for SlotMutation {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.target_slot.encode(w)?;
        self.op.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            target_slot: CapSlot::decode(r)?,
            op: SlotOp::decode(r)?,
        })
    }
}

impl WireCodec for CapTransferMode {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::Copy { dst_slot } => {
                w.write_u32(0)?;
                dst_slot.encode(w)?;
                w.write_u32(0)
            }
            Self::Move { dst_slot } => {
                w.write_u32(1)?;
                dst_slot.encode(w)?;
                w.write_u32(0)
            }
            Self::LeaseUntilReply {
                reply_ep_slot,
                dst_lease_slot,
            } => {
                w.write_u32(2)?;
                reply_ep_slot.encode(w)?;
                dst_lease_slot.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => {
                let dst_slot = CapSlot::decode(r)?;
                let pad = r.read_u32()?;
                if pad != 0 {
                    return Err(WireError::InvalidFlags(pad));
                }
                Ok(Self::Copy { dst_slot })
            }
            1 => {
                let dst_slot = CapSlot::decode(r)?;
                let pad = r.read_u32()?;
                if pad != 0 {
                    return Err(WireError::InvalidFlags(pad));
                }
                Ok(Self::Move { dst_slot })
            }
            2 => Ok(Self::LeaseUntilReply {
                reply_ep_slot: CapSlot::decode(r)?,
                dst_lease_slot: CapSlot::decode(r)?,
            }),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

impl WireCodec for CapTransfer {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.src_slot.encode(w)?;
        self.mode.encode(w)?;
        self.attenuate_rights.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            src_slot: CapSlot::decode(r)?,
            mode: CapTransferMode::decode(r)?,
            attenuate_rights: RightsAttenuation::decode(r)?,
        })
    }
}
