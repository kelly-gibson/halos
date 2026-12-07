//! Privileged constructor-facing ABI types: manifests, Berth parser messages,
//! and pure slot-capability kernel lifecycle/constructor commands
//! (`SENTINEL-SPEC-v0_6_0.md §5.4–§5.5`, `HALOS-MEMORY-SPEC §4.4, §6.1`, `QA-005`).
//!
//! Manifest and Berth types are gated behind `manifest`; kernel lifecycle and
//! constructor commands are gated behind `kernel-cmd`.

use crate::cap::{CSpaceLayout, CSpaceSlotSpec};
pub use crate::memory::{
    ExecFlavour, HALOS_ABI_DESC_V2_SIZE, HalosAbiDescV2, ProgramAbi, Protection, RuntimeSubstrate,
};
use crate::types::{CapSlot, CapacityError, Epoch, MAX_CSPACE_SLOTS, MAX_REGIONS, ProcessId};
use crate::wire::{WireCodec, WireError, WireReader, WireWriter};

/// Maximum number of loadable segments in a [`ManifestBuf`].
///
/// Leaves headroom within [`MAX_REGIONS`] (32) for up to 4 constructor-synthesized
/// regions: `HEAP` (arena), `STACK`, `GUARD`, and `TLS`.
pub const MAX_SEGMENTS: usize = 28;

const _: () = assert!(
    MAX_SEGMENTS + 4 <= MAX_REGIONS,
    "MAX_SEGMENTS must leave headroom for HEAP, STACK, GUARD, and TLS within MAX_REGIONS"
);

/// Maximum number of relocations in a [`ManifestBuf`].
pub const MAX_RELOCATIONS: usize = 256;

/// Structural W^X segment permissions on a manifest (`SENTINEL-SPEC §5.4`,
/// `HALOS-MEMORY-SPEC §4.4`, `QA-005`).
///
/// `From<Protection> <-> SegmentPerms` is intentionally deleted because
/// `Protection::None` (unmapped guard) is not a loadable segment permission and
/// `SegmentPerms::RelRo` maps to `Protection::ReadOnly` after relocation.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum SegmentPerms {
    /// `.rodata`: relocations FORBIDDEN; mapped `Protection::ReadOnly`.
    ReadOnly = 0,
    /// `.data`/`.bss`: relocations permitted; mapped `Protection::ReadWrite`.
    ReadWrite = 1,
    /// `.text`: relocations FORBIDDEN; populated via `PHYS_MAP_BASE`, mapped `Protection::ReadExecute`.
    ReadExecute = 2,
    /// `.data.rel.ro` / GOT (`GNU_RELRO`): relocated via `PHYS_MAP_BASE`, mapped `Protection::ReadOnly`.
    RelRo = 3,
}

impl SegmentPerms {
    /// Normative alias matching `HALOS-MEMORY-SPEC §4.4, §6.1`.
    #[allow(non_upper_case_globals)]
    pub const ReadOnlyAfterReloc: Self = Self::RelRo;

    /// Convert a raw `u32` wire discriminant (`0..=3`) into [`SegmentPerms`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::ReadOnly),
            1 => Some(Self::ReadWrite),
            2 => Some(Self::ReadExecute),
            3 => Some(Self::RelRo),
            _ => None,
        }
    }

    /// Returns `true` iff static relocations (`Absolute64` / `Relative64`) are
    /// permitted to target bytes inside a segment with these permissions
    /// (`NO-TEXT-RELOC-EVER`, `SENTINEL-SPEC §5.4`).
    #[inline]
    pub const fn permits_relocation(self) -> bool {
        matches!(self, Self::ReadWrite | Self::RelRo)
    }

    /// Final hardware PTE [`Protection`] installed in `StagingRoot` after
    /// `PHYS_MAP_BASE` population (and relocation for `ReadWrite`/`RelRo`).
    #[inline]
    pub const fn final_protection(self) -> Protection {
        match self {
            Self::ReadOnly | Self::RelRo => Protection::ReadOnly,
            Self::ReadWrite => Protection::ReadWrite,
            Self::ReadExecute => Protection::ReadExecute,
        }
    }
}

/// One loadable segment in a manifest (`SENTINEL-SPEC §5.4`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct Segment {
    pub virt_addr: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub source_offset: u64,
    pub perms: SegmentPerms,
}

impl Segment {
    /// Zero-initialized placeholder segment for unused inline array slots.
    pub const EMPTY: Self = Self {
        virt_addr: 0,
        file_size: 0,
        mem_size: 0,
        source_offset: 0,
        perms: SegmentPerms::ReadOnly,
    };
}

/// Stack sizing request for stackful images; must be `0` for stackless arms.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct StackRequest {
    pub size: u64,
}

/// Thread-local-storage initialization template (`PT_TLS`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct TlsTemplate {
    pub source_offset: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub align: u64,
}

/// Static relocation kind supported by the constructor (`SENTINEL-SPEC §5.4`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum RelocationKind {
    Absolute64 = 0,
    Relative64 = 1,
}

impl RelocationKind {
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Absolute64),
            1 => Some(Self::Relative64),
            _ => None,
        }
    }
}

/// One static relocation entry in a manifest (`SENTINEL-SPEC §5.4`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct Relocation {
    pub at_virt_addr: u64,
    pub kind: RelocationKind,
    pub addend: i64,
}

impl Relocation {
    pub const EMPTY: Self = Self {
        at_virt_addr: 0,
        kind: RelocationKind::Absolute64,
        addend: 0,
    };
}

/// Fixed-capacity, copy-only, zero-pointer manifest record emitted by Berth,
/// validated by Sentinel-Core, and consumed by the kernel constructor
/// (`SENTINEL-SPEC §5.4`, `QA-005`, `QA-018`).
#[derive(Copy, Clone, Debug)]
pub struct ManifestBuf {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub abi: ProgramAbi,
    pub entry_point: u64,
    pub load_bias: u64,
    pub segments: [Segment; MAX_SEGMENTS],
    pub segment_count: u32,
    pub relocations: [Relocation; MAX_RELOCATIONS],
    pub relocation_count: u32,
    pub cspace_slot_count: u32,
    pub cspace_layout: [CSpaceSlotSpec; MAX_CSPACE_SLOTS],
    pub stack: StackRequest,
    pub tls: Option<TlsTemplate>,
}

impl ManifestBuf {
    /// Create a fresh manifest buffer with no segments, no relocations,
    /// `load_bias = 0`, empty `cspace_layout`, zero stack request, and no TLS template.
    #[inline]
    pub const fn new(pid: ProcessId, epoch: Epoch, abi: ProgramAbi, entry_point: u64) -> Self {
        Self {
            pid,
            epoch,
            abi,
            entry_point,
            load_bias: 0,
            segments: [Segment::EMPTY; MAX_SEGMENTS],
            segment_count: 0,
            relocations: [Relocation::EMPTY; MAX_RELOCATIONS],
            relocation_count: 0,
            cspace_slot_count: 0,
            cspace_layout: [CSpaceSlotSpec::EMPTY; MAX_CSPACE_SLOTS],
            stack: StackRequest { size: 0 },
            tls: None,
        }
    }

    #[inline]
    pub fn segments(&self) -> &[Segment] {
        let n = (self.segment_count as usize).min(MAX_SEGMENTS);
        &self.segments[..n]
    }

    #[inline]
    pub fn try_segments(&self) -> Option<&[Segment]> {
        let n = self.segment_count as usize;
        if n <= MAX_SEGMENTS {
            Some(&self.segments[..n])
        } else {
            None
        }
    }

    #[inline]
    pub fn relocations(&self) -> &[Relocation] {
        let n = (self.relocation_count as usize).min(MAX_RELOCATIONS);
        &self.relocations[..n]
    }

    #[inline]
    pub fn try_relocations(&self) -> Option<&[Relocation]> {
        let n = self.relocation_count as usize;
        if n <= MAX_RELOCATIONS {
            Some(&self.relocations[..n])
        } else {
            None
        }
    }

    #[inline]
    pub fn cspace_slots(&self) -> &[CSpaceSlotSpec] {
        let n = (self.cspace_slot_count as usize).min(MAX_CSPACE_SLOTS);
        &self.cspace_layout[..n]
    }

    #[inline]
    pub fn try_cspace_slots(&self) -> Option<&[CSpaceSlotSpec]> {
        let n = self.cspace_slot_count as usize;
        if n <= MAX_CSPACE_SLOTS {
            Some(&self.cspace_layout[..n])
        } else {
            None
        }
    }

    /// Return the validated [`CSpaceLayout`] carried on this manifest, or `None`
    /// if `cspace_slot_count == 0` or invalid.
    #[inline]
    pub fn validated_cspace_layout(&self) -> Option<CSpaceLayout> {
        let slots = self.try_cspace_slots()?;
        CSpaceLayout::from_validated_slice(slots)
    }

    /// Set `cspace_layout` from a [`CSpaceLayout`].
    #[inline]
    pub fn set_cspace_layout(&mut self, layout: &CSpaceLayout) {
        self.cspace_slot_count = layout.count;
        self.cspace_layout.copy_from_slice(&layout.slots);
    }

    pub fn push_cspace_slot(&mut self, spec: CSpaceSlotSpec) -> Result<(), CapacityError> {
        let idx = self.cspace_slot_count as usize;
        if idx >= MAX_CSPACE_SLOTS {
            return Err(CapacityError);
        }
        self.cspace_layout[idx] = spec;
        self.cspace_slot_count += 1;
        Ok(())
    }

    pub fn push_segment(&mut self, segment: Segment) -> Result<(), CapacityError> {
        let idx = self.segment_count as usize;
        if idx >= MAX_SEGMENTS {
            return Err(CapacityError);
        }
        self.segments[idx] = segment;
        self.segment_count += 1;
        Ok(())
    }

    pub fn push_relocation(&mut self, relocation: Relocation) -> Result<(), CapacityError> {
        let idx = self.relocation_count as usize;
        if idx >= MAX_RELOCATIONS {
            return Err(CapacityError);
        }
        self.relocations[idx] = relocation;
        self.relocation_count += 1;
        Ok(())
    }

    /// Copy all fields from `src` into `self` in-place without materializing
    /// a ~11 KiB [`ManifestBuf`] value temporary on the caller's stack.
    pub fn copy_from(&mut self, src: &Self) {
        self.pid = src.pid;
        self.epoch = src.epoch;
        self.abi = src.abi;
        self.entry_point = src.entry_point;
        self.load_bias = src.load_bias;
        self.segment_count = src.segment_count;
        self.segments.copy_from_slice(&src.segments);
        self.relocation_count = src.relocation_count;
        self.relocations.copy_from_slice(&src.relocations);
        self.cspace_slot_count = src.cspace_slot_count;
        self.cspace_layout.copy_from_slice(&src.cspace_layout);
        self.stack = src.stack;
        self.tls = src.tls;
    }

    /// Zero-stack-copy decoder reading a wire-encoded [`ManifestBuf`] directly
    /// into `self` from `r`, zeroing any unused tail slots so reused buffers
    /// never retain stale segments, relocations, or CSpace slot specs.
    pub fn decode_into(&mut self, r: &mut WireReader<'_>) -> Result<(), WireError> {
        self.pid = ProcessId::decode(r)?;
        self.epoch = Epoch::decode(r)?;
        self.abi = ProgramAbi::decode(r)?;
        self.entry_point = r.read_u64()?;
        self.load_bias = r.read_u64()?;
        self.segment_count = r.read_bounded_array(&mut self.segments)?;
        self.segments[self.segment_count as usize..].fill(Segment::EMPTY);
        self.relocation_count = r.read_bounded_array(&mut self.relocations)?;
        self.relocations[self.relocation_count as usize..].fill(Relocation::EMPTY);
        self.cspace_slot_count = r.read_bounded_array(&mut self.cspace_layout)?;
        self.cspace_layout[self.cspace_slot_count as usize..].fill(CSpaceSlotSpec::EMPTY);
        self.stack = StackRequest::decode(r)?;
        self.tls = r.read_option()?;
        Ok(())
    }

    /// Zero-stack-copy exact decoder rejecting any trailing bytes.
    pub fn decode_exact_into(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        let mut r = WireReader::new(bytes);
        self.decode_into(&mut r)?;
        if !r.is_empty() {
            return Err(WireError::TrailingBytes(r.remaining()));
        }
        Ok(())
    }
}

impl PartialEq for ManifestBuf {
    fn eq(&self, other: &Self) -> bool {
        self.pid == other.pid
            && self.epoch == other.epoch
            && self.abi == other.abi
            && self.entry_point == other.entry_point
            && self.load_bias == other.load_bias
            && self.segment_count == other.segment_count
            && self.segments() == other.segments()
            && self.relocation_count == other.relocation_count
            && self.relocations() == other.relocations()
            && self.cspace_slot_count == other.cspace_slot_count
            && self.cspace_slots() == other.cspace_slots()
            && self.stack == other.stack
            && self.tls == other.tls
    }
}

impl Eq for ManifestBuf {}

// ── Sentinel ↔ Berth ABI (`SENTINEL-SPEC §5.4`) ──

/// Structured parse failure returned by Berth (`0..=8`; `SENTINEL-SPEC §5.4`,
/// `QA-005`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ParseError {
    InvalidElf = 0,
    UnsupportedAbi = 1,
    MalformedSegments = 2,
    ResourceExhaustion = 3,
    UnsupportedDynamicLink = 4,
    ExecutableStackRejected = 5,
    /// Relocation targeted `SegmentPerms::ReadExecute` or `SegmentPerms::ReadOnly`.
    TextRelocationForbidden = 6,
    /// `PT_TLS` present on a stackless image.
    TlsForbiddenInStackless = 7,
    /// Missing or malformed `.note.halos` descriptor.
    InvalidHalosNote = 8,
}

impl ParseError {
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::InvalidElf),
            1 => Some(Self::UnsupportedAbi),
            2 => Some(Self::MalformedSegments),
            3 => Some(Self::ResourceExhaustion),
            4 => Some(Self::UnsupportedDynamicLink),
            5 => Some(Self::ExecutableStackRejected),
            6 => Some(Self::TextRelocationForbidden),
            7 => Some(Self::TlsForbiddenInStackless),
            8 => Some(Self::InvalidHalosNote),
            _ => None,
        }
    }
}

/// Request from Sentinel-Core asking Berth to parse a program image via its
/// leased `CapSlot` (`SENTINEL-SPEC §3.5, §5.4`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ParseImage {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub img_cap_slot: CapSlot,
}

/// Command sent from Sentinel-Core to Berth.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BerthCommand {
    ParseImage(ParseImage),
}

/// Successful parse result emitted by Berth carrying an inline [`ManifestBuf`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ImageParsed {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub manifest: ManifestBuf,
}

/// Failed parse result emitted by Berth.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ParseFailed {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub reason: ParseError,
}

/// Compact 28-byte wire request from Sentinel-Core to Ring-3 Berth to parse an
/// immutable boot module leased into `img_cap_slot`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct BerthParseReq {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub img_cap_slot: CapSlot,
    pub reply_ep_slot: u32,
    pub flags: u32,
}

/// Fixed little-endian byte size of one wire-encoded [`BerthParseReq`].
pub const BERTH_PARSE_REQ_WIRE_SIZE: usize = 28;

/// Synthetic fault-injection flag bit in [`BerthParseReq::flags`] instructing
/// `services/berth` to trigger a deliberate crash (`SENTINEL-SPEC §6`, `QA-022 §5`).
///
/// Gated strictly behind `#[cfg(feature = "fault-injection")]`; forbidden in
/// default features and production release builds.
#[cfg(feature = "fault-injection")]
pub const BERTH_FLAG_TRIGGER_CRASH: u32 = 1;

/// Spec alias for [`BERTH_FLAG_TRIGGER_CRASH`] (`SENTINEL-SPEC §6`).
#[cfg(feature = "fault-injection")]
pub const FLAG_TRIGGER_CRASH: u32 = BERTH_FLAG_TRIGGER_CRASH;

/// Zero-stack decoded outcome returned by [`BerthEvent::decode_into`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum DecodedBerthEvent {
    ImageParsed { pid: ProcessId, epoch: Epoch },
    ParseFailed(ParseFailed),
}

/// Event emitted from Berth back to Sentinel-Core.
#[allow(clippy::large_enum_variant)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BerthEvent {
    ImageParsed(ImageParsed),
    ParseFailed(ParseFailed),
}

impl BerthEvent {
    /// Zero-stack wire encoder for [`BerthEvent::ParseFailed`].
    pub fn encode_parse_failed(
        w: &mut WireWriter<'_>,
        ev: &ParseFailed,
    ) -> Result<(), WireError> {
        w.write_u32(1)?;
        ev.encode(w)
    }

    /// Zero-stack decoder writing any `ImageParsed` manifest directly into
    /// `manifest_out`.
    pub fn decode_into(
        r: &mut WireReader<'_>,
        manifest_out: &mut ManifestBuf,
    ) -> Result<DecodedBerthEvent, WireError> {
        match r.read_u32()? {
            0 => {
                let pid = ProcessId::decode(r)?;
                let epoch = Epoch::decode(r)?;
                manifest_out.decode_into(r)?;
                Ok(DecodedBerthEvent::ImageParsed { pid, epoch })
            }
            1 => Ok(DecodedBerthEvent::ParseFailed(ParseFailed::decode(r)?)),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }

    /// Zero-stack exact decoder rejecting any trailing bytes.
    pub fn decode_exact_into(
        bytes: &[u8],
        manifest_out: &mut ManifestBuf,
    ) -> Result<DecodedBerthEvent, WireError> {
        let mut r = WireReader::new(bytes);
        let res = Self::decode_into(&mut r, manifest_out)?;
        if !r.is_empty() {
            return Err(WireError::TrailingBytes(r.remaining()));
        }
        Ok(res)
    }
}

// ── Sentinel-Core → Kernel Primitive Commands (`SENTINEL-SPEC §5.5`) ──

#[cfg(feature = "kernel-cmd")]
mod kernel_cmd {
    use super::ManifestBuf;
    use crate::cap::{DomainPolicy, MAX_SLOT_MUTATIONS, SlotMutation};
    use crate::event::ResourceBudget;
    use crate::types::{CapSlot, CapacityError, DomainId, EndpointId, Epoch, ProcessId};

    /// Validated caller user-space slice pointing to a captured continuation
    /// frame for `ConstructAddressSpaceCmd` rehydration (`SENTINEL-SPEC §5.5`).
    #[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
    pub struct RehydrationSliceRef {
        pub ptr: u64,
        pub len: u32,
    }

    /// Reserve a `(pid, epoch)` process shell in `domain` and apply initial
    /// atomic [`SlotMutation`]s (`OpSelector::CreateProcess = 0x100`;
    /// `SENTINEL-SPEC §5.5`).
    #[derive(Copy, Clone, Debug)]
    pub struct CreateProcessCmd {
        pub pid: ProcessId,
        pub epoch: Epoch,
        pub domain: DomainId,
        /// `0..64` static FIFO priority in per-CPU `BitmapRunQueue`.
        pub priority: u8,
        pub initial_mutation_count: u32,
        pub initial_mutations: [SlotMutation; MAX_SLOT_MUTATIONS],
    }

    /// Alias for ergonomic imports.
    pub type CreateProcess = CreateProcessCmd;

    impl CreateProcessCmd {
        #[inline]
        pub const fn new(pid: ProcessId, epoch: Epoch, domain: DomainId, priority: u8) -> Self {
            Self {
                pid,
                epoch,
                domain,
                priority,
                initial_mutation_count: 0,
                initial_mutations: [SlotMutation::EMPTY; MAX_SLOT_MUTATIONS],
            }
        }

        pub fn push_mutation(&mut self, mutation: SlotMutation) -> Result<(), CapacityError> {
            let idx = self.initial_mutation_count as usize;
            if idx >= MAX_SLOT_MUTATIONS {
                return Err(CapacityError);
            }
            self.initial_mutations[idx] = mutation;
            self.initial_mutation_count += 1;
            Ok(())
        }

        #[inline]
        pub fn initial_mutations(&self) -> &[SlotMutation] {
            let n = (self.initial_mutation_count as usize).min(MAX_SLOT_MUTATIONS);
            &self.initial_mutations[..n]
        }
    }

    impl PartialEq for CreateProcessCmd {
        fn eq(&self, other: &Self) -> bool {
            self.pid == other.pid
                && self.epoch == other.epoch
                && self.domain == other.domain
                && self.priority == other.priority
                && self.initial_mutation_count == other.initial_mutation_count
                && self.initial_mutations() == other.initial_mutations()
        }
    }

    impl Eq for CreateProcessCmd {}

    /// Atomic kernel constructor command (`OpSelector::ConstructAddressSpace = 0x101`;
    /// `SENTINEL-SPEC §5.5`).
    ///
    /// Carries `source_image_slot`, `synth_va_base`, `manifest`, `budget`,
    /// `install_mutations`, and optional `rehydrate_frame` cleanly on wire —
    /// permanently eliminating `Capability(u128)` arrays and `R9`/`R10` bit-packing!
    #[derive(Copy, Clone, Debug)]
    pub struct ConstructAddressSpaceCmd {
        pub pid: ProcessId,
        pub epoch: Epoch,
        /// Caller's `ImageRead` capability slot (replaces raw `module_id` in `R10`).
        pub source_image_slot: CapSlot,
        /// Explicit page-aligned VA base for synthesized regions (`0` = default; replaces `R9` packing).
        pub synth_va_base: u64,
        pub manifest: ManifestBuf,
        pub budget: ResourceBudget,
        pub mutation_count: u32,
        pub install_mutations: [SlotMutation; MAX_SLOT_MUTATIONS],
        pub rehydrate_frame: Option<RehydrationSliceRef>,
    }

    /// Alias for ergonomic imports.
    pub type ConstructAddressSpace = ConstructAddressSpaceCmd;

    impl ConstructAddressSpaceCmd {
        #[inline]
        pub const fn new(
            pid: ProcessId,
            epoch: Epoch,
            source_image_slot: CapSlot,
            manifest: ManifestBuf,
            budget: ResourceBudget,
        ) -> Self {
            Self {
                pid,
                epoch,
                source_image_slot,
                synth_va_base: 0,
                manifest,
                budget,
                mutation_count: 0,
                install_mutations: [SlotMutation::EMPTY; MAX_SLOT_MUTATIONS],
                rehydrate_frame: None,
            }
        }

        pub fn push_mutation(&mut self, mutation: SlotMutation) -> Result<(), CapacityError> {
            let idx = self.mutation_count as usize;
            if idx >= MAX_SLOT_MUTATIONS {
                return Err(CapacityError);
            }
            self.install_mutations[idx] = mutation;
            self.mutation_count += 1;
            Ok(())
        }

        #[inline]
        pub fn install_mutations(&self) -> &[SlotMutation] {
            let n = (self.mutation_count as usize).min(MAX_SLOT_MUTATIONS);
            &self.install_mutations[..n]
        }
    }

    impl PartialEq for ConstructAddressSpaceCmd {
        fn eq(&self, other: &Self) -> bool {
            self.pid == other.pid
                && self.epoch == other.epoch
                && self.source_image_slot == other.source_image_slot
                && self.synth_va_base == other.synth_va_base
                && self.manifest == other.manifest
                && self.budget == other.budget
                && self.mutation_count == other.mutation_count
                && self.install_mutations() == other.install_mutations()
                && self.rehydrate_frame == other.rehydrate_frame
        }
    }

    impl Eq for ConstructAddressSpaceCmd {}

    /// Transition a constructed process into a schedulable state (`0x102`).
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub struct ActivateProcess {
        pub pid: ProcessId,
        pub epoch: Epoch,
        pub entry_endpoint: Option<EndpointId>,
    }

    /// Administratively suspend a live process (`0x103`).
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub struct SuspendProcess {
        pub pid: ProcessId,
        pub epoch: Epoch,
    }

    /// Tear down a process and advance its slot generation (`0x104`).
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub struct DestroyProcess {
        pub pid: ProcessId,
        pub epoch: Epoch,
    }

    /// Atomically mutate selected capability slots of an existing process
    /// (`OpSelector::RebindCapabilities = 0x105`; `SENTINEL-SPEC §5.5`).
    ///
    /// Untouched slots remain intact (`Keep`); any mutation targeting
    /// `CapSlot(0)` (`HEAP`) fails closed with `PermissionDenied`.
    #[derive(Copy, Clone, Debug)]
    pub struct RebindCapabilitiesCmd {
        pub pid: ProcessId,
        pub epoch: Epoch,
        pub mutation_count: u32,
        pub mutations: [SlotMutation; MAX_SLOT_MUTATIONS],
    }

    /// Alias for ergonomic imports.
    pub type RebindCapabilities = RebindCapabilitiesCmd;

    impl RebindCapabilitiesCmd {
        #[inline]
        pub const fn new(pid: ProcessId, epoch: Epoch) -> Self {
            Self {
                pid,
                epoch,
                mutation_count: 0,
                mutations: [SlotMutation::EMPTY; MAX_SLOT_MUTATIONS],
            }
        }

        pub fn push_mutation(&mut self, mutation: SlotMutation) -> Result<(), CapacityError> {
            let idx = self.mutation_count as usize;
            if idx >= MAX_SLOT_MUTATIONS {
                return Err(CapacityError);
            }
            self.mutations[idx] = mutation;
            self.mutation_count += 1;
            Ok(())
        }

        #[inline]
        pub fn mutations(&self) -> &[SlotMutation] {
            let n = (self.mutation_count as usize).min(MAX_SLOT_MUTATIONS);
            &self.mutations[..n]
        }
    }

    impl PartialEq for RebindCapabilitiesCmd {
        fn eq(&self, other: &Self) -> bool {
            self.pid == other.pid
                && self.epoch == other.epoch
                && self.mutation_count == other.mutation_count
                && self.mutations() == other.mutations()
        }
    }

    impl Eq for RebindCapabilitiesCmd {}

    /// Operation inside [`ManageDomainCmd`] (`OpSelector::ManageDomain = 0x108`;
    /// `SENTINEL-SPEC §5.5`, `QA-004`).
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub enum ManageDomainOp {
        /// Register a top-level domain under system `SANDBOX` authority.
        Register {
            domain: DomainId,
            policy: DomainPolicy,
        },
        /// Derive a child domain with monotonic privilege attenuation.
        Derive {
            domain: DomainId,
            parent: DomainId,
            parent_epoch: Epoch,
            policy: DomainPolicy,
        },
        /// Iteratively revoke `domain` and its entire descendant subtree.
        Revoke {
            domain: DomainId,
            expected_epoch: Epoch,
        },
    }

    /// Command payload for `OpSelector::ManageDomain` (`0x108`).
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub struct ManageDomainCmd {
        pub op: ManageDomainOp,
    }

    /// Privileged Sentinel-Core → Kernel primitive command bundle.
    #[allow(clippy::large_enum_variant)]
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub enum KernelCommand {
        CreateProcess(CreateProcessCmd),
        ConstructAddressSpace(ConstructAddressSpaceCmd),
        ActivateProcess(ActivateProcess),
        SuspendProcess(SuspendProcess),
        DestroyProcess(DestroyProcess),
        RebindCapabilities(RebindCapabilitiesCmd),
        ManageDomain(ManageDomainCmd),
    }
}

#[cfg(feature = "kernel-cmd")]
pub use kernel_cmd::*;
