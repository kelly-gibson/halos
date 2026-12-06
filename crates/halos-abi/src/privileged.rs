//! Privileged constructor-facing ABI types: manifests, Berth parser messages,
//! and kernel lifecycle/constructor commands.
//!
//! Manifest and Berth types are gated behind `manifest`; kernel lifecycle and
//! constructor command types are gated behind `kernel-cmd` (SENTINEL §5.6.1).
//!
//! Implements SENTINEL-SPEC v0.5.0 §5.3–§5.4, HALOS-MEMORY-SPEC v0.5.0 §7,
//! and EXEC-MODEL-SPEC v0.5.0 §2.

use crate::memory::Protection;
use crate::types::{CapSlot, Capability, CapacityError, Epoch, MAX_REGIONS, ProcessId};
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

/// How a Rune program image is hosted (SENTINEL §5.4, EXEC-MODEL §2.1).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum RuneMode {
    /// Transformed at compile time by `#[sentinelproc]` into a flat-state
    /// stackless machine whose continuation is a position-independent `Frame`.
    Stackless {
        root_frame_size: u32,
        initial_state: u32,
    },
    /// Plain Rune program executed on the Runestick VM atop a persistent
    /// guard-bounded per-process stack; cold-restarted on fault.
    Stackful,
}

/// Three-arm execution-model discriminant carried on a manifest
/// (SENTINEL §5.4, EXEC-MODEL §2).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ProgramAbi {
    /// HALOS-native stackless state machine produced by rustc coroutine lowering.
    HalosNative {
        root_frame_size: u32,
        initial_state: u32,
    },
    /// Rune image hosted in either stackless or stackful mode.
    HalosRune(RuneMode),
    /// Statically linked System V AMD64 ELF (far-forward stackful target).
    SystemVAmd64,
}

impl ProgramAbi {
    /// Returns `true` if this arm executes under `ExecModel::Stackless`.
    #[inline]
    pub const fn is_stackless(&self) -> bool {
        matches!(
            self,
            Self::HalosNative { .. } | Self::HalosRune(RuneMode::Stackless { .. })
        )
    }

    /// Returns `true` if this arm executes under `ExecModel::Stackful`.
    #[inline]
    pub const fn is_stackful(&self) -> bool {
        !self.is_stackless()
    }

    /// Returns `Some((root_frame_size, initial_state))` for stackless arms,
    /// or `None` for stackful arms.
    #[inline]
    pub const fn root_frame_descriptor(&self) -> Option<(u32, u32)> {
        match *self {
            Self::HalosNative {
                root_frame_size,
                initial_state,
            }
            | Self::HalosRune(RuneMode::Stackless {
                root_frame_size,
                initial_state,
            }) => Some((root_frame_size, initial_state)),
            Self::HalosRune(RuneMode::Stackful) | Self::SystemVAmd64 => None,
        }
    }

    /// Number of constructor-synthesized regions required beyond manifest
    /// `PT_LOAD` segments (`HALOS-MEMORY §4.8, §7`):
    ///
    /// - Stackless arms (`HalosNative`, `HalosRune(Stackless)`): 1 (`HEAP`).
    /// - Stackful arms (`HalosRune(Stackful)`, `SystemVAmd64`): 3 (`HEAP`,
    ///   `STACK`, `GUARD`), plus 1 when `has_tls` is `true` (`TLS`).
    #[inline]
    pub const fn synthesized_region_count(self, has_tls: bool) -> usize {
        if self.is_stackless() {
            1
        } else {
            3 + has_tls as usize
        }
    }
}

/// Structural W^X segment permissions on a manifest (SENTINEL §5.4).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum SegmentPerms {
    ReadOnly = 0,
    ReadWrite = 1,
    ReadExecute = 2,
}

impl SegmentPerms {
    /// Convert a raw `u32` wire discriminant into [`SegmentPerms`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::ReadOnly),
            1 => Some(Self::ReadWrite),
            2 => Some(Self::ReadExecute),
            _ => None,
        }
    }
}

impl From<SegmentPerms> for Protection {
    #[inline]
    fn from(perms: SegmentPerms) -> Self {
        match perms {
            SegmentPerms::ReadOnly => Protection::ReadOnly,
            SegmentPerms::ReadWrite => Protection::ReadWrite,
            SegmentPerms::ReadExecute => Protection::ReadExecute,
        }
    }
}

impl From<Protection> for SegmentPerms {
    #[inline]
    fn from(prot: Protection) -> Self {
        match prot {
            Protection::ReadOnly => SegmentPerms::ReadOnly,
            Protection::ReadWrite => SegmentPerms::ReadWrite,
            Protection::ReadExecute => SegmentPerms::ReadExecute,
        }
    }
}

/// One loadable segment in a manifest (SENTINEL §5.4).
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

/// Stack sizing request for stackful images; ignored for stackless arms
/// (SENTINEL §5.4).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct StackRequest {
    pub size: u64,
}

/// Thread-local-storage initialization template (`PT_TLS`, SENTINEL §5.4).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct TlsTemplate {
    pub source_offset: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub align: u64,
}

/// Static relocation kind supported by the constructor (SENTINEL §5.4).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum RelocationKind {
    Absolute64 = 0,
    Relative64 = 1,
}

impl RelocationKind {
    /// Convert a raw `u32` wire discriminant into [`RelocationKind`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Absolute64),
            1 => Some(Self::Relative64),
            _ => None,
        }
    }
}

/// One static relocation entry in a manifest (SENTINEL §5.4).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct Relocation {
    pub at_virt_addr: u64,
    pub kind: RelocationKind,
    pub addend: i64,
}

impl Relocation {
    /// Zero-initialized placeholder relocation for unused inline array slots.
    pub const EMPTY: Self = Self {
        at_virt_addr: 0,
        kind: RelocationKind::Absolute64,
        addend: 0,
    };
}

/// Fixed-capacity, copy-only, zero-pointer manifest record emitted by Berth,
/// validated by Sentinel-Core, and consumed by the kernel constructor
/// (SENTINEL §5.4, §5.6.1).
#[derive(Copy, Clone, Debug)]
pub struct ManifestBuf {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub abi: ProgramAbi,
    pub entry_point: u64,
    pub segments: [Segment; MAX_SEGMENTS],
    pub segment_count: u32,
    pub relocations: [Relocation; MAX_RELOCATIONS],
    pub relocation_count: u32,
    pub stack: StackRequest,
    pub tls: Option<TlsTemplate>,
}

impl ManifestBuf {
    /// Create a fresh manifest buffer with no segments, no relocations,
    /// zero stack request, and no TLS template.
    #[inline]
    pub const fn new(pid: ProcessId, epoch: Epoch, abi: ProgramAbi, entry_point: u64) -> Self {
        Self {
            pid,
            epoch,
            abi,
            entry_point,
            segments: [Segment::EMPTY; MAX_SEGMENTS],
            segment_count: 0,
            relocations: [Relocation::EMPTY; MAX_RELOCATIONS],
            relocation_count: 0,
            stack: StackRequest { size: 0 },
            tls: None,
        }
    }

    /// Active segment slice, clamped to [`MAX_SEGMENTS`].
    #[inline]
    pub fn segments(&self) -> &[Segment] {
        let n = (self.segment_count as usize).min(MAX_SEGMENTS);
        &self.segments[..n]
    }

    /// Strictly checked active segment slice; returns `None` if `segment_count`
    /// exceeds [`MAX_SEGMENTS`].
    #[inline]
    pub fn try_segments(&self) -> Option<&[Segment]> {
        let n = self.segment_count as usize;
        if n <= MAX_SEGMENTS {
            Some(&self.segments[..n])
        } else {
            None
        }
    }

    /// Active relocation slice, clamped to [`MAX_RELOCATIONS`].
    #[inline]
    pub fn relocations(&self) -> &[Relocation] {
        let n = (self.relocation_count as usize).min(MAX_RELOCATIONS);
        &self.relocations[..n]
    }

    /// Strictly checked active relocation slice; returns `None` if
    /// `relocation_count` exceeds [`MAX_RELOCATIONS`].
    #[inline]
    pub fn try_relocations(&self) -> Option<&[Relocation]> {
        let n = self.relocation_count as usize;
        if n <= MAX_RELOCATIONS {
            Some(&self.relocations[..n])
        } else {
            None
        }
    }

    /// Append a segment to this manifest.
    pub fn push_segment(&mut self, segment: Segment) -> Result<(), CapacityError> {
        let idx = self.segment_count as usize;
        if idx >= MAX_SEGMENTS {
            return Err(CapacityError);
        }
        self.segments[idx] = segment;
        self.segment_count += 1;
        Ok(())
    }

    /// Append a relocation to this manifest.
    pub fn push_relocation(&mut self, relocation: Relocation) -> Result<(), CapacityError> {
        let idx = self.relocation_count as usize;
        if idx >= MAX_RELOCATIONS {
            return Err(CapacityError);
        }
        self.relocations[idx] = relocation;
        self.relocation_count += 1;
        Ok(())
    }

    /// Zero-stack-copy decoder reading a wire-encoded [`ManifestBuf`] directly
    /// into `self` from `r`.
    pub fn decode_into(&mut self, r: &mut WireReader<'_>) -> Result<(), WireError> {
        self.pid = ProcessId::decode(r)?;
        self.epoch = Epoch::decode(r)?;
        self.abi = ProgramAbi::decode(r)?;
        self.entry_point = r.read_u64()?;
        self.segment_count = r.read_bounded_array(&mut self.segments)?;
        self.relocation_count = r.read_bounded_array(&mut self.relocations)?;
        self.stack = StackRequest::decode(r)?;
        self.tls = r.read_option()?;
        Ok(())
    }

    /// Zero-stack-copy exact decoder reading a wire-encoded [`ManifestBuf`]
    /// directly into `self`, rejecting any trailing bytes.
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
            && self.segment_count == other.segment_count
            && self.segments() == other.segments()
            && self.relocation_count == other.relocation_count
            && self.relocations() == other.relocations()
            && self.stack == other.stack
            && self.tls == other.tls
    }
}

impl Eq for ManifestBuf {}

// ── Sentinel ↔ Berth ABI (SENTINEL §5.4) ──

/// Structured parse failure returned by Berth (SENTINEL §5.4).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ParseError {
    InvalidElf = 0,
    UnsupportedAbi = 1,
    MalformedSegments = 2,
    ResourceExhaustion = 3,
    UnsupportedDynamicLink = 4,
    ExecutableStackRejected = 5,
}

impl ParseError {
    /// Convert a raw `u32` wire discriminant into [`ParseError`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::InvalidElf),
            1 => Some(Self::UnsupportedAbi),
            2 => Some(Self::MalformedSegments),
            3 => Some(Self::ResourceExhaustion),
            4 => Some(Self::UnsupportedDynamicLink),
            5 => Some(Self::ExecutableStackRejected),
            _ => None,
        }
    }
}

/// Request from Sentinel-Core asking Berth to parse a program image
/// (SENTINEL §5.4).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ParseImage {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub elf_image: Capability,
}

/// Command sent from Sentinel-Core to Berth (SENTINEL §5.4).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BerthCommand {
    ParseImage(ParseImage),
}

/// Successful parse result emitted by Berth carrying an inline [`ManifestBuf`]
/// (SENTINEL §5.4, §5.6.1).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ImageParsed {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub manifest: ManifestBuf,
}

/// Failed parse result emitted by Berth (SENTINEL §5.4).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ParseFailed {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub reason: ParseError,
}

/// Compact 28-byte wire request from Sentinel-Core to Ring-3 Berth to parse an
/// immutable boot module referenced by `img_cap_slot`.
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

/// Zero-stack decoded outcome returned by [`BerthEvent::decode_into`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum DecodedBerthEvent {
    /// Parsed manifest was decoded directly into the caller's `ManifestBuf`.
    ImageParsed { pid: ProcessId, epoch: Epoch },
    /// Berth reported a structured parse failure.
    ParseFailed(ParseFailed),
}

/// Event emitted from Berth back to Sentinel-Core (SENTINEL §5.4).
///
/// Inline fixed-capacity [`ManifestBuf`] is mandated by the zero-pointer
/// `#![no_std]` wire discipline (SENTINEL §5.6.1).
#[allow(clippy::large_enum_variant)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BerthEvent {
    ImageParsed(ImageParsed),
    ParseFailed(ParseFailed),
}

impl BerthEvent {
    /// Zero-stack wire encoder for [`BerthEvent::ParseFailed`] (avoids placing a
    /// 7.5 KiB `BerthEvent` enum on a Ring-3 stack).
    pub fn encode_parse_failed(
        w: &mut WireWriter<'_>,
        ev: &ParseFailed,
    ) -> Result<(), WireError> {
        w.write_u32(1)?;
        ev.encode(w)
    }

    /// Zero-stack decoder for a wire-encoded [`BerthEvent`], writing any
    /// `ImageParsed` manifest directly into `manifest_out`.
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

    /// Zero-stack exact decoder for a wire-encoded [`BerthEvent`], rejecting
    /// any trailing bytes.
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

// ── Sentinel-Core → Kernel Primitive Commands (SENTINEL §5.3, §5.6.1) ──

#[cfg(feature = "kernel-cmd")]
mod kernel_cmd {
    use super::ManifestBuf;
    use crate::event::ResourceBudget;
    use crate::types::{Capability, CapacityError, EndpointId, Epoch, ProcessId};

    /// Maximum number of capabilities installed or rebound in a single kernel command.
    pub const MAX_INSTALL_CAPS: usize = 16;

    /// Maximum number of IPC endpoints wired during [`ConstructAddressSpace`].
    pub const MAX_INSTALL_ENDPOINTS: usize = 16;

    /// Reserve a `(pid, epoch)` process shell and install identity capabilities
    /// without allocating memory or starting execution (SENTINEL §5.3).
    #[derive(Copy, Clone, Debug)]
    pub struct CreateProcess {
        pub pid: ProcessId,
        pub epoch: Epoch,
        pub initial_caps: [Capability; MAX_INSTALL_CAPS],
        pub initial_cap_count: u32,
    }

    impl CreateProcess {
        /// Construct a [`CreateProcess`] command with no initial capabilities.
        #[inline]
        pub const fn new(pid: ProcessId, epoch: Epoch) -> Self {
            Self {
                pid,
                epoch,
                initial_caps: [Capability(0); MAX_INSTALL_CAPS],
                initial_cap_count: 0,
            }
        }

        /// Append an initial identity capability.
        pub fn push_cap(&mut self, cap: Capability) -> Result<(), CapacityError> {
            let idx = self.initial_cap_count as usize;
            if idx >= MAX_INSTALL_CAPS {
                return Err(CapacityError);
            }
            self.initial_caps[idx] = cap;
            self.initial_cap_count += 1;
            Ok(())
        }

        /// Active initial capability slice, clamped to [`MAX_INSTALL_CAPS`].
        #[inline]
        pub fn initial_caps(&self) -> &[Capability] {
            let n = (self.initial_cap_count as usize).min(MAX_INSTALL_CAPS);
            &self.initial_caps[..n]
        }
    }

    impl PartialEq for CreateProcess {
        fn eq(&self, other: &Self) -> bool {
            self.pid == other.pid
                && self.epoch == other.epoch
                && self.initial_cap_count == other.initial_cap_count
                && self.initial_caps() == other.initial_caps()
        }
    }

    impl Eq for CreateProcess {}

    /// Atomic kernel constructor command building an address space from a
    /// Sentinel-Core-validated manifest, resource budget, and capability/endpoint
    /// bundles (SENTINEL §5.3, HALOS-MEMORY §7).
    #[derive(Copy, Clone, Debug)]
    pub struct ConstructAddressSpace {
        pub pid: ProcessId,
        pub epoch: Epoch,
        pub manifest: ManifestBuf,
        pub budget: ResourceBudget,
        pub install_caps: [Capability; MAX_INSTALL_CAPS],
        pub install_cap_count: u32,
        pub ipc_endpoints: [EndpointId; MAX_INSTALL_ENDPOINTS],
        pub ipc_endpoint_count: u32,
    }

    impl ConstructAddressSpace {
        /// Construct a [`ConstructAddressSpace`] command with empty capability and
        /// IPC endpoint bundles.
        #[inline]
        pub const fn new(
            pid: ProcessId,
            epoch: Epoch,
            manifest: ManifestBuf,
            budget: ResourceBudget,
        ) -> Self {
            Self {
                pid,
                epoch,
                manifest,
                budget,
                install_caps: [Capability(0); MAX_INSTALL_CAPS],
                install_cap_count: 0,
                ipc_endpoints: [EndpointId(0); MAX_INSTALL_ENDPOINTS],
                ipc_endpoint_count: 0,
            }
        }

        /// Append a capability to install in the new address space.
        pub fn push_cap(&mut self, cap: Capability) -> Result<(), CapacityError> {
            let idx = self.install_cap_count as usize;
            if idx >= MAX_INSTALL_CAPS {
                return Err(CapacityError);
            }
            self.install_caps[idx] = cap;
            self.install_cap_count += 1;
            Ok(())
        }

        /// Append an IPC endpoint to wire into the new address space.
        pub fn push_endpoint(&mut self, endpoint: EndpointId) -> Result<(), CapacityError> {
            let idx = self.ipc_endpoint_count as usize;
            if idx >= MAX_INSTALL_ENDPOINTS {
                return Err(CapacityError);
            }
            self.ipc_endpoints[idx] = endpoint;
            self.ipc_endpoint_count += 1;
            Ok(())
        }

        /// Active capability slice, clamped to [`MAX_INSTALL_CAPS`].
        #[inline]
        pub fn install_caps(&self) -> &[Capability] {
            let n = (self.install_cap_count as usize).min(MAX_INSTALL_CAPS);
            &self.install_caps[..n]
        }

        /// Active IPC endpoint slice, clamped to [`MAX_INSTALL_ENDPOINTS`].
        #[inline]
        pub fn ipc_endpoints(&self) -> &[EndpointId] {
            let n = (self.ipc_endpoint_count as usize).min(MAX_INSTALL_ENDPOINTS);
            &self.ipc_endpoints[..n]
        }
    }

    impl PartialEq for ConstructAddressSpace {
        fn eq(&self, other: &Self) -> bool {
            self.pid == other.pid
                && self.epoch == other.epoch
                && self.manifest == other.manifest
                && self.budget == other.budget
                && self.install_cap_count == other.install_cap_count
                && self.install_caps() == other.install_caps()
                && self.ipc_endpoint_count == other.ipc_endpoint_count
                && self.ipc_endpoints() == other.ipc_endpoints()
        }
    }

    impl Eq for ConstructAddressSpace {}

    /// Transition a constructed process into a schedulable state (SENTINEL §5.3,
    /// EXEC-MODEL §4.2–§4.3).
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub struct ActivateProcess {
        pub pid: ProcessId,
        pub epoch: Epoch,
        pub entry_endpoint: EndpointId,
    }

    /// Suspend execution of a running process (SENTINEL §5.3).
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub struct SuspendProcess {
        pub pid: ProcessId,
        pub epoch: Epoch,
    }

    /// Tear down a process and reclaim all of its regions in bulk (SENTINEL §5.3,
    /// HALOS-MEMORY §8).
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub struct DestroyProcess {
        pub pid: ProcessId,
        pub epoch: Epoch,
    }

    /// Replace the capability set of an existing process under a new epoch without
    /// user-memory fix-up (SENTINEL §5.3).
    #[derive(Copy, Clone, Debug)]
    pub struct RebindCapabilities {
        pub pid: ProcessId,
        pub epoch: Epoch,
        pub new_caps: [Capability; MAX_INSTALL_CAPS],
        pub new_cap_count: u32,
    }

    impl RebindCapabilities {
        /// Construct a [`RebindCapabilities`] command with an empty capability set.
        #[inline]
        pub const fn new(pid: ProcessId, epoch: Epoch) -> Self {
            Self {
                pid,
                epoch,
                new_caps: [Capability(0); MAX_INSTALL_CAPS],
                new_cap_count: 0,
            }
        }

        /// Append a capability to the replacement capability bundle.
        pub fn push_cap(&mut self, cap: Capability) -> Result<(), CapacityError> {
            let idx = self.new_cap_count as usize;
            if idx >= MAX_INSTALL_CAPS {
                return Err(CapacityError);
            }
            self.new_caps[idx] = cap;
            self.new_cap_count += 1;
            Ok(())
        }

        /// Active replacement capability slice, clamped to [`MAX_INSTALL_CAPS`].
        #[inline]
        pub fn new_caps(&self) -> &[Capability] {
            let n = (self.new_cap_count as usize).min(MAX_INSTALL_CAPS);
            &self.new_caps[..n]
        }
    }

    impl PartialEq for RebindCapabilities {
        fn eq(&self, other: &Self) -> bool {
            self.pid == other.pid
                && self.epoch == other.epoch
                && self.new_cap_count == other.new_cap_count
                && self.new_caps() == other.new_caps()
        }
    }

    impl Eq for RebindCapabilities {}

    /// Privileged Sentinel-Core → Kernel primitive command bundle
    /// (SENTINEL §5.3, §5.6.1).
    ///
    /// Inline fixed-capacity buffers are mandated by the zero-pointer `#![no_std]`
    /// wire discipline (SENTINEL §5.6.1).
    #[allow(clippy::large_enum_variant)]
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub enum KernelCommand {
        CreateProcess(CreateProcess),
        ConstructAddressSpace(ConstructAddressSpace),
        ActivateProcess(ActivateProcess),
        SuspendProcess(SuspendProcess),
        DestroyProcess(DestroyProcess),
        RebindCapabilities(RebindCapabilities),
    }
}

#[cfg(feature = "kernel-cmd")]
pub use kernel_cmd::*;
