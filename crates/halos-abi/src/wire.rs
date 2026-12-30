//! Canonical fixed-record, zero-allocation wire codec (`HALOS v0.6.0`).
//!
//! Normative encoding rules:
//! - All integers and `#[repr(transparent)]` newtypes are encoded **little-endian**.
//! - `NonZeroU64` / `NonZeroU32` identity types (`Epoch`, `ProcessId`, `DomainId`,
//!   `GroupId`, `EndpointId`, `VolumeId`, `ModuleId`) decode raw LE integers and
//!   reject `0` fail-closed with [`WireError::ZeroSentinelForbidden`] — NEVER via
//!   `transmute` or raw pointer casts.
//! - Composite structs are encoded field-by-field in declaration order with **no padding**.
//! - Bounded slices / fixed-capacity inline arrays are encoded as a `u32` count
//!   (validated `<= MAX`) followed by exactly `count` encoded elements.
//! - Enums are encoded as a `u32` (or `u8` for compact fixed-layout wire enums)
//!   discriminant followed by the variant payload.
//! - `Option<T>` is encoded as a `u8` tag (`0` = `None`, `1` = `Some`, rejecting
//!   any other byte) followed by the encoded `T` when present.

use crate::event::{
    DefineRestartScopeBuf, EdgeKind, FaultKind, FaultNotification, KernelEvent, LifecycleState,
    LinkProcesses, MAX_SCOPE_MEMBERS, MonitorProcess, PlacementHint, ProcessExit, ResourceBudget,
    SentinelFaultEvent, StartProgram, TopologyRequest,
};
use crate::memory::{
    CAPTURED_FRAME_MAGIC, CAPTURED_FRAME_VERSION, CapturedFrameHeader, ExecFlavour, HandleKind,
    PollKind, ProgramAbi, Protection, RegionAttrs, RuntimeSubstrate, StartHandle, StartRecord,
};
use crate::syscall::{
    MAX_TRACE_ARGS, ProcessSnapshotRecord, ProcessState, RecvFlags, RecvMeta, SyscallStatus,
    TraceLevel, TraceRecord,
};
#[cfg(feature = "manifest")]
use crate::types::MAX_CSPACE_SLOTS;
use crate::types::{
    CapSlot, DomainId, EndpointId, Epoch, GroupId, MAX_START_HANDLES, ModuleId, ProcessId,
    RegionId, START_RECORD_MAGIC, START_RECORD_VERSION, VolumeId,
};

#[cfg(feature = "manifest")]
use crate::privileged::{
    BerthCommand, BerthEvent, BerthParseReq, ImageParsed, MAX_RELOCATIONS, MAX_SEGMENTS,
    ManifestBuf, ParseError, ParseFailed, ParseImage, Relocation, RelocationKind, Segment,
    SegmentPerms, StackRequest, TlsTemplate,
};
#[cfg(feature = "kernel-cmd")]
use crate::cap::{DomainPolicy, MAX_SLOT_MUTATIONS, SlotMutation};
#[cfg(feature = "kernel-cmd")]
use crate::privileged::{
    ActivateProcess, ConstructAddressSpaceCmd, CreateProcessCmd, DestroyProcess, KernelCommand,
    ManageDomainCmd, ManageDomainOp, RebindCapabilitiesCmd, RehydrationSliceRef, SuspendProcess,
};

/// Wire serialization / deserialization error.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum WireError {
    /// Destination buffer did not have enough space to write the record.
    BufferTooSmall,
    /// Input buffer ended before the record was completely decoded.
    UnexpectedEof,
    /// Enum discriminant did not match any defined variant.
    InvalidDiscriminant(u32),
    /// Bitflags word or reserved bytes contained unknown or non-zero bits.
    InvalidFlags(u32),
    /// `Option<T>` or `bool` tag byte was neither `0` nor `1`.
    InvalidOptionTag(u8),
    /// Bounded count exceeded the type's normative maximum capacity.
    CountExceedsMax { count: u32, max: u32 },
    /// Input contained unexpected trailing bytes when exact decoding was requested.
    TrailingBytes(usize),
    /// Zero sentinel (`0`) decoded for a `NonZero*` identity newtype
    /// (`ProcessId`, `DomainId`, `GroupId`, `EndpointId`, `VolumeId`, `Epoch`, `ModuleId`).
    ZeroSentinelForbidden,
}

impl WireError {
    /// Map any wire decoding/validation error cleanly to [`SyscallStatus`].
    #[inline]
    pub const fn to_syscall_status(self) -> SyscallStatus {
        match self {
            Self::BufferTooSmall => SyscallStatus::CapacityExceeded,
            Self::UnexpectedEof
            | Self::InvalidDiscriminant(_)
            | Self::InvalidFlags(_)
            | Self::InvalidOptionTag(_)
            | Self::CountExceedsMax { .. }
            | Self::TrailingBytes(_)
            | Self::ZeroSentinelForbidden => SyscallStatus::InvalidArgument,
        }
    }
}

/// Zero-allocation canonical wire encoder writing into a caller-supplied `&mut [u8]`.
pub struct WireWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> WireWriter<'a> {
    /// Create a writer targeting `buf` starting at offset `0`.
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[inline]
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(WireError::BufferTooSmall)?;
        if end > self.buf.len() {
            return Err(WireError::BufferTooSmall);
        }
        self.buf[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    #[inline]
    pub fn write_u8(&mut self, v: u8) -> Result<(), WireError> {
        self.write_bytes(&[v])
    }

    #[inline]
    pub fn write_u16(&mut self, v: u16) -> Result<(), WireError> {
        self.write_bytes(&v.to_le_bytes())
    }

    #[inline]
    pub fn write_u32(&mut self, v: u32) -> Result<(), WireError> {
        self.write_bytes(&v.to_le_bytes())
    }

    #[inline]
    pub fn write_i32(&mut self, v: i32) -> Result<(), WireError> {
        self.write_bytes(&v.to_le_bytes())
    }

    #[inline]
    pub fn write_u64(&mut self, v: u64) -> Result<(), WireError> {
        self.write_bytes(&v.to_le_bytes())
    }

    #[inline]
    pub fn write_i64(&mut self, v: i64) -> Result<(), WireError> {
        self.write_bytes(&v.to_le_bytes())
    }

    #[inline]
    pub fn write_u128(&mut self, v: u128) -> Result<(), WireError> {
        self.write_bytes(&v.to_le_bytes())
    }

    pub fn write_option<T: WireCodec>(&mut self, opt: &Option<T>) -> Result<(), WireError> {
        match opt {
            None => self.write_u8(0),
            Some(val) => {
                self.write_u8(1)?;
                val.encode(self)
            }
        }
    }

    pub fn write_bounded_slice<T: WireCodec>(
        &mut self,
        items: &[T],
        count: u32,
        max: usize,
    ) -> Result<(), WireError> {
        let count_usize = count as usize;
        if count_usize > max || count_usize > items.len() {
            return Err(WireError::CountExceedsMax {
                count,
                max: u32::try_from(max).unwrap_or(u32::MAX),
            });
        }
        self.write_u32(count)?;
        for item in &items[..count_usize] {
            item.encode(self)?;
        }
        Ok(())
    }
}

/// Zero-allocation canonical wire decoder reading from a caller-supplied `&[u8]`.
pub struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    #[inline]
    pub fn read_bytes<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let end = self.pos.checked_add(N).ok_or(WireError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(WireError::UnexpectedEof);
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.buf[self.pos..end]);
        self.pos = end;
        Ok(out)
    }

    #[inline]
    pub fn read_u8(&mut self) -> Result<u8, WireError> {
        Ok(self.read_bytes::<1>()?[0])
    }

    #[inline]
    pub fn read_u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_le_bytes(self.read_bytes::<2>()?))
    }

    #[inline]
    pub fn read_u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(self.read_bytes::<4>()?))
    }

    #[inline]
    pub fn read_i32(&mut self) -> Result<i32, WireError> {
        Ok(i32::from_le_bytes(self.read_bytes::<4>()?))
    }

    #[inline]
    pub fn read_u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_le_bytes(self.read_bytes::<8>()?))
    }

    #[inline]
    pub fn read_i64(&mut self) -> Result<i64, WireError> {
        Ok(i64::from_le_bytes(self.read_bytes::<8>()?))
    }

    #[inline]
    pub fn read_u128(&mut self) -> Result<u128, WireError> {
        Ok(u128::from_le_bytes(self.read_bytes::<16>()?))
    }

    pub fn read_option<T: WireCodec>(&mut self) -> Result<Option<T>, WireError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(self)?)),
            other => Err(WireError::InvalidOptionTag(other)),
        }
    }

    #[inline]
    pub fn read_count(&mut self, max: usize) -> Result<u32, WireError> {
        let count = self.read_u32()?;
        if (count as usize) > max {
            return Err(WireError::CountExceedsMax {
                count,
                max: u32::try_from(max).unwrap_or(u32::MAX),
            });
        }
        Ok(count)
    }

    pub fn read_bounded_array<T: WireCodec, const N: usize>(
        &mut self,
        dst: &mut [T; N],
    ) -> Result<u32, WireError> {
        let count = self.read_count(N)?;
        for slot in dst.iter_mut().take(count as usize) {
            *slot = T::decode(self)?;
        }
        Ok(count)
    }
}

/// Canonical fixed-record wire serialization trait.
pub trait WireCodec: Sized {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError>;
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError>;

    fn encode_to_slice(&self, buf: &mut [u8]) -> Result<usize, WireError> {
        let mut w = WireWriter::new(buf);
        self.encode(&mut w)?;
        Ok(w.pos())
    }

    fn decode_from_slice(buf: &[u8]) -> Result<(Self, usize), WireError> {
        let mut r = WireReader::new(buf);
        let val = Self::decode(&mut r)?;
        Ok((val, r.pos()))
    }

    fn decode_exact(buf: &[u8]) -> Result<Self, WireError> {
        let mut r = WireReader::new(buf);
        let val = Self::decode(&mut r)?;
        if !r.is_empty() {
            return Err(WireError::TrailingBytes(r.remaining()));
        }
        Ok(val)
    }
}

// ── Primitives ──

macro_rules! impl_le_int_codec {
    ($($ty:ty),* $(,)?) => {
        $(
            impl WireCodec for $ty {
                #[inline]
                fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
                    w.write_bytes(&self.to_le_bytes())
                }
                #[inline]
                fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
                    Ok(<$ty>::from_le_bytes(r.read_bytes()?))
                }
            }
        )*
    };
}

impl_le_int_codec!(u8, u16, u32, i32, u64, i64, u128);

macro_rules! impl_u32_enum_codec {
    ($($ty:ty),* $(,)?) => {
        $(
            impl WireCodec for $ty {
                fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
                    w.write_u32(*self as u32)
                }
                fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
                    let disc = r.read_u32()?;
                    <$ty>::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
                }
            }
        )*
    };
}

// ── NonZero identity newtypes (SAFE decoding; ZERO transmutes!) ──

macro_rules! impl_nonzero_u64_codec {
    ($($ty:ty),* $(,)?) => {
        $(
            impl WireCodec for $ty {
                #[inline]
                fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
                    w.write_u64(self.get())
                }
                #[inline]
                fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
                    let raw = r.read_u64()?;
                    Self::new(raw).ok_or(WireError::ZeroSentinelForbidden)
                }
            }
        )*
    };
}

impl_nonzero_u64_codec!(Epoch, ProcessId, DomainId, GroupId, EndpointId, VolumeId);

impl WireCodec for ModuleId {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.get())
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let raw = r.read_u32()?;
        Self::new(raw).ok_or(WireError::ZeroSentinelForbidden)
    }
}

// ── Dense index newtypes ──

impl WireCodec for RegionId {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u16(self.0)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self(r.read_u16()?))
    }
}

impl WireCodec for CapSlot {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.0)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self(r.read_u32()?))
    }
}

// ── Memory types ──

impl WireCodec for Protection {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        u8::try_from(disc)
            .ok()
            .and_then(Protection::from_u8)
            .ok_or(WireError::InvalidDiscriminant(disc))
    }
}

impl WireCodec for RegionAttrs {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.bits())
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let bits = r.read_u32()?;
        RegionAttrs::from_bits(bits).ok_or(WireError::InvalidFlags(bits))
    }
}

impl_u32_enum_codec!(HandleKind, ProcessState, TraceLevel, PollKind);

impl WireCodec for CapturedFrameHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if !self.is_valid() {
            return Err(WireError::InvalidFlags(self.frame_bytes));
        }
        w.write_bytes(&self.magic)?;
        w.write_u32(self.version)?;
        self.prior_epoch.encode(w)?;
        w.write_u32(self.resume_state)?;
        w.write_u32(self.frame_bytes)?;
        w.write_bytes(&self.schema_hash)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let magic = r.read_bytes::<4>()?;
        if magic != CAPTURED_FRAME_MAGIC {
            return Err(WireError::InvalidFlags(u32::from_le_bytes(magic)));
        }
        let version = r.read_u32()?;
        if version != CAPTURED_FRAME_VERSION {
            return Err(WireError::InvalidDiscriminant(version));
        }
        let prior_epoch = Epoch::decode(r)?;
        let resume_state = r.read_u32()?;
        let frame_bytes = r.read_u32()?;
        let schema_hash = r.read_bytes::<32>()?;
        let hdr = Self {
            magic,
            version,
            prior_epoch,
            resume_state,
            frame_bytes,
            schema_hash,
        };
        if !hdr.is_valid() {
            return Err(WireError::InvalidFlags(frame_bytes));
        }
        Ok(hdr)
    }
}

impl WireCodec for RuntimeSubstrate {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u8(*self as u8)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u8()?;
        Self::from_u8(disc).ok_or(WireError::InvalidDiscriminant(u32::from(disc)))
    }
}

impl WireCodec for ExecFlavour {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            ExecFlavour::Stackless {
                frame_bytes,
                initial_state,
                schema_hash,
            } => {
                w.write_u8(0)?;
                w.write_u32(frame_bytes)?;
                w.write_u32(initial_state)?;
                w.write_bytes(&schema_hash)
            }
            ExecFlavour::Stackful { stack_pages } => {
                w.write_u8(1)?;
                w.write_u32(stack_pages)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u8()? {
            0 => Ok(ExecFlavour::Stackless {
                frame_bytes: r.read_u32()?,
                initial_state: r.read_u32()?,
                schema_hash: r.read_bytes::<32>()?,
            }),
            1 => Ok(ExecFlavour::Stackful {
                stack_pages: r.read_u32()?,
            }),
            other => Err(WireError::InvalidDiscriminant(u32::from(other))),
        }
    }
}

impl WireCodec for ProgramAbi {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if self.is_forbidden_combination() {
            return Err(WireError::InvalidDiscriminant(self.substrate as u32));
        }
        self.substrate.encode(w)?;
        self.flavour.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let substrate = RuntimeSubstrate::decode(r)?;
        let flavour = ExecFlavour::decode(r)?;
        let abi = Self { substrate, flavour };
        if abi.is_forbidden_combination() {
            return Err(WireError::InvalidDiscriminant(substrate as u32));
        }
        Ok(abi)
    }
}

impl WireCodec for StartHandle {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.slot)?;
        self.kind.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let slot = r.read_u32()?;
        let kind = HandleKind::decode(r)?;
        Ok(Self { slot, kind })
    }
}

impl WireCodec for StartRecord {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if self.magic != START_RECORD_MAGIC {
            return Err(WireError::InvalidFlags(self.magic));
        }
        if self.version != START_RECORD_VERSION {
            return Err(WireError::InvalidDiscriminant(u32::from(self.version)));
        }
        let count = self.handle_count as usize;
        if count > MAX_START_HANDLES {
            return Err(WireError::CountExceedsMax {
                count: u32::from(self.handle_count),
                max: u32::try_from(MAX_START_HANDLES).unwrap_or(u32::MAX),
            });
        }
        w.write_u32(self.magic)?;
        w.write_u16(self.version)?;
        w.write_u16(self.handle_count)?;
        w.write_u64(self.heap_start)?;
        w.write_u64(self.heap_len)?;
        w.write_u64(self.rehydrated_from_epoch)?;
        for handle in &self.handles[..count] {
            handle.encode(w)?;
        }
        Ok(())
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let magic = r.read_u32()?;
        if magic != START_RECORD_MAGIC {
            return Err(WireError::InvalidFlags(magic));
        }
        let version = r.read_u16()?;
        if version != START_RECORD_VERSION {
            return Err(WireError::InvalidDiscriminant(u32::from(version)));
        }
        let handle_count = r.read_u16()?;
        if (handle_count as usize) > MAX_START_HANDLES {
            return Err(WireError::CountExceedsMax {
                count: u32::from(handle_count),
                max: u32::try_from(MAX_START_HANDLES).unwrap_or(u32::MAX),
            });
        }
        let heap_start = r.read_u64()?;
        let heap_len = r.read_u64()?;
        let rehydrated_from_epoch = r.read_u64()?;
        let mut handles = [StartHandle::EMPTY; MAX_START_HANDLES];
        for slot in handles.iter_mut().take(handle_count as usize) {
            *slot = StartHandle::decode(r)?;
        }
        Ok(Self {
            magic,
            version,
            handle_count,
            heap_start,
            heap_len,
            rehydrated_from_epoch,
            handles,
        })
    }
}

// ── Syscall / IPC / Trace types ──

impl WireCodec for ProcessSnapshotRecord {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.pid.encode(w)?;
        self.epoch.encode(w)?;
        self.domain.encode(w)?;
        self.state.encode(w)?;
        w.write_u32(self.priority)?;
        w.write_u64(self.entry_endpoint)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pid: ProcessId::decode(r)?,
            epoch: Epoch::decode(r)?,
            domain: DomainId::decode(r)?,
            state: ProcessState::decode(r)?,
            priority: r.read_u32()?,
            entry_endpoint: r.read_u64()?,
        })
    }
}

impl WireCodec for RecvFlags {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if Self::from_bits(self.0).is_none() {
            return Err(WireError::InvalidFlags(self.0));
        }
        w.write_u32(self.0)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let bits = r.read_u32()?;
        Self::from_bits(bits).ok_or(WireError::InvalidFlags(bits))
    }
}

impl WireCodec for RecvMeta {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.sender_pid.encode(w)?;
        self.sender_domain.encode(w)?;
        self.sender_epoch.encode(w)?;
        w.write_u32(self.tag)?;
        w.write_u32(self.len)?;
        self.flags.encode(w)?;
        w.write_u32(self.leased_cap_slot)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            sender_pid: ProcessId::decode(r)?,
            sender_domain: DomainId::decode(r)?,
            sender_epoch: Epoch::decode(r)?,
            tag: r.read_u32()?,
            len: r.read_u32()?,
            flags: RecvFlags::decode(r)?,
            leased_cap_slot: r.read_u32()?,
        })
    }
}

impl WireCodec for TraceRecord {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.event_id)?;
        self.level.encode(w)?;
        w.write_u64(self.timestamp)?;
        w.write_bounded_slice(&self.args, self.arg_count, MAX_TRACE_ARGS)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let event_id = r.read_u32()?;
        let level = TraceLevel::decode(r)?;
        let timestamp = r.read_u64()?;
        let mut args = [0u64; MAX_TRACE_ARGS];
        let arg_count = r.read_bounded_array(&mut args)?;
        Ok(Self {
            event_id,
            level,
            arg_count,
            timestamp,
            args,
        })
    }
}

// ── Event & Topology types ──

impl_u32_enum_codec!(LifecycleState, EdgeKind, FaultKind);

impl WireCodec for FaultNotification {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.pid.encode(w)?;
        self.epoch.encode(w)?;
        self.fault.encode(w)?;
        w.write_u64(self.instruction_pointer)?;
        w.write_u64(self.timestamp)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pid: ProcessId::decode(r)?,
            epoch: Epoch::decode(r)?,
            fault: FaultKind::decode(r)?,
            instruction_pointer: r.read_u64()?,
            timestamp: r.read_u64()?,
        })
    }
}

impl WireCodec for ProcessExit {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.pid.encode(w)?;
        self.epoch.encode(w)?;
        w.write_i32(self.exit_code)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pid: ProcessId::decode(r)?,
            epoch: Epoch::decode(r)?,
            exit_code: r.read_i32()?,
        })
    }
}

impl WireCodec for SentinelFaultEvent {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.fault.encode(w)?;
        self.faulted_core_epoch.encode(w)?;
        self.new_core_epoch.encode(w)?;
        w.write_u32(self.recovery_seq)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            fault: FaultKind::decode(r)?,
            faulted_core_epoch: Epoch::decode(r)?,
            new_core_epoch: Epoch::decode(r)?,
            recovery_seq: r.read_u32()?,
        })
    }
}

impl WireCodec for KernelEvent {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match self {
            KernelEvent::Fault(f) => {
                w.write_u32(0)?;
                f.encode(w)
            }
            KernelEvent::ProcessExited(e) => {
                w.write_u32(1)?;
                e.encode(w)
            }
            KernelEvent::SentinelFault(s) => {
                w.write_u32(2)?;
                s.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(KernelEvent::Fault(FaultNotification::decode(r)?)),
            1 => Ok(KernelEvent::ProcessExited(ProcessExit::decode(r)?)),
            2 => Ok(KernelEvent::SentinelFault(SentinelFaultEvent::decode(r)?)),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

impl WireCodec for ResourceBudget {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.arena_bytes)?;
        w.write_u64(self.stack_bytes)?;
        w.write_u32(self.max_regions)?;
        w.write_u32(self.poll_quota_tsc)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            arena_bytes: r.read_u64()?,
            stack_bytes: r.read_u64()?,
            max_regions: r.read_u32()?,
            poll_quota_tsc: r.read_u32()?,
        })
    }
}

impl WireCodec for PlacementHint {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_option(&self.preferred_core)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            preferred_core: r.read_option()?,
        })
    }
}

impl WireCodec for StartProgram {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.module_id.encode(w)?;
        self.budget.encode(w)?;
        self.placement.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            module_id: ModuleId::decode(r)?,
            budget: ResourceBudget::decode(r)?,
            placement: PlacementHint::decode(r)?,
        })
    }
}

impl WireCodec for LinkProcesses {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.a.encode(w)?;
        self.b.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            a: ProcessId::decode(r)?,
            b: ProcessId::decode(r)?,
        })
    }
}

impl WireCodec for MonitorProcess {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.observer.encode(w)?;
        self.target.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            observer: ProcessId::decode(r)?,
            target: ProcessId::decode(r)?,
        })
    }
}

impl WireCodec for DefineRestartScopeBuf {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        let count = self.count as usize;
        if count > MAX_SCOPE_MEMBERS {
            return Err(WireError::CountExceedsMax {
                count: self.count,
                max: u32::try_from(MAX_SCOPE_MEMBERS).unwrap_or(u32::MAX),
            });
        }
        w.write_u32(self.count)?;
        for slot in &self.members[..count] {
            let pid = slot.ok_or(WireError::ZeroSentinelForbidden)?;
            pid.encode(w)?;
        }
        w.write_u64(self.scope_id)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let count = r.read_count(MAX_SCOPE_MEMBERS)?;
        let mut members = [None; MAX_SCOPE_MEMBERS];
        for slot in members.iter_mut().take(count as usize) {
            *slot = Some(ProcessId::decode(r)?);
        }
        let scope_id = r.read_u64()?;
        Ok(Self {
            members,
            count,
            scope_id,
        })
    }
}

impl WireCodec for TopologyRequest {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match self {
            TopologyRequest::LinkProcesses(v) => {
                w.write_u32(0)?;
                v.encode(w)
            }
            TopologyRequest::MonitorProcess(v) => {
                w.write_u32(1)?;
                v.encode(w)
            }
            TopologyRequest::DefineRestartScope(v) => {
                w.write_u32(2)?;
                v.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(TopologyRequest::LinkProcesses(LinkProcesses::decode(r)?)),
            1 => Ok(TopologyRequest::MonitorProcess(MonitorProcess::decode(r)?)),
            2 => Ok(TopologyRequest::DefineRestartScope(
                DefineRestartScopeBuf::decode(r)?,
            )),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

// ── Manifest & Berth types (`feature = "manifest"`) ──

#[cfg(feature = "manifest")]
mod manifest_codecs {
    use super::{
        BerthCommand, BerthEvent, BerthParseReq, CapSlot, Epoch, ImageParsed, MAX_CSPACE_SLOTS,
        MAX_RELOCATIONS, MAX_SEGMENTS, ManifestBuf, ParseError, ParseFailed, ParseImage, ProcessId,
        ProgramAbi, Relocation, RelocationKind, Segment, SegmentPerms, StackRequest, TlsTemplate,
        WireCodec, WireError, WireReader, WireWriter,
    };

    impl_u32_enum_codec!(SegmentPerms, RelocationKind, ParseError);

    impl WireCodec for Segment {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            w.write_u64(self.virt_addr)?;
            w.write_u64(self.file_size)?;
            w.write_u64(self.mem_size)?;
            w.write_u64(self.source_offset)?;
            self.perms.encode(w)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self {
                virt_addr: r.read_u64()?,
                file_size: r.read_u64()?,
                mem_size: r.read_u64()?,
                source_offset: r.read_u64()?,
                perms: SegmentPerms::decode(r)?,
            })
        }
    }

    impl WireCodec for StackRequest {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            w.write_u64(self.size)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self { size: r.read_u64()? })
        }
    }

    impl WireCodec for TlsTemplate {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            w.write_u64(self.source_offset)?;
            w.write_u64(self.file_size)?;
            w.write_u64(self.mem_size)?;
            w.write_u64(self.align)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self {
                source_offset: r.read_u64()?,
                file_size: r.read_u64()?,
                mem_size: r.read_u64()?,
                align: r.read_u64()?,
            })
        }
    }

    impl WireCodec for Relocation {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            w.write_u64(self.at_virt_addr)?;
            self.kind.encode(w)?;
            w.write_i64(self.addend)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self {
                at_virt_addr: r.read_u64()?,
                kind: RelocationKind::decode(r)?,
                addend: r.read_i64()?,
            })
        }
    }

    impl WireCodec for ManifestBuf {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            self.pid.encode(w)?;
            self.epoch.encode(w)?;
            self.abi.encode(w)?;
            w.write_u64(self.entry_point)?;
            w.write_u64(self.load_bias)?;
            w.write_bounded_slice(&self.segments, self.segment_count, MAX_SEGMENTS)?;
            w.write_bounded_slice(&self.relocations, self.relocation_count, MAX_RELOCATIONS)?;
            w.write_bounded_slice(
                &self.cspace_layout,
                self.cspace_slot_count,
                MAX_CSPACE_SLOTS,
            )?;
            self.stack.encode(w)?;
            w.write_option(&self.tls)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            let pid = ProcessId::decode(r)?;
            let epoch = Epoch::decode(r)?;
            let abi = ProgramAbi::decode(r)?;
            let entry_point = r.read_u64()?;
            let mut out = Self::new(pid, epoch, abi, entry_point);
            out.load_bias = r.read_u64()?;
            out.segment_count = r.read_bounded_array(&mut out.segments)?;
            out.relocation_count = r.read_bounded_array(&mut out.relocations)?;
            out.cspace_slot_count = r.read_bounded_array(&mut out.cspace_layout)?;
            out.stack = StackRequest::decode(r)?;
            out.tls = r.read_option()?;
            Ok(out)
        }
    }

    impl WireCodec for BerthParseReq {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            self.pid.encode(w)?;
            self.epoch.encode(w)?;
            self.img_cap_slot.encode(w)?;
            w.write_u32(self.reply_ep_slot)?;
            w.write_u32(self.flags)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self {
                pid: ProcessId::decode(r)?,
                epoch: Epoch::decode(r)?,
                img_cap_slot: CapSlot::decode(r)?,
                reply_ep_slot: r.read_u32()?,
                flags: r.read_u32()?,
            })
        }
    }

    impl WireCodec for ParseImage {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            self.pid.encode(w)?;
            self.epoch.encode(w)?;
            self.img_cap_slot.encode(w)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self {
                pid: ProcessId::decode(r)?,
                epoch: Epoch::decode(r)?,
                img_cap_slot: CapSlot::decode(r)?,
            })
        }
    }

    impl WireCodec for BerthCommand {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            match self {
                BerthCommand::ParseImage(cmd) => {
                    w.write_u32(0)?;
                    cmd.encode(w)
                }
            }
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            match r.read_u32()? {
                0 => Ok(BerthCommand::ParseImage(ParseImage::decode(r)?)),
                other => Err(WireError::InvalidDiscriminant(other)),
            }
        }
    }

    impl WireCodec for ImageParsed {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            self.pid.encode(w)?;
            self.epoch.encode(w)?;
            self.manifest.encode(w)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self {
                pid: ProcessId::decode(r)?,
                epoch: Epoch::decode(r)?,
                manifest: ManifestBuf::decode(r)?,
            })
        }
    }

    impl WireCodec for ParseFailed {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            self.pid.encode(w)?;
            self.epoch.encode(w)?;
            self.reason.encode(w)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self {
                pid: ProcessId::decode(r)?,
                epoch: Epoch::decode(r)?,
                reason: ParseError::decode(r)?,
            })
        }
    }

    impl WireCodec for BerthEvent {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            match self {
                BerthEvent::ImageParsed(ev) => {
                    w.write_u32(0)?;
                    ev.encode(w)
                }
                BerthEvent::ParseFailed(ev) => {
                    w.write_u32(1)?;
                    ev.encode(w)
                }
            }
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            match r.read_u32()? {
                0 => Ok(BerthEvent::ImageParsed(ImageParsed::decode(r)?)),
                1 => Ok(BerthEvent::ParseFailed(ParseFailed::decode(r)?)),
                other => Err(WireError::InvalidDiscriminant(other)),
            }
        }
    }
}

// ── Kernel command types (`feature = "kernel-cmd"`) ──

#[cfg(feature = "kernel-cmd")]
mod kernel_cmd_codecs {
    use super::{
        ActivateProcess, CapSlot, ConstructAddressSpaceCmd, CreateProcessCmd, DestroyProcess,
        DomainId, DomainPolicy, Epoch, KernelCommand, MAX_SLOT_MUTATIONS, ManageDomainCmd,
        ManageDomainOp, ManifestBuf, ProcessId, RebindCapabilitiesCmd, RehydrationSliceRef,
        ResourceBudget, SlotMutation, SuspendProcess, WireCodec, WireError, WireReader, WireWriter,
    };

    impl WireCodec for RehydrationSliceRef {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            w.write_u64(self.ptr)?;
            w.write_u32(self.len)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self {
                ptr: r.read_u64()?,
                len: r.read_u32()?,
            })
        }
    }

    impl WireCodec for CreateProcessCmd {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            self.pid.encode(w)?;
            self.epoch.encode(w)?;
            self.domain.encode(w)?;
            w.write_u8(self.priority)?;
            w.write_bounded_slice(
                &self.initial_mutations,
                self.initial_mutation_count,
                MAX_SLOT_MUTATIONS,
            )
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            let pid = ProcessId::decode(r)?;
            let epoch = Epoch::decode(r)?;
            let domain = DomainId::decode(r)?;
            let priority = r.read_u8()?;
            let mut initial_mutations = [SlotMutation::EMPTY; MAX_SLOT_MUTATIONS];
            let initial_mutation_count = r.read_bounded_array(&mut initial_mutations)?;
            Ok(Self {
                pid,
                epoch,
                domain,
                priority,
                initial_mutation_count,
                initial_mutations,
            })
        }
    }

    impl WireCodec for ConstructAddressSpaceCmd {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            self.pid.encode(w)?;
            self.epoch.encode(w)?;
            self.source_image_slot.encode(w)?;
            w.write_u64(self.synth_va_base)?;
            self.manifest.encode(w)?;
            self.budget.encode(w)?;
            w.write_bounded_slice(
                &self.install_mutations,
                self.mutation_count,
                MAX_SLOT_MUTATIONS,
            )?;
            w.write_option(&self.rehydrate_frame)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            let pid = ProcessId::decode(r)?;
            let epoch = Epoch::decode(r)?;
            let source_image_slot = CapSlot::decode(r)?;
            let synth_va_base = r.read_u64()?;
            let manifest = ManifestBuf::decode(r)?;
            let budget = ResourceBudget::decode(r)?;
            let mut install_mutations = [SlotMutation::EMPTY; MAX_SLOT_MUTATIONS];
            let mutation_count = r.read_bounded_array(&mut install_mutations)?;
            let rehydrate_frame = r.read_option()?;
            Ok(Self {
                pid,
                epoch,
                source_image_slot,
                synth_va_base,
                manifest,
                budget,
                mutation_count,
                install_mutations,
                rehydrate_frame,
            })
        }
    }

    impl WireCodec for ActivateProcess {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            self.pid.encode(w)?;
            self.epoch.encode(w)?;
            w.write_option(&self.entry_endpoint)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self {
                pid: ProcessId::decode(r)?,
                epoch: Epoch::decode(r)?,
                entry_endpoint: r.read_option()?,
            })
        }
    }

    impl WireCodec for SuspendProcess {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            self.pid.encode(w)?;
            self.epoch.encode(w)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self {
                pid: ProcessId::decode(r)?,
                epoch: Epoch::decode(r)?,
            })
        }
    }

    impl WireCodec for DestroyProcess {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            self.pid.encode(w)?;
            self.epoch.encode(w)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self {
                pid: ProcessId::decode(r)?,
                epoch: Epoch::decode(r)?,
            })
        }
    }

    impl WireCodec for RebindCapabilitiesCmd {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            self.pid.encode(w)?;
            self.epoch.encode(w)?;
            w.write_bounded_slice(&self.mutations, self.mutation_count, MAX_SLOT_MUTATIONS)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            let pid = ProcessId::decode(r)?;
            let epoch = Epoch::decode(r)?;
            let mut mutations = [SlotMutation::EMPTY; MAX_SLOT_MUTATIONS];
            let mutation_count = r.read_bounded_array(&mut mutations)?;
            Ok(Self {
                pid,
                epoch,
                mutation_count,
                mutations,
            })
        }
    }

    impl WireCodec for ManageDomainOp {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            match *self {
                Self::Register { domain, policy } => {
                    w.write_u32(0)?;
                    domain.encode(w)?;
                    policy.encode(w)
                }
                Self::Derive {
                    domain,
                    parent,
                    parent_epoch,
                    policy,
                } => {
                    w.write_u32(1)?;
                    domain.encode(w)?;
                    parent.encode(w)?;
                    parent_epoch.encode(w)?;
                    policy.encode(w)
                }
                Self::Revoke {
                    domain,
                    expected_epoch,
                } => {
                    w.write_u32(2)?;
                    domain.encode(w)?;
                    expected_epoch.encode(w)
                }
            }
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            match r.read_u32()? {
                0 => Ok(Self::Register {
                    domain: DomainId::decode(r)?,
                    policy: DomainPolicy::decode(r)?,
                }),
                1 => Ok(Self::Derive {
                    domain: DomainId::decode(r)?,
                    parent: DomainId::decode(r)?,
                    parent_epoch: Epoch::decode(r)?,
                    policy: DomainPolicy::decode(r)?,
                }),
                2 => Ok(Self::Revoke {
                    domain: DomainId::decode(r)?,
                    expected_epoch: Epoch::decode(r)?,
                }),
                other => Err(WireError::InvalidDiscriminant(other)),
            }
        }
    }

    impl WireCodec for ManageDomainCmd {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            self.op.encode(w)
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            Ok(Self {
                op: ManageDomainOp::decode(r)?,
            })
        }
    }

    impl WireCodec for KernelCommand {
        fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
            match self {
                KernelCommand::CreateProcess(c) => {
                    w.write_u32(0)?;
                    c.encode(w)
                }
                KernelCommand::ConstructAddressSpace(c) => {
                    w.write_u32(1)?;
                    c.encode(w)
                }
                KernelCommand::ActivateProcess(c) => {
                    w.write_u32(2)?;
                    c.encode(w)
                }
                KernelCommand::SuspendProcess(c) => {
                    w.write_u32(3)?;
                    c.encode(w)
                }
                KernelCommand::DestroyProcess(c) => {
                    w.write_u32(4)?;
                    c.encode(w)
                }
                KernelCommand::RebindCapabilities(c) => {
                    w.write_u32(5)?;
                    c.encode(w)
                }
                KernelCommand::ManageDomain(c) => {
                    w.write_u32(6)?;
                    c.encode(w)
                }
            }
        }

        fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
            match r.read_u32()? {
                0 => Ok(KernelCommand::CreateProcess(CreateProcessCmd::decode(r)?)),
                1 => Ok(KernelCommand::ConstructAddressSpace(
                    ConstructAddressSpaceCmd::decode(r)?,
                )),
                2 => Ok(KernelCommand::ActivateProcess(ActivateProcess::decode(r)?)),
                3 => Ok(KernelCommand::SuspendProcess(SuspendProcess::decode(r)?)),
                4 => Ok(KernelCommand::DestroyProcess(DestroyProcess::decode(r)?)),
                5 => Ok(KernelCommand::RebindCapabilities(
                    RebindCapabilitiesCmd::decode(r)?,
                )),
                6 => Ok(KernelCommand::ManageDomain(ManageDomainCmd::decode(r)?)),
                other => Err(WireError::InvalidDiscriminant(other)),
            }
        }
    }
}
