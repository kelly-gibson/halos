//! Canonical fixed-record, zero-allocation wire codec (SENTINEL-SPEC v0.5.0 §5.6.1).
//!
//! Normative encoding rules:
//! - All integers and `#[repr(transparent)]` newtypes are encoded **little-endian**.
//! - Composite structs are encoded field-by-field in declaration order with **no padding**.
//! - Bounded slices / fixed-capacity inline arrays are encoded as a `u32` count
//!   (validated `<= MAX`) followed by exactly `count` encoded elements.
//! - Enums are encoded as a `u32` discriminant followed by the variant payload.
//! - `Option<T>` is encoded as a `u8` tag (`0` = `None`, `1` = `Some`, rejecting
//!   any other byte) followed by the encoded `T` when present.

use crate::event::{
    DefineRestartScopeBuf, EdgeKind, FaultKind, FaultNotification, KernelEvent, LifecycleState,
    LinkProcesses, MAX_SCOPE_MEMBERS, MonitorProcess, PlacementHint, ProcessExit, ProposeRestart,
    ProposeTeardown, ResourceBudget, SentinelFaultEvent, StartProgram, TopologyRequest,
};
use crate::memory::{HandleKind, Protection, RegionAttrs, StartHandle, StartRecord};
use crate::syscall::{MAX_TRACE_ARGS, TraceLevel, TraceRecord};
use crate::types::{
    CapSlot, Capability, DomainId, EndpointId, Epoch, GroupId, MAX_START_HANDLES, PhysFrame,
    ProcessId, RegionId,
};

#[cfg(feature = "privileged")]
use crate::privileged::{
    ActivateProcess, BerthCommand, BerthEvent, ConstructAddressSpace, CreateProcess,
    DestroyProcess, ImageParsed, KernelCommand, MAX_INSTALL_CAPS, MAX_INSTALL_ENDPOINTS,
    MAX_RELOCATIONS, MAX_SEGMENTS, ManifestBuf, ParseError, ParseFailed, ParseImage, ProgramAbi,
    RebindCapabilities, Relocation, RelocationKind, RuneMode, Segment, SegmentPerms, StackRequest,
    SuspendProcess, TlsTemplate,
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
    /// `Option<T>` tag byte was neither `0` (`None`) nor `1` (`Some`).
    InvalidOptionTag(u8),
    /// Bounded count exceeded the type's normative maximum capacity.
    CountExceedsMax { count: u32, max: u32 },
    /// Input contained unexpected trailing bytes when exact decoding was requested.
    TrailingBytes(usize),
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

    /// Number of bytes written so far.
    #[inline]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    /// Remaining writable capacity in bytes.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Slice of all bytes written so far.
    #[inline]
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    /// Write a raw byte slice.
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

    /// Encode an `Option<T>` as a `u8` tag (`0` = `None`, `1` = `Some`)
    /// followed by the encoded payload when present (SENTINEL §5.6.1).
    pub fn write_option<T: WireCodec>(&mut self, opt: &Option<T>) -> Result<(), WireError> {
        match opt {
            None => self.write_u8(0),
            Some(val) => {
                self.write_u8(1)?;
                val.encode(self)
            }
        }
    }

    /// Encode a bounded slice as a `u32` count (validated `<= max`) followed by
    /// `count` encoded elements (SENTINEL §5.6.1).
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
                max: max as u32,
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
    /// Create a reader over `buf` starting at offset `0`.
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Number of bytes consumed so far.
    #[inline]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    /// Number of unread bytes remaining.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Returns `true` if all input bytes have been consumed.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    /// Read a fixed-size array of `N` bytes.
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

    /// Decode an `Option<T>`, rejecting any tag byte other than `0` or `1`
    /// (SENTINEL §5.6.1).
    pub fn read_option<T: WireCodec>(&mut self) -> Result<Option<T>, WireError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(self)?)),
            other => Err(WireError::InvalidOptionTag(other)),
        }
    }

    /// Read a `u32` bounded slice count, rejecting any `count > max`
    /// (SENTINEL §5.6.1).
    #[inline]
    pub fn read_count(&mut self, max: usize) -> Result<u32, WireError> {
        let count = self.read_u32()?;
        if (count as usize) > max {
            return Err(WireError::CountExceedsMax {
                count,
                max: max as u32,
            });
        }
        Ok(count)
    }

    /// Read a bounded slice into a caller-provided fixed-capacity array `dst`,
    /// returning the validated element count.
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

/// Canonical fixed-record wire serialization trait (SENTINEL §5.6.1).
pub trait WireCodec: Sized {
    /// Encode `self` into `w`.
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError>;

    /// Decode `Self` from `r`.
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError>;

    /// Convenience helper: encode `self` into `buf`, returning bytes written.
    fn encode_to_slice(&self, buf: &mut [u8]) -> Result<usize, WireError> {
        let mut w = WireWriter::new(buf);
        self.encode(&mut w)?;
        Ok(w.pos())
    }

    /// Convenience helper: decode `Self` from `buf`, returning `(value, bytes_read)`.
    fn decode_from_slice(buf: &[u8]) -> Result<(Self, usize), WireError> {
        let mut r = WireReader::new(buf);
        let val = Self::decode(&mut r)?;
        Ok((val, r.pos()))
    }

    /// Convenience helper: decode `Self` from `buf`, failing if any trailing
    /// bytes remain unconsumed.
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

impl WireCodec for u8 {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u8(*self)
    }
    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        r.read_u8()
    }
}

impl WireCodec for u16 {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u16(*self)
    }
    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        r.read_u16()
    }
}

impl WireCodec for u32 {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self)
    }
    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        r.read_u32()
    }
}

impl WireCodec for i32 {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_i32(*self)
    }
    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        r.read_i32()
    }
}

impl WireCodec for u64 {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(*self)
    }
    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        r.read_u64()
    }
}

impl WireCodec for i64 {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_i64(*self)
    }
    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        r.read_i64()
    }
}

impl WireCodec for u128 {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u128(*self)
    }
    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        r.read_u128()
    }
}

// ── Transparent ABI newtypes ──

macro_rules! impl_transparent_codec {
    ($ty:ty, $inner:ty) => {
        impl WireCodec for $ty {
            #[inline]
            fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
                self.0.encode(w)
            }
            #[inline]
            fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
                Ok(Self(<$inner>::decode(r)?))
            }
        }
    };
}

impl_transparent_codec!(Epoch, u64);
impl_transparent_codec!(ProcessId, u64);
impl_transparent_codec!(Capability, u128);
impl_transparent_codec!(EndpointId, u64);
impl_transparent_codec!(RegionId, u64);
impl_transparent_codec!(CapSlot, u32);
impl_transparent_codec!(PhysFrame, u64);
impl_transparent_codec!(DomainId, u64);
impl_transparent_codec!(GroupId, u64);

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
        Ok(RegionAttrs::from_bits_truncate(bits))
    }
}

impl WireCodec for HandleKind {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        HandleKind::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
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
        let count = self.handle_count as usize;
        if count > MAX_START_HANDLES {
            return Err(WireError::CountExceedsMax {
                count: u32::from(self.handle_count),
                max: MAX_START_HANDLES as u32,
            });
        }
        w.write_u32(self.magic)?;
        w.write_u16(self.version)?;
        w.write_u16(self.handle_count)?;
        w.write_u64(self.heap_start)?;
        w.write_u64(self.heap_len)?;
        for handle in &self.handles[..count] {
            handle.encode(w)?;
        }
        Ok(())
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let magic = r.read_u32()?;
        let version = r.read_u16()?;
        let handle_count = r.read_u16()?;
        if (handle_count as usize) > MAX_START_HANDLES {
            return Err(WireError::CountExceedsMax {
                count: u32::from(handle_count),
                max: MAX_START_HANDLES as u32,
            });
        }
        let heap_start = r.read_u64()?;
        let heap_len = r.read_u64()?;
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
            handles,
        })
    }
}

// ── Syscall / Trace types ──

impl WireCodec for TraceLevel {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        TraceLevel::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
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

// ── Event & Logic ↔ Core types ──

impl WireCodec for LifecycleState {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        LifecycleState::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

impl WireCodec for EdgeKind {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        EdgeKind::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

impl WireCodec for FaultKind {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        FaultKind::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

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
        self.core_epoch.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            fault: FaultKind::decode(r)?,
            core_epoch: Epoch::decode(r)?,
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
        w.write_u32(self.max_regions)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            arena_bytes: r.read_u64()?,
            stack_bytes: r.read_u64()?,
            max_regions: r.read_u32()?,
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
        self.image.encode(w)?;
        self.budget.encode(w)?;
        self.placement.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            image: Capability::decode(r)?,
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
        w.write_bounded_slice(&self.members, self.count, MAX_SCOPE_MEMBERS)?;
        w.write_u64(self.scope_id)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let mut members = [ProcessId(0); MAX_SCOPE_MEMBERS];
        let count = r.read_bounded_array(&mut members)?;
        let scope_id = r.read_u64()?;
        Ok(Self {
            members,
            count,
            scope_id,
        })
    }
}

impl WireCodec for ProposeRestart {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.target.encode(w)?;
        w.write_u32(self.reason_hint)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            target: ProcessId::decode(r)?,
            reason_hint: r.read_u32()?,
        })
    }
}

impl WireCodec for ProposeTeardown {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.target.encode(w)?;
        w.write_u32(self.reason_hint)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            target: ProcessId::decode(r)?,
            reason_hint: r.read_u32()?,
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
            TopologyRequest::ProposeRestart(v) => {
                w.write_u32(3)?;
                v.encode(w)
            }
            TopologyRequest::ProposeTeardown(v) => {
                w.write_u32(4)?;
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
            3 => Ok(TopologyRequest::ProposeRestart(ProposeRestart::decode(r)?)),
            4 => Ok(TopologyRequest::ProposeTeardown(ProposeTeardown::decode(
                r,
            )?)),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

// ── Privileged types (SENTINEL §5.3–§5.4, §5.6.1) ──

#[cfg(feature = "privileged")]
impl WireCodec for RuneMode {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            RuneMode::Stackless {
                root_frame_size,
                initial_state,
            } => {
                w.write_u32(0)?;
                w.write_u32(root_frame_size)?;
                w.write_u32(initial_state)
            }
            RuneMode::Stackful => w.write_u32(1),
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(RuneMode::Stackless {
                root_frame_size: r.read_u32()?,
                initial_state: r.read_u32()?,
            }),
            1 => Ok(RuneMode::Stackful),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

#[cfg(feature = "privileged")]
impl WireCodec for ProgramAbi {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            ProgramAbi::HalosNative {
                root_frame_size,
                initial_state,
            } => {
                w.write_u32(0)?;
                w.write_u32(root_frame_size)?;
                w.write_u32(initial_state)
            }
            ProgramAbi::HalosRune(mode) => {
                w.write_u32(1)?;
                mode.encode(w)
            }
            ProgramAbi::SystemVAmd64 => w.write_u32(2),
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(ProgramAbi::HalosNative {
                root_frame_size: r.read_u32()?,
                initial_state: r.read_u32()?,
            }),
            1 => Ok(ProgramAbi::HalosRune(RuneMode::decode(r)?)),
            2 => Ok(ProgramAbi::SystemVAmd64),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

#[cfg(feature = "privileged")]
impl WireCodec for SegmentPerms {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        SegmentPerms::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

#[cfg(feature = "privileged")]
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

#[cfg(feature = "privileged")]
impl WireCodec for StackRequest {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.size)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self { size: r.read_u64()? })
    }
}

#[cfg(feature = "privileged")]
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

#[cfg(feature = "privileged")]
impl WireCodec for RelocationKind {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        RelocationKind::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

#[cfg(feature = "privileged")]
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

#[cfg(feature = "privileged")]
impl WireCodec for ManifestBuf {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.pid.encode(w)?;
        self.epoch.encode(w)?;
        self.abi.encode(w)?;
        w.write_u64(self.entry_point)?;
        w.write_bounded_slice(&self.segments, self.segment_count, MAX_SEGMENTS)?;
        w.write_bounded_slice(&self.relocations, self.relocation_count, MAX_RELOCATIONS)?;
        self.stack.encode(w)?;
        w.write_option(&self.tls)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let pid = ProcessId::decode(r)?;
        let epoch = Epoch::decode(r)?;
        let abi = ProgramAbi::decode(r)?;
        let entry_point = r.read_u64()?;
        let mut segments = [Segment::EMPTY; MAX_SEGMENTS];
        let segment_count = r.read_bounded_array(&mut segments)?;
        let mut relocations = [Relocation::EMPTY; MAX_RELOCATIONS];
        let relocation_count = r.read_bounded_array(&mut relocations)?;
        let stack = StackRequest::decode(r)?;
        let tls = r.read_option()?;
        Ok(Self {
            pid,
            epoch,
            abi,
            entry_point,
            segments,
            segment_count,
            relocations,
            relocation_count,
            stack,
            tls,
        })
    }
}

#[cfg(feature = "privileged")]
impl WireCodec for ParseError {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        ParseError::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

#[cfg(feature = "privileged")]
impl WireCodec for ParseImage {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.pid.encode(w)?;
        self.epoch.encode(w)?;
        self.elf_image.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pid: ProcessId::decode(r)?,
            epoch: Epoch::decode(r)?,
            elf_image: Capability::decode(r)?,
        })
    }
}

#[cfg(feature = "privileged")]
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

#[cfg(feature = "privileged")]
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

#[cfg(feature = "privileged")]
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

#[cfg(feature = "privileged")]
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

#[cfg(feature = "privileged")]
impl WireCodec for CreateProcess {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.pid.encode(w)?;
        self.epoch.encode(w)?;
        w.write_bounded_slice(
            &self.initial_caps,
            self.initial_cap_count,
            MAX_INSTALL_CAPS,
        )
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let pid = ProcessId::decode(r)?;
        let epoch = Epoch::decode(r)?;
        let mut initial_caps = [Capability(0); MAX_INSTALL_CAPS];
        let initial_cap_count = r.read_bounded_array(&mut initial_caps)?;
        Ok(Self {
            pid,
            epoch,
            initial_caps,
            initial_cap_count,
        })
    }
}

#[cfg(feature = "privileged")]
impl WireCodec for ConstructAddressSpace {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.pid.encode(w)?;
        self.epoch.encode(w)?;
        self.manifest.encode(w)?;
        self.budget.encode(w)?;
        w.write_bounded_slice(
            &self.install_caps,
            self.install_cap_count,
            MAX_INSTALL_CAPS,
        )?;
        w.write_bounded_slice(
            &self.ipc_endpoints,
            self.ipc_endpoint_count,
            MAX_INSTALL_ENDPOINTS,
        )
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let pid = ProcessId::decode(r)?;
        let epoch = Epoch::decode(r)?;
        let manifest = ManifestBuf::decode(r)?;
        let budget = ResourceBudget::decode(r)?;
        let mut install_caps = [Capability(0); MAX_INSTALL_CAPS];
        let install_cap_count = r.read_bounded_array(&mut install_caps)?;
        let mut ipc_endpoints = [EndpointId(0); MAX_INSTALL_ENDPOINTS];
        let ipc_endpoint_count = r.read_bounded_array(&mut ipc_endpoints)?;
        Ok(Self {
            pid,
            epoch,
            manifest,
            budget,
            install_caps,
            install_cap_count,
            ipc_endpoints,
            ipc_endpoint_count,
        })
    }
}

#[cfg(feature = "privileged")]
impl WireCodec for ActivateProcess {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.pid.encode(w)?;
        self.epoch.encode(w)?;
        self.entry_endpoint.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pid: ProcessId::decode(r)?,
            epoch: Epoch::decode(r)?,
            entry_endpoint: EndpointId::decode(r)?,
        })
    }
}

#[cfg(feature = "privileged")]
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

#[cfg(feature = "privileged")]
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

#[cfg(feature = "privileged")]
impl WireCodec for RebindCapabilities {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.pid.encode(w)?;
        self.epoch.encode(w)?;
        w.write_bounded_slice(&self.new_caps, self.new_cap_count, MAX_INSTALL_CAPS)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let pid = ProcessId::decode(r)?;
        let epoch = Epoch::decode(r)?;
        let mut new_caps = [Capability(0); MAX_INSTALL_CAPS];
        let new_cap_count = r.read_bounded_array(&mut new_caps)?;
        Ok(Self {
            pid,
            epoch,
            new_caps,
            new_cap_count,
        })
    }
}

#[cfg(feature = "privileged")]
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
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(KernelCommand::CreateProcess(CreateProcess::decode(r)?)),
            1 => Ok(KernelCommand::ConstructAddressSpace(
                ConstructAddressSpace::decode(r)?,
            )),
            2 => Ok(KernelCommand::ActivateProcess(ActivateProcess::decode(r)?)),
            3 => Ok(KernelCommand::SuspendProcess(SuspendProcess::decode(r)?)),
            4 => Ok(KernelCommand::DestroyProcess(DestroyProcess::decode(r)?)),
            5 => Ok(KernelCommand::RebindCapabilities(
                RebindCapabilities::decode(r)?,
            )),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}
