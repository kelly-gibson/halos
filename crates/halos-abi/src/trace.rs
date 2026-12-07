//! Shared HTrace observability capability ABI types (`TraceClass`, `TraceScope`,
//! `TraceScopeCeiling`) and shared `u8` capability bitflags macro
//! (`HTRACE-SPEC-v0_6_0.md §3.1`, `SENTINEL-SPEC-v0_6_0.md §3.3`).

use crate::types::{DomainId, ProcessId};
use crate::wire::{WireCodec, WireError, WireReader, WireWriter};

/// Generate the standard `const fn` bitflags helper methods (`bits`, `from_bits`,
/// `from_bits_truncate`, `contains`, `is_subset_of`, `union`, `intersection`,
/// `difference`, `is_empty`) for a `#[repr(transparent)] struct T(pub u8)` that
/// defines `pub const ALL: Self`.
#[doc(hidden)]
#[macro_export]
macro_rules! impl_u8_bitflags {
    ($ty:ty) => {
        impl $ty {
            /// Returns the raw underlying `u8` bitmask.
            #[inline]
            pub const fn bits(self) -> u8 {
                self.0
            }

            /// Construct from a raw `u8` bitmask, rejecting any undefined bits outside [`Self::ALL`].
            #[inline]
            pub const fn from_bits(bits: u8) -> Option<Self> {
                if (bits & Self::ALL.0) != bits {
                    None
                } else {
                    Some(Self(bits))
                }
            }

            /// Construct from a raw `u8` bitmask, truncating any undefined bits.
            #[inline]
            pub const fn from_bits_truncate(bits: u8) -> Self {
                Self(bits & Self::ALL.0)
            }

            /// Returns `true` if every flag bit in `other` is set in `self`.
            #[inline]
            pub const fn contains(self, other: Self) -> bool {
                (self.0 & other.0) == other.0
            }

            /// Returns `true` if `self` is a subset of `grant` (monotonic attenuation check).
            #[inline]
            pub const fn is_subset_of(self, grant: Self) -> bool {
                grant.contains(self)
            }

            /// Bitwise union of two rights sets.
            #[inline]
            pub const fn union(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }

            /// Bitwise intersection of two rights sets.
            #[inline]
            pub const fn intersection(self, other: Self) -> Self {
                Self(self.0 & other.0)
            }

            /// Bitwise set difference (`self \ other`).
            #[inline]
            pub const fn difference(self, other: Self) -> Self {
                Self(self.0 & !other.0)
            }

            /// Returns `true` if no rights bits are set.
            #[inline]
            pub const fn is_empty(self) -> bool {
                self.0 == 0
            }
        }
    };
}

/// Hand-rolled `const fn` capability rights bitflags for HTrace observability
/// (`READ_RING`, `CONFIGURE`; `HTRACE-SPEC-v0_6_0.md §4`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct TraceClass(pub u8);

impl TraceClass {
    /// Empty HTrace rights set (authorises nothing).
    pub const NONE: Self = Self(0);
    /// Drain scope-confined `ProbeEvent` records from the session's per-CPU trace rings.
    pub const READ_RING: Self = Self(1 << 0);
    /// Enable/disable providers on this session's `provider_mask`.
    pub const CONFIGURE: Self = Self(1 << 1);
    /// All defined HTrace capability rights (`READ_RING | CONFIGURE`).
    pub const ALL: Self = Self(0x03);
}

impl_u8_bitflags!(TraceClass);

/// Maximum HTrace observation scope ceiling permitted for a failure domain
/// (`SENTINEL-SPEC-v0_6_0.md §3.3`, `HTRACE-SPEC-v0_6_0.md §4.1`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub enum TraceScopeCeiling {
    #[default]
    None = 0,
    OwnDomain = 1,
    System = 2,
}

impl TraceScopeCeiling {
    /// Decode a raw `u8` discriminant into a [`TraceScopeCeiling`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::None),
            1 => Some(Self::OwnDomain),
            2 => Some(Self::System),
            _ => None,
        }
    }

    /// Returns `true` if `self` does not exceed `parent`.
    #[inline]
    pub const fn is_subset_of(self, parent: Self) -> bool {
        (self as u8) <= (parent as u8)
    }
}

/// Confinement scope carried inside a `KernelCap::Trace` (`OwnedTraceSession`)
/// (`HTRACE-SPEC-v0_6_0.md §3.1`).
///
/// Sentinel `0` targets are structurally unrepresentable because `ProcessId`
/// and `DomainId` wrap `NonZeroU64`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum TraceScope {
    /// System-wide visibility across all processes, domains, and hardware IRQ/IOMMU events.
    System,
    /// Strictly confined to events where `event.pid == Some(target_pid)`.
    Process(ProcessId),
    /// Strictly confined to events where `event.domain == Some(target_domain)`.
    Domain(DomainId),
}

impl TraceScope {
    /// Returns `true` iff an event attributed to `(pid, domain)` is visible under this scope.
    ///
    /// Kernel-unscoped hardware events (`pid == None` / `domain == None`) match
    /// exclusively under [`TraceScope::System`].
    #[inline]
    pub const fn matches(self, pid: Option<ProcessId>, domain: Option<DomainId>) -> bool {
        match self {
            Self::System => true,
            Self::Process(target) => match pid {
                Some(p) => p.get() == target.get(),
                None => false,
            },
            Self::Domain(target) => match domain {
                Some(d) => d.get() == target.get(),
                None => false,
            },
        }
    }
}

// ── WireCodec implementations ──

impl WireCodec for TraceClass {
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

impl WireCodec for TraceScopeCeiling {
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

impl WireCodec for TraceScope {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::System => w.write_u32(0),
            Self::Process(pid) => {
                w.write_u32(1)?;
                pid.encode(w)
            }
            Self::Domain(dom) => {
                w.write_u32(2)?;
                dom.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Self::System),
            1 => Ok(Self::Process(ProcessId::decode(r)?)),
            2 => Ok(Self::Domain(DomainId::decode(r)?)),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}
