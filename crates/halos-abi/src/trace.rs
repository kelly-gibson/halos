//! Shared HTrace observability capability ABI types (`TraceClass`, `TraceScope`)
//! and shared `u8` capability bitflags macro (`HTRACE-SPEC v0.5.0`).

use crate::types::{DomainId, ProcessId};

/// Generate the standard `const fn` bitflags helper methods (`bits`, `from_bits`,
/// `from_bits_truncate`, `contains`, `is_subset_of`, `union`, `intersection`,
/// `difference`, `is_empty`) for a `#[repr(transparent)] struct T(u8)` that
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
                if (bits & !Self::ALL.0) != 0 {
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

/// Bit offset of the 2-bit [`TraceScope`] tag in the 64-bit capability subject field.
pub const TRACE_SCOPE_TAG_SHIFT: u32 = 62;

/// Mask covering the 62-bit payload of an encoded [`TraceScope`] subject.
pub const TRACE_SCOPE_PAYLOAD_MASK: u64 = (1u64 << TRACE_SCOPE_TAG_SHIFT) - 1;

/// Tag discriminant for [`TraceScope::System`] (`0b00`, payload MUST be `0`).
pub const TRACE_SCOPE_TAG_SYSTEM: u64 = 0;

/// Tag discriminant for [`TraceScope::Process`] (`0b01`, payload = non-zero `ProcessId.0`).
pub const TRACE_SCOPE_TAG_PROCESS: u64 = 1;

/// Tag discriminant for [`TraceScope::Domain`] (`0b10`, payload = non-zero `DomainId.0`).
pub const TRACE_SCOPE_TAG_DOMAIN: u64 = 2;

/// Hand-rolled `const fn` capability rights bitflags for HTrace observability
/// (`READ_RING`, `CONFIGURE`).
///
/// Authenticated under a dedicated 4th domain-separated BLAKE3 MAC subkey
/// (`"HALOS-v0.5.0-CAP-MAC-TRACE"`) so trace tokens can never validate as
/// memory, authority, or hardware device I/O tokens.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct TraceClass(u8);

impl TraceClass {
    /// Empty HTrace rights set (authorises nothing).
    pub const NONE: Self = Self(0);
    /// Drain scope-confined `ProbeEvent` records from Ring-0 per-CPU trace rings.
    pub const READ_RING: Self = Self(1 << 0);
    /// Enable/disable Ring-0 static probe providers (additionally requires `TraceScope::System`).
    pub const CONFIGURE: Self = Self(1 << 1);
    /// All defined HTrace capability rights (`READ_RING | CONFIGURE`).
    pub const ALL: Self = Self(0x03);
}

impl_u8_bitflags!(TraceClass);

/// Confinement scope carried inside a `CSpaceKind::Trace` capability token.
///
/// Bijectively encoded into the 64-bit capability `subject` field via top 2-bit tag:
/// - `00`: `System` (low 62 bits MUST be `0`)
/// - `01`: `Process(ProcessId)` (low 62 bits = non-zero `ProcessId.0`)
/// - `10`: `Domain(DomainId)` (low 62 bits = non-zero `DomainId.0`)
/// - `11`: reserved / rejected
///
/// Sentinel `ProcessId(0)` and `DomainId(0)` are rejected across encoding,
/// decoding, and matching so kernel-unscoped events (`pid == 0` / `domain == 0`)
/// can never be matched by a scoped capability.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum TraceScope {
    /// System-wide visibility across all processes and failure domains.
    System,
    /// Strictly confined to events belonging to one non-zero process.
    Process(ProcessId),
    /// Strictly confined to events belonging to one non-zero failure domain.
    Domain(DomainId),
}

impl TraceScope {
    /// Encode this scope into a bijective 64-bit capability subject word,
    /// returning `None` if a `ProcessId` or `DomainId` is sentinel `0` or
    /// exceeds 62 bits.
    #[inline]
    pub const fn checked_to_subject(self) -> Option<u64> {
        match self {
            Self::System => Some(TRACE_SCOPE_TAG_SYSTEM << TRACE_SCOPE_TAG_SHIFT),
            Self::Process(pid) => {
                if pid.0 == 0 || (pid.0 & !TRACE_SCOPE_PAYLOAD_MASK) != 0 {
                    None
                } else {
                    Some((TRACE_SCOPE_TAG_PROCESS << TRACE_SCOPE_TAG_SHIFT) | pid.0)
                }
            }
            Self::Domain(dom) => {
                if dom.0 == 0 || (dom.0 & !TRACE_SCOPE_PAYLOAD_MASK) != 0 {
                    None
                } else {
                    Some((TRACE_SCOPE_TAG_DOMAIN << TRACE_SCOPE_TAG_SHIFT) | dom.0)
                }
            }
        }
    }

    /// Encode this scope into a bijective 64-bit capability subject word.
    ///
    /// Panics if a `ProcessId` or `DomainId` is sentinel `0` or exceeds 62 bits.
    #[inline]
    pub const fn to_subject(self) -> u64 {
        match self.checked_to_subject() {
            Some(raw) => raw,
            None => panic!("TraceScope identifier must be non-zero and fit within 62 bits"),
        }
    }

    /// Decode a 64-bit capability subject word into a [`TraceScope`], rejecting
    /// reserved tags (`0b11`), non-zero `System` payloads, and sentinel-`0`
    /// `Process(0)` / `Domain(0)` payloads.
    #[inline]
    pub const fn from_subject(raw: u64) -> Option<Self> {
        let tag = raw >> TRACE_SCOPE_TAG_SHIFT;
        let payload = raw & TRACE_SCOPE_PAYLOAD_MASK;
        match tag {
            TRACE_SCOPE_TAG_SYSTEM => {
                if payload == 0 {
                    Some(Self::System)
                } else {
                    None
                }
            }
            TRACE_SCOPE_TAG_PROCESS => {
                if payload == 0 {
                    None
                } else {
                    Some(Self::Process(ProcessId(payload)))
                }
            }
            TRACE_SCOPE_TAG_DOMAIN => {
                if payload == 0 {
                    None
                } else {
                    Some(Self::Domain(DomainId(payload)))
                }
            }
            _ => None,
        }
    }

    /// Returns `true` iff an event attributed to `(pid, domain)` is visible under this scope.
    ///
    /// Guards against sentinel `0` targets so `Process(0)` / `Domain(0)` never match.
    #[inline]
    pub const fn matches(self, pid: ProcessId, domain: DomainId) -> bool {
        match self {
            Self::System => true,
            Self::Process(target) => target.0 != 0 && pid.0 == target.0,
            Self::Domain(target) => target.0 != 0 && domain.0 == target.0,
        }
    }
}
