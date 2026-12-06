//! Shared unprivileged ABI newtypes and system constants.
//!
//! Implements SENTINEL-SPEC v0.5.0 §5.1–§5.2 and HALOS-MEMORY-SPEC v0.5.0
//! §4.1–§4.4, §7.

use crate::syscall::CapPair;

/// Architectural page / physical frame size in bytes (4 KiB).
pub const FRAME_SIZE: usize = 4096;

/// System upper bound on regions in a process's region table (HALOS-MEMORY §4.8).
pub const MAX_REGIONS: usize = 32;

/// System upper bound on inline handles in a stackless [`crate::memory::StartRecord`]
/// (HALOS-MEMORY §7).
pub const MAX_START_HANDLES: usize = 16;

/// System upper bound on CSpace capability slots per process (SENTINEL §4.4, §5.2).
pub const MAX_CSPACE_SLOTS: usize = 64;

/// Magic header identifying a valid [`crate::memory::StartRecord`] ("HALS").
pub const START_RECORD_MAGIC: u32 = 0x4841_4C53;

/// Schema version of [`crate::memory::StartRecord`] for HALOS v0.5.0.
pub const START_RECORD_VERSION: u16 = 1;

/// HALOS ELF `EI_OSABI` identifier (`0x53`, ASCII `'S'` for Sentinel/HALOS),
/// selected outside standard System V (`0x00`), Linux (`0x03`), Solaris (`0x06`),
/// and BSD (`0x09`..`0x0C`) assignments (SENTINEL §5.4).
pub const HALOS_ELF_OSABI: u8 = 0x53;

/// Standard ELF `EI_OSABI` value for System V AMD64 compatibility binaries.
pub const ELFOSABI_SYSV: u8 = 0x00;

/// NUL-terminated owner name in `.note.halos` (`PT_NOTE` / `SHT_NOTE`) records.
pub const HALOS_NOTE_NAME: &[u8] = b"HALOS\0";

/// Note type identifying the HALOS `ProgramAbi` descriptor inside `.note.halos`.
pub const HALOS_NOTE_TYPE_ABI: u32 = 0x4841_0001;

/// Error returned when appending to a fixed-capacity ABI buffer that is full.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CapacityError;

/// Monotonically increasing generation identifier (SENTINEL §5.1).
///
/// Used to reject stale or replayed authority in constant time.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct Epoch(pub u64);

impl Epoch {
    /// Initial generation counter.
    pub const INITIAL: Self = Self(0);

    /// Advance to the next generation, returning `None` on `u64` overflow.
    #[inline]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }

    /// Low 32 bits of the epoch used in constant-time capability validation
    /// (HALOS-MEMORY §6).
    #[inline]
    pub const fn low32(self) -> u32 {
        self.0 as u32
    }
}

/// Kernel-assigned process identifier (SENTINEL §5.1).
///
/// Stable for the lifetime of a process; not reused while live.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct ProcessId(pub u64);

/// Opaque capability token (SENTINEL §5.1).
///
/// User space never interprets capability bits; only the kernel may mint,
/// validate, and revoke tokens.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct Capability(pub u128);

impl Capability {
    /// Split this 128-bit capability into a `(lo, hi)` register pair for the
    /// syscall invocation convention (SENTINEL §5.3.1).
    #[inline]
    pub const fn to_reg_pair(self) -> CapPair {
        CapPair {
            lo: self.0 as u64,
            hi: (self.0 >> 64) as u64,
        }
    }

    /// Reassemble a 128-bit capability from a `(lo, hi)` register pair
    /// (SENTINEL §5.3.1).
    #[inline]
    pub const fn from_reg_pair(pair: CapPair) -> Self {
        Self((pair.lo as u128) | ((pair.hi as u128) << 64))
    }
}

/// IPC endpoint identifier (SENTINEL §5.1).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct EndpointId(pub u64);

/// Memory region identifier within an address space (HALOS-MEMORY §4.4).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct RegionId(pub u64);

/// Opaque index into a process's kernel-held capability space (SENTINEL §4.4, §5.2).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct CapSlot(pub u32);

impl CapSlot {
    /// Returns `true` if this slot index lies within [`MAX_CSPACE_SLOTS`].
    #[inline]
    pub const fn is_valid(self) -> bool {
        (self.0 as usize) < MAX_CSPACE_SLOTS
    }
}

/// Physical frame number (HALOS-MEMORY §4.2).
///
/// Byte address is `self.0 * FRAME_SIZE`.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct PhysFrame(pub u64);

impl PhysFrame {
    /// Compute the physical byte address of this frame, returning `None` on
    /// `u64` overflow.
    #[inline]
    pub const fn checked_byte_addr(self) -> Option<u64> {
        self.0.checked_mul(FRAME_SIZE as u64)
    }

    /// Compute the physical byte address of this frame (`self.0 * FRAME_SIZE`).
    ///
    /// Panics if the multiplication overflows `u64`.
    #[inline]
    pub const fn byte_addr(self) -> u64 {
        match self.checked_byte_addr() {
            Some(addr) => addr,
            None => panic!("PhysFrame::byte_addr overflow"),
        }
    }

    /// Construct a [`PhysFrame`] from a page-aligned physical byte address.
    #[inline]
    pub const fn from_byte_addr(addr: u64) -> Option<Self> {
        let page = FRAME_SIZE as u64;
        if addr.is_multiple_of(page) {
            Some(Self(addr / page))
        } else {
            None
        }
    }
}

/// Platform virtual address newtype (HALOS-MEMORY §4.3).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct VirtAddr(pub usize);

impl VirtAddr {
    /// Returns `true` if this address is aligned to [`FRAME_SIZE`].
    #[inline]
    pub const fn is_page_aligned(self) -> bool {
        self.0.is_multiple_of(FRAME_SIZE)
    }

    /// Returns the raw address as `usize`.
    #[inline]
    pub const fn as_usize(self) -> usize {
        self.0
    }
}

/// Sentinel topology failure-domain identifier (SENTINEL §4.1).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct DomainId(pub u64);

/// Sentinel topology process-group identifier (SENTINEL §4.1).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct GroupId(pub u64);
