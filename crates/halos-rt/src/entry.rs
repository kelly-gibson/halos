//! `StartRecord` state-0 entry-glue parser (HALOS-MEMORY-SPEC v0.5.0 §7,
//! EXEC-MODEL-SPEC v0.5.0 §4.3).
//!
//! For stackless processes (`HalosNative` and `HalosRune(Stackless)`), the
//! constructor writes a pointer-free [`StartRecord`] at the base of the `HEAP`
//! region below the arena's initial bump cursor. `halos-rt`'s entry glue parses
//! and validates it once at state-0 to extract the initial capability handles
//! and initialize the process's [`ProcessArena`].

use halos_abi::{
    CapSlot, HandleKind, MAX_START_HANDLES, START_RECORD_MAGIC, START_RECORD_VERSION, StartHandle,
    StartRecord, VirtAddr,
};

use crate::arena::ProcessArena;

/// Validation or initialization error produced while parsing a [`StartRecord`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum StartRecordError {
    /// `StartRecord::magic` did not match [`START_RECORD_MAGIC`].
    BadMagic { found: u32 },
    /// `StartRecord::version` did not match [`START_RECORD_VERSION`].
    UnsupportedVersion { found: u16 },
    /// `StartRecord::handle_count` exceeded [`MAX_START_HANDLES`].
    TooManyHandles { count: u16 },
    /// `StartRecord::heap_start` was zero.
    NullHeapStart,
    /// `StartRecord::heap_len` was zero.
    EmptyHeap,
    /// `heap_start + heap_len` overflowed `u64` or could not fit in `usize`.
    HeapRangeOverflow,
    /// Caller-provided backing slice was shorter than `heap_len`.
    BackingTooSmall { expected: usize, actual: usize },
}

/// Validated borrowed view over a constructor-populated [`StartRecord`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ValidatedStartRecord<'a> {
    record: &'a StartRecord,
    heap_start: usize,
    heap_len: usize,
}

/// Validate a [`StartRecord`] according to the HALOS v0.5.0 entry contract.
#[inline]
pub fn parse_start_record(record: &StartRecord) -> Result<ValidatedStartRecord<'_>, StartRecordError> {
    ValidatedStartRecord::parse(record)
}

impl<'a> ValidatedStartRecord<'a> {
    /// Validate `record` and construct a [`ValidatedStartRecord`] view.
    ///
    /// Checks:
    /// - `magic == START_RECORD_MAGIC`
    /// - `version == START_RECORD_VERSION`
    /// - `handle_count as usize <= MAX_START_HANDLES`
    /// - `heap_start != 0`
    /// - `heap_len > 0`
    /// - `heap_start.checked_add(heap_len).is_some()` (in both `u64` and `usize`)
    pub fn parse(record: &'a StartRecord) -> Result<Self, StartRecordError> {
        if record.magic != START_RECORD_MAGIC {
            return Err(StartRecordError::BadMagic {
                found: record.magic,
            });
        }
        if record.version != START_RECORD_VERSION {
            return Err(StartRecordError::UnsupportedVersion {
                found: record.version,
            });
        }
        if (record.handle_count as usize) > MAX_START_HANDLES {
            return Err(StartRecordError::TooManyHandles {
                count: record.handle_count,
            });
        }
        if record.heap_start == 0 {
            return Err(StartRecordError::NullHeapStart);
        }
        if record.heap_len == 0 {
            return Err(StartRecordError::EmptyHeap);
        }
        if record.heap_start.checked_add(record.heap_len).is_none() {
            return Err(StartRecordError::HeapRangeOverflow);
        }
        let heap_start =
            usize::try_from(record.heap_start).map_err(|_| StartRecordError::HeapRangeOverflow)?;
        let heap_len =
            usize::try_from(record.heap_len).map_err(|_| StartRecordError::HeapRangeOverflow)?;
        if heap_start.checked_add(heap_len).is_none() {
            return Err(StartRecordError::HeapRangeOverflow);
        }

        Ok(Self {
            record,
            heap_start,
            heap_len,
        })
    }

    /// Access the underlying validated [`StartRecord`].
    #[inline]
    pub const fn raw(&self) -> &'a StartRecord {
        self.record
    }

    /// Base virtual address of the usable heap range.
    #[inline]
    pub const fn heap_start(&self) -> VirtAddr {
        VirtAddr(self.heap_start)
    }

    /// Usable byte length of the heap range.
    #[inline]
    pub const fn heap_len(&self) -> usize {
        self.heap_len
    }

    /// Exclusive end virtual address (`heap_start + heap_len`).
    #[inline]
    pub const fn heap_end(&self) -> VirtAddr {
        VirtAddr(self.heap_start + self.heap_len)
    }

    /// Active slice of initial handles installed by the constructor.
    #[inline]
    pub fn handles(&self) -> &'a [StartHandle] {
        // Guaranteed in bounds by `parse`.
        &self.record.handles[..self.record.handle_count as usize]
    }

    /// Iterate over all CSpace slots of a given [`HandleKind`].
    #[inline]
    pub fn handles_of_kind(&self, kind: HandleKind) -> impl Iterator<Item = CapSlot> + 'a {
        self.handles()
            .iter()
            .filter(move |h| h.kind == kind)
            .map(|h| CapSlot(h.slot))
    }

    /// Return the first initial IPC endpoint handle, if any.
    #[inline]
    pub fn first_endpoint(&self) -> Option<CapSlot> {
        self.handles_of_kind(HandleKind::Endpoint).next()
    }

    /// Safely initialize a [`ProcessArena`] backed by a caller-owned mutable
    /// slice whose length is at least [`Self::heap_len`].
    ///
    /// Preserves the backing slice's pointer provenance (ADR-0001 Decision 5),
    /// making this helper safe and Miri-clean on host harnesses and unit tests.
    pub fn init_arena_from_slice(
        &self,
        backing: &mut [u8],
    ) -> Result<ProcessArena, StartRecordError> {
        if backing.len() < self.heap_len {
            return Err(StartRecordError::BackingTooSmall {
                expected: self.heap_len,
                actual: backing.len(),
            });
        }
        Ok(ProcessArena::new(backing.as_mut_ptr(), self.heap_len))
    }

    /// Initialize a [`ProcessArena`] over `[base, base + self.heap_len())`.
    ///
    /// # Safety
    /// `base` must point to an exclusively owned, writable memory range of at
    /// least `self.heap_len()` bytes that remains valid for the lifetime of the
    /// returned [`ProcessArena`].
    pub unsafe fn init_arena_from_ptr(
        &self,
        base: *mut u8,
    ) -> Result<ProcessArena, StartRecordError> {
        if base.is_null() {
            return Err(StartRecordError::NullHeapStart);
        }
        let base_addr = base as usize;
        if base_addr.checked_add(self.heap_len).is_none() {
            return Err(StartRecordError::HeapRangeOverflow);
        }
        Ok(ProcessArena::new(base, self.heap_len))
    }

    /// Initialize a [`ProcessArena`] directly at the mapped virtual address
    /// `self.heap_start()` of length `self.heap_len()`.
    ///
    /// # Safety
    /// The virtual address range `[heap_start, heap_start + heap_len)` must be
    /// mapped `ReadWrite` in the current address space, exclusively owned by
    /// this process's arena, and live for the lifetime of the returned
    /// [`ProcessArena`].
    pub unsafe fn init_arena_mapped(&self) -> ProcessArena {
        let base = core::ptr::with_exposed_provenance_mut::<u8>(self.heap_start);
        ProcessArena::new(base, self.heap_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::alloc::Layout;
    use std::vec;
    use std::vec::Vec;

    fn sample_record() -> StartRecord {
        let mut rec = StartRecord::new(0x0000_1000_0000, 1024);
        rec.push_handle(StartHandle {
            slot: 0,
            kind: HandleKind::RegionGrant,
        })
        .unwrap();
        rec.push_handle(StartHandle {
            slot: 3,
            kind: HandleKind::Endpoint,
        })
        .unwrap();
        rec.push_handle(StartHandle {
            slot: 7,
            kind: HandleKind::Endpoint,
        })
        .unwrap();
        rec
    }

    #[test]
    fn valid_start_record_parses_handles_and_inits_arena() {
        let rec = sample_record();
        let parsed = parse_start_record(&rec).expect("valid StartRecord");
        assert_eq!(parsed.heap_start(), VirtAddr(0x0000_1000_0000));
        assert_eq!(parsed.heap_len(), 1024);
        assert_eq!(parsed.heap_end(), VirtAddr(0x0000_1000_0400));
        assert_eq!(parsed.handles().len(), 3);
        assert_eq!(parsed.first_endpoint(), Some(CapSlot(3)));

        let endpoints: Vec<CapSlot> = parsed.handles_of_kind(HandleKind::Endpoint).collect();
        assert_eq!(endpoints, vec![CapSlot(3), CapSlot(7)]);

        let grants: Vec<CapSlot> = parsed.handles_of_kind(HandleKind::RegionGrant).collect();
        assert_eq!(grants, vec![CapSlot(0)]);

        let mut backing = vec![0u8; 2048];
        let arena = parsed
            .init_arena_from_slice(&mut backing)
            .expect("arena from slice");
        assert_eq!(arena.len(), 1024);
        let p = arena.alloc_raw(Layout::from_size_align(64, 16).unwrap());
        assert!(!p.is_null());
        unsafe { core::ptr::write_bytes(p, 0x42, 64) };
        assert_eq!(unsafe { *p }, 0x42);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut rec = sample_record();
        rec.magic = 0xDEAD_BEEF;
        assert_eq!(
            parse_start_record(&rec),
            Err(StartRecordError::BadMagic { found: 0xDEAD_BEEF })
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        let mut rec = sample_record();
        rec.version = START_RECORD_VERSION + 1;
        assert_eq!(
            parse_start_record(&rec),
            Err(StartRecordError::UnsupportedVersion {
                found: START_RECORD_VERSION + 1
            })
        );
    }

    #[test]
    fn rejects_handle_count_overflow() {
        let mut rec = sample_record();
        rec.handle_count = (MAX_START_HANDLES + 1) as u16;
        assert_eq!(
            parse_start_record(&rec),
            Err(StartRecordError::TooManyHandles {
                count: (MAX_START_HANDLES + 1) as u16
            })
        );
    }

    #[test]
    fn rejects_null_heap_start() {
        let rec = StartRecord::new(0, 4096);
        assert_eq!(parse_start_record(&rec), Err(StartRecordError::NullHeapStart));
    }

    #[test]
    fn rejects_empty_heap_len() {
        let rec = StartRecord::new(0x1000, 0);
        assert_eq!(parse_start_record(&rec), Err(StartRecordError::EmptyHeap));
    }

    #[test]
    fn rejects_heap_range_overflow() {
        let rec = StartRecord::new(u64::MAX - 16, 32);
        assert_eq!(
            parse_start_record(&rec),
            Err(StartRecordError::HeapRangeOverflow)
        );
    }

    #[test]
    fn rejects_backing_slice_smaller_than_heap_len() {
        let rec = StartRecord::new(0x1000, 512);
        let parsed = parse_start_record(&rec).unwrap();
        let mut too_small = vec![0u8; 256];
        assert_eq!(
            parsed.init_arena_from_slice(&mut too_small).err(),
            Some(StartRecordError::BackingTooSmall {
                expected: 512,
                actual: 256
            })
        );
    }

    #[test]
    fn init_arena_from_ptr_validates_null_and_overflow() {
        let rec = StartRecord::new(0x1000, 128);
        let parsed = parse_start_record(&rec).unwrap();

        assert_eq!(
            unsafe { parsed.init_arena_from_ptr(core::ptr::null_mut()) }.err(),
            Some(StartRecordError::NullHeapStart)
        );

        let high = core::ptr::without_provenance_mut::<u8>(usize::MAX - 64);
        assert_eq!(
            unsafe { parsed.init_arena_from_ptr(high) }.err(),
            Some(StartRecordError::HeapRangeOverflow)
        );

        let mut backing = vec![0u8; 128];
        let arena = unsafe { parsed.init_arena_from_ptr(backing.as_mut_ptr()) }
            .expect("valid backing ptr");
        assert_eq!(arena.len(), 128);
    }
}
