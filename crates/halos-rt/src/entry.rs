//! `StartRecord` v2 state-0 entry-glue parser (`HALOS-MEMORY-SPEC v0.6.0 §6.3`,
//! `EXEC-MODEL-SPEC v0.6.0 §4.3`).
//!
//! For stackless processes (`HalosNative` and `HalosRune(Stackless)`), the
//! constructor writes a pointer-free [`StartRecord`] (v2, 288 bytes; `QA-026`) at the
//! base of the `HEAP` region below the arena's initial bump cursor. `halos-rt`
//! parses and validates it once at state-0 to extract initial capability slots
//! (`HandleKind` `0..=8`), optional `rehydrated_from_epoch`, and initialize the
//! process's [`ProcessArena`].

use halos_abi::{
    CapSlot, Epoch, HandleKind, MAX_START_HANDLES, START_RECORD_MAGIC, START_RECORD_VERSION,
    StartHandle, StartRecord, VirtAddr,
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

/// Validated borrowed view over a constructor-populated [`StartRecord`] v2.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ValidatedStartRecord<'a> {
    record: &'a StartRecord,
    heap_start: usize,
    heap_len: usize,
}

/// Validate a [`StartRecord`] according to the HALOS v0.6.0 entry contract.
#[inline]
pub fn parse_start_record(record: &StartRecord) -> Result<ValidatedStartRecord<'_>, StartRecordError> {
    ValidatedStartRecord::parse(record)
}

impl<'a> ValidatedStartRecord<'a> {
    /// Validate `record` and construct a [`ValidatedStartRecord`] view.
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

    /// Prior process generation epoch if this instance was rehydrated from a
    /// captured continuation, or `None` on cold start (`StartRecord` v2).
    #[inline]
    pub const fn rehydrated_from_epoch(&self) -> Option<Epoch> {
        Epoch::new(self.record.rehydrated_from_epoch)
    }

    /// Active slice of initial handles installed by the constructor.
    #[inline]
    pub fn handles(&self) -> &'a [StartHandle] {
        &self.record.handles[..self.record.handle_count as usize]
    }

    /// Iterate over all `CSpace` slots of a given [`HandleKind`].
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
        let base_addr = base.addr();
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
        rec.rehydrated_from_epoch = 41;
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
            kind: HandleKind::VfsMount,
        })
        .unwrap();
        rec
    }

    #[test]
    fn valid_start_record_v2_parses_handles_epoch_and_inits_arena() {
        let rec = sample_record();
        assert_eq!(core::mem::size_of::<StartRecord>(), 288);
        let parsed = parse_start_record(&rec).expect("valid StartRecord v2");
        assert_eq!(parsed.heap_start(), VirtAddr(0x0000_1000_0000));
        assert_eq!(parsed.heap_len(), 1024);
        assert_eq!(parsed.heap_end(), VirtAddr(0x0000_1000_0400));
        assert_eq!(parsed.rehydrated_from_epoch(), Epoch::new(41));
        assert_eq!(parsed.handles().len(), 3);
        assert_eq!(parsed.first_endpoint(), Some(CapSlot(3)));

        let mounts: Vec<CapSlot> = parsed.handles_of_kind(HandleKind::VfsMount).collect();
        assert_eq!(mounts, vec![CapSlot(7)]);

        let mut backing = vec![0u8; 2048];
        let arena = parsed
            .init_arena_from_slice(&mut backing)
            .expect("arena from slice");
        assert_eq!(arena.len(), 1024);
        let p = arena.alloc_raw(Layout::from_size_align(64, 16).unwrap());
        assert!(!p.is_null());
        // SAFETY: `p` owns 64 writable bytes inside `backing`.
        unsafe { core::ptr::write_bytes(p, 0x42, 64) };
        // SAFETY: `p` was initialized above.
        assert_eq!(unsafe { *p }, 0x42);
    }

    #[test]
    fn cold_start_record_has_none_rehydrated_epoch() {
        let rec = StartRecord::new(0x1000_0000, 4096);
        let parsed = parse_start_record(&rec).unwrap();
        assert_eq!(parsed.rehydrated_from_epoch(), None);
    }

    #[test]
    fn rejects_bad_magic_and_version() {
        let mut rec = sample_record();
        rec.magic = 0xDEAD_BEEF;
        assert_eq!(
            parse_start_record(&rec),
            Err(StartRecordError::BadMagic { found: 0xDEAD_BEEF })
        );

        let mut rec2 = sample_record();
        rec2.version = 1; // v0.5.0 v1 record rejected in v0.6.0
        assert_eq!(
            parse_start_record(&rec2),
            Err(StartRecordError::UnsupportedVersion { found: 1 })
        );
    }

    #[test]
    fn rejects_handle_count_overflow_and_invalid_heap() {
        let mut rec = sample_record();
        let too_many = u16::try_from(MAX_START_HANDLES + 1).unwrap();
        rec.handle_count = too_many;
        assert_eq!(
            parse_start_record(&rec),
            Err(StartRecordError::TooManyHandles { count: too_many })
        );

        assert_eq!(
            parse_start_record(&StartRecord::new(0, 4096)),
            Err(StartRecordError::NullHeapStart)
        );
        assert_eq!(
            parse_start_record(&StartRecord::new(0x1000, 0)),
            Err(StartRecordError::EmptyHeap)
        );
        assert_eq!(
            parse_start_record(&StartRecord::new(u64::MAX - 16, 32)),
            Err(StartRecordError::HeapRangeOverflow)
        );
    }

    #[test]
    fn init_arena_from_ptr_and_slice_validate_bounds() {
        let rec = StartRecord::new(0x1000, 128);
        let parsed = parse_start_record(&rec).unwrap();

        let mut too_small = vec![0u8; 64];
        assert_eq!(
            parsed.init_arena_from_slice(&mut too_small).err(),
            Some(StartRecordError::BackingTooSmall {
                expected: 128,
                actual: 64
            })
        );

        // SAFETY: Null pointer is explicitly checked and rejected with `NullHeapStart`.
        let null_res = unsafe { parsed.init_arena_from_ptr(core::ptr::null_mut()) };
        assert_eq!(null_res.err(), Some(StartRecordError::NullHeapStart));

        let high = core::ptr::without_provenance_mut::<u8>(usize::MAX - 64);
        // SAFETY: Overflowing high address is rejected before any dereference.
        let high_res = unsafe { parsed.init_arena_from_ptr(high) };
        assert_eq!(high_res.err(), Some(StartRecordError::HeapRangeOverflow));

        let mut backing = vec![0u8; 128];
        // SAFETY: `backing` owns 128 writable bytes matching `parsed.heap_len()`.
        let arena = unsafe { parsed.init_arena_from_ptr(backing.as_mut_ptr()) }
            .expect("valid backing ptr");
        assert_eq!(arena.len(), 128);
    }
}
