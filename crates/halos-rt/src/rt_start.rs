//! Shared user-space entry & System V `auxv` / `StartHandle` startup parser
//! (`HALOS-MEMORY-SPEC v0.5.0 §7`, `EXEC-MODEL-SPEC v0.5.0 §4.3, §6`).
//!
//! For stackful HALOS processes (`HalosRune(Stackful)` and `SystemVAmd64`), the
//! kernel constructor builds a minimal System V initial stack image at `RSP`:
//! ```text
//! [argc]
//! [argv[0] .. argv[argc - 1], NULL]
//! [envp[0] .. envp[n - 1], NULL]
//! [auxv pairs: (tag: u64, val: u64)*, (AT_NULL, 0)]
//! ```
//! carrying `AT_PAGESZ`, `AT_HALOS_HEAP_START`, `AT_HALOS_HEAP_LEN`,
//! `AT_HALOS_HANDLE_COUNT`, and `AT_HALOS_HANDLE_BASE + i` (encoding each
//! initial `(slot, kind)` [`StartHandle`]).

use core::cell::UnsafeCell;
use core::mem::align_of;

use halos_abi::{CapSlot, HandleKind, MAX_START_HANDLES, StartHandle};

/// Single-threaded user-space static storage wrapper backed by [`UnsafeCell`].
///
/// Replaces raw `static mut` declarations across single-threaded Ring-3 HALOS
/// processes (`EXEC-MODEL-SPEC v0.5.0 §4.2`: single execution context per process).
#[repr(transparent)]
pub struct SingleThreadStatic<T>(UnsafeCell<T>);

// SAFETY: HALOS Ring-3 processes execute strictly single-threaded under one
// execution context per process (`EXEC-MODEL §4.2`). Callers must still uphold
// non-aliasing exclusive borrow rules when invoking [`Self::get_mut`].
unsafe impl<T> Sync for SingleThreadStatic<T> {}

impl<T> SingleThreadStatic<T> {
    /// Construct a new single-threaded static cell in a `const` context.
    #[inline]
    pub const fn new(value: T) -> Self {
        Self(UnsafeCell::new(value))
    }

    /// Return a raw mutable pointer to the inner value.
    #[inline]
    pub const fn as_mut_ptr(&self) -> *mut T {
        self.0.get()
    }

    /// Borrow the inner value mutably.
    ///
    /// # Safety
    /// No other reference to this static may be live for the duration of the
    /// returned mutable borrow.
    #[inline]
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn get_mut(&self) -> &mut T {
        unsafe { &mut *self.0.get() }
    }
}

/// Emit the naked x86_64 `_start` entry shim for a stackful Ring-3 binary.
///
/// Captures the initial System V stack pointer (`auxv`) into `rdi`, enforces
/// 16-byte stack alignment, and calls `$main: extern "C" fn(*const u64) -> !`.
#[macro_export]
macro_rules! halos_entry_stackful {
    ($main:path) => {
        const _: extern "C" fn(*const u64) -> ! = $main;

        /// # Safety
        /// Must only be entered as the ELF64 process entry point by the HALOS
        /// kernel constructor with `rsp` pointing to a valid System V initial
        /// stack image.
        #[unsafe(naked)]
        #[unsafe(no_mangle)]
        #[unsafe(link_section = ".text.start")]
        pub unsafe extern "C" fn _start() -> ! {
            core::arch::naked_asm!(
                "mov rdi, rsp",
                "and rsp, -16",
                "call {main}",
                "ud2",
                main = sym $main,
            );
        }
    };
}

/// Emit the naked x86_64 `_start` entry shim for a `HalosNative` stackless Ring-3 binary.
///
/// Preserves `rdi = *const StartRecord` and `rsi = *mut FrameHeader`, enforces
/// 16-byte stack alignment, and calls
/// `$main: extern "C" fn(*const StartRecord, *mut FrameHeader) -> !`.
#[macro_export]
macro_rules! halos_entry_native {
    ($main:path) => {
        const _: extern "C" fn(*const $crate::StartRecord, *mut $crate::FrameHeader) -> ! = $main;

        /// # Safety
        /// Must only be entered as the ELF64 process entry point by the HALOS
        /// kernel constructor with valid `StartRecord` (`rdi`), `FrameHeader`
        /// (`rsi`), and guard-bounded transient poll stack (`rsp`).
        #[unsafe(naked)]
        #[unsafe(no_mangle)]
        #[unsafe(link_section = ".text.start")]
        pub unsafe extern "C" fn _start() -> ! {
            core::arch::naked_asm!(
                "and rsp, -16",
                "call {main}",
                "ud2",
                main = sym $main,
            );
        }
    };
}

// Re-export the normative System V / HALOS-private auxv constants directly from
// `halos-abi` so they match `halos-mem::constructor` bit-for-bit.
pub use halos_abi::{
    AT_HALOS_HANDLE_BASE, AT_HALOS_HANDLE_COUNT, AT_HALOS_HEAP_LEN, AT_HALOS_HEAP_START, AT_NULL,
    AT_PAGESZ,
};

// Compile-time proof locking auxv tag values to HALOS-MEMORY-SPEC §7.
const _: () = {
    assert!(AT_NULL == 0);
    assert!(AT_PAGESZ == 6);
    assert!(AT_HALOS_HEAP_START == 0x5800);
    assert!(AT_HALOS_HEAP_LEN == 0x5801);
    assert!(AT_HALOS_HANDLE_COUNT == 0x5802);
    assert!(AT_HALOS_HANDLE_BASE == 0x5810);
};

/// Upper bound on `argc` / `envp` / `auxv` entries scanned to prevent runaway
/// traversal on a corrupted initial stack pointer.
const MAX_ARGC_SCAN: usize = 1024;
const MAX_ENVP_SCAN: usize = 1024;
const MAX_AUXV_PAIRS: usize = 256;

/// Decoded startup metadata extracted from a stackful process's System V `auxv`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct StackfulStartInfo {
    pub heap_start: u64,
    pub heap_len: u64,
    pub handles: [StartHandle; MAX_START_HANDLES],
    pub handle_count: usize,
}

impl StackfulStartInfo {
    /// Active slice of constructor-installed initial handles.
    #[inline]
    pub fn handles(&self) -> &[StartHandle] {
        let n = self.handle_count.min(MAX_START_HANDLES);
        &self.handles[..n]
    }

    /// Look up the `nth` (0-indexed) initial handle matching `kind`.
    #[inline]
    pub fn find_handle(&self, kind: HandleKind, nth: usize) -> Option<CapSlot> {
        find_handle_nth(self.handles(), kind, nth)
    }
}

/// Encode a [`StartHandle`] into the `u64` value carried by
/// `AT_HALOS_HANDLE_BASE + i` (matches `halos-mem::constructor::encode_auxv_handle`).
#[inline]
pub const fn encode_auxv_handle(handle: StartHandle) -> u64 {
    (handle.slot as u64) | ((handle.kind as u32 as u64) << 32)
}

/// Decode a `u64` value from `AT_HALOS_HANDLE_BASE + i` back into a
/// [`StartHandle`] (matches `halos-mem::constructor::decode_auxv_handle`).
#[inline]
pub const fn decode_auxv_handle(raw: u64) -> Option<StartHandle> {
    let slot = raw as u32;
    let kind_raw = (raw >> 32) as u32;
    match HandleKind::from_u32(kind_raw) {
        Some(kind) => Some(StartHandle { slot, kind }),
        None => None,
    }
}

/// Find the `nth` (0-indexed) handle in `handles` whose kind equals `kind`,
/// returning its opaque CSpace [`CapSlot`].
#[inline]
pub fn find_handle_nth(handles: &[StartHandle], kind: HandleKind, nth: usize) -> Option<CapSlot> {
    handles
        .iter()
        .filter(|h| h.kind == kind)
        .nth(nth)
        .map(|h| CapSlot(h.slot))
}

/// Parse the System V initial stack image (`argc / argv / envp / auxv`) placed at
/// `initial_sp` by `halos-mem`'s atomic constructor.
///
/// # Safety
/// `initial_sp` must either be null (returns `None`) or point to a valid, readable,
/// 8-byte-aligned System V initial stack frame terminated by `argv[argc] == 0`,
/// `envp[n] == 0`, and `(AT_NULL, 0)`.
pub unsafe fn parse_stackful_auxv(initial_sp: *const u64) -> Option<StackfulStartInfo> {
    if initial_sp.is_null() || !(initial_sp as usize).is_multiple_of(align_of::<u64>()) {
        return None;
    }

    // 1. Read `argc` and skip `argv[0..argc]` + terminating NULL.
    let argc_u64 = unsafe { initial_sp.read() };
    let argc = usize::try_from(argc_u64).ok()?;
    if argc > MAX_ARGC_SCAN {
        return None;
    }
    let argv_null_off = 1usize.checked_add(argc)?;
    if unsafe { initial_sp.add(argv_null_off).read() } != 0 {
        return None;
    }

    // 2. Skip `envp` pointers until terminating NULL.
    let mut cur = argv_null_off.checked_add(1)?;
    let mut env_scanned = 0usize;
    loop {
        if env_scanned > MAX_ENVP_SCAN {
            return None;
        }
        let word = unsafe { initial_sp.add(cur).read() };
        cur = cur.checked_add(1)?;
        if word == 0 {
            break;
        }
        env_scanned += 1;
    }

    // 3. Parse `(tag, val)` auxiliary vector entries until `AT_NULL`.
    let mut heap_start: Option<u64> = None;
    let mut heap_len: Option<u64> = None;
    let mut declared_handle_count: Option<usize> = None;
    let mut handles = [StartHandle::EMPTY; MAX_START_HANDLES];
    let mut seen_mask = 0u32;
    let mut found_null = false;

    for _ in 0..MAX_AUXV_PAIRS {
        let tag = unsafe { initial_sp.add(cur).read() };
        let val = unsafe { initial_sp.add(cur + 1).read() };
        cur = cur.checked_add(2)?;

        match tag {
            AT_NULL => {
                found_null = true;
                break;
            }
            AT_HALOS_HEAP_START => {
                heap_start = Some(val);
            }
            AT_HALOS_HEAP_LEN => {
                heap_len = Some(val);
            }
            AT_HALOS_HANDLE_COUNT => {
                let count = usize::try_from(val).ok()?;
                if count > MAX_START_HANDLES {
                    return None;
                }
                declared_handle_count = Some(count);
            }
            t if t >= AT_HALOS_HANDLE_BASE
                && t < AT_HALOS_HANDLE_BASE + (MAX_START_HANDLES as u64) =>
            {
                let idx = (t - AT_HALOS_HANDLE_BASE) as usize;
                let decoded = decode_auxv_handle(val)?;
                handles[idx] = decoded;
                seen_mask |= 1u32 << idx;
            }
            _ => {}
        }
    }

    if !found_null {
        return None;
    }

    let heap_start = heap_start.filter(|&v| v != 0)?;
    let heap_len = heap_len.filter(|&v| v != 0)?;
    heap_start.checked_add(heap_len)?;

    let handle_count = declared_handle_count.unwrap_or(0);
    // Verify every declared handle index `0..handle_count` was present in auxv.
    for i in 0..handle_count {
        if (seen_mask & (1u32 << i)) == 0 {
            return None;
        }
    }

    Some(StackfulStartInfo {
        heap_start,
        heap_len,
        handles,
        handle_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use halos_abi::FRAME_SIZE;
    use std::vec;
    use std::vec::Vec;

    /// Build the exact stack image constructed by `halos-mem/src/constructor.rs`.
    fn build_halos_mem_stack_image(
        heap_start: u64,
        heap_len: u64,
        handles: &[StartHandle],
    ) -> Vec<u64> {
        let mut words = vec![
            0, // argc = 0
            0, // argv[0] = NULL
            0, // envp[0] = NULL
            AT_PAGESZ,
            FRAME_SIZE as u64,
            AT_HALOS_HEAP_START,
            heap_start,
            AT_HALOS_HEAP_LEN,
            heap_len,
            AT_HALOS_HANDLE_COUNT,
            handles.len() as u64,
        ];

        for (i, &h) in handles.iter().enumerate() {
            words.push(AT_HALOS_HANDLE_BASE + i as u64);
            words.push(encode_auxv_handle(h));
        }

        words.push(AT_NULL);
        words.push(0);
        words
    }

    #[test]
    fn parse_stackful_auxv_round_trips_halos_mem_layout() {
        let expected_handles = [
            StartHandle {
                slot: 1,
                kind: HandleKind::RegionGrant,
            },
            StartHandle {
                slot: 2,
                kind: HandleKind::Endpoint,
            },
            StartHandle {
                slot: 3,
                kind: HandleKind::Endpoint,
            },
            StartHandle {
                slot: 7,
                kind: HandleKind::RegionGrant,
            },
        ];
        let image = build_halos_mem_stack_image(0x1000_0000, 65536, &expected_handles);
        let parsed = unsafe { parse_stackful_auxv(image.as_ptr()) }
            .expect("valid halos-mem stack image must parse");

        assert_eq!(parsed.heap_start, 0x1000_0000);
        assert_eq!(parsed.heap_len, 65536);
        assert_eq!(parsed.handle_count, expected_handles.len());
        assert_eq!(parsed.handles(), &expected_handles);

        assert_eq!(
            find_handle_nth(parsed.handles(), HandleKind::RegionGrant, 0),
            Some(CapSlot(1))
        );
        assert_eq!(
            find_handle_nth(parsed.handles(), HandleKind::RegionGrant, 1),
            Some(CapSlot(7))
        );
        assert_eq!(
            find_handle_nth(parsed.handles(), HandleKind::RegionGrant, 2),
            None
        );
        assert_eq!(
            parsed.find_handle(HandleKind::Endpoint, 0),
            Some(CapSlot(2))
        );
        assert_eq!(
            parsed.find_handle(HandleKind::Endpoint, 1),
            Some(CapSlot(3))
        );
        assert_eq!(parsed.find_handle(HandleKind::Endpoint, 2), None);
    }

    #[test]
    fn parse_stackful_auxv_skips_non_empty_argv_and_envp() {
        let h0 = StartHandle {
            slot: 4,
            kind: HandleKind::Endpoint,
        };
        let words: [u64; 16] = [
            2, // argc = 2
            0xDEAD_0001,
            0xDEAD_0002,
            0, // argv NULL
            0xBEEF_0001,
            0, // envp NULL
            AT_HALOS_HEAP_START,
            0x2000_0000,
            AT_HALOS_HEAP_LEN,
            4096,
            AT_HALOS_HANDLE_COUNT,
            1,
            AT_HALOS_HANDLE_BASE,
            encode_auxv_handle(h0),
            AT_NULL,
            0,
        ];
        let parsed = unsafe { parse_stackful_auxv(words.as_ptr()) }.expect("parse with argv/envp");
        assert_eq!(parsed.heap_start, 0x2000_0000);
        assert_eq!(parsed.heap_len, 4096);
        assert_eq!(parsed.handles(), &[h0]);
    }

    #[test]
    fn parse_stackful_auxv_rejects_null_and_malformed_inputs() {
        assert!(unsafe { parse_stackful_auxv(core::ptr::null()) }.is_none());

        // Missing heap_start / heap_len
        let no_heap: [u64; 5] = [0, 0, 0, AT_NULL, 0];
        assert!(unsafe { parse_stackful_auxv(no_heap.as_ptr()) }.is_none());

        // Invalid HandleKind discriminant (99)
        let bad_kind: [u64; 13] = [
            0,
            0,
            0,
            AT_HALOS_HEAP_START,
            0x1000_0000,
            AT_HALOS_HEAP_LEN,
            4096,
            AT_HALOS_HANDLE_COUNT,
            1,
            AT_HALOS_HANDLE_BASE,
            (99u64 << 32) | 5,
            AT_NULL,
            0,
        ];
        assert!(unsafe { parse_stackful_auxv(bad_kind.as_ptr()) }.is_none());

        // Declared handle_count > MAX_START_HANDLES
        let too_many: [u64; 11] = [
            0,
            0,
            0,
            AT_HALOS_HEAP_START,
            0x1000_0000,
            AT_HALOS_HEAP_LEN,
            4096,
            AT_HALOS_HANDLE_COUNT,
            (MAX_START_HANDLES as u64) + 1,
            AT_NULL,
            0,
        ];
        assert!(unsafe { parse_stackful_auxv(too_many.as_ptr()) }.is_none());
    }

    #[test]
    fn single_thread_static_allows_exclusive_mutation() {
        static BUF: SingleThreadStatic<[u8; 4]> = SingleThreadStatic::new([1, 2, 3, 4]);
        let slice = unsafe { BUF.get_mut() };
        slice[0] = 9;
        assert_eq!(slice, &[9, 2, 3, 4]);
        assert!(!BUF.as_mut_ptr().is_null());
    }
}
