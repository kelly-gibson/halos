//! Shared user-space entry, System V `auxv` / `StartHandle` startup parser,
//! and safe [`ClaimOnceStatic`] re-export (`HALOS-MEMORY-SPEC v0.6.0 §6.2`,
//! `ADR-0001 Decision 5`).
//!
//! `SingleThreadStatic<T>` and `#[allow(clippy::mut_from_ref)]` have been
//! permanently removed in v0.6.0; use [`ClaimOnceStatic`] (re-exported from
//! `halos-kmem`) for zero-`unsafe`, single-claim `'static` mutable ownership.

use core::mem::align_of;

use halos_abi::{CapSlot, HandleKind, MAX_START_HANDLES, StartHandle};
pub use halos_kmem::{ClaimOnceStatic, ClaimedStatic};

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

/// Emit the naked x86_64 `_start` entry shim for a stackful Ring-3 binary whose
/// entry function takes a validated `&[`[`StackfulStartInfo`]`]` by reference (`QA-029 §1`).
///
/// Allows service `src/main.rs` stubs to remain free of explicit `unsafe` blocks
/// and delegates 100% of service logic to `#![forbid(unsafe_code)]` modules.
#[macro_export]
macro_rules! halos_entry_stackful_safe {
    ($main:path) => {
        const _: fn(&$crate::StackfulStartInfo) -> ! = $main;

        extern "C" fn __halos_safe_stackful_entry(initial_sp: *const u64) -> ! {
            // SAFETY: Entered exclusively by `_start` with `initial_sp` pointing
            // to the kernel-constructed System V `auxv` initial stack image.
            let ::core::option::Option::Some(start_info) =
                (unsafe { $crate::parse_stackful_auxv(initial_sp) })
            else {
                $crate::trap_invalid_poll()
            };
            $main(&start_info)
        }

        $crate::halos_entry_stackful!(__halos_safe_stackful_entry);
    };
}

/// Emit the `.note.halos` v2 (`HalosAbiNoteV2`) descriptor and naked x86_64
/// `_start` poll-entry shim for a `HalosNative + Stackless` Ring-3 binary
/// (`EXEC-MODEL-SPEC v0.6.0 §4.1–§4.2`, `ARCH-QA-LOG QA-018 §1–§2`).
///
/// Enforces at compile time:
/// - `$state_ty: PodContinuation` (`#[derive(PodContinuation)]`, zero implicit padding)
/// - `1 <= size_of::<$state_ty>() <= MAX_FRAME_BYTES` and `size_of::<$state_ty>() % 8 == 0`
/// - `$poll_step: fn(&StartContext, &mut $state_ty, PollInput) -> PollDisposition`
///
/// Ring 0 enters `_start` on `CorePollStack` with:
/// - `RDI = *const StartRecord`
/// - `RSI = *mut u8` (`frame_va`, validated via `validate_bytes` before `&mut $state_ty`)
/// - `RDX = ((PollKind as u64) << 32) | (resume_state as u64)`
/// - `R8  = ready_ep_mask`
#[macro_export]
macro_rules! halos_entry_stackless {
    ($state_ty:ty, $poll_step:path) => {
        $crate::halos_entry_stackless!(
            $crate::RuntimeSubstrate::HalosNative,
            $state_ty,
            $poll_step
        );
    };
    ($substrate:expr, $state_ty:ty, $poll_step:path) => {
        const _: () = {
            const fn __assert_pod_continuation<T: $crate::PodContinuation>() {}
            __assert_pod_continuation::<$state_ty>();
            assert!(
                ::core::mem::size_of::<$state_ty>() > 0
                    && ::core::mem::size_of::<$state_ty>() <= $crate::MAX_FRAME_BYTES
                    && ::core::mem::size_of::<$state_ty>() % 8 == 0,
                "Stackless PodContinuation frame must be 1..=4096 bytes and 8-byte aligned in size"
            );
        };

        const _: $crate::PollStepFn<$state_ty> = $poll_step;

        #[used]
        #[unsafe(link_section = ".note.halos")]
        static __HALOS_ABI_NOTE_V2: $crate::note::HalosAbiNoteV2 =
            $crate::note::HalosAbiNoteV2::from_program_abi($crate::ProgramAbi {
                substrate: $substrate,
                flavour: $crate::ExecFlavour::Stackless {
                    frame_bytes: ::core::mem::size_of::<$state_ty>() as u32,
                    initial_state: <$state_ty as $crate::PodContinuation>::INITIAL_STATE,
                    schema_hash: <$state_ty as $crate::PodContinuation>::SCHEMA_HASH,
                },
            });

        static __HALOS_EPOCH_RUNTIME: $crate::EpochRuntime = $crate::EpochRuntime::new();

        extern "C" fn __halos_poll_entry(
            start_record: *const $crate::StartRecord,
            frame_ptr: *mut u8,
            packed_rdx: u64,
            ready_ep_mask: u64,
        ) -> ! {
            // SAFETY: Entered exclusively by Ring 0 on `CorePollStack` with
            // valid `StartRecord`, `frame_ptr`, and register arguments.
            // `dispatch_ring3` checks `validate_bytes` before forming `&mut $state_ty`.
            match unsafe {
                __HALOS_EPOCH_RUNTIME.dispatch_ring3::<$state_ty>(
                    start_record,
                    frame_ptr,
                    packed_rdx,
                    ready_ep_mask,
                    $poll_step,
                )
            } {
                ::core::result::Result::Ok((disp, arena_bump_off)) => {
                    $crate::finish_stackless_poll(disp, arena_bump_off)
                }
                ::core::result::Result::Err(_) => $crate::trap_invalid_poll(),
            }
        }

        /// # Safety
        /// Must only be entered as the ELF64 stackless poll entry point by the
        /// HALOS Ring-0 dispatcher on `CorePollStack`.
        #[unsafe(naked)]
        #[unsafe(no_mangle)]
        #[unsafe(link_section = ".text.start")]
        pub unsafe extern "C" fn _start() -> ! {
            ::core::arch::naked_asm!(
                "mov rcx, r8",
                "and rsp, -16",
                "call {entry}",
                "ud2",
                entry = sym __halos_poll_entry,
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

const _: () = {
    assert!(AT_NULL == 0);
    assert!(AT_PAGESZ == 6);
    assert!(AT_HALOS_HEAP_START == 0x5800);
    assert!(AT_HALOS_HEAP_LEN == 0x5801);
    assert!(AT_HALOS_HANDLE_COUNT == 0x5802);
    assert!(AT_HALOS_HANDLE_BASE == 0x5810);
    assert!(MAX_START_HANDLES <= 64);
};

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
/// `AT_HALOS_HANDLE_BASE + i`.
#[inline]
pub const fn encode_auxv_handle(handle: StartHandle) -> u64 {
    (handle.slot as u64) | ((handle.kind as u32 as u64) << 32)
}

/// Decode a `u64` value from `AT_HALOS_HANDLE_BASE + i` back into a
/// [`StartHandle`].
#[inline]
pub const fn decode_auxv_handle(raw: u64) -> Option<StartHandle> {
    let le = raw.to_le_bytes();
    let slot = u32::from_le_bytes([le[0], le[1], le[2], le[3]]);
    let kind_raw = u32::from_le_bytes([le[4], le[5], le[6], le[7]]);
    match HandleKind::from_u32(kind_raw) {
        Some(kind) => Some(StartHandle { slot, kind }),
        None => None,
    }
}

/// Find the `nth` (0-indexed) handle in `handles` whose kind equals `kind`,
/// returning its opaque `CSpace` [`CapSlot`].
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
    if initial_sp.is_null() || !initial_sp.addr().is_multiple_of(align_of::<u64>()) {
        return None;
    }

    // SAFETY: Caller guarantees `initial_sp` points to a readable, aligned System V stack frame.
    let argc_u64 = unsafe { initial_sp.read() };
    let argc = usize::try_from(argc_u64).ok()?;
    if argc > MAX_ARGC_SCAN {
        return None;
    }
    let argv_null_off = 1usize.checked_add(argc)?;
    // SAFETY: Caller guarantees `argv[0..=argc]` lies within the initial stack frame.
    let argv_null_ptr = unsafe { initial_sp.add(argv_null_off) };
    // SAFETY: `argv_null_ptr` points to the terminating `argv[argc]` slot.
    if unsafe { argv_null_ptr.read() } != 0 {
        return None;
    }

    let mut cur = argv_null_off.checked_add(1)?;
    let mut env_scanned = 0usize;
    loop {
        if env_scanned > MAX_ENVP_SCAN {
            return None;
        }
        // SAFETY: Caller guarantees `envp` is NUL-terminated within the initial stack frame.
        let env_ptr = unsafe { initial_sp.add(cur) };
        // SAFETY: `env_ptr` points to a valid `envp` word.
        let word = unsafe { env_ptr.read() };
        cur = cur.checked_add(1)?;
        if word == 0 {
            break;
        }
        env_scanned += 1;
    }

    let mut heap_start: Option<u64> = None;
    let mut heap_len: Option<u64> = None;
    let mut declared_handle_count: Option<usize> = None;
    let mut handles = [StartHandle::EMPTY; MAX_START_HANDLES];
    let mut seen_mask = 0u64;
    let mut found_null = false;

    for _ in 0..MAX_AUXV_PAIRS {
        // SAFETY: Caller guarantees `auxv` is terminated by `(AT_NULL, 0)` within the stack frame.
        let tag_ptr = unsafe { initial_sp.add(cur) };
        // SAFETY: `tag_ptr` points to a readable `auxv` tag word.
        let tag = unsafe { tag_ptr.read() };
        // SAFETY: Every `auxv` entry is a `(tag, val)` pair of two `u64` words.
        let val_ptr = unsafe { initial_sp.add(cur + 1) };
        // SAFETY: `val_ptr` points to the paired `auxv` value word.
        let val = unsafe { val_ptr.read() };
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
                let idx = usize::try_from(t - AT_HALOS_HANDLE_BASE).ok()?;
                let decoded = decode_auxv_handle(val)?;
                handles[idx] = decoded;
                seen_mask |= 1u64 << idx;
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
    for i in 0..handle_count {
        if (seen_mask & (1u64 << i)) == 0 {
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
    fn parse_stackful_auxv_round_trips_all_v0_6_0_handle_kinds() {
        let expected_handles = [
            StartHandle {
                slot: 0,
                kind: HandleKind::RegionGrant,
            },
            StartHandle {
                slot: 1,
                kind: HandleKind::Endpoint,
            },
            StartHandle {
                slot: 2,
                kind: HandleKind::Authority,
            },
            StartHandle {
                slot: 3,
                kind: HandleKind::DeviceIo,
            },
            StartHandle {
                slot: 4,
                kind: HandleKind::IoQueue,
            },
            StartHandle {
                slot: 5,
                kind: HandleKind::TraceSession,
            },
            StartHandle {
                slot: 6,
                kind: HandleKind::VfsMount,
            },
            StartHandle {
                slot: 7,
                kind: HandleKind::ImageRead,
            },
        ];
        let image = build_halos_mem_stack_image(0x1000_0000, 65536, &expected_handles);
        // SAFETY: `image` is a valid, NUL/AT_NULL-terminated System V initial stack image.
        let parsed = unsafe { parse_stackful_auxv(image.as_ptr()) }
            .expect("valid halos-mem stack image must parse");

        assert_eq!(parsed.heap_start, 0x1000_0000);
        assert_eq!(parsed.heap_len, 65536);
        assert_eq!(parsed.handle_count, expected_handles.len());
        assert_eq!(parsed.handles(), &expected_handles);
        assert_eq!(parsed.find_handle(HandleKind::IoQueue, 0), Some(CapSlot(4)));
        assert_eq!(parsed.find_handle(HandleKind::VfsMount, 0), Some(CapSlot(6)));
        assert_eq!(parsed.find_handle(HandleKind::ImageRead, 0), Some(CapSlot(7)));
    }

    #[test]
    fn parse_stackful_auxv_skips_non_empty_argv_and_envp() {
        let h0 = StartHandle {
            slot: 4,
            kind: HandleKind::Endpoint,
        };
        let words: [u64; 16] = [
            2,
            0xDEAD_0001,
            0xDEAD_0002,
            0,
            0xBEEF_0001,
            0,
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
        // SAFETY: `words` is a valid, aligned System V initial stack image terminated by `AT_NULL`.
        let parsed = unsafe { parse_stackful_auxv(words.as_ptr()) }.expect("parse with argv/envp");
        assert_eq!(parsed.heap_start, 0x2000_0000);
        assert_eq!(parsed.heap_len, 4096);
        assert_eq!(parsed.handles(), &[h0]);
    }

    #[test]
    fn parse_stackful_auxv_rejects_null_and_malformed_inputs() {
        // SAFETY: Null pointer is explicitly handled and returns `None`.
        assert!(unsafe { parse_stackful_auxv(core::ptr::null()) }.is_none());

        let no_heap: [u64; 5] = [0, 0, 0, AT_NULL, 0];
        // SAFETY: `no_heap` is an aligned, `AT_NULL`-terminated stack image.
        assert!(unsafe { parse_stackful_auxv(no_heap.as_ptr()) }.is_none());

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
        // SAFETY: `bad_kind` is an aligned, `AT_NULL`-terminated stack image.
        assert!(unsafe { parse_stackful_auxv(bad_kind.as_ptr()) }.is_none());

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
        // SAFETY: `too_many` is an aligned, `AT_NULL`-terminated stack image.
        assert!(unsafe { parse_stackful_auxv(too_many.as_ptr()) }.is_none());
    }

    #[test]
    fn claim_once_static_reexport_claims_exclusively_once() {
        static BUF: ClaimOnceStatic<[u8; 4]> = ClaimOnceStatic::new([1, 2, 3, 4]);
        let mut guard = BUF.claim().expect("first claim succeeds");
        guard[0] = 9;
        assert_eq!(&*guard, &[9, 2, 3, 4]);
        assert!(BUF.claim().is_none(), "second claim must return None");
    }
}
