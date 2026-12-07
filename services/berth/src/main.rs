//! Unprivileged Ring-3 HALOS **Berth** ELF64-to-Manifest parser service.
//!
//! Runs in its own isolated `CR3` and `DomainId` with ZERO kernel lifecycle
//! authority. Receives parse requests over IPC, reads immutable boot-module
//! bytes strictly via `CapClass::IMAGE_READ`, parses them via `halos-berth`,
//! and sends canonical wire-encoded `BerthEvent` replies (`ImageParsed` or
//! `ParseFailed`) back to Sentinel-Core.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

#[cfg(feature = "fault-injection")]
use halos_abi::privileged::BERTH_FLAG_TRIGGER_CRASH;
use halos_abi::privileged::{BerthEvent, BerthParseReq, ParseError, ParseFailed};
use halos_abi::{
    CapSlot, Epoch, HandleKind, ProcessId, RECV_NO_LEASED_SLOT, RecvMode, SyscallStatus,
    TraceLevel, TraceRecord, WireCodec, WireWriter,
};
use halos_rt::{
    ClaimOnceStatic, EndpointRecvRole, EndpointSendRole, ImageLeaseTargetRole, TYPED_SLOT_HEAP,
    TypedSlot, find_handle_nth, parse_stackful_auxv, read_image_cap, syscall_exit, syscall_recv,
    syscall_send, syscall_trace, syscall_yield,
};

const SLOT_BERTH_CMD: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
const SLOT_BERTH_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
const SLOT_BERTH_LEASE: TypedSlot<ImageLeaseTargetRole> = TypedSlot::new(CapSlot(3));

halos_rt::halos_note_stackful!(16);
halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_BERTH_CMD.default_spec(),
    SLOT_BERTH_REPLY.default_spec(),
    SLOT_BERTH_LEASE.default_spec(),
]);
halos_rt::halos_entry_stackful!(berth_main);

/// IPC tag for Core -> Berth parse request (28-byte LE `BerthParseReq`).
const BERTH_PARSE_REQ_TAG: u32 = 0xB001;
/// IPC tag for Berth -> Core wire-encoded `BerthEvent` reply.
const BERTH_PARSE_REPLY_TAG: u32 = 0xB002;

const TRACE_BERTH_READY: u32 = 0x2001;
const TRACE_BERTH_PARSED: u32 = 0x2002;
#[cfg(feature = "fault-injection")]
const TRACE_BERTH_CRASH_TRIGGER: u32 = 0x20FF;

const MAX_ELF_IMAGE_BYTES: usize = 131_072;
const MAX_WIRE_OUT_BYTES: usize = 8_192;

/// Static `.bss` buffers keeping Ring-3 stack usage tiny.
static ELF_IMAGE_BUF: ClaimOnceStatic<[u8; MAX_ELF_IMAGE_BYTES]> =
    ClaimOnceStatic::new([0u8; MAX_ELF_IMAGE_BYTES]);
static WIRE_OUT_BUF: ClaimOnceStatic<[u8; MAX_WIRE_OUT_BYTES]> =
    ClaimOnceStatic::new([0u8; MAX_WIRE_OUT_BYTES]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { asm!("ud2", options(noreturn)) }
}

fn send_parse_failed(
    reply_ep: TypedSlot<EndpointSendRole>,
    pid: ProcessId,
    epoch: Epoch,
    reason: ParseError,
) {
    let mut buf = [0u8; 32];
    let mut w = WireWriter::new(&mut buf);
    let ev = ParseFailed { pid, epoch, reason };
    if BerthEvent::encode_parse_failed(&mut w, &ev).is_ok() {
        let _ = syscall_send(reply_ep.slot(), BERTH_PARSE_REPLY_TAG, w.written(), None, 0);
    }
}

extern "C" fn berth_main(initial_sp: *const u64) -> ! {
    let Some(start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    let Some(cmd_ep_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let Some(reply_ep_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 1) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    if cmd_ep_raw != SLOT_BERTH_CMD.slot() || reply_ep_raw != SLOT_BERTH_REPLY.slot() {
        unsafe { asm!("ud2", options(noreturn)) }
    }
    let cmd_ep = SLOT_BERTH_CMD;
    let default_reply_ep = SLOT_BERTH_REPLY;

    let _ = syscall_trace(&TraceRecord::new(
        TRACE_BERTH_READY,
        TraceLevel::Info,
        0,
        &[
            cmd_ep.raw() as u64,
            default_reply_ep.raw() as u64,
            start_info.heap_start,
            start_info.heap_len,
        ],
    ));

    let img_buf_full = ELF_IMAGE_BUF.claim_or_abort().into_mut();
    let wire_out = WIRE_OUT_BUF.claim_or_abort().into_mut();

    let mut req_buf = [0u8; 64];
    loop {
        let meta = match syscall_recv(cmd_ep.slot(), RecvMode::Blocking, &mut req_buf) {
            Ok(m) => m,
            Err(
                SyscallStatus::NotFound
                | SyscallStatus::StaleEpoch
                | SyscallStatus::InvalidCapability,
            ) => syscall_exit(0),
            Err(_) => {
                let _ = syscall_yield();
                continue;
            }
        };
        let len = meta.len as usize;
        if meta.tag != BERTH_PARSE_REQ_TAG {
            if meta.leased_cap_slot != RECV_NO_LEASED_SLOT {
                send_parse_failed(
                    default_reply_ep,
                    meta.sender_pid,
                    meta.sender_epoch,
                    ParseError::InvalidElf,
                );
            }
            continue;
        }
        let Ok(req) = BerthParseReq::decode_exact(&req_buf[..len]) else {
            if meta.leased_cap_slot != RECV_NO_LEASED_SLOT {
                send_parse_failed(
                    default_reply_ep,
                    meta.sender_pid,
                    meta.sender_epoch,
                    ParseError::InvalidElf,
                );
            }
            continue;
        };

        #[cfg(feature = "fault-injection")]
        if req.flags == BERTH_FLAG_TRIGGER_CRASH {
            halos_abi::mark_fault_injection_active();
            let _ = syscall_trace(&TraceRecord::new(
                TRACE_BERTH_CRASH_TRIGGER,
                TraceLevel::Warn,
                0,
                &[req.pid.get(), req.epoch.get(), req.flags as u64, 0],
            ));
            // Gate 3: Deliberate `#UD` proving Ring-3 Berth crash containment.
            unsafe { asm!("ud2", options(noreturn)) }
        }

        let reply_ep = if req.reply_ep_slot == 0 || req.reply_ep_slot == default_reply_ep.raw() {
            default_reply_ep
        } else {
            continue;
        };

        // Prefer the kernel-leased `ImageRead` slot attached via `LeaseUntilReply`
        // (`SLOT_BERTH_LEASE`, auto-revoked atomically when Berth replies!).
        let img_slot = if meta.leased_cap_slot == SLOT_BERTH_LEASE.raw() {
            SLOT_BERTH_LEASE.slot()
        } else if meta.leased_cap_slot != RECV_NO_LEASED_SLOT {
            CapSlot(meta.leased_cap_slot)
        } else {
            req.img_cap_slot
        };

        // Read immutable ELF image strictly via shared `halos_rt::read_image_cap`.
        let img_len = match read_image_cap(img_slot, img_buf_full) {
            Ok(n) => n,
            Err(SyscallStatus::CapacityExceeded) => {
                send_parse_failed(reply_ep, req.pid, req.epoch, ParseError::ResourceExhaustion);
                continue;
            }
            Err(_) => {
                send_parse_failed(reply_ep, req.pid, req.epoch, ParseError::InvalidElf);
                continue;
            }
        };
        let img_buf = &img_buf_full[..img_len];

        let Ok(wire_len) = halos_berth::parse_image_to_wire(req.pid, req.epoch, img_buf, wire_out)
        else {
            send_parse_failed(reply_ep, req.pid, req.epoch, ParseError::ResourceExhaustion);
            continue;
        };

        let _ = syscall_trace(&TraceRecord::new(
            TRACE_BERTH_PARSED,
            TraceLevel::Info,
            0,
            &[req.pid.get(), req.epoch.get(), img_len as u64, wire_len as u64],
        ));

        let _ = syscall_send(
            reply_ep.slot(),
            BERTH_PARSE_REPLY_TAG,
            &wire_out[..wire_len],
            None,
            0,
        );
    }
}
