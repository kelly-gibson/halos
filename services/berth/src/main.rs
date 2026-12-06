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

use halos_abi::privileged::{BerthEvent, BerthParseReq, ParseError, ParseFailed};
use halos_abi::syscall::cap_invoke;
use halos_abi::{CapSlot, Epoch, HandleKind, ProcessId, RecvMode, TraceLevel, WireCodec, WireWriter};
use halos_rt::{
    SingleThreadStatic, find_handle_nth, parse_stackful_auxv, syscall_cap_invoke, syscall_recv,
    syscall_send, syscall_trace, syscall_yield,
};

halos_rt::halos_note_stackful!();
halos_rt::halos_entry_stackful!(berth_main);

/// IPC tag for Core -> Berth parse request (28-byte LE `BerthParseReq`).
const BERTH_PARSE_REQ_TAG: u32 = 0xB001;
/// IPC tag for Berth -> Core wire-encoded `BerthEvent` reply.
const BERTH_PARSE_REPLY_TAG: u32 = 0xB002;
/// Request flag requesting a deliberate `#UD` crash (Gate 3 containment proof).
const FLAG_TRIGGER_CRASH: u32 = 1;

const TRACE_BERTH_READY: u32 = 0x2001;
const TRACE_BERTH_PARSED: u32 = 0x2002;
const TRACE_BERTH_CRASH_TRIGGER: u32 = 0x20FF;

const MAX_ELF_IMAGE_BYTES: usize = 65_536;
const MAX_WIRE_OUT_BYTES: usize = 8_192;
const IMAGE_CHUNK_BYTES: usize = 4_096;

/// Static `.bss` buffers keeping Ring-3 stack usage tiny.
static ELF_IMAGE_BUF: SingleThreadStatic<[u8; MAX_ELF_IMAGE_BYTES]> =
    SingleThreadStatic::new([0u8; MAX_ELF_IMAGE_BYTES]);
static WIRE_OUT_BUF: SingleThreadStatic<[u8; MAX_WIRE_OUT_BYTES]> =
    SingleThreadStatic::new([0u8; MAX_WIRE_OUT_BYTES]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { asm!("ud2", options(noreturn)) }
}

fn send_parse_failed(reply_ep: CapSlot, pid: ProcessId, epoch: Epoch, reason: ParseError) {
    let mut buf = [0u8; 32];
    let mut w = WireWriter::new(&mut buf);
    let ev = ParseFailed { pid, epoch, reason };
    if BerthEvent::encode_parse_failed(&mut w, &ev).is_ok() {
        let _ = syscall_send(reply_ep, BERTH_PARSE_REPLY_TAG, w.written());
    }
}

extern "C" fn berth_main(initial_sp: *const u64) -> ! {
    let Some(start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    let Some(cmd_ep) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let default_reply_ep = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 1);

    let _ = syscall_trace(
        TRACE_BERTH_READY,
        TraceLevel::Info,
        &[
            cmd_ep.0 as u64,
            default_reply_ep.map_or(0, |s| s.0 as u64),
            start_info.heap_start,
            start_info.heap_len,
        ],
    );

    let mut req_buf = [0u8; 64];
    loop {
        let Ok((tag, len)) = syscall_recv(cmd_ep, RecvMode::Blocking, &mut req_buf) else {
            let _ = syscall_yield();
            continue;
        };
        if tag != BERTH_PARSE_REQ_TAG {
            continue;
        }
        let Ok(req) = BerthParseReq::decode_exact(&req_buf[..len]) else {
            continue;
        };

        if req.flags == FLAG_TRIGGER_CRASH {
            let _ = syscall_trace(
                TRACE_BERTH_CRASH_TRIGGER,
                TraceLevel::Warn,
                &[req.pid.0, req.epoch.0, req.flags as u64, 0],
            );
            // Gate 3: Deliberate `#UD` proving Ring-3 Berth crash containment.
            unsafe { asm!("ud2", options(noreturn)) }
        }

        let reply_ep = if req.reply_ep_slot != 0 {
            CapSlot(req.reply_ep_slot)
        } else if let Some(ep) = default_reply_ep {
            ep
        } else {
            continue;
        };

        // Query immutable ELF image length via `CAP_IMAGE_READ`.
        let Ok(img_len_u64) =
            syscall_cap_invoke(req.img_cap_slot, cap_invoke::IMAGE_READ_LEN, 0, 0, 0)
        else {
            send_parse_failed(reply_ep, req.pid, req.epoch, ParseError::InvalidElf);
            continue;
        };
        if img_len_u64 > MAX_ELF_IMAGE_BYTES as u64 {
            send_parse_failed(reply_ep, req.pid, req.epoch, ParseError::ResourceExhaustion);
            continue;
        }
        let img_len = img_len_u64 as usize;

        let img_buf = &mut unsafe { ELF_IMAGE_BUF.get_mut() }[..img_len];

        let mut offset = 0usize;
        let mut read_ok = true;
        while offset < img_len {
            let chunk = (img_len - offset).min(IMAGE_CHUNK_BYTES);
            let dst_ptr = img_buf[offset..].as_mut_ptr() as usize as u64;
            match syscall_cap_invoke(
                req.img_cap_slot,
                cap_invoke::IMAGE_READ_SLICE,
                offset as u64,
                dst_ptr,
                chunk as u64,
            ) {
                Ok(n) if n > 0 => offset += n as usize,
                _ => {
                    read_ok = false;
                    break;
                }
            }
        }
        if !read_ok {
            send_parse_failed(reply_ep, req.pid, req.epoch, ParseError::InvalidElf);
            continue;
        }

        let wire_out = unsafe { WIRE_OUT_BUF.get_mut() };
        let Ok(wire_len) = halos_berth::parse_image_to_wire(req.pid, req.epoch, img_buf, wire_out)
        else {
            send_parse_failed(reply_ep, req.pid, req.epoch, ParseError::ResourceExhaustion);
            continue;
        };

        let _ = syscall_trace(
            TRACE_BERTH_PARSED,
            TraceLevel::Info,
            &[req.pid.0, req.epoch.0, img_len as u64, wire_len as u64],
        );

        let _ = syscall_send(reply_ep, BERTH_PARSE_REPLY_TAG, &wire_out[..wire_len]);
    }
}
