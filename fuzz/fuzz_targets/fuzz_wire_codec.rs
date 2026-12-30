#![no_main]

use halos_abi::io::{
    ConsoleReqHeader, ConsoleRespHeader, DmaGrantInfo, IoQueueChainHeader, IoQueueCqe,
    IoQueueSetupInfo, IoQueueSetupReq, NetReqHeader, NetRespHeader, PciBarMapInfo, RngReqHeader,
    RngRespHeader,
};
use halos_abi::privileged::{
    ActivateProcess, BerthCommand, BerthEvent, ConstructAddressSpaceCmd, CreateProcessCmd,
    DestroyProcess, ManageDomainCmd, RebindCapabilitiesCmd, SuspendProcess,
};
use halos_abi::storage::{
    BlkReqHeader, BlkRespHeader, VfsAdminCmd, VfsAdminReply, decode_vfs_request,
    decode_vfs_response,
};
use halos_abi::topology::SystemBootManifest;
use halos_abi::{
    CapTransfer, LogicActionReply, ModuleId, RecvMeta, TraceCtrlCmd, TraceCtrlReply, WireCodec,
};
use halos_trace::{
    HTRACE02_HEADER_SIZE, Htrace02FrameHeader, Htrace02PayloadRef, Htrace02StreamVerifier,
    PROBE_EVENT_WIRE_SIZE, ProbeEvent, decode_htrace02_frame, decode_htrace02_frame_exact,
};
use libfuzzer_sys::fuzz_target;

fn check_roundtrip<T: WireCodec + PartialEq + core::fmt::Debug>(data: &[u8], buf: &mut [u8]) {
    if let Ok(decoded) = T::decode_exact(data) {
        if let Ok(n) = decoded.encode_to_slice(buf) {
            let reparsed = T::decode_exact(&buf[..n]).expect("re-encoded WireCodec must decode");
            assert_eq!(decoded, reparsed);
        }
    }
}

fn exercise_htrace_frame(buf: &[u8]) {
    let _ = Htrace02FrameHeader::decode_bytes(buf);
    if let Ok((_hdr, payload, _consumed)) = decode_htrace02_frame(buf) {
        match payload {
            Htrace02PayloadRef::SessionStart(_)
            | Htrace02PayloadRef::DropAudit(_)
            | Htrace02PayloadRef::UnitHotSwap(_)
            | Htrace02PayloadRef::ProbeEventBatch(_)
            | Htrace02PayloadRef::AggSnapshotBatch { .. }
            | Htrace02PayloadRef::TopologySymbolBatch(_) => {}
        }
    }
    let _ = decode_htrace02_frame_exact(buf);

    let mut verifier = Htrace02StreamVerifier::new();
    let _ = verifier.verify_stream(buf, |_hdr, _payload| {});
}

fuzz_target!(|data: &[u8]| {
    let mut enc_buf = vec![0u8; 64 * 1024];

    // 1. SystemBootManifest (`HTOPOMAN`) zero-stack decoder
    let mod1 = ModuleId::new(1).expect("mod 1");
    let mut topo_manifest = Box::new(SystemBootManifest::empty(mod1, mod1));
    let _ = topo_manifest.decode_exact_into(data);

    // 2. Core privileged & IPC WireCodec decoders + round-trip stability
    check_roundtrip::<CreateProcessCmd>(data, &mut enc_buf);
    check_roundtrip::<ConstructAddressSpaceCmd>(data, &mut enc_buf);
    check_roundtrip::<ActivateProcess>(data, &mut enc_buf);
    check_roundtrip::<SuspendProcess>(data, &mut enc_buf);
    check_roundtrip::<DestroyProcess>(data, &mut enc_buf);
    check_roundtrip::<RebindCapabilitiesCmd>(data, &mut enc_buf);
    check_roundtrip::<ManageDomainCmd>(data, &mut enc_buf);
    check_roundtrip::<BerthCommand>(data, &mut enc_buf);
    let _ = BerthEvent::decode_exact(data);
    check_roundtrip::<CapTransfer>(data, &mut enc_buf);
    check_roundtrip::<LogicActionReply>(data, &mut enc_buf);
    check_roundtrip::<RecvMeta>(data, &mut enc_buf);

    // 3. Storage / VFS / VirtIO / IoQueue / TraceCtrl wire codecs
    let _ = decode_vfs_request(data);
    let _ = decode_vfs_response(data);
    check_roundtrip::<VfsAdminCmd>(data, &mut enc_buf);
    check_roundtrip::<VfsAdminReply>(data, &mut enc_buf);
    check_roundtrip::<BlkReqHeader>(data, &mut enc_buf);
    check_roundtrip::<BlkRespHeader>(data, &mut enc_buf);
    check_roundtrip::<ConsoleReqHeader>(data, &mut enc_buf);
    check_roundtrip::<ConsoleRespHeader>(data, &mut enc_buf);
    check_roundtrip::<RngReqHeader>(data, &mut enc_buf);
    check_roundtrip::<RngRespHeader>(data, &mut enc_buf);
    check_roundtrip::<NetReqHeader>(data, &mut enc_buf);
    check_roundtrip::<NetRespHeader>(data, &mut enc_buf);
    check_roundtrip::<PciBarMapInfo>(data, &mut enc_buf);
    check_roundtrip::<DmaGrantInfo>(data, &mut enc_buf);
    check_roundtrip::<IoQueueSetupReq>(data, &mut enc_buf);
    check_roundtrip::<IoQueueSetupInfo>(data, &mut enc_buf);
    check_roundtrip::<IoQueueChainHeader>(data, &mut enc_buf);
    check_roundtrip::<IoQueueCqe>(data, &mut enc_buf);
    check_roundtrip::<TraceCtrlCmd>(data, &mut enc_buf);
    check_roundtrip::<TraceCtrlReply>(data, &mut enc_buf);

    // 4. HTrace binary `ProbeEvent` + `HTRACE02` stream/frame decoders
    if data.len() >= PROBE_EVENT_WIRE_SIZE {
        let _ = ProbeEvent::decode_bytes(&data[..PROBE_EVENT_WIRE_SIZE]);
    }
    exercise_htrace_frame(data);

    // 5. BLAKE3-resealed HTRACE02 frame (penetrates digest check into all 6 payload kinds)
    if data.len() >= HTRACE02_HEADER_SIZE && data.len() <= 16 * 1024 {
        let mut resealed = data.to_vec();
        let payload_len = (resealed.len() - HTRACE02_HEADER_SIZE) as u32;
        resealed[0x00..0x08].copy_from_slice(b"HTRACE02");
        resealed[0x08..0x0A].copy_from_slice(&2u16.to_le_bytes());
        resealed[0x0B] = 0; // flags = 0
        resealed[0x0C..0x10].copy_from_slice(&payload_len.to_le_bytes());
        if u64::from_le_bytes(resealed[0x10..0x18].try_into().expect("8B")) == 0 {
            resealed[0x10..0x18].copy_from_slice(&1u64.to_le_bytes());
        }
        let mut prefix = [0u8; 32];
        prefix.copy_from_slice(&resealed[0x00..0x20]);
        let digest = Htrace02FrameHeader::compute_digest(&prefix, &resealed[HTRACE02_HEADER_SIZE..]);
        resealed[0x20..0x40].copy_from_slice(&digest);
        exercise_htrace_frame(&resealed);
    }
});
