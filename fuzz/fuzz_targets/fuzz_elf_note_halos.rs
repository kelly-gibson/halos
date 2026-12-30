#![no_main]

use halos_abi::memory::{ProgramAbi, RuntimeSubstrate};
use halos_abi::privileged::{MAX_SEGMENTS, ManifestBuf, SegmentPerms};
use halos_abi::{Epoch, FRAME_SIZE, ProcessId};
use halos_berth::{USER_VA_LIMIT, parse_elf64_into, parse_image_to_wire};
use libfuzzer_sys::fuzz_target;

const fn page_floor(addr: u64) -> u64 {
    addr & !(FRAME_SIZE as u64 - 1)
}

const fn page_ceil(addr: u64) -> u64 {
    let mask = FRAME_SIZE as u64 - 1;
    (addr + mask) & !mask
}

fn verify_accepted_manifest(manifest: &ManifestBuf, image_len: usize) {
    assert!(manifest.abi.is_well_formed());
    assert!(
        !(manifest.abi.substrate == RuntimeSubstrate::SystemVAmd64 && manifest.abi.is_stackless())
    );
    if manifest.abi.substrate != RuntimeSubstrate::SystemVAmd64 {
        assert!(manifest.validated_cspace_layout().is_some());
    }
    assert!(!(manifest.abi.is_stackless() && manifest.tls.is_some()));

    let segs = manifest.segments();
    assert!(!segs.is_empty() && segs.len() <= MAX_SEGMENTS);

    let mut ranges = [(0u64, 0u64); MAX_SEGMENTS];
    for (idx, seg) in segs.iter().enumerate() {
        assert!(matches!(
            seg.perms,
            SegmentPerms::ReadOnly
                | SegmentPerms::ReadWrite
                | SegmentPerms::ReadExecute
                | SegmentPerms::RelRo
        ));
        assert!(seg.mem_size > 0);
        assert!(seg.file_size <= seg.mem_size);
        let src_end = seg
            .source_offset
            .checked_add(seg.file_size)
            .expect("source_offset + file_size overflow");
        assert!(src_end <= image_len as u64);
        let seg_end = seg
            .virt_addr
            .checked_add(seg.mem_size)
            .expect("virt_addr + mem_size overflow");
        let ps = page_floor(seg.virt_addr);
        let pe = page_ceil(seg_end);
        assert!(ps >= FRAME_SIZE as u64 && pe > ps && pe <= USER_VA_LIMIT);
        ranges[idx] = (ps, pe);
    }

    for i in 0..segs.len() {
        for j in (i + 1)..segs.len() {
            assert!(!(ranges[i].0 < ranges[j].1 && ranges[j].0 < ranges[i].1));
        }
    }

    let entry_in_rx = segs.iter().any(|s| {
        s.perms == SegmentPerms::ReadExecute
            && manifest.entry_point >= s.virt_addr
            && (manifest.entry_point - s.virt_addr) < s.file_size
    });
    assert!(entry_in_rx, "accepted ELF entry_point outside RX file_size");

    for reloc in manifest.relocations() {
        let end = reloc
            .at_virt_addr
            .checked_add(8)
            .expect("relocation end overflow");
        let ok = segs.iter().any(|s| {
            s.perms.permits_relocation()
                && reloc.at_virt_addr >= s.virt_addr
                && end <= s.virt_addr + s.mem_size
        });
        assert!(ok, "NO-TEXT-RELOC-EVER violated by accepted relocation");
    }
}

fuzz_target!(|data: &[u8]| {
    let pid = ProcessId::new(3).expect("valid pid");
    let epoch = Epoch::INITIAL;

    let mut manifest = Box::new(ManifestBuf::new(
        pid,
        epoch,
        ProgramAbi::systemv_amd64(1),
        0,
    ));
    if parse_elf64_into(pid, epoch, data, &mut manifest).is_ok() {
        verify_accepted_manifest(&manifest, data.len());
    } else {
        assert_eq!(manifest.segment_count, 0);
        assert_eq!(manifest.relocation_count, 0);
        assert_eq!(manifest.cspace_slot_count, 0);
    }

    let mut wire = vec![0u8; 32 * 1024];
    let _ = parse_image_to_wire(pid, epoch, data, &mut wire);
});
