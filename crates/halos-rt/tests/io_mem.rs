//! Strict-provenance, Miri-verified tests for `halos-rt::io_mem` (`MmioRegion`
//! & `DmaRegion`) bounds and alignment checks (`QA-027 §3`).

#![forbid(unsafe_code)]

use halos_abi::{DmaPerm, IoVa};
use halos_rt::{IoMemError, with_host_dma, with_host_mmio};

#[repr(C, align(8))]
struct AlignedBuf([u8; 64]);

#[test]
fn mmio_region_volatile_widths_alignment_and_bounds() {
    let mut backing = AlignedBuf([0u8; 64]);
    with_host_mmio(&mut backing.0, |mmio| {
        assert_eq!(mmio.len(), 64);
        assert!(!mmio.is_empty());

        mmio.write_u8(0, 0xAB).unwrap();
        assert_eq!(mmio.read_u8(0).unwrap(), 0xAB);

        mmio.write_u16(2, 0x1234).unwrap();
        assert_eq!(mmio.read_u16(2).unwrap(), 0x1234);

        mmio.write_u32(4, 0xDEAD_BEEF).unwrap();
        assert_eq!(mmio.read_u32(4).unwrap(), 0xDEAD_BEEF);

        mmio.write_u64(8, 0x0123_4567_89AB_CDEF).unwrap();
        assert_eq!(mmio.read_u64(8).unwrap(), 0x0123_4567_89AB_CDEF);

        mmio.write_u64_lo_hi(16, 0xCAFE_BABE_1122_3344).unwrap();
        assert_eq!(mmio.read_u64_lo_hi(16).unwrap(), 0xCAFE_BABE_1122_3344);
        assert_eq!(mmio.read_u32(16).unwrap(), 0x1122_3344);
        assert_eq!(mmio.read_u32(20).unwrap(), 0xCAFE_BABE);
        mmio.fence_io();

        // Alignment failures fail closed.
        assert_eq!(mmio.read_u16(1), Err(IoMemError::Unaligned));
        assert_eq!(mmio.write_u16(3, 0), Err(IoMemError::Unaligned));
        assert_eq!(mmio.read_u32(2), Err(IoMemError::Unaligned));
        assert_eq!(mmio.read_u64(4), Err(IoMemError::Unaligned));

        // Out-of-bounds and overflow failures fail closed.
        assert_eq!(mmio.read_u8(64), Err(IoMemError::OutOfBounds));
        assert_eq!(mmio.read_u16(63), Err(IoMemError::OutOfBounds));
        assert_eq!(mmio.read_u32(62), Err(IoMemError::OutOfBounds));
        assert_eq!(mmio.read_u64(60), Err(IoMemError::OutOfBounds));
        assert_eq!(mmio.read_u64_lo_hi(60), Err(IoMemError::OutOfBounds));
        assert_eq!(mmio.read_u32(usize::MAX - 1), Err(IoMemError::OutOfBounds));
    })
    .unwrap();

    // Empty slice rejected.
    let mut empty = [];
    assert_eq!(with_host_mmio(&mut empty, |_| ()), Err(IoMemError::InvalidBase));
}

#[test]
fn dma_region_volatile_io_iova_and_bounds() {
    let mut backing = AlignedBuf([0u8; 64]);
    let base_iova = IoVa(0x0000_0001_0000_2000);
    with_host_dma(&mut backing.0, base_iova, DmaPerm::Bidirectional, |dma| {
        assert_eq!(dma.len(), 64);
        assert_eq!(dma.iova(), base_iova);
        assert_eq!(dma.region_id(), None);
        assert_eq!(dma.perm(), DmaPerm::Bidirectional);

        assert_eq!(
            dma.iova_at(16, 32).unwrap(),
            IoVa(0x0000_0001_0000_2010)
        );
        assert_eq!(dma.iova_at(48, 32), Err(IoMemError::OutOfBounds));

        dma.write_u64(0, 0xFEED_FACE_0102_0304).unwrap();
        assert_eq!(dma.read_u64(0).unwrap(), 0xFEED_FACE_0102_0304);

        let payload = *b"HALOS-DMA-VOLATILE";
        dma.write_bytes(16, &payload).unwrap();
        let mut out = [0u8; 18];
        dma.read_bytes(16, &mut out).unwrap();
        assert_eq!(out, payload);

        dma.zero_range(16, 18).unwrap();
        dma.read_bytes(16, &mut out).unwrap();
        assert_eq!(out, [0u8; 18]);

        // Bounds & alignment checks.
        assert_eq!(dma.write_bytes(60, &[1, 2, 3, 4, 5]), Err(IoMemError::OutOfBounds));
        assert_eq!(dma.read_bytes(61, &mut [0u8; 4]), Err(IoMemError::OutOfBounds));
        assert_eq!(dma.zero_range(32, 33), Err(IoMemError::OutOfBounds));
        assert_eq!(dma.write_u32(2, 7), Err(IoMemError::Unaligned));
    })
    .unwrap();

    // Verify directional permissions preserved on host-backed DMA regions.
    for perm in [DmaPerm::DevRead, DmaPerm::DevWrite, DmaPerm::Bidirectional] {
        with_host_dma(&mut backing.0, base_iova, perm, |dma| {
            assert_eq!(dma.perm(), perm);
            assert_eq!(dma.region_id(), None);
        })
        .unwrap();
    }
}
