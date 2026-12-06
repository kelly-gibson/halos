//! `#![no_std]` + `#![forbid(unsafe_code)]` hygiene, layout, and normative
//! bit-packing tests for `halos-cap`.

#![no_std]
#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};

use halos_abi::{
    CapSlot, Capability, DomainId, Epoch, MAX_CSPACE_SLOTS, Protection, RegionId, SyscallStatus,
};
use halos_cap::{
    AuthorityGrant, CSpace, CSpaceEntry, CSpaceKind, CapAuthority, CapClass, CapDomainTable,
    CapError, CapSecret, EPOCH_SHIFT, MAC_MASK, MAC_SHIFT, MAX_CAP_DOMAINS, RIGHTS_SHIFT,
    TARGET_SHIFT,
};

const TEST_SECRET: CapSecret = CapSecret::new([
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
    0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x09,
]);

#[test]
fn no_std_types_and_constants_match_spec() {
    assert_eq!(size_of::<CapClass>(), size_of::<u8>());
    assert_eq!(align_of::<CapClass>(), align_of::<u8>());
    assert_eq!(size_of::<Capability>(), 16);
    assert_eq!(CSpace::capacity(), MAX_CSPACE_SLOTS);
    assert_eq!(MAX_CSPACE_SLOTS, 64);
    assert_eq!(CapDomainTable::capacity(), MAX_CAP_DOMAINS);
    assert_eq!(MAX_CAP_DOMAINS, 64);

    assert_eq!(TARGET_SHIFT, 0);
    assert_eq!(EPOCH_SHIFT, 64);
    assert_eq!(RIGHTS_SHIFT, 96);
    assert_eq!(MAC_SHIFT, 104);
    assert_eq!(MAC_MASK, 0x00FF_FFFF);
}

#[test]
fn normative_u128_bit_layout_packing() {
    let auth = CapAuthority::new(TEST_SECRET);
    let region = RegionId(0x0123_4567_89AB_CDEF);
    let epoch = Epoch(0xDEAD_BEEF_CAFE_BABE);
    let rights = Protection::ReadExecute;

    let cap = auth.mint_memory(region, epoch, rights);
    let raw = cap.0;

    // bits 0..64: region_id
    assert_eq!(raw as u64, region.0);
    // bits 64..96: epoch_lo32
    assert_eq!((raw >> 64) as u32, epoch.low32());
    // bits 96..104: Protection discriminant
    assert_eq!((raw >> 96) as u8, rights as u8);
    // bits 104..128: 24-bit MAC fits within 24 bits (no upper leakage)
    assert_eq!((raw >> 104) >> 24, 0);

    let decoded = auth.decode_memory(cap).expect("freshly minted cap decodes");
    assert_eq!(decoded.region, region);
    assert_eq!(decoded.rights, rights);
    assert_eq!(decoded.epoch, Epoch(epoch.low32() as u64));
}

#[test]
fn cap_class_const_bitflags_complete_and_disjoint() {
    const ALL_INDIVIDUAL: [CapClass; 8] = [
        CapClass::PROC_LIFECYCLE,
        CapClass::IPC_ROUTE,
        CapClass::OBSERVE,
        CapClass::SANDBOX,
        CapClass::CONSTRUCT,
        CapClass::ENDPOINT_SEND,
        CapClass::ENDPOINT_RECV,
        CapClass::IMAGE_READ,
    ];

    let mut combined = CapClass::NONE;
    for flag in ALL_INDIVIDUAL {
        assert!(!flag.is_empty());
        assert_eq!(flag.bits().count_ones(), 1);
        assert!(combined.intersection(flag).is_empty());
        combined = combined.union(flag);
    }
    assert_eq!(combined, CapClass::ALL);
    assert_eq!(combined.bits(), 0xFF);
    assert!(CapClass::SENTINEL_CORE.is_subset_of(CapClass::ALL));
    assert!(CapClass::CONSTRUCT.is_subset_of(CapClass::SENTINEL_CORE));
    assert!(!CapClass::IMAGE_READ.is_subset_of(CapClass::SENTINEL_CORE));
    assert_eq!(
        CapClass::SENTINEL_CORE.difference(CapClass::CONSTRUCT),
        CapClass::PROC_LIFECYCLE
            .union(CapClass::IPC_ROUTE)
            .union(CapClass::OBSERVE)
            .union(CapClass::SANDBOX)
    );
}

#[test]
fn cspace_basic_slot_lifecycle_and_bounds() {
    let auth = CapAuthority::new(TEST_SECRET);
    let mut cspace = CSpace::new();
    assert!(cspace.is_empty());
    assert_eq!(cspace.len(), 0);

    let mem_cap = auth.mint_memory(RegionId(7), Epoch(1), Protection::ReadWrite);
    let auth_cap = auth.mint_authority(99, Epoch(1), CapClass::IMAGE_READ);

    let s0 = cspace.insert(CSpaceEntry::memory(mem_cap)).unwrap();
    let s1 = cspace.insert(CSpaceEntry::authority(auth_cap)).unwrap();
    assert_eq!(s0, CapSlot(0));
    assert_eq!(s1, CapSlot(1));
    assert_eq!(cspace.len(), 2);

    // Explicit slot insertion and collision checks
    let s5 = CapSlot(5);
    cspace.insert_at(s5, CSpaceEntry::memory(mem_cap)).unwrap();
    assert_eq!(
        cspace.insert_at(s5, CSpaceEntry::memory(mem_cap)),
        Err(CapError::SlotOccupied)
    );
    assert_eq!(
        cspace.insert_at(CapSlot(MAX_CSPACE_SLOTS as u32), CSpaceEntry::memory(mem_cap)),
        Err(CapError::InvalidSlot)
    );
    assert_eq!(cspace.get(CapSlot(2)), Err(CapError::SlotEmpty));
    assert_eq!(
        cspace.get(CapSlot(MAX_CSPACE_SLOTS as u32)),
        Err(CapError::InvalidSlot)
    );

    // Kind mismatch checks on slot validation
    assert_eq!(
        cspace.validate_slot_memory(&auth, s1, RegionId(99), Epoch(1), Protection::ReadOnly),
        Err(CapError::KindMismatch)
    );
    assert_eq!(
        cspace.validate_slot_authority(&auth, s0, 7, Epoch(1), CapClass::IMAGE_READ),
        Err(CapError::KindMismatch)
    );

    // Valid lookups succeed
    let grant = cspace
        .validate_slot_memory(&auth, s0, RegionId(7), Epoch(1), Protection::ReadOnly)
        .unwrap();
    assert_eq!(grant.region, RegionId(7));
    assert_eq!(grant.rights, Protection::ReadWrite);

    let agrant: AuthorityGrant = cspace
        .validate_slot_authority(&auth, s1, 99, Epoch(1), CapClass::IMAGE_READ)
        .unwrap();
    assert_eq!(agrant.subject, 99);
    assert_eq!(agrant.class, CapClass::IMAGE_READ);

    // Remove and reuse lowest free slot
    let removed = cspace.remove(s0).unwrap();
    assert_eq!(removed.kind, CSpaceKind::Memory);
    assert_eq!(cspace.len(), 2);
    let reused = cspace.insert(CSpaceEntry::authority(auth_cap)).unwrap();
    assert_eq!(reused, CapSlot(0));

    cspace.clear();
    assert!(cspace.is_empty());
    assert_eq!(cspace.len(), 0);
}

#[test]
fn cspace_capacity_exhaustion_returns_full() {
    let auth = CapAuthority::new(TEST_SECRET);
    let mut cspace = CSpace::new();

    for i in 0..MAX_CSPACE_SLOTS {
        let cap = auth.mint_memory(RegionId(i as u64), Epoch(1), Protection::ReadOnly);
        let slot = cspace.insert(CSpaceEntry::memory(cap)).unwrap();
        assert_eq!(slot, CapSlot(i as u32));
    }
    assert_eq!(cspace.len(), MAX_CSPACE_SLOTS);

    let extra = auth.mint_memory(RegionId(999), Epoch(1), Protection::ReadOnly);
    assert_eq!(
        cspace.insert(CSpaceEntry::memory(extra)),
        Err(CapError::CSpaceFull)
    );
}

#[test]
fn error_to_syscall_status_mapping_is_total() {
    assert_eq!(
        CapError::InvalidMac.to_syscall_status(),
        SyscallStatus::InvalidCapability
    );
    assert_eq!(
        CapError::StaleEpoch.to_syscall_status(),
        SyscallStatus::StaleEpoch
    );
    assert_eq!(
        CapError::RightsEscalation.to_syscall_status(),
        SyscallStatus::PermissionDenied
    );
    assert_eq!(
        CapError::CSpaceFull.to_syscall_status(),
        SyscallStatus::CapacityExceeded
    );
    assert_eq!(
        CapError::DomainNotFound.to_syscall_status(),
        SyscallStatus::NotFound
    );
}

#[test]
fn domain_table_works_in_no_std() {
    let mut table = CapDomainTable::new();
    let e = table
        .register_root(DomainId(1), CapClass::SENTINEL_CORE)
        .unwrap();
    assert_eq!(table.len(), 1);
    assert_eq!(table.check_access(DomainId(1), CapClass::CONSTRUCT, e), Ok(()));
}

#[test]
fn secret_and_authority_debug_are_redacted() {
    use core::fmt::Write;

    struct Buf {
        data: [u8; 128],
        len: usize,
    }
    impl Write for Buf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let b = s.as_bytes();
            let take = b.len().min(self.data.len() - self.len);
            self.data[self.len..self.len + take].copy_from_slice(&b[..take]);
            self.len += take;
            Ok(())
        }
    }

    let mut s_buf = Buf { data: [0; 128], len: 0 };
    write!(&mut s_buf, "{TEST_SECRET:?}").unwrap();
    assert_eq!(
        core::str::from_utf8(&s_buf.data[..s_buf.len]).unwrap(),
        "CapSecret([REDACTED])"
    );

    let auth = CapAuthority::new(TEST_SECRET);
    let mut a_buf = Buf { data: [0; 128], len: 0 };
    write!(&mut a_buf, "{auth:?}").unwrap();
    assert_eq!(
        core::str::from_utf8(&a_buf.data[..a_buf.len]).unwrap(),
        "CapAuthority([REDACTED])"
    );
}
