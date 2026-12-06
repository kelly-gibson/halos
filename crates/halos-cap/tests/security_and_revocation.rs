//! Security, forgery, attenuation, epoch-rebind, and delegation-revocation
//! verification suite for `halos-cap`.

#![no_std]
#![forbid(unsafe_code)]

use halos_abi::{CapSlot, Capability, DomainId, Epoch, Protection, RegionId};
use halos_cap::{
    CSpace, CSpaceEntry, CapAuthority, CapClass, CapDomainTable, CapError, CapSecret,
    DeviceIoGrant, IoClass, MAX_CAP_DOMAINS,
};

const SECRET_A: CapSecret = CapSecret::new([
    0xA5, 0x5A, 0x13, 0x37, 0x42, 0x24, 0x99, 0x66, 0x0F, 0xF0, 0xC3, 0x3C, 0x81, 0x18, 0x7E, 0xE7,
    0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
]);

const SECRET_B: CapSecret = CapSecret::new([
    0x5A, 0xA5, 0x37, 0x13, 0x24, 0x42, 0x66, 0x99, 0xF0, 0x0F, 0x3C, 0xC3, 0x18, 0x81, 0xE7, 0x7E,
    0xEF, 0xBE, 0xAD, 0xDE, 0xBE, 0xBA, 0xFE, 0xCA, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
]);

// ── 1. Bit-level MAC forgery tests (every bit 0..128) ──────────────────────

#[test]
fn flipping_any_single_bit_of_memory_capability_fails_validation() {
    let auth = CapAuthority::new(SECRET_A);
    let region = RegionId(0x4242_1234_5678_9ABC);
    let epoch = Epoch(0x0000_0007_0000_002A);
    let rights = Protection::ReadWrite;

    let cap = auth.mint_memory(region, epoch, rights);
    assert!(auth.validate_memory(cap, region, epoch, rights).is_ok());

    for bit in 0u32..128u32 {
        let corrupted = Capability(cap.0 ^ (1u128 << bit));
        assert_eq!(
            auth.decode_memory(corrupted),
            Err(CapError::InvalidMac),
            "single-bit flip at bit {bit} must fail MAC verification"
        );
        assert_eq!(
            auth.validate_memory(corrupted, region, epoch, Protection::ReadOnly),
            Err(CapError::InvalidMac),
            "validate_memory must reject flip at bit {bit}"
        );
    }
}

#[test]
fn flipping_any_single_bit_of_authority_capability_fails_validation() {
    let auth = CapAuthority::new(SECRET_A);
    let subject = 0xDEAD_C0DE_0000_0077;
    let epoch = Epoch(1337);
    let class = CapClass::SENTINEL_CORE;

    let cap = auth.mint_authority(subject, epoch, class);
    assert!(auth.validate_authority(cap, subject, epoch, CapClass::CONSTRUCT).is_ok());

    for bit in 0u32..128u32 {
        let corrupted = Capability(cap.0 ^ (1u128 << bit));
        assert_eq!(
            auth.decode_authority(corrupted),
            Err(CapError::InvalidMac),
            "single-bit flip at bit {bit} must fail authority MAC verification"
        );
        assert_eq!(
            auth.validate_authority(corrupted, subject, epoch, CapClass::NONE),
            Err(CapError::InvalidMac),
            "validate_authority must reject flip at bit {bit}"
        );
    }
}

#[test]
fn capability_minted_under_different_kernel_secret_is_rejected() {
    let auth_a = CapAuthority::new(SECRET_A);
    let auth_b = CapAuthority::new(SECRET_B);

    let mem = auth_a.mint_memory(RegionId(1), Epoch(1), Protection::ReadOnly);
    assert_eq!(auth_b.decode_memory(mem), Err(CapError::InvalidMac));

    let authority = auth_a.mint_authority(1, Epoch(1), CapClass::OBSERVE);
    assert_eq!(auth_b.decode_authority(authority), Err(CapError::InvalidMac));
}

#[test]
fn reseed_secret_invalidates_prior_memory_and_authority_tokens() {
    let mut auth = CapAuthority::new(SECRET_A);
    let region = RegionId(0xCAFE_BABE);
    let subject = 0xDEAD_BEEFu64;
    let epoch = Epoch(7);

    let old_mem = auth.mint_memory(region, epoch, Protection::ReadWrite);
    let old_auth = auth.mint_authority(subject, epoch, CapClass::SENTINEL_CORE);

    assert!(
        auth.validate_memory(old_mem, region, epoch, Protection::ReadWrite)
            .is_ok()
    );
    assert!(
        auth.validate_authority(old_auth, subject, epoch, CapClass::CONSTRUCT)
            .is_ok()
    );

    auth.reseed_secret(SECRET_B);

    // Prior memory and authority tokens must immediately fail with InvalidMac.
    assert_eq!(auth.decode_memory(old_mem), Err(CapError::InvalidMac));
    assert_eq!(
        auth.validate_memory(old_mem, region, epoch, Protection::ReadOnly),
        Err(CapError::InvalidMac)
    );
    assert_eq!(auth.decode_authority(old_auth), Err(CapError::InvalidMac));
    assert_eq!(
        auth.validate_authority(old_auth, subject, epoch, CapClass::NONE),
        Err(CapError::InvalidMac)
    );

    // Newly minted tokens under SECRET_B validate cleanly and match a fresh authority.
    let new_mem = auth.mint_memory(region, epoch, Protection::ReadWrite);
    let new_auth = auth.mint_authority(subject, epoch, CapClass::SENTINEL_CORE);
    assert!(
        auth.validate_memory(new_mem, region, epoch, Protection::ReadWrite)
            .is_ok()
    );
    assert!(
        auth.validate_authority(new_auth, subject, epoch, CapClass::CONSTRUCT)
            .is_ok()
    );

    let fresh_b = CapAuthority::new(SECRET_B);
    assert!(
        fresh_b
            .validate_memory(new_mem, region, epoch, Protection::ReadWrite)
            .is_ok()
    );
    assert!(
        fresh_b
            .validate_authority(new_auth, subject, epoch, CapClass::CONSTRUCT)
            .is_ok()
    );
}

// ── 2. Cross-kind token confusion tests ────────────────────────────────────

#[test]
fn memory_and_authority_tokens_cannot_be_confused_even_with_identical_payload() {
    let auth = CapAuthority::new(SECRET_A);
    let id = 0x1111_2222_3333_4444u64;
    let epoch = Epoch(42);

    // Choose identical raw rights byte: Protection::ReadWrite as u8 == 1 == CapClass::PROC_LIFECYCLE.bits()
    assert_eq!(Protection::ReadWrite as u8, CapClass::PROC_LIFECYCLE.bits());

    let mem_cap = auth.mint_memory(RegionId(id), epoch, Protection::ReadWrite);
    let auth_cap = auth.mint_authority(id, epoch, CapClass::PROC_LIFECYCLE);

    // Low 104 bits are identical, yet MACs MUST differ due to domain separation.
    assert_eq!(mem_cap.0 & ((1u128 << 104) - 1), auth_cap.0 & ((1u128 << 104) - 1));
    assert_ne!(mem_cap, auth_cap);

    // Memory token cannot decode or validate as authority token
    assert_eq!(auth.decode_authority(mem_cap), Err(CapError::InvalidMac));
    assert_eq!(
        auth.validate_authority(mem_cap, id, epoch, CapClass::PROC_LIFECYCLE),
        Err(CapError::InvalidMac)
    );

    // Authority token cannot decode or validate as memory token
    assert_eq!(auth.decode_memory(auth_cap), Err(CapError::InvalidMac));
    assert_eq!(
        auth.validate_memory(auth_cap, RegionId(id), epoch, Protection::ReadWrite),
        Err(CapError::InvalidMac)
    );
}

// ── 3. 32-bit epoch mismatch & CSpace restart rebind tests ─────────────────

#[test]
fn epoch_mismatch_rejected_and_32_bit_epoch_comparison_matches_spec() {
    let auth = CapAuthority::new(SECRET_A);
    let region = RegionId(10);
    let gen1 = Epoch(1);
    let gen2 = gen1.checked_next().unwrap();

    let cap = auth.mint_memory(region, gen1, Protection::ReadWrite);

    // Exact match succeeds
    let grant = auth
        .validate_memory(cap, region, gen1, Protection::ReadWrite)
        .unwrap();
    assert_eq!(grant.epoch, gen1);

    // Wrong target region rejected
    assert_eq!(
        auth.validate_memory(cap, RegionId(11), gen1, Protection::ReadOnly),
        Err(CapError::TargetMismatch)
    );

    // Stale epoch after generation bump is rejected in O(1)
    assert_eq!(
        auth.validate_memory(cap, region, gen2, Protection::ReadOnly),
        Err(CapError::StaleEpoch)
    );

    // Documented HALOS-MEMORY §6 32-bit comparison: high 32 bits do not affect
    // the 32-bit epoch field comparison.
    let wrapped_epoch = Epoch((1u64 << 32) | gen1.0);
    let wrapped_grant = auth
        .validate_memory(cap, region, wrapped_epoch, Protection::ReadWrite)
        .unwrap();
    assert_eq!(wrapped_grant.epoch, wrapped_epoch);
    assert_eq!(wrapped_grant.epoch.low32(), gen1.low32());
}

#[test]
fn cspace_rebind_memory_epoch_and_restart_preserve_slot_indices() {
    let auth = CapAuthority::new(SECRET_A);
    let mut cspace = CSpace::new();

    let epoch1 = Epoch(10);
    let epoch2 = Epoch(11);
    let epoch3 = Epoch(12);

    let r_arena = RegionId(1);
    let r_code = RegionId(2);
    let ep_id = 77u64;

    let slot_arena_rw = cspace
        .insert(CSpaceEntry::memory(
            auth.mint_memory(r_arena, epoch1, Protection::ReadWrite),
        ))
        .unwrap();
    let slot_arena_ro = cspace
        .insert(CSpaceEntry::memory(
            auth.mint_memory(r_arena, epoch1, Protection::ReadOnly),
        ))
        .unwrap();
    let slot_code_rx = cspace
        .insert(CSpaceEntry::memory(
            auth.mint_memory(r_code, epoch1, Protection::ReadExecute),
        ))
        .unwrap();
    let slot_ep = cspace
        .insert(CSpaceEntry::authority(
            auth.mint_authority(ep_id, epoch1, CapClass::ENDPOINT_SEND.union(CapClass::ENDPOINT_RECV)),
        ))
        .unwrap();

    // Rebind only r_arena to epoch2
    let rebound = cspace.rebind_memory_epoch(&auth, r_arena, epoch2);
    assert_eq!(rebound, 2);

    // Old epoch1 is now stale on r_arena slots; epoch2 succeeds on the exact same CapSlots
    assert_eq!(
        cspace.validate_slot_memory(&auth, slot_arena_rw, r_arena, epoch1, Protection::ReadOnly),
        Err(CapError::StaleEpoch)
    );
    let g_rw = cspace
        .validate_slot_memory(&auth, slot_arena_rw, r_arena, epoch2, Protection::ReadWrite)
        .unwrap();
    assert_eq!(g_rw.rights, Protection::ReadWrite);
    assert_eq!(g_rw.epoch, epoch2);

    let g_ro = cspace
        .validate_slot_memory(&auth, slot_arena_ro, r_arena, epoch2, Protection::ReadOnly)
        .unwrap();
    assert_eq!(g_ro.rights, Protection::ReadOnly);
    assert_eq!(
        cspace.validate_slot_memory(&auth, slot_arena_ro, r_arena, epoch2, Protection::ReadWrite),
        Err(CapError::InsufficientRights)
    );

    // Other region and authority slots remain untouched at epoch1
    assert!(
        cspace
            .validate_slot_memory(&auth, slot_code_rx, r_code, epoch1, Protection::ReadExecute)
            .is_ok()
    );
    assert!(
        cspace
            .validate_slot_authority(&auth, slot_ep, ep_id, epoch1, CapClass::ENDPOINT_SEND)
            .is_ok()
    );

    // Full process restart rebind advances ALL slots atomically to epoch3 without
    // changing any CapSlot index or rights.
    let all_rebound = cspace.rebind_all_for_restart(&auth, epoch3).unwrap();
    assert_eq!(all_rebound, 4);

    assert_eq!(slot_arena_rw, CapSlot(0));
    assert_eq!(slot_arena_ro, CapSlot(1));
    assert_eq!(slot_code_rx, CapSlot(2));
    assert_eq!(slot_ep, CapSlot(3));

    assert!(
        cspace
            .validate_slot_memory(&auth, slot_arena_rw, r_arena, epoch3, Protection::ReadWrite)
            .is_ok()
    );
    assert!(
        cspace
            .validate_slot_memory(&auth, slot_arena_ro, r_arena, epoch3, Protection::ReadOnly)
            .is_ok()
    );
    assert!(
        cspace
            .validate_slot_memory(&auth, slot_code_rx, r_code, epoch3, Protection::ReadExecute)
            .is_ok()
    );
    assert!(
        cspace
            .validate_slot_authority(&auth, slot_ep, ep_id, epoch3, CapClass::ENDPOINT_RECV)
            .is_ok()
    );

    // Previous epoch2 is now stale everywhere
    assert_eq!(
        cspace.validate_slot_memory(&auth, slot_arena_rw, r_arena, epoch2, Protection::ReadOnly),
        Err(CapError::StaleEpoch)
    );
}

#[test]
fn cspace_rebind_all_is_atomic_on_corrupted_slot() {
    let auth = CapAuthority::new(SECRET_A);
    let mut cspace = CSpace::new();

    let epoch1 = Epoch(5);
    let epoch2 = Epoch(6);
    let valid_cap = auth.mint_memory(RegionId(1), epoch1, Protection::ReadWrite);
    let forged_cap = Capability(valid_cap.0 ^ 1);

    let s0 = cspace.insert(CSpaceEntry::memory(valid_cap)).unwrap();
    let _s1 = cspace.insert(CSpaceEntry::memory(forged_cap)).unwrap();

    // Must fail with InvalidMac and leave s0 untouched at epoch1
    assert_eq!(
        cspace.rebind_all_for_restart(&auth, epoch2),
        Err(CapError::InvalidMac)
    );
    assert!(
        cspace
            .validate_slot_memory(&auth, s0, RegionId(1), epoch1, Protection::ReadWrite)
            .is_ok()
    );
    assert_eq!(
        cspace.validate_slot_memory(&auth, s0, RegionId(1), epoch2, Protection::ReadOnly),
        Err(CapError::StaleEpoch)
    );
}

// ── 4. Monotonic attenuation & rights-escalation rejection tests ───────────

#[test]
fn memory_attenuation_is_strictly_monotonic_and_wx_is_unrepresentable() {
    let auth = CapAuthority::new(SECRET_A);
    let region = RegionId(42);
    let epoch = Epoch(9);

    let rw = auth.mint_memory(region, epoch, Protection::ReadWrite);
    let rx = auth.mint_memory(region, epoch, Protection::ReadExecute);
    let ro = auth.mint_memory(region, epoch, Protection::ReadOnly);

    // Legal attenuations: RW -> RO, RX -> RO, same-level idempotent
    let rw_to_ro = auth
        .attenuate_memory(rw, epoch, Protection::ReadOnly)
        .expect("RW -> RO attenuation must succeed");
    assert_eq!(
        auth.validate_memory(rw_to_ro, region, epoch, Protection::ReadOnly)
            .unwrap()
            .rights,
        Protection::ReadOnly
    );
    assert_eq!(
        auth.validate_memory(rw_to_ro, region, epoch, Protection::ReadWrite),
        Err(CapError::InsufficientRights)
    );

    let rx_to_ro = auth
        .attenuate_memory(rx, epoch, Protection::ReadOnly)
        .expect("RX -> RO attenuation must succeed");
    assert_eq!(
        auth.validate_memory(rx_to_ro, region, epoch, Protection::ReadOnly)
            .unwrap()
            .rights,
        Protection::ReadOnly
    );
    assert_eq!(
        auth.validate_memory(rx_to_ro, region, epoch, Protection::ReadExecute),
        Err(CapError::InsufficientRights)
    );

    assert!(auth.attenuate_memory(ro, epoch, Protection::ReadOnly).is_ok());

    // Forbidden escalations & lateral transitions
    assert_eq!(
        auth.attenuate_memory(ro, epoch, Protection::ReadWrite),
        Err(CapError::RightsEscalation)
    );
    assert_eq!(
        auth.attenuate_memory(ro, epoch, Protection::ReadExecute),
        Err(CapError::RightsEscalation)
    );
    assert_eq!(
        auth.attenuate_memory(rx, epoch, Protection::ReadWrite),
        Err(CapError::RightsEscalation)
    );
    assert_eq!(
        auth.attenuate_memory(rw, epoch, Protection::ReadExecute),
        Err(CapError::RightsEscalation)
    );

    // Stale epoch cannot be attenuated
    assert_eq!(
        auth.attenuate_memory(rw, Epoch(10), Protection::ReadOnly),
        Err(CapError::StaleEpoch)
    );

    // Structural W^X: every byte outside 0..=2 is unrepresentable in Protection
    for raw in 3u8..=u8::MAX {
        assert_eq!(Protection::from_u8(raw), None);
    }
}

#[test]
fn authority_attenuation_is_strictly_monotonic() {
    let auth = CapAuthority::new(SECRET_A);
    let subject = 500u64;
    let epoch = Epoch(3);

    let core_cap = auth.mint_authority(subject, epoch, CapClass::SENTINEL_CORE);
    let observe_only = auth
        .attenuate_authority(core_cap, epoch, CapClass::OBSERVE)
        .expect("SENTINEL_CORE -> OBSERVE attenuation must succeed");

    assert!(
        auth.validate_authority(observe_only, subject, epoch, CapClass::OBSERVE)
            .is_ok()
    );
    assert_eq!(
        auth.validate_authority(observe_only, subject, epoch, CapClass::CONSTRUCT),
        Err(CapError::InsufficientRights)
    );

    // Widening back to CONSTRUCT or IMAGE_READ must fail
    assert_eq!(
        auth.attenuate_authority(observe_only, epoch, CapClass::OBSERVE.union(CapClass::CONSTRUCT)),
        Err(CapError::RightsEscalation)
    );
    assert_eq!(
        auth.attenuate_authority(core_cap, epoch, CapClass::IMAGE_READ),
        Err(CapError::RightsEscalation)
    );

    // CSpace in-place attenuation enforces the same monotonicity
    let mut cspace = CSpace::new();
    let slot = cspace.insert(CSpaceEntry::authority(core_cap)).unwrap();
    cspace
        .attenuate_slot_authority(&auth, slot, epoch, CapClass::OBSERVE)
        .unwrap();
    assert_eq!(
        cspace.attenuate_slot_authority(&auth, slot, epoch, CapClass::CONSTRUCT),
        Err(CapError::RightsEscalation)
    );
}

// ── 5. 18-hop delegation subtree revocation & generational slot recycling ──

#[test]
fn eighteen_hop_deep_delegation_revocation_preserves_parent_and_siblings() {
    let auth = CapAuthority::new(SECRET_A);
    let mut table = CapDomainTable::new();

    // Root domain (id = 1) with full Sentinel-Core + endpoint rights
    let root_rights = CapClass::SENTINEL_CORE
        .union(CapClass::ENDPOINT_SEND)
        .union(CapClass::ENDPOINT_RECV);
    let root_epoch = table.register_root(DomainId(1), root_rights).unwrap();

    // Sibling branch under root (id = 100 -> 101) that MUST survive revocation
    let sib_epoch = table
        .derive_child(DomainId(1), DomainId(100), CapClass::OBSERVE.union(CapClass::ENDPOINT_SEND))
        .unwrap();
    let sib_child_epoch = table
        .derive_child(DomainId(100), DomainId(101), CapClass::OBSERVE)
        .unwrap();

    // Target subtree root (id = 2) with 18-hop deep chain: 2 -> 3 -> ... -> 20 (19 nodes total)
    let mut chain_epochs = [Epoch::INITIAL; 19];
    chain_epochs[0] = table
        .derive_child(DomainId(1), DomainId(2), CapClass::OBSERVE.union(CapClass::ENDPOINT_RECV))
        .unwrap();
    for (hop, epoch_slot) in chain_epochs.iter_mut().enumerate().skip(1) {
        let parent_id = DomainId(1 + hop as u64);
        let child_id = DomainId(2 + hop as u64);
        // Attenuate halfway down the chain
        let rights = if hop < 10 {
            CapClass::OBSERVE.union(CapClass::ENDPOINT_RECV)
        } else {
            CapClass::OBSERVE
        };
        *epoch_slot = table.derive_child(parent_id, child_id, rights).unwrap();
    }

    // Attempt rights escalation from the attenuated 18th hop (only has OBSERVE)
    assert_eq!(
        table.derive_child(DomainId(20), DomainId(21), CapClass::ENDPOINT_RECV),
        Err(CapError::RightsEscalation)
    );
    // Self-derivation is rejected
    assert_eq!(
        table.derive_child(DomainId(20), DomainId(20), CapClass::OBSERVE),
        Err(CapError::DomainAlreadyExists)
    );

    // Mint an authority capability for the deepest leaf (hop 18, DomainId(20))
    let leaf_cap = auth.mint_authority(20, chain_epochs[18], CapClass::OBSERVE);
    assert!(
        table
            .validate_domain_cap(&auth, leaf_cap, DomainId(20), CapClass::OBSERVE)
            .is_ok()
    );

    // Total active: root (1) + sibling (100, 101) + 19-node chain (2..=20) = 22
    assert_eq!(table.len(), 22);

    // Revoke subtree rooted at DomainId(2) in one bounded iterative BFS pass
    let mut revoked = [DomainId(0); MAX_CAP_DOMAINS];
    let revoked_count = table.revoke_subtree(DomainId(2), &mut revoked).unwrap();
    assert_eq!(revoked_count, 19);
    assert_eq!(table.len(), 3);

    // Every domain in the 18-hop chain is revoked and reclaimed
    for hop in 0..19 {
        let id = DomainId(2 + hop as u64);
        assert_eq!(revoked[hop], id);
        assert!(table.find(id).is_none());
        assert_eq!(
            table.check_access(id, CapClass::OBSERVE, chain_epochs[hop]),
            Err(CapError::DomainNotFound)
        );
    }
    assert_eq!(
        table.validate_domain_cap(&auth, leaf_cap, DomainId(20), CapClass::OBSERVE),
        Err(CapError::DomainNotFound)
    );

    // Parent and sibling subtree remain completely intact and valid
    assert_eq!(
        table.check_access(DomainId(1), CapClass::CONSTRUCT, root_epoch),
        Ok(())
    );
    assert_eq!(
        table.check_access(DomainId(100), CapClass::ENDPOINT_SEND, sib_epoch),
        Ok(())
    );
    assert_eq!(
        table.check_access(DomainId(101), CapClass::OBSERVE, sib_child_epoch),
        Ok(())
    );
}

#[test]
fn generational_slot_recycling_prevents_leak_and_stale_epoch_replay() {
    let mut table = CapDomainTable::new();
    let mut revoked = [DomainId(0); MAX_CAP_DOMAINS];

    // Fill all 64 slots, verify table-full rejection, then revoke and recycle
    // across 5 full generations (320 allocations total in a 64-slot table!).
    let mut prev_root_epoch = Epoch::INITIAL;

    for generation in 0u64..5u64 {
        let root_id = DomainId(1);
        let root_epoch = table.register_root(root_id, CapClass::ALL).unwrap();
        assert!(root_epoch > prev_root_epoch);

        // Stale epoch from prior generation must fail with StaleEpoch even
        // though DomainId(1) was re-registered!
        if generation > 0 {
            assert_eq!(
                table.check_access(root_id, CapClass::OBSERVE, prev_root_epoch),
                Err(CapError::StaleEpoch)
            );
        }

        // Fill remaining 63 slots as children of root
        for i in 1..MAX_CAP_DOMAINS {
            let child_id = DomainId(1 + i as u64);
            table
                .derive_child(root_id, child_id, CapClass::OBSERVE)
                .unwrap();
        }
        assert_eq!(table.len(), MAX_CAP_DOMAINS);

        // 65th domain must fail cleanly with DomainTableFull
        assert_eq!(
            table.derive_child(root_id, DomainId(999), CapClass::OBSERVE),
            Err(CapError::DomainTableFull)
        );

        // Revoke entire 64-node tree in one bounded BFS pass
        let count = table.revoke_subtree(root_id, &mut revoked).unwrap();
        assert_eq!(count, MAX_CAP_DOMAINS);
        assert!(table.is_empty());

        prev_root_epoch = root_epoch;
    }
}

#[test]
fn domain_epoch_exhaustion_uses_checked_next_and_never_wraps_or_corrupts() {
    // Only 2 epochs remain before u64::MAX: allow 2 allocations, then fail
    // atomically on revocation or a 3rd allocation.
    let mut table = CapDomainTable::with_initial_epoch(Epoch(u64::MAX - 2));

    let e1 = table.register_root(DomainId(1), CapClass::ALL).unwrap();
    assert_eq!(e1, Epoch(u64::MAX - 1));

    let e2 = table
        .derive_child(DomainId(1), DomainId(2), CapClass::OBSERVE)
        .unwrap();
    assert_eq!(e2, Epoch(u64::MAX));

    // Next allocation must fail with EpochExhausted (never saturating_add)
    assert_eq!(
        table.derive_child(DomainId(1), DomainId(3), CapClass::OBSERVE),
        Err(CapError::EpochExhausted)
    );

    // Revocation must also fail atomically with EpochExhausted without leaving
    // half-revoked state.
    let mut revoked = [DomainId(0); MAX_CAP_DOMAINS];
    assert_eq!(
        table.revoke_subtree(DomainId(1), &mut revoked),
        Err(CapError::EpochExhausted)
    );
    assert_eq!(table.len(), 2);
    assert_eq!(table.check_access(DomainId(1), CapClass::ALL, e1), Ok(()));
    assert_eq!(
        table.check_access(DomainId(2), CapClass::OBSERVE, e2),
        Ok(())
    );
}

// ── 7. Domain-separated DeviceIo capability tests (M4) ─────────────────────

#[test]
fn device_io_cross_domain_cryptographic_separation() {
    let auth = CapAuthority::new(SECRET_A);
    let id = 0x0000_0000_0000_0000u64;
    let epoch = Epoch(1);

    // Same target, epoch, and identical rights byte (0x01 == ReadWrite / PROC_LIFECYCLE / MMIO)
    // must produce distinct MACs and strictly fail cross-domain decode.
    let io_cap = auth.mint_device_io(id, epoch, IoClass::MMIO);
    let mem_cap = auth.mint_memory(RegionId(id), epoch, Protection::ReadWrite);
    let auth_cap = auth.mint_authority(id, epoch, CapClass::PROC_LIFECYCLE);

    assert_ne!(io_cap, mem_cap);
    assert_ne!(io_cap, auth_cap);
    assert_ne!(mem_cap, auth_cap);

    assert_eq!(auth.decode_memory(io_cap), Err(CapError::InvalidMac));
    assert_eq!(auth.decode_authority(io_cap), Err(CapError::InvalidMac));
    assert_eq!(auth.decode_device_io(mem_cap), Err(CapError::InvalidMac));
    assert_eq!(auth.decode_device_io(auth_cap), Err(CapError::InvalidMac));

    assert_eq!(
        auth.decode_device_io(io_cap),
        Ok(DeviceIoGrant {
            device_id: id,
            epoch,
            rights: IoClass::MMIO,
        })
    );
}

#[test]
fn flipping_any_single_bit_of_device_io_capability_fails_validation() {
    let auth = CapAuthority::new(SECRET_A);
    let dev_id = 0x0000_0000_0000_0042u64;
    let epoch = Epoch(7);
    let rights = IoClass::MMIO.union(IoClass::DMA);

    let cap = auth.mint_device_io(dev_id, epoch, rights);
    assert!(auth.validate_device_io(cap, dev_id, epoch, IoClass::MMIO).is_ok());

    for bit in 0u32..128u32 {
        let corrupted = Capability(cap.0 ^ (1u128 << bit));
        assert_eq!(
            auth.decode_device_io(corrupted),
            Err(CapError::InvalidMac),
            "single-bit flip at bit {bit} must fail DeviceIo MAC verification"
        );
    }
}

#[test]
fn device_io_rights_subset_attenuation_stale_epoch_and_cspace() {
    let mut auth = CapAuthority::new(SECRET_A);
    let dev_id = 0u64;
    let e1 = Epoch(1);
    let e2 = Epoch(2);

    assert_eq!(IoClass::from_bits(0x08), None);
    assert_eq!(IoClass::from_bits(0xFF), None);
    assert_eq!(IoClass::from_bits(0x07), Some(IoClass::ALL));

    let cap_mmio_dma = auth.mint_device_io(dev_id, e1, IoClass::MMIO.union(IoClass::DMA));

    // Subset checks
    assert!(
        auth.validate_device_io(cap_mmio_dma, dev_id, e1, IoClass::MMIO)
            .is_ok()
    );
    assert!(
        auth.validate_device_io(cap_mmio_dma, dev_id, e1, IoClass::DMA)
            .is_ok()
    );
    assert_eq!(
        auth.validate_device_io(cap_mmio_dma, dev_id, e1, IoClass::IRQ),
        Err(CapError::InsufficientRights)
    );
    assert_eq!(
        auth.validate_device_io(cap_mmio_dma, dev_id, e1, IoClass::ALL),
        Err(CapError::InsufficientRights)
    );

    // Stale epoch & target mismatch rejection
    assert_eq!(
        auth.validate_device_io(cap_mmio_dma, dev_id, e2, IoClass::MMIO),
        Err(CapError::StaleEpoch)
    );
    assert_eq!(
        auth.validate_device_io(cap_mmio_dma, 1, e1, IoClass::MMIO),
        Err(CapError::TargetMismatch)
    );

    // Monotonic attenuation
    let narrowed = auth
        .attenuate_device_io(cap_mmio_dma, e1, IoClass::MMIO)
        .unwrap();
    assert!(auth.validate_device_io(narrowed, dev_id, e1, IoClass::MMIO).is_ok());
    assert_eq!(
        auth.validate_device_io(narrowed, dev_id, e1, IoClass::DMA),
        Err(CapError::InsufficientRights)
    );
    assert_eq!(
        auth.attenuate_device_io(narrowed, e1, IoClass::ALL),
        Err(CapError::RightsEscalation)
    );

    // CSpace kind enforcement & restart rebinding
    let mut cspace = CSpace::new();
    let io_slot = cspace.insert(CSpaceEntry::device_io(cap_mmio_dma)).unwrap();
    assert!(
        cspace
            .validate_slot_device_io(&auth, io_slot, dev_id, e1, IoClass::DMA)
            .is_ok()
    );
    assert_eq!(
        cspace.validate_slot_authority(&auth, io_slot, dev_id, e1, CapClass::NONE),
        Err(CapError::KindMismatch)
    );
    assert_eq!(
        cspace.validate_slot_memory(&auth, io_slot, RegionId(dev_id), e1, Protection::ReadOnly),
        Err(CapError::KindMismatch)
    );

    // Restart rebind preserves slot & rights under Epoch(2)
    assert_eq!(cspace.rebind_all_for_restart(&auth, e2), Ok(1));
    assert_eq!(
        cspace.validate_slot_device_io(&auth, io_slot, dev_id, e1, IoClass::MMIO),
        Err(CapError::StaleEpoch)
    );
    assert!(
        cspace
            .validate_slot_device_io(&auth, io_slot, dev_id, e2, IoClass::DMA)
            .is_ok()
    );

    // Secret reseeding invalidates old DeviceIo tokens
    auth.reseed_secret(SECRET_B);
    assert_eq!(auth.decode_device_io(cap_mmio_dma), Err(CapError::InvalidMac));
}

#[test]
fn full_64bit_cspace_epoch_rejects_32bit_wraparound_aliasing() {
    let auth = CapAuthority::new(SECRET_A);
    let epoch_lo = Epoch(1);
    let epoch_wrapped = Epoch(1u64 + (1u64 << 32));
    assert_eq!(epoch_lo.low32(), epoch_wrapped.low32());

    // Wire Capability(u128) stays 100% ABI-unchanged (16 bytes).
    assert_eq!(core::mem::size_of::<Capability>(), 16);

    let mem_cap = auth.mint_memory(RegionId(7), epoch_lo, Protection::ReadWrite);
    let auth_cap = auth.mint_authority(42, epoch_lo, CapClass::SENTINEL_CORE);
    let io_cap = auth.mint_device_io(0, epoch_lo, IoClass::MMIO.union(IoClass::DMA));

    let mut cspace = CSpace::new();
    let mem_slot = cspace
        .insert(CSpaceEntry::memory_with_epoch(mem_cap, epoch_lo))
        .unwrap();
    let auth_slot = cspace
        .insert(CSpaceEntry::authority_with_epoch(auth_cap, epoch_lo))
        .unwrap();
    let io_slot = cspace
        .insert(CSpaceEntry::device_io_with_epoch(io_cap, epoch_lo))
        .unwrap();

    // Valid under exact 64-bit Epoch(1).
    assert!(
        cspace
            .validate_slot_memory(&auth, mem_slot, RegionId(7), epoch_lo, Protection::ReadOnly)
            .is_ok()
    );
    assert!(
        cspace
            .validate_slot_authority(&auth, auth_slot, 42, epoch_lo, CapClass::OBSERVE)
            .is_ok()
    );
    assert!(
        cspace
            .validate_slot_device_io(&auth, io_slot, 0, epoch_lo, IoClass::MMIO)
            .is_ok()
    );

    // 32-bit wrapped Epoch(1 + 2^32) MUST fail with CapError::StaleEpoch across all 3 kinds!
    assert_eq!(
        cspace.validate_slot_memory(&auth, mem_slot, RegionId(7), epoch_wrapped, Protection::ReadOnly),
        Err(CapError::StaleEpoch)
    );
    assert_eq!(
        cspace.validate_slot_authority(&auth, auth_slot, 42, epoch_wrapped, CapClass::OBSERVE),
        Err(CapError::StaleEpoch)
    );
    assert_eq!(
        cspace.validate_slot_device_io(&auth, io_slot, 0, epoch_wrapped, IoClass::MMIO),
        Err(CapError::StaleEpoch)
    );

    // Attenuation against wrapped epoch also fails with StaleEpoch.
    assert_eq!(
        cspace.attenuate_slot_memory(&auth, mem_slot, epoch_wrapped, Protection::ReadOnly),
        Err(CapError::StaleEpoch)
    );
    assert_eq!(
        cspace.attenuate_slot_authority(&auth, auth_slot, epoch_wrapped, CapClass::OBSERVE),
        Err(CapError::StaleEpoch)
    );
    assert_eq!(
        cspace.attenuate_slot_device_io(&auth, io_slot, epoch_wrapped, IoClass::MMIO),
        Err(CapError::StaleEpoch)
    );

    // Rebind to Epoch(1 + 2^32): old Epoch(1) now fails with StaleEpoch, new 64-bit epoch succeeds.
    assert_eq!(cspace.rebind_all_for_restart(&auth, epoch_wrapped), Ok(3));
    assert_eq!(
        cspace.validate_slot_memory(&auth, mem_slot, RegionId(7), epoch_lo, Protection::ReadOnly),
        Err(CapError::StaleEpoch)
    );
    assert_eq!(
        cspace.validate_slot_authority(&auth, auth_slot, 42, epoch_lo, CapClass::OBSERVE),
        Err(CapError::StaleEpoch)
    );
    assert_eq!(
        cspace.validate_slot_device_io(&auth, io_slot, 0, epoch_lo, IoClass::MMIO),
        Err(CapError::StaleEpoch)
    );
    assert!(
        cspace
            .validate_slot_memory(&auth, mem_slot, RegionId(7), epoch_wrapped, Protection::ReadWrite)
            .is_ok()
    );
    assert!(
        cspace
            .validate_slot_authority(&auth, auth_slot, 42, epoch_wrapped, CapClass::SENTINEL_CORE)
            .is_ok()
    );
    assert!(
        cspace
            .validate_slot_device_io(&auth, io_slot, 0, epoch_wrapped, IoClass::DMA)
            .is_ok()
    );

    // Out-of-bounds CapSlot lookups cleanly fail with InvalidSlot (Spectre v1 clamped lookup).
    assert_eq!(cspace.get(CapSlot(64)), Err(CapError::InvalidSlot));
    assert_eq!(cspace.get(CapSlot(u32::MAX)), Err(CapError::InvalidSlot));
}
