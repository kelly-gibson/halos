//! `#![no_std]` + `#![forbid(unsafe_code)]` hygiene, manifest validation matrix,
//! and full end-to-end Sentinel-Core lifecycle walkthrough tests.

#![no_std]
#![forbid(unsafe_code)]

use core::mem::size_of;

use halos_abi::cap::CSpaceLayout;
use halos_abi::memory::{ExecFlavour, MAX_FRAME_BYTES, ProgramAbi, RuntimeSubstrate};
use halos_abi::privileged::{
    ActivateProcess, BerthCommand, ConstructAddressSpaceCmd, CreateProcessCmd, DestroyProcess,
    ImageParsed, KernelCommand, MAX_RELOCATIONS, MAX_SEGMENTS, ManifestBuf, ParseImage, Relocation,
    RelocationKind, Segment, SegmentPerms, StackRequest, TlsTemplate,
};
use halos_abi::{
    CapGrantSpec, CapSlot, DomainId, EndpointId, EpRights, Epoch, FRAME_SIZE, FaultKind,
    FaultNotification, KernelEvent, LifecycleState, LogicActionReply, LogicVmStatus, MAX_REGIONS,
    PolicyEventKind, ProcessId, ResourceBudget, RestartMode, RightsAttenuation, SlotMutation,
    SlotOp, StartRecord, TopologyAction, TopologyActionBatch,
};
use halos_sentinel_core::{
    AppliedAction, AppliedActionBatch, CoreController, CoreFactEvent, CorePolicyBounds,
    MAX_DOMAINS, MAX_EDGES, MAX_GROUP_MEMBERS, MAX_GROUPS, MAX_NODES, USER_SPACE_VA_LIMIT,
    USER_VA_MAX, USER_VA_MIN, ValidationError, synthesized_region_count, validate_manifest,
};

fn pid(v: u64) -> ProcessId {
    let Some(id) = ProcessId::new(v) else {
        panic!("invalid ProcessId {v}");
    };
    id
}

fn dom(v: u64) -> DomainId {
    let Some(id) = DomainId::new(v) else {
        panic!("invalid DomainId {v}");
    };
    id
}

fn ep(v: u64) -> EndpointId {
    let Some(id) = EndpointId::new(v) else {
        panic!("invalid EndpointId {v}");
    };
    id
}

fn u32_of(v: usize) -> u32 {
    let Ok(n) = u32::try_from(v) else {
        panic!("usize {v} overflows u32");
    };
    n
}

fn u32_of_u64(v: u64) -> u32 {
    let Ok(n) = u32::try_from(v) else {
        panic!("u64 {v} overflows u32");
    };
    n
}

fn default_budget() -> ResourceBudget {
    ResourceBudget {
        arena_bytes: 64 * 1024,
        stack_bytes: 64 * 1024,
        max_regions: u32_of(MAX_REGIONS),
        poll_quota_tsc: 0,
    }
}

const TEST_SCHEMA_HASH: [u8; 32] = [0x33; 32];

fn valid_stackless_manifest(p: ProcessId, epoch: Epoch, abi: ProgramAbi) -> ManifestBuf {
    let mut m = ManifestBuf::new(p, epoch, abi, 0x0040_1000);
    m.set_cspace_layout(&CSpaceLayout::heap_only());
    for seg in [
        Segment {
            virt_addr: 0x0040_1000,
            file_size: 0x1000,
            mem_size: 0x1000,
            source_offset: 0x1000,
            perms: SegmentPerms::ReadExecute,
        },
        Segment {
            virt_addr: 0x0040_2000,
            file_size: 0x1000,
            mem_size: 0x1000,
            source_offset: 0x2000,
            perms: SegmentPerms::RelRo,
        },
        Segment {
            virt_addr: 0x0040_3000,
            file_size: 0x200,
            mem_size: 0x1000,
            source_offset: 0x3000,
            perms: SegmentPerms::ReadWrite,
        },
    ] {
        assert!(m.push_segment(seg).is_ok());
    }
    for reloc in [
        Relocation {
            at_virt_addr: 0x0040_2010,
            kind: RelocationKind::Absolute64,
            addend: 0x40,
        },
        Relocation {
            at_virt_addr: 0x0040_3010,
            kind: RelocationKind::Relative64,
            addend: 0x80,
        },
    ] {
        assert!(m.push_relocation(reloc).is_ok());
    }
    m
}

fn valid_stackful_manifest(p: ProcessId, epoch: Epoch, abi: ProgramAbi) -> ManifestBuf {
    let mut m = valid_stackless_manifest(p, epoch, abi);
    let pages = match abi.flavour {
        ExecFlavour::Stackful { stack_pages } => stack_pages,
        ExecFlavour::Stackless { .. } => 4,
    };
    m.stack = StackRequest {
        size: u64::from(pages) * (FRAME_SIZE as u64),
    };
    m.tls = Some(TlsTemplate {
        source_offset: 0x4000,
        file_size: 64,
        mem_size: 128,
        align: 16,
    });
    m
}

#[test]
fn no_std_hygiene_and_normative_constants() {
    assert_eq!(MAX_NODES, 64);
    assert_eq!(MAX_EDGES, 128);
    assert_eq!(MAX_GROUPS, 32);
    assert_eq!(MAX_DOMAINS, 16);
    assert_eq!(MAX_GROUP_MEMBERS, 32);
    assert_eq!(USER_VA_MIN, FRAME_SIZE as u64);
    assert_eq!(USER_SPACE_VA_LIMIT, 0x0000_7F80_0000_0000);
    assert_eq!(USER_VA_MAX, USER_SPACE_VA_LIMIT);

    let bounds = CorePolicyBounds::default();
    assert!(!bounds.allow_systemv_amd64);
    assert!(bounds.max_arena_bytes > 0);
    assert!(bounds.max_stack_bytes > 0);

    assert_eq!(
        synthesized_region_count(
            ProgramAbi::halos_native_stackless(64, 0, TEST_SCHEMA_HASH),
            false,
        ),
        1
    );
    assert_eq!(
        synthesized_region_count(
            ProgramAbi::halos_rune_stackless(64, 0, TEST_SCHEMA_HASH),
            true,
        ),
        1
    );
    assert_eq!(
        synthesized_region_count(ProgramAbi::halos_rune_stackful(4), false),
        3
    );
    assert_eq!(
        synthesized_region_count(ProgramAbi::halos_rune_stackful(4), true),
        4
    );
}

fn walkthrough_boot_to_running(
    ctrl: &mut CoreController,
    domain: DomainId,
    entry_ep: EndpointId,
    img_slot: CapSlot,
    install_mutations: &[SlotMutation],
) -> (ProcessId, Epoch) {
    let init_mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: entry_ep,
            rights: EpRights::SendRecv,
        }),
    }];
    let budget = ResourceBudget { stack_bytes: 0, ..default_budget() };
    assert!(ctrl.topology_mut().create_domain(domain, false).is_ok());
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    let Ok((p, epoch0, create_cmd)) =
        ctrl.begin_start_program(domain, budget, Some(entry_ep), 5, &init_mutations)
    else {
        panic!("begin_start_program");
    };
    assert_eq!(epoch0, Epoch::INITIAL);
    match create_cmd {
        KernelCommand::CreateProcess(cp) => {
            assert_eq!((cp.pid, cp.epoch, cp.domain, cp.priority), (p, epoch0, domain, 5));
            assert_eq!(cp.initial_mutations(), &init_mutations);
        }
        other => panic!("expected CreateProcess, got {other:?}"),
    }
    assert_eq!(ctrl.topology().get_node(p).map(|n| n.state), Some(LifecycleState::Loading));

    assert_eq!(
        ctrl.dispatch_parse_image(p, epoch0, img_slot),
        Ok(BerthCommand::ParseImage(ParseImage { pid: p, epoch: epoch0, img_cap_slot: img_slot }))
    );
    assert_eq!(ctrl.topology().get_node(p).map(|n| n.state), Some(LifecycleState::Parsing));

    let manifest0 = valid_stackless_manifest(
        p,
        epoch0,
        ProgramAbi::halos_native_stackless(256, 0, TEST_SCHEMA_HASH),
    );
    let parsed = ImageParsed { pid: p, epoch: epoch0, manifest: manifest0 };
    match ctrl.on_berth_image_parsed(&parsed, img_slot, install_mutations) {
        Ok(KernelCommand::ConstructAddressSpace(cmd)) => {
            assert_eq!((cmd.pid, cmd.epoch, cmd.source_image_slot), (p, epoch0, img_slot));
            assert_eq!(cmd.manifest, manifest0);
            assert_eq!(cmd.budget, budget);
            assert_eq!(cmd.install_mutations(), install_mutations);
        }
        other => panic!("expected ConstructAddressSpace, got {other:?}"),
    }
    assert_eq!(ctrl.topology().get_node(p).map(|n| n.state), Some(LifecycleState::Validated));

    assert_eq!(
        ctrl.on_construct_committed(p, epoch0),
        Ok(KernelCommand::ActivateProcess(ActivateProcess {
            pid: p,
            epoch: epoch0,
            entry_endpoint: Some(entry_ep),
        }))
    );
    assert_eq!(ctrl.topology().get_node(p).map(|n| n.state), Some(LifecycleState::Active));

    assert_eq!(
        ctrl.on_process_running(p, epoch0),
        Ok(CoreFactEvent::ProcessRunning { pid: p, epoch: epoch0, domain })
    );
    assert_eq!(ctrl.topology().get_node(p).map(|n| n.state), Some(LifecycleState::Running));
    assert_eq!(ctrl.verify_invariants(), Ok(()));
    (p, epoch0)
}

#[test]
fn full_lifecycle_walkthrough_verifies_invariants_at_every_step() {
    let mut ctrl = CoreController::with_default_policy();
    let domain = dom(1);
    let entry_ep = ep(10);
    let img_slot = CapSlot(3);
    let install_mutations = [SlotMutation {
        target_slot: CapSlot(2),
        op: SlotOp::Replace(CapGrantSpec::DelegateFromCaller {
            caller_slot: CapSlot(4),
            move_from_caller: false,
            attenuate_rights: RightsAttenuation::Endpoint(EpRights::Send),
        }),
    }];

    let (p, epoch0) =
        walkthrough_boot_to_running(&mut ctrl, domain, entry_ep, img_slot, &install_mutations);

    assert_eq!(
        ctrl.on_kernel_event(&KernelEvent::Fault(FaultNotification {
            pid: p,
            epoch: epoch0,
            fault: FaultKind::PageFault,
            instruction_pointer: 0x0040_1042,
            timestamp: 12_345,
        }))
        .unwrap(),
        CoreFactEvent::ProcessFaulted {
            pid: p,
            epoch: epoch0,
            domain,
            group: None,
            fault: FaultKind::PageFault,
            instruction_pointer: 0x0040_1042,
            timestamp: 12_345,
        }
    );
    assert_eq!(ctrl.topology().get_node(p).unwrap().state, LifecycleState::Crashed);

    let pev = ctrl
        .build_policy_event(PolicyEventKind::Fault, p, FaultKind::PageFault as u32, 12_345)
        .unwrap();
    assert_eq!((pev.pid, pev.epoch), (p, epoch0));

    let mut restart_batch = TopologyActionBatch::empty();
    restart_batch.push(TopologyAction::RestartProcess { target: p, mode: RestartMode::RehydrateIfAvailable, reason_hint: 7 }).unwrap();
    let mut applied_restart = AppliedActionBatch::empty();
    ctrl.validate_and_apply_action_batch(&LogicActionReply { vm_status: LogicVmStatus::Ok, fuel_remaining: 1000, batch: restart_batch }, &mut applied_restart).unwrap();
    let epoch1 = epoch0.checked_next().unwrap();
    assert_eq!(
        applied_restart.actions()[0],
        Some(AppliedAction::RestartProcess {
            pid: p,
            old_epoch: epoch0,
            new_epoch: epoch1,
            domain,
            priority: 5,
            mode: RestartMode::RehydrateIfAvailable,
            reason_hint: 7,
        })
    );
    assert_eq!(applied_restart.actions()[0].unwrap().destroy_cmd(), Some(DestroyProcess { pid: p, epoch: epoch0 }));
    assert_eq!(applied_restart.actions()[0].unwrap().create_cmd(), Some(CreateProcessCmd::new(p, epoch1, domain, 5)));
    assert_eq!(ctrl.topology().get_node(p).unwrap().state, LifecycleState::Restarting);
    assert_eq!(ctrl.topology().get_node(p).unwrap().epoch, epoch1);

    let manifest1 = valid_stackless_manifest(
        p,
        epoch1,
        ProgramAbi::halos_native_stackless(256, 0, TEST_SCHEMA_HASH),
    );
    let recon_cmd = ctrl
        .begin_reconstruct(p, epoch1, &manifest1, img_slot, &install_mutations)
        .unwrap();
    assert!(matches!(
        recon_cmd,
        KernelCommand::ConstructAddressSpace(ConstructAddressSpaceCmd { epoch, .. }) if epoch == epoch1
    ));
    assert_eq!(
        ctrl.on_construct_committed(p, epoch1).unwrap(),
        KernelCommand::ActivateProcess(ActivateProcess { pid: p, epoch: epoch1, entry_endpoint: Some(entry_ep) })
    );

    let mut teardown_batch = TopologyActionBatch::empty();
    teardown_batch
        .push(TopologyAction::TeardownProcess { target: p, reason_hint: 99 })
        .unwrap();
    let mut applied_td = AppliedActionBatch::empty();
    ctrl.validate_and_apply_action_batch(
        &LogicActionReply { vm_status: LogicVmStatus::Ok, fuel_remaining: 900, batch: teardown_batch },
        &mut applied_td,
    )
    .unwrap();
    assert_eq!(
        applied_td.actions()[0],
        Some(AppliedAction::TeardownProcess { pid: p, epoch: epoch1, reason_hint: 99 })
    );
    assert_eq!(applied_td.actions()[0].unwrap().destroy_cmd(), Some(DestroyProcess { pid: p, epoch: epoch1 }));
    assert_eq!(ctrl.topology().get_node(p).unwrap().state, LifecycleState::Dead);
    assert_eq!(ctrl.verify_invariants(), Ok(()));
}

#[test]
fn manifest_validator_accepts_all_v0_6_active_arms_relro_and_opt_in_sysv() {
    let bounds = CorePolicyBounds::default();
    let budget = default_budget();
    let stackless_budget = ResourceBudget {
        stack_bytes: 0,
        ..budget
    };

    // HalosNative (stackless) with RelRo + RW relocations
    let native = valid_stackless_manifest(
        pid(1),
        Epoch::INITIAL,
        ProgramAbi::halos_native_stackless(64, 0, TEST_SCHEMA_HASH),
    );
    assert_eq!(validate_manifest(&native, &stackless_budget, &bounds), Ok(()));

    // HalosNative (stackful) with TLS
    let native_sf = valid_stackful_manifest(
        pid(1),
        Epoch::INITIAL,
        ProgramAbi::halos_native_stackful(4),
    );
    assert_eq!(validate_manifest(&native_sf, &budget, &bounds), Ok(()));

    // HalosRune(Stackless)
    let rune_stackless = valid_stackless_manifest(
        pid(2),
        Epoch::INITIAL,
        ProgramAbi::halos_rune_stackless(512, 0, TEST_SCHEMA_HASH),
    );
    assert_eq!(
        validate_manifest(&rune_stackless, &stackless_budget, &bounds),
        Ok(())
    );

    // HalosRune(Stackful) with TLS
    let rune_stackful = valid_stackful_manifest(
        pid(3),
        Epoch::INITIAL,
        ProgramAbi::halos_rune_stackful(4),
    );
    assert_eq!(validate_manifest(&rune_stackful, &budget, &bounds), Ok(()));

    // SystemVAmd64 rejected by default, accepted when explicitly opted in
    let sysv_abi = ProgramAbi::systemv_amd64(4);
    let mut sysv = valid_stackful_manifest(pid(4), Epoch::INITIAL, sysv_abi);
    sysv.cspace_slot_count = 0; // CSpace schema optional for SystemVAmd64
    assert_eq!(
        validate_manifest(&sysv, &budget, &bounds),
        Err(ValidationError::DormantAbiRejected(sysv_abi))
    );
    let sysv_bounds = CorePolicyBounds {
        allow_systemv_amd64: true,
        ..bounds
    };
    assert_eq!(validate_manifest(&sysv, &budget, &sysv_bounds), Ok(()));
}

fn assert_abi_and_frame_rejections(
    base_abi: ProgramAbi,
    budget: &ResourceBudget,
    bounds: &CorePolicyBounds,
) {
    let bad_sysv_sl = ProgramAbi {
        substrate: RuntimeSubstrate::SystemVAmd64,
        flavour: ExecFlavour::Stackless {
            frame_bytes: 64,
            initial_state: 0,
            schema_hash: TEST_SCHEMA_HASH,
        },
    };
    let m_bad_abi = valid_stackless_manifest(pid(1), Epoch::INITIAL, bad_sysv_sl);
    assert_eq!(validate_manifest(&m_bad_abi, budget, bounds), Err(ValidationError::InvalidAbi(bad_sysv_sl)));

    let mut m_no_cspace = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);
    m_no_cspace.cspace_slot_count = 0;
    assert_eq!(validate_manifest(&m_no_cspace, budget, bounds), Err(ValidationError::InvalidCSpaceLayout));

    let stackless_budget = ResourceBudget { stack_bytes: 0, ..*budget };
    let tight_arena = ResourceBudget {
        arena_bytes: (size_of::<StartRecord>() as u64).next_multiple_of(16) + 128,
        ..stackless_budget
    };
    let m_huge_frame = valid_stackless_manifest(
        pid(1),
        Epoch::INITIAL,
        ProgramAbi::halos_native_stackless(256, 0, TEST_SCHEMA_HASH),
    );
    assert!(matches!(validate_manifest(&m_huge_frame, &tight_arena, bounds), Err(ValidationError::RootFrameExceedsArena { .. })));
    assert_eq!(
        validate_manifest(&m_huge_frame, budget, bounds),
        Err(ValidationError::StackSizeMismatch { expected: 0, actual: budget.stack_bytes })
    );

    let m_sf = valid_stackful_manifest(pid(1), Epoch::INITIAL, ProgramAbi::halos_native_stackful(4));
    let unaligned_stack_budget = ResourceBudget { stack_bytes: 4 * 4096 + 1, ..*budget };
    assert!(matches!(validate_manifest(&m_sf, &unaligned_stack_budget, bounds), Err(ValidationError::StackSizeExceedsBounds { .. })));

    let bad_frame_abi = ProgramAbi {
        substrate: RuntimeSubstrate::HalosRune,
        flavour: ExecFlavour::Stackless {
            frame_bytes: u32_of(MAX_FRAME_BYTES) + 8,
            initial_state: 0,
            schema_hash: TEST_SCHEMA_HASH,
        },
    };
    let m_bad_frame = valid_stackless_manifest(pid(1), Epoch::INITIAL, bad_frame_abi);
    assert_eq!(validate_manifest(&m_bad_frame, budget, bounds), Err(ValidationError::InvalidAbi(bad_frame_abi)));

    let mut m_sl_stack = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);
    m_sl_stack.stack.size = 4096;
    assert_eq!(
        validate_manifest(&m_sl_stack, budget, bounds),
        Err(ValidationError::StackSizeMismatch { expected: 0, actual: 4096 })
    );

    let mut m_tls_stackless = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);
    m_tls_stackless.tls = Some(TlsTemplate { source_offset: 0, file_size: 16, mem_size: 32, align: 16 });
    assert_eq!(validate_manifest(&m_tls_stackless, budget, bounds), Err(ValidationError::TlsForbiddenInStackless));
}

fn assert_entry_overlap_and_region_rejections(
    base_abi: ProgramAbi,
    budget: &ResourceBudget,
    bounds: &CorePolicyBounds,
) {
    let mut m_bss_entry = ManifestBuf::new(pid(1), Epoch::INITIAL, base_abi, 0x0040_1800);
    m_bss_entry.set_cspace_layout(&CSpaceLayout::heap_only());
    assert!(m_bss_entry.push_segment(Segment {
        virt_addr: 0x0040_1000,
        file_size: 0x800,
        mem_size: 0x1000,
        source_offset: 0,
        perms: SegmentPerms::ReadExecute,
    }).is_ok());
    assert_eq!(
        validate_manifest(&m_bss_entry, budget, bounds),
        Err(ValidationError::EntryPointNotInExecutableFileRange { entry_point: 0x0040_1800 })
    );

    let mut m_zero_entry = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);
    m_zero_entry.entry_point = 0;
    assert_eq!(validate_manifest(&m_zero_entry, budget, bounds), Err(ValidationError::ZeroEntryPoint));
    let mut m_rw_entry = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);
    m_rw_entry.entry_point = 0x0040_3000;
    assert!(matches!(validate_manifest(&m_rw_entry, budget, bounds), Err(ValidationError::EntryPointNotInExecutableFileRange { .. })));

    let mut m_page_overlap = ManifestBuf::new(pid(1), Epoch::INITIAL, base_abi, 0x0040_1000);
    m_page_overlap.set_cspace_layout(&CSpaceLayout::heap_only());
    assert!(m_page_overlap.push_segment(Segment { virt_addr: 0x0040_1000, file_size: 0x200, mem_size: 0x200, source_offset: 0, perms: SegmentPerms::ReadExecute }).is_ok());
    assert!(m_page_overlap.push_segment(Segment { virt_addr: 0x0040_1400, file_size: 0x200, mem_size: 0x200, source_offset: 0x200, perms: SegmentPerms::ReadWrite }).is_ok());
    assert_eq!(validate_manifest(&m_page_overlap, budget, bounds), Err(ValidationError::OverlappingSegments { first: 0, second: 1 }));

    let valid = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);
    let over_sys_budget = ResourceBudget { max_regions: u32_of(MAX_REGIONS) + 1, ..*budget };
    assert_eq!(
        validate_manifest(&valid, &over_sys_budget, bounds),
        Err(ValidationError::BudgetMaxRegionsExceedsSystem {
            requested: u32_of(MAX_REGIONS) + 1,
            system_max: u32_of(MAX_REGIONS),
        })
    );
    let tight_budget = ResourceBudget { max_regions: 3, ..*budget };
    assert_eq!(validate_manifest(&valid, &tight_budget, bounds), Err(ValidationError::RegionLimitExceeded { required: 4, limit: 3 }));

    let big_pages = u32_of_u64(budget.stack_bytes / (FRAME_SIZE as u64)) + 1;
    let m_big_stack = valid_stackful_manifest(pid(1), Epoch::INITIAL, ProgramAbi::halos_rune_stackful(big_pages));
    assert!(matches!(validate_manifest(&m_big_stack, budget, bounds), Err(ValidationError::StackSizeExceedsBounds { .. })));

    let mut m_zero_stack = valid_stackful_manifest(pid(1), Epoch::INITIAL, ProgramAbi::halos_rune_stackful(4));
    m_zero_stack.stack.size = 0;
    assert_eq!(validate_manifest(&m_zero_stack, budget, bounds), Err(ValidationError::ZeroStackSize));

    let mut m_mismatch_stack = valid_stackful_manifest(pid(1), Epoch::INITIAL, ProgramAbi::halos_rune_stackful(4));
    m_mismatch_stack.stack.size = 8 * (FRAME_SIZE as u64);
    assert_eq!(
        validate_manifest(&m_mismatch_stack, budget, bounds),
        Err(ValidationError::StackSizeMismatch { expected: 4 * (FRAME_SIZE as u64), actual: 8 * (FRAME_SIZE as u64) })
    );
}

fn assert_va_segment_and_tls_rejections(
    base_abi: ProgramAbi,
    budget: &ResourceBudget,
    bounds: &CorePolicyBounds,
) {
    let valid = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);
    let mut m_null = ManifestBuf::new(pid(1), Epoch::INITIAL, base_abi, 0x0000_0100);
    m_null.set_cspace_layout(&CSpaceLayout::heap_only());
    assert!(m_null.push_segment(Segment { virt_addr: 0x0000_0100, file_size: 0x100, mem_size: 0x100, source_offset: 0, perms: SegmentPerms::ReadExecute }).is_ok());
    assert_eq!(validate_manifest(&m_null, budget, bounds), Err(ValidationError::NullPageMapping { index: 0 }));

    let mut m_pml4_255 = ManifestBuf::new(pid(1), Epoch::INITIAL, base_abi, USER_SPACE_VA_LIMIT);
    m_pml4_255.set_cspace_layout(&CSpaceLayout::heap_only());
    assert!(m_pml4_255.push_segment(Segment { virt_addr: USER_SPACE_VA_LIMIT, file_size: 0x1000, mem_size: 0x1000, source_offset: 0, perms: SegmentPerms::ReadExecute }).is_ok());
    assert_eq!(validate_manifest(&m_pml4_255, budget, bounds), Err(ValidationError::KernelSpaceMapping { index: 0 }));

    let mut m_unaligned_bias = valid;
    m_unaligned_bias.load_bias = 0x123;
    assert_eq!(validate_manifest(&m_unaligned_bias, budget, bounds), Err(ValidationError::UnalignedLoadBias { load_bias: 0x123 }));

    let mut m_bad_fs = ManifestBuf::new(pid(1), Epoch::INITIAL, base_abi, 0x0040_1000);
    m_bad_fs.set_cspace_layout(&CSpaceLayout::heap_only());
    assert!(m_bad_fs.push_segment(Segment { virt_addr: 0x0040_1000, file_size: 0x2000, mem_size: 0x1000, source_offset: 0, perms: SegmentPerms::ReadExecute }).is_ok());
    assert_eq!(validate_manifest(&m_bad_fs, budget, bounds), Err(ValidationError::FileSizeExceedsMemSize { index: 0 }));

    let mut m_zero_mem = ManifestBuf::new(pid(1), Epoch::INITIAL, base_abi, 0x0040_1000);
    m_zero_mem.set_cspace_layout(&CSpaceLayout::heap_only());
    assert!(m_zero_mem.push_segment(Segment { virt_addr: 0x0040_1000, file_size: 0, mem_size: 0, source_offset: 0, perms: SegmentPerms::ReadExecute }).is_ok());
    assert_eq!(validate_manifest(&m_zero_mem, budget, bounds), Err(ValidationError::ZeroMemSizeSegment { index: 0 }));

    let m_empty = ManifestBuf::new(pid(1), Epoch::INITIAL, base_abi, 0x0040_1000);
    assert_eq!(validate_manifest(&m_empty, budget, bounds), Err(ValidationError::EmptyManifestSegments));

    let mut m_seg_overflow = valid;
    m_seg_overflow.segment_count = u32_of(MAX_SEGMENTS) + 1;
    assert_eq!(validate_manifest(&m_seg_overflow, budget, bounds), Err(ValidationError::SegmentCountOverflow));

    let mut m_reloc_overflow = valid;
    m_reloc_overflow.relocation_count = u32_of(MAX_RELOCATIONS) + 1;
    assert_eq!(validate_manifest(&m_reloc_overflow, budget, bounds), Err(ValidationError::RelocationCountOverflow));

    let mut m_bad_tls_size = valid_stackful_manifest(pid(1), Epoch::INITIAL, ProgramAbi::halos_rune_stackful(4));
    m_bad_tls_size.tls = Some(TlsTemplate { source_offset: 0, file_size: 128, mem_size: 64, align: 16 });
    assert_eq!(validate_manifest(&m_bad_tls_size, budget, bounds), Err(ValidationError::TlsFileSizeExceedsMemSize));

    let mut m_bad_tls_align = valid_stackful_manifest(pid(1), Epoch::INITIAL, ProgramAbi::halos_rune_stackful(4));
    m_bad_tls_align.tls = Some(TlsTemplate { source_offset: 0, file_size: 32, mem_size: 64, align: 6 });
    assert_eq!(validate_manifest(&m_bad_tls_align, budget, bounds), Err(ValidationError::InvalidTlsAlignment { align: 6 }));
}

#[test]
fn manifest_validator_rejection_matrix() {
    let bounds = CorePolicyBounds::default();
    let budget = default_budget();
    let base_abi = ProgramAbi::halos_native_stackless(256, 0, TEST_SCHEMA_HASH);
    let stackless_budget = ResourceBudget { stack_bytes: 0, ..budget };
    let valid = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);

    assert_abi_and_frame_rejections(base_abi, &budget, &bounds);
    assert_entry_overlap_and_region_rejections(base_abi, &budget, &bounds);
    assert_va_segment_and_tls_rejections(base_abi, &budget, &bounds);

    let mut m_text_reloc = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);
    m_text_reloc.relocation_count = 0;
    m_text_reloc
        .push_relocation(Relocation { at_virt_addr: 0x0040_1008, kind: RelocationKind::Absolute64, addend: 0 })
        .unwrap();
    assert_eq!(
        validate_manifest(&m_text_reloc, &stackless_budget, &bounds),
        Err(ValidationError::TextRelocationForbidden { index: 0 })
    );

    let mut m_ro_reloc = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);
    m_ro_reloc.relocation_count = 0;
    m_ro_reloc
        .push_segment(Segment {
            virt_addr: 0x0040_4000,
            file_size: 0x100,
            mem_size: 0x100,
            source_offset: 0x4000,
            perms: SegmentPerms::ReadOnly,
        })
        .unwrap();
    m_ro_reloc
        .push_relocation(Relocation { at_virt_addr: 0x0040_4008, kind: RelocationKind::Relative64, addend: 0 })
        .unwrap();
    assert_eq!(
        validate_manifest(&m_ro_reloc, &stackless_budget, &bounds),
        Err(ValidationError::TextRelocationForbidden { index: 0 })
    );

    for bad_addr in [0x0040_2FFCu64, u64::MAX - 3] {
        let mut m_bad = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);
        m_bad.relocation_count = 0;
        m_bad
            .push_relocation(Relocation { at_virt_addr: bad_addr, kind: RelocationKind::Absolute64, addend: 0 })
            .unwrap();
        assert_eq!(
            validate_manifest(&m_bad, &stackless_budget, &bounds),
            Err(ValidationError::TextRelocationForbidden { index: 0 })
        );
    }

    let zero_arena = ResourceBudget { arena_bytes: 0, ..budget };
    assert!(matches!(validate_manifest(&valid, &zero_arena, &bounds), Err(ValidationError::ArenaBudgetOutOfBounds { .. })));
    let huge_arena = ResourceBudget {
        arena_bytes: bounds.max_arena_bytes + 1,
        ..budget
    };
    assert!(matches!(
        validate_manifest(&valid, &huge_arena, &bounds),
        Err(ValidationError::ArenaBudgetOutOfBounds { .. })
    ));

    // 14. S-2 parity with Ring-0 constructor: entry_point + load_bias overflow and
    //     Relative64 addend underflow/overflow.
    let mut m_entry_ov = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);
    m_entry_ov.load_bias = 0x1000;
    m_entry_ov.entry_point = u64::MAX - 0x100;
    assert_eq!(
        validate_manifest(&m_entry_ov, &budget, &bounds),
        Err(ValidationError::EntryPointOverflow)
    );

    let mut m_rel_underflow = valid_stackless_manifest(pid(1), Epoch::INITIAL, base_abi);
    m_rel_underflow.load_bias = 0x1000;
    m_rel_underflow.relocation_count = 0;
    m_rel_underflow
        .push_relocation(Relocation {
            at_virt_addr: 0x0040_3008,
            kind: RelocationKind::Relative64,
            addend: -0x2000, // 0x1000 + (-0x2000) < 0 -> underflows u64!
        })
        .unwrap();
    assert_eq!(
        validate_manifest(&m_rel_underflow, &stackless_budget, &bounds),
        Err(ValidationError::RelocationOverflow { index: 0 })
    );
}
