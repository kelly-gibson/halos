//! Bare-metal Xen PVH kernel test suite (`cargo +nightly kernel-test`).
//!
//! Extracted from `src/main.rs` with shared manifest, Ring-3 stub, page-table,
//! and worker-spawn helpers preserving full KVM + TCG hardware test coverage.

use core::alloc::Layout;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use halos_abi::privileged::{
    ImageParsed, KernelCommand, ManifestBuf, ProgramAbi, Segment, SegmentPerms,
};
use halos_abi::syscall::cap_invoke;
use halos_abi::wire::{WireCodec, WireReader, WireWriter};
use halos_abi::{
    BUNDLE_ENTRY_SIZE, BUNDLE_HASH_DOMAIN, BUNDLE_HEADER_SIZE, BUNDLE_MAGIC, BUNDLE_VERSION,
    BundleEntry, BundleHeader, BundleKind, CapSlot, DomainId, EndpointId, Epoch, ExecModel,
    FRAME_SIZE, FaultKind, FaultNotification, FrameRef, HALOS_ELF_OSABI, HALOS_NOTE_NAME,
    HALOS_NOTE_TYPE_ABI, KernelEvent, LifecycleState, ProcessId, Protection, RecvMode, RegionId,
    ResourceBudget, ResumeContext, SyscallStatus, VirtAddr, encode_name, write_entry, write_header,
};
use halos_berth::{HALOS_NOTE_ABI_TAG_NATIVE, parse_elf64};
use halos_cap::{CSpace, CSpaceEntry, CapAuthority, CapClass, CapError, CapSecret};
use halos_ipc::{KernelRuntime, Priority, ProcessSnapshot, ProcessState, RecvOutcome};
use halos_mem::{
    ConstructRequest, DEFAULT_SYNTH_VA_BASE, MemError, PageMapper, ProcessMemoryTable,
    SoftwarePageMapper, SoftwareRoot, StagedFrame, USER_VA_LIMIT,
    construct_address_space_with_staging, read_virt_bytes,
};
use halos_rt::{FrameAllocator, ProcessArena};
use halos_sentinel_core::{CoreController, CoreFactEvent, CorePolicyBounds};
use halos_vfs_svc::crypto::crc32c;
use halos_vfs_svc::store::{DomainVolume, FileId};
use halos_vfs_svc::wal::{WalLog, WalOp, recover_domain};
use spin::Mutex;
use x86_64::registers::control::Cr3;
use x86_64::structures::idt::PageFaultErrorCode;
use x86_64::structures::paging::PageTableFlags;

use crate::arch::context::{
    FxSaveArea, LiveSliceExit, PreemptSlot, SavedRegs, run_live_slice, run_preemptive_round_robin,
};
use crate::arch::entropy::{EntropySource, boot_cap_secret, try_seed_cap_secret};
use crate::arch::idt::{self, HardwareFaultRecord};
use crate::arch::paging::{
    KERNEL_VMA_BASE, PHYS_MAP_BASE, X86PageMapper, X86PageTableRoot, active_cr3_phys,
    alloc_guarded_kernel_stack, boot_cr3_phys, boot_stack_bottom_va, boot_stack_guard_va,
    is_pml4_entry_present, kernel_data_start_va, kernel_rodata_start_va, kernel_text_start_va,
    lookup_kernel_pte, phys_frame_allocator, pml4_entry_flags,
};
use crate::arch::syscall::{
    attach_live_session, dispatch_query_process_table, last_cap_pair, latest_trace_record,
    run_ring3_until_fault, syscall_count,
};
use crate::arch::uaccess::{UaccessError, copy_from_user_in_cr3, copy_to_user_in_cr3};
use crate::boot::boot_info::BootInfo;
use crate::boot::modules::{BootModuleError, BootModuleRegistry, verify_bundle_blake3};
use crate::boot::pvh_info::HVM_MEMMAP_TYPE_RAM;
use crate::kernel::{
    BulkTransferPool, CoreRecoveryContext, CoreRecoveryError, KernelCoordinator,
    LiveKernelSession, MeasuredCoreImage, recover_sentinel_core,
};
use crate::{PVH_START_INFO_PHYS, pvh_boot_info, serial_print, serial_println};

const CODE_VA: u64 = 0x0040_0000;
const DATA_VA: u64 = 0x0040_2000;
const STACK_VA: u64 = 0x0041_0000;
const STACK_TOP: u64 = STACK_VA + 4080;

const DEFAULT_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 4096,
    stack_bytes: 0,
    max_regions: 8,
};

const EMPTY_SNAPSHOT: ProcessSnapshot = ProcessSnapshot {
    pid: ProcessId(0),
    epoch: Epoch(0),
    domain: DomainId(0),
    state: ProcessState::Destroyed,
    priority: Priority::DEFAULT,
    entry_endpoint: None,
};

const EMPTY_MANIFEST: ManifestBuf = ManifestBuf::new(
    ProcessId(0),
    Epoch(0),
    ProgramAbi::HalosNative { root_frame_size: 64, initial_state: 0 },
    0,
);

/// Populate `out` in place (avoiding ~7.5 KiB `ManifestBuf` stack temporaries in debug builds)
/// with one `ReadExecute` code segment at `code_va` and optional zeroed `ReadWrite` pages.
fn fill_native_manifest(
    out: &mut ManifestBuf,
    pid: ProcessId,
    epoch: Epoch,
    code_va: u64,
    code_len: u64,
    rw_pages: &[u64],
) {
    *out = ManifestBuf::new(
        pid,
        epoch,
        ProgramAbi::HalosNative { root_frame_size: 64, initial_state: 0 },
        code_va,
    );
    out.push_segment(Segment {
        virt_addr: code_va,
        file_size: code_len,
        mem_size: FRAME_SIZE as u64,
        source_offset: 0,
        perms: SegmentPerms::ReadExecute,
    })
    .unwrap();
    for &va in rw_pages {
        out.push_segment(Segment {
            virt_addr: va,
            file_size: 0,
            mem_size: FRAME_SIZE as u64,
            source_offset: 0,
            perms: SegmentPerms::ReadWrite,
        })
        .unwrap();
    }
}

fn default_construct_request<'a>(
    pid: ProcessId,
    epoch: Epoch,
    manifest: &'a ManifestBuf,
    image_bytes: &'a [u8],
    ipc_endpoints: &'a [EndpointId],
) -> ConstructRequest<'a> {
    ConstructRequest {
        pid,
        epoch,
        manifest,
        budget: DEFAULT_BUDGET,
        image_bytes,
        install_caps: &[],
        ipc_endpoints,
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    }
}

struct WorkerSpec<'a> {
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainId,
    ep: EndpointId,
    priority: Priority,
    image: &'a [u8],
    rw_pages: &'a [u64],
    create_ep: bool,
}

fn spawn_coord_worker<const MAX_PROCS: usize>(
    coord: &mut KernelCoordinator<MAX_PROCS>,
    mapper: &mut X86PageMapper,
    phys_alloc: &FrameAllocator,
    manifest: &mut ManifestBuf,
    staging: &mut [StagedFrame],
    spec: &WorkerSpec<'_>,
) -> u64 {
    if spec.create_ep {
        coord.create_endpoint(spec.ep, spec.domain, spec.epoch).unwrap();
    }
    coord.create_process_shell(spec.pid, spec.epoch, spec.domain, &[]).unwrap();
    fill_native_manifest(manifest, spec.pid, spec.epoch, CODE_VA, spec.image.len() as u64, spec.rw_pages);
    let req = default_construct_request(spec.pid, spec.epoch, manifest, spec.image, core::slice::from_ref(&spec.ep));
    coord.construct_process(&req, mapper, phys_alloc, staging).unwrap();
    coord.activate_process(spec.pid, spec.epoch, spec.ep, spec.priority).unwrap();
    coord.memory().get(spec.pid, spec.epoch).unwrap().space.root.pml4_phys()
}

fn run_r3_fault(pid: ProcessId, epoch: Epoch, user_cr3: u64, msg: &str) -> HardwareFaultRecord {
    unsafe {
        run_ring3_until_fault(
            pid,
            epoch,
            DomainId(pid.0),
            user_cr3,
            boot_cr3_phys(),
            CODE_VA,
            STACK_TOP,
        )
    }
    .expect(msg)
}

fn unmap_and_free(
    mapper: &mut X86PageMapper,
    root: &mut X86PageTableRoot,
    phys_alloc: &FrameAllocator,
    vas: &[usize],
) {
    for &va in vas {
        let f = mapper.unmap_page(root, VirtAddr(va)).unwrap().unwrap();
        phys_alloc.free_frame(f);
    }
}

/// Ring-3 stub: `movabs rax, addr; mov rax, [rax]` (13 bytes).
fn stub_read_u64(addr: u64) -> [u8; 13] {
    let mut s = [0u8; 13];
    s[0..2].copy_from_slice(&[0x48, 0xB8]);
    s[2..10].copy_from_slice(&addr.to_le_bytes());
    s[10..13].copy_from_slice(&[0x48, 0x8B, 0x00]);
    s
}

/// Ring-3 stub: `movabs rax, addr; mov qword ptr [rax], imm32` (17 bytes).
fn stub_write_u64(addr: u64, imm32: u32) -> [u8; 17] {
    let mut s = [0u8; 17];
    s[0..2].copy_from_slice(&[0x48, 0xB8]);
    s[2..10].copy_from_slice(&addr.to_le_bytes());
    s[10..13].copy_from_slice(&[0x48, 0xC7, 0x00]);
    s[13..17].copy_from_slice(&imm32.to_le_bytes());
    s
}

/// Ring-3 stub: `movabs rax, target; jmp rax` (12 bytes).
fn stub_jump_to(target: u64) -> [u8; 12] {
    let mut s = [0u8; 12];
    s[0..2].copy_from_slice(&[0x48, 0xB8]);
    s[2..10].copy_from_slice(&target.to_le_bytes());
    s[10..12].copy_from_slice(&[0xFF, 0xE0]);
    s
}

/// Ring-3 preemption worker loop with `std` (`DF=1`), GPR (`r12`/`r13`/`rbx`), and SSE (`xmm0`)
/// canary checks. Any `DF=1` Ring-0 copy corruption or GPR/FXSAVE clobber traps via `ud2`.
fn build_preempt_worker_stub(canary: u64) -> [u8; 66] {
    let mut s = [0u8; 66];
    s[0..2].copy_from_slice(&[0x49, 0xBC]); // movabs r12, canary
    s[2..10].copy_from_slice(&canary.to_le_bytes());
    s[10..12].copy_from_slice(&[0x49, 0xBD]); // movabs r13, !canary
    s[12..20].copy_from_slice(&(!canary).to_le_bytes());
    s[20..22].copy_from_slice(&[0x48, 0xBB]); // movabs rbx, DATA_VA
    s[22..30].copy_from_slice(&DATA_VA.to_le_bytes());
    s[30..35].copy_from_slice(&[0x66, 0x49, 0x0F, 0x6E, 0xC4]); // movq xmm0, r12
    // .Lloop (offset 35): set DF=1 every iteration as permanent `cld` regression guard!
    s[35] = 0xFD; // std
    s[36..39].copy_from_slice(&[0x48, 0xFF, 0x03]); // inc qword ptr [rbx]
    s[39..44].copy_from_slice(&[0x66, 0x48, 0x0F, 0x7E, 0xC0]); // movq rax, xmm0
    s[44..47].copy_from_slice(&[0x4C, 0x39, 0xE0]); // cmp rax, r12
    s[47..49].copy_from_slice(&[0x75, 0x0F]); // jne .Lcorrupt (64)
    s[49..52].copy_from_slice(&[0x4C, 0x89, 0xE8]); // mov rax, r13
    s[52..55].copy_from_slice(&[0x48, 0xF7, 0xD0]); // not rax
    s[55..58].copy_from_slice(&[0x4C, 0x39, 0xE0]); // cmp rax, r12
    s[58..60].copy_from_slice(&[0x75, 0x04]); // jne .Lcorrupt (64)
    s[60..62].copy_from_slice(&[0xF3, 0x90]); // pause
    s[62..64].copy_from_slice(&[0xEB, 0xE3]); // jmp .Lloop (35)
    s[64..66].copy_from_slice(&[0x0F, 0x0B]); // ud2
    s
}

/// Ring-3 worker running `iterations` increments on `[DATA_VA]` (with `DF=1`), then `ud2` at +25.
fn build_faulting_worker_stub(iterations: u32) -> [u8; 27] {
    let mut s = [0u8; 27];
    s[0..2].copy_from_slice(&[0x48, 0xBB]); // movabs rbx, DATA_VA
    s[2..10].copy_from_slice(&DATA_VA.to_le_bytes());
    s[10] = 0xB9; // mov ecx, iterations
    s[11..15].copy_from_slice(&iterations.to_le_bytes());
    s[15] = 0xFD; // std
    s[16..19].copy_from_slice(&[0x48, 0xFF, 0x03]); // inc qword ptr [rbx]
    s[19..21].copy_from_slice(&[0xF3, 0x90]); // pause
    s[21..23].copy_from_slice(&[0xFF, 0xC9]); // dec ecx
    s[23..25].copy_from_slice(&[0x75, 0xF7]); // jnz .Lloop (16)
    s[25..27].copy_from_slice(&[0x0F, 0x0B]); // ud2
    s
}

#[test_case]
fn trivial_assertion() {
    serial_print!("trivial_assertion... ");
    assert_eq!(core::hint::black_box(1) + 1, 2);
    serial_println!("[ok]");
}

#[test_case]
fn pvh_start_info_and_memmap_valid() {
    serial_print!("pvh_start_info_and_memmap_valid... ");
    let info = pvh_boot_info().expect("PVH hvm_start_info must be valid");
    assert!(info.version() >= 1);
    let entries = info.memmap();
    assert!(!entries.is_empty());
    let ram_regions = entries.iter().filter(|e| e.entry_type == HVM_MEMMAP_TYPE_RAM).count();
    assert!(ram_regions > 0);
    let boot = BootInfo::from_pvh(&info, PVH_START_INFO_PHYS.load(Ordering::Acquire));
    assert!(boot.total_usable_ram >= 64 * 1024 * 1024);
    serial_println!("[ok] ({} RAM regions, {} MiB)", ram_regions, boot.total_usable_ram / (1024 * 1024));
}

#[test_case]
fn halos_rt_frame_allocator_and_arena_in_pvh_guest() {
    serial_print!("halos_rt_frame_allocator_and_arena_in_pvh_guest... ");
    static BITMAP: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    let alloc = FrameAllocator::new(&BITMAP, 100, &HINTS);
    let f0 = alloc.alloc_frame_from(0).expect("frame 0");
    let f1 = alloc.alloc_frame_from(0).expect("frame 1");
    assert_ne!(f0, f1);
    alloc.free_frame(f0);
    assert_eq!(alloc.alloc_frame_from(0).expect("reused frame"), f0);

    let mut backing = [0u8; 256];
    let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
    let p1 = arena.alloc_raw(Layout::from_size_align(32, 16).unwrap());
    let p2 = arena.alloc_raw(Layout::from_size_align(32, 16).unwrap());
    assert!(!p1.is_null() && !p2.is_null() && p1 != p2);
    assert_eq!((p1 as usize) % 16, 0);
    assert_eq!((p2 as usize) % 16, 0);
    serial_println!("[ok]");
}

#[test_case]
fn halos_v050_end_to_end_pvh_lifecycle() {
    serial_print!("halos_v050_end_to_end_pvh_lifecycle... ");

    static ELF_IMG: Mutex<[u8; 0x1040]> = Mutex::new([0u8; 0x1040]);
    static WIRE_BUF: Mutex<[u8; 4096]> = Mutex::new([0u8; 4096]);
    static CORE_CTRL: Mutex<CoreController> = Mutex::new(CoreController::new(CorePolicyBounds::v0_5_default()));
    static MAPPER: Mutex<SoftwarePageMapper<16, 32>> = Mutex::new(SoftwarePageMapper::new());
    static MEM_TABLE: Mutex<ProcessMemoryTable<SoftwareRoot<32>, 4>> = Mutex::new(ProcessMemoryTable::new());
    static IPC_RT: Mutex<KernelRuntime> = Mutex::new(KernelRuntime::new(CapSecret::new([0; 32])));
    static VALIDATED_MANIFEST: Mutex<Option<ManifestBuf>> = Mutex::new(None);
    static BITMAP: [AtomicU64; 1] = [AtomicU64::new(0)];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];

    // Layout: Ehdr (0..64) | 2 Phdrs (64..176) | Note (176..208) | Code (0x1000..0x1040)
    let mut img = ELF_IMG.lock();
    img.fill(0);
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4..8].copy_from_slice(&[2, 1, 1, HALOS_ELF_OSABI]);
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&CODE_VA.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&2u16.to_le_bytes());

    let p0 = 64;
    img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[p0 + 8..p0 + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    img[p0 + 16..p0 + 24].copy_from_slice(&CODE_VA.to_le_bytes());
    img[p0 + 24..p0 + 32].copy_from_slice(&CODE_VA.to_le_bytes());
    img[p0 + 32..p0 + 40].copy_from_slice(&0x40u64.to_le_bytes());
    img[p0 + 40..p0 + 48].copy_from_slice(&0x100u64.to_le_bytes());
    img[p0 + 48..p0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    let p1 = 64 + 56;
    img[p1..p1 + 4].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
    img[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes());
    img[p1 + 8..p1 + 16].copy_from_slice(&176u64.to_le_bytes());
    img[p1 + 32..p1 + 40].copy_from_slice(&32u64.to_le_bytes());
    img[p1 + 40..p1 + 48].copy_from_slice(&32u64.to_le_bytes());
    img[p1 + 48..p1 + 56].copy_from_slice(&4u64.to_le_bytes());

    let n = 176;
    img[n..n + 4].copy_from_slice(&(HALOS_NOTE_NAME.len() as u32).to_le_bytes());
    img[n + 4..n + 8].copy_from_slice(&12u32.to_le_bytes());
    img[n + 8..n + 12].copy_from_slice(&HALOS_NOTE_TYPE_ABI.to_le_bytes());
    img[n + 12..n + 18].copy_from_slice(HALOS_NOTE_NAME);
    img[n + 20..n + 24].copy_from_slice(&HALOS_NOTE_ABI_TAG_NATIVE.to_le_bytes());
    img[n + 24..n + 28].copy_from_slice(&64u32.to_le_bytes());
    img[n + 28..n + 32].copy_from_slice(&0u32.to_le_bytes());
    img[0x1000] = 0xC3;

    let boot_secret = boot_cap_secret().expect("boot CapSecret initialized");
    let auth = CapAuthority::new(boot_secret.clone());
    let frame_alloc = FrameAllocator::new(&BITMAP, 16, &HINTS);
    let initial_free = frame_alloc.free_frame_count();
    let domain = DomainId(1);
    let entry_ep = EndpointId(10);

    #[inline(never)]
    fn phase1_reserve(ctrl: &mut CoreController, auth: &CapAuthority, domain: DomainId, entry_ep: EndpointId) -> (ProcessId, Epoch) {
        ctrl.topology_mut().create_domain(domain, false).unwrap();
        let (pid, epoch, create_cmd) = ctrl.begin_start_program(domain, DEFAULT_BUDGET, entry_ep, &[]).unwrap();
        assert!(matches!(create_cmd, KernelCommand::CreateProcess(_)));
        let img_cap = auth.mint_authority(1, epoch, CapClass::IMAGE_READ);
        let _ = ctrl.dispatch_parse_image(pid, epoch, img_cap).unwrap();
        (pid, epoch)
    }

    #[inline(never)]
    fn phase2_parse_and_wire(pid: ProcessId, epoch: Epoch, img: &[u8], wire: &mut [u8]) -> usize {
        let parsed = parse_elf64(pid, epoch, img).expect("Berth must parse valid HalosNative ELF64");
        assert_eq!(parsed.abi, ProgramAbi::HalosNative { root_frame_size: 64, initial_state: 0 });
        let mut w = WireWriter::new(wire);
        parsed.encode(&mut w).unwrap();
        w.written().len()
    }

    #[inline(never)]
    fn phase3_decode_and_validate(
        ctrl: &mut CoreController,
        pid: ProcessId,
        epoch: Epoch,
        wire: &[u8],
        entry_ep: EndpointId,
        out: &mut Option<ManifestBuf>,
    ) {
        let manifest = ManifestBuf::decode(&mut WireReader::new(wire)).unwrap();
        assert_eq!(manifest.entry_point, CODE_VA);
        let parsed_evt = ImageParsed { pid, epoch, manifest };
        let cmd = ctrl.on_berth_image_parsed(&parsed_evt, &[], &[entry_ep]).unwrap();
        assert!(matches!(cmd, KernelCommand::ConstructAddressSpace(_)));
        *out = Some(parsed_evt.manifest);
    }

    let mut ctrl = CORE_CTRL.lock();
    let (pid, epoch) = phase1_reserve(&mut ctrl, &auth, domain, entry_ep);
    let mut manifest_slot = VALIDATED_MANIFEST.lock();
    {
        let mut wire = WIRE_BUF.lock();
        let wire_len = phase2_parse_and_wire(pid, epoch, &*img, &mut *wire);
        phase3_decode_and_validate(&mut ctrl, pid, epoch, &wire[..wire_len], entry_ep, &mut manifest_slot);
    }
    let validated_manifest = manifest_slot.as_ref().unwrap();

    let mut mapper = MAPPER.lock();
    let mut mem_table = MEM_TABLE.lock();
    let req = default_construct_request(pid, epoch, validated_manifest, &*img, core::slice::from_ref(&entry_ep));
    let mut staging = [StagedFrame::EMPTY; 16];
    let mut cspace = CSpace::new();
    let resume = construct_address_space_with_staging(
        &req, &mut *mem_table, &mut *mapper, &frame_alloc, &auth, &mut staging, &mut cspace,
    ).expect("atomic constructor must succeed");
    assert_eq!(cspace.len(), 2);
    let ResumeContext::Stackless { frame: frame_ref } = resume else { panic!("expected stackless") };
    let pm = mem_table.get(pid, epoch).expect("process memory committed");
    let (_, prot) = mapper.lookup(&pm.space.root, VirtAddr(CODE_VA as usize)).expect("RX code page mapped");
    assert_eq!(prot, Protection::ReadExecute);
    assert!(frame_alloc.free_frame_count() < initial_free);

    let mut rt = IPC_RT.lock();
    rt.reseed_secret(boot_secret).unwrap();
    rt.create_endpoint(entry_ep, domain, epoch).unwrap();
    rt.create_process_shell(pid, epoch, domain, &[]).unwrap();
    rt.commit_constructed(pid, epoch, ExecModel::Stackless { frame: frame_ref }, resume, &[], &[entry_ep]).unwrap();
    let _ = ctrl.on_construct_committed(pid, epoch).unwrap();
    rt.activate_process(pid, epoch, entry_ep).unwrap();
    let (d_pid, d_epoch, _, is_state0) = rt.dispatch_next().expect("proactive state-0 poll");
    assert_eq!((d_pid, d_epoch, is_state0), (pid, epoch, true));
    ctrl.on_process_running(pid, epoch).unwrap();

    rt.report_fault(pid, epoch, FaultKind::PageFault, CODE_VA, 42).unwrap();
    assert_eq!(rt.processes().get(pid).unwrap().state, ProcessState::Faulted);
    let evt = rt.pop_kernel_event().expect("exact-once FaultNotification");
    assert!(rt.pop_kernel_event().is_none());
    let fact = ctrl.on_kernel_event(&evt).unwrap();
    assert!(matches!(fact, CoreFactEvent::ProcessFaulted { fault: FaultKind::PageFault, .. }));
    assert_eq!(ctrl.topology().get_node(pid).unwrap().state, LifecycleState::Crashed);
    assert!(rt.verify_invariants().is_ok());
    assert!(ctrl.verify_invariants().is_ok());

    let next_epoch = mem_table.destroy_process(pid, epoch, &mut *mapper, &frame_alloc).unwrap();
    assert_eq!(next_epoch, epoch.checked_next().unwrap());
    assert_eq!(frame_alloc.free_frame_count(), initial_free);
    serial_println!("[ok] (Berth->Core->Constructor->IPC->Fault->Teardown)");
}

#[test_case]
fn halos_vfs_svc_in_pvh_guest() {
    serial_print!("halos_vfs_svc_in_pvh_guest... ");
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);

    static VOL: Mutex<DomainVolume<64, 16, 8, 4>> = Mutex::new(DomainVolume::new(RegionId(7), Epoch(1)));
    static RECOVERED: Mutex<DomainVolume<64, 16, 8, 4>> = Mutex::new(DomainVolume::new(RegionId(7), Epoch(1)));
    static WAL_BUF: Mutex<[u8; 2048]> = Mutex::new([0u8; 2048]);

    let mut payload = [0u8; 64];
    payload[..17].copy_from_slice(b"halos-pvh-payload");
    let mut tail_payload = [0u8; 64];
    tail_payload[..16].copy_from_slice(b"uncommitted-tail");

    let mut vol = VOL.lock();
    let mut wal_bytes = WAL_BUF.lock();
    let mut wal = WalLog::new(&mut *wal_bytes);

    vol.write_file(FileId(1), &payload).unwrap();
    wal.append_tx(RegionId(7), &[WalOp::WriteFile { file_id: FileId(1), data: payload }]).unwrap();
    let expected_root = vol.merkle_root();
    assert!(vol.scrub().is_clean());
    assert!(vol.verify_invariants().is_ok());

    wal.append_uncommitted_tx(RegionId(7), &[WalOp::WriteFile { file_id: FileId(2), data: tail_payload }]).unwrap();
    let used = wal.len();

    let mut rec = RECOVERED.lock();
    let report = recover_domain(&mut *rec, &wal_bytes[..used]).unwrap();
    assert_eq!(report.committed_txs, 1);
    assert_eq!(rec.merkle_root(), expected_root);
    assert!(rec.verify_invariants().is_ok());
    serial_println!("[ok] (CRC32C+BLAKE3+Merkle+WAL)");
}

#[test_case]
fn x86_hw_page_mapper_constructor_and_reclamation() {
    serial_print!("x86_hw_page_mapper_constructor_and_reclamation... ");

    let bp_before = idt::breakpoint_hits();
    x86_64::instructions::interrupts::int3();
    assert_eq!(idt::breakpoint_hits(), bp_before + 1);

    let master_cr3 = boot_cr3_phys();
    let (active_frame, _) = Cr3::read();
    assert_eq!(active_frame.start_address().as_u64(), master_cr3);
    for idx in 0..256 {
        assert!(!is_pml4_entry_present(master_cr3, idx), "PML4[{}] must be empty", idx);
    }
    let dm_flags = pml4_entry_flags(master_cr3, 256).expect("PML4[256] direct-map");
    assert!(dm_flags.contains(PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE));
    assert!(!dm_flags.contains(PageTableFlags::USER_ACCESSIBLE));
    let hi_flags = pml4_entry_flags(master_cr3, 511).expect("PML4[511] higher-half");
    assert!(hi_flags.contains(PageTableFlags::PRESENT) && !hi_flags.contains(PageTableFlags::USER_ACCESSIBLE));

    let (_, text_flags) = lookup_kernel_pte(kernel_text_start_va()).expect(".text mapped");
    assert!(text_flags.contains(PageTableFlags::PRESENT) && !text_flags.contains(PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE | PageTableFlags::USER_ACCESSIBLE));
    let (_, ro_flags) = lookup_kernel_pte(kernel_rodata_start_va()).expect(".rodata mapped");
    assert!(ro_flags.contains(PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE));
    assert!(!ro_flags.contains(PageTableFlags::WRITABLE) && !ro_flags.contains(PageTableFlags::USER_ACCESSIBLE));
    for va in [kernel_data_start_va(), boot_stack_bottom_va()] {
        let (_, f) = lookup_kernel_pte(va).expect("RW+NX kernel page mapped");
        assert!(f.contains(PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE));
        assert!(!f.contains(PageTableFlags::USER_ACCESSIBLE));
    }
    assert!(lookup_kernel_pte(boot_stack_guard_va()).is_none(), "_boot_stack_guard MUST be unmapped");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    assert!(free_before > 1024);

    static HW_MEM_TABLE: Mutex<ProcessMemoryTable<X86PageTableRoot, 4>> = Mutex::new(ProcessMemoryTable::new());
    static HW_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let auth = CapAuthority::new(try_seed_cap_secret().unwrap().0);
    let (pid, epoch) = (ProcessId(42), Epoch(1));
    let mut manifest = HW_MANIFEST.lock();
    fill_native_manifest(&mut manifest, pid, epoch, CODE_VA, 16, &[]);

    let mut image = [0u8; 32];
    image[0..6].copy_from_slice(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]);

    let ep = EndpointId(9);
    let req = default_construct_request(pid, epoch, &manifest, &image, core::slice::from_ref(&ep));
    let mut table = HW_MEM_TABLE.lock();
    let mut staging = [StagedFrame::EMPTY; 16];
    let mut cspace = CSpace::new();
    let resume = construct_address_space_with_staging(
        &req, &mut *table, &mut mapper, phys_alloc, &auth, &mut staging, &mut cspace,
    ).expect("hardware X86PageMapper atomic constructor");
    assert!(matches!(resume, ResumeContext::Stackless { .. }) && cspace.len() == 2);

    let pm = table.get(pid, epoch).expect("committed in HW table");
    let (code_frame, code_prot) = mapper.lookup(&pm.space.root, VirtAddr(CODE_VA as usize)).expect("RX code page");
    assert_eq!(code_prot, Protection::ReadExecute);
    assert!(pm.space.root.intermediate_frame_count() >= 3);

    {
        let mut probe_root = mapper.create_root().unwrap();
        assert_eq!(mapper.map_page(&mut probe_root, VirtAddr(0), code_frame, Protection::ReadOnly), Err(MemError::InvalidVirtualAddress(0)));
        assert_eq!(mapper.map_page(&mut probe_root, VirtAddr(USER_VA_LIMIT), code_frame, Protection::ReadOnly), Err(MemError::InvalidVirtualAddress(USER_VA_LIMIT as u64)));
        mapper.destroy_root(probe_root);
    }

    let mut sr_bytes = [0u8; halos_mem::START_RECORD_BYTES];
    read_virt_bytes(&mapper, &pm.space.root, pm.heap_range.start.0 as u64, &mut sr_bytes).unwrap();
    let sr = halos_mem::decode_start_record_bytes(&sr_bytes).unwrap();
    assert_eq!(halos_rt::parse_start_record(&sr).unwrap().handles().len(), 2);

    assert_eq!(table.destroy_process(pid, epoch, &mut mapper, phys_alloc).unwrap(), Epoch(2));
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (4K W^X kernel + guard unmapped + PML4[0] user 0x400000 + 0 leaks)");
}

#[test_case]
fn x86_ring3_syscall_and_ud_fault_to_notification() {
    serial_print!("x86_ring3_syscall_and_ud_fault_to_notification... ");

    static LIVE_IPC: Mutex<KernelRuntime> = Mutex::new(KernelRuntime::new(CapSecret::new([0; 32])));
    static LIVE_CORE: Mutex<CoreController> = Mutex::new(CoreController::new(CorePolicyBounds::v0_5_default()));

    fn forward_fault_to_runtime(note: FaultNotification) {
        let _ = LIVE_IPC.lock().report_fault(note.pid, note.epoch, note.fault, note.instruction_pointer, note.timestamp);
    }

    let phys_alloc = phys_frame_allocator().unwrap();
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut root = mapper.create_root().unwrap();

    let (code_va, stack_va) = (CODE_VA as usize, STACK_VA as usize);
    let code_frame = phys_alloc.alloc_frame_from(0).unwrap();
    let stack_frame = phys_alloc.alloc_frame_from(0).unwrap();
    mapper.zero_frame(code_frame).unwrap();
    mapper.zero_frame(stack_frame).unwrap();

    #[rustfmt::skip]
    let stub: &[u8] = &[
        // Syscall 1: OpSelector::Trace (3)
        0x48, 0xC7, 0xC0, 0x03, 0x00, 0x00, 0x00,             // [0..7]   mov rax, 3
        0x48, 0xC7, 0xC7, 0xFE, 0xCA, 0x00, 0x00,             // [7..14]  mov rdi, 0xCAFE
        0x48, 0xC7, 0xC6, 0x02, 0x00, 0x00, 0x00,             // [14..21] mov rsi, 2 (Info)
        0x48, 0xC7, 0xC2, 0x11, 0x00, 0x00, 0x00,             // [21..28] mov rdx, 0x11
        0x49, 0xC7, 0xC2, 0x22, 0x00, 0x00, 0x00,             // [28..35] mov r10, 0x22
        0x49, 0xC7, 0xC0, 0x33, 0x00, 0x00, 0x00,             // [35..42] mov r8,  0x33
        0x49, 0xC7, 0xC1, 0x44, 0x00, 0x00, 0x00,             // [42..49] mov r9,  0x44
        0x0F, 0x05,                                           // [49..51] syscall
        0x48, 0x3D, 0xFE, 0xCA, 0x00, 0x00,                   // [51..57] cmp rax, 0xCAFE
        0x75, 0x50,                                           // [57..59] jne bad_path (139)
        0x48, 0x85, 0xD2,                                     // [59..62] test rdx, rdx
        0x75, 0x4B,                                           // [62..64] jnz bad_path (139)
        // Syscall 2: OpSelector::CapInvoke (2) with 128-bit CapPair in (R10, R8)
        0x48, 0xC7, 0xC0, 0x02, 0x00, 0x00, 0x00,             // [64..71] mov rax, 2
        0x48, 0xC7, 0xC7, 0x07, 0x00, 0x00, 0x00,             // [71..78] mov rdi, 7
        0x48, 0xC7, 0xC6, 0x09, 0x00, 0x00, 0x00,             // [78..85] mov rsi, 9
        0x49, 0xBA, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // [85..95]  mov r10, 0x1122334455667788
        0x49, 0xB8, 0x00, 0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, // [95..105] mov r8,  0x99AABBCCDDEEFF00
        0x0F, 0x05,                                           // [105..107] syscall
        // Syscall 3 & 4: Privileged 0x101 and 0x106 denied from Ring 3
        0x48, 0xC7, 0xC0, 0x01, 0x01, 0x00, 0x00, 0x0F, 0x05, // [107..116] mov rax, 0x101; syscall
        0x48, 0x83, 0xFA, SyscallStatus::PermissionDenied as u8, 0x75, 0x11, // [116..122] cmp rdx, 6; jne 139
        0x48, 0xC7, 0xC0, 0x06, 0x01, 0x00, 0x00, 0x0F, 0x05, // [122..131] mov rax, 0x106; syscall
        0x48, 0x83, 0xFA, SyscallStatus::PermissionDenied as u8, 0x75, 0x02, // [131..137] cmp rdx, 6; jne 139
        0x0F, 0x0B,                                           // [137..139] ud2
        0xFA,                                                 // [139] bad_path: cli (#GP)
    ];
    assert_eq!(stub.len(), 140);
    let ud2_rip = (code_va + stub.len() - 3) as u64;

    mapper.write_frame(code_frame, 0, stub).unwrap();
    mapper.map_page(&mut root, VirtAddr(code_va), code_frame, Protection::ReadExecute).unwrap();
    mapper.map_page(&mut root, VirtAddr(stack_va), stack_frame, Protection::ReadWrite).unwrap();

    let (domain, ep) = (DomainId(2), EndpointId(20));
    let (pid, epoch) = {
        let mut ctrl = LIVE_CORE.lock();
        ctrl.topology_mut().create_domain(domain, false).unwrap();
        let (pid, epoch, _) = ctrl.begin_start_program(domain, DEFAULT_BUDGET, ep, &[]).unwrap();
        ctrl.topology_mut().transition_state(pid, LifecycleState::Parsing).unwrap();
        ctrl.topology_mut().transition_state(pid, LifecycleState::Validated).unwrap();
        let _ = ctrl.on_construct_committed(pid, epoch).unwrap();
        ctrl.on_process_running(pid, epoch).unwrap();
        (pid, epoch)
    };
    {
        let mut rt = LIVE_IPC.lock();
        rt.reseed_secret(boot_cap_secret().unwrap()).unwrap();
        rt.create_endpoint(ep, domain, epoch).unwrap();
        rt.create_process_shell(pid, epoch, domain, &[]).unwrap();
        let frame_ref = FrameRef { region: RegionId(1), offset: 0 };
        rt.commit_constructed(pid, epoch, ExecModel::Stackless { frame: frame_ref }, ResumeContext::Stackless { frame: frame_ref }, &[], &[ep]).unwrap();
        rt.activate_process(pid, epoch, ep).unwrap();
        let _ = rt.dispatch_next().unwrap();
    }

    let sc_before = syscall_count();
    idt::set_fault_sink(Some(forward_fault_to_runtime));
    let fault = run_r3_fault(pid, epoch, root.pml4_phys(), "Ring-3 ud2 must trigger #UD");
    idt::set_fault_sink(None);

    assert_eq!(syscall_count(), sc_before + 4);
    let rec = latest_trace_record().expect("TraceRecord emitted by Ring-3 SYSCALL");
    assert_eq!((rec.event_id, rec.args()), (0xCAFE, &[0x11, 0x22, 0x33, 0x44][..]));
    let cap_pair = last_cap_pair().expect("CapPair marshalled across R10/R8");
    assert_eq!((cap_pair.lo, cap_pair.hi), (0x1122_3344_5566_7788, 0x99AA_BBCC_DDEE_FF00));

    assert!(fault.from_ring3 && fault.notification.timestamp > 0);
    assert_eq!(fault.notification.fault, FaultKind::IllegalInstruction);
    assert_eq!(fault.notification.instruction_pointer, ud2_rip);

    let evt = {
        let mut rt = LIVE_IPC.lock();
        assert_eq!(rt.processes().get(pid).unwrap().state, ProcessState::Faulted);
        assert!(rt.verify_invariants().is_ok());
        rt.pop_kernel_event().expect("exact-once KernelEvent::Fault")
    };
    let fact = LIVE_CORE.lock().on_kernel_event(&evt).unwrap();
    assert!(matches!(fact, CoreFactEvent::ProcessFaulted { fault: FaultKind::IllegalInstruction, .. }));
    assert_eq!(LIVE_CORE.lock().topology().get_node(pid).unwrap().state, LifecycleState::Crashed);

    // Subtest: Ring-3 divide-by-zero (`#DE`: `div rcx` with `rcx = 0`) cleanly emits
    // `FaultKind::IllegalInstruction` instead of escalating to `#DF`!
    #[rustfmt::skip]
    let de_stub: [u8; 12] = [
        0x31, 0xD2,                   // [0..2]  xor edx, edx
        0x31, 0xC9,                   // [2..4]  xor ecx, ecx
        0xB8, 0x01, 0x00, 0x00, 0x00, // [4..9]  mov eax, 1
        0x48, 0xF7, 0xF1,             // [9..12] div rcx -> #DE
    ];
    mapper.write_frame(code_frame, 0, &de_stub).unwrap();
    let de_fault = run_r3_fault(ProcessId(99), Epoch(1), root.pml4_phys(), "Ring-3 div/0 must fire #DE");
    assert!(de_fault.from_ring3);
    assert_eq!(de_fault.notification.fault, FaultKind::IllegalInstruction);
    assert_eq!(de_fault.notification.instruction_pointer, CODE_VA + 9);

    // Subtest: Ring-3 non-canonical RSP (`mov rsp, -1; mov rax, 4 (Yield); syscall`)
    // MUST NOT panic Ring 0 and MUST isolate cleanly on re-entry as `CapabilityViolation` (`[MF-1]`).
    #[rustfmt::skip]
    let nc_stub: [u8; 18] = [
        0x48, 0xC7, 0xC4, 0xFF, 0xFF, 0xFF, 0xFF, // [0..7]   mov rsp, -1 (0xFFFF_FFFF_FFFF_FFFF)
        0x48, 0xC7, 0xC0, 0x04, 0x00, 0x00, 0x00, // [7..14]  mov rax, 4 (OpSelector::Yield)
        0x0F, 0x05,                               // [14..16] syscall
        0x0F, 0x0B,                               // [16..18] ud2 (must never execute!)
    ];
    mapper.write_frame(code_frame, 0, &nc_stub).unwrap();
    {
        static NC_COORD: Mutex<KernelCoordinator<2>> = Mutex::new(KernelCoordinator::new(CapSecret::new([0; 32])));
        static NC_BULK: Mutex<BulkTransferPool> = Mutex::new(BulkTransferPool::new());
        let mut nc_coord = NC_COORD.lock();
        let mut nc_bulk = NC_BULK.lock();
        let mut nc_regs = SavedRegs::new_user(CODE_VA, STACK_TOP);
        let mut nc_fpu = FxSaveArea::new_clean();
        let mut session = LiveKernelSession::new(
            &mut nc_coord,
            &mut mapper,
            phys_alloc,
            None,
            &mut nc_bulk,
        );
        session.set_current(ProcessId(98), Epoch(1));
        let guard = unsafe { attach_live_session(&mut session) };
        let exit1 = unsafe {
            run_live_slice(
                ProcessId(98),
                Epoch(1),
                DomainId(98),
                root.pml4_phys(),
                &mut nc_regs,
                &mut nc_fpu,
                0,
            )
        };
        assert!(matches!(exit1, LiveSliceExit::SyscallReschedule));
        assert_eq!(nc_regs.rsp, u64::MAX);
        assert_eq!(nc_regs.rip, CODE_VA + 16);
        let exit2 = unsafe {
            run_live_slice(
                ProcessId(98),
                Epoch(1),
                DomainId(98),
                root.pml4_phys(),
                &mut nc_regs,
                &mut nc_fpu,
                0,
            )
        };
        drop(guard);
        match exit2 {
            LiveSliceExit::Faulted(f) => {
                assert!(f.from_ring3);
                assert_eq!(f.notification.fault, FaultKind::CapabilityViolation);
                assert_eq!(f.notification.instruction_pointer, CODE_VA + 16);
            }
            other => panic!("expected CapabilityViolation for non-canonical RSP, got {:?}", other),
        }
    }

    unmap_and_free(&mut mapper, &mut root, phys_alloc, &[code_va, stack_va]);
    mapper.destroy_root(root);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (CPL=3 SYSCALL/SYSRETQ x4 + #UD -> Crashed + #DE -> IllegalInstruction + non-canonical RSP -> CapabilityViolation)");
}

#[test_case]
fn x86_ring3_guard_page_wx_and_kernel_isolation_page_faults() {
    serial_print!("x86_ring3_guard_page_wx_and_kernel_isolation_page_faults... ");

    let phys_alloc = phys_frame_allocator().unwrap();
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut root = mapper.create_root().unwrap();

    let (code_va, guard_va, stack_va) = (CODE_VA as usize, 0x0040_F000usize, STACK_VA as usize);
    let code_frame = phys_alloc.alloc_frame_from(0).unwrap();
    let stack_frame = phys_alloc.alloc_frame_from(0).unwrap();
    mapper.zero_frame(code_frame).unwrap();
    mapper.zero_frame(stack_frame).unwrap();
    mapper.map_page(&mut root, VirtAddr(code_va), code_frame, Protection::ReadExecute).unwrap();
    mapper.map_page(&mut root, VirtAddr(stack_va), stack_frame, Protection::ReadWrite).unwrap();

    let assert_pf = |f: HardwareFaultRecord, expected_cr2: u64, req: PageFaultErrorCode, forbid: PageFaultErrorCode| {
        assert!(f.from_ring3 && f.notification.fault == FaultKind::PageFault && f.cr2 == expected_cr2);
        let err = PageFaultErrorCode::from_bits_truncate(f.error_code);
        assert!(err.contains(req | PageFaultErrorCode::USER_MODE) && !err.intersects(forbid));
    };

    // Subtest A: Unmapped GUARD page write -> #PF (!PRESENT | WRITE | USER)
    let guard_addr = (guard_va + 8) as u64;
    mapper.write_frame(code_frame, 0, &stub_write_u64(guard_addr, 0x99)).unwrap();
    assert_pf(
        run_r3_fault(ProcessId(100), Epoch(1), root.pml4_phys(), "GUARD #PF"),
        guard_addr,
        PageFaultErrorCode::CAUSED_BY_WRITE,
        PageFaultErrorCode::PROTECTION_VIOLATION,
    );

    // Subtest B: Write into ReadExecute code page -> hardware W^X #PF
    mapper.write_frame(code_frame, 0, &stub_write_u64(CODE_VA, 0x55)).unwrap();
    assert_pf(
        run_r3_fault(ProcessId(100), Epoch(2), root.pml4_phys(), "W^X write #PF"),
        CODE_VA,
        PageFaultErrorCode::PROTECTION_VIOLATION | PageFaultErrorCode::CAUSED_BY_WRITE,
        PageFaultErrorCode::empty(),
    );

    // Subtest C: Jump into ReadWrite stack page -> hardware NX instruction-fetch #PF
    mapper.write_frame(stack_frame, 0, &[0x90, 0xC3]).unwrap();
    mapper.write_frame(code_frame, 0, &stub_jump_to(STACK_VA)).unwrap();
    let fc = run_r3_fault(ProcessId(100), Epoch(3), root.pml4_phys(), "NX exec #PF");
    assert_eq!(fc.notification.instruction_pointer, STACK_VA);
    assert_pf(
        fc,
        STACK_VA,
        PageFaultErrorCode::INSTRUCTION_FETCH | PageFaultErrorCode::PROTECTION_VIOLATION,
        PageFaultErrorCode::empty(),
    );

    // Subtest D & E: Ring-3 read of higher-half kernel `.text` and physical direct-map -> #PF
    let kernel_hi_addr = kernel_text_start_va();
    assert!(kernel_hi_addr >= KERNEL_VMA_BASE + 0x0010_0000);
    for (epoch_n, sup_addr) in [(4u64, kernel_hi_addr), (5u64, PHYS_MAP_BASE + 0x0010_0000)] {
        mapper.write_frame(code_frame, 0, &stub_read_u64(sup_addr)).unwrap();
        assert_pf(
            run_r3_fault(ProcessId(100), Epoch(epoch_n), root.pml4_phys(), "supervisor isolation #PF"),
            sup_addr,
            PageFaultErrorCode::PROTECTION_VIOLATION,
            PageFaultErrorCode::empty(),
        );
    }

    unmap_and_free(&mut mapper, &mut root, phys_alloc, &[code_va, stack_va]);
    mapper.destroy_root(root);

    // Subtest F: Dual-CR3 physical isolation at the exact same user VAs (`0x0040_0000`/`0x0040_2000`).
    let mut root_a = mapper.create_root().unwrap();
    let mut root_b = mapper.create_root().unwrap();
    assert_ne!(root_a.pml4_phys(), root_b.pml4_phys());

    let (shared_code_va, shared_data_va, shared_stack_va, b_only_va) =
        (CODE_VA as usize, DATA_VA as usize, STACK_VA as usize, 0x0042_0000usize);
    let [code_a, data_a, stack_a, code_b, data_b, stack_b, extra_b] =
        core::array::from_fn(|_| {
            let f = phys_alloc.alloc_frame_from(0).unwrap();
            mapper.zero_frame(f).unwrap();
            f
        });

    const SECRET_A: u64 = 0xAAAA_AAAA_1111_2222;
    const SECRET_B: u64 = 0xBBBB_BBBB_3333_4444;
    const MUTATED_A: u64 = 0xDEAD_AAAA_0000_0001;
    const MUTATED_B: u64 = 0xDEAD_BBBB_0000_0002;
    mapper.write_frame(data_a, 0, &SECRET_A.to_le_bytes()).unwrap();
    mapper.write_frame(data_b, 0, &SECRET_B.to_le_bytes()).unwrap();

    let build_iso_stub = |event_id: u32, new_tag: u64| -> [u8; 51] {
        let mut s = [0u8; 51];
        s[0..2].copy_from_slice(&[0x48, 0xBB]); // movabs rbx, DATA_VA
        s[2..10].copy_from_slice(&DATA_VA.to_le_bytes());
        s[10..13].copy_from_slice(&[0x48, 0x8B, 0x13]); // mov rdx, [rbx]
        s[13..15].copy_from_slice(&[0x48, 0xB9]); // movabs rcx, new_tag
        s[15..23].copy_from_slice(&new_tag.to_le_bytes());
        s[23..26].copy_from_slice(&[0x48, 0x89, 0x0B]); // mov [rbx], rcx
        s[26..33].copy_from_slice(&[0x48, 0xC7, 0xC0, 0x03, 0x00, 0x00, 0x00]); // mov rax, Trace
        s[33..36].copy_from_slice(&[0x48, 0xC7, 0xC7]); // mov rdi, event_id
        s[36..40].copy_from_slice(&event_id.to_le_bytes());
        s[40..47].copy_from_slice(&[0x48, 0xC7, 0xC6, 0x02, 0x00, 0x00, 0x00]); // mov rsi, Info
        s[47..51].copy_from_slice(&[0x0F, 0x05, 0x0F, 0x0B]); // syscall; ud2
        s
    };
    mapper.write_frame(code_a, 0, &build_iso_stub(0xA001, MUTATED_A)).unwrap();
    mapper.write_frame(code_b, 0, &build_iso_stub(0xB002, MUTATED_B)).unwrap();

    for (va, frame, prot) in [
        (shared_code_va, code_a, Protection::ReadExecute),
        (shared_data_va, data_a, Protection::ReadWrite),
        (shared_stack_va, stack_a, Protection::ReadWrite),
    ] {
        mapper.map_page(&mut root_a, VirtAddr(va), frame, prot).unwrap();
    }
    for (va, frame, prot) in [
        (shared_code_va, code_b, Protection::ReadExecute),
        (shared_data_va, data_b, Protection::ReadWrite),
        (shared_stack_va, stack_b, Protection::ReadWrite),
        (b_only_va, extra_b, Protection::ReadWrite),
    ] {
        mapper.map_page(&mut root_b, VirtAddr(va), frame, prot).unwrap();
    }

    for (pid_n, cr3, ev_id, secret) in [
        (101u64, root_a.pml4_phys(), 0xA001u32, SECRET_A),
        (102u64, root_b.pml4_phys(), 0xB002u32, SECRET_B),
    ] {
        let f = run_r3_fault(ProcessId(pid_n), Epoch(1), cr3, "isolated process ud2");
        assert!(f.from_ring3 && f.notification.fault == FaultKind::IllegalInstruction);
        let rec = latest_trace_record().expect("TraceRecord");
        assert_eq!((rec.event_id, rec.args()[0]), (ev_id, secret));
    }

    let (mut rb_a, mut rb_b) = ([0u8; 8], [0u8; 8]);
    mapper.read_frame(data_a, 0, &mut rb_a).unwrap();
    mapper.read_frame(data_b, 0, &mut rb_b).unwrap();
    assert_eq!((u64::from_le_bytes(rb_a), u64::from_le_bytes(rb_b)), (MUTATED_A, MUTATED_B));

    mapper.write_frame(code_a, 0, &stub_read_u64(b_only_va as u64)).unwrap();
    assert_pf(
        run_r3_fault(ProcessId(101), Epoch(2), root_a.pml4_phys(), "cross-CR3 #PF"),
        b_only_va as u64,
        PageFaultErrorCode::empty(),
        PageFaultErrorCode::PROTECTION_VIOLATION,
    );

    unmap_and_free(&mut mapper, &mut root_a, phys_alloc, &[shared_code_va, shared_data_va, shared_stack_va]);
    unmap_and_free(&mut mapper, &mut root_b, phys_alloc, &[shared_code_va, shared_data_va, shared_stack_va, b_only_va]);
    mapper.destroy_root(root_a);
    mapper.destroy_root(root_b);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (GUARD + W^X write/NX-exec + higher-half & direct-map isolation + dual-CR3 0x400000)");
}

#[test_case]
fn x86_m0_unified_pcb_bitmap_sched_and_entropy() {
    serial_print!("x86_m0_unified_pcb_bitmap_sched_and_entropy... ");

    assert!(boot_cap_secret().is_some());
    let (secret1, src1) = try_seed_cap_secret().expect("hardware RNG");
    let (secret2, src2) = try_seed_cap_secret().expect("hardware RNG");
    assert_eq!(src1, src2);
    assert!(matches!(src1, EntropySource::Rdseed | EntropySource::Rdrand));
    let (auth1, auth2) = (CapAuthority::new(secret1.clone()), CapAuthority::new(secret2));
    let mac_mismatches = (1..=4u64)
        .filter(|&id| auth2.decode_memory(auth1.mint_memory(RegionId(id), Epoch(1), Protection::ReadOnly)) == Err(CapError::InvalidMac))
        .count();
    assert!(mac_mismatches > 0);

    static STAGING: Mutex<[StagedFrame; 16]> = Mutex::new([StagedFrame::EMPTY; 16]);
    static COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new(CapSecret::new([0; 32])));
    static MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut coord = COORD.lock();
    coord.reseed_secret(secret1).unwrap();
    let (mut staging, mut manifest) = (STAGING.lock(), MANIFEST.lock());

    let (domain, epoch) = (DomainId(3), Epoch(1));
    let (pid_low, pid_high) = (ProcessId(201), ProcessId(202));
    let (low_prio, high_prio) = (Priority::new(40).unwrap(), Priority::new(5).unwrap());
    let mut image = [0u8; 16];
    image[0] = 0xC3;

    for (pid, ep, prio) in [(pid_low, EndpointId(30), low_prio), (pid_high, EndpointId(31), high_prio)] {
        let _ = spawn_coord_worker(
            &mut coord, &mut mapper, phys_alloc, &mut manifest, &mut *staging,
            &WorkerSpec { pid, epoch, domain, ep, priority: prio, image: &image, rw_pages: &[], create_ep: true },
        );
        assert!(coord.memory().get(pid, epoch).unwrap().heap_region().is_some());
        assert_eq!(coord.runtime().cspace(pid, epoch).unwrap().len(), 2);
    }

    let (d1_pid, d1_ep, _, d1_s0) = coord.dispatch_next().expect("high-prio dispatch");
    assert_eq!((d1_pid, d1_ep, d1_s0), (pid_high, epoch, true));
    let (d2_pid, d2_ep, _, d2_s0) = coord.dispatch_next().expect("low-prio dispatch");
    assert_eq!((d2_pid, d2_ep, d2_s0), (pid_low, epoch, true));
    assert!(coord.dispatch_next().is_none());

    let mut snaps = [EMPTY_SNAPSHOT; 4];
    let observe_cap = coord.runtime().authority().mint_authority(1, epoch, CapClass::OBSERVE);
    let denied_cap = coord.runtime().authority().mint_authority(1, epoch, CapClass::IMAGE_READ);
    assert_eq!(dispatch_query_process_table(&coord, denied_cap, 1, epoch, &mut snaps), (0, SyscallStatus::PermissionDenied));
    assert_eq!(dispatch_query_process_table(&coord, observe_cap, 1, epoch, &mut snaps), (2, SyscallStatus::Ok));
    assert_eq!(coord.query_process_table(&mut snaps), 2);
    assert!(snaps[..2].iter().any(|s| s.pid == pid_high && s.priority == high_prio && s.state == ProcessState::Running));
    assert!(snaps[..2].iter().any(|s| s.pid == pid_low && s.priority == low_prio && s.state == ProcessState::Running));
    assert!(coord.verify_invariants().is_ok());

    for pid in [pid_high, pid_low] {
        assert_eq!(coord.destroy_process(pid, epoch, &mut mapper, phys_alloc).unwrap(), Epoch(2));
    }
    assert_eq!(coord.query_process_table(&mut snaps), 0);
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (entropy={:?} + single CSpace + O(1) BitmapRunQueue + 0 leaked frames)", src1);
}

#[test_case]
fn x86_m1_uaccess_copy_and_pf_fixup() {
    serial_print!("x86_m1_uaccess_copy_and_pf_fixup... ");

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut root = mapper.create_root().unwrap();

    let (mapped_va, unmapped_va, ro_va) = (0x0040_2000usize, 0x0040_3000usize, 0x0040_4000usize);
    let data_frame = phys_alloc.alloc_frame_from(0).unwrap();
    let ro_frame = phys_alloc.alloc_frame_from(0).unwrap();
    mapper.zero_frame(data_frame).unwrap();
    mapper.zero_frame(ro_frame).unwrap();
    mapper.write_frame(ro_frame, 0, b"IMMUTABLE-RO-TAG").unwrap();
    mapper.map_page(&mut root, VirtAddr(mapped_va), data_frame, Protection::ReadWrite).unwrap();
    mapper.map_page(&mut root, VirtAddr(ro_va), ro_frame, Protection::ReadOnly).unwrap();

    let (user_cr3, master_cr3) = (root.pml4_phys(), boot_cr3_phys());
    assert_eq!(active_cr3_phys(), master_cr3);

    // 1. Round-trip copy_to_user_in_cr3 + copy_from_user_in_cr3.
    let payload = b"HALOS-v0.5.0-uaccess-roundtrip-payload-0123456789ABCDEF";
    let mut readback = [0u8; 55];
    unsafe {
        copy_to_user_in_cr3(user_cr3, (mapped_va + 64) as u64, payload).unwrap();
        copy_from_user_in_cr3(user_cr3, (mapped_va + 64) as u64, &mut readback).unwrap();
    }
    assert_eq!(&readback, payload);
    assert_eq!(active_cr3_phys(), master_cr3);

    // 2. Stateless Ring-0 #PF fixup on unmapped read/write and cross-page boundary.
    let mut scratch = [0u8; 16];
    assert_eq!(unsafe { copy_from_user_in_cr3(user_cr3, unmapped_va as u64, &mut scratch) }, Err(UaccessError::Fault(unmapped_va as u64)));
    assert_eq!(unsafe { copy_to_user_in_cr3(user_cr3, unmapped_va as u64, &scratch) }, Err(UaccessError::Fault(unmapped_va as u64)));
    assert_eq!(unsafe { copy_from_user_in_cr3(user_cr3, (mapped_va + 4088) as u64, &mut scratch) }, Err(UaccessError::Fault(unmapped_va as u64)));
    assert_eq!(active_cr3_phys(), master_cr3);

    // 3. Protection::ReadOnly user page: read succeeds, write triggers CR0.WP #PF fixup -> Fault(ro_va).
    let mut ro_read = [0u8; 16];
    unsafe { copy_from_user_in_cr3(user_cr3, ro_va as u64, &mut ro_read) }.unwrap();
    assert_eq!(&ro_read, b"IMMUTABLE-RO-TAG");
    assert_eq!(
        unsafe { copy_to_user_in_cr3(user_cr3, ro_va as u64, b"OVERWRITE-ATTEMP") },
        Err(UaccessError::Fault(ro_va as u64)),
    );
    assert_eq!(active_cr3_phys(), master_cr3);

    // 4. Reject out-of-range / wraparound / user PCIe MMIO BAR VAs pre-copy (`[MF-3]`).
    let mmio_va = crate::kernel::io_caps::USER_IO_MMIO_BASE;
    for bad_va in [
        0u64,
        0x100u64,
        mmio_va - 8,
        mmio_va,
        mmio_va + 0x14,
        halos_abi::USER_VA_LIMIT,
        KERNEL_VMA_BASE,
        PHYS_MAP_BASE,
        u64::MAX - 8,
    ] {
        assert_eq!(unsafe { copy_from_user_in_cr3(user_cr3, bad_va, &mut scratch) }, Err(UaccessError::OutOfUserRange));
        assert_eq!(unsafe { copy_to_user_in_cr3(user_cr3, bad_va, &scratch) }, Err(UaccessError::OutOfUserRange));
    }

    unmap_and_free(&mut mapper, &mut root, phys_alloc, &[mapped_va, ro_va]);
    mapper.destroy_root(root);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (round-trip + stateless #PF fixup unmapped/cross-page/ReadOnly-WP + range guards + 0 leaks)");
}

#[test_case]
fn x86_m1_lapic_timer_preemption_and_bitmap_sched() {
    serial_print!("x86_m1_lapic_timer_preemption_and_bitmap_sched... ");

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let sched_stack = alloc_guarded_kernel_stack(phys_alloc, 8);
    assert!(lookup_kernel_pte(sched_stack.guard_va).is_none());
    let (_, bot_flags) = lookup_kernel_pte(sched_stack.bottom_va).expect("SchedulerStack bottom");
    assert!(bot_flags.contains(PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE));
    assert!(!bot_flags.contains(PageTableFlags::USER_ACCESSIBLE));
    assert!(lookup_kernel_pte(sched_stack.top_va - FRAME_SIZE as u64).is_some());
    let sched_desc = sched_stack.as_scheduler_stack(RegionId(99));
    assert_eq!((sched_desc.base, sched_desc.limit, sched_desc.base - sched_desc.limit), (sched_stack.top_va as usize, sched_stack.bottom_va as usize, 8 * FRAME_SIZE));

    let free_before = phys_alloc.free_frame_count();
    static PREEMPT_COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new(CapSecret::new([0; 32])));
    static PREEMPT_STAGING: Mutex<[StagedFrame; 16]> = Mutex::new([StagedFrame::EMPTY; 16]);
    static PREEMPT_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let mut coord = PREEMPT_COORD.lock();
    coord.reseed_secret(boot_cap_secret().unwrap()).unwrap();
    let (mut staging, mut manifest) = (PREEMPT_STAGING.lock(), PREEMPT_MANIFEST.lock());
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    let (domain, epoch) = (DomainId(10), Epoch(1));
    let rw_pages = [DATA_VA, STACK_VA];
    let spawn_slot = |coord: &mut KernelCoordinator<4>, mapper: &mut X86PageMapper, manifest: &mut ManifestBuf, staging: &mut [StagedFrame], pid: ProcessId, ep: EndpointId, prio: Priority, img: &[u8]| {
        let cr3 = spawn_coord_worker(
            coord, mapper, phys_alloc, manifest, staging,
            &WorkerSpec { pid, epoch, domain, ep, priority: prio, image: img, rw_pages: &rw_pages, create_ep: true },
        );
        PreemptSlot::new(pid, epoch, cr3, CODE_VA, STACK_TOP)
    };
    let read_counter = |cr3: u64| -> u64 {
        let mut buf = [0u8; 8];
        unsafe { copy_from_user_in_cr3(cr3, DATA_VA, &mut buf) }.unwrap();
        u64::from_le_bytes(buf)
    };

    let (pid_a, pid_b, pid_h, pid_f) = (ProcessId(301), ProcessId(302), ProcessId(303), ProcessId(304));
    const CANARY_A: u64 = 0xAAAA_1111_2222_3333;
    const CANARY_B: u64 = 0xBBBB_4444_5555_6666;
    const CANARY_H: u64 = 0xCCCC_7777_8888_9999;
    const LAPIC_TICK_COUNT: u32 = 62_500;

    // Part A: Equal-priority Ring-3 workers (DF=1 via `std`) -> strict alternating FIFO.
    let eq_prio = Priority::new(10).unwrap();
    let (stub_a, stub_b) = (build_preempt_worker_stub(CANARY_A), build_preempt_worker_stub(CANARY_B));
    let slot_a = spawn_slot(&mut coord, &mut mapper, &mut manifest, &mut *staging, pid_a, EndpointId(301), eq_prio, &stub_a);
    let slot_b = spawn_slot(&mut coord, &mut mapper, &mut manifest, &mut *staging, pid_b, EndpointId(302), eq_prio, &stub_b);

    let mut slots_ab = [slot_a, slot_b];
    let mut hist_ab = [ProcessId(0); 8];
    let sum_ab = run_preemptive_round_robin(&mut coord, &mut slots_ab, &sched_stack, LAPIC_TICK_COUNT, 8, &mut hist_ab);
    assert!(sum_ab.fault.is_none(), "Part A fault: {:?}", sum_ab.fault);
    assert_eq!((sum_ab.total_ticks, sum_ab.history_len), (8, 8));
    assert_eq!(hist_ab, [pid_a, pid_b, pid_a, pid_b, pid_a, pid_b, pid_a, pid_b]);
    assert_eq!((slots_ab[0].ticks_run, slots_ab[1].ticks_run), (4, 4));
    assert_eq!((slots_ab[0].regs.r12, slots_ab[0].regs.r13), (CANARY_A, !CANARY_A));
    assert_eq!((slots_ab[1].regs.r12, slots_ab[1].regs.r13), (CANARY_B, !CANARY_B));
    let (cnt_a, cnt_b) = (read_counter(slots_ab[0].cr3_phys), read_counter(slots_ab[1].cr3_phys));
    assert!(cnt_a > 0 && cnt_b > 0);

    // Part B: Higher-priority H (Priority 2) strictly dominates A & B (Priority 10).
    let stub_h = build_preempt_worker_stub(CANARY_H);
    let slot_h = spawn_slot(&mut coord, &mut mapper, &mut manifest, &mut *staging, pid_h, EndpointId(303), Priority::new(2).unwrap(), &stub_h);
    let mut slots_abh = [slots_ab[0], slots_ab[1], slot_h];
    let mut hist_abh = [ProcessId(0); 6];
    let sum_abh = run_preemptive_round_robin(&mut coord, &mut slots_abh, &sched_stack, LAPIC_TICK_COUNT, 6, &mut hist_abh);
    assert!(sum_abh.fault.is_none(), "Part B fault: {:?}", sum_abh.fault);
    assert_eq!((sum_abh.total_ticks, hist_abh), (6, [pid_h; 6]));
    assert_eq!((slots_abh[2].ticks_run, slots_abh[2].regs.r12, slots_abh[2].regs.r13), (6, CANARY_H, !CANARY_H));
    let cnt_h = read_counter(slots_abh[2].cr3_phys);
    assert!(cnt_h > 0);
    assert_eq!(coord.destroy_process(pid_h, epoch, &mut mapper, phys_alloc).unwrap(), Epoch(2));

    // Part C: Preempted worker F faults with `ud2` after 64 iterations -> Faulted + KernelEvent::Fault, peers Runnable.
    let stub_f = build_faulting_worker_stub(64);
    let slot_f = spawn_slot(&mut coord, &mut mapper, &mut manifest, &mut *staging, pid_f, EndpointId(304), eq_prio, &stub_f);
    let mut slots_abf = [slots_abh[0], slots_abh[1], slot_f];
    let mut hist_abf = [ProcessId(0); 16];
    let sum_abf = run_preemptive_round_robin(&mut coord, &mut slots_abf, &sched_stack, LAPIC_TICK_COUNT, 16, &mut hist_abf);
    let mid_fault = sum_abf.fault.expect("preempted worker pid_f must fault");
    assert!(sum_abf.total_ticks >= 2 && mid_fault.from_ring3 && slots_abf[2].faulted);
    assert_eq!((mid_fault.notification.pid, mid_fault.notification.fault, mid_fault.notification.instruction_pointer), (pid_f, FaultKind::IllegalInstruction, CODE_VA + 25));
    assert_eq!(read_counter(slots_abf[2].cr3_phys), 64);
    assert_eq!(coord.runtime().processes().get(pid_f).unwrap().state, ProcessState::Faulted);
    assert_eq!(coord.runtime().processes().get(pid_a).unwrap().state, ProcessState::Runnable);
    assert_eq!(coord.runtime().processes().get(pid_b).unwrap().state, ProcessState::Runnable);
    let evt = coord.pop_kernel_event().expect("KernelEvent::Fault queued for pid_f");
    assert!(matches!(evt, KernelEvent::Fault(n) if n.pid == pid_f && n.fault == FaultKind::IllegalInstruction));
    assert!(coord.pop_kernel_event().is_none());

    assert!(coord.verify_invariants().is_ok());
    for pid in [pid_a, pid_b, pid_f] {
        assert_eq!(coord.destroy_process(pid, epoch, &mut mapper, phys_alloc).unwrap(), Epoch(2));
    }
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (SchedulerStack guard + DF=1 8 FIFO ticks A={} B={} + 6 prio ticks H={} + mid-preempt #UD isolated + 0 leaks)", cnt_a, cnt_b, cnt_h);
}

#[test_case]
fn x86_m1_blake3_core_recovery_and_reconciliation() {
    serial_print!("x86_m1_blake3_core_recovery_and_reconciliation... ");

    static REC_COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new(CapSecret::new([0; 32])));
    static REC_STAGING: Mutex<[StagedFrame; 16]> = Mutex::new([StagedFrame::EMPTY; 16]);
    static CORE_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static WORKER_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static SCRATCH_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut coord = REC_COORD.lock();
    coord.reseed_secret(boot_cap_secret().unwrap()).unwrap();
    let (mut staging, mut core_manifest, mut worker_manifest, mut scratch_manifest) = (
        REC_STAGING.lock(), CORE_MANIFEST.lock(), WORKER_MANIFEST.lock(), SCRATCH_MANIFEST.lock(),
    );

    let (core_pid, worker_pid) = (ProcessId(1), ProcessId(50));
    let (core_domain, worker_domain) = (DomainId(1), DomainId(2));
    let (core_ep, worker_ep, epoch1) = (EndpointId(1), EndpointId(50), Epoch(1));
    let mut core_img = [0u8; 32];
    core_img[0..4].copy_from_slice(&[0x90, 0x90, 0x0F, 0x0B]);

    fill_native_manifest(&mut core_manifest, core_pid, epoch1, CODE_VA, core_img.len() as u64, &[]);

    // 1. Pin MeasuredCoreImage via BLAKE3 and prove tamper detection fails closed.
    let measured = MeasuredCoreImage::measure(&core_img, &core_manifest, DEFAULT_BUDGET, core_pid, core_domain, core_ep);
    assert_eq!(measured.verify_integrity(), Ok(()));
    let mut tampered_img = core_img;
    tampered_img[0] ^= 0x01;
    let mut tampered = measured;
    tampered.image_bytes = &tampered_img;
    assert_eq!(tampered.verify_integrity(), Err(CoreRecoveryError::DigestMismatch));

    // 2. Construct & activate Sentinel-Core (epoch 1) + untouched live Ring-3 worker (epoch 1).
    coord.create_endpoint(core_ep, core_domain, epoch1).unwrap();
    let core_cap_e1 = coord.runtime().authority().mint_authority(core_pid.0, epoch1, CapClass::SENTINEL_CORE);
    coord.create_process_shell(core_pid, epoch1, core_domain, &[core_cap_e1]).unwrap();
    let core_req = default_construct_request(core_pid, epoch1, &core_manifest, &core_img, core::slice::from_ref(&core_ep));
    coord.construct_process(&core_req, &mut mapper, phys_alloc, &mut *staging).unwrap();
    coord.activate_process(core_pid, epoch1, core_ep, Priority::new(1).unwrap()).unwrap();

    let _ = spawn_coord_worker(
        &mut coord, &mut mapper, phys_alloc, &mut worker_manifest, &mut *staging,
        &WorkerSpec { pid: worker_pid, epoch: epoch1, domain: worker_domain, ep: worker_ep, priority: Priority::new(20).unwrap(), image: &core_img[..4], rw_pages: &[], create_ep: true },
    );

    let (d_pid, d_ep, _, _) = coord.dispatch_next().unwrap();
    assert_eq!((d_pid, d_ep), (core_pid, epoch1));
    coord.report_fault(core_pid, epoch1, FaultKind::PageFault, CODE_VA, 1234).unwrap();
    let _ = coord.pop_kernel_event();

    let mut rec_ctx = CoreRecoveryContext {
        mapper: &mut mapper, frame_alloc: phys_alloc, staging: &mut *staging, manifest_scratch: &mut scratch_manifest,
    };
    assert_eq!(
        recover_sentinel_core(&mut coord, &tampered, core_pid, epoch1, Priority::new(1).unwrap(), &mut rec_ctx),
        Err(CoreRecoveryError::DigestMismatch),
    );
    assert_eq!(coord.runtime().processes().get(core_pid).unwrap().state, ProcessState::Faulted);

    // 3. Recover Sentinel-Core -> epoch 2 (with core_ep rotated to epoch 2).
    let recovered = recover_sentinel_core(&mut coord, &measured, core_pid, epoch1, Priority::new(1).unwrap(), &mut rec_ctx)
        .expect("verified BLAKE3 Sentinel-Core recovery");
    assert_eq!((recovered.pid, recovered.new_epoch), (core_pid, Epoch(2)));
    assert_ne!(recovered.cr3_phys, 0);

    // 4. Stale epoch-1 cap rejected; new epoch-2 cap reconciles Core + worker.
    let mut snaps = [EMPTY_SNAPSHOT; 4];
    assert_eq!(dispatch_query_process_table(&coord, core_cap_e1, core_pid.0, recovered.new_epoch, &mut snaps), (0, SyscallStatus::StaleEpoch));
    assert_eq!(dispatch_query_process_table(&coord, recovered.core_cap, core_pid.0, recovered.new_epoch, &mut snaps), (2, SyscallStatus::Ok));
    assert!(snaps[..2].iter().any(|s| s.pid == core_pid && s.epoch == Epoch(2) && s.state == ProcessState::Runnable));
    assert!(snaps[..2].iter().any(|s| s.pid == worker_pid && s.epoch == Epoch(1) && s.state == ProcessState::Runnable));

    // 5. Dispatch recovered Core (epoch 2), verify single core_cap slot (`cspace.len() == 3`:
    //    HEAP=0, core_ep=1, core_cap=2), and assert `park_on_recv` on rotated endpoint returns WouldBlock!
    let (rec_pid, rec_epoch, _, _) = coord.dispatch_next().expect("recovered Core dispatched");
    assert_eq!((rec_pid, rec_epoch), (core_pid, Epoch(2)));
    assert_eq!(coord.runtime().cspace(core_pid, Epoch(2)).unwrap().len(), 3);
    assert_eq!(coord.runtime_mut().park_on_recv(core_pid, Epoch(2), CapSlot(1), RecvMode::NonBlocking), Ok(RecvOutcome::WouldBlock));
    assert!(coord.verify_invariants().is_ok());

    assert_eq!(coord.destroy_process(core_pid, Epoch(2), &mut mapper, phys_alloc).unwrap(), Epoch(3));
    assert_eq!(coord.destroy_process(worker_pid, Epoch(1), &mut mapper, phys_alloc).unwrap(), Epoch(2));
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (BLAKE3 fail-closed + epoch 1->2 recovery + rotated EP recv WouldBlock + worker reconciled + 0 leaks)");
}

#[test_case]
fn x86_m1_zero_leak_1000_cycle_stress() {
    serial_print!("x86_m1_zero_leak_1000_cycle_stress... ");

    static STRESS_COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new(CapSecret::new([0; 32])));
    static STRESS_STAGING: Mutex<[StagedFrame; 16]> = Mutex::new([StagedFrame::EMPTY; 16]);
    static STRESS_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut coord = STRESS_COORD.lock();
    coord.reseed_secret(boot_cap_secret().unwrap()).unwrap();
    let (mut staging, mut manifest) = (STRESS_STAGING.lock(), STRESS_MANIFEST.lock());

    let (pid, domain, ep) = (ProcessId(600), DomainId(60), EndpointId(600));
    let unmapped_guard_addr = 0x0040_F008u64;
    let rw_pages = [STACK_VA];
    coord.create_endpoint(ep, domain, Epoch(1)).unwrap();

    let img_ud: [u8; 2] = [0x0F, 0x0B];
    let img_pf = stub_write_u64(unmapped_guard_addr, 0x99);
    let tsc_start = idt::read_tsc();
    const CYCLES: u64 = 1000;

    for cycle in 0..CYCLES {
        let epoch = Epoch(cycle + 1);
        let is_ud = (cycle & 1) == 0;
        let img: &[u8] = if is_ud { &img_ud } else { &img_pf };

        let user_cr3 = spawn_coord_worker(
            &mut coord, &mut mapper, phys_alloc, &mut manifest, &mut *staging,
            &WorkerSpec { pid, epoch, domain, ep, priority: Priority::DEFAULT, image: img, rw_pages: &rw_pages, create_ep: false },
        );
        let (d_pid, d_ep, _, _) = coord.dispatch_next().unwrap();
        debug_assert_eq!((d_pid, d_ep), (pid, epoch));

        let fault = run_r3_fault(pid, epoch, user_cr3, "Ring-3 stress cycle fault");
        assert!(fault.from_ring3);
        let expected_kind = if is_ud { FaultKind::IllegalInstruction } else { FaultKind::PageFault };
        assert_eq!(fault.notification.fault, expected_kind);
        if !is_ud {
            assert_eq!(fault.cr2, unmapped_guard_addr);
        }

        coord.report_fault(pid, epoch, fault.notification.fault, fault.notification.instruction_pointer, fault.notification.timestamp).unwrap();
        let _ = coord.pop_kernel_event();
        assert_eq!(coord.destroy_process(pid, epoch, &mut mapper, phys_alloc).unwrap(), Epoch(cycle + 2));
    }

    let elapsed_tsc = idt::read_tsc().wrapping_sub(tsc_start);
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (1000 cycles x [#UD/#PF] = 0 leaked frames, {} M cycles TSC)", elapsed_tsc / 1_000_000);
}

struct SyscallExpect {
    sel: u64,
    args: [u64; 5],
    expect_rax: u64,
    expect_rdx: u64,
}

struct R3Asm {
    buf: [u8; 1024],
    len: usize,
}

impl R3Asm {
    const fn new() -> Self {
        Self { buf: [0u8; 1024], len: 0 }
    }

    fn emit(&mut self, bytes: &[u8]) {
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    fn mov_imm64(&mut self, rex: u8, op: u8, val: u64) {
        self.emit(&[rex, op]);
        self.emit(&val.to_le_bytes());
    }

    /// Emit `SYSCALL` with `(rax, rdi, rsi, rdx, r10, r8)` and trap via `cli` (`#GP`)
    /// if `(RAX, RDX) != (expect_rax, expect_rdx)`.
    fn emit_syscall_expect(&mut self, call: SyscallExpect) {
        self.mov_imm64(0x48, 0xB8, call.sel);      // movabs rax, sel
        self.mov_imm64(0x48, 0xBF, call.args[0]);  // movabs rdi, arg0
        self.mov_imm64(0x48, 0xBE, call.args[1]);  // movabs rsi, arg1
        self.mov_imm64(0x48, 0xBA, call.args[2]);  // movabs rdx, arg2
        self.mov_imm64(0x49, 0xBA, call.args[3]);  // movabs r10, arg3
        self.mov_imm64(0x49, 0xB8, call.args[4]);  // movabs r8,  arg4
        self.emit(&[0x0F, 0x05]);                  // syscall
        self.mov_imm64(0x48, 0xBB, call.expect_rax); // movabs rbx, expect_rax
        self.emit(&[0x48, 0x39, 0xD8]);              // cmp rax, rbx
        self.emit(&[0x74, 0x01, 0xFA]);              // je +1; cli (#GP mismatch)
        self.mov_imm64(0x48, 0xBB, call.expect_rdx); // movabs rbx, expect_rdx
        self.emit(&[0x48, 0x39, 0xDA]);              // cmp rdx, rbx
        self.emit(&[0x74, 0x01, 0xFA]);              // je +1; cli (#GP mismatch)
    }

    fn emit_ud2(&mut self) {
        self.emit(&[0x0F, 0x0B]);
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

#[test_case]
fn x86_m2_tier_b_bulk_ipc_and_bundle_verify() {
    serial_print!("x86_m2_tier_b_bulk_ipc_and_bundle_verify... ");

    // ── Part 1: HALOS_BUNDLE BLAKE3 parse + tamper rejection in Ring 0 ──
    static mut TEST_BUNDLE_BUF: [u8; 512] = [0u8; 512];
    let elf_payload = b"\x7fELF-halos-m2-mock-sentinel-core-image";
    let man_payload = b"halos-m2-preparsed-manifest-wire-bytes";
    let data_start = BUNDLE_HEADER_SIZE + 2 * BUNDLE_ENTRY_SIZE;
    let off1 = data_start as u64;
    let off2 = off1 + elf_payload.len() as u64;
    let total_len = (off2 + man_payload.len() as u64) as usize;

    let bundle_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(TEST_BUNDLE_BUF);
        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 2,
            total_size: total_len as u64,
            bundle_blake3: [0u8; 32],
        };
        let e1 = BundleEntry {
            name: encode_name("sentinel-core").unwrap(),
            kind: BundleKind::ElfImage,
            offset: off1,
            len: elf_payload.len() as u64,
            entry_blake3: halos_hash::hash(elf_payload),
        };
        let e2 = BundleEntry {
            name: encode_name("sentinel-core.manifest").unwrap(),
            kind: BundleKind::BootManifest,
            offset: off2,
            len: man_payload.len() as u64,
            entry_blake3: halos_hash::hash(man_payload),
        };
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut buf[BUNDLE_HEADER_SIZE..BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE], &e1).unwrap();
        write_entry(&mut buf[BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE..data_start], &e2).unwrap();
        buf[off1 as usize..off1 as usize + elf_payload.len()].copy_from_slice(elf_payload);
        buf[off2 as usize..off2 as usize + man_payload.len()].copy_from_slice(man_payload);

        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..total_len]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        &buf[..total_len]
    };

    let registry = BootModuleRegistry::load_from_bundle_slice(bundle_slice)
        .expect("verified HALOS_BUNDLE must load cleanly in Ring 0");
    assert_eq!(registry.len(), 2);
    let mod1 = registry.find_by_name("sentinel-core").expect("find sentinel-core");
    assert_eq!(mod1.kind, BundleKind::ElfImage);
    assert_eq!(mod1.bytes, elf_payload);
    assert_eq!(registry.read_slice(mod1.module_id, 5, 8), Some(&elf_payload[5..13]));
    assert!(registry.read_slice(mod1.module_id, (elf_payload.len() + 1) as u64, 4).is_none());
    let mod2 = registry.find_by_name("sentinel-core.manifest").expect("find manifest");
    assert_eq!(mod2.kind, BundleKind::BootManifest);
    assert_eq!(mod2.bytes, man_payload);

    // Tamper 1 bit in payload -> whole-bundle BLAKE3 rejects immediately!
    let mut tbuf = [0u8; 512];
    tbuf[..total_len].copy_from_slice(bundle_slice);
    tbuf[off1 as usize] ^= 0x01;
    let tampered_view = halos_abi::BundleView::parse(&tbuf[..total_len]).unwrap();
    assert_eq!(
        verify_bundle_blake3(&tampered_view).unwrap_err(),
        BootModuleError::BundleDigestMismatch
    );
    // Re-sign whole-bundle BLAKE3 WITHOUT updating entry_blake3 -> per-entry BLAKE3 rejects!
    let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
    h.update(&tbuf[0..24]);
    h.update(&tbuf[BUNDLE_HEADER_SIZE..total_len]);
    tbuf[24..56].copy_from_slice(&h.finalize());
    let tampered_entry_view = halos_abi::BundleView::parse(&tbuf[..total_len]).unwrap();
    assert_eq!(
        verify_bundle_blake3(&tampered_entry_view).unwrap_err(),
        BootModuleError::EntryDigestMismatch(0)
    );

    // ── Part 2: Tier-A (300 B > 256 B) + Tier-B (8,192 B) across 2 isolated Ring-3 CR3s ──
    static M2_COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new(CapSecret::new([0; 32])));
    static M2_STAGING: Mutex<[StagedFrame; 32]> = Mutex::new([StagedFrame::EMPTY; 32]);
    static M2_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M2_BULK: Mutex<BulkTransferPool> = Mutex::new(BulkTransferPool::new());
    static M2_TX_BULK: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);
    static M2_RX_BULK: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut coord = M2_COORD.lock();
    coord.reseed_secret(boot_cap_secret().unwrap()).unwrap();
    let (mut staging, mut manifest) = (M2_STAGING.lock(), M2_MANIFEST.lock());
    let mut bulk = M2_BULK.lock();

    let (domain, ep1, ep2) = (DomainId(70), EndpointId(700), EndpointId(701));
    let (sender_pid, receiver_pid, epoch1) = (ProcessId(701), ProcessId(702), Epoch(1));
    const BULK_VA: u64 = 0x0042_0000;
    const BULK_VA_PAGE2: u64 = 0x0042_1000;
    const INLINE_VA: u64 = 0x0042_2000;
    const UNMAPPED_VA: u64 = 0x0050_0000;
    let rw_pages = [STACK_VA, BULK_VA, BULK_VA_PAGE2, INLINE_VA];

    // Sender Ring-3 code:
    //   1. Tier-A 300B send on ep1 (slot 1, tag 0x1111)
    //   2. Tier-B 8192B send on ep1 (slot 1, tag 0x2222)
    //   3. Tier-A 64B send on ep1 (slot 1, tag 0x3333)
    //   4. Tier-B 8192B send from UNMAPPED_VA -> uaccess #PF -> InvalidArgument (5) + 0 leaks
    //   5. Tier-B 8192B unread send on ep2 (slot 2, tag 0x4444) -> reclaimed on close_endpoint!
    //   6. ud2
    let mut sender_asm = R3Asm::new();
    sender_asm.emit_syscall_expect(SyscallExpect { sel: 0, args: [1, 0x1111, INLINE_VA, 300, 0], expect_rax: 300, expect_rdx: 0 });
    sender_asm.emit_syscall_expect(SyscallExpect { sel: 0, args: [1, 0x2222, BULK_VA, 8192, 0], expect_rax: 8192, expect_rdx: 0 });
    sender_asm.emit_syscall_expect(SyscallExpect { sel: 0, args: [1, 0x3333, INLINE_VA, 64, 0], expect_rax: 64, expect_rdx: 0 });
    sender_asm.emit_syscall_expect(SyscallExpect { sel: 0, args: [1, 0xDEAD, UNMAPPED_VA, 8192, 0], expect_rax: 0, expect_rdx: SyscallStatus::InvalidArgument as u64 });
    sender_asm.emit_syscall_expect(SyscallExpect { sel: 0, args: [2, 0x4444, BULK_VA, 8192, 0], expect_rax: 8192, expect_rdx: 0 });
    sender_asm.emit_ud2();

    // Receiver Ring-3 code:
    //   1. Recv FIFO #1 (Tier-A 300B, tag 0x1111) into INLINE_VA
    //   2. Recv FIFO #2 (Tier-B 8192B, tag 0x2222) into BULK_VA
    //   3. Recv FIFO #3 (Tier-A 64B, tag 0x3333) into INLINE_VA + 512
    //   4. Recv empty (NonBlocking) -> WouldBlock (4)
    //   5. CapInvoke(slot 2 = IMAGE_READ, IMAGE_READ_LEN) -> elf_payload.len()
    //   6. CapInvoke(slot 2 = IMAGE_READ, IMAGE_READ_SLICE, 0, INLINE_VA + 1024, elf_payload.len())
    //   7. ud2
    let mut recv_asm = R3Asm::new();
    recv_asm.emit_syscall_expect(SyscallExpect { sel: 1, args: [1, 0, INLINE_VA, 512, 0], expect_rax: (0x1111u64 << 32) | 300, expect_rdx: 0 });
    recv_asm.emit_syscall_expect(SyscallExpect { sel: 1, args: [1, 0, BULK_VA, 8192, 0], expect_rax: (0x2222u64 << 32) | 8192, expect_rdx: 0 });
    recv_asm.emit_syscall_expect(SyscallExpect { sel: 1, args: [1, 0, INLINE_VA + 512, 512, 0], expect_rax: (0x3333u64 << 32) | 64, expect_rdx: 0 });
    recv_asm.emit_syscall_expect(SyscallExpect { sel: 1, args: [1, 0, INLINE_VA, 512, 0], expect_rax: 0, expect_rdx: SyscallStatus::WouldBlock as u64 });
    recv_asm.emit_syscall_expect(SyscallExpect { sel: 2, args: [2, cap_invoke::IMAGE_READ_LEN, 0, 0, 0], expect_rax: elf_payload.len() as u64, expect_rdx: 0 });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: 2,
        args: [2, cap_invoke::IMAGE_READ_SLICE, 0, INLINE_VA + 1024, elf_payload.len() as u64],
        expect_rax: elf_payload.len() as u64,
        expect_rdx: 0,
    });
    recv_asm.emit_ud2();

    coord.create_endpoint(ep1, domain, epoch1).unwrap();
    coord.create_endpoint(ep2, domain, epoch1).unwrap();

    let sender_cr3 = spawn_coord_worker(
        &mut coord, &mut mapper, phys_alloc, &mut manifest, &mut *staging,
        &WorkerSpec { pid: sender_pid, epoch: epoch1, domain, ep: ep1, priority: Priority::DEFAULT, image: sender_asm.as_slice(), rw_pages: &rw_pages, create_ep: false },
    );
    let receiver_cr3 = spawn_coord_worker(
        &mut coord, &mut mapper, phys_alloc, &mut manifest, &mut *staging,
        &WorkerSpec { pid: receiver_pid, epoch: epoch1, domain, ep: ep1, priority: Priority::DEFAULT, image: recv_asm.as_slice(), rw_pages: &rw_pages, create_ep: false },
    );
    assert_ne!(sender_cr3, receiver_cr3, "Sender and Receiver MUST have isolated hardware CR3s");

    // Mint ep2 ENDPOINT_SEND into Sender slot 2 and IMAGE_READ(mod1) into Receiver slot 2.
    {
        let (auth, cspace) = coord.runtime_mut().authority_and_cspace_mut(sender_pid, epoch1).unwrap();
        let cap = auth.mint_authority(ep2.0, epoch1, CapClass::ENDPOINT_SEND);
        assert_eq!(cspace.insert(CSpaceEntry::authority(cap)).unwrap(), CapSlot(2));
    }
    {
        let (auth, cspace) = coord.runtime_mut().authority_and_cspace_mut(receiver_pid, epoch1).unwrap();
        let cap = auth.mint_authority(mod1.module_id, epoch1, CapClass::IMAGE_READ);
        assert_eq!(cspace.insert(CSpaceEntry::authority(cap)).unwrap(), CapSlot(2));
    }

    // Verify Sender & Receiver BULK_VA frames are physically disjoint (zero shared memory!).
    let s_frame = mapper.lookup(&coord.memory().get(sender_pid, epoch1).unwrap().space.root, VirtAddr(BULK_VA as usize)).unwrap().0;
    let r_frame = mapper.lookup(&coord.memory().get(receiver_pid, epoch1).unwrap().space.root, VirtAddr(BULK_VA as usize)).unwrap().0;
    assert_ne!(s_frame, r_frame, "zero shared memory: physical frames must be disjoint");

    // Populate Sender's Tier-A (300 B) and Tier-B (8,192 B) payloads inside sender_cr3.
    let mut tx_inline = [0u8; 300];
    for (i, b) in tx_inline.iter_mut().enumerate() {
        *b = ((i * 37 + 11) & 0xFF) as u8;
    }
    let mut tx_bulk = M2_TX_BULK.lock();
    for (i, b) in tx_bulk.iter_mut().enumerate() {
        *b = (((i * 131 + 17) ^ (i >> 8)) & 0xFF) as u8;
    }
    unsafe {
        copy_to_user_in_cr3(sender_cr3, INLINE_VA, &tx_inline).unwrap();
        copy_to_user_in_cr3(sender_cr3, BULK_VA, &*tx_bulk).unwrap();
    }

    // Dispatch Sender, attach LiveKernelSession, and execute real Ring-3 SYSCALLs!
    assert_eq!(coord.dispatch_next().unwrap().0, sender_pid);
    {
        let mut session = LiveKernelSession::new(
            &mut coord, &mut mapper, phys_alloc, Some(&registry), &mut bulk,
        );
        session.set_current(sender_pid, epoch1);
        let guard = unsafe { attach_live_session(&mut session) };
        let s_fault = run_r3_fault(sender_pid, epoch1, sender_cr3, "Sender Ring-3 must end in ud2");
        assert_eq!(s_fault.notification.fault, FaultKind::IllegalInstruction, "Sender must pass all syscall assertions and hit ud2");
        drop(guard);
    }
    // Two unread Tier-B messages in flight (ep1 + ep2 -> 4 frames held; #PF send leaked 0!).
    assert_eq!(bulk.active_count(), 2);
    assert_eq!(bulk.held_frame_count(), 4);

    // Yield Sender and dispatch Receiver -> execute real Ring-3 recv + IMAGE_READ SYSCALLs!
    coord.yield_running(sender_pid, epoch1).unwrap();
    assert_eq!(coord.dispatch_next().unwrap().0, receiver_pid);
    {
        let mut session = LiveKernelSession::new(
            &mut coord, &mut mapper, phys_alloc, Some(&registry), &mut bulk,
        );
        session.set_current(receiver_pid, epoch1);
        let guard = unsafe { attach_live_session(&mut session) };
        let r_fault = run_r3_fault(receiver_pid, epoch1, receiver_cr3, "Receiver Ring-3 must end in ud2");
        assert_eq!(r_fault.notification.fault, FaultKind::IllegalInstruction, "Receiver must pass all FIFO + IMAGE_READ assertions and hit ud2");
        drop(guard);

        // ep1 bulk message was consumed and freed (only ep2's unread bulk message remains!).
        assert_eq!(session.close_endpoint_reclaim(ep2).unwrap().len(), 0);
    }
    assert_eq!(bulk.active_count(), 0);
    assert_eq!(bulk.held_frame_count(), 0);

    // Byte-for-byte verification inside Receiver's isolated CR3!
    let mut rx_inline = [0u8; 300];
    let mut rx_inline2 = [0u8; 64];
    let mut rx_img = [0u8; 64];
    let mut rx_bulk = M2_RX_BULK.lock();
    unsafe {
        copy_from_user_in_cr3(receiver_cr3, INLINE_VA, &mut rx_inline).unwrap();
        copy_from_user_in_cr3(receiver_cr3, INLINE_VA + 512, &mut rx_inline2).unwrap();
        copy_from_user_in_cr3(receiver_cr3, INLINE_VA + 1024, &mut rx_img[..elf_payload.len()]).unwrap();
        copy_from_user_in_cr3(receiver_cr3, BULK_VA, &mut *rx_bulk).unwrap();
    }
    assert_eq!(rx_inline, tx_inline, "Tier-A 300 B payload must match byte-for-byte");
    assert_eq!(rx_inline2, tx_inline[..64], "Tier-A 64 B FIFO #3 payload must match");
    assert_eq!(&*rx_bulk, &*tx_bulk, "Tier-B 8,192 B payload must match byte-for-byte across isolated CR3s");
    assert_eq!(&rx_img[..elf_payload.len()], elf_payload, "CAP_IMAGE_READ slice must match verified bundle entry");

    // Teardown sender/receiver (`Epoch(1)`) while keeping `ep1` (`Epoch(1)`), then prove a
    // restarted `Epoch(2)` worker wired to `ep1` (`Epoch(1)`) succeeds on IPC without `StaleEpoch` (`[MF-4]`)!
    assert_eq!(coord.destroy_process(sender_pid, epoch1, &mut mapper, phys_alloc).unwrap(), Epoch(2));
    assert_eq!(coord.destroy_process(receiver_pid, epoch1, &mut mapper, phys_alloc).unwrap(), Epoch(2));

    let _restarted_cr3 = spawn_coord_worker(
        &mut coord, &mut mapper, phys_alloc, &mut manifest, &mut *staging,
        &WorkerSpec { pid: receiver_pid, epoch: Epoch(2), domain, ep: ep1, priority: Priority::DEFAULT, image: &[0x0F, 0x0B], rw_pages: &[STACK_VA], create_ep: false },
    );
    let (r_pid, r_ep, _, _) = coord.dispatch_next().unwrap();
    assert_eq!((r_pid, r_ep), (receiver_pid, Epoch(2)));
    assert_eq!(
        coord.runtime_mut().park_on_recv(receiver_pid, Epoch(2), CapSlot(1), RecvMode::NonBlocking),
        Ok(RecvOutcome::WouldBlock),
        "Epoch(2) worker wired to existing Epoch(1) endpoint must inherit ep.epoch without StaleEpoch"
    );
    assert_eq!(coord.destroy_process(receiver_pid, Epoch(2), &mut mapper, phys_alloc).unwrap(), Epoch(3));

    let _ = coord.close_endpoint(ep1).unwrap();
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (HALOS_BUNDLE BLAKE3 + tamper fail-closed + Tier-A 300B + Tier-B 8192B + #PF rollback + close reclaim + IMAGE_READ + ep.epoch stamp = 0 leaks)");
}

const M4_FRAMES_PER_CORE: usize = 64;

static M4_CORE_SEEN: [core::sync::atomic::AtomicBool; crate::arch::acpi::MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; crate::arch::acpi::MAX_CPUS];

static M4_ALLOCATED_FRAMES: [[core::sync::atomic::AtomicU64; M4_FRAMES_PER_CORE];
    crate::arch::acpi::MAX_CPUS] = [const {
    [const { core::sync::atomic::AtomicU64::new(0) }; M4_FRAMES_PER_CORE]
}; crate::arch::acpi::MAX_CPUS];

#[inline]
const fn m4_frame_canary(core_id: usize, slot: usize) -> u64 {
    0x4D34_0000_0000_0000u64 | ((core_id as u64) << 32) | (slot as u64)
}

fn m4_parallel_alloc_worker(core_id: usize) {
    use core::sync::atomic::Ordering;

    assert_eq!(
        crate::arch::gdt::active_core_id(),
        core_id,
        "core_id mismatch in gdt::active_core_id()"
    );
    assert_eq!(
        halos_rt::frame::core_id(),
        core_id,
        "core_id mismatch in halos_rt::frame::core_id()"
    );

    let phys_alloc = phys_frame_allocator().expect("FrameAllocator must be visible on every core");
    M4_CORE_SEEN[core_id].store(true, Ordering::Release);

    for (i, slot) in M4_ALLOCATED_FRAMES[core_id].iter().enumerate() {
        let frame = phys_alloc
            .alloc_frame()
            .expect("parallel FrameAllocator::alloc_frame() exhausted");
        let phys = frame.0 * (FRAME_SIZE as u64);
        let ptr = crate::arch::paging::phys_to_virt(phys) as usize as *mut u64;
        unsafe {
            ptr.write_volatile(m4_frame_canary(core_id, i));
        }
        slot.store(frame.0, Ordering::Release);
    }
}

fn m4_parallel_free_worker(core_id: usize) {
    use core::sync::atomic::Ordering;

    let phys_alloc = phys_frame_allocator().expect("FrameAllocator must be visible on every core");
    for (i, slot) in M4_ALLOCATED_FRAMES[core_id].iter().enumerate() {
        let f = slot.swap(0, Ordering::AcqRel);
        assert!(f != 0, "expected non-zero frame on core {} slot {}", core_id, i);
        phys_alloc.free_frame(halos_abi::PhysFrame(f));
    }
}

#[test_case]
fn x86_m4_smp_multicore_bringup_frame_storm_and_tlb_shootdown() {
    use core::sync::atomic::Ordering;

    serial_print!("x86_m4_smp_multicore_bringup_frame_storm_and_tlb_shootdown... ");

    let acpi = crate::arch::acpi::acpi_info().expect("ACPI MADT must be discovered on QEMU q35");
    assert!(acpi.rsdp_phys != 0, "RSDP physical address must be non-zero");
    assert!(acpi.lapic_phys_base != 0, "LAPIC physical base must be non-zero");
    assert!(acpi.cpu_count >= 1, "MADT must report at least BSP");

    let online = crate::arch::smp::online_cpu_count();
    assert!(online >= 1, "at least 1 core must be online");
    assert_eq!(
        online, acpi.cpu_count,
        "all MADT-discovered CPUs must be online"
    );
    for (c, seen) in M4_CORE_SEEN.iter().enumerate().take(online) {
        assert!(
            crate::arch::smp::is_cpu_online(c),
            "core {} must report online",
            c
        );
        seen.store(false, Ordering::Release);
    }

    let phys_alloc = phys_frame_allocator().expect("FrameAllocator initialized");
    let free_before = phys_alloc.free_frame_count();

    // 1. Parallel 64-frames-per-core allocation storm using real halos_rt::frame::core_id().
    crate::arch::smp::run_on_all_aps(m4_parallel_alloc_worker);

    let total_frames = online * M4_FRAMES_PER_CORE;
    let mut all_frames = [0u64; crate::arch::acpi::MAX_CPUS * M4_FRAMES_PER_CORE];
    let mut idx = 0usize;

    for (c, seen) in M4_CORE_SEEN.iter().enumerate().take(online) {
        assert!(
            seen.load(Ordering::Acquire),
            "core {} did not execute parallel worker",
            c
        );
        for (i, slot) in M4_ALLOCATED_FRAMES[c].iter().enumerate() {
            let f = slot.load(Ordering::Acquire);
            assert!(f != 0, "zero frame recorded for core {} slot {}", c, i);
            let phys = f * (FRAME_SIZE as u64);
            let ptr = crate::arch::paging::phys_to_virt(phys) as usize as *const u64;
            let observed = unsafe { ptr.read_volatile() };
            assert_eq!(
                observed,
                m4_frame_canary(c, i),
                "canary mismatch on core {} slot {} (frame {})",
                c,
                i,
                f
            );
            all_frames[idx] = f;
            idx += 1;
        }
    }
    assert_eq!(idx, total_frames);
    assert_eq!(
        phys_alloc.free_frame_count(),
        free_before - total_frames,
        "exact frame accounting after parallel allocation"
    );

    // Sort and verify 100% distinctness (ZERO double allocations across all cores).
    let used = &mut all_frames[..total_frames];
    used.sort_unstable();
    for pair in used.windows(2) {
        assert_ne!(
            pair[0], pair[1],
            "duplicate frame {} allocated across SMP cores!",
            pair[0]
        );
    }

    // 2. Concurrent free across all cores -> exact 0 leaked frames.
    crate::arch::smp::run_on_all_aps(m4_parallel_free_worker);
    assert_eq!(
        phys_alloc.free_frame_count(),
        free_before,
        "parallel free must leak zero frames"
    );

    // 3. Synchronous cross-core TLB shootdown IPIs (4x shootdown_page + 4x shootdown_all).
    let acks_before = crate::arch::tlb::total_shootdown_acks();
    let probe_va = kernel_text_start_va();
    for _ in 0..4 {
        crate::arch::tlb::shootdown_page(probe_va);
        crate::arch::tlb::shootdown_all();
    }
    let acks_after_direct = crate::arch::tlb::total_shootdown_acks();
    let expected_direct_acks = 8u64 * (online as u64 - 1);
    assert_eq!(
        acks_after_direct - acks_before,
        expected_direct_acks,
        "expected {} direct TLB shootdown acks across {} cores",
        expected_direct_acks,
        online
    );

    // 4. Real X86PageTableRoot map -> reseal -> unmap -> destroy_root automatic TLB shootdown (0 leaks).
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut root = mapper.create_root().expect("create_root");
    let data_frame = phys_alloc.alloc_frame().expect("alloc user page");
    let test_va = VirtAddr(0x0000_0000_0040_0000);
    mapper
        .map_page(&mut root, test_va, data_frame, Protection::ReadWrite)
        .expect("map_page");
    mapper
        .reseal_page(&mut root, test_va, Protection::ReadOnly)
        .expect("reseal_page triggers shootdown_page");
    let unmapped = mapper
        .unmap_page(&mut root, test_va)
        .expect("unmap_page triggers shootdown_page");
    assert_eq!(unmapped, Some(data_frame));
    phys_alloc.free_frame(data_frame);
    mapper.destroy_root(root);

    let acks_after_mapper = crate::arch::tlb::total_shootdown_acks();
    let expected_mapper_acks = 3u64 * (online as u64 - 1);
    assert_eq!(
        acks_after_mapper - acks_after_direct,
        expected_mapper_acks,
        "reseal + unmap + destroy_root must trigger 3 automatic cross-core TLB shootdowns"
    );
    assert_eq!(
        phys_alloc.free_frame_count(),
        free_before,
        "X86PageTableRoot lifecycle must leak zero frames"
    );

    serial_println!(
        "[ok] (online={}/{} CPUs, {} unique parallel frames, 0 dupes, 0 leaks, +{} TLB shootdown acks)",
        online,
        acpi.cpu_count,
        total_frames,
        acks_after_mapper - acks_before,
    );
}

#[test_case]
fn x86_m5_hardening_smap_umip_and_aslr_rehydration() {
    use crate::arch::security;
    use halos_abi::FrameHeader;
    use halos_mem::{encode_frame_header_bytes, read_frame_header};

    serial_print!("x86_m5_hardening_smap_umip_and_aslr_rehydration... ");

    // 1. Verify hardware SecurityFeatures match CPUID and actual CR4 bits are set.
    let feat = security::features();
    let probed = security::probe_cpuid();
    assert_eq!(feat.smep, probed.smep);
    assert_eq!(feat.smap, probed.smap);
    assert_eq!(feat.umip, probed.umip);
    assert_eq!(feat.pge, probed.pge);
    assert!(
        !feat.pcide,
        "CR4.PCIDE must remain deferred until M6 per-process PCID + INVPCID"
    );
    assert_eq!(feat.md_clear, probed.md_clear);

    let cr4 = security::read_cr4_raw();
    if feat.smep {
        assert_ne!(cr4 & security::CR4_SMEP, 0, "CR4.SMEP must be set");
    }
    if feat.smap {
        assert_ne!(cr4 & security::CR4_SMAP, 0, "CR4.SMAP must be set");
        assert!(security::smap_enabled());
        assert_eq!(
            security::read_rflags_raw() & security::RFLAGS_AC,
            0,
            "RFLAGS.AC must be 0 in Ring 0 outside uaccess"
        );
    }
    if feat.umip {
        assert_ne!(cr4 & security::CR4_UMIP, 0, "CR4.UMIP must be set");
    }
    if feat.pge {
        assert_ne!(cr4 & security::CR4_PGE, 0, "CR4.PGE must be set");
    }
    assert_eq!(
        cr4 & security::CR4_PCIDE,
        0,
        "CR4.PCIDE must remain 0 until M6"
    );
    // Exercise MDS VERW helper cleanly (no-op when MD_CLEAR=false, VERW when true).
    security::mds_clear_buffers();

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    // 2. UMIP Proof (when supported) & 3. SMAP Proof (when supported).
    if feat.umip || feat.smap {
        let mut root = mapper.create_root().expect("create UMIP/SMAP probe root");
        let code_frame = phys_alloc.alloc_frame_from(0).unwrap();
        let stack_frame = phys_alloc.alloc_frame_from(0).unwrap();
        mapper.zero_frame(code_frame).unwrap();
        mapper.zero_frame(stack_frame).unwrap();

        // sgdt [rsp] (0F 01 04 24) followed by ud2 (0F 0B) trap fallback
        let umip_stub: &[u8] = &[0x0F, 0x01, 0x04, 0x24, 0x0F, 0x0B];
        mapper.write_frame(code_frame, 0, umip_stub).unwrap();
        mapper
            .map_page(&mut root, VirtAddr(CODE_VA as usize), code_frame, Protection::ReadExecute)
            .unwrap();
        mapper
            .map_page(&mut root, VirtAddr(STACK_VA as usize), stack_frame, Protection::ReadWrite)
            .unwrap();

        if feat.umip {
            let fault = unsafe {
                run_ring3_until_fault(
                    ProcessId(500),
                    Epoch(1),
                    DomainId(500),
                    root.pml4_phys(),
                    boot_cr3_phys(),
                    CODE_VA,
                    STACK_TOP,
                )
            }
            .expect("Ring-3 sgdt [rsp] under UMIP must fault");
            assert_eq!(
                fault.notification.fault,
                FaultKind::CapabilityViolation,
                "CR4.UMIP must raise #GP (CapabilityViolation) on Ring-3 sgdt"
            );
            assert_eq!(fault.notification.instruction_pointer, CODE_VA);
        }

        // 3. SMAP Proof: copy_to_user / copy_from_user succeed with SMAP=1 and ALWAYS leave RFLAGS.AC == 0
        //    (both after normal copy AND after #PF fixup copy).
        if feat.smap {
            let msg = *b"HALOS-SMAP-VERIFIED!";
            let mut readback = [0u8; 20];
            unsafe {
                copy_to_user_in_cr3(root.pml4_phys(), STACK_VA + 64, &msg)
                    .expect("SMAP uaccess copy_to_user must succeed");
            }
            assert_eq!(
                security::read_rflags_raw() & security::RFLAGS_AC,
                0,
                "RFLAGS.AC must be 0 after copy_to_user"
            );
            unsafe {
                copy_from_user_in_cr3(root.pml4_phys(), STACK_VA + 64, &mut readback)
                    .expect("SMAP uaccess copy_from_user must succeed");
            }
            assert_eq!(readback, msg);
            assert_eq!(
                security::read_rflags_raw() & security::RFLAGS_AC,
                0,
                "RFLAGS.AC must be 0 after copy_from_user"
            );

            // Trigger uaccess #PF fixup against unmapped user page and confirm RFLAGS.AC == 0!
            let unmapped_va = STACK_VA + (4 * FRAME_SIZE as u64);
            let mut probe = [0u8; 8];
            let err = unsafe { copy_from_user_in_cr3(root.pml4_phys(), unmapped_va, &mut probe) };
            assert_eq!(err, Err(UaccessError::Fault(unmapped_va)));
            assert_eq!(
                security::read_rflags_raw() & security::RFLAGS_AC,
                0,
                "RFLAGS.AC must be 0 after uaccess #PF fixup"
            );

            // Ring-3 AC=1 SMAP bypass regression test: Ring 3 sets RFLAGS.AC=1 and executes ud2;
            // Ring-0 #UD handler must execute `clac_on_entry()` before dispatching FAULT_SINK.
            static SMAP_AC_SINK_FIRED: core::sync::atomic::AtomicBool =
                core::sync::atomic::AtomicBool::new(false);
            fn smap_ac_fault_sink(_notif: halos_abi::FaultNotification) {
                assert_eq!(
                    security::read_rflags_raw() & security::RFLAGS_AC,
                    0,
                    "RFLAGS.AC must be 0 inside Ring-0 fault handler even if Ring-3 set AC=1"
                );
                SMAP_AC_SINK_FIRED.store(true, core::sync::atomic::Ordering::Release);
            }
            // pushfq (9C); or qword ptr [rsp], 0x40000 (48 81 0C 24 00 00 04 00); popfq (9D); ud2 (0F 0B)
            let ac_ud2_stub: &[u8] = &[
                0x9C, 0x48, 0x81, 0x0C, 0x24, 0x00, 0x00, 0x04, 0x00, 0x9D, 0x0F, 0x0B,
            ];
            mapper.write_frame(code_frame, 0x20, ac_ud2_stub).unwrap();
            SMAP_AC_SINK_FIRED.store(false, core::sync::atomic::Ordering::Release);
            crate::arch::idt::set_fault_sink(Some(smap_ac_fault_sink));
            let ac_fault = unsafe {
                run_ring3_until_fault(
                    ProcessId(500),
                    Epoch(2),
                    DomainId(500),
                    root.pml4_phys(),
                    boot_cr3_phys(),
                    CODE_VA + 0x20,
                    STACK_TOP,
                )
            }
            .expect("Ring-3 AC=1 + ud2 stub must fault");
            crate::arch::idt::set_fault_sink(None);
            assert!(
                SMAP_AC_SINK_FIRED.load(core::sync::atomic::Ordering::Acquire),
                "Ring-0 FAULT_SINK must run for Ring-3 AC=1 + ud2 regression test"
            );
            assert_eq!(
                ac_fault.notification.fault,
                FaultKind::IllegalInstruction,
                "Ring-3 AC=1 + ud2 must raise #UD (IllegalInstruction)"
            );
        }

        assert_eq!(
            mapper.unmap_page(&mut root, VirtAddr(CODE_VA as usize)).unwrap(),
            Some(code_frame)
        );
        assert_eq!(
            mapper.unmap_page(&mut root, VirtAddr(STACK_VA as usize)).unwrap(),
            Some(stack_frame)
        );
        phys_alloc.free_frame(code_frame);
        phys_alloc.free_frame(stack_frame);
        mapper.destroy_root(root);
        assert_eq!(phys_alloc.free_frame_count(), free_before);
    }

    // 4. Cross-ASLR Stackless Frame Capture & Rehydration Proof (0 leaked frames).
    static M5_COORD: Mutex<KernelCoordinator<4>> =
        Mutex::new(KernelCoordinator::new(CapSecret::new([0; 32])));
    static M5_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let mut coord = M5_COORD.lock();
    coord
        .reseed_secret(boot_cap_secret().unwrap())
        .expect("reseed M5 coordinator");
    let pid = ProcessId(501);
    let domain = DomainId(51);
    let ep = EndpointId(510);
    let epoch1 = Epoch(1);
    coord.create_endpoint(ep, domain, epoch1).unwrap();
    coord.create_process_shell(pid, epoch1, domain, &[]).unwrap();

    let mut image = [0u8; 32];
    image[0..6].copy_from_slice(&[0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3]);

    let mut manifest = M5_MANIFEST.lock();
    fill_native_manifest(&mut manifest, pid, epoch1, CODE_VA, 16, &[]);

    let req1 = ConstructRequest {
        pid,
        epoch: epoch1,
        manifest: &manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: core::slice::from_ref(&ep),
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: 0x4000_0000,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    let mut staging = [StagedFrame::EMPTY; 16];
    let resume1 = coord
        .construct_process(&req1, &mut mapper, phys_alloc, &mut staging)
        .expect("construct Epoch(1) at 0x4000_0000");
    assert!(matches!(resume1, ResumeContext::Stackless { .. }));
    coord
        .activate_process(pid, epoch1, ep, Priority::DEFAULT)
        .unwrap();

    // Runnable process MUST be rejected by capture_process_frame until Suspended/Parked.
    let mut captured = [0u8; 128];
    assert!(
        coord
            .capture_process_frame(pid, epoch1, &mapper, &mut captured)
            .is_err(),
        "capture_process_frame must reject non-quiescent Runnable process"
    );

    // Suspend Epoch(1), mutate FrameHeader.state = 7 + hoisted canary, then capture.
    coord.runtime_mut().suspend_process(pid, epoch1).unwrap();
    let (cr3_1, frame_va_1) = {
        let pm1 = coord.memory().get(pid, epoch1).unwrap();
        assert_eq!(pm1.heap_range.start, VirtAddr(0x4000_0000));
        let ExecModel::Stackless { frame } = pm1.exec else {
            panic!("expected stackless");
        };
        (
            pm1.space.root.pml4_phys(),
            (pm1.heap_range.start.as_usize() + frame.offset) as u64,
        )
    };
    let live_hdr = FrameHeader {
        state: 7,
        size: 64,
        poll_entry: CODE_VA as usize,
    };
    let canary_words: [u64; 2] = [0x1122_3344_5566_7788, 0xAABB_CCDD_EEFF_0011];
    let mut canary_bytes = [0u8; 16];
    canary_bytes[0..8].copy_from_slice(&canary_words[0].to_le_bytes());
    canary_bytes[8..16].copy_from_slice(&canary_words[1].to_le_bytes());
    unsafe {
        copy_to_user_in_cr3(cr3_1, frame_va_1, &encode_frame_header_bytes(&live_hdr)).unwrap();
        copy_to_user_in_cr3(cr3_1, frame_va_1 + 16, &canary_bytes).unwrap();
    }

    let cap_len = coord
        .capture_process_frame(pid, epoch1, &mapper, &mut captured)
        .expect("capture_process_frame succeeds for Suspended stackless process");
    assert_eq!(cap_len, 64);

    // Destroy Epoch(1) -> Epoch(2), rehydrate at DIFFERENT ASLR synth_va_base = 0x4010_0000.
    let epoch2 = coord
        .destroy_process(pid, epoch1, &mut mapper, phys_alloc)
        .expect("destroy Epoch(1)");
    assert_eq!(epoch2, Epoch(2));
    assert_eq!(phys_alloc.free_frame_count(), free_before);

    coord.create_process_shell(pid, epoch2, domain, &[]).unwrap();
    fill_native_manifest(&mut manifest, pid, epoch2, CODE_VA, 16, &[]);
    let req2 = ConstructRequest {
        pid,
        epoch: epoch2,
        manifest: &manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: core::slice::from_ref(&ep),
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: 0x4010_0000,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    coord
        .construct_process_with_rehydration(
            &req2,
            Some(&captured[..cap_len]),
            &mut mapper,
            phys_alloc,
            &mut staging,
        )
        .expect("rehydrate Epoch(2) at ASLR base 0x4010_0000");

    {
        let pm2 = coord.memory().get(pid, epoch2).unwrap();
        assert_eq!(pm2.heap_range.start, VirtAddr(0x4010_0000));
        let ExecModel::Stackless { frame } = pm2.exec else {
            panic!("expected stackless");
        };
        let frame_va_2 = (pm2.heap_range.start.as_usize() + frame.offset) as u64;
        let hdr2 = read_frame_header(&mapper, &pm2.space.root, VirtAddr(frame_va_2 as usize))
            .expect("read rehydrated FrameHeader");
        assert_eq!(hdr2.state, 7);
        assert_eq!(hdr2.size, 64);
        assert_eq!(hdr2.poll_entry, CODE_VA as usize);

        let mut body2 = [0u8; 16];
        read_virt_bytes(&mapper, &pm2.space.root, frame_va_2 + 16, &mut body2).unwrap();
        assert_eq!(body2, canary_bytes, "hoisted canary must survive ASLR relocation verbatim");
    }

    assert_eq!(
        coord
            .destroy_process(pid, epoch2, &mut mapper, phys_alloc)
            .unwrap(),
        Epoch(3)
    );
    assert_eq!(
        phys_alloc.free_frame_count(),
        free_before,
        "M5 hardening + ASLR rehydration test must leak zero frames"
    );

    serial_println!(
        "[ok] (SMEP={} SMAP={} UMIP={} PGE={} PCIDE={} MD_CLEAR={}, ASLR 0x40000000->0x40100000, 0 leaks)",
        feat.smep,
        feat.smap,
        feat.umip,
        feat.pge,
        feat.pcide,
        feat.md_clear,
    );
}

#[test_case]
fn x86_m6_ed25519_signed_bundle_and_tamper_rejection() {
    use halos_sign::{SIG_TRAILER_SIZE, SignError, SigningKey, sign_bundle_trailer};

    serial_print!("x86_m6_ed25519_signed_bundle_and_tamper_rejection... ");

    static mut M6_SIGNED_BUF: [u8; 512] = [0u8; 512];
    static mut M6_TAMPER_BUF: [u8; 512] = [0u8; 512];

    let payload = b"\x7fELF-halos-m6-ring0-ed25519-signed-core";
    let data_start = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
    let bundle_len = data_start + payload.len();
    let signed_len = bundle_len + SIG_TRAILER_SIZE;

    let sk = SigningKey::from_bytes([
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ]);
    let pk = sk.verifying_key().to_bytes();
    assert_eq!(pk, crate::boot::modules::TRUSTED_BOOT_PUBKEY);
    let wrong_pk = SigningKey::from_bytes([0x5A; 32]).verifying_key().to_bytes();

    let signed_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M6_SIGNED_BUF);
        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 1,
            total_size: bundle_len as u64,
            bundle_blake3: [0u8; 32],
        };
        let entry = BundleEntry {
            name: encode_name("sentinel-core.elf").unwrap(),
            kind: BundleKind::ElfImage,
            offset: data_start as u64,
            len: payload.len() as u64,
            entry_blake3: halos_hash::hash(payload),
        };
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut buf[BUNDLE_HEADER_SIZE..data_start], &entry).unwrap();
        buf[data_start..bundle_len].copy_from_slice(payload);

        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..bundle_len]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();

        let trailer = sign_bundle_trailer(&sk, &hdr.bundle_blake3);
        buf[bundle_len..signed_len].copy_from_slice(&trailer);
        &buf[..signed_len]
    };

    // 1. Valid signed bundle verifies cleanly in Ring 0 with pinned pubkey & unpinned mode.
    let reg = BootModuleRegistry::parse_from_slice(signed_slice, Some(&pk))
        .expect("Ed25519-signed HALOS_BUNDLE must verify cleanly in Ring 0");
    assert!(reg.signed);
    assert_eq!(reg.signer_pubkey, Some(pk));
    assert_eq!(reg.len(), 1);
    assert_eq!(reg.find_by_name("sentinel-core.elf").unwrap().bytes, payload);

    let reg_unpinned = BootModuleRegistry::parse_from_slice(signed_slice, None)
        .expect("unpinned Ed25519 verification must still verify HLOSSIG1 trailer");
    assert!(reg_unpinned.signed);
    assert_eq!(reg_unpinned.signer_pubkey, Some(pk));

    // 2(a). Flip 1 bit in payload -> fails closed!
    let bad_payload_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M6_TAMPER_BUF);
        buf[..signed_len].copy_from_slice(signed_slice);
        buf[data_start] ^= 0x01;
        &buf[..signed_len]
    };
    assert_eq!(
        BootModuleRegistry::parse_from_slice(bad_payload_slice, Some(&pk)).unwrap_err(),
        BootModuleError::InvalidSignature(SignError::DigestMismatch),
    );

    // Recomputing whole-bundle BLAKE3 without updating entry_blake3 -> per-entry BLAKE3 fails closed!
    let forged_bundle_only_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M6_TAMPER_BUF);
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..bundle_len]);
        buf[24..56].copy_from_slice(&h.finalize());
        &buf[..signed_len]
    };
    assert_eq!(
        BootModuleRegistry::parse_from_slice(forged_bundle_only_slice, Some(&pk)).unwrap_err(),
        BootModuleError::InvalidSignature(SignError::EntryDigestMismatch(0)),
    );

    // Even if attacker recomputes BOTH entry_blake3 AND whole-bundle BLAKE3 without signing key -> Ed25519 fails closed!
    let forged_digest_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M6_TAMPER_BUF);
        let new_entry_hash = halos_hash::hash(&buf[data_start..bundle_len]);
        let forged_entry = BundleEntry {
            name: encode_name("sentinel-core.elf").unwrap(),
            kind: BundleKind::ElfImage,
            offset: data_start as u64,
            len: payload.len() as u64,
            entry_blake3: new_entry_hash,
        };
        write_entry(&mut buf[BUNDLE_HEADER_SIZE..data_start], &forged_entry).unwrap();
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..bundle_len]);
        buf[24..56].copy_from_slice(&h.finalize());
        &buf[..signed_len]
    };
    assert_eq!(
        BootModuleRegistry::parse_from_slice(forged_digest_slice, Some(&pk)).unwrap_err(),
        BootModuleError::InvalidSignature(SignError::InvalidSignature),
    );

    // 2(b). Flip 1 bit in Ed25519 signature -> fails closed!
    let bad_sig_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M6_TAMPER_BUF);
        buf[..signed_len].copy_from_slice(signed_slice);
        buf[signed_len - 1] ^= 0x01;
        &buf[..signed_len]
    };
    assert!(matches!(
        BootModuleRegistry::parse_from_slice(bad_sig_slice, Some(&pk)),
        Err(BootModuleError::InvalidSignature(_))
    ));

    // 2(c). Wrong expected pubkey -> fails closed!
    assert_eq!(
        BootModuleRegistry::parse_from_slice(signed_slice, Some(&wrong_pk)).unwrap_err(),
        BootModuleError::InvalidSignature(SignError::PublicKeyMismatch),
    );

    // 2(d). Truncated trailer -> fails closed!
    assert_eq!(
        BootModuleRegistry::parse_from_slice(&signed_slice[..signed_len - 1], Some(&pk))
            .unwrap_err(),
        BootModuleError::InvalidSignature(SignError::TruncatedTrailer),
    );

    serial_println!("[ok] (RFC 8032 Ed25519 Ring-0 verify + payload/digest/sig/key/truncation fail-closed)");
}

#[test_case]
fn x86_m6_chaos_fault_injection_soak() {
    use halos_abi::FrameHeader;
    use halos_mem::{encode_frame_header_bytes, read_frame_header};

    serial_print!("x86_m6_chaos_fault_injection_soak... ");

    static CHAOS_COORD: Mutex<KernelCoordinator<4>> =
        Mutex::new(KernelCoordinator::new(CapSecret::new([0; 32])));
    static CHAOS_STAGING: Mutex<[StagedFrame; 32]> = Mutex::new([StagedFrame::EMPTY; 32]);
    static CHAOS_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static CHAOS_BULK: Mutex<BulkTransferPool> = Mutex::new(BulkTransferPool::new());
    static CHAOS_TX_BULK: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);
    static CHAOS_RX_BULK: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut coord = CHAOS_COORD.lock();
    coord.reseed_secret(boot_cap_secret().unwrap()).unwrap();
    let (mut staging, mut manifest) = (CHAOS_STAGING.lock(), CHAOS_MANIFEST.lock());
    let mut bulk = CHAOS_BULK.lock();

    let (pid_a, pid_b, domain, ep) = (ProcessId(801), ProcessId(802), DomainId(80), EndpointId(800));
    coord.create_endpoint(ep, domain, Epoch(1)).unwrap();

    // Fault stubs covering hardware #PF (guard, W^X, null), #UD, #DE, and non-canonical RSP.
    let guard_addr = 0x0040_F008u64;
    let img_pf_guard = stub_write_u64(guard_addr, 0x99);
    let img_pf_wx = stub_write_u64(CODE_VA, 0x55);
    let img_pf_null = stub_read_u64(0);
    let img_ud: [u8; 2] = [0x0F, 0x0B];
    #[rustfmt::skip]
    let img_de: [u8; 12] = [
        0x31, 0xD2,                   // xor edx, edx
        0x31, 0xC9,                   // xor ecx, ecx
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
        0x48, 0xF7, 0xF1,             // div rcx -> #DE
    ];
    #[rustfmt::skip]
    let img_nc_rsp: [u8; 18] = [
        0x48, 0xC7, 0xC4, 0xFF, 0xFF, 0xFF, 0xFF, // mov rsp, -1
        0x48, 0xC7, 0xC0, 0x04, 0x00, 0x00, 0x00, // mov rax, 4 (Yield)
        0x0F, 0x05,                               // syscall
        0x0F, 0x0B,                               // ud2
    ];
    let img_ret: [u8; 6] = [0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3];

    // Pre-built Tier-A (300B) + Tier-B (8192B) sender/receiver Ring-3 stubs.
    const BULK_VA: u64 = 0x0042_0000;
    const BULK_VA_PAGE2: u64 = 0x0042_1000;
    const INLINE_VA: u64 = 0x0042_2000;
    let ipc_rw_pages = [STACK_VA, BULK_VA, BULK_VA_PAGE2, INLINE_VA];
    let mut sender_asm = R3Asm::new();
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: 0,
        args: [1, 0xA001, INLINE_VA, 300, 0],
        expect_rax: 300,
        expect_rdx: 0,
    });
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: 0,
        args: [1, 0xB002, BULK_VA, 8192, 0],
        expect_rax: 8192,
        expect_rdx: 0,
    });
    sender_asm.emit_ud2();

    let mut recv_asm = R3Asm::new();
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: 1,
        args: [1, 0, INLINE_VA, 512, 0],
        expect_rax: (0xA001u64 << 32) | 300,
        expect_rdx: 0,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: 1,
        args: [1, 0, BULK_VA, 8192, 0],
        expect_rax: (0xB002u64 << 32) | 8192,
        expect_rdx: 0,
    });
    recv_asm.emit_ud2();

    let mut tx_inline = [0u8; 300];
    for (i, b) in tx_inline.iter_mut().enumerate() {
        *b = ((i * 29 + 7) & 0xFF) as u8;
    }
    let mut tx_bulk = CHAOS_TX_BULK.lock();
    for (i, b) in tx_bulk.iter_mut().enumerate() {
        *b = (((i * 73 + 19) ^ (i >> 5)) & 0xFF) as u8;
    }
    let mut rx_bulk = CHAOS_RX_BULK.lock();

    let mut rng: u64 = 0x5EED_C4A0_5000_0006;
    let mut next_rand = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    const CYCLES: u64 = 250;
    let mut epoch_a = 1u64;
    let mut epoch_b = 1u64;
    let mut fault_cycles = 0u64;
    let mut ipc_cycles = 0u64;
    let mut rehydrate_cycles = 0u64;
    let tsc_start = idt::read_tsc();

    for cycle in 0..CYCLES {
        let mode = (next_rand() % 8) as u8;
        match mode {
            0..=4 => {
                fault_cycles += 1;
                let (img, expected_kind): (&[u8], FaultKind) = match mode {
                    0 => (&img_pf_guard, FaultKind::PageFault),
                    1 => (&img_pf_wx, FaultKind::PageFault),
                    2 => (&img_pf_null, FaultKind::PageFault),
                    3 => (&img_ud, FaultKind::IllegalInstruction),
                    _ => (&img_de, FaultKind::IllegalInstruction),
                };
                let ep_cur = Epoch(epoch_a);
                let user_cr3 = spawn_coord_worker(
                    &mut coord,
                    &mut mapper,
                    phys_alloc,
                    &mut manifest,
                    &mut *staging,
                    &WorkerSpec {
                        pid: pid_a,
                        epoch: ep_cur,
                        domain,
                        ep,
                        priority: Priority::DEFAULT,
                        image: img,
                        rw_pages: &[STACK_VA],
                        create_ep: false,
                    },
                );
                let (d_pid, d_ep, _, _) = coord.dispatch_next().unwrap();
                assert_eq!((d_pid, d_ep), (pid_a, ep_cur));

                let fault = run_r3_fault(pid_a, ep_cur, user_cr3, "chaos fault cycle");
                assert!(fault.from_ring3);
                assert_eq!(fault.notification.fault, expected_kind);

                coord
                    .report_fault(
                        pid_a,
                        ep_cur,
                        fault.notification.fault,
                        fault.notification.instruction_pointer,
                        fault.notification.timestamp,
                    )
                    .unwrap();
                let _ = coord.pop_kernel_event();
                let next_ep = coord
                    .destroy_process(pid_a, ep_cur, &mut mapper, phys_alloc)
                    .unwrap();
                assert_eq!(next_ep, Epoch(epoch_a + 1));
                epoch_a += 1;
            }
            5 => {
                // Non-canonical RSP isolation via run_live_slice.
                fault_cycles += 1;
                let ep_cur = Epoch(epoch_a);
                let user_cr3 = spawn_coord_worker(
                    &mut coord,
                    &mut mapper,
                    phys_alloc,
                    &mut manifest,
                    &mut *staging,
                    &WorkerSpec {
                        pid: pid_a,
                        epoch: ep_cur,
                        domain,
                        ep,
                        priority: Priority::DEFAULT,
                        image: &img_nc_rsp,
                        rw_pages: &[STACK_VA],
                        create_ep: false,
                    },
                );
                let _ = coord.dispatch_next().unwrap();
                let mut regs = SavedRegs::new_user(CODE_VA, STACK_TOP);
                let mut fpu = FxSaveArea::new_clean();
                {
                    let mut session = LiveKernelSession::new(
                        &mut coord,
                        &mut mapper,
                        phys_alloc,
                        None,
                        &mut bulk,
                    );
                    session.set_current(pid_a, ep_cur);
                    let guard = unsafe { attach_live_session(&mut session) };
                    let ex1 = unsafe {
                        run_live_slice(pid_a, ep_cur, domain, user_cr3, &mut regs, &mut fpu, 0)
                    };
                    assert!(matches!(ex1, LiveSliceExit::SyscallReschedule));
                    let ex2 = unsafe {
                        run_live_slice(pid_a, ep_cur, domain, user_cr3, &mut regs, &mut fpu, 0)
                    };
                    drop(guard);
                    match ex2 {
                        LiveSliceExit::Faulted(f) => {
                            assert!(f.from_ring3);
                            assert_eq!(f.notification.fault, FaultKind::CapabilityViolation);
                        }
                        other => panic!("expected CapabilityViolation for non-canonical RSP, got {:?}", other),
                    }
                }
                let next_ep = coord
                    .destroy_process(pid_a, ep_cur, &mut mapper, phys_alloc)
                    .unwrap();
                assert_eq!(next_ep, Epoch(epoch_a + 1));
                epoch_a += 1;
            }
            6 => {
                // Tier-A (300B) + Tier-B (8192B) cross-CR3 IPC + full reclamation.
                ipc_cycles += 1;
                let ep_s = Epoch(epoch_a);
                let ep_r = Epoch(epoch_b);
                let s_cr3 = spawn_coord_worker(
                    &mut coord,
                    &mut mapper,
                    phys_alloc,
                    &mut manifest,
                    &mut *staging,
                    &WorkerSpec {
                        pid: pid_a,
                        epoch: ep_s,
                        domain,
                        ep,
                        priority: Priority::DEFAULT,
                        image: sender_asm.as_slice(),
                        rw_pages: &ipc_rw_pages,
                        create_ep: false,
                    },
                );
                let r_cr3 = spawn_coord_worker(
                    &mut coord,
                    &mut mapper,
                    phys_alloc,
                    &mut manifest,
                    &mut *staging,
                    &WorkerSpec {
                        pid: pid_b,
                        epoch: ep_r,
                        domain,
                        ep,
                        priority: Priority::DEFAULT,
                        image: recv_asm.as_slice(),
                        rw_pages: &ipc_rw_pages,
                        create_ep: false,
                    },
                );
                unsafe {
                    copy_to_user_in_cr3(s_cr3, INLINE_VA, &tx_inline).unwrap();
                    copy_to_user_in_cr3(s_cr3, BULK_VA, &*tx_bulk).unwrap();
                }

                assert_eq!(coord.dispatch_next().unwrap().0, pid_a);
                {
                    let mut session = LiveKernelSession::new(
                        &mut coord,
                        &mut mapper,
                        phys_alloc,
                        None,
                        &mut bulk,
                    );
                    session.set_current(pid_a, ep_s);
                    let guard = unsafe { attach_live_session(&mut session) };
                    let sf = run_r3_fault(pid_a, ep_s, s_cr3, "chaos IPC sender ud2");
                    assert_eq!(sf.notification.fault, FaultKind::IllegalInstruction);
                    drop(guard);
                }
                coord.yield_running(pid_a, ep_s).unwrap();

                assert_eq!(coord.dispatch_next().unwrap().0, pid_b);
                {
                    let mut session = LiveKernelSession::new(
                        &mut coord,
                        &mut mapper,
                        phys_alloc,
                        None,
                        &mut bulk,
                    );
                    session.set_current(pid_b, ep_r);
                    let guard = unsafe { attach_live_session(&mut session) };
                    let rf = run_r3_fault(pid_b, ep_r, r_cr3, "chaos IPC receiver ud2");
                    assert_eq!(rf.notification.fault, FaultKind::IllegalInstruction);
                    drop(guard);
                }
                assert_eq!(bulk.active_count(), 0);
                assert_eq!(bulk.held_frame_count(), 0);

                let mut rx_inline = [0u8; 300];
                unsafe {
                    copy_from_user_in_cr3(r_cr3, INLINE_VA, &mut rx_inline).unwrap();
                    copy_from_user_in_cr3(r_cr3, BULK_VA, &mut *rx_bulk).unwrap();
                }
                assert_eq!(rx_inline, tx_inline);
                assert_eq!(&*rx_bulk, &*tx_bulk);

                assert_eq!(
                    coord.destroy_process(pid_a, ep_s, &mut mapper, phys_alloc).unwrap(),
                    Epoch(epoch_a + 1)
                );
                assert_eq!(
                    coord.destroy_process(pid_b, ep_r, &mut mapper, phys_alloc).unwrap(),
                    Epoch(epoch_b + 1)
                );
                epoch_a += 1;
                epoch_b += 1;
            }
            _ => {
                // Cross-ASLR CaptureFrame + rehydration across randomized synth_va_base!
                rehydrate_cycles += 1;
                let ep1 = Epoch(epoch_a);
                let ep2 = Epoch(epoch_a + 1);
                let base_a = 0x4000_0000usize + (((next_rand() as usize) & 0x3F) << 16);
                let base_b = 0x4100_0000usize + (((next_rand() as usize) & 0x3F) << 16);
                let state_val = ((cycle & 0xFF) as u32) + 1;
                let canary = 0xCAFE_0000_0000_0000u64 ^ (cycle.wrapping_mul(0x9E37_79B9_7F4A_7C15));

                coord.create_process_shell(pid_a, ep1, domain, &[]).unwrap();
                fill_native_manifest(&mut manifest, pid_a, ep1, CODE_VA, img_ret.len() as u64, &[]);
                let req1 = ConstructRequest {
                    pid: pid_a,
                    epoch: ep1,
                    manifest: &manifest,
                    budget: DEFAULT_BUDGET,
                    image_bytes: &img_ret,
                    install_caps: &[],
                    ipc_endpoints: core::slice::from_ref(&ep),
                    allow_systemv_amd64: false,
                    load_bias: 0,
                    synth_va_base: base_a,
                    synth_va_limit: USER_VA_LIMIT,
                    core: 0,
                };
                coord.construct_process(&req1, &mut mapper, phys_alloc, &mut *staging).unwrap();
                coord.activate_process(pid_a, ep1, ep, Priority::DEFAULT).unwrap();
                coord.runtime_mut().suspend_process(pid_a, ep1).unwrap();

                let (cr3_1, frame_va_1) = {
                    let pm1 = coord.memory().get(pid_a, ep1).unwrap();
                    let ExecModel::Stackless { frame } = pm1.exec else {
                        panic!("expected stackless");
                    };
                    (pm1.space.root.pml4_phys(), (pm1.heap_range.start.as_usize() + frame.offset) as u64)
                };
                let hdr = FrameHeader {
                    state: state_val,
                    size: 64,
                    poll_entry: CODE_VA as usize,
                };
                unsafe {
                    copy_to_user_in_cr3(cr3_1, frame_va_1, &encode_frame_header_bytes(&hdr)).unwrap();
                    copy_to_user_in_cr3(cr3_1, frame_va_1 + 16, &canary.to_le_bytes()).unwrap();
                }

                let mut captured = [0u8; 64];
                let cap_len = coord.capture_process_frame(pid_a, ep1, &mapper, &mut captured).unwrap();
                assert_eq!(cap_len, 64);
                assert_eq!(coord.destroy_process(pid_a, ep1, &mut mapper, phys_alloc).unwrap(), ep2);

                coord.create_process_shell(pid_a, ep2, domain, &[]).unwrap();
                fill_native_manifest(&mut manifest, pid_a, ep2, CODE_VA, img_ret.len() as u64, &[]);
                let req2 = ConstructRequest {
                    pid: pid_a,
                    epoch: ep2,
                    manifest: &manifest,
                    budget: DEFAULT_BUDGET,
                    image_bytes: &img_ret,
                    install_caps: &[],
                    ipc_endpoints: core::slice::from_ref(&ep),
                    allow_systemv_amd64: false,
                    load_bias: 0,
                    synth_va_base: base_b,
                    synth_va_limit: USER_VA_LIMIT,
                    core: 0,
                };
                coord
                    .construct_process_with_rehydration(&req2, Some(&captured), &mut mapper, phys_alloc, &mut *staging)
                    .unwrap();
                {
                    let pm2 = coord.memory().get(pid_a, ep2).unwrap();
                    assert_eq!(pm2.heap_range.start, VirtAddr(base_b));
                    let ExecModel::Stackless { frame } = pm2.exec else {
                        panic!("expected stackless");
                    };
                    let frame_va_2 = (pm2.heap_range.start.as_usize() + frame.offset) as u64;
                    let hdr2 = read_frame_header(&mapper, &pm2.space.root, VirtAddr(frame_va_2 as usize)).unwrap();
                    assert_eq!(hdr2.state, state_val);
                    let mut read_canary = [0u8; 8];
                    read_virt_bytes(&mapper, &pm2.space.root, frame_va_2 + 16, &mut read_canary).unwrap();
                    assert_eq!(u64::from_le_bytes(read_canary), canary);
                }
                assert_eq!(
                    coord.destroy_process(pid_a, ep2, &mut mapper, phys_alloc).unwrap(),
                    Epoch(epoch_a + 2)
                );
                epoch_a += 2;
            }
        }

        if (cycle + 1) % 25 == 0 {
            assert!(coord.verify_invariants().is_ok());
            assert_eq!(phys_alloc.free_frame_count(), free_before);
        }
    }

    let elapsed_tsc = idt::read_tsc().wrapping_sub(tsc_start);
    let _ = coord.close_endpoint(ep).unwrap();
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(bulk.active_count(), 0);
    assert_eq!(bulk.held_frame_count(), 0);
    assert_eq!(
        phys_alloc.free_frame_count(),
        free_before,
        "250-cycle chaos soak must leak zero physical frames"
    );

    serial_println!(
        "[ok] ({} chaos cycles: faults={}, ipc={}, aslr_rehydrate={}, avg={} cycles/restart, 0 leaks)",
        CYCLES,
        fault_cycles,
        ipc_cycles,
        rehydrate_cycles,
        elapsed_tsc / CYCLES,
    );
}

// ── M7 HTrace SMP Per-CPU Ring, Scope Confinement & Capability Revocation ──

const M7_PID_A: ProcessId = ProcessId(701);
const M7_PID_B: ProcessId = ProcessId(702);
const M7_PID_C: ProcessId = ProcessId(703);
const M7_DOM_A: DomainId = DomainId(11);
const M7_DOM_B: DomainId = DomainId(22);

const M7_PER_BUCKET_EVENTS: usize = 8; // 8 * 3 = 24 events/core (< 64 slots)
const M7_OVERFLOW_EVENTS_PER_CORE: usize = 80; // > 64 slots -> exact 16 dropped/core

static M7_DRAIN_BUF: Mutex<[halos_trace::ProbeEvent; crate::arch::acpi::MAX_CPUS * 64]> =
    Mutex::new([const {
        halos_trace::ProbeEvent {
            timestamp_tsc: 0,
            pid: 0,
            domain: 0,
            probe_id: 0,
            provider: 0,
            cpu_id: 0,
            flags: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
        }
    }; crate::arch::acpi::MAX_CPUS * 64]);

fn m7_parallel_probe_worker(core_id: usize) {
    use halos_trace::{ProbeEvent, ProbeProvider, probe_id};

    assert_eq!(halos_rt::frame::core_id(), core_id);
    for i in 0..M7_PER_BUCKET_EVENTS {
        let seq = ((core_id as u64) << 16) | (i as u64);
        crate::kernel::htrace::emit_probe(ProbeEvent::new(
            ProbeProvider::SYSCALL,
            probe_id::SYSCALL_EXIT,
            M7_PID_A,
            M7_DOM_A,
            [seq, 100 + i as u64, 1u64 << (i % 6), core_id as u64],
        ));
        crate::kernel::htrace::emit_probe(ProbeEvent::new(
            ProbeProvider::IPC,
            probe_id::IPC_SEND,
            M7_PID_B,
            M7_DOM_B,
            [seq, 200 + i as u64, 1u64 << (i % 6), core_id as u64],
        ));
        crate::kernel::htrace::emit_probe(ProbeEvent::new(
            ProbeProvider::USDT,
            probe_id::USDT_USER,
            M7_PID_C,
            M7_DOM_B,
            [seq, 300 + i as u64, 1u64 << (i % 6), core_id as u64],
        ));
    }
}

fn m7_overflow_probe_worker(core_id: usize) {
    use halos_trace::{ProbeEvent, ProbeProvider, probe_id};

    for i in 0..M7_OVERFLOW_EVENTS_PER_CORE {
        crate::kernel::htrace::emit_probe(ProbeEvent::new(
            ProbeProvider::SYSCALL,
            probe_id::SYSCALL_EXIT,
            M7_PID_B,
            M7_DOM_B,
            [i as u64, core_id as u64, 0, 0],
        ));
    }
}

#[test_case]
fn x86_m7_htrace_per_cpu_ring_smp_and_scope_confinement() {
    use crate::kernel::htrace;
    use halos_trace::{AggregationTable, ProbeEvent, ProbeProvider, TraceScope, probe_id};

    serial_print!("x86_m7_htrace_per_cpu_ring_smp_and_scope_confinement... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let online = crate::arch::smp::online_cpu_count();
    assert!(online >= 1, "at least 1 CPU must be online");

    // 1. Default boot state is disabled: emitting while disabled writes 0 events.
    htrace::set_enabled_mask(ProbeProvider::NONE);
    let seqs_before_disabled = htrace::snapshot_write_seqs();
    htrace::emit_probe(ProbeEvent::new(
        ProbeProvider::SYSCALL,
        probe_id::SYSCALL_EXIT,
        M7_PID_A,
        M7_DOM_A,
        [1, 2, 3, 4],
    ));
    assert_eq!(
        htrace::snapshot_write_seqs(),
        seqs_before_disabled,
        "disabled provider must emit zero events"
    );

    // 2. Enable SYSCALL | IPC | USDT and emit across ALL online SMP cores in parallel.
    let base_cursors = htrace::snapshot_write_seqs();
    htrace::set_enabled_mask(
        ProbeProvider::SYSCALL
            .union(ProbeProvider::IPC)
            .union(ProbeProvider::USDT),
    );
    crate::arch::smp::run_on_all_aps(m7_parallel_probe_worker);

    let mut cur_sys = base_cursors;
    let mut cur_pid_a = base_cursors;
    let mut cur_dom_b = base_cursors;
    let mut drain_buf = M7_DRAIN_BUF.lock();

    // 3. System consumer drains exact 24 * online events across all CPUs with 0 missed.
    let expected_total = 3 * M7_PER_BUCKET_EVENTS * online;
    let st_sys = htrace::drain_with_cursors(&mut cur_sys, TraceScope::System, &mut *drain_buf);
    assert_eq!(st_sys.overwritten_missed, 0);
    assert_eq!(st_sys.read, expected_total);

    let mut per_core_counts = [0usize; crate::arch::acpi::MAX_CPUS];
    let mut agg = AggregationTable::new();
    for evt in &drain_buf[..st_sys.read] {
        let c = evt.cpu_id as usize;
        assert!(c < online, "cpu_id {} out of range (online={})", c, online);
        assert!(evt.timestamp_tsc != 0, "timestamp_tsc must be stamped");
        per_core_counts[c] += 1;
        assert!(agg.record(evt.probe_id as u64, evt.arg2));
    }
    for (c, &cnt) in per_core_counts.iter().enumerate().take(online) {
        assert_eq!(
            cnt,
            3 * M7_PER_BUCKET_EVENTS,
            "core {} expected {} probes, saw {}",
            c,
            3 * M7_PER_BUCKET_EVENTS,
            cnt
        );
    }
    assert_eq!(agg.len(), 3);
    assert_eq!(
        agg.get(probe_id::SYSCALL_EXIT as u64).unwrap().count,
        (M7_PER_BUCKET_EVENTS * online) as u64
    );

    // 4. Independent non-destructive Process(M7_PID_A) drain: exact 8 * online, ZERO leakage!
    let st_pid_a = htrace::drain_with_cursors(
        &mut cur_pid_a,
        TraceScope::Process(M7_PID_A),
        &mut *drain_buf,
    );
    assert_eq!(st_pid_a.overwritten_missed, 0);
    assert_eq!(st_pid_a.read, M7_PER_BUCKET_EVENTS * online);
    for evt in &drain_buf[..st_pid_a.read] {
        assert_eq!(evt.pid, M7_PID_A.0, "cross-PID event leaked!");
        assert_eq!(evt.domain, M7_DOM_A.0);
    }

    // 5. Independent non-destructive Domain(M7_DOM_B) drain: exact 16 * online, ZERO leakage!
    let st_dom_b = htrace::drain_with_cursors(
        &mut cur_dom_b,
        TraceScope::Domain(M7_DOM_B),
        &mut *drain_buf,
    );
    assert_eq!(st_dom_b.overwritten_missed, 0);
    assert_eq!(st_dom_b.read, 2 * M7_PER_BUCKET_EVENTS * online);
    for evt in &drain_buf[..st_dom_b.read] {
        assert_eq!(evt.domain, M7_DOM_B.0, "cross-domain event leaked!");
        assert_ne!(evt.pid, M7_PID_A.0, "foreign domain PID leaked!");
    }

    // 6. SMP ring wraparound & exact overflow drop accounting.
    crate::arch::smp::run_on_all_aps(m7_overflow_probe_worker);

    let st_sys_ov = htrace::drain_with_cursors(&mut cur_sys, TraceScope::System, &mut *drain_buf);
    let expected_ov_read = htrace::HTRACE_RING_SLOTS * online;
    let expected_ov_missed = ((M7_OVERFLOW_EVENTS_PER_CORE - htrace::HTRACE_RING_SLOTS) * online) as u64;
    assert_eq!(st_sys_ov.read, expected_ov_read);
    assert_eq!(st_sys_ov.overwritten_missed, expected_ov_missed);

    // Scoped Process(M7_PID_A) reader sees 0 M7_PID_A events and overwritten_missed == 0
    // (eliminating the passive foreign-event-rate ring-wrap oracle!).
    let st_pid_ov = htrace::drain_with_cursors(
        &mut cur_pid_a,
        TraceScope::Process(M7_PID_A),
        &mut *drain_buf,
    );
    assert_eq!(st_pid_ov.read, 0);
    assert_eq!(st_pid_ov.overwritten_missed, 0);

    // 7. Restore disabled mask and verify 0 leaked frames.
    htrace::set_enabled_mask(ProbeProvider::NONE);
    assert_eq!(htrace::enabled_mask(), ProbeProvider::NONE);
    assert_eq!(
        phys_alloc.free_frame_count(),
        free_before,
        "HTrace SMP test must leak zero physical frames"
    );

    serial_println!(
        "[ok] (online={} CPUs, sys={}, pid_a={}, dom_b={}, overflow_missed={}, 0 leaks)",
        online,
        st_sys.read,
        st_pid_a.read,
        st_dom_b.read,
        st_sys_ov.overwritten_missed,
    );
}

#[test_case]
fn x86_m7_htrace_cap_revocation_and_wx_intact() {
    use crate::arch::paging::{active_cr3_phys, write_cr3_phys};
    use crate::arch::security;
    use crate::arch::syscall::SyscallFrame;
    use crate::kernel::htrace;
    use crate::kernel::ipc_bridge::SyscallSessionOps;
    use halos_abi::OpSelector;
    use halos_abi::syscall::cap_invoke;
    use halos_cap::{
        CSpace, CSpaceEntry, CapAuthority, CapClass, CapError, CapSecret, IoClass, TraceClass,
        TraceScope,
    };
    use halos_trace::{PROBE_EVENT_WIRE_SIZE, ProbeEvent, ProbeProvider, TraceStatus, probe_id};

    serial_print!("x86_m7_htrace_cap_revocation_and_wx_intact... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let cr4_before = security::read_cr4_raw();

    // 1. Direct CapAuthority domain separation & cross-kind forgery rejection.
    let auth = CapAuthority::new(CapSecret::new([0x7Au8; 32]));
    let e1 = Epoch(1);
    let e2 = Epoch(2);
    let sys_cap = auth.mint_trace(TraceScope::System, e1, TraceClass::ALL);
    let proc_cap = auth.mint_trace(TraceScope::Process(ProcessId(2)), e1, TraceClass::ALL);
    let auth_cap = auth.mint_authority(0, e1, CapClass::SENTINEL_CORE);
    let mem_cap = auth.mint_memory(halos_abi::RegionId(0), e1, Protection::ReadOnly);
    let io_cap = auth.mint_device_io(0, e1, IoClass::MMIO);

    assert_eq!(auth.decode_authority(sys_cap), Err(CapError::InvalidMac));
    assert_eq!(auth.decode_memory(sys_cap), Err(CapError::InvalidMac));
    assert_eq!(auth.decode_device_io(sys_cap), Err(CapError::InvalidMac));
    assert_eq!(auth.decode_trace(auth_cap), Err(CapError::InvalidMac));
    assert_eq!(auth.decode_trace(mem_cap), Err(CapError::InvalidMac));
    assert_eq!(auth.decode_trace(io_cap), Err(CapError::InvalidMac));

    // Rebind under Epoch(2) immediately rejects stale Epoch(1) with StaleEpoch.
    let mut cs_unit = CSpace::new();
    let s_unit = cs_unit
        .insert(CSpaceEntry::trace_with_epoch(proc_cap, e1))
        .unwrap();
    assert_eq!(cs_unit.rebind_all_for_restart(&auth, e2), Ok(1));
    assert_eq!(
        cs_unit.validate_slot_trace(
            &auth,
            s_unit,
            TraceScope::Process(ProcessId(2)),
            e1,
            TraceClass::READ_RING,
        ),
        Err(CapError::StaleEpoch)
    );
    assert!(
        cs_unit
            .validate_slot_trace(
                &auth,
                s_unit,
                TraceScope::Process(ProcessId(2)),
                e2,
                TraceClass::READ_RING,
            )
            .is_ok()
    );

    // 2. End-to-end LiveKernelSession syscall enforcement: MINT_TRACE_CAP,
    //    TRACE_CONFIGURE scope gate, USDT auto-emission, TRACE_DRAIN uaccess copy,
    //    and RebindCapabilities revocation.
    static M7_STAGING: Mutex<[StagedFrame; 32]> = Mutex::new([StagedFrame::EMPTY; 32]);
    static M7_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M7_COORD: Mutex<KernelCoordinator<8>> =
        Mutex::new(KernelCoordinator::new(CapSecret::new([0x7Bu8; 32])));
    let mut coord = M7_COORD.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut bulk = BulkTransferPool::new();
    let mut manifest = M7_MANIFEST.lock();
    let mut staging = M7_STAGING.lock();

    let pid_core = ProcessId(1);
    let pid_worker = ProcessId(2);
    let pid_tracer = ProcessId(3);
    let dom_core = DomainId(10);
    let dom_worker = DomainId(20);
    let dom_tracer = DomainId(30);
    let ep_core = EndpointId(701);
    let ep_worker = EndpointId(702);
    let ep_tracer = EndpointId(703);

    coord.create_endpoint(ep_core, dom_core, e1).unwrap();
    coord.create_endpoint(ep_worker, dom_worker, e1).unwrap();
    coord.create_endpoint(ep_tracer, dom_tracer, e1).unwrap();

    const CODE_VA: u64 = 0x0000_0000_0040_0000;
    const BUF_VA: u64 = 0x0000_0000_0050_0000;
    const STATUS_VA: u64 = BUF_VA + 2048;
    const MISSED_VA: u64 = BUF_VA + 2112;
    let nop_img: [u8; 4] = [0x90, 0x90, 0x0F, 0x0B];

    let _core_cr3 = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut manifest,
        &mut *staging,
        &WorkerSpec {
            pid: pid_core,
            epoch: e1,
            domain: dom_core,
            ep: ep_core,
            priority: Priority::DEFAULT,
            image: &nop_img,
            rw_pages: &[BUF_VA],
            create_ep: false,
        },
    );
    let worker_cr3 = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut manifest,
        &mut *staging,
        &WorkerSpec {
            pid: pid_worker,
            epoch: e1,
            domain: dom_worker,
            ep: ep_worker,
            priority: Priority::DEFAULT,
            image: &nop_img,
            rw_pages: &[BUF_VA],
            create_ep: false,
        },
    );
    let tracer_cr3 = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut manifest,
        &mut *staging,
        &WorkerSpec {
            pid: pid_tracer,
            epoch: e1,
            domain: dom_tracer,
            ep: ep_tracer,
            priority: Priority::DEFAULT,
            image: &nop_img,
            rw_pages: &[BUF_VA],
            create_ep: false,
        },
    );

    // Install SENTINEL_CORE authority cap into pid_core.
    let core_slot = {
        let (k_auth, cspace) = coord
            .runtime_mut()
            .authority_and_cspace_mut(pid_core, e1)
            .unwrap();
        let cap = k_auth.mint_authority(pid_core.0, e1, CapClass::SENTINEL_CORE);
        cspace
            .insert(CSpaceEntry::authority_with_epoch(cap, e1))
            .unwrap()
    };

    let make_frame = |sel: OpSelector, args: [u64; 6]| -> SyscallFrame {
        SyscallFrame {
            selector: sel as u64,
            arg0: args[0],
            arg1: args[1],
            arg2: args[2],
            arg3: args[3],
            arg4: args[4],
            arg5: args[5],
            user_rip: CODE_VA,
            user_rflags: 0x202,
            ret_val: 0,
            ret_status: 0,
        }
    };

    htrace::set_enabled_mask(ProbeProvider::NONE);
    htrace::reset_process_cursors(pid_worker);
    htrace::reset_process_cursors(pid_tracer);

    let boot_cr3 = active_cr3_phys();
    {
        let mut session = LiveKernelSession::new(
            &mut coord,
            &mut mapper,
            phys_alloc,
            None,
            &mut bulk,
        );

        // 2a. Reject sentinel-0 Process(0) and Domain(0) in MINT_TRACE_CAP (`[MF-1]`).
        session.set_current(pid_core, e1);
        for &bad_subj in &[
            halos_abi::TRACE_SCOPE_TAG_PROCESS << halos_abi::TRACE_SCOPE_TAG_SHIFT,
            halos_abi::TRACE_SCOPE_TAG_DOMAIN << halos_abi::TRACE_SCOPE_TAG_SHIFT,
        ] {
            let mut f_bad = make_frame(
                OpSelector::CapInvoke,
                [
                    core_slot.0 as u64,
                    cap_invoke::MINT_TRACE_CAP,
                    pid_worker.0,
                    e1.0,
                    bad_subj,
                    TraceClass::READ_RING.bits() as u64,
                ],
            );
            session.dispatch_syscall(&mut f_bad);
            assert_eq!(
                f_bad.ret_status,
                SyscallStatus::InvalidArgument as u64,
                "sentinel-0 TraceScope subject {bad_subj:#x} must be rejected"
            );
        }

        // Core mints Process(pid_worker) TraceClass::ALL cap into worker,
        // Domain(dom_worker) TraceClass::ALL cap into worker, and System TraceClass::ALL cap into tracer.
        let mut f_mint_worker = make_frame(
            OpSelector::CapInvoke,
            [
                core_slot.0 as u64,
                cap_invoke::MINT_TRACE_CAP,
                pid_worker.0,
                e1.0,
                TraceScope::Process(pid_worker).to_subject(),
                TraceClass::ALL.bits() as u64,
            ],
        );
        session.dispatch_syscall(&mut f_mint_worker);
        assert_eq!(f_mint_worker.ret_status, SyscallStatus::Ok as u64);
        let worker_trace_slot = f_mint_worker.ret_val;

        let mut f_mint_dom = make_frame(
            OpSelector::CapInvoke,
            [
                core_slot.0 as u64,
                cap_invoke::MINT_TRACE_CAP,
                pid_worker.0,
                e1.0,
                TraceScope::Domain(dom_worker).to_subject(),
                TraceClass::ALL.bits() as u64,
            ],
        );
        session.dispatch_syscall(&mut f_mint_dom);
        assert_eq!(f_mint_dom.ret_status, SyscallStatus::Ok as u64);
        let worker_dom_slot = f_mint_dom.ret_val;

        let mut f_mint_tracer = make_frame(
            OpSelector::CapInvoke,
            [
                core_slot.0 as u64,
                cap_invoke::MINT_TRACE_CAP,
                pid_tracer.0,
                e1.0,
                TraceScope::System.to_subject(),
                TraceClass::ALL.bits() as u64,
            ],
        );
        session.dispatch_syscall(&mut f_mint_tracer);
        assert_eq!(f_mint_tracer.ret_status, SyscallStatus::Ok as u64);
        let tracer_trace_slot = f_mint_tracer.ret_val;

        // 2b. Process-scoped AND Domain-scoped caps MUST be denied TRACE_CONFIGURE even with TraceClass::CONFIGURE!
        session.set_current(pid_worker, e1);
        for &scoped_slot in &[worker_trace_slot, worker_dom_slot] {
            let mut f_deny_cfg = make_frame(
                OpSelector::CapInvoke,
                [
                    scoped_slot,
                    cap_invoke::TRACE_CONFIGURE,
                    ProbeProvider::ALL.bits() as u64,
                    0,
                    0,
                    0,
                ],
            );
            session.dispatch_syscall(&mut f_deny_cfg);
            assert_eq!(f_deny_cfg.ret_status, SyscallStatus::PermissionDenied as u64);
            assert_eq!(htrace::enabled_mask(), ProbeProvider::NONE);
        }

        // 2b2. `[MF-5]` TRACE_CONFIGURE with faulting/unmapped out_status_ptr MUST fail with
        //      InvalidArgument and leave HTRACE_ENABLED_MASK completely unchanged!
        const UNMAPPED_USER_VA: u64 = 0x0000_0000_0099_0000;
        unsafe { write_cr3_phys(tracer_cr3) };
        session.set_current(pid_tracer, e1);
        let mut f_cfg_fault = make_frame(
            OpSelector::CapInvoke,
            [
                tracer_trace_slot,
                cap_invoke::TRACE_CONFIGURE,
                ProbeProvider::ALL.bits() as u64,
                UNMAPPED_USER_VA,
                cap_invoke::TRACE_STATUS_WIRE_SIZE as u64,
                0,
            ],
        );
        session.dispatch_syscall(&mut f_cfg_fault);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(f_cfg_fault.ret_status, SyscallStatus::InvalidArgument as u64);
        assert_eq!(
            htrace::enabled_mask(),
            ProbeProvider::NONE,
            "TRACE_CONFIGURE fault must not mutate global HTRACE_ENABLED_MASK"
        );

        // 2c. System-scoped cap enables USDT + CAP + FAULT and writes 24-byte TraceStatus into tracer's Ring-3 page.
        unsafe { write_cr3_phys(tracer_cr3) };
        session.set_current(pid_tracer, e1);
        let mask_want = ProbeProvider::USDT
            .union(ProbeProvider::CAP)
            .union(ProbeProvider::FAULT);
        let mut f_cfg = make_frame(
            OpSelector::CapInvoke,
            [
                tracer_trace_slot,
                cap_invoke::TRACE_CONFIGURE,
                mask_want.bits() as u64,
                STATUS_VA,
                cap_invoke::TRACE_STATUS_WIRE_SIZE as u64,
                0,
            ],
        );
        session.dispatch_syscall(&mut f_cfg);
        assert_eq!(f_cfg.ret_status, SyscallStatus::Ok as u64);
        assert_eq!(f_cfg.ret_val, mask_want.bits() as u64);
        unsafe { write_cr3_phys(boot_cr3) };

        let mut status_bytes = [0u8; cap_invoke::TRACE_STATUS_WIRE_SIZE];
        unsafe { copy_from_user_in_cr3(tracer_cr3, STATUS_VA, &mut status_bytes).unwrap() };
        let decoded_status = TraceStatus::decode_bytes(&status_bytes).expect("valid TraceStatus");
        assert_eq!(decoded_status.active_mask, mask_want.bits());
        assert_eq!(decoded_status.ring_capacity_per_cpu, htrace::HTRACE_RING_SLOTS as u64);

        // 2d. Worker and Tracer each emit a Ring-3 USDT OpSelector::Trace event.
        session.set_current(pid_worker, e1);
        let mut f_usdt_w = make_frame(OpSelector::Trace, [0x7001, 2, 0xAAAA, 0xBBBB, 0xCCCC, 0]);
        session.dispatch_syscall(&mut f_usdt_w);
        assert_eq!(f_usdt_w.ret_status, SyscallStatus::Ok as u64);

        session.set_current(pid_tracer, e1);
        let mut f_usdt_t = make_frame(OpSelector::Trace, [0x7002, 2, 0xDDDD, 0xEEEE, 0xFFFF, 0]);
        session.dispatch_syscall(&mut f_usdt_t);
        assert_eq!(f_usdt_t.ret_status, SyscallStatus::Ok as u64);

        // 2e0. `[MF-4]` TRACE_DRAIN rollback atomicity: faulting out_missed_ptr AND bad dst_ptr
        //      must return InvalidArgument WITHOUT advancing the consumer cursor!
        unsafe { write_cr3_phys(worker_cr3) };
        session.set_current(pid_worker, e1);
        let mut f_drain_bad_missed = make_frame(
            OpSelector::CapInvoke,
            [
                worker_trace_slot,
                cap_invoke::TRACE_DRAIN,
                BUF_VA,
                (16 * PROBE_EVENT_WIRE_SIZE) as u64,
                16,
                UNMAPPED_USER_VA,
            ],
        );
        session.dispatch_syscall(&mut f_drain_bad_missed);
        assert_eq!(
            f_drain_bad_missed.ret_status,
            SyscallStatus::InvalidArgument as u64
        );
        let mut f_drain_bad_dst = make_frame(
            OpSelector::CapInvoke,
            [
                worker_trace_slot,
                cap_invoke::TRACE_DRAIN,
                UNMAPPED_USER_VA,
                (16 * PROBE_EVENT_WIRE_SIZE) as u64,
                16,
                MISSED_VA,
            ],
        );
        session.dispatch_syscall(&mut f_drain_bad_dst);
        assert_eq!(
            f_drain_bad_dst.ret_status,
            SyscallStatus::InvalidArgument as u64
        );

        // 2e. Now a valid worker TRACE_DRAIN MUST still receive exact 0x7001 (cursor preserved!),
        //     and NEVER pid_tracer (0x7002)!
        let mut f_drain_w = make_frame(
            OpSelector::CapInvoke,
            [
                worker_trace_slot,
                cap_invoke::TRACE_DRAIN,
                BUF_VA,
                (16 * PROBE_EVENT_WIRE_SIZE) as u64,
                16,
                MISSED_VA,
            ],
        );
        session.dispatch_syscall(&mut f_drain_w);
        assert_eq!(f_drain_w.ret_status, SyscallStatus::Ok as u64);
        let (w_count, _) = cap_invoke::unpack_trace_drain_rax(f_drain_w.ret_val);

        // 2e2. `[MF-1]` Domain-scoped TRACE_DRAIN via worker_dom_slot sees ONLY dom_worker (never dom_tracer)!
        let mut f_drain_dom = make_frame(
            OpSelector::CapInvoke,
            [
                worker_dom_slot,
                cap_invoke::TRACE_DRAIN,
                BUF_VA,
                (16 * PROBE_EVENT_WIRE_SIZE) as u64,
                16,
                MISSED_VA,
            ],
        );
        // Save worker_trace_slot bytes first before reusing BUF_VA!
        unsafe { write_cr3_phys(boot_cr3) };

        assert!(w_count >= 1, "worker must see its own USDT event after rollback");
        let mut found_worker_usdt = false;
        for i in 0..(w_count as usize) {
            let mut raw = [0u8; PROBE_EVENT_WIRE_SIZE];
            unsafe {
                copy_from_user_in_cr3(worker_cr3, BUF_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut raw)
                    .unwrap();
            }
            let evt = ProbeEvent::decode_bytes(&raw).expect("valid ProbeEvent wire");
            assert_eq!(evt.pid, pid_worker.0, "worker TRACE_DRAIN leaked foreign PID!");
            if evt.probe_id == probe_id::USDT_USER && evt.arg0 == 0x7001 {
                found_worker_usdt = true;
                assert_eq!(evt.arg1, 0xAAAA);
            }
        }
        assert!(found_worker_usdt, "worker must observe its 0x7001 USDT probe");

        unsafe { write_cr3_phys(worker_cr3) };
        session.set_current(pid_worker, e1);
        session.dispatch_syscall(&mut f_drain_dom);
        assert_eq!(f_drain_dom.ret_status, SyscallStatus::Ok as u64);
        let (dom_count, _) = cap_invoke::unpack_trace_drain_rax(f_drain_dom.ret_val);
        unsafe { write_cr3_phys(boot_cr3) };
        assert!(dom_count >= 1, "Domain(dom_worker) must observe dom_worker events");
        let mut found_dom_usdt = false;
        for i in 0..(dom_count as usize) {
            let mut raw = [0u8; PROBE_EVENT_WIRE_SIZE];
            unsafe {
                copy_from_user_in_cr3(worker_cr3, BUF_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut raw)
                    .unwrap();
            }
            let evt = ProbeEvent::decode_bytes(&raw).expect("valid ProbeEvent wire");
            assert_eq!(evt.domain, dom_worker.0, "Domain TRACE_DRAIN leaked foreign domain!");
            if evt.probe_id == probe_id::USDT_USER && evt.arg0 == 0x7001 {
                found_dom_usdt = true;
            }
        }
        assert!(found_dom_usdt, "Domain(dom_worker) must see worker's 0x7001 USDT probe");

        // 2f. Tracer (System scope) drains via TRACE_DRAIN in tracer_cr3 and sees BOTH 0x7001 and 0x7002!
        unsafe { write_cr3_phys(tracer_cr3) };
        session.set_current(pid_tracer, e1);
        let mut f_drain_t = make_frame(
            OpSelector::CapInvoke,
            [
                tracer_trace_slot,
                cap_invoke::TRACE_DRAIN,
                BUF_VA,
                (32 * PROBE_EVENT_WIRE_SIZE) as u64,
                32,
                MISSED_VA,
            ],
        );
        session.dispatch_syscall(&mut f_drain_t);
        assert_eq!(f_drain_t.ret_status, SyscallStatus::Ok as u64);
        let (t_count, _) = cap_invoke::unpack_trace_drain_rax(f_drain_t.ret_val);
        unsafe { write_cr3_phys(boot_cr3) };

        let mut saw_w = false;
        let mut saw_t = false;
        for i in 0..(t_count as usize) {
            let mut raw = [0u8; PROBE_EVENT_WIRE_SIZE];
            unsafe {
                copy_from_user_in_cr3(tracer_cr3, BUF_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut raw)
                    .unwrap();
            }
            let evt = ProbeEvent::decode_bytes(&raw).expect("valid ProbeEvent wire");
            if evt.probe_id == probe_id::USDT_USER && evt.arg0 == 0x7001 {
                saw_w = true;
            }
            if evt.probe_id == probe_id::USDT_USER && evt.arg0 == 0x7002 {
                saw_t = true;
            }
        }
        assert!(saw_w && saw_t, "System tracer must see both worker and tracer USDT probes");

        // 2g. Revoke tracer's Trace capability via RebindCapabilities, emit events during the
        //     revoked window, re-mint a fresh System TraceCap, and verify ZERO revoked-window
        //     events leak (`[MF-2]`)!
        let rebind_count = session
            .coord_mut()
            .runtime_mut()
            .rebind_capabilities(pid_tracer, e1, &[])
            .unwrap();
        assert_eq!(rebind_count, 0);
        htrace::reset_process_cursors(pid_tracer);

        session.set_current(pid_tracer, e1);
        let mut f_revoked = make_frame(
            OpSelector::CapInvoke,
            [
                tracer_trace_slot,
                cap_invoke::TRACE_CONFIGURE,
                0,
                0,
                0,
                0,
            ],
        );
        session.dispatch_syscall(&mut f_revoked);
        assert_eq!(f_revoked.ret_status, SyscallStatus::InvalidCapability as u64);

        // Emit a secret event during the revoked window!
        session.set_current(pid_worker, e1);
        let mut f_secret_window = make_frame(OpSelector::Trace, [0x7099, 2, 0xDEAD, 0, 0, 0]);
        session.dispatch_syscall(&mut f_secret_window);
        assert_eq!(f_secret_window.ret_status, SyscallStatus::Ok as u64);

        // Re-mint System TraceCap into pid_tracer: cursor MUST be seeded at grant time, so
        // 0x7099 from the revoked window MUST NOT be visible!
        session.set_current(pid_core, e1);
        let mut f_remint = make_frame(
            OpSelector::CapInvoke,
            [
                core_slot.0 as u64,
                cap_invoke::MINT_TRACE_CAP,
                pid_tracer.0,
                e1.0,
                TraceScope::System.to_subject(),
                TraceClass::ALL.bits() as u64,
            ],
        );
        session.dispatch_syscall(&mut f_remint);
        assert_eq!(f_remint.ret_status, SyscallStatus::Ok as u64);
        let reminted_slot = f_remint.ret_val;

        unsafe { write_cr3_phys(tracer_cr3) };
        session.set_current(pid_tracer, e1);
        let mut f_drain_remint = make_frame(
            OpSelector::CapInvoke,
            [
                reminted_slot,
                cap_invoke::TRACE_DRAIN,
                BUF_VA,
                (16 * PROBE_EVENT_WIRE_SIZE) as u64,
                16,
                MISSED_VA,
            ],
        );
        session.dispatch_syscall(&mut f_drain_remint);
        assert_eq!(f_drain_remint.ret_status, SyscallStatus::Ok as u64);
        let (remint_count, _) = cap_invoke::unpack_trace_drain_rax(f_drain_remint.ret_val);
        unsafe { write_cr3_phys(boot_cr3) };
        for i in 0..(remint_count as usize) {
            let mut raw = [0u8; PROBE_EVENT_WIRE_SIZE];
            unsafe {
                copy_from_user_in_cr3(tracer_cr3, BUF_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut raw)
                    .unwrap();
            }
            let evt = ProbeEvent::decode_bytes(&raw).expect("valid ProbeEvent wire");
            assert_ne!(
                evt.arg0, 0x7099,
                "re-minted TraceCap must never observe events from the revoked window"
            );
        }

        // 2h. `[MF-3]` Fail-closed TRACE_DRAIN when cursor is missing + CONSUMER_CURSORS exhaustion
        //     must return CapacityExceeded cleanly without mutating CSpace!
        let unreg_slot = {
            let (k_auth, cspace) = session
                .coord_mut()
                .runtime_mut()
                .authority_and_cspace_mut(pid_tracer, e1)
                .unwrap();
            let raw_cap = k_auth.mint_trace(TraceScope::System, e1, TraceClass::READ_RING);
            cspace
                .insert(CSpaceEntry::trace_with_epoch(raw_cap, e1))
                .unwrap()
        };
        unsafe { write_cr3_phys(tracer_cr3) };
        session.set_current(pid_tracer, e1);
        let mut f_unreg_drain = make_frame(
            OpSelector::CapInvoke,
            [
                unreg_slot.0 as u64,
                cap_invoke::TRACE_DRAIN,
                BUF_VA,
                (4 * PROBE_EVENT_WIRE_SIZE) as u64,
                4,
                0,
            ],
        );
        session.dispatch_syscall(&mut f_unreg_drain);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(
            f_unreg_drain.ret_status,
            SyscallStatus::InvalidCapability as u64,
            "TRACE_DRAIN must fail closed when no registered cursor exists"
        );

        // Exhaust CONSUMER_CURSORS and confirm MINT_TRACE_CAP rolls back CSpace cleanly!
        let dummy_pid = ProcessId(9999);
        let mut filled = 0u32;
        while htrace::register_consumer_cursor(dummy_pid, Epoch(1), CapSlot(filled)).is_ok() {
            filled += 1;
        }
        let cspace_len_before = session
            .coord()
            .runtime()
            .cspace(pid_tracer, e1)
            .unwrap()
            .len();
        session.set_current(pid_core, e1);
        let mut f_full = make_frame(
            OpSelector::CapInvoke,
            [
                core_slot.0 as u64,
                cap_invoke::MINT_TRACE_CAP,
                pid_tracer.0,
                e1.0,
                TraceScope::System.to_subject(),
                TraceClass::READ_RING.bits() as u64,
            ],
        );
        session.dispatch_syscall(&mut f_full);
        assert_eq!(f_full.ret_status, SyscallStatus::CapacityExceeded as u64);
        assert_eq!(
            session
                .coord()
                .runtime()
                .cspace(pid_tracer, e1)
                .unwrap()
                .len(),
            cspace_len_before,
            "MINT_TRACE_CAP must roll back CSpace::insert on CONSUMER_CURSORS exhaustion"
        );
        htrace::reset_process_cursors(dummy_pid);

        // 2i. `[MF-2]` PID reuse after destroy cannot read destroyed victim's residual ring events!
        //     Emit secret victim USDT 0x70EE under (pid_worker, e1), destroy pid_worker, respawn
        //     pid_worker at e2, mint Process(pid_worker), and verify 0x70EE is NEVER visible!
        session.set_current(pid_worker, e1);
        let mut f_victim_usdt = make_frame(OpSelector::Trace, [0x70EE, 2, 0xCAFE, 0, 0, 0]);
        session.dispatch_syscall(&mut f_victim_usdt);
        assert_eq!(f_victim_usdt.ret_status, SyscallStatus::Ok as u64);

        let next_worker_ep = session
            .destroy_process_and_clear(pid_worker, e1)
            .expect("destroy victim worker");
        assert_eq!(next_worker_ep, e2);
    }

    // Respawn pid_worker under Epoch(2) and verify PID reuse + FAULT_RING3 domain + StaleEpoch.
    let worker_e2_cr3 = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut manifest,
        &mut *staging,
        &WorkerSpec {
            pid: pid_worker,
            epoch: e2,
            domain: dom_worker,
            ep: ep_worker,
            priority: Priority::DEFAULT,
            image: &nop_img,
            rw_pages: &[BUF_VA],
            create_ep: false,
        },
    );
    {
        let mut session = LiveKernelSession::new(
            &mut coord,
            &mut mapper,
            phys_alloc,
            None,
            &mut bulk,
        );
        session.set_current(pid_core, e1);
        let mut f_mint_reused = make_frame(
            OpSelector::CapInvoke,
            [
                core_slot.0 as u64,
                cap_invoke::MINT_TRACE_CAP,
                pid_worker.0,
                e2.0,
                TraceScope::Process(pid_worker).to_subject(),
                TraceClass::READ_RING.bits() as u64,
            ],
        );
        session.dispatch_syscall(&mut f_mint_reused);
        assert_eq!(f_mint_reused.ret_status, SyscallStatus::Ok as u64);
        let reused_slot = f_mint_reused.ret_val;

        unsafe { write_cr3_phys(worker_e2_cr3) };
        session.set_current(pid_worker, e2);
        let mut f_drain_reused = make_frame(
            OpSelector::CapInvoke,
            [
                reused_slot,
                cap_invoke::TRACE_DRAIN,
                BUF_VA,
                (16 * PROBE_EVENT_WIRE_SIZE) as u64,
                16,
                MISSED_VA,
            ],
        );
        session.dispatch_syscall(&mut f_drain_reused);
        assert_eq!(f_drain_reused.ret_status, SyscallStatus::Ok as u64);
        let (reused_count, _) = cap_invoke::unpack_trace_drain_rax(f_drain_reused.ret_val);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(
            reused_count, 0,
            "reused PID at Epoch(2) must observe ZERO residual events from destroyed Epoch(1) victim"
        );

        // 2j. `[MF-1]` Ring-3 hardware fault stamps `ctx.domain` on `FAULT_RING3` (never DomainId(0))!
        let fault_cursor_before = htrace::snapshot_write_seqs();
        let fault_rec = unsafe {
            run_ring3_until_fault(
                pid_worker,
                e2,
                dom_worker,
                worker_e2_cr3,
                boot_cr3,
                CODE_VA,
                BUF_VA + 2048,
            )
        }
        .expect("nop_img ud2 must fault");
        assert_eq!(fault_rec.notification.pid, pid_worker);
        let mut fault_cur = fault_cursor_before;
        let mut fault_buf = [ProbeEvent::default(); 8];
        let st_fault = htrace::drain_with_cursors(
            &mut fault_cur,
            TraceScope::Domain(dom_worker),
            &mut fault_buf,
        );
        assert!(
            fault_buf[..st_fault.read]
                .iter()
                .any(|e| e.probe_id == probe_id::FAULT_RING3
                    && e.pid == pid_worker.0
                    && e.domain == dom_worker.0),
            "FAULT_RING3 must carry ArmedExecContext.domain ({})",
            dom_worker.0
        );

        // Install a stale-epoch Trace cap (Epoch(2) token inside Epoch(1) process)
        // and verify syscall strictly returns SyscallStatus::StaleEpoch!
        let stale_slot = {
            let (k_auth, cspace) = session
                .coord_mut()
                .runtime_mut()
                .authority_and_cspace_mut(pid_tracer, e1)
                .unwrap();
            let stale_cap = k_auth.mint_trace(TraceScope::System, e2, TraceClass::ALL);
            cspace
                .insert(CSpaceEntry::trace_with_epoch(stale_cap, e2))
                .unwrap()
        };
        session.set_current(pid_tracer, e1);
        let mut f_stale = make_frame(
            OpSelector::CapInvoke,
            [
                stale_slot.0 as u64,
                cap_invoke::TRACE_CONFIGURE,
                0,
                0,
                0,
                0,
            ],
        );
        session.dispatch_syscall(&mut f_stale);
        assert_eq!(f_stale.ret_status, SyscallStatus::StaleEpoch as u64);
    }

    // 3. Cleanup, restore disabled mask, verify CR4/W^X intact and 0 leaked frames!
    htrace::set_enabled_mask(ProbeProvider::NONE);
    coord.destroy_process(pid_core, e1, &mut mapper, phys_alloc).unwrap();
    coord.destroy_process(pid_worker, e2, &mut mapper, phys_alloc).unwrap();
    coord.destroy_process(pid_tracer, e1, &mut mapper, phys_alloc).unwrap();
    assert_eq!(htrace::registered_cursor_count(), 0);
    let _ = coord.close_endpoint(ep_core).unwrap();
    let _ = coord.close_endpoint(ep_worker).unwrap();
    let _ = coord.close_endpoint(ep_tracer).unwrap();
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(bulk.active_count(), 0);
    assert_eq!(bulk.held_frame_count(), 0);

    // Hardware CR4 security bits & kernel .text strict RX W^X must be untouched!
    assert_eq!(
        security::read_cr4_raw(),
        cr4_before,
        "CR4 security hardening bits must remain intact"
    );
    let (_, text_flags) = lookup_kernel_pte(kernel_text_start_va()).expect(".text mapped");
    assert!(
        text_flags.contains(PageTableFlags::PRESENT)
            && !text_flags.contains(
                PageTableFlags::WRITABLE
                    | PageTableFlags::NO_EXECUTE
                    | PageTableFlags::USER_ACCESSIBLE
            ),
        "kernel .text must remain strict RX (W^X intact, zero runtime patching)"
    );
    let (_, ro_flags) = lookup_kernel_pte(kernel_rodata_start_va()).expect(".rodata mapped");
    assert!(
        !ro_flags.contains(PageTableFlags::WRITABLE)
            && !ro_flags.contains(PageTableFlags::USER_ACCESSIBLE),
        "kernel .rodata must remain strict RO"
    );

    assert_eq!(
        phys_alloc.free_frame_count(),
        free_before,
        "HTrace capability/revocation test must leak zero physical frames"
    );

    serial_println!(
        "[ok] (cross-kind forged=denied, proc-scope configure=denied, USDT+drain+rebind+stale=verified, W^X+CR4 intact, 0 leaks)"
    );
}
