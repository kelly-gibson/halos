//! Bare-metal Xen PVH kernel test suite (`cargo +nightly kernel-test`) for HALOS v0.6.0 (`v0.6-M1`).
//!
//! Covers all foundational hardware isolation, SMP, preemption, BLAKE3 recovery,
//! Tier-B IPC, Ed25519 signed-bundle, chaos soak, HTrace SMP/capability revocation,
//! plus all 3 mandatory `v0.6-M1` bare-metal exit gates:
//! 1. `x86_v06_m1_text_reloc_wx_and_pt_tls_rejection` (`NO-TEXT-RELOC-EVER`, `RelRo`, `Protection::None`, `PT_TLS`)
//! 2. `x86_v06_m1_domain_policy_berth_ceiling_and_lease_auto_revoke` (`DomainTable`, `BERTH_ZERO_PRIVILEGE`, `LeaseUntilReply`, `revoke_subtree`)
//! 3. `x86_v06_m1_dynamic_ram_and_unbounded_pt_chains` (`> 256 MiB` RAM, `> 64` PT frames in `OwnedFrameChain`, `0` leaks)

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use halos_abi::privileged::{
    ImageParsed, KernelCommand, ManifestBuf, ProgramAbi, RebindCapabilitiesCmd, Relocation,
    RelocationKind, Segment, SegmentPerms, TlsTemplate,
};
use halos_abi::syscall::cap_invoke;
use halos_abi::wire::{WireCodec, WireReader, WireWriter};
use halos_abi::{
    BUNDLE_ENTRY_SIZE, BUNDLE_HASH_DOMAIN, BUNDLE_HEADER_SIZE, BUNDLE_MAGIC, BUNDLE_VERSION,
    BundleEntry, BundleHeader, BundleKind, CAP_TRANSFER_WIRE_SIZE, CapClass, CapGrantSpec, CapSlot,
    CapTransfer, CapTransferMode, DomainId, DomainPolicy, EndpointId, EpRights, Epoch, ExecModel,
    FRAME_SIZE, FaultKind, FaultNotification, FrameHeader, FrameRef, HALOS_ELF_OSABI,
    HALOS_NOTE_NAME, HALOS_NOTE_TYPE_ABI, IoClass, KernelEvent, LifecycleState, OpSelector, PciBdf,
    ProcessId, Protection, RECV_META_WIRE_SIZE, RecvFlags, RecvMeta, RecvMode, RegionId,
    ResourceBudget, ResumeContext, RightsAttenuation, SlotMutation, SlotOp, SyscallStatus,
    TraceClass, TraceLevel, TraceRecord, TraceScope, USER_SPACE_VA_LIMIT, VirtAddr, encode_name,
    write_entry, write_header,
};
use halos_berth::{HALOS_NOTE_ABI_TAG_NATIVE, parse_elf64};
use halos_cap::{
    CSpace, CSpaceSlotEntry, CapError, DomainHandle, DomainTable, EndpointTag, KernelCap,
    TableMinter,
};
use halos_ipc::{
    CommitConstructedSpec, CreateProcessShellSpec, KernelRuntime, Priority, ProcessSnapshot,
    ProcessState, RecvOutcome,
};
use halos_kmem::{FrameAllocator, FrameMeta, FrameState, OwnedPhysFrame};
use halos_mem::{
    ConstructRequest, ConstructServices, DEFAULT_SYNTH_VA_BASE, MemError, PageMapper,
    ProcessMemoryTable, Region, SoftwarePageMapper, SoftwareRoot, construct_address_space,
    encode_frame_header_bytes, read_frame_header, read_virt_bytes,
};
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
use crate::arch::entropy::{EntropySource, boot_entropy_seed, try_seed_boot_entropy};
use crate::arch::idt::{self, HardwareFaultRecord};
use crate::arch::paging::{
    KERNEL_VMA_BASE, PHYS_MAP_BASE, X86PageMapper, X86PageTableRoot, active_cr3_phys,
    alloc_guarded_kernel_stack, boot_cr3_phys, boot_stack_bottom_va, boot_stack_guard_va,
    direct_map_limit, is_pml4_entry_present, kernel_data_start_va, kernel_rodata_start_va,
    kernel_text_start_va, lookup_kernel_pte, phys_frame_allocator, pml4_entry_flags,
};
use crate::arch::syscall::{
    SyscallFrame, attach_live_session, latest_trace_record, run_ring3_until_fault, syscall_count,
};
use crate::arch::uaccess::{
    UaccessError, copy_from_user_in_cr3, copy_to_user_in_cr3, validate_non_mmio_region,
};
use crate::boot::boot_info::BootInfo;
use crate::boot::modules::{BootModuleError, BootModuleRegistry, verify_bundle_blake3};
use crate::boot::pvh_info::HVM_MEMMAP_TYPE_RAM;
use crate::kernel::ipc_bridge::SyscallSessionOps;
use crate::kernel::{
    BulkTransferPool, CoreRecoveryContext, CoreRecoveryError, KernelCoordinator,
    LiveKernelSession, MeasuredCoreImage, ResolvedGrantTable, recover_sentinel_core,
};
use crate::{PVH_START_INFO_PHYS, pvh_boot_info, serial_print, serial_println};

const fn pid(n: u64) -> ProcessId {
    match ProcessId::new(n) {
        Some(v) => v,
        None => panic!("ProcessId must be non-zero"),
    }
}

const fn dom(n: u64) -> DomainId {
    match DomainId::new(n) {
        Some(v) => v,
        None => panic!("DomainId must be non-zero"),
    }
}

const fn ep(n: u64) -> EndpointId {
    match EndpointId::new(n) {
        Some(v) => v,
        None => panic!("EndpointId must be non-zero"),
    }
}

const fn epc(n: u64) -> Epoch {
    match Epoch::new(n) {
        Some(v) => v,
        None => panic!("Epoch must be non-zero"),
    }
}

const CODE_VA: u64 = 0x0040_0000;
const DATA_VA: u64 = 0x0040_2000;
const STACK_VA: u64 = 0x0041_0000;
const STACK_TOP: u64 = STACK_VA + 4080;

const DEFAULT_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 4096,
    stack_bytes: 0,
    max_regions: 8,
    poll_quota_tsc: 0,
};

const EMPTY_MANIFEST: ManifestBuf = ManifestBuf::new(
    pid(1),
    Epoch::INITIAL,
    ProgramAbi::HalosNative {
        root_frame_size: 64,
        initial_state: 0,
    },
    0,
);

/// Populate `out` in place with one `ReadExecute` code segment at `code_va` and optional zeroed `ReadWrite` pages.
fn fill_native_manifest(
    out: &mut ManifestBuf,
    target_pid: ProcessId,
    epoch: Epoch,
    code_va: u64,
    code_len: u64,
    rw_pages: &[u64],
) {
    *out = ManifestBuf::new(
        target_pid,
        epoch,
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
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

fn ensure_domain<const MAX_PROCS: usize>(
    coord: &mut KernelCoordinator<MAX_PROCS>,
    domain: DomainId,
    policy: DomainPolicy,
) -> DomainHandle {
    if let Some(h) = coord.domains().lookup_by_id(domain) {
        return h;
    }
    coord.create_root_domain(domain, policy).unwrap()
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
    phys_alloc: &'static FrameAllocator,
    manifest: &mut ManifestBuf,
    spec: &WorkerSpec<'_>,
) -> u64 {
    let dom_handle = ensure_domain(coord, spec.domain, DomainPolicy::SENTINEL_CORE_ROOT);
    if spec.create_ep {
        coord
            .create_endpoint(spec.ep, dom_handle, spec.epoch)
            .unwrap();
    }
    coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: spec.pid,
                epoch: spec.epoch,
                domain: dom_handle,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            mapper,
            phys_alloc,
        )
        .unwrap();
    fill_native_manifest(
        manifest,
        spec.pid,
        spec.epoch,
        CODE_VA,
        spec.image.len() as u64,
        spec.rw_pages,
    );
    let mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: spec.ep,
            rights: EpRights::SendRecv,
        }),
    }];
    let resolved = ResolvedGrantTable::prepare(
        coord.runtime(),
        None,
        dom_handle,
        dom_handle,
        None,
        &mutations,
    )
    .unwrap();
    let req = ConstructRequest {
        pid: spec.pid,
        epoch: spec.epoch,
        target_domain: dom_handle,
        grant_domain: dom_handle,
        manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: spec.image,
        install_mutations: &mutations,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    coord
        .construct_process(
            &req,
            None,
            (mapper, phys_alloc),
            |s, r| resolved.resolve(s, r),
        )
        .unwrap();
    coord
        .activate_process(spec.pid, spec.epoch, spec.ep, spec.priority)
        .unwrap();
    coord
        .memory()
        .get(spec.pid, spec.epoch)
        .unwrap()
        .space
        .root
        .pml4_phys()
}

fn destroy_coord_proc<const MAX_PROCS: usize>(
    coord: &mut KernelCoordinator<MAX_PROCS>,
    target_pid: ProcessId,
    epoch: Epoch,
    mapper: &mut X86PageMapper,
    phys_alloc: &'static FrameAllocator,
) -> Epoch {
    coord
        .destroy_process(target_pid, epoch, mapper, phys_alloc)
        .unwrap()
}

/// Test-only no-op `CapReclaimer` strictly for isolated standalone `KernelRuntime`
/// and `ProcessMemoryTable` unit tests without a `KernelCoordinator` (`MF-2`).
struct TestNoopReclaimer;

impl halos_cap::CapReclaimer for TestNoopReclaimer {
    fn reclaim_device_io(&mut self, _bdf: PciBdf, _iommu_domain: DomainId, _rights: IoClass) {}
    fn reclaim_io_queue(&mut self, _bdf: PciBdf, _queue_index: u16, _max_descriptors: u16) {}
    fn reclaim_trace_session(
        &mut self,
        handle: halos_cap::TraceSessionHandle,
        _scope: TraceScope,
        _owner_domain: DomainId,
        _ring_pages_per_cpu: u16,
        _exclude_owner_domain: bool,
        _rights: TraceClass,
    ) {
        crate::kernel::htrace::destroy_session(handle);
    }
    fn reclaim_vfs_mount(
        &mut self,
        _handle: halos_cap::VfsMountHandle,
        _volume_id: halos_abi::VolumeId,
        _volume_epoch: Epoch,
        _rights: halos_abi::MountRights,
    ) {
    }
    fn reclaim_shutdown(&mut self) {}
    fn clone_vfs_mount(
        &mut self,
        _handle: halos_cap::VfsMountHandle,
        _volume_id: halos_abi::VolumeId,
        _volume_epoch: Epoch,
        _new_rights: halos_abi::MountRights,
    ) -> Result<halos_cap::OwnedVfsMount, CapError> {
        Err(CapError::InvalidGrantSpec)
    }
}

fn run_r3_fault(target_pid: ProcessId, epoch: Epoch, user_cr3: u64, msg: &str) -> HardwareFaultRecord {
    unsafe {
        run_ring3_until_fault(
            target_pid,
            epoch,
            dom(target_pid.get()),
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
    entries: &mut [(usize, Option<OwnedPhysFrame>)],
) {
    for (va, frame_opt) in entries.iter_mut() {
        let frame = frame_opt.take().expect("owned frame present");
        let unmapped = mapper.unmap_page(root, VirtAddr(*va)).unwrap().unwrap();
        assert_eq!(unmapped, frame.id());
        phys_alloc.free_frame(frame, FrameState::UserRam);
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

struct SyscallExpect {
    sel: u64,
    args: [u64; 6],
    expect_rax: u64,
    expect_rdx: u64,
}

struct R3Asm {
    buf: [u8; 1024],
    len: usize,
}

impl R3Asm {
    const fn new() -> Self {
        Self {
            buf: [0u8; 1024],
            len: 0,
        }
    }

    fn emit(&mut self, bytes: &[u8]) {
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    fn mov_imm64(&mut self, rex: u8, op: u8, val: u64) {
        self.emit(&[rex, op]);
        self.emit(&val.to_le_bytes());
    }

    /// Emit `SYSCALL` with `(rax, rdi, rsi, rdx, r10, r8, r9)` and trap via `cli` (`#GP`)
    /// if `(RAX, RDX) != (expect_rax, expect_rdx)`.
    fn emit_syscall_expect(&mut self, call: SyscallExpect) {
        self.mov_imm64(0x48, 0xB8, call.sel); // movabs rax, sel
        self.mov_imm64(0x48, 0xBF, call.args[0]); // movabs rdi, arg0
        self.mov_imm64(0x48, 0xBE, call.args[1]); // movabs rsi, arg1
        self.mov_imm64(0x48, 0xBA, call.args[2]); // movabs rdx, arg2
        self.mov_imm64(0x49, 0xBA, call.args[3]); // movabs r10, arg3
        self.mov_imm64(0x49, 0xB8, call.args[4]); // movabs r8,  arg4
        self.mov_imm64(0x49, 0xB9, call.args[5]); // movabs r9,  arg5
        self.emit(&[0x0F, 0x05]); // syscall
        self.mov_imm64(0x48, 0xBB, call.expect_rax); // movabs rbx, expect_rax
        self.emit(&[0x48, 0x39, 0xD8]); // cmp rax, rbx
        self.emit(&[0x74, 0x01, 0xFA]); // je +1; cli (#GP mismatch)
        self.mov_imm64(0x48, 0xBB, call.expect_rdx); // movabs rbx, expect_rdx
        self.emit(&[0x48, 0x39, 0xDA]); // cmp rdx, rbx
        self.emit(&[0x74, 0x01, 0xFA]); // je +1; cli (#GP mismatch)
    }

    fn emit_ud2(&mut self) {
        self.emit(&[0x0F, 0x0B]);
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

#[inline]
fn make_frame(sel: OpSelector, args: [u64; 6]) -> SyscallFrame {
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
    let ram_regions = entries
        .iter()
        .filter(|e| e.entry_type == HVM_MEMMAP_TYPE_RAM)
        .count();
    assert!(ram_regions > 0);
    let boot = BootInfo::from_pvh(&info, PVH_START_INFO_PHYS.load(Ordering::Acquire));
    assert!(boot.total_usable_ram >= 64 * 1024 * 1024);
    serial_println!(
        "[ok] ({} RAM regions, {} MiB)",
        ram_regions,
        boot.total_usable_ram / (1024 * 1024)
    );
}

#[test_case]
fn halos_kmem_frame_allocator_in_pvh_guest() {
    serial_print!("halos_kmem_frame_allocator_in_pvh_guest... ");
    static BITMAP: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
    static META: [FrameMeta; 100] = [const { FrameMeta::new(FrameState::Free) }; 100];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    let alloc = FrameAllocator::new(&BITMAP, &META, 100, &HINTS);
    let f0 = alloc.alloc_frame_from(0, FrameState::UserRam).expect("frame 0");
    let f1 = alloc.alloc_frame_from(0, FrameState::UserRam).expect("frame 1");
    assert_ne!(f0.id(), f1.id());
    let f0_id = f0.id();
    alloc.free_frame(f0, FrameState::UserRam);
    let reused = alloc.alloc_frame_from(0, FrameState::UserRam).expect("reused frame");
    assert_eq!(reused.id(), f0_id);
    alloc.free_frame(reused, FrameState::UserRam);
    alloc.free_frame(f1, FrameState::UserRam);
    assert_eq!(alloc.free_frame_count(), 100);
    serial_println!("[ok]");
}

#[test_case]
fn halos_v060_end_to_end_pvh_lifecycle() {
    serial_print!("halos_v060_end_to_end_pvh_lifecycle... ");

    static ELF_IMG: Mutex<[u8; 0x1040]> = Mutex::new([0u8; 0x1040]);
    static WIRE_BUF: Mutex<[u8; 4096]> = Mutex::new([0u8; 4096]);
    static CORE_CTRL: Mutex<CoreController> =
        Mutex::new(CoreController::new(CorePolicyBounds::v0_6_default()));
    static MAPPER: Mutex<SoftwarePageMapper<16, 32>> = Mutex::new(SoftwarePageMapper::new());
    static MEM_TABLE: Mutex<ProcessMemoryTable<SoftwareRoot<32>, 4>> =
        Mutex::new(ProcessMemoryTable::new());
    static IPC_RT: Mutex<KernelRuntime> = Mutex::new(KernelRuntime::new());
    static VALIDATED_MANIFEST: Mutex<Option<ManifestBuf>> = Mutex::new(None);
    static BITMAP: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; 16] = [const { FrameMeta::new(FrameState::Free) }; 16];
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

    let frame_alloc = FrameAllocator::new(&BITMAP, &META, 16, &HINTS);
    let initial_free = frame_alloc.free_frame_count();
    let domain = dom(1);
    let entry_ep = ep(10);

    #[inline(never)]
    fn parse_and_validate_in_berth(
        ctrl: &mut CoreController,
        target_pid: ProcessId,
        epoch: Epoch,
        img: &[u8],
        wire: &mut [u8; 4096],
        out: &mut Option<ManifestBuf>,
    ) {
        let wire_len = {
            let parsed = parse_elf64(target_pid, epoch, img)
                .expect("Berth must parse valid HalosNative ELF64");
            assert_eq!(
                parsed.abi,
                ProgramAbi::HalosNative {
                    root_frame_size: 64,
                    initial_state: 0,
                }
            );
            let mut w = WireWriter::new(wire);
            parsed.encode(&mut w).unwrap();
            w.written().len()
        };
        let parsed_evt = {
            let manifest = ManifestBuf::decode(&mut WireReader::new(&wire[..wire_len])).unwrap();
            assert_eq!(manifest.entry_point, CODE_VA);
            ImageParsed {
                pid: target_pid,
                epoch,
                manifest,
            }
        };
        {
            let cmd = ctrl
                .on_berth_image_parsed(&parsed_evt, CapSlot(3), &[])
                .unwrap();
            assert!(matches!(cmd, KernelCommand::ConstructAddressSpace(_)));
        }
        *out = Some(parsed_evt.manifest);
    }

    #[inline(never)]
    fn start_and_dispatch_parse(
        ctrl: &mut CoreController,
        domain: DomainId,
        entry_ep: EndpointId,
    ) -> (ProcessId, Epoch) {
        ctrl.topology_mut().create_domain(domain, false).unwrap();
        let (target_pid, epoch, create_cmd) = ctrl
            .begin_start_program(domain, DEFAULT_BUDGET, Some(entry_ep), 32, &[])
            .unwrap();
        assert!(matches!(create_cmd, KernelCommand::CreateProcess(_)));
        let _ = ctrl.dispatch_parse_image(target_pid, epoch, CapSlot(3)).unwrap();
        (target_pid, epoch)
    }

    let mut ctrl = CORE_CTRL.lock();
    let (target_pid, epoch) = start_and_dispatch_parse(&mut ctrl, domain, entry_ep);

    let mut manifest_slot = VALIDATED_MANIFEST.lock();
    {
        let mut wire = WIRE_BUF.lock();
        parse_and_validate_in_berth(&mut ctrl, target_pid, epoch, &*img, &mut wire, &mut manifest_slot);
    }
    let validated_manifest = manifest_slot.as_ref().unwrap();

    let mut mapper = MAPPER.lock();
    let mut mem_table = MEM_TABLE.lock();
    let mut rt = IPC_RT.lock();
    let dom_h = rt
        .create_root_domain(domain, DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let ep_h = rt.create_endpoint(entry_ep, dom_h, epoch).unwrap();
    let mut reclaimer = TestNoopReclaimer;
    rt.create_process_shell(
        CreateProcessShellSpec {
            pid: target_pid,
            epoch,
            domain: dom_h,
            caller: None,
            initial_mutations: &[],
        },
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut reclaimer,
    )
    .unwrap();

    let mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: entry_ep,
            rights: EpRights::SendRecv,
        }),
    }];
    let req = ConstructRequest {
        pid: target_pid,
        epoch,
        target_domain: dom_h,
        grant_domain: dom_h,
        manifest: validated_manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: &*img,
        install_mutations: &mutations,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };

    let resume = {
        let (domains, _, target_cspace, _) = rt.construct_borrow_mut((target_pid, epoch), None).unwrap();
        let mut services = ConstructServices {
            mapper: &mut *mapper,
            frame_alloc: &frame_alloc,
            domains,
            reclaimer: &mut reclaimer,
        };
        construct_address_space(
            &req,
            &mut *mem_table,
            &mut services,
            target_cspace,
            None,
            |spec, _| match spec {
                CapGrantSpec::MintEndpoint { endpoint, rights } if *endpoint == entry_ep => Ok(
                    CSpaceSlotEntry::new(
                        dom_h,
                        KernelCap::Endpoint {
                            ep: ep_h,
                            rights: *rights,
                        },
                    ),
                ),
                _ => Err(CapError::InvalidGrantSpec),
            },
        )
        .expect("atomic constructor must succeed")
    };
    assert_eq!(rt.cspace(target_pid, epoch).unwrap().len(), 2);
    let ResumeContext::Stackless { frame: frame_ref } = resume else {
        panic!("expected stackless");
    };
    let pm = mem_table.get(target_pid, epoch).expect("process memory committed");
    let (_, prot) = mapper
        .lookup(&pm.space.root, VirtAddr(CODE_VA as usize))
        .expect("RX code page mapped");
    assert_eq!(prot, Protection::ReadExecute);
    assert!(frame_alloc.free_frame_count() < initial_free);

    rt.commit_constructed(
        CommitConstructedSpec {
            pid: target_pid,
            epoch,
            exec: ExecModel::Stackless { frame: frame_ref },
            resume,
            caller: None,
            heap_region: None,
            mutations: &[],
        },
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut reclaimer,
    )
    .unwrap();
    let _ = ctrl.on_construct_committed(target_pid, epoch).unwrap();
    rt.activate_process(target_pid, epoch, entry_ep).unwrap();
    let (d_pid, d_epoch, _, is_state0) = rt.dispatch_next().expect("proactive state-0 poll");
    assert_eq!((d_pid, d_epoch, is_state0), (target_pid, epoch, true));
    ctrl.on_process_running(target_pid, epoch).unwrap();

    rt.report_fault(target_pid, epoch, FaultKind::PageFault, CODE_VA, 42, &mut reclaimer)
        .unwrap();
    assert_eq!(rt.processes().get(target_pid).unwrap().state, ProcessState::Faulted);
    let evt = rt.pop_kernel_event().expect("exact-once FaultNotification");
    assert!(rt.pop_kernel_event().is_none());
    let fact = ctrl.on_kernel_event(&evt).unwrap();
    assert!(matches!(
        fact,
        CoreFactEvent::ProcessFaulted {
            fault: FaultKind::PageFault,
            ..
        }
    ));
    assert_eq!(ctrl.topology().get_node(target_pid).unwrap().state, LifecycleState::Crashed);
    assert!(rt.verify_invariants().is_ok());
    assert!(ctrl.verify_invariants().is_ok());

    let next_epoch = mem_table
        .destroy_process(target_pid, epoch, &mut *mapper, &frame_alloc, rt.domains_mut())
        .unwrap();
    assert_eq!(next_epoch, epoch.checked_next().unwrap());
    assert_eq!(frame_alloc.free_frame_count(), initial_free);
    serial_println!("[ok] (Berth->Core->Constructor->IPC->Fault->Teardown)");
}

#[test_case]
fn halos_vfs_svc_in_pvh_guest() {
    serial_print!("halos_vfs_svc_in_pvh_guest... ");
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);

    static VOL: Mutex<DomainVolume<64, 16, 8, 4>> =
        Mutex::new(DomainVolume::new(RegionId(7), Epoch::INITIAL));
    static RECOVERED: Mutex<DomainVolume<64, 16, 8, 4>> =
        Mutex::new(DomainVolume::new(RegionId(7), Epoch::INITIAL));
    static WAL_BUF: Mutex<[u8; 2048]> = Mutex::new([0u8; 2048]);

    let mut payload = [0u8; 64];
    payload[..17].copy_from_slice(b"halos-pvh-payload");
    let mut tail_payload = [0u8; 64];
    tail_payload[..16].copy_from_slice(b"uncommitted-tail");

    let mut vol = VOL.lock();
    let mut wal_bytes = WAL_BUF.lock();
    let mut wal = WalLog::new(&mut *wal_bytes);

    vol.write_file(FileId(1), &payload).unwrap();
    wal.append_tx(
        RegionId(7),
        &[WalOp::WriteFile {
            file_id: FileId(1),
            data: payload,
        }],
    )
    .unwrap();
    let expected_root = vol.merkle_root();
    assert!(vol.scrub().is_clean());
    assert!(vol.verify_invariants().is_ok());

    wal.append_uncommitted_tx(
        RegionId(7),
        &[WalOp::WriteFile {
            file_id: FileId(2),
            data: tail_payload,
        }],
    )
    .unwrap();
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
    assert!(
        text_flags.contains(PageTableFlags::PRESENT)
            && !text_flags.contains(
                PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE | PageTableFlags::USER_ACCESSIBLE
            )
    );
    let (_, ro_flags) = lookup_kernel_pte(kernel_rodata_start_va()).expect(".rodata mapped");
    assert!(ro_flags.contains(PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE));
    assert!(!ro_flags.contains(PageTableFlags::WRITABLE) && !ro_flags.contains(PageTableFlags::USER_ACCESSIBLE));
    for va in [kernel_data_start_va(), boot_stack_bottom_va()] {
        let (_, f) = lookup_kernel_pte(va).expect("RW+NX kernel page mapped");
        assert!(f.contains(PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE));
        assert!(!f.contains(PageTableFlags::USER_ACCESSIBLE));
    }
    assert!(
        lookup_kernel_pte(boot_stack_guard_va()).is_none(),
        "_boot_stack_guard MUST be unmapped"
    );

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    assert!(free_before > 1024);

    static HW_MEM_TABLE: Mutex<ProcessMemoryTable<X86PageTableRoot, 4>> =
        Mutex::new(ProcessMemoryTable::new());
    static HW_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut domains = DomainTable::new();
    let dom_h = domains
        .create_root(dom(42), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let (target_pid, epoch) = (pid(42), Epoch::INITIAL);
    let mut manifest = HW_MANIFEST.lock();
    fill_native_manifest(&mut manifest, target_pid, epoch, CODE_VA, 16, &[]);

    let mut image = [0u8; 32];
    image[0..6].copy_from_slice(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]);

    let ep_minter = TableMinter::<EndpointTag>::new();
    let ep_handle = ep_minter.mint(9, Epoch::INITIAL);
    let mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: ep(9),
            rights: EpRights::SendRecv,
        }),
    }];
    let req = ConstructRequest {
        pid: target_pid,
        epoch,
        target_domain: dom_h,
        grant_domain: dom_h,
        manifest: &manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: &image,
        install_mutations: &mutations,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let mut table = HW_MEM_TABLE.lock();
    let mut cspace = CSpace::new();
    let mut reclaimer = TestNoopReclaimer;
    let resume = {
        let mut services = ConstructServices {
            mapper: &mut mapper,
            frame_alloc: phys_alloc,
            domains: &mut domains,
            reclaimer: &mut reclaimer,
        };
        construct_address_space(
            &req,
            &mut *table,
            &mut services,
            &mut cspace,
            None,
            |spec, _| match spec {
                CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                    dom_h,
                    KernelCap::Endpoint {
                        ep: ep_handle,
                        rights: *rights,
                    },
                )),
                _ => Err(CapError::InvalidGrantSpec),
            },
        )
        .expect("hardware X86PageMapper atomic constructor")
    };
    assert!(matches!(resume, ResumeContext::Stackless { .. }) && cspace.len() == 2);

    let pm = table.get(target_pid, epoch).expect("committed in HW table");
    let (code_frame_id, code_prot) = mapper
        .lookup(&pm.space.root, VirtAddr(CODE_VA as usize))
        .expect("RX code page");
    assert_eq!(code_prot, Protection::ReadExecute);
    assert!(pm.space.root.intermediate_frame_count() >= 3);

    {
        let mut probe_root = mapper.create_root().unwrap();
        assert_eq!(
            mapper.map_page(&mut probe_root, VirtAddr(0), code_frame_id, Protection::ReadOnly),
            Err(MemError::InvalidVirtualAddress(0))
        );
        assert_eq!(
            mapper.map_page(
                &mut probe_root,
                VirtAddr(USER_SPACE_VA_LIMIT),
                code_frame_id,
                Protection::ReadOnly,
            ),
            Err(MemError::InvalidVirtualAddress(USER_SPACE_VA_LIMIT as u64))
        );
        mapper.destroy_root(probe_root);
    }

    let mut sr_bytes = [0u8; halos_mem::START_RECORD_BYTES];
    read_virt_bytes(&mapper, &pm.space.root, pm.heap_range.start.0 as u64, &mut sr_bytes).unwrap();
    let sr = halos_mem::decode_start_record_bytes(&sr_bytes).unwrap();
    assert_eq!(sr.handle_count, 2);

    assert_eq!(
        table
            .destroy_process(target_pid, epoch, &mut mapper, phys_alloc, &mut domains)
            .unwrap(),
        epc(2)
    );
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (4K W^X kernel + guard unmapped + PML4[0] user 0x400000 + 0 leaks)");
}

#[test_case]
fn x86_ring3_syscall_and_ud_fault_to_notification() {
    serial_print!("x86_ring3_syscall_and_ud_fault_to_notification... ");

    static LIVE_IPC: Mutex<KernelRuntime> = Mutex::new(KernelRuntime::new());
    static LIVE_CORE: Mutex<CoreController> =
        Mutex::new(CoreController::new(CorePolicyBounds::v0_6_default()));

    fn forward_fault_to_runtime(note: FaultNotification) {
        let mut r = TestNoopReclaimer;
        let _ = LIVE_IPC.lock().report_fault(
            note.pid,
            note.epoch,
            note.fault,
            note.instruction_pointer,
            note.timestamp,
            &mut r,
        );
    }

    let phys_alloc = phys_frame_allocator().unwrap();
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut root = mapper.create_root().unwrap();

    let (code_va, stack_va) = (CODE_VA as usize, STACK_VA as usize);
    let code_frame = phys_alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
    let stack_frame = phys_alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
    mapper.zero_frame(code_frame.id()).unwrap();
    mapper.zero_frame(stack_frame.id()).unwrap();

    // Place canonical wire-encoded TraceRecord at STACK_VA + 0x100 for OpSelector::Trace (3).
    let trace_rec = TraceRecord::new(0xCAFE, TraceLevel::Info, 0, &[0x11, 0x22, 0x33, 0x44]);
    let mut trace_wire = [0u8; 64];
    let trace_len = trace_rec.encode_to_slice(&mut trace_wire).unwrap();
    mapper.write_frame(stack_frame.id(), 0x100, &trace_wire[..trace_len]).unwrap();

    let mut stub = R3Asm::new();
    // 1. OpSelector::Trace (3): RDI = wire_ptr, RSI = wire_len -> returns event_id (0xCAFE), Ok (0).
    stub.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::Trace as u64,
        args: [STACK_VA + 0x100, trace_len as u64, 0, 0, 0, 0],
        expect_rax: 0xCAFE,
        expect_rdx: SyscallStatus::Ok as u64,
    });
    // 2. Privileged ConstructAddressSpace (0x101) denied when unattached/no authority.
    stub.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::ConstructAddressSpace as u64,
        args: [0, 0, 0, 0, 0, 0],
        expect_rax: 0,
        expect_rdx: SyscallStatus::PermissionDenied as u64,
    });
    // 3. Privileged QueryProcessTable (0x106) denied.
    stub.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::QueryProcessTable as u64,
        args: [0, 0, 0, 0, 0, 0],
        expect_rax: 0,
        expect_rdx: SyscallStatus::PermissionDenied as u64,
    });
    let ud2_rip = (code_va + stub.len) as u64;
    stub.emit_ud2();

    mapper.write_frame(code_frame.id(), 0, stub.as_slice()).unwrap();
    mapper
        .map_page(&mut root, VirtAddr(code_va), code_frame.id(), Protection::ReadExecute)
        .unwrap();
    mapper
        .map_page(&mut root, VirtAddr(stack_va), stack_frame.id(), Protection::ReadWrite)
        .unwrap();

    let (domain, entry_ep) = (dom(2), ep(20));
    let (target_pid, epoch) = {
        let mut ctrl = LIVE_CORE.lock();
        ctrl.topology_mut().create_domain(domain, false).unwrap();
        let (p, e, _) = ctrl
            .begin_start_program(domain, DEFAULT_BUDGET, Some(entry_ep), 32, &[])
            .unwrap();
        ctrl.topology_mut()
            .transition_state(p, LifecycleState::Parsing)
            .unwrap();
        ctrl.topology_mut()
            .transition_state(p, LifecycleState::Validated)
            .unwrap();
        let _ = ctrl.on_construct_committed(p, e).unwrap();
        ctrl.on_process_running(p, e).unwrap();
        (p, e)
    };
    {
        let mut rt = LIVE_IPC.lock();
        let dom_h = rt
            .create_root_domain(domain, DomainPolicy::SENTINEL_CORE_ROOT)
            .unwrap();
        rt.create_endpoint(entry_ep, dom_h, epoch).unwrap();
        let mut r = TestNoopReclaimer;
        rt.create_process_shell(
            CreateProcessShellSpec {
                pid: target_pid,
                epoch,
                domain: dom_h,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut r,
        )
        .unwrap();
        let frame_ref = FrameRef {
            region: RegionId(1),
            offset: 0,
        };
        rt.commit_constructed(
            CommitConstructedSpec {
                pid: target_pid,
                epoch,
                exec: ExecModel::Stackless { frame: frame_ref },
                resume: ResumeContext::Stackless { frame: frame_ref },
                caller: None,
                heap_region: Some(RegionId(1)),
                mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut r,
        )
        .unwrap();
        rt.activate_process(target_pid, epoch, entry_ep).unwrap();
        let _ = rt.dispatch_next().unwrap();
    }

    let sc_before = syscall_count();
    idt::set_fault_sink(Some(forward_fault_to_runtime));
    let fault = run_r3_fault(target_pid, epoch, root.pml4_phys(), "Ring-3 ud2 must trigger #UD");
    idt::set_fault_sink(None);

    assert_eq!(syscall_count(), sc_before + 3);
    let rec = latest_trace_record().expect("TraceRecord emitted by Ring-3 SYSCALL");
    assert_eq!((rec.event_id, rec.args()), (0xCAFE, &[0x11, 0x22, 0x33, 0x44][..]));

    assert!(fault.from_ring3 && fault.notification.timestamp > 0);
    assert_eq!(fault.notification.fault, FaultKind::IllegalInstruction);
    assert_eq!(fault.notification.instruction_pointer, ud2_rip);

    let evt = {
        let mut rt = LIVE_IPC.lock();
        assert_eq!(rt.processes().get(target_pid).unwrap().state, ProcessState::Faulted);
        assert!(rt.verify_invariants().is_ok());
        rt.pop_kernel_event().expect("exact-once KernelEvent::Fault")
    };
    let fact = LIVE_CORE.lock().on_kernel_event(&evt).unwrap();
    assert!(matches!(
        fact,
        CoreFactEvent::ProcessFaulted {
            fault: FaultKind::IllegalInstruction,
            ..
        }
    ));
    assert_eq!(
        LIVE_CORE.lock().topology().get_node(target_pid).unwrap().state,
        LifecycleState::Crashed
    );

    // Subtest: Ring-3 divide-by-zero (`#DE`) -> FaultKind::IllegalInstruction.
    let (code_fid, _) = mapper.lookup(&root, VirtAddr(code_va)).unwrap();
    #[rustfmt::skip]
    let de_stub: [u8; 12] = [
        0x31, 0xD2,
        0x31, 0xC9,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x48, 0xF7, 0xF1,
    ];
    mapper.write_frame(code_fid, 0, &de_stub).unwrap();
    let de_fault = run_r3_fault(pid(99), Epoch::INITIAL, root.pml4_phys(), "Ring-3 div/0 must fire #DE");
    assert!(de_fault.from_ring3);
    assert_eq!(de_fault.notification.fault, FaultKind::IllegalInstruction);
    assert_eq!(de_fault.notification.instruction_pointer, CODE_VA + 9);

    // Subtest: Ring-3 non-canonical RSP isolates cleanly as `CapabilityViolation`.
    #[rustfmt::skip]
    let nc_stub: [u8; 18] = [
        0x48, 0xC7, 0xC4, 0xFF, 0xFF, 0xFF, 0xFF,
        0x48, 0xC7, 0xC0, 0x04, 0x00, 0x00, 0x00,
        0x0F, 0x05,
        0x0F, 0x0B,
    ];
    mapper.write_frame(code_fid, 0, &nc_stub).unwrap();
    {
        static NC_COORD: Mutex<KernelCoordinator<2>> = Mutex::new(KernelCoordinator::new());
        static NC_BULK: Mutex<BulkTransferPool> = Mutex::new(BulkTransferPool::new());
        let mut nc_coord = NC_COORD.lock();
        let mut nc_bulk = NC_BULK.lock();
        let mut nc_regs = SavedRegs::new_user(CODE_VA, STACK_TOP);
        let mut nc_fpu = FxSaveArea::new_clean();
        let mut session = LiveKernelSession::new(&mut nc_coord, &mut mapper, phys_alloc, None, &mut nc_bulk);
        session.set_current(pid(98), Epoch::INITIAL);
        let guard = unsafe { attach_live_session(&mut session) };
        let exit1 = unsafe {
            run_live_slice(pid(98), Epoch::INITIAL, dom(98), root.pml4_phys(), &mut nc_regs, &mut nc_fpu, 0)
        };
        assert!(matches!(exit1, LiveSliceExit::SyscallReschedule));
        assert_eq!(nc_regs.rsp, u64::MAX);
        assert_eq!(nc_regs.rip, CODE_VA + 16);
        let exit2 = unsafe {
            run_live_slice(pid(98), Epoch::INITIAL, dom(98), root.pml4_phys(), &mut nc_regs, &mut nc_fpu, 0)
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

    unmap_and_free(
        &mut mapper,
        &mut root,
        phys_alloc,
        &mut [(code_va, Some(code_frame)), (stack_va, Some(stack_frame))],
    );
    mapper.destroy_root(root);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (CPL=3 SYSCALL/SYSRETQ + #UD -> Crashed + #DE -> IllegalInstruction + non-canonical RSP -> CapabilityViolation)");
}

#[test_case]
fn x86_ring3_guard_page_wx_and_kernel_isolation_page_faults() {
    serial_print!("x86_ring3_guard_page_wx_and_kernel_isolation_page_faults... ");

    let phys_alloc = phys_frame_allocator().unwrap();
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut root = mapper.create_root().unwrap();

    let (code_va, guard_va, stack_va) = (CODE_VA as usize, 0x0040_F000usize, STACK_VA as usize);
    let code_frame = phys_alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
    let stack_frame = phys_alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
    let (code_fid, stack_fid) = (code_frame.id(), stack_frame.id());
    mapper.zero_frame(code_fid).unwrap();
    mapper.zero_frame(stack_fid).unwrap();
    mapper.map_page(&mut root, VirtAddr(code_va), code_fid, Protection::ReadExecute).unwrap();
    mapper.map_page(&mut root, VirtAddr(stack_va), stack_fid, Protection::ReadWrite).unwrap();

    let assert_pf = |f: HardwareFaultRecord, expected_cr2: u64, req: PageFaultErrorCode, forbid: PageFaultErrorCode| {
        assert!(f.from_ring3 && f.notification.fault == FaultKind::PageFault && f.cr2 == expected_cr2);
        let err = PageFaultErrorCode::from_bits_truncate(f.error_code);
        assert!(err.contains(req | PageFaultErrorCode::USER_MODE) && !err.intersects(forbid));
    };

    // Subtest A: Unmapped GUARD page write -> #PF (!PRESENT | WRITE | USER)
    let guard_addr = (guard_va + 8) as u64;
    mapper.write_frame(code_fid, 0, &stub_write_u64(guard_addr, 0x99)).unwrap();
    assert_pf(
        run_r3_fault(pid(100), epc(1), root.pml4_phys(), "GUARD #PF"),
        guard_addr,
        PageFaultErrorCode::CAUSED_BY_WRITE,
        PageFaultErrorCode::PROTECTION_VIOLATION,
    );

    // Subtest B: Write into ReadExecute code page -> hardware W^X #PF
    mapper.write_frame(code_fid, 0, &stub_write_u64(CODE_VA, 0x55)).unwrap();
    assert_pf(
        run_r3_fault(pid(100), epc(2), root.pml4_phys(), "W^X write #PF"),
        CODE_VA,
        PageFaultErrorCode::PROTECTION_VIOLATION | PageFaultErrorCode::CAUSED_BY_WRITE,
        PageFaultErrorCode::empty(),
    );

    // Subtest C: Jump into ReadWrite stack page -> hardware NX instruction-fetch #PF
    mapper.write_frame(stack_fid, 0, &[0x90, 0xC3]).unwrap();
    mapper.write_frame(code_fid, 0, &stub_jump_to(STACK_VA)).unwrap();
    let fc = run_r3_fault(pid(100), epc(3), root.pml4_phys(), "NX exec #PF");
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
        mapper.write_frame(code_fid, 0, &stub_read_u64(sup_addr)).unwrap();
        assert_pf(
            run_r3_fault(pid(100), epc(epoch_n), root.pml4_phys(), "supervisor isolation #PF"),
            sup_addr,
            PageFaultErrorCode::PROTECTION_VIOLATION,
            PageFaultErrorCode::empty(),
        );
    }

    unmap_and_free(
        &mut mapper,
        &mut root,
        phys_alloc,
        &mut [(code_va, Some(code_frame)), (stack_va, Some(stack_frame))],
    );
    mapper.destroy_root(root);

    // Subtest F: Dual-CR3 physical isolation at the exact same user VAs (`0x0040_0000`/`0x0040_2000`).
    let mut root_a = mapper.create_root().unwrap();
    let mut root_b = mapper.create_root().unwrap();
    assert_ne!(root_a.pml4_phys(), root_b.pml4_phys());

    let (shared_code_va, shared_data_va, shared_stack_va, b_only_va) =
        (CODE_VA as usize, DATA_VA as usize, STACK_VA as usize, 0x0042_0000usize);
    let [code_af, data_af, stack_af, code_bf, data_bf, stack_bf, extra_bf] =
        core::array::from_fn(|_| {
            let f = phys_alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
            mapper.zero_frame(f.id()).unwrap();
            f
        });
    let (code_a, data_a, stack_a) = (code_af.id(), data_af.id(), stack_af.id());
    let (code_b, data_b, stack_b, extra_b) = (code_bf.id(), data_bf.id(), stack_bf.id(), extra_bf.id());

    const SECRET_A: u64 = 0xAAAA_AAAA_1111_2222;
    const SECRET_B: u64 = 0xBBBB_BBBB_3333_4444;
    const MUTATED_A: u64 = 0xDEAD_AAAA_0000_0001;
    const MUTATED_B: u64 = 0xDEAD_BBBB_0000_0002;
    mapper.write_frame(data_a, 0, &SECRET_A.to_le_bytes()).unwrap();
    mapper.write_frame(data_b, 0, &SECRET_B.to_le_bytes()).unwrap();

    // Pre-place wire TraceRecords at DATA_VA + 0x100 in each CR3; Ring-3 copies [DATA_VA] into
    // args[0] (wire offset 20 in canonical TraceRecord: event_id(4)+level(1)+pad(3)+ts(8)+arg_count(4)=20),
    // overwrites [DATA_VA] with new_tag, emits OpSelector::Trace, and traps via ud2!
    let mut wire_a = [0u8; 64];
    let len_a = TraceRecord::new(0xA001, TraceLevel::Info, 0, &[0, 0, 0, 0])
        .encode_to_slice(&mut wire_a)
        .unwrap();
    let mut wire_b = [0u8; 64];
    let len_b = TraceRecord::new(0xB002, TraceLevel::Info, 0, &[0, 0, 0, 0])
        .encode_to_slice(&mut wire_b)
        .unwrap();
    mapper.write_frame(data_a, 0x100, &wire_a[..len_a]).unwrap();
    mapper.write_frame(data_b, 0x100, &wire_b[..len_b]).unwrap();

    // Find exact byte offset of args[0] inside encoded TraceRecord (defensive against codec layout).
    let mut probe_wire = [0u8; 64];
    let probe_marker: u64 = 0x1122_3344_5566_7788;
    let probe_len = TraceRecord::new(0xA001, TraceLevel::Info, 0, &[probe_marker, 0, 0, 0])
        .encode_to_slice(&mut probe_wire)
        .unwrap();
    let arg0_off = probe_wire[..probe_len]
        .windows(8)
        .position(|w| w == probe_marker.to_le_bytes())
        .expect("locate args[0] offset in TraceRecord wire") as u64;

    let build_iso_stub = |wire_len: usize, new_tag: u64| -> R3Asm {
        let mut a = R3Asm::new();
        a.mov_imm64(0x48, 0xBB, DATA_VA); // movabs rbx, DATA_VA
        a.emit(&[0x48, 0x8B, 0x13]); // mov rdx, [rbx]
        a.mov_imm64(0x48, 0xB9, DATA_VA + 0x100 + arg0_off); // movabs rcx, &wire.args[0]
        a.emit(&[0x48, 0x89, 0x11]); // mov [rcx], rdx
        a.mov_imm64(0x48, 0xB9, new_tag); // movabs rcx, new_tag
        a.emit(&[0x48, 0x89, 0x0B]); // mov [rbx], rcx
        a.mov_imm64(0x48, 0xB8, OpSelector::Trace as u64);
        a.mov_imm64(0x48, 0xBF, DATA_VA + 0x100);
        a.mov_imm64(0x48, 0xBE, wire_len as u64);
        a.emit(&[0x0F, 0x05, 0x0F, 0x0B]); // syscall; ud2
        a
    };
    let stub_a = build_iso_stub(len_a, MUTATED_A);
    let stub_b = build_iso_stub(len_b, MUTATED_B);
    mapper.write_frame(code_a, 0, stub_a.as_slice()).unwrap();
    mapper.write_frame(code_b, 0, stub_b.as_slice()).unwrap();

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
        let f = run_r3_fault(pid(pid_n), epc(1), cr3, "isolated process ud2");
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
        run_r3_fault(pid(101), epc(2), root_a.pml4_phys(), "cross-CR3 #PF"),
        b_only_va as u64,
        PageFaultErrorCode::empty(),
        PageFaultErrorCode::PROTECTION_VIOLATION,
    );

    unmap_and_free(
        &mut mapper,
        &mut root_a,
        phys_alloc,
        &mut [
            (shared_code_va, Some(code_af)),
            (shared_data_va, Some(data_af)),
            (shared_stack_va, Some(stack_af)),
        ],
    );
    unmap_and_free(
        &mut mapper,
        &mut root_b,
        phys_alloc,
        &mut [
            (shared_code_va, Some(code_bf)),
            (shared_data_va, Some(data_bf)),
            (shared_stack_va, Some(stack_bf)),
            (b_only_va, Some(extra_bf)),
        ],
    );
    mapper.destroy_root(root_a);
    mapper.destroy_root(root_b);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (GUARD + W^X write/NX-exec + higher-half & direct-map isolation + dual-CR3 0x400000)");
}

#[test_case]
fn x86_m0_unified_pcb_bitmap_sched_and_entropy() {
    serial_print!("x86_m0_unified_pcb_bitmap_sched_and_entropy... ");

    assert!(boot_entropy_seed().is_some());
    let (seed1, src1) = try_seed_boot_entropy().expect("hardware RNG");
    let (seed2, src2) = try_seed_boot_entropy().expect("hardware RNG");
    assert_eq!(src1, src2);
    assert!(matches!(src1, EntropySource::Rdseed | EntropySource::Rdrand));
    assert_ne!(seed1, seed2);

    static COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new());
    static MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut coord = COORD.lock();
    let mut manifest = MANIFEST.lock();

    let (domain, epoch) = (dom(3), Epoch::INITIAL);
    let (pid_low, pid_high) = (pid(201), pid(202));
    let (low_prio, high_prio) = (Priority::new(40).unwrap(), Priority::new(5).unwrap());
    let mut image = [0u8; 16];
    image[0] = 0xC3;

    for (p, e, prio) in [(pid_low, ep(30), low_prio), (pid_high, ep(31), high_prio)] {
        let _ = spawn_coord_worker(
            &mut coord,
            &mut mapper,
            phys_alloc,
            &mut manifest,
            &WorkerSpec {
                pid: p,
                epoch,
                domain,
                ep: e,
                priority: prio,
                image: &image,
                rw_pages: &[],
                create_ep: true,
            },
        );
        assert!(coord.memory().get(p, epoch).unwrap().heap_region().is_some());
        assert_eq!(coord.runtime().cspace(p, epoch).unwrap().len(), 2);
    }

    let (d1_pid, d1_ep, _, d1_s0) = coord.dispatch_next().expect("high-prio dispatch");
    assert_eq!((d1_pid, d1_ep, d1_s0), (pid_high, epoch, true));
    let (d2_pid, d2_ep, _, d2_s0) = coord.dispatch_next().expect("low-prio dispatch");
    assert_eq!((d2_pid, d2_ep, d2_s0), (pid_low, epoch, true));
    assert!(coord.dispatch_next().is_none());

    let mut snaps: [Option<ProcessSnapshot>; 4] = [None; 4];
    assert_eq!(coord.query_process_table(&mut snaps), 2);
    assert!(snaps[..2].iter().flatten().any(|s| s.pid == pid_high && s.priority == high_prio && s.state == ProcessState::Running));
    assert!(snaps[..2].iter().flatten().any(|s| s.pid == pid_low && s.priority == low_prio && s.state == ProcessState::Running));
    assert!(coord.verify_invariants().is_ok());

    for p in [pid_high, pid_low] {
        assert_eq!(destroy_coord_proc(&mut coord, p, epoch, &mut mapper, phys_alloc), epc(2));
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
    let data_frame = phys_alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
    let ro_frame = phys_alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
    let (data_fid, ro_fid) = (data_frame.id(), ro_frame.id());
    mapper.zero_frame(data_fid).unwrap();
    mapper.zero_frame(ro_fid).unwrap();
    mapper.write_frame(ro_fid, 0, b"IMMUTABLE-RO-TAG").unwrap();
    mapper.map_page(&mut root, VirtAddr(mapped_va), data_fid, Protection::ReadWrite).unwrap();
    mapper.map_page(&mut root, VirtAddr(ro_va), ro_fid, Protection::ReadOnly).unwrap();

    let (user_cr3, master_cr3) = (root.pml4_phys(), boot_cr3_phys());
    assert_eq!(active_cr3_phys(), master_cr3);

    // 1. Round-trip copy_to_user_in_cr3 + copy_from_user_in_cr3.
    let payload = b"HALOS-v0.6.0-uaccess-roundtrip-payload-0123456789ABCDEF";
    let mut readback = [0u8; 55];
    unsafe {
        copy_to_user_in_cr3(user_cr3, (mapped_va + 64) as u64, payload).unwrap();
        copy_from_user_in_cr3(user_cr3, (mapped_va + 64) as u64, &mut readback).unwrap();
    }
    assert_eq!(&readback, payload);
    assert_eq!(active_cr3_phys(), master_cr3);

    // 2. Stateless Ring-0 #PF fixup on unmapped read/write and cross-page boundary.
    let mut scratch = [0u8; 16];
    assert_eq!(
        unsafe { copy_from_user_in_cr3(user_cr3, unmapped_va as u64, &mut scratch) },
        Err(UaccessError::Fault(unmapped_va as u64))
    );
    assert_eq!(
        unsafe { copy_to_user_in_cr3(user_cr3, unmapped_va as u64, &scratch) },
        Err(UaccessError::Fault(unmapped_va as u64))
    );
    assert_eq!(
        unsafe { copy_from_user_in_cr3(user_cr3, (mapped_va + 4088) as u64, &mut scratch) },
        Err(UaccessError::Fault(unmapped_va as u64))
    );
    assert_eq!(active_cr3_phys(), master_cr3);

    // 3. Protection::ReadOnly user page: read succeeds, write triggers CR0.WP #PF fixup.
    let mut ro_read = [0u8; 16];
    unsafe { copy_from_user_in_cr3(user_cr3, ro_va as u64, &mut ro_read) }.unwrap();
    assert_eq!(&ro_read, b"IMMUTABLE-RO-TAG");
    assert_eq!(
        unsafe { copy_to_user_in_cr3(user_cr3, ro_va as u64, b"OVERWRITE-ATTEMP") },
        Err(UaccessError::Fault(ro_va as u64)),
    );
    assert_eq!(active_cr3_phys(), master_cr3);

    // 4. Reject out-of-range / wraparound / PML4[255] (`>= USER_SPACE_VA_LIMIT`).
    for bad_va in [
        0u64,
        0x100u64,
        USER_SPACE_VA_LIMIT as u64,
        (USER_SPACE_VA_LIMIT as u64) + 0x1000,
        KERNEL_VMA_BASE,
        PHYS_MAP_BASE,
        u64::MAX - 8,
    ] {
        assert_eq!(
            unsafe { copy_from_user_in_cr3(user_cr3, bad_va, &mut scratch) },
            Err(UaccessError::OutOfUserRange)
        );
        assert_eq!(
            unsafe { copy_to_user_in_cr3(user_cr3, bad_va, &scratch) },
            Err(UaccessError::OutOfUserRange)
        );
    }

    // 5. Dynamic `ProcessMemory.regions` MmioBar / Guard check (`QA-008`, zero hardcoded MMIO VA).
    static UACC_COORD: Mutex<KernelCoordinator<2>> = Mutex::new(KernelCoordinator::new());
    static UACC_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    let mut coord = UACC_COORD.lock();
    let mut man = UACC_MANIFEST.lock();
    let img: [u8; 2] = [0x0F, 0x0B];
    let _ = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut man,
        &WorkerSpec {
            pid: pid(150),
            epoch: Epoch::INITIAL,
            domain: dom(150),
            ep: ep(150),
            priority: Priority::DEFAULT,
            image: &img,
            rw_pages: &[DATA_VA],
            create_ep: true,
        },
    );
    {
        let pm = coord.memory_mut().get_mut(pid(150), Epoch::INITIAL).unwrap();
        let mmio_range = pm.reserve_non_overlapping(FRAME_SIZE).unwrap();
        pm.attach_region(Region::new_mmio_bar(
            RegionId(50),
            Epoch::INITIAL,
            mmio_range,
            PciBdf::new(0, 0, 4, 0).unwrap(),
            0,
        ))
        .unwrap();
        assert_eq!(
            validate_non_mmio_region(pm, mmio_range.start.as_usize() as u64, 16),
            Err(UaccessError::OutOfUserRange)
        );
        assert_eq!(validate_non_mmio_region(pm, DATA_VA, 16), Ok(()));
    }
    let _ = destroy_coord_proc(&mut coord, pid(150), Epoch::INITIAL, &mut mapper, phys_alloc);

    unmap_and_free(
        &mut mapper,
        &mut root,
        phys_alloc,
        &mut [(mapped_va, Some(data_frame)), (ro_va, Some(ro_frame))],
    );
    mapper.destroy_root(root);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (round-trip + #PF fixup + ReadOnly-WP + USER_SPACE_VA_LIMIT + ProcessMemory.regions MMIO rejection + 0 leaks)");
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
    assert_eq!(
        (sched_desc.base, sched_desc.limit, sched_desc.base - sched_desc.limit),
        (sched_stack.top_va as usize, sched_stack.bottom_va as usize, 8 * FRAME_SIZE)
    );

    let free_before = phys_alloc.free_frame_count();
    static PREEMPT_COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new());
    static PREEMPT_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let mut coord = PREEMPT_COORD.lock();
    let mut manifest = PREEMPT_MANIFEST.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    let (domain, epoch) = (dom(10), Epoch::INITIAL);
    let rw_pages = [DATA_VA, STACK_VA];
    let spawn_slot = |coord: &mut KernelCoordinator<4>,
                      mapper: &mut X86PageMapper,
                      manifest: &mut ManifestBuf,
                      p: ProcessId,
                      e: EndpointId,
                      prio: Priority,
                      img: &[u8]| {
        let cr3 = spawn_coord_worker(
            coord,
            mapper,
            phys_alloc,
            manifest,
            &WorkerSpec {
                pid: p,
                epoch,
                domain,
                ep: e,
                priority: prio,
                image: img,
                rw_pages: &rw_pages,
                create_ep: true,
            },
        );
        PreemptSlot::new(p, epoch, cr3, CODE_VA, STACK_TOP)
    };
    let read_counter = |cr3: u64| -> u64 {
        let mut buf = [0u8; 8];
        unsafe { copy_from_user_in_cr3(cr3, DATA_VA, &mut buf) }.unwrap();
        u64::from_le_bytes(buf)
    };

    let (pid_a, pid_b, pid_h, pid_f) = (pid(301), pid(302), pid(303), pid(304));
    const CANARY_A: u64 = 0xAAAA_1111_2222_3333;
    const CANARY_B: u64 = 0xBBBB_4444_5555_6666;
    const CANARY_H: u64 = 0xCCCC_7777_8888_9999;
    const LAPIC_TICK_COUNT: u32 = 62_500;

    let eq_prio = Priority::new(10).unwrap();
    let (stub_a, stub_b) = (build_preempt_worker_stub(CANARY_A), build_preempt_worker_stub(CANARY_B));
    let slot_a = spawn_slot(&mut coord, &mut mapper, &mut manifest, pid_a, ep(301), eq_prio, &stub_a);
    let slot_b = spawn_slot(&mut coord, &mut mapper, &mut manifest, pid_b, ep(302), eq_prio, &stub_b);

    let mut slots_ab = [slot_a, slot_b];
    let mut hist_ab = [pid(1); 8];
    let sum_ab = run_preemptive_round_robin(&mut coord, &mut slots_ab, &sched_stack, LAPIC_TICK_COUNT, 8, &mut hist_ab, (&mut mapper, phys_alloc));
    assert!(sum_ab.fault.is_none(), "Part A fault: {:?}", sum_ab.fault);
    assert_eq!((sum_ab.total_ticks, sum_ab.history_len), (8, 8));
    assert_eq!(hist_ab, [pid_a, pid_b, pid_a, pid_b, pid_a, pid_b, pid_a, pid_b]);
    assert_eq!((slots_ab[0].ticks_run, slots_ab[1].ticks_run), (4, 4));
    assert_eq!((slots_ab[0].regs.r12, slots_ab[0].regs.r13), (CANARY_A, !CANARY_A));
    assert_eq!((slots_ab[1].regs.r12, slots_ab[1].regs.r13), (CANARY_B, !CANARY_B));
    let (cnt_a, cnt_b) = (read_counter(slots_ab[0].cr3_phys), read_counter(slots_ab[1].cr3_phys));
    assert!(cnt_a > 0 && cnt_b > 0);

    let stub_h = build_preempt_worker_stub(CANARY_H);
    let slot_h = spawn_slot(&mut coord, &mut mapper, &mut manifest, pid_h, ep(303), Priority::new(2).unwrap(), &stub_h);
    let mut slots_abh = [slots_ab[0], slots_ab[1], slot_h];
    let mut hist_abh = [pid(1); 6];
    let sum_abh = run_preemptive_round_robin(&mut coord, &mut slots_abh, &sched_stack, LAPIC_TICK_COUNT, 6, &mut hist_abh, (&mut mapper, phys_alloc));
    assert!(sum_abh.fault.is_none(), "Part B fault: {:?}", sum_abh.fault);
    assert_eq!((sum_abh.total_ticks, hist_abh), (6, [pid_h; 6]));
    assert_eq!((slots_abh[2].ticks_run, slots_abh[2].regs.r12, slots_abh[2].regs.r13), (6, CANARY_H, !CANARY_H));
    let cnt_h = read_counter(slots_abh[2].cr3_phys);
    assert!(cnt_h > 0);
    assert_eq!(destroy_coord_proc(&mut coord, pid_h, epoch, &mut mapper, phys_alloc), epc(2));

    let stub_f = build_faulting_worker_stub(64);
    let slot_f = spawn_slot(&mut coord, &mut mapper, &mut manifest, pid_f, ep(304), eq_prio, &stub_f);
    let mut slots_abf = [slots_abh[0], slots_abh[1], slot_f];
    let mut hist_abf = [pid(1); 16];
    let sum_abf = run_preemptive_round_robin(&mut coord, &mut slots_abf, &sched_stack, LAPIC_TICK_COUNT, 16, &mut hist_abf, (&mut mapper, phys_alloc));
    let mid_fault = sum_abf.fault.expect("preempted worker pid_f must fault");
    assert!(sum_abf.total_ticks >= 2 && mid_fault.from_ring3 && slots_abf[2].faulted);
    assert_eq!(
        (mid_fault.notification.pid, mid_fault.notification.fault, mid_fault.notification.instruction_pointer),
        (pid_f, FaultKind::IllegalInstruction, CODE_VA + 25)
    );
    assert_eq!(read_counter(slots_abf[2].cr3_phys), 64);
    assert_eq!(coord.runtime().processes().get(pid_f).unwrap().state, ProcessState::Faulted);
    assert_eq!(coord.runtime().processes().get(pid_a).unwrap().state, ProcessState::Runnable);
    assert_eq!(coord.runtime().processes().get(pid_b).unwrap().state, ProcessState::Runnable);
    let evt = coord.pop_kernel_event().expect("KernelEvent::Fault queued for pid_f");
    assert!(matches!(evt, KernelEvent::Fault(n) if n.pid == pid_f && n.fault == FaultKind::IllegalInstruction));
    assert!(coord.pop_kernel_event().is_none());

    assert!(coord.verify_invariants().is_ok());
    for p in [pid_a, pid_b, pid_f] {
        assert_eq!(destroy_coord_proc(&mut coord, p, epoch, &mut mapper, phys_alloc), epc(2));
    }
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (SchedulerStack guard + DF=1 8 FIFO ticks A={} B={} + 6 prio ticks H={} + mid-preempt #UD isolated + 0 leaks)",
        cnt_a, cnt_b, cnt_h
    );
}

#[test_case]
fn x86_m1_blake3_core_recovery_and_reconciliation() {
    serial_print!("x86_m1_blake3_core_recovery_and_reconciliation... ");

    static REC_COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new());
    static CORE_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static WORKER_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static SCRATCH_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut coord = REC_COORD.lock();
    let (mut core_manifest, mut worker_manifest, mut scratch_manifest) = (
        CORE_MANIFEST.lock(),
        WORKER_MANIFEST.lock(),
        SCRATCH_MANIFEST.lock(),
    );

    let (core_pid, worker_pid) = (pid(1), pid(50));
    let (core_domain, worker_domain) = (dom(1), dom(2));
    let (core_ep, worker_ep, epoch1) = (ep(1), ep(50), Epoch::INITIAL);
    let core_dom_h = ensure_domain(&mut coord, core_domain, DomainPolicy::SENTINEL_CORE_ROOT);
    let mut core_img = [0u8; 32];
    core_img[0..4].copy_from_slice(&[0x90, 0x90, 0x0F, 0x0B]);

    fill_native_manifest(&mut core_manifest, core_pid, epoch1, CODE_VA, core_img.len() as u64, &[]);

    // 1. Pin MeasuredCoreImage via BLAKE3 and prove tamper detection fails closed.
    let measured = MeasuredCoreImage::measure(
        &core_img,
        &core_manifest,
        DEFAULT_BUDGET,
        core_pid,
        core_domain,
        core_dom_h,
        core_ep,
    );
    assert_eq!(measured.verify_integrity(), Ok(()));
    let mut tampered_img = core_img;
    tampered_img[0] ^= 0x01;
    let mut tampered = measured;
    tampered.image_bytes = &tampered_img;
    assert_eq!(tampered.verify_integrity(), Err(CoreRecoveryError::DigestMismatch));

    // 2. Construct & activate Sentinel-Core (epoch 1) + untouched live Ring-3 worker (epoch 1).
    let _ = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut scratch_manifest,
        &WorkerSpec {
            pid: core_pid,
            epoch: epoch1,
            domain: core_domain,
            ep: core_ep,
            priority: Priority::new(1).unwrap(),
            image: &core_img,
            rw_pages: &[],
            create_ep: true,
        },
    );
    let _ = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut worker_manifest,
        &WorkerSpec {
            pid: worker_pid,
            epoch: epoch1,
            domain: worker_domain,
            ep: worker_ep,
            priority: Priority::new(20).unwrap(),
            image: &core_img[..4],
            rw_pages: &[],
            create_ep: true,
        },
    );

    let (d_pid, d_ep, _, _) = coord.dispatch_next().unwrap();
    assert_eq!((d_pid, d_ep), (core_pid, epoch1));
    coord
        .report_fault(
            core_pid,
            epoch1,
            FaultKind::PageFault,
            CODE_VA,
            1234,
            (&mut mapper, phys_alloc),
        )
        .unwrap();
    let _ = coord.pop_kernel_event();

    let mut rec_ctx = CoreRecoveryContext {
        mapper: &mut mapper,
        frame_alloc: phys_alloc,
        manifest_scratch: &mut scratch_manifest,
    };
    assert_eq!(
        recover_sentinel_core(
            &mut coord,
            &tampered,
            core_pid,
            epoch1,
            Priority::new(1).unwrap(),
            &mut rec_ctx,
        ),
        Err(CoreRecoveryError::DigestMismatch),
    );
    assert_eq!(coord.runtime().processes().get(core_pid).unwrap().state, ProcessState::Faulted);

    // 3. Recover Sentinel-Core -> epoch 2 (with Slot 1 SupervisorCore + Slot 2 rotated core_ep).
    let recovered = recover_sentinel_core(
        &mut coord,
        &measured,
        core_pid,
        epoch1,
        Priority::new(1).unwrap(),
        &mut rec_ctx,
    )
    .expect("verified BLAKE3 Sentinel-Core recovery");
    assert_eq!((recovered.pid, recovered.new_epoch), (core_pid, epc(2)));
    assert_ne!(recovered.cr3_phys, 0);

    let mut snaps: [Option<ProcessSnapshot>; 4] = [None; 4];
    assert_eq!(coord.query_process_table(&mut snaps), 2);
    assert!(snaps[..2].iter().flatten().any(|s| s.pid == core_pid && s.epoch == epc(2) && s.state == ProcessState::Runnable));
    assert!(snaps[..2].iter().flatten().any(|s| s.pid == worker_pid && s.epoch == epc(1) && s.state == ProcessState::Runnable));

    let (rec_pid, rec_epoch, _, _) = coord.dispatch_next().expect("recovered Core dispatched");
    assert_eq!((rec_pid, rec_epoch), (core_pid, epc(2)));
    assert_eq!(coord.runtime().cspace(core_pid, epc(2)).unwrap().len(), 3);
    let mut noop_r = TestNoopReclaimer;
    assert_eq!(
        coord
            .runtime_mut()
            .park_on_recv(core_pid, epc(2), CapSlot(2), RecvMode::NonBlocking, &mut noop_r),
        Ok(RecvOutcome::WouldBlock)
    );
    assert!(coord.verify_invariants().is_ok());

    assert_eq!(destroy_coord_proc(&mut coord, core_pid, epc(2), &mut mapper, phys_alloc), epc(3));
    assert_eq!(destroy_coord_proc(&mut coord, worker_pid, epc(1), &mut mapper, phys_alloc), epc(2));
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (BLAKE3 fail-closed + epoch 1->2 recovery + rotated EP recv WouldBlock + worker reconciled + 0 leaks)");
}

#[test_case]
fn x86_m1_zero_leak_1000_cycle_stress() {
    serial_print!("x86_m1_zero_leak_1000_cycle_stress... ");

    static STRESS_COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new());
    static STRESS_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut coord = STRESS_COORD.lock();
    let mut manifest = STRESS_MANIFEST.lock();

    let (target_pid, domain, target_ep) = (pid(600), dom(60), ep(600));
    let dom_h = ensure_domain(&mut coord, domain, DomainPolicy::SENTINEL_CORE_ROOT);
    let unmapped_guard_addr = 0x0040_F008u64;
    let rw_pages = [STACK_VA];
    coord.create_endpoint(target_ep, dom_h, Epoch::INITIAL).unwrap();

    let img_ud: [u8; 2] = [0x0F, 0x0B];
    let img_pf = stub_write_u64(unmapped_guard_addr, 0x99);
    let tsc_start = idt::read_tsc();
    const CYCLES: u64 = 1000;

    for cycle in 0..CYCLES {
        let epoch = epc(cycle + 1);
        let is_ud = (cycle & 1) == 0;
        let img: &[u8] = if is_ud { &img_ud } else { &img_pf };

        let user_cr3 = spawn_coord_worker(
            &mut coord,
            &mut mapper,
            phys_alloc,
            &mut manifest,
            &WorkerSpec {
                pid: target_pid,
                epoch,
                domain,
                ep: target_ep,
                priority: Priority::DEFAULT,
                image: img,
                rw_pages: &rw_pages,
                create_ep: false,
            },
        );
        let (d_pid, d_ep, _, _) = coord.dispatch_next().unwrap();
        debug_assert_eq!((d_pid, d_ep), (target_pid, epoch));

        let fault = run_r3_fault(target_pid, epoch, user_cr3, "Ring-3 stress cycle fault");
        assert!(fault.from_ring3);
        let expected_kind = if is_ud {
            FaultKind::IllegalInstruction
        } else {
            FaultKind::PageFault
        };
        assert_eq!(fault.notification.fault, expected_kind);
        if !is_ud {
            assert_eq!(fault.cr2, unmapped_guard_addr);
        }

        coord
            .report_fault(
                target_pid,
                epoch,
                fault.notification.fault,
                fault.notification.instruction_pointer,
                fault.notification.timestamp,
                (&mut mapper, phys_alloc),
            )
            .unwrap();
        let _ = coord.pop_kernel_event();
        assert_eq!(
            destroy_coord_proc(&mut coord, target_pid, epoch, &mut mapper, phys_alloc),
            epc(cycle + 2)
        );
    }

    let elapsed_tsc = idt::read_tsc().wrapping_sub(tsc_start);
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (1000 cycles x [#UD/#PF] = 0 leaked frames, {} M cycles TSC)",
        elapsed_tsc / 1_000_000
    );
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

    let mut tbuf = [0u8; 512];
    tbuf[..total_len].copy_from_slice(bundle_slice);
    tbuf[off1 as usize] ^= 0x01;
    let tampered_view = halos_abi::BundleView::parse(&tbuf[..total_len]).unwrap();
    assert_eq!(
        verify_bundle_blake3(&tampered_view).unwrap_err(),
        BootModuleError::BundleDigestMismatch
    );
    let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
    h.update(&tbuf[0..24]);
    h.update(&tbuf[BUNDLE_HEADER_SIZE..total_len]);
    tbuf[24..56].copy_from_slice(&h.finalize());
    let tampered_entry_view = halos_abi::BundleView::parse(&tbuf[..total_len]).unwrap();
    assert_eq!(
        verify_bundle_blake3(&tampered_entry_view).unwrap_err(),
        BootModuleError::EntryDigestMismatch(0)
    );

    // ── Part 2: Tier-A (300 B) + Tier-B (8,192 B) across 2 isolated Ring-3 CR3s ──
    static M2_COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new());
    static M2_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M2_BULK: Mutex<BulkTransferPool> = Mutex::new(BulkTransferPool::new());
    static M2_TX_BULK: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);
    static M2_RX_BULK: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut coord = M2_COORD.lock();
    let mut manifest = M2_MANIFEST.lock();
    let mut bulk = M2_BULK.lock();

    let (domain, ep1, ep2) = (dom(70), ep(700), ep(701));
    let (sender_pid, receiver_pid, epoch1) = (pid(701), pid(702), Epoch::INITIAL);
    const BULK_VA: u64 = 0x0042_0000;
    const BULK_VA_PAGE2: u64 = 0x0042_1000;
    const INLINE_VA: u64 = 0x0042_2000;
    const META_VA: u64 = INLINE_VA + 2048;
    const UNMAPPED_VA: u64 = 0x0050_0000;
    let rw_pages = [STACK_VA, BULK_VA, BULK_VA_PAGE2, INLINE_VA];

    // v0.6.0 EndpointSend: (RDI=slot, RSI=ptr, RDX=len, R10=tag, R8=cap_xfer_ptr(0), R9=flags(0))
    let mut sender_asm = R3Asm::new();
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [1, INLINE_VA, 300, 0x1111, 0, 0],
        expect_rax: 300,
        expect_rdx: 0,
    });
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [1, BULK_VA, 8192, 0x2222, 0, 0],
        expect_rax: 8192,
        expect_rdx: 0,
    });
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [1, INLINE_VA, 64, 0x3333, 0, 0],
        expect_rax: 64,
        expect_rdx: 0,
    });
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [1, UNMAPPED_VA, 8192, 0xDEAD, 0, 0],
        expect_rax: 0,
        expect_rdx: SyscallStatus::InvalidArgument as u64,
    });
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [2, BULK_VA, 8192, 0x4444, 0, 0],
        expect_rax: 8192,
        expect_rdx: 0,
    });
    sender_asm.emit_ud2();

    // v0.6.0 EndpointRecv: (RDI=slot, RSI=buf_ptr, RDX=buf_cap, R10=mode(0), R8=meta_out_ptr, R9=0)
    let mut recv_asm = R3Asm::new();
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [1, INLINE_VA, 512, 0, META_VA, 0],
        expect_rax: 300,
        expect_rdx: 0,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [1, BULK_VA, 8192, 0, META_VA + 64, 0],
        expect_rax: 8192,
        expect_rdx: 0,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [1, INLINE_VA + 512, 512, 0, META_VA + 128, 0],
        expect_rax: 64,
        expect_rdx: 0,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [1, INLINE_VA, 512, 0, META_VA + 192, 0],
        expect_rax: 0,
        expect_rdx: SyscallStatus::WouldBlock as u64,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::CapInvoke as u64,
        args: [2, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0],
        expect_rax: elf_payload.len() as u64,
        expect_rdx: 0,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::CapInvoke as u64,
        args: [2, cap_invoke::IMAGE_READ_SLICE, 0, INLINE_VA + 1024, elf_payload.len() as u64, 0],
        expect_rax: elf_payload.len() as u64,
        expect_rdx: 0,
    });
    recv_asm.emit_ud2();

    let dom_h = ensure_domain(&mut coord, domain, DomainPolicy::SENTINEL_CORE_ROOT);
    let _ep1_h = coord.create_endpoint(ep1, dom_h, epoch1).unwrap();
    let _ep2_h = coord.create_endpoint(ep2, dom_h, epoch1).unwrap();

    let sender_cr3 = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut manifest,
        &WorkerSpec {
            pid: sender_pid,
            epoch: epoch1,
            domain,
            ep: ep1,
            priority: Priority::DEFAULT,
            image: sender_asm.as_slice(),
            rw_pages: &rw_pages,
            create_ep: false,
        },
    );
    let receiver_cr3 = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut manifest,
        &WorkerSpec {
            pid: receiver_pid,
            epoch: epoch1,
            domain,
            ep: ep1,
            priority: Priority::DEFAULT,
            image: recv_asm.as_slice(),
            rw_pages: &rw_pages,
            create_ep: false,
        },
    );
    assert_ne!(sender_cr3, receiver_cr3, "Sender and Receiver MUST have isolated hardware CR3s");

    // Install ep2 Send into Sender slot 2 and ImageRead(mod1) into Receiver slot 2 via SlotMutation.
    let mut reclaimer = TestNoopReclaimer;
    {
        let muts = [SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: ep2,
                rights: EpRights::Send,
            }),
        }];
        let resolved = ResolvedGrantTable::prepare(coord.runtime(), Some(&registry), dom_h, dom_h, None, &muts).unwrap();
        coord
            .runtime_mut()
            .rebind_capabilities(sender_pid, epoch1, None, &muts, |s, r| resolved.resolve(s, r), &mut reclaimer)
            .unwrap();
    }
    {
        let muts = [SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                module_id: mod1.module_id,
            }),
        }];
        let resolved = ResolvedGrantTable::prepare(coord.runtime(), Some(&registry), dom_h, dom_h, None, &muts).unwrap();
        coord
            .runtime_mut()
            .rebind_capabilities(receiver_pid, epoch1, None, &muts, |s, r| resolved.resolve(s, r), &mut reclaimer)
            .unwrap();
    }

    let s_frame = mapper
        .lookup(&coord.memory().get(sender_pid, epoch1).unwrap().space.root, VirtAddr(BULK_VA as usize))
        .unwrap()
        .0;
    let r_frame = mapper
        .lookup(&coord.memory().get(receiver_pid, epoch1).unwrap().space.root, VirtAddr(BULK_VA as usize))
        .unwrap()
        .0;
    assert_ne!(s_frame, r_frame, "zero shared memory: physical frames must be disjoint");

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

    assert_eq!(coord.dispatch_next().unwrap().0, sender_pid);
    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, Some(&registry), &mut bulk);
        session.set_current(sender_pid, epoch1);
        let guard = unsafe { attach_live_session(&mut session) };
        let s_fault = run_r3_fault(sender_pid, epoch1, sender_cr3, "Sender Ring-3 must end in ud2");
        assert_eq!(s_fault.notification.fault, FaultKind::IllegalInstruction);
        drop(guard);
    }
    assert_eq!(bulk.active_count(), 2);
    assert_eq!(bulk.held_frame_count(), 4);

    coord.yield_running(sender_pid, epoch1).unwrap();
    assert_eq!(coord.dispatch_next().unwrap().0, receiver_pid);
    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, Some(&registry), &mut bulk);
        session.set_current(receiver_pid, epoch1);
        let guard = unsafe { attach_live_session(&mut session) };
        let r_fault = run_r3_fault(receiver_pid, epoch1, receiver_cr3, "Receiver Ring-3 must end in ud2");
        assert_eq!(r_fault.notification.fault, FaultKind::IllegalInstruction);
        drop(guard);

        assert_eq!(session.close_endpoint_reclaim(ep2).unwrap().len(), 0);
    }
    assert_eq!(bulk.active_count(), 0);
    assert_eq!(bulk.held_frame_count(), 0);

    let mut rx_inline = [0u8; 300];
    let mut rx_inline2 = [0u8; 64];
    let mut rx_img = [0u8; 64];
    let mut rx_meta1 = [0u8; RECV_META_WIRE_SIZE];
    let mut rx_meta2 = [0u8; RECV_META_WIRE_SIZE];
    let mut rx_bulk = M2_RX_BULK.lock();
    unsafe {
        copy_from_user_in_cr3(receiver_cr3, INLINE_VA, &mut rx_inline).unwrap();
        copy_from_user_in_cr3(receiver_cr3, INLINE_VA + 512, &mut rx_inline2).unwrap();
        copy_from_user_in_cr3(receiver_cr3, INLINE_VA + 1024, &mut rx_img[..elf_payload.len()]).unwrap();
        copy_from_user_in_cr3(receiver_cr3, META_VA, &mut rx_meta1).unwrap();
        copy_from_user_in_cr3(receiver_cr3, META_VA + 64, &mut rx_meta2).unwrap();
        copy_from_user_in_cr3(receiver_cr3, BULK_VA, &mut *rx_bulk).unwrap();
    }
    let m1 = RecvMeta::decode_exact(&rx_meta1).unwrap();
    let m2 = RecvMeta::decode_exact(&rx_meta2).unwrap();
    assert_eq!((m1.tag, m1.len, m1.sender_pid), (0x1111, 300, sender_pid));
    assert_eq!((m2.tag, m2.len, m2.sender_pid), (0x2222, 8192, sender_pid));
    assert!(m2.flags.contains(RecvFlags::TIER_B_BULK));
    assert_eq!(rx_inline, tx_inline);
    assert_eq!(rx_inline2, tx_inline[..64]);
    assert_eq!(&*rx_bulk, &*tx_bulk);
    assert_eq!(&rx_img[..elf_payload.len()], elf_payload);

    assert_eq!(destroy_coord_proc(&mut coord, sender_pid, epoch1, &mut mapper, phys_alloc), epc(2));
    assert_eq!(destroy_coord_proc(&mut coord, receiver_pid, epoch1, &mut mapper, phys_alloc), epc(2));

    let _ = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut manifest,
        &WorkerSpec {
            pid: receiver_pid,
            epoch: epc(2),
            domain,
            ep: ep1,
            priority: Priority::DEFAULT,
            image: &[0x0F, 0x0B],
            rw_pages: &[STACK_VA],
            create_ep: false,
        },
    );
    let (r_pid, r_ep, _, _) = coord.dispatch_next().unwrap();
    assert_eq!((r_pid, r_ep), (receiver_pid, epc(2)));
    assert_eq!(
        coord
            .runtime_mut()
            .park_on_recv(receiver_pid, epc(2), CapSlot(1), RecvMode::NonBlocking, &mut reclaimer),
        Ok(RecvOutcome::WouldBlock)
    );
    assert_eq!(destroy_coord_proc(&mut coord, receiver_pid, epc(2), &mut mapper, phys_alloc), epc(3));

    let _ = coord.close_endpoint(ep1, &mut mapper, phys_alloc).unwrap();
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (HALOS_BUNDLE BLAKE3 + Tier-A 300B + Tier-B 8192B + RecvMeta + #PF rollback + IMAGE_READ = 0 leaks)");
}

const M4_FRAMES_PER_CORE: usize = 64;

static M4_CORE_SEEN: [core::sync::atomic::AtomicBool; crate::arch::acpi::MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; crate::arch::acpi::MAX_CPUS];

static M4_ALLOCATED_FRAMES: [Mutex<[Option<OwnedPhysFrame>; M4_FRAMES_PER_CORE]>; crate::arch::acpi::MAX_CPUS] =
    [const { Mutex::new([const { None }; M4_FRAMES_PER_CORE]) }; crate::arch::acpi::MAX_CPUS];

#[inline]
const fn m4_frame_canary(core_id: usize, slot: usize) -> u64 {
    0x4D34_0000_0000_0000u64 | ((core_id as u64) << 32) | (slot as u64)
}

fn m4_parallel_alloc_worker(core_id: usize) {
    assert_eq!(crate::arch::gdt::active_core_id(), core_id);
    assert_eq!(crate::arch::core_id(), core_id);

    let phys_alloc = phys_frame_allocator().expect("FrameAllocator must be visible on every core");
    M4_CORE_SEEN[core_id].store(true, Ordering::Release);

    let mut slots = M4_ALLOCATED_FRAMES[core_id].lock();
    for (i, slot) in slots.iter_mut().enumerate() {
        let frame = phys_alloc
            .alloc_frame(FrameState::UserRam)
            .expect("parallel FrameAllocator::alloc_frame() exhausted");
        let phys = frame.id().byte_addr();
        let ptr = crate::arch::paging::phys_to_virt(phys) as usize as *mut u64;
        unsafe {
            ptr.write_volatile(m4_frame_canary(core_id, i));
        }
        *slot = Some(frame);
    }
}

fn m4_parallel_free_worker(core_id: usize) {
    let phys_alloc = phys_frame_allocator().expect("FrameAllocator must be visible on every core");
    let mut slots = M4_ALLOCATED_FRAMES[core_id].lock();
    for (i, slot) in slots.iter_mut().enumerate() {
        let owned = slot
            .take()
            .unwrap_or_else(|| panic!("expected frame on core {} slot {}", core_id, i));
        phys_alloc.free_frame(owned, FrameState::UserRam);
    }
}

#[test_case]
fn x86_m4_smp_multicore_bringup_frame_storm_and_tlb_shootdown() {
    serial_print!("x86_m4_smp_multicore_bringup_frame_storm_and_tlb_shootdown... ");

    let acpi = crate::arch::acpi::acpi_info().expect("ACPI MADT must be discovered on QEMU q35");
    assert!(acpi.rsdp_phys != 0 && acpi.lapic_phys_base != 0 && acpi.cpu_count >= 1);

    let online = crate::arch::smp::online_cpu_count();
    assert!(online >= 1 && online == acpi.cpu_count);
    for (c, seen) in M4_CORE_SEEN.iter().enumerate().take(online) {
        assert!(crate::arch::smp::is_cpu_online(c));
        seen.store(false, Ordering::Release);
    }

    let phys_alloc = phys_frame_allocator().expect("FrameAllocator initialized");
    let free_before = phys_alloc.free_frame_count();

    crate::arch::smp::run_on_all_aps(m4_parallel_alloc_worker);

    let total_frames = online * M4_FRAMES_PER_CORE;
    let mut all_frames = [0u64; crate::arch::acpi::MAX_CPUS * M4_FRAMES_PER_CORE];
    let mut idx = 0usize;
    for (c, seen) in M4_CORE_SEEN.iter().enumerate().take(online) {
        assert!(seen.load(Ordering::Acquire));
        let slots = M4_ALLOCATED_FRAMES[c].lock();
        for (i, slot) in slots.iter().enumerate() {
            let f = slot.as_ref().expect("allocated frame").id().0;
            assert!(f != 0);
            let phys = f * (FRAME_SIZE as u64);
            let ptr = crate::arch::paging::phys_to_virt(phys) as usize as *const u64;
            assert_eq!(unsafe { ptr.read_volatile() }, m4_frame_canary(c, i));
            all_frames[idx] = f;
            idx += 1;
        }
    }
    assert_eq!(idx, total_frames);
    assert_eq!(phys_alloc.free_frame_count(), free_before - total_frames);

    let used = &mut all_frames[..total_frames];
    used.sort_unstable();
    for pair in used.windows(2) {
        assert_ne!(pair[0], pair[1], "duplicate frame allocated across SMP cores");
    }

    crate::arch::smp::run_on_all_aps(m4_parallel_free_worker);
    assert_eq!(phys_alloc.free_frame_count(), free_before);

    // Cross-core TLB shootdown IPIs.
    let acks_before = crate::arch::tlb::total_shootdown_acks();
    let probe_va = kernel_text_start_va();
    for _ in 0..4 {
        crate::arch::tlb::shootdown_page(probe_va);
        crate::arch::tlb::shootdown_all();
    }
    let acks_after_direct = crate::arch::tlb::total_shootdown_acks();
    let expected_direct_acks = 8u64 * (online as u64 - 1);
    assert_eq!(acks_after_direct - acks_before, expected_direct_acks);

    // X86PageTableRoot map -> unmap -> destroy_root automatic TLB shootdown (2 shootdowns, 0 leaks).
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut root = mapper.create_root().expect("create_root");
    let data_frame = phys_alloc.alloc_frame(FrameState::UserRam).expect("alloc user page");
    let data_fid = data_frame.id();
    let test_va = VirtAddr(0x0000_0000_0040_0000);
    mapper
        .map_page(&mut root, test_va, data_fid, Protection::ReadWrite)
        .expect("map_page");
    let unmapped = mapper.unmap_page(&mut root, test_va).expect("unmap_page").unwrap();
    assert_eq!(unmapped, data_fid);
    phys_alloc.free_frame(data_frame, FrameState::UserRam);
    mapper.destroy_root(root);

    let acks_after_mapper = crate::arch::tlb::total_shootdown_acks();
    let expected_mapper_acks = 2u64 * (online as u64 - 1);
    assert_eq!(acks_after_mapper - acks_after_direct, expected_mapper_acks);
    assert_eq!(phys_alloc.free_frame_count(), free_before);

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

    serial_print!("x86_m5_hardening_smap_umip_and_aslr_rehydration... ");

    let feat = security::features();
    let probed = security::probe_cpuid();
    assert_eq!(
        (feat.smep, feat.smap, feat.umip, feat.pge, feat.md_clear),
        (probed.smep, probed.smap, probed.umip, probed.pge, probed.md_clear)
    );
    assert!(!feat.pcide);

    let cr4 = security::read_cr4_raw();
    if feat.smep {
        assert_ne!(cr4 & security::CR4_SMEP, 0);
    }
    if feat.smap {
        assert_ne!(cr4 & security::CR4_SMAP, 0);
        assert!(security::smap_enabled());
        assert_eq!(security::read_rflags_raw() & security::RFLAGS_AC, 0);
    }
    if feat.umip {
        assert_ne!(cr4 & security::CR4_UMIP, 0);
    }
    if feat.pge {
        assert_ne!(cr4 & security::CR4_PGE, 0);
    }
    security::mds_clear_buffers();

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    if feat.umip || feat.smap {
        let mut root = mapper.create_root().expect("create UMIP/SMAP probe root");
        let code_frame = phys_alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
        let stack_frame = phys_alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
        let (code_fid, stack_fid) = (code_frame.id(), stack_frame.id());
        mapper.zero_frame(code_fid).unwrap();
        mapper.zero_frame(stack_fid).unwrap();

        let umip_stub: &[u8] = &[0x0F, 0x01, 0x04, 0x24, 0x0F, 0x0B];
        mapper.write_frame(code_fid, 0, umip_stub).unwrap();
        mapper.map_page(&mut root, VirtAddr(CODE_VA as usize), code_fid, Protection::ReadExecute).unwrap();
        mapper.map_page(&mut root, VirtAddr(STACK_VA as usize), stack_fid, Protection::ReadWrite).unwrap();

        if feat.umip {
            let fault = unsafe {
                run_ring3_until_fault(pid(500), epc(1), dom(500), root.pml4_phys(), boot_cr3_phys(), CODE_VA, STACK_TOP)
            }
            .expect("Ring-3 sgdt under UMIP must fault");
            assert_eq!(fault.notification.fault, FaultKind::CapabilityViolation);
            assert_eq!(fault.notification.instruction_pointer, CODE_VA);
        }

        if feat.smap {
            let msg = *b"HALOS-SMAP-VERIFIED!";
            let mut readback = [0u8; 20];
            unsafe { copy_to_user_in_cr3(root.pml4_phys(), STACK_VA + 64, &msg).unwrap() };
            assert_eq!(security::read_rflags_raw() & security::RFLAGS_AC, 0);
            unsafe { copy_from_user_in_cr3(root.pml4_phys(), STACK_VA + 64, &mut readback).unwrap() };
            assert_eq!(readback, msg);
            assert_eq!(security::read_rflags_raw() & security::RFLAGS_AC, 0);

            let unmapped_va = STACK_VA + (4 * FRAME_SIZE as u64);
            let mut probe = [0u8; 8];
            assert_eq!(
                unsafe { copy_from_user_in_cr3(root.pml4_phys(), unmapped_va, &mut probe) },
                Err(UaccessError::Fault(unmapped_va))
            );
            assert_eq!(security::read_rflags_raw() & security::RFLAGS_AC, 0);

            static SMAP_AC_SINK_FIRED: core::sync::atomic::AtomicBool =
                core::sync::atomic::AtomicBool::new(false);
            fn smap_ac_fault_sink(_notif: FaultNotification) {
                assert_eq!(security::read_rflags_raw() & security::RFLAGS_AC, 0);
                SMAP_AC_SINK_FIRED.store(true, Ordering::Release);
            }
            let ac_ud2_stub: &[u8] = &[
                0x9C, 0x48, 0x81, 0x0C, 0x24, 0x00, 0x00, 0x04, 0x00, 0x9D, 0x0F, 0x0B,
            ];
            mapper.write_frame(code_fid, 0x20, ac_ud2_stub).unwrap();
            SMAP_AC_SINK_FIRED.store(false, Ordering::Release);
            idt::set_fault_sink(Some(smap_ac_fault_sink));
            let ac_fault = unsafe {
                run_ring3_until_fault(pid(500), epc(2), dom(500), root.pml4_phys(), boot_cr3_phys(), CODE_VA + 0x20, STACK_TOP)
            }
            .expect("Ring-3 AC=1 + ud2 stub must fault");
            idt::set_fault_sink(None);
            assert!(SMAP_AC_SINK_FIRED.load(Ordering::Acquire));
            assert_eq!(ac_fault.notification.fault, FaultKind::IllegalInstruction);
        }

        unmap_and_free(
            &mut mapper,
            &mut root,
            phys_alloc,
            &mut [(CODE_VA as usize, Some(code_frame)), (STACK_VA as usize, Some(stack_frame))],
        );
        mapper.destroy_root(root);
        assert_eq!(phys_alloc.free_frame_count(), free_before);
    }

    // Cross-ASLR Stackless Frame Capture & Rehydration Proof (0 leaked frames).
    static M5_COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new());
    static M5_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let mut coord = M5_COORD.lock();
    let target_pid = pid(501);
    let domain = dom(51);
    let target_ep = ep(510);
    let epoch1 = Epoch::INITIAL;
    let dom_h = ensure_domain(&mut coord, domain, DomainPolicy::SENTINEL_CORE_ROOT);
    coord.create_endpoint(target_ep, dom_h, epoch1).unwrap();

    let mut image = [0u8; 32];
    image[0..6].copy_from_slice(&[0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3]);

    let mut manifest = M5_MANIFEST.lock();
    let mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: target_ep,
            rights: EpRights::SendRecv,
        }),
    }];
    coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: target_pid,
                epoch: epoch1,
                domain: dom_h,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut mapper,
            phys_alloc,
        )
        .unwrap();
    fill_native_manifest(&mut manifest, target_pid, epoch1, CODE_VA, 16, &[]);
    let resolved1 = ResolvedGrantTable::prepare(coord.runtime(), None, dom_h, dom_h, None, &mutations).unwrap();
    let req1 = ConstructRequest {
        pid: target_pid,
        epoch: epoch1,
        target_domain: dom_h,
        grant_domain: dom_h,
        manifest: &manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: &image,
        install_mutations: &mutations,
        allow_systemv_amd64: false,
        synth_va_base: 0x4000_0000,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let resume1 = coord
        .construct_process(&req1, None, (&mut mapper, phys_alloc), |s, r| resolved1.resolve(s, r))
        .unwrap();
    assert!(matches!(resume1, ResumeContext::Stackless { .. }));
    coord.activate_process(target_pid, epoch1, target_ep, Priority::DEFAULT).unwrap();

    let mut captured = [0u8; 128];
    assert!(coord.capture_process_frame(target_pid, epoch1, &mapper, &mut captured).is_err());

    coord.runtime_mut().suspend_process(target_pid, epoch1).unwrap();
    let (cr3_1, frame_va_1) = {
        let pm1 = coord.memory().get(target_pid, epoch1).unwrap();
        assert_eq!(pm1.heap_range.start, VirtAddr(0x4000_0000));
        let ExecModel::Stackless { frame } = pm1.exec else {
            panic!("expected stackless");
        };
        (pm1.space.root.pml4_phys(), (pm1.heap_range.start.as_usize() + frame.offset) as u64)
    };
    let live_hdr = FrameHeader {
        state: 7,
        size: 64,
        poll_entry: CODE_VA as usize,
    };
    let mut canary_bytes = [0u8; 16];
    canary_bytes[0..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    canary_bytes[8..16].copy_from_slice(&0xAABB_CCDD_EEFF_0011u64.to_le_bytes());
    unsafe {
        copy_to_user_in_cr3(cr3_1, frame_va_1, &encode_frame_header_bytes(&live_hdr)).unwrap();
        copy_to_user_in_cr3(cr3_1, frame_va_1 + 16, &canary_bytes).unwrap();
    }

    let cap_len = coord.capture_process_frame(target_pid, epoch1, &mapper, &mut captured).unwrap();
    assert_eq!(cap_len, 64);

    let epoch2 = destroy_coord_proc(&mut coord, target_pid, epoch1, &mut mapper, phys_alloc);
    assert_eq!(epoch2, epc(2));
    assert_eq!(phys_alloc.free_frame_count(), free_before);

    coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: target_pid,
                epoch: epoch2,
                domain: dom_h,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut mapper,
            phys_alloc,
        )
        .unwrap();
    fill_native_manifest(&mut manifest, target_pid, epoch2, CODE_VA, 16, &[]);
    let resolved2 = ResolvedGrantTable::prepare(coord.runtime(), None, dom_h, dom_h, None, &mutations).unwrap();
    let req2 = ConstructRequest {
        pid: target_pid,
        epoch: epoch2,
        target_domain: dom_h,
        grant_domain: dom_h,
        manifest: &manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: &image,
        install_mutations: &mutations,
        allow_systemv_amd64: false,
        synth_va_base: 0x4010_0000,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: Some(epoch1),
    };
    coord
        .construct_process_with_rehydration(
            &req2,
            (Some(&captured[..cap_len]), None),
            (&mut mapper, phys_alloc),
            |s, r| resolved2.resolve(s, r),
        )
        .unwrap();

    {
        let pm2 = coord.memory().get(target_pid, epoch2).unwrap();
        assert_eq!(pm2.heap_range.start, VirtAddr(0x4010_0000));
        let ExecModel::Stackless { frame } = pm2.exec else {
            panic!("expected stackless");
        };
        let frame_va_2 = (pm2.heap_range.start.as_usize() + frame.offset) as u64;
        let hdr2 = read_frame_header(&mapper, &pm2.space.root, VirtAddr(frame_va_2 as usize)).unwrap();
        assert_eq!((hdr2.state, hdr2.size, hdr2.poll_entry), (7, 64, CODE_VA as usize));
        let mut body2 = [0u8; 16];
        read_virt_bytes(&mapper, &pm2.space.root, frame_va_2 + 16, &mut body2).unwrap();
        assert_eq!(body2, canary_bytes);
    }

    assert_eq!(destroy_coord_proc(&mut coord, target_pid, epoch2, &mut mapper, phys_alloc), epc(3));
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (SMEP={} SMAP={} UMIP={} PGE={} PCIDE={} MD_CLEAR={}, ASLR 0x40000000->0x40100000, 0 leaks)",
        feat.smep, feat.smap, feat.umip, feat.pge, feat.pcide, feat.md_clear,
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

    let reg = BootModuleRegistry::parse_from_slice(signed_slice, Some(&pk)).unwrap();
    assert!(reg.signed && reg.signer_pubkey == Some(pk) && reg.len() == 1);
    assert_eq!(reg.find_by_name("sentinel-core.elf").unwrap().bytes, payload);

    let reg_unpinned = BootModuleRegistry::parse_from_slice(signed_slice, None).unwrap();
    assert!(reg_unpinned.signed && reg_unpinned.signer_pubkey == Some(pk));

    let bad_payload_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M6_TAMPER_BUF);
        buf[..signed_len].copy_from_slice(signed_slice);
        buf[data_start] ^= 0x01;
        &buf[..signed_len]
    };
    assert_eq!(
        BootModuleRegistry::parse_from_slice(bad_payload_slice, Some(&pk)).err(),
        Some(BootModuleError::InvalidSignature(SignError::DigestMismatch)),
    );

    let forged_bundle_only_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M6_TAMPER_BUF);
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..bundle_len]);
        buf[24..56].copy_from_slice(&h.finalize());
        &buf[..signed_len]
    };
    assert_eq!(
        BootModuleRegistry::parse_from_slice(forged_bundle_only_slice, Some(&pk)).err(),
        Some(BootModuleError::InvalidSignature(SignError::EntryDigestMismatch(0))),
    );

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
        BootModuleRegistry::parse_from_slice(forged_digest_slice, Some(&pk)).err(),
        Some(BootModuleError::InvalidSignature(SignError::InvalidSignature)),
    );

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
    assert_eq!(
        BootModuleRegistry::parse_from_slice(signed_slice, Some(&wrong_pk)).err(),
        Some(BootModuleError::InvalidSignature(SignError::PublicKeyMismatch)),
    );
    assert_eq!(
        BootModuleRegistry::parse_from_slice(&signed_slice[..signed_len - 1], Some(&pk)).err(),
        Some(BootModuleError::InvalidSignature(SignError::TruncatedTrailer)),
    );

    serial_println!("[ok] (RFC 8032 Ed25519 Ring-0 verify + payload/digest/sig/key/truncation fail-closed)");
}

#[test_case]
fn x86_m6_chaos_fault_injection_soak() {
    serial_print!("x86_m6_chaos_fault_injection_soak... ");

    static CHAOS_COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new());
    static CHAOS_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static CHAOS_BULK: Mutex<BulkTransferPool> = Mutex::new(BulkTransferPool::new());
    static CHAOS_TX_BULK: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);
    static CHAOS_RX_BULK: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut coord = CHAOS_COORD.lock();
    let mut manifest = CHAOS_MANIFEST.lock();
    let mut bulk = CHAOS_BULK.lock();

    let (pid_a, pid_b, domain, target_ep) = (pid(801), pid(802), dom(80), ep(800));
    let dom_h = ensure_domain(&mut coord, domain, DomainPolicy::SENTINEL_CORE_ROOT);
    coord.create_endpoint(target_ep, dom_h, Epoch::INITIAL).unwrap();

    let guard_addr = 0x0040_F008u64;
    let img_pf_guard = stub_write_u64(guard_addr, 0x99);
    let img_pf_wx = stub_write_u64(CODE_VA, 0x55);
    let img_pf_null = stub_read_u64(0);
    let img_ud: [u8; 2] = [0x0F, 0x0B];
    #[rustfmt::skip]
    let img_de: [u8; 12] = [
        0x31, 0xD2, 0x31, 0xC9, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x48, 0xF7, 0xF1,
    ];
    #[rustfmt::skip]
    let img_nc_rsp: [u8; 18] = [
        0x48, 0xC7, 0xC4, 0xFF, 0xFF, 0xFF, 0xFF,
        0x48, 0xC7, 0xC0, 0x04, 0x00, 0x00, 0x00,
        0x0F, 0x05, 0x0F, 0x0B,
    ];
    let img_ret: [u8; 6] = [0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3];

    const BULK_VA: u64 = 0x0042_0000;
    const BULK_VA_PAGE2: u64 = 0x0042_1000;
    const INLINE_VA: u64 = 0x0042_2000;
    const META_VA: u64 = INLINE_VA + 1024;
    let ipc_rw_pages = [STACK_VA, BULK_VA, BULK_VA_PAGE2, INLINE_VA];
    let mut sender_asm = R3Asm::new();
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [1, INLINE_VA, 300, 0xA001, 0, 0],
        expect_rax: 300,
        expect_rdx: 0,
    });
    sender_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointSend as u64,
        args: [1, BULK_VA, 8192, 0xB002, 0, 0],
        expect_rax: 8192,
        expect_rdx: 0,
    });
    sender_asm.emit_ud2();

    let mut recv_asm = R3Asm::new();
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [1, INLINE_VA, 512, 0, META_VA, 0],
        expect_rax: 300,
        expect_rdx: 0,
    });
    recv_asm.emit_syscall_expect(SyscallExpect {
        sel: OpSelector::EndpointRecv as u64,
        args: [1, BULK_VA, 8192, 0, META_VA + 64, 0],
        expect_rax: 8192,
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
                let ep_cur = epc(epoch_a);
                let user_cr3 = spawn_coord_worker(
                    &mut coord,
                    &mut mapper,
                    phys_alloc,
                    &mut manifest,
                    &WorkerSpec {
                        pid: pid_a,
                        epoch: ep_cur,
                        domain,
                        ep: target_ep,
                        priority: Priority::DEFAULT,
                        image: img,
                        rw_pages: &[STACK_VA],
                        create_ep: false,
                    },
                );
                let (d_pid, d_ep, _, _) = coord.dispatch_next().unwrap();
                assert_eq!((d_pid, d_ep), (pid_a, ep_cur));

                let fault = run_r3_fault(pid_a, ep_cur, user_cr3, "chaos fault cycle");
                assert!(fault.from_ring3 && fault.notification.fault == expected_kind);

                coord
                    .report_fault(
                        pid_a,
                        ep_cur,
                        fault.notification.fault,
                        fault.notification.instruction_pointer,
                        fault.notification.timestamp,
                        (&mut mapper, phys_alloc),
                    )
                    .unwrap();
                let _ = coord.pop_kernel_event();
                assert_eq!(destroy_coord_proc(&mut coord, pid_a, ep_cur, &mut mapper, phys_alloc), epc(epoch_a + 1));
                epoch_a += 1;
            }
            5 => {
                fault_cycles += 1;
                let ep_cur = epc(epoch_a);
                let user_cr3 = spawn_coord_worker(
                    &mut coord,
                    &mut mapper,
                    phys_alloc,
                    &mut manifest,
                    &WorkerSpec {
                        pid: pid_a,
                        epoch: ep_cur,
                        domain,
                        ep: target_ep,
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
                    let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, None, &mut bulk);
                    session.set_current(pid_a, ep_cur);
                    let guard = unsafe { attach_live_session(&mut session) };
                    let ex1 = unsafe { run_live_slice(pid_a, ep_cur, domain, user_cr3, &mut regs, &mut fpu, 0) };
                    assert!(matches!(ex1, LiveSliceExit::SyscallReschedule));
                    let ex2 = unsafe { run_live_slice(pid_a, ep_cur, domain, user_cr3, &mut regs, &mut fpu, 0) };
                    drop(guard);
                    match ex2 {
                        LiveSliceExit::Faulted(f) => {
                            assert!(f.from_ring3 && f.notification.fault == FaultKind::CapabilityViolation);
                        }
                        other => panic!("expected CapabilityViolation for non-canonical RSP, got {:?}", other),
                    }
                }
                assert_eq!(destroy_coord_proc(&mut coord, pid_a, ep_cur, &mut mapper, phys_alloc), epc(epoch_a + 1));
                epoch_a += 1;
            }
            6 => {
                ipc_cycles += 1;
                let ep_s = epc(epoch_a);
                let ep_r = epc(epoch_b);
                let s_cr3 = spawn_coord_worker(
                    &mut coord,
                    &mut mapper,
                    phys_alloc,
                    &mut manifest,
                    &WorkerSpec {
                        pid: pid_a,
                        epoch: ep_s,
                        domain,
                        ep: target_ep,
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
                    &WorkerSpec {
                        pid: pid_b,
                        epoch: ep_r,
                        domain,
                        ep: target_ep,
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
                    let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, None, &mut bulk);
                    session.set_current(pid_a, ep_s);
                    let guard = unsafe { attach_live_session(&mut session) };
                    let sf = run_r3_fault(pid_a, ep_s, s_cr3, "chaos IPC sender ud2");
                    assert_eq!(sf.notification.fault, FaultKind::IllegalInstruction);
                    drop(guard);
                }
                coord.yield_running(pid_a, ep_s).unwrap();

                assert_eq!(coord.dispatch_next().unwrap().0, pid_b);
                {
                    let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, None, &mut bulk);
                    session.set_current(pid_b, ep_r);
                    let guard = unsafe { attach_live_session(&mut session) };
                    let rf = run_r3_fault(pid_b, ep_r, r_cr3, "chaos IPC receiver ud2");
                    assert_eq!(rf.notification.fault, FaultKind::IllegalInstruction);
                    drop(guard);
                }
                assert_eq!((bulk.active_count(), bulk.held_frame_count()), (0, 0));

                let mut rx_inline = [0u8; 300];
                unsafe {
                    copy_from_user_in_cr3(r_cr3, INLINE_VA, &mut rx_inline).unwrap();
                    copy_from_user_in_cr3(r_cr3, BULK_VA, &mut *rx_bulk).unwrap();
                }
                assert_eq!(rx_inline, tx_inline);
                assert_eq!(&*rx_bulk, &*tx_bulk);

                assert_eq!(destroy_coord_proc(&mut coord, pid_a, ep_s, &mut mapper, phys_alloc), epc(epoch_a + 1));
                assert_eq!(destroy_coord_proc(&mut coord, pid_b, ep_r, &mut mapper, phys_alloc), epc(epoch_b + 1));
                epoch_a += 1;
                epoch_b += 1;
            }
            _ => {
                rehydrate_cycles += 1;
                let ep1 = epc(epoch_a);
                let ep2 = epc(epoch_a + 1);
                let base_a = 0x4000_0000usize + (((next_rand() as usize) & 0x3F) << 16);
                let base_b = 0x4100_0000usize + (((next_rand() as usize) & 0x3F) << 16);
                let state_val = ((cycle & 0xFF) as u32) + 1;
                let canary = 0xCAFE_0000_0000_0000u64 ^ (cycle.wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let muts = [SlotMutation {
                    target_slot: CapSlot(1),
                    op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                        endpoint: target_ep,
                        rights: EpRights::SendRecv,
                    }),
                }];

                coord
                    .create_process_shell(
                        CreateProcessShellSpec {
                            pid: pid_a,
                            epoch: ep1,
                            domain: dom_h,
                            caller: None,
                            initial_mutations: &[],
                        },
                        |_, _| Err(CapError::InvalidGrantSpec),
                        &mut mapper,
                        phys_alloc,
                    )
                    .unwrap();
                fill_native_manifest(&mut manifest, pid_a, ep1, CODE_VA, img_ret.len() as u64, &[]);
                let res1 = ResolvedGrantTable::prepare(coord.runtime(), None, dom_h, dom_h, None, &muts).unwrap();
                let req1 = ConstructRequest {
                    pid: pid_a,
                    epoch: ep1,
                    target_domain: dom_h,
                    grant_domain: dom_h,
                    manifest: &manifest,
                    budget: DEFAULT_BUDGET,
                    image_bytes: &img_ret,
                    install_mutations: &muts,
                    allow_systemv_amd64: false,
                    synth_va_base: base_a,
                    synth_va_limit: USER_SPACE_VA_LIMIT,
                    core: 0,
                    rehydrated_from_epoch: None,
                };
                coord.construct_process(&req1, None, (&mut mapper, phys_alloc), |s, r| res1.resolve(s, r)).unwrap();
                coord.activate_process(pid_a, ep1, target_ep, Priority::DEFAULT).unwrap();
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
                assert_eq!(coord.capture_process_frame(pid_a, ep1, &mapper, &mut captured).unwrap(), 64);
                assert_eq!(destroy_coord_proc(&mut coord, pid_a, ep1, &mut mapper, phys_alloc), ep2);

                coord
                    .create_process_shell(
                        CreateProcessShellSpec {
                            pid: pid_a,
                            epoch: ep2,
                            domain: dom_h,
                            caller: None,
                            initial_mutations: &[],
                        },
                        |_, _| Err(CapError::InvalidGrantSpec),
                        &mut mapper,
                        phys_alloc,
                    )
                    .unwrap();
                fill_native_manifest(&mut manifest, pid_a, ep2, CODE_VA, img_ret.len() as u64, &[]);
                let res2 = ResolvedGrantTable::prepare(coord.runtime(), None, dom_h, dom_h, None, &muts).unwrap();
                let req2 = ConstructRequest {
                    pid: pid_a,
                    epoch: ep2,
                    target_domain: dom_h,
                    grant_domain: dom_h,
                    manifest: &manifest,
                    budget: DEFAULT_BUDGET,
                    image_bytes: &img_ret,
                    install_mutations: &muts,
                    allow_systemv_amd64: false,
                    synth_va_base: base_b,
                    synth_va_limit: USER_SPACE_VA_LIMIT,
                    core: 0,
                    rehydrated_from_epoch: Some(ep1),
                };
                coord
                    .construct_process_with_rehydration(
                        &req2,
                        (Some(&captured), None),
                        (&mut mapper, phys_alloc),
                        |s, r| res2.resolve(s, r),
                    )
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
                assert_eq!(destroy_coord_proc(&mut coord, pid_a, ep2, &mut mapper, phys_alloc), epc(epoch_a + 2));
                epoch_a += 2;
            }
        }

        if (cycle + 1) % 25 == 0 {
            assert!(coord.verify_invariants().is_ok());
            assert_eq!(phys_alloc.free_frame_count(), free_before);
        }
    }

    let elapsed_tsc = idt::read_tsc().wrapping_sub(tsc_start);
    let _ = coord.close_endpoint(target_ep, &mut mapper, phys_alloc).unwrap();
    assert!(coord.verify_invariants().is_ok());
    assert_eq!((bulk.active_count(), bulk.held_frame_count()), (0, 0));
    assert_eq!(phys_alloc.free_frame_count(), free_before);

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

const M7_PID_A: ProcessId = pid(701);
const M7_PID_B: ProcessId = pid(702);
const M7_PID_C: ProcessId = pid(703);
const M7_DOM_A: DomainId = dom(11);
const M7_DOM_B: DomainId = dom(22);

const M7_PER_BUCKET_EVENTS: usize = 8;
const M7_OVERFLOW_EVENTS_PER_CORE: usize = 80;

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

    assert_eq!(crate::arch::core_id(), core_id);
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
    use halos_trace::{AggregationTable, ProbeEvent, ProbeProvider, probe_id};

    serial_print!("x86_m7_htrace_per_cpu_ring_smp_and_scope_confinement... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let online = crate::arch::smp::online_cpu_count();
    assert!(online >= 1);

    htrace::set_enabled_mask(ProbeProvider::NONE);
    let seqs_before_disabled = htrace::snapshot_write_seqs();
    htrace::emit_probe(ProbeEvent::new(
        ProbeProvider::SYSCALL,
        probe_id::SYSCALL_EXIT,
        M7_PID_A,
        M7_DOM_A,
        [1, 2, 3, 4],
    ));
    assert_eq!(htrace::snapshot_write_seqs(), seqs_before_disabled);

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

    let expected_total = 3 * M7_PER_BUCKET_EVENTS * online;
    let st_sys = htrace::drain_with_cursors(&mut cur_sys, TraceScope::System, &mut *drain_buf);
    assert_eq!((st_sys.overwritten_missed, st_sys.read), (0, expected_total));

    let mut per_core_counts = [0usize; crate::arch::acpi::MAX_CPUS];
    let mut agg = AggregationTable::new();
    for evt in &drain_buf[..st_sys.read] {
        let c = evt.cpu_id as usize;
        assert!(c < online && evt.timestamp_tsc != 0);
        per_core_counts[c] += 1;
        assert!(agg.record(evt.probe_id as u64, evt.arg2));
    }
    for &cnt in per_core_counts.iter().take(online) {
        assert_eq!(cnt, 3 * M7_PER_BUCKET_EVENTS);
    }
    assert_eq!(agg.len(), 3);
    assert_eq!(
        agg.get(probe_id::SYSCALL_EXIT as u64).unwrap().count,
        (M7_PER_BUCKET_EVENTS * online) as u64
    );

    let st_pid_a = htrace::drain_with_cursors(&mut cur_pid_a, TraceScope::Process(M7_PID_A), &mut *drain_buf);
    assert_eq!((st_pid_a.overwritten_missed, st_pid_a.read), (0, M7_PER_BUCKET_EVENTS * online));
    for evt in &drain_buf[..st_pid_a.read] {
        assert_eq!((evt.pid, evt.domain), (M7_PID_A.get(), M7_DOM_A.get()));
    }

    let st_dom_b = htrace::drain_with_cursors(&mut cur_dom_b, TraceScope::Domain(M7_DOM_B), &mut *drain_buf);
    assert_eq!((st_dom_b.overwritten_missed, st_dom_b.read), (0, 2 * M7_PER_BUCKET_EVENTS * online));
    for evt in &drain_buf[..st_dom_b.read] {
        assert_eq!(evt.domain, M7_DOM_B.get());
        assert_ne!(evt.pid, M7_PID_A.get());
    }

    crate::arch::smp::run_on_all_aps(m7_overflow_probe_worker);

    let st_sys_ov = htrace::drain_with_cursors(&mut cur_sys, TraceScope::System, &mut *drain_buf);
    assert_eq!(st_sys_ov.read, htrace::HTRACE_RING_SLOTS * online);
    assert_eq!(
        st_sys_ov.overwritten_missed,
        ((M7_OVERFLOW_EVENTS_PER_CORE - htrace::HTRACE_RING_SLOTS) * online) as u64
    );

    let st_pid_ov = htrace::drain_with_cursors(&mut cur_pid_a, TraceScope::Process(M7_PID_A), &mut *drain_buf);
    assert_eq!((st_pid_ov.read, st_pid_ov.overwritten_missed), (0, 0));

    htrace::set_enabled_mask(ProbeProvider::NONE);
    assert_eq!(htrace::enabled_mask(), ProbeProvider::NONE);
    assert_eq!(phys_alloc.free_frame_count(), free_before);

    serial_println!(
        "[ok] (online={} CPUs, sys={}, pid_a={}, dom_b={}, overflow_missed={}, 0 leaks)",
        online, st_sys.read, st_pid_a.read, st_dom_b.read, st_sys_ov.overwritten_missed,
    );
}

#[test_case]
fn x86_m7_htrace_cap_revocation_and_wx_intact() {
    use crate::arch::paging::write_cr3_phys;
    use crate::arch::security;
    use crate::kernel::htrace;
    use halos_trace::{PROBE_EVENT_WIRE_SIZE, ProbeEvent, ProbeProvider, TraceSessionStatus, probe_id};

    serial_print!("x86_m7_htrace_cap_revocation_and_wx_intact... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let cr4_before = security::read_cr4_raw();

    static M7_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M7_COORD: Mutex<KernelCoordinator<8>> = Mutex::new(KernelCoordinator::new());
    let mut coord = M7_COORD.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut bulk = BulkTransferPool::new();
    let mut manifest = M7_MANIFEST.lock();

    let (pid_core, pid_worker, pid_tracer) = (pid(1), pid(2), pid(3));
    let (dom_core, dom_worker, dom_tracer) = (dom(10), dom(20), dom(30));
    let (ep_core, ep_worker, ep_tracer) = (ep(701), ep(702), ep(703));
    let (e1, e2) = (Epoch::INITIAL, epc(2));

    let dom_core_h = ensure_domain(&mut coord, dom_core, DomainPolicy::SENTINEL_CORE_ROOT);
    let dom_worker_h = ensure_domain(&mut coord, dom_worker, DomainPolicy::SENTINEL_CORE_ROOT);
    let dom_tracer_h = ensure_domain(&mut coord, dom_tracer, DomainPolicy::SENTINEL_CORE_ROOT);
    coord.create_endpoint(ep_core, dom_core_h, e1).unwrap();
    coord.create_endpoint(ep_worker, dom_worker_h, e1).unwrap();
    coord.create_endpoint(ep_tracer, dom_tracer_h, e1).unwrap();

    const BUF_VA: u64 = 0x0000_0000_0050_0000;
    const STATUS_VA: u64 = BUF_VA + 2048;
    const MISSED_VA: u64 = BUF_VA + 2112;
    const TRACE_WIRE_VA: u64 = BUF_VA + 2200;
    const CMD_WIRE_VA: u64 = BUF_VA + 2500;
    const UNMAPPED_USER_VA: u64 = 0x0000_0000_0099_0000;
    let nop_img: [u8; 4] = [0x90, 0x90, 0x0F, 0x0B];

    let core_cr3 = spawn_coord_worker(
        &mut coord,
        &mut mapper,
        phys_alloc,
        &mut manifest,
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

    // Install SupervisorCore authority into pid_core slot 2.
    let core_slot = CapSlot(2);
    {
        let mut reclaimer = TestNoopReclaimer;
        let muts = [SlotMutation {
            target_slot: core_slot,
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: dom_core,
                rights: CapClass::SENTINEL_CORE,
            }),
        }];
        let resolved = ResolvedGrantTable::prepare(coord.runtime(), None, dom_core_h, dom_core_h, None, &muts).unwrap();
        coord
            .runtime_mut()
            .rebind_capabilities(pid_core, e1, None, &muts, |s, r| resolved.resolve(s, r), &mut reclaimer)
            .unwrap();
    }

    let boot_cr3 = active_cr3_phys();
    let sessions_before = htrace::active_session_count();
    htrace::set_enabled_mask(ProbeProvider::NONE);

    // Helper: dispatch RebindCapabilitiesCmd from pid_core's CR3.
    let run_core_rebind = |session: &mut LiveKernelSession<'_, 8>, cmd: &RebindCapabilitiesCmd| -> SyscallStatus {
        let mut wire = [0u8; 256];
        let len = cmd.encode_to_slice(&mut wire).unwrap();
        unsafe {
            copy_to_user_in_cr3(core_cr3, CMD_WIRE_VA, &wire[..len]).unwrap();
            write_cr3_phys(core_cr3);
        }
        session.set_current(pid_core, e1);
        let mut f = make_frame(
            OpSelector::RebindCapabilities,
            [core_slot.0 as u64, CMD_WIRE_VA, len as u64, 0, 0, 0],
        );
        session.dispatch_syscall(&mut f);
        unsafe { write_cr3_phys(boot_cr3) };
        SyscallStatus::from_u64(f.ret_status).unwrap()
    };

    let emit_user_usdt = |session: &mut LiveKernelSession<'_, 8>,
                          caller_pid: ProcessId,
                          caller_epoch: Epoch,
                          caller_cr3: u64,
                          event_id: u32,
                          args: &[u64; 4]| {
        let mut wire = [0u8; 64];
        let len = TraceRecord::new(event_id, TraceLevel::Info, 0, args)
            .encode_to_slice(&mut wire)
            .unwrap();
        unsafe {
            copy_to_user_in_cr3(caller_cr3, TRACE_WIRE_VA, &wire[..len]).unwrap();
            write_cr3_phys(caller_cr3);
        }
        session.set_current(caller_pid, caller_epoch);
        let mut f = make_frame(OpSelector::Trace, [TRACE_WIRE_VA, len as u64, 0, 0, 0, 0]);
        session.dispatch_syscall(&mut f);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(f.ret_status, SyscallStatus::Ok as u64);
    };

    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, None, &mut bulk);

        // Install Process(pid_worker) + Domain(dom_worker) TraceSessions into worker,
        // and System TraceSession into tracer via atomic RebindCapabilitiesCmd!
        let worker_proc_slot = CapSlot(3);
        let worker_dom_slot = CapSlot(4);
        let tracer_sys_slot = CapSlot(3);
        {
            let mut cmd = RebindCapabilitiesCmd::new(pid_worker, e1);
            cmd.push_mutation(SlotMutation {
                target_slot: worker_proc_slot,
                op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                    scope: TraceScope::Process(pid_worker),
                    rights: TraceClass::ALL,
                    ring_pages_per_cpu: 1,
                    exclude_owner_domain: false,
                }),
            })
            .unwrap();
            cmd.push_mutation(SlotMutation {
                target_slot: worker_dom_slot,
                op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                    scope: TraceScope::Domain(dom_worker),
                    rights: TraceClass::ALL,
                    ring_pages_per_cpu: 1,
                    exclude_owner_domain: false,
                }),
            })
            .unwrap();
            assert_eq!(run_core_rebind(&mut session, &cmd), SyscallStatus::Ok);
        }
        {
            let mut cmd = RebindCapabilitiesCmd::new(pid_tracer, e1);
            cmd.push_mutation(SlotMutation {
                target_slot: tracer_sys_slot,
                op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                    scope: TraceScope::System,
                    rights: TraceClass::ALL,
                    ring_pages_per_cpu: 1,
                    exclude_owner_domain: false,
                }),
            })
            .unwrap();
            assert_eq!(run_core_rebind(&mut session, &cmd), SyscallStatus::Ok);
        }
        assert_eq!(htrace::active_session_count(), sessions_before + 3);

        // Process-scoped and Domain-scoped caps MUST be denied TRACE_SESSION_CONFIGURE!
        session.set_current(pid_worker, e1);
        for scoped_slot in [worker_proc_slot, worker_dom_slot] {
            let mut f = make_frame(
                OpSelector::CapInvoke,
                [
                    scoped_slot.0 as u64,
                    cap_invoke::TRACE_SESSION_CONFIGURE,
                    ProbeProvider::ALL.bits() as u64,
                    0,
                    0,
                    0,
                ],
            );
            session.dispatch_syscall(&mut f);
            assert_eq!(f.ret_status, SyscallStatus::PermissionDenied as u64);
            assert_eq!(htrace::enabled_mask(), ProbeProvider::NONE);
        }

        // Faulting out_status_ptr MUST fail with InvalidArgument and NOT mutate mask!
        unsafe { write_cr3_phys(tracer_cr3) };
        session.set_current(pid_tracer, e1);
        let mut f_cfg_fault = make_frame(
            OpSelector::CapInvoke,
            [
                tracer_sys_slot.0 as u64,
                cap_invoke::TRACE_SESSION_CONFIGURE,
                ProbeProvider::ALL.bits() as u64,
                UNMAPPED_USER_VA,
                cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE as u64,
                0,
            ],
        );
        session.dispatch_syscall(&mut f_cfg_fault);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(f_cfg_fault.ret_status, SyscallStatus::InvalidArgument as u64);
        assert_eq!(htrace::enabled_mask(), ProbeProvider::NONE);

        // System-scoped cap enables USDT|CAP|FAULT and writes canonical 40-byte TraceSessionStatus (QA-009)!
        unsafe { write_cr3_phys(tracer_cr3) };
        session.set_current(pid_tracer, e1);
        let mask_want = ProbeProvider::USDT.union(ProbeProvider::CAP).union(ProbeProvider::FAULT);
        let mut f_cfg = make_frame(
            OpSelector::CapInvoke,
            [
                tracer_sys_slot.0 as u64,
                cap_invoke::TRACE_SESSION_CONFIGURE,
                mask_want.bits() as u64,
                STATUS_VA,
                cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE as u64,
                0,
            ],
        );
        session.dispatch_syscall(&mut f_cfg);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(f_cfg.ret_status, SyscallStatus::Ok as u64);
        assert_eq!(f_cfg.ret_val, mask_want.bits() as u64);

        let mut st_bytes = [0u8; cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE];
        unsafe { copy_from_user_in_cr3(tracer_cr3, STATUS_VA, &mut st_bytes).unwrap() };
        let st_dec = TraceSessionStatus::decode_bytes(&st_bytes).expect("valid 40-byte TraceSessionStatus");
        assert_eq!(st_dec.session_provider_mask, mask_want.bits());
        assert_eq!(st_dec.ring_slots_per_cpu, htrace::HTRACE_RING_SLOTS as u64);

        // Emit USDT events from worker (0x7001) and tracer (0x7002).
        emit_user_usdt(&mut session, pid_worker, e1, worker_cr3, 0x7001, &[0xAAAA, 0xBBBB, 0xCCCC, 0]);
        emit_user_usdt(&mut session, pid_tracer, e1, tracer_cr3, 0x7002, &[0xDDDD, 0xEEEE, 0xFFFF, 0]);

        // Drain rollback atomicity on faulting user pointers preserves cursor!
        unsafe { write_cr3_phys(worker_cr3) };
        session.set_current(pid_worker, e1);
        let mut f_bad_m = make_frame(
            OpSelector::CapInvoke,
            [worker_proc_slot.0 as u64, cap_invoke::TRACE_SESSION_DRAIN, BUF_VA, (16 * PROBE_EVENT_WIRE_SIZE) as u64, 16, UNMAPPED_USER_VA],
        );
        session.dispatch_syscall(&mut f_bad_m);
        assert_eq!(f_bad_m.ret_status, SyscallStatus::InvalidArgument as u64);

        let mut f_drain_w = make_frame(
            OpSelector::CapInvoke,
            [worker_proc_slot.0 as u64, cap_invoke::TRACE_SESSION_DRAIN, BUF_VA, (16 * PROBE_EVENT_WIRE_SIZE) as u64, 16, MISSED_VA],
        );
        session.dispatch_syscall(&mut f_drain_w);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(f_drain_w.ret_status, SyscallStatus::Ok as u64);
        let (w_count, _) = cap_invoke::unpack_trace_drain_rax(f_drain_w.ret_val);
        assert!(w_count >= 1);
        let mut found_w = false;
        for i in 0..(w_count as usize) {
            let mut raw = [0u8; PROBE_EVENT_WIRE_SIZE];
            unsafe { copy_from_user_in_cr3(worker_cr3, BUF_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut raw).unwrap() };
            let evt = ProbeEvent::decode_bytes(&raw).unwrap();
            assert_eq!(evt.pid, pid_worker.get());
            if evt.probe_id == probe_id::USDT_USER && evt.arg0 == 0x7001 {
                found_w = true;
            }
        }
        assert!(found_w);

        // System tracer sees BOTH 0x7001 and 0x7002.
        unsafe { write_cr3_phys(tracer_cr3) };
        session.set_current(pid_tracer, e1);
        let mut f_drain_t = make_frame(
            OpSelector::CapInvoke,
            [tracer_sys_slot.0 as u64, cap_invoke::TRACE_SESSION_DRAIN, BUF_VA, (32 * PROBE_EVENT_WIRE_SIZE) as u64, 32, MISSED_VA],
        );
        session.dispatch_syscall(&mut f_drain_t);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(f_drain_t.ret_status, SyscallStatus::Ok as u64);
        let (t_count, _) = cap_invoke::unpack_trace_drain_rax(f_drain_t.ret_val);
        let (mut saw_w, mut saw_t) = (false, false);
        for i in 0..(t_count as usize) {
            let mut raw = [0u8; PROBE_EVENT_WIRE_SIZE];
            unsafe { copy_from_user_in_cr3(tracer_cr3, BUF_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut raw).unwrap() };
            let evt = ProbeEvent::decode_bytes(&raw).unwrap();
            if evt.probe_id == probe_id::USDT_USER && evt.arg0 == 0x7001 {
                saw_w = true;
            }
            if evt.probe_id == probe_id::USDT_USER && evt.arg0 == 0x7002 {
                saw_t = true;
            }
        }
        assert!(saw_w && saw_t);

        // Atomic SlotOp::Revoke destroys tracer's TraceSession via Ring0Reclaimer!
        {
            let mut cmd = RebindCapabilitiesCmd::new(pid_tracer, e1);
            cmd.push_mutation(SlotMutation {
                target_slot: tracer_sys_slot,
                op: SlotOp::Revoke,
            })
            .unwrap();
            assert_eq!(run_core_rebind(&mut session, &cmd), SyscallStatus::Ok);
        }
        assert_eq!(htrace::active_session_count(), sessions_before + 2);

        session.set_current(pid_tracer, e1);
        let mut f_rev = make_frame(
            OpSelector::CapInvoke,
            [tracer_sys_slot.0 as u64, cap_invoke::TRACE_SESSION_CONFIGURE, 0, 0, 0, 0],
        );
        session.dispatch_syscall(&mut f_rev);
        assert_eq!(f_rev.ret_status, SyscallStatus::InvalidCapability as u64);

        // Emit secret event 0x7099 during revoked window, re-mint fresh TraceSession, prove 0x7099 never leaks!
        emit_user_usdt(&mut session, pid_worker, e1, worker_cr3, 0x7099, &[0xDEAD, 0, 0, 0]);
        {
            let mut cmd = RebindCapabilitiesCmd::new(pid_tracer, e1);
            cmd.push_mutation(SlotMutation {
                target_slot: tracer_sys_slot,
                op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                    scope: TraceScope::System,
                    rights: TraceClass::ALL,
                    ring_pages_per_cpu: 1,
                    exclude_owner_domain: false,
                }),
            })
            .unwrap();
            assert_eq!(run_core_rebind(&mut session, &cmd), SyscallStatus::Ok);
        }
        unsafe { write_cr3_phys(tracer_cr3) };
        session.set_current(pid_tracer, e1);
        let mut f_rem = make_frame(
            OpSelector::CapInvoke,
            [tracer_sys_slot.0 as u64, cap_invoke::TRACE_SESSION_DRAIN, BUF_VA, (16 * PROBE_EVENT_WIRE_SIZE) as u64, 16, MISSED_VA],
        );
        session.dispatch_syscall(&mut f_rem);
        unsafe { write_cr3_phys(boot_cr3) };
        let (rem_cnt, _) = cap_invoke::unpack_trace_drain_rax(f_rem.ret_val);
        for i in 0..(rem_cnt as usize) {
            let mut raw = [0u8; PROBE_EVENT_WIRE_SIZE];
            unsafe { copy_from_user_in_cr3(tracer_cr3, BUF_VA + (i * PROBE_EVENT_WIRE_SIZE) as u64, &mut raw).unwrap() };
            assert_ne!(ProbeEvent::decode_bytes(&raw).unwrap().arg0, 0x7099);
        }

        // Destroy all 3 processes through LiveKernelSession so Ring0Reclaimer destroys all TraceSessions!
        assert_eq!(session.destroy_process_and_clear(pid_worker, e1).unwrap(), e2);
        assert_eq!(session.destroy_process_and_clear(pid_tracer, e1).unwrap(), e2);
        assert_eq!(session.destroy_process_and_clear(pid_core, e1).unwrap(), e2);
    }

    htrace::set_enabled_mask(ProbeProvider::NONE);
    assert_eq!(htrace::active_session_count(), sessions_before);
    let _ = coord.close_endpoint(ep_core, &mut mapper, phys_alloc).unwrap();
    let _ = coord.close_endpoint(ep_worker, &mut mapper, phys_alloc).unwrap();
    let _ = coord.close_endpoint(ep_tracer, &mut mapper, phys_alloc).unwrap();
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(security::read_cr4_raw(), cr4_before);
    let (_, text_flags) = lookup_kernel_pte(kernel_text_start_va()).expect(".text mapped");
    assert!(
        text_flags.contains(PageTableFlags::PRESENT)
            && !text_flags.contains(PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE | PageTableFlags::USER_ACCESSIBLE)
    );
    assert_eq!(phys_alloc.free_frame_count(), free_before);

    serial_println!("[ok] (TraceSession 40B QA-009 + proc-scope denied + atomic revoke + reclaimer cleanup + W^X intact + 0 leaks)");
}

// ═══════════════════════════════════════════════════════════════════════════════
// HALOS v0.6-M1 MANDATORY BARE-METAL EXIT GATE TESTS
// ═══════════════════════════════════════════════════════════════════════════════

#[test_case]
fn x86_v06_m1_text_reloc_wx_and_pt_tls_rejection() {
    serial_print!("x86_v06_m1_text_reloc_wx_and_pt_tls_rejection... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    static M1_MEM_TABLE: Mutex<ProcessMemoryTable<X86PageTableRoot, 4>> =
        Mutex::new(ProcessMemoryTable::new());
    static M1_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M1_DOMAINS: Mutex<DomainTable> = Mutex::new(DomainTable::new());

    let mut domains = M1_DOMAINS.lock();
    let dom_h = domains
        .create_root(dom(901), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mut table = M1_MEM_TABLE.lock();
    let mut manifest = M1_MANIFEST.lock();
    let mut reclaimer = TestNoopReclaimer;

    let mut image = [0u8; 64];
    image[0..2].copy_from_slice(&[0x0F, 0x0B]); // ud2

    // 1. X86PageMapper::map_page MUST reject Protection::None (`HALOS-MEMORY-SPEC §4.4`).
    {
        let mut root = mapper.create_root().unwrap();
        let f = phys_alloc.alloc_frame(FrameState::UserRam).unwrap();
        assert_eq!(
            mapper.map_page(&mut root, VirtAddr(CODE_VA as usize), f.id(), Protection::None),
            Err(MemError::InvalidProtection)
        );
        phys_alloc.free_frame(f, FrameState::UserRam);
        mapper.destroy_root(root);
        assert_eq!(phys_alloc.free_frame_count(), free_before);
    }

    // 2. NO-TEXT-RELOC-EVER: relocation targeting ReadExecute (.text) MUST be rejected with 0 leaks!
    *manifest = ManifestBuf::new(
        pid(901),
        Epoch::INITIAL,
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
        CODE_VA,
    );
    manifest
        .push_segment(Segment {
            virt_addr: CODE_VA,
            file_size: 16,
            mem_size: FRAME_SIZE as u64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    manifest
        .push_relocation(Relocation {
            at_virt_addr: CODE_VA + 8,
            kind: RelocationKind::Relative64,
            addend: 0x1234,
        })
        .unwrap();
    {
        let mut cspace = CSpace::new();
        let req = ConstructRequest {
            pid: pid(901),
            epoch: Epoch::INITIAL,
            target_domain: dom_h,
            grant_domain: dom_h,
            manifest: &manifest,
            budget: DEFAULT_BUDGET,
            image_bytes: &image,
            install_mutations: &[],
            allow_systemv_amd64: false,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: 0,
            rehydrated_from_epoch: None,
        };
        let mut services = ConstructServices {
            mapper: &mut mapper,
            frame_alloc: phys_alloc,
            domains: &mut domains,
            reclaimer: &mut reclaimer,
        };
        assert_eq!(
            construct_address_space(&req, &mut *table, &mut services, &mut cspace, None, |_, _| Err(CapError::InvalidGrantSpec)),
            Err(MemError::TextRelocationForbidden { index: 0 })
        );
        assert_eq!(phys_alloc.free_frame_count(), free_before);
    }

    // 3. NO-TEXT-RELOC-EVER: relocation targeting ReadOnly (.rodata) MUST be rejected with 0 leaks!
    *manifest = ManifestBuf::new(
        pid(901),
        Epoch::INITIAL,
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
        CODE_VA,
    );
    manifest
        .push_segment(Segment {
            virt_addr: CODE_VA,
            file_size: 16,
            mem_size: FRAME_SIZE as u64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    manifest
        .push_segment(Segment {
            virt_addr: DATA_VA,
            file_size: 16,
            mem_size: FRAME_SIZE as u64,
            source_offset: 0,
            perms: SegmentPerms::ReadOnly,
        })
        .unwrap();
    manifest
        .push_relocation(Relocation {
            at_virt_addr: DATA_VA,
            kind: RelocationKind::Absolute64,
            addend: 0xDEAD_BEEF,
        })
        .unwrap();
    {
        let mut cspace = CSpace::new();
        let req = ConstructRequest {
            pid: pid(901),
            epoch: Epoch::INITIAL,
            target_domain: dom_h,
            grant_domain: dom_h,
            manifest: &manifest,
            budget: DEFAULT_BUDGET,
            image_bytes: &image,
            install_mutations: &[],
            allow_systemv_amd64: false,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: 0,
            rehydrated_from_epoch: None,
        };
        let mut services = ConstructServices {
            mapper: &mut mapper,
            frame_alloc: phys_alloc,
            domains: &mut domains,
            reclaimer: &mut reclaimer,
        };
        assert_eq!(
            construct_address_space(&req, &mut *table, &mut services, &mut cspace, None, |_, _| Err(CapError::InvalidGrantSpec)),
            Err(MemError::TextRelocationForbidden { index: 0 })
        );
        assert_eq!(phys_alloc.free_frame_count(), free_before);
    }

    // 4. PT_TLS on stackless image MUST be rejected with 0 leaks!
    *manifest = ManifestBuf::new(
        pid(901),
        Epoch::INITIAL,
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
        CODE_VA,
    );
    manifest
        .push_segment(Segment {
            virt_addr: CODE_VA,
            file_size: 16,
            mem_size: FRAME_SIZE as u64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    manifest.tls = Some(TlsTemplate {
        source_offset: 0,
        file_size: 16,
        mem_size: 32,
        align: 16,
    });
    {
        let mut cspace = CSpace::new();
        let req = ConstructRequest {
            pid: pid(901),
            epoch: Epoch::INITIAL,
            target_domain: dom_h,
            grant_domain: dom_h,
            manifest: &manifest,
            budget: DEFAULT_BUDGET,
            image_bytes: &image,
            install_mutations: &[],
            allow_systemv_amd64: false,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: 0,
            rehydrated_from_epoch: None,
        };
        let mut services = ConstructServices {
            mapper: &mut mapper,
            frame_alloc: phys_alloc,
            domains: &mut domains,
            reclaimer: &mut reclaimer,
        };
        assert_eq!(
            construct_address_space(&req, &mut *table, &mut services, &mut cspace, None, |_, _| Err(CapError::InvalidGrantSpec)),
            Err(MemError::TlsForbiddenInStackless)
        );
        assert_eq!(phys_alloc.free_frame_count(), free_before);
    }

    // 5. SegmentPerms::RelRo (ReadOnlyAfterReloc): relocated in PHYS_MAP_BASE BEFORE mapping,
    //    mapped final hardware Protection::ReadOnly (verified via lookup + CR0.WP write #PF)!
    *manifest = ManifestBuf::new(
        pid(901),
        Epoch::INITIAL,
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
        CODE_VA,
    );
    manifest.load_bias = 0x0010_0000;
    manifest
        .push_segment(Segment {
            virt_addr: CODE_VA,
            file_size: 16,
            mem_size: FRAME_SIZE as u64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    manifest
        .push_segment(Segment {
            virt_addr: DATA_VA,
            file_size: 16,
            mem_size: FRAME_SIZE as u64,
            source_offset: 0,
            perms: SegmentPerms::RelRo,
        })
        .unwrap();
    manifest
        .push_relocation(Relocation {
            at_virt_addr: DATA_VA + 8,
            kind: RelocationKind::Relative64,
            addend: 0x2000,
        })
        .unwrap();
    {
        let mut cspace = CSpace::new();
        let req = ConstructRequest {
            pid: pid(901),
            epoch: Epoch::INITIAL,
            target_domain: dom_h,
            grant_domain: dom_h,
            manifest: &manifest,
            budget: DEFAULT_BUDGET,
            image_bytes: &image,
            install_mutations: &[],
            allow_systemv_amd64: false,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: 0,
            rehydrated_from_epoch: None,
        };
        let mut services = ConstructServices {
            mapper: &mut mapper,
            frame_alloc: phys_alloc,
            domains: &mut domains,
            reclaimer: &mut reclaimer,
        };
        construct_address_space(&req, &mut *table, &mut services, &mut cspace, None, |_, _| {
            Err(CapError::InvalidGrantSpec)
        })
        .expect("RelRo segment must relocate via PHYS_MAP_BASE and map final ReadOnly");

        let pm = table.get(pid(901), Epoch::INITIAL).unwrap();
        let biased_relro_va = DATA_VA + manifest.load_bias;
        let (_, prot) = mapper
            .lookup(&pm.space.root, VirtAddr(biased_relro_va as usize))
            .expect("RelRo page mapped");
        assert_eq!(prot, Protection::ReadOnly, "RelRo MUST be mapped final ReadOnly");
        let mut reloc_bytes = [0u8; 8];
        read_virt_bytes(&mapper, &pm.space.root, biased_relro_va + 8, &mut reloc_bytes).unwrap();
        assert_eq!(u64::from_le_bytes(reloc_bytes), manifest.load_bias + 0x2000);
        // Hardware CR0.WP confirms PTE is strictly non-writable!
        assert_eq!(
            unsafe { copy_to_user_in_cr3(pm.space.root.pml4_phys(), biased_relro_va, b"TAMPER!!") },
            Err(UaccessError::Fault(biased_relro_va))
        );
        table
            .destroy_process(pid(901), Epoch::INITIAL, &mut mapper, phys_alloc, &mut domains)
            .unwrap();
    }

    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (NO-TEXT-RELOC-EVER + RelRo PHYS_MAP_BASE->RO + Protection::None + PT_TLS rejected + 0 leaks)");
}

#[test_case]
fn x86_v06_m1_domain_policy_berth_ceiling_and_lease_auto_revoke() {
    serial_print!("x86_v06_m1_domain_policy_berth_ceiling_and_lease_auto_revoke... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    static mut M1_LEASE_BUNDLE: [u8; 256] = [0u8; 256];
    let img_payload = b"HALOS-V06-M1-LEASED-IMAGE-BYTES!";
    let data_start = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
    let total_len = data_start + img_payload.len();
    let bundle_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(M1_LEASE_BUNDLE);
        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 1,
            total_size: total_len as u64,
            bundle_blake3: [0u8; 32],
        };
        let e = BundleEntry {
            name: encode_name("test.elf").unwrap(),
            kind: BundleKind::ElfImage,
            offset: data_start as u64,
            len: img_payload.len() as u64,
            entry_blake3: halos_hash::hash(img_payload),
        };
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut buf[BUNDLE_HEADER_SIZE..data_start], &e).unwrap();
        buf[data_start..total_len].copy_from_slice(img_payload);
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..total_len]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        &buf[..total_len]
    };
    let registry = BootModuleRegistry::load_from_bundle_slice(bundle_slice).unwrap();
    let mod_rec = registry.find_by_name("test.elf").unwrap();

    static M1_COORD: Mutex<KernelCoordinator<8>> = Mutex::new(KernelCoordinator::new());
    static M1_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static M1_BULK: Mutex<BulkTransferPool> = Mutex::new(BulkTransferPool::new());

    let mut coord = M1_COORD.lock();
    let mut manifest = M1_MANIFEST.lock();
    let mut bulk = M1_BULK.lock();

    let (core_dom, berth_dom, sub_parent_dom, sub_child_dom) = (dom(910), dom(911), dom(912), dom(913));
    let core_dom_h = coord
        .create_root_domain(core_dom, DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let berth_dom_h = coord
        .create_child_domain(core_dom_h, berth_dom, DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();
    let sub_parent_h = coord
        .create_child_domain(core_dom_h, sub_parent_dom, DomainPolicy::LOGIC_SANDBOX)
        .unwrap();
    let sub_child_h = coord
        .create_child_domain(sub_parent_h, sub_child_dom, DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();

    // 1. Live Ring-0 DomainPolicy::BERTH_ZERO_PRIVILEGE MUST reject CONSTRUCT, DeviceIo, and TraceSession!
    let (core_pid, berth_pid) = (pid(910), pid(911));
    let (cmd_ep, reply_ep) = (ep(910), ep(911));
    coord.create_bridged_endpoint(cmd_ep, berth_dom_h, core_dom_h, Epoch::INITIAL).unwrap();
    coord.create_bridged_endpoint(reply_ep, core_dom_h, berth_dom_h, Epoch::INITIAL).unwrap();

    let nop_img: [u8; 2] = [0x0F, 0x0B];
    const BUF_VA: u64 = 0x0050_0000;
    const XFER_VA: u64 = BUF_VA + 256;
    const META_VA: u64 = BUF_VA + 512;

    let mut reclaimer = TestNoopReclaimer;
    // Spawn Core & Berth manually with explicit domains.
    for (p, dh, ep_a, rights_a, ep_b, rights_b) in [
        (core_pid, core_dom_h, cmd_ep, EpRights::Send, reply_ep, EpRights::Recv),
        (berth_pid, berth_dom_h, cmd_ep, EpRights::Recv, reply_ep, EpRights::Send),
    ] {
        coord
            .create_process_shell(
                CreateProcessShellSpec {
                    pid: p,
                    epoch: Epoch::INITIAL,
                    domain: dh,
                    caller: None,
                    initial_mutations: &[],
                },
                |_, _| Err(CapError::InvalidGrantSpec),
                &mut mapper,
                phys_alloc,
            )
            .unwrap();
        fill_native_manifest(&mut manifest, p, Epoch::INITIAL, CODE_VA, nop_img.len() as u64, &[BUF_VA]);
        let muts = [
            SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep_a, rights: rights_a }),
            },
            SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: ep_b, rights: rights_b }),
            },
        ];
        let resolved = ResolvedGrantTable::prepare(coord.runtime(), Some(&registry), dh, core_dom_h, None, &muts).unwrap();
        let req = ConstructRequest {
            pid: p,
            epoch: Epoch::INITIAL,
            target_domain: dh,
            grant_domain: core_dom_h,
            manifest: &manifest,
            budget: DEFAULT_BUDGET,
            image_bytes: &nop_img,
            install_mutations: &muts,
            allow_systemv_amd64: false,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: 0,
            rehydrated_from_epoch: None,
        };
        coord
            .construct_process(&req, None, (&mut mapper, phys_alloc), |s, r| resolved.resolve(s, r))
            .unwrap();
        coord.activate_process(p, Epoch::INITIAL, ep_a, Priority::DEFAULT).unwrap();
    }

    // Attempt to install Authority (CONSTRUCT), DeviceIo, and Trace into Berth -> MUST fail with DomainCeilingExceeded
    // AND Ring0Reclaimer MUST clean up any armed linear grants on rejection!
    let trace_sessions_before = crate::kernel::htrace::active_session_count();
    for forbidden_spec in [
        CapGrantSpec::MintSupervisor {
            target_domain: berth_dom,
            rights: CapClass::CONSTRUCT,
        },
        CapGrantSpec::MintDeviceIo {
            bdf: PciBdf::new(0, 0, 4, 0).unwrap(),
            iommu_domain: berth_dom,
            rights: IoClass::MMIO,
        },
        CapGrantSpec::MintTraceSession {
            scope: TraceScope::System,
            rights: TraceClass::READ_RING,
            ring_pages_per_cpu: 1,
            exclude_owner_domain: false,
        },
    ] {
        let muts = [SlotMutation {
            target_slot: CapSlot(4),
            op: SlotOp::Replace(forbidden_spec),
        }];
        let res = match forbidden_spec {
            CapGrantSpec::MintSupervisor { rights, .. } => coord.runtime_mut().rebind_capabilities(
                berth_pid,
                Epoch::INITIAL,
                None,
                &muts,
                |_, _| {
                    Ok(CSpaceSlotEntry::new(
                        core_dom_h,
                        KernelCap::Authority {
                            scope: halos_cap::AuthorityScope::Domain(berth_dom_h),
                            rights,
                        },
                    ))
                },
                &mut reclaimer,
            ),
            CapGrantSpec::MintDeviceIo {
                bdf,
                iommu_domain,
                rights,
            } => coord.runtime_mut().rebind_capabilities(
                berth_pid,
                Epoch::INITIAL,
                None,
                &muts,
                |_, _| {
                    Ok(CSpaceSlotEntry::new(
                        core_dom_h,
                        KernelCap::DeviceIo {
                            grant: halos_cap::OwnedDeviceGrant::new(bdf, iommu_domain),
                            rights,
                        },
                    ))
                },
                &mut reclaimer,
            ),
            CapGrantSpec::MintTraceSession { .. } => {
                let resolved = ResolvedGrantTable::prepare(
                    coord.runtime(),
                    Some(&registry),
                    berth_dom_h,
                    core_dom_h,
                    None,
                    &muts,
                )
                .unwrap();
                coord.runtime_mut().rebind_capabilities(
                    berth_pid,
                    Epoch::INITIAL,
                    None,
                    &muts,
                    |s, r| resolved.resolve(s, r),
                    &mut reclaimer,
                )
            }
            _ => unreachable!(),
        };
        assert_eq!(
            res,
            Err(halos_ipc::IpcError::Cap(CapError::DomainCeilingExceeded)),
            "BERTH_ZERO_PRIVILEGE MUST reject forbidden capability"
        );
    }
    assert_eq!(
        crate::kernel::htrace::active_session_count(),
        trace_sessions_before,
        "rejected TraceSession grant must be reclaimed with 0 leaks"
    );

    // Install ImageRead(test.elf) into Core slot 3 so Core can lease it to Berth!
    {
        let muts = [SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                module_id: mod_rec.module_id,
            }),
        }];
        let resolved = ResolvedGrantTable::prepare(coord.runtime(), Some(&registry), core_dom_h, core_dom_h, None, &muts).unwrap();
        coord
            .runtime_mut()
            .rebind_capabilities(core_pid, Epoch::INITIAL, None, &muts, |s, r| resolved.resolve(s, r), &mut reclaimer)
            .unwrap();
    }

    let core_cr3 = coord.memory().get(core_pid, Epoch::INITIAL).unwrap().space.root.pml4_phys();
    let berth_cr3 = coord.memory().get(berth_pid, Epoch::INITIAL).unwrap().space.root.pml4_phys();
    let boot_cr3 = active_cr3_phys();

    // 2. LeaseUntilReply: Core leases slot 3 -> Berth slot 3; Berth reads image; Berth replies -> AUTO-REVOKE!
    assert_eq!(coord.dispatch_next().unwrap().0, core_pid);
    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, Some(&registry), &mut bulk);

        let xfer = CapTransfer {
            src_slot: CapSlot(3),
            mode: CapTransferMode::LeaseUntilReply {
                reply_ep_slot: CapSlot(2),
                dst_lease_slot: CapSlot(3),
            },
            attenuate_rights: RightsAttenuation::ImageRead,
        };
        let mut xfer_wire = [0u8; CAP_TRANSFER_WIRE_SIZE];
        xfer.encode_to_slice(&mut xfer_wire).unwrap();
        unsafe {
            copy_to_user_in_cr3(core_cr3, BUF_VA, b"PARSE!").unwrap();
            copy_to_user_in_cr3(core_cr3, XFER_VA, &xfer_wire).unwrap();
            crate::arch::paging::write_cr3_phys(core_cr3);
        }
        session.set_current(core_pid, Epoch::INITIAL);
        let mut f_send = make_frame(OpSelector::EndpointSend, [1, BUF_VA, 6, 0xB001, XFER_VA, 0]);
        session.dispatch_syscall(&mut f_send);
        unsafe { crate::arch::paging::write_cr3_phys(boot_cr3) };
        assert_eq!(f_send.ret_status, SyscallStatus::Ok as u64);
    }

    coord.yield_running(core_pid, Epoch::INITIAL).unwrap();
    assert_eq!(coord.dispatch_next().unwrap().0, berth_pid);
    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, Some(&registry), &mut bulk);

        // Berth receives message + leased cap at slot 3!
        unsafe { crate::arch::paging::write_cr3_phys(berth_cr3) };
        session.set_current(berth_pid, Epoch::INITIAL);
        let mut f_recv = make_frame(OpSelector::EndpointRecv, [1, BUF_VA, 64, 0, META_VA, 0]);
        session.dispatch_syscall(&mut f_recv);
        assert_eq!(f_recv.ret_status, SyscallStatus::Ok as u64);
        let mut meta_bytes = [0u8; RECV_META_WIRE_SIZE];
        unsafe { crate::arch::paging::write_cr3_phys(boot_cr3) };
        unsafe { copy_from_user_in_cr3(berth_cr3, META_VA, &mut meta_bytes).unwrap() };
        let meta = RecvMeta::decode_exact(&meta_bytes).unwrap();
        assert!(meta.flags.contains(RecvFlags::LEASE_ATTACHED));
        assert_eq!(meta.leased_cap_slot, 3);

        // While leased, Berth can read image length via slot 3!
        let mut f_len = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0]);
        session.dispatch_syscall(&mut f_len);
        assert_eq!((f_len.ret_status, f_len.ret_val), (SyscallStatus::Ok as u64, img_payload.len() as u64));

        // Berth sends reply on slot 2 (reply_ep) -> Ring 0 AUTOMATICALLY REVOKES slot 3!
        unsafe {
            copy_to_user_in_cr3(berth_cr3, BUF_VA, b"DONE!").unwrap();
            crate::arch::paging::write_cr3_phys(berth_cr3);
        }
        let mut f_reply = make_frame(OpSelector::EndpointSend, [2, BUF_VA, 5, 0xB002, 0, 0]);
        session.dispatch_syscall(&mut f_reply);
        unsafe { crate::arch::paging::write_cr3_phys(boot_cr3) };
        assert_eq!(f_reply.ret_status, SyscallStatus::Ok as u64);

        // Subsequent IMAGE_READ_LEN on slot 3 MUST FAIL CLOSED with InvalidCapability!
        let mut f_post = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0]);
        session.dispatch_syscall(&mut f_post);
        assert_eq!(
            f_post.ret_status,
            SyscallStatus::InvalidCapability as u64,
            "LeaseUntilReply cap MUST be auto-revoked upon reply"
        );

        assert_eq!(session.destroy_process_and_clear(berth_pid, Epoch::INITIAL).unwrap(), epc(2));
        assert_eq!(session.destroy_process_and_clear(core_pid, Epoch::INITIAL).unwrap(), epc(2));
    }

    // 3. DomainTable::revoke_subtree atomically invalidates parent + child domains!
    assert!(coord.domains().is_live(sub_parent_h));
    assert!(coord.domains().is_live(sub_child_h));
    let revoked_cnt = coord
        .revoke_domain_subtree(sub_parent_h, &mut mapper, phys_alloc)
        .unwrap();
    assert_eq!(revoked_cnt, 2);
    assert!(!coord.domains().is_live(sub_parent_h));
    assert!(!coord.domains().is_live(sub_child_h));

    let _ = coord.close_endpoint(cmd_ep, &mut mapper, phys_alloc).unwrap();
    let _ = coord.close_endpoint(reply_ep, &mut mapper, phys_alloc).unwrap();
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (BERTH_ZERO_PRIVILEGE ceiling + LeaseUntilReply auto-revoke + revoke_subtree=2 + 0 leaks)");
}

#[test_case]
fn x86_v06_m1_dynamic_ram_and_unbounded_pt_chains() {
    serial_print!("x86_v06_m1_dynamic_ram_and_unbounded_pt_chains... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let total_frames = phys_alloc.frame_count();
    let free_before = phys_alloc.free_frame_count();

    // 1. Prove old 256 MiB (`MAX_PHYS_FRAMES = 65_536`) ceiling is lifted (`-m 512M` -> ~131,072 frames)!
    assert!(
        total_frames > 65_536,
        "dynamic RAM allocator must support > 256 MiB (got {} frames)",
        total_frames
    );
    assert!(
        direct_map_limit() >= 4 * 1024 * 1024 * 1024,
        "dynamic direct map must cover >= 4 GiB"
    );

    // 2. Prove old `MAX_PT_FRAMES = 64` ceiling is lifted: map 72 distinct 2 MiB-strided pages
    //    so a single X86PageTableRoot allocates > 72 intermediate PT frames into its OwnedFrameChain!
    const STRIDED_PAGES: usize = 72;
    const BASE_VA: usize = 0x0000_0000_0040_0000;
    const STRIDE_2MIB: usize = 2 * 1024 * 1024;

    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut root = mapper.create_root().expect("create_root");
    let mut frames: [Option<OwnedPhysFrame>; STRIDED_PAGES] = [const { None }; STRIDED_PAGES];

    for (i, slot) in frames.iter_mut().enumerate() {
        let frame = phys_alloc
            .alloc_frame(FrameState::UserRam)
            .expect("alloc strided user frame");
        let fid = frame.id();
        mapper.zero_frame(fid).unwrap();
        let canary = 0xC0DE_0601_0000_0000u64 | (i as u64);
        mapper.write_frame(fid, 0, &canary.to_le_bytes()).unwrap();
        let va = VirtAddr(BASE_VA + i * STRIDE_2MIB);
        mapper
            .map_page(&mut root, va, fid, Protection::ReadWrite)
            .expect("map 2 MiB-strided page beyond old 64-PT cap");
        *slot = Some(frame);
    }

    let pt_count = root.intermediate_frame_count();
    assert!(
        pt_count > 70,
        "OwnedFrameChain must hold > 70 PT frames (> old 64-frame cap), got {}",
        pt_count
    );

    // Verify every single mapping & canary readback, then unmap and free all user frames.
    for (i, slot) in frames.iter_mut().enumerate() {
        let frame = slot.take().expect("owned strided frame");
        let expected_fid = frame.id();
        let va = VirtAddr(BASE_VA + i * STRIDE_2MIB);
        let (found_fid, prot) = mapper.lookup(&root, va).expect("lookup strided page");
        assert_eq!((found_fid, prot), (expected_fid, Protection::ReadWrite));
        let mut rb = [0u8; 8];
        mapper.read_frame(found_fid, 0, &mut rb).unwrap();
        assert_eq!(u64::from_le_bytes(rb), 0xC0DE_0601_0000_0000u64 | (i as u64));

        let unmapped = mapper.unmap_page(&mut root, va).unwrap().unwrap();
        assert_eq!(unmapped, expected_fid);
        phys_alloc.free_frame(frame, FrameState::UserRam);
    }

    // Destroying root frees the entire unbounded OwnedFrameChain + PML4 -> exact 0 leaked frames!
    mapper.destroy_root(root);
    assert_eq!(
        phys_alloc.free_frame_count(),
        free_before,
        "unbounded OwnedFrameChain teardown must leak 0 frames"
    );

    serial_println!(
        "[ok] (total_frames={} [>65536], pt_chain_frames={} [>64], 0 leaks)",
        total_frames,
        pt_count,
    );
}

#[test_case]
fn x86_v06_m1_io_dma_reuse_fault_revoke_and_mmio_trace_guard() {
    use crate::arch::paging::write_cr3_phys;
    use crate::arch::pci::{MockVirtioGuard, VirtioBlkPciDevice};
    use crate::kernel::htrace;
    use halos_trace::PROBE_EVENT_WIRE_SIZE;
    use halos_abi::{
        DMA_GRANT_INFO_WIRE_SIZE, DmaGrantInfo, DmaPerm, PCI_BAR_MAP_INFO_WIRE_SIZE, PciBarMapInfo,
    };

    serial_print!("x86_v06_m1_io_dma_reuse_fault_revoke_and_mmio_trace_guard... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let sessions_before = htrace::active_session_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let boot_cr3 = active_cr3_phys();

    let mock_dev = VirtioBlkPciDevice {
        bus: 0,
        dev: 4,
        func: 0,
        vendor_id: 0x1AF4,
        device_id: 0x1042,
        bar_index: 4,
        bar_phys_base: 0xFE00_0000,
        bar_size: FRAME_SIZE as u64,
        common_cfg_off: 0,
        notify_cfg_off: 0x100,
        notify_off_multiplier: 4,
        isr_cfg_off: 0x200,
        device_cfg_off: 0x300,
        kernel_common_cfg_va: 0,
    };
    let mock_bdf = mock_dev.bdf();
    let _mock_guard = MockVirtioGuard::install(mock_dev);

    static IO_COORD: Mutex<KernelCoordinator<8>> = Mutex::new(KernelCoordinator::new());
    static IO_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static IO_BULK: Mutex<BulkTransferPool> = Mutex::new(BulkTransferPool::new());

    let mut coord = IO_COORD.lock();
    let mut manifest = IO_MANIFEST.lock();
    let mut bulk = IO_BULK.lock();

    let (core_dom, drv1_dom, drv2_dom) = (dom(940), dom(941), dom(942));
    let core_dom_h = coord
        .create_root_domain(core_dom, DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let drv1_dom_h = coord
        .create_child_domain(core_dom_h, drv1_dom, DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let drv2_dom_h = coord
        .create_child_domain(core_dom_h, drv2_dom, DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    let (core_pid, drv1_pid, drv2_pid) = (pid(940), pid(941), pid(942));
    let (core_ep, drv1_ep, drv2_ep) = (ep(940), ep(941), ep(942));
    coord.create_endpoint(core_ep, core_dom_h, Epoch::INITIAL).unwrap();
    coord.create_endpoint(drv1_ep, drv1_dom_h, Epoch::INITIAL).unwrap();
    coord.create_endpoint(drv2_ep, drv2_dom_h, Epoch::INITIAL).unwrap();

    const BUF_VA: u64 = 0x0052_0000;
    const INFO_VA: u64 = BUF_VA;
    const DMA_INFO_VA: u64 = BUF_VA + 128;
    const DRAIN_BUF_VA: u64 = BUF_VA + 512;
    const WIRE_VA: u64 = BUF_VA + 2048;
    let nop_img: [u8; 2] = [0x0F, 0x0B];

    // Spawn core, drv1, and drv2 with explicit domains.
    for (p, dh, e_id, extra_muts) in [
        (core_pid, core_dom_h, core_ep, true),
        (drv1_pid, drv1_dom_h, drv1_ep, false),
        (drv2_pid, drv2_dom_h, drv2_ep, false),
    ] {
        coord
            .create_process_shell(
                CreateProcessShellSpec {
                    pid: p,
                    epoch: Epoch::INITIAL,
                    domain: dh,
                    caller: None,
                    initial_mutations: &[],
                },
                |_, _| Err(CapError::InvalidGrantSpec),
                &mut mapper,
                phys_alloc,
            )
            .unwrap();
        fill_native_manifest(&mut manifest, p, Epoch::INITIAL, CODE_VA, nop_img.len() as u64, &[BUF_VA]);
        let muts_core = [
            SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: e_id,
                    rights: EpRights::SendRecv,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                    target_domain: core_dom,
                    rights: CapClass::SENTINEL_CORE,
                }),
            },
        ];
        let muts_drv = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e_id,
                rights: EpRights::SendRecv,
            }),
        }];
        let muts: &[SlotMutation] = if extra_muts { &muts_core } else { &muts_drv };
        let resolved = ResolvedGrantTable::prepare(coord.runtime(), None, dh, core_dom_h, None, muts).unwrap();
        let req = ConstructRequest {
            pid: p,
            epoch: Epoch::INITIAL,
            target_domain: dh,
            grant_domain: core_dom_h,
            manifest: &manifest,
            budget: DEFAULT_BUDGET,
            image_bytes: &nop_img,
            install_mutations: muts,
            allow_systemv_amd64: false,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: 0,
            rehydrated_from_epoch: None,
        };
        coord
            .construct_process(&req, None, (&mut mapper, phys_alloc), |s, r| resolved.resolve(s, r))
            .unwrap();
        coord.activate_process(p, Epoch::INITIAL, e_id, Priority::DEFAULT).unwrap();
    }

    let core_cr3 = coord.memory().get(core_pid, Epoch::INITIAL).unwrap().space.root.pml4_phys();
    let drv1_cr3 = coord.memory().get(drv1_pid, Epoch::INITIAL).unwrap().space.root.pml4_phys();
    let drv2_cr3 = coord.memory().get(drv2_pid, Epoch::INITIAL).unwrap().space.root.pml4_phys();

    let run_rebind = |session: &mut LiveKernelSession<'_, 8>, cmd: &RebindCapabilitiesCmd| -> SyscallStatus {
        let mut wire = [0u8; 256];
        let len = cmd.encode_to_slice(&mut wire).unwrap();
        unsafe {
            copy_to_user_in_cr3(core_cr3, WIRE_VA, &wire[..len]).unwrap();
            write_cr3_phys(core_cr3);
        }
        session.set_current(core_pid, Epoch::INITIAL);
        let mut f = make_frame(
            OpSelector::RebindCapabilities,
            [2, WIRE_VA, len as u64, 0, 0, 0],
        );
        session.dispatch_syscall(&mut f);
        unsafe { write_cr3_phys(boot_cr3) };
        SyscallStatus::from_u64(f.ret_status).unwrap()
    };

    // Install DeviceIo(mock_bdf) + Process TraceSession into drv1 via RebindCapabilities.
    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, None, &mut bulk);
        let mut cmd = RebindCapabilitiesCmd::new(drv1_pid, Epoch::INITIAL);
        cmd.push_mutation(SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo {
                bdf: mock_bdf,
                iommu_domain: drv1_dom,
                rights: IoClass::MMIO.union(IoClass::DMA),
            }),
        })
        .unwrap();
        cmd.push_mutation(SlotMutation {
            target_slot: CapSlot(4),
            op: SlotOp::Replace(CapGrantSpec::MintTraceSession {
                scope: TraceScope::Process(drv1_pid),
                rights: TraceClass::ALL,
                ring_pages_per_cpu: 1,
                exclude_owner_domain: false,
            }),
        })
        .unwrap();
        assert_eq!(run_rebind(&mut session, &cmd), SyscallStatus::Ok);

        // Map MMIO BAR 4 into drv1 -> returns MmioBar VA.
        unsafe { write_cr3_phys(drv1_cr3) };
        session.set_current(drv1_pid, Epoch::INITIAL);
        let mut f_mmio = make_frame(
            OpSelector::CapInvoke,
            [
                3,
                cap_invoke::IO_MAP_MMIO,
                4,
                INFO_VA,
                PCI_BAR_MAP_INFO_WIRE_SIZE as u64,
                0,
            ],
        );
        session.dispatch_syscall(&mut f_mmio);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(f_mmio.ret_status, SyscallStatus::Ok as u64);
        let mmio_va = f_mmio.ret_val;
        let mut bar_bytes = [0u8; PCI_BAR_MAP_INFO_WIRE_SIZE];
        unsafe { copy_from_user_in_cr3(drv1_cr3, INFO_VA, &mut bar_bytes).unwrap() };
        let bar_info = PciBarMapInfo::decode_exact(&bar_bytes).unwrap();
        assert_eq!(bar_info.mmio_base_va, mmio_va);

        // [MF-1] 40 (> MAX_REGIONS = 32) sequential IO_ALLOC_DMA + IO_FREE_DMA cycles -> 0 CapacityExceeded, 0 leaks!
        let frames_before_cycles = phys_alloc.free_frame_count();
        for _ in 0..40u32 {
            unsafe { write_cr3_phys(drv1_cr3) };
            session.set_current(drv1_pid, Epoch::INITIAL);
            let mut f_alloc = make_frame(
                OpSelector::CapInvoke,
                [
                    3,
                    cap_invoke::IO_ALLOC_DMA,
                    1,
                    DmaPerm::Bidirectional as u64,
                    DMA_INFO_VA,
                    DMA_GRANT_INFO_WIRE_SIZE as u64,
                ],
            );
            session.dispatch_syscall(&mut f_alloc);
            unsafe { write_cr3_phys(boot_cr3) };
            assert_eq!(
                f_alloc.ret_status,
                SyscallStatus::Ok as u64,
                "MF-1: 40 sequential IO_ALLOC_DMA + IO_FREE_DMA cycles must never exhaust region slots"
            );
            let iova = f_alloc.ret_val;
            let mut dma_bytes = [0u8; DMA_GRANT_INFO_WIRE_SIZE];
            unsafe { copy_from_user_in_cr3(drv1_cr3, DMA_INFO_VA, &mut dma_bytes).unwrap() };
            let dma_info = DmaGrantInfo::decode_exact(&dma_bytes).unwrap();
            assert_eq!(dma_info.iova.0, iova);

            session.set_current(drv1_pid, Epoch::INITIAL);
            let mut f_free = make_frame(
                OpSelector::CapInvoke,
                [3, cap_invoke::IO_FREE_DMA, dma_info.region_id, 0, 0, 0],
            );
            session.dispatch_syscall(&mut f_free);
            assert_eq!(f_free.ret_status, SyscallStatus::Ok as u64);
        }
        assert_eq!(
            phys_alloc.free_frame_count(),
            frames_before_cycles,
            "MF-1: 40 DMA alloc/free cycles must leak 0 frames"
        );

        // [MF-3] Passing MmioBar VA to OpSelector::Trace AND TRACE_SESSION_DRAIN (dst_ptr & out_missed_ptr) MUST fail closed with InvalidArgument!
        unsafe { write_cr3_phys(drv1_cr3) };
        session.set_current(drv1_pid, Epoch::INITIAL);
        let mut f_trace_mmio = make_frame(OpSelector::Trace, [mmio_va, 32, 0, 0, 0, 0]);
        session.dispatch_syscall(&mut f_trace_mmio);
        assert_eq!(
            f_trace_mmio.ret_status,
            SyscallStatus::InvalidArgument as u64,
            "MF-3: OpSelector::Trace must reject MmioBar VA"
        );

        let mut f_drain_dst_mmio = make_frame(
            OpSelector::CapInvoke,
            [
                4,
                cap_invoke::TRACE_SESSION_DRAIN,
                mmio_va,
                PROBE_EVENT_WIRE_SIZE as u64,
                1,
                0,
            ],
        );
        session.dispatch_syscall(&mut f_drain_dst_mmio);
        assert_eq!(
            f_drain_dst_mmio.ret_status,
            SyscallStatus::InvalidArgument as u64,
            "MF-3: TRACE_SESSION_DRAIN must reject MmioBar dst_ptr"
        );

        let mut f_drain_missed_mmio = make_frame(
            OpSelector::CapInvoke,
            [
                4,
                cap_invoke::TRACE_SESSION_DRAIN,
                DRAIN_BUF_VA,
                PROBE_EVENT_WIRE_SIZE as u64,
                1,
                mmio_va,
            ],
        );
        session.dispatch_syscall(&mut f_drain_missed_mmio);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(
            f_drain_missed_mmio.ret_status,
            SyscallStatus::InvalidArgument as u64,
            "MF-3: TRACE_SESSION_DRAIN must reject MmioBar out_missed_ptr"
        );

        // [MF-2 Part A] Keep a live DmaPinned region on drv1 -> report_fault MUST unpin & reclaim cleanly with 0 Ring-0 panics!
        unsafe { write_cr3_phys(drv1_cr3) };
        session.set_current(drv1_pid, Epoch::INITIAL);
        let mut f_pin1 = make_frame(
            OpSelector::CapInvoke,
            [
                3,
                cap_invoke::IO_ALLOC_DMA,
                1,
                DmaPerm::DevWrite as u64,
                DMA_INFO_VA,
                DMA_GRANT_INFO_WIRE_SIZE as u64,
            ],
        );
        session.dispatch_syscall(&mut f_pin1);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(f_pin1.ret_status, SyscallStatus::Ok as u64);
    }

    // Dispatch drv1 -> fault it via KernelCoordinator::report_fault (no stateless reclaimer!) -> destroy cleanly.
    while let Some((p, _, _, _)) = coord.dispatch_next() {
        if p == drv1_pid {
            break;
        }
        coord.yield_running(p, Epoch::INITIAL).unwrap();
    }
    coord
        .report_fault(
            drv1_pid,
            Epoch::INITIAL,
            FaultKind::PageFault,
            CODE_VA,
            9001,
            (&mut mapper, phys_alloc),
        )
        .unwrap();
    let _ = coord.pop_kernel_event();
    assert_eq!(
        coord.destroy_process(drv1_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(),
        epc(2)
    );
    assert_eq!(coord.domains().used_memory_frames(drv1_dom_h), Ok(0));

    // [MF-2 Part B] Give drv2 DeviceIo + live DmaPinned region -> revoke_domain_subtree(drv2_dom_h) MUST unpin & destroy cleanly!
    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, None, &mut bulk);
        let mut cmd = RebindCapabilitiesCmd::new(drv2_pid, Epoch::INITIAL);
        cmd.push_mutation(SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo {
                bdf: mock_bdf,
                iommu_domain: drv2_dom,
                rights: IoClass::MMIO.union(IoClass::DMA),
            }),
        })
        .unwrap();
        assert_eq!(run_rebind(&mut session, &cmd), SyscallStatus::Ok);

        unsafe { write_cr3_phys(drv2_cr3) };
        session.set_current(drv2_pid, Epoch::INITIAL);
        let mut f_pin2 = make_frame(
            OpSelector::CapInvoke,
            [
                3,
                cap_invoke::IO_ALLOC_DMA,
                1,
                DmaPerm::DevRead as u64,
                DMA_INFO_VA,
                DMA_GRANT_INFO_WIRE_SIZE as u64,
            ],
        );
        session.dispatch_syscall(&mut f_pin2);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(f_pin2.ret_status, SyscallStatus::Ok as u64);
    }

    let revoked = coord
        .revoke_domain_subtree(drv2_dom_h, &mut mapper, phys_alloc)
        .unwrap();
    assert_eq!(revoked, 1);
    assert!(!coord.domains().is_live(drv2_dom_h));

    assert_eq!(
        coord.destroy_process(core_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(),
        epc(2)
    );
    let _ = coord.close_endpoint(core_ep, &mut mapper, phys_alloc).unwrap();
    let _ = coord.close_endpoint(drv1_ep, &mut mapper, phys_alloc).unwrap();
    assert!(coord.close_endpoint(drv2_ep, &mut mapper, phys_alloc).is_err());
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(htrace::active_session_count(), sessions_before);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (MF-1 40x DMA reuse + MF-2 fault/revoke DmaPinned unpin + MF-3 Trace/Drain MMIO guard + 0 leaks)");
}

#[test_case]
fn x86_v06_m1_domain_frame_budget_and_rollback_atomic_construct() {
    use crate::arch::paging::write_cr3_phys;
    use halos_abi::privileged::ConstructAddressSpaceCmd;

    serial_print!("x86_v06_m1_domain_frame_budget_and_rollback_atomic_construct... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let boot_cr3 = active_cr3_phys();

    static mut MF45_BUNDLE: [u8; 256] = [0u8; 256];
    let img_payload = [0x0F, 0x0B, 0x90, 0x90, 0xC3, 0x90, 0x90, 0x90];
    let data_start = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
    let total_len = data_start + img_payload.len();
    let bundle_slice: &'static [u8] = unsafe {
        let buf = &mut *core::ptr::addr_of_mut!(MF45_BUNDLE);
        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 1,
            total_size: total_len as u64,
            bundle_blake3: [0u8; 32],
        };
        let e = BundleEntry {
            name: encode_name("budget.elf").unwrap(),
            kind: BundleKind::ElfImage,
            offset: data_start as u64,
            len: img_payload.len() as u64,
            entry_blake3: halos_hash::hash(&img_payload),
        };
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut buf[BUNDLE_HEADER_SIZE..data_start], &e).unwrap();
        buf[data_start..total_len].copy_from_slice(&img_payload);
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..total_len]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        &buf[..total_len]
    };
    let registry = BootModuleRegistry::load_from_bundle_slice(bundle_slice).unwrap();
    let mod_rec = registry.find_by_name("budget.elf").unwrap();

    static MF45_COORD: Mutex<KernelCoordinator<8>> = Mutex::new(KernelCoordinator::new());
    static MF45_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static MF45_BULK: Mutex<BulkTransferPool> = Mutex::new(BulkTransferPool::new());
    static MF45_CMD: Mutex<ConstructAddressSpaceCmd> = Mutex::new(ConstructAddressSpaceCmd::new(
        pid(1),
        Epoch::INITIAL,
        CapSlot(0),
        EMPTY_MANIFEST,
        DEFAULT_BUDGET,
    ));
    static MF45_WIRE: Mutex<[u8; 4096]> = Mutex::new([0u8; 4096]);

    let mut coord = MF45_COORD.lock();
    let mut manifest = MF45_MANIFEST.lock();
    let mut bulk = MF45_BULK.lock();

    let (core_dom, berth_dom) = (dom(950), dom(951));
    let core_dom_h = coord
        .create_root_domain(core_dom, DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let berth_dom_h = coord
        .create_child_domain(core_dom_h, berth_dom, DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();

    let (core_pid, target_pid) = (pid(950), pid(951));
    let (core_ep, delegate_ep) = (ep(950), ep(951));
    coord.create_endpoint(core_ep, core_dom_h, Epoch::INITIAL).unwrap();
    coord
        .create_bridged_endpoint(delegate_ep, berth_dom_h, core_dom_h, Epoch::INITIAL)
        .unwrap();

    const WIRE_VA: u64 = 0x0054_0000;
    coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: core_pid,
                epoch: Epoch::INITIAL,
                domain: core_dom_h,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut mapper,
            phys_alloc,
        )
        .unwrap();
    fill_native_manifest(&mut manifest, core_pid, Epoch::INITIAL, CODE_VA, 2, &[WIRE_VA]);
    let core_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: core_ep,
                rights: EpRights::SendRecv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: core_dom,
                rights: CapClass::SENTINEL_CORE,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                module_id: mod_rec.module_id,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(4),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: delegate_ep,
                rights: EpRights::Recv,
            }),
        },
    ];
    let resolved_core = ResolvedGrantTable::prepare(
        coord.runtime(),
        Some(&registry),
        core_dom_h,
        core_dom_h,
        None,
        &core_muts,
    )
    .unwrap();
    let req_core = ConstructRequest {
        pid: core_pid,
        epoch: Epoch::INITIAL,
        target_domain: core_dom_h,
        grant_domain: core_dom_h,
        manifest: &manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: &img_payload,
        install_mutations: &core_muts,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    coord
        .construct_process(&req_core, None, (&mut mapper, phys_alloc), |s, r| resolved_core.resolve(s, r))
        .unwrap();
    coord
        .activate_process(core_pid, Epoch::INITIAL, core_ep, Priority::DEFAULT)
        .unwrap();

    // Create target shell in BERTH_ZERO_PRIVILEGE (max_memory_frames = 512).
    coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: target_pid,
                epoch: Epoch::INITIAL,
                domain: berth_dom_h,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut mapper,
            phys_alloc,
        )
        .unwrap();

    let core_cr3 = coord.memory().get(core_pid, Epoch::INITIAL).unwrap().space.root.pml4_phys();
    let free_before_attempts = phys_alloc.free_frame_count();

    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, Some(&registry), &mut bulk);
        let mut cmd = MF45_CMD.lock();
        let mut wire = MF45_WIRE.lock();

        // [MF-5 Part A] source_image_slot == CapSlot(0) (HEAP) MUST fail closed with InvalidCapability!
        cmd.pid = target_pid;
        cmd.epoch = Epoch::INITIAL;
        cmd.source_image_slot = CapSlot(0);
        cmd.synth_va_base = 0;
        cmd.budget = DEFAULT_BUDGET;
        cmd.mutation_count = 0;
        cmd.rehydrate_frame = None;
        fill_native_manifest(&mut cmd.manifest, target_pid, Epoch::INITIAL, CODE_VA, 8, &[]);
        let len_slot0 = cmd.encode_to_slice(&mut *wire).unwrap();
        unsafe {
            copy_to_user_in_cr3(core_cr3, WIRE_VA, &wire[..len_slot0]).unwrap();
            write_cr3_phys(core_cr3);
        }
        session.set_current(core_pid, Epoch::INITIAL);
        let mut f_slot0 = make_frame(
            OpSelector::ConstructAddressSpace,
            [2, WIRE_VA, len_slot0 as u64, 0, 0, 0],
        );
        session.dispatch_syscall(&mut f_slot0);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(
            f_slot0.ret_status,
            SyscallStatus::InvalidCapability as u64,
            "MF-5: source_image_slot == CapSlot(0) bypass must be deleted"
        );
        assert_eq!(phys_alloc.free_frame_count(), free_before_attempts);

        // [MF-4 + MF-5 Part B] Byzantine sentinel-core tries to construct > 512 frames inside BERTH_ZERO_PRIVILEGE
        // WHILE also requesting DelegateFromCaller { caller_slot: CapSlot(4), move_from_caller: true }!
        // MUST fail closed with OutOfMemory, leaving BOTH caller_cspace[4] and target_cspace 100% untouched + 0 leaks!
        cmd.pid = target_pid;
        cmd.epoch = Epoch::INITIAL;
        cmd.source_image_slot = CapSlot(3);
        cmd.synth_va_base = 0;
        cmd.budget = DEFAULT_BUDGET;
        cmd.mutation_count = 0;
        cmd.rehydrate_frame = None;
        fill_native_manifest(&mut cmd.manifest, target_pid, Epoch::INITIAL, CODE_VA, 8, &[]);
        cmd.manifest
            .push_segment(Segment {
                virt_addr: 0x0080_0000,
                file_size: 0,
                mem_size: 520 * (FRAME_SIZE as u64), // > 512 max_memory_frames
                source_offset: 0,
                perms: SegmentPerms::ReadWrite,
            })
            .unwrap();
        cmd.push_mutation(SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::DelegateFromCaller {
                caller_slot: CapSlot(4),
                move_from_caller: true,
                attenuate_rights: RightsAttenuation::Keep,
            }),
        })
        .unwrap();
        let len_oom = cmd.encode_to_slice(&mut *wire).unwrap();
        unsafe {
            copy_to_user_in_cr3(core_cr3, WIRE_VA, &wire[..len_oom]).unwrap();
            write_cr3_phys(core_cr3);
        }
        session.set_current(core_pid, Epoch::INITIAL);
        let mut f_oom = make_frame(
            OpSelector::ConstructAddressSpace,
            [2, WIRE_VA, len_oom as u64, 0, 0, 0],
        );
        session.dispatch_syscall(&mut f_oom);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(
            f_oom.ret_status,
            SyscallStatus::OutOfMemory as u64,
            "MF-4: BERTH_ZERO_PRIVILEGE > 512 frames must fail closed with OutOfMemory"
        );
    }

    assert_eq!(
        coord.domains().used_memory_frames(berth_dom_h),
        Ok(0),
        "MF-4: failed construction must leave domain frame counter at 0"
    );
    assert!(
        coord
            .runtime()
            .cspace(core_pid, Epoch::INITIAL)
            .unwrap()
            .get_live(coord.domains(), CapSlot(4))
            .is_ok(),
        "MF-5: failed ConstructAddressSpace must NOT move/mutate caller_cspace[4]"
    );
    assert_eq!(
        coord.runtime().cspace(target_pid, Epoch::INITIAL).unwrap().len(),
        0,
        "MF-5: failed ConstructAddressSpace must leave target_cspace 100% untouched (incl. CapSlot(0))"
    );
    assert_eq!(phys_alloc.free_frame_count(), free_before_attempts);

    assert_eq!(
        coord.destroy_process(target_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(),
        epc(2)
    );
    assert_eq!(
        coord.destroy_process(core_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(),
        epc(2)
    );
    let _ = coord.close_endpoint(core_ep, &mut mapper, phys_alloc).unwrap();
    let _ = coord.close_endpoint(delegate_ep, &mut mapper, phys_alloc).unwrap();
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (MF-4 BERTH 512-frame OutOfMemory + MF-5 slot-0 closed & rollback-atomic CSpace + 0 leaks)");
}

#[test_case]
fn x86_v06_m1_epoch_64bit_wraparound() {
    serial_print!("x86_v06_m1_epoch_64bit_wraparound... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);

    // (a) A-1.6: 64-bit Epoch Wraparound across (1<<32)-1 -> (1<<32) -> (1<<32)+1
    let boundary_m1 = epc((1u64 << 32) - 1);
    let boundary_0 = epc(1u64 << 32);
    let boundary_p1 = epc((1u64 << 32) + 1);

    // 1. DomainTable epoch monotonicity across 2^32 boundary.
    static WRAP_DT: Mutex<DomainTable> =
        Mutex::new(DomainTable::with_initial_epoch(epc((1u64 << 32) - 2)));
    static WRAP_CS: Mutex<CSpace> = Mutex::new(CSpace::new());
    let mut dt = WRAP_DT.lock();
    let mut rev_out = [None; 64];
    let h1 = dt.create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    assert_eq!(h1.epoch(), boundary_m1);
    let h2 = dt.create_root(dom(2), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    assert_eq!(h2.epoch(), boundary_0);
    let h3 = dt.create_root(dom(3), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    assert_eq!(h3.epoch(), boundary_p1);
    assert_eq!(dt.revoke_subtree(h1, &mut rev_out).unwrap(), 1);
    assert_eq!(dt.revoke_subtree(h2, &mut rev_out).unwrap(), 1);
    assert!(!dt.is_live(h1) && !dt.is_live(h2) && dt.is_live(h3));

    // 2. CSpace distinguishes 64-bit epochs across 2^32 without 32-bit truncation.
    let mut cs = WRAP_CS.lock();
    let mut noop = TestNoopReclaimer;
    cs.install_at(
        &dt,
        h3,
        CapSlot(1),
        CSpaceSlotEntry::new(
            h3,
            KernelCap::Memory {
                owner_pid: pid(7),
                region: RegionId(1),
                epoch: boundary_m1,
                rights: Protection::ReadWrite,
            },
        ),
        &mut noop,
    )
    .unwrap();
    cs.install_at(
        &dt,
        h3,
        CapSlot(2),
        CSpaceSlotEntry::new(
            h3,
            KernelCap::Memory {
                owner_pid: pid(7),
                region: RegionId(1),
                epoch: boundary_0,
                rights: Protection::ReadWrite,
            },
        ),
        &mut noop,
    )
    .unwrap();
    match &cs.get_live(&dt, CapSlot(1)).unwrap().cap {
        KernelCap::Memory { epoch, .. } => assert_eq!(*epoch, boundary_m1),
        _ => panic!("expected Memory cap"),
    }
    match &cs.get_live(&dt, CapSlot(2)).unwrap().cap {
        KernelCap::Memory { epoch, .. } => assert_eq!(*epoch, boundary_0),
        _ => panic!("expected Memory cap"),
    }

    // 3. recover_sentinel_core across (1<<32)-1 -> (1<<32) -> (1<<32)+1 with 0 leaks.
    static WRAP_COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new());
    static WRAP_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static WRAP_SCRATCH: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);

    let mut wcoord = WRAP_COORD.lock();
    let mut wmanifest = WRAP_MANIFEST.lock();
    let mut wscratch = WRAP_SCRATCH.lock();
    let (w_pid, w_dom, w_ep) = (pid(960), dom(960), ep(960));
    let w_dom_h = ensure_domain(&mut wcoord, w_dom, DomainPolicy::SENTINEL_CORE_ROOT);
    let w_img: [u8; 4] = [0x90, 0x90, 0x0F, 0x0B];
    fill_native_manifest(&mut wmanifest, w_pid, boundary_m1, CODE_VA, w_img.len() as u64, &[]);
    let measured = MeasuredCoreImage::measure(
        &w_img,
        &wmanifest,
        DEFAULT_BUDGET,
        w_pid,
        w_dom,
        w_dom_h,
        w_ep,
    );
    let _ = spawn_coord_worker(
        &mut wcoord,
        &mut mapper,
        phys_alloc,
        &mut wscratch,
        &WorkerSpec {
            pid: w_pid,
            epoch: boundary_m1,
            domain: w_dom,
            ep: w_ep,
            priority: Priority::new(1).unwrap(),
            image: &w_img,
            rw_pages: &[],
            create_ep: true,
        },
    );
    let _ = wcoord.dispatch_next().unwrap();
    wcoord
        .report_fault(w_pid, boundary_m1, FaultKind::PageFault, CODE_VA, 1, (&mut mapper, phys_alloc))
        .unwrap();
    let _ = wcoord.pop_kernel_event();
    let r1 = {
        let mut rec_ctx = CoreRecoveryContext {
            mapper: &mut mapper,
            frame_alloc: phys_alloc,
            manifest_scratch: &mut wscratch,
        };
        recover_sentinel_core(
            &mut wcoord,
            &measured,
            w_pid,
            boundary_m1,
            Priority::new(1).unwrap(),
            &mut rec_ctx,
        )
        .unwrap()
    };
    assert_eq!(r1.new_epoch, boundary_0);
    let _ = wcoord.dispatch_next().unwrap();
    wcoord
        .report_fault(w_pid, boundary_0, FaultKind::PageFault, CODE_VA, 2, (&mut mapper, phys_alloc))
        .unwrap();
    let _ = wcoord.pop_kernel_event();
    let r2 = {
        let mut rec_ctx = CoreRecoveryContext {
            mapper: &mut mapper,
            frame_alloc: phys_alloc,
            manifest_scratch: &mut wscratch,
        };
        recover_sentinel_core(
            &mut wcoord,
            &measured,
            w_pid,
            boundary_0,
            Priority::new(1).unwrap(),
            &mut rec_ctx,
        )
        .unwrap()
    };
    assert_eq!(r2.new_epoch, boundary_p1);
    assert_eq!(
        wcoord.destroy_process(w_pid, boundary_p1, &mut mapper, phys_alloc).unwrap(),
        epc((1u64 << 32) + 2)
    );
    let _ = wcoord.close_endpoint(w_ep, &mut mapper, phys_alloc).unwrap();
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (A-1.6: DomainTable + CSpace + recover_sentinel_core across 2^32-1 -> 2^32 -> 2^32+1 + 0 leaks)");
}

#[test_case]
fn x86_v06_m1_3layer_adversarial_elf_rejection() {
    use crate::arch::paging::write_cr3_phys;
    use halos_abi::privileged::ConstructAddressSpaceCmd;
    use halos_sentinel_core::validate_manifest;

    serial_print!("x86_v06_m1_3layer_adversarial_elf_rejection... ");

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let boot_cr3 = active_cr3_phys();

    static ADV_ELF: Mutex<[u8; 8192]> = Mutex::new([0u8; 8192]);
    static ADV_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static ADV_CMD: Mutex<ConstructAddressSpaceCmd> = Mutex::new(ConstructAddressSpaceCmd::new(
        pid(1),
        Epoch::INITIAL,
        CapSlot(0),
        EMPTY_MANIFEST,
        DEFAULT_BUDGET,
    ));
    static ADV_WIRE: Mutex<[u8; 4096]> = Mutex::new([0u8; 4096]);
    static ADV_COORD: Mutex<KernelCoordinator<4>> = Mutex::new(KernelCoordinator::new());
    static ADV_BULK: Mutex<BulkTransferPool> = Mutex::new(BulkTransferPool::new());
    static mut ADV_BUNDLE: [u8; 256] = [0u8; 256];

    #[inline(never)]
    fn write_adv_elf(
        buf: &mut [u8; 8192],
        second_flags: u32,
        rela_target_va: Option<u64>,
        add_pt_tls: bool,
    ) -> usize {
        buf.fill(0);
        let phnum: u16 = if add_pt_tls { 4 } else { 3 };
        let shnum: u16 = if rela_target_va.is_some() { 2 } else { 0 };
        let shoff: u64 = if rela_target_va.is_some() { 0x1800 } else { 0 };

        buf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[7] = HALOS_ELF_OSABI;
        buf[16..18].copy_from_slice(&2u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[24..32].copy_from_slice(&CODE_VA.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());
        buf[52..54].copy_from_slice(&64u16.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&phnum.to_le_bytes());
        buf[58..60].copy_from_slice(&64u16.to_le_bytes());
        buf[60..62].copy_from_slice(&shnum.to_le_bytes());

        let write_phdr = |b: &mut [u8], idx: usize, ptype: u32, pflags: u32, off: u64, va: u64, fsz: u64, msz: u64, align: u64| {
            let o = 64 + idx * 56;
            b[o..o + 4].copy_from_slice(&ptype.to_le_bytes());
            b[o + 4..o + 8].copy_from_slice(&pflags.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
            b[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
            b[o + 24..o + 32].copy_from_slice(&va.to_le_bytes());
            b[o + 32..o + 40].copy_from_slice(&fsz.to_le_bytes());
            b[o + 40..o + 48].copy_from_slice(&msz.to_le_bytes());
            b[o + 48..o + 56].copy_from_slice(&align.to_le_bytes());
        };
        write_phdr(buf, 0, 1, 5, 0x1000, CODE_VA, 16, 4096, 0x1000);
        write_phdr(buf, 1, 1, second_flags, 0x1000, DATA_VA, 16, 4096, 0x1000);
        write_phdr(buf, 2, 4, 4, 0x200, 0, 32, 32, 4);
        if add_pt_tls {
            write_phdr(buf, 3, 7, 4, 0x1000, DATA_VA, 16, 32, 16);
        }

        let n = 0x200;
        buf[n..n + 4].copy_from_slice(&(HALOS_NOTE_NAME.len() as u32).to_le_bytes());
        buf[n + 4..n + 8].copy_from_slice(&12u32.to_le_bytes());
        buf[n + 8..n + 12].copy_from_slice(&HALOS_NOTE_TYPE_ABI.to_le_bytes());
        buf[n + 12..n + 18].copy_from_slice(HALOS_NOTE_NAME);
        buf[n + 20..n + 24].copy_from_slice(&HALOS_NOTE_ABI_TAG_NATIVE.to_le_bytes());
        buf[n + 24..n + 28].copy_from_slice(&64u32.to_le_bytes());
        buf[n + 28..n + 32].copy_from_slice(&0u32.to_le_bytes());
        buf[0x1000] = 0xC3;

        if let Some(target_va) = rela_target_va {
            let ro = 0x1400;
            buf[ro..ro + 8].copy_from_slice(&target_va.to_le_bytes());
            buf[ro + 8..ro + 16].copy_from_slice(&1u64.to_le_bytes());
            buf[ro + 16..ro + 24].copy_from_slice(&0x1234i64.to_le_bytes());

            let s1 = 0x1840;
            buf[s1 + 4..s1 + 8].copy_from_slice(&4u32.to_le_bytes());
            buf[s1 + 24..s1 + 32].copy_from_slice(&0x1400u64.to_le_bytes());
            buf[s1 + 32..s1 + 40].copy_from_slice(&24u64.to_le_bytes());
            buf[s1 + 48..s1 + 56].copy_from_slice(&8u64.to_le_bytes());
            buf[s1 + 56..s1 + 64].copy_from_slice(&24u64.to_le_bytes());
            0x1900
        } else {
            0x1100
        }
    }

    #[inline(never)]
    fn assert_berth_rejects(tgt_p: ProcessId, elf: &[u8]) {
        assert!(
            parse_elf64(tgt_p, Epoch::INITIAL, elf).is_err(),
            "Layer 1 (halos-berth) must reject adversarial ELF"
        );
    }

    let adv_img_bytes = [0xC3u8; 16];
    let data_start = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
    let total_len = data_start + adv_img_bytes.len();
    let adv_bundle_slice: &'static [u8] = unsafe {
        let b = &mut *core::ptr::addr_of_mut!(ADV_BUNDLE);
        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 1,
            total_size: total_len as u64,
            bundle_blake3: [0u8; 32],
        };
        let e = BundleEntry {
            name: encode_name("adv.elf").unwrap(),
            kind: BundleKind::ElfImage,
            offset: data_start as u64,
            len: adv_img_bytes.len() as u64,
            entry_blake3: halos_hash::hash(&adv_img_bytes),
        };
        write_header(&mut b[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut b[BUNDLE_HEADER_SIZE..data_start], &e).unwrap();
        b[data_start..total_len].copy_from_slice(&adv_img_bytes);
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&b[0..24]);
        h.update(&b[BUNDLE_HEADER_SIZE..total_len]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut b[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        &b[..total_len]
    };
    let adv_reg = BootModuleRegistry::load_from_bundle_slice(adv_bundle_slice).unwrap();
    let adv_mod = adv_reg.find_by_name("adv.elf").unwrap();

    let mut coord = ADV_COORD.lock();
    let mut bulk = ADV_BULK.lock();
    let mut elf_buf = ADV_ELF.lock();
    let mut manifest = ADV_MANIFEST.lock();
    let mut cmd = ADV_CMD.lock();
    let mut wire = ADV_WIRE.lock();

    let adv_dom = dom(965);
    let adv_dom_h = ensure_domain(&mut coord, adv_dom, DomainPolicy::SENTINEL_CORE_ROOT);
    let (core_p, tgt_p, core_e) = (pid(965), pid(966), ep(965));
    coord.create_endpoint(core_e, adv_dom_h, Epoch::INITIAL).unwrap();
    const ADV_WIRE_VA: u64 = 0x0056_0000;
    coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: core_p,
                epoch: Epoch::INITIAL,
                domain: adv_dom_h,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut mapper,
            phys_alloc,
        )
        .unwrap();
    fill_native_manifest(&mut manifest, core_p, Epoch::INITIAL, CODE_VA, 16, &[ADV_WIRE_VA]);
    let cmuts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: core_e,
                rights: EpRights::SendRecv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: adv_dom,
                rights: CapClass::SENTINEL_CORE,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                module_id: adv_mod.module_id,
            }),
        },
    ];
    let res_c = ResolvedGrantTable::prepare(coord.runtime(), Some(&adv_reg), adv_dom_h, adv_dom_h, None, &cmuts).unwrap();
    let req_c = ConstructRequest {
        pid: core_p,
        epoch: Epoch::INITIAL,
        target_domain: adv_dom_h,
        grant_domain: adv_dom_h,
        manifest: &manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: &adv_img_bytes,
        install_mutations: &cmuts,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    coord
        .construct_process(&req_c, None, (&mut mapper, phys_alloc), |s, r| res_c.resolve(s, r))
        .unwrap();
    coord.activate_process(core_p, Epoch::INITIAL, core_e, Priority::DEFAULT).unwrap();
    coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: tgt_p,
                epoch: Epoch::INITIAL,
                domain: adv_dom_h,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut mapper,
            phys_alloc,
        )
        .unwrap();
    let core_cr3 = coord.memory().get(core_p, Epoch::INITIAL).unwrap().space.root.pml4_phys();
    let free_before_adv = phys_alloc.free_frame_count();
    let bounds = CorePolicyBounds::v0_6_default();

    let cases: [(u32, SegmentPerms, Option<u64>, bool, SyscallStatus); 4] = [
        (6, SegmentPerms::ReadWrite, Some(CODE_VA + 8), false, SyscallStatus::PermissionDenied),
        (4, SegmentPerms::ReadOnly, Some(DATA_VA + 8), false, SyscallStatus::PermissionDenied),
        (6, SegmentPerms::ReadWrite, Some(DATA_VA + 4092), false, SyscallStatus::PermissionDenied),
        (6, SegmentPerms::ReadWrite, None, true, SyscallStatus::InvalidArgument),
    ];

    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, Some(&adv_reg), &mut bulk);
        for (pflags, perms, reloc_va, is_tls, expected_status) in cases {
            let elf_len = write_adv_elf(&mut elf_buf, pflags, reloc_va, is_tls);
            assert_berth_rejects(tgt_p, &elf_buf[..elf_len]);

            cmd.pid = tgt_p;
            cmd.epoch = Epoch::INITIAL;
            cmd.source_image_slot = CapSlot(3);
            cmd.synth_va_base = 0;
            cmd.budget = DEFAULT_BUDGET;
            cmd.mutation_count = 0;
            cmd.rehydrate_frame = None;
            fill_native_manifest(&mut cmd.manifest, tgt_p, Epoch::INITIAL, CODE_VA, 16, &[]);
            cmd.manifest
                .push_segment(Segment {
                    virt_addr: DATA_VA,
                    file_size: 16,
                    mem_size: FRAME_SIZE as u64,
                    source_offset: 0,
                    perms,
                })
                .unwrap();
            if let Some(va) = reloc_va {
                cmd.manifest
                    .push_relocation(Relocation {
                        at_virt_addr: va,
                        kind: RelocationKind::Absolute64,
                        addend: 0x1234,
                    })
                    .unwrap();
            }
            if is_tls {
                cmd.manifest.tls = Some(TlsTemplate {
                    source_offset: 0,
                    file_size: 16,
                    mem_size: 32,
                    align: 16,
                });
            }

            assert!(
                validate_manifest(&cmd.manifest, &DEFAULT_BUDGET, &bounds).is_err(),
                "Layer 2 (halos-sentinel-core) must reject adversarial manifest"
            );

            let wlen = cmd.encode_to_slice(&mut *wire).unwrap();
            unsafe {
                copy_to_user_in_cr3(core_cr3, ADV_WIRE_VA, &wire[..wlen]).unwrap();
                write_cr3_phys(core_cr3);
            }
            session.set_current(core_p, Epoch::INITIAL);
            let mut f = make_frame(
                OpSelector::ConstructAddressSpace,
                [2, ADV_WIRE_VA, wlen as u64, 0, 0, 0],
            );
            session.dispatch_syscall(&mut f);
            unsafe { write_cr3_phys(boot_cr3) };
            assert_eq!(
                f.ret_status,
                expected_status as u64,
                "Layer 3 (Ring-0 ConstructAddressSpace) must reject adversarial manifest"
            );
            assert_eq!(phys_alloc.free_frame_count(), free_before_adv);
        }
    }

    assert_eq!(coord.destroy_process(tgt_p, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));
    assert_eq!(coord.destroy_process(core_p, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));
    let _ = coord.close_endpoint(core_e, &mut mapper, phys_alloc).unwrap();
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (B-2.2/B-1.5: 3-layer rejection of Abs64->.text, Abs64->.rodata, 8B straddle, stackless PT_TLS + 0 leaks)");
}

#[test_case]
fn x86_v06_m1_lease_fault_close_and_byzantine_syscalls() {
    use crate::arch::paging::write_cr3_phys;
    use crate::arch::pci::{MockVirtioGuard, VirtioBlkPciDevice};
    use crate::kernel::htrace;

    serial_print!("x86_v06_m1_lease_fault_close_and_byzantine_syscalls... ");

    let mock_dev = VirtioBlkPciDevice {
        bus: 0,
        dev: 5,
        func: 0,
        vendor_id: 0x1AF4,
        device_id: 0x1042,
        bar_index: 4,
        bar_phys_base: 0xFE00_0000,
        bar_size: FRAME_SIZE as u64,
        common_cfg_off: 0,
        notify_cfg_off: 0x100,
        notify_off_multiplier: 4,
        isr_cfg_off: 0x200,
        device_cfg_off: 0x300,
        kernel_common_cfg_va: 0,
    };
    let bdf = mock_dev.bdf();
    let _mock_guard = MockVirtioGuard::install(mock_dev);

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
    let free_before = phys_alloc.free_frame_count();
    let sessions_before = htrace::active_session_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let boot_cr3 = active_cr3_phys();

    static mut CD_BUNDLE: [u8; 256] = [0u8; 256];
    let payload = b"HALOS-MF7-LEASE-AND-BYZANTINE";
    let data_start = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
    let total_len = data_start + payload.len();
    let cd_bundle_slice: &'static [u8] = unsafe {
        let b = &mut *core::ptr::addr_of_mut!(CD_BUNDLE);
        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 1,
            total_size: total_len as u64,
            bundle_blake3: [0u8; 32],
        };
        let e = BundleEntry {
            name: encode_name("lease.elf").unwrap(),
            kind: BundleKind::ElfImage,
            offset: data_start as u64,
            len: payload.len() as u64,
            entry_blake3: halos_hash::hash(payload),
        };
        write_header(&mut b[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut b[BUNDLE_HEADER_SIZE..data_start], &e).unwrap();
        b[data_start..total_len].copy_from_slice(payload);
        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&b[0..24]);
        h.update(&b[BUNDLE_HEADER_SIZE..total_len]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut b[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        &b[..total_len]
    };
    let reg = BootModuleRegistry::load_from_bundle_slice(cd_bundle_slice).unwrap();
    let mod_rec = reg.find_by_name("lease.elf").unwrap();

    static CD_COORD: Mutex<KernelCoordinator<8>> = Mutex::new(KernelCoordinator::new());
    static CD_MANIFEST: Mutex<ManifestBuf> = Mutex::new(EMPTY_MANIFEST);
    static CD_BULK: Mutex<BulkTransferPool> = Mutex::new(BulkTransferPool::new());

    let mut coord = CD_COORD.lock();
    let mut manifest = CD_MANIFEST.lock();
    let mut bulk = CD_BULK.lock();

    let (c_dom, b1_dom, b2_dom) = (dom(970), dom(971), dom(972));
    let c_dom_h = coord
        .create_root_domain(c_dom, DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let b1_dom_h = coord
        .create_child_domain(c_dom_h, b1_dom, DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();
    let b2_dom_h = coord
        .create_child_domain(c_dom_h, b2_dom, DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();

    let (c_pid, b1_pid, b2_pid) = (pid(970), pid(971), pid(972));
    let (cmd1_ep, rep1_ep, cmd2_ep, rep2_ep) = (ep(970), ep(971), ep(972), ep(973));
    coord.create_bridged_endpoint(cmd1_ep, b1_dom_h, c_dom_h, Epoch::INITIAL).unwrap();
    coord.create_bridged_endpoint(rep1_ep, c_dom_h, b1_dom_h, Epoch::INITIAL).unwrap();
    coord.create_bridged_endpoint(cmd2_ep, b2_dom_h, c_dom_h, Epoch::INITIAL).unwrap();
    coord.create_bridged_endpoint(rep2_ep, c_dom_h, b2_dom_h, Epoch::INITIAL).unwrap();

    const BUF_VA: u64 = 0x0058_0000;
    const XFER_VA: u64 = BUF_VA + 256;
    const META_VA: u64 = BUF_VA + 512;
    const WIRE_VA: u64 = BUF_VA + 1024;
    let nop_img: [u8; 2] = [0x0F, 0x0B];

    coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: c_pid,
                epoch: Epoch::INITIAL,
                domain: c_dom_h,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut mapper,
            phys_alloc,
        )
        .unwrap();
    fill_native_manifest(&mut manifest, c_pid, Epoch::INITIAL, CODE_VA, 2, &[BUF_VA]);
    let core_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: cmd1_ep,
                rights: EpRights::Send,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: cmd2_ep,
                rights: EpRights::Send,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead {
                module_id: mod_rec.module_id,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(4),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: c_dom,
                rights: CapClass::SENTINEL_CORE,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(5),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo {
                bdf,
                iommu_domain: c_dom,
                rights: IoClass::MMIO,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(6),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: rep1_ep,
                rights: EpRights::Recv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(7),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: rep2_ep,
                rights: EpRights::Recv,
            }),
        },
    ];
    let res_core = ResolvedGrantTable::prepare(coord.runtime(), Some(&reg), c_dom_h, c_dom_h, None, &core_muts).unwrap();
    let req_core = ConstructRequest {
        pid: c_pid,
        epoch: Epoch::INITIAL,
        target_domain: c_dom_h,
        grant_domain: c_dom_h,
        manifest: &manifest,
        budget: DEFAULT_BUDGET,
        image_bytes: &nop_img,
        install_mutations: &core_muts,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    coord
        .construct_process(&req_core, None, (&mut mapper, phys_alloc), |s, r| res_core.resolve(s, r))
        .unwrap();
    coord.activate_process(c_pid, Epoch::INITIAL, cmd1_ep, Priority::DEFAULT).unwrap();

    for (bp, bdh, cep, rep) in [
        (b1_pid, b1_dom_h, cmd1_ep, rep1_ep),
        (b2_pid, b2_dom_h, cmd2_ep, rep2_ep),
    ] {
        coord
            .create_process_shell(
                CreateProcessShellSpec {
                    pid: bp,
                    epoch: Epoch::INITIAL,
                    domain: bdh,
                    caller: None,
                    initial_mutations: &[],
                },
                |_, _| Err(CapError::InvalidGrantSpec),
                &mut mapper,
                phys_alloc,
            )
            .unwrap();
        fill_native_manifest(&mut manifest, bp, Epoch::INITIAL, CODE_VA, 2, &[BUF_VA]);
        let bmuts = [
            SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: cep,
                    rights: EpRights::Recv,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: rep,
                    rights: EpRights::Send,
                }),
            },
        ];
        let res_b = ResolvedGrantTable::prepare(coord.runtime(), Some(&reg), bdh, c_dom_h, None, &bmuts).unwrap();
        let req_b = ConstructRequest {
            pid: bp,
            epoch: Epoch::INITIAL,
            target_domain: bdh,
            grant_domain: c_dom_h,
            manifest: &manifest,
            budget: DEFAULT_BUDGET,
            image_bytes: &nop_img,
            install_mutations: &bmuts,
            allow_systemv_amd64: false,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: 0,
            rehydrated_from_epoch: None,
        };
        coord
            .construct_process(&req_b, None, (&mut mapper, phys_alloc), |s, r| res_b.resolve(s, r))
            .unwrap();
        coord.activate_process(bp, Epoch::INITIAL, cep, Priority::DEFAULT).unwrap();
    }

    let c_cr3 = coord.memory().get(c_pid, Epoch::INITIAL).unwrap().space.root.pml4_phys();
    let b1_cr3 = coord.memory().get(b1_pid, Epoch::INITIAL).unwrap().space.root.pml4_phys();
    let b2_cr3 = coord.memory().get(b2_pid, Epoch::INITIAL).unwrap().space.root.pml4_phys();

    assert_eq!(coord.dispatch_next().unwrap().0, c_pid);
    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, Some(&reg), &mut bulk);

        // [MF-7(d) Part 1] Byzantine OpSelector::RebindCapabilities into BERTH_ZERO_PRIVILEGE -> PermissionDenied!
        for forbidden in [
            CapGrantSpec::MintSupervisor {
                target_domain: b1_dom,
                rights: CapClass::CONSTRUCT,
            },
            CapGrantSpec::MintDeviceIo {
                bdf,
                iommu_domain: b1_dom,
                rights: IoClass::MMIO,
            },
            CapGrantSpec::MintTraceSession {
                scope: TraceScope::System,
                rights: TraceClass::READ_RING,
                ring_pages_per_cpu: 1,
                exclude_owner_domain: false,
            },
        ] {
            let mut rcmd = RebindCapabilitiesCmd::new(b1_pid, Epoch::INITIAL);
            rcmd.push_mutation(SlotMutation {
                target_slot: CapSlot(4),
                op: SlotOp::Replace(forbidden),
            })
            .unwrap();
            let mut w = [0u8; 256];
            let wlen = rcmd.encode_to_slice(&mut w).unwrap();
            unsafe {
                copy_to_user_in_cr3(c_cr3, WIRE_VA, &w[..wlen]).unwrap();
                write_cr3_phys(c_cr3);
            }
            session.set_current(c_pid, Epoch::INITIAL);
            let mut f_rb = make_frame(
                OpSelector::RebindCapabilities,
                [4, WIRE_VA, wlen as u64, 0, 0, 0],
            );
            session.dispatch_syscall(&mut f_rb);
            unsafe { write_cr3_phys(boot_cr3) };
            assert_eq!(
                f_rb.ret_status,
                SyscallStatus::PermissionDenied as u64,
                "A-1.9: RebindCapabilities into BERTH_ZERO_PRIVILEGE must return PermissionDenied"
            );
        }
        assert_eq!(htrace::active_session_count(), sessions_before);

        // [MF-7(d) Part 2] Byzantine OpSelector::EndpointSend with CapTransfer (CONSTRUCT & DeviceIo) -> PermissionDenied!
        for (src_slot, mode, atten) in [
            (
                CapSlot(4),
                CapTransferMode::Copy { dst_slot: CapSlot(4) },
                RightsAttenuation::Authority(CapClass::CONSTRUCT),
            ),
            (
                CapSlot(5),
                CapTransferMode::Move { dst_slot: CapSlot(4) },
                RightsAttenuation::DeviceIo(IoClass::MMIO),
            ),
        ] {
            let xfer = CapTransfer {
                src_slot,
                mode,
                attenuate_rights: atten,
            };
            let mut xw = [0u8; CAP_TRANSFER_WIRE_SIZE];
            xfer.encode_to_slice(&mut xw).unwrap();
            unsafe {
                copy_to_user_in_cr3(c_cr3, BUF_VA, b"BYZ").unwrap();
                copy_to_user_in_cr3(c_cr3, XFER_VA, &xw).unwrap();
                write_cr3_phys(c_cr3);
            }
            session.set_current(c_pid, Epoch::INITIAL);
            let mut f_byz = make_frame(OpSelector::EndpointSend, [1, BUF_VA, 3, 0xD001, XFER_VA, 0]);
            session.dispatch_syscall(&mut f_byz);
            unsafe { write_cr3_phys(boot_cr3) };
            assert_eq!(
                f_byz.ret_status,
                SyscallStatus::PermissionDenied as u64,
                "A-1.9: EndpointSend CapTransfer of CONSTRUCT/DeviceIo into BERTH must return PermissionDenied"
            );
        }

        // [MF-7(c)] Lease ImageRead(slot 3) to BOTH b1 (cmd1_ep slot 1, reply rep1_ep slot 6)
        // and b2 (cmd2_ep slot 2, reply rep2_ep slot 7).
        for (ep_slot, rep_slot) in [(1u64, CapSlot(6)), (2u64, CapSlot(7))] {
            let xfer = CapTransfer {
                src_slot: CapSlot(3),
                mode: CapTransferMode::LeaseUntilReply {
                    reply_ep_slot: rep_slot,
                    dst_lease_slot: CapSlot(3),
                },
                attenuate_rights: RightsAttenuation::ImageRead,
            };
            let mut xw = [0u8; CAP_TRANSFER_WIRE_SIZE];
            xfer.encode_to_slice(&mut xw).unwrap();
            unsafe {
                copy_to_user_in_cr3(c_cr3, BUF_VA, b"GO").unwrap();
                copy_to_user_in_cr3(c_cr3, XFER_VA, &xw).unwrap();
                write_cr3_phys(c_cr3);
            }
            session.set_current(c_pid, Epoch::INITIAL);
            let mut f_send = make_frame(OpSelector::EndpointSend, [ep_slot, BUF_VA, 2, 0xC001, XFER_VA, 0]);
            session.dispatch_syscall(&mut f_send);
            unsafe { write_cr3_phys(boot_cr3) };
            assert_eq!(f_send.ret_status, SyscallStatus::Ok as u64);
        }
    }

    // Dispatch b1 -> receive leased ImageRead -> prove readable -> report_fault BEFORE reply -> auto-revoked!
    coord.yield_running(c_pid, Epoch::INITIAL).unwrap();
    assert_eq!(coord.dispatch_next().unwrap().0, b1_pid);
    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, Some(&reg), &mut bulk);
        unsafe { write_cr3_phys(b1_cr3) };
        session.set_current(b1_pid, Epoch::INITIAL);
        let mut f_r1 = make_frame(OpSelector::EndpointRecv, [1, BUF_VA, 32, 0, META_VA, 0]);
        session.dispatch_syscall(&mut f_r1);
        let mut f_l1 = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0]);
        session.dispatch_syscall(&mut f_l1);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(f_r1.ret_status, SyscallStatus::Ok as u64);
        assert_eq!((f_l1.ret_status, f_l1.ret_val), (SyscallStatus::Ok as u64, payload.len() as u64));
    }
    coord
        .report_fault(b1_pid, Epoch::INITIAL, FaultKind::IllegalInstruction, CODE_VA, 55, (&mut mapper, phys_alloc))
        .unwrap();
    let _ = coord.pop_kernel_event();
    assert_eq!(
        coord.runtime().cspace(b1_pid, Epoch::INITIAL).unwrap().len(),
        0,
        "B-1.5: report_fault must auto-revoke LeaseUntilReply slot prior to reply"
    );
    assert_eq!(coord.destroy_process(b1_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));

    // Dispatch b2 -> receive leased ImageRead -> prove readable -> close_endpoint(rep2_ep) BEFORE reply -> auto-revoked!
    assert_eq!(coord.dispatch_next().unwrap().0, b2_pid);
    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, Some(&reg), &mut bulk);
        unsafe { write_cr3_phys(b2_cr3) };
        session.set_current(b2_pid, Epoch::INITIAL);
        let mut f_r2 = make_frame(OpSelector::EndpointRecv, [1, BUF_VA, 32, 0, META_VA, 0]);
        session.dispatch_syscall(&mut f_r2);
        let mut f_l2 = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0]);
        session.dispatch_syscall(&mut f_l2);
        unsafe { write_cr3_phys(boot_cr3) };
        assert_eq!(f_r2.ret_status, SyscallStatus::Ok as u64);
        assert_eq!((f_l2.ret_status, f_l2.ret_val), (SyscallStatus::Ok as u64, payload.len() as u64));
    }
    let _ = coord.close_endpoint(rep2_ep, &mut mapper, phys_alloc).unwrap();
    {
        let mut session = LiveKernelSession::new(&mut coord, &mut mapper, phys_alloc, Some(&reg), &mut bulk);
        session.set_current(b2_pid, Epoch::INITIAL);
        let mut f_post = make_frame(OpSelector::CapInvoke, [3, cap_invoke::IMAGE_READ_LEN, 0, 0, 0, 0]);
        session.dispatch_syscall(&mut f_post);
        assert_eq!(
            f_post.ret_status,
            SyscallStatus::InvalidCapability as u64,
            "B-1.5: close_endpoint(reply_ep) prior to reply must auto-revoke LeaseUntilReply slot"
        );
    }
    assert_eq!(coord.destroy_process(b2_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));
    assert_eq!(coord.destroy_process(c_pid, Epoch::INITIAL, &mut mapper, phys_alloc).unwrap(), epc(2));
    let _ = coord.close_endpoint(cmd1_ep, &mut mapper, phys_alloc).unwrap();
    let _ = coord.close_endpoint(rep1_ep, &mut mapper, phys_alloc).unwrap();
    let _ = coord.close_endpoint(cmd2_ep, &mut mapper, phys_alloc).unwrap();
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(htrace::active_session_count(), sessions_before);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!(
        "[ok] (B-1.5 fault/close_ep lease auto-revoke + A-1.9 Byzantine Rebind/CapTransfer PermissionDenied + 0 leaks)"
    );
}
