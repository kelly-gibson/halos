//! Minimal raw UEFI 2.10 x86_64 C-ABI protocol bindings, COM1 + `ConOut` logging,
//! ESP file loader, monotonic NVRAM `HalosRollbackSvn`, and optional `EFI_TCG2_PROTOCOL`
//! PCR `4`/`8` measurement (`BOOT-SUPPLY-CHAIN-SPEC §5.2`, `ARCH-QA-LOG QA-036`).
//!
//! All `unsafe` operations are isolated to single-operation `// SAFETY:`-documented blocks.

use core::arch::asm;
use core::ffi::c_void;
use core::fmt::{self, Write};
use core::mem::{offset_of, size_of};
use core::ptr;

pub type EfiHandle = *mut c_void;
pub type EfiStatus = usize;

pub const EFI_SUCCESS: EfiStatus = 0;
pub const EFI_ERROR_BIT: EfiStatus = 1usize << 63;
pub const EFI_BUFFER_TOO_SMALL: EfiStatus = EFI_ERROR_BIT | 0x0005;
pub const EFI_NOT_FOUND: EfiStatus = EFI_ERROR_BIT | 0x000E;
pub const EFI_SECURITY_VIOLATION: EfiStatus = EFI_ERROR_BIT | 0x001A;

pub const ALLOCATE_MAX_ADDRESS: u32 = 1;
pub const ALLOCATE_ADDRESS: u32 = 2;

pub const EFI_LOADER_CODE: u32 = 1;
pub const EFI_LOADER_DATA: u32 = 2;
pub const EFI_BOOT_SERVICES_CODE: u32 = 3;
pub const EFI_BOOT_SERVICES_DATA: u32 = 4;
pub const EFI_CONVENTIONAL_MEMORY: u32 = 7;

pub const EFI_FILE_MODE_READ: u64 = 0x0000_0000_0000_0001;

pub const EFI_VARIABLE_NON_VOLATILE: u32 = 0x0000_0001;
pub const EFI_VARIABLE_BOOTSERVICE_ACCESS: u32 = 0x0000_0002;
pub const EFI_VARIABLE_RUNTIME_ACCESS: u32 = 0x0000_0004;
pub const HALOS_SVN_VAR_ATTRS: u32 =
    EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;

pub const EFI_RESET_SHUTDOWN: u32 = 2;
pub const EV_IPL: u32 = 0x0000_000D;

/// Maximum single file size read from the ESP (`32 MiB`, bounded loop safety).
pub const MAX_ESP_FILE_BYTES: usize = 32 * 1024 * 1024;
const FILE_READ_MAX_ITERS: usize = 8192;
const UART_TX_POLL_LIMIT: usize = 10_000;
const COM1_BASE: u16 = 0x3F8;

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct EfiGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

pub const EFI_LOADED_IMAGE_PROTOCOL_GUID: EfiGuid = EfiGuid {
    data1: 0x5B1B_31A1,
    data2: 0x9562,
    data3: 0x11D2,
    data4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

pub const EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID: EfiGuid = EfiGuid {
    data1: 0x964E_5B22,
    data2: 0x6459,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

pub const EFI_FILE_INFO_GUID: EfiGuid = EfiGuid {
    data1: 0x0957_6E92,
    data2: 0x6D3F,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

pub const EFI_ACPI_20_TABLE_GUID: EfiGuid = EfiGuid {
    data1: 0x8868_E871,
    data2: 0xE4F1,
    data3: 0x11D3,
    data4: [0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81],
};

pub const EFI_ACPI_10_TABLE_GUID: EfiGuid = EfiGuid {
    data1: 0xEB9D_2D30,
    data2: 0x2D88,
    data3: 0x11D3,
    data4: [0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
};

pub const EFI_TCG2_PROTOCOL_GUID: EfiGuid = EfiGuid {
    data1: 0x607F_766C,
    data2: 0x7455,
    data3: 0x42BE,
    data4: [0x93, 0x0B, 0xE4, 0xD7, 0x6D, 0xB2, 0x72, 0x0F],
};

/// Dedicated HALOS v0.6.0 vendor GUID for NVRAM `HalosRollbackSvn` (`QA-036 §2`).
pub const HALOS_UEFI_VENDOR_GUID: EfiGuid = EfiGuid {
    data1: 0x4841_4C4F,
    data2: 0x5306,
    data3: 0x4000,
    data4: [0x80, 0x01, 0x48, 0x41, 0x4C, 0x4F, 0x53, 0x06],
};

/// UTF-16LE NUL-terminated variable name `"HalosRollbackSvn\0"`.
pub const HALOS_ROLLBACK_SVN_NAME: [u16; 17] = [
    b'H' as u16,
    b'a' as u16,
    b'l' as u16,
    b'o' as u16,
    b's' as u16,
    b'R' as u16,
    b'o' as u16,
    b'l' as u16,
    b'l' as u16,
    b'b' as u16,
    b'a' as u16,
    b'c' as u16,
    b'k' as u16,
    b'S' as u16,
    b'v' as u16,
    b'n' as u16,
    0,
];

#[repr(C)]
pub struct EfiTableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct EfiSimpleTextOutputProtocol {
    pub reset: *const c_void,
    pub output_string:
        extern "efiapi" fn(*mut EfiSimpleTextOutputProtocol, *const u16) -> EfiStatus,
}

#[repr(C)]
pub struct EfiConfigurationTable {
    pub vendor_guid: EfiGuid,
    pub vendor_table: *const c_void,
}

#[repr(C)]
pub struct EfiSystemTable {
    pub hdr: EfiTableHeader,
    pub firmware_vendor: *const u16,
    pub firmware_revision: u32,
    pub console_in_handle: EfiHandle,
    pub con_in: *mut c_void,
    pub console_out_handle: EfiHandle,
    pub con_out: *mut EfiSimpleTextOutputProtocol,
    pub standard_error_handle: EfiHandle,
    pub std_err: *mut EfiSimpleTextOutputProtocol,
    pub runtime_services: *mut EfiRuntimeServices,
    pub boot_services: *mut EfiBootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *const EfiConfigurationTable,
}

#[repr(C)]
pub struct EfiRuntimeServices {
    pub hdr: EfiTableHeader,
    pub get_time: *const c_void,
    pub set_time: *const c_void,
    pub get_wakeup_time: *const c_void,
    pub set_wakeup_time: *const c_void,
    pub set_virtual_address_map: *const c_void,
    pub convert_pointer: *const c_void,
    pub get_variable: extern "efiapi" fn(
        variable_name: *const u16,
        vendor_guid: *const EfiGuid,
        attributes: *mut u32,
        data_size: *mut usize,
        data: *mut u8,
    ) -> EfiStatus,
    pub get_next_variable_name: *const c_void,
    pub set_variable: extern "efiapi" fn(
        variable_name: *const u16,
        vendor_guid: *const EfiGuid,
        attributes: u32,
        data_size: usize,
        data: *const u8,
    ) -> EfiStatus,
    pub get_next_high_monotonic_count: *const c_void,
    pub reset_system: extern "efiapi" fn(
        reset_type: u32,
        reset_status: EfiStatus,
        data_size: usize,
        reset_data: *const c_void,
    ) -> !,
}

#[repr(C)]
pub struct EfiBootServices {
    pub hdr: EfiTableHeader,
    pub raise_tpl: *const c_void,
    pub restore_tpl: *const c_void,
    pub allocate_pages: extern "efiapi" fn(u32, u32, usize, *mut u64) -> EfiStatus,
    pub free_pages: extern "efiapi" fn(u64, usize) -> EfiStatus,
    pub get_memory_map: extern "efiapi" fn(
        *mut usize,
        *mut u8,
        *mut usize,
        *mut usize,
        *mut u32,
    ) -> EfiStatus,
    pub allocate_pool: *const c_void,
    pub free_pool: *const c_void,
    pub create_event: *const c_void,
    pub set_timer: *const c_void,
    pub wait_for_event: *const c_void,
    pub signal_event: *const c_void,
    pub close_event: *const c_void,
    pub check_event: *const c_void,
    pub install_protocol_interface: *const c_void,
    pub reinstall_protocol_interface: *const c_void,
    pub uninstall_protocol_interface: *const c_void,
    pub handle_protocol:
        extern "efiapi" fn(EfiHandle, *const EfiGuid, *mut *mut c_void) -> EfiStatus,
    pub reserved: *const c_void,
    pub register_protocol_notify: *const c_void,
    pub locate_handle: *const c_void,
    pub locate_device_path: *const c_void,
    pub install_configuration_table: *const c_void,
    pub load_image: *const c_void,
    pub start_image: *const c_void,
    pub exit: *const c_void,
    pub unload_image: *const c_void,
    pub exit_boot_services: extern "efiapi" fn(EfiHandle, usize) -> EfiStatus,
    pub get_next_monotonic_count: *const c_void,
    pub stall: *const c_void,
    pub set_watchdog_timer: extern "efiapi" fn(usize, u64, usize, *const u16) -> EfiStatus,
    pub connect_controller: *const c_void,
    pub disconnect_controller: *const c_void,
    pub open_protocol: *const c_void,
    pub close_protocol: *const c_void,
    pub open_protocol_information: *const c_void,
    pub protocols_per_handle: *const c_void,
    pub locate_handle_buffer: *const c_void,
    pub locate_protocol:
        extern "efiapi" fn(*const EfiGuid, *mut c_void, *mut *mut c_void) -> EfiStatus,
}

#[repr(C)]
pub struct EfiLoadedImageProtocol {
    pub revision: u32,
    pub parent_handle: EfiHandle,
    pub system_table: *mut EfiSystemTable,
    pub device_handle: EfiHandle,
}

#[repr(C)]
pub struct EfiSimpleFileSystemProtocol {
    pub revision: u64,
    pub open_volume:
        extern "efiapi" fn(*mut EfiSimpleFileSystemProtocol, *mut *mut EfiFileProtocol) -> EfiStatus,
}

#[repr(C)]
pub struct EfiFileProtocol {
    pub revision: u64,
    pub open: extern "efiapi" fn(
        *mut EfiFileProtocol,
        *mut *mut EfiFileProtocol,
        *const u16,
        u64,
        u64,
    ) -> EfiStatus,
    pub close: extern "efiapi" fn(*mut EfiFileProtocol) -> EfiStatus,
    pub delete: *const c_void,
    pub read: extern "efiapi" fn(*mut EfiFileProtocol, *mut usize, *mut u8) -> EfiStatus,
    pub write: *const c_void,
    pub get_position: *const c_void,
    pub set_position: *const c_void,
    pub get_info:
        extern "efiapi" fn(*mut EfiFileProtocol, *const EfiGuid, *mut usize, *mut u8) -> EfiStatus,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct EfiMemoryDescriptor {
    pub mem_type: u32,
    pub pad: u32,
    pub physical_start: u64,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    pub attribute: u64,
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct EfiTcg2BootServiceCapability {
    pub size: u8,
    pub structure_version: [u8; 2],
    pub protocol_version: [u8; 2],
    pub hash_algorithm_bitmap: u32,
    pub supported_event_logs: u32,
    pub tpm_present_flag: u8,
    pub max_command_size: u16,
    pub max_response_size: u16,
    pub manufacturer_id: u32,
    pub number_of_pcr_banks: u32,
    pub active_pcr_banks: u32,
}

#[repr(C)]
pub struct EfiTcg2Protocol {
    pub get_capability:
        extern "efiapi" fn(*mut EfiTcg2Protocol, *mut EfiTcg2BootServiceCapability) -> EfiStatus,
    pub get_event_log: *const c_void,
    pub hash_log_extend_event:
        extern "efiapi" fn(*mut EfiTcg2Protocol, u64, u64, u64, *const u8) -> EfiStatus,
}

const _: () = {
    assert!(size_of::<EfiTableHeader>() == 24);
    assert!(offset_of!(EfiSystemTable, con_out) == 0x40);
    assert!(offset_of!(EfiSystemTable, runtime_services) == 0x58);
    assert!(offset_of!(EfiSystemTable, boot_services) == 0x60);
    assert!(offset_of!(EfiSystemTable, number_of_table_entries) == 0x68);
    assert!(offset_of!(EfiSystemTable, configuration_table) == 0x70);
    assert!(offset_of!(EfiRuntimeServices, get_variable) == 0x48);
    assert!(offset_of!(EfiRuntimeServices, set_variable) == 0x58);
    assert!(offset_of!(EfiRuntimeServices, reset_system) == 0x68);
    assert!(offset_of!(EfiBootServices, allocate_pages) == 0x28);
    assert!(offset_of!(EfiBootServices, free_pages) == 0x30);
    assert!(offset_of!(EfiBootServices, get_memory_map) == 0x38);
    assert!(offset_of!(EfiBootServices, handle_protocol) == 0x98);
    assert!(offset_of!(EfiBootServices, exit_boot_services) == 0xE8);
    assert!(offset_of!(EfiBootServices, set_watchdog_timer) == 0x100);
    assert!(offset_of!(EfiBootServices, locate_protocol) == 0x140);
    assert!(size_of::<EfiMemoryDescriptor>() == 40);
    assert!(size_of::<EfiTcg2BootServiceCapability>() == 30);
};

/// Dual-sink UEFI logger writing ASCII diagnostics to both COM1 (`0x3F8`) and UEFI `ConOut`.
pub struct UefiLog {
    con_out: *mut EfiSimpleTextOutputProtocol,
}

impl UefiLog {
    pub fn new(con_out: *mut EfiSimpleTextOutputProtocol) -> Self {
        if con_out.is_null() {
            init_com1();
        }
        Self { con_out }
    }

    pub fn write_line(&mut self, args: fmt::Arguments<'_>) {
        if self.write_fmt(args).is_ok() {
            let _nl_ok = self.write_str("\n").is_ok();
        }
    }

    fn write_con_out_byte(&self, byte: u8) {
        let mut buf = [0u16; 3];
        if byte == b'\n' {
            buf[0] = u16::from(b'\r');
            buf[1] = u16::from(b'\n');
            buf[2] = 0;
        } else {
            buf[0] = u16::from(byte);
            buf[1] = 0;
        }
        // SAFETY: `self.con_out` is a non-null UEFI `ConOut` protocol pointer prior to `ExitBootServices`.
        let out_fn = unsafe { (*self.con_out).output_string };
        let _ = out_fn(self.con_out, buf.as_ptr());
    }
}

impl Write for UefiLog {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if self.con_out.is_null() {
                if b == b'\n' {
                    com1_write_byte(b'\r');
                }
                com1_write_byte(b);
            } else {
                self.write_con_out_byte(b);
            }
        }
        Ok(())
    }
}

fn outb(port: u16, val: u8) {
    // SAFETY: Standard x86_64 COM1 I/O port write in Ring-0 UEFI firmware context.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Standard x86_64 COM1 I/O port read in Ring-0 UEFI firmware context.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

fn init_com1() {
    outb(COM1_BASE + 1, 0x00);
    outb(COM1_BASE + 3, 0x80);
    outb(COM1_BASE, 0x03);
    outb(COM1_BASE + 1, 0x00);
    outb(COM1_BASE + 3, 0x03);
    outb(COM1_BASE + 2, 0xC7);
    outb(COM1_BASE + 4, 0x0B);
}

fn com1_write_byte(byte: u8) {
    for _ in 0..UART_TX_POLL_LIMIT {
        if (inb(COM1_BASE + 5) & 0x20) != 0 {
            break;
        }
    }
    outb(COM1_BASE, byte);
}

/// Page-backed file buffer allocated below `max_addr` via UEFI `AllocatePages`.
#[derive(Copy, Clone, Debug)]
pub struct LoadedFile {
    pub phys_addr: u64,
    pub len: usize,
}

impl LoadedFile {
    /// Immutable `'static` byte slice over a permanent `EfiLoaderData` buffer handed to Ring 0.
    pub fn as_static_slice(self) -> &'static [u8] {
        let Ok(addr_usize) = usize::try_from(self.phys_addr) else {
            return &[];
        };
        let ptr = ptr::with_exposed_provenance::<u8>(addr_usize);
        // SAFETY: `phys_addr` was allocated via `AllocatePages` as permanent `EfiLoaderData`
        // (`pages * 4096 >= len`) and is never freed by the loader prior to handoff.
        unsafe { core::slice::from_raw_parts(ptr, self.len) }
    }
}

/// Allocate `pages` contiguous 4 KiB pages strictly below `max_addr` (inclusive).
pub fn alloc_pages_below(
    bs: *mut EfiBootServices,
    mem_type: u32,
    pages: usize,
    max_addr: u64,
) -> Result<u64, EfiStatus> {
    if pages == 0 {
        return Err(EFI_ERROR_BIT | 0x0002);
    }
    let mut addr = max_addr;
    // SAFETY: `bs` is the valid UEFI `BootServices` table prior to `ExitBootServices`.
    let alloc_fn = unsafe { (*bs).allocate_pages };
    let st = alloc_fn(ALLOCATE_MAX_ADDRESS, mem_type, pages, &raw mut addr);
    if st == EFI_SUCCESS { Ok(addr) } else { Err(st) }
}

/// Allocate `pages` contiguous 4 KiB pages at the exact physical address `exact_phys`.
pub fn alloc_pages_at(
    bs: *mut EfiBootServices,
    mem_type: u32,
    pages: usize,
    exact_phys: u64,
) -> Result<u64, EfiStatus> {
    let mut addr = exact_phys;
    // SAFETY: `bs` is the valid UEFI `BootServices` table prior to `ExitBootServices`.
    let alloc_fn = unsafe { (*bs).allocate_pages };
    let st = alloc_fn(ALLOCATE_ADDRESS, mem_type, pages, &raw mut addr);
    if st == EFI_SUCCESS { Ok(addr) } else { Err(st) }
}

/// Free pages previously allocated with [`alloc_pages_below`] or [`alloc_pages_at`].
pub fn free_pages(bs: *mut EfiBootServices, phys_addr: u64, pages: usize) {
    if phys_addr == 0 || pages == 0 {
        return;
    }
    // SAFETY: `bs` is the valid UEFI `BootServices` table prior to `ExitBootServices`.
    let free_fn = unsafe { (*bs).free_pages };
    let _ = free_fn(phys_addr, pages);
}

/// Open the root directory of the boot EFI System Partition hosting `image_handle`.
pub fn open_boot_esp_root(
    bs: *mut EfiBootServices,
    image_handle: EfiHandle,
) -> Result<*mut EfiFileProtocol, EfiStatus> {
    // SAFETY: `bs` is the valid UEFI `BootServices` table prior to `ExitBootServices`.
    let handle_proto = unsafe { (*bs).handle_protocol };

    let mut li_raw: *mut c_void = ptr::null_mut();
    let st = handle_proto(
        image_handle,
        ptr::from_ref(&EFI_LOADED_IMAGE_PROTOCOL_GUID),
        &raw mut li_raw,
    );
    if st != EFI_SUCCESS || li_raw.is_null() {
        return Err(if st == EFI_SUCCESS { EFI_NOT_FOUND } else { st });
    }
    let li = li_raw.cast::<EfiLoadedImageProtocol>();
    // SAFETY: `handle_protocol` returned a valid `EFI_LOADED_IMAGE_PROTOCOL` pointer.
    let device_handle = unsafe { (*li).device_handle };

    let mut fs_raw: *mut c_void = ptr::null_mut();
    let st = handle_proto(
        device_handle,
        ptr::from_ref(&EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID),
        &raw mut fs_raw,
    );
    if st != EFI_SUCCESS || fs_raw.is_null() {
        return Err(if st == EFI_SUCCESS { EFI_NOT_FOUND } else { st });
    }
    let fs = fs_raw.cast::<EfiSimpleFileSystemProtocol>();
    // SAFETY: `handle_protocol` returned a valid `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` pointer.
    let open_vol = unsafe { (*fs).open_volume };

    let mut root: *mut EfiFileProtocol = ptr::null_mut();
    let st = open_vol(fs, &raw mut root);
    if st != EFI_SUCCESS || root.is_null() {
        return Err(if st == EFI_SUCCESS { EFI_NOT_FOUND } else { st });
    }
    Ok(root)
}

fn close_file(file: *mut EfiFileProtocol) {
    if file.is_null() {
        return;
    }
    // SAFETY: `file` is a valid open `EFI_FILE_PROTOCOL` pointer.
    let close_fn = unsafe { (*file).close };
    let _ = close_fn(file);
}

fn query_file_size(file: *mut EfiFileProtocol) -> Result<usize, EfiStatus> {
    let mut info_buf = [0u8; 256];
    let mut info_len = info_buf.len();
    // SAFETY: `file` is a valid open `EFI_FILE_PROTOCOL` pointer.
    let get_info_fn = unsafe { (*file).get_info };
    let st = get_info_fn(
        file,
        ptr::from_ref(&EFI_FILE_INFO_GUID),
        &raw mut info_len,
        info_buf.as_mut_ptr(),
    );
    if st != EFI_SUCCESS || info_len < 16 {
        return Err(if st == EFI_SUCCESS {
            EFI_ERROR_BIT | 0x0002
        } else {
            st
        });
    }
    let file_size_u64 = u64::from_le_bytes([
        info_buf[8],
        info_buf[9],
        info_buf[10],
        info_buf[11],
        info_buf[12],
        info_buf[13],
        info_buf[14],
        info_buf[15],
    ]);
    let file_size = usize::try_from(file_size_u64).map_err(|_| EFI_ERROR_BIT | 0x0009)?;
    if file_size == 0 || file_size > MAX_ESP_FILE_BYTES {
        return Err(EFI_ERROR_BIT | 0x0009);
    }
    Ok(file_size)
}

/// Read an entire file from `root` into contiguous `mem_type` pages below `max_addr`.
pub fn read_esp_file(
    bs: *mut EfiBootServices,
    root: *mut EfiFileProtocol,
    path_utf16: &[u16],
    mem_type: u32,
    max_addr: u64,
) -> Result<LoadedFile, EfiStatus> {
    let mut file: *mut EfiFileProtocol = ptr::null_mut();
    // SAFETY: `root` is a valid open `EFI_FILE_PROTOCOL` root directory pointer.
    let open_fn = unsafe { (*root).open };
    let st = open_fn(root, &raw mut file, path_utf16.as_ptr(), EFI_FILE_MODE_READ, 0);
    if st != EFI_SUCCESS || file.is_null() {
        return Err(if st == EFI_SUCCESS { EFI_NOT_FOUND } else { st });
    }

    let file_size = match query_file_size(file) {
        Ok(sz) => sz,
        Err(err) => {
            close_file(file);
            return Err(err);
        }
    };
    let pages = file_size.div_ceil(4096);
    let phys_addr = match alloc_pages_below(bs, mem_type, pages, max_addr) {
        Ok(addr) => addr,
        Err(err) => {
            close_file(file);
            return Err(err);
        }
    };

    let Ok(base_usize) = usize::try_from(phys_addr) else {
        free_pages(bs, phys_addr, pages);
        close_file(file);
        return Err(EFI_ERROR_BIT | 0x0009);
    };
    // SAFETY: `file` is a valid open `EFI_FILE_PROTOCOL` pointer.
    let read_fn = unsafe { (*file).read };
    let mut offset = 0usize;
    for _ in 0..FILE_READ_MAX_ITERS {
        if offset >= file_size {
            break;
        }
        let remaining = file_size - offset;
        let mut chunk = remaining;
        let dst = ptr::with_exposed_provenance_mut::<u8>(base_usize + offset);
        let st = read_fn(file, &raw mut chunk, dst);
        if st != EFI_SUCCESS || chunk == 0 || chunk > remaining {
            free_pages(bs, phys_addr, pages);
            close_file(file);
            return Err(if st == EFI_SUCCESS {
                EFI_ERROR_BIT | 0x0007
            } else {
                st
            });
        }
        offset += chunk;
    }
    close_file(file);
    if offset != file_size {
        free_pages(bs, phys_addr, pages);
        return Err(EFI_ERROR_BIT | 0x0007);
    }
    Ok(LoadedFile {
        phys_addr,
        len: file_size,
    })
}

/// Locate the ACPI RSDP physical address from the UEFI Configuration Table
/// (preferring `EFI_ACPI_20_TABLE_GUID`, falling back to `EFI_ACPI_10_TABLE_GUID`).
pub fn find_acpi_rsdp(st: *mut EfiSystemTable) -> Option<u64> {
    // SAFETY: `st` is the valid UEFI `SystemTable` pointer passed to `efi_main`.
    let count = unsafe { (*st).number_of_table_entries };
    // SAFETY: `st` is the valid UEFI `SystemTable` pointer passed to `efi_main`.
    let table_ptr = unsafe { (*st).configuration_table };
    if count == 0 || table_ptr.is_null() {
        return None;
    }
    // SAFETY: Firmware guarantees `configuration_table` holds `number_of_table_entries` entries.
    let entries = unsafe { core::slice::from_raw_parts(table_ptr, count) };

    let mut acpi1: Option<u64> = None;
    for entry in entries {
        if entry.vendor_guid == EFI_ACPI_20_TABLE_GUID && !entry.vendor_table.is_null() {
            return Some(entry.vendor_table as usize as u64);
        }
        if entry.vendor_guid == EFI_ACPI_10_TABLE_GUID && !entry.vendor_table.is_null() {
            acpi1 = Some(entry.vendor_table as usize as u64);
        }
    }
    acpi1
}

/// Read monotonic `HalosRollbackSvn` from UEFI NVRAM (`Ok(0)` when not yet present).
pub fn read_nv_rollback_svn(rs: *mut EfiRuntimeServices) -> Result<u64, &'static str> {
    if rs.is_null() {
        return Err("null RuntimeServices");
    }
    let mut attrs = 0u32;
    let mut buf = [0u8; 8];
    let mut data_size = buf.len();
    // SAFETY: `rs` is the valid UEFI `RuntimeServices` pointer prior to `ExitBootServices`.
    let get_var = unsafe { (*rs).get_variable };
    let st = get_var(
        HALOS_ROLLBACK_SVN_NAME.as_ptr(),
        ptr::from_ref(&HALOS_UEFI_VENDOR_GUID),
        &raw mut attrs,
        &raw mut data_size,
        buf.as_mut_ptr(),
    );
    if st == EFI_NOT_FOUND {
        return Ok(0);
    }
    if st != EFI_SUCCESS {
        return Err("GetVariable(HalosRollbackSvn) failed");
    }
    if data_size != 8 || attrs != HALOS_SVN_VAR_ATTRS {
        return Err("malformed HalosRollbackSvn NVRAM attributes or length");
    }
    let svn = u64::from_le_bytes(buf);
    if svn == 0 {
        return Err("corrupt zero HalosRollbackSvn in NVRAM");
    }
    Ok(svn)
}

/// Persist monotonic `HalosRollbackSvn` into UEFI NVRAM and read back to confirm (`QA-036 §2`).
pub fn write_and_confirm_nv_rollback_svn(
    rs: *mut EfiRuntimeServices,
    new_svn: u64,
) -> Result<(), &'static str> {
    if rs.is_null() || new_svn == 0 {
        return Err("invalid RuntimeServices or zero SVN");
    }
    let bytes = new_svn.to_le_bytes();
    // SAFETY: `rs` is the valid UEFI `RuntimeServices` pointer prior to `ExitBootServices`.
    let set_var = unsafe { (*rs).set_variable };
    let st = set_var(
        HALOS_ROLLBACK_SVN_NAME.as_ptr(),
        ptr::from_ref(&HALOS_UEFI_VENDOR_GUID),
        HALOS_SVN_VAR_ATTRS,
        bytes.len(),
        bytes.as_ptr(),
    );
    if st != EFI_SUCCESS {
        return Err("SetVariable(HalosRollbackSvn) failed");
    }
    let confirmed = read_nv_rollback_svn(rs)?;
    if confirmed != new_svn {
        return Err("HalosRollbackSvn NVRAM read-back mismatch");
    }
    Ok(())
}

fn extend_tcg2_pcr(
    tcg2: *mut EfiTcg2Protocol,
    pcr_index: u32,
    data_phys: u64,
    data_len: u64,
    label: &[u8],
) -> Result<(), &'static str> {
    if label.len() > 40 {
        return Err("TCG2 event label too long");
    }
    let mut ev = [0u8; 64];
    let total_size = u32::try_from(18 + label.len()).map_err(|_| "TCG2 event size overflow")?;
    ev[0..4].copy_from_slice(&total_size.to_le_bytes());
    ev[4..8].copy_from_slice(&14u32.to_le_bytes());
    ev[8..10].copy_from_slice(&1u16.to_le_bytes());
    ev[10..14].copy_from_slice(&pcr_index.to_le_bytes());
    ev[14..18].copy_from_slice(&EV_IPL.to_le_bytes());
    ev[18..18 + label.len()].copy_from_slice(label);

    // SAFETY: `tcg2` is a validated `EFI_TCG2_PROTOCOL` pointer with `tpm_present_flag != 0`.
    let extend_fn = unsafe { (*tcg2).hash_log_extend_event };
    let st = extend_fn(tcg2, 0, data_phys, data_len, ev.as_ptr());
    if st == EFI_SUCCESS {
        Ok(())
    } else {
        Err("EFI_TCG2_PROTOCOL.HashLogExtendEvent failed")
    }
}

/// Measure kernel ELF into TPM 2.0 PCR `4` and signed bundle into PCR `8` when
/// `EFI_TCG2_PROTOCOL` is present (`Ok(true)` if measured, `Ok(false)` if TPM absent).
pub fn maybe_measure_tcg2(
    bs: *mut EfiBootServices,
    kernel_file: LoadedFile,
    bundle_file: LoadedFile,
) -> Result<bool, &'static str> {
    // SAFETY: `bs` is the valid UEFI `BootServices` table prior to `ExitBootServices`.
    let locate_fn = unsafe { (*bs).locate_protocol };
    let mut tcg2_raw: *mut c_void = ptr::null_mut();
    let st = locate_fn(
        ptr::from_ref(&EFI_TCG2_PROTOCOL_GUID),
        ptr::null_mut(),
        &raw mut tcg2_raw,
    );
    if st == EFI_NOT_FOUND || tcg2_raw.is_null() {
        return Ok(false);
    }
    if st != EFI_SUCCESS {
        return Err("LocateProtocol(EFI_TCG2_PROTOCOL) failed");
    }
    let tcg2 = tcg2_raw.cast::<EfiTcg2Protocol>();
    let mut cap = EfiTcg2BootServiceCapability {
        size: u8::try_from(size_of::<EfiTcg2BootServiceCapability>()).unwrap_or(30),
        structure_version: [0; 2],
        protocol_version: [0; 2],
        hash_algorithm_bitmap: 0,
        supported_event_logs: 0,
        tpm_present_flag: 0,
        max_command_size: 0,
        max_response_size: 0,
        manufacturer_id: 0,
        number_of_pcr_banks: 0,
        active_pcr_banks: 0,
    };
    // SAFETY: `tcg2` is a non-null `EFI_TCG2_PROTOCOL` pointer from `LocateProtocol`.
    let get_cap = unsafe { (*tcg2).get_capability };
    let st = get_cap(tcg2, &raw mut cap);
    if st != EFI_SUCCESS {
        return Err("EFI_TCG2_PROTOCOL.GetCapability failed");
    }
    if cap.tpm_present_flag == 0 {
        return Ok(false);
    }

    extend_tcg2_pcr(
        tcg2,
        4,
        kernel_file.phys_addr,
        kernel_file.len as u64,
        b"HALOS-v0.6.0-KERNEL-PCR4",
    )?;
    extend_tcg2_pcr(
        tcg2,
        8,
        bundle_file.phys_addr,
        bundle_file.len as u64,
        b"HALOS-v0.6.0-BUNDLE-PCR8",
    )?;
    Ok(true)
}

/// Disable the UEFI firmware 5-minute boot watchdog timer.
pub fn disable_watchdog(bs: *mut EfiBootServices) {
    // SAFETY: `bs` is the valid UEFI `BootServices` table prior to `ExitBootServices`.
    let wd_fn = unsafe { (*bs).set_watchdog_timer };
    let _ = wd_fn(0, 0, 0, ptr::null());
}

/// Fail-closed pre-`ExitBootServices` halt: invoke standard UEFI `ResetSystem(Shutdown)`
/// (`EFI_SECURITY_VIOLATION`) and fall back to `cli; hlt` if firmware ever returns (`QA-036 §2`).
pub fn fail_closed_shutdown(rs: *mut EfiRuntimeServices) -> ! {
    if !rs.is_null() {
        // SAFETY: `rs` is the valid UEFI `RuntimeServices` pointer.
        let reset_fn = unsafe { (*rs).reset_system };
        reset_fn(EFI_RESET_SHUTDOWN, EFI_SECURITY_VIOLATION, 0, ptr::null());
    }
    // SAFETY: Unrecoverable fail-closed halt masks local IRQs before halting.
    unsafe {
        asm!("cli", options(nomem, nostack));
    }
    loop {
        // SAFETY: Unrecoverable fail-closed halt loop.
        unsafe {
            asm!("hlt", options(nomem, nostack));
        }
    }
}
