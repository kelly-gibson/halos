//! ACPI RSDP / RSDT / XSDT / MADT (`APIC`) & `DMAR` discovery over the
//! higher-half physical direct-map (`PHYS_MAP_BASE`).
//!
//! Discovers:
//! - RSDP from [`BootInfo::rsdp_paddr`] first, falling back to the standard
//!   x86_64 EBDA (`*(u16*)0x40E << 4`, 1 KiB) and BIOS ROM area (`0xE0000..0x100000`).
//! - XSDT (ACPI 2.0+) with automatic fallback to RSDT (ACPI 1.0), verifying every
//!   SDT header checksum and physical length bound before reading.
//! - MADT (`APIC`) records: Local APIC IDs (type 0, BSP-first, deduplicated),
//!   I/O APICs (type 1), Interrupt Source Overrides (type 2), and 64-bit Local
//!   APIC Address Override (type 5).
//! - Optional ACPI `DMAR` table physical address (for Intel VT-d IOMMU).

use core::arch::asm;
use core::ptr;
use halos_kmem::OnceInit;

use crate::arch::apic;
use crate::arch::paging::{direct_map_limit, phys_to_virt};
use crate::boot::boot_info::BootInfo;

/// Maximum number of logical CPU cores supported by HALOS SMP tables.
pub const MAX_CPUS: usize = 16;

/// Maximum number of I/O APIC controllers recorded from ACPI MADT.
pub const MAX_IOAPICS: usize = 4;

/// Maximum number of MADT Interrupt Source Overrides recorded.
pub const MAX_ISOS: usize = 16;

const RSDP_SIGNATURE: &[u8; 8] = b"RSD PTR ";
const ACPI_SDT_HEADER_LEN: usize = 36;
const MAX_ACPI_TABLE_LEN: usize = 16 * 1024 * 1024;
const MADT_MIN_LEN: usize = ACPI_SDT_HEADER_LEN + 8;

/// I/O APIC descriptor parsed from MADT record type 1.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct IoApicInfo {
    pub id: u8,
    pub mmio_phys: u32,
    pub gsi_base: u32,
}

/// Interrupt Source Override parsed from MADT record type 2.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct InterruptOverride {
    pub bus: u8,
    pub source_irq: u8,
    pub gsi: u32,
    pub flags: u16,
}

/// Validated ACPI platform topology summary discovered during kernel bring-up.
#[derive(Copy, Clone, Debug)]
pub struct AcpiInfo {
    pub rsdp_phys: u64,
    pub lapic_phys_base: u64,
    pub cpu_count: usize,
    pub apic_ids: [u8; MAX_CPUS],
    pub ioapic_count: usize,
    pub ioapics: [IoApicInfo; MAX_IOAPICS],
    pub iso_count: usize,
    pub isos: [InterruptOverride; MAX_ISOS],
    pub dmar_phys: Option<u64>,
}

impl AcpiInfo {
    /// Discovered Local APIC IDs (BSP guaranteed at index `0`, deduplicated).
    #[inline]
    pub fn apic_ids(&self) -> &[u8] {
        &self.apic_ids[..self.cpu_count]
    }

    /// Discovered I/O APIC descriptors.
    #[inline]
    pub fn ioapics(&self) -> &[IoApicInfo] {
        &self.ioapics[..self.ioapic_count]
    }

    /// Discovered Interrupt Source Overrides.
    #[inline]
    pub fn isos(&self) -> &[InterruptOverride] {
        &self.isos[..self.iso_count]
    }
}

static ACPI_INFO: OnceInit<Option<AcpiInfo>> = OnceInit::new();

#[derive(Copy, Clone, Debug)]
struct RsdpParsed {
    phys: u64,
    revision: u8,
    rsdt_addr: u32,
    xsdt_addr: u64,
}

/// Access the cached [`AcpiInfo`] discovered during [`discover`], if ACPI tables were present.
#[inline]
pub fn acpi_info() -> Option<AcpiInfo> {
    ACPI_INFO.get().copied().flatten()
}

/// Discover and validate ACPI RSDP, XSDT/RSDT, MADT (`APIC`), and optional `DMAR`.
///
/// Fails gracefully returning `None` on minimal VMs without ACPI tables so the
/// kernel can fall back to single-core BSP mode using `IA32_APIC_BASE`.
pub fn discover(boot: &BootInfo) -> Option<AcpiInfo> {
    *ACPI_INFO.init(|| parse_acpi(boot))
}

/// Return the executing core's initial hardware Local APIC ID.
fn current_bsp_apic_id() -> u8 {
    if apic::mmio_va() != 0 {
        return apic::lapic_id() as u8;
    }
    // Fallback to CPUID leaf 1 EBX[31:24] if LAPIC MMIO is not mapped yet.
    let ebx_val: u32;
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "mov {out_ebx:e}, ebx",
            "pop rbx",
            inout("eax") 1u32 => _,
            out("ecx") _,
            out("edx") _,
            out_ebx = out(reg) ebx_val,
            options(nomem, preserves_flags),
        );
    }
    (ebx_val >> 24) as u8
}

/// Borrow an immutable byte slice over physical memory `[phys, phys + len)` if fully
/// covered by the boot 4 GiB direct-map.
#[inline]
fn phys_slice(phys: u64, len: usize) -> Option<&'static [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    let end = phys.checked_add(len as u64)?;
    if end > direct_map_limit() {
        return None;
    }
    let ptr = phys_to_virt(phys) as usize as *const u8;
    // SAFETY: Physical range [phys, phys + len) is strictly within DIRECT_MAP_LIMIT
    // and read-only ACPI firmware tables reside in mapped physical memory.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

#[inline]
fn acpi_checksum_ok(bytes: &[u8]) -> bool {
    let mut sum = 0u8;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let slice = bytes.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn validate_rsdp(phys: u64) -> Option<RsdpParsed> {
    let v1 = phys_slice(phys, 20)?;
    if &v1[0..8] != RSDP_SIGNATURE {
        return None;
    }
    if !acpi_checksum_ok(v1) {
        return None;
    }
    let revision = v1[15];
    let rsdt_addr = read_u32_le(v1, 16)?;

    if revision >= 2 {
        let v2_hdr = phys_slice(phys, 36)?;
        let length = read_u32_le(v2_hdr, 20)? as usize;
        if !(36..=4096).contains(&length) {
            return None;
        }
        let full = phys_slice(phys, length)?;
        if !acpi_checksum_ok(full) {
            return None;
        }
        let xsdt_addr = read_u64_le(full, 24)?;
        Some(RsdpParsed {
            phys,
            revision,
            rsdt_addr,
            xsdt_addr,
        })
    } else {
        Some(RsdpParsed {
            phys,
            revision,
            rsdt_addr,
            xsdt_addr: 0,
        })
    }
}

fn scan_rsdp_range(start_phys: u64, len: u64) -> Option<RsdpParsed> {
    let end = start_phys.checked_add(len)?;
    let mut addr = start_phys & !0xFu64;
    while addr.checked_add(20)? <= end {
        if let Some(rsdp) = validate_rsdp(addr) {
            return Some(rsdp);
        }
        addr += 16;
    }
    None
}

fn find_rsdp(boot: &BootInfo) -> Option<RsdpParsed> {
    // 1. Prefer loader-supplied RSDP physical address (e.g. Xen PVH / UEFI).
    if let Some(rsdp_paddr) = boot.rsdp_paddr
        && let Some(rsdp) = validate_rsdp(rsdp_paddr)
    {
        return Some(rsdp);
    }

    // 2. Scan standard x86_64 EBDA (real-mode segment at 0x040E << 4, first 1 KiB).
    let ebda_seg = unsafe { ptr::read_unaligned(phys_to_virt(0x040E) as usize as *const u16) };
    let ebda_phys = (ebda_seg as u64) << 4;
    if (0x0008_0000..0x000A_0000).contains(&ebda_phys)
        && let Some(rsdp) = scan_rsdp_range(ebda_phys, 1024)
    {
        return Some(rsdp);
    }

    // 3. Scan legacy BIOS read-only memory area 0x000E_0000..0x0010_0000.
    scan_rsdp_range(0x000E_0000, 0x0002_0000)
}

/// Validate an ACPI SDT header + checksum and return its full byte slice and 4-byte signature.
fn validate_sdt(phys: u64) -> Option<([u8; 4], &'static [u8])> {
    if phys == 0 || phys >= direct_map_limit() {
        return None;
    }
    let hdr = phys_slice(phys, ACPI_SDT_HEADER_LEN)?;
    let length = read_u32_le(hdr, 4)? as usize;
    if !(ACPI_SDT_HEADER_LEN..=MAX_ACPI_TABLE_LEN).contains(&length) {
        return None;
    }
    let full = phys_slice(phys, length)?;
    if !acpi_checksum_ok(full) {
        return None;
    }
    let sig = [full[0], full[1], full[2], full[3]];
    Some((sig, full))
}

fn push_unique_apic_id(apic_ids: &mut [u8; MAX_CPUS], count: &mut usize, apic_id: u8) {
    if apic_ids[..*count].contains(&apic_id) {
        return;
    }
    if *count < MAX_CPUS {
        apic_ids[*count] = apic_id;
        *count += 1;
    }
}

fn parse_madt(
    madt: &[u8],
    rsdp_phys: u64,
    bsp_apic_id: u8,
    dmar_phys: Option<u64>,
) -> Option<AcpiInfo> {
    if madt.len() < MADT_MIN_LEN {
        return None;
    }

    let mut lapic_phys_base = read_u32_le(madt, 36)? as u64;
    let mut apic_ids = [0u8; MAX_CPUS];
    let mut cpu_count = 0usize;
    let mut ioapics = [IoApicInfo::default(); MAX_IOAPICS];
    let mut ioapic_count = 0usize;
    let mut isos = [InterruptOverride::default(); MAX_ISOS];
    let mut iso_count = 0usize;

    let mut off = MADT_MIN_LEN;
    while off + 2 <= madt.len() {
        let rec_type = madt[off];
        let rec_len = madt[off + 1] as usize;
        if rec_len < 2 || off.checked_add(rec_len).is_none_or(|end| end > madt.len()) {
            break;
        }
        let rec = &madt[off..off + rec_len];
        match rec_type {
            // Type 0: Processor Local APIC
            0 if rec_len >= 8 => {
                let apic_id = rec[3];
                let flags = read_u32_le(rec, 4).unwrap_or(0);
                // Bit 0 = Processor Enabled, Bit 1 = Online Capable (ACPI 6.3+).
                if (flags & 0x3) != 0 {
                    push_unique_apic_id(&mut apic_ids, &mut cpu_count, apic_id);
                }
            }
            // Type 1: I/O APIC
            1 if rec_len >= 12 => {
                if ioapic_count < MAX_IOAPICS {
                    ioapics[ioapic_count] = IoApicInfo {
                        id: rec[2],
                        mmio_phys: read_u32_le(rec, 4).unwrap_or(0),
                        gsi_base: read_u32_le(rec, 8).unwrap_or(0),
                    };
                    ioapic_count += 1;
                }
            }
            // Type 2: Interrupt Source Override
            2 if rec_len >= 10 => {
                if iso_count < MAX_ISOS {
                    isos[iso_count] = InterruptOverride {
                        bus: rec[2],
                        source_irq: rec[3],
                        gsi: read_u32_le(rec, 4).unwrap_or(0),
                        flags: read_u16_le(rec, 8).unwrap_or(0),
                    };
                    iso_count += 1;
                }
            }
            // Type 5: 64-bit Local APIC Address Override
            5 if rec_len >= 12 => {
                if let Some(override_addr) = read_u64_le(rec, 4)
                    && override_addr != 0
                {
                    lapic_phys_base = override_addr;
                }
            }
            // Type 9: Processor Local x2APIC (accept xAPIC-compatible IDs <= 255)
            9 if rec_len >= 16 => {
                let x2_id = read_u32_le(rec, 4).unwrap_or(u32::MAX);
                let flags = read_u32_le(rec, 8).unwrap_or(0);
                if x2_id <= u8::MAX as u32 && (flags & 0x3) != 0 {
                    push_unique_apic_id(&mut apic_ids, &mut cpu_count, x2_id as u8);
                }
            }
            _ => {}
        }
        off += rec_len;
    }

    // Ensure BSP APIC ID is always at index 0 while preserving relative AP order.
    if let Some(pos) = apic_ids[..cpu_count].iter().position(|&id| id == bsp_apic_id) {
        if pos > 0 {
            apic_ids[..=pos].rotate_right(1);
        }
    } else if cpu_count < MAX_CPUS {
        apic_ids[..=cpu_count].rotate_right(1);
        apic_ids[0] = bsp_apic_id;
        cpu_count += 1;
    } else {
        apic_ids[0] = bsp_apic_id;
    }

    Some(AcpiInfo {
        rsdp_phys,
        lapic_phys_base,
        cpu_count,
        apic_ids,
        ioapic_count,
        ioapics,
        iso_count,
        isos,
        dmar_phys,
    })
}

fn scan_root_sdt(
    root_table: &[u8],
    entry_size: usize,
) -> (Option<&'static [u8]>, Option<u64>) {
    let payload = &root_table[ACPI_SDT_HEADER_LEN..];
    let mut madt: Option<&'static [u8]> = None;
    let mut dmar_phys: Option<u64> = None;

    let mut off = 0usize;
    while off + entry_size <= payload.len() {
        let entry_phys = if entry_size == 8 {
            read_u64_le(payload, off).unwrap_or(0)
        } else {
            read_u32_le(payload, off).unwrap_or(0) as u64
        };
        off += entry_size;

        if let Some((sig, table)) = validate_sdt(entry_phys) {
            if &sig == b"APIC" && madt.is_none() {
                madt = Some(table);
            } else if &sig == b"DMAR" && dmar_phys.is_none() {
                dmar_phys = Some(entry_phys);
            }
        }
    }

    (madt, dmar_phys)
}

fn parse_acpi(boot: &BootInfo) -> Option<AcpiInfo> {
    let rsdp = find_rsdp(boot)?;

    let (madt, dmar_phys) = if rsdp.revision >= 2
        && rsdp.xsdt_addr != 0
        && rsdp.xsdt_addr < direct_map_limit()
        && let Some((sig, xsdt)) = validate_sdt(rsdp.xsdt_addr)
        && &sig == b"XSDT"
    {
        scan_root_sdt(xsdt, 8)
    } else if rsdp.rsdt_addr != 0
        && (rsdp.rsdt_addr as u64) < direct_map_limit()
        && let Some((sig, rsdt)) = validate_sdt(rsdp.rsdt_addr as u64)
        && &sig == b"RSDT"
    {
        scan_root_sdt(rsdt, 4)
    } else {
        return None;
    };

    let madt = madt?;
    let bsp_apic_id = current_bsp_apic_id();
    parse_madt(madt, rsdp.phys, bsp_apic_id, dmar_phys)
}
