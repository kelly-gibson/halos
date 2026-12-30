//! ACPI RSDP / RSDT / XSDT / MADT (`APIC`) / `MCFG` / `DMAR` / `IVRS` discovery
//! over the higher-half physical direct-map (`PHYS_MAP_BASE`) and dynamic 64-bit
//! `MMIO_WINDOW_BASE` remap (`IOMMU-IO-SPEC-v0_6_0.md §2.2–§2.3, §3.1`).
//!
//! Lifts all legacy 4 GiB physical address ceilings (`max_phys_addr()` via CPUID)
//! and validates every SDT checksum, alignment, and physical disjointness rule.

use core::arch::asm;
use core::ptr;
use halos_abi::{FRAME_SIZE, PciBdf};
use halos_kmem::OnceInit;

use crate::arch::apic;
use crate::arch::paging::{self, direct_map_limit, max_phys_addr, phys_to_virt};
use crate::boot::boot_info::BootInfo;

/// Maximum number of logical CPU cores supported by HALOS SMP tables.
pub const MAX_CPUS: usize = 16;

/// Maximum number of I/O APIC controllers recorded from ACPI MADT.
pub const MAX_IOAPICS: usize = 4;

/// Maximum number of MADT Interrupt Source Overrides recorded.
pub const MAX_ISOS: usize = 16;

/// Maximum number of ACPI `MCFG` `PCIe` ECAM regions (`IOMMU-IO-SPEC §2.3`).
pub const MAX_ECAM_REGIONS: usize = 8;

/// Maximum number of Intel VT-d `DMAR` DRHD units recorded.
pub const MAX_DMAR_DRHDS: usize = 8;

/// Maximum number of `DeviceScope` entries parsed per `DRHD` unit.
pub const MAX_DMAR_SCOPES: usize = 16;

/// Maximum number of `RMRR`-scoped `PCIe` BDFs recorded (excluded from `DeviceIo`).
pub const MAX_RMRR_BDFS: usize = 32;

/// Maximum number of AMD-Vi `IVRS` IVHD units recorded.
pub const MAX_IVRS_IVHDS: usize = 8;

/// `DMAR` header flag: Interrupt Remapping supported by platform firmware.
pub const DMAR_FLAG_INTR_REMAP: u8 = 1 << 0;

/// `DMAR` DRHD flag: unit covers all PCI functions on its segment not claimed by
/// another explicit `DeviceScope` DRHD.
pub const DRHD_FLAG_INCLUDE_PCI_ALL: u8 = 1 << 0;

/// `DMAR` Device Scope types (Intel VT-d Architecture Spec §8.3.1).
pub const DMAR_SCOPE_PCI_ENDPOINT: u8 = 1;
pub const DMAR_SCOPE_PCI_SUB_HIERARCHY: u8 = 2;
pub const DMAR_SCOPE_IOAPIC: u8 = 3;
pub const DMAR_SCOPE_HPET: u8 = 4;

const RSDP_SIGNATURE: &[u8; 8] = b"RSD PTR ";
const ACPI_SDT_HEADER_LEN: usize = 36;
const MAX_ACPI_TABLE_LEN: usize = 16 * 1024 * 1024;
const MADT_MIN_LEN: usize = ACPI_SDT_HEADER_LEN + 8;
const MCFG_MIN_LEN: usize = ACPI_SDT_HEADER_LEN + 8;
const DMAR_MIN_LEN: usize = ACPI_SDT_HEADER_LEN + 12;
const IVRS_MIN_LEN: usize = ACPI_SDT_HEADER_LEN + 12;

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

/// Validated ACPI `MCFG` `PCIe` Enhanced Configuration Access Mechanism window
/// (`IOMMU-IO-SPEC §2.3`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct EcamRegion {
    pub ecam_phys_base: u64,
    pub pci_segment: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

impl EcamRegion {
    /// Total byte span of this ECAM window (`1 MiB` per bus).
    #[inline]
    pub const fn byte_len(&self) -> u64 {
        ((self.end_bus as u64) - (self.start_bus as u64) + 1) << 20
    }

    /// Physical address of the 4 KiB extended configuration space for `bdf`, if covered.
    #[inline]
    pub const fn config_phys_addr(&self, bdf: PciBdf) -> Option<u64> {
        if bdf.segment != self.pci_segment || bdf.bus < self.start_bus || bdf.bus > self.end_bus {
            return None;
        }
        let bus_off = ((bdf.bus - self.start_bus) as u64) << 20;
        let dev_off = (bdf.dev() as u64) << 15;
        let func_off = (bdf.func() as u64) << 12;
        self.ecam_phys_base.checked_add(bus_off | dev_off | func_off)
    }
}

/// One Intel VT-d `DMAR` Device Scope entry (`IOMMU-IO-SPEC §3.1.1`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DmarDeviceScope {
    pub scope_type: u8,
    pub enum_id: u8,
    pub start_bus: u8,
    pub path: [(u8, u8); 4],
    pub path_len: u8,
}

impl DmarDeviceScope {
    /// Direct single-hop BDF `(segment, start_bus, path[0].0, path[0].1)`.
    #[inline]
    pub const fn root_bdf(&self, segment: u16) -> Option<PciBdf> {
        if self.path_len == 0 {
            return None;
        }
        PciBdf::new(segment, self.start_bus, self.path[0].0, self.path[0].1)
    }
}

/// Validated Intel VT-d `DRHD` (DMA Remapping Hardware Unit Definition).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct DmarDrhd {
    pub flags: u8,
    pub segment: u16,
    pub register_base_addr: u64,
    pub scopes: [DmarDeviceScope; MAX_DMAR_SCOPES],
    pub scope_count: usize,
}

impl DmarDrhd {
    /// Returns `true` iff `INCLUDE_PCI_ALL` (bit 0) is set.
    #[inline]
    pub const fn include_pci_all(&self) -> bool {
        (self.flags & DRHD_FLAG_INCLUDE_PCI_ALL) != 0
    }

    /// Validated `DeviceScope` entries associated with this DRHD.
    #[inline]
    pub fn scopes(&self) -> &[DmarDeviceScope] {
        &self.scopes[..self.scope_count]
    }
}

/// Parsed Intel VT-d ACPI `DMAR` table (`IOMMU-IO-SPEC §3.1.1`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DmarInfo {
    pub phys_addr: u64,
    /// Actual Host Address Width in bits (`raw_haw + 1`, e.g. `39` or `48`).
    pub host_address_width: u8,
    pub flags: u8,
    pub drhds: [DmarDrhd; MAX_DMAR_DRHDS],
    pub drhd_count: usize,
    pub rmrr_bdfs: [PciBdf; MAX_RMRR_BDFS],
    pub rmrr_bdf_count: usize,
}

impl DmarInfo {
    #[inline]
    pub fn drhds(&self) -> &[DmarDrhd] {
        &self.drhds[..self.drhd_count]
    }

    #[inline]
    pub fn rmrr_bdfs(&self) -> &[PciBdf] {
        &self.rmrr_bdfs[..self.rmrr_bdf_count]
    }

    #[inline]
    pub fn is_bdf_in_rmrr(&self, bdf: PciBdf) -> bool {
        self.rmrr_bdfs().contains(&bdf)
    }
}

/// Validated AMD-Vi `IVHD` (I/O Virtualization Hardware Definition) unit (`IOMMU-IO-SPEC §3.1.2`).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct IvrsIvhd {
    pub block_type: u8,
    pub flags: u8,
    pub iommu_bdf: PciBdf,
    pub cap_offset: u16,
    pub mmio_base: u64,
    pub pci_segment: u16,
    pub iommu_info: u16,
    pub feature_info: u32,
}

/// Parsed AMD-Vi ACPI `IVRS` table (`IOMMU-IO-SPEC §3.1.2`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct IvrsInfo {
    pub phys_addr: u64,
    pub iv_info: u32,
    pub ivhds: [IvrsIvhd; MAX_IVRS_IVHDS],
    pub ivhd_count: usize,
}

impl IvrsInfo {
    #[inline]
    pub fn ivhds(&self) -> &[IvrsIvhd] {
        &self.ivhds[..self.ivhd_count]
    }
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
    pub ecam_count: usize,
    pub ecam_regions: [EcamRegion; MAX_ECAM_REGIONS],
    pub dmar_phys: Option<u64>,
    pub dmar: Option<DmarInfo>,
    pub ivrs_phys: Option<u64>,
    pub ivrs: Option<IvrsInfo>,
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

    /// Discovered and physically disjointness-verified `PCIe` `MCFG` ECAM regions.
    #[inline]
    pub fn ecam_regions(&self) -> &[EcamRegion] {
        &self.ecam_regions[..self.ecam_count]
    }

    /// Resolve the 4 KiB ECAM configuration physical address for `bdf`, if covered.
    #[inline]
    pub fn ecam_config_phys(&self, bdf: PciBdf) -> Option<u64> {
        for r in self.ecam_regions() {
            if let Some(pa) = r.config_phys_addr(bdf) {
                return Some(pa);
            }
        }
        None
    }

    /// Returns `true` iff `bdf` appears in any ACPI `DMAR` `RMRR` firmware region.
    #[inline]
    pub fn is_bdf_in_rmrr(&self, bdf: PciBdf) -> bool {
        self.dmar.is_some_and(|d| d.is_bdf_in_rmrr(bdf))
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

/// Borrow the cached [`AcpiInfo`] directly from `.bss` without copying `~2.5 KiB` onto the stack.
#[inline]
pub fn acpi_info_ref() -> Option<&'static AcpiInfo> {
    ACPI_INFO.get().and_then(Option::as_ref)
}

/// Discover and validate ACPI RSDP, XSDT/RSDT, MADT (`APIC`), `MCFG`, `DMAR`, and `IVRS`,
/// returning a `.bss`-backed reference without copying `AcpiInfo` onto the caller stack.
///
/// Fails gracefully returning `None` on minimal VMs without ACPI tables so the
/// kernel can fall back to single-core BSP mode using `IA32_APIC_BASE`.
#[inline(never)]
pub fn discover(boot: &BootInfo) -> Option<&'static AcpiInfo> {
    ACPI_INFO.init(|| parse_acpi(boot)).as_ref()
}

/// Return the executing core's initial hardware Local APIC ID.
fn current_bsp_apic_id() -> u8 {
    if apic::mmio_va() != 0 {
        return apic::lapic_id().to_le_bytes()[0];
    }
    let ebx_val: u32;
    // SAFETY: `CPUID` leaf 1 is supported on all x86_64 CPUs; `rbx` is preserved around `cpuid`.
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

/// Borrow an immutable byte slice over physical memory `[phys, phys + len)` anywhere
/// below `max_phys_addr()` (using `PHYS_MAP_BASE` when `< direct_map_limit()`, else
/// mapping into `MMIO_WINDOW_BASE` via [`paging::map_phys_window`]; `IOMMU-IO-SPEC §2.2`).
#[inline]
fn phys_slice(phys: u64, len: usize) -> Option<&'static [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    let end = phys.checked_add(len as u64)?;
    if end > max_phys_addr() {
        return None;
    }
    let va = if end <= direct_map_limit() {
        phys_to_virt(phys)
    } else {
        let alloc = paging::phys_frame_allocator()?;
        paging::map_phys_window(alloc, phys, len)?
    };
    let ptr = usize::try_from(va).ok()? as *const u8;
    // SAFETY: Physical range [phys, phys + len) is strictly below `max_phys_addr()`,
    // mapped in either `PHYS_MAP_BASE` or permanent `MMIO_WINDOW_BASE`, and holds
    // immutable firmware ACPI tables.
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

#[inline]
fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_len: u64) -> bool {
    if b_len == 0 {
        return false;
    }
    let b_end = b_start.saturating_add(b_len);
    a_start < b_end && b_start < a_end
}

fn validate_rsdp(phys: u64) -> Option<RsdpParsed> {
    let v1 = phys_slice(phys, 20)?;
    if &v1[0..8] != RSDP_SIGNATURE || !acpi_checksum_ok(v1) {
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
    if let Some(rsdp_paddr) = boot.rsdp_paddr
        && let Some(rsdp) = validate_rsdp(rsdp_paddr)
    {
        return Some(rsdp);
    }

    let ebda_va = usize::try_from(phys_to_virt(0x040E)).ok()?;
    // SAFETY: Physical address `0x040E` is the standard BIOS Data Area EBDA segment word
    // within the higher-half physical direct-map.
    let ebda_seg = unsafe { ptr::read_unaligned(ebda_va as *const u16) };
    let ebda_phys = u64::from(ebda_seg) << 4;
    if (0x0008_0000..0x000A_0000).contains(&ebda_phys)
        && let Some(rsdp) = scan_rsdp_range(ebda_phys, 1024)
    {
        return Some(rsdp);
    }

    scan_rsdp_range(0x000E_0000, 0x0002_0000)
}

/// Validate an ACPI SDT header + checksum and return its full byte slice and 4-byte signature.
fn validate_sdt(phys: u64) -> Option<([u8; 4], &'static [u8])> {
    if phys == 0 || phys >= max_phys_addr() {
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

fn parse_dmar_device_scopes(
    bytes: &[u8],
    out: &mut [DmarDeviceScope; MAX_DMAR_SCOPES],
) -> usize {
    let mut off = 0usize;
    let mut count = 0usize;
    while off + 6 <= bytes.len() {
        let scope_type = bytes[off];
        let scope_len = bytes[off + 1] as usize;
        if scope_len < 6 || off.checked_add(scope_len).is_none_or(|e| e > bytes.len()) {
            break;
        }
        let enum_id = bytes[off + 4];
        let start_bus = bytes[off + 5];
        let mut path = [(0u8, 0u8); 4];
        let mut path_len = 0u8;
        let mut poff = off + 6;
        while poff + 2 <= off + scope_len && (path_len as usize) < path.len() {
            path[path_len as usize] = (bytes[poff], bytes[poff + 1]);
            path_len += 1;
            poff += 2;
        }
        if count < MAX_DMAR_SCOPES {
            out[count] = DmarDeviceScope {
                scope_type,
                enum_id,
                start_bus,
                path,
                path_len,
            };
            count += 1;
        }
        off += scope_len;
    }
    count
}

fn parse_dmar(phys_addr: u64, dmar: &[u8]) -> Option<DmarInfo> {
    if dmar.len() < DMAR_MIN_LEN {
        return None;
    }
    let raw_haw = dmar[36];
    let host_address_width = raw_haw.saturating_add(1);
    let flags = dmar[37];
    let max_pa = max_phys_addr();
    let page = FRAME_SIZE as u64;

    let mut drhds = [DmarDrhd::default(); MAX_DMAR_DRHDS];
    let mut drhd_count = 0usize;
    let mut rmrr_bdfs = [PciBdf::default(); MAX_RMRR_BDFS];
    let mut rmrr_bdf_count = 0usize;

    let mut off = DMAR_MIN_LEN;
    while off + 4 <= dmar.len() {
        let struct_type = read_u16_le(dmar, off)?;
        let struct_len = read_u16_le(dmar, off + 2)? as usize;
        if struct_len < 4 || off.checked_add(struct_len).is_none_or(|e| e > dmar.len()) {
            break;
        }
        let rec = &dmar[off..off + struct_len];
        match struct_type {
            // Type 0: DRHD (DMA Remapping Hardware Unit Definition)
            0 if struct_len >= 16 => {
                let d_flags = rec[4];
                let segment = read_u16_le(rec, 6).unwrap_or(0);
                let reg_base = read_u64_le(rec, 8).unwrap_or(0);
                if reg_base != 0
                    && reg_base.is_multiple_of(page)
                    && reg_base.checked_add(page).is_some_and(|e| e <= max_pa)
                    && drhd_count < MAX_DMAR_DRHDS
                {
                    let mut scopes = [DmarDeviceScope::default(); MAX_DMAR_SCOPES];
                    let scope_count = parse_dmar_device_scopes(&rec[16..], &mut scopes);
                    drhds[drhd_count] = DmarDrhd {
                        flags: d_flags,
                        segment,
                        register_base_addr: reg_base,
                        scopes,
                        scope_count,
                    };
                    drhd_count += 1;
                }
            }
            // Type 1: RMRR (Reserved Memory Region Reporting)
            1 if struct_len >= 24 => {
                let segment = read_u16_le(rec, 6).unwrap_or(0);
                let mut scopes = [DmarDeviceScope::default(); MAX_DMAR_SCOPES];
                let scope_count = parse_dmar_device_scopes(&rec[24..], &mut scopes);
                for sc in &scopes[..scope_count] {
                    if let Some(bdf) = sc.root_bdf(segment)
                        && !rmrr_bdfs[..rmrr_bdf_count].contains(&bdf)
                        && rmrr_bdf_count < MAX_RMRR_BDFS
                    {
                        rmrr_bdfs[rmrr_bdf_count] = bdf;
                        rmrr_bdf_count += 1;
                    }
                }
            }
            _ => {}
        }
        off += struct_len;
    }

    if drhd_count == 0 {
        return None;
    }

    Some(DmarInfo {
        phys_addr,
        host_address_width,
        flags,
        drhds,
        drhd_count,
        rmrr_bdfs,
        rmrr_bdf_count,
    })
}

fn parse_ivrs(phys_addr: u64, ivrs: &[u8]) -> Option<IvrsInfo> {
    if ivrs.len() < IVRS_MIN_LEN {
        return None;
    }
    let iv_info = read_u32_le(ivrs, 36)?;
    let max_pa = max_phys_addr();
    let mmio_span = 16 * 1024u64;

    let mut ivhds = [IvrsIvhd::default(); MAX_IVRS_IVHDS];
    let mut ivhd_count = 0usize;

    let mut off = IVRS_MIN_LEN;
    while off + 4 <= ivrs.len() {
        let block_type = ivrs[off];
        let flags = ivrs[off + 1];
        let block_len = read_u16_le(ivrs, off + 2)? as usize;
        if block_len < 4 || off.checked_add(block_len).is_none_or(|e| e > ivrs.len()) {
            break;
        }
        let rec = &ivrs[off..off + block_len];
        if matches!(block_type, 0x10 | 0x11 | 0x40) && block_len >= 24 {
            let dev_id = read_u16_le(rec, 4).unwrap_or(0);
            let cap_offset = read_u16_le(rec, 6).unwrap_or(0);
            let mmio_base = read_u64_le(rec, 8).unwrap_or(0);
            let pci_segment = read_u16_le(rec, 16).unwrap_or(0);
            let iommu_info = read_u16_le(rec, 18).unwrap_or(0);
            let feature_info = read_u32_le(rec, 20).unwrap_or(0);
            if mmio_base != 0
                && mmio_base.is_multiple_of(FRAME_SIZE as u64)
                && mmio_base
                    .checked_add(mmio_span)
                    .is_some_and(|e| e <= max_pa)
                && ivhd_count < MAX_IVRS_IVHDS
            {
                let iommu_bdf = PciBdf {
                    segment: pci_segment,
                    bus: (dev_id >> 8) as u8,
                    dev_func: (dev_id & 0xFF) as u8,
                };
                ivhds[ivhd_count] = IvrsIvhd {
                    block_type,
                    flags,
                    iommu_bdf,
                    cap_offset,
                    mmio_base,
                    pci_segment,
                    iommu_info,
                    feature_info,
                };
                ivhd_count += 1;
            }
        }
        off += block_len;
    }

    if ivhd_count == 0 {
        return None;
    }

    Some(IvrsInfo {
        phys_addr,
        iv_info,
        ivhds,
        ivhd_count,
    })
}

fn ecam_region_is_physically_disjoint(
    region: EcamRegion,
    boot: &BootInfo,
    lapic_phys_base: u64,
    ioapics: &[IoApicInfo],
    dmar: Option<&DmarInfo>,
    ivrs: Option<&IvrsInfo>,
) -> bool {
    let page = FRAME_SIZE as u64;
    if region.ecam_phys_base == 0
        || !region.ecam_phys_base.is_multiple_of(page)
        || region.end_bus < region.start_bus
    {
        return false;
    }
    let span = region.byte_len();
    let Some(end) = region.ecam_phys_base.checked_add(span) else {
        return false;
    };
    if end > max_phys_addr() {
        return false;
    }
    for ram in boot.usable_regions() {
        if ranges_overlap(region.ecam_phys_base, end, ram.phys_start, ram.len) {
            return false;
        }
    }
    for m in boot.modules() {
        if ranges_overlap(region.ecam_phys_base, end, m.phys_start, m.len) {
            return false;
        }
    }
    if ranges_overlap(region.ecam_phys_base, end, lapic_phys_base, page) {
        return false;
    }
    for ioapic in ioapics {
        if ranges_overlap(region.ecam_phys_base, end, u64::from(ioapic.mmio_phys), page) {
            return false;
        }
    }
    if let Some(d) = dmar {
        for drhd in d.drhds() {
            if ranges_overlap(region.ecam_phys_base, end, drhd.register_base_addr, page) {
                return false;
            }
        }
    }
    if let Some(iv) = ivrs {
        for ivhd in iv.ivhds() {
            if ranges_overlap(region.ecam_phys_base, end, ivhd.mmio_base, 16 * 1024) {
                return false;
            }
        }
    }
    true
}

fn parse_mcfg(
    mcfg: &[u8],
    boot: &BootInfo,
    lapic_phys_base: u64,
    ioapics: &[IoApicInfo],
    dmar: Option<&DmarInfo>,
    ivrs: Option<&IvrsInfo>,
) -> ([EcamRegion; MAX_ECAM_REGIONS], usize) {
    let mut regions = [EcamRegion::default(); MAX_ECAM_REGIONS];
    let mut count = 0usize;
    if mcfg.len() < MCFG_MIN_LEN {
        return (regions, 0);
    }
    let mut off = MCFG_MIN_LEN;
    while off + 16 <= mcfg.len() && count < MAX_ECAM_REGIONS {
        let ecam_phys_base = read_u64_le(mcfg, off).unwrap_or(0);
        let pci_segment = read_u16_le(mcfg, off + 8).unwrap_or(0);
        let start_bus = mcfg[off + 10];
        let end_bus = mcfg[off + 11];
        let cand = EcamRegion {
            ecam_phys_base,
            pci_segment,
            start_bus,
            end_bus,
        };
        if ecam_region_is_physically_disjoint(cand, boot, lapic_phys_base, ioapics, dmar, ivrs) {
            regions[count] = cand;
            count += 1;
        }
        off += 16;
    }
    (regions, count)
}

struct ScannedTables {
    madt: Option<&'static [u8]>,
    mcfg: Option<&'static [u8]>,
    dmar: Option<(u64, &'static [u8])>,
    ivrs: Option<(u64, &'static [u8])>,
}

fn scan_root_sdt(root_table: &[u8], entry_size: usize) -> ScannedTables {
    let payload = &root_table[ACPI_SDT_HEADER_LEN..];
    let mut out = ScannedTables {
        madt: None,
        mcfg: None,
        dmar: None,
        ivrs: None,
    };

    let mut off = 0usize;
    while off + entry_size <= payload.len() {
        let entry_phys = if entry_size == 8 {
            read_u64_le(payload, off).unwrap_or(0)
        } else {
            u64::from(read_u32_le(payload, off).unwrap_or(0))
        };
        off += entry_size;

        if let Some((sig, table)) = validate_sdt(entry_phys) {
            if &sig == b"APIC" && out.madt.is_none() {
                out.madt = Some(table);
            } else if &sig == b"MCFG" && out.mcfg.is_none() {
                out.mcfg = Some(table);
            } else if &sig == b"DMAR" && out.dmar.is_none() {
                out.dmar = Some((entry_phys, table));
            } else if &sig == b"IVRS" && out.ivrs.is_none() {
                out.ivrs = Some((entry_phys, table));
            }
        }
    }

    out
}

struct MadtDecoded {
    lapic_phys_base: u64,
    apic_ids: [u8; MAX_CPUS],
    cpu_count: usize,
    ioapics: [IoApicInfo; MAX_IOAPICS],
    ioapic_count: usize,
    isos: [InterruptOverride; MAX_ISOS],
    iso_count: usize,
}

fn decode_madt_entries(madt: &[u8], bsp_apic_id: u8) -> Option<MadtDecoded> {
    if madt.len() < MADT_MIN_LEN {
        return None;
    }

    let mut lapic_phys_base = u64::from(read_u32_le(madt, 36)?);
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
            0 if rec_len >= 8 => {
                let apic_id = rec[3];
                let flags = read_u32_le(rec, 4).unwrap_or(0);
                if (flags & 0x3) != 0 {
                    push_unique_apic_id(&mut apic_ids, &mut cpu_count, apic_id);
                }
            }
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
            5 if rec_len >= 12 => {
                if let Some(override_addr) = read_u64_le(rec, 4)
                    && override_addr != 0
                {
                    lapic_phys_base = override_addr;
                }
            }
            9 if rec_len >= 16 => {
                let x2_id = read_u32_le(rec, 4).unwrap_or(u32::MAX);
                let flags = read_u32_le(rec, 8).unwrap_or(0);
                if let Ok(id_u8) = u8::try_from(x2_id)
                    && (flags & 0x3) != 0
                {
                    push_unique_apic_id(&mut apic_ids, &mut cpu_count, id_u8);
                }
            }
            _ => {}
        }
        off += rec_len;
    }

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

    Some(MadtDecoded {
        lapic_phys_base,
        apic_ids,
        cpu_count,
        ioapics,
        ioapic_count,
        isos,
        iso_count,
    })
}

fn parse_madt_and_platform(
    boot: &BootInfo,
    tables: &ScannedTables,
    rsdp_phys: u64,
    bsp_apic_id: u8,
) -> Option<AcpiInfo> {
    let madt = decode_madt_entries(tables.madt?, bsp_apic_id)?;

    let dmar_phys = tables.dmar.map(|(p, _)| p);
    let dmar = tables.dmar.and_then(|(p, bytes)| parse_dmar(p, bytes));
    let ivrs_phys = tables.ivrs.map(|(p, _)| p);
    let ivrs = tables.ivrs.and_then(|(p, bytes)| parse_ivrs(p, bytes));

    let (ecam_regions, ecam_count) = match tables.mcfg {
        Some(mcfg) => parse_mcfg(
            mcfg,
            boot,
            madt.lapic_phys_base,
            &madt.ioapics[..madt.ioapic_count],
            dmar.as_ref(),
            ivrs.as_ref(),
        ),
        None => ([EcamRegion::default(); MAX_ECAM_REGIONS], 0),
    };

    Some(AcpiInfo {
        rsdp_phys,
        lapic_phys_base: madt.lapic_phys_base,
        cpu_count: madt.cpu_count,
        apic_ids: madt.apic_ids,
        ioapic_count: madt.ioapic_count,
        ioapics: madt.ioapics,
        iso_count: madt.iso_count,
        isos: madt.isos,
        ecam_count,
        ecam_regions,
        dmar_phys,
        dmar,
        ivrs_phys,
        ivrs,
    })
}

fn parse_acpi(boot: &BootInfo) -> Option<AcpiInfo> {
    let rsdp = find_rsdp(boot)?;
    let max_pa = max_phys_addr();

    let tables = if rsdp.revision >= 2
        && rsdp.xsdt_addr != 0
        && rsdp.xsdt_addr < max_pa
        && let Some((sig, xsdt)) = validate_sdt(rsdp.xsdt_addr)
        && &sig == b"XSDT"
    {
        scan_root_sdt(xsdt, 8)
    } else if rsdp.rsdt_addr != 0
        && u64::from(rsdp.rsdt_addr) < max_pa
        && let Some((sig, rsdt)) = validate_sdt(u64::from(rsdp.rsdt_addr))
        && &sig == b"RSDT"
    {
        scan_root_sdt(rsdt, 4)
    } else {
        return None;
    };

    let bsp_apic_id = current_bsp_apic_id();
    parse_madt_and_platform(boot, &tables, rsdp.phys, bsp_apic_id)
}
