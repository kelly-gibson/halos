//! Zero-dependency internal x86_64 architectural primitives for Ring-0 HALOS
//! (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §3.3`, `CODING-STANDARDS-P10.md`, `QA-034 §3a`).
//!
//! Replaces the retired external `x86_64` crate with minimal, auditable,
//! `#![forbid(unsafe_op_in_unsafe_fn)]`-clean primitives covering:
//! - Canonical 48-bit [`VirtAddr`] and 52-bit [`PhysAddr`]
//! - 4-level paging structures ([`PageTable`], [`PageTableEntry`], [`PageTableFlags`],
//!   [`PageFaultErrorCode`])
//! - 64-bit GDT, 104-byte packed [`TaskStateSegment`], segment register reloads,
//!   16-byte 64-bit IDT descriptors ([`Idt`], [`IdtEntry`]), and [`DescriptorTablePointer`]
//! - Control registers ([`Cr0`], [`Cr2`], [`Cr3`], [`Cr4`]) and MSRs ([`Msr`], [`Efer`],
//!   [`Star`], [`LStar`], [`SFMask`])
//! - Interrupt control ([`interrupts`]), [`hlt`], [`invlpg`], and PIO ([`inb`], [`outb`],
//!   [`inl`], [`outl`])

use core::arch::asm;
use core::mem::{align_of, offset_of, size_of};
use core::ops::{BitAnd, BitOr, BitOrAssign, Index, IndexMut, Not};
use core::ptr::addr_of_mut;

/// Maximum exclusive 52-bit x86_64 physical address (`2^52`).
const PHYS_ADDR_LIMIT: u64 = 1u64 << 52;

/// Validated 52-bit x86_64 physical address (`< 2^52`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct PhysAddr(u64);

impl PhysAddr {
    /// Validate a 52-bit physical address, returning `None` if bits `63..52` are non-zero.
    #[inline]
    pub const fn try_new(addr: u64) -> Option<Self> {
        if addr < PHYS_ADDR_LIMIT {
            Some(Self(addr))
        } else {
            None
        }
    }

    /// Construct a validated 52-bit physical address, panicking if bits `63..52` are non-zero.
    #[inline]
    pub const fn new(addr: u64) -> Self {
        assert!(
            addr < PHYS_ADDR_LIMIT,
            "x86_64 physical address exceeds 52-bit architectural width"
        );
        Self(addr)
    }

    /// Return the raw `u64` physical address.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Validated 48-bit canonical x86_64 virtual address.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct VirtAddr(u64);

impl VirtAddr {
    /// Validate a 48-bit canonical virtual address (bits `63..=47` all `0` or all `1`).
    #[inline]
    pub const fn try_new(addr: u64) -> Option<Self> {
        let upper = addr >> 47;
        if upper == 0 || upper == 0x1_FFFF {
            Some(Self(addr))
        } else {
            None
        }
    }

    /// Construct a validated 48-bit canonical virtual address, panicking if non-canonical.
    #[inline]
    pub const fn new(addr: u64) -> Self {
        assert!(
            Self::try_new(addr).is_some(),
            "x86_64 virtual address is non-canonical"
        );
        Self(addr)
    }

    /// Return the raw `u64` virtual address.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

// ── 4-Level x86_64 Paging Structures ──

/// Architectural x86_64 4-level page-table entry flags (Intel SDM Vol. 3A Table 4-15..4-19).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct PageTableFlags(u64);

impl PageTableFlags {
    pub const PRESENT: Self = Self(1 << 0);
    pub const WRITABLE: Self = Self(1 << 1);
    pub const USER_ACCESSIBLE: Self = Self(1 << 2);
    pub const WRITE_THROUGH: Self = Self(1 << 3);
    pub const NO_CACHE: Self = Self(1 << 4);
    pub const ACCESSED: Self = Self(1 << 5);
    pub const DIRTY: Self = Self(1 << 6);
    pub const HUGE_PAGE: Self = Self(1 << 7);
    pub const GLOBAL: Self = Self(1 << 8);
    pub const NO_EXECUTE: Self = Self(1 << 63);

    const ALL_BITS: u64 = Self::PRESENT.0
        | Self::WRITABLE.0
        | Self::USER_ACCESSIBLE.0
        | Self::WRITE_THROUGH.0
        | Self::NO_CACHE.0
        | Self::ACCESSED.0
        | Self::DIRTY.0
        | Self::HUGE_PAGE.0
        | Self::GLOBAL.0
        | Self::NO_EXECUTE.0;

    /// Return an empty flag set (`0`).
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Extract known architectural PTE flag bits from a raw 64-bit PTE value.
    #[inline]
    pub const fn from_bits_truncate(bits: u64) -> Self {
        Self(bits & Self::ALL_BITS)
    }

    /// Return the underlying raw `u64` bitmask.
    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Return the bitwise union of `self` and `other` in a `const` context.
    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` iff all bits in `other` are set in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` iff any bit in `other` is set in `self`.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }
}

impl BitOr for PageTableFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for PageTableFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for PageTableFlags {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl Not for PageTableFlags {
    type Output = Self;

    #[inline]
    fn not(self) -> Self {
        Self((!self.0) & Self::ALL_BITS)
    }
}

/// Single 64-bit x86_64 page-table entry (PML4E / PDPTE / PDE / PTE).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct PageTableEntry(u64);

impl PageTableEntry {
    /// Strict 52-bit physical frame mask (`bits 51..12`), never leaking `NO_EXECUTE`
    /// or software-defined bits (`QA-034 §3a(1)`).
    pub const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    /// Construct an unused (`0`) entry.
    #[inline]
    pub const fn new() -> Self {
        Self(0)
    }

    /// Returns `true` iff the entry is completely zero (`0`).
    #[inline]
    pub const fn is_unused(self) -> bool {
        self.0 == 0
    }

    /// Clear the entry back to `0`.
    #[inline]
    pub const fn set_unused(&mut self) {
        self.0 = 0;
    }

    /// Return the architectural [`PageTableFlags`] encoded in this entry.
    #[inline]
    pub const fn flags(self) -> PageTableFlags {
        PageTableFlags::from_bits_truncate(self.0)
    }

    /// Extract the 4 KiB-aligned 52-bit physical address referenced by this entry.
    #[inline]
    pub const fn addr(self) -> PhysAddr {
        PhysAddr(self.0 & Self::ADDR_MASK)
    }

    /// Write a 4 KiB-aligned physical address and [`PageTableFlags`] into this entry.
    #[inline]
    pub const fn set_addr(&mut self, addr: PhysAddr, flags: PageTableFlags) {
        assert!(
            (addr.as_u64() & !Self::ADDR_MASK) == 0,
            "PageTableEntry address must be 4 KiB-aligned and < 2^52"
        );
        self.0 = (addr.as_u64() & Self::ADDR_MASK) | flags.bits();
    }
}

/// 4 KiB-aligned 512-entry x86_64 page table (PML4 / PDPT / PD / PT).
#[repr(C, align(4096))]
#[derive(Clone)]
pub struct PageTable {
    entries: [PageTableEntry; 512],
}

impl PageTable {
    /// Zeroed empty page table constant.
    pub const EMPTY: Self = Self {
        entries: [PageTableEntry::new(); 512],
    };
}

impl Index<usize> for PageTable {
    type Output = PageTableEntry;

    #[inline]
    fn index(&self, index: usize) -> &Self::Output {
        &self.entries[index]
    }
}

impl IndexMut<usize> for PageTable {
    #[inline]
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.entries[index]
    }
}

/// Hardware `#PF` (vector 14) error code bitmask (Intel SDM Vol. 3A §4.7).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct PageFaultErrorCode(u64);

impl PageFaultErrorCode {
    pub const PROTECTION_VIOLATION: Self = Self(1 << 0);
    pub const CAUSED_BY_WRITE: Self = Self(1 << 1);
    pub const USER_MODE: Self = Self(1 << 2);
    pub const MALFORMED_TABLE: Self = Self(1 << 3);
    pub const INSTRUCTION_FETCH: Self = Self(1 << 4);

    const ALL_BITS: u64 = Self::PROTECTION_VIOLATION.0
        | Self::CAUSED_BY_WRITE.0
        | Self::USER_MODE.0
        | Self::MALFORMED_TABLE.0
        | Self::INSTRUCTION_FETCH.0;

    /// Empty `#PF` error mask (`0`).
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Decode hardware `#PF` error bits, discarding reserved upper bits.
    #[inline]
    pub const fn from_bits_truncate(bits: u64) -> Self {
        Self(bits & Self::ALL_BITS)
    }

    /// Returns `true` iff all bits in `other` are set in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` iff any bit in `other` is set in `self`.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }
}

impl BitOr for PageFaultErrorCode {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

// ── 64-Bit Descriptor Tables (GDT / TSS / IDT) ──

/// 10-byte `LGDT` / `LIDT` pseudo-descriptor (`#[repr(C, packed(2))]`, `QA-034 §3a(6)`).
#[repr(C, packed(2))]
#[derive(Copy, Clone, Debug)]
pub struct DescriptorTablePointer {
    pub limit: u16,
    pub base: u64,
}

/// 16-bit x86_64 segment selector (index in bits `15..3`, TI bit `2`, RPL bits `1..0`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct SegmentSelector(pub u16);

impl SegmentSelector {
    /// Construct a GDT selector from a 0-based 8-byte descriptor index and 2-bit RPL (`0..=3`).
    #[inline]
    pub const fn new(index: u16, rpl: u16) -> Self {
        assert!(index < 8192, "GDT selector index exceeds 13-bit limit");
        assert!(rpl <= 3, "segment selector RPL must be 0..=3");
        Self((index << 3) | rpl)
    }
}

/// 104-byte hardware 64-bit Task State Segment (`#[repr(C, packed(4))]`, `QA-034 §3a(2)`).
///
/// Intel SDM Vol. 3A Fig. 7-11 places `privilege_stack_table` (`RSP0..RSP2`) at `+0x04`
/// and `interrupt_stack_table` (`IST1..IST7`) at `+0x24` (`4`-byte aligned, NOT `8`-byte aligned).
#[repr(C, packed(4))]
#[derive(Copy, Clone, Debug)]
pub struct TaskStateSegment {
    reserved_1: u32,
    pub privilege_stack_table: [u64; 3],
    reserved_2: u64,
    pub interrupt_stack_table: [u64; 7],
    reserved_3: u64,
    reserved_4: u16,
    pub iomap_base: u16,
}

impl TaskStateSegment {
    /// Construct a clean 64-bit TSS with `iomap_base = 104` (denying all Ring-3 PIO bitmap access).
    #[inline]
    pub const fn new() -> Self {
        Self {
            reserved_1: 0,
            privilege_stack_table: [0; 3],
            reserved_2: 0,
            interrupt_stack_table: [0; 7],
            reserved_3: 0,
            reserved_4: 0,
            iomap_base: 104,
        }
    }

    /// Write `TSS.RSP0` (`privilege_stack_table[0]`) using an unaligned store into packed TSS memory.
    ///
    /// # Safety
    /// `tss` must point to a valid, exclusively writable [`TaskStateSegment`] slot for the calling CPU.
    #[inline]
    pub unsafe fn set_rsp0(tss: *mut Self, rsp0: VirtAddr) {
        // SAFETY: Caller guarantees `tss` points to a valid `TaskStateSegment`.
        let pst_ptr = unsafe { addr_of_mut!((*tss).privilege_stack_table) }.cast::<u64>();
        // SAFETY: `pst_ptr` addresses `privilege_stack_table[0]` (+0x04, 4-byte aligned),
        // so `write_unaligned` is sound without creating an unaligned reference.
        unsafe {
            pst_ptr.write_unaligned(rsp0.as_u64());
        }
    }

    /// Write `TSS.IST[index]` (`0..7` -> hardware `IST1..IST7`) using an unaligned store.
    ///
    /// # Safety
    /// `tss` must point to a valid, exclusively writable [`TaskStateSegment`] slot for the calling CPU.
    #[inline]
    pub unsafe fn set_ist(tss: *mut Self, index: usize, stack_top: VirtAddr) {
        assert!(index < 7, "TSS IST index must be in 0..7");
        // SAFETY: Caller guarantees `tss` points to a valid `TaskStateSegment`.
        let ist_base = unsafe { addr_of_mut!((*tss).interrupt_stack_table) }.cast::<u64>();
        // SAFETY: `index < 7` stays strictly within `interrupt_stack_table: [u64; 7]`.
        let slot = unsafe { ist_base.add(index) };
        // SAFETY: `slot` addresses `interrupt_stack_table[index]` (+0x24 + 8*index, 4-byte aligned).
        unsafe {
            slot.write_unaligned(stack_top.as_u64());
        }
    }
}

impl Default for TaskStateSegment {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Segment descriptor payload for [`GlobalDescriptorTable::append`].
#[derive(Copy, Clone, Debug)]
pub enum Descriptor {
    /// 8-byte code/data segment descriptor paired with its architectural RPL (`0` or `3`).
    UserSegment { raw: u64, rpl: u16 },
    /// 16-byte 64-bit system descriptor (e.g. Available 64-bit TSS spanning two 8-byte slots).
    SystemSegment { low: u64, high: u64 },
}

impl Descriptor {
    /// Kernel 64-bit RX code segment (`DPL = 0`, `L = 1`, `P = 1`, `S = 1`, `Type = 0xA`).
    #[inline]
    pub const fn kernel_code_segment() -> Self {
        Self::UserSegment {
            raw: 0x00AF_9A00_0000_FFFF,
            rpl: 0,
        }
    }

    /// Kernel 64-bit RW data segment (`DPL = 0`, `D = 1`, `P = 1`, `S = 1`, `Type = 0x2`).
    #[inline]
    pub const fn kernel_data_segment() -> Self {
        Self::UserSegment {
            raw: 0x00CF_9200_0000_FFFF,
            rpl: 0,
        }
    }

    /// User 64-bit RW data segment (`DPL = 3`, `D = 1`, `P = 1`, `S = 1`, `Type = 0x2`).
    #[inline]
    pub const fn user_data_segment() -> Self {
        Self::UserSegment {
            raw: 0x00CF_F200_0000_FFFF,
            rpl: 3,
        }
    }

    /// User 64-bit RX code segment (`DPL = 3`, `L = 1`, `P = 1`, `S = 1`, `Type = 0xA`).
    #[inline]
    pub const fn user_code_segment() -> Self {
        Self::UserSegment {
            raw: 0x00AF_FA00_0000_FFFF,
            rpl: 3,
        }
    }

    /// 16-byte Available 64-bit TSS system descriptor (`access_byte = 0x89`, `limit = 103`,
    /// `QA-034 §3a(3)`).
    ///
    /// # Safety
    /// `tss` must point to a valid, `'static`-lived [`TaskStateSegment`] for the CPU loading this GDT.
    #[inline]
    pub unsafe fn tss_segment_unchecked(tss: *const TaskStateSegment) -> Self {
        let base = tss as usize as u64;
        let limit = (size_of::<TaskStateSegment>() - 1) as u64;
        let low = (limit & 0xFFFF)
            | ((base & 0x00FF_FFFF) << 16)
            | (0x89u64 << 40)
            | (((limit >> 16) & 0x0F) << 48)
            | (((base >> 24) & 0xFF) << 56);
        let high = base >> 32;
        Self::SystemSegment { low, high }
    }
}

/// 8-slot per-CPU 64-bit Global Descriptor Table (null + 4 code/data + 2-slot 16-byte TSS).
#[repr(C, align(8))]
#[derive(Copy, Clone, Debug)]
pub struct GlobalDescriptorTable {
    table: [u64; 8],
    len: usize,
}

impl GlobalDescriptorTable {
    /// Construct a fresh GDT containing only the mandatory architectural null descriptor (`0x00`).
    #[inline]
    pub const fn new() -> Self {
        Self {
            table: [0; 8],
            len: 1,
        }
    }

    /// Append a user or 16-byte system descriptor and return its [`SegmentSelector`].
    #[inline]
    pub fn append(&mut self, desc: Descriptor) -> SegmentSelector {
        let idx = self.len;
        let Ok(idx_u16) = u16::try_from(idx) else {
            unreachable!();
        };
        match desc {
            Descriptor::UserSegment { raw, rpl } => {
                assert!(idx < self.table.len(), "GDT full (max 8 qword slots)");
                self.table[idx] = raw;
                self.len += 1;
                SegmentSelector::new(idx_u16, rpl)
            }
            Descriptor::SystemSegment { low, high } => {
                assert!(
                    idx + 2 <= self.table.len(),
                    "GDT lacks 2 contiguous slots for 16-byte system descriptor"
                );
                self.table[idx] = low;
                self.table[idx + 1] = high;
                self.len += 2;
                SegmentSelector::new(idx_u16, 0)
            }
        }
    }

    /// Load this GDT into the executing CPU's `GDTR` via `lgdt`.
    ///
    /// # Safety
    /// `self` must reside at a permanent `'static` address (never a stack temporary)
    /// for as long as the CPU uses this GDT.
    #[inline]
    pub unsafe fn load_unsafe(&self) {
        let Ok(byte_len) = u16::try_from(self.len * size_of::<u64>()) else {
            unreachable!();
        };
        assert!(byte_len >= 8, "GDT must contain at least the null descriptor");
        let dtp = DescriptorTablePointer {
            limit: byte_len - 1,
            base: (&raw const self.table) as usize as u64,
        };
        // SAFETY: Caller guarantees `self` lives at a permanent `'static` address.
        unsafe {
            lgdt(&dtp);
        }
    }
}

impl Default for GlobalDescriptorTable {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Load the Global Descriptor Table register (`GDTR`).
///
/// # Safety
/// `dtp` must describe a valid, permanently mapped 64-bit GDT.
#[inline]
pub unsafe fn lgdt(dtp: &DescriptorTablePointer) {
    // SAFETY: Caller guarantees `dtp` points to a valid `'static` GDT.
    unsafe {
        asm!("lgdt [{}]", in(reg) dtp, options(nostack, preserves_flags));
    }
}

/// Load the Interrupt Descriptor Table register (`IDTR`).
///
/// # Safety
/// `dtp` must describe a valid, permanently mapped 64-bit IDT.
#[inline]
pub unsafe fn lidt(dtp: &DescriptorTablePointer) {
    // SAFETY: Caller guarantees `dtp` points to a valid `'static` IDT.
    unsafe {
        asm!("lidt [{}]", in(reg) dtp, options(nostack, preserves_flags));
    }
}

/// Reload `CS` via a 64-bit far return (`push sel; lea tmp, [rip + 2f]; push tmp; retfq; 2:`,
/// `QA-034 §3a(3)`).
///
/// # Safety
/// `sel` must reference a valid Ring-0 64-bit executable code segment in the active GDT.
#[inline]
pub unsafe fn reload_cs(sel: SegmentSelector) {
    // SAFETY: Caller guarantees `sel` is a valid Ring-0 64-bit code selector in the active GDT;
    // `options(preserves_flags)` deliberately omits `nostack` because `push`/`retfq` use RSP.
    unsafe {
        asm!(
            "push {sel}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            sel = in(reg) u64::from(sel.0),
            tmp = lateout(reg) _,
            options(preserves_flags),
        );
    }
}

/// Reload the stack segment register (`SS`).
///
/// # Safety
/// `sel` must reference a valid Ring-0 writable data segment in the active GDT.
#[inline]
pub unsafe fn load_ss(sel: SegmentSelector) {
    // SAFETY: Caller guarantees `sel` is a valid Ring-0 writable data selector.
    unsafe {
        asm!("mov ss, {0:x}", in(reg) sel.0, options(nostack, preserves_flags));
    }
}

/// Reload the data segment register (`DS`).
///
/// # Safety
/// `sel` must reference a valid Ring-0 writable data segment in the active GDT.
#[inline]
pub unsafe fn load_ds(sel: SegmentSelector) {
    // SAFETY: Caller guarantees `sel` is a valid Ring-0 writable data selector.
    unsafe {
        asm!("mov ds, {0:x}", in(reg) sel.0, options(nostack, preserves_flags));
    }
}

/// Reload the extra data segment register (`ES`).
///
/// # Safety
/// `sel` must reference a valid Ring-0 writable data segment in the active GDT.
#[inline]
pub unsafe fn load_es(sel: SegmentSelector) {
    // SAFETY: Caller guarantees `sel` is a valid Ring-0 writable data selector.
    unsafe {
        asm!("mov es, {0:x}", in(reg) sel.0, options(nostack, preserves_flags));
    }
}

/// Load the Task Register (`TR`) with the 16-byte TSS selector via `ltr`.
///
/// # Safety
/// `sel` must reference a valid Available 64-bit TSS descriptor in the active GDT.
#[inline]
pub unsafe fn load_tss(sel: SegmentSelector) {
    // SAFETY: Caller guarantees `sel` is an Available 64-bit TSS descriptor in the active GDT.
    unsafe {
        asm!("ltr {0:x}", in(reg) sel.0, options(nostack, preserves_flags));
    }
}

/// Hardware 16-byte 64-bit IDT Gate Descriptor (Intel SDM Vol. 3A Fig. 6-8).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct IdtEntry {
    offset_low: u16,
    selector: u16,
    options: u16,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtEntry {
    /// Non-present zeroed IDT gate.
    #[inline]
    pub const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            options: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    /// Build a Present, `DPL = 0`, 64-bit Interrupt Gate (`0x8E00`, clearing `IF` on entry).
    ///
    /// `ist_index` is 0-based (`Some(0)` -> hardware `IST1`, `None` -> `0` no IST; `QA-034 §3a(5)`).
    #[inline]
    pub fn interrupt_gate(handler_addr: u64, selector: u16, ist_index: Option<u8>) -> Self {
        let ist_bits = match ist_index {
            Some(idx) => {
                assert!(idx < 7, "IDT IST index must be in 0..7");
                u16::from(idx) + 1
            }
            None => 0,
        };
        Self {
            offset_low: (handler_addr & 0xFFFF) as u16,
            selector,
            options: 0x8E00 | ist_bits,
            offset_mid: ((handler_addr >> 16) & 0xFFFF) as u16,
            offset_high: ((handler_addr >> 32) & 0xFFFF_FFFF) as u32,
            reserved: 0,
        }
    }
}

/// 256-entry 4 KiB x86_64 Interrupt Descriptor Table (`#[repr(C, align(16))]`).
#[repr(C, align(16))]
pub struct Idt {
    entries: [IdtEntry; 256],
}

impl Idt {
    /// All-zeroed empty IDT constant for `.bss` placement (zero stack construction cost).
    pub const EMPTY: Self = Self {
        entries: [IdtEntry::missing(); 256],
    };

    /// Install a Present, `DPL = 0`, 64-bit Interrupt Gate at `vector` in-place.
    #[inline]
    pub fn set_gate(
        &mut self,
        vector: u8,
        handler_addr: u64,
        selector: u16,
        ist_index: Option<u8>,
    ) {
        self.entries[vector as usize] =
            IdtEntry::interrupt_gate(handler_addr, selector, ist_index);
    }

    /// Load the IDT located at permanent `'static` address `idt_ptr` via `lidt`.
    ///
    /// # Safety
    /// `idt_ptr` must point to a fully initialized, `'static`-lived [`Idt`].
    #[inline]
    pub unsafe fn load_ptr(idt_ptr: *const Self) {
        const IDT_LIMIT: u16 = 256 * 16 - 1;
        let dtp = DescriptorTablePointer {
            limit: IDT_LIMIT,
            base: idt_ptr as usize as u64,
        };
        // SAFETY: Caller guarantees `idt_ptr` points to a fully initialized `'static` `Idt`.
        unsafe {
            lidt(&dtp);
        }
    }
}

// ── Control Registers (CR0 / CR2 / CR3 / CR4) ──

/// Architectural `CR0` control-register bitmask.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct Cr0Flags(u64);

impl Cr0Flags {
    pub const MONITOR_COPROCESSOR: Self = Self(1 << 1);
    pub const EMULATE_COPROCESSOR: Self = Self(1 << 2);
    pub const TASK_SWITCHED: Self = Self(1 << 3);
    pub const NUMERIC_ERROR: Self = Self(1 << 5);
    pub const WRITE_PROTECT: Self = Self(1 << 16);

    #[inline]
    pub const fn from_raw(bits: u64) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    #[inline]
    pub const fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl BitOr for Cr0Flags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// Hardware `CR0` register accessor.
pub struct Cr0;

impl Cr0 {
    /// Read the raw 64-bit `CR0` value on the current CPU.
    #[inline]
    pub fn read_raw() -> u64 {
        let val: u64;
        // SAFETY: Reading CR0 in Ring 0 has no memory side effects.
        unsafe {
            asm!("mov {}, cr0", out(reg) val, options(nomem, nostack, preserves_flags));
        }
        val
    }

    /// Write a raw 64-bit value to `CR0` on the current CPU.
    ///
    /// # Safety
    /// Caller must preserve paging/protected-mode invariants required by executing Rust code.
    #[inline]
    pub unsafe fn write_raw(val: u64) {
        // SAFETY: Caller guarantees `val` preserves valid Ring-0 long-mode execution invariants.
        unsafe {
            asm!("mov cr0, {}", in(reg) val, options(nostack, preserves_flags));
        }
    }

    /// Read-modify-write `CR0` flags on the current CPU.
    ///
    /// # Safety
    /// Caller must preserve valid Ring-0 long-mode execution invariants in `f`.
    #[inline]
    pub unsafe fn update(f: impl FnOnce(&mut Cr0Flags)) {
        let mut flags = Cr0Flags::from_raw(Self::read_raw());
        f(&mut flags);
        // SAFETY: Caller guarantees updated `CR0` flags are valid for Ring-0 execution.
        unsafe {
            Self::write_raw(flags.bits());
        }
    }
}

/// Hardware `CR2` page-fault linear address register accessor.
pub struct Cr2;

impl Cr2 {
    /// Read the raw 64-bit faulting linear address from `CR2`.
    #[inline]
    pub fn read_raw() -> u64 {
        let val: u64;
        // SAFETY: Reading CR2 in Ring 0 has no memory side effects.
        unsafe {
            asm!("mov {}, cr2", out(reg) val, options(nomem, nostack, preserves_flags));
        }
        val
    }
}

/// Hardware `CR3` page-directory base register accessor.
pub struct Cr3;

impl Cr3 {
    /// Read the raw 64-bit `CR3` register value.
    #[inline]
    pub fn read_raw() -> u64 {
        let val: u64;
        // SAFETY: Reading CR3 in Ring 0 has no memory side effects.
        unsafe {
            asm!("mov {}, cr3", out(reg) val, options(nomem, nostack, preserves_flags));
        }
        val
    }

    /// Read the active 4 KiB-aligned PML4 physical address from `CR3`.
    #[inline]
    pub fn read_phys() -> PhysAddr {
        PhysAddr::new(Self::read_raw() & PageTableEntry::ADDR_MASK)
    }

    /// Write a 4 KiB-aligned PML4 physical address into `CR3` (with PCID/flags bits cleared).
    ///
    /// # Safety
    /// `pml4_phys` must point to a valid 4-level page-table hierarchy mapping the active kernel.
    #[inline]
    pub unsafe fn write_phys(pml4_phys: PhysAddr) {
        assert!(
            (pml4_phys.as_u64() & !PageTableEntry::ADDR_MASK) == 0,
            "CR3 PML4 physical address must be 4 KiB-aligned and < 2^52"
        );
        // SAFETY: Caller guarantees `pml4_phys` maps the currently executing kernel image and stack.
        unsafe {
            asm!("mov cr3, {}", in(reg) pml4_phys.as_u64(), options(nostack, preserves_flags));
        }
    }
}

/// Architectural `CR4` control-register bitmask.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct Cr4Flags(u64);

impl Cr4Flags {
    pub const OSFXSR: Self = Self(1 << 9);
    pub const OSXMMEXCPT_ENABLE: Self = Self(1 << 10);

    #[inline]
    pub const fn from_raw(bits: u64) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

impl BitOr for Cr4Flags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// Hardware `CR4` register accessor.
pub struct Cr4;

impl Cr4 {
    /// Read the raw 64-bit `CR4` value on the current CPU.
    #[inline]
    pub fn read_raw() -> u64 {
        let val: u64;
        // SAFETY: Reading CR4 in Ring 0 has no memory side effects.
        unsafe {
            asm!("mov {}, cr4", out(reg) val, options(nomem, nostack, preserves_flags));
        }
        val
    }

    /// Write a raw 64-bit value to `CR4` on the current CPU.
    ///
    /// # Safety
    /// Caller must only set CPUID-verified `CR4` bits and preserve `PAE`.
    #[inline]
    pub unsafe fn write_raw(val: u64) {
        // SAFETY: Caller guarantees `val` sets only supported `CR4` features and preserves `PAE`.
        unsafe {
            asm!("mov cr4, {}", in(reg) val, options(nostack, preserves_flags));
        }
    }

    /// Read-modify-write `CR4` flags on the current CPU.
    ///
    /// # Safety
    /// Caller must only enable CPUID-verified features in `f`.
    #[inline]
    pub unsafe fn update(f: impl FnOnce(&mut Cr4Flags)) {
        let mut flags = Cr4Flags::from_raw(Self::read_raw());
        f(&mut flags);
        // SAFETY: Caller guarantees updated `CR4` bits are architecturally supported.
        unsafe {
            Self::write_raw(flags.bits());
        }
    }
}

// ── Model-Specific Registers (MSR / EFER / STAR / LSTAR / SFMASK) ──

/// Generic x86_64 Model-Specific Register (`RDMSR` / `WRMSR`) handle.
#[derive(Copy, Clone, Debug)]
pub struct Msr {
    reg: u32,
}

impl Msr {
    /// Construct a handle for architectural MSR index `reg`.
    #[inline]
    pub const fn new(reg: u32) -> Self {
        Self { reg }
    }

    /// Read the 64-bit MSR value via `rdmsr`.
    ///
    /// # Safety
    /// `self.reg` must be a valid, readable MSR on the executing CPU.
    #[inline]
    pub unsafe fn read(&self) -> u64 {
        let lo: u32;
        let hi: u32;
        // SAFETY: Caller guarantees `self.reg` is a valid readable MSR on this CPU.
        unsafe {
            asm!(
                "rdmsr",
                in("ecx") self.reg,
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags),
            );
        }
        (u64::from(hi) << 32) | u64::from(lo)
    }

    /// Write a 64-bit value to the MSR via `wrmsr`.
    ///
    /// # Safety
    /// `self.reg` must be a valid writable MSR and `value` must uphold architectural invariants.
    #[inline]
    pub unsafe fn write(&mut self, value: u64) {
        let lo = (value & 0xFFFF_FFFF) as u32;
        let hi = (value >> 32) as u32;
        // SAFETY: Caller guarantees `self.reg` and `value` are valid for this CPU.
        unsafe {
            asm!(
                "wrmsr",
                in("ecx") self.reg,
                in("eax") lo,
                in("edx") hi,
                options(nostack, preserves_flags),
            );
        }
    }
}

/// Architectural `IA32_EFER` (`0xC000_0080`) flag bits.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct EferFlags(u64);

impl EferFlags {
    pub const SYSTEM_CALL_EXTENSIONS: Self = Self(1 << 0);
    pub const NO_EXECUTE_ENABLE: Self = Self(1 << 11);

    #[inline]
    pub const fn from_raw(bits: u64) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

/// `IA32_EFER` (`0xC000_0080`) MSR accessor.
pub struct Efer;

impl Efer {
    const MSR_NUM: u32 = 0xC000_0080;

    /// Read-modify-write `IA32_EFER` flags.
    ///
    /// # Safety
    /// Caller must preserve `LME`/`LMA` and only enable supported EFER bits.
    #[inline]
    pub unsafe fn update(f: impl FnOnce(&mut EferFlags)) {
        let mut msr = Msr::new(Self::MSR_NUM);
        // SAFETY: `IA32_EFER` (`0xC000_0080`) is architecturally present in x86_64 long mode.
        let cur = unsafe { msr.read() };
        let mut flags = EferFlags::from_raw(cur);
        f(&mut flags);
        // SAFETY: Caller guarantees the modified `IA32_EFER` value preserves long-mode invariants.
        unsafe {
            msr.write(flags.bits());
        }
    }
}

/// `IA32_STAR` (`0xC000_0081`) SYSCALL/SYSRET selector MSR accessor (`QA-034 §3a(4)`).
pub struct Star;

impl Star {
    const MSR_NUM: u32 = 0xC000_0081;

    /// Verify HALOS's exact GDT selector layout (`0x08 / 0x10 / 0x1B / 0x23`) and program `IA32_STAR`.
    ///
    /// # Safety
    /// Active GDT must match the verified selectors.
    #[inline]
    pub unsafe fn write(
        user_code: SegmentSelector,
        user_data: SegmentSelector,
        kernel_code: SegmentSelector,
        kernel_data: SegmentSelector,
    ) {
        assert_eq!(kernel_code.0, 0x08, "IA32_STAR requires KERNEL_CS == 0x08");
        assert_eq!(kernel_data.0, 0x10, "IA32_STAR requires KERNEL_SS == 0x10");
        assert_eq!(user_data.0, 0x1B, "IA32_STAR requires USER_SS == 0x1B");
        assert_eq!(user_code.0, 0x23, "IA32_STAR requires USER_CS == 0x23");
        // SYSRET base = 0x0013 (0x10 | RPL 3 -> SS = 0x18|3 = 0x1B, CS = 0x20|3 = 0x23);
        // SYSCALL base = 0x0008 (CS = 0x08, SS = 0x10).
        let encoded = (0x0013u64 << 48) | (0x0008u64 << 32);
        let mut msr = Msr::new(Self::MSR_NUM);
        // SAFETY: Selectors were verified above against the active HALOS GDT layout.
        unsafe {
            msr.write(encoded);
        }
    }
}

/// `IA32_LSTAR` (`0xC000_0082`) 64-bit `SYSCALL` target RIP MSR accessor.
pub struct LStar;

impl LStar {
    const MSR_NUM: u32 = 0xC000_0082;

    /// Program the 64-bit canonical `SYSCALL` entry RIP.
    ///
    /// # Safety
    /// `target` must point to a valid Ring-0 `SYSCALL` trampoline entry point.
    #[inline]
    pub unsafe fn write(target: VirtAddr) {
        let mut msr = Msr::new(Self::MSR_NUM);
        // SAFETY: Caller guarantees `target` is a valid Ring-0 `SYSCALL` entry point.
        unsafe {
            msr.write(target.as_u64());
        }
    }
}

/// Architectural `RFLAGS` bitmask constants used for `IA32_FMASK`.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RFlags(u64);

impl RFlags {
    pub const TRAP_FLAG: Self = Self(1 << 8);
    pub const INTERRUPT_FLAG: Self = Self(1 << 9);
    pub const DIRECTION_FLAG: Self = Self(1 << 10);
    pub const ALIGNMENT_CHECK: Self = Self(1 << 18);

    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }
}

impl BitOr for RFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// `IA32_FMASK` (`0xC000_0084`) `SYSCALL` `RFLAGS` clear-mask MSR accessor.
pub struct SFMask;

impl SFMask {
    const MSR_NUM: u32 = 0xC000_0084;

    /// Program the `RFLAGS` bits cleared atomically on hardware `SYSCALL` entry.
    ///
    /// # Safety
    /// Caller must ensure `IF`, `DF`, `TF`, and `AC` safety matches the `SYSCALL` trampoline.
    #[inline]
    pub unsafe fn write(flags: RFlags) {
        let mut msr = Msr::new(Self::MSR_NUM);
        // SAFETY: `IA32_FMASK` (`0xC000_0084`) is architecturally writable in Ring 0.
        unsafe {
            msr.write(flags.bits());
        }
    }
}

// ── Interrupt Control, HLT, TLB Flush, & Port I/O ──

/// Local CPU interrupt control instructions (`IF`, `STI`, `CLI`, `STI; HLT`, `INT3`).
pub mod interrupts {
    use core::arch::asm;

    use crate::arch::IrqSavedGuard;

    /// Returns `true` iff `RFLAGS.IF` (bit 9) is set on the executing CPU.
    #[inline]
    pub fn are_enabled() -> bool {
        let rflags: u64;
        // SAFETY: Reading RFLAGS via `pushfq; pop` in Ring 0 is side-effect free.
        unsafe {
            asm!("pushfq; pop {}", out(reg) rflags, options(nomem, preserves_flags));
        }
        (rflags & (1 << 9)) != 0
    }

    /// Mask local maskable interrupts (`cli`), acting as a compiler memory barrier.
    #[inline]
    pub fn disable() {
        // SAFETY: Masking local interrupts in Ring 0 is always safe; omitting `nomem`
        // prevents LLVM from hoisting memory accesses across the `cli` boundary.
        unsafe {
            asm!("cli", options(nostack, preserves_flags));
        }
    }

    /// Unmask local maskable interrupts (`sti`), acting as a compiler memory barrier.
    #[inline]
    pub fn enable() {
        // SAFETY: Unmasking interrupts in Ring 0 when IDT is loaded; omitting `nomem`
        // prevents LLVM from sinking memory accesses past `sti`.
        unsafe {
            asm!("sti", options(nostack, preserves_flags));
        }
    }

    /// Execute closure `f` with local interrupts masked, restoring the prior `RFLAGS.IF` state.
    #[inline]
    pub fn without_interrupts<F, R>(f: F) -> R
    where
        F: FnOnce() -> R,
    {
        let _guard = IrqSavedGuard::new();
        f()
    }

    /// Atomically enable interrupts and halt until the next external interrupt (`sti; hlt`,
    /// Intel SDM Vol. 2B `STI` one-instruction shadow).
    #[inline]
    pub fn enable_and_hlt() {
        // SAFETY: `sti; hlt` executes atomically without a lost-wakeup window; omitting
        // `nomem` prevents LLVM from hoisting wakeup-flag reads across `sti`.
        unsafe {
            asm!("sti; hlt", options(nostack));
        }
    }

    /// Trigger a software `#BP` breakpoint exception (`int3`, vector `3`).
    #[inline]
    pub fn int3() {
        // SAFETY: Vector 3 (`#BP`) is populated in the HALOS IDT and returns cleanly.
        unsafe {
            asm!("int3", options(nomem, nostack));
        }
    }
}

/// Halt the executing CPU until the next unmasked interrupt (`hlt`).
#[inline]
pub fn hlt() {
    // SAFETY: Executing `hlt` in Ring 0 halts the current core without mutating memory.
    unsafe {
        asm!("hlt", options(nomem, nostack, preserves_flags));
    }
}

/// Invalidate the local TLB entry for virtual address `addr` (`invlpg`).
#[inline]
pub fn invlpg(addr: VirtAddr) {
    // SAFETY: `invlpg` is a Ring-0 TLB maintenance instruction that never faults even on unmapped VAs.
    unsafe {
        asm!("invlpg [{}]", in(reg) addr.as_u64(), options(nostack, preserves_flags));
    }
}

/// Read an 8-bit value from x86 I/O port `port` (`in al, dx`).
///
/// # Safety
/// Caller must ensure reading `port` does not violate device state or hardware invariants.
#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Caller guarantees reading I/O port `port` is architecturally sound.
    unsafe {
        asm!(
            "in al, dx",
            in("dx") port,
            out("al") val,
            options(nomem, nostack, preserves_flags),
        );
    }
    val
}

/// Write an 8-bit value to x86 I/O port `port` (`out dx, al`).
///
/// # Safety
/// Caller must ensure writing `val` to `port` upholds hardware device invariants.
#[inline]
pub unsafe fn outb(port: u16, val: u8) {
    // SAFETY: Caller guarantees writing `val` to I/O port `port` is architecturally sound.
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") val,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Read a 32-bit dword from x86 I/O port `port` (`in eax, dx`).
///
/// # Safety
/// Caller must ensure reading `port` does not violate device state or hardware invariants.
#[inline]
pub unsafe fn inl(port: u16) -> u32 {
    let val: u32;
    // SAFETY: Caller guarantees reading 32-bit I/O port `port` is architecturally sound.
    unsafe {
        asm!(
            "in eax, dx",
            in("dx") port,
            out("eax") val,
            options(nomem, nostack, preserves_flags),
        );
    }
    val
}

/// Write a 32-bit dword to x86 I/O port `port` (`out dx, eax`).
///
/// # Safety
/// Caller must ensure writing `val` to `port` upholds hardware device invariants.
#[inline]
pub unsafe fn outl(port: u16, val: u32) {
    // SAFETY: Caller guarantees writing `val` to 32-bit I/O port `port` is architecturally sound.
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") val,
            options(nomem, nostack, preserves_flags),
        );
    }
}

// ── Compile-Time Hardware ABI Layout Proofs (`QA-034 §3a`) ──

const _: () = {
    assert!(size_of::<PageTableEntry>() == 8);
    assert!(size_of::<PageTable>() == 4096);
    assert!(align_of::<PageTable>() == 4096);
    assert!(size_of::<DescriptorTablePointer>() == 10);
    assert!(size_of::<TaskStateSegment>() == 104);
    assert!(offset_of!(TaskStateSegment, privilege_stack_table) == 0x04);
    assert!(offset_of!(TaskStateSegment, interrupt_stack_table) == 0x24);
    assert!(offset_of!(TaskStateSegment, iomap_base) == 0x66);
    assert!(size_of::<IdtEntry>() == 16);
    assert!(size_of::<Idt>() == 256 * 16);
    assert!(align_of::<Idt>() == 16);
};
