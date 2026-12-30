//! Hardware x86_64 CPU security hardening: `SMEP`, `SMAP`, `UMIP`, `PGE`, `PCIDE`,
//! `INVPCID`, and MDS/TAA `MD_CLEAR` (`VERW`) mitigation.
//!
//! Probes `CPUID` leaves `1` and `7` (subleaf `0`) on BSP and every AP, enables
//! all supported architectural CR4 protections (including `CR4.PCIDE` whenever
//! `pcide && (invpcid || pge)` per `QA-015`), and publishes lock-free atomic
//! feature flags for single-instruction inspection in assembly and TLB shootdowns.

use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::x86::Cr4;

/// `CR4.PGE` (bit 7): Page Global Enable.
pub const CR4_PGE: u64 = 1 << 7;
/// `CR4.UMIP` (bit 11): User-Mode Instruction Prevention (`SGDT`/`SIDT`/`SLDT`/`SMSW`/`STR` -> `#GP` in Ring 3).
pub const CR4_UMIP: u64 = 1 << 11;
/// `CR4.PCIDE` (bit 17): Process-Context Identifiers Enable (requires `CR3[11:0] == 0`).
pub const CR4_PCIDE: u64 = 1 << 17;
/// `CR4.SMEP` (bit 20): Supervisor-Mode Execution Prevention.
pub const CR4_SMEP: u64 = 1 << 20;
/// `CR4.SMAP` (bit 21): Supervisor-Mode Access Prevention (`STAC`/`CLAC` discipline).
pub const CR4_SMAP: u64 = 1 << 21;

/// `RFLAGS.AC` (bit 18): Alignment Check / SMAP explicit user-access override bit.
pub const RFLAGS_AC: u64 = 1 << 18;

const FEAT_SMEP: u64 = 1 << 0;
const FEAT_SMAP: u64 = 1 << 1;
const FEAT_UMIP: u64 = 1 << 2;
const FEAT_PGE: u64 = 1 << 3;
const FEAT_PCIDE: u64 = 1 << 4;
const FEAT_MD_CLEAR: u64 = 1 << 5;
const FEAT_INVPCID: u64 = 1 << 6;

/// Hardware CPU security extensions probed from `CPUID` and activated on this CPU.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct SecurityFeatures(u64);

impl SecurityFeatures {
    #[inline]
    pub const fn smep(self) -> bool {
        (self.0 & FEAT_SMEP) != 0
    }
    #[inline]
    pub const fn smap(self) -> bool {
        (self.0 & FEAT_SMAP) != 0
    }
    #[inline]
    pub const fn umip(self) -> bool {
        (self.0 & FEAT_UMIP) != 0
    }
    #[inline]
    pub const fn pge(self) -> bool {
        (self.0 & FEAT_PGE) != 0
    }
    #[inline]
    pub const fn pcide(self) -> bool {
        (self.0 & FEAT_PCIDE) != 0
    }
    #[inline]
    pub const fn invpcid(self) -> bool {
        (self.0 & FEAT_INVPCID) != 0
    }
    #[inline]
    pub const fn md_clear(self) -> bool {
        (self.0 & FEAT_MD_CLEAR) != 0
    }

    #[inline]
    const fn to_mask(self) -> u64 {
        self.0
    }

    #[inline]
    const fn from_mask(m: u64) -> Self {
        Self(m)
    }

    #[inline]
    const fn with_flag(self, bit: u64, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | bit)
        } else {
            Self(self.0 & !bit)
        }
    }
}

/// Exported atomic flag (`0` or `1`) inspected directly by assembly (`_halos_timer_irq_entry`)
/// to gate `clac` with zero overhead.
#[unsafe(no_mangle)]
pub static HALOS_SMAP_ENABLED: AtomicU64 = AtomicU64::new(0);

/// Exported atomic flag (`0` or `1`) inspected directly by assembly (`_halos_syscall_entry`,
/// `_halos_ring3_enter`, `_halos_timer_irq_entry`) to gate `VERW` MDS clearing.
#[unsafe(no_mangle)]
pub static HALOS_MD_CLEAR_ENABLED: AtomicU64 = AtomicU64::new(0);

/// Atomic flag (`0` or `1`) indicating whether `CR4.PCIDE` is active across all online CPUs.
static HALOS_PCIDE_ENABLED: AtomicU64 = AtomicU64::new(0);

/// Atomic flag (`0` or `1`) indicating whether `CPUID.(EAX=7,ECX=0):EBX[10]` (`INVPCID`) is active.
static HALOS_INVPCID_ENABLED: AtomicU64 = AtomicU64::new(0);

/// Valid Ring-0 writable data segment selector (`KERNEL_SS_RAW = 0x10`) read by
/// `VERW` for MDS/TAA microarchitectural CPU buffer clearing.
#[unsafe(no_mangle)]
pub static HALOS_MDS_VERW_SELECTOR: u16 = crate::arch::gdt::KERNEL_SS_RAW;

static ENABLED_FEATURES: AtomicU64 = AtomicU64::new(0);

/// Probe hardware CPUID support for `SMEP`, `SMAP`, `UMIP`, `PGE`, `PCIDE`, `INVPCID`, and `MD_CLEAR`.
pub fn probe_cpuid() -> SecurityFeatures {
    let max_leaf = __cpuid(0).eax;
    let mut bits = 0u64;

    if max_leaf >= 1 {
        let leaf1 = __cpuid_count(1, 0);
        if (leaf1.edx & (1 << 13)) != 0 {
            bits |= FEAT_PGE;
        }
        if (leaf1.ecx & (1 << 17)) != 0 {
            bits |= FEAT_PCIDE;
        }
    }

    if max_leaf >= 7 {
        let leaf7 = __cpuid_count(7, 0);
        if (leaf7.ebx & (1 << 7)) != 0 {
            bits |= FEAT_SMEP;
        }
        if (leaf7.ebx & (1 << 10)) != 0 {
            bits |= FEAT_INVPCID;
        }
        if (leaf7.ebx & (1 << 20)) != 0 {
            bits |= FEAT_SMAP;
        }
        if (leaf7.ecx & (1 << 2)) != 0 {
            bits |= FEAT_UMIP;
        }
        if (leaf7.edx & (1 << 10)) != 0 {
            bits |= FEAT_MD_CLEAR;
        }
    }

    SecurityFeatures::from_mask(bits)
}

/// Read the raw 64-bit `CR4` control register on the current CPU core.
#[inline]
pub fn read_cr4_raw() -> u64 {
    Cr4::read_raw()
}

/// Read the raw 64-bit `RFLAGS` register on the current CPU core.
#[inline]
pub fn read_rflags_raw() -> u64 {
    let rflags: u64;
    // SAFETY: Reading the current CPU's `RFLAGS` via `pushfq; pop` has no side effects.
    unsafe {
        asm!(
            "pushfq; pop {}",
            out(reg) rflags,
            options(nomem, preserves_flags),
        );
    }
    rflags
}

/// Immediately clear `RFLAGS.AC` on exception/interrupt entry when hardware SMAP
/// is active so Ring-3 code that set `RFLAGS.AC = 1` cannot smuggle SMAP bypass
/// into Ring-0 handlers.
#[inline]
pub fn clac_on_entry() {
    if HALOS_SMAP_ENABLED.load(Ordering::Relaxed) != 0 {
        // SAFETY: `HALOS_SMAP_ENABLED != 0` guarantees CPUID SMAP support for `clac`.
        unsafe {
            asm!("clac", options(nomem, nostack));
        }
    }
}

/// Apply the target `CR4` hardware security features on the current CPU core,
/// returning the exact [`SecurityFeatures`] enabled.
///
/// Per `QA-015`, `CR4.PCIDE` is enabled iff `target.pcide() && (target.invpcid() || target.pge())`
/// so cross-PCID shootdowns always have either `INVPCID` or `CR4.PGE` toggle available.
fn enable_features_on_current_cpu(target: SecurityFeatures) -> SecurityFeatures {
    let enable_pcide = target.pcide() && (target.invpcid() || target.pge());
    let mut cr4 = Cr4::read_raw();
    if target.pge() {
        cr4 |= CR4_PGE;
    }
    if target.umip() {
        cr4 |= CR4_UMIP;
    }
    if enable_pcide {
        // Intel SDM Vol. 3A §4.10.4.1: CR3[11:0] MUST be 0 before enabling CR4.PCIDE.
        let cr3_raw: u64;
        // SAFETY: Reading `CR3` in Ring 0 has no memory side effects.
        unsafe {
            asm!("mov {}, cr3", out(reg) cr3_raw, options(nomem, nostack, preserves_flags));
        }
        assert_eq!(
            cr3_raw & 0xFFF,
            0,
            "CR3[11:0] must be zero before setting CR4.PCIDE (cr3={cr3_raw:#x})"
        );
        cr4 |= CR4_PCIDE;
    }
    if target.smep() {
        cr4 |= CR4_SMEP;
    }
    if target.smap() {
        cr4 |= CR4_SMAP;
    }

    // SAFETY: All enabled `CR4` feature bits were probed from CPUID on this CPU.
    unsafe {
        Cr4::write_raw(cr4);
    }
    if target.smap() {
        // Ensure RFLAGS.AC == 0 immediately upon enabling SMAP.
        // SAFETY: SMAP support was verified above before executing `clac`.
        unsafe {
            asm!("clac", options(nomem, nostack));
        }
    }

    target.with_flag(FEAT_PCIDE, enable_pcide)
}

/// Initialize CPU security hardening on the Bootstrap Processor (BSP) and publish
/// global atomic feature flags for TLB shootdowns and Ring-3 return trampolines.
pub fn init_bsp() -> SecurityFeatures {
    let probed = probe_cpuid();
    let target = probed.with_flag(
        FEAT_PCIDE,
        probed.pcide() && (probed.invpcid() || probed.pge()),
    );
    let enabled = enable_features_on_current_cpu(target);

    HALOS_SMAP_ENABLED.store(u64::from(enabled.smap()), Ordering::Release);
    HALOS_MD_CLEAR_ENABLED.store(u64::from(enabled.md_clear()), Ordering::Release);
    HALOS_PCIDE_ENABLED.store(u64::from(enabled.pcide()), Ordering::Release);
    HALOS_INVPCID_ENABLED.store(u64::from(enabled.invpcid()), Ordering::Release);
    ENABLED_FEATURES.store(enabled.to_mask(), Ordering::Release);

    enabled
}

/// Initialize CPU security hardening on an Application Processor (AP), intersecting
/// probed CPUID features with BSP features and asserting strict BSP/AP parity.
pub fn init_ap() -> SecurityFeatures {
    let bsp = features();
    let probed = probe_cpuid();
    let common = SecurityFeatures::from_mask(probed.to_mask() & bsp.to_mask());
    let target = common.with_flag(
        FEAT_PCIDE,
        common.pcide() && (common.invpcid() || common.pge()),
    );
    let ap_sec = enable_features_on_current_cpu(target);
    assert_eq!(ap_sec, bsp, "AP security feature mismatch");
    ap_sec
}

/// Return the active hardware [`SecurityFeatures`] published by [`init_bsp`].
#[inline]
pub fn features() -> SecurityFeatures {
    SecurityFeatures::from_mask(ENABLED_FEATURES.load(Ordering::Acquire))
}

/// Returns `true` iff hardware `SMAP` (`CR4.SMAP`) is active.
#[inline]
pub fn smap_enabled() -> bool {
    HALOS_SMAP_ENABLED.load(Ordering::Acquire) != 0
}

/// Returns `true` iff hardware `CR4.PCIDE` is active across all online CPUs.
#[inline]
pub fn pcide_enabled() -> bool {
    HALOS_PCIDE_ENABLED.load(Ordering::Acquire) != 0
}

/// Returns `true` iff hardware `INVPCID` is supported and active across all online CPUs.
#[inline]
pub fn invpcid_enabled() -> bool {
    HALOS_INVPCID_ENABLED.load(Ordering::Acquire) != 0
}

/// Returns `true` iff hardware `CR4.PGE` is active.
#[inline]
pub fn pge_enabled() -> bool {
    features().pge()
}

/// Returns `true` iff hardware `MD_CLEAR` (`VERW` MDS mitigation) is active.
#[inline]
pub fn md_clear_enabled() -> bool {
    HALOS_MD_CLEAR_ENABLED.load(Ordering::Acquire) != 0
}

/// Execute `VERW` against [`HALOS_MDS_VERW_SELECTOR`] (`KERNEL_SS_RAW`) to flush
/// microarchitectural CPU buffers (MDS/TAA mitigation) when `MD_CLEAR` is active.
#[inline]
pub fn mds_clear_buffers() {
    if HALOS_MD_CLEAR_ENABLED.load(Ordering::Acquire) != 0 {
        // SAFETY: `HALOS_MD_CLEAR_ENABLED != 0` verifies CPUID MD_CLEAR; `HALOS_MDS_VERW_SELECTOR`
        // holds the valid Ring-0 writable selector `KERNEL_SS_RAW`.
        unsafe {
            asm!(
                "verw word ptr [rip + HALOS_MDS_VERW_SELECTOR]",
                options(nostack),
            );
        }
    }
}
