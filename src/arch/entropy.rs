//! x86_64 hardware entropy bootstrap (`RDSEED` -> `RDRAND`, fail-closed by default)
//! conditioned with `RDTSC` jitter through `halos_hash::derive_key` for kernel
//! ASLR / boot entropy seeding (zero capability MACs in HALOS v0.6.0).

use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::sync::atomic::{AtomicU64, Ordering};
use halos_kmem::OnceInit;

use crate::arch::idt::read_tsc;

const RDSEED_RETRIES: usize = 64;
const RDRAND_RETRIES: usize = 16;

static ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);
static BOOT_ENTROPY: OnceInit<([u8; 32], EntropySource)> = OnceInit::new();

/// Hardware entropy source active when conditioning a 256-bit boot entropy seed.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum EntropySource {
    /// Hardware TRNG (`CPUID.(EAX=7,ECX=0):EBX[18]`).
    Rdseed,
    /// Hardware DRBG (`CPUID.01H:ECX[30]`).
    Rdrand,
    /// Insecure software fallback (`feature = "insecure-tsc-entropy"` only).
    TscJitterFallback,
}

/// Error returned when hardware entropy seeding fails closed.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum EntropyError {
    /// Neither `RDSEED` nor `RDRAND` produced 256 bits of hardware entropy.
    NoHardwareRng,
}

#[inline]
fn cpu_supports_rdseed() -> bool {
    let max_leaf = __cpuid(0).eax;
    max_leaf >= 7 && (__cpuid_count(7, 0).ebx & (1 << 18)) != 0
}

#[inline]
fn cpu_supports_rdrand() -> bool {
    __cpuid(0).eax >= 1 && (__cpuid(1).ecx & (1 << 30)) != 0
}

fn try_rdseed64() -> Option<u64> {
    for _ in 0..RDSEED_RETRIES {
        let val: u64;
        let ok: u8;
        // SAFETY: Caller verified `CPUID.(EAX=7,ECX=0):EBX[18]` (`RDSEED`) is supported.
        unsafe {
            asm!(
                "rdseed {val}; setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
        core::hint::spin_loop();
    }
    None
}

fn try_rdrand64() -> Option<u64> {
    for _ in 0..RDRAND_RETRIES {
        let val: u64;
        let ok: u8;
        // SAFETY: Caller verified `CPUID.01H:ECX[30]` (`RDRAND`) is supported.
        unsafe {
            asm!(
                "rdrand {val}; setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
        core::hint::spin_loop();
    }
    None
}

fn fill_hw_words(sample_fn: fn() -> Option<u64>) -> Option<[u64; 4]> {
    let mut out = [0u64; 4];
    for slot in &mut out {
        *slot = sample_fn()?;
    }
    Some(out)
}

/// Collect 256 bits of hardware entropy (`RDSEED`, falling back to `RDRAND`),
/// always mixing `RDTSC` timing jitter and a monotonic counter as
/// defense-in-depth, and condition through [`halos_hash::derive_key`].
///
/// Fails closed with [`EntropyError::NoHardwareRng`] if neither `RDSEED` nor
/// `RDRAND` yields 256 bits unless `feature = "insecure-tsc-entropy"` is enabled.
pub fn try_seed_boot_entropy() -> Result<([u8; 32], EntropySource), EntropyError> {
    let hw = (cpu_supports_rdseed()
        .then(|| fill_hw_words(try_rdseed64))
        .flatten()
        .map(|w| (w, EntropySource::Rdseed)))
    .or_else(|| {
        cpu_supports_rdrand()
            .then(|| fill_hw_words(try_rdrand64))
            .flatten()
            .map(|w| (w, EntropySource::Rdrand))
    });

    #[cfg(feature = "insecure-tsc-entropy")]
    let (hw_words, source) = hw.unwrap_or_else(|| {
        crate::serial_println!(
            "[WARN] INSECURE ENTROPY: neither RDSEED nor RDRAND available; using RDTSC jitter fallback!"
        );
        ([0u64; 4], EntropySource::TscJitterFallback)
    });
    #[cfg(not(feature = "insecure-tsc-entropy"))]
    let Some((hw_words, source)) = hw else {
        return Err(EntropyError::NoHardwareRng);
    };

    // Assemble a 128-byte conditioning input:
    //   [0..16]   domain tag
    //   [16..48]  4 x 64-bit hardware entropy samples
    //   [48..112] 8 x 64-bit RDTSC jitter samples (defense-in-depth)
    //   [112..128] monotonic sequence counter + source discriminant
    let mut input = [0u8; 128];
    input[0..16].copy_from_slice(b"HALOS-ENTROPY-V5");
    for (i, w) in hw_words.iter().enumerate() {
        let base = 16 + i * 8;
        input[base..base + 8].copy_from_slice(&w.to_le_bytes());
    }
    for i in 0..8 {
        core::hint::spin_loop();
        let tsc = read_tsc();
        let base = 48 + i * 8;
        input[base..base + 8].copy_from_slice(&tsc.to_le_bytes());
    }
    let seq = ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
    input[112..120].copy_from_slice(&seq.to_le_bytes());
    input[120..128].copy_from_slice(&(source as u64).to_le_bytes());

    let digest = halos_hash::derive_key("HALOS v0.6.0 boot entropy seed", &input);
    Ok((digest, source))
}

/// Seed and publish the kernel's 256-bit boot entropy seed once during [`crate::arch::init`].
///
/// Fails closed (panics) if no hardware RNG (`RDSEED`/`RDRAND`) is available
/// unless `feature = "insecure-tsc-entropy"` is explicitly enabled.
pub fn init_boot_entropy() -> EntropySource {
    BOOT_ENTROPY
        .init(|| match try_seed_boot_entropy() {
            Ok(seed) => seed,
            Err(EntropyError::NoHardwareRng) => panic!(
                "FATAL: no hardware RNG (RDSEED/RDRAND) available; enable `insecure-tsc-entropy` only on non-production emulators"
            ),
        })
        .1
}

/// Retrieve the boot-seeded 256-bit entropy seed, if [`init_boot_entropy`] has run.
pub fn boot_entropy_seed() -> Option<[u8; 32]> {
    BOOT_ENTROPY.get().map(|(s, _)| *s)
}
