//! Zero-dependency host CLI for RFC 8032 Ed25519 signing, 136-byte `HLOSSIG2`
//! `HALOS_BUNDLE` v2 trailer generation/verification, and deterministic BLAKE3 hashing
//! (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §2.2`, `ARCH-QA-LOG QA-022 §1`).
//!
//! Subcommands:
//! - `halos-sign keygen --seed-hex <64-hex> --out-sec <path> --out-pub <path>`
//! - `halos-sign sign-bundle --key <sec-path> --in <bundle.img> --out <bundle.signed.img>`
//!   `[--svn <u64> | --rollback-svn <u64>] [--arch-flags <u32|0xhex>]`
//!   `[--req-iommu] [--allow-paravirt-ioqueue] [--qual] [--build-epoch <u64>]`
//! - `halos-sign verify-bundle --pubkey <pub-path> --in <bundle.signed.img>`
//!   `[--min-svn <u64> | --min-rollback-svn <u64>]`
//! - `halos-sign hash <file>`

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use halos_abi::BundleView;
use halos_sign::{
    ARCH_FLAG_ALLOW_PARAVIRT_IOQUEUE, ARCH_FLAG_QUALIFICATION_IMAGE, ARCH_FLAG_REQ_HARDWARE_IOMMU,
    ARCH_FLAG_X86_64, SIG_TRAILER_SIZE, SignBundleParams, SignedBundleTrailerV2, SigningKey,
    VerifyingKey, has_sig_trailer, sign_bundle_trailer_v2, sign_kernel_v2, validate_arch_flags,
    verify_bundle_digests, verify_detached_kernel_v2, verify_signed_bundle_v2,
};

enum Command {
    Keygen {
        seed_hex: String,
        out_sec: PathBuf,
        out_pub: PathBuf,
    },
    SignBundle {
        key_path: PathBuf,
        in_path: PathBuf,
        out_path: PathBuf,
        params: SignBundleParams,
    },
    VerifyBundle {
        pubkey_path: PathBuf,
        in_path: PathBuf,
        min_rollback_svn: u64,
    },
    SignKernel {
        key_path: PathBuf,
        in_path: PathBuf,
        out_path: PathBuf,
        params: SignBundleParams,
    },
    VerifyKernel {
        pubkey_path: PathBuf,
        in_path: PathBuf,
        sig_path: PathBuf,
        min_rollback_svn: u64,
    },
    Hash {
        file_path: PathBuf,
    },
}

fn usage() -> &'static str {
    "Usage:\n  \
     halos-sign keygen --seed-hex <64-hex> --out-sec <path> --out-pub <path>\n  \
     halos-sign sign-bundle --key <sec-path> --in <bundle.img> --out <bundle.signed.img> \
     [--svn <u64>] [--arch-flags <u32|0xhex>] [--req-iommu] [--allow-paravirt-ioqueue] [--qual] \
     [--build-epoch <u64>]\n  \
     halos-sign verify-bundle --pubkey <pub-path> --in <bundle.signed.img> [--min-svn <u64>]\n  \
     halos-sign sign-kernel --key <sec-path> --in <kernel.elf> --out <kernel.sig> \
     [--svn <u64>] [--arch-flags <u32|0xhex>] [--req-iommu] [--allow-paravirt-ioqueue] [--qual] \
     [--build-epoch <u64>]\n  \
     halos-sign verify-kernel --pubkey <pub-path> --in <kernel.elf> --sig <kernel.sig> [--min-svn <u64>]\n  \
     halos-sign hash <file>"
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn parse_u32_radix(raw: &str, flag: &str) -> Result<u32, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex u32 '{raw}' for {flag}"))
    } else {
        raw.parse::<u32>()
            .map_err(|_| format!("invalid u32 '{raw}' for {flag}"))
    }
}

fn parse_u64_dec(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid u64 '{raw}' for {flag}"))
}

fn parse_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "expected exactly 64 hex characters (32 bytes), got {}",
            trimmed.len()
        ));
    }
    let bytes = trimmed.as_bytes();
    let nibble = |b: u8| -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("invalid hex character '{}'", b as char)),
        }
    };
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = nibble(bytes[2 * i])?;
        let lo = nibble(bytes[2 * i + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

#[inline(never)]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = black_box(0u8);
    }
    black_box(buf);
}

fn read_key_32(path: &Path, label: &str) -> Result<[u8; 32], String> {
    let mut raw = fs::read(path)
        .map_err(|e| format!("failed to read {label} '{}': {e}", path.display()))?;
    let parsed = std::str::from_utf8(&raw)
        .map_err(|_| {
            format!(
                "invalid {label} '{}': expected canonical 64-character UTF-8 hex",
                path.display()
            )
        })
        .and_then(|text| {
            parse_hex_32(text).map_err(|e| format!("invalid {label} '{}': {e}", path.display()))
        });
    zeroize_bytes(&mut raw);
    parsed
}

fn write_parent_dirs(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
    }
    Ok(())
}

fn write_secret_file(path: &Path, content: &mut String) -> Result<(), String> {
    write_parent_dirs(path)?;
    #[cfg(unix)]
    let res = (|| -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(content.as_bytes())?;
        file.sync_all()
    })();
    #[cfg(not(unix))]
    let res = fs::write(path, content.as_bytes());

    let mut bytes = std::mem::take(content).into_bytes();
    zeroize_bytes(&mut bytes);

    res.map_err(|e| format!("failed to write secret key '{}': {e}", path.display()))
}

fn sign_bundle_bytes(
    sk: &SigningKey,
    bundle: &[u8],
    params: SignBundleParams,
) -> Result<Vec<u8>, String> {
    params
        .validate()
        .map_err(|e| format!("invalid HLOSSIG2 signing parameters: {e:?}"))?;
    if has_sig_trailer(bundle) {
        return Err("input bundle already carries an HLOSSIG2 signature trailer".to_owned());
    }
    let view = BundleView::parse(bundle)
        .map_err(|e| format!("invalid HALOS_BUNDLE v2 input: {e:?}"))?;
    let bundle_blake3 = verify_bundle_digests(&view)
        .map_err(|e| format!("HALOS_BUNDLE v2 BLAKE3 verification failed: {e:?}"))?;

    let trailer = sign_bundle_trailer_v2(sk, &bundle_blake3, params)
        .map_err(|e| format!("HLOSSIG2 signing failed: {e:?}"))?;
    let mut signed = Vec::with_capacity(bundle.len() + SIG_TRAILER_SIZE);
    signed.extend_from_slice(bundle);
    signed.extend_from_slice(&trailer);
    Ok(signed)
}

fn verify_bundle_bytes(
    expected_pubkey: &[u8; 32],
    signed: &[u8],
    min_rollback_svn: u64,
) -> Result<SignedBundleTrailerV2, String> {
    VerifyingKey::from_bytes(expected_pubkey)
        .map_err(|e| format!("invalid Ed25519 verifying key: {e:?}"))?;

    let (_view, trailer) =
        verify_signed_bundle_v2(signed, Some(expected_pubkey), min_rollback_svn)
            .map_err(|e| format!("Ed25519 HLOSSIG2 signed-bundle verification failed: {e:?}"))?;
    Ok(trailer)
}

fn next_flag_value<I: Iterator<Item = String>>(iter: &mut I, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("missing value after {flag}"))
}

fn require_flag<T>(val: Option<T>, flag: &str) -> Result<T, String> {
    val.ok_or_else(|| format!("missing {flag}\n{}", usage()))
}

fn default_build_epoch_from_env() -> Result<u64, String> {
    match env::var("SOURCE_DATE_EPOCH") {
        Ok(val) if !val.trim().is_empty() => parse_u64_dec(val.trim(), "SOURCE_DATE_EPOCH"),
        _ => Ok(0),
    }
}

fn parse_keygen_args<I: Iterator<Item = String>>(iter: &mut I) -> Result<Command, String> {
    let (mut seed_hex, mut out_sec, mut out_pub) = (None, None, None);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--seed-hex" => seed_hex = Some(next_flag_value(iter, "--seed-hex")?),
            "--out-sec" => {
                out_sec = Some(PathBuf::from(next_flag_value(iter, "--out-sec")?));
            }
            "--out-pub" => {
                out_pub = Some(PathBuf::from(next_flag_value(iter, "--out-pub")?));
            }
            other => return Err(format!("unknown keygen argument '{other}'\n{}", usage())),
        }
    }
    Ok(Command::Keygen {
        seed_hex: require_flag(seed_hex, "--seed-hex")?,
        out_sec: require_flag(out_sec, "--out-sec")?,
        out_pub: require_flag(out_pub, "--out-pub")?,
    })
}

fn parse_sign_args<I: Iterator<Item = String>>(
    iter: &mut I,
    sub: &str,
) -> Result<(PathBuf, PathBuf, PathBuf, SignBundleParams), String> {
    let (mut key_path, mut in_path, mut out_path) = (None, None, None);
    let mut rollback_svn: u64 = 1;
    let mut explicit_arch_flags: Option<u32> = None;
    let mut extra_flags: u32 = 0;
    let mut build_epoch: Option<u64> = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--key" => key_path = Some(PathBuf::from(next_flag_value(iter, "--key")?)),
            "--in" => in_path = Some(PathBuf::from(next_flag_value(iter, "--in")?)),
            "--out" => out_path = Some(PathBuf::from(next_flag_value(iter, "--out")?)),
            "--svn" | "--rollback-svn" => {
                let raw = next_flag_value(iter, &arg)?;
                rollback_svn = parse_u64_dec(&raw, &arg)?;
            }
            "--arch-flags" => {
                let raw = next_flag_value(iter, "--arch-flags")?;
                explicit_arch_flags = Some(parse_u32_radix(&raw, "--arch-flags")?);
            }
            "--req-iommu" => extra_flags |= ARCH_FLAG_REQ_HARDWARE_IOMMU,
            "--allow-paravirt-ioqueue" => extra_flags |= ARCH_FLAG_ALLOW_PARAVIRT_IOQUEUE,
            "--qual" => extra_flags |= ARCH_FLAG_QUALIFICATION_IMAGE,
            "--build-epoch" => {
                let raw = next_flag_value(iter, "--build-epoch")?;
                build_epoch = Some(parse_u64_dec(&raw, "--build-epoch")?);
            }
            other => {
                return Err(format!("unknown {sub} argument '{other}'\n{}", usage()));
            }
        }
    }

    let target_arch_flags = match explicit_arch_flags {
        Some(flags) => flags | extra_flags,
        None => ARCH_FLAG_X86_64 | extra_flags,
    };
    validate_arch_flags(target_arch_flags)
        .map_err(|e| format!("invalid --arch-flags 0x{target_arch_flags:08x}: {e:?}"))?;
    if rollback_svn == 0 {
        return Err("--svn / --rollback-svn must be >= 1".to_owned());
    }
    let build_epoch = match build_epoch {
        Some(v) => v,
        None => default_build_epoch_from_env()?,
    };

    Ok((
        require_flag(key_path, "--key")?,
        require_flag(in_path, "--in")?,
        require_flag(out_path, "--out")?,
        SignBundleParams {
            rollback_svn,
            target_arch_flags,
            build_epoch,
        },
    ))
}

fn parse_verify_kernel_args<I: Iterator<Item = String>>(iter: &mut I) -> Result<Command, String> {
    let (mut pubkey_path, mut in_path, mut sig_path) = (None, None, None);
    let mut min_rollback_svn: u64 = 1;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--pubkey" => pubkey_path = Some(PathBuf::from(next_flag_value(iter, "--pubkey")?)),
            "--in" => in_path = Some(PathBuf::from(next_flag_value(iter, "--in")?)),
            "--sig" => sig_path = Some(PathBuf::from(next_flag_value(iter, "--sig")?)),
            "--min-svn" | "--min-rollback-svn" => {
                let raw = next_flag_value(iter, &arg)?;
                min_rollback_svn = parse_u64_dec(&raw, &arg)?;
            }
            other => {
                return Err(format!(
                    "unknown verify-kernel argument '{other}'\n{}",
                    usage()
                ));
            }
        }
    }
    Ok(Command::VerifyKernel {
        pubkey_path: require_flag(pubkey_path, "--pubkey")?,
        in_path: require_flag(in_path, "--in")?,
        sig_path: require_flag(sig_path, "--sig")?,
        min_rollback_svn: min_rollback_svn.max(1),
    })
}

fn parse_sign_bundle_args<I: Iterator<Item = String>>(iter: &mut I) -> Result<Command, String> {
    let (key_path, in_path, out_path, params) = parse_sign_args(iter, "sign-bundle")?;
    Ok(Command::SignBundle {
        key_path,
        in_path,
        out_path,
        params,
    })
}

fn parse_sign_kernel_args<I: Iterator<Item = String>>(iter: &mut I) -> Result<Command, String> {
    let (key_path, in_path, out_path, params) = parse_sign_args(iter, "sign-kernel")?;
    Ok(Command::SignKernel {
        key_path,
        in_path,
        out_path,
        params,
    })
}

fn parse_verify_bundle_args<I: Iterator<Item = String>>(iter: &mut I) -> Result<Command, String> {
    let (mut pubkey_path, mut in_path) = (None, None);
    let mut min_rollback_svn: u64 = 1;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--pubkey" => {
                pubkey_path = Some(PathBuf::from(next_flag_value(iter, "--pubkey")?));
            }
            "--in" => in_path = Some(PathBuf::from(next_flag_value(iter, "--in")?)),
            "--min-svn" | "--min-rollback-svn" => {
                let raw = next_flag_value(iter, &arg)?;
                min_rollback_svn = parse_u64_dec(&raw, &arg)?;
            }
            other => {
                return Err(format!(
                    "unknown verify-bundle argument '{other}'\n{}",
                    usage()
                ));
            }
        }
    }
    Ok(Command::VerifyBundle {
        pubkey_path: require_flag(pubkey_path, "--pubkey")?,
        in_path: require_flag(in_path, "--in")?,
        min_rollback_svn: min_rollback_svn.max(1),
    })
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let mut iter = args.into_iter();
    let _prog = iter.next();

    let Some(sub) = iter.next() else {
        return Err(usage().to_owned());
    };

    match sub.as_str() {
        "keygen" => parse_keygen_args(&mut iter),
        "sign-bundle" => parse_sign_bundle_args(&mut iter),
        "verify-bundle" => parse_verify_bundle_args(&mut iter),
        "sign-kernel" => parse_sign_kernel_args(&mut iter),
        "verify-kernel" => parse_verify_kernel_args(&mut iter),
        "hash" => {
            let file_path = iter
                .next()
                .ok_or_else(|| format!("missing <file> after hash\n{}", usage()))?;
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument '{extra}'\n{}", usage()));
            }
            Ok(Command::Hash {
                file_path: PathBuf::from(file_path),
            })
        }
        "--help" | "-h" => Err(usage().to_owned()),
        other => Err(format!("unknown subcommand '{other}'\n{}", usage())),
    }
}

fn run_sign_kernel(
    key_path: &Path,
    in_path: &Path,
    out_path: &Path,
    params: SignBundleParams,
) -> Result<(), String> {
    let mut seed = read_key_32(key_path, "secret key")?;
    let sk = SigningKey::from_bytes(seed);
    zeroize_bytes(&mut seed);
    let kernel_bytes = fs::read(in_path)
        .map_err(|e| format!("failed to read kernel ELF '{}': {e}", in_path.display()))?;
    let (sig_bytes, digest) = sign_kernel_v2(&sk, &kernel_bytes, params)
        .map_err(|e| format!("HLOSSIG2 kernel signing failed: {e:?}"))?;
    write_parent_dirs(out_path)?;
    fs::write(out_path, sig_bytes)
        .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;
    println!(
        "halos-sign: signed kernel {} -> {} ({} bytes, HLOSSIG2 svn={} flags=0x{:02x} epoch={} blake3={} pubkey={})",
        in_path.display(),
        out_path.display(),
        sig_bytes.len(),
        params.rollback_svn,
        params.target_arch_flags,
        params.build_epoch,
        to_hex(&digest),
        to_hex(sk.verifying_key().as_bytes()),
    );
    Ok(())
}

fn run_verify_kernel(
    pubkey_path: &Path,
    in_path: &Path,
    sig_path: &Path,
    min_rollback_svn: u64,
) -> Result<(), String> {
    let pubkey = read_key_32(pubkey_path, "public key")?;
    VerifyingKey::from_bytes(&pubkey)
        .map_err(|e| format!("invalid Ed25519 verifying key: {e:?}"))?;
    let kernel_bytes = fs::read(in_path)
        .map_err(|e| format!("failed to read kernel ELF '{}': {e}", in_path.display()))?;
    let sig_bytes = fs::read(sig_path)
        .map_err(|e| format!("failed to read kernel signature '{}': {e}", sig_path.display()))?;
    let (trailer, digest) =
        verify_detached_kernel_v2(&kernel_bytes, &sig_bytes, Some(&pubkey), min_rollback_svn)
            .map_err(|e| format!("Ed25519 HLOSSIG2 kernel verification failed: {e:?}"))?;
    println!(
        "halos-sign: OK kernel {} (HLOSSIG2 Ed25519 + BLAKE3 verified, svn={} flags=0x{:02x} epoch={} blake3={} key_id={})",
        in_path.display(),
        trailer.rollback_svn,
        trailer.target_arch_flags,
        trailer.build_epoch,
        to_hex(&digest),
        to_hex(&trailer.key_id),
    );
    Ok(())
}

fn run(cmd: Command) -> Result<(), String> {
    match cmd {
        Command::Keygen {
            seed_hex,
            out_sec,
            out_pub,
        } => {
            let mut seed = parse_hex_32(&seed_hex)?;
            let mut seed_hex_bytes = seed_hex.into_bytes();
            zeroize_bytes(&mut seed_hex_bytes);

            let sk = SigningKey::from_bytes(seed);
            zeroize_bytes(&mut seed);
            let pk = sk.verifying_key();

            let mut sk_bytes = sk.to_bytes();
            let mut sec_hex = format!("{}\n", to_hex(&sk_bytes));
            zeroize_bytes(&mut sk_bytes);
            write_secret_file(&out_sec, &mut sec_hex)?;

            write_parent_dirs(&out_pub)?;
            fs::write(&out_pub, format!("{}\n", to_hex(pk.as_bytes())))
                .map_err(|e| format!("failed to write public key '{}': {e}", out_pub.display()))?;

            println!(
                "halos-sign: generated Ed25519 keypair pubkey={}",
                to_hex(pk.as_bytes())
            );
            Ok(())
        }
        Command::SignBundle {
            key_path,
            in_path,
            out_path,
            params,
        } => {
            let mut seed = read_key_32(&key_path, "secret key")?;
            let sk = SigningKey::from_bytes(seed);
            zeroize_bytes(&mut seed);
            let bundle = fs::read(&in_path)
                .map_err(|e| format!("failed to read bundle '{}': {e}", in_path.display()))?;
            let signed = sign_bundle_bytes(&sk, &bundle, params)?;

            write_parent_dirs(&out_path)?;
            fs::write(&out_path, &signed)
                .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;

            println!(
                "halos-sign: signed {} -> {} ({} bytes, HLOSSIG2 svn={} flags=0x{:02x} epoch={} pubkey={})",
                in_path.display(),
                out_path.display(),
                signed.len(),
                params.rollback_svn,
                params.target_arch_flags,
                params.build_epoch,
                to_hex(sk.verifying_key().as_bytes()),
            );
            Ok(())
        }
        Command::VerifyBundle {
            pubkey_path,
            in_path,
            min_rollback_svn,
        } => {
            let pubkey = read_key_32(&pubkey_path, "public key")?;
            let signed = fs::read(&in_path)
                .map_err(|e| format!("failed to read signed bundle '{}': {e}", in_path.display()))?;
            let trailer = verify_bundle_bytes(&pubkey, &signed, min_rollback_svn)?;
            println!(
                "halos-sign: OK {} (HLOSSIG2 Ed25519 + BLAKE3 verified, svn={} flags=0x{:02x} epoch={} key_id={} pubkey={})",
                in_path.display(),
                trailer.rollback_svn,
                trailer.target_arch_flags,
                trailer.build_epoch,
                to_hex(&trailer.key_id),
                to_hex(&trailer.pubkey),
            );
            Ok(())
        }
        Command::SignKernel {
            key_path,
            in_path,
            out_path,
            params,
        } => run_sign_kernel(&key_path, &in_path, &out_path, params),
        Command::VerifyKernel {
            pubkey_path,
            in_path,
            sig_path,
            min_rollback_svn,
        } => run_verify_kernel(&pubkey_path, &in_path, &sig_path, min_rollback_svn),
        Command::Hash { file_path } => {
            let bytes = fs::read(&file_path)
                .map_err(|e| format!("failed to read '{}': {e}", file_path.display()))?;
            let digest = halos_hash::hash(&bytes);
            println!("{}  {}", to_hex(&digest), file_path.display());
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match parse_args(env::args()).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("halos-sign: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halos_abi::{
        BUNDLE_ENTRY_SIZE, BUNDLE_HASH_DOMAIN, BUNDLE_HEADER_SIZE, BUNDLE_MAGIC, BUNDLE_VERSION,
        BundleEntry, BundleHeader, BundleKind, encode_name, write_entry, write_header,
    };
    use halos_hash::Hasher;

    fn build_valid_test_bundle() -> Vec<u8> {
        let payload = b"\x7fELF-halos-sign-cli-v2-test-payload";
        let data_start = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
        let total = data_start + payload.len();
        let mut out = vec![0u8; total];

        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 1,
            total_size: total as u64,
            bundle_blake3: [0u8; 32],
        };
        let entry = BundleEntry {
            name: encode_name("sentinel-core.elf").unwrap(),
            kind: BundleKind::ElfImage,
            offset: data_start as u64,
            len: payload.len() as u64,
            entry_blake3: halos_hash::hash(payload),
        };
        write_header(&mut out[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut out[BUNDLE_HEADER_SIZE..data_start], &entry).unwrap();
        out[data_start..total].copy_from_slice(payload);

        let mut h = Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&out[0..24]);
        h.update(&out[BUNDLE_HEADER_SIZE..total]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut out[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        out
    }

    #[test]
    fn hlossig2_sign_verify_downgrade_and_tamper_reject_round_trip() {
        let sk = SigningKey::from_bytes([0x5D; 32]);
        let pk = sk.verifying_key().to_bytes();

        let bundle = build_valid_test_bundle();
        let params = SignBundleParams {
            rollback_svn: 5,
            target_arch_flags: ARCH_FLAG_X86_64
                | ARCH_FLAG_REQ_HARDWARE_IOMMU
                | ARCH_FLAG_QUALIFICATION_IMAGE,
            build_epoch: 1_700_000_000,
        };
        let signed = sign_bundle_bytes(&sk, &bundle, params).expect("sign valid v2 bundle");
        assert_eq!(signed.len(), bundle.len() + SIG_TRAILER_SIZE);

        let trailer = verify_bundle_bytes(&pk, &signed, 5).expect("verify signed bundle");
        assert_eq!(trailer.pubkey, pk);
        assert_eq!(trailer.rollback_svn, 5);
        assert_eq!(trailer.target_arch_flags, params.target_arch_flags);
        assert_eq!(trailer.build_epoch, 1_700_000_000);

        // Anti-rollback downgrade check (`min_svn = 6 > 5`) -> rejected!
        assert!(verify_bundle_bytes(&pk, &signed, 6).is_err());

        // Tamper 1 bit in payload -> rejected!
        let mut tampered_payload = signed.clone();
        tampered_payload[BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE] ^= 0x01;
        assert!(verify_bundle_bytes(&pk, &tampered_payload, 1).is_err());

        // Tamper 1 bit in arch flags -> rejected!
        let mut tampered_flags = signed.clone();
        tampered_flags[bundle.len() + 24] ^= ARCH_FLAG_QUALIFICATION_IMAGE.to_le_bytes()[0];
        assert!(verify_bundle_bytes(&pk, &tampered_flags, 1).is_err());

        // Tamper 1 bit in signature -> rejected!
        let mut tampered_sig = signed.clone();
        let last = tampered_sig.len() - 1;
        tampered_sig[last] ^= 0x01;
        assert!(verify_bundle_bytes(&pk, &tampered_sig, 1).is_err());

        // Wrong expected public key -> rejected!
        let wrong_pk = SigningKey::from_bytes([0x99; 32])
            .verifying_key()
            .to_bytes();
        assert!(verify_bundle_bytes(&wrong_pk, &signed, 1).is_err());

        // Truncated trailer -> rejected!
        assert!(verify_bundle_bytes(&pk, &signed[..signed.len() - 1], 1).is_err());

        // Double-signing already-signed bundle -> rejected!
        assert!(sign_bundle_bytes(&sk, &signed, params).is_err());
    }

    #[test]
    fn cli_flag_parsing_supports_svn_arch_flags_qual_and_min_svn() {
        let cmd = parse_args([
            "halos-sign".to_owned(),
            "sign-bundle".to_owned(),
            "--key".to_owned(),
            "k.sec".to_owned(),
            "--in".to_owned(),
            "b.img".to_owned(),
            "--out".to_owned(),
            "b.signed.img".to_owned(),
            "--rollback-svn".to_owned(),
            "7".to_owned(),
            "--req-iommu".to_owned(),
            "--qual".to_owned(),
            "--build-epoch".to_owned(),
            "1700000000".to_owned(),
        ])
        .expect("parse sign-bundle");
        match cmd {
            Command::SignBundle { params, .. } => {
                assert_eq!(params.rollback_svn, 7);
                assert_eq!(
                    params.target_arch_flags,
                    ARCH_FLAG_X86_64 | ARCH_FLAG_REQ_HARDWARE_IOMMU | ARCH_FLAG_QUALIFICATION_IMAGE
                );
                assert_eq!(params.build_epoch, 1_700_000_000);
            }
            _ => panic!("expected SignBundle"),
        }

        // Unknown arch flag bit rejected at CLI parse time!
        assert!(
            parse_args([
                "halos-sign".to_owned(),
                "sign-bundle".to_owned(),
                "--key".to_owned(),
                "k.sec".to_owned(),
                "--in".to_owned(),
                "b.img".to_owned(),
                "--out".to_owned(),
                "b.signed.img".to_owned(),
                "--arch-flags".to_owned(),
                "0x11".to_owned(),
            ])
            .is_err()
        );

        let vcmd = parse_args([
            "halos-sign".to_owned(),
            "verify-bundle".to_owned(),
            "--pubkey".to_owned(),
            "k.pub".to_owned(),
            "--in".to_owned(),
            "b.signed.img".to_owned(),
            "--min-rollback-svn".to_owned(),
            "4".to_owned(),
        ])
        .expect("parse verify-bundle");
        match vcmd {
            Command::VerifyBundle {
                min_rollback_svn, ..
            } => assert_eq!(min_rollback_svn, 4),
            _ => panic!("expected VerifyBundle"),
        }
    }

    #[test]
    fn hex_parsing_and_formatting_round_trip() {
        let hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let bytes = parse_hex_32(hex).unwrap();
        assert_eq!(to_hex(&bytes), hex);
        assert!(parse_hex_32("deadbeef").is_err());
        assert!(parse_hex_32(&"z".repeat(64)).is_err());
    }

    #[test]
    fn read_key_32_rejects_truncated_31_char_plus_newline_and_enforces_0600() {
        let tmp_dir = std::env::temp_dir().join(format!("halos-sign-test-{}", std::process::id()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let trunc_path = tmp_dir.join("trunc.key");
        fs::write(&trunc_path, format!("{}\n", "a".repeat(31))).unwrap();
        assert!(read_key_32(&trunc_path, "secret key").is_err());

        let sec_path = tmp_dir.join("release.sec");
        let pub_path = tmp_dir.join("release.pub");
        run(Command::Keygen {
            seed_hex: "5d".repeat(32),
            out_sec: sec_path.clone(),
            out_pub: pub_path.clone(),
        })
        .expect("keygen must succeed");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&sec_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        fs::remove_dir_all(&tmp_dir).unwrap();
    }

    #[test]
    fn sign_and_verify_kernel_cli_round_trip() {
        let tmp_dir =
            std::env::temp_dir().join(format!("halos-sign-kernel-test-{}", std::process::id()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let sec_path = tmp_dir.join("k.sec");
        let pub_path = tmp_dir.join("k.pub");
        let kernel_path = tmp_dir.join("halos.elf");
        let sig_path = tmp_dir.join("halos.sig");
        fs::write(&kernel_path, b"\x7fELF-fake-halos-kernel-image-for-cli-test").unwrap();

        run(Command::Keygen {
            seed_hex: "5d".repeat(32),
            out_sec: sec_path.clone(),
            out_pub: pub_path.clone(),
        })
        .expect("keygen");

        let sign_cmd = parse_args([
            "halos-sign".to_owned(),
            "sign-kernel".to_owned(),
            "--key".to_owned(),
            sec_path.to_string_lossy().into_owned(),
            "--in".to_owned(),
            kernel_path.to_string_lossy().into_owned(),
            "--out".to_owned(),
            sig_path.to_string_lossy().into_owned(),
            "--svn".to_owned(),
            "2".to_owned(),
            "--req-iommu".to_owned(),
            "--build-epoch".to_owned(),
            "1700000000".to_owned(),
        ])
        .expect("parse sign-kernel");
        run(sign_cmd).expect("sign-kernel");
        assert_eq!(fs::read(&sig_path).unwrap().len(), SIG_TRAILER_SIZE);

        let verify_cmd = parse_args([
            "halos-sign".to_owned(),
            "verify-kernel".to_owned(),
            "--pubkey".to_owned(),
            pub_path.to_string_lossy().into_owned(),
            "--in".to_owned(),
            kernel_path.to_string_lossy().into_owned(),
            "--sig".to_owned(),
            sig_path.to_string_lossy().into_owned(),
            "--min-svn".to_owned(),
            "2".to_owned(),
        ])
        .expect("parse verify-kernel");
        run(verify_cmd).expect("verify-kernel");

        // Downgrade check (`min_svn = 3 > 2`) rejected
        assert!(run_verify_kernel(&pub_path, &kernel_path, &sig_path, 3).is_err());

        fs::remove_dir_all(&tmp_dir).unwrap();
    }
}
