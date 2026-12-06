//! Zero-dependency host CLI for RFC 8032 Ed25519 signing, `HALOS_BUNDLE`
//! `HLOSSIG1` trailer generation/verification, and deterministic BLAKE3 hashing.
//!
//! Subcommands:
//! - `halos-sign keygen --seed-hex <64-hex> --out-sec <path> --out-pub <path>`
//! - `halos-sign sign-bundle --key <sec-path> --in <bundle.img> --out <bundle.signed.img>`
//! - `halos-sign verify-bundle --pubkey <pub-path> --in <bundle.signed.img>`
//! - `halos-sign hash <file>`

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use halos_abi::BundleView;
use halos_sign::{
    SIG_TRAILER_SIZE, SigningKey, VerifyingKey, has_sig_trailer, sign_bundle_trailer,
    verify_bundle_digests, verify_signed_bundle,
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
    },
    VerifyBundle {
        pubkey_path: PathBuf,
        in_path: PathBuf,
    },
    Hash {
        file_path: PathBuf,
    },
}

fn usage() -> &'static str {
    "Usage:\n  \
     halos-sign keygen --seed-hex <64-hex> --out-sec <path> --out-pub <path>\n  \
     halos-sign sign-bundle --key <sec-path> --in <bundle.img> --out <bundle.signed.img>\n  \
     halos-sign verify-bundle --pubkey <pub-path> --in <bundle.signed.img>\n  \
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

fn sign_bundle_bytes(sk: &SigningKey, bundle: &[u8]) -> Result<Vec<u8>, String> {
    if has_sig_trailer(bundle) {
        return Err("input bundle already carries an HLOSSIG1 signature trailer".to_owned());
    }
    let view = BundleView::parse(bundle)
        .map_err(|e| format!("invalid HALOS_BUNDLE input: {e:?}"))?;
    let bundle_blake3 = verify_bundle_digests(&view)
        .map_err(|e| format!("HALOS_BUNDLE BLAKE3 verification failed: {e:?}"))?;

    let trailer = sign_bundle_trailer(sk, &bundle_blake3);
    let mut signed = Vec::with_capacity(bundle.len() + SIG_TRAILER_SIZE);
    signed.extend_from_slice(bundle);
    signed.extend_from_slice(&trailer);
    Ok(signed)
}

fn verify_bundle_bytes(expected_pubkey: &[u8; 32], signed: &[u8]) -> Result<[u8; 32], String> {
    VerifyingKey::from_bytes(expected_pubkey)
        .map_err(|e| format!("invalid Ed25519 verifying key: {e:?}"))?;

    let (_view, signer_pk) = verify_signed_bundle(signed, Some(expected_pubkey))
        .map_err(|e| format!("Ed25519 signed-bundle verification failed: {e:?}"))?;
    Ok(signer_pk)
}

fn next_flag_value<I: Iterator<Item = String>>(iter: &mut I, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("missing value after {flag}"))
}

fn require_flag<T>(val: Option<T>, flag: &str) -> Result<T, String> {
    val.ok_or_else(|| format!("missing {flag}\n{}", usage()))
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let mut iter = args.into_iter();
    let _prog = iter.next();

    let Some(sub) = iter.next() else {
        return Err(usage().to_owned());
    };

    match sub.as_str() {
        "keygen" => {
            let (mut seed_hex, mut out_sec, mut out_pub) = (None, None, None);
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--seed-hex" => seed_hex = Some(next_flag_value(&mut iter, "--seed-hex")?),
                    "--out-sec" => {
                        out_sec = Some(PathBuf::from(next_flag_value(&mut iter, "--out-sec")?))
                    }
                    "--out-pub" => {
                        out_pub = Some(PathBuf::from(next_flag_value(&mut iter, "--out-pub")?))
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
        "sign-bundle" => {
            let (mut key_path, mut in_path, mut out_path) = (None, None, None);
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--key" => key_path = Some(PathBuf::from(next_flag_value(&mut iter, "--key")?)),
                    "--in" => in_path = Some(PathBuf::from(next_flag_value(&mut iter, "--in")?)),
                    "--out" => out_path = Some(PathBuf::from(next_flag_value(&mut iter, "--out")?)),
                    other => {
                        return Err(format!(
                            "unknown sign-bundle argument '{other}'\n{}",
                            usage()
                        ));
                    }
                }
            }
            Ok(Command::SignBundle {
                key_path: require_flag(key_path, "--key")?,
                in_path: require_flag(in_path, "--in")?,
                out_path: require_flag(out_path, "--out")?,
            })
        }
        "verify-bundle" => {
            let (mut pubkey_path, mut in_path) = (None, None);
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--pubkey" => {
                        pubkey_path = Some(PathBuf::from(next_flag_value(&mut iter, "--pubkey")?))
                    }
                    "--in" => in_path = Some(PathBuf::from(next_flag_value(&mut iter, "--in")?)),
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
            })
        }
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
        } => {
            let mut seed = read_key_32(&key_path, "secret key")?;
            let sk = SigningKey::from_bytes(seed);
            zeroize_bytes(&mut seed);
            let bundle = fs::read(&in_path)
                .map_err(|e| format!("failed to read bundle '{}': {e}", in_path.display()))?;
            let signed = sign_bundle_bytes(&sk, &bundle)?;

            write_parent_dirs(&out_path)?;
            fs::write(&out_path, &signed)
                .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;

            println!(
                "halos-sign: signed {} -> {} ({} bytes, pubkey={})",
                in_path.display(),
                out_path.display(),
                signed.len(),
                to_hex(sk.verifying_key().as_bytes()),
            );
            Ok(())
        }
        Command::VerifyBundle {
            pubkey_path,
            in_path,
        } => {
            let pubkey = read_key_32(&pubkey_path, "public key")?;
            let signed = fs::read(&in_path)
                .map_err(|e| format!("failed to read signed bundle '{}': {e}", in_path.display()))?;
            let verified_pk = verify_bundle_bytes(&pubkey, &signed)?;
            println!(
                "halos-sign: OK {} (Ed25519 + BLAKE3 verified, pubkey={})",
                in_path.display(),
                to_hex(&verified_pk),
            );
            Ok(())
        }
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
        let payload = b"\x7fELF-halos-sign-cli-test-payload";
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
    fn sign_verify_and_tamper_reject_round_trip() {
        let seed =
            parse_hex_32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .unwrap();
        let sk = SigningKey::from_bytes(seed);
        let pk = sk.verifying_key().to_bytes();

        let bundle = build_valid_test_bundle();
        let signed = sign_bundle_bytes(&sk, &bundle).expect("sign valid bundle");
        assert_eq!(signed.len(), bundle.len() + SIG_TRAILER_SIZE);

        let verified_pk = verify_bundle_bytes(&pk, &signed).expect("verify signed bundle");
        assert_eq!(verified_pk, pk);

        // Tamper 1 bit in payload -> rejected!
        let mut tampered_payload = signed.clone();
        tampered_payload[BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE] ^= 0x01;
        assert!(verify_bundle_bytes(&pk, &tampered_payload).is_err());

        // Tamper 1 bit in signature -> rejected!
        let mut tampered_sig = signed.clone();
        let last = tampered_sig.len() - 1;
        tampered_sig[last] ^= 0x01;
        assert!(verify_bundle_bytes(&pk, &tampered_sig).is_err());

        // Wrong expected public key -> rejected!
        let wrong_pk = SigningKey::from_bytes([0x99; 32]).verifying_key().to_bytes();
        assert!(verify_bundle_bytes(&wrong_pk, &signed).is_err());

        // Truncated trailer -> rejected!
        assert!(verify_bundle_bytes(&pk, &signed[..signed.len() - 1]).is_err());

        // Double-signing already-signed bundle -> rejected!
        assert!(sign_bundle_bytes(&sk, &signed).is_err());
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
        let tmp_dir = std::env::temp_dir().join(format!(
            "halos-sign-test-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&tmp_dir);
        let trunc_path = tmp_dir.join("trunc.key");
        // 31 ASCII hex chars + '\n' == 32 bytes total; MUST be rejected as non-64-hex!
        fs::write(&trunc_path, format!("{}\n", "a".repeat(31))).unwrap();
        assert!(read_key_32(&trunc_path, "secret key").is_err());

        let sec_path = tmp_dir.join("release.sec");
        let pub_path = tmp_dir.join("release.pub");
        run(Command::Keygen {
            seed_hex: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60".to_owned(),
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

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
