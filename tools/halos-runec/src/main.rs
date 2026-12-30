//! CLI driver for `halos-runec`: compiles a `.rn` source file ahead-of-time
//! into a canonical 96-byte domain-separated BLAKE3-verified `HRNEUNIT` v2 binary.
//!
//! Usage: `halos-runec --in <file.rn> --out <file.unit>`

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use halos_hash::OUT_LEN;
use halos_runec::compile_source;

fn format_hex(bytes: &[u8; OUT_LEN]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(OUT_LEN * 2);
    for b in bytes {
        let _wrote = write!(&mut s, "{b:02x}");
    }
    s
}

fn usage() {
    eprintln!("Usage: halos-runec --in <file.rn> --out <file.unit>");
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--in" => {
                input = args.next().map(PathBuf::from);
            }
            "--out" => {
                output = args.next().map(PathBuf::from);
            }
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("halos-runec: unknown argument `{other}`");
                usage();
                return ExitCode::FAILURE;
            }
        }
    }

    let (Some(in_path), Some(out_path)) = (input, output) else {
        eprintln!("halos-runec: missing required `--in` and `--out` arguments");
        usage();
        return ExitCode::FAILURE;
    };

    let src = match fs::read_to_string(&in_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("halos-runec: failed to read `{}`: {e}", in_path.display());
            return ExitCode::FAILURE;
        }
    };

    let compiled = match compile_source(&src) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("halos-runec: {}: {e}", in_path.display());
            return ExitCode::FAILURE;
        }
    };

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = fs::create_dir_all(parent)
    {
        eprintln!(
            "halos-runec: failed to create output directory `{}`: {e}",
            parent.display()
        );
        return ExitCode::FAILURE;
    }

    if let Err(e) = fs::write(&out_path, &compiled.bytes) {
        eprintln!("halos-runec: failed to write `{}`: {e}", out_path.display());
        return ExitCode::FAILURE;
    }

    println!(
        "halos-runec: compiled {} -> {} ({:?}, {} bytes, frame={}B/{} slots, globals={}, cspace={}, blake3={})",
        in_path.display(),
        out_path.display(),
        compiled.kind,
        compiled.bytes.len(),
        compiled.frame_bytes,
        compiled.frame_slots,
        compiled.global_slots,
        compiled.cspace_slot_count,
        format_hex(&compiled.blake3),
    );
    ExitCode::SUCCESS
}
