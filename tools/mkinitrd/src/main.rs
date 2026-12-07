//! Zero-dependency host packager for HALOS v0.6.0 PVH initrd `HALOS_BUNDLE` archives.
//!
//! Usage:
//! ```text
//! mkinitrd --out <bundle.img> \
//!   [--stamp-halos-osabi] \
//!   --elf <name>=<path> [--elf <name2>=<path2> ...] \
//!   [--unit <name>=<path> ...] \
//!   [--manifest-from <elf-name> <manifest-name> ...]
//! ```
//!
//! Validates every ELF64 image on the build host via `halos-berth`, optionally
//! stamps `EI_OSABI = HALOS_ELF_OSABI` when `--stamp-halos-osabi` is specified
//! or when `.note.halos` is present with `EI_OSABI == 0`, pre-encodes any
//! requested `BootManifest` (`ManifestBuf` via `WireCodec`), and writes a
//! deterministic BLAKE3-measured `HALOS_BUNDLE` image.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use halos_abi::privileged::{ManifestBuf, ProgramAbi, RuntimeSubstrate};
use halos_abi::{
    BUNDLE_ENTRY_SIZE, BUNDLE_HASH_DOMAIN, BUNDLE_HEADER_SIZE, BUNDLE_MAGIC, BUNDLE_VERSION,
    BundleEntry, BundleHeader, BundleKind, BundleView, ELFOSABI_SYSV, Epoch, HALOS_ELF_OSABI,
    MAX_BUNDLE_ENTRIES, ProcessId, WireCodec, WireWriter, encode_name, write_entry, write_header,
};
use halos_berth::parse_elf64_into;
use halos_hash::Hasher;
use halos_rune_vm::Unit;

/// Maximum wire-encoded byte size of one `ManifestBuf` (28 segments + 256 relocs + header).
const MAX_MANIFEST_WIRE_BYTES: usize = 8192;

struct CliArgs {
    out_path: PathBuf,
    stamp_halos_osabi: bool,
    elfs: Vec<(String, PathBuf)>,
    raws: Vec<(String, PathBuf)>,
    units: Vec<(String, PathBuf)>,
    manifests: Vec<(String, String)>,
}

struct PreparedEntry {
    name: String,
    kind: BundleKind,
    data: Vec<u8>,
    blake3: [u8; 32],
}

fn usage() -> &'static str {
    "Usage: mkinitrd --out <bundle.img> [--stamp-halos-osabi] \
     --elf <name>=<path> [--elf ...] [--raw <name>=<path> ...] \
     [--unit <name>=<path> ...] [--manifest-from <elf-name> <manifest-name> ...]"
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliArgs, String> {
    let mut iter = args.into_iter();
    let _prog = iter.next();

    let mut out_path: Option<PathBuf> = None;
    let mut stamp_halos_osabi = false;
    let mut elfs = Vec::new();
    let mut raws = Vec::new();
    let mut units = Vec::new();
    let mut manifests = Vec::new();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--out" | "-o" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing path after {arg}\n{}", usage()))?;
                out_path = Some(PathBuf::from(val));
            }
            "--stamp-halos-osabi" => {
                stamp_halos_osabi = true;
            }
            "--elf" => {
                let spec = iter
                    .next()
                    .ok_or_else(|| format!("missing <name>=<path> after --elf\n{}", usage()))?;
                let (name, path) = spec.split_once('=').ok_or_else(|| {
                    format!("invalid --elf specification '{spec}' (expected <name>=<path>)")
                })?;
                if name.is_empty() || path.is_empty() {
                    return Err(format!("empty name or path in --elf '{spec}'"));
                }
                elfs.push((name.to_owned(), PathBuf::from(path)));
            }
            "--raw" => {
                let spec = iter
                    .next()
                    .ok_or_else(|| format!("missing <name>=<path> after --raw\n{}", usage()))?;
                let (name, path) = spec.split_once('=').ok_or_else(|| {
                    format!("invalid --raw specification '{spec}' (expected <name>=<path>)")
                })?;
                if name.is_empty() || path.is_empty() {
                    return Err(format!("empty name or path in --raw '{spec}'"));
                }
                raws.push((name.to_owned(), PathBuf::from(path)));
            }
            "--unit" => {
                let spec = iter
                    .next()
                    .ok_or_else(|| format!("missing <name>=<path> after --unit\n{}", usage()))?;
                let (name, path) = spec.split_once('=').ok_or_else(|| {
                    format!("invalid --unit specification '{spec}' (expected <name>=<path>)")
                })?;
                if name.is_empty() || path.is_empty() {
                    return Err(format!("empty name or path in --unit '{spec}'"));
                }
                units.push((name.to_owned(), PathBuf::from(path)));
            }
            "--manifest-from" => {
                let elf_name = iter.next().ok_or_else(|| {
                    format!("missing <elf-name> after --manifest-from\n{}", usage())
                })?;
                let manifest_name = iter.next().ok_or_else(|| {
                    format!("missing <manifest-name> after --manifest-from {elf_name}\n{}", usage())
                })?;
                manifests.push((elf_name, manifest_name));
            }
            "--help" | "-h" => {
                return Err(usage().to_owned());
            }
            other => {
                return Err(format!("unknown argument '{other}'\n{}", usage()));
            }
        }
    }

    let out_path = out_path.ok_or_else(|| format!("missing required --out\n{}", usage()))?;
    if elfs.is_empty() && raws.is_empty() && units.is_empty() {
        return Err(format!(
            "at least one --elf, --raw, or --unit entry is required\n{}",
            usage()
        ));
    }
    Ok(CliArgs {
        out_path,
        stamp_halos_osabi,
        elfs,
        raws,
        units,
        manifests,
    })
}

/// Validate ELF64 bytes with `halos-berth` and optionally stamp `EI_OSABI = HALOS_ELF_OSABI`.
///
/// Stamping occurs ONLY if `force_stamp` is true OR if `EI_OSABI == ELFOSABI_SYSV (0)`
/// and the ELF carries a valid `.note.halos` ABI note (which Berth enforces when
/// `EI_OSABI == HALOS_ELF_OSABI`).
fn process_and_validate_elf(
    name: &str,
    mut bytes: Vec<u8>,
    force_stamp: bool,
) -> Result<(Vec<u8>, ManifestBuf), String> {
    if bytes.len() < 64 {
        return Err(format!("ELF '{name}' is too small ({} bytes)", bytes.len()));
    }

    let template_pid = ProcessId::new(1).expect("1 is non-zero");
    let mut manifest =
        ManifestBuf::new(template_pid, Epoch::INITIAL, ProgramAbi::systemv_amd64(1), 0);

    if force_stamp {
        bytes[7] = HALOS_ELF_OSABI;
        parse_elf64_into(template_pid, Epoch::INITIAL, &bytes, &mut manifest)
            .map_err(|e| format!("Berth rejected stamped ELF '{name}': {e:?}"))?;
        return Ok((bytes, manifest));
    }

    parse_elf64_into(template_pid, Epoch::INITIAL, &bytes, &mut manifest)
        .map_err(|e| format!("Berth rejected ELF '{name}': {e:?}"))?;
    if bytes[7] == ELFOSABI_SYSV && manifest.abi.substrate != RuntimeSubstrate::SystemVAmd64 {
        bytes[7] = HALOS_ELF_OSABI;
    }
    Ok((bytes, manifest))
}

fn validate_rune_unit(name: &str, bytes: &[u8]) -> Result<(), String> {
    Unit::parse(bytes)
        .map(|_| ())
        .map_err(|e| format!("invalid HRNEUNIT '{name}': {e:?}"))
}

fn encode_manifest_wire(manifest: &ManifestBuf) -> Result<Vec<u8>, String> {
    let mut wire = vec![0u8; MAX_MANIFEST_WIRE_BYTES];
    let mut writer = WireWriter::new(&mut wire);
    manifest
        .encode(&mut writer)
        .map_err(|e| format!("ManifestBuf wire encoding failed: {e:?}"))?;
    let used = writer.pos();
    wire.truncate(used);
    Ok(wire)
}

fn assemble_bundle(entries: &[PreparedEntry]) -> Result<Vec<u8>, String> {
    if entries.len() > MAX_BUNDLE_ENTRIES {
        return Err(format!(
            "entry count {} exceeds MAX_BUNDLE_ENTRIES ({MAX_BUNDLE_ENTRIES})",
            entries.len()
        ));
    }

    let table_end = BUNDLE_HEADER_SIZE + entries.len() * BUNDLE_ENTRY_SIZE;
    let mut offsets = Vec::with_capacity(entries.len());
    let mut cursor = table_end as u64;
    for entry in entries {
        offsets.push(cursor);
        cursor = cursor
            .checked_add(entry.data.len() as u64)
            .ok_or_else(|| "bundle size overflow".to_owned())?;
    }
    let total_size =
        usize::try_from(cursor).map_err(|_| "bundle size exceeds usize".to_owned())?;

    let mut out = vec![0u8; total_size];

    // Write header with placeholder digest first so header prefix [0..24] is populated.
    let mut header = BundleHeader {
        magic: BUNDLE_MAGIC,
        version: BUNDLE_VERSION,
        entry_count: entries.len() as u32,
        total_size: total_size as u64,
        bundle_blake3: [0u8; 32],
    };
    write_header(&mut out[0..BUNDLE_HEADER_SIZE], &header)
        .map_err(|e| format!("write_header failed: {e:?}"))?;

    for (idx, (entry, &offset)) in entries.iter().zip(offsets.iter()).enumerate() {
        let name = encode_name(&entry.name)
            .map_err(|e| format!("invalid bundle entry name '{}': {e:?}", entry.name))?;
        let desc = BundleEntry {
            name,
            kind: entry.kind,
            offset,
            len: entry.data.len() as u64,
            entry_blake3: entry.blake3,
        };
        let desc_off = BUNDLE_HEADER_SIZE + idx * BUNDLE_ENTRY_SIZE;
        write_entry(&mut out[desc_off..desc_off + BUNDLE_ENTRY_SIZE], &desc)
            .map_err(|e| format!("write_entry failed for '{}': {e:?}", entry.name))?;

        let data_start = offset as usize;
        let data_end = data_start + entry.data.len();
        out[data_start..data_end].copy_from_slice(&entry.data);
    }

    // Compute canonical domain-separated whole-bundle BLAKE3 over [0..24] || [56..total_size].
    let mut hasher = Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
    hasher.update(&out[0..24]);
    hasher.update(&out[BUNDLE_HEADER_SIZE..]);
    header.bundle_blake3 = hasher.finalize();

    write_header(&mut out[0..BUNDLE_HEADER_SIZE], &header)
        .map_err(|e| format!("final write_header failed: {e:?}"))?;

    // Self-verify assembled archive structure before writing to disk.
    let view = BundleView::parse(&out)
        .map_err(|e| format!("internal error: assembled bundle failed parse: {e:?}"))?;
    if view.entries().len() != entries.len() {
        return Err("internal error: entry count mismatch after parse".to_owned());
    }

    Ok(out)
}

fn run(cli: CliArgs) -> Result<(), String> {
    let mut prepared: Vec<PreparedEntry> = Vec::new();
    let mut parsed_manifests: Vec<(String, ManifestBuf)> = Vec::new();

    for (name, path) in &cli.elfs {
        let raw = fs::read(path)
            .map_err(|e| format!("failed to read ELF '{}' from '{}': {e}", name, path.display()))?;
        let (validated, manifest) = process_and_validate_elf(name, raw, cli.stamp_halos_osabi)?;
        let digest = halos_hash::hash(&validated);
        prepared.push(PreparedEntry {
            name: name.clone(),
            kind: BundleKind::ElfImage,
            data: validated,
            blake3: digest,
        });
        parsed_manifests.push((name.clone(), manifest));
    }

    for (name, path) in &cli.raws {
        let raw = fs::read(path)
            .map_err(|e| format!("failed to read raw '{}' from '{}': {e}", name, path.display()))?;
        let digest = halos_hash::hash(&raw);
        prepared.push(PreparedEntry {
            name: name.clone(),
            kind: BundleKind::ElfImage,
            data: raw,
            blake3: digest,
        });
    }

    for (name, path) in &cli.units {
        let raw = fs::read(path).map_err(|e| {
            format!("failed to read Rune unit '{}' from '{}': {e}", name, path.display())
        })?;
        validate_rune_unit(name, &raw)?;
        let digest = halos_hash::hash(&raw);
        prepared.push(PreparedEntry {
            name: name.clone(),
            kind: BundleKind::RuneUnit,
            data: raw,
            blake3: digest,
        });
    }

    for (elf_name, manifest_name) in &cli.manifests {
        let (_, manifest) = parsed_manifests
            .iter()
            .find(|(n, _)| n == elf_name)
            .ok_or_else(|| {
                format!(
                    "--manifest-from references unknown ELF '{elf_name}' (declare --elf {elf_name}=<path> first)"
                )
            })?;
        let wire = encode_manifest_wire(manifest)?;
        let digest = halos_hash::hash(&wire);
        prepared.push(PreparedEntry {
            name: manifest_name.clone(),
            kind: BundleKind::BootManifest,
            data: wire,
            blake3: digest,
        });
    }

    let bundle_bytes = assemble_bundle(&prepared)?;
    if let Some(parent) = cli.out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create parent directory '{}': {e}", parent.display()))?;
    }
    fs::write(&cli.out_path, &bundle_bytes)
        .map_err(|e| format!("failed to write '{}': {e}", cli.out_path.display()))?;

    println!(
        "mkinitrd: wrote {} ({} bytes, {} entries)",
        cli.out_path.display(),
        bundle_bytes.len(),
        prepared.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    match parse_args(env::args()).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("mkinitrd: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halos_abi::{
        CSpaceSlotSpec, ExecFlavour, HALOS_ABI_DESC_V2_SIZE, HALOS_NOTE_NAME,
        HALOS_NOTE_TYPE_ABI_V2, HALOS_NOTE_TYPE_CSPACE_SCHEMA, HalosAbiDescV2, RuntimeSubstrate,
    };

    fn make_minimal_native_elf(osabi: u8) -> Vec<u8> {
        // 64B Ehdr + 2 * 56B Phdrs (PT_LOAD RX + PT_NOTE) + padding to 4096 + 32B code + 88B notes
        // Notes = 64B HalosAbiNoteV2 (20B hdr + 44B desc) + 24B CSpaceSchemaNote<1> (20B hdr + 4B spec)
        let mut img = vec![0u8; 4096 + 32 + 88];
        img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        img[4] = 2; // ELFCLASS64
        img[5] = 1; // ELFDATA2LSB
        img[6] = 1; // EV_CURRENT
        img[7] = osabi;
        img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        img[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        img[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // e_entry
        img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        // PHDR 0: PT_LOAD RX at offset 4096, vaddr 0x0040_0000, size 32
        let p0 = 64;
        img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        img[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        img[p0 + 8..p0 + 16].copy_from_slice(&4096u64.to_le_bytes()); // p_offset
        img[p0 + 16..p0 + 24].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // p_vaddr
        img[p0 + 32..p0 + 40].copy_from_slice(&32u64.to_le_bytes()); // p_filesz
        img[p0 + 40..p0 + 48].copy_from_slice(&32u64.to_le_bytes()); // p_memsz
        img[p0 + 48..p0 + 56].copy_from_slice(&4096u64.to_le_bytes()); // p_align

        // PHDR 1: PT_NOTE at offset 4096 + 32, size 88
        let p1 = 64 + 56;
        img[p1..p1 + 4].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
        img[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        img[p1 + 8..p1 + 16].copy_from_slice(&(4096u64 + 32).to_le_bytes()); // p_offset
        img[p1 + 32..p1 + 40].copy_from_slice(&88u64.to_le_bytes()); // p_filesz
        img[p1 + 40..p1 + 48].copy_from_slice(&88u64.to_le_bytes()); // p_memsz
        img[p1 + 48..p1 + 56].copy_from_slice(&4u64.to_le_bytes()); // p_align

        // Code: ud2
        img[4096..4098].copy_from_slice(&[0x0F, 0x0B]);

        // .note.halos v2 record 1: HALOS_NOTE_TYPE_ABI_V2 (64 bytes)
        let n = 4096 + 32;
        let desc = HalosAbiDescV2::from_program_abi(ProgramAbi {
            substrate: RuntimeSubstrate::HalosNative,
            flavour: ExecFlavour::Stackless {
                frame_bytes: 64,
                initial_state: 0,
                schema_hash: [0x5A; 32],
            },
        });
        img[n..n + 4].copy_from_slice(&(HALOS_NOTE_NAME.len() as u32).to_le_bytes());
        img[n + 4..n + 8].copy_from_slice(&(HALOS_ABI_DESC_V2_SIZE as u32).to_le_bytes());
        img[n + 8..n + 12].copy_from_slice(&HALOS_NOTE_TYPE_ABI_V2.to_le_bytes());
        img[n + 12..n + 18].copy_from_slice(HALOS_NOTE_NAME);
        img[n + 20] = desc.substrate;
        img[n + 21] = desc.flavour;
        img[n + 22..n + 24].copy_from_slice(&desc.flags.to_le_bytes());
        img[n + 24..n + 28].copy_from_slice(&desc.size_param.to_le_bytes());
        img[n + 28..n + 32].copy_from_slice(&desc.initial_state.to_le_bytes());
        img[n + 32..n + 64].copy_from_slice(&desc.schema_hash);

        // .note.halos v2 record 2: HALOS_NOTE_TYPE_CSPACE_SCHEMA (24 bytes)
        let c = n + 64;
        let spec = CSpaceSlotSpec::SELF_HEAP;
        img[c..c + 4].copy_from_slice(&(HALOS_NOTE_NAME.len() as u32).to_le_bytes());
        img[c + 4..c + 8].copy_from_slice(&4u32.to_le_bytes());
        img[c + 8..c + 12].copy_from_slice(&HALOS_NOTE_TYPE_CSPACE_SCHEMA.to_le_bytes());
        img[c + 12..c + 18].copy_from_slice(HALOS_NOTE_NAME);
        img[c + 20] = spec.slot;
        img[c + 21] = spec.expected_kind as u8;
        img[c + 22] = spec.rights_mask;
        img[c + 23] = spec.flags;
        img
    }

    #[test]
    fn mkinitrd_stamps_osabi_validates_and_assembles_verified_bundle() {
        let raw = make_minimal_native_elf(ELFOSABI_SYSV);
        let (stamped, manifest) = process_and_validate_elf("sentinel-core", raw, false)
            .expect("ELF with .note.halos auto-stamps HALOS_ELF_OSABI");
        assert_eq!(stamped[7], HALOS_ELF_OSABI);
        assert_eq!(manifest.entry_point, 0x0040_0000);
        assert_eq!(manifest.segment_count, 1);

        let wire = encode_manifest_wire(&manifest).expect("manifest wire encode");
        let entries = vec![
            PreparedEntry {
                name: "sentinel-core".to_owned(),
                kind: BundleKind::ElfImage,
                blake3: halos_hash::hash(&stamped),
                data: stamped,
            },
            PreparedEntry {
                name: "sentinel-core.manifest".to_owned(),
                kind: BundleKind::BootManifest,
                blake3: halos_hash::hash(&wire),
                data: wire,
            },
        ];
        let bundle = assemble_bundle(&entries).expect("assemble bundle");
        let view = BundleView::parse(&bundle).expect("parse assembled bundle");
        assert_eq!(view.entries().len(), 2);

        let mut h = Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(view.header_prefix_bytes());
        h.update(view.body_bytes());
        assert_eq!(h.finalize(), view.header().bundle_blake3);

        let (m_entry, m_bytes) = view.find("sentinel-core.manifest").unwrap();
        assert_eq!(m_entry.kind, BundleKind::BootManifest);
        let decoded = ManifestBuf::decode_exact(m_bytes).expect("decode BootManifest");
        assert_eq!(decoded, manifest);
    }

    #[test]
    fn mkinitrd_validates_and_packs_rune_unit() {
        use halos_rune_vm::{Opcode, UnitBuilder, UnitKind};

        let mut builder = UnitBuilder::new(UnitKind::Stackful);
        let c0 = builder.add_const(42).unwrap();
        builder.emit(Opcode::PushConst(c0)).unwrap();
        builder.emit(Opcode::Halt).unwrap();
        let mut unit_bytes = vec![0u8; builder.encoded_len()];
        let len = builder.encode(&mut unit_bytes).unwrap();
        unit_bytes.truncate(len);

        validate_rune_unit("worker.unit", &unit_bytes).expect("valid HRNEUNIT must pass");

        // Corrupted unit must be rejected at bundle build time.
        let mut corrupt = unit_bytes.clone();
        corrupt[len - 1] ^= 0xFF;
        assert!(validate_rune_unit("corrupt.unit", &corrupt).is_err());

        let entries = vec![PreparedEntry {
            name: "worker.unit".to_owned(),
            kind: BundleKind::RuneUnit,
            blake3: halos_hash::hash(&unit_bytes),
            data: unit_bytes.clone(),
        }];
        let bundle = assemble_bundle(&entries).expect("assemble RuneUnit bundle");
        let view = BundleView::parse(&bundle).expect("parse RuneUnit bundle");
        let (u_entry, u_bytes) = view.find("worker.unit").expect("find worker.unit");
        assert_eq!(u_entry.kind, BundleKind::RuneUnit);
        assert_eq!(u_bytes, unit_bytes.as_slice());
        assert!(Unit::parse(u_bytes).is_ok());
    }

    #[test]
    fn mkinitrd_accepts_sysv_elf_without_note_halos_and_preserves_osabi() {
        // Minimal valid ELF64 ET_EXEC with EI_OSABI = ELFOSABI_SYSV (0),
        // 1 PT_LOAD RX segment, and NO `.note.halos` section.
        let phdr_off = 64u64;
        let code_off = 0x1000u64;
        let mut img = vec![0u8; 0x2000];
        img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        img[4] = 2; // ELFCLASS64
        img[5] = 1; // ELFDATA2LSB
        img[6] = 1; // EV_CURRENT
        img[7] = ELFOSABI_SYSV;
        img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // e_entry
        img[32..40].copy_from_slice(&phdr_off.to_le_bytes());
        img[52..54].copy_from_slice(&64u16.to_le_bytes());
        img[54..56].copy_from_slice(&56u16.to_le_bytes());
        img[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1

        let p0 = phdr_off as usize;
        img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        img[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        img[p0 + 8..p0 + 16].copy_from_slice(&code_off.to_le_bytes());
        img[p0 + 16..p0 + 24].copy_from_slice(&0x0040_0000u64.to_le_bytes());
        img[p0 + 32..p0 + 40].copy_from_slice(&0x100u64.to_le_bytes());
        img[p0 + 40..p0 + 48].copy_from_slice(&0x100u64.to_le_bytes());
        img[p0 + 48..p0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        let (out_bytes, manifest) = process_and_validate_elf("foreign-sysv", img, false)
            .expect("valid ELFOSABI_SYSV binary without .note.halos must succeed");
        assert_eq!(out_bytes[7], ELFOSABI_SYSV);
        assert_eq!(manifest.abi.substrate, RuntimeSubstrate::SystemVAmd64);
        assert_eq!(manifest.cspace_slot_count, 0);
    }
}
