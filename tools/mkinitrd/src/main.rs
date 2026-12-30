//! Zero-dependency host packager for HALOS v0.6.0 PVH initrd `HALOS_BUNDLE` v2
//! archives & declarative `SystemBootManifest` (`*b"HTOPOMAN"`) TOML compiler.
//!
//! Usage:
//! ```text
//! mkinitrd --out <bundle.img> \
//!   [--stamp-halos-osabi] \
//!   [--topology <topology.toml>] \
//!   --elf <name>=<path> [--elf <name2>=<path2> ...] \
//!   [--unit <name>=<path> ...] \
//!   [--manifest-from <elf-name> <manifest-name> ...]
//! ```
//!
//! Validates every ELF64 image on the build host via `halos-berth`, optionally
//! stamps `EI_OSABI = HALOS_ELF_OSABI`, validates every `HRNEUNIT` v2 bytecode
//! unit via `halos-rune-vm`, compiles `--topology <path.toml>` into
//! `"system.topology"` (`BundleKind::SystemTopology = 4`) with `.note.halos`
//! `CSpaceLayout` (`0x4841_0003`) cross-checking, and writes a deterministic
//! BLAKE3-measured `HALOS_BUNDLE` v2 image.

#![forbid(unsafe_code)]

mod toml_parser;
mod topology_compiler;

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use halos_abi::privileged::{ManifestBuf, ProgramAbi, RuntimeSubstrate};
use halos_abi::{
    BUNDLE_ENTRY_SIZE, BUNDLE_HASH_DOMAIN, BUNDLE_HEADER_SIZE, BUNDLE_MAGIC, BUNDLE_VERSION,
    BundleEntry, BundleHeader, BundleKind, BundleView, ELFOSABI_SYSV, Epoch, HALOS_ELF_OSABI,
    MAX_BUNDLE_ENTRIES, ProcessId, SYSTEM_TOPOLOGY_ENTRY_NAME, WireCodec, WireWriter, encode_name,
    write_entry, write_header,
};
use halos_berth::parse_elf64_into;
use halos_hash::Hasher;
use halos_rune_vm::Unit;

use crate::topology_compiler::compile_topology_toml;

/// Maximum wire-encoded byte size of one `ManifestBuf` (28 segments + 256 relocs + header).
const MAX_MANIFEST_WIRE_BYTES: usize = 8192;

struct CliArgs {
    out_path: PathBuf,
    stamp_halos_osabi: bool,
    topology_path: Option<PathBuf>,
    elfs: Vec<(String, PathBuf)>,
    raws: Vec<(String, PathBuf)>,
    units: Vec<(String, PathBuf)>,
    manifests: Vec<(String, String)>,
}

pub(crate) struct PreparedEntry {
    pub name: String,
    pub kind: BundleKind,
    pub data: Vec<u8>,
    pub blake3: [u8; 32],
}

fn usage() -> &'static str {
    "Usage: mkinitrd --out <bundle.img> [--stamp-halos-osabi] \
     [--topology <topology.toml>] \
     --elf <name>=<path> [--elf ...] [--raw <name>=<path> ...] \
     [--unit <name>=<path> ...] [--manifest-from <elf-name> <manifest-name> ...]"
}

fn parse_name_path_arg<I: Iterator<Item = String>>(
    iter: &mut I,
    flag: &str,
) -> Result<(String, PathBuf), String> {
    let spec = iter
        .next()
        .ok_or_else(|| format!("missing <name>=<path> after {flag}\n{}", usage()))?;
    let (name, path) = spec.split_once('=').ok_or_else(|| {
        format!("invalid {flag} specification '{spec}' (expected <name>=<path>)")
    })?;
    if name.is_empty() || path.is_empty() {
        return Err(format!("empty name or path in {flag} '{spec}'"));
    }
    Ok((name.to_owned(), PathBuf::from(path)))
}

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliArgs, String> {
    let mut iter = args.into_iter();
    let _prog = iter.next();

    let mut out_path: Option<PathBuf> = None;
    let mut stamp_halos_osabi = false;
    let mut topology_path: Option<PathBuf> = None;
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
            "--topology" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing path after {arg}\n{}", usage()))?;
                if topology_path.is_some() {
                    return Err("--topology may only be specified once".to_owned());
                }
                topology_path = Some(PathBuf::from(val));
            }
            "--elf" => elfs.push(parse_name_path_arg(&mut iter, "--elf")?),
            "--raw" => raws.push(parse_name_path_arg(&mut iter, "--raw")?),
            "--unit" => units.push(parse_name_path_arg(&mut iter, "--unit")?),
            "--manifest-from" => {
                let elf_name = iter.next().ok_or_else(|| {
                    format!("missing <elf-name> after --manifest-from\n{}", usage())
                })?;
                let manifest_name = iter.next().ok_or_else(|| {
                    format!(
                        "missing <manifest-name> after --manifest-from {elf_name}\n{}",
                        usage()
                    )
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
        topology_path,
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
    const TEMPLATE_PID: ProcessId = match ProcessId::new(1) {
        Some(p) => p,
        None => unreachable!(),
    };
    if bytes.len() < 64 {
        return Err(format!("ELF '{name}' is too small ({} bytes)", bytes.len()));
    }

    let template_pid = TEMPLATE_PID;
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

fn assemble_bundle(entries: &[PreparedEntry], require_bootable_v2: bool) -> Result<Vec<u8>, String> {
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
    let entry_count =
        u32::try_from(entries.len()).map_err(|_| "entry count exceeds u32".to_owned())?;
    let mut header = BundleHeader {
        magic: BUNDLE_MAGIC,
        version: BUNDLE_VERSION,
        entry_count,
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

        let data_start =
            usize::try_from(offset).map_err(|_| "entry offset exceeds usize".to_owned())?;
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
    if require_bootable_v2 {
        view.validate_bootable_v2()
            .map_err(|e| format!("HALOS_BUNDLE v2 bootable validation failed: {e:?}"))?;
    }

    Ok(out)
}

type LoadedInputs = (Vec<PreparedEntry>, Vec<(String, ManifestBuf)>);

fn load_cli_inputs(cli: &CliArgs) -> Result<LoadedInputs, String> {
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
            format!(
                "failed to read Rune unit '{}' from '{}': {e}",
                name,
                path.display()
            )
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

    Ok((prepared, parsed_manifests))
}

fn run(cli: &CliArgs) -> Result<(), String> {
    let (mut prepared, parsed_manifests) = load_cli_inputs(cli)?;

    let has_topology = if let Some(topo_path) = &cli.topology_path {
        let toml_src = fs::read_to_string(topo_path).map_err(|e| {
            format!(
                "failed to read topology manifest '{}': {e}",
                topo_path.display()
            )
        })?;
        // Compile against final 1-based entry order; `"system.topology"` is appended last
        // so all resolved `ModuleId(idx + 1)` values remain exact.
        let (_manifest, topo_wire) =
            compile_topology_toml(&toml_src, &prepared, &parsed_manifests)?;
        let digest = halos_hash::hash(&topo_wire);
        prepared.push(PreparedEntry {
            name: SYSTEM_TOPOLOGY_ENTRY_NAME.to_owned(),
            kind: BundleKind::SystemTopology,
            data: topo_wire,
            blake3: digest,
        });
        true
    } else {
        false
    };

    let bundle_bytes = assemble_bundle(&prepared, has_topology)?;
    if let Some(parent) = cli.out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create parent directory '{}': {e}",
                parent.display()
            )
        })?;
    }
    fs::write(&cli.out_path, &bundle_bytes)
        .map_err(|e| format!("failed to write '{}': {e}", cli.out_path.display()))?;

    println!(
        "mkinitrd: wrote {} ({} bytes, {} entries, HALOS_BUNDLE v{})",
        cli.out_path.display(),
        bundle_bytes.len(),
        prepared.len(),
        BUNDLE_VERSION
    );
    Ok(())
}

fn main() -> ExitCode {
    match parse_args(env::args()).and_then(|cli| run(&cli)) {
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
        CSpaceSlotSpec, CapClass, ExecFlavour, ExpectedCapKind, GroupId, HALOS_ABI_DESC_V2_SIZE,
        HALOS_NOTE_NAME, HALOS_NOTE_TYPE_ABI_V2, HALOS_NOTE_TYPE_CSPACE_SCHEMA, HalosAbiDescV2,
        IoClass, ModuleId, RuntimeSubstrate, SLOT_FLAG_LEASE_TARGET, SLOT_FLAG_OPTIONAL,
        SystemBootManifest, TraceClass,
    };
    use halos_rune_vm::{Opcode, UnitBuilder, UnitKind};

    fn make_elf_with_cspace(
        osabi: u8,
        abi: ProgramAbi,
        specs: &[CSpaceSlotSpec],
    ) -> Vec<u8> {
        let cspace_desc_len = specs.len() * 4;
        let cspace_note_len = 20 + cspace_desc_len;
        let total_notes_len = 64 + cspace_note_len;

        let mut img = vec![0u8; 4096 + 32 + total_notes_len];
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
        img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
        img[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes());
        img[p0 + 8..p0 + 16].copy_from_slice(&4096u64.to_le_bytes());
        img[p0 + 16..p0 + 24].copy_from_slice(&0x0040_0000u64.to_le_bytes());
        img[p0 + 32..p0 + 40].copy_from_slice(&32u64.to_le_bytes());
        img[p0 + 40..p0 + 48].copy_from_slice(&32u64.to_le_bytes());
        img[p0 + 48..p0 + 56].copy_from_slice(&4096u64.to_le_bytes());

        // PHDR 1: PT_NOTE
        let p1 = 64 + 56;
        img[p1..p1 + 4].copy_from_slice(&4u32.to_le_bytes());
        img[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes());
        img[p1 + 8..p1 + 16].copy_from_slice(&(4096u64 + 32).to_le_bytes());
        img[p1 + 32..p1 + 40].copy_from_slice(&(total_notes_len as u64).to_le_bytes());
        img[p1 + 40..p1 + 48].copy_from_slice(&(total_notes_len as u64).to_le_bytes());
        img[p1 + 48..p1 + 56].copy_from_slice(&4u64.to_le_bytes());

        img[4096..4098].copy_from_slice(&[0x0F, 0x0B]);

        let n = 4096 + 32;
        let desc = HalosAbiDescV2::from_program_abi(abi);
        let note_name_len = u32::try_from(HALOS_NOTE_NAME.len()).unwrap();
        let abi_desc_len = u32::try_from(HALOS_ABI_DESC_V2_SIZE).unwrap();
        img[n..n + 4].copy_from_slice(&note_name_len.to_le_bytes());
        img[n + 4..n + 8].copy_from_slice(&abi_desc_len.to_le_bytes());
        img[n + 8..n + 12].copy_from_slice(&HALOS_NOTE_TYPE_ABI_V2.to_le_bytes());
        img[n + 12..n + 18].copy_from_slice(HALOS_NOTE_NAME);
        img[n + 20] = desc.substrate;
        img[n + 21] = desc.flavour;
        img[n + 22..n + 24].copy_from_slice(&desc.flags.to_le_bytes());
        img[n + 24..n + 28].copy_from_slice(&desc.size_param.to_le_bytes());
        img[n + 28..n + 32].copy_from_slice(&desc.initial_state.to_le_bytes());
        img[n + 32..n + 64].copy_from_slice(&desc.schema_hash);

        let c = n + 64;
        let cspace_len_u32 = u32::try_from(cspace_desc_len).unwrap();
        img[c..c + 4].copy_from_slice(&note_name_len.to_le_bytes());
        img[c + 4..c + 8].copy_from_slice(&cspace_len_u32.to_le_bytes());
        img[c + 8..c + 12].copy_from_slice(&HALOS_NOTE_TYPE_CSPACE_SCHEMA.to_le_bytes());
        img[c + 12..c + 18].copy_from_slice(HALOS_NOTE_NAME);
        for (i, spec) in specs.iter().enumerate() {
            let off = c + 20 + i * 4;
            img[off] = spec.slot;
            img[off + 1] = spec.expected_kind as u8;
            img[off + 2] = spec.rights_mask;
            img[off + 3] = spec.flags;
        }
        img
    }

    fn stackful_abi(substrate: RuntimeSubstrate) -> ProgramAbi {
        ProgramAbi {
            substrate,
            flavour: ExecFlavour::Stackful { stack_pages: 16 },
        }
    }

    fn stackless_abi(substrate: RuntimeSubstrate) -> ProgramAbi {
        ProgramAbi {
            substrate,
            flavour: ExecFlavour::Stackless {
                frame_bytes: 64,
                initial_state: 0,
                schema_hash: [0x5A; 32],
            },
        }
    }

    fn make_minimal_native_elf(osabi: u8) -> Vec<u8> {
        make_elf_with_cspace(
            osabi,
            stackless_abi(RuntimeSubstrate::HalosNative),
            &[CSpaceSlotSpec::SELF_HEAP],
        )
    }

    fn make_unit(kind: UnitKind) -> Vec<u8> {
        let mut builder = UnitBuilder::new(kind);
        if kind == UnitKind::SentinelProcStackless {
            builder.set_frame_layout(2, [0x5A; 32]);
        }
        let c0 = builder.add_const(42).unwrap();
        builder.emit(Opcode::PushConst(c0)).unwrap();
        builder.emit(Opcode::Halt).unwrap();
        let mut bytes = vec![0u8; builder.encoded_len()];
        let len = builder.encode(&mut bytes).unwrap();
        bytes.truncate(len);
        bytes
    }

    fn push_fixture_elf(
        prepared: &mut Vec<PreparedEntry>,
        parsed: &mut Vec<(String, ManifestBuf)>,
        name: &str,
        abi: ProgramAbi,
        specs: &[CSpaceSlotSpec],
    ) {
        let raw = make_elf_with_cspace(ELFOSABI_SYSV, abi, specs);
        let (validated, manifest) = process_and_validate_elf(name, raw, false)
            .unwrap_or_else(|e| panic!("fixture ELF '{name}' failed Berth: {e}"));
        prepared.push(PreparedEntry {
            name: name.to_owned(),
            kind: BundleKind::ElfImage,
            blake3: halos_hash::hash(&validated),
            data: validated,
        });
        parsed.push((name.to_owned(), manifest));
    }

    fn add_core_and_driver_fixtures(
        prepared: &mut Vec<PreparedEntry>,
        parsed: &mut Vec<(String, ManifestBuf)>,
    ) {
        let sf = stackful_abi(RuntimeSubstrate::HalosNative);
        let io_rights = IoClass::MMIO.0 | IoClass::DMA.0 | IoClass::IRQ.0;
        push_fixture_elf(
            prepared,
            parsed,
            "sentinel-core.elf",
            sf,
            &[
                CSpaceSlotSpec::SELF_HEAP,
                CSpaceSlotSpec::new(1, ExpectedCapKind::SupervisorCore, CapClass::SENTINEL_CORE.0, 0),
                CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSendRecv, 0, 0),
            ],
        );
        push_fixture_elf(
            prepared,
            parsed,
            "berth.elf",
            sf,
            &[
                CSpaceSlotSpec::SELF_HEAP,
                CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
                CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSend, 0, 0),
                CSpaceSlotSpec::new(
                    3,
                    ExpectedCapKind::ImageRead,
                    0,
                    SLOT_FLAG_OPTIONAL | SLOT_FLAG_LEASE_TARGET,
                ),
            ],
        );
        push_fixture_elf(
            prepared,
            parsed,
            "sentinel-logic.elf",
            sf,
            &[
                CSpaceSlotSpec::SELF_HEAP,
                CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
                CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSend, 0, 0),
                CSpaceSlotSpec::new(3, ExpectedCapKind::ImageRead, 0, SLOT_FLAG_OPTIONAL),
                CSpaceSlotSpec::new(4, ExpectedCapKind::ImageRead, 0, SLOT_FLAG_OPTIONAL),
            ],
        );
        for v_elf in ["virtio-blk.elf", "virtio-console.elf"] {
            push_fixture_elf(
                prepared,
                parsed,
                v_elf,
                sf,
                &[
                    CSpaceSlotSpec::SELF_HEAP,
                    CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
                    CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSend, 0, 0),
                    CSpaceSlotSpec::new(3, ExpectedCapKind::DeviceIo, io_rights, SLOT_FLAG_OPTIONAL),
                    CSpaceSlotSpec::new(4, ExpectedCapKind::IoQueue, 0, SLOT_FLAG_OPTIONAL),
                    CSpaceSlotSpec::new(5, ExpectedCapKind::EndpointRecv, 0, 0),
                    CSpaceSlotSpec::new(6, ExpectedCapKind::EndpointRecv, 0, SLOT_FLAG_OPTIONAL),
                    CSpaceSlotSpec::new(7, ExpectedCapKind::EndpointSend, 0, SLOT_FLAG_OPTIONAL),
                ],
            );
        }
        for v_elf in ["virtio-rng.elf", "virtio-net.elf"] {
            push_fixture_elf(
                prepared,
                parsed,
                v_elf,
                sf,
                &[
                    CSpaceSlotSpec::SELF_HEAP,
                    CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
                    CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSend, 0, 0),
                    CSpaceSlotSpec::new(3, ExpectedCapKind::DeviceIo, io_rights, SLOT_FLAG_OPTIONAL),
                    CSpaceSlotSpec::new(4, ExpectedCapKind::IoQueue, 0, SLOT_FLAG_OPTIONAL),
                    CSpaceSlotSpec::new(5, ExpectedCapKind::EndpointRecv, 0, 0),
                ],
            );
        }
    }

    fn add_service_and_app_fixtures(
        prepared: &mut Vec<PreparedEntry>,
        parsed: &mut Vec<(String, ManifestBuf)>,
        include_qual: bool,
    ) {
        let sf = stackful_abi(RuntimeSubstrate::HalosNative);
        let trace_rights = TraceClass::READ_RING.0 | TraceClass::CONFIGURE.0;
        push_fixture_elf(
            prepared,
            parsed,
            "trace-svc.elf",
            sf,
            &[
                CSpaceSlotSpec::SELF_HEAP,
                CSpaceSlotSpec::new(1, ExpectedCapKind::TraceSession, trace_rights, SLOT_FLAG_OPTIONAL),
                CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointRecv, 0, 0),
                CSpaceSlotSpec::new(3, ExpectedCapKind::EndpointSend, 0, 0),
                CSpaceSlotSpec::new(4, ExpectedCapKind::EndpointRecv, 0, 0),
                CSpaceSlotSpec::new(5, ExpectedCapKind::ImageRead, 0, 0),
                CSpaceSlotSpec::new(6, ExpectedCapKind::EndpointRecv, 0, 0),
                CSpaceSlotSpec::new(7, ExpectedCapKind::EndpointSend, 0, 0),
                CSpaceSlotSpec::new(8, ExpectedCapKind::ImageRead, 0, SLOT_FLAG_OPTIONAL),
                CSpaceSlotSpec::new(9, ExpectedCapKind::ImageRead, 0, SLOT_FLAG_OPTIONAL),
            ],
        );
        push_fixture_elf(
            prepared,
            parsed,
            "vfs-svc.elf",
            sf,
            &[
                CSpaceSlotSpec::SELF_HEAP,
                CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
                CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointRecv, 0, 0),
                CSpaceSlotSpec::new(3, ExpectedCapKind::EndpointSend, 0, 0),
                CSpaceSlotSpec::new(4, ExpectedCapKind::EndpointRecv, 0, 0),
                CSpaceSlotSpec::new(5, ExpectedCapKind::EndpointSend, 0, 0),
                CSpaceSlotSpec::new(6, ExpectedCapKind::EndpointSend, 0, 0),
                CSpaceSlotSpec::new(7, ExpectedCapKind::EndpointRecv, 0, SLOT_FLAG_OPTIONAL),
                CSpaceSlotSpec::new(8, ExpectedCapKind::EndpointSend, 0, SLOT_FLAG_OPTIONAL),
            ],
        );
        push_fixture_elf(
            prepared,
            parsed,
            "echo-stackless.elf",
            stackless_abi(RuntimeSubstrate::HalosNative),
            &[
                CSpaceSlotSpec::SELF_HEAP,
                CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
                CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSend, 0, 0),
                CSpaceSlotSpec::new(3, ExpectedCapKind::TraceSession, trace_rights, SLOT_FLAG_OPTIONAL),
                CSpaceSlotSpec::new(4, ExpectedCapKind::EndpointSend, 0, SLOT_FLAG_OPTIONAL),
                CSpaceSlotSpec::new(5, ExpectedCapKind::EndpointRecv, 0, SLOT_FLAG_OPTIONAL),
            ],
        );
        push_fixture_elf(
            prepared,
            parsed,
            "rune-stackless.elf",
            stackless_abi(RuntimeSubstrate::HalosRune),
            &[
                CSpaceSlotSpec::SELF_HEAP,
                CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
                CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSend, 0, 0),
                CSpaceSlotSpec::new(3, ExpectedCapKind::ImageRead, 0, 0),
            ],
        );
        push_fixture_elf(
            prepared,
            parsed,
            "rune-stackful.elf",
            stackful_abi(RuntimeSubstrate::HalosRune),
            &[
                CSpaceSlotSpec::SELF_HEAP,
                CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
                CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0),
                CSpaceSlotSpec::new(3, ExpectedCapKind::EndpointSend, 0, 0),
            ],
        );
        if include_qual {
            add_qual_runner_fixture(prepared, parsed, sf);
        }
    }

    fn add_qual_runner_fixture(
        prepared: &mut Vec<PreparedEntry>,
        parsed: &mut Vec<(String, ManifestBuf)>,
        sf: ProgramAbi,
    ) {
        let mut specs = vec![
            CSpaceSlotSpec::SELF_HEAP,
            CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
            CSpaceSlotSpec::new(2, ExpectedCapKind::SystemShutdown, 0, 0),
        ];
        for s in [3u8, 5, 7, 9] {
            specs.push(CSpaceSlotSpec::new(s, ExpectedCapKind::EndpointSend, 0, 0));
            specs.push(CSpaceSlotSpec::new(s + 1, ExpectedCapKind::EndpointRecv, 0, 0));
        }
        specs.push(CSpaceSlotSpec::new(11, ExpectedCapKind::VfsMount, halos_abi::MountRights::SnapshotAdmin as u8, 0));
        specs.push(CSpaceSlotSpec::new(12, ExpectedCapKind::VfsMount, halos_abi::MountRights::ReadOnly as u8, SLOT_FLAG_OPTIONAL));
        specs.push(CSpaceSlotSpec::new(13, ExpectedCapKind::EndpointSend, 0, 0));
        for s in [14u8, 16, 18, 20, 22, 24, 26, 28] {
            specs.push(CSpaceSlotSpec::new(s, ExpectedCapKind::EndpointSend, 0, 0));
            specs.push(CSpaceSlotSpec::new(s + 1, ExpectedCapKind::EndpointRecv, 0, 0));
        }
        push_fixture_elf(prepared, parsed, "qual-runner.elf", sf, &specs);
    }

    /// Build the complete canonical QA-021 §3a (+ `qual-runner`) synthetic ELF &
    /// HRNEUNIT v2 fixture set used to compile the real `deploy/topologies/{production,qual}.toml`.
    fn build_canonical_os_fixtures(include_qual: bool) -> (Vec<PreparedEntry>, Vec<(String, ManifestBuf)>) {
        let mut prepared = Vec::new();
        let mut parsed = Vec::new();
        add_core_and_driver_fixtures(&mut prepared, &mut parsed);
        add_service_and_app_fixtures(&mut prepared, &mut parsed, include_qual);

        for (idx, name) in [(0usize, "sentinel-core.manifest"), (1usize, "berth.manifest")] {
            let wire = encode_manifest_wire(&parsed[idx].1).unwrap();
            prepared.push(PreparedEntry {
                name: name.to_owned(),
                kind: BundleKind::BootManifest,
                blake3: halos_hash::hash(&wire),
                data: wire,
            });
        }

        let mut add_unit = |name: &str, kind: UnitKind| {
            let bytes = make_unit(kind);
            validate_rune_unit(name, &bytes).unwrap();
            prepared.push(PreparedEntry {
                name: name.to_owned(),
                kind: BundleKind::RuneUnit,
                blake3: halos_hash::hash(&bytes),
                data: bytes,
            });
        };

        add_unit("default_policy.unit", UnitKind::Policy);
        add_unit("counter.unit", UnitKind::SentinelProcStackless);
        add_unit("stackful_worker.unit", UnitKind::Stackful);
        add_unit("trace_syscall_latency.unit", UnitKind::TraceProbe);
        add_unit("trace_ipc_audit.unit", UnitKind::TraceProbe);
        if include_qual {
            add_unit("policy_v2.unit", UnitKind::Policy);
            add_unit("trace_trap_rollback.unit", UnitKind::TraceProbe);
        }

        (prepared, parsed)
    }

    #[test]
    fn mkinitrd_stamps_osabi_validates_and_assembles_verified_bundle() {
        let raw = make_minimal_native_elf(ELFOSABI_SYSV);
        let (stamped, manifest) = process_and_validate_elf("sentinel-core.elf", raw, false)
            .expect("ELF with .note.halos auto-stamps HALOS_ELF_OSABI");
        assert_eq!(stamped[7], HALOS_ELF_OSABI);
        assert_eq!(manifest.entry_point, 0x0040_0000);
        assert_eq!(manifest.segment_count, 1);

        let wire = encode_manifest_wire(&manifest).expect("manifest wire encode");
        let entries = vec![
            PreparedEntry {
                name: "sentinel-core.elf".to_owned(),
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
        let bundle = assemble_bundle(&entries, false).expect("assemble bundle");
        let view = BundleView::parse(&bundle).expect("parse assembled bundle");
        assert_eq!(view.header().version, BUNDLE_VERSION);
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
        let unit_bytes = make_unit(UnitKind::Stackful);
        let len = unit_bytes.len();
        validate_rune_unit("worker.unit", &unit_bytes).expect("valid HRNEUNIT must pass");

        let mut corrupt = unit_bytes.clone();
        corrupt[len - 1] ^= 0xFF;
        assert!(validate_rune_unit("corrupt.unit", &corrupt).is_err());

        let entries = vec![PreparedEntry {
            name: "worker.unit".to_owned(),
            kind: BundleKind::RuneUnit,
            blake3: halos_hash::hash(&unit_bytes),
            data: unit_bytes.clone(),
        }];
        let bundle = assemble_bundle(&entries, false).expect("assemble RuneUnit bundle");
        let view = BundleView::parse(&bundle).expect("parse RuneUnit bundle");
        let (u_entry, u_bytes) = view.find("worker.unit").expect("find worker.unit");
        assert_eq!(u_entry.kind, BundleKind::RuneUnit);
        assert_eq!(u_bytes, unit_bytes.as_slice());
        assert!(Unit::parse(u_bytes).is_ok());
    }

    #[test]
    fn mkinitrd_accepts_sysv_elf_without_note_halos_and_preserves_osabi() {
        let phdr_off = 64u64;
        let code_off = 0x1000u64;
        let mut img = vec![0u8; 0x2000];
        img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        img[4] = 2;
        img[5] = 1;
        img[6] = 1;
        img[7] = ELFOSABI_SYSV;
        img[16..18].copy_from_slice(&2u16.to_le_bytes());
        img[18..20].copy_from_slice(&62u16.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
        img[32..40].copy_from_slice(&phdr_off.to_le_bytes());
        img[52..54].copy_from_slice(&64u16.to_le_bytes());
        img[54..56].copy_from_slice(&56u16.to_le_bytes());
        img[56..58].copy_from_slice(&1u16.to_le_bytes());

        let p0 = usize::try_from(phdr_off).unwrap();
        img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
        img[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes());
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

    #[test]
    fn compiles_real_production_topology_toml_into_valid_bootable_v2_bundle() {
        let toml_src = include_str!("../../../deploy/topologies/production.toml");
        let (mut entries, parsed) = build_canonical_os_fixtures(false);
        let (manifest, topo_wire) = compile_topology_toml(toml_src, &entries, &parsed)
            .expect("deploy/topologies/production.toml must compile cleanly");

        assert!(!manifest.has_shutdown_grant());
        assert!(!manifest.has_shutdown_domain());
        assert_eq!(manifest.domain_count, 12);
        assert_eq!(manifest.service_count, 11);
        assert_eq!(manifest.group_count, 1);
        assert_eq!(manifest.device_binding_count, 4);
        assert_eq!(manifest.edge_count, 2);
        let trace_idx = manifest
            .services()
            .iter()
            .position(|s| s.name_str() == Some("trace-svc"))
            .expect("trace-svc in production manifest");
        let vcon_idx = manifest
            .services()
            .iter()
            .position(|s| s.name_str() == Some("virtio-console"))
            .expect("virtio-console in production manifest");
        assert!(
            manifest.edges().iter().any(|e| {
                e.from_service_idx as usize == trace_idx
                    && e.to_service_idx as usize == vcon_idx
                    && e.kind == halos_abi::EdgeKind::DependsOn
            }),
            "production.toml must declare trace-svc -> virtio-console DependsOn edge"
        );

        entries.push(PreparedEntry {
            name: SYSTEM_TOPOLOGY_ENTRY_NAME.to_owned(),
            kind: BundleKind::SystemTopology,
            blake3: halos_hash::hash(&topo_wire),
            data: topo_wire,
        });
        let bundle = assemble_bundle(&entries, true).expect("bootable v2 bundle");
        let view = BundleView::parse(&bundle).expect("parse v2 bundle");
        view.validate_bootable_v2()
            .expect("validate_bootable_v2 must succeed");

        let (topo_entry, topo_bytes) = view.find_system_topology().expect("system.topology");
        assert_eq!(topo_entry.kind, BundleKind::SystemTopology);
        let mut decoded = Box::new(SystemBootManifest::empty(
            ModuleId::new(1).unwrap(),
            ModuleId::new(1).unwrap(),
        ));
        decoded
            .decode_exact_into(topo_bytes)
            .expect("decode_exact_into");
        decoded.validate().expect("decoded manifest valid");
        assert_eq!(decoded.service_count, 11);
        assert!(!decoded.has_shutdown_grant());
        assert!(!decoded.has_shutdown_domain());
    }

    #[test]
    fn compiles_real_qual_topology_toml_into_valid_bootable_v2_bundle() {
        let toml_src = include_str!("../../../deploy/topologies/qual.toml");
        let (mut entries, parsed) = build_canonical_os_fixtures(true);
        let (manifest, topo_wire) = compile_topology_toml(toml_src, &entries, &parsed)
            .expect("deploy/topologies/qual.toml must compile cleanly");

        assert!(manifest.has_shutdown_grant());
        assert!(manifest.has_shutdown_domain());
        assert_eq!(manifest.domain_count, 15);
        assert_eq!(manifest.service_count, 16);
        assert_eq!(manifest.group_count, 3);
        assert_eq!(manifest.device_binding_count, 4);
        assert!(manifest.find_group(GroupId::new(1).unwrap()).is_some());
        assert!(manifest.find_group(GroupId::new(2).unwrap()).is_some());
        assert!(manifest.find_group(GroupId::new(3).unwrap()).is_some());
        assert!(
            manifest
                .find_endpoint(halos_abi::EndpointId::new(91).unwrap())
                .is_some()
        );
        for ep_id in 50..=57 {
            assert!(
                manifest
                    .find_endpoint(halos_abi::EndpointId::new(ep_id).unwrap())
                    .is_some()
            );
        }
        assert_eq!(manifest.edge_count, 3);
        let trace_idx = manifest
            .services()
            .iter()
            .position(|s| s.name_str() == Some("trace-svc"))
            .expect("trace-svc in qual manifest");
        let vcon_idx = manifest
            .services()
            .iter()
            .position(|s| s.name_str() == Some("virtio-console"))
            .expect("virtio-console in qual manifest");
        assert!(
            manifest.edges().iter().any(|e| {
                e.from_service_idx as usize == trace_idx
                    && e.to_service_idx as usize == vcon_idx
                    && e.kind == halos_abi::EdgeKind::DependsOn
            }),
            "qual.toml must declare trace-svc -> virtio-console DependsOn edge"
        );

        entries.push(PreparedEntry {
            name: SYSTEM_TOPOLOGY_ENTRY_NAME.to_owned(),
            kind: BundleKind::SystemTopology,
            blake3: halos_hash::hash(&topo_wire),
            data: topo_wire,
        });
        let bundle = assemble_bundle(&entries, true).expect("bootable qual v2 bundle");
        let view = BundleView::parse(&bundle).expect("parse qual v2 bundle");
        view.validate_bootable_v2()
            .expect("validate_bootable_v2 must succeed on qual bundle");
    }

    fn assert_adversarial_budget_and_key_rejections(
        base_toml: &str,
        entries: &[PreparedEntry],
        parsed: &[(String, ManifestBuf)],
    ) {
        // 8. Budget cross-checks against `.note.halos` ABI & segments:
        // (a) Stackless service with non-zero stack_bytes rejected.
        let bad_stackless_stack = base_toml.replacen(
            "name = \"echo-stackless\"\nelf = \"echo-stackless.elf\"\ndomain = 3\ngroup = 1\nentry_endpoint = 30\nboot_wave = 2\npriority = 32\narena_bytes = 131072\nstack_bytes = 0",
            "name = \"echo-stackless\"\nelf = \"echo-stackless.elf\"\ndomain = 3\ngroup = 1\nentry_endpoint = 30\nboot_wave = 2\npriority = 32\narena_bytes = 131072\nstack_bytes = 4096",
            1,
        );
        let err = compile_topology_toml(&bad_stackless_stack, entries, parsed).unwrap_err();
        assert!(err.contains("stack_bytes = 0"), "got: {err}");

        // (b) Stackless service whose arena_bytes < align_up(sizeof(StartRecord), 16) + align_up(frame_bytes, 16) rejected.
        let mut big_frame_parsed = parsed.to_vec();
        for (name, mf) in &mut big_frame_parsed {
            if name == "echo-stackless.elf" {
                mf.abi.flavour = ExecFlavour::Stackless {
                    frame_bytes: 4096,
                    initial_state: 0,
                    schema_hash: [0x5A; 32],
                };
            }
        }
        let small_arena = base_toml.replacen(
            "name = \"echo-stackless\"\nelf = \"echo-stackless.elf\"\ndomain = 3\ngroup = 1\nentry_endpoint = 30\nboot_wave = 2\npriority = 32\narena_bytes = 131072",
            "name = \"echo-stackless\"\nelf = \"echo-stackless.elf\"\ndomain = 3\ngroup = 1\nentry_endpoint = 30\nboot_wave = 2\npriority = 32\narena_bytes = 4096",
            1,
        );
        let err = compile_topology_toml(&small_arena, entries, &big_frame_parsed).unwrap_err();
        assert!(err.contains("stackless minimum"), "got: {err}");

        // (c) Stackful service with stack_bytes < stack_pages * 4096 rejected.
        let small_stack = base_toml.replacen(
            "name = \"berth\"\nelf = \"berth.elf\"\ndomain = 2\nentry_endpoint = 20\nboot_wave = 0\npriority = 16\narena_bytes = 262144\nstack_bytes = 65536",
            "name = \"berth\"\nelf = \"berth.elf\"\ndomain = 2\nentry_endpoint = 20\nboot_wave = 0\npriority = 16\narena_bytes = 262144\nstack_bytes = 4096",
            1,
        );
        let err = compile_topology_toml(&small_stack, entries, parsed).unwrap_err();
        assert!(err.contains("stackful ELF"), "got: {err}");

        // (d) Service with max_regions < segment_count + synthesized rejected.
        let small_regions = base_toml.replacen(
            "name = \"berth\"\nelf = \"berth.elf\"\ndomain = 2\nentry_endpoint = 20\nboot_wave = 0\npriority = 16\narena_bytes = 262144\nstack_bytes = 65536\nmax_regions = 12",
            "name = \"berth\"\nelf = \"berth.elf\"\ndomain = 2\nentry_endpoint = 20\nboot_wave = 0\npriority = 16\narena_bytes = 262144\nstack_bytes = 65536\nmax_regions = 1",
            1,
        );
        let err = compile_topology_toml(&small_regions, entries, parsed).unwrap_err();
        assert!(err.contains("max_regions"), "got: {err}");

        // 9. [NIT-1] Reject mutually exclusive keys on DeviceBinding and TraceSession.
        let iommu_with_queue = base_toml.replacen(
            "isolation = \"HardwareIommu\"\niommu_domain = 10\nio_rights = [\"MMIO\", \"DMA\", \"IRQ\"]",
            "isolation = \"HardwareIommu\"\niommu_domain = 10\nio_rights = [\"MMIO\", \"DMA\", \"IRQ\"]\nqueue_index = 0",
            1,
        );
        let err = compile_topology_toml(&iommu_with_queue, entries, parsed).unwrap_err();
        assert!(err.contains("unknown key 'queue_index'"), "got: {err}");

        let pv_with_iommu = base_toml.replacen(
            "isolation = \"HardwareIommu\"\niommu_domain = 10\nio_rights = [\"MMIO\", \"DMA\", \"IRQ\"]",
            "isolation = \"ParavirtIoQueue\"\nmax_descriptors = 128\niommu_domain = 10",
            1,
        );
        let err = compile_topology_toml(&pv_with_iommu, entries, parsed).unwrap_err();
        assert!(err.contains("unknown key 'iommu_domain'"), "got: {err}");

        let trace_sys_with_domain = base_toml.replacen(
            "scope = \"System\", rights = [\"READ_RING\", \"CONFIGURE\"]",
            "scope = \"System\", domain = 12, rights = [\"READ_RING\", \"CONFIGURE\"]",
            1,
        );
        let err = compile_topology_toml(&trace_sys_with_domain, entries, parsed).unwrap_err();
        assert!(err.contains("unknown key 'domain'"), "got: {err}");

        let trace_dom_with_pid = base_toml.replacen(
            "scope = \"System\", rights = [\"READ_RING\", \"CONFIGURE\"]",
            "scope = \"Domain\", domain = 12, pid = 1, rights = [\"READ_RING\", \"CONFIGURE\"]",
            1,
        );
        let err = compile_topology_toml(&trace_dom_with_pid, entries, parsed).unwrap_err();
        assert!(err.contains("unknown key 'pid'"), "got: {err}");
    }

    #[test]
    fn rejects_adversarial_topology_mutations_fail_closed() {
        let base_toml = include_str!("../../../deploy/topologies/production.toml");
        let (entries, parsed) = build_canonical_os_fixtures(false);

        // 1. CSpace slot kind mismatch: swap EndpointRecv -> EndpointSend on berth slot 1.
        let bad_kind = base_toml.replacen(
            "{ slot = 1, kind = \"EndpointRecv\", endpoint = 20 }",
            "{ slot = 1, kind = \"EndpointSend\", endpoint = 20 }",
            1,
        );
        let err = compile_topology_toml(&bad_kind, &entries, &parsed).unwrap_err();
        assert!(err.contains("mismatches"), "got: {err}");

        // 2. Statically pre-populating Berth's SLOT_FLAG_LEASE_TARGET slot 3.
        let bad_lease = base_toml.replacen(
            "{ slot = 2, kind = \"EndpointSend\", endpoint = 21 },",
            "{ slot = 2, kind = \"EndpointSend\", endpoint = 21 },\n    { slot = 3, kind = \"ImageRead\", module = \"default_policy.unit\" },",
            1,
        );
        let err = compile_topology_toml(&bad_lease, &entries, &parsed).unwrap_err();
        assert!(err.contains("SLOT_FLAG_LEASE_TARGET"), "got: {err}");

        // 3. Missing mandatory CSpace slot: remove rune-stackless mandatory CapSlot(3).
        let missing_mandatory = base_toml.replacen(
            "    { slot = 3, kind = \"ImageRead\", module = \"counter.unit\" },\n",
            "",
            1,
        );
        let err = compile_topology_toml(&missing_mandatory, &entries, &parsed).unwrap_err();
        assert!(err.contains("missing mandatory CapSlot(3)"), "got: {err}");

        // 4. Unknown module name in ImageRead grant.
        let unknown_mod = base_toml.replacen(
            "module = \"counter.unit\"",
            "module = \"nonexistent.unit\"",
            1,
        );
        let err = compile_topology_toml(&unknown_mod, &entries, &parsed).unwrap_err();
        assert!(err.contains("not found in bundle"), "got: {err}");

        // 5. Wrong UnitKind for supervision_policy_unit (Stackless instead of Policy).
        let wrong_policy_kind = base_toml.replacen(
            "supervision_policy_unit = \"default_policy.unit\"",
            "supervision_policy_unit = \"counter.unit\"",
            1,
        );
        let err = compile_topology_toml(&wrong_policy_kind, &entries, &parsed).unwrap_err();
        assert!(err.contains("UnitKind::Policy"), "got: {err}");

        // 6. SystemShutdown grant when service domain has allow_shutdown = false.
        let (qual_entries, qual_parsed) = build_canonical_os_fixtures(true);
        let qual_toml = include_str!("../../../deploy/topologies/qual.toml");
        let bad_shutdown = qual_toml.replacen(
            "name = \"qual-runner\"\nparent = 1\nallowed_cap_classes = [\"ENDPOINT_SEND\", \"ENDPOINT_RECV\"]\nallowed_io_classes = []\nallow_io_queue = false\nallowed_trace_classes = []\nmax_trace_scope = \"None\"\nallow_vfs_mount = true\nallow_shutdown = true",
            "name = \"qual-runner\"\nparent = 1\nallowed_cap_classes = [\"ENDPOINT_SEND\", \"ENDPOINT_RECV\"]\nallowed_io_classes = []\nallow_io_queue = false\nallowed_trace_classes = []\nmax_trace_scope = \"None\"\nallow_vfs_mount = true\nallow_shutdown = false",
            1,
        );
        let err = compile_topology_toml(&bad_shutdown, &qual_entries, &qual_parsed).unwrap_err();
        assert!(err.contains("ShutdownGrantForbidden"), "got: {err}");

        // 7. Cyclic DependsOn edge (`virtio-blk` -> `vfs-svc` closes `vfs-svc -> virtio-blk`).
        let cyclic = format!(
            "{base_toml}\n[[edges]]\nfrom = \"virtio-blk\"\nto = \"vfs-svc\"\nkind = \"DependsOn\"\n"
        );
        let err = compile_topology_toml(&cyclic, &entries, &parsed).unwrap_err();
        assert!(err.contains("DependencyCycle"), "got: {err}");

        assert_adversarial_budget_and_key_rejections(base_toml, &entries, &parsed);
    }
}
