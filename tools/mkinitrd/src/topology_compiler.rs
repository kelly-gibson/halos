//! Declarative TOML -> canonical `SystemBootManifest` (`*b"HTOPOMAN"`) compiler
//! with build-time 1-based `ModuleId` resolution, `UnitKind::Policy` checking,
//! and `.note.halos` `CSpaceLayout` (`0x4841_0003`) cross-checking
//! (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §1.2`, `ARCH-QA-LOG QA-022 §4`).

use std::collections::BTreeMap;

use halos_abi::privileged::ManifestBuf;
use halos_abi::{
    BootGrantKind, BundleKind, CAP_SLOT_HEAP, CapClass, CapSlot, DeviceBindingSpec,
    DeviceIsolationMode, DomainBootSpec, DomainId, DomainPolicy, EdgeBootSpec, EdgeKind,
    EndpointBootSpec, EndpointId, EpRights, Epoch, ExecFlavour, ExpectedCapKind, FRAME_SIZE,
    GroupBootSpec, GroupId, IoClass, MAX_BOOT_GROUP_MEMBERS, ModuleId, MountRights, PciMatchRule,
    PlacementHint, ProcessId, ResourceBudget, ServiceBootSpec, ServiceSlotGrantSpec, StartRecord,
    SystemBootManifest, TraceClass, TraceScope, TraceScopeCeiling, VolumeId, WireCodec, WireWriter,
    encode_name,
};
use halos_rune_vm::{Unit, UnitKind};

use crate::PreparedEntry;
use crate::toml_parser::{TomlDoc, TomlTable, TomlValue, parse_toml};

/// Maximum wire buffer allocated for encoding one [`SystemBootManifest`].
const MAX_TOPOLOGY_WIRE_BYTES: usize = 65_536;

/// Compile a declarative HALOS topology TOML source against the prepared bundle
/// entries and Berth-parsed ELF manifests, returning canonical wire-encoded
/// `SystemBootManifest` (`*b"HTOPOMAN"`) bytes.
pub fn compile_topology_toml(
    toml_src: &str,
    entries: &[PreparedEntry],
    parsed_manifests: &[(String, ManifestBuf)],
) -> Result<(SystemBootManifest, Vec<u8>), String> {
    let doc = parse_toml(toml_src)?;
    validate_doc_sections(&doc)?;

    let topo_tbl = doc
        .tables
        .get("topology")
        .ok_or_else(|| "topology TOML missing required [topology] table".to_owned())?;
    reject_unknown_keys(
        topo_tbl,
        &["supervision_policy_unit", "bootstrap_manifest"],
        "[topology]",
    )?;

    let policy_unit_name = req_str(topo_tbl, "supervision_policy_unit", "[topology]")?;
    let supervision_policy_unit = resolve_policy_unit_module(entries, policy_unit_name)?;
    let explicit_bootstrap_manifest = opt_str(topo_tbl, "bootstrap_manifest", "[topology]")?;

    let mut manifest = SystemBootManifest::empty(supervision_policy_unit, supervision_policy_unit);

    // 1. Domains (`domains[0]` must be root DomainId(1)).
    let domain_tables = doc
        .arrays
        .get("domains")
        .ok_or_else(|| "topology TOML missing required [[domains]] entries".to_owned())?;
    for (idx, tbl) in domain_tables.iter().enumerate() {
        let spec = parse_domain(tbl, idx)?;
        manifest
            .push_domain(spec)
            .map_err(|_| "domain count exceeds MAX_BOOT_DOMAINS".to_owned())?;
    }

    // 2. Endpoints.
    if let Some(ep_tables) = doc.arrays.get("endpoints") {
        for (idx, tbl) in ep_tables.iter().enumerate() {
            let spec = parse_endpoint(tbl, idx)?;
            manifest
                .push_endpoint(spec)
                .map_err(|_| "endpoint count exceeds MAX_BOOT_ENDPOINTS".to_owned())?;
        }
    }

    // 3. Device bindings (indexed by symbolic name for service slot resolution).
    let mut binding_by_name: BTreeMap<String, u16> = BTreeMap::new();
    if let Some(dev_tables) = doc.arrays.get("device_bindings") {
        for (idx, tbl) in dev_tables.iter().enumerate() {
            let (name, spec) = parse_device_binding(tbl, idx)?;
            if binding_by_name.contains_key(&name) {
                return Err(format!("duplicate device_bindings name '{name}'"));
            }
            let binding_idx = manifest
                .push_device_binding(spec)
                .map_err(|_| "device binding count exceeds MAX_BOOT_DEVICE_BINDINGS".to_owned())?;
            binding_by_name.insert(name, binding_idx);
        }
    }

    // 4. Services & per-service slot grants.
    let mut service_by_name: BTreeMap<String, u16> = BTreeMap::new();
    let mut service_elf_names: Vec<String> = Vec::new();
    if let Some(svc_tables) = doc.arrays.get("services") {
        for (idx, tbl) in svc_tables.iter().enumerate() {
            let ctx = format!("[[services]][{idx}]");
            reject_unknown_keys(
                tbl,
                &[
                    "name",
                    "elf",
                    "domain",
                    "group",
                    "entry_endpoint",
                    "boot_wave",
                    "priority",
                    "preferred_core",
                    "arena_bytes",
                    "stack_bytes",
                    "max_regions",
                    "poll_quota_tsc",
                    "slots",
                ],
                &ctx,
            )?;

            let name_str = req_str(tbl, "name", &ctx)?;
            if service_by_name.contains_key(name_str) {
                return Err(format!("duplicate service name '{name_str}'"));
            }
            let name = encode_name(name_str)
                .map_err(|e| format!("{ctx}: invalid service name '{name_str}': {e:?}"))?;

            let elf_name = req_str(tbl, "elf", &ctx)?;
            let elf_module = resolve_elf_module(entries, elf_name, &ctx)?;

            let domain = DomainId::new(req_u64(tbl, "domain", &ctx)?)
                .ok_or_else(|| format!("{ctx}: domain must be non-zero"))?;
            let group = match opt_u64(tbl, "group", &ctx)? {
                Some(raw) => Some(
                    GroupId::new(raw)
                        .ok_or_else(|| format!("{ctx}: group must be non-zero"))?,
                ),
                None => None,
            };
            let entry_endpoint = EndpointId::new(req_u64(tbl, "entry_endpoint", &ctx)?)
                .ok_or_else(|| format!("{ctx}: entry_endpoint must be non-zero"))?;
            let boot_wave = u8::try_from(req_u64(tbl, "boot_wave", &ctx)?)
                .map_err(|_| format!("{ctx}: boot_wave exceeds u8"))?;
            let priority = u8::try_from(opt_u64(tbl, "priority", &ctx)?.unwrap_or(32))
                .map_err(|_| format!("{ctx}: priority exceeds u8"))?;
            let preferred_core = match opt_u64(tbl, "preferred_core", &ctx)? {
                Some(c) => Some(
                    u32::try_from(c)
                        .map_err(|_| format!("{ctx}: preferred_core exceeds u32"))?,
                ),
                None => None,
            };
            let arena_bytes = req_u64(tbl, "arena_bytes", &ctx)?;
            let stack_bytes = opt_u64(tbl, "stack_bytes", &ctx)?.unwrap_or(0);
            let max_regions = u32::try_from(opt_u64(tbl, "max_regions", &ctx)?.unwrap_or(16))
                .map_err(|_| format!("{ctx}: max_regions exceeds u32"))?;
            let poll_quota_tsc =
                u32::try_from(opt_u64(tbl, "poll_quota_tsc", &ctx)?.unwrap_or(1_000_000))
                    .map_err(|_| format!("{ctx}: poll_quota_tsc exceeds u32"))?;

            let svc_idx = manifest
                .push_service(ServiceBootSpec {
                    name,
                    elf_module,
                    domain,
                    group,
                    budget: ResourceBudget {
                        arena_bytes,
                        stack_bytes,
                        max_regions,
                        poll_quota_tsc,
                    },
                    priority,
                    placement: PlacementHint { preferred_core },
                    entry_endpoint,
                    boot_wave,
                })
                .map_err(|_| "service count exceeds MAX_BOOT_SERVICES".to_owned())?;

            service_by_name.insert(name_str.to_owned(), svc_idx);
            service_elf_names.push(elf_name.to_owned());

            if let Some(slots_val) = tbl.get("slots") {
                let arr = slots_val
                    .as_array()
                    .ok_or_else(|| format!("{ctx}: 'slots' must be an array"))?;
                for (s_idx, item) in arr.iter().enumerate() {
                    let stbl = item
                        .as_table()
                        .ok_or_else(|| format!("{ctx}.slots[{s_idx}]: expected inline table"))?;
                    let grant_spec = parse_slot_grant(
                        svc_idx,
                        stbl,
                        entries,
                        &binding_by_name,
                        &format!("{ctx}.slots[{s_idx}]"),
                    )?;
                    manifest
                        .push_slot_grant(grant_spec)
                        .map_err(|_| "slot grant count exceeds MAX_BOOT_SLOT_GRANTS".to_owned())?;
                }
            }
        }
    }

    // 5. Groups (resolving member service names -> service indices).
    if let Some(grp_tables) = doc.arrays.get("groups") {
        for (idx, tbl) in grp_tables.iter().enumerate() {
            let spec = parse_group(tbl, idx, &service_by_name)?;
            manifest
                .push_group(spec)
                .map_err(|_| "group count exceeds MAX_BOOT_GROUPS".to_owned())?;
        }
    }

    // 6. Edges (resolving from/to service names -> service indices).
    if let Some(edge_tables) = doc.arrays.get("edges") {
        for (idx, tbl) in edge_tables.iter().enumerate() {
            let spec = parse_edge(tbl, idx, &service_by_name)?;
            manifest
                .push_edge(spec)
                .map_err(|_| "edge count exceeds MAX_BOOT_EDGES".to_owned())?;
        }
    }

    // Resolve `bootstrap_manifest_module` (`QA-025 §1`): explicit `[topology].bootstrap_manifest`
    // or `<wave0_elf_stem>.manifest` (`BundleKind::BootManifest`).
    let wave0_indices: Vec<usize> = manifest
        .services()
        .iter()
        .enumerate()
        .filter_map(|(i, s)| if s.boot_wave == 0 { Some(i) } else { None })
        .collect();
    if wave0_indices.len() != 1 {
        return Err(format!(
            "SystemBootManifest must declare exactly one boot_wave == 0 bootstrap parser (found {})",
            wave0_indices.len()
        ));
    }
    let default_boot_manifest_name = {
        let elf_name = &service_elf_names[wave0_indices[0]];
        let stem = elf_name.strip_suffix(".elf").unwrap_or(elf_name.as_str());
        format!("{stem}.manifest")
    };
    let boot_manifest_name = explicit_bootstrap_manifest.unwrap_or(&default_boot_manifest_name);
    manifest.bootstrap_manifest_module =
        resolve_boot_manifest_module(entries, boot_manifest_name)?;

    // 7. Full `SystemBootManifest::validate()` structural, hierarchy, ceiling, and DAG check.
    manifest
        .validate()
        .map_err(|e| format!("SystemBootManifest validation failed: {e:?}"))?;

    // 8. Build-time `.note.halos` `CSpaceLayout` (`0x4841_0003`) cross-check for every service.
    crosscheck_service_cspace_layouts(&manifest, &service_elf_names, parsed_manifests)?;

    // 9. Canonical LE wire encode + roundtrip sanity check.
    let mut wire = vec![0u8; MAX_TOPOLOGY_WIRE_BYTES];
    let mut writer = WireWriter::new(&mut wire);
    manifest
        .encode(&mut writer)
        .map_err(|e| format!("SystemBootManifest wire encoding failed: {e:?}"))?;
    let used = writer.pos();
    wire.truncate(used);

    let mut verify_buf = Box::new(SystemBootManifest::empty(
        supervision_policy_unit,
        manifest.bootstrap_manifest_module,
    ));
    verify_buf
        .decode_exact_into(&wire)
        .map_err(|e| format!("internal error: SystemBootManifest self-decode failed: {e:?}"))?;
    verify_buf
        .validate()
        .map_err(|e| format!("internal error: decoded SystemBootManifest invalid: {e:?}"))?;

    Ok((manifest, wire))
}

fn validate_doc_sections(doc: &TomlDoc) -> Result<(), String> {
    if !doc.root.is_empty() {
        let first = doc.root.keys().next().map_or("", String::as_str);
        return Err(format!(
            "unexpected top-level key '{first}' outside [topology] section"
        ));
    }
    for name in doc.tables.keys() {
        if name != "topology" {
            return Err(format!("unknown TOML table '[{name}]'"));
        }
    }
    for name in doc.arrays.keys() {
        if !matches!(
            name.as_str(),
            "domains" | "endpoints" | "groups" | "device_bindings" | "services" | "edges"
        ) {
            return Err(format!("unknown TOML array-of-tables '[[{name}]]'"));
        }
    }
    Ok(())
}

fn resolve_module_index<'a>(
    entries: &'a [PreparedEntry],
    name: &str,
) -> Option<(ModuleId, &'a PreparedEntry)> {
    entries.iter().enumerate().find_map(|(idx, e)| {
        if e.name == name {
            let raw = u32::try_from(idx + 1).ok()?;
            Some((ModuleId::new(raw)?, e))
        } else {
            None
        }
    })
}

fn resolve_policy_unit_module(entries: &[PreparedEntry], name: &str) -> Result<ModuleId, String> {
    let (mid, entry) = resolve_module_index(entries, name).ok_or_else(|| {
        format!(
            "supervision_policy_unit '{name}' not found in bundle (pass --unit {name}=<path>)"
        )
    })?;
    if entry.kind != BundleKind::RuneUnit {
        return Err(format!(
            "supervision_policy_unit '{name}' must be BundleKind::RuneUnit, got {:?}",
            entry.kind
        ));
    }
    let unit = Unit::parse(&entry.data)
        .map_err(|e| format!("supervision_policy_unit '{name}' failed HRNEUNIT parse: {e:?}"))?;
    if unit.header().kind != UnitKind::Policy {
        return Err(format!(
            "supervision_policy_unit '{name}' must have UnitKind::Policy, got {:?}",
            unit.header().kind
        ));
    }
    Ok(mid)
}

fn resolve_boot_manifest_module(
    entries: &[PreparedEntry],
    name: &str,
) -> Result<ModuleId, String> {
    let (mid, entry) = resolve_module_index(entries, name).ok_or_else(|| {
        format!(
            "bootstrap_manifest '{name}' not found in bundle (pass --manifest-from <wave0-elf> {name})"
        )
    })?;
    if entry.kind != BundleKind::BootManifest {
        return Err(format!(
            "bootstrap_manifest '{name}' must be BundleKind::BootManifest, got {:?}",
            entry.kind
        ));
    }
    Ok(mid)
}

fn resolve_elf_module(
    entries: &[PreparedEntry],
    name: &str,
    ctx: &str,
) -> Result<ModuleId, String> {
    let (mid, entry) = resolve_module_index(entries, name).ok_or_else(|| {
        format!("{ctx}: ELF module '{name}' not found in bundle (pass --elf {name}=<path>)")
    })?;
    if entry.kind != BundleKind::ElfImage {
        return Err(format!(
            "{ctx}: module '{name}' must be BundleKind::ElfImage, got {:?}",
            entry.kind
        ));
    }
    Ok(mid)
}

fn parse_domain(tbl: &TomlTable, idx: usize) -> Result<DomainBootSpec, String> {
    let ctx = format!("[[domains]][{idx}]");
    reject_unknown_keys(
        tbl,
        &[
            "id",
            "name",
            "parent",
            "preset",
            "allowed_cap_classes",
            "allowed_io_classes",
            "allow_io_queue",
            "allowed_trace_classes",
            "max_trace_scope",
            "allow_vfs_mount",
            "allow_shutdown",
            "max_processes",
            "max_memory_frames",
        ],
        &ctx,
    )?;

    let id = DomainId::new(req_u64(tbl, "id", &ctx)?)
        .ok_or_else(|| format!("{ctx}: id must be non-zero"))?;
    let name_str = req_str(tbl, "name", &ctx)?;
    let name = encode_name(name_str)
        .map_err(|e| format!("{ctx}: invalid domain name '{name_str}': {e:?}"))?;
    let parent = match opt_u64(tbl, "parent", &ctx)? {
        Some(raw) => Some(
            DomainId::new(raw).ok_or_else(|| format!("{ctx}: parent must be non-zero"))?,
        ),
        None => None,
    };

    let mut policy = match opt_str(tbl, "preset", &ctx)? {
        Some("SENTINEL_CORE_ROOT") => DomainPolicy::SENTINEL_CORE_ROOT,
        Some("BERTH_ZERO_PRIVILEGE") => DomainPolicy::BERTH_ZERO_PRIVILEGE,
        Some("LOGIC_SANDBOX") => DomainPolicy::LOGIC_SANDBOX,
        Some("WORKER_DEFAULT") => DomainPolicy {
            allowed_cap_classes: CapClass(
                CapClass::ENDPOINT_SEND.0 | CapClass::ENDPOINT_RECV.0 | CapClass::IMAGE_READ.0,
            ),
            allowed_io_classes: IoClass::NONE,
            allow_io_queue: false,
            allowed_trace_classes: TraceClass::NONE,
            max_trace_scope: TraceScopeCeiling::None,
            allow_vfs_mount: false,
            allow_shutdown: false,
            _pad: 0,
            max_processes: 8,
            max_memory_frames: 2048,
        },
        Some(other) => return Err(format!("{ctx}: unknown domain policy preset '{other}'")),
        None => DomainPolicy {
            allowed_cap_classes: CapClass::NONE,
            allowed_io_classes: IoClass::NONE,
            allow_io_queue: false,
            allowed_trace_classes: TraceClass::NONE,
            max_trace_scope: TraceScopeCeiling::None,
            allow_vfs_mount: false,
            allow_shutdown: false,
            _pad: 0,
            max_processes: 4,
            max_memory_frames: 1024,
        },
    };

    if let Some(v) = tbl.get("allowed_cap_classes") {
        policy.allowed_cap_classes = parse_cap_class_list(v, &ctx)?;
    }
    if let Some(v) = tbl.get("allowed_io_classes") {
        policy.allowed_io_classes = parse_io_class_list(v, &ctx)?;
    }
    if let Some(b) = opt_bool(tbl, "allow_io_queue", &ctx)? {
        policy.allow_io_queue = b;
    }
    if let Some(v) = tbl.get("allowed_trace_classes") {
        policy.allowed_trace_classes = parse_trace_class_list(v, &ctx)?;
    }
    if let Some(s) = opt_str(tbl, "max_trace_scope", &ctx)? {
        policy.max_trace_scope = parse_trace_scope_ceiling(s, &ctx)?;
    }
    if let Some(b) = opt_bool(tbl, "allow_vfs_mount", &ctx)? {
        policy.allow_vfs_mount = b;
    }
    if let Some(b) = opt_bool(tbl, "allow_shutdown", &ctx)? {
        policy.allow_shutdown = b;
    }
    if let Some(n) = opt_u64(tbl, "max_processes", &ctx)? {
        policy.max_processes =
            u16::try_from(n).map_err(|_| format!("{ctx}: max_processes exceeds u16"))?;
    }
    if let Some(n) = opt_u64(tbl, "max_memory_frames", &ctx)? {
        policy.max_memory_frames =
            u32::try_from(n).map_err(|_| format!("{ctx}: max_memory_frames exceeds u32"))?;
    }

    Ok(DomainBootSpec {
        id,
        name,
        parent,
        policy,
    })
}

fn parse_endpoint(tbl: &TomlTable, idx: usize) -> Result<EndpointBootSpec, String> {
    let ctx = format!("[[endpoints]][{idx}]");
    reject_unknown_keys(tbl, &["id", "owner_domain", "peer_domain", "bulk_quota"], &ctx)?;
    let id = EndpointId::new(req_u64(tbl, "id", &ctx)?)
        .ok_or_else(|| format!("{ctx}: id must be non-zero"))?;
    let owner_domain = DomainId::new(req_u64(tbl, "owner_domain", &ctx)?)
        .ok_or_else(|| format!("{ctx}: owner_domain must be non-zero"))?;
    let peer_domain = match opt_u64(tbl, "peer_domain", &ctx)? {
        Some(raw) => Some(
            DomainId::new(raw).ok_or_else(|| format!("{ctx}: peer_domain must be non-zero"))?,
        ),
        None => None,
    };
    let tier_b_bulk_quota = u8::try_from(opt_u64(tbl, "bulk_quota", &ctx)?.unwrap_or(0))
        .map_err(|_| format!("{ctx}: bulk_quota exceeds u8"))?;
    Ok(EndpointBootSpec {
        id,
        owner_domain,
        peer_domain,
        tier_b_bulk_quota,
    })
}

fn parse_device_binding(
    tbl: &TomlTable,
    idx: usize,
) -> Result<(String, DeviceBindingSpec), String> {
    let ctx = format!("[[device_bindings]][{idx}]");
    reject_unknown_keys(
        tbl,
        &[
            "name",
            "vendor_id",
            "device_id",
            "class_code_mask",
            "instance_ordinal",
            "isolation",
            "iommu_domain",
            "io_rights",
            "queue_index",
            "max_descriptors",
        ],
        &ctx,
    )?;

    let name = req_str(tbl, "name", &ctx)?.to_owned();
    let vendor_id = u16::try_from(req_u64(tbl, "vendor_id", &ctx)?)
        .map_err(|_| format!("{ctx}: vendor_id exceeds u16"))?;
    let device_id = u16::try_from(opt_u64(tbl, "device_id", &ctx)?.unwrap_or(0))
        .map_err(|_| format!("{ctx}: device_id exceeds u16"))?;
    let class_code_mask = u32::try_from(opt_u64(tbl, "class_code_mask", &ctx)?.unwrap_or(0))
        .map_err(|_| format!("{ctx}: class_code_mask exceeds u32"))?;
    let instance_ordinal = u8::try_from(opt_u64(tbl, "instance_ordinal", &ctx)?.unwrap_or(0))
        .map_err(|_| format!("{ctx}: instance_ordinal exceeds u8"))?;

    let isolation = match req_str(tbl, "isolation", &ctx)? {
        "HardwareIommu" => {
            reject_unknown_keys(
                tbl,
                &[
                    "name",
                    "vendor_id",
                    "device_id",
                    "class_code_mask",
                    "instance_ordinal",
                    "isolation",
                    "iommu_domain",
                    "io_rights",
                ],
                &ctx,
            )?;
            let iommu_domain = DomainId::new(req_u64(tbl, "iommu_domain", &ctx)?)
                .ok_or_else(|| format!("{ctx}: iommu_domain must be non-zero"))?;
            let rights_val = tbl
                .get("io_rights")
                .ok_or_else(|| format!("{ctx}: HardwareIommu requires 'io_rights'"))?;
            let rights = parse_io_class_list(rights_val, &ctx)?;
            DeviceIsolationMode::HardwareIommu {
                iommu_domain,
                rights,
            }
        }
        "ParavirtIoQueue" => {
            reject_unknown_keys(
                tbl,
                &[
                    "name",
                    "vendor_id",
                    "device_id",
                    "class_code_mask",
                    "instance_ordinal",
                    "isolation",
                    "queue_index",
                    "max_descriptors",
                ],
                &ctx,
            )?;
            let queue_index = u16::try_from(opt_u64(tbl, "queue_index", &ctx)?.unwrap_or(0))
                .map_err(|_| format!("{ctx}: queue_index exceeds u16"))?;
            let max_descriptors = u16::try_from(req_u64(tbl, "max_descriptors", &ctx)?)
                .map_err(|_| format!("{ctx}: max_descriptors exceeds u16"))?;
            DeviceIsolationMode::ParavirtIoQueue {
                queue_index,
                max_descriptors,
            }
        }
        other => return Err(format!("{ctx}: unknown isolation mode '{other}'")),
    };

    Ok((
        name,
        DeviceBindingSpec {
            match_rule: PciMatchRule {
                vendor_id,
                device_id,
                class_code_mask,
                instance_ordinal,
            },
            isolation,
        },
    ))
}

fn parse_slot_grant(
    service_idx: u16,
    tbl: &TomlTable,
    entries: &[PreparedEntry],
    binding_by_name: &BTreeMap<String, u16>,
    ctx: &str,
) -> Result<ServiceSlotGrantSpec, String> {
    let slot_num = u32::try_from(req_u64(tbl, "slot", ctx)?)
        .map_err(|_| format!("{ctx}: slot exceeds u32"))?;
    let target_slot = CapSlot(slot_num);
    let kind = req_str(tbl, "kind", ctx)?;

    let grant = match kind {
        "EndpointSend" | "EndpointRecv" | "EndpointSendRecv" => {
            reject_unknown_keys(tbl, &["slot", "kind", "endpoint"], ctx)?;
            let endpoint = EndpointId::new(req_u64(tbl, "endpoint", ctx)?)
                .ok_or_else(|| format!("{ctx}: endpoint must be non-zero"))?;
            let rights = match kind {
                "EndpointSend" => EpRights::Send,
                "EndpointRecv" => EpRights::Recv,
                _ => EpRights::SendRecv,
            };
            BootGrantKind::Endpoint { endpoint, rights }
        }
        "ImageRead" => {
            reject_unknown_keys(tbl, &["slot", "kind", "module"], ctx)?;
            let mod_name = req_str(tbl, "module", ctx)?;
            let (module_id, _) = resolve_module_index(entries, mod_name).ok_or_else(|| {
                format!("{ctx}: ImageRead module '{mod_name}' not found in bundle")
            })?;
            BootGrantKind::ImageRead { module_id }
        }
        "DeviceBinding" => {
            reject_unknown_keys(tbl, &["slot", "kind", "binding"], ctx)?;
            let b_name = req_str(tbl, "binding", ctx)?;
            let &binding_idx = binding_by_name
                .get(b_name)
                .ok_or_else(|| format!("{ctx}: unknown device binding '{b_name}'"))?;
            BootGrantKind::DeviceBinding { binding_idx }
        }
        "TraceSession" => {
            let scope = match req_str(tbl, "scope", ctx)? {
                "System" => {
                    reject_unknown_keys(
                        tbl,
                        &[
                            "slot",
                            "kind",
                            "scope",
                            "rights",
                            "ring_pages_per_cpu",
                            "exclude_owner_domain",
                        ],
                        ctx,
                    )?;
                    TraceScope::System
                }
                "Domain" => {
                    reject_unknown_keys(
                        tbl,
                        &[
                            "slot",
                            "kind",
                            "scope",
                            "domain",
                            "rights",
                            "ring_pages_per_cpu",
                            "exclude_owner_domain",
                        ],
                        ctx,
                    )?;
                    let raw = req_u64(tbl, "domain", ctx)?;
                    let dom = DomainId::new(raw)
                        .ok_or_else(|| format!("{ctx}: TraceScope::Domain domain must be non-zero"))?;
                    TraceScope::Domain(dom)
                }
                "Process" => {
                    reject_unknown_keys(
                        tbl,
                        &[
                            "slot",
                            "kind",
                            "scope",
                            "pid",
                            "rights",
                            "ring_pages_per_cpu",
                            "exclude_owner_domain",
                        ],
                        ctx,
                    )?;
                    let raw = req_u64(tbl, "pid", ctx)?;
                    let pid = ProcessId::new(raw)
                        .ok_or_else(|| format!("{ctx}: TraceScope::Process pid must be non-zero"))?;
                    TraceScope::Process(pid)
                }
                other => return Err(format!("{ctx}: unknown TraceScope '{other}'")),
            };
            let rights_val = tbl
                .get("rights")
                .ok_or_else(|| format!("{ctx}: TraceSession requires 'rights'"))?;
            let rights = parse_trace_class_list(rights_val, ctx)?;
            let ring_pages_per_cpu =
                u16::try_from(opt_u64(tbl, "ring_pages_per_cpu", ctx)?.unwrap_or(16))
                    .map_err(|_| format!("{ctx}: ring_pages_per_cpu exceeds u16"))?;
            let exclude_owner_domain =
                opt_bool(tbl, "exclude_owner_domain", ctx)?.unwrap_or(false);
            BootGrantKind::TraceSession {
                scope,
                rights,
                ring_pages_per_cpu,
                exclude_owner_domain,
            }
        }
        "VfsMount" => {
            reject_unknown_keys(
                tbl,
                &["slot", "kind", "volume_id", "volume_epoch", "rights"],
                ctx,
            )?;
            let volume_id = VolumeId::new(req_u64(tbl, "volume_id", ctx)?)
                .ok_or_else(|| format!("{ctx}: volume_id must be non-zero"))?;
            let volume_epoch = Epoch::new(opt_u64(tbl, "volume_epoch", ctx)?.unwrap_or(1))
                .ok_or_else(|| format!("{ctx}: volume_epoch must be non-zero"))?;
            let rights = match req_str(tbl, "rights", ctx)? {
                "ReadOnly" => MountRights::ReadOnly,
                "ReadWrite" => MountRights::ReadWrite,
                "SnapshotAdmin" => MountRights::SnapshotAdmin,
                other => return Err(format!("{ctx}: unknown MountRights '{other}'")),
            };
            BootGrantKind::VfsMount {
                volume_id,
                volume_epoch,
                rights,
            }
        }
        "SystemShutdown" => {
            reject_unknown_keys(tbl, &["slot", "kind"], ctx)?;
            BootGrantKind::SystemShutdown
        }
        other => return Err(format!("{ctx}: unknown slot grant kind '{other}'")),
    };

    Ok(ServiceSlotGrantSpec {
        service_idx,
        target_slot,
        grant,
    })
}

fn parse_group(
    tbl: &TomlTable,
    idx: usize,
    service_by_name: &BTreeMap<String, u16>,
) -> Result<GroupBootSpec, String> {
    let ctx = format!("[[groups]][{idx}]");
    reject_unknown_keys(tbl, &["id", "domain", "members"], &ctx)?;
    let id = GroupId::new(req_u64(tbl, "id", &ctx)?)
        .ok_or_else(|| format!("{ctx}: id must be non-zero"))?;
    let domain = DomainId::new(req_u64(tbl, "domain", &ctx)?)
        .ok_or_else(|| format!("{ctx}: domain must be non-zero"))?;
    let arr = tbl
        .get("members")
        .and_then(TomlValue::as_array)
        .ok_or_else(|| format!("{ctx}: missing required 'members' array"))?;
    if arr.len() > MAX_BOOT_GROUP_MEMBERS {
        return Err(format!("{ctx}: member count exceeds MAX_BOOT_GROUP_MEMBERS"));
    }
    let mut ordered_service_indices = [0u16; MAX_BOOT_GROUP_MEMBERS];
    for (i, item) in arr.iter().enumerate() {
        let svc_name = item
            .as_str()
            .ok_or_else(|| format!("{ctx}.members[{i}]: expected service name string"))?;
        let &svc_idx = service_by_name
            .get(svc_name)
            .ok_or_else(|| format!("{ctx}: unknown member service '{svc_name}'"))?;
        ordered_service_indices[i] = svc_idx;
    }
    Ok(GroupBootSpec {
        id,
        domain,
        member_count: arr.len() as u32,
        ordered_service_indices,
    })
}

fn parse_edge(
    tbl: &TomlTable,
    idx: usize,
    service_by_name: &BTreeMap<String, u16>,
) -> Result<EdgeBootSpec, String> {
    let ctx = format!("[[edges]][{idx}]");
    reject_unknown_keys(tbl, &["from", "to", "kind"], &ctx)?;
    let from_name = req_str(tbl, "from", &ctx)?;
    let to_name = req_str(tbl, "to", &ctx)?;
    let &from_service_idx = service_by_name
        .get(from_name)
        .ok_or_else(|| format!("{ctx}: unknown 'from' service '{from_name}'"))?;
    let &to_service_idx = service_by_name
        .get(to_name)
        .ok_or_else(|| format!("{ctx}: unknown 'to' service '{to_name}'"))?;
    let kind = match req_str(tbl, "kind", &ctx)? {
        "Link" => EdgeKind::Link,
        "Monitor" => EdgeKind::Monitor,
        "DependsOn" => EdgeKind::DependsOn,
        "MemberOf" => EdgeKind::MemberOf,
        "Observes" => EdgeKind::Observes,
        other => return Err(format!("{ctx}: unknown edge kind '{other}'")),
    };
    Ok(EdgeBootSpec {
        from_service_idx,
        to_service_idx,
        kind,
    })
}

/// Build-time `.note.halos` `CSpaceLayout` (`0x4841_0003`) cross-checker
/// (`BOOT-SUPPLY-CHAIN-SPEC §1.2`, `ARCH-QA-LOG QA-022 §4`).
fn crosscheck_service_cspace_layouts(
    manifest: &SystemBootManifest,
    service_elf_names: &[String],
    parsed_manifests: &[(String, ManifestBuf)],
) -> Result<(), String> {
    let bindings = manifest.device_bindings();
    let grants = manifest.slot_grants();

    for (svc_idx, (svc, elf_name)) in manifest
        .services()
        .iter()
        .zip(service_elf_names.iter())
        .enumerate()
    {
        let svc_name = svc.name_str().unwrap_or("<invalid>");
        let (_, elf_manifest) = parsed_manifests
            .iter()
            .find(|(n, _)| n == elf_name)
            .ok_or_else(|| {
                format!(
                    "service '{svc_name}' references ELF '{elf_name}' with no parsed Berth manifest"
                )
            })?;
        let layout = elf_manifest.validated_cspace_layout().ok_or_else(|| {
            format!(
                "service '{svc_name}' ELF '{elf_name}' missing valid .note.halos CSpaceLayout (0x4841_0003)"
            )
        })?;

        // Cross-check service `ResourceBudget` against ELF `.note.halos` ABI & segments.
        let synthesized = elf_manifest
            .abi
            .synthesized_region_count(elf_manifest.tls.is_some());
        let required_regions = (elf_manifest.segment_count as usize).saturating_add(synthesized);
        if (svc.budget.max_regions as usize) < required_regions {
            return Err(format!(
                "service '{svc_name}' max_regions ({}) is below required segment_count ({}) + synthesized ({synthesized}) for '{elf_name}'",
                svc.budget.max_regions, elf_manifest.segment_count
            ));
        }
        match elf_manifest.abi.flavour {
            ExecFlavour::Stackless { frame_bytes, .. } => {
                if svc.budget.stack_bytes != 0 {
                    return Err(format!(
                        "service '{svc_name}' uses stackless ELF '{elf_name}' and must set stack_bytes = 0 (got {})",
                        svc.budget.stack_bytes
                    ));
                }
                let start_rec_aligned =
                    align_up_u64(core::mem::size_of::<StartRecord>() as u64, 16)
                        .ok_or_else(|| format!("service '{svc_name}': StartRecord alignment overflow"))?;
                let frame_aligned = align_up_u64(u64::from(frame_bytes), 16)
                    .ok_or_else(|| format!("service '{svc_name}': frame_bytes alignment overflow"))?;
                let min_arena = start_rec_aligned
                    .checked_add(frame_aligned)
                    .ok_or_else(|| format!("service '{svc_name}': minimum arena size overflow"))?;
                if svc.budget.arena_bytes < min_arena {
                    return Err(format!(
                        "service '{svc_name}' arena_bytes ({}) is below stackless minimum ({min_arena}) for '{elf_name}' (frame_bytes={frame_bytes})",
                        svc.budget.arena_bytes
                    ));
                }
            }
            ExecFlavour::Stackful { stack_pages } => {
                let min_stack = u64::from(stack_pages)
                    .checked_mul(FRAME_SIZE as u64)
                    .ok_or_else(|| format!("service '{svc_name}': stack_pages size overflow"))?;
                if stack_pages == 0
                    || svc.budget.stack_bytes == 0
                    || !svc.budget.stack_bytes.is_multiple_of(FRAME_SIZE as u64)
                    || svc.budget.stack_bytes < min_stack
                {
                    return Err(format!(
                        "service '{svc_name}' stack_bytes ({}) must be a positive 4 KiB multiple >= {} ({stack_pages} pages) for stackful ELF '{elf_name}'",
                        svc.budget.stack_bytes, min_stack
                    ));
                }
            }
        }

        let mut granted_mask = 0u64;
        for g in grants.iter().filter(|g| g.service_idx as usize == svc_idx) {
            if g.target_slot == CAP_SLOT_HEAP {
                return Err(format!(
                    "service '{svc_name}' attempted to grant immutable CapSlot(0) HEAP"
                ));
            }
            let spec = layout.find_slot(g.target_slot).ok_or_else(|| {
                format!(
                    "service '{svc_name}' grants CapSlot({}) not declared in '{elf_name}' .note.halos CSpaceLayout",
                    g.target_slot.0
                )
            })?;
            if spec.is_lease_target() {
                return Err(format!(
                    "service '{svc_name}' CapSlot({}) is SLOT_FLAG_LEASE_TARGET and cannot be statically pre-populated at boot",
                    g.target_slot.0
                ));
            }

            let kind_ok = match g.grant {
                BootGrantKind::Endpoint { rights, .. } => match rights {
                    EpRights::Send => spec.expected_kind == ExpectedCapKind::EndpointSend,
                    EpRights::Recv => spec.expected_kind == ExpectedCapKind::EndpointRecv,
                    EpRights::SendRecv => spec.expected_kind == ExpectedCapKind::EndpointSendRecv,
                },
                BootGrantKind::ImageRead { .. } => {
                    spec.expected_kind == ExpectedCapKind::ImageRead
                }
                BootGrantKind::DeviceBinding { binding_idx } => {
                    match bindings[binding_idx as usize].isolation {
                        DeviceIsolationMode::HardwareIommu { rights, .. } => {
                            spec.expected_kind == ExpectedCapKind::DeviceIo
                                && IoClass::from_bits(spec.rights_mask)
                                    .is_some_and(|req| req.is_subset_of(rights))
                        }
                        DeviceIsolationMode::ParavirtIoQueue { .. } => {
                            spec.expected_kind == ExpectedCapKind::IoQueue
                        }
                    }
                }
                BootGrantKind::TraceSession { rights, .. } => {
                    spec.expected_kind == ExpectedCapKind::TraceSession
                        && TraceClass::from_bits(spec.rights_mask)
                            .is_some_and(|req| req.is_subset_of(rights))
                }
                BootGrantKind::VfsMount { rights, .. } => {
                    spec.expected_kind == ExpectedCapKind::VfsMount
                        && MountRights::from_u8(spec.rights_mask)
                            .is_some_and(|req| (req as u8) <= (rights as u8))
                }
                BootGrantKind::SystemShutdown => {
                    spec.expected_kind == ExpectedCapKind::SystemShutdown
                }
            };

            if !kind_ok {
                return Err(format!(
                    "service '{svc_name}' CapSlot({}) grant {:?} mismatches '{elf_name}' CSpaceLayout {:?}",
                    g.target_slot.0, g.grant, spec
                ));
            }
            granted_mask |= 1u64 << g.target_slot.0;
        }

        // Verify every mandatory non-heap slot declared in `.note.halos` was populated.
        for spec in layout.slots() {
            if spec.slot == 0 || spec.is_optional() {
                continue;
            }
            if (granted_mask & (1u64 << spec.slot)) == 0 {
                return Err(format!(
                    "service '{svc_name}' missing mandatory CapSlot({}) ({:?}) declared in '{elf_name}' .note.halos CSpaceLayout",
                    spec.slot, spec.expected_kind
                ));
            }
        }
    }

    Ok(())
}

// ── TOML field & bitflag parsing helpers ──

#[inline]
fn align_up_u64(val: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    val.checked_add(align - 1).map(|v| v & !(align - 1))
}

fn reject_unknown_keys(tbl: &TomlTable, allowed: &[&str], ctx: &str) -> Result<(), String> {
    for k in tbl.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{ctx}: unknown key '{k}'"));
        }
    }
    Ok(())
}

fn req_str<'a>(tbl: &'a TomlTable, key: &str, ctx: &str) -> Result<&'a str, String> {
    tbl.get(key)
        .and_then(TomlValue::as_str)
        .ok_or_else(|| format!("{ctx}: missing required string key '{key}'"))
}

fn opt_str<'a>(tbl: &'a TomlTable, key: &str, ctx: &str) -> Result<Option<&'a str>, String> {
    match tbl.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| format!("{ctx}: key '{key}' must be a string")),
    }
}

fn req_u64(tbl: &TomlTable, key: &str, ctx: &str) -> Result<u64, String> {
    tbl.get(key)
        .and_then(TomlValue::as_u64)
        .ok_or_else(|| format!("{ctx}: missing required integer key '{key}'"))
}

fn opt_u64(tbl: &TomlTable, key: &str, ctx: &str) -> Result<Option<u64>, String> {
    match tbl.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("{ctx}: key '{key}' must be an integer")),
    }
}

fn opt_bool(tbl: &TomlTable, key: &str, ctx: &str) -> Result<Option<bool>, String> {
    match tbl.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| format!("{ctx}: key '{key}' must be a boolean")),
    }
}

fn parse_cap_class_list(val: &TomlValue, ctx: &str) -> Result<CapClass, String> {
    let arr = val
        .as_array()
        .ok_or_else(|| format!("{ctx}: allowed_cap_classes must be an array"))?;
    let mut bits = 0u8;
    for item in arr {
        let name = item
            .as_str()
            .ok_or_else(|| format!("{ctx}: cap class entries must be strings"))?;
        bits |= match name {
            "PROC_LIFECYCLE" => CapClass::PROC_LIFECYCLE.0,
            "CONSTRUCT" => CapClass::CONSTRUCT.0,
            "IPC_ROUTE" => CapClass::IPC_ROUTE.0,
            "OBSERVE" => CapClass::OBSERVE.0,
            "SANDBOX" => CapClass::SANDBOX.0,
            "IMAGE_READ" => CapClass::IMAGE_READ.0,
            "ENDPOINT_SEND" => CapClass::ENDPOINT_SEND.0,
            "ENDPOINT_RECV" => CapClass::ENDPOINT_RECV.0,
            "SENTINEL_CORE" => CapClass::SENTINEL_CORE.0,
            "ALL" => CapClass::ALL.0,
            other => return Err(format!("{ctx}: unknown CapClass '{other}'")),
        };
    }
    Ok(CapClass(bits))
}

fn parse_io_class_list(val: &TomlValue, ctx: &str) -> Result<IoClass, String> {
    let arr = val
        .as_array()
        .ok_or_else(|| format!("{ctx}: io classes must be an array"))?;
    let mut bits = 0u8;
    for item in arr {
        let name = item
            .as_str()
            .ok_or_else(|| format!("{ctx}: io class entries must be strings"))?;
        bits |= match name {
            "MMIO" => IoClass::MMIO.0,
            "DMA" => IoClass::DMA.0,
            "IRQ" => IoClass::IRQ.0,
            "ALL" => IoClass::ALL.0,
            other => return Err(format!("{ctx}: unknown IoClass '{other}'")),
        };
    }
    Ok(IoClass(bits))
}

fn parse_trace_class_list(val: &TomlValue, ctx: &str) -> Result<TraceClass, String> {
    let arr = val
        .as_array()
        .ok_or_else(|| format!("{ctx}: trace classes must be an array"))?;
    let mut bits = 0u8;
    for item in arr {
        let name = item
            .as_str()
            .ok_or_else(|| format!("{ctx}: trace class entries must be strings"))?;
        bits |= match name {
            "READ_RING" => TraceClass::READ_RING.0,
            "CONFIGURE" => TraceClass::CONFIGURE.0,
            "ALL" => TraceClass::ALL.0,
            other => return Err(format!("{ctx}: unknown TraceClass '{other}'")),
        };
    }
    Ok(TraceClass(bits))
}

fn parse_trace_scope_ceiling(raw: &str, ctx: &str) -> Result<TraceScopeCeiling, String> {
    match raw {
        "None" => Ok(TraceScopeCeiling::None),
        "OwnDomain" => Ok(TraceScopeCeiling::OwnDomain),
        "System" => Ok(TraceScopeCeiling::System),
        other => Err(format!("{ctx}: unknown TraceScopeCeiling '{other}'")),
    }
}
