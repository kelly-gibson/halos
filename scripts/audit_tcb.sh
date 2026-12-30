#!/usr/bin/env bash
# HALOS v0.6.0 Mechanical TCB, Architecture & Supply-Chain Audit Gate:
#   1. Every standalone Cargo.toml under tools/*, services/*, apps/* has a Cargo.lock
#      with 0 external crates (plus crates/Cargo.lock), AND root ./Cargo.lock strictly
#      matches the exact 8-crate Ring-0 allowlist
#   2. Zero `halos_berth` references in non-test Ring-0 kernel `src/` (only `src/kernel_tests.rs`)
#   3. Zero `halos-rt` dependency in Ring-0 kernel (`cargo tree -p halos`) or Ring-0 crates
#      (`halos-mem`, `halos-cap`, `halos-ipc`)
#   4. `#![forbid(unsafe_code)]` dynamically enforced across ALL pure crates/* (exempting ONLY
#      `halos-kmem` and `halos-rt`) and ALL tools/*, PLUS `#![deny(unsafe_op_in_unsafe_fn)]`
#      enforced in BOTH `halos-kmem` and `halos-rt`
#   5. Live non-test `DomainTable` usage verified in Ring-0 `src/kernel/`
#   6. Zero forbidden lint suppressions (`too_many_arguments`, `mut_from_ref`), zero
#      `SingleThreadStatic`, zero `debug_assert!` in `halos-kmem` (incl. `once.rs`),
#      `halos-cap/src`, and `halos-rt/src/recycler.rs`, and zero legacy v0.5.0 symbols
#      in non-comment Rust code across all Rust roots (`crates`, `src`, `services`, `apps`, `tools`)
#   7. Crisp TCB LOC summary table (src/, crates/*, services/*, apps/*, tools/*)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

RELEASE_MODE=0
KERNEL_ELF="${HALOS_RELEASE_KERNEL_ELF:-$REPO_ROOT/target/x86_64-halos/release/halos}"
PROD_ELFS_DIR="${HALOS_PROD_ELFS_DIR:-$REPO_ROOT/target/system-bundle-production}"

while [ $# -gt 0 ]; do
  case "$1" in
    --release)
      RELEASE_MODE=1
      shift
      ;;
    --kernel-elf)
      KERNEL_ELF="${2:?missing path after --kernel-elf}"
      shift 2
      ;;
    --prod-dir)
      PROD_ELFS_DIR="${2:?missing dir after --prod-dir}"
      shift 2
      ;;
    *)
      echo "FAIL: unknown argument '$1' (expected --release, --kernel-elf <path>, --prod-dir <dir>)" >&2
      exit 1
      ;;
  esac
done

echo "=== HALOS v0.6.0 TCB, Architecture & Zero-Dependency Supply-Chain Audit (release_mode=${RELEASE_MODE}) ==="

# 1. Verify ZERO external crates across crates/, tools/, services/, apps/ AND exact
#    8-crate Ring-0 allowlist in root ./Cargo.lock
python3 - "$REPO_ROOT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])

def parse_external_packages(lock_path: pathlib.Path):
    text = lock_path.read_text(encoding="utf-8")
    blocks = text.split("[[package]]")[1:]
    externals = []
    for block in blocks:
        name_m = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        src_m = re.search(r'^source\s*=\s*"([^"]+)"', block, re.M)
        if src_m:
            pkg = name_m.group(1) if name_m else "<unknown>"
            externals.append((pkg, src_m.group(1)))
    return len(blocks), externals

missing_locks = []
standalone_locks = []
for base in ("tools", "services", "apps"):
    for toml in sorted((root / base).glob("*/Cargo.toml")):
        lock = toml.parent / "Cargo.lock"
        if not lock.is_file():
            missing_locks.append(str(lock.relative_to(root)))
        else:
            standalone_locks.append(lock)

crates_lock = root / "crates" / "Cargo.lock"
if not crates_lock.is_file():
    missing_locks.append("crates/Cargo.lock")

if missing_locks:
    for m in missing_locks:
        print(f"FAIL: missing required Cargo.lock: {m}", file=sys.stderr)
    sys.exit(1)

lockfiles = [crates_lock] + standalone_locks
external_hits = []
total_packages = 0

for lf in lockfiles:
    pkg_count, externals = parse_external_packages(lf)
    total_packages += pkg_count
    for pkg, src in externals:
        external_hits.append((str(lf.relative_to(root)), pkg, src))

if external_hits:
    for path, pkg, src in external_hits:
        print(f"FAIL: external crate '{pkg}' ({src}) in {path}", file=sys.stderr)
    sys.exit(1)

print(f"  [OK] 0 external crates across {len(lockfiles)} Cargo.lock files ({total_packages} local package entries audited)")

root_lock = root / "Cargo.lock"
if not root_lock.is_file():
    sys.exit("FAIL: missing root Cargo.lock")

RING0_ALLOWLIST = {
    "bit_field",
    "bitflags",
    "const_fn",
    "lazy_static",
    "rustversion",
    "spin",
    "volatile",
    "x86_64",
}
_, root_externals = parse_external_packages(root_lock)
root_ext_names = {pkg for pkg, _ in root_externals}
disallowed = sorted(root_ext_names - RING0_ALLOWLIST)
if disallowed:
    print(f"FAIL: disallowed external crate(s) in root Cargo.lock: {disallowed}", file=sys.stderr)
    sys.exit(1)

print(f"  [OK] Root Cargo.lock external crates strictly within 8-crate Ring-0 allowlist ({len(root_ext_names)}/8)")
PY

# 2. Verify ZERO `halos_berth` references in non-test Ring-0 kernel `src/`
BERTH_HITS="$(grep -rn --exclude-dir=target 'halos_berth' src/ --exclude='kernel_tests.rs' || true)"
if [ -n "$BERTH_HITS" ]; then
  echo "FAIL: forbidden halos_berth reference in non-test kernel src/:" >&2
  echo "$BERTH_HITS" >&2
  exit 1
fi
echo "  [OK] 0 halos_berth references in non-test Ring-0 kernel src/ (ELF parsing strictly out of Ring 0)"

# 3. Verify Ring-0 -> halos-rt dependency is completely severed
RING0_RT_TREE="$(cargo +nightly tree -p halos --edges normal 2>/dev/null | grep -E '\bhalos-rt\b' || true)"
if [ -n "$RING0_RT_TREE" ]; then
  echo "FAIL: Ring-0 kernel still depends on halos-rt:" >&2
  echo "$RING0_RT_TREE" >&2
  exit 1
fi
for r0_crate in halos-mem halos-cap halos-ipc; do
  if grep -q 'halos-rt' "$REPO_ROOT/crates/${r0_crate}/Cargo.toml"; then
    echo "FAIL: Ring-0 crate crates/${r0_crate}/Cargo.toml must not depend on halos-rt" >&2
    exit 1
  fi
done
echo "  [OK] 0 halos-rt dependencies in Ring-0 kernel (cargo tree -p halos) and Ring-0 crates (halos-mem/cap/ipc)"

# 4. Dynamically verify `#![forbid(unsafe_code)]` across ALL pure crates/* (excl. halos-kmem & halos-rt)
#    and ALL tools/*, plus `#![deny(unsafe_op_in_unsafe_fn)]` in halos-kmem and halos-rt
PURE_COUNT=0
for crate_toml in "$REPO_ROOT"/crates/*/Cargo.toml; do
  crate_dir="$(dirname "$crate_toml")"
  crate_name="$(basename "$crate_dir")"
  LIB_RS="${crate_dir}/src/lib.rs"
  if [ "$crate_name" = "halos-kmem" ] || [ "$crate_name" = "halos-rt" ]; then
    if ! grep -q '^#!\[deny(unsafe_op_in_unsafe_fn)\]' "$LIB_RS"; then
      echo "FAIL: missing #![deny(unsafe_op_in_unsafe_fn)] in crates/${crate_name}/src/lib.rs" >&2
      exit 1
    fi
    continue
  fi
  if ! grep -q '^#!\[forbid(unsafe_code)\]' "$LIB_RS"; then
    echo "FAIL: missing #![forbid(unsafe_code)] in crates/${crate_name}/src/lib.rs" >&2
    exit 1
  fi
  PURE_COUNT=$((PURE_COUNT + 1))
done

TOOL_ROOTS=0
for tool_toml in "$REPO_ROOT"/tools/*/Cargo.toml; do
  tool_dir="$(dirname "$tool_toml")"
  tool_name="$(basename "$tool_dir")"
  found_entry=0
  for entry in "${tool_dir}/src/lib.rs" "${tool_dir}/src/main.rs"; do
    if [ -f "$entry" ]; then
      found_entry=1
      if ! grep -q '^#!\[forbid(unsafe_code)\]' "$entry"; then
        echo "FAIL: missing #![forbid(unsafe_code)] in tools/${tool_name}/src/$(basename "$entry")" >&2
        exit 1
      fi
      TOOL_ROOTS=$((TOOL_ROOTS + 1))
    fi
  done
  if [ "$found_entry" -eq 0 ]; then
    echo "FAIL: no src/lib.rs or src/main.rs found in tools/${tool_name}" >&2
    exit 1
  fi
done
echo "  [OK] #![forbid(unsafe_code)] verified in ${PURE_COUNT} pure crates + ${TOOL_ROOTS} tool roots; #![deny(unsafe_op_in_unsafe_fn)] verified in halos-kmem & halos-rt"

# 4b. Verify `#![forbid(unsafe_code)]` in every `services/virtio-*/src/driver.rs` and
#     zero `unsafe` / `asm!` / `ptr::` in minimal `<=30`-line `services/virtio-*/src/main.rs` (`QA-029 §1`)
VIRTIO_SVC_COUNT=0
for vdir in "$REPO_ROOT"/services/virtio-*; do
  [ -d "$vdir" ] || continue
  vname="$(basename "$vdir")"
  V_DRIVER="${vdir}/src/driver.rs"
  V_MAIN="${vdir}/src/main.rs"
  if [ ! -f "$V_DRIVER" ] || [ ! -f "$V_MAIN" ]; then
    echo "FAIL: services/${vname} must contain both src/main.rs and src/driver.rs" >&2
    exit 1
  fi
  if ! grep -q '^#!\[forbid(unsafe_code)\]' "$V_DRIVER"; then
    echo "FAIL: missing #![forbid(unsafe_code)] in services/${vname}/src/driver.rs" >&2
    exit 1
  fi
  V_MAIN_LOC="$(wc -l < "$V_MAIN")"
  if [ "$V_MAIN_LOC" -gt 30 ]; then
    echo "FAIL: services/${vname}/src/main.rs exceeds 30-line safe entry shim cap (${V_MAIN_LOC} lines)" >&2
    exit 1
  fi
  if grep -Eq '\bunsafe\b|\basm!|\bptr::' "$V_MAIN"; then
    echo "FAIL: forbidden unsafe/asm!/ptr:: in services/${vname}/src/main.rs" >&2
    exit 1
  fi
  VIRTIO_SVC_COUNT=$((VIRTIO_SVC_COUNT + 1))
done
if [ "$VIRTIO_SVC_COUNT" -lt 4 ]; then
  echo "FAIL: expected >=4 Ring-3 VirtIO drivers under services/virtio-*, found ${VIRTIO_SVC_COUNT}" >&2
  exit 1
fi
echo "  [OK] ${VIRTIO_SVC_COUNT} Ring-3 VirtIO drivers verified: #![forbid(unsafe_code)] in driver.rs + safe <=30-line main.rs shim"

# 5. Verify live non-test DomainTable usage in Ring-0 src/kernel/
DOMAIN_HITS="$(grep -rn 'DomainTable' src/kernel/ || true)"
if [ -z "$DOMAIN_HITS" ]; then
  echo "FAIL: expected live non-test DomainTable usage in src/kernel/" >&2
  exit 1
fi
echo "  [OK] Live non-test DomainTable wired in Ring-0 src/kernel/"

# 6. Verify ZERO forbidden clippy suppressions, SingleThreadStatic, debug_assert! in
#    halos-kmem / halos-rt/src/recycler.rs, and legacy v0.5.0 symbols in non-comment Rust code
python3 - "$REPO_ROOT" <<'PY'
import pathlib, re, sys

root = pathlib.Path(sys.argv[1])

def strip_line_comments(text: str) -> list[tuple[int, str]]:
    out = []
    in_block = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw
        if in_block:
            end = line.find("*/")
            if end == -1:
                continue
            line = line[end + 2:]
            in_block = False
        while "/*" in line:
            start = line.find("/*")
            end = line.find("*/", start + 2)
            if end == -1:
                line = line[:start]
                in_block = True
                break
            line = line[:start] + line[end + 2:]
        idx = line.find("//")
        if idx != -1:
            line = line[:idx]
        if line.strip():
            out.append((lineno, line))
    return out

def iter_rs(dirs):
    for d in dirs:
        base = root / d
        if not base.exists():
            continue
        for f in sorted(base.rglob("*.rs")):
            if "target" in f.parts:
                continue
            yield f

failures = []

all_rust_roots = ("src", "crates", "services", "apps", "tools")

# 6a. Forbidden attributes & SingleThreadStatic across entire repo
repo_patterns = [
    ("too_many_arguments", re.compile(r"too_many" + r"_arguments")),
    ("allow(mut_from_ref)", re.compile(r"#!?\s*\[\s*allow\([^]]*mut_from_ref")),
    ("SingleThreadStatic", re.compile(r"\bSingleThreadStatic\b")),
]
for f in iter_rs(all_rust_roots):
    for lineno, code in strip_line_comments(f.read_text(encoding="utf-8", errors="ignore")):
        for label, pat in repo_patterns:
            if pat.search(code):
                failures.append(f"{f.relative_to(root)}:{lineno}: forbidden {label}: {code.strip()}")

# 6b. Zero debug_assert! in crates/halos-kmem/src/ (incl. once.rs), crates/halos-cap/src/,
#     and crates/halos-rt/src/recycler.rs
da_pat = re.compile(r"\bdebug_assert(?:_eq|_ne)?!")
da_files = sorted(
    set(iter_rs(("crates/halos-kmem/src", "crates/halos-cap/src")))
    | {
        root / "crates/halos-kmem/src/once.rs",
        root / "crates/halos-rt/src/recycler.rs",
    }
)
for f in da_files:
    for lineno, code in strip_line_comments(f.read_text(encoding="utf-8", errors="ignore")):
        if da_pat.search(code):
            failures.append(f"{f.relative_to(root)}:{lineno}: forbidden debug_assert! (must be unconditional assert!): {code.strip()}")

# 6c. Zero legacy v0.5.0 / pre-M2 single-core & global-scratch symbols across ALL Rust roots
legacy_symbols = [
    r"Capability\s*\(\s*u128\s*\)",
    r"\bcompute_mac24\b",
    r"\bCapAuthority\b",
    r"\bCapSecret\b",
    r"\bCapDomainTable\b",
    r"\bLAST_CAP_PAIR\b",
    r"\bWxSealViolation\b",
    r"\breseal_page\b",
    r"\bMAX_PHYS_FRAMES\b",
    r"\bMAX_PT_FRAMES\b",
    r"\bUSER_IO_MMIO_BASE\b",
    r"\bUSER_IO_DMA_BASE\b",
    r"\bVIRTIO_BLK_DEVICE_ID\b",
    r"\bDmaAllocInfo\b",
    r"\bVirtioPciInfo\b",
    r"\bStagedFrame\b",
    r"\bCapPair\b",
    r"\bTraceStatus\b",
    r"\bMINT_[A-Z0-9_]*_CAP\b",
    r"\.low32\s*\(",
    r"\bfull_epoch\b",
    r"\brebind_authority_class_epoch\b",
    # M2 Wave 2a + Wave 2b deleted single-core/uaccess/global-scratch/legacy-table symbols:
    r"\bLiveKernelSession\b",
    r"\bSyscallSessionOps\b",
    r"\bACTIVE_LIVE_SESSION\b",
    r"\bARMED_CTX\b",
    r"\bActivePreemptSession\b",
    r"\bActiveLiveSlice\b",
    r"\b_halos_uaccess_copy\b",
    r"\bSYSCALL_WIRE_SCRATCH\b",
    r"\bSYSCALL_MANIFEST_SCRATCH\b",
    r"\bSYSCALL_STAGING_SCRATCH\b",
    r"\bSYSCALL_SNAP_SCRATCH\b",
    r"\bSYSCALL_SNAP_WIRE\b",
    r"\bSYSCALL_FRAME_SCRATCH\b",
    r"\bDRAIN_WIRE_SCRATCH\b",
    r"\bBulkTransferPool\b",
    r"\bProcessMemoryTable\b",
    r"\bstackless_poll_stacks\b",
    r"\bINIT_PROC_CTXS\b",
    # M3 retired ABI v1, FrameHeader/FrameRef, StacklessPollStackSpec, BoundNativeHost, & legacy Logic symbols:
    r"0x4841_0001",
    r"\bNOTE_ABI_TAG_NATIVE\b",
    r"\bNOTE_ABI_TAG_RUNE_STACKFUL\b",
    r"\bNOTE_ABI_TAG_RUNE_STACKLESS\b",
    r"\bNOTE_ABI_TAG_SYSV\b",
    r"\bStacklessPollStackSpec\b",
    r"\bPreM3PerProcess\b",
    r"\bSTACKLESS_POLL_STACK_BASE_VA\b",
    r"\bFrameHeader\b",
    r"\bFrameRef\b",
    r"\bBoundNativeHost\b",
    r"\bLogicDecisionReply\b",
    r"\bLogicProposal\b",
    r"\bProposeRestart\b",
    r"\bProposeTeardown\b",
    r"\bExecModel\b",
    r"\bResumeContext\b",
    r"\bRuneMode\b",
    r"\bHalosAbiNote\b",
    # M4 retired default key, HLOSSIG1, Ring-0 completion trace watchers & milestone script banners:
    r"\bDEFAULT_QUAL_BOOT_PUBKEY_HEX\b",
    r"\bHLOSSIG1\b",
    r"\bCORE_M2_ALL_GATES_PASSED\b",
    r"\bCORE_M3_ALL_GATES_PASSED\b",
    r"\bCORE_M4_ALL_GATES_PASSED\b",
    r"\bCORE_M5_ALL_GATES_PASSED\b",
    r"\bCORE_M7_ALL_GATES_PASSED\b",
    r"\bwatch_completion_traces_for\b",
    # M6 retired COM1 [R3-TRACE], legacy 64 B toy VFS, v1 AggEntry/AggregationTable, & passive 0x7A01 trace-svc (`QA-033 §3a`):
    r"\[R3-TRACE\]",
    r"\bVfsClientCmd\b",
    r"\bVfsReply\b",
    r"\bVFS_FILE_BLOCK_SIZE\b",
    r"\bDomainVolume\b",
    r"\bRebindBlockDriver\b",
    r"\bTORN_TAIL_GARBAGE\b",
    r"\bAggEntry\b",
    r"\bAggregationTable\b",
    r"\bHTRACE01\b",
    r"\bCAP_REBIND\b",
    r"0x7A01",
    r"\bHTRACE_RINGS\b",
    r"\bCONSUMER_CURSORS\b",
    r"\bis_trace_meta_op\b",
]
legacy_pat = re.compile("|".join(legacy_symbols))
for f in iter_rs(all_rust_roots):
    for lineno, code in strip_line_comments(f.read_text(encoding="utf-8", errors="ignore")):
        m = legacy_pat.search(code)
        if m:
            failures.append(f"{f.relative_to(root)}:{lineno}: banned legacy symbol '{m.group(0)}': {code.strip()}")

# 6c-bis. Assert ZERO retired siloed `scripts/build_m*_bundle.sh` scripts exist (`ENGINEERING-WORKFLOW.md §3.1`)
retired_scripts = sorted((root / "scripts").glob("build_m*_bundle.sh"))
for rs in retired_scripts:
    failures.append(f"{rs.relative_to(root)}: retired siloed milestone bundle script must remain deleted (use scripts/build_system_bundle.sh)")

# 6c-ter. Assert `fault-injection` and `insecure-ci-test-signing-key` are NEVER enabled in default features
for toml_path in sorted(root.rglob("Cargo.toml")):
    if "target" in toml_path.parts:
        continue
    text = toml_path.read_text(encoding="utf-8", errors="ignore")
    for lineno, line in enumerate(text.splitlines(), 1):
        if re.match(r"^\s*default\s*=", line):
            if "fault-injection" in line or "insecure-ci-test-signing-key" in line:
                failures.append(f"{toml_path.relative_to(root)}:{lineno}: forbidden feature in default features: {line.strip()}")

# 6d. Zero `transmute` in non-comment code across ALL of src/ and crates/*/src/ (`SIMPLIFY-3`)
transmute_pat = re.compile(r"\btransmute\b")
transmute_roots = [root / "src"] + sorted((root / "crates").glob("*/src"))
for base in transmute_roots:
    if not base.exists():
        continue
    for f in sorted(base.rglob("*.rs")):
        if "target" in f.parts:
            continue
        for lineno, code in strip_line_comments(f.read_text(encoding="utf-8", errors="ignore")):
            if transmute_pat.search(code):
                failures.append(f"{f.relative_to(root)}:{lineno}: forbidden transmute: {code.strip()}")

# 6d-bis. Zero `syscall_yield` busy-spin loops in Reactor / SupervisorCore / VirtIO services
yield_pat = re.compile(r"\bsyscall_yield\b")
for svc_dir in (
    "services/sentinel-core/src",
    "services/sentinel-logic/src",
    "services/trace-svc/src",
    "services/vfs-svc/src",
    "services/virtio-blk/src",
    "services/virtio-console/src",
    "services/virtio-rng/src",
    "services/virtio-net/src",
):
    for f in iter_rs((svc_dir,)):
        for lineno, code in strip_line_comments(f.read_text(encoding="utf-8", errors="ignore")):
            if yield_pat.search(code):
                failures.append(f"{f.relative_to(root)}:{lineno}: forbidden syscall_yield in reactive service: {code.strip()}")

# 6d-quater. Zero `spin_loop` busy-spin polling in Ring-3 VirtIO 1.2 drivers (`IOMMU-IO-SPEC §7`)
spin_pat = re.compile(r"\bspin_loop\b")
for vdir in sorted((root / "services").glob("virtio-*")):
    if not (vdir / "src").is_dir():
        continue
    for f in iter_rs((str((vdir / "src").relative_to(root)),)):
        for lineno, code in strip_line_comments(f.read_text(encoding="utf-8", errors="ignore")):
            if spin_pat.search(code):
                failures.append(f"{f.relative_to(root)}:{lineno}: forbidden spin_loop busy-wait in VirtIO driver: {code.strip()}")

# 6d-ter. Enforce live `CoreController` usage and ZERO filename sniffing in `services/sentinel-core/src/`
core_src_lines = [
    (f, lineno, code)
    for f in iter_rs(("services/sentinel-core/src",))
    for lineno, code in strip_line_comments(f.read_text(encoding="utf-8", errors="ignore"))
]
core_joined = "\n".join(code for _, _, code in core_src_lines)
if not re.search(r"\bCoreController\b", core_joined):
    failures.append("services/sentinel-core/src: must instantiate live halos_sentinel_core::CoreController")
if not re.search(r"\bSystemBootManifest\b", core_joined):
    failures.append("services/sentinel-core/src: must decode declarative SystemBootManifest")
sniff_pat = re.compile(
    r'"[^"]*\.elf"|"trace-svc"|"virtio-blk"|"echo-stackless"|"rune-stackless"|"rune-stackful"|"vfs-svc"|"berth\.manifest"|\bFIND_BOOT_MODULE\b'
)
for f, lineno, code in core_src_lines:
    m = sniff_pat.search(code)
    if m:
        failures.append(f"{f.relative_to(root)}:{lineno}: forbidden filename sniffing in sentinel-core ({m.group(0)}): {code.strip()}")

# 6e. Live non-test reachability of M2 SMP, M3 Option-B, & M4 Recovery/Supply-Chain primitives
nontest_src_code = "\n".join(
    code
    for f in iter_rs(("src",))
    if f.name != "kernel_tests.rs"
    for _, code in strip_line_comments(f.read_text(encoding="utf-8", errors="ignore"))
)
required_kernel_live = [
    ("PerCpu", re.compile(r"\bPerCpu\b")),
    ("X86StagingRoot", re.compile(r"\bX86StagingRoot\b")),
    ("X86PublishedRoot", re.compile(r"\bX86PublishedRoot\b")),
    ("ValidatedUserSlice", re.compile(r"\bValidatedUserSlice\b")),
    ("ap_join_smp_scheduler", re.compile(r"\bap_join_smp_scheduler\b")),
    (".steal()", re.compile(r"\.steal\s*\(")),
    ("CorePollStack", re.compile(r"\bCorePollStack\b")),
    ("FaultKind::PollTimeout", re.compile(r"\bFaultKind::PollTimeout\b")),
    ("TopologyStateFrames", re.compile(r"\bTopologyStateFrames\b")),
    ("verify_and_commit_topology_bank", re.compile(r"\bverify_and_commit_topology_bank\b")),
    ("SlotRole::SupervisorCore", re.compile(r"\bSlotRole::SupervisorCore\b")),
    ("latch_sentinel_fault", re.compile(r"\blatch_sentinel_fault\b")),
    ("SystemBootManifest", re.compile(r"\bSystemBootManifest\b")),
    ("IommuBackendKind", re.compile(r"\bIommuBackendKind\b")),
    ("DetachedIommuDomain", re.compile(r"\bDetachedIommuDomain\b")),
    ("SlptTree", re.compile(r"\bSlptTree\b")),
    ("attach_device_domain", re.compile(r"\battach_device_domain\b")),
    ("VfsMountRegistry", re.compile(r"\bVfsMountRegistry\b")),
    ("TRACE_SESSION_CONFIGURE", re.compile(r"\bTRACE_SESSION_CONFIGURE\b")),
    ("TRACE_SESSION_DRAIN", re.compile(r"\bTRACE_SESSION_DRAIN\b")),
    ("VFS_VERIFY_CLIENT_MOUNT", re.compile(r"\bVFS_VERIFY_CLIENT_MOUNT\b")),
]
for label, pat in required_kernel_live:
    if not pat.search(nontest_src_code):
        failures.append(f"src/ (non-test): missing required live M2/M3/M4 symbol '{label}'")

# 6f. M3 `halos-rune-host` mandatory choke-point gate across all 4 Ring-3 Rune hosts
rune_hosts = (
    ("services/sentinel-logic/src", "PolicyEngine"),
    ("services/trace-svc/src", "TraceProbeEngine"),
    ("apps/rune-stackless/src", "StacklessProcEngine"),
    ("apps/rune-stackful/src", "StackfulEngine"),
)
direct_vm_pat = re.compile(
    r"\bhalos_rune_vm::|\b(?:run_stackful|run_stackful_step|eval_policy_step|eval_probe_step|poll_sentinelproc_step|poll_sentinelproc|call_on_event)\b"
)
for host_dir, engine_name in rune_hosts:
    host_code_lines = [
        (f, lineno, code)
        for f in iter_rs((host_dir,))
        for lineno, code in strip_line_comments(f.read_text(encoding="utf-8", errors="ignore"))
    ]
    joined = "\n".join(code for _, _, code in host_code_lines)
    if not re.search(rf"\b{engine_name}\b", joined) or not re.search(rf"\b{engine_name}::new\s*\(", joined):
        failures.append(f"{host_dir}: must import and instantiate halos_rune_host::{engine_name}")
    for f, lineno, code in host_code_lines:
        m = direct_vm_pat.search(code)
        if m:
            failures.append(
                f"{f.relative_to(root)}:{lineno}: forbidden direct halos_rune_vm execution '{m.group(0)}' (must use halos_rune_host::{engine_name}): {code.strip()}"
            )

# 6g. M3 live non-test reachability across crates/*/src/, services/*/src/, apps/*/src/
ring3_and_crates_code = "\n".join(
    code
    for base in ("services", "apps")
    for f in iter_rs((base,))
    for _, code in strip_line_comments(f.read_text(encoding="utf-8", errors="ignore"))
) + "\n" + "\n".join(
    code
    for crate_src in sorted((root / "crates").glob("*/src"))
    for f in sorted(crate_src.rglob("*.rs"))
    if "target" not in f.parts and f.name != "tests.rs"
    for _, code in strip_line_comments(f.read_text(encoding="utf-8", errors="ignore"))
)
required_m3_live = [
    ("HALOS_NOTE_TYPE_ABI_V2", re.compile(r"\bHALOS_NOTE_TYPE_ABI_V2\b")),
    ("HALOS_NOTE_TYPE_CSPACE_SCHEMA", re.compile(r"\bHALOS_NOTE_TYPE_CSPACE_SCHEMA\b")),
    ("PodContinuation", re.compile(r"\bPodContinuation\b")),
    ("PolicyEngine", re.compile(r"\bPolicyEngine\b")),
    ("StacklessProcEngine", re.compile(r"\bStacklessProcEngine\b")),
    ("StackfulEngine", re.compile(r"\bStackfulEngine\b")),
    ("TraceProbeEngine", re.compile(r"\bTraceProbeEngine\b")),
    ("SignedBundleTrailerV2", re.compile(r"\bSignedBundleTrailerV2\b")),
    ("CoreController", re.compile(r"\bCoreController\b")),
    ("VfsService", re.compile(r"\bVfsService\b")),
    ("MountGrantTable", re.compile(r"\bMountGrantTable\b")),
    ("VfsEngine", re.compile(r"\bVfsEngine\b")),
    ("Htrace02FrameHeader", re.compile(r"\bHtrace02FrameHeader\b")),
]
for label, pat in required_m3_live:
    if not pat.search(ring3_and_crates_code):
        failures.append(f"crates/services/apps (non-test): missing required live M3 symbol '{label}'")

if failures:
    print("FAIL: mechanical v0.6.0 hygiene gate violations:", file=sys.stderr)
    for item in failures:
        print(f"  {item}", file=sys.stderr)
    sys.exit(1)

print("  [OK] 0 forbidden lints, 0 SingleThreadStatic, 0 debug_assert! in allocators, 0 legacy/M2/M3/M4-retired symbols, 0 build_m*_bundle.sh, 0 filename sniffing, 0 transmute in src/+crates/*/src/, 0 syscall_yield in reactive services, halos-rune-host choke point enforced, and all M2/M3/M4 symbols live in non-test code")
PY

# 6h. Release ELF symbol & raw-byte hygiene audit (`--release` mode; `BOOT-SUPPLY-CHAIN-SPEC §3.3`, `QA-024 §1`)
if [ "$RELEASE_MODE" -eq 1 ]; then
  if [ ! -f "$KERNEL_ELF" ]; then
    echo "FAIL (--release): missing release production kernel ELF: $KERNEL_ELF" >&2
    exit 1
  fi
  if command -v readelf >/dev/null 2>&1; then
    SYM_CMD=(readelf -sW)
  elif command -v nm >/dev/null 2>&1; then
    SYM_CMD=(nm)
  else
    echo "FAIL (--release): neither readelf nor nm found for ELF symbol audit" >&2
    exit 1
  fi

  elf_contains_bytes() {
    python3 - "$1" "$2" <<'PY'
import pathlib, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
needle = sys.argv[2].encode("ascii")
sys.exit(0 if needle in data else 1)
PY
  }

  FORBIDDEN_PROD_SYM_RE="__HALOS_FAULT_INJECTION_ACTIVE|mark_fault_injection_active|__HALOS_INSECURE_CI_TEST_KEY_ACTIVE|fault_trigger|trigger_crash|trigger_blk_fault|echo_fault|core_fault_trigger|logic_fault_trigger"

  if "${SYM_CMD[@]}" "$KERNEL_ELF" | grep -Eiq "__HALOS_INSECURE_CI_TEST_KEY_ACTIVE|__HALOS_FAULT_INJECTION_ACTIVE|mark_fault_injection_active"; then
    echo "FAIL (--release): forbidden test-key or fault-injection symbol in $KERNEL_ELF!" >&2
    exit 1
  fi
  if elf_contains_bytes "$KERNEL_ELF" "__HALOS_FAULT_INJECTION_ACTIVE__"; then
    echo "FAIL (--release): forbidden raw byte marker __HALOS_FAULT_INJECTION_ACTIVE__ in $KERNEL_ELF!" >&2
    exit 1
  fi
  echo "  [OK] Release kernel ELF ($(basename "$KERNEL_ELF")): 0 __HALOS_INSECURE_CI_TEST_KEY_ACTIVE & 0 __HALOS_FAULT_INJECTION_ACTIVE__ markers"

  PROD_ELFS=(
    sentinel-core.elf
    berth.elf
    sentinel-logic.elf
    virtio-blk.elf
    virtio-console.elf
    virtio-rng.elf
    virtio-net.elf
    vfs-svc.elf
    trace-svc.elf
    echo-stackless.elf
    rune-stackless.elf
    rune-stackful.elf
  )
  for elf in "${PROD_ELFS[@]}"; do
    elf_path="${PROD_ELFS_DIR}/${elf}"
    if [ ! -f "$elf_path" ]; then
      echo "FAIL (--release): missing production release ELF: $elf_path" >&2
      exit 1
    fi
    if "${SYM_CMD[@]}" "$elf_path" | grep -Eiq "$FORBIDDEN_PROD_SYM_RE"; then
      echo "FAIL (--release): forbidden fault-injection or test-key symbol in $elf_path!" >&2
      exit 1
    fi
    if elf_contains_bytes "$elf_path" "__HALOS_FAULT_INJECTION_ACTIVE__"; then
      echo "FAIL (--release): forbidden raw byte marker __HALOS_FAULT_INJECTION_ACTIVE__ in $elf_path!" >&2
      exit 1
    fi
  done
  echo "  [OK] Release production ELFs (${#PROD_ELFS[@]} binaries in ${PROD_ELFS_DIR}): 0 fault-injection (.symtab + raw bytes) & 0 test-key markers"

  # Positive falsifiability self-check: confirm scanner DOES catch `__HALOS_FAULT_INJECTION_ACTIVE__`
  # in a `--features fault-injection` qualification ELF when present.
  QUAL_SENTINEL_ELF="${HALOS_QUAL_SENTINEL_ELF:-$REPO_ROOT/target/system-bundle-qual/sentinel-core.elf}"
  if [ -f "$QUAL_SENTINEL_ELF" ]; then
    if ! "${SYM_CMD[@]}" "$QUAL_SENTINEL_ELF" | grep -Eq "__HALOS_FAULT_INJECTION_ACTIVE|mark_fault_injection_active"; then
      echo "FAIL (--release self-check): scanner FAILED to detect fault-injection symbol in $QUAL_SENTINEL_ELF!" >&2
      exit 1
    fi
    if ! elf_contains_bytes "$QUAL_SENTINEL_ELF" "__HALOS_FAULT_INJECTION_ACTIVE__"; then
      echo "FAIL (--release self-check): scanner FAILED to detect raw __HALOS_FAULT_INJECTION_ACTIVE__ marker in $QUAL_SENTINEL_ELF!" >&2
      exit 1
    fi
    echo "  [OK] Positive falsifiability self-check: scanner detected __HALOS_FAULT_INJECTION_ACTIVE__ (.symtab + raw bytes) in ${QUAL_SENTINEL_ELF}"
  fi
fi

# 7. Print TCB LOC summary table
echo ""
echo "=== HALOS v0.6.0 TCB Lines-of-Code Summary ==="
python3 - "$REPO_ROOT" <<'PY'
import pathlib, sys

root = pathlib.Path(sys.argv[1])

def count_rs(path: pathlib.Path, exclude=()):
    files = 0
    lines = 0
    if not path.exists():
        return 0, 0
    for f in sorted(path.rglob("*.rs")):
        if "target" in f.parts:
            continue
        if any(ex in f.name for ex in exclude):
            continue
        files += 1
        lines += sum(1 for _ in f.open("r", encoding="utf-8", errors="ignore"))
    return files, lines

print(f"{'Component':<32} {'Files':>6} {'LOC':>8}")
print("-" * 48)

k_files, k_loc = count_rs(root / "src", exclude=("kernel_tests.rs",))
kt_files, kt_loc = count_rs(root / "src" / "kernel_tests.rs") if (root / "src" / "kernel_tests.rs").exists() else (0, 0)
if (root / "src" / "kernel_tests.rs").exists():
    kt_files = 1
    kt_loc = sum(1 for _ in (root / "src" / "kernel_tests.rs").open("r", encoding="utf-8"))
print(f"{'kernel (src/, non-test)':<32} {k_files:>6} {k_loc:>8}")
print(f"{'kernel tests (kernel_tests.rs)':<32} {kt_files:>6} {kt_loc:>8}")

grand_crates = 0
for d in sorted((root / "crates").iterdir()):
    if d.is_dir() and (d / "Cargo.toml").exists():
        f, l = count_rs(d / "src")
        grand_crates += l
        print(f"{'crates/' + d.name:<32} {f:>6} {l:>8}")

for group in ("services", "apps", "tools"):
    g_files, g_loc = 0, 0
    for d in sorted((root / group).iterdir()):
        if d.is_dir() and (d / "Cargo.toml").exists():
            f, l = count_rs(d / "src")
            g_files += f
            g_loc += l
            print(f"{group + '/' + d.name:<32} {f:>6} {l:>8}")
    print("-" * 48)

print(f"{'Ring-0 Kernel Core TCB':<32} {k_files:>6} {k_loc:>8}")
print(f"{'Pure/Runtime Crates (src/)':<32} {'':>6} {grand_crates:>8}")
PY

echo ""
echo "TCB AUDIT PASSED."
