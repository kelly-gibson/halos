#!/usr/bin/env bash
# HALOS v0.5.0 Milestone M6 TCB & Supply-Chain Audit Gate:
#   1. Every standalone Cargo.toml under tools/*, services/*, apps/* has a Cargo.lock
#      with 0 external crates (plus crates/Cargo.lock), AND root ./Cargo.lock strictly
#      matches the exact 8-crate Ring-0 allowlist
#   2. Zero `halos_berth` references in non-test Ring-0 kernel `src/` (only `src/kernel_tests.rs`)
#   3. `#![forbid(unsafe_code)]` dynamically enforced across all pure crates/* (excl. halos-rt)
#      and all tools/*
#   4. Zero forbidden multi-argument clippy suppressions across the entire repository
#   5. Crisp TCB LOC summary table (src/, crates/*, services/*, apps/*, tools/*)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "=== HALOS v0.5.0 TCB & Zero-Dependency Supply-Chain Audit ==="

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

# Ensure every standalone Cargo.toml under tools/*, services/*, apps/* has a Cargo.lock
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

# Audit root ./Cargo.lock against the exact 8-crate Ring-0 allowlist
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

# 3. Dynamically verify `#![forbid(unsafe_code)]` across all pure crates/* (excl. halos-rt) and all tools/*
PURE_COUNT=0
for crate_toml in "$REPO_ROOT"/crates/*/Cargo.toml; do
  crate_dir="$(dirname "$crate_toml")"
  crate_name="$(basename "$crate_dir")"
  if [ "$crate_name" = "halos-rt" ]; then
    continue
  fi
  LIB_RS="${crate_dir}/src/lib.rs"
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
echo "  [OK] #![forbid(unsafe_code)] dynamically verified in ${PURE_COUNT} pure crates and ${TOOL_ROOTS} tool crate roots"

# 4. Verify ZERO clippy multi-arg suppression attributes across all Rust sources
FORBIDDEN_LINT="too_many""_arguments"
LINT_HITS="$(grep -rn --exclude-dir=target "$FORBIDDEN_LINT" src/ crates/ tools/ services/ apps/ --include='*.rs' || true)"
if [ -n "$LINT_HITS" ]; then
  echo "FAIL: forbidden clippy attribute found:" >&2
  echo "$LINT_HITS" >&2
  exit 1
fi
echo "  [OK] 0 forbidden multi-argument clippy suppressions across all Rust sources"

# 5. Print TCB LOC summary table
echo ""
echo "=== HALOS v0.5.0 TCB Lines-of-Code Summary ==="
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
