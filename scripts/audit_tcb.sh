#!/usr/bin/env bash
# HALOS v0.6.0 Mechanical TCB, Architecture & Supply-Chain Audit Gate:
#   1. Every shipped Cargo.toml under root, crates/, tools/*, services/*, apps/*,
#      and boot/* (when present) has a Cargo.lock with LITERAL 0 external crates
#      (0 `source = "..."` entries), plus full-tree rglob("Cargo.lock") blind-spot
#      closure (`QA-034 §2b`: 0 external crates in candidates/*; strict exemption
#      only for host-only dev harnesses tests/loom-kmem & fuzz; 0 shipped Cargo.toml
#      references to tests/, fuzz/, or candidates/)
#   2. Zero `halos_berth` references in non-test Ring-0 kernel `src/` (only `src/kernel_tests.rs`)
#   3. Zero `halos-rt` dependency in Ring-0 kernel (`cargo tree -p halos`) or Ring-0 crates
#      (`halos-mem`, `halos-cap`, `halos-ipc`)
#   4. `#![forbid(unsafe_code)]` dynamically enforced across ALL pure crates/* (exempting ONLY
#      `halos-kmem` and `halos-rt`) and ALL tools/*, PLUS `#![forbid(unsafe_op_in_unsafe_fn)]`
#      enforced in BOTH `halos-kmem` and `halos-rt`
#   5. Live non-test `DomainTable` usage verified in Ring-0 `src/kernel/`
#   6. HALOS-P10 mechanical compliance across all Rust roots (`src`, `crates`, `services`,
#      `apps`, `tools`, `boot`): single repo-root `clippy.toml` + canonical `[lints]` across
#      all shipped Cargo.toml manifests, 0 `#[allow(...)]`/`#[expect(...)]`, 0 non-test
#      `debug_assert*!`/`cfg(debug_assertions)`, 0 `extern crate alloc` in Ring 0/crates/Ring 3,
#      P10-R2 bounded loop hygiene, 0 `SingleThreadStatic`, 0 `transmute` in `src/`+`crates/*/src/`,
#      and 0 legacy retired symbols; plus in `--release` mode: release ELF symbol/raw-byte
#      hygiene AND `-Z emit-stack-sizes` static acyclic call-graph + `<= 16,384` B Ring-0
#      stack-bound proof (`S1..S4` via `scripts/check_ring0_stack.py`)
#   7. Crisp TCB LOC summary table (src/, crates/*, services/*, apps/*, tools/*)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

RELEASE_MODE=0
KERNEL_ELF="${HALOS_RELEASE_KERNEL_ELF:-$REPO_ROOT/target/x86_64-halos/release/halos}"
PROD_ELFS_DIR="${HALOS_PROD_ELFS_DIR:-$REPO_ROOT/target/system-bundle-production}"
UEFI_EFI="${HALOS_RELEASE_UEFI_EFI:-}"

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
    --uefi-efi)
      UEFI_EFI="${2:?missing path after --uefi-efi}"
      shift 2
      ;;
    *)
      echo "FAIL: unknown argument '$1' (expected --release, --kernel-elf <path>, --prod-dir <dir>, --uefi-efi <path>)" >&2
      exit 1
      ;;
  esac
done
if [ -z "$UEFI_EFI" ]; then
  UEFI_EFI="${PROD_ELFS_DIR}/halos-uefi-loader.efi"
fi

echo "=== HALOS v0.6.0 TCB, Architecture & Zero-Dependency Supply-Chain Audit (release_mode=${RELEASE_MODE}) ==="

# 1. Verify LITERAL ZERO external crates across root ./Cargo.lock, crates/Cargo.lock,
#    tools/*, services/*, apps/*, boot/* (when present), and full-tree Cargo.lock hygiene (`QA-034 §2b`)
python3 -B - "$REPO_ROOT" <<'PY'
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
shipped_locks = []

root_lock = root / "Cargo.lock"
if not root_lock.is_file():
    missing_locks.append("Cargo.lock")
else:
    shipped_locks.append(root_lock)

crates_lock = root / "crates" / "Cargo.lock"
if not crates_lock.is_file():
    missing_locks.append("crates/Cargo.lock")
else:
    shipped_locks.append(crates_lock)

for base in ("tools", "services", "apps", "boot"):
    base_dir = root / base
    if not base_dir.is_dir():
        continue
    for toml in sorted(base_dir.glob("*/Cargo.toml")):
        lock = toml.parent / "Cargo.lock"
        if not lock.is_file():
            missing_locks.append(str(lock.relative_to(root)))
        else:
            shipped_locks.append(lock)

if missing_locks:
    for m in missing_locks:
        print(f"FAIL: missing required Cargo.lock: {m}", file=sys.stderr)
    sys.exit(1)

external_hits = []
total_packages = 0
for lf in shipped_locks:
    pkg_count, externals = parse_external_packages(lf)
    total_packages += pkg_count
    for pkg, src in externals:
        external_hits.append((str(lf.relative_to(root)), pkg, src))

if external_hits:
    for path, pkg, src in external_hits:
        print(f"FAIL: external crate '{pkg}' ({src}) in {path}", file=sys.stderr)
    sys.exit(1)

# Full-tree Cargo.lock blind-spot closure (`QA-034 §2b`):
# - candidates/*/Cargo.lock (if present) MUST also have 0 external crates
# - ONLY isolated host-only dev verification harnesses (`tests/loom-kmem/Cargo.lock`,
#   `fuzz/Cargo.lock`) are exempt from 0 external crates
EXEMPT_DEV_LOCKS = {
    "tests/loom-kmem/Cargo.lock",
    "fuzz/Cargo.lock",
}
shipped_set = {str(lf.relative_to(root)) for lf in shipped_locks}
extra_audited = 0
for lf in sorted(root.rglob("Cargo.lock")):
    if "target" in lf.parts:
        continue
    rel = str(lf.relative_to(root))
    if rel in shipped_set or rel in EXEMPT_DEV_LOCKS:
        continue
    _, externals = parse_external_packages(lf)
    extra_audited += 1
    for pkg, src in externals:
        external_hits.append((rel, pkg, src))

if external_hits:
    for path, pkg, src in external_hits:
        print(f"FAIL: external crate '{pkg}' ({src}) in non-exempt {path}", file=sys.stderr)
    sys.exit(1)

# Mechanically assert ZERO shipped Cargo.toml manifests reference `tests/`, `fuzz/`, or `candidates/`.
shipped_tomls = [root / "Cargo.toml", root / "crates" / "Cargo.toml"]
for base in ("crates", "tools", "services", "apps", "boot"):
    base_dir = root / base
    if base_dir.is_dir():
        shipped_tomls.extend(sorted(base_dir.glob("*/Cargo.toml")))

forbidden_ref_pat = re.compile(r'path\s*=\s*"[^"]*(?:^|/)(?:tests|fuzz|candidates)/')
for toml in shipped_tomls:
    if not toml.is_file():
        continue
    for lineno, line in enumerate(toml.read_text(encoding="utf-8").splitlines(), 1):
        code = line.split("#", 1)[0]
        if forbidden_ref_pat.search(code):
            print(
                f"FAIL: shipped manifest {toml.relative_to(root)}:{lineno} references forbidden non-shipped tree: {line.strip()}",
                file=sys.stderr,
            )
            sys.exit(1)

# Verify out-of-TCB `fuzz/` harness workspace isolation when present (`QA-034 §2b`).
fuzz_toml = root / "fuzz" / "Cargo.toml"
fuzz_lock = root / "fuzz" / "Cargo.lock"
if fuzz_toml.is_file():
    if not fuzz_lock.is_file():
        print("FAIL: fuzz/Cargo.toml exists without fuzz/Cargo.lock", file=sys.stderr)
        sys.exit(1)
    if not re.search(r"^\s*\[workspace\]\s*$", fuzz_toml.read_text(encoding="utf-8"), re.M):
        print(
            "FAIL: fuzz/Cargo.toml must declare standalone [workspace] for out-of-TCB isolation",
            file=sys.stderr,
        )
        sys.exit(1)

print(
    f"  [OK] Literal 0 external crates across all {len(shipped_locks)} shipped Cargo.lock files "
    f"({total_packages} local package entries, incl. root Cargo.lock) + {extra_audited} archive lockfiles; "
    f"0 shipped manifest refs to tests/fuzz/candidates (fuzz/ isolated out-of-TCB)"
)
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
RING0_RT_TREE="$(cargo tree -p halos --edges normal 2>/dev/null | grep -E '\bhalos-rt\b' || true)"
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
    if ! grep -Eq '^#!\[forbid\(unsafe_op_in_unsafe_fn\)\]' "$LIB_RS"; then
      echo "FAIL: missing #![forbid(unsafe_op_in_unsafe_fn)] in crates/${crate_name}/src/lib.rs" >&2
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
echo "  [OK] #![forbid(unsafe_code)] verified in ${PURE_COUNT} pure crates + ${TOOL_ROOTS} tool roots; #![forbid(unsafe_op_in_unsafe_fn)] verified in halos-kmem & halos-rt"

# 4a-bis. Verify boot/halos-uefi-loader `HALOS-P10` unsafe-seam attributes (`QA-036 §1`)
if [ -d "$REPO_ROOT/boot/halos-uefi-loader" ]; then
  if ! grep -Eq '^#!\[forbid\(unsafe_op_in_unsafe_fn\)\]' "$REPO_ROOT/boot/halos-uefi-loader/src/main.rs"; then
    echo "FAIL: missing #![forbid(unsafe_op_in_unsafe_fn)] in boot/halos-uefi-loader/src/main.rs" >&2
    exit 1
  fi
  if ! grep -q '^#!\[forbid(unsafe_code)\]' "$REPO_ROOT/boot/halos-uefi-loader/build.rs"; then
    echo "FAIL: missing #![forbid(unsafe_code)] in boot/halos-uefi-loader/build.rs" >&2
    exit 1
  fi
  for pure_mod in elf verify; do
    if ! python3 -B - "$REPO_ROOT/boot/halos-uefi-loader/src/main.rs" "$pure_mod" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
mod = sys.argv[2]
sys.exit(0 if re.search(rf'#\[forbid\(unsafe_code\)\]\s+mod\s+{mod}\s*;', text) else 1)
PY
    then
      echo "FAIL: missing #[forbid(unsafe_code)] on boot/halos-uefi-loader module '${pure_mod}'" >&2
      exit 1
    fi
  done
  echo "  [OK] boot/halos-uefi-loader: #![forbid(unsafe_op_in_unsafe_fn)] in main.rs, #![forbid(unsafe_code)] in build.rs, #[forbid(unsafe_code)] on elf & verify modules"
fi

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

# 6. HALOS-P10 mechanical compliance + architecture & legacy-symbol hygiene gates
python3 -B - "$REPO_ROOT" <<'PY'
import pathlib, re, sys, tomllib

root = pathlib.Path(sys.argv[1])

def tokenize_rust_code(text: str) -> list[tuple[int, str, str]]:
    """Lex Rust source into `(lineno, kind, text)` tokens while stripping comments
    and normalizing string/raw-string/byte/char literals (preserving exact line numbers).

    Kinds:
      - 'ident': identifier / keyword
      - 'str': normalized string or char literal (never contains unescaped delimiters)
      - 'punct': single punctuation char (braces, brackets, parens, '#', ';', ',', '<', '>', etc.)
    """
    tokens: list[tuple[int, str, str]] = []
    n = len(text)
    i = 0
    lineno = 1

    while i < n:
        ch = text[i]
        if ch == "\n":
            lineno += 1
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue

        # Line comment //
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            if nl == -1:
                break
            i = nl
            continue

        # Nested block comment /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "\n":
                    lineno += 1
                    i += 1
                elif text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue

        # Raw strings: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix_len = 0
        if ch == "r" and i + 1 < n and text[i + 1] in ('"', "#"):
            raw_prefix_len = 1
        elif ch in ("b", "c") and i + 2 < n and text[i + 1] == "r" and text[i + 2] in ('"', "#"):
            raw_prefix_len = 2
        if raw_prefix_len:
            j = i + raw_prefix_len
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                start_line = lineno
                j += 1
                end_delim = '"' + ("#" * hashes)
                end_idx = text.find(end_delim, j)
                if end_idx == -1:
                    lineno += text.count("\n", j)
                    tokens.append((start_line, "str", '""'))
                    break
                lineno += text.count("\n", j, end_idx + len(end_delim))
                tokens.append((start_line, "str", '""'))
                i = end_idx + len(end_delim)
                continue

        # Byte / C / normal string literals: "...", b"...", c"..."
        str_start = -1
        if ch == '"':
            str_start = i + 1
        elif ch in ("b", "c") and i + 1 < n and text[i + 1] == '"':
            str_start = i + 2
        if str_start != -1:
            start_line = lineno
            i = str_start
            while i < n:
                c = text[i]
                if c == "\\":
                    if i + 1 < n and text[i + 1] == "\n":
                        lineno += 1
                    i += 2
                    continue
                if c == "\n":
                    lineno += 1
                    i += 1
                    continue
                if c == '"':
                    i += 1
                    break
                i += 1
            tokens.append((start_line, "str", '""'))
            continue

        # Byte char literal b'x' / b'\''
        if ch == "b" and i + 1 < n and text[i + 1] == "'":
            start_line = lineno
            j = i + 2
            if j < n and text[j] == "\\":
                j += 2
                while j < n and text[j] != "'" and text[j] != "\n":
                    j += 1
            elif j < n and text[j] != "\n":
                j += 1
            if j < n and text[j] == "'":
                tokens.append((start_line, "str", "''"))
                i = j + 1
                continue

        # Char literal ('a', '\'', '\x7f', '\u{...}') vs lifetime ('a, 'static)
        if ch == "'":
            start_line = lineno
            if i + 1 < n and text[i + 1] == "\\":
                j = i + 2
                if j < n:
                    j += 1
                while j < n and text[j] != "'" and text[j] != "\n":
                    j += 1
                if j < n and text[j] == "'":
                    tokens.append((start_line, "str", "''"))
                    i = j + 1
                    continue
            elif i + 2 < n and text[i + 2] == "'" and text[i + 1] != "\n":
                tokens.append((start_line, "str", "''"))
                i += 3
                continue
            # Lifetime token `'ident` (consume so `'static` is not confused with char literal)
            j = i + 1
            if j < n and (text[j].isalpha() or text[j] == "_"):
                while j < n and (text[j].isalnum() or text[j] == "_"):
                    j += 1
                tokens.append((start_line, "ident", text[i:j]))
                i = j
                continue
            tokens.append((start_line, "punct", ch))
            i += 1
            continue

        # Identifiers / keywords
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            tokens.append((lineno, "ident", text[i:j]))
            i = j
            continue

        # Numbers
        if ch.isdigit():
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            tokens.append((lineno, "num", text[i:j]))
            i = j
            continue

        tokens.append((lineno, "punct", ch))
        i += 1

    return tokens


def is_cfg_test_only_attr(attr_tokens: list[tuple[int, str, str]]) -> bool:
    """Return True iff outer attribute tokens inside `#[...]` are `cfg(test)` or
    `cfg(all(..., test, ...))` (strictly positive `test`, never `not(test)` or `any(...)`)."""
    if len(attr_tokens) < 4:
        return False
    if attr_tokens[0][2] != "cfg" or attr_tokens[1][2] != "(" or attr_tokens[-1][2] != ")":
        return False
    inner = attr_tokens[2:-1]
    if len(inner) == 1 and inner[0][1] == "ident" and inner[0][2] == "test":
        return True
    if (
        len(inner) >= 4
        and inner[0][1] == "ident"
        and inner[0][2] == "all"
        and inner[1][2] == "("
        and inner[-1][2] == ")"
    ):
        # Split top-level comma-separated arguments inside `all(...)`
        args: list[list[tuple[int, str, str]]] = []
        cur: list[tuple[int, str, str]] = []
        depth = 0
        for tok in inner[2:-1]:
            t = tok[2]
            if t in ("(", "[", "{"):
                depth += 1
                cur.append(tok)
            elif t in (")", "]", "}"):
                depth -= 1
                cur.append(tok)
            elif t == "," and depth == 0:
                args.append(cur)
                cur = []
            else:
                cur.append(tok)
        if cur:
            args.append(cur)
        return any(len(a) == 1 and a[0][1] == "ident" and a[0][2] == "test" for a in args)
    return False


def strip_cfg_test_items(text: str) -> list[tuple[int, str]]:
    """Return non-empty `(lineno, code)` lines with comments stripped, string/char
    literals normalized, and ONLY the exact brace/statement-delimited scope of every
    `#[cfg(test)]` / `#[cfg(all(test, ...))]` item/block/field/statement omitted."""
    tokens = tokenize_rust_code(text)
    n = len(tokens)
    kept_by_line: dict[int, list[str]] = {}

    def skip_balanced(idx: int, open_ch: str, close_ch: str) -> int:
        depth = 1
        idx += 1
        while idx < n and depth > 0:
            t = tokens[idx][2]
            if t == open_ch:
                depth += 1
            elif t == close_ch:
                depth -= 1
            idx += 1
        return idx

    def skip_outer_attrs(idx: int) -> int:
        while idx + 1 < n and tokens[idx][2] == "#" and tokens[idx + 1][2] == "[":
            idx = skip_balanced(idx + 1, "[", "]")
        return idx

    def skip_attached_item(idx: int) -> int:
        idx = skip_outer_attrs(idx)
        if idx >= n:
            return idx

        # Peel leading visibility / qualifiers to classify item kind without losing struct-field detection.
        probe = idx
        saw_pub = False
        if probe < n and tokens[probe][2] == "pub":
            saw_pub = True
            probe += 1
            if probe < n and tokens[probe][2] == "(":
                probe = skip_balanced(probe, "(", ")")
        while probe < n and tokens[probe][2] in ("unsafe", "async", "default"):
            probe += 1

        head = tokens[probe][2] if probe < n else ""
        # Check for `const fn` / `const unsafe fn` vs `const ITEM: T = ...;`
        if head == "const":
            next_kw = tokens[probe + 1][2] if probe + 1 < n else ""
            if next_kw in ("fn", "unsafe"):
                head = "fn"

        # 1. Statements / items ALWAYS terminated by `;` at depth 0: `let`, `use`, `type`, `const` (non-fn), `static`
        if head in ("let", "use", "type", "const", "static"):
            depth = 0
            while idx < n:
                t = tokens[idx][2]
                if t in ("(", "[", "{"):
                    depth += 1
                elif t in (")", "]", "}"):
                    if depth == 0:
                        return idx
                    depth -= 1
                elif t == ";" and depth == 0:
                    return idx + 1
                idx += 1
            return idx

        # 2. Block expressions / control flow (`{ ... }`, `if ... { ... } [else ...]`, `match`, `loop`, `while`, `for`)
        if head in ("{", "if", "match", "loop", "while", "for"):
            depth = 0
            saw_brace = False
            while idx < n:
                t = tokens[idx][2]
                if t in ("(", "[", "{"):
                    if t == "{" and depth == 0:
                        saw_brace = True
                    depth += 1
                    idx += 1
                elif t in (")", "]", "}"):
                    if depth == 0:
                        return idx
                    depth -= 1
                    idx += 1
                    if t == "}" and depth == 0 and saw_brace:
                        # Handle `if ... { ... } else if ... { ... } else { ... }`
                        if head == "if" and idx < n and tokens[idx][2] == "else":
                            idx += 1
                            saw_brace = False
                            continue
                        return idx
                elif t == ";" and depth == 0:
                    return idx + 1
                else:
                    idx += 1
            return idx

        # 3. Named items (`mod`, `fn`, `struct`, `enum`, `trait`, `impl`, `extern`, `macro_rules`)
        if head in ("mod", "fn", "struct", "enum", "trait", "impl", "extern", "macro_rules"):
            depth = 0
            saw_brace = False
            while idx < n:
                t = tokens[idx][2]
                if t in ("(", "[", "{"):
                    if t == "{" and depth == 0:
                        saw_brace = True
                    depth += 1
                    idx += 1
                elif t in (")", "]", "}"):
                    if depth == 0:
                        return idx
                    depth -= 1
                    idx += 1
                    if t == "}" and depth == 0 and saw_brace:
                        return idx
                elif t == ";" and depth == 0:
                    return idx + 1
                else:
                    idx += 1
            return idx

        # 4. Struct fields (`pub is_mock: bool,`), struct-init fields (`is_mock: false,`),
        #    enum variants, match arms, or expression statements (`test_main();`)
        depth = 0
        angle = 0
        saw_brace = False
        while idx < n:
            t = tokens[idx][2]
            if t in ("(", "[", "{"):
                if t == "{" and depth == 0:
                    saw_brace = True
                depth += 1
                idx += 1
            elif t in (")", "]", "}"):
                if depth == 0:
                    return idx
                depth -= 1
                idx += 1
                if t == "}" and depth == 0 and saw_brace:
                    if idx < n and tokens[idx][2] == ",":
                        return idx + 1
                    return idx
            elif t == "<" and depth == 0:
                angle += 1
                idx += 1
            elif t == ">" and depth == 0 and angle > 0:
                angle -= 1
                idx += 1
            elif t == ";" and depth == 0:
                return idx + 1
            elif t == "," and depth == 0 and angle == 0:
                return idx + 1
            else:
                idx += 1
        return idx

    i = 0
    while i < n:
        # Detect outer attribute `#[...]` (never inner `#![...]`)
        if tokens[i][2] == "#" and i + 1 < n and tokens[i + 1][2] == "[":
            attr_end = skip_balanced(i + 1, "[", "]")
            attr_inner = tokens[i + 2 : attr_end - 1]
            if is_cfg_test_only_attr(attr_inner):
                i = skip_attached_item(attr_end)
                continue
        lineno, _kind, tok_text = tokens[i]
        kept_by_line.setdefault(lineno, []).append(tok_text)
        i += 1

    return [(ln, " ".join(parts)) for ln, parts in sorted(kept_by_line.items())]


def strip_comments_and_strings(text: str, strip_strings: bool = False) -> list[tuple[int, str]]:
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
        if strip_strings:
            line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
        if line.strip():
            out.append((lineno, line))
    return out

def strip_line_comments(text: str) -> list[tuple[int, str]]:
    return strip_comments_and_strings(text, strip_strings=False)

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

all_rust_roots = ("src", "crates", "services", "apps", "tools", "boot")

# 6-p10a. Single authoritative repo-root clippy.toml + canonical [lints] in all shipped Cargo.toml manifests
root_clippy_toml = root / "clippy.toml"
if not root_clippy_toml.is_file():
    failures.append("clippy.toml: missing authoritative repository-root clippy.toml (CODING-STANDARDS-P10 §2.1)")
else:
    cfg = tomllib.loads(root_clippy_toml.read_text(encoding="utf-8"))
    expected_clippy_cfg = {
        "too-many-lines-threshold": 100,
        "allow-unwrap-in-tests": True,
        "allow-expect-in-tests": True,
        "enum-variant-size-threshold": 16384,
        "large-error-threshold": 1024,
    }
    for k, want in expected_clippy_cfg.items():
        if cfg.get(k) != want:
            failures.append(f"clippy.toml: '{k}' = {cfg.get(k)!r}, expected {want!r}")

for sub in ("crates", "services", "apps", "tools", "boot"):
    sub_dir = root / sub
    if not sub_dir.is_dir():
        continue
    for dup in sorted(sub_dir.rglob("clippy.toml")):
        if "target" not in dup.parts:
            failures.append(f"{dup.relative_to(root)}: duplicate clippy.toml forbidden (use single repo-root /clippy.toml)")

CANONICAL_LINTS = {
    "rust": {
        "unsafe_op_in_unsafe_fn": "forbid",
        "unconditional_recursion": "forbid",
        "unused_must_use": "forbid",
        "static_mut_refs": "forbid",
        "non_ascii_idents": "forbid",
        "unexpected_cfgs": {"level": "deny", "check-cfg": ["cfg(loom)"]},
    },
    "clippy": {
        "all": {"level": "deny", "priority": -1},
        "pedantic": {"level": "deny", "priority": -1},
        "must_use_candidate": "allow",
        "missing_errors_doc": "allow",
        "missing_panics_doc": "allow",
        "undocumented_unsafe_blocks": "deny",
        "multiple_unsafe_ops_per_block": "deny",
        "let_underscore_must_use": "deny",
        "mem_forget": "deny",
        "dbg_macro": "deny",
        "todo": "deny",
        "unimplemented": "deny",
        "unwrap_used": "deny",
        "expect_used": "deny",
        "ptr_as_ptr": "deny",
        "ptr_cast_constness": "deny",
        "ref_as_ptr": "deny",
        "borrow_as_ptr": "deny",
        "transmute_ptr_to_ptr": "deny",
    },
}

def check_lints_table(rel: str, lints: dict):
    if lints == CANONICAL_LINTS:
        return
    if not isinstance(lints, dict):
        failures.append(f"{rel}: [lints] must be an exact HALOS-P10 TOML table, got {lints!r}")
        return
    extra_top = sorted(set(lints.keys()) - set(CANONICAL_LINTS.keys()))
    missing_top = sorted(set(CANONICAL_LINTS.keys()) - set(lints.keys()))
    if extra_top:
        failures.append(f"{rel}: unauthorized top-level [lints] table(s): {extra_top}")
    if missing_top:
        failures.append(f"{rel}: missing required [lints] table(s): {missing_top}")
    for section, want_tbl in CANONICAL_LINTS.items():
        got_tbl = lints.get(section)
        if not isinstance(got_tbl, dict):
            failures.append(f"{rel}: [lints.{section}] must be a table, got {got_tbl!r}")
            continue
        for key in sorted(set(want_tbl.keys()) | set(got_tbl.keys())):
            if key not in got_tbl:
                failures.append(f"{rel}: missing [lints.{section}].{key} (expected {want_tbl[key]!r})")
            elif key not in want_tbl:
                failures.append(f"{rel}: unauthorized extra entry [lints.{section}].{key} = {got_tbl[key]!r}")
            elif got_tbl[key] != want_tbl[key]:
                failures.append(
                    f"{rel}: [lints.{section}].{key} = {got_tbl[key]!r}, expected exact {want_tbl[key]!r}"
                )

manifest_count = 0
root_data = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
check_lints_table("Cargo.toml", root_data.get("lints", {}))
manifest_count += 1

ws_data = tomllib.loads((root / "crates/Cargo.toml").read_text(encoding="utf-8"))
check_lints_table("crates/Cargo.toml", ws_data.get("workspace", {}).get("lints", {}))
manifest_count += 1

for crate_toml in sorted((root / "crates").glob("*/Cargo.toml")):
    rel = str(crate_toml.relative_to(root))
    cdata = tomllib.loads(crate_toml.read_text(encoding="utf-8"))
    if cdata.get("lints") != {"workspace": True}:
        failures.append(f"{rel}: workspace member must inherit lints via '[lints] workspace = true'")

for base in ("services", "apps", "tools", "boot"):
    base_dir = root / base
    if not base_dir.is_dir():
        continue
    for toml_path in sorted(base_dir.glob("*/Cargo.toml")):
        rel = str(toml_path.relative_to(root))
        mdata = tomllib.loads(toml_path.read_text(encoding="utf-8"))
        check_lints_table(rel, mdata.get("lints", {}))
        manifest_count += 1

# 6a. HALOS-P10 R10: Zero ad-hoc #[allow(...)], #![allow(...)], #[expect(...)], #![expect(...)],
#     #[cfg_attr(..., allow/expect(...))], and SingleThreadStatic across ALL Rust roots
repo_patterns = [
    ("ad-hoc allow/expect attribute (P10-R10)", re.compile(r"#!?\s*\[\s*(?:cfg_attr\s*\([^]]*,\s*)?(?:allow|expect)\s*\(")),
    ("SingleThreadStatic", re.compile(r"\bSingleThreadStatic\b")),
    ("unbounded while true (P10-R2)", re.compile(r"\bwhile\s+true\b")),
]
for f in iter_rs(all_rust_roots):
    for lineno, code in strip_comments_and_strings(f.read_text(encoding="utf-8", errors="ignore"), strip_strings=True):
        for label, pat in repo_patterns:
            if pat.search(code):
                failures.append(f"{f.relative_to(root)}:{lineno}: forbidden {label}: {code.strip()}")

# 6b. HALOS-P10 R5: Zero debug_assert*! and #[cfg(debug_assertions)] across ALL non-test Rust code
#     (brace/statement-aware #[cfg(test)] / #[cfg(all(test, ...))] skipper; zero to-EOF latch blind spot!)
da_pat = re.compile(r"\bdebug_assert(?:_eq|_ne)?\s*!|\bdebug_assertions\b")
nontest_src_roots = [root / "src"]
for base in ("crates", "services", "apps", "tools", "boot"):
    base_dir = root / base
    if base_dir.is_dir():
        nontest_src_roots.extend(sorted(base_dir.glob("*/src")))
for src_dir in nontest_src_roots:
    if not src_dir.is_dir():
        continue
    for f in sorted(src_dir.rglob("*.rs")):
        if "target" in f.parts or f.name in ("kernel_tests.rs", "tests.rs"):
            continue
        for lineno, code in strip_cfg_test_items(f.read_text(encoding="utf-8", errors="ignore")):
            if da_pat.search(code):
                failures.append(f"{f.relative_to(root)}:{lineno}: forbidden debug_assert!/debug_assertions in non-test code (P10-R5): {code.strip()}")

# 6b-bis. HALOS-P10 R3: Zero `extern crate alloc` across Ring 0, crates/*, Ring 3 services/*, apps/*, boot/*
alloc_pat = re.compile(r"\bextern\s+crate\s+alloc\b")
for f in iter_rs(("src", "crates", "services", "apps", "boot")):
    for lineno, code in strip_comments_and_strings(f.read_text(encoding="utf-8", errors="ignore"), strip_strings=True):
        if alloc_pat.search(code):
            failures.append(f"{f.relative_to(root)}:{lineno}: forbidden 'extern crate alloc' (P10-R3): {code.strip()}")

# 6b-ter. HALOS-P10 R2: Zero unbounded hardware MMIO/PIO readiness `while` loops in non-test Ring 0 / crates / Ring 3
hw_while_pat = re.compile(r"\bwhile\b[^;{]*\b(?:read_volatile|inb|inw|inl|rdmsr|read_reg)\s*\(")
for src_dir in [root / "src"] + [p for b in ("crates", "services", "apps", "boot") if (root / b).is_dir() for p in sorted((root / b).glob("*/src"))]:
    if not src_dir.is_dir():
        continue
    for f in sorted(src_dir.rglob("*.rs")):
        if "target" in f.parts or f.name in ("kernel_tests.rs", "tests.rs"):
            continue
        for lineno, code in strip_cfg_test_items(f.read_text(encoding="utf-8", errors="ignore")):
            if hw_while_pat.search(code) and "& &" not in code and "&&" not in code:
                failures.append(f"{f.relative_to(root)}:{lineno}: unbounded hardware MMIO/PIO readiness while loop (P10-R2): {code.strip()}")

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

print(
    f"  [OK] HALOS-P10 verified: single root clippy.toml + canonical [lints] in {manifest_count} shipped manifests, "
    "0 #[allow]/#[expect], 0 non-test debug_assert*!/cfg(debug_assertions), 0 extern crate alloc, "
    "bounded loops (0 while true / unbounded MMIO while / syscall_yield / VirtIO spin_loop), "
    "0 SingleThreadStatic, 0 legacy-retired symbols, 0 transmute in src/+crates/*/src/, "
    "halos-rune-host choke point enforced, and all M2-M6 symbols live in non-test code"
)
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
    python3 -B - "$1" "$2" <<'PY'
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

  # QA-037 §5: Also audit Firecracker & Cloud Hypervisor release profile ELFs when built.
  for vmm_profile in firecracker cloud-hypervisor; do
    vmm_dir="$REPO_ROOT/target/system-bundle-${vmm_profile}"
    if [ -d "$vmm_dir" ]; then
      vmm_count=0
      for elf_path in "$vmm_dir"/*.elf; do
        [ -f "$elf_path" ] || continue
        if "${SYM_CMD[@]}" "$elf_path" | grep -Eiq "$FORBIDDEN_PROD_SYM_RE"; then
          echo "FAIL (--release): forbidden fault-injection or test-key symbol in $elf_path!" >&2
          exit 1
        fi
        if elf_contains_bytes "$elf_path" "__HALOS_FAULT_INJECTION_ACTIVE__"; then
          echo "FAIL (--release): forbidden raw byte marker __HALOS_FAULT_INJECTION_ACTIVE__ in $elf_path!" >&2
          exit 1
        fi
        vmm_count=$((vmm_count + 1))
      done
      if [ "$vmm_count" -gt 0 ]; then
        echo "  [OK] Release ${vmm_profile} ELFs (${vmm_count} binaries in ${vmm_dir}): 0 fault-injection (.symtab + raw bytes) & 0 test-key markers"
      fi
    fi
  done

  # QA-036 §1: Audit PE32+ `halos-uefi-loader.efi` via raw-byte marker scan + bundled `llvm-readobj --coff-exports` (never `readelf`).
  if [ ! -f "$UEFI_EFI" ]; then
    echo "FAIL (--release): missing release production UEFI loader PE32+ image: $UEFI_EFI" >&2
    exit 1
  fi
  python3 -B - "$UEFI_EFI" <<'PY'
import pathlib, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
if len(data) < 256 or data[:2] != b"MZ":
    sys.exit(f"FAIL (--release): {sys.argv[1]} is not a valid PE32+ (MZ) image")
for marker in (
    b"__HALOS_INSECURE_CI_TEST_KEY_ACTIVE__",
    b"__HALOS_INSECURE_CI_TEST_KEY_ACTIVE",
    b"__HALOS_FAULT_INJECTION_ACTIVE__",
):
    if marker in data:
        sys.exit(f"FAIL (--release): forbidden raw byte marker {marker!r} in {sys.argv[1]}!")
PY
  HOST_TRIPLE_AUDIT="$(rustc -vV | awk '/host:/ {print $2}')"
  LLVM_READOBJ_BIN="$(rustc --print sysroot)/lib/rustlib/${HOST_TRIPLE_AUDIT}/bin/llvm-readobj"
  if [ ! -x "$LLVM_READOBJ_BIN" ]; then
    echo "FAIL (--release): missing bundled llvm-readobj at $LLVM_READOBJ_BIN" >&2
    exit 1
  fi
  if "$LLVM_READOBJ_BIN" --coff-exports "$UEFI_EFI" | grep -Eiq "$FORBIDDEN_PROD_SYM_RE"; then
    echo "FAIL (--release): forbidden test-key or fault-injection COFF export in $UEFI_EFI!" >&2
    exit 1
  fi
  echo "  [OK] Release UEFI loader PE32+ ($(basename "$UEFI_EFI")): valid MZ header, 0 __HALOS_INSECURE_CI_TEST_KEY_ACTIVE & 0 __HALOS_FAULT_INJECTION_ACTIVE__ markers (raw bytes + COFF exports)"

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

  # 6i. HALOS-P10 Static Acyclic Call-Graph & <= 16,384 B Ring-0 Stack-Bound Proof (`CODING-STANDARDS-P10.md §3`, `QA-034 §1`)
  #     Built into isolated `target/audit-stack-sizes` (unstripped + `-Z emit-stack-sizes`) so
  #     reproducible release builds in `target/x86_64-halos/release/halos` & `target/repro-*` are untouched.
  echo ""
  echo "=== HALOS-P10 Static Ring-0 Acyclic Call-Graph & <= 16 KiB Stack-Bound Proof (--release) ==="
  STACK_TARGET_DIR="${HALOS_STACK_AUDIT_TARGET_DIR:-$REPO_ROOT/target/audit-stack-sizes}"
  if [ -n "${HALOS_BOOT_PUBKEY_HEX:-}" ]; then
    STACK_PUBKEY_HEX="$HALOS_BOOT_PUBKEY_HEX"
  elif [ -f "$REPO_ROOT/target/halos-system-bundle-production.pub" ]; then
    STACK_PUBKEY_HEX="$(tr -d '[:space:]' < "$REPO_ROOT/target/halos-system-bundle-production.pub")"
  else
    STACK_PUBKEY_HEX="1111111111111111111111111111111111111111111111111111111111111111"
  fi
  HALOS_BOOT_PUBKEY_HEX="$STACK_PUBKEY_HEX" \
  RUSTFLAGS="-Znext-solver=globally -Z emit-stack-sizes -C codegen-units=1" \
    cargo build \
      --target x86_64-halos.json \
      --target-dir "$STACK_TARGET_DIR" \
      --release \
      --features require-signed-boot \
      -Z build-std=core,compiler_builtins \
      -Z build-std-features=compiler-builtins-mem \
      --bin halos >/dev/null
  STACK_ELF="${STACK_TARGET_DIR}/x86_64-halos/release/halos"
  python3 -B "$REPO_ROOT/scripts/check_ring0_stack.py" --top 5 "$STACK_ELF"
fi

# 7. Print TCB LOC summary table
echo ""
echo "=== HALOS v0.6.0 TCB Lines-of-Code Summary ==="
python3 -B - "$REPO_ROOT" <<'PY'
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

for group in ("services", "apps", "tools", "boot"):
    if not (root / group).is_dir():
        continue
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
