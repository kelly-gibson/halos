#!/usr/bin/env bash
# Deterministic, fail-closed, SHA-256-pinned formal verification & fuzzing tool
# provisioner for HALOS v0.6.0 (`v0.6-M7` Gate 6).
#
# Caches pinned official JARs outside git (`~/.cache/halos-formal/`) and verifies
# exact SHA-256 digests before every execution:
#   - TLA+ `tla2tools.jar` v1.8.0 (tlc2.TLC)
#   - Alloy `org.alloytools.alloy.dist.jar` v6.2.0 (headless `exec` CLI)
#   - OpenJDK `java` runtime
#   - `cargo-fuzz` CLI (`~/.cargo/bin/cargo-fuzz`)
#
# Usage:
#   ./scripts/ensure_formal_tools.sh              # verify/provision & print summary
#   eval "$(./scripts/ensure_formal_tools.sh --print-env)"
set -euo pipefail

PRINT_ENV=0
while [ $# -gt 0 ]; do
  case "$1" in
    --print-env)
      PRINT_ENV=1
      shift
      ;;
    *)
      echo "FAIL: unknown argument '$1' (expected optional --print-env)" >&2
      exit 1
      ;;
  esac
done

if [ -d "${CARGO_HOME:-$HOME/.cargo}/bin" ]; then
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
fi

CACHE_DIR="${HALOS_FORMAL_CACHE_DIR:-$HOME/.cache/halos-formal}"

TLA_VERSION="v1.8.0"
TLA_URL="https://github.com/tlaplus/tlaplus/releases/download/${TLA_VERSION}/tla2tools.jar"
TLA_SHA256="660e7b331afbf57249801377f8352d12d953c838bf94e1dedd6b4c42bc6766c8"
TLA_JAR="${TLA2TOOLS_JAR:-${CACHE_DIR}/tla2tools-${TLA_VERSION}.jar}"

ALLOY_VERSION="v6.2.0"
ALLOY_URL="https://github.com/AlloyTools/org.alloytools.alloy/releases/download/${ALLOY_VERSION}/org.alloytools.alloy.dist.jar"
ALLOY_SHA256="6b8c1cb5bc93bedfc7c61435c4e1ab6e688a242dc702a394628d9a9801edb78d"
ALLOY_DIST_JAR="${ALLOY_JAR:-${CACHE_DIR}/org.alloytools.alloy.dist-${ALLOY_VERSION}.jar}"

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    echo "FAIL: neither sha256sum nor shasum found on PATH" >&2
    exit 1
  fi
}

ensure_pinned_jar() {
  local label="$1"
  local dest="$2"
  local url="$3"
  local expected_sha="$4"

  if [ ! -f "$dest" ]; then
    if ! command -v curl >/dev/null 2>&1; then
      echo "FAIL: ${label} missing at ${dest} and curl is not available to download ${url}" >&2
      exit 1
    fi
    mkdir -p "$(dirname "$dest")"
    local tmp_file
    tmp_file="$(mktemp "$(dirname "$dest")/.download.XXXXXX")"
    if ! curl -fsSL --retry 2 --connect-timeout 15 -o "$tmp_file" "$url"; then
      rm -f "$tmp_file"
      echo "FAIL: failed to download ${label} from ${url}" >&2
      exit 1
    fi
    local dl_sha
    dl_sha="$(compute_sha256 "$tmp_file")"
    if [ "$dl_sha" != "$expected_sha" ]; then
      rm -f "$tmp_file"
      echo "FAIL: SHA-256 mismatch for downloaded ${label}: got ${dl_sha}, expected ${expected_sha}" >&2
      exit 1
    fi
    mv -f "$tmp_file" "$dest"
  fi

  local actual_sha
  actual_sha="$(compute_sha256 "$dest")"
  if [ "$actual_sha" != "$expected_sha" ]; then
    echo "FAIL: SHA-256 mismatch for ${label} (${dest}): got ${actual_sha}, expected ${expected_sha}" >&2
    exit 1
  fi
}

if ! command -v java >/dev/null 2>&1; then
  echo "FAIL: OpenJDK 'java' runtime not found on PATH (required for TLC and Alloy 6)" >&2
  exit 1
fi
JAVA_BIN="$(command -v java)"

if ! command -v cargo-fuzz >/dev/null 2>&1; then
  echo "FAIL: 'cargo-fuzz' not found on PATH (install via: cargo install cargo-fuzz --locked)" >&2
  exit 1
fi
CARGO_FUZZ_BIN="$(command -v cargo-fuzz)"

ensure_pinned_jar "TLA+ tla2tools.jar (${TLA_VERSION})" "$TLA_JAR" "$TLA_URL" "$TLA_SHA256"
ensure_pinned_jar "Alloy 6 dist JAR (${ALLOY_VERSION})" "$ALLOY_DIST_JAR" "$ALLOY_URL" "$ALLOY_SHA256"

if [ "$PRINT_ENV" -eq 1 ]; then
  printf 'TLA2TOOLS_JAR=%q\n' "$TLA_JAR"
  printf 'ALLOY_JAR=%q\n' "$ALLOY_DIST_JAR"
  printf 'JAVA_BIN=%q\n' "$JAVA_BIN"
  printf 'CARGO_FUZZ_BIN=%q\n' "$CARGO_FUZZ_BIN"
else
  echo "  [OK] Formal tools verified (SHA-256 pinned):"
  echo "       java:       ${JAVA_BIN}"
  echo "       TLC:        ${TLA_JAR} (sha256=${TLA_SHA256:0:16}...)"
  echo "       Alloy 6:    ${ALLOY_DIST_JAR} (sha256=${ALLOY_SHA256:0:16}...)"
  echo "       cargo-fuzz: ${CARGO_FUZZ_BIN} ($(cargo-fuzz --version))"
fi
