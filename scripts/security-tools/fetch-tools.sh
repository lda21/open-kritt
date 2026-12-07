#!/usr/bin/env bash
# Download the pinned deterministic security tools and verify them. This is the
# only step that installs anything; it needs network access and nothing else
# in this directory does.
#
#   scripts/security-tools/fetch-tools.sh <install-dir> [tool ...]
#
# Tools: gitleaks osv-scanner trivy semgrep checkov (default: all).
# The versions come from tool-versions.env. Release archives are downloaded
# from the vendors' GitHub releases over HTTPS and compared with the SHA-256
# pinned in tool-checksums.txt before anything is extracted; a missing or
# different checksum deletes the download and fails. semgrep and checkov are
# PyPI packages: they are installed into their own virtual environments from
# a hash-locked requirements file (locks/<tool>-<version>.txt, made with
# `pip-compile --generate-hashes`) with `pip install --require-hashes`. Without
# a lock file the install is refused unless OPENKRITT_ALLOW_UNLOCKED_PIP=1,
# which pins only the top-level version.
#
# The tools land in <install-dir>/bin; point the runner at it with
# OPENKRITT_TOOLS_DIR=<install-dir>. Nothing is executed from a downloaded
# archive except `<tool> --version` after the checksum matched. dotnet is not
# fetched: install the .NET SDK from Microsoft and verify it as they describe.
#
# Environment:
#   OPENKRITT_ALLOW_UNLOCKED_PIP=1   install semgrep/checkov without a hash lock
#   OPENKRITT_PYTHON                 python3 used for the virtual environments
#   OPENKRITT_LOCKS_DIR              directory of the hash locks (default: locks/ beside this script)
set -euo pipefail
umask 022

die() {
  printf 'fetch-tools: %s\n' "$*" >&2
  exit 2
}

SCRIPT_DIR=${BASH_SOURCE[0]%/*}
[ "$SCRIPT_DIR" = "${BASH_SOURCE[0]}" ] && SCRIPT_DIR=.
SCRIPT_DIR=$(cd -- "$SCRIPT_DIR" && pwd -P)
# shellcheck source=tool-versions.env
# shellcheck source=tool-versions.env
. "$SCRIPT_DIR/tool-versions.env"
CHECKSUMS=${OPENKRITT_CHECKSUMS_FILE:-$SCRIPT_DIR/tool-checksums.txt}

[ "$#" -ge 1 ] || die "usage: $0 <install-dir> [gitleaks|osv-scanner|trivy|semgrep|checkov ...]"
mkdir -p -- "$1"
INSTALL=$(cd -- "$1" && pwd -P)
shift
TOOLS=("$@")
[ "${#TOOLS[@]}" -gt 0 ] || TOOLS=(gitleaks osv-scanner trivy semgrep checkov)

case "$(uname -s)" in
  Linux) OS=linux ;;
  Darwin) OS=darwin ;;
  *) die "unsupported operating system $(uname -s)" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  sha256_of() { sha256sum -- "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256_of() { shasum -a 256 -- "$1" | cut -d' ' -f1; }
else
  die "sha256sum or shasum is required"
fi

WORK=$(mktemp -d "$INSTALL/.fetch-XXXXXX")
trap 'rm -rf -- "$WORK"' EXIT
mkdir -p -- "$INSTALL/bin"

# download_verified <url> <asset name> -> path of the verified file in $WORK
download_verified() {
  local url=$1 asset=$2 expected actual file="$WORK/$2"
  expected=$(grep -E "^[0-9a-f]{64}  ${asset//./\\.}\$" "$CHECKSUMS" | cut -d' ' -f1 | head -n 1 || true)
  [ -n "$expected" ] || die "no pinned SHA-256 for $asset in $CHECKSUMS; refusing to download it"
  printf 'downloading %s\n' "$url" >&2
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 --retry 3 --output "$file" "$url" ||
    die "download failed: $url"
  actual=$(sha256_of "$file")
  if [ "$actual" != "$expected" ]; then
    rm -f -- "$file"
    die "SHA-256 mismatch for $asset (expected $expected, got $actual); the download was deleted"
  fi
  printf 'verified  %s sha256 %s\n' "$asset" "$actual" >&2
  printf '%s' "$file"
}

install_binary() { # <tool> <version> <extracted binary path>
  local dir="$INSTALL/$1/$2"
  mkdir -p -- "$dir"
  cp -- "$3" "$dir/$1"
  chmod 0755 "$dir/$1"
  ln -sfn "$dir/$1" "$INSTALL/bin/$1"
  printf 'installed %s %s -> %s\n' "$1" "$2" "$INSTALL/bin/$1"
}

fetch_archive_tool() { # <tool> <version> <url> <asset>
  local file extract="$WORK/extract-$1"
  file=$(download_verified "$3" "$4")
  mkdir -p -- "$extract"
  tar -xzf "$file" -C "$extract" "$1" || die "$4 does not contain $1"
  install_binary "$1" "$2" "$extract/$1"
}

for tool in "${TOOLS[@]}"; do
  case "$tool" in
    gitleaks)
      arch=x64
      [ "$ARCH" = arm64 ] && arch=arm64
      fetch_archive_tool gitleaks "$GITLEAKS_VERSION" \
        "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_${OS}_${arch}.tar.gz" \
        "gitleaks_${GITLEAKS_VERSION}_${OS}_${arch}.tar.gz"
      ;;
    trivy)
      trivy_os=Linux
      [ "$OS" = darwin ] && trivy_os=macOS
      trivy_arch=64bit
      [ "$ARCH" = arm64 ] && trivy_arch=ARM64
      fetch_archive_tool trivy "$TRIVY_VERSION" \
        "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${trivy_os}-${trivy_arch}.tar.gz" \
        "trivy_${TRIVY_VERSION}_${trivy_os}-${trivy_arch}.tar.gz"
      ;;
    osv-scanner)
      asset="osv-scanner_${OS}_${ARCH}"
      file=$(download_verified \
        "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/${asset}" "$asset")
      install_binary osv-scanner "$OSV_SCANNER_VERSION" "$file"
      ;;
    semgrep | checkov)
      if [ "$tool" = semgrep ]; then version=$SEMGREP_VERSION; else version=$CHECKOV_VERSION; fi
      lock="${OPENKRITT_LOCKS_DIR:-$SCRIPT_DIR/locks}/${tool}-${version}.txt"
      if [ ! -f "$lock" ] && [ "${OPENKRITT_ALLOW_UNLOCKED_PIP:-0}" != 1 ]; then
        die "no hash lock $lock for $tool; create one with pip-compile --generate-hashes or set OPENKRITT_ALLOW_UNLOCKED_PIP=1"
      fi
      python=${OPENKRITT_PYTHON:-python3}
      command -v "$python" >/dev/null 2>&1 || die "$python is required to install $tool"
      venv="$INSTALL/venvs/${tool}-${version}"
      rm -rf -- "$venv"
      "$python" -m venv "$venv"
      export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1
      if [ -f "$lock" ]; then
        "$venv/bin/python" -m pip install --quiet --no-cache-dir --require-hashes -r "$lock"
        printf 'verified  %s: every package matched a hash in %s\n' "$tool" "$lock" >&2
      else
        printf 'WARNING: %s has no hash lock (%s); only the top-level version is pinned\n' "$tool" "$lock" >&2
        "$venv/bin/python" -m pip install --quiet --no-cache-dir "${tool}==${version}"
      fi
      ln -sfn "$venv/bin/$tool" "$INSTALL/bin/$tool"
      printf 'installed %s %s -> %s\n' "$tool" "$version" "$INSTALL/bin/$tool"
      ;;
    *) die "unknown tool $tool" ;;
  esac
done
