#!/usr/bin/env bash
# Fetch the vulnerability databases and rule packs the scanners need, so the
# runner itself can work offline. This is the second, separate network step
# (after fetch-tools.sh); no source code and no scan result is sent anywhere:
# it only downloads public data.
#
#   scripts/security-tools/fetch-data.sh <data-dir> [<repository>]
#
# Data directory layout (OPENKRITT_DATA_DIR for the runner):
#   trivy/            Trivy vulnerability database, Java index and checks bundle
#   osv/              OSV-Scanner offline databases, one archive per ecosystem
#   semgrep-rules/    github.com/semgrep/semgrep-rules at SEMGREP_RULES_COMMIT
#
# The OSV-Scanner databases are downloaded per ecosystem, and the ecosystems
# come from the lockfiles it finds, so pass the repository to scan. The scan
# runs in offline mode with --download-offline-databases: it reads the
# repository (never writes to it) and downloads the databases, and sends no
# package names anywhere.
#
# Tools are taken from OPENKRITT_TOOLS_DIR/bin (see fetch-tools.sh), else PATH.
# Checkov's built-in policies ship with the package and need no data step.
# The Trivy flags used here (--download-db-only, --download-java-db-only) and the
# OSV-Scanner offline flags follow the vendors' documentation for the pinned
# versions.
set -euo pipefail
umask 022

die() {
  printf 'fetch-data: %s\n' "$*" >&2
  exit 2
}

SCRIPT_DIR=${BASH_SOURCE[0]%/*}
[ "$SCRIPT_DIR" = "${BASH_SOURCE[0]}" ] && SCRIPT_DIR=.
SCRIPT_DIR=$(cd -- "$SCRIPT_DIR" && pwd -P)
# shellcheck source=tool-versions.env
# shellcheck source=tool-versions.env
. "$SCRIPT_DIR/tool-versions.env"

[ "$#" -ge 1 ] && [ "$#" -le 2 ] || die "usage: $0 <data-dir> [<repository>]"
mkdir -p -- "$1"
DATA=$(cd -- "$1" && pwd -P)
REPO=''
if [ "$#" -eq 2 ]; then
  [ -d "$2" ] || die "$2 is not a directory"
  REPO=$(cd -- "$2" && pwd -P)
fi

find_tool() {
  if [ -n "${OPENKRITT_TOOLS_DIR:-}" ] && [ -x "$OPENKRITT_TOOLS_DIR/bin/$1" ]; then
    printf '%s' "$OPENKRITT_TOOLS_DIR/bin/$1"
  else
    command -v "$1" 2>/dev/null || true
  fi
}

# Never telemetry, never an upload.
export SEMGREP_SEND_METRICS=off DOTNET_CLI_TELEMETRY_OPTOUT=1
unset SEMGREP_APP_TOKEN BC_API_KEY PRISMA_API_URL

cd -- "$DATA"

TRIVY=$(find_tool trivy)
if [ -n "$TRIVY" ]; then
  printf 'fetching the Trivy vulnerability database and Java index\n' >&2
  "$TRIVY" --disable-telemetry --skip-version-check --cache-dir "$DATA/trivy" image --quiet --download-db-only
  "$TRIVY" --disable-telemetry --skip-version-check --cache-dir "$DATA/trivy" image --quiet --download-java-db-only
  # `trivy config` downloads the checks bundle into the cache on first use; scan an empty directory.
  empty=$(mktemp -d "$DATA/.empty-XXXXXX")
  "$TRIVY" --disable-telemetry --skip-version-check --cache-dir "$DATA/trivy" config --quiet --format json --output /dev/null "$empty"
  rmdir -- "$empty"
else
  printf 'skipped Trivy data: trivy not found (run fetch-tools.sh)\n' >&2
fi

# osv-scanner 2.x renamed --output to --output-file.
osv_output_flag() {
  if "$1" scan source --help 2>&1 | grep -q -- '--output-file'; then printf -- '--output-file'; else printf -- '--output'; fi
}

OSV=$(find_tool osv-scanner)
if [ -z "$OSV" ]; then
  printf 'skipped OSV data: osv-scanner not found (run fetch-tools.sh)\n' >&2
elif [ -z "$REPO" ]; then
  printf 'skipped OSV data: pass the repository so the needed ecosystems are known\n' >&2
else
  printf 'fetching the OSV databases for the ecosystems found in %s\n' "$REPO" >&2
  mkdir -p -- "$DATA/osv"
  OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$DATA/osv" "$OSV" scan source --offline --download-offline-databases \
    --format json "$(osv_output_flag "$OSV")" /dev/null --recursive "$REPO" || [ "$?" -eq 1 ]
fi

if command -v git >/dev/null 2>&1; then
  rules="$DATA/semgrep-rules"
  if [ -d "$rules/.git" ] && [ "$(git -C "$rules" rev-parse HEAD 2>/dev/null || true)" = "$SEMGREP_RULES_COMMIT" ]; then
    printf 'semgrep-rules already at %s\n' "$SEMGREP_RULES_COMMIT" >&2
  else
    printf 'fetching semgrep-rules at %s\n' "$SEMGREP_RULES_COMMIT" >&2
    rm -rf -- "$rules"
    mkdir -p -- "$rules"
    git -C "$rules" init --quiet
    git -C "$rules" remote add origin https://github.com/semgrep/semgrep-rules.git
    git -C "$rules" fetch --quiet --depth 1 origin "$SEMGREP_RULES_COMMIT"
    git -C "$rules" -c advice.detachedHead=false checkout --quiet FETCH_HEAD
    [ "$(git -C "$rules" rev-parse HEAD)" = "$SEMGREP_RULES_COMMIT" ] || die "semgrep-rules is not at the pinned commit"
  fi
else
  printf 'skipped semgrep rules: git not found\n' >&2
fi
printf 'data directory ready: %s\n' "$DATA"
