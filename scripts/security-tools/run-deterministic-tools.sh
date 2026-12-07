#!/usr/bin/env bash
# Run the deterministic security tools that apply to a source tree and write
# their raw outputs, in formats the assessment API imports, plus manifest.json
# to an output directory.
#
#   scripts/security-tools/run-deterministic-tools.sh <path> <outdir>
#
# Offline-safe and reproducible. The runner never downloads anything: tools come
# from fetch-tools.sh (pinned versions, verified checksums) and vulnerability
# databases and rule packs from fetch-data.sh. By default the tools run in
# their offline modes; a tool that cannot work offline is skipped with the
# reason in the manifest unless OPENKRITT_ALLOW_NETWORK=1.
#
# Tools (each runs only when it applies and is installed at its pinned version):
#   gitleaks      gitleaks.json                  secrets  always --redact
#   osv-scanner   osv-scanner.json               sca      needs a lockfile
#   trivy fs      trivy-fs.json                  sca      needs a lockfile; no secret scanner
#   trivy config  trivy-config.json              iac      needs IaC files
#   trivy image   trivy-image-<n>.json           container needs a Dockerfile and OPENKRITT_TRIVY_IMAGES
#   semgrep       semgrep.json (or .sarif)       sast     needs local rules
#   checkov       checkov.json                   iac      needs IaC files; no secrets/SCA frameworks
#   npm audit     npm-audit[-<dir>].json         sca      one per lockfile directory; needs network
#   dotnet        dotnet-vulnerable-<proj>.json  sca      opt-in OPENKRITT_DOTNET=1; needs network
#                 roslyn-<proj>.sarif            sast     opt-in OPENKRITT_DOTNET_BUILD=1
#
# Environment:
#   OPENKRITT_SECURITY_TOOLS     comma-separated subset: gitleaks,osv-scanner,trivy,semgrep,checkov,npm-audit,dotnet
#   OPENKRITT_TOOLS_DIR          install dir of fetch-tools.sh (its bin/ is searched before PATH)
#   OPENKRITT_DATA_DIR           data dir of fetch-data.sh (default ~/.cache/openkritt-security-tools/data)
#   OPENKRITT_ALLOW_NETWORK=1    let tools that need it (npm audit, dotnet, online DB lookups) use the network
#   OPENKRITT_ALLOW_UNPINNED=1   run a tool whose version differs from tool-versions.env (recorded in the manifest)
#   OPENKRITT_SEMGREP_CONFIG     space-separated local rule files or directories (default: semgrep-rules from the data dir)
#   OPENKRITT_SEMGREP_FORMAT     json (default) or sarif
#   OPENKRITT_TRIVY_IMAGES       space-separated image archives (docker save / OCI tar) to scan
#   OPENKRITT_NPM_REGISTRY       registry for npm audit, instead of the one configured by the checkout
#   OPENKRITT_DOTNET=1           run `dotnet restore` and `dotnet list package --vulnerable` on a copy of the tree
#   OPENKRITT_DOTNET_BUILD=1     also build each project with SARIF error logs on that copy (runs the repo's analyzers)
#
# Safety: tools run with a scratch directory as their working directory and are
# never taken from the scanned tree; the tree is only read (the manifest says
# whether any file in it changed); telemetry is switched off and no code or result
# is uploaded. dotnet needs to restore, which runs MSBuild logic from the
# repository, so it works on a throw-away copy and is opt-in.
set -euo pipefail
umask 077

die() {
  printf 'run-deterministic-tools: %s\n' "$*" >&2
  exit 2
}

SCRIPT_DIR=${BASH_SOURCE[0]%/*}
[ "$SCRIPT_DIR" = "${BASH_SOURCE[0]}" ] && SCRIPT_DIR=.
SCRIPT_DIR=$(cd -- "$SCRIPT_DIR" && pwd -P)
# shellcheck source=tool-versions.env
# shellcheck source=tool-versions.env
. "$SCRIPT_DIR/tool-versions.env"

if [ "$#" -ne 2 ]; then
  printf 'Usage: %s <path> <outdir>\n' "$0" >&2
  exit 2
fi

[ -d "$1" ] || die "configuration_error: $1 is not a directory."
TARGET=$(cd -- "$1" && pwd -P)
mkdir -p -- "$2"
OUTDIR=$(cd -- "$2" && pwd -P)
# The manifest names a tree by its directory name only, never by a host path.
TARGET_LABEL=${TARGET##*/}
[ -n "$TARGET_LABEL" ] || TARGET_LABEL=root
case "$OUTDIR/" in
  "$TARGET/"*) die "configuration_error: the output directory must be outside the scanned tree." ;;
esac
case "$TARGET/" in
  "$OUTDIR/"*) die "configuration_error: the scanned tree must be outside the output directory." ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  sha256_of() { sha256sum -- "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256_of() { shasum -a 256 -- "$1" | cut -d' ' -f1; }
else
  die "configuration_error: sha256sum or shasum is required to record output hashes."
fi

HAVE_NODE=0
command -v node >/dev/null 2>&1 && HAVE_NODE=1

OFFLINE=1
[ "${OPENKRITT_ALLOW_NETWORK:-0}" = 1 ] && OFFLINE=0
ALLOW_UNPINNED=0
[ "${OPENKRITT_ALLOW_UNPINNED:-0}" = 1 ] && ALLOW_UNPINNED=1

TOOLS_DIR=${OPENKRITT_TOOLS_DIR:-}
DATA_DIR=${OPENKRITT_DATA_DIR:-${HOME:-/nonexistent}/.cache/openkritt-security-tools/data}

# No telemetry, no uploads, no hosted services: whatever the caller exported.
export SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0 DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 NO_COLOR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 LOG_LEVEL=WARNING
unset SEMGREP_APP_TOKEN SEMGREP_URL BC_API_KEY PRISMA_API_URL CHECKOV_API_KEY

# Scratch space for the working directory and the marker used to detect writes to the tree.
WORK=$(mktemp -d "$OUTDIR/.work-XXXXXX")
trap 'rm -rf -- "$WORK"' EXIT
MARKER="$WORK/.marker"
: >"$MARKER"
cd -- "$WORK"

tool_enabled() {
  [ -z "${OPENKRITT_SECURITY_TOOLS:-}" ] && return 0
  case ",${OPENKRITT_SECURITY_TOOLS// /}," in
    *",$1,"*) return 0 ;;
    *) return 1 ;;
  esac
}

# JSON string literal for an arbitrary shell string.
json_string() {
  local value=$1
  value=${value//\\/\\\\}
  value=${value//\"/\\\"}
  value=${value//$'\n'/\\n}
  value=${value//$'\r'/\\r}
  value=${value//$'\t'/\\t}
  value=$(printf '%s' "$value" | LC_ALL=C tr -d '\000-\010\013\014\016-\037')
  printf '"%s"' "$value"
}

json_or_null() {
  if [ -n "$1" ]; then json_string "$1"; else printf 'null'; fi
}

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# First line of a version command, limited to printable characters (at most 100).
version_of() {
  local line
  line=$("$@" 2>/dev/null | head -n 1 || true)
  printf '%s' "$line" | LC_ALL=C tr -cd '[:alnum:] ._:+()/-' | cut -c1-100
}

# --- tool resolution ---------------------------------------------------------

# Absolute directory of a path, symlinks resolved.
physical_dir() { (cd -- "${1%/*}" 2>/dev/null && pwd -P); }

inside_target() {
  case "$1/" in
    "$TARGET/"*) return 0 ;;
    *) return 1 ;;
  esac
}

# resolve_tool <name>: sets TOOL_PATH (absolute, outside the scanned tree) or fails.
TOOL_PATH=''
resolve_tool() {
  local candidate='' dir
  TOOL_PATH=''
  if [ -n "$TOOLS_DIR" ] && [ -x "$TOOLS_DIR/bin/$1" ]; then
    candidate="$TOOLS_DIR/bin/$1"
  else
    candidate=$(command -v "$1" 2>/dev/null || true)
  fi
  case "$candidate" in
    /*) ;;
    *) return 1 ;;
  esac
  dir=$(physical_dir "$candidate") || return 1
  if inside_target "$dir"; then
    RESOLVE_ERROR="$1 resolves to $candidate inside the scanned tree; tools are never run from the checkout"
    return 2
  fi
  TOOL_PATH=$candidate
}

RESOLVE_ERROR=''

# shellcheck disable=SC2153 # pins come from tool-versions.env
pin_of() {
  case "$1" in
    gitleaks) printf '%s' "$GITLEAKS_VERSION" ;;
    osv-scanner) printf '%s' "$OSV_SCANNER_VERSION" ;;
    trivy) printf '%s' "$TRIVY_VERSION" ;;
    semgrep) printf '%s' "$SEMGREP_VERSION" ;;
    checkov) printf '%s' "$CHECKOV_VERSION" ;;
    *) printf '' ;;
  esac
}

# --- manifest bookkeeping ----------------------------------------------------

ENTRIES=()
SUMMARY=()
ENTRY_TARGET=''
ENTRY_PIN=''
ENTRY_START=''

# record <tool> <version> <format> <category> <file> <status> <exit code> <command> [note...]
record() {
  local tool=$1 version=$2 format=$3 category=$4 file=$5 status=$6 code=$7 command=$8
  shift 8
  local sha='null' notes='' note reason='null' started=$ENTRY_START finished
  finished=$(now)
  [ -n "$started" ] || started=$finished
  if [ "$status" = ok ]; then sha=$(json_string "$(sha256_of "$OUTDIR/$file")"); fi
  for note in "$@"; do notes="${notes:+$notes,}$(json_string "$note")"; done
  if [ "$status" = skipped ] || [ "$status" = not_installed ]; then reason=$(json_or_null "${1:-}"); fi
  ENTRIES+=("{\"tool\":$(json_string "$tool"),\"version\":$(json_or_null "$version"),\"format\":$(json_or_null "$format"),\"category\":$(json_or_null "$category"),\"file\":$(json_or_null "$file"),\"target\":$(json_or_null "$ENTRY_TARGET"),\"command\":$(json_or_null "$command"),\"status\":$(json_string "$status"),\"exit_code\":${code:-null},\"sha256\":$sha,\"started_at\":$(json_string "$started"),\"finished_at\":$(json_string "$finished"),\"skipped_reason\":$reason,\"pin\":$(json_or_null "$ENTRY_PIN"),\"notes\":[$notes]}")
  SUMMARY+=("$(printf '%-14s %-13s %s' "$status" "$tool" "${file:-}")")
  ENTRY_TARGET=''
  ENTRY_START=''
  ENTRY_PIN=''
}

not_installed() {
  record "$1" '' "$2" "$3" '' not_installed '' '' "$1 is not installed (run fetch-tools.sh and set OPENKRITT_TOOLS_DIR)"
}

skip() { # <tool> <format> <category> <reason>
  record "$1" '' "$2" "$3" '' skipped '' '' "$4"
}

quote_command() {
  local quoted
  printf -v quoted '%q ' "$@"
  printf '%s' "${quoted% }"
}

# Checks of a JSON output before it is kept.
verify_output() {
  node -e '
    const fs = require("node:fs");
    let data;
    try {
      data = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    } catch {
      process.exit(3);
    }
    const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
    const redacted = (finding) =>
      finding && (finding.Secret === undefined || finding.Secret === "" || finding.Secret === "REDACTED");
    const checks = {
      gitleaks: () => Array.isArray(data) && data.every(redacted),
      "npm-audit": () => object(data) && data.auditReportVersion === 2 && object(data.vulnerabilities),
      semgrep: () => object(data) && Array.isArray(data.results),
      dotnet: () => object(data) && Array.isArray(data.projects),
      sarif: () => object(data) && Array.isArray(data.runs),
      checkov: () =>
        (Array.isArray(data) || object(data)) &&
        [].concat(data).every((item) => object(item) && item.check_type !== "secrets"),
    };
    process.exit(checks[process.argv[2]]() ? 0 : 4);
  ' "$1" "$2"
}

# run_tool <tool> <version> <format> <category> <file> <allowed exit codes> <stdout|file> <command...>
# Runs the command; with "stdout" its standard output becomes the file. The
# output is kept only when the exit code is allowed, the file is not empty and
# the check named by $VERIFY (if any) passes. Notes in $NOTES go to the manifest.
run_tool() {
  local tool=$1 version=$2 format=$3 category=$4 file=$5 allowed=$6 mode=$7
  shift 7
  local out="$OUTDIR/$file" code=0 status=failed command
  local notes=("${NOTES[@]+"${NOTES[@]}"}")
  rm -f -- "$out"
  printf 'running %s\n' "$tool" >&2
  ENTRY_START=$(now)
  if [ "$mode" = stdout ]; then
    "$@" >"$out" || code=$?
  else
    "$@" >&2 || code=$?
  fi
  command=$(quote_command "$@")
  if [[ " $allowed " == *" $code "* ]] && [ -s "$out" ]; then
    status=ok
    if [ -n "${VERIFY:-}" ] && ! verify_output "$out" "$VERIFY"; then
      status=failed
      notes+=("$VERIFY_FAILURE")
    fi
  fi
  [ "$status" = ok ] || rm -f -- "$out"
  record "$tool" "$version" "$format" "$category" "$file" "$status" "$code" "$command" "${notes[@]+"${notes[@]}"}"
}

# prepare <tool> <format> <category>: finds the tool, checks its pin. On success sets
# TOOL_PATH, TOOL_VERSION and ENTRY_PIN; otherwise records the skip and returns 1.
TOOL_VERSION=''
prepare() {
  local tool=$1 format=$2 category=$3 pin state status=0 version_command=${4:-}
  pin=$(pin_of "$tool")
  resolve_tool "$tool" || status=$?
  if [ "$status" -eq 1 ]; then
    not_installed "$tool" "$format" "$category"
    return 1
  elif [ "$status" -eq 2 ]; then
    skip "$tool" "$format" "$category" "$RESOLVE_ERROR"
    return 1
  fi
  case "$version_command" in
    "") TOOL_VERSION=$(version_of "$TOOL_PATH" --version) ;;
    *) TOOL_VERSION=$(version_of "$TOOL_PATH" "$version_command") ;;
  esac
  # "osv-scanner version: 2.7.1" / "Version: 0.77.0" -> the version number itself.
  state=$(printf '%s' "$TOOL_VERSION" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+-]*' | head -n 1 || true)
  [ -z "$state" ] || TOOL_VERSION=$state
  ENTRY_PIN=''
  if [ -n "$pin" ]; then
    case "$TOOL_VERSION" in
      *"$pin"*) state=match ;;
      *) state=mismatch ;;
    esac
    ENTRY_PIN="$pin:$state"
    if [ "$state" = mismatch ] && [ "$ALLOW_UNPINNED" -ne 1 ]; then
      skip "$tool" "$format" "$category" \
        "installed version \"$TOOL_VERSION\" is not the pinned $pin; run fetch-tools.sh or set OPENKRITT_ALLOW_UNPINNED=1"
      ENTRY_PIN=''
      return 1
    fi
    if [ "$state" = mismatch ]; then NOTES+=("running unpinned version \"$TOOL_VERSION\" (pinned $pin)"); fi
  fi
  return 0
}

# --- what is in the tree ------------------------------------------------------

# find_files <find expression...>: prints matching file paths, skipping VCS and dependency directories.
find_files() {
  find "$TARGET" \( -name .git -o -name node_modules -o -name bin -o -name obj \) -prune -o -type f "$@" -print 2>/dev/null
}

first_of() { head -n 1; }

has_dependency_manifest() {
  [ -n "$(find_files \( -name package-lock.json -o -name npm-shrinkwrap.json -o -name yarn.lock \
    -o -name pnpm-lock.yaml -o -name packages.lock.json -o -name poetry.lock -o -name Pipfile.lock \
    -o -name requirements.txt -o -name go.mod -o -name Cargo.lock -o -name pom.xml -o -name gradle.lockfile \
    -o -name composer.lock -o -name Gemfile.lock \) | first_of || true)" ]
}

has_dockerfile() {
  [ -n "$(find_files \( -name 'Dockerfile' -o -name 'Dockerfile.*' -o -name '*.Dockerfile' \) | first_of || true)" ]
}

has_iac() {
  has_dockerfile && return 0
  [ -n "$(find_files \( -name '*.tf' -o -name '*.tf.json' -o -name '*.bicep' -o -name 'Chart.yaml' \
    -o -name 'docker-compose*.yml' -o -name 'docker-compose*.yaml' -o -name 'compose.yml' -o -name 'compose.yaml' \) | first_of || true)" ] &&
    return 0
  # Kubernetes manifests and CloudFormation templates are YAML with recognizable first keys.
  [ -n "$(grep -rlE '^(apiVersion:|AWSTemplateFormatVersion)' --include='*.yml' --include='*.yaml' \
    --exclude-dir=.git --exclude-dir=node_modules -- "$TARGET" 2>/dev/null | first_of || true)" ]
}

# A file-name-safe slug of a path relative to the tree ("." for the root).
slug_of() {
  local value=$1
  value=${value#./}
  [ -n "$value" ] && [ "$value" != . ] || { printf 'root'; return; }
  printf '%s' "$value" | LC_ALL=C tr -c 'A-Za-z0-9._-' '_' | cut -c1-80
}

relative_to_target() {
  local path=$1
  path=${path#"$TARGET"}
  path=${path#/}
  printf '%s' "${path:-.}"
}

# --- gitleaks (always redacted) ----------------------------------------------
NOTES=()
VERIFY=''
if tool_enabled gitleaks; then
  if [ "$HAVE_NODE" -ne 1 ]; then
    # Without Node.js the redaction of the report cannot be checked: fail closed.
    skip gitleaks gitleaks secrets 'configuration_error: Node.js is required to verify that the gitleaks report is redacted'
  elif prepare gitleaks gitleaks secrets version; then
    [ -f "$TARGET/.gitleaks.toml" ] && NOTES+=('the checkout has its own .gitleaks.toml, which gitleaks applies')
    VERIFY=gitleaks
    VERIFY_FAILURE='the report was deleted: it contained an unredacted secret or was not a JSON array'
    ENTRY_TARGET=$TARGET_LABEL
    run_tool gitleaks "$TOOL_VERSION" gitleaks secrets gitleaks.json "0" file \
      "$TOOL_PATH" detect --no-git --source "$TARGET" --redact --no-banner --exit-code 0 \
      --report-format json --report-path "$OUTDIR/gitleaks.json"
    VERIFY=''
  fi
fi

# --- osv-scanner -----------------------------------------------------------------
NOTES=()
if tool_enabled osv-scanner; then
  if ! has_dependency_manifest; then
    skip osv-scanner osv-scanner sca 'no supported lockfile or dependency manifest in the tree'
  elif [ "$OFFLINE" -eq 1 ] && [ -z "$(find "$DATA_DIR/osv" -name all.zip 2>/dev/null | first_of || true)" ]; then
    skip osv-scanner osv-scanner sca "offline vulnerability database not found in $DATA_DIR/osv; run fetch-data.sh"
  elif prepare osv-scanner osv-scanner sca; then
    offline_args=()
    if [ "$OFFLINE" -eq 1 ]; then
      offline_args=(--offline)
      export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$DATA_DIR/osv"
    else
      NOTES+=('online mode: package names and versions are sent to api.osv.dev')
    fi
    ENTRY_TARGET=$TARGET_LABEL
    if "$TOOL_PATH" scan source --help >/dev/null 2>&1; then
      # osv-scanner 2.x renamed --output to --output-file.
      osv_output=--output
      "$TOOL_PATH" scan source --help 2>&1 | grep -q -- '--output-file' && osv_output=--output-file
      run_tool osv-scanner "$TOOL_VERSION" osv-scanner sca osv-scanner.json "0 1" file \
        "$TOOL_PATH" scan source "${offline_args[@]+"${offline_args[@]}"}" --format json \
        "$osv_output" "$OUTDIR/osv-scanner.json" --recursive "$TARGET"
    else
      run_tool osv-scanner "$TOOL_VERSION" osv-scanner sca osv-scanner.json "0 1" file \
        "$TOOL_PATH" "${offline_args[@]+"${offline_args[@]}"}" --format json \
        --output "$OUTDIR/osv-scanner.json" --recursive "$TARGET"
    fi
  fi
fi

# --- trivy (vulnerabilities, container images and IaC; secrets are left to gitleaks) ---
# Flags every trivy call gets: no telemetry, no version check, the local cache; offline adds no updates.
# `trivy config` has no vulnerability database, so it only skips the checks update.
trivy_offline_args() {
  TRIVY_COMMON=(--disable-telemetry --skip-version-check --cache-dir "$DATA_DIR/trivy")
  TRIVY_ARGS=("${TRIVY_COMMON[@]}")
  TRIVY_CONFIG_ARGS=("${TRIVY_COMMON[@]}")
  if [ "$OFFLINE" -eq 1 ]; then
    TRIVY_ARGS+=(--skip-db-update --skip-java-db-update --skip-check-update --offline-scan)
    TRIVY_CONFIG_ARGS+=(--skip-check-update)
  fi
}

if tool_enabled trivy; then
  NOTES=()
  if prepare trivy trivy sca; then
    trivy_path=$TOOL_PATH trivy_version=$TOOL_VERSION trivy_pin=$ENTRY_PIN
    trivy_offline_args
    trivy_db_missing=''
    if [ "$OFFLINE" -eq 1 ] && [ ! -f "$DATA_DIR/trivy/db/trivy.db" ]; then
      trivy_db_missing="offline Trivy database not found in $DATA_DIR/trivy; run fetch-data.sh"
    fi
    if ! has_dependency_manifest; then
      skip trivy-fs trivy sca 'no supported lockfile or dependency manifest in the tree'
    elif [ -n "$trivy_db_missing" ]; then
      skip trivy-fs trivy sca "$trivy_db_missing"
    else
      ENTRY_TARGET=$TARGET_LABEL ENTRY_PIN=$trivy_pin
      run_tool trivy-fs "$trivy_version" trivy sca trivy-fs.json "0" file \
        "$trivy_path" fs --quiet --scanners vuln --format json "${TRIVY_ARGS[@]}" \
        --output "$OUTDIR/trivy-fs.json" "$TARGET"
    fi
    if has_iac; then
      ENTRY_TARGET=$TARGET_LABEL ENTRY_PIN=$trivy_pin
      run_tool trivy-config "$trivy_version" trivy iac trivy-config.json "0" file \
        "$trivy_path" config --quiet --format json "${TRIVY_CONFIG_ARGS[@]}" \
        --output "$OUTDIR/trivy-config.json" "$TARGET"
    else
      skip trivy-config trivy iac 'no infrastructure-as-code files (Dockerfile, Terraform, Kubernetes, CloudFormation, Helm, Compose) in the tree'
    fi
    if ! has_dockerfile; then
      skip trivy-image trivy container 'no Dockerfile in the tree'
    elif [ -z "${OPENKRITT_TRIVY_IMAGES:-}" ]; then
      skip trivy-image trivy container 'a Dockerfile exists but no built image archive was given (set OPENKRITT_TRIVY_IMAGES)'
    elif [ -n "$trivy_db_missing" ]; then
      skip trivy-image trivy container "$trivy_db_missing"
    else
      index=0
      for image in $OPENKRITT_TRIVY_IMAGES; do
        index=$((index + 1))
        if [ ! -f "$image" ]; then
          skip trivy-image trivy container "image archive $image does not exist"
          continue
        fi
        ENTRY_TARGET='' ENTRY_PIN=$trivy_pin
        run_tool trivy-image "$trivy_version" trivy container "trivy-image-$index.json" "0" file \
          "$trivy_path" image --quiet --scanners vuln --format json "${TRIVY_ARGS[@]}" --input "$image" \
          --output "$OUTDIR/trivy-image-$index.json"
      done
    fi
  fi
fi

# --- semgrep -----------------------------------------------------------------------
NOTES=()
if tool_enabled semgrep; then
  semgrep_configs=()
  semgrep_problem=''
  if [ -n "${OPENKRITT_SEMGREP_CONFIG:-}" ]; then
    for config in $OPENKRITT_SEMGREP_CONFIG; do
      if [ -e "$config" ]; then
        semgrep_configs+=(--config "$config")
      else
        semgrep_problem="rule file or directory $config does not exist; the runner only uses local rules (see fetch-data.sh)"
      fi
    done
  else
    for lang in csharp javascript typescript dockerfile; do
      [ -d "$DATA_DIR/semgrep-rules/$lang" ] && semgrep_configs+=(--config "$lang")
    done
    [ "${#semgrep_configs[@]}" -gt 0 ] || semgrep_problem="no rules found in $DATA_DIR/semgrep-rules; run fetch-data.sh or set OPENKRITT_SEMGREP_CONFIG"
  fi
  semgrep_format=${OPENKRITT_SEMGREP_FORMAT:-json}
  case "$semgrep_format" in
    json | sarif) ;;
    *) semgrep_problem="OPENKRITT_SEMGREP_FORMAT must be json or sarif" ;;
  esac
  if [ -n "$semgrep_problem" ]; then
    skip semgrep "${semgrep_format}" sast "$semgrep_problem"
  elif prepare semgrep "$semgrep_format" sast; then
    [ -f "$TARGET/.semgrepignore" ] && NOTES+=('the checkout has its own .semgrepignore, which semgrep applies')
    if [ "$semgrep_format" = sarif ]; then
      semgrep_file=semgrep.sarif
      semgrep_flag=--sarif
      semgrep_import_format=sarif
      VERIFY=sarif
    else
      semgrep_file=semgrep.json
      semgrep_flag=--json
      semgrep_import_format=semgrep
      VERIFY=semgrep
    fi
    VERIFY_FAILURE='the semgrep output was deleted: it is not a semgrep report'
    ENTRY_TARGET=$TARGET_LABEL
    # semgrep prefixes rule ids with the config path relative to its working directory, so with the
    # fetched rules it runs from the rules checkout and the ids stay stable (csharp.lang....).
    semgrep_cwd=$WORK
    [ -z "${OPENKRITT_SEMGREP_CONFIG:-}" ] && semgrep_cwd="$DATA_DIR/semgrep-rules"
    # shellcheck disable=SC2016 # $1/$@ expand in the child shell
    run_tool semgrep "$TOOL_VERSION" "$semgrep_import_format" sast "$semgrep_file" "0" file \
      "$BASH" -c 'cd -- "$1" && shift && exec "$@"' _ "$semgrep_cwd" \
      "$TOOL_PATH" scan "${semgrep_configs[@]}" "$semgrep_flag" --metrics=off --disable-version-check --quiet \
      --output "$OUTDIR/$semgrep_file" "$TARGET"
    VERIFY=''
  fi
fi

# --- checkov (IaC only: the secrets and SCA frameworks are left to gitleaks and the SCA tools) ---
NOTES=()
if tool_enabled checkov; then
  if ! has_iac; then
    skip checkov checkov iac 'no infrastructure-as-code files in the tree'
  elif prepare checkov checkov iac; then
    VERIFY=checkov
    VERIFY_FAILURE='the checkov output was deleted: it is not checkov JSON or it contains the secrets framework'
    ENTRY_TARGET=$TARGET_LABEL
    # Exit code 1 means failed checks; --soft-fail is not used so crashes still show as other codes.
    run_tool checkov "$TOOL_VERSION" checkov iac checkov.json "0 1" stdout \
      "$TOOL_PATH" -d "$TARGET" -o json --quiet --skip-download --skip-framework secrets sca_package sca_image
    VERIFY=''
  fi
fi

# --- npm audit: one run per lockfile directory ---------------------------------------
NOTES=()
if tool_enabled npm-audit; then
  lockfiles=$(find_files \( -name package-lock.json -o -name npm-shrinkwrap.json \) | LC_ALL=C sort || true)
  if [ -z "$lockfiles" ]; then
    skip npm-audit npm-audit sca 'no package-lock.json or npm-shrinkwrap.json in the tree'
  elif [ "$OFFLINE" -eq 1 ]; then
    skip npm-audit npm-audit sca 'npm audit queries the registry; set OPENKRITT_ALLOW_NETWORK=1 (package names and versions are sent to it)'
  else
    seen_dirs=''
    count=0
    while IFS= read -r lockfile; do
      [ -n "$lockfile" ] || continue
      directory=${lockfile%/*}
      case "$seen_dirs" in *"|$directory|"*) continue ;; esac
      seen_dirs="$seen_dirs|$directory|"
      count=$((count + 1))
      relative=$(relative_to_target "$directory")
      slug=$(slug_of "$relative")
      if [ "$count" -gt 50 ]; then
        skip npm-audit npm-audit sca "more than 50 npm projects; $relative was not audited"
        continue
      fi
      file=npm-audit.json
      [ "$slug" = root ] || file="npm-audit-$slug.json"
      if prepare npm npm-audit sca; then
        npm_audit_args=(--prefix "$directory" audit --json --package-lock-only)
        NOTES=()
        if [ -n "${OPENKRITT_NPM_REGISTRY:-}" ]; then
          npm_audit_args+=(--registry "$OPENKRITT_NPM_REGISTRY")
        elif [ -f "$directory/.npmrc" ]; then
          NOTES+=('the project has its own .npmrc, which npm applies')
        fi
        # npm audit exits 1 when it reports vulnerabilities (and on errors); the report is checked.
        VERIFY=npm-audit
        VERIFY_FAILURE='npm audit did not produce an auditReportVersion 2 report'
        ENTRY_TARGET=$relative
        ENTRY_PIN=''
        run_tool npm-audit "$TOOL_VERSION" npm-audit sca "$file" "0 1" stdout "$TOOL_PATH" "${npm_audit_args[@]}"
        VERIFY=''
      fi
    done <<<"$lockfiles"
  fi
fi

# --- dotnet (opt-in, on a throw-away copy of the tree) ----------------------------------
NOTES=()
if tool_enabled dotnet; then
  if [ "${OPENKRITT_DOTNET:-0}" != 1 ] && [ "${OPENKRITT_DOTNET_BUILD:-0}" != 1 ]; then
    skip dotnet dotnet-vulnerable sca 'not enabled: dotnet restore runs MSBuild logic from the repository and queries NuGet; set OPENKRITT_DOTNET=1 (and OPENKRITT_ALLOW_NETWORK=1) in a sandbox'
  elif [ -z "$(find_files -name '*.csproj' | first_of || true)" ]; then
    skip dotnet dotnet-vulnerable sca 'no .csproj in the tree'
  elif [ "$OFFLINE" -eq 1 ]; then
    skip dotnet dotnet-vulnerable sca 'dotnet restore and the vulnerability audit need NuGet; set OPENKRITT_ALLOW_NETWORK=1'
  elif prepare dotnet dotnet-vulnerable sca; then
    dotnet_path=$TOOL_PATH dotnet_version=$TOOL_VERSION
    copy="$WORK/dotnet/$TARGET_LABEL"
    mkdir -p -- "$copy"
    tar -C "$TARGET" --exclude=.git --exclude=node_modules --exclude=bin --exclude=obj -cf - . | tar -C "$copy" -xf -
    NOTES+=('ran on a copy of the tree; the repository was not restored or built in place')
    [ -f "$TARGET/nuget.config" ] || [ -f "$TARGET/NuGet.Config" ] && NOTES+=('the checkout has its own nuget.config, which dotnet applies')
    projects=$(cd -- "$copy" && find . \( -name node_modules -o -name .git \) -prune -o -type f -name '*.csproj' -print | LC_ALL=C sort | head -n 25)
    while IFS= read -r project; do
      [ -n "$project" ] || continue
      project_path="$copy/${project#./}"
      slug=$(slug_of "${project#./}")
      if [ "${OPENKRITT_DOTNET:-0}" = 1 ]; then
        VERIFY=dotnet
        VERIFY_FAILURE='the dotnet output was deleted: it is not a dotnet list package JSON report'
        if "$dotnet_path" restore "$project_path" --nologo --verbosity quiet >&2; then
          ENTRY_TARGET=$TARGET_LABEL
          ENTRY_PIN=''
          run_tool dotnet "$dotnet_version" dotnet-vulnerable sca "dotnet-vulnerable-$slug.json" "0" stdout \
            "$dotnet_path" list "$project_path" package --vulnerable --include-transitive --format json
        else
          skip dotnet dotnet-vulnerable sca "dotnet restore failed for ${project#./}"
        fi
        VERIFY=''
      fi
      if [ "${OPENKRITT_DOTNET_BUILD:-0}" = 1 ]; then
        VERIFY=sarif
        VERIFY_FAILURE='the Roslyn error log was deleted: it is not SARIF'
        ENTRY_TARGET=$TARGET_LABEL
        ENTRY_PIN=''
        # A failed build still writes the log; the SARIF 2.1.0 format is requested explicitly.
        run_tool dotnet-build "$dotnet_version" sarif sast "roslyn-$slug.sarif" "0 1" file \
          "$dotnet_path" build "$project_path" --nologo --verbosity quiet "-p:ErrorLog=$OUTDIR/roslyn-$slug.sarif%2Cversion=2"
        VERIFY=''
      fi
    done <<<"$projects"
  fi
fi

# --- did anything write to the scanned tree? --------------------------------------------
MODIFIED=$(find "$TARGET" \( -name .git -o -name node_modules \) -prune -o -type f -newer "$MARKER" -print 2>/dev/null | head -n 20 | wc -l | tr -d ' ')

# --- manifest ----------------------------------------------------------------------------
PINS_SHA=$(sha256_of "$SCRIPT_DIR/tool-versions.env")
{
  printf '{\n  "manifest_version": 2,\n'
  printf '  "generated_at": %s,\n' "$(json_string "$(now)")"
  printf '  "target_name": %s,\n' "$(json_string "$(basename -- "$TARGET")")"
  printf '  "offline": %s,\n' "$([ "$OFFLINE" -eq 1 ] && printf true || printf false)"
  printf '  "pins_sha256": %s,\n' "$(json_string "$PINS_SHA")"
  printf '  "target_files_modified": %s,\n' "${MODIFIED:-0}"
  printf '  "tools": ['
  separator=''
  for entry in "${ENTRIES[@]+"${ENTRIES[@]}"}"; do
    printf '%s\n    %s' "$separator" "$entry"
    separator=','
  done
  printf '\n  ]\n}\n'
} >"$OUTDIR/manifest.json"

for line in "${SUMMARY[@]+"${SUMMARY[@]}"}"; do printf '%s\n' "$line"; done
printf 'manifest: %s\n' "$OUTDIR/manifest.json"
if [ "${MODIFIED:-0}" -gt 0 ]; then
  printf 'run-deterministic-tools: WARNING: %s file(s) in the scanned tree changed during the run (see target_files_modified)\n' "$MODIFIED" >&2
  exit 3
fi
