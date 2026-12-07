#!/usr/bin/env bash
# Run the deterministic security tools that are installed against a source
# tree and write their outputs, in formats the assessment API imports, plus
# manifest.json to an output directory.
#
#   scripts/security-tools/run-deterministic-tools.sh <path> <outdir>
#
# Each tool runs only when it is installed:
#   osv-scanner   -> osv-scanner.json   (format osv-scanner, category sca)
#   gitleaks      -> gitleaks.json      (format gitleaks, category secrets; always --redact)
#   trivy fs      -> trivy-fs.json      (format trivy, category sca; vulnerability scanner only)
#   trivy config  -> trivy-config.json  (format trivy, category iac)
#   semgrep       -> semgrep.sarif      (format sarif, category sast)
#   npm audit     -> npm-audit.json     (format npm-audit, category sca; needs package-lock.json
#                                        or npm-shrinkwrap.json in <path>)
#
# Environment:
#   OPENKRITT_SECURITY_TOOLS   comma-separated subset to run (osv-scanner,gitleaks,trivy,semgrep,npm-audit)
#   OPENKRITT_SEMGREP_CONFIG   semgrep rule set (default p/default)
#   OPENKRITT_NPM_REGISTRY     registry for npm audit, instead of the one configured by the checkout
#
# The tools need advisory feeds and rule registries, so run this on a host with
# network access, outside the scan runner (which has no egress). The script
# never uploads anything: import the outputs with import-tool-results.mjs or
# curl. manifest.json records each tool's version, command, exit code and the
# sha256 of its output. Secrets are kept out of the outputs: gitleaks always
# runs with --redact (the report is deleted if any finding is not redacted)
# and trivy fs runs without its secret scanner.
set -euo pipefail
umask 077

die() {
  printf 'run-deterministic-tools: %s\n' "$*" >&2
  exit 2
}

if [ "$#" -ne 2 ]; then
  printf 'Usage: %s <path> <outdir>\n' "$0" >&2
  exit 2
fi

[ -d "$1" ] || die "configuration_error: $1 is not a directory."
TARGET=$(cd -- "$1" && pwd -P)
mkdir -p -- "$2"
OUTDIR=$(cd -- "$2" && pwd -P)
case "$OUTDIR/" in
  "$TARGET/"*) die "configuration_error: the output directory must be outside the scanned tree." ;;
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

tool_enabled() {
  [ -z "${OPENKRITT_SECURITY_TOOLS:-}" ] && return 0
  case ",${OPENKRITT_SECURITY_TOOLS// /}," in
    *",$1,"*) return 0 ;;
    *) return 1 ;;
  esac
}

installed() { command -v "$1" >/dev/null 2>&1; }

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

# First line of a version command, limited to printable characters (at most 100).
version_of() {
  local line
  line=$("$@" 2>/dev/null | head -n 1 || true)
  printf '%s' "$line" | LC_ALL=C tr -cd '[:alnum:] ._:+()/-' | cut -c1-100
}

ENTRIES=()
SUMMARY=()

# record <tool> <version> <format> <category> <file> <status> <exit code> <command> [note...]
record() {
  local tool=$1 version=$2 format=$3 category=$4 file=$5 status=$6 code=$7 command=$8
  shift 8
  local sha='null' notes='' note
  if [ "$status" = ok ]; then sha=$(json_string "$(sha256_of "$OUTDIR/$file")"); fi
  for note in "$@"; do notes="${notes:+$notes,}$(json_string "$note")"; done
  ENTRIES+=("{\"tool\":$(json_string "$tool"),\"version\":$(json_or_null "$version"),\"format\":$(json_or_null "$format"),\"category\":$(json_or_null "$category"),\"file\":$(json_or_null "$file"),\"command\":$(json_or_null "$command"),\"status\":$(json_string "$status"),\"exit_code\":${code:-null},\"sha256\":$sha,\"notes\":[$notes]}")
  SUMMARY+=("$(printf '%-14s %-13s %s' "$status" "$tool" "${file:-}")")
}

not_installed() {
  record "$1" '' "$2" "$3" '' not_installed '' '' "$1 is not installed"
}

quote_command() {
  local quoted
  printf -v quoted '%q ' "$@"
  printf '%s' "${quoted% }"
}

# Checks of a JSON output before it is kept: "gitleaks" (an array whose
# findings are all redacted) or "npm-audit" (an auditReportVersion 2 report).
verify_output() {
  node -e '
    const fs = require("node:fs");
    let data;
    try {
      data = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    } catch {
      process.exit(3);
    }
    const redacted = (finding) =>
      finding && (finding.Secret === undefined || finding.Secret === "" || finding.Secret === "REDACTED");
    const checks = {
      gitleaks: () => Array.isArray(data) && data.every(redacted),
      "npm-audit": () =>
        data && data.auditReportVersion === 2 && data.vulnerabilities !== null && typeof data.vulnerabilities === "object",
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

# --- osv-scanner -------------------------------------------------------------
NOTES=()
if tool_enabled osv-scanner; then
  if installed osv-scanner; then
    version=$(version_of osv-scanner --version)
    if osv-scanner scan source --help >/dev/null 2>&1; then
      run_tool osv-scanner "$version" osv-scanner sca osv-scanner.json "0 1" file \
        osv-scanner scan source --format json --output "$OUTDIR/osv-scanner.json" --recursive "$TARGET"
    else
      run_tool osv-scanner "$version" osv-scanner sca osv-scanner.json "0 1" file \
        osv-scanner --format json --output "$OUTDIR/osv-scanner.json" --recursive "$TARGET"
    fi
  else
    not_installed osv-scanner osv-scanner sca
  fi
fi

# --- gitleaks (always redacted) ----------------------------------------------
NOTES=()
VERIFY=''
if tool_enabled gitleaks; then
  if ! installed gitleaks; then
    not_installed gitleaks gitleaks secrets
  elif [ "$HAVE_NODE" -ne 1 ]; then
    # Without Node.js the redaction of the report cannot be checked: fail closed.
    record gitleaks "$(version_of gitleaks version)" gitleaks secrets '' skipped '' '' \
      'configuration_error: Node.js is required to verify that the gitleaks report is redacted'
  else
    [ -f "$TARGET/.gitleaks.toml" ] && NOTES+=('the checkout has its own .gitleaks.toml, which gitleaks applies')
    VERIFY=gitleaks
    VERIFY_FAILURE='the report was deleted: it contained an unredacted secret or was not a JSON array'
    run_tool gitleaks "$(version_of gitleaks version)" gitleaks secrets gitleaks.json "0" file \
      gitleaks detect --no-git --source "$TARGET" --redact --no-banner --exit-code 0 \
      --report-format json --report-path "$OUTDIR/gitleaks.json"
    VERIFY=''
  fi
fi

# --- trivy (vulnerabilities and IaC misconfiguration; secrets are left to gitleaks) ---
NOTES=()
if tool_enabled trivy; then
  if installed trivy; then
    version=$(version_of trivy --version)
    run_tool trivy-fs "$version" trivy sca trivy-fs.json "0" file \
      trivy fs --quiet --scanners vuln --format json --output "$OUTDIR/trivy-fs.json" "$TARGET"
    run_tool trivy-config "$version" trivy iac trivy-config.json "0" file \
      trivy config --quiet --format json --output "$OUTDIR/trivy-config.json" "$TARGET"
  else
    not_installed trivy trivy sca
  fi
fi

# --- semgrep -------------------------------------------------------------------
NOTES=()
if tool_enabled semgrep; then
  if installed semgrep; then
    [ -f "$TARGET/.semgrepignore" ] && NOTES+=('the checkout has its own .semgrepignore, which semgrep applies')
    run_tool semgrep "$(version_of semgrep --version)" sarif sast semgrep.sarif "0" file \
      semgrep scan --config "${OPENKRITT_SEMGREP_CONFIG:-p/default}" --sarif --metrics off --quiet \
      --output "$OUTDIR/semgrep.sarif" "$TARGET"
  else
    not_installed semgrep sarif sast
  fi
fi

# --- npm audit -----------------------------------------------------------------
NOTES=()
if tool_enabled npm-audit; then
  if [ ! -f "$TARGET/package-lock.json" ] && [ ! -f "$TARGET/npm-shrinkwrap.json" ]; then
    record npm-audit '' npm-audit sca '' skipped '' '' 'no package-lock.json or npm-shrinkwrap.json in the target'
  elif ! installed npm; then
    not_installed npm-audit npm-audit sca
  else
    npm_audit_args=(--prefix "$TARGET" audit --json --package-lock-only)
    if [ -n "${OPENKRITT_NPM_REGISTRY:-}" ]; then
      npm_audit_args+=(--registry "$OPENKRITT_NPM_REGISTRY")
    elif [ -f "$TARGET/.npmrc" ]; then
      NOTES+=('the checkout has its own .npmrc, which npm applies')
    fi
    # npm audit exits 1 when it reports vulnerabilities (and on errors); the report is checked.
    VERIFY=npm-audit
    VERIFY_FAILURE='npm audit did not produce an auditReportVersion 2 report'
    run_tool npm-audit "$(version_of npm --version)" npm-audit sca npm-audit.json "0 1" stdout \
      npm "${npm_audit_args[@]}"
    VERIFY=''
  fi
fi

# --- manifest --------------------------------------------------------------------
{
  printf '{\n  "manifest_version": 1,\n'
  printf '  "generated_at": %s,\n' "$(json_string "$(date -u +%Y-%m-%dT%H:%M:%SZ)")"
  printf '  "target_name": %s,\n' "$(json_string "$(basename -- "$TARGET")")"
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
